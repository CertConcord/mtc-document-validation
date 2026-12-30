import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {DerError} from './der.mjs';
import {OID, pinnedLink} from './pinned-constraints.mjs';
import {assessRawTimestamp} from './raw-timestamp.mjs';

// The name constraints of a pinned link (profile section P1.2.20 and the anchor nameConstraints rules): the seven-bit check
// of rfc822Name, dNSName and URI bases and names, the name syntax, the URI host form and mailbox subtrees. Each row is a TSA
// CA with its subtrees and a TSA with its names, read by the timestamp entry.
const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-name-constraints-seven-bit.json', import.meta.url)));
const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

test('the name constraints seven-bit corpus records exact bytes', () => {
  assert.equal(corpus.format, 'name-constraints-seven-bit-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
  assert.equal(corpus.cases.length, 118);
  assert.equal(corpus.rows, corpus.cases.length);
  assert.equal(new Set(corpus.cases.map(c => c.id)).size, corpus.cases.length);
  for (const c of corpus.cases) for (const id of [c.issuer, c.tsa, c.response]) assert(corpus.objects[id], `${c.id} ${id}`);
});

const result = c => {
  const tsaDer = d(c.tsa), issuerDer = d(c.issuer);
  try {
    const r = assessRawTimestamp({responseDer: d(c.response), coveredDer: d('covered'), tsaDer, issuerDer,
      policy: {tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), ...corpus.timestamp}});
    return r.reasons?.length ? `${r.decision} ${r.reasons[0]}` : r.decision;
  } catch (error) {
    if (error instanceof DerError) return `throws ${error.code}`;
    throw error;
  }
};

for (const c of corpus.cases) test(`name constraints seven-bit: ${c.id}`, () => assert.equal(result(c), c.expected));

// The link alone, on objects with only the fields pinnedLink reads: rules that stay as they were.
const tlv = (tag, value) => {
  const size = [];
  for (let n = value.length; n > 0; n = Math.floor(n / 256)) size.unshift(n & 255);
  return Buffer.concat([Buffer.from(value.length < 128 ? [tag, value.length] : [tag, 128 | size.length, ...size]), value]);
};
const seq = (...parts) => tlv(0x30, Buffer.concat(parts));
const FORM = {email: 0x81, dns: 0x82, uri: 0x86, ip: 0x87};
const gn = ([form, value]) => tlv(FORM[form], Buffer.from(value, 'latin1'));
const issuerWith = subtrees => {
  const side = s => subtrees.filter(([x]) => x === s).map(([, form, value]) => seq(gn([form, value])));
  const [permitted, excluded] = [side('P'), side('E')];
  const value = seq(...(permitted.length ? [tlv(0xa0, Buffer.concat(permitted))] : []),
    ...(excluded.length ? [tlv(0xa1, Buffer.concat(excluded))] : []));
  return {extensions: new Map([[OID.nameConstraints, {value}]])};
};
const certWith = names => ({subject: seq(), extensions: new Map([[OID.subjectAltName, {value: seq(...names.map(gn))}]])});
const link = (subtrees, names, options) => {
  try { return pinnedLink(issuerWith(subtrees), certWith(names), 'ISSUER', options) ?? 'accept'; }
  catch (error) { if (error instanceof DerError) return error.code; throw error; }
};

test('a permitted mailbox matches only an rfc822Name with "@"', () => {
  assert.equal(link([['P', 'email', 'a@ab']], [['email', 'ab']]), 'ISSUER_NAME_CONSTRAINTS');
  assert.equal(link([['P', 'email', 'a@ab']], [['email', 'a@AB']]), 'accept');
});

test('a base may start with one dot in every form, and not with two', () => {
  assert.equal(link([['E', 'dns', '.example.com']], [['dns', 'www.other.org']]), 'accept');
  assert.equal(link([['E', 'email', '.example.com']], [['email', 'root@other.org']]), 'accept');
  assert.equal(link([['E', 'uri', '.example.com']], [['uri', 'https://www.other.org/']]), 'accept');
  assert.equal(link([['E', 'dns', '..example.com']], [['dns', 'www.other.org']]), 'ISSUER_NAME_FORM_UNSUPPORTED');
});

test('a mailbox base has the name syntax on its domain only', () => {
  assert.equal(link([['P', 'email', 'r\x01ot@example.com']], [['email', 'r\x01ot@example.com']]), 'accept');
  assert.equal(link([['E', 'email', 'root@.example.com']], [['email', 'root@other.org']]), 'ISSUER_NAME_FORM_UNSUPPORTED');
  assert.equal(link([['E', 'email', 'root@example.com.']], [['email', 'root@other.org']]), 'ISSUER_NAME_FORM_UNSUPPORTED');
});

test('iPAddress bases and names have no seven-bit check', () => {
  const base = '\xc0\x00\x02\x00\xff\xff\xff\x00', address = '\xc0\x00\x02\x01';
  assert.equal(link([['P', 'ip', base]], [['ip', address]]), 'accept');
  assert.equal(link([['E', 'ip', base]], [['ip', address]]), 'ISSUER_NAME_CONSTRAINTS');
});

test('with the name form deferred, a fault of the name syntax and an octet above 0x7f hold the link', () => {
  const held = (subtrees, names) => assert.equal(link(subtrees, names, {deferNameForm: true}), 'ISSUER_NAME_CONSTRAINTS');
  held([['E', 'dns', 'example.com']], [['dns', 'www.example.com.']]);
  held([['E', 'dns', 'example.com.']], []);
  held([['E', 'dns', 'example.com']], [['dns', 'w\x80w.other.org']]);
  held([['E', 'dns', 'exa\x80mple.com']], []);
  assert.equal(link([['E', 'dns', 'example.com']], [['dns', 'www.other.org']], {deferNameForm: true}), 'accept');
});

test('a URI base written as an IPv4address refuses the link on either side, without a URI name', () => {
  assert.equal(link([['P', 'uri', '192.0.2.1']], []), 'ISSUER_NAME_FORM_UNSUPPORTED');
  assert.equal(link([['E', 'uri', '192.0.2.1']], []), 'ISSUER_NAME_FORM_UNSUPPORTED');
  assert.equal(link([['P', 'uri', '.example.com']], []), 'accept');
});

test('an rfc822Name without "@" gets the seven-bit check only and is compared as a domain', () => {
  assert.equal(link([['E', 'email', 'example.com']], [['email', 'www.example.com.']]), 'accept');
  assert.equal(link([['E', 'email', 'example.com']], [['email', 'www..other.org']]), 'accept');
  assert.equal(link([['E', 'email', 'example.com']], [['email', 'example.com']]), 'ISSUER_NAME_CONSTRAINTS');
  assert.equal(link([['P', 'email', 'example.com']], [['email', 'exa\x80mple.com']]), 'DER_MALFORMED');
});

test('an underscore, a leading "*." label and a single-label host pass the name checks', () => {
  assert.equal(link([['E', 'dns', 'example.com']], [['dns', 'w_w.other.org']]), 'accept');
  assert.equal(link([['E', 'dns', 'ex_ample.com']], [['dns', 'www.other.org']]), 'accept');
  assert.equal(link([['E', 'dns', 'example.com']], [['dns', '*.other.org']]), 'accept');
  assert.equal(link([['E', 'dns', 'example.com']], [['dns', '*.example.com']]), 'ISSUER_NAME_CONSTRAINTS');
  assert.equal(link([['E', 'dns', 'example.com']], [['dns', 'localhost']]), 'accept');
  assert.equal(link([['E', 'uri', '.example.com']], [['uri', 'https://localhost/']]), 'accept');
  assert.equal(link([['E', 'email', 'example.com']], [['email', 'root@localhost']]), 'accept');
});
