import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {DerError, children, childrenOfAnyTag, content, node} from './der.mjs';
import {OID, pinnedLink} from './pinned-constraints.mjs';
import {results} from './name-constraints-tags-run.mjs';
import {results as documentResults} from './name-constraints-documents-run.mjs';
import {results as holdResults} from './name-constraints-hold-run.mjs';

// The tags of a GeneralName under name constraints (profile section P4.1): a name or base with a tag that GeneralName does not
// have is DER_MALFORMED, held where an octet above 0x7f is.
const read = name => JSON.parse(readFileSync(new URL(`../vectors/raw-name-constraints-${name}.json`, import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const corpus = read('tags');

test('the name constraints tags corpus records exact bytes', () => {
  assert.equal(corpus.format, 'name-constraints-tags-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    const bytes = Buffer.from(item.derBase64, 'base64');
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(sha(bytes), item.sha256, id);
  }
  assert.equal(corpus.cases.length, 286);
  assert.equal(corpus.rows, corpus.cases.length);
  assert.equal(new Set(corpus.cases.map(c => c.id)).size, corpus.cases.length);
});

const actual = results(corpus);
corpus.cases.forEach((c, i) => test(`name constraints tags: ${c.id}`, () => assert.equal(actual[i].actual, c.expected)));

// The CA certificates of two other corpora that exclude a dNSName with an octet above 0x7f, with a seven-bit base under the tag a2
// in its place. A CA certificate is admitted by its hash, so its own signature is not read. Every row under such a CA keeps its result.
const OCTET = Buffer.from('\x82\x0cexa\x80mple.com', 'latin1'), TAG = Buffer.from('\xa2\x0cexa-mple.com', 'latin1');
const replaced = (c, from, to, only = () => true) => {
  const objects = {}, changed = [];
  for (const [id, item] of Object.entries(c.objects)) {
    const bytes = Buffer.from(item.derBase64, 'base64'), at = bytes.indexOf(from);
    if (at >= 0 && only(id)) {
      to.copy(bytes, at);
      changed.push(id);
      objects[id] = {...item, sha256: sha(bytes), derBase64: bytes.toString('base64')};
    } else objects[id] = item;
  }
  return {corpus: {...c, objects}, changed};
};

test('a base under the tag a2 has the result of an octet above 7f on the status, history and retirement entries', () => {
  const hold = read('hold'), {corpus: tagged, changed} = replaced(hold, OCTET, TAG);
  assert.deepEqual(changed, ['a-s1-ca', 'a-s1v-ca', 'mtc-ca-s1', 'g-s1-ca', 'h-s1-ca']);
  const cases = hold.cases.filter(c => changed.includes(c.issuer));
  assert.equal(cases.length, 31);
  assert.deepEqual(holdResults(tagged, cases), cases.map(c => ({id: c.id, actual: c.expected})));
});

test('a base under the tag a2 has the result of an octet above 7f in documents and evidence records', () => {
  const documents = read('documents');
  // An archive timestamp covers the CA certificate of the signer in the other documents.
  const covered = r => r.link === 'sevenBit' && r.level !== 'lt';
  const {corpus: tagged, changed} = replaced(documents, OCTET, TAG, id => !/^sevenBit-.*-(lta|ers)/.test(id));
  assert.deepEqual(changed, ['sevenBit-ca', 'signature-tsa-ca-sevenBit', 'archive-tsa-ca-sevenBit', 'sevenBit-cades-lt', 'clean-cades-lt-tsa-sevenBit']);
  // A JAdES document holds the certificate as base64 in the base64url members of etsiU.
  for (const [id, ca] of [['sevenBit-jades-lt', 'sevenBit-ca'], ['clean-jades-lt-tsa-sevenBit', 'signature-tsa-ca-sevenBit']]) {
    const jades = tagged.objects[id], jws = JSON.parse(Buffer.from(jades.derBase64, 'base64')), etsiU = jws.header.etsiU;
    jws.header.etsiU = etsiU.map(member => Buffer.from(Buffer.from(member, 'base64url').toString('utf8')
      .split(documents.objects[ca].derBase64).join(tagged.objects[ca].derBase64), 'utf8').toString('base64url'));
    assert.notDeepEqual(jws.header.etsiU, etsiU);
    tagged.objects[id] = {...jades, derBase64: Buffer.from(JSON.stringify(jws), 'utf8').toString('base64')};
  }
  tagged.rows = documents.rows.filter(r => (r.link === 'sevenBit' || Object.values(r.tsa ?? {}).includes('sevenBit')) && !covered(r));
  assert.equal(tagged.rows.length, 15);
  assert.deepEqual(documentResults(tagged), tagged.rows.map(r => ({id: r.id, actual: Object.fromEntries(r.formats.map(f => [f, r.expected]))})));
});

test('a base under the tag a2 in the CA certificate leaves the archive status step reading a response', () => {
  const RIGHT = Buffer.from('\x82\x0bexample.com', 'latin1'), WRONG = Buffer.from('\xa2\x0bexample.com', 'latin1');
  const {corpus: tagged} = replaced(corpus, RIGHT, WRONG, id => id === corpus.issuer);
  const cases = corpus.cases.filter(c => c.entry === 'archive' && c.carried.length === 1);
  assert.equal(cases.length, 12);
  assert.deepEqual(results(tagged, cases), cases.map(c => ({id: c.id, actual: c.expected})));
});

// The link alone, for every first octet of a tag, in a name and in a base, in the three modes of pinnedLink.
const tlv = (tag, ...parts) => { const value = Buffer.concat(parts); assert(value.length < 128); return Buffer.concat([Buffer.from([tag, value.length]), value]); };
const seq = (...parts) => tlv(0x30, ...parts), dns = text => tlv(0x82, Buffer.from(text, 'latin1'));
const NINE = [0xa0, 0x81, 0x82, 0xa3, 0xa4, 0xa5, 0x86, 0x87, 0x88];
const link = (role, base, names, options) => {
  const marks = [];
  const issuer = {extensions: new Map([[OID.nameConstraints, {value: seq(tlv(0xa1, seq(base)))}]])};
  const cert = {subject: seq(), extensions: new Map([[OID.subjectAltName, {value: seq(...names)}]])};
  try {
    const result = pinnedLink(issuer, cert, role, options === 'hold' ? {holdForm: code => marks.push(code)} : options === 'defer' ? {deferNameForm: true} : {});
    return [...marks, result ?? 'accept'].join(' ');
  } catch (error) { if (error instanceof DerError) return [...marks, `refused ${error.code}`].join(' '); throw error; }
};
for (const role of ['ISSUER', 'MTC_TARGET', 'RESPONDER', 'TIMESTAMP_TSA']) test(`only the nine tags are admitted: ${role}`, () => {
  const wanted = {refuse: 'refused DER_MALFORMED', hold: 'DER_MALFORMED accept', defer: `${role}_NAME_CONSTRAINTS`};
  for (let tag = 0; tag < 256; tag++) {
    // The content is a Name, or eight octets for an iPAddress base, so that it is right for every form whose content is read.
    const value = seq(tlv(0x31, seq(Buffer.from('06010a', 'hex')))), octets = Buffer.concat([Buffer.from((tag & 0x1f) === 0x1f ? [tag, 0x1f] : [tag]),
      ...(tag === 0x87 ? [Buffer.from([8]), Buffer.alloc(8)] : [Buffer.from([value.length]), value])]);
    for (const mode of ['refuse', 'hold', 'defer']) {
      const asName = link(role, dns('example.com'), [octets], mode), asBase = link(role, octets, [dns('www.example.org')], mode);
      if (!NINE.includes(tag)) assert.deepEqual([asName, asBase], [wanted[mode], wanted[mode]], `${tag} ${mode}`);
      else for (const result of [asName, asBase]) assert.doesNotMatch(result, /MALFORMED/, `${tag} ${mode}`);
    }
  }
  // Beside a name form fault, and beside a name that the base excludes.
  const odd = tlv(0xa2, Buffer.from('a')), base = dns('example.com');
  assert.equal(link(role, base, [odd, dns('www.example.org.')], 'hold'), `DER_MALFORMED ${role}_NAME_FORM_UNSUPPORTED accept`);
  const long = Buffer.from('9f1f00', 'hex');
  for (const first of [odd, long])
    assert.equal(link(role, base, [first, dns('www.example.com')], 'hold'), `${role === 'RESPONDER' ? 'DER_MALFORMED ' : ''}refused DER_MALFORMED`);
});

test('childrenOfAnyTag reads as children does, and a tag of several octets by its first one', () => {
  const read = (reader, hex) => {
    try { return reader(node(Buffer.from(hex, 'hex'))).map(c => [c.tag, content(c).toString('hex')]); }
    catch (error) { if (error instanceof DerError) return error.code; throw error; }
  };
  for (const hex of ['3000', '3003820161', '30060201058201' + '61', '300282', '30028201', '3003828100', '3004820161' + '82', '300282' + '80', '040100'])
    assert.deepEqual(read(childrenOfAnyTag, hex), read(children, hex), hex);
  for (const [hex, want] of [['30069f1f00820161', [[0x9f, ''], [0x82, '61']]], ['3008bf81020161' + '820162', [[0xbf, '61'], [0x82, '62']]],
    ['30049f801f00', [[0x9f, '']]], ['30039f0200', [[0x9f, '']]], ['30019f', 'DER_MALFORMED'], ['30029f1f', 'DER_MALFORMED'],
    ['30039f8181', 'DER_MALFORMED'], ['30039f1f01', 'DER_MALFORMED'], ['30049f1f8100', 'DER_MALFORMED'], ['30029f8161', 'DER_MALFORMED']])
    assert.deepEqual(read(childrenOfAnyTag, hex), want, hex);
});
