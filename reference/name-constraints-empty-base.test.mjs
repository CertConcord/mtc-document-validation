import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {DerError} from './der.mjs';
import {OID, pinnedLink} from './pinned-constraints.mjs';
import {results} from './seven-bit-decode-run.mjs';
import {archiveTsaStatus} from './archive-tsa-status.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

// Empty name constraint bases and bases that never match (RFC 5280 section 4.2.1.10), on the link each entry judges: an
// empty excluded base covers every name of its form, an empty permitted base is compared as written, an excluded base that
// matches no name except one written identically refuses only a certificate with a name of its form, and a base "." is an
// empty label. On the archive TSA status step a delegate whose link violates only an empty excluded base is held: its
// response is read, and beside a certificate of the same key without that violation it takes no part.
const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-name-constraints-empty-base.json', import.meta.url)));
const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

test('the name constraints empty-base corpus records exact bytes', () => {
  assert.equal(corpus.format, 'name-constraints-empty-base-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
  assert.equal(corpus.cases.length, 175);
  assert.equal(corpus.rows, corpus.cases.length);
  assert.equal(new Set(corpus.cases.map(c => c.id)).size, corpus.cases.length);
  const refs = c => [c.issuer, c.mtcCa, c.tsa, c.response, c.record, c.target, c.responder, c.responderCrl, c.head,
    ...(c.crls ?? []), ...(c.ocsps ?? []), ...(c.entries ?? [])].filter(Boolean);
  for (const c of corpus.cases) for (const id of refs(c)) assert(corpus.objects[id], `${c.id} ${id}`);
});

const historyResult = c => {
  const h = corpus.history, issuerDer = d(c.issuer);
  const r = resolveStatusHistory({targetDer: d(c.target), issuerDer, evaluatedAt: h.evaluatedAt,
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: `serial:${c.serial}`, scope: 'issuer:empty-base',
      sourceId: corpus.sourceId, kind: 'OCSP', compromiseMode: 'revocation-time-only', crlDistributionPoint: null, issuerSha256: sha(issuerDer)},
    publicationPolicy: h.publicationPolicy, premises: {sourceRoster: [corpus.sourceId], rosterComplete: true, noBypass: true,
      publicationDeadlineSeconds: 60, headObservedAt: h.headObservedAt},
    resolutionHead: {entries: c.entries.map(d), anchor: {treeSize: 0, rootSha256: sha(Buffer.alloc(0))}, proof: Buffer.alloc(0),
      head: {raw: d(c.head), signature: d(`${c.head}-signature`)},
      monitor: {raw: d(c.head.replace(/-head$/, '-monitor')), signature: d(c.head.replace(/-head$/, '-monitor-signature'))}}});
  if (r.decision !== 'HISTORY_FACTS_RESOLVED') return `${r.decision} ${r.reason ?? ''}`.trim();
  const end = x => x.stateUntil === Number.MAX_SAFE_INTEGER ? 'inf' : x.stateUntil - h.origin;
  return `facts ${r.facts.map(x => `${x.decision}[${x.stateFrom - h.origin},${end(x)})`).join(' ')}`;
};
const archiveResult = c => {
  const ts = corpus.tsa;
  const s = archiveTsaStatus({admitted: [{tsaDer: d(c.tsa), issuerDer: d(c.issuer)}], crls: c.crls.map(d), ocsps: c.ocsps.map(d),
    stamps: [{tsa: 0, lowerMicros: BigInt(ts.stampMicros[0]), upperMicros: BigInt(ts.stampMicros[1])}]});
  const f = s.failure;
  const latest = s.latestRecordAt === null ? 'null' : s.latestRecordAt === ts.producedAt ? 'N' : String(s.latestRecordAt);
  return `tsaStatus=${s.statuses[0].tsaStatus} supported=${s.supported[0]} failure=${f ? `${f.decision} ${f.code}` : 'none'}` +
    (c.latestRecordAt ? ` latestRecordAt=${latest}` : '');
};
const result = c => {
  try {
    if (c.entry === 'history') return historyResult(c);
    if (c.entry === 'archive') return archiveResult(c);
    return results({...corpus, mtc: {...corpus.mtc, ca: c.mtcCa}, cases: [c]})[0].actual;
  } catch (error) {
    // The history also fails with a plain error that carries a result code (status-resolution.mjs).
    if (error instanceof DerError || /^[A-Z][A-Z0-9_]*$/.test(error?.code ?? '')) return `throws ${error.code}`;
    throw error;
  }
};

for (const c of corpus.cases) test(`name constraints empty base: ${c.id}`, () => assert.equal(result(c), c.expected));

// The link alone, on objects with only the fields pinnedLink reads.
const tlv = (tag, value) => {
  const size = [];
  for (let n = value.length; n > 0; n = Math.floor(n / 256)) size.unshift(n & 255);
  return Buffer.concat([Buffer.from(value.length < 128 ? [tag, value.length] : [tag, 128 | size.length, ...size]), value]);
};
const seq = (...parts) => tlv(0x30, Buffer.concat(parts));
const set = (...parts) => tlv(0x31, Buffer.concat(parts));
// A directoryName with one RDN: commonName or organizationName, as a TeletexString or UTF8String.
const dn = (type, tag, bytes) => seq(set(seq(Buffer.from(type === 'O' ? '060355040a' : '0603550403', 'hex'), tlv(tag, bytes))));
const FORM = {email: 0x81, dns: 0x82, uri: 0x86};
const gn = ([form, value]) => form === 'dir' ? tlv(0xa4, value) : tlv(FORM[form], Buffer.from(value, 'latin1'));
const issuerWith = subtrees => {
  const side = s => subtrees.filter(([x]) => x === s).map(([, form, value]) => seq(gn([form, value])));
  const [permitted, excluded] = [side('P'), side('E')];
  const value = seq(...(permitted.length ? [tlv(0xa0, Buffer.concat(permitted))] : []),
    ...(excluded.length ? [tlv(0xa1, Buffer.concat(excluded))] : []));
  return {extensions: new Map([[OID.nameConstraints, {value}]])};
};
const certWith = (names, subject = seq()) => ({subject, extensions: new Map([[OID.subjectAltName, {value: seq(...names.map(gn))}]])});
const link = (subtrees, names, options, subject) => {
  try { return pinnedLink(issuerWith(subtrees), certWith(names, subject), 'ISSUER', options) ?? 'accept'; }
  catch (error) { if (error instanceof DerError) return error.code; throw error; }
};
const NC = 'ISSUER_NAME_CONSTRAINTS', NF = 'ISSUER_NAME_FORM_UNSUPPORTED';

test('an empty excluded base covers every name of its form and refuses nothing else', () => {
  for (const [form, name, other] of [['dns', 'www.example.com', ['email', 'a@example.com']], ['email', 'a@example.com', ['dns', 'www.example.com']],
    ['uri', 'https://www.example.com/', ['dns', 'www.example.com']]]) {
    assert.equal(link([['E', form, '']], [[form, name]]), NC, form);
    assert.equal(link([['E', form, '']], [other]), 'accept', form);
    assert.equal(link([['E', form, '']], []), 'accept', form);
  }
  // An empty permitted base is compared as written.
  assert.equal(link([['P', 'dns', '']], [['dns', 'www.example.com']]), NC);
  assert.equal(link([['P', 'dns', '']], [['dns', 'www.example.com.']]), NF);
  // The other bases of the list keep their base checks.
  assert.equal(link([['E', 'dns', ''], ['E', 'dns', 'example..com']], []), NF);
});

test('a base "." is an empty label in every form and refuses the link without a name of its form', () => {
  for (const form of ['dns', 'email', 'uri']) assert.equal(link([['E', form, '.']], []), NF, form);
});

test('with the name form deferred, an empty excluded base holds the link after every other proof', () => {
  const deferred = {deferNameForm: true};
  assert.equal(link([['E', 'dns', '']], [['dns', 'www.example.com']], deferred), NC);
  assert.equal(link([['E', 'dns', '']], [['dns', 'www.example.com']], {deferNameForm: false}), NC);
  assert.equal(link([['E', 'dns', '']], [['email', 'a@example.com']], deferred), 'accept');
  // A violation another base proves is refused; a faulty base is held too.
  assert.throws(() => pinnedLink(issuerWith([['E', 'dns', ''], ['E', 'email', 'example.com']]),
    certWith([['dns', 'www.example.com'], ['email', 'a@example.com']]), 'ISSUER', deferred), error => error.code === NC);
  assert.equal(link([['E', 'dns', ''], ['E', 'email', 'example..com']], [['dns', 'www.example.com']], deferred), NC);
  // A directoryName that cannot be compared comes before the hold: its code is returned.
  const subject = dn('CN', 0x14, Buffer.from([0xe9])), base = dn('O', 0x0c, Buffer.from('Org'));
  assert.equal(link([['E', 'dir', base]], [], deferred, subject), NF);
  assert.equal(link([['E', 'dir', base], ['E', 'dns', '']], [['dns', 'www.example.com']], deferred, subject), NF);
});

test('an excluded base that never matches refuses only a certificate with a name of its form, after the comparison', () => {
  assert.equal(link([['E', 'dns', '""']], [['dns', 'www.example.com']]), NF);
  assert.equal(link([['E', 'dns', '""']], [['email', 'a@example.com']]), 'accept');
  assert.equal(link([['E', 'dns', 'example.com ']], [['dns', 'www.other.org']]), NF);
  assert.equal(link([['E', 'dns', '""'], ['E', 'dns', 'example.com']], [['dns', 'www.example.com']]), NC);
  // The dNSName class allows letters, digits, hyphen, underscore, dot and asterisk.
  assert.equal(link([['E', 'dns', '*.example.com']], [['dns', 'www.other.org']]), 'accept');
  assert.equal(link([['E', 'dns', '_dmarc.example.com']], [['dns', 'www.other.org']]), 'accept');
  assert.equal(link([['E', 'dns', 'ex-am.ple9.com']], [['dns', 'www.other.org']]), 'accept');
  // A URI base has the dNSName class.
  assert.equal(link([['E', 'uri', '""']], [['uri', 'https://www.example.com/']]), NF);
  assert.equal(link([['E', 'uri', '""']], [['dns', 'www.example.com']]), 'accept');
  // An rfc822Name base starting with "@", and only a first one; an identical name is a violation.
  assert.equal(link([['E', 'email', '@example.com']], [['email', 'a@example.com']]), NF);
  assert.equal(link([['E', 'email', 'b@example.com']], [['email', 'a@example.com']]), 'accept');
  assert.equal(link([['E', 'email', '@example.com']], [['email', '@example.com']]), NC);
  assert.equal(link([['E', 'email', '@example.com']], [['dns', 'www.example.com']]), 'accept');
  // A permitted base written so is compared as written.
  assert.equal(link([['P', 'dns', 'example.com ']], [['dns', 'www.example.com']]), NC);
  assert.equal(link([['P', 'dns', 'example.com '], ['P', 'dns', 'example.com']], [['dns', 'www.example.com']]), 'accept');
  assert.equal(link([['P', 'email', '@example.com'], ['P', 'email', 'example.com']], [['email', 'a@example.com']]), 'accept');
});

test('a URI without a host is compared after the other URI names, which may prove a violation', () => {
  assert.equal(link([['E', 'uri', '']], [['uri', 'urn:example:a']]), NF);
  assert.equal(link([['E', 'uri', '']], [['uri', 'urn:example:a'], ['uri', 'https://www.example.com/']]), NC);
  assert.equal(link([['E', 'uri', '']], [['uri', 'https://www.example.com/'], ['uri', 'urn:example:a']]), NC);
  assert.equal(link([['E', 'uri', '.example.com']], [['uri', 'urn:example:a'], ['uri', 'https://www.other.org/']]), NF);
  assert.equal(link([['E', 'uri', '.example.com']], [['uri', 'urn:example:a'], ['uri', 'https://www.example.com/']]), NC);
  // The host is what follows the userinfo; an IP literal, an empty host, a second "@", a port that is no
  // number and a percent-encoded octet give none.
  assert.equal(link([['P', 'uri', 'www.example.com']], [['uri', 'https://user:pass@www.example.com:443/']]), 'accept');
  assert.equal(link([['P', 'uri', 'www.example.com']], [['uri', 'https://www.example.com:pass@www.other.org/']]), NC);
  for (const host of ['[2001:db8::1]', '', 'b@www.other.org']) for (const base of ['P', 'E'])
    assert.equal(link([[base, 'uri', 'www.example.com']], [['uri', `https://www.example.com:pass@${host}/`]]), NF, `${base} ${host}`);
  for (const uri of ['https://x@www.example.com:p@www.other.org/', 'https://www.example.com:p/', 'https://www%2Eexample.com/'])
    for (const [base, host] of [['P', 'www.example.com'], ['E', 'www.other.org'], ['E', 'www.example.com']])
      assert.equal(link([[base, 'uri', host]], [['uri', uri]]), NF, `${base} ${host} ${uri}`);
  assert.equal(link([['P', 'uri', 'www.example.com']], [['uri', 'https://www.example.com:/']]), 'accept');
  // A dNSName after it is not compared first.
  assert.equal(link([['E', 'uri', '.example.com'], ['E', 'dns', 'example.com']], [['uri', 'urn:example:a'], ['dns', 'www.example.com']]), NF);
});
