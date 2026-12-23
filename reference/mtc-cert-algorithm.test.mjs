import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {generateKeyPairSync, sign} from 'node:crypto';
import {certificate, MTC_ALGORITHMS} from './cert-der.mjs';
import {children, one, raw} from './der.mjs';
import {assessRawStatus} from './raw-status.mjs';
import {assessRawTimestampToken} from './raw-timestamp.mjs';
import {ocspSignedBy, carriedDelegates} from './ocsp-der.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-mtc-cert-algorithm.json');
const vectors = load('raw-mtc-cert-algorithm-cases.json');
const der = item => Buffer.from(item.base64, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const C = name => der(corpus.certificates[name]);
const tlv = (tag, value) => Buffer.concat([Buffer.from([tag, value.length]), value]);
const seq = (...v) => tlv(0x30, Buffer.concat(v));
const hex = h => Buffer.from(h, 'hex');
// Inputs that stop after the certificates are read: an empty record, and a timestamp token that reaches the TSA
// signature profile (SignedData v3, one SHA-512 digest, empty TSTInfo, no SignerInfo). The control rows record where
// a certificate without parameters stops on the same inputs.
const empty = hex('3000');
const token = seq(hex('06092a864886f70d010702'), tlv(0xa0, seq(hex('020103'), tlv(0x31, seq(hex('0609608648016503040203'))),
  seq(hex('060b2a864886f70d0109100104'), tlv(0xa0, tlv(0x04, Buffer.alloc(0)))), tlv(0x31, Buffer.alloc(0)))));
const at = 1780000000;
const status = (kind, slots) => assessRawStatus({stateAt: at, knownAt: at, kind, recordDer: empty, ...slots,
  policy: {issuerSha256: sha(slots.issuerDer), sourceId: 'source', crlDistributionPoint: 'http://crl.example/ca.crl',
    compromiseMode: 'revocation-time-only',
    ...(slots.crlSignerDer ? {crlSignerSha256: sha(slots.crlSignerDer)} : {}),
    ...(slots.ocspSignerDer ? {ocspSignerSha256: sha(slots.ocspSignerDer)} : {})}});
const stamp = (tsaDer, issuerDer) => assessRawTimestampToken({tokenDer: token, coveredDer: empty, tsaDer, issuerDer,
  policy: {issuerSha256: sha(issuerDer), tsaSha256: sha(tsaDer), policyOid: '1.2.3', maxAccuracyMicros: 1000000}});
const reason = result => result.reasons[0];
const ocsp = record => der(corpus.ocsp[record]);
const signedBy = (record, d) => ocspSignedBy(ocsp(record), d, {mlDsaIssuer: true});
const ENTRIES = {
  'certificate': v => { try { certificate(C(`leaf-${v}`)).x509.publicKey; return 'PARSED'; } catch (e) { return e.code; } },
  'status-target': v => reason(status('CRL', {targetDer: C(`leaf-${v}`), issuerDer: C('ca-control')})),
  'status-issuer': v => reason(status('CRL', {targetDer: C('leaf-control'), issuerDer: C(`ca-${v}`)})),
  'status-crl-signer': v => reason(status('CRL', {targetDer: C('leaf-control'), issuerDer: C('ca-control'), crlSignerDer: C(`leaf-${v}`)})),
  'status-ocsp-responder': v => reason(status('OCSP', {recordDer: ocsp('carries-both'), targetDer: C('leaf-control'),
    issuerDer: C('ca-control'), responderDer: C(`leaf-${v}`)})),
  'status-ocsp-signer': v => reason(status('OCSP', {targetDer: C('leaf-control'), issuerDer: C('ca-control'), ocspSignerDer: C(`leaf-${v}`)})),
  'timestamp-tsa': v => reason(stamp(C(`tsa-${v}`), C('ca-control'))),
  'timestamp-issuer': v => reason(stamp(C('tsa-control'), C(`ca-${v}`))),
};

test('certificate algorithm corpus records exact bytes and fresh ML-DSA-87 keys', () => {
  assert.equal(corpus.format, 'original-mtc-cert-algorithm-corpus-v1');
  assert.equal(vectors.format, 'original-mtc-cert-algorithm-cases-v1');
  for (const item of [...Object.values(corpus.certificates), ...Object.values(corpus.carriedDelegates), ...Object.values(corpus.ocsp)]) {
    assert.equal(der(item).length, item.bytes);
    assert.equal(sha(der(item)), item.sha256);
  }
  for (const name of ['ca-control', 'leaf-control', 'tsa-control'])
    assert.equal(certificate(C(name)).x509.publicKey.asymmetricKeyType, 'ml-dsa-87');
});

for (const vector of vectors.cases) test(vector.id, () => {
  if (vector.entry === 'ocsp-signed-by')
    assert.equal(signedBy(vector.record, der(corpus.carriedDelegates[vector.delegate])) ? 'SIGNED_BY' : 'NOT_SIGNED_BY', vector.expected);
  else if (vector.entry === 'carried-delegates') {
    const record = vector.record;
    const result = carriedDelegates(ocsp(record), d => ({d, ok: signedBy(record, d)}), o => o.ok);
    const got = !result.selected ? 'NONE_SELECTED'
      : result.selected.d.equals(der(corpus.carriedDelegates.control)) ? 'SELECTED_CONTROL' : 'SELECTED_NULL';
    assert.equal(got, vector.expected);
  } else assert.equal(ENTRIES[vector.entry](vector.variant), vector.expected);
});

// Certificates made here and not stored. A DER TLV with long-form lengths, for whole certificates.
const tlvLong = (tag, value) => { const n = value.length; return Buffer.concat([Buffer.from([tag]),
  n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : n < 65536 ? Buffer.from([0x82, n >> 8, n & 255])
    : Buffer.from([0x83, n >> 16, (n >> 8) & 255, n & 255]), value]); };
const seqLong = (...v) => tlvLong(0x30, Buffer.concat(v));
const code = bytes => { try { certificate(bytes); return 'PARSED'; } catch (error) { if (!error.code || error.code.startsWith('ERR_')) throw error; return error.code; } };

test('cert-algorithm outer signature field of another algorithm over an ML-DSA-87 inner field is CERT_MALFORMED', () => {
  // Only the outer identifier changes, to ecdsa-with-SHA384; the rule is read before any signature is verified.
  const [tbs, outer, signature] = children(one(C('leaf-control'), 0x30));
  assert.deepEqual(raw(outer), hex(MTC_ALGORITHMS['ml-dsa-87'].identifierHex));
  assert.equal(code(seqLong(raw(tbs), raw(outer), raw(signature))), 'PARSED');
  assert.equal(code(seqLong(raw(tbs), hex('300a06082a8648ce3d040303'), raw(signature))), 'CERT_MALFORMED');
});

const validity = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const subject = seq(tlv(0x31, seq(hex('0603550403'), tlv(0x0c, Buffer.from('In-memory ML-DSA certificate')))));
function selfSigned(type, {signatureAlgorithm, keyAlgorithm} = {}) {
  const key = generateKeyPairSync(type);
  const identifier = hex(MTC_ALGORITHMS[type].identifierHex);
  const algorithm = signatureAlgorithm ?? identifier;
  let spki = key.publicKey.export({type: 'spki', format: 'der'});
  if (keyAlgorithm) {
    const [exported, bits] = children(one(spki, 0x30));
    assert.deepEqual(raw(exported), identifier);
    spki = seqLong(keyAlgorithm, raw(bits));
  }
  const body = seqLong(hex('a003020102'), hex('020101'), algorithm, subject, validity, subject, spki,
    tlv(0xa3, seq(seq(hex('0603551d13'), hex('0101ff'), tlv(0x04, seq(hex('0101ff')))))));
  return seqLong(body, algorithm, tlvLong(0x03, Buffer.concat([Buffer.from([0]), sign(null, body, key.privateKey)])));
}
for (const type of ['ml-dsa-44', 'ml-dsa-65']) {
  const nullParameters = Buffer.concat([hex(MTC_ALGORITHMS[type].identifierHex.replace(/^300b/, '300d')), hex('0500')]);
  test(`cert-algorithm ${type} made in memory: no parameters parsed, NULL in both signature fields or in the SPKI is CERT_MALFORMED`, () => {
    assert.equal(code(selfSigned(type)), 'PARSED');
    assert.equal(code(selfSigned(type, {signatureAlgorithm: nullParameters})), 'CERT_MALFORMED');
    assert.equal(code(selfSigned(type, {keyAlgorithm: nullParameters})), 'CERT_MALFORMED');
  });
}
