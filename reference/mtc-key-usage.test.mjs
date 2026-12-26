import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {certificate, signerConstraints, admittedResponder, admittedMtcResponder} from './cert-der.mjs';
import {tsaAuthority} from './raw-timestamp.mjs';
import {parseCrl} from './crl-der.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-mtc-key-usage.json');
const vectors = load('raw-mtc-key-usage-cases.json');
const signerForms = load('raw-basic-constraints-form-signer.json');
const b64 = item => Buffer.from(item.base64, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const ca = certificate(b64(corpus.ca));
const code = f => { try { f(); return 'ROLE_ADMITTED'; } catch (error) { if (!error.code) throw error; return error.code; } };
// The role checks of the roles that must not be a CA, and the CRL issuer role, which stays unchanged.
function role(name, cert, issuer = ca) {
  const at = cert.validFrom + 1;
  if (name === 'signer') return code(() => signerConstraints(cert));
  if (name === 'responder') return code(() => admittedResponder(cert, issuer, at));
  if (name === 'mtc-responder') return code(() => admittedMtcResponder(cert, issuer, at));
  if (name === 'tsa') return code(() => tsaAuthority(cert, issuer, {tsaSha256: cert.sha256, issuerSha256: issuer.sha256}, at));
  if (name === 'crl-issuer') return code(() => parseCrl({recordDer: b64(corpus.crl), target: certificate(b64(corpus.crlTarget)),
    issuer: cert, mlDsaIssuer: true, allowNoDistributionPoint: true}));
  throw new Error(name);
}

test('key usage corpus records exact bytes and fresh ML-DSA-87 keys', () => {
  assert.equal(corpus.format, 'original-mtc-key-usage-corpus-v1');
  assert.equal(vectors.format, 'original-mtc-key-usage-cases-v1');
  for (const item of [corpus.ca, corpus.crlTarget, corpus.crl, ...Object.values(corpus.certificates)]) {
    assert.equal(b64(item).length, item.bytes);
    assert.equal(sha(b64(item)), item.sha256);
  }
  for (const item of Object.values(corpus.certificates))
    assert.equal(certificate(b64(item)).x509.publicKey.asymmetricKeyType, 'ml-dsa-87');
  assert.deepEqual(new Set(vectors.cases.map(c => c.certificate)), new Set(Object.keys(corpus.certificates)));
});

for (const vector of vectors.cases) test(vector.id, () => {
  assert.equal(role(vector.role, certificate(b64(corpus.certificates[vector.certificate]))), vector.expected);
});

// Classical keys: certificates made here and not stored. The five RFC 9881 bits do not apply to them; keyCertSign does.
const tlv = (tag, value) => { const n = value.length; return Buffer.concat([Buffer.from([tag]),
  n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 255]), value]); };
const seq = (...v) => tlv(0x30, Buffer.concat(v));
const hex = h => Buffer.from(h, 'hex');
const ext = (oidHex, value, critical = false) => seq(hex(oidHex), ...(critical ? [hex('0101ff')] : []), tlv(0x04, value));
const name = label => seq(tlv(0x31, seq(hex('0603550403'), tlv(0x0c, Buffer.from(label)))));
const ed = seq(hex('06032b6570'));
const validity = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const issuerKey = generateKeyPairSync('ed25519');
const caName = name('Classical key usage CA');
const issue = (subject, key, extensions, serial) => {
  const tbs = seq(hex('a003020102'), tlv(0x02, Buffer.from([serial])), ed, caName, validity, subject,
    key.publicKey.export({type: 'spki', format: 'der'}), tlv(0xa3, seq(...extensions)));
  return certificate(seq(tbs, ed, tlv(0x03, Buffer.concat([Buffer.from([0]), sign(null, tbs, issuerKey.privateKey)]))));
};
const classicalCa = issue(caName, issuerKey, [ext('0603551d13', seq(hex('0101ff')), true), ext('0603551d0f', hex('03020106'), true)], 1);
const classical = (usage, extra = []) => issue(name('Classical role'), generateKeyPairSync('ed25519'),
  [ext('0603551d13', seq(), true), ext('0603551d0f', usage, true), ...extra], 2);
const ocsp = [ext('0603551d25', seq(hex('06082b06010505070309'))), ext('06092b0601050507300105', hex('0500'))];
for (const [label, roleName, usage, extra, expected] of [
  ['signer with keyEncipherment beside digitalSignature', 'signer', hex('030205a0'), [], 'ROLE_ADMITTED'],
  ['signer with keyCertSign and cA FALSE', 'signer', hex('03020284'), [], 'SIGNER_KEY_USAGE'],
  ['MTC responder with keyEncipherment beside digitalSignature', 'mtc-responder', hex('030205a0'), ocsp, 'ROLE_ADMITTED'],
  ['MTC responder with keyCertSign and cA FALSE', 'mtc-responder', hex('03020284'), ocsp, 'RESPONDER_USAGE'],
]) test(`classical Ed25519 ${label}`, () => {
  const cert = classical(usage, extra);
  assert.equal(cert.x509.publicKey.asymmetricKeyType, 'ed25519');
  assert.equal(role(roleName, cert, classicalCa), expected);
});

// The exported signer check reads basicConstraints in full: a cA BOOLEAN written 01, or of length 2, is DER_MALFORMED.
for (const id of ['signer-bc-ca01', 'signer-bc-len2']) test(`signerConstraints refuses ${id} with DER_MALFORMED`, () => {
  const item = signerForms.objects[id];
  const bytes = Buffer.from(item.derBase64, 'base64');
  assert.equal(sha(bytes), item.sha256);
  assert.equal(role('signer', certificate(bytes)), 'DER_MALFORMED');
});
