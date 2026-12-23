import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawTimestamp, assessRawTimestampToken, SLH_DSA_TIMESTAMP} from './raw-timestamp.mjs';
import {assessRawErs} from './raw-ers.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {certificate} from './cert-der.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-timestamp-slh-dsa.json');
const vectors = load('raw-timestamp-slh-dsa-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const issuerDer = b64(corpus.issuer.base64), coveredDer = b64(corpus.covered.base64);
const evidence = (tsa, admit) => ({tsaDer: b64(corpus.tsas[tsa].base64), issuerDer,
  policy: {...structuredClone(corpus.policies[tsa]), ...(admit ? {admitSlhDsa: true} : {})}});
const outcome = r => (['SIGNED_CLAIM', 'BOUND_CLAIMS'].includes(r.decision) ? r.decision : r.reasons[0]);

test('SLH-DSA timestamp corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-timestamp-slh-dsa-corpus-v1');
  assert.equal(vectors.format, 'original-timestamp-slh-dsa-cases-v1');
  const items = [corpus.covered, corpus.issuer, ...Object.values(corpus.tsas), ...Object.values(corpus.tokens),
    ...Object.values(corpus.responses), ...Object.values(corpus.ers.records)];
  for (const item of items) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
  for (const item of Object.values(corpus.jades.jws)) assert.equal(sha(Buffer.from(item.json, 'utf8')), item.sha256);
  for (const [id, policy] of Object.entries(corpus.policies)) {
    assert.equal(policy.issuerSha256, corpus.issuer.sha256);
    assert.equal(policy.tsaSha256, corpus.tsas[id].sha256);
    assert.equal(Object.hasOwn(policy, 'admitSlhDsa'), false);
  }
  // The TSA certificates hold the key type they name and their issuer is an ML-DSA-87 CA.
  assert.equal(certificate(issuerDer).x509.publicKey.asymmetricKeyType, 'ml-dsa-87');
  // The key with NULL parameters does not decode, which is why the profile reads its identifier first.
  for (const [id, tsa] of Object.entries(corpus.tsas)) {
    const cert = certificate(b64(tsa.base64));
    if (id.endsWith('-key-null-parameters')) assert.throws(() => cert.x509.publicKey);
    else assert.equal(cert.x509.publicKey.asymmetricKeyType, tsa.type, id);
  }
});

test('SLH-DSA timestamp profile admits the 192 and 256 sets with their RFC 9814 digests', () => {
  assert.deepEqual(Object.keys(SLH_DSA_TIMESTAMP).sort(), ['slh-dsa-sha2-192f', 'slh-dsa-sha2-192s', 'slh-dsa-sha2-256f',
    'slh-dsa-sha2-256s', 'slh-dsa-shake-192f', 'slh-dsa-shake-192s', 'slh-dsa-shake-256f', 'slh-dsa-shake-256s']);
  for (const [type, set] of Object.entries(SLH_DSA_TIMESTAMP))
    assert.equal(set.digest, type.includes('shake') ? 'shake256' : 'sha512', type);
});

// Signature sizes from 16224 to 49856 bytes; every token fits the bounds of the paths it is read on.
test('SLH-DSA token sizes', () => {
  const sizes = Object.keys(SLH_DSA_TIMESTAMP).map(type => corpus.tokens[type].bytes);
  assert.ok(Math.min(...sizes) > 16224 && Math.max(...sizes) > 49856 && Math.max(...sizes) < 65536);
});

// admitSlhDsa must be a boolean at both entries.
for (const vector of vectors.inputCases) test(vector.id, () => {
  const item = vector.entry === 'token' ? corpus.tokens[vector.token] : corpus.responses[vector.response];
  const input = evidence(item.tsa, false);
  input.policy.admitSlhDsa = vector.admitSlhDsa;
  const run = vector.entry === 'token'
    ? () => assessRawTimestampToken({tokenDer: b64(item.base64), coveredDer, ...input})
    : () => assessRawTimestamp({responseDer: b64(item.base64), coveredDer, ...input});
  assert.throws(run, {code: vector.expected});
});

for (const vector of vectors.tokenCases) test(vector.id, () => {
  const t = corpus.tokens[vector.token];
  const input = evidence(t.tsa, vector.admit);
  if (vector.signatureDigest) input.policy.signatureDigest = vector.signatureDigest;
  assert.equal(outcome(assessRawTimestampToken({tokenDer: b64(t.base64), coveredDer, ...input})), vector.expected);
});

// RFC 9814 section 3 limits an SLH-DSA key's usage; decipherOnly sits in the second byte of keyUsage.
for (const vector of vectors.keyUsageCases) test(vector.id, () => {
  const s = load(vector.corpus);
  assert.equal(s.format, 'original-timestamp-slh-dsa-decipher-only-corpus-v1');
  for (const item of [s.covered, s.issuer, s.tsa, s.token]) assert.equal(sha(b64(item.base64)), item.sha256);
  const issuer = b64(s.issuer.base64);
  assert.equal(certificate(issuer).x509.publicKey.asymmetricKeyType, 'ml-dsa-87');
  assert.equal(Object.hasOwn(s.policy, 'admitSlhDsa'), false);
  const result = assessRawTimestampToken({tokenDer: b64(s.token.base64), coveredDer: b64(s.covered.base64),
    tsaDer: b64(s.tsa.base64), issuerDer: issuer, policy: {...s.policy, ...(vector.admit ? {admitSlhDsa: true} : {})}});
  assert.equal(outcome(result), vector.expected);
});

for (const vector of vectors.responseCases) test(vector.id, () => {
  const r = corpus.responses[vector.response];
  assert.equal(outcome(assessRawTimestamp({responseDer: b64(r.base64), coveredDer, ...evidence(r.tsa, vector.admit)})),
    vector.expected);
});

for (const vector of vectors.ersCases) test(vector.id, () => {
  const result = assessRawErs({evidenceDer: b64(corpus.ers.records[vector.record].base64), objectDer: coveredDer,
    timestampEvidence: [corpus.ers.tsas[vector.record].map(tsa => evidence(tsa, vector.admit))]});
  assert.equal(outcome(result), vector.expected);
  if (vector.expected === 'BOUND_CLAIMS')
    assert.deepEqual(result.observations.map(o => o.tsaSha256), corpus.ers.tsas[vector.record].map(t => corpus.tsas[t].sha256));
});

const ml = load(corpus.jades.archiveTsa.corpus);
const mlArchive = {tsaDer: b64(ml.tsas[corpus.jades.archiveTsa.tsa].base64), issuerDer: b64(ml.issuer.base64),
  policy: ml.policies[corpus.jades.archiveTsa.tsa]};
const rsa = load('raw-timestamp-der.json');
const rsaTsa = b64(rsa.objects.tsa.base64), rsaIssuer = b64(rsa.objects['tsa-ca'].base64);
const timestamp = {tsaDer: rsaTsa, issuerDer: rsaIssuer, policy: {issuerSha256: sha(rsaIssuer), tsaSha256: sha(rsaTsa),
  policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};
const jades = load('raw-jades.json'), defaults = load('raw-jades-cases.json').defaults;
const ca = b64(jades.certificates.ca.base64);
const lt = {issuerDer: ca, evaluatedAt: defaults.evaluatedAt, mtcPolicy: jades.mtcPolicy,
  statusPolicy: {issuerSha256: sha(ca), sourceId: defaults.sourceId, crlDistributionPoint: jades.crlDistributionPoint,
    compromiseMode: defaults.compromiseMode}};
for (const vector of vectors.jadesCases) test(vector.id, () => {
  const result = assessJadesMtcSignature({jwsJson: corpus.jades.jws[vector.jws].json,
    certificateDer: b64(jades.certificates.target.base64), mtcPolicy: jades.mtcPolicy, timestamp, lt,
    archive: [mlArchive, evidence('slh-dsa-sha2-192s', vector.admit), evidence('slh-dsa-shake-256s', vector.admit)]});
  assert.equal(result.reason ?? result.decision, vector.expected);
  if (vector.archives) {
    assert.equal(result.archiveTimestamps.length, vector.archives);
    assert.equal(result.archiveTimestamps.at(-1).tokens[0].tsaSha256, corpus.tsas[corpus.jades.tsas[vector.jws]].sha256);
  }
});

// Section 4.3 copies admitSlhDsa into its timestamp policy: with it the token verifies and the source policy decides.
for (const vector of vectors.retirementCases) test(vector.id, () => {
  const r = corpus.responses[vector.response];
  const input = evidence(r.tsa, vector.admit);
  const result = assessRawTsaRetirement({responseDer: b64(r.base64), coveredDer, tsaDer: input.tsaDer, issuerDer,
    crlDer: Buffer.from('3000', 'hex'), timestampPolicy: input.policy, knownAt: 1796169600,
    sourcePolicy: {issuerSha256: sha(rsaIssuer), sourceId: 'slh-dsa-retirement', scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'}});
  assert.equal(`${result.decision}/${result.reasons[0]}`, vector.expected);
});
