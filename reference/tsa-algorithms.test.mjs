import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawTimestamp, assessRawTimestampToken} from './raw-timestamp.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessRawStatus} from './raw-status.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-tsa-algorithms.json');
const vectors = load('raw-tsa-algorithms-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const tsa = name => ({tsaDer: b64(corpus.tsas[name].certificate.base64), issuerDer: b64(corpus.tsas[name].issuer.base64)});
const policy = (name, signatureDigest) => {
  const t = tsa(name);
  return {tsaSha256: sha(t.tsaDer), issuerSha256: sha(t.issuerDer), policyOid: corpus.policyOid, maxAccuracyMicros: 2000000,
    ...(signatureDigest === undefined ? {} : {signatureDigest})};
};

test('TSA algorithm corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-tsa-algorithms-corpus-v1');
  assert.equal(vectors.format, 'original-tsa-algorithms-cases-v1');
  const items = [corpus.covered, corpus.retirementToken, corpus.retirementTokenRsa, ...Object.values(corpus.tokens), ...Object.values(corpus.openssl),
    ...Object.values(corpus.records), ...Object.values(corpus.tsas).flatMap(t => [t.certificate, t.issuer])];
  for (const item of items) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
  for (const item of Object.values(corpus.jws)) assert.equal(sha(Buffer.from(item.json, 'utf8')), item.sha256);
});

function run(vector) {
  if (vector.format === 'token') {
    const r = assessRawTimestampToken({tokenDer: b64(corpus.tokens[vector.item].base64), coveredDer: b64(corpus.covered.base64),
      ...tsa(vector.tsa), policy: policy(vector.tsa, vector.signatureDigest)});
    return r.reasons[0] ?? r.decision;
  }
  if (vector.format === 'response') {
    const r = assessRawTimestamp({responseDer: b64(corpus.openssl[vector.item].base64), requestDer: b64(corpus.openssl.request.base64),
      coveredDer: b64(corpus.openssl.document.base64), ...tsa(vector.tsa), policy: policy(vector.tsa, vector.signatureDigest)});
    return r.reasons[0] ?? r.decision;
  }
  if (vector.format === 'retirement') {
    const record = b64(corpus.records[vector.record].base64);
    const ocsp = vector.kind === 'ocsp';
    const name = vector.tsa ?? 'ecp256', t = tsa(name);
    const token = name === 'rsa384' ? corpus.retirementTokenRsa : corpus.retirementToken;
    const r = assessRawTsaRetirement({responseDer: b64(token.base64), coveredDer: b64(corpus.covered.base64),
      ...t, ...(ocsp ? {ocspDer: record} : {crlDer: record}), timestampPolicy: policy(name, vector.signatureDigest),
      sourcePolicy: {issuerSha256: sha(t.issuerDer), sourceId: 'p256-ca', scope: ocsp ? 'DIRECT_ISSUER_OCSP' : 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
      admittedReceipt: {recordSha256: sha(record), sourceId: 'p256-ca', observedAt: corpus.genTime + 900}, knownAt: corpus.genTime + 1200});
    return r.reasons[0] ?? r.decision;
  }
  if (vector.format === 'status') {
    // Section 3.2 keeps its RSA-only rule: the TSA-path profiles do not reach it.
    const record = b64(corpus.records[vector.record].base64), t = tsa('ecp256');
    const r = assessRawStatus({kind: 'OCSP', recordDer: record, targetDer: t.tsaDer, issuerDer: t.issuerDer,
      stateAt: corpus.genTime + 600, knownAt: corpus.genTime + 1200,
      policy: {issuerSha256: sha(t.issuerDer), sourceId: 'p256-ca', compromiseMode: 'revocation-time-only'},
      admittedReceipt: {recordSha256: sha(record), observedAt: corpus.genTime + 900, sourceId: 'p256-ca'}});
    return r.reasons[0] ?? r.decision;
  }
  const jades = load(corpus.jadesCorpus), d = load('raw-jades-cases.json').defaults;
  const tc = load(jades.timestampPolicy.corpus), der = id => b64(tc.objects[id].base64);
  const tsaDer = der(jades.timestampPolicy.tsa), tsaCa = der(jades.timestampPolicy.issuer), ca = b64(jades.certificates.ca.base64);
  const p256 = tsa('ecp256');
  const r = assessJadesMtcSignature({jwsJson: corpus.jws[vector.item].json, certificateDer: b64(jades.certificates.target.base64),
    mtcPolicy: jades.mtcPolicy, timestamp: {tsaDer, issuerDer: tsaCa, policy: {issuerSha256: sha(tsaCa), tsaSha256: sha(tsaDer),
      policyOid: jades.timestampPolicy.policyOid, maxAccuracyMicros: jades.timestampPolicy.maxAccuracyMicros}},
    lt: {issuerDer: ca, evaluatedAt: d.evaluatedAt, mtcPolicy: jades.mtcPolicy, statusPolicy: {issuerSha256: sha(ca),
      sourceId: d.sourceId, crlDistributionPoint: jades.crlDistributionPoint, compromiseMode: d.compromiseMode}},
    archive: [{...p256, policy: policy('ecp256')}]});
  return r.reason ?? r.decision;
}

for (const vector of vectors.cases) test(vector.id, () => {
  let code;
  try { code = run(vector); } catch (error) { if (!error.code) throw error; code = error.code; }
  assert.equal(code, vector.expected);
});
