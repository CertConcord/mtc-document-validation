import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawTimestamp, assessRawTimestampToken} from './raw-timestamp.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-legacy-ess.json');
const vectors = load('raw-legacy-ess-cases.json');
const t = load(corpus.timestampCorpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const o = id => b64(t.objects[id].base64);
const policy = legacy => ({tsaSha256: t.objects.tsa.sha256, issuerSha256: t.objects['tsa-ca'].sha256,
  policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000, ...(legacy === undefined ? {} : {legacyEssCertId: legacy})});

test('legacy ESS corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-legacy-ess-corpus-v1');
  assert.equal(vectors.format, 'original-legacy-ess-cases-v1');
  for (const item of [...Object.values(corpus.tokens), corpus.opensslChain, corpus.rsaNonNullParameters]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
});

function run(vector) {
  if (vector.format === 'token') {
    const r = assessRawTimestampToken({tokenDer: b64(corpus.tokens[vector.item].base64), coveredDer: o('document'),
      tsaDer: o('tsa'), issuerDer: o('tsa-ca'), policy: policy(vector.legacy)});
    return r.reasons[0] ?? r.decision;
  }
  if (vector.format === 'response') {
    const responseDer = vector.response === 'chain' ? b64(corpus.opensslChain.base64) : o(vector.response);
    const r = assessRawTimestamp({responseDer, requestDer: o('request'), coveredDer: o('document'),
      tsaDer: o('tsa'), issuerDer: o('tsa-ca'), policy: policy(vector.legacy)});
    return r.reasons[0] ?? r.decision;
  }
  if (vector.format === 'retirement') {
    // Section 4.3 copies legacyEssCertId into its timestamp policy.
    const retirement = load('raw-tsa-retirement.json');
    const crlDer = b64(retirement.crls.cessation.derBase64);
    const r = assessRawTsaRetirement({responseDer: o('response-legacy-ess'), requestDer: o('request'), coveredDer: o('document'),
      tsaDer: o('tsa'), issuerDer: o('tsa-ca'), crlDer, timestampPolicy: policy(vector.legacy),
      sourcePolicy: {issuerSha256: t.objects['tsa-ca'].sha256, sourceId: retirement.sourceId, scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
      admittedReceipt: {recordSha256: sha(crlDer), sourceId: retirement.sourceId, observedAt: retirement.observedAt},
      knownAt: retirement.knownAt});
    return r.reasons[0] ?? r.decision;
  }
  const alg = load(corpus.tsaAlgorithmsCorpus);
  const tsaDer = b64(alg.tsas.rsa384.certificate.base64), issuerDer = b64(alg.tsas.rsa384.issuer.base64);
  const r = assessRawTimestampToken({tokenDer: b64(corpus.rsaNonNullParameters.base64), coveredDer: o('document'), tsaDer, issuerDer,
    policy: {tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), policyOid: alg.policyOid, maxAccuracyMicros: 2000000,
      signatureDigest: 'sha384'}});
  return r.reasons[0] ?? r.decision;
}

for (const vector of vectors.cases) test(vector.id, () => {
  let code;
  try { code = run(vector); } catch (error) { if (!error.code) throw error; code = error.code; }
  assert.equal(code, vector.expected);
});
