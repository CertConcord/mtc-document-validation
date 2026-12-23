import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-retirement-ocsp.json');
const vectors = load('raw-retirement-ocsp-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const coherent = load(corpus.tokens.rsa.corpus);
const objects = coherent.timestamp.objects;
const mlTokens = load(corpus.tokens.ml.corpus).retirement;
const mlTimestamps = load(corpus.tokens.ml.timestampCorpus);
const mlIssuer = b64(mlTimestamps.issuer.base64);
const tokens = {
  rsa: {responseDer: b64(objects.response.derBase64), requestDer: b64(objects.request.derBase64),
    coveredDer: b64(coherent.original_core.objects.signature.base64), tsaDer: b64(objects.tsa.derBase64),
    issuerDer: b64(objects.issuer.derBase64), timestampPolicy: coherent.timestamp.policy},
  ml: {responseDer: b64(mlTokens.response.base64), coveredDer: b64(mlTimestamps.covered.base64),
    tsaDer: b64(mlTimestamps.tsas[corpus.tokens.ml.tsa].base64), issuerDer: mlIssuer,
    timestampPolicy: mlTimestamps.policies[corpus.tokens.ml.tsa]},
};
const crlDer = b64(load('raw-tsa-retirement.json').crls.cessation.derBase64);

test('retirement OCSP corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-retirement-ocsp-corpus-v1');
  assert.equal(vectors.format, 'original-retirement-ocsp-cases-v1');
  for (const item of Object.values(corpus.ocsps)) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
});

for (const vector of vectors.cases) test(vector.id, () => {
  const t = corpus.tokens[vector.token];
  const token = tokens[vector.token];
  const ocspDer = b64(corpus.ocsps[vector.ocsp].base64);
  const receipt = {recordSha256: sha(ocspDer), sourceId: t.sourceId, observedAt: t.observedAt};
  const input = {...token, ocspDer,
    sourcePolicy: {issuerSha256: sha(token.issuerDer), sourceId: t.sourceId, scope: 'DIRECT_ISSUER_OCSP'},
    admittedReceipt: receipt, knownAt: t.knownAt};
  switch (vector.mutation) {
    case 'receipt-other-record': receipt.recordSha256 = corpus.ocsps['rsa-key-compromise'].sha256; break;
    case 'receipt-between-this-update-and-produced': receipt.observedAt = t.times.thisUpdate + 20; break;
    case 'crl-also': input.crlDer = crlDer; break;
    case 'crl-scope': input.sourcePolicy.scope = 'DIRECT_ISSUER_COMPLETE_NO_CDP'; break;
  }
  let code;
  try {
    const result = assessRawTsaRetirement(input);
    code = result.reasons[0] ?? result.decision;
    assert.equal(result.ocspSha256, sha(ocspDer));
    assert.ok(!Object.hasOwn(result, 'VALID'));
    if (result.decision === 'BOUNDED_PRE_REVOCATION_CLAIM') {
      assert.equal(result.ocspThisUpdate, t.times.thisUpdate);
      assert.equal(result.ocspProducedAt, t.times.producedAt);
      assert(BigInt(result.claimedUpperBoundMicros) < BigInt(result.revocationTime) * 1_000_000n);
    }
  } catch (error) {
    if (!error.code) throw error;
    code = error.code;
  }
  assert.equal(code, vector.expected);
});
