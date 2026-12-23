import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-jades-mldsa.json');
const vectors = load('raw-jades-mldsa-cases.json');
const cades = load(corpus.certificateCorpus);
const certificate = type => Buffer.from(cades.certificates[type].base64, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const tsaCorpus = load(corpus.timestampPolicy.corpus);
const der = id => Buffer.from(tsaCorpus.objects[id].base64, 'base64');
const tsa = der(corpus.timestampPolicy.tsa), tsaIssuer = der(corpus.timestampPolicy.issuer);
const timestamp = {tsaDer: tsa, issuerDer: tsaIssuer, policy: {issuerSha256: sha(tsaIssuer), tsaSha256: sha(tsa),
  policyOid: corpus.timestampPolicy.policyOid, maxAccuracyMicros: corpus.timestampPolicy.maxAccuracyMicros}};

test('ML-DSA JAdES corpus records exact JSON and reuses the frozen certificates', () => {
  assert.equal(corpus.format, 'original-jades-mldsa-signer-corpus-v1');
  assert.equal(vectors.format, 'original-jades-mldsa-signer-cases-v1');
  for (const item of Object.values(corpus.jws)) {
    assert.equal(Buffer.byteLength(item.json), item.bytes);
    assert.equal(sha(Buffer.from(item.json, 'utf8')), item.sha256);
  }
  const document = Buffer.from(corpus.document.base64, 'base64');
  assert.equal(sha(document), corpus.document.sha256);
  assert.equal(JSON.parse(corpus.jws['jades-mldsa87'].json).payload, document.toString('base64url'));
});

// The context signature is genuine: verify(null, ...) without a context rejects
// it over the JWS Signing Input, and it verifies with the context.
test('the ML-DSA-87 JAdES context signature verifies only with its context', () => {
  const spki = Buffer.from(cades.inputs.signerSpkiBase64, 'base64');
  const key = createPublicKey({key: spki, format: 'der', type: 'spki'});
  const item = JSON.parse(corpus.jws['jades-mldsa87-context'].json);
  const input = Buffer.from(corpus.inputs.contextSigningInputHex, 'hex');
  assert.deepEqual(input, Buffer.from(`${item.protected}.${item.payload}`, 'ascii'));
  const signature = Buffer.from(item.signature, 'base64url');
  assert.equal(verify(null, input, key, signature), false);
  assert.equal(verify(null, input, {key, context: Buffer.from('jades')}, signature), true);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const result = assessJadesMtcSignature({jwsJson: corpus.jws[vector.jws].json,
    certificateDer: certificate(vector.certificate), mtcPolicy: cades.mtcPolicy,
    ...(vector.timestamp ? {timestamp} : {})});
  assert.equal(result.reason ?? result.decision, vector.expected);
  if (vector.expected === 'JADES_BOUND_CLAIMS') assert.equal(result.mtcRevision, '08');
  if (vector.timestamp) assert.ok(result.timestamp, vector.id);
});
