import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessRawMtcIssuance} from './raw-mtc-issuance.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-jades-x5to.json');
const vectors = load('raw-jades-x5to-cases.json');
const rel = load(corpus.relative.corpus);
const b64 = item => Buffer.from(item.base64, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const relative = () => ({policy: structuredClone(corpus.relative.policy), landmarkPublication: b64(rel.publication),
  checkpointSignatures: corpus.relative.checkpoints.map(x => ({idHex: x.idHex, message: Buffer.from(x.message, 'base64'),
    signature: Buffer.from(x.signature, 'base64')})), subtreeConsistencyProof: Buffer.alloc(0)});

test('JAdES x5t#o corpus records exact bytes, fresh ML-DSA-87 keys and issuance', () => {
  assert.equal(corpus.format, 'original-jades-x5to-corpus-v1');
  assert.equal(vectors.format, 'original-jades-x5to-cases-v1');
  for (const item of [corpus.document, ...Object.values(corpus.certificates)]) {
    assert.equal(b64(item).length, item.bytes);
    assert.equal(sha(b64(item)), item.sha256);
  }
  for (const item of Object.values(corpus.jws)) {
    assert.equal(Buffer.byteLength(item.json), item.bytes);
    assert.equal(sha(Buffer.from(item.json, 'utf8')), item.sha256);
  }
  assert.equal(sha(Buffer.from(corpus.mtcPolicy.cosigners[0].publicKeySpkiBase64, 'base64')), corpus.publicKeySha256['mtc-ca']);
  assert.equal(assessRawMtcIssuance({certificateDer: b64(corpus.certificates.signer), policy: corpus.mtcPolicy}).decision,
    'ISSUANCE_PROVEN');
  // The relative policy is that of the referenced corpus with only its cosigner keys replaced.
  const original = rel.policies.caMlMirrorEd;
  assert.deepEqual({...corpus.relative.policy, cosigners: null}, {...original, cosigners: null});
  assert.deepEqual(corpus.relative.policy.cosigners.map(c => [c.idHex, c.role]), original.cosigners.map(c => [c.idHex, c.role]));
  // A base64 spelling of the SHA-512 reference differs from its base64url spelling.
  assert.match(JSON.parse(Buffer.from(JSON.parse(corpus.jws['o-sha512'].json).protected, 'base64url'))['x5t#o'].digVal, /[-_]/);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const input = vector.signer === 'relative'
    ? {certificateDer: b64(corpus.certificates.relative), relative: relative()}
    : {certificateDer: b64(corpus.certificates.signer), mtcPolicy: corpus.mtcPolicy};
  let code;
  try {
    const result = assessJadesMtcSignature({jwsJson: corpus.jws[vector.jws].json, ...input});
    code = result.reason ?? result.decision;
    if (code === 'JADES_BOUND_CLAIMS') assert.equal(result.certificateSha256, sha(input.certificateDer));
  } catch (error) {
    if (!error.code) throw error;
    code = error.code;
  }
  assert.equal(code, vector.expected);
});
