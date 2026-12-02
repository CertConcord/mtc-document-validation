import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessRawMtcRelativeIssuance} from './raw-mtc-relative.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-signer-eku.json');
const vectors = load('raw-signer-eku-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = value => Buffer.from(value, 'base64');

test('signer EKU corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-signer-eku-corpus-v1');
  assert.equal(vectors.format, 'original-signer-eku-cases-v1');
  assert.equal(vectors.corpus, 'raw-signer-eku.json');
  const encoded = [corpus.document, ...Object.values(corpus.certificates), ...Object.values(corpus.scenarios).map(s => s.target)];
  for (const item of encoded) assert.equal(sha(b64(item.base64)), item.sha256);
  for (const item of Object.values(corpus.items))
    assert.equal(item.json === undefined ? sha(b64(item.base64)) : sha(Buffer.from(item.json, 'utf8')), item.sha256);
});

// Section 6.1 (RFC 5280 section 4.2.1.12, RFC 9336 section 4 permitted procedure): a signing certificate's extendedKeyUsage,
// critical or not, must list id-kp-documentSigning; other purposes beside it do not matter; an absent one restricts nothing.
function run(vector) {
  const s = corpus.scenarios[vector.scenario], item = corpus.items[vector.item], format = vector.item.split('-')[0];
  const tsaCorpus = load(corpus.timestampPolicy.corpus);
  const tsaDer = b64(tsaCorpus.objects[corpus.timestampPolicy.tsa].base64);
  const tsaCa = b64(tsaCorpus.objects[corpus.timestampPolicy.issuer].base64);
  const timestamp = {tsaDer, issuerDer: tsaCa, policy: {issuerSha256: sha(tsaCa), tsaSha256: sha(tsaDer),
    policyOid: corpus.timestampPolicy.policyOid, maxAccuracyMicros: corpus.timestampPolicy.maxAccuracyMicros}};
  const common = {certificateDer: b64(s.target.base64), mtcPolicy: corpus.mtcPolicy, ...(vector.level === 'b-b' ? {} : {timestamp})};
  if (format === 'cades')
    return assessCadesMtcSignature({...common, signedDataDer: b64(item.base64), documentDer: b64(corpus.document.base64)});
  if (format === 'jades') return assessJadesMtcSignature({...common, jwsJson: item.json});
  return assessPadesMtcSignature({...common, pdfBytes: b64(item.base64)});
}
for (const vector of vectors.cases) test(vector.id, () => {
  const result = run(vector);
  assert.equal(result.decision, vector.expected);
  assert.equal(result.reason ?? null, vector.reason ?? null);
});

const relativeCorpus = load('raw-signer-eku-relative.json');
const relativeCases = load('raw-signer-eku-relative-cases.json');

test('relative signer EKU corpus records exact bytes', () => {
  assert.equal(relativeCorpus.format, 'original-signer-eku-relative-corpus-v1');
  assert.equal(relativeCases.format, 'original-signer-eku-relative-cases-v1');
  assert.equal(relativeCases.corpus, 'raw-signer-eku-relative.json');
  for (const item of [relativeCorpus.document, relativeCorpus.publication,
    ...Object.values(relativeCorpus.scenarios).flatMap(s => [s.certificate, s.signedData,
      ...s.checkpoints.flatMap(c => [c.message, c.signature])])]) {
    const bytes = b64(item.base64);
    assert.equal(bytes.length, item.bytes);
    assert.equal(sha(bytes), item.sha256);
  }
});

for (const vector of relativeCases.cases) test(vector.id, () => {
  const scenario = relativeCorpus.scenarios[vector.scenario];
  const certificateDer = b64(scenario.certificate.base64);
  const relative = {policy: structuredClone(relativeCorpus.policy),
    landmarkPublication: b64(relativeCorpus.publication.base64),
    checkpointSignatures: scenario.checkpoints.map(c => ({idHex: c.idHex,
      message: b64(c.message.base64), signature: b64(c.signature.base64)})),
    subtreeConsistencyProof: Buffer.alloc(0)};
  const issuance = assessRawMtcRelativeIssuance({certificateDer, ...relative});
  assert.equal(issuance.decision, 'RELATIVE_ISSUANCE_BOUND');
  const timestampCorpus = load(relativeCorpus.timestampCorpus);
  const tsaDer = b64(timestampCorpus.objects.tsa.base64);
  const issuerDer = b64(timestampCorpus.objects['tsa-ca'].base64);
  const timestamp = {tsaDer, issuerDer, policy: {tsaSha256: sha(tsaDer),
    issuerSha256: sha(issuerDer), policyOid: '1.3.6.1.4.1.55555.3161.1',
    maxAccuracyMicros: 2000000}};
  const result = assessCadesMtcSignature({certificateDer, relative, timestamp,
    signedDataDer: b64(scenario.signedData.base64),
    documentDer: b64(relativeCorpus.document.base64)});
  assert.equal(result.decision, vector.expected);
  assert.equal(result.reason ?? null, vector.reason ?? null);
});
