import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-signer-validity.json');
const vectors = load('raw-signer-validity-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = value => Buffer.from(value, 'base64');

test('signer validity corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-signer-validity-corpus-v1');
  assert.equal(vectors.format, 'original-signer-validity-cases-v1');
  assert.equal(vectors.corpus, 'raw-signer-validity.json');
  const encoded = [corpus.document, ...Object.values(corpus.certificates), ...Object.values(corpus.scenarios).map(s => s.target)];
  for (const item of encoded) assert.equal(sha(b64(item.base64)), item.sha256);
  for (const item of Object.values(corpus.items))
    assert.equal(item.json === undefined ? sha(b64(item.base64)) : sha(Buffer.from(item.json, 'utf8')), item.sha256);
  assert.equal(corpus.timestamp.upper, corpus.timestamp.genTime + corpus.timestamp.accuracySeconds);
});

// Section 6 (EN 319 102-1 V1.4.1 section 5.5.4 step 4): the signature timestamp's proven upper bound U decides the signing
// certificate's validity and the signer's privateKeyUsagePeriod. U before a start is REJECTED, U after an end INDETERMINATE,
// U equal to either passes; genTime alone decides neither. Without a timestamp (B-B) both are only reported. At B-LT a
// REJECTED status outcome comes before the INDETERMINATE one.
function run(vector) {
  const s = corpus.scenarios[vector.scenario], item = corpus.items[vector.item];
  const tsaCorpus = load(corpus.timestampPolicy.corpus);
  const tsaDer = b64(tsaCorpus.objects[corpus.timestampPolicy.tsa].base64);
  const tsaCa = b64(tsaCorpus.objects[corpus.timestampPolicy.issuer].base64);
  const ca = b64(corpus.certificates.ca.base64);
  const timestamp = {tsaDer, issuerDer: tsaCa, policy: {issuerSha256: sha(tsaCa), tsaSha256: sha(tsaDer),
    policyOid: corpus.timestampPolicy.policyOid, maxAccuracyMicros: corpus.timestampPolicy.maxAccuracyMicros}};
  const lt = {issuerDer: ca, evaluatedAt: corpus.timestamp.upper + 3600, mtcPolicy: corpus.mtcPolicy,
    statusPolicy: {issuerSha256: sha(ca), sourceId: 'wrapper-source', crlDistributionPoint: corpus.crlDistributionPoint,
      compromiseMode: 'revocation-time-only'}};
  const common = {certificateDer: b64(s.target.base64), mtcPolicy: corpus.mtcPolicy,
    ...(vector.level === 'b-b' ? {} : {timestamp}), ...(vector.level === 'b-lt' ? {lt} : {})};
  if (vector.format === 'cades')
    return assessCadesMtcSignature({...common, signedDataDer: b64(item.base64), documentDer: b64(corpus.document.base64)});
  if (vector.format === 'jades') return assessJadesMtcSignature({...common, jwsJson: item.json});
  return assessPadesMtcSignature({...common, pdfBytes: b64(item.base64)});
}
for (const vector of vectors.cases) test(vector.id, () => {
  const result = run(vector);
  assert.equal(result.decision, vector.expected);
  assert.equal(result.reason ?? null, vector.reason ?? null);
  if (vector.validity) assert.deepEqual(result.signerCertificateValidity, vector.validity);
  assert.deepEqual(result.signerPrivateKeyUsagePeriod, vector.period);
});
