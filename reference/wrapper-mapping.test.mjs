import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const vectors = load('raw-wrapper-mapping-cases.json');
const corpora = {cades: load('raw-wrapper-cades.json'), jades: load('raw-wrapper-jades.json'), pades: load('raw-wrapper-pades.json')};
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = value => Buffer.from(value, 'base64');

test('wrapper mapping corpora record exact bytes', () => {
  assert.equal(vectors.format, 'original-wrapper-mapping-cases-v1');
  for (const [format, corpus] of Object.entries(corpora)) {
    assert.equal(corpus.format, `original-wrapper-${format}-corpus-v1`);
    for (const scenario of Object.values(corpus.scenarios)) {
      const items = [...Object.values(scenario.certificates), ...Object.values(scenario.signedData ?? scenario.pdf ?? {}),
        ...Object.values(scenario.records ?? {})];
      for (const item of items) if (item.bytes !== undefined) assert.equal(sha(b64(item.base64)), item.sha256);
      for (const item of Object.values(scenario.jws ?? {})) assert.equal(sha(Buffer.from(item.json, 'utf8')), item.sha256);
    }
  }
});

// Draft 105 carry (mtc135): the section 6.2 codes CRL_REVOKED_GROUP_TIME_UNKNOWN and TARGET_NO_REVOCATION_AVAILABLE are
// INDETERMINATE through each container's own result wrapper, not only through assessLongTermValues.
function run(vector) {
  const corpus = corpora[vector.format], s = corpus.scenarios[vector.scenario];
  const tsaCorpus = load(corpus.timestampPolicy.corpus);
  const tsaDer = b64(tsaCorpus.objects[corpus.timestampPolicy.tsa].base64), tsaCa = b64(tsaCorpus.objects[corpus.timestampPolicy.issuer].base64);
  const ca = b64(s.certificates.ca.base64), target = b64(s.certificates.target.base64);
  const timestamp = {tsaDer, issuerDer: tsaCa, policy: {issuerSha256: sha(tsaCa), tsaSha256: sha(tsaDer),
    policyOid: corpus.timestampPolicy.policyOid, maxAccuracyMicros: corpus.timestampPolicy.maxAccuracyMicros}};
  const lt = {issuerDer: ca, evaluatedAt: s.timestampBounds.upper + 3600, mtcPolicy: s.mtcPolicy,
    statusPolicy: {issuerSha256: sha(ca), sourceId: 'wrapper-source', crlDistributionPoint: s.crlDistributionPoint,
      compromiseMode: 'revocation-time-only'}};
  const common = {certificateDer: target, mtcPolicy: s.mtcPolicy, timestamp, lt};
  if (vector.format === 'cades')
    return assessCadesMtcSignature({...common, signedDataDer: b64(s.signedData[vector.item].base64), documentDer: b64(s.document.base64)});
  if (vector.format === 'jades') return assessJadesMtcSignature({...common, jwsJson: s.jws[vector.item].json});
  return assessPadesMtcSignature({...common, pdfBytes: b64(s.pdf[vector.item].base64)});
}
for (const vector of vectors.cases) test(vector.id, () => {
  const result = run(vector);
  assert.equal(result.decision, vector.expected);
  assert.equal(result.reason, vector.reason);
});
