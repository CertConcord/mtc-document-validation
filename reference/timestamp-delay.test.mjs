import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-timestamp-delay.json');
const vectors = load('raw-timestamp-delay-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = value => Buffer.from(value, 'base64');

test('timestamp delay corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-timestamp-delay-corpus-v1');
  assert.equal(vectors.format, 'original-timestamp-delay-cases-v1');
  assert.equal(vectors.corpus, 'raw-timestamp-delay.json');
  const encoded = [corpus.document, ...Object.values(corpus.certificates), ...Object.values(corpus.scenarios).map(s => s.target)];
  for (const item of encoded) assert.equal(sha(b64(item.base64)), item.sha256);
  for (const item of Object.values(corpus.items))
    assert.equal(item.json === undefined ? sha(b64(item.base64)) : sha(Buffer.from(item.json, 'utf8')), item.sha256);
  assert.equal(corpus.timestamp.upper, corpus.timestamp.genTime + corpus.timestamp.accuracySeconds);
});

// Section 6 (EN 319 102-1 V1.4.1 section 5.5.4 step 5): with timestampDelaySeconds, the claimed signing time (JAdES iat,
// PAdES /M in UTC) plus the delay must be after the signature timestamp's proven upper bound, strictly; CAdES carries no
// signing time here. Both outcomes are INDETERMINATE and come after any REJECTED one. Without the constraint nothing changes.
function run(vector) {
  const s = corpus.scenarios[vector.scenario], item = corpus.items[vector.item], format = vector.item.split('-')[0];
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
    ...(vector.level === 'b-b' ? {} : {timestamp}), ...(vector.level === 'b-lt' ? {lt} : {}),
    ...(vector.delaySeconds === undefined ? {} : {timestampDelaySeconds: vector.delaySeconds})};
  if (format === 'cades')
    return assessCadesMtcSignature({...common, signedDataDer: b64(item.base64), documentDer: b64(corpus.document.base64)});
  if (format === 'jades') return assessJadesMtcSignature({...common, jwsJson: item.json});
  return assessPadesMtcSignature({...common, pdfBytes: b64(item.base64)});
}
for (const vector of vectors.cases) test(vector.id, () => {
  if (vector.expected === 'THROWS') {
    assert.throws(() => run(vector), {code: vector.reason});
    return;
  }
  const result = run(vector);
  assert.equal(result.decision, vector.expected);
  assert.equal(result.reason ?? null, vector.reason ?? null);
});
