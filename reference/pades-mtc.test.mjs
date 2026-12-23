import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessRawMtcIssuance} from './raw-mtc-issuance.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-pades.json');
const vectors = load('raw-pades-cases.json');
const tsaCorpus = load(corpus.timestampPolicy.corpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const der = id => b64(tsaCorpus.objects[id].base64);
const tsa = der(corpus.timestampPolicy.tsa), tsaIssuer = der(corpus.timestampPolicy.issuer);
const timestamp = {tsaDer: tsa, issuerDer: tsaIssuer, policy: {issuerSha256: sha(tsaIssuer), tsaSha256: sha(tsa),
  policyOid: corpus.timestampPolicy.policyOid, maxAccuracyMicros: corpus.timestampPolicy.maxAccuracyMicros}};
const certificate = id => b64(corpus.certificates[id].base64);
const ca = certificate('ca');
const d = vectors.defaults;
const lt = {issuerDer: ca, evaluatedAt: d.evaluatedAt, mtcPolicy: corpus.mtcPolicy,
  statusPolicy: {issuerSha256: sha(ca), sourceId: d.sourceId, crlDistributionPoint: corpus.crlDistributionPoint,
    compromiseMode: d.compromiseMode}};

test('original PAdES corpus is pinned and its MTC certificate proves issuance', () => {
  assert.equal(corpus.format, 'original-pades-corpus-v1');
  assert.equal(vectors.format, 'original-pades-cases-v1');
  for (const group of [corpus.pdf, corpus.certificates])
    for (const [id, item] of Object.entries(group)) {
      const bytes = b64(item.base64);
      assert.equal(bytes.length, item.bytes, id);
      assert.equal(sha(bytes), item.sha256, id);
    }
  assert.equal(assessRawMtcIssuance({certificateDer: certificate('target'), policy: corpus.mtcPolicy}).decision,
    'ISSUANCE_PROVEN');
  for (const id of Object.keys(corpus.pdf)) assert.ok(b64(corpus.pdf[id].base64).subarray(0, 8).equals(Buffer.from('%PDF-1.7')), id);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const item = corpus.pdf[vector.pdf];
  const result = assessPadesMtcSignature({pdfBytes: b64(item.base64), certificateDer: certificate('target'),
    mtcPolicy: corpus.mtcPolicy, ...(vector.timestamp ? {timestamp} : {}), ...(vector.lt ? {lt} : {}),
    ...(vector.archive ? {archive: timestamp} : {})});
  assert.equal(result.reason ?? result.decision, vector.expected);
  assert.equal(result.pdfSha256, item.sha256);
  assert.ok(!Object.hasOwn(result, 'VALID'));
  if (vector.expected.endsWith('BOUND_CLAIMS')) {
    assert.equal(result.signingTime, 'D:20261129100000Z');
    assert.equal(result.mtcRevision, corpus.mtcPolicy.mtcRevision);
    assert.equal(result.timestamp === null, !vector.timestamp);
    if (vector.lt) assert.equal(result.longTerm.stateAtMicros, String(corpus.timestampBounds.upper * 1000000));
    if (vector.archive) {
      const {first, second} = corpus.documentTimestamps;
      const times = vector.documentTimestampGenTimes
        ?? (vector.pdf === 'pades-b-lta-two-timestamps' ? [first, second] : [first]);
      assert.deepEqual(result.documentTimestamps.map(s => s.genTime), times);
      assert.equal(result.existenceAtMicros, String((times[times.length - 1] + 1) * 1000000));
    }
  }
});
