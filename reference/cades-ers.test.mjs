import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-cades-ers.json');
const vectors = load('raw-cades-ers-cases.json');
const lt = load(corpus.bases.lt.corpus), lta = load(corpus.bases.lta.corpus);
const ltCases = load('raw-cades-lt-cases.json');
const tsaCorpus = load(lt.timestampPolicy.corpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const der = id => b64(tsaCorpus.objects[id].base64);
const tsa = der(lt.timestampPolicy.tsa), tsaIssuer = der(lt.timestampPolicy.issuer);
const admitted = {tsaDer: tsa, issuerDer: tsaIssuer, policy: {issuerSha256: sha(tsaIssuer), tsaSha256: sha(tsa),
  policyOid: lt.timestampPolicy.policyOid, maxAccuracyMicros: lt.timestampPolicy.maxAccuracyMicros}};
const certificate = id => b64(lt.certificates[id].base64);
const ca = certificate('ca');
const ltInput = {issuerDer: ca, evaluatedAt: ltCases.defaults.evaluatedAt, mtcPolicy: lt.mtcPolicy,
  statusPolicy: {issuerSha256: sha(ca), sourceId: ltCases.defaults.sourceId,
    crlDistributionPoint: lt.crlDistributionPoint, compromiseMode: ltCases.defaults.compromiseMode}};

test('original CAdES-E-ERS corpus is pinned to the signatures it extends', () => {
  assert.equal(corpus.format, 'original-cades-ers-corpus-v1');
  assert.equal(vectors.format, 'original-cades-ers-cases-v1');
  assert.ok(Object.hasOwn(lt.signedData, corpus.bases.lt.id));
  assert.ok(Object.hasOwn(lta.signedData, corpus.bases.lta.id));
  for (const [id, item] of Object.entries(corpus.signedData)) {
    const bytes = b64(item.base64);
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(sha(bytes), item.sha256, id);
  }
  assert.equal(corpus.times.signatureTimestampUpper, lt.timestampBounds.upper);
  assert.equal(corpus.times.archiveTimestampUpper, lta.archiveTimes.first + 1);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const item = vector.ltSignedData ? lt.signedData[vector.ltSignedData] : corpus.signedData[vector.signedData];
  const result = assessCadesMtcSignature({signedDataDer: b64(item.base64), documentDer: b64(lt.document.base64),
    certificateDer: certificate('target'), mtcPolicy: lt.mtcPolicy, timestamp: admitted, lt: ltInput,
    ...(vector.archive ? {archive: admitted} : {}), ...(vector.withoutEvidence ? {} : {evidence: admitted})});
  assert.equal(result.reason ?? result.decision, vector.expected);
  assert.equal(result.signedDataSha256, item.sha256);
  assert.ok(!Object.hasOwn(result, 'VALID'));
  if (vector.expected === 'CADES_ERS_BOUND_CLAIMS' && vector.existenceAtMicros) {
    // Overlapping with the timestamp it covers: bound, with the record's own upper bound as existence time.
    assert.equal(result.evidenceRecords.length, 1);
    assert.equal(result.evidenceRecords[0].stamps, vector.stamps);
    assert.equal(result.existenceAtMicros, vector.existenceAtMicros);
    return;
  }
  if (vector.expected === 'CADES_ERS_BOUND_CLAIMS') {
    const parallel = corpus.times.parallel[vector.signedData];
    if (parallel) {
      const upper = ts => BigInt(ts[ts.length - 1] + 1) * 1000000n;
      assert.equal(result.evidenceRecords.length, parallel.length);
      parallel.forEach((values, i) => {
        const uppers = values.map(upper);
        const record = result.evidenceRecords[i];
        assert.equal(record.values.length, values.length);
        assert.equal(record.lastUpperBoundMicros, String(uppers.reduce((a, b) => (b < a ? b : a))));
        assert.equal(record.maxLastUpperBoundMicros, String(uppers.reduce((a, b) => (b > a ? b : a))));
      });
      assert.equal(result.existenceAtMicros, result.evidenceRecords[result.evidenceRecords.length - 1].lastUpperBoundMicros);
      return;
    }
    const chain = corpus.times.multi[vector.signedData];
    const times = chain ? chain[chain.length - 1] : vector.signedData === 'ers-on-lt' ? corpus.times.onLt
      : vector.signedData === 'ers-on-lta' ? corpus.times.onLta : [corpus.times.signatureTimestampUpper + 1];
    assert.equal(result.evidenceRecords.length, chain ? chain.length : 1);
    if (chain) assert.deepEqual(result.evidenceRecords.map(r => r.lastUpperBoundMicros),
      chain.map(ts => String((ts[ts.length - 1] + 1) * 1000000)));
    assert.equal(result.evidenceRecords[result.evidenceRecords.length - 1].stamps, times.length);
    assert.equal(result.existenceAtMicros, String((times[times.length - 1] + 1) * 1000000));
    assert.equal(Object.hasOwn(result, 'archiveTimestamps'), vector.archive === true);
  }
});
