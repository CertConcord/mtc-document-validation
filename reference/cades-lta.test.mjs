import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessRawTimestampToken} from './raw-timestamp.mjs';
import {children, oid, one, raw} from './der.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-cades-lta.json');
const vectors = load('raw-cades-lta-cases.json');
const lt = load(corpus.baseSignedData.corpus);
const ltCases = load('raw-cades-lt-cases.json');
const tsaCorpus = load(lt.timestampPolicy.corpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const der = id => b64(tsaCorpus.objects[id].base64);
const tsa = der(lt.timestampPolicy.tsa), tsaIssuer = der(lt.timestampPolicy.issuer);
const policy = {issuerSha256: sha(tsaIssuer), tsaSha256: sha(tsa), policyOid: lt.timestampPolicy.policyOid,
  maxAccuracyMicros: lt.timestampPolicy.maxAccuracyMicros};
const timestamp = {tsaDer: tsa, issuerDer: tsaIssuer, policy};
const certificate = id => b64(lt.certificates[id].base64);
const ca = certificate('ca');
const ltInput = {issuerDer: ca, evaluatedAt: ltCases.defaults.evaluatedAt, mtcPolicy: lt.mtcPolicy,
  statusPolicy: {issuerSha256: sha(ca), sourceId: ltCases.defaults.sourceId,
    crlDistributionPoint: lt.crlDistributionPoint, compromiseMode: ltCases.defaults.compromiseMode}};

// The archive token of the single attribute whose type is archive-time-stamp-v3.
function archiveToken(signedDataDer) {
  const sd = children(children(children(one(signedDataDer, 0x30))[1])[0]);
  const signerInfo = children(children(sd[sd.length - 1])[0]);
  const attribute = children(signerInfo[6]).find(a => oid(children(a)[0]) === '0.4.0.1733.2.4');
  return Buffer.from(raw(children(children(attribute)[1])[0]));
}

test('original CAdES LTA corpus is pinned to the B-LT signature it extends', () => {
  assert.equal(corpus.format, 'original-cades-lta-corpus-v1');
  assert.equal(vectors.format, 'original-cades-lta-cases-v1');
  assert.ok(Object.hasOwn(lt.signedData, corpus.baseSignedData.id));
  for (const [id, item] of Object.entries(corpus.signedData)) {
    const bytes = b64(item.base64);
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(sha(bytes), item.sha256, id);
  }
  const {signatureTimestamp, first, second} = corpus.archiveTimes;
  assert.equal(signatureTimestamp, lt.timestampBounds.genTime);
  assert.ok(signatureTimestamp < first && first < second);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const item = vector.ltSignedData ? lt.signedData[vector.ltSignedData] : corpus.signedData[vector.signedData];
  const signedDataDer = b64(item.base64);
  if (vector.timestampDefault) {
    const result = assessRawTimestampToken({tokenDer: archiveToken(signedDataDer), coveredDer: Buffer.alloc(0),
      tsaDer: tsa, issuerDer: tsaIssuer, policy});
    assert.equal(result.reasons[0], vector.expected);
    return;
  }
  const result = assessCadesMtcSignature({signedDataDer,
    documentDer: vector.otherDocument ? Buffer.from('another document\n') : b64(lt.document.base64),
    certificateDer: certificate('target'), mtcPolicy: lt.mtcPolicy, timestamp, lt: ltInput,
    ...(vector.withoutArchive ? {} : {archive: timestamp})});
  assert.equal(result.reason ?? result.decision, vector.expected);
  assert.equal(result.signedDataSha256, item.sha256);
  assert.ok(!Object.hasOwn(result, 'VALID'));
  if (vector.expected === 'CADES_LTA_BOUND_CLAIMS') {
    const times = result.archiveTimestamps.map(a => a.genTime);
    const {first, second} = corpus.archiveTimes;
    assert.deepEqual(times, vector.archiveTimes ?? (vector.signedData === 'lta-two-archives' ? [first, second] : [first]));
    assert.equal(result.existenceAtMicros, String((times[times.length - 1] + 1) * 1000000));
    assert.equal(result.longTerm.stateAtMicros, String(lt.timestampBounds.upper * 1000000));
  }
});
