import test from 'node:test';
import assert from 'node:assert/strict';
import {X509Certificate, createHash, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessRawMtcIssuance} from './raw-mtc-issuance.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-jades.json');
const vectors = load('raw-jades-cases.json');
const tsaCorpus = load(corpus.timestampPolicy.corpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const der = id => b64(tsaCorpus.objects[id].base64);
const tsa = der(corpus.timestampPolicy.tsa), tsaIssuer = der(corpus.timestampPolicy.issuer);
const timestamp = {tsaDer: tsa, issuerDer: tsaIssuer, policy: {issuerSha256: sha(tsaIssuer), tsaSha256: sha(tsa),
  policyOid: corpus.timestampPolicy.policyOid, maxAccuracyMicros: corpus.timestampPolicy.maxAccuracyMicros}};
const certificate = id => b64(corpus.certificates[id].base64);
const secondTsa = b64(corpus.secondTsa.tsa.base64), secondIssuer = b64(corpus.secondTsa.issuer.base64);
const second = {tsaDer: secondTsa, issuerDer: secondIssuer, policy: {issuerSha256: sha(secondIssuer),
  tsaSha256: sha(secondTsa), policyOid: corpus.timestampPolicy.policyOid,
  maxAccuracyMicros: corpus.timestampPolicy.maxAccuracyMicros}};
const ca = certificate('ca');
const d = vectors.defaults;
const lt = {issuerDer: ca, evaluatedAt: d.evaluatedAt, mtcPolicy: corpus.mtcPolicy,
  statusPolicy: {issuerSha256: sha(ca), sourceId: d.sourceId, crlDistributionPoint: corpus.crlDistributionPoint,
    compromiseMode: d.compromiseMode}};

test('original JAdES corpus is pinned and its positive signing input verifies independently', () => {
  assert.equal(corpus.format, 'original-jades-corpus-v1');
  assert.equal(vectors.format, 'original-jades-cases-v1');
  for (const [id, item] of Object.entries(corpus.jws)) {
    assert.equal(Buffer.byteLength(item.json), item.bytes, id);
    assert.equal(sha(Buffer.from(item.json, 'utf8')), item.sha256, id);
  }
  assert.equal(assessRawMtcIssuance({certificateDer: certificate('target'), policy: corpus.mtcPolicy}).decision,
    'ISSUANCE_PROVEN');
  // RFC 7515 5.2: the signing input is ASCII(protected) || '.' || payload.
  const jws = JSON.parse(corpus.jws['jades-b-b'].json);
  const key = new X509Certificate(certificate('target')).publicKey;
  assert.ok(verify(null, Buffer.from(jws.protected + '.' + jws.payload, 'ascii'), key, Buffer.from(jws.signature, 'base64url')));
  assert.equal(Buffer.from(jws.payload, 'base64url').toString('base64'), corpus.document.base64);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const item = corpus.jws[vector.jws];
  const archive = vector.archiveTsas === 'both' ? [timestamp, second]
    : vector.archiveTsas === 'duplicate' ? [timestamp, timestamp] : timestamp;
  const run = () => assessJadesMtcSignature({jwsJson: item.json, certificateDer: certificate('target'),
    mtcPolicy: corpus.mtcPolicy, ...(vector.timestamp ? {timestamp} : {}), ...(vector.lt ? {lt} : {}),
    ...(vector.archive ? {archive} : {})});
  if (vector.expected === 'JADES_INPUT') { assert.throws(run, {code: 'JADES_INPUT'}); return; }
  const result = run();
  assert.equal(result.reason ?? result.decision, vector.expected);
  assert.equal(result.jwsSha256, item.sha256);
  assert.ok(!Object.hasOwn(result, 'VALID'));
  if (vector.expected.endsWith('BOUND_CLAIMS')) {
    assert.equal(result.signingTime, corpus.iat);
    assert.equal(result.payloadSha256, corpus.document.sha256);
    assert.equal(result.timestamp === null, !vector.timestamp);
    if (vector.lt) assert.equal(result.longTerm.stateAtMicros, String(corpus.timestampBounds.upper * 1000000));
    if (vector.archive) {
      const {first, second} = corpus.archiveTimes;
      const times = vector.archiveGenTimes ?? (vector.jws === 'jades-b-lta-two-archives' ? [first, second] : [first]);
      assert.deepEqual(result.archiveTimestamps.map(a => a.genTime), times);
      assert.equal(result.existenceAtMicros, String((times[times.length - 1] + 1) * 1000000));
    }
  }
});
