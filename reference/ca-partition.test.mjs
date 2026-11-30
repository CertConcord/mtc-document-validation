import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawStatus} from './raw-status.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-ca-partition.json');
const vectors = load('raw-ca-partition-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64');
const sourceId = 'ca-partition-source';
const receipt = id => ({recordSha256: corpus.objects[id].sha256, observedAt: corpus.knownAt, sourceId});

test('CA partition corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-ca-partition-der-v1');
  assert.equal(vectors.format, 'original-ca-partition-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
  assert.equal(corpus.objects.ca.sha256, load('raw-status-der.json').objects.ca.sha256);
});

// Draft 98: a CRL limited to CA certificates (onlyContainsCACerts) covers a CA target, and a partition of the other
// certificate kind does not cover the target (RFC 5280 sections 5.2.5 and 6.3.3(b)(2)).
for (const vector of vectors.cases) test(vector.id, () => {
  const result = assessRawStatus({kind: 'CRL', recordDer: d(vector.record), targetDer: d(vector.target), issuerDer: d('ca'),
    stateAt: corpus.stateAt, knownAt: corpus.knownAt,
    ...(vector.delta ? {deltaDer: d(vector.delta), admittedDeltaReceipt: receipt(vector.delta)} : {}),
    ...(vector.crlIssuer ? {crlIssuerDer: d(vector.crlIssuer)} : {}),
    policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, crlDistributionPoint: corpus.distributionPoint, compromiseMode: 'revocation-time-only',
      ...(vector.crlIssuer ? {crlIssuerSha256: corpus.objects[vector.crlIssuer].sha256} : {}),
      ...(vector.delta ? {deltaDistributionPoint: corpus.distributionPoint} : {})},
    admittedReceipt: receipt(vector.record)});
  if (['GOOD', 'REVOKED'].includes(vector.expected)) {
    assert.equal(result.status, vector.expected);
    assert.deepEqual(result.reasons, []);
  } else {
    assert.equal(result.decision, vector.expected);
    assert.equal(result.reasons[0], vector.reason);
  }
});
