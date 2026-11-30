import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawStatus} from './raw-status.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-rollover-delta.json');
const vectors = load('raw-rollover-delta-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64');
const sourceId = 'rollover-delta-source';
const receipt = id => ({recordSha256: corpus.objects[id].sha256, observedAt: corpus.stateAt, sourceId});

test('rollover delta corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-rollover-delta-der-v1');
  assert.equal(vectors.format, 'original-rollover-delta-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
  assert.equal(corpus.objects.ca.sha256, load('raw-status-der.json').objects.ca.sha256);
});

// Draft 91: a base and a delta CRL, each read under the old key when its signature verifies and otherwise under the
// admitted new-key signer.
for (const vector of vectors.cases) test(vector.id, () => {
  const result = assessRawStatus({kind: 'CRL', recordDer: d(vector.record), targetDer: d('target'), issuerDer: d('ca'),
    ...(vector.signer ? {crlSignerDer: d(vector.signer)} : {}), deltaDer: d(vector.delta),
    stateAt: corpus.stateAt, knownAt: corpus.knownAt,
    policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, crlDistributionPoint: corpus.distributionPoint,
      deltaDistributionPoint: corpus.deltaDistributionPoint, compromiseMode: 'revocation-time-only',
      ...(vector.signer ? {crlSignerSha256: corpus.objects[vector.signer].sha256} : {})},
    admittedReceipt: receipt(vector.record), admittedDeltaReceipt: receipt(vector.delta)});
  if (['GOOD', 'REVOKED'].includes(vector.expected)) {
    assert.equal(result.status, vector.expected);
    assert.deepEqual(result.reasons, []);
    assert.equal(result.deltaSha256, corpus.objects[vector.delta].sha256);
  } else {
    assert.equal(result.decision, vector.expected);
    assert.equal(result.reasons[0], vector.reason);
  }
});
