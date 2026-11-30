import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawStatus} from './raw-status.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-reason-crl.json');
const vectors = load('raw-reason-crl-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64');
const sourceId = 'reason-crl-source';
const receipt = id => ({recordSha256: corpus.objects[id].sha256, observedAt: corpus.knownAt, sourceId});

test('reason CRL corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-reason-crl-der-v1');
  assert.equal(vectors.format, 'original-reason-crl-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
  assert.equal(corpus.objects.ca.sha256, load('raw-status-der.json').objects.ca.sha256);
});

// Draft 97: RFC 5280 section 6.3.3 reasons. A listed entry decides whatever its reason; the absence of one shows no
// revocation only when the reasons covered, within those the target's distribution point admits, reach every reason.
for (const vector of vectors.cases) test(vector.id, () => {
  const result = assessRawStatus({kind: 'CRL', recordDer: d(vector.record), targetDer: d(vector.target), issuerDer: d('ca'),
    stateAt: corpus.stateAt, knownAt: corpus.knownAt,
    ...(vector.parts ? {reasonCrlDers: vector.parts.map(d), ...(vector.noPartReceipt ? {} : {admittedReasonReceipts: vector.parts.map(receipt)})} : {}),
    ...(vector.delta ? {deltaDer: d(vector.delta), admittedDeltaReceipt: receipt(vector.delta)} : {}),
    policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, crlDistributionPoint: corpus.distributionPoint, compromiseMode: 'revocation-time-only',
      ...(vector.delta ? {deltaDistributionPoint: corpus.distributionPoint} : {})},
    admittedReceipt: receipt(vector.record)});
  if (['GOOD', 'REVOKED'].includes(vector.expected)) {
    assert.equal(result.status, vector.expected);
    assert.deepEqual(result.reasons, []);
    if (vector.parts) assert.deepEqual(result.reasonCrlSha256s, vector.parts.map(p => corpus.objects[p].sha256));
  } else {
    assert.equal(result.decision, vector.expected);
    assert.equal(result.reasons[0], vector.reason);
  }
});
