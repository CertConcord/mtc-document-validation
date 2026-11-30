import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawStatus} from './raw-status.mjs';
import {certificate} from './cert-der.mjs';
import {crlSignedBy} from './crl-der.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-rollover-partition.json');
const vectors = load('raw-rollover-partition-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64');
const sourceId = 'rollover-partition-source';
const receipt = id => ({recordSha256: corpus.objects[id].sha256, observedAt: corpus.stateAt, sourceId});

test('rollover partition corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-rollover-partition-der-v1');
  assert.equal(vectors.format, 'original-rollover-partition-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
  assert.equal(corpus.objects.ca.sha256, load('raw-status-der.json').objects.ca.sha256);
});

// Draft 92: a partitioned CRL, base or delta, read under the key whose signature verifies, with the draft-64 scope
// rules unchanged.
for (const vector of vectors.cases) test(vector.id, () => {
  const result = assessRawStatus({kind: 'CRL', recordDer: d(vector.record), targetDer: d('target'), issuerDer: d('ca'),
    ...(vector.signer ? {crlSignerDer: d(vector.signer)} : {}), ...(vector.delta ? {deltaDer: d(vector.delta)} : {}),
    stateAt: corpus.stateAt, knownAt: corpus.knownAt,
    policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, crlDistributionPoint: corpus.distributionPoint,
      compromiseMode: 'revocation-time-only', ...(vector.delta ? {deltaDistributionPoint: corpus.deltaDistributionPoint} : {}),
      ...(vector.signer ? {crlSignerSha256: corpus.objects[vector.signer].sha256} : {})},
    admittedReceipt: receipt(vector.record), ...(vector.delta ? {admittedDeltaReceipt: receipt(vector.delta)} : {})});
  if (['GOOD', 'REVOKED'].includes(vector.expected)) {
    assert.equal(result.status, vector.expected);
    assert.deepEqual(result.reasons, []);
    assert.deepEqual(result.partitionDistributionPoints, [corpus.distributionPoint]);
  } else {
    assert.equal(result.decision, vector.expected);
    assert.equal(result.reasons[0], vector.reason);
  }
});

// The two partitioned cases of draft 88 and draft 91 resolve under the new key through the partition scope rule.
for (const [file, id] of [['raw-rollover-crl', 'rollover-crl-partition'], ['raw-rollover-delta', 'rollover-delta-new-delta-partition']])
  test(`${id} resolves within its partition`, () => {
    const c = load(`${file}.json`), vector = load(`${file}-cases.json`).cases.find(x => x.id === id);
    const o = name => Buffer.from(c.objects[name].derBase64, 'base64');
    const point = c.distributionPoint, deltaPoint = c.deltaDistributionPoint ?? point;
    const r = assessRawStatus({kind: 'CRL', recordDer: o(vector.record), targetDer: o('target'), issuerDer: o('ca'),
      crlSignerDer: o(vector.signer), ...(vector.delta ? {deltaDer: o(vector.delta)} : {}), stateAt: c.stateAt, knownAt: c.knownAt,
      policy: {issuerSha256: c.objects.ca.sha256, sourceId, crlDistributionPoint: point, compromiseMode: 'revocation-time-only',
        crlSignerSha256: c.objects[vector.signer].sha256, ...(vector.delta ? {deltaDistributionPoint: deltaPoint} : {})},
      admittedReceipt: {recordSha256: c.objects[vector.record].sha256, observedAt: c.stateAt, sourceId},
      ...(vector.delta ? {admittedDeltaReceipt: {recordSha256: c.objects[vector.delta].sha256, observedAt: c.stateAt, sourceId}} : {})});
    assert.equal(r.status, vector.expected);
    assert.deepEqual(r.partitionDistributionPoints, [point]);
  });

// crlSignedBy selects a key with the profile parseCrl admits on the path: on the TSA paths the section 4.1 ECDSA and
// RSA profiles, on the ordinary path RSA-SHA256 only.
test('crlSignedBy uses the CRL signature profile of the path', () => {
  const tsa = load('raw-tsa-algorithms.json');
  for (const [record, key] of [['p256-crl-cessation', 'ecp256'], ['rsa384-crl-cessation', 'rsa384']]) {
    const der = Buffer.from(tsa.records[record].base64, 'base64');
    const issuer = certificate(Buffer.from(tsa.tsas[key].issuer.base64, 'base64'));
    assert.equal(crlSignedBy(der, issuer, {mlDsaIssuer: true}), true, record);
    assert.equal(crlSignedBy(der, issuer), false, record);
  }
});
