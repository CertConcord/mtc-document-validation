import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawStatus} from './raw-status.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-indirect-rollover.json');
const vectors = load('raw-indirect-rollover-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64');
const sourceId = 'indirect-rollover-source';
const input = (vector, extra = {}) => ({kind: 'CRL', recordDer: d(vector.record), targetDer: d('target'), issuerDer: d('ca'),
  crlIssuerDer: d('crl-issuer'), ...(vector.signer ? {[`${vector.role ?? 'crlIssuerSigner'}Der`]: d(vector.signer)} : {}),
  stateAt: corpus.stateAt, knownAt: corpus.knownAt,
  policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, crlDistributionPoint: corpus.distributionPoint, compromiseMode: 'revocation-time-only',
    crlIssuerSha256: corpus.objects['crl-issuer'].sha256,
    ...(vector.signer ? {[`${vector.role ?? 'crlIssuerSigner'}Sha256`]: corpus.objects[vector.admitted ?? vector.signer].sha256} : {})},
  admittedReceipt: {recordSha256: corpus.objects[vector.record].sha256, observedAt: corpus.stateAt, sourceId}, ...extra});

test('indirect rollover corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-indirect-rollover-der-v1');
  assert.equal(vectors.format, 'original-indirect-rollover-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
  assert.equal(corpus.objects.ca.sha256, load('raw-status-der.json').objects.ca.sha256);
});

// Draft 94: an indirect CRL issuer's new key, crlIssuerSignerDer; crlSignerDer keeps the target issuer's role.
for (const vector of vectors.cases) test(vector.id, () => {
  const result = assessRawStatus(input(vector));
  if (['GOOD', 'REVOKED'].includes(vector.expected)) {
    assert.equal(result.status, vector.expected);
    assert.deepEqual(result.reasons, []);
  } else {
    assert.equal(result.decision, vector.expected);
    assert.equal(result.reasons[0], vector.reason);
  }
});

test('crlIssuerSignerDer requires crlIssuerDer', () => {
  const vector = vectors.cases.find(x => x.id === 'indirect-rollover-new-key-good');
  assert.throws(() => assessRawStatus(input(vector, {crlIssuerDer: undefined})), {code: 'RAW_STATUS_INPUT'});
});
