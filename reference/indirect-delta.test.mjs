import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcStatus, assessRawStatus} from './raw-status.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const exact = (corpus, format, vectors, cases) => {
  assert.equal(corpus.format, format);
  assert.equal(vectors.format, cases);
  for (const [id, item] of Object.entries(corpus.objects)) {
    const der = Buffer.from(item.derBase64, 'base64');
    assert.equal(der.length, item.bytes, id);
    assert.equal(sha(der), item.sha256, id);
  }
};
const check = (vector, result) => {
  if (['GOOD', 'REVOKED'].includes(vector.expected)) {
    assert.equal(result.status, vector.expected);
    assert.deepEqual(result.reasons, []);
  } else {
    assert.equal(result.decision, vector.expected);
    assert.equal(result.reasons[0], vector.reason);
  }
};

// Draft 96: delta CRLs of an indirect CRL issuer, each CRL read under the draft-85 rules, entries identified by serial
// and attributed issuer, combined under the draft-66 rules.
const ordinary = load('raw-indirect-delta.json'), ordinaryCases = load('raw-indirect-delta-cases.json');
test('indirect delta corpus records exact bytes', () => {
  exact(ordinary, 'original-indirect-delta-der-v1', ordinaryCases, 'original-indirect-delta-cases-v1');
  assert.equal(ordinary.objects.ca.sha256, load('raw-status-der.json').objects.ca.sha256);
});
for (const vector of ordinaryCases.cases) test(vector.id, () => {
  const d = id => Buffer.from(ordinary.objects[id].derBase64, 'base64');
  const sourceId = 'indirect-delta-source';
  const receipt = id => ({recordSha256: ordinary.objects[id].sha256, observedAt: ordinary.stateAt, sourceId});
  check(vector, assessRawStatus({kind: 'CRL', recordDer: d(vector.record), deltaDer: d(vector.delta), targetDer: d('target'), issuerDer: d('ca'),
    crlIssuerDer: d('crl-issuer'), ...(vector.signer ? {crlIssuerSignerDer: d(vector.signer)} : {}),
    stateAt: ordinary.stateAt, knownAt: ordinary.knownAt,
    policy: {issuerSha256: ordinary.objects.ca.sha256, sourceId, crlDistributionPoint: ordinary.distributionPoint,
      deltaDistributionPoint: ordinary.deltaDistributionPoint, compromiseMode: 'revocation-time-only',
      crlIssuerSha256: ordinary.objects['crl-issuer'].sha256, ...(vector.signer ? {crlIssuerSignerSha256: ordinary.objects[vector.signer].sha256} : {})},
    admittedReceipt: receipt(vector.record), admittedDeltaReceipt: receipt(vector.delta)}));
});

// The same for an MTC CA's indirect CRL issuer, proven as its delegate; and a target-issuer OCSP signer on the MTC path.
const mtc = load('raw-mtc-indirect-delta.json'), mtcCases = load('raw-mtc-indirect-delta-cases.json');
test('MTC indirect delta corpus records exact bytes', () => {
  exact(mtc, 'original-mtc-indirect-delta-der-v1', mtcCases, 'original-mtc-indirect-delta-cases-v1');
});
for (const vector of mtcCases.cases) test(vector.id, () => {
  const d = id => Buffer.from(mtc.objects[id].derBase64, 'base64');
  const sourceId = 'mtc-indirect-delta-source';
  const receipt = id => ({recordSha256: mtc.objects[id].sha256, observedAt: mtc.receiptAt, sourceId});
  check(vector, assessRawMtcStatus({kind: vector.kind, recordDer: d(vector.record), targetDer: d('target-standalone'), issuerDer: d('ca'),
    ...(vector.crlIssuer ? {crlIssuerDer: d(vector.crlIssuer)} : {}),
    ...(vector.delta ? {deltaDer: d(vector.delta), admittedDeltaReceipt: receipt(vector.delta)} : {}),
    ...(vector.signer ? {crlIssuerSignerDer: d(vector.signer)} : {}), ...(vector.ocspSigner ? {ocspSignerDer: d(vector.ocspSigner)} : {}),
    stateAt: mtc.stateAt, knownAt: mtc.knownAt,
    policy: {issuerSha256: mtc.objects.ca.sha256, sourceId, compromiseMode: 'revocation-time-only',
      ...(vector.kind === 'CRL' ? {crlDistributionPoint: mtc.distributionPoint} : {}),
      ...(vector.delta ? {deltaDistributionPoint: mtc.deltaDistributionPoint} : {}),
      ...(vector.crlIssuer ? {crlIssuerSha256: mtc.objects[vector.crlIssuer].sha256} : {}),
      ...(vector.signer ? {crlIssuerSignerSha256: mtc.objects[vector.signer].sha256} : {}),
      ...(vector.ocspSigner ? {ocspSignerSha256: mtc.objects[vector.ocspSigner].sha256} : {})},
    admittedReceipt: receipt(vector.record), mtcPolicy: structuredClone(mtc.inputs.standalonePolicy)}));
});
