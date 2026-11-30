import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawStatus} from './raw-status.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-delta-crl.json');
const vectors = load('raw-delta-crl-cases.json');
const frozen = load(corpus.classicCorpus), defaults = load('raw-status-cases.json').defaults;
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const obj = id => b64(frozen.objects[id].derBase64);
// deltaPoint null: the policy names no delta distribution point.
const point = (vector, fallback) => vector.deltaPoint === null ? {}
  : {deltaDistributionPoint: vector.deltaPoint ?? fallback};
const crl = ref => ref.startsWith('frozen:') ? obj(ref.slice(7)) : b64(corpus.crls[ref].base64);

test('delta CRL corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-delta-crl-corpus-v1');
  assert.equal(vectors.format, 'original-delta-crl-cases-v1');
  for (const item of [...Object.values(corpus.leaves), ...Object.values(corpus.crls), corpus.tsa.certificate, corpus.tsa.response,
    ...Object.values(corpus.tsa.crls)]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
});

function retirement(vector) {
  const x = corpus.tsa, t = load('raw-timestamp-der.json'), issuerDer = b64(t.objects['tsa-ca'].base64);
  const crlDer = b64(x.crls.base.base64), deltaCrlDer = vector.delta ? b64(x.crls[vector.delta].base64) : undefined;
  const receipt = der => ({recordSha256: sha(der), sourceId: x.sourceId, observedAt: x.observedAt});
  const r = assessRawTsaRetirement({responseDer: b64(x.response.base64), requestDer: b64(x.request.base64), coveredDer: b64(x.covered.base64),
    tsaDer: b64(x.certificate.base64), issuerDer, timestampPolicy: x.policy, crlDer,
    sourcePolicy: {issuerSha256: sha(issuerDer), sourceId: x.sourceId, scope: 'DIRECT_ISSUER_COMPLETE_CDP', crlDistributionPoint: x.distributionPoint,
      ...(deltaCrlDer ? point(vector, x.deltaDistributionPoint) : {})},
    admittedReceipt: receipt(crlDer), ...(deltaCrlDer ? {deltaCrlDer, admittedDeltaReceipt: receipt(deltaCrlDer)} : {}), knownAt: x.knownAt});
  return r.reasons[0] ?? r.decision;
}

for (const vector of vectors.cases) test(vector.id, () => {
  if (vector.format === 'retirement') {
    assert.equal(retirement(vector), vector.expected);
    return;
  }
  const issuerDer = obj('ca'), recordDer = crl(vector.base);
  const targetDer = vector.leaf === 'frozen' ? obj('leaf') : b64(corpus.leaves[vector.leaf].base64);
  const deltaDer = vector.delta ? crl(vector.delta) : undefined;
  const receipt = der => ({recordSha256: sha(der), observedAt: corpus.observedAt, sourceId: defaults.sourceId});
  const r = assessRawStatus({kind: 'CRL', recordDer, targetDer, issuerDer, stateAt: corpus.stateAt, knownAt: corpus.knownAt,
    policy: {issuerSha256: sha(issuerDer), sourceId: defaults.sourceId, crlDistributionPoint: corpus.distributionPoint,
      compromiseMode: defaults.compromiseMode, ...(deltaDer ? point(vector, corpus.deltaDistributionPoint) : {})},
    admittedReceipt: receipt(recordDer), ...(deltaDer ? {deltaDer, admittedDeltaReceipt: receipt(deltaDer)} : {})});
  assert.equal(r.reasons[0] ?? r.decision, vector.expected);
  if (deltaDer && ['GOOD', 'REVOKED'].includes(r.decision)) {
    assert.equal(r.deltaSha256, sha(deltaDer));
    assert.equal(r.recordSha256, sha(recordDer));
    assert.equal(r.deltaDistributionPoint, corpus.deltaDistributionPoint);
  }
});
