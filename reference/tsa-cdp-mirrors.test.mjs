import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-tsa-cdp-mirrors.json');
const vectors = load('raw-tsa-cdp-mirrors-cases.json');
const t = load(corpus.timestampCorpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

test('TSA CDP mirror corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-tsa-cdp-mirrors-corpus-v1');
  assert.equal(vectors.format, 'original-tsa-cdp-mirrors-cases-v1');
  for (const item of [corpus.request, corpus.covered, ...Object.values(corpus.tsas).flatMap(x => [x.certificate, x.response]),
    ...Object.values(corpus.crls)]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
});

for (const vector of vectors.cases) test(vector.id, () => {
  const tsa = corpus.tsas[vector.tsa], issuerDer = b64(t.objects['tsa-ca'].base64), crlDer = b64(corpus.crls[vector.tsa].base64);
  const r = assessRawTsaRetirement({responseDer: b64(tsa.response.base64), requestDer: b64(corpus.request.base64),
    coveredDer: b64(corpus.covered.base64), tsaDer: b64(tsa.certificate.base64), issuerDer, timestampPolicy: tsa.policy, crlDer,
    sourcePolicy: {issuerSha256: sha(issuerDer), sourceId: corpus.sourceId, scope: 'DIRECT_ISSUER_COMPLETE_CDP',
      crlDistributionPoint: corpus.distributionPoint},
    admittedReceipt: {recordSha256: sha(crlDer), sourceId: corpus.sourceId, observedAt: corpus.observedAt}, knownAt: corpus.knownAt});
  assert.equal(r.reasons[0] ?? r.decision, vector.expected);
  if (r.decision === 'BOUNDED_PRE_REVOCATION_CLAIM') assert.equal(r.distributionPoint, corpus.distributionPoint);
});
