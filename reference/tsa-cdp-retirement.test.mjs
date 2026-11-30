import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-tsa-cdp-retirement.json');
const vectors = load('raw-tsa-cdp-retirement-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const issuerDer = b64(load(corpus.issuer.corpus).objects[corpus.issuer.id].base64);
const requestDer = b64(corpus.request.base64), coveredDer = b64(corpus.covered.base64);
// The no-CDP TSA of section 4.1 with its signed initial response and cessation CRL.
const coherent = load('coherent-document-evidence.json');
const noCdpCrl = load('raw-tsa-retirement.json').crls.cessation;
const noCdp = {responseDer: b64(coherent.timestamp.objects.response.derBase64),
  requestDer: b64(coherent.timestamp.objects.request.derBase64),
  coveredDer: b64(coherent.original_core.objects.signature.base64),
  tsaDer: b64(coherent.timestamp.objects.tsa.derBase64), timestampPolicy: coherent.timestamp.policy,
  crlDer: b64(noCdpCrl.derBase64)};

test('CDP TSA corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-tsa-cdp-retirement-corpus-v1');
  assert.equal(vectors.format, 'original-tsa-cdp-retirement-cases-v1');
  const items = [corpus.request, corpus.covered, corpus.ocsp, ...Object.values(corpus.crls),
    ...Object.values(corpus.tsas).flatMap(t => [t.certificate, t.response])];
  for (const item of items) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
});

for (const vector of vectors.cases) test(vector.id, () => {
  let input;
  if (vector.tsa === 'no-cdp') {
    input = {...noCdp, issuerDer};
  } else {
    const t = corpus.tsas[vector.tsa];
    input = {responseDer: b64(t.response.base64), requestDer, coveredDer, tsaDer: b64(t.certificate.base64),
      issuerDer, timestampPolicy: t.policy, crlDer: b64(corpus.crls[vector.crl]?.base64 ?? '')};
  }
  const sourcePolicy = {issuerSha256: sha(issuerDer), sourceId: corpus.sourceId,
    scope: 'DIRECT_ISSUER_COMPLETE_CDP', crlDistributionPoint: corpus.distributionPoint};
  switch (vector.mutation) {
    case 'other-uri': sourcePolicy.crlDistributionPoint = 'http://crl.tsa.example/other.crl'; break;
    // draft-63: the second mirror the certificate lists.
    case 'second-uri': sourcePolicy.crlDistributionPoint = 'http://crl2.tsa.example/fixture-tsa-ca.crl'; break;
    case 'no-cdp-scope': sourcePolicy.scope = 'DIRECT_ISSUER_COMPLETE_NO_CDP'; delete sourcePolicy.crlDistributionPoint; break;
    case 'no-policy-uri': delete sourcePolicy.crlDistributionPoint; break;
    case 'ocsp':
      delete input.crlDer; input.ocspDer = b64(corpus.ocsp.base64);
      sourcePolicy.scope = 'DIRECT_ISSUER_OCSP'; delete sourcePolicy.crlDistributionPoint; break;
  }
  const record = input.ocspDer ?? input.crlDer;
  const knownAt = vector.tsa === 'no-cdp' ? load('raw-tsa-retirement.json').knownAt : corpus.knownAt;
  const observedAt = vector.tsa === 'no-cdp' ? load('raw-tsa-retirement.json').observedAt : corpus.observedAt;
  let code;
  try {
    const result = assessRawTsaRetirement({...input, sourcePolicy,
      admittedReceipt: {recordSha256: sha(record), sourceId: corpus.sourceId, observedAt}, knownAt});
    code = result.reasons[0] ?? result.decision;
    assert.ok(!Object.hasOwn(result, 'VALID'));
    if (vector.mutation !== 'ocsp' && result.revocationTime !== undefined)
      // The admitted mirror is the one reported (draft-63).
      assert.equal(result.distributionPoint, vector.mutation === 'second-uri' ? sourcePolicy.crlDistributionPoint : corpus.distributionPoint);
  } catch (error) {
    if (!error.code) throw error;
    code = error.code;
  }
  assert.equal(code, vector.expected);
});
