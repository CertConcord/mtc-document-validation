import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {certificate} from './cert-der.mjs';
import {parseCrl} from './crl-der.mjs';
import {children, one, raw} from './der.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-archive-tsa-cdp.json');
const vectors = load('raw-archive-tsa-cdp-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const rsaCorpus = load(corpus.tsas.issuer.corpus), mlCorpus = load(corpus.tsas.ml.corpus);
const rsaTsa = b64(rsaCorpus.objects.tsa.base64), rsaIssuer = b64(rsaCorpus.objects[corpus.tsas.issuer.id].base64);
const rsa = {tsaDer: rsaTsa, issuerDer: rsaIssuer, policy: {issuerSha256: sha(rsaIssuer), tsaSha256: sha(rsaTsa),
  policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};
const ml = {tsaDer: b64(mlCorpus.tsas[corpus.tsas.ml.tsa].base64), issuerDer: b64(mlCorpus.issuer.base64),
  policy: mlCorpus.policies[corpus.tsas.ml.tsa]};
const cadesLt = load(corpus.cades.baseSignedData.corpus);
const defaults = load('raw-cades-lt-cases.json').defaults;
const ca = b64(cadesLt.certificates.ca.base64);
const lt = {issuerDer: ca, evaluatedAt: defaults.evaluatedAt, mtcPolicy: cadesLt.mtcPolicy,
  statusPolicy: {issuerSha256: sha(ca), sourceId: defaults.sourceId, crlDistributionPoint: cadesLt.crlDistributionPoint,
    compromiseMode: defaults.compromiseMode}};
// The archive TSA with a CRL distribution point, admitted under its exact certificate.
const cdpTsa = name => {
  const tsaDer = b64(corpus.tsas.cdp[name].base64);
  return {tsaDer, issuerDer: rsaIssuer, policy: {tsaSha256: sha(tsaDer), issuerSha256: sha(rsaIssuer),
    policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};
};
const label = s => s.tsaStatus + (s.coveredBy === undefined ? '' : '>' + s.coveredBy);

test('archive TSA CDP corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-archive-tsa-cdp-corpus-v1');
  assert.equal(vectors.format, 'original-archive-tsa-cdp-cases-v1');
  for (const item of [...Object.values(corpus.cades.signedData), ...Object.values(corpus.tsas.cdp)]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
});

for (const vector of vectors.cases) test(vector.id, () => {
  const result = assessCadesMtcSignature({signedDataDer: b64(corpus.cades.signedData[vector.item].base64),
    documentDer: b64(cadesLt.document.base64), certificateDer: b64(cadesLt.certificates.target.base64),
    mtcPolicy: cadesLt.mtcPolicy, timestamp: rsa, lt, archive: [cdpTsa(vector.tsa), ml]});
  assert.equal(result.reason ?? result.decision, vector.expected);
  assert.ok(!Object.hasOwn(result, 'VALID'));
  if (vector.tsaStatus) assert.deepEqual(result.archiveTimestamps.map(label), vector.tsaStatus);
});

test('ignoreTargetDistributionPoint defaults off: other callers keep the CDP scope rule', () => {
  // draft-63: two mirror distribution points are in scope; the rule still lists them for matching.
  const cms = b64(corpus.cades.signedData['lta-cdp-two-points-revoked'].base64);
  const sd = children(children(children(one(cms, 0x30))[1])[0]);
  const target = certificate(b64(corpus.tsas.cdp.twouri.base64)), issuer = certificate(rsaIssuer);
  const crls = children(sd[4]).map(n => Buffer.from(raw(n))).filter(der => {
    try { return parseCrl({recordDer: der, target, issuer, allowNoDistributionPoint: true,
      ignoreTargetDistributionPoint: true}).status === 'REVOKED'; } catch { return false; }
  });
  assert.equal(crls.length, 1);
  assert.deepEqual(parseCrl({recordDer: crls[0], target, issuer, allowNoDistributionPoint: true}).distributionPoints,
    ['http://crl.tsa.example/fixture-tsa-ca.crl', 'http://crl2.tsa.example/fixture-tsa-ca.crl']);
  const reasons = certificate(b64(corpus.tsas.cdp.reasons.base64));
  assert.throws(() => parseCrl({recordDer: crls[0], target: reasons, issuer, allowNoDistributionPoint: true}),
    {code: 'CRL_DISTRIBUTION_SCOPE_UNSUPPORTED'});
});
