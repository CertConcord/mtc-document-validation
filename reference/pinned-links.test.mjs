import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawTimestamp} from './raw-timestamp.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessRawStatus} from './raw-status.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-pinned-links.json');
const vectors = load('raw-pinned-links-cases.json');
const t = load(corpus.timestampCorpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const o = id => b64(t.objects[id].base64);

test('pinned link corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-pinned-links-corpus-v1');
  assert.equal(vectors.format, 'original-pinned-links-cases-v1');
  for (const item of [...Object.values(corpus.issuers), ...Object.values(corpus.tsas).flatMap(x => [x.certificate, x.response]),
    ...Object.values(corpus.classic), ...Object.values(corpus.lta.signedData)]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
});

const issuerOf = name => name === 'tsa-ca' ? o('tsa-ca') : b64(corpus.issuers[name].base64);
function timestampInputs(vector) {
  const tsaDer = vector.tsa ? b64(corpus.tsas[vector.tsa].certificate.base64) : o('tsa');
  const responseDer = vector.tsa ? b64(corpus.tsas[vector.tsa].response.base64) : o('response');
  const issuerDer = issuerOf(vector.issuer);
  return {tsaDer, responseDer, issuerDer, policy: {tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer),
    policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};
}

function run(vector) {
  if (vector.format === 'response') {
    const {tsaDer, responseDer, issuerDer, policy} = timestampInputs(vector);
    const r = assessRawTimestamp({responseDer, requestDer: o('request'), coveredDer: o('document'), tsaDer, issuerDer, policy});
    return [r.decision, r.reasons[0]];
  }
  if (vector.format === 'retirement') {
    const {tsaDer, responseDer, issuerDer, policy} = timestampInputs(vector);
    const retirement = load('raw-tsa-retirement.json');
    const crlDer = b64(retirement.crls.cessation.derBase64);
    const r = assessRawTsaRetirement({responseDer, requestDer: o('request'), coveredDer: o('document'), tsaDer, issuerDer, crlDer,
      timestampPolicy: policy, sourcePolicy: {issuerSha256: policy.issuerSha256, sourceId: retirement.sourceId, scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
      admittedReceipt: {recordSha256: sha(crlDer), sourceId: retirement.sourceId, observedAt: retirement.observedAt}, knownAt: retirement.knownAt});
    return [r.decision, r.reasons[0]];
  }
  if (vector.format === 'lta') {
    // Section 6.3 as in raw-tsa-ocsp-delegated.json, the RSA TSA's issuer pinned as the variant.
    const d = load(corpus.delegatedCorpus), mlCorpus = load(d.tsas.ml.corpus);
    const rsaTsa = o('tsa'), rsaIssuer = issuerOf(vector.issuer);
    const rsa = {tsaDer: rsaTsa, issuerDer: rsaIssuer, policy: {issuerSha256: sha(rsaIssuer), tsaSha256: sha(rsaTsa),
      policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};
    const ml = {tsaDer: b64(mlCorpus.tsas[d.tsas.ml.tsa].base64), issuerDer: b64(mlCorpus.issuer.base64), policy: mlCorpus.policies[d.tsas.ml.tsa]};
    const lt = load('raw-cades-lt.json'), defaults = load('raw-cades-lt-cases.json').defaults, ca = b64(lt.certificates.ca.base64);
    const r = assessCadesMtcSignature({signedDataDer: b64(corpus.lta.signedData[vector.item].base64),
      documentDer: b64(lt.document.base64), certificateDer: b64(lt.certificates.target.base64), mtcPolicy: lt.mtcPolicy,
      // The signature timestamp keeps the issuer carried in the certificate values (section 6.2);
      // the archive RSA TSA is admitted under the pinned variant.
      timestamp: {tsaDer: rsaTsa, issuerDer: o('tsa-ca'), policy: {...rsa.policy, issuerSha256: t.objects['tsa-ca'].sha256}},
      archive: [rsa, ml], lt: {issuerDer: ca, evaluatedAt: defaults.evaluatedAt, mtcPolicy: lt.mtcPolicy,
        statusPolicy: {issuerSha256: sha(ca), sourceId: defaults.sourceId, crlDistributionPoint: lt.crlDistributionPoint,
          compromiseMode: defaults.compromiseMode}}});
    if (vector.tsaStatus) assert.deepEqual(r.archiveTimestamps.map(x => x.tsaStatus), vector.tsaStatus);
    return [r.decision, r.reason];
  }
  // The classic status path with the frozen records of raw-status-der.json.
  const frozen = load(corpus.classicCorpus), defaults = load('raw-status-cases.json').defaults;
  const obj = id => b64(frozen.objects[id].derBase64);
  const issuerDer = b64(corpus.classic[vector.issuer].base64), recordDer = obj(vector.record);
  const r = assessRawStatus({kind: vector.kind, recordDer, targetDer: obj('leaf'), issuerDer,
    responderDer: vector.responder ? b64(corpus.classic[vector.responder].base64) : undefined,
    requestDer: vector.kind === 'OCSP' ? obj('request-no-nonce') : undefined, stateAt: defaults.stateAt, knownAt: defaults.knownAt,
    policy: {issuerSha256: sha(issuerDer), sourceId: defaults.sourceId, crlDistributionPoint: defaults.crlDistributionPoint,
      compromiseMode: defaults.compromiseMode},
    admittedReceipt: {recordSha256: sha(recordDer), observedAt: defaults.receiptAt, sourceId: defaults.sourceId}});
  return [r.decision, r.reasons[0]];
}

for (const vector of vectors.cases) test(vector.id, () => {
  const [decision, reason] = run(vector);
  assert.equal(reason ?? decision, vector.expected);
  if (vector.expected.endsWith('_UNSUPPORTED')) assert.equal(decision, 'UNSUPPORTED');
  else if (/_(NAME_CONSTRAINTS|POLICY_REQUIRED)$/.test(vector.expected)) assert.equal(decision, 'REJECTED');
  // OpenSSL with user-initial-policy-set {anyPolicy} accepts exactly the accepted pairs, except
  // that it processes policyMappings, which this reference does not, and reads a TeletexString
  // outside ASCII as Latin-1, which this reference leaves unsupported.
  if (vector.format === 'response' && !['pinned-link-policy-mappings', 'pinned-link-dir-excluded-teletex-non-ascii'].includes(vector.id)) {
    const openssl = corpus.openssl[`${vector.issuer} ${vector.tsa ?? 'tsa'}`];
    assert.equal(/: OK$/.test(openssl), vector.expected === 'SIGNED_CLAIM', openssl);
  }
});
