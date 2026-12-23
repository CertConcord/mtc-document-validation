import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawTimestamp} from './raw-timestamp.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessRawMtcStatus, assessRawStatus} from './raw-status.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-tsa-critical.json');
const vectors = load('raw-tsa-critical-cases.json');
const t = load(corpus.timestampCorpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const o = id => b64(t.objects[id].base64);

test('critical extension corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-tsa-critical-corpus-v1');
  assert.equal(vectors.format, 'original-tsa-critical-cases-v1');
  for (const item of [...Object.values(corpus.tsa).flatMap(x => [x.certificate, x.response]), ...Object.values(corpus.issuers),
    ...Object.values(corpus.retirementOcsps), ...Object.values(corpus.lta.signedData), ...Object.values(corpus.mtcIssuers),
    ...Object.values(corpus.classic)]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
});

// The TSA certificate and response of a TSA variant, or the original ones; the original issuer
// or an issuer variant. The policy pins whichever pair is used.
function inputs(vector) {
  const tsaDer = vector.tsa ? b64(corpus.tsa[vector.tsa].certificate.base64) : o('tsa');
  const responseDer = vector.tsa ? b64(corpus.tsa[vector.tsa].response.base64) : o('response');
  const issuerDer = vector.issuer ? b64(corpus.issuers[vector.issuer].base64) : o('tsa-ca');
  const policy = {tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000};
  return {tsaDer, responseDer, issuerDer, policy};
}

function relativeInput(status) {
  const rel = load(status.relative.corpus), cert = status.certificates.ed25519;
  return {cert, relative: {policy: structuredClone(status.policies.base), landmarkPublication: b64(rel.publication.base64),
    checkpointSignatures: cert.checkpoints.map(c => ({idHex: c.idHex, message: b64(c.message), signature: b64(c.signature)})),
    subtreeConsistencyProof: Buffer.alloc(0)}};
}

function run(vector) {
  if (vector.format === 'response' || vector.format === 'retirement' || vector.format === 'cades') {
    const {tsaDer, responseDer, issuerDer, policy} = inputs(vector);
    if (vector.format === 'response') {
      const r = assessRawTimestamp({responseDer, requestDer: o('request'), coveredDer: o('document'), tsaDer, issuerDer, policy});
      return [r.decision, r.reasons[0]];
    }
    if (vector.format === 'retirement') {
      const retirement = load('raw-tsa-retirement.json');
      const crlDer = b64(retirement.crls.cessation.derBase64);
      const r = assessRawTsaRetirement({responseDer, requestDer: o('request'), coveredDer: o('document'), tsaDer, issuerDer, crlDer,
        timestampPolicy: policy,
        sourcePolicy: {issuerSha256: policy.issuerSha256, sourceId: retirement.sourceId, scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
        admittedReceipt: {recordSha256: sha(crlDer), sourceId: retirement.sourceId, observedAt: retirement.observedAt},
        knownAt: retirement.knownAt});
      return [r.decision, r.reasons[0]];
    }
    // A CAdES B-T of raw-declared-accuracy.json, its signature timestamp from the original TSA.
    const cades = load(corpus.cadesCorpus), status = load(corpus.statusCorpus);
    const {cert, relative} = relativeInput(status);
    const r = assessCadesMtcSignature({signedDataDer: b64(cades.signedData['cades-bt-with-accuracy'].base64),
      documentDer: b64(status.document.base64), certificateDer: b64(cert.certificate.base64), relative,
      timestamp: {tsaDer, issuerDer, policy}});
    return [r.decision, r.reason];
  }
  if (vector.format === 'retirement-ocsp') {
    // Section 4.3 through a delegated responder, as in raw-retirement-ocsp.json token rsa.
    const ro = load(corpus.retirementOcspCorpus), tok = ro.tokens.rsa, coherent = load(tok.corpus);
    const objects = coherent.timestamp.objects;
    const ocspDer = b64(corpus.retirementOcsps[vector.ocsp].base64), issuerDer = b64(objects.issuer.derBase64);
    const r = assessRawTsaRetirement({responseDer: b64(objects.response.derBase64), requestDer: b64(objects.request.derBase64),
      coveredDer: b64(coherent.original_core.objects.signature.base64), tsaDer: b64(objects.tsa.derBase64), issuerDer,
      timestampPolicy: coherent.timestamp.policy, ocspDer,
      sourcePolicy: {issuerSha256: sha(issuerDer), sourceId: tok.sourceId, scope: 'DIRECT_ISSUER_OCSP'},
      admittedReceipt: {recordSha256: sha(ocspDer), sourceId: tok.sourceId, observedAt: tok.observedAt}, knownAt: tok.knownAt});
    return [r.decision, r.reasons[0]];
  }
  if (vector.format === 'lta') {
    // Section 6.3 with the archive chain of raw-tsa-ocsp-delegated.json.
    const d = load(corpus.delegatedCorpus), rsaCorpus = load(d.tsas.rsa.corpus), mlCorpus = load(d.tsas.ml.corpus);
    const rsaTsa = b64(rsaCorpus.objects[d.tsas.rsa.tsa].base64), rsaIssuer = b64(rsaCorpus.objects[d.tsas.rsa.issuer].base64);
    const rsa = {tsaDer: rsaTsa, issuerDer: rsaIssuer, policy: {issuerSha256: sha(rsaIssuer), tsaSha256: sha(rsaTsa),
      policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};
    const ml = {tsaDer: b64(mlCorpus.tsas[d.tsas.ml.tsa].base64), issuerDer: b64(mlCorpus.issuer.base64), policy: mlCorpus.policies[d.tsas.ml.tsa]};
    const lt = load('raw-cades-lt.json'), defaults = load('raw-cades-lt-cases.json').defaults, ca = b64(lt.certificates.ca.base64);
    const r = assessCadesMtcSignature({signedDataDer: b64(corpus.lta.signedData[vector.item].base64),
      documentDer: b64(lt.document.base64), certificateDer: b64(lt.certificates.target.base64), mtcPolicy: lt.mtcPolicy,
      timestamp: rsa, archive: [rsa, ml], lt: {issuerDer: ca, evaluatedAt: defaults.evaluatedAt, mtcPolicy: lt.mtcPolicy,
        statusPolicy: {issuerSha256: sha(ca), sourceId: defaults.sourceId, crlDistributionPoint: lt.crlDistributionPoint,
          compromiseMode: defaults.compromiseMode}}});
    if (vector.tsaStatus) assert.deepEqual(r.archiveTimestamps.map(x => x.tsaStatus), vector.tsaStatus);
    return [r.decision, r.reason];
  }
  if (vector.format === 'mtc-status') {
    // Section 3.2 with the landmark-relative chain and its ocsp-good record.
    const status = load(corpus.statusCorpus), {cert, relative} = relativeInput(status);
    const issuerDer = b64(corpus.mtcIssuers[vector.issuer].base64), recordDer = b64(status.records['ocsp-good'].base64);
    const r = assessRawMtcStatus({kind: 'OCSP', recordDer, targetDer: b64(cert.certificate.base64), issuerDer, relative,
      stateAt: status.status.stateAt, knownAt: status.status.knownAt,
      policy: {issuerSha256: sha(issuerDer), sourceId: status.status.sourceId,
        crlDistributionPoint: status.status.crlDistributionPoint, compromiseMode: status.status.compromiseMode},
      admittedReceipt: {recordSha256: sha(recordDer), observedAt: status.status.knownAt, sourceId: status.status.sourceId}});
    return [r.decision, r.reasons[0]];
  }
  // The classic status path with the frozen records of raw-status-der.json.
  const frozen = load(corpus.classicCorpus), defaults = load('raw-status-cases.json').defaults;
  const obj = id => b64(frozen.objects[id].derBase64);
  const issuerDer = vector.issuer ? b64(corpus.classic[vector.issuer].base64) : obj('ca');
  const recordDer = obj(vector.record);
  const r = assessRawStatus({kind: vector.kind, recordDer, targetDer: obj('leaf'), issuerDer,
    responderDer: vector.responder ? b64(corpus.classic[vector.responder].base64) : undefined,
    requestDer: vector.kind === 'OCSP' ? obj('request-no-nonce') : undefined,
    stateAt: defaults.stateAt, knownAt: defaults.knownAt,
    policy: {issuerSha256: sha(issuerDer), sourceId: defaults.sourceId, crlDistributionPoint: defaults.crlDistributionPoint,
      compromiseMode: defaults.compromiseMode},
    admittedReceipt: {recordSha256: sha(recordDer), observedAt: defaults.receiptAt, sourceId: defaults.sourceId}});
  return [r.decision, r.reasons[0]];
}

for (const vector of vectors.cases) test(vector.id, () => {
  const [decision, reason] = run(vector);
  assert.equal(reason ?? decision, vector.expected);
  // A certificate the validator cannot interpret proves nothing either way.
  if (vector.expected.endsWith('_CRITICAL_EXTENSION_UNSUPPORTED')) assert.equal(decision, 'UNSUPPORTED');
});
