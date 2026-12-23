import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessRawMtcStatus} from './raw-status.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-mtc-link.json');
const vectors = load('raw-mtc-link-cases.json');
const status = load(corpus.statusCorpus), rel = load(status.relative.corpus), t = load(corpus.timestampCorpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const o = id => b64(t.objects[id].base64);

test('MTC link corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-mtc-link-corpus-v1');
  assert.equal(vectors.format, 'original-mtc-link-cases-v1');
  for (const item of [...Object.values(corpus.issuers), ...Object.values(corpus.signers).flatMap(x => [x.certificate, x.bt]),
    ...Object.values(corpus.lt).map(x => x.signedData), corpus.standalone.certificate, ...Object.values(corpus.standalone.lt)]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
});

// The signer certificate: a variant of this corpus or the original relative signer.
function signer(name) {
  const cert = name ? corpus.signers[name] : status.certificates.ed25519;
  return {certificateDer: b64(cert.certificate.base64),
    relative: {policy: structuredClone(status.policies.base), landmarkPublication: b64(rel.publication.base64),
      checkpointSignatures: cert.checkpoints.map(c => ({idHex: c.idHex, message: b64(c.message), signature: b64(c.signature)})),
      subtreeConsistencyProof: Buffer.alloc(0)}};
}
const timestamp = {tsaDer: o('tsa'), issuerDer: o('tsa-ca'), policy: {tsaSha256: t.objects.tsa.sha256,
  issuerSha256: t.objects['tsa-ca'].sha256, policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};
const issuerOf = name => name ? b64(corpus.issuers[name].base64) : b64(status.issuers.ca.base64);
const statusPolicy = issuerDer => ({issuerSha256: sha(issuerDer), sourceId: status.status.sourceId,
  crlDistributionPoint: status.status.crlDistributionPoint, compromiseMode: status.status.compromiseMode});

function run(vector) {
  if (vector.format === 'bt') {
    const r = assessCadesMtcSignature({...signer(vector.signer), signedDataDer: b64(corpus.signers[vector.signer].bt.base64),
      documentDer: b64(status.document.base64), timestamp});
    return [r.decision, r.reason];
  }
  if (vector.format === 'lt') {
    const entry = corpus.lt[vector.item], issuerDer = issuerOf(entry.issuer);
    const r = assessCadesMtcSignature({...signer(entry.signer), signedDataDer: b64(entry.signedData.base64),
      documentDer: b64(status.document.base64), timestamp,
      lt: {issuerDer, evaluatedAt: status.status.evaluatedAt, statusPolicy: statusPolicy(issuerDer)}});
    return [r.decision, r.reason];
  }
  if (vector.format === 'standalone-lt' || vector.format === 'standalone-status') {
    // The standalone signer (section 3.4) under a CA representation variant.
    const issuerDer = issuerOf(vector.issuer), certificateDer = b64(corpus.standalone.certificate.base64);
    const mtcPolicy = structuredClone(corpus.standalone.policy);
    if (vector.format === 'standalone-lt') {
      const r = assessCadesMtcSignature({certificateDer, mtcPolicy, signedDataDer: b64(corpus.standalone.lt[vector.issuer].base64),
        documentDer: b64(status.document.base64), timestamp,
        lt: {issuerDer, evaluatedAt: status.status.evaluatedAt, statusPolicy: statusPolicy(issuerDer), mtcPolicy}});
      return [r.decision, r.reason];
    }
    const recordDer = b64(status.records['ocsp-good'].base64);
    const r = assessRawMtcStatus({kind: 'OCSP', recordDer, targetDer: certificateDer, issuerDer, mtcPolicy,
      stateAt: status.status.stateAt, knownAt: status.status.knownAt, policy: statusPolicy(issuerDer),
      admittedReceipt: {recordSha256: sha(recordDer), observedAt: status.status.knownAt, sourceId: status.status.sourceId}});
    return [r.decision, r.reasons[0]];
  }
  if (vector.format === 'history') {
    // Section 3.3.3 with the relative-ocsp head of raw-history-relative.json.
    const h = load(corpus.historyCorpus), cases = load('raw-history-relative-cases.json'), item = h.heads['relative-ocsp'];
    const issuerDer = issuerOf(vector.issuer), s = signer(null);
    const input = {targetDer: s.certificateDer, issuerDer, relative: s.relative, evaluatedAt: cases.defaults.evaluatedAt,
      statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:01000000000000',
        scope: 'issuer:relative-ca', sourceId: status.status.sourceId, kind: 'OCSP',
        crlDistributionPoint: status.status.crlDistributionPoint, compromiseMode: status.status.compromiseMode,
        issuerSha256: sha(issuerDer)},
      publicationPolicy: h.publicationPolicy, premises: {...cases.defaults.premises},
      resolutionHead: {entries: item.entryIds.map(id => b64(status.records[id].base64)), anchor: item.anchor,
        proof: Buffer.from(item.proofHex, 'hex'), head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
        monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}}, laterHeads: []};
    try { return [resolveStatusHistory(input).decision]; } catch (error) { if (!error.code) throw error; return [error.code]; }
  }
  // Section 3.2 for the original relative signer under a CA representation variant.
  const issuerDer = issuerOf(vector.issuer), recordDer = b64(status.records['ocsp-good'].base64), s = signer(null);
  const r = assessRawMtcStatus({kind: 'OCSP', recordDer, targetDer: s.certificateDer, issuerDer, relative: s.relative,
    stateAt: status.status.stateAt, knownAt: status.status.knownAt, policy: statusPolicy(issuerDer),
    admittedReceipt: {recordSha256: sha(recordDer), observedAt: status.status.knownAt, sourceId: status.status.sourceId}});
  return [r.decision, r.reasons[0]];
}

for (const vector of vectors.cases) test(vector.id, () => {
  const [decision, reason] = run(vector);
  assert.equal(reason ?? decision, vector.expected);
});
