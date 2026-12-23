import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessRawMtcStatus} from './raw-status.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-mldsa65.json');
const vectors = load('raw-mldsa65-cases.json');
const status = load(corpus.statusCorpus), rel = load(status.relative.corpus), t = load(corpus.timestampCorpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const o = id => b64(t.objects[id].base64);

test('ML-DSA-65 corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-mldsa65-corpus-v1');
  assert.equal(vectors.format, 'original-mldsa65-cases-v1');
  for (const item of [corpus.relative.certificate, corpus.relative.signedData, corpus.direct.caRepresentation,
    corpus.direct.certificate, ...Object.values(corpus.direct.records), ...Object.values(corpus.relative.pdfs),
    ...Object.values(corpus.archive.signedData)]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
  for (const item of Object.values(corpus.relative.jws)) assert.equal(sha(Buffer.from(item.json, 'utf8')), item.sha256);
});

function run(vector) {
  if (vector.format.startsWith('relative-')) {
    const cert = corpus.relative;
    const issuerDer = b64(status.issuers.ca.base64);
    const common = {certificateDer: b64(cert.certificate.base64),
      relative: {policy: structuredClone(status.policies.base), landmarkPublication: b64(rel.publication.base64),
        checkpointSignatures: cert.checkpoints.map(c => ({idHex: c.idHex, message: b64(c.message), signature: b64(c.signature)})),
        subtreeConsistencyProof: Buffer.alloc(0)},
      timestamp: {tsaDer: o('tsa'), issuerDer: o('tsa-ca'), policy: {tsaSha256: t.objects.tsa.sha256,
        issuerSha256: t.objects['tsa-ca'].sha256, policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}},
      lt: {issuerDer, evaluatedAt: status.status.evaluatedAt, statusPolicy: {issuerSha256: sha(issuerDer),
        sourceId: status.status.sourceId, crlDistributionPoint: status.status.crlDistributionPoint, compromiseMode: status.status.compromiseMode}}};
    if (vector.format === 'relative-jades' || (vector.format === 'relative-pades' && !vector.lt)) delete common.lt;
    const r = vector.format === 'relative-pades' ? assessPadesMtcSignature({...common, pdfBytes: b64(cert.pdfs[vector.item].base64)})
      : vector.format === 'relative-jades' ? assessJadesMtcSignature({...common, jwsJson: cert.jws[vector.item].json})
      : assessCadesMtcSignature({...common, signedDataDer: b64(cert.signedData.base64), documentDer: b64(status.document.base64)});
    return [r.decision, r.reason];
  }
  if (vector.format === 'archive') {
    // Section 6.3: the RSA TSA of raw-timestamp-der.json and the ML-DSA-65 TSA admitted for archive timestamps.
    const a = corpus.archive, lt = load(a.corpus), defaults = load('raw-cades-lt-cases.json').defaults, ca = b64(lt.certificates.ca.base64);
    const t65 = load(a.timestampCorpus), ml = load(t65.timestampCorpus);
    const rsa = {tsaDer: o('tsa'), issuerDer: o('tsa-ca'), policy: {tsaSha256: t.objects.tsa.sha256,
      issuerSha256: t.objects['tsa-ca'].sha256, policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};
    const ml65 = {tsaDer: b64(t65.tsa.base64), issuerDer: b64(ml.issuer.base64), policy: structuredClone(t65.policy)};
    const r = assessCadesMtcSignature({signedDataDer: b64(a.signedData[vector.item].base64), documentDer: b64(lt.document.base64),
      certificateDer: b64(lt.certificates.target.base64), mtcPolicy: lt.mtcPolicy, timestamp: rsa, archive: [rsa, ml65],
      lt: {issuerDer: ca, evaluatedAt: defaults.evaluatedAt, mtcPolicy: lt.mtcPolicy, statusPolicy: {issuerSha256: sha(ca),
        sourceId: defaults.sourceId, crlDistributionPoint: lt.crlDistributionPoint, compromiseMode: defaults.compromiseMode}}});
    return [r.decision, r.reason];
  }
  // Section 3.2 with the direct ML-DSA-65 MTC CA.
  const d = corpus.direct, recordDer = b64(d.records[vector.record].base64), issuerDer = b64(d.caRepresentation.base64);
  const r = assessRawMtcStatus({kind: vector.kind, recordDer, targetDer: b64(d.certificate.base64), issuerDer,
    mtcPolicy: structuredClone(d.policy), stateAt: status.status.stateAt, knownAt: status.status.knownAt,
    policy: {issuerSha256: sha(issuerDer), sourceId: status.status.sourceId, crlDistributionPoint: status.status.crlDistributionPoint,
      compromiseMode: status.status.compromiseMode},
    admittedReceipt: {recordSha256: sha(recordDer), observedAt: status.status.knownAt, sourceId: status.status.sourceId}});
  return [r.decision, r.reasons[0]];
}

for (const vector of vectors.cases) test(vector.id, () => {
  const [decision, reason] = run(vector);
  assert.equal(reason ?? decision, vector.expected);
});
