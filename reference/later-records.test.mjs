import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-later-records.json');
const vectors = load('raw-later-records-cases.json');
const status = load(corpus.statusCorpus);
const rel = load(status.relative.corpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const tsa = load(status.timestampPolicy.corpus);
const tsaDer = b64(tsa.objects.tsa.base64), tsaIssuer = b64(tsa.objects['tsa-ca'].base64);
const timestamp = {tsaDer, issuerDer: tsaIssuer, policy: {tsaSha256: sha(tsaDer), issuerSha256: sha(tsaIssuer),
  policyOid: status.timestampPolicy.policyOid, maxAccuracyMicros: status.timestampPolicy.maxAccuracyMicros}};
const cert = status.certificates.ed25519;
const issuerDer = b64(status.issuers.ca.base64);

test('later-record corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-later-records-corpus-v1');
  assert.equal(vectors.format, 'original-later-records-cases-v1');
  for (const item of [...Object.values(corpus.cades.signedData), ...Object.values(corpus.pdfs), corpus.standalone.certificate]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
  for (const item of [...Object.values(corpus.jws), ...Object.values(corpus.protected.jws)])
    assert.equal(sha(Buffer.from(item.json, 'utf8')), item.sha256);
  for (const item of Object.values(corpus.protected.signedData)) assert.equal(sha(b64(item.base64)), item.sha256);
});

// Protected-record controls: the offending record is second in the records list.
function protectedCase(vector) {
  if (vector.format === 'protected-jades') {
    const jades = load(corpus.protected.jadesCorpus), d = load('raw-jades-cases.json').defaults;
    const t = load(jades.timestampPolicy.corpus), der = id => b64(t.objects[id].base64);
    const tsa = der(jades.timestampPolicy.tsa), tsaCa = der(jades.timestampPolicy.issuer), ca = b64(jades.certificates.ca.base64);
    const r = assessJadesMtcSignature({jwsJson: corpus.protected.jws[vector.item].json, certificateDer: b64(jades.certificates.target.base64),
      mtcPolicy: jades.mtcPolicy, timestamp: {tsaDer: tsa, issuerDer: tsaCa, policy: {issuerSha256: sha(tsaCa), tsaSha256: sha(tsa),
        policyOid: jades.timestampPolicy.policyOid, maxAccuracyMicros: jades.timestampPolicy.maxAccuracyMicros}},
      lt: {issuerDer: ca, evaluatedAt: d.evaluatedAt, mtcPolicy: jades.mtcPolicy, statusPolicy: {issuerSha256: sha(ca),
        sourceId: d.sourceId, crlDistributionPoint: jades.crlDistributionPoint, compromiseMode: d.compromiseMode}}});
    return r.reason ?? r.decision;
  }
  const r = assessCadesMtcSignature({signedDataDer: b64(corpus.protected.signedData[vector.item].base64),
    documentDer: b64(status.document.base64), certificateDer: b64(cert.certificate.base64),
    relative: {policy: structuredClone(status.policies.base), landmarkPublication: b64(rel.publication.base64),
      checkpointSignatures: cert.checkpoints.map(c => ({idHex: c.idHex, message: b64(c.message), signature: b64(c.signature)})),
      subtreeConsistencyProof: Buffer.alloc(0)}, timestamp,
    lt: {issuerDer, evaluatedAt: status.status.evaluatedAt, statusPolicy: {issuerSha256: sha(issuerDer),
      sourceId: status.status.sourceId, crlDistributionPoint: status.status.crlDistributionPoint,
      compromiseMode: status.status.compromiseMode}}});
  return r.reason ?? r.decision;
}

for (const vector of vectors.cases) test(vector.id, () => {
  if (vector.format?.startsWith('protected-')) return assert.equal(protectedCase(vector), vector.expected);
  // The standalone signer of the same CA is checked under its section 3.4 policy.
  const standalone = vector.signer === 'standalone';
  const signer = standalone
    ? {certificateDer: b64(corpus.standalone.certificate.base64), mtcPolicy: structuredClone(corpus.standalone.policy)}
    : {certificateDer: b64(cert.certificate.base64),
      relative: {policy: structuredClone(status.policies.base), landmarkPublication: b64(rel.publication.base64),
        checkpointSignatures: cert.checkpoints.map(c => ({idHex: c.idHex, message: b64(c.message), signature: b64(c.signature)})),
        subtreeConsistencyProof: Buffer.alloc(0)}};
  const run = vector.format === 'jades' ? x => assessJadesMtcSignature({...x, jwsJson: corpus.jws[vector.item].json})
    : vector.format === 'pades' ? x => assessPadesMtcSignature({...x, pdfBytes: b64(corpus.pdfs[vector.item].base64)})
    : x => assessCadesMtcSignature({...x, signedDataDer: b64(corpus.cades.signedData[vector.item].base64),
      documentDer: b64(status.document.base64)});
  const result = run({...signer,
    timestamp, archive: [timestamp],
    lt: {issuerDer, evaluatedAt: status.status.evaluatedAt, statusPolicy: {issuerSha256: sha(issuerDer),
      sourceId: status.status.sourceId, crlDistributionPoint: status.status.crlDistributionPoint,
      compromiseMode: vector.compromiseMode ?? status.status.compromiseMode},
      ...(standalone ? {mtcPolicy: structuredClone(corpus.standalone.policy)} : {})}});
  assert.equal(result.reason ?? result.decision, vector.expected);
  assert.ok(!Object.hasOwn(result, 'VALID'));
});
