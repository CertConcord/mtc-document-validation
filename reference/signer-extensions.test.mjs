import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-signer-extensions.json');
const vectors = load('raw-signer-extensions-cases.json');
const status = load(corpus.statusCorpus), rel = load(status.relative.corpus), t = load(corpus.timestampCorpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const o = id => b64(t.objects[id].base64);

test('signer extension corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-signer-extensions-corpus-v1');
  assert.equal(vectors.format, 'original-signer-extensions-cases-v1');
  for (const item of [...Object.values(corpus.certificates).map(x => x.certificate), ...Object.values(corpus.signedData),
    ...Object.values(corpus.standalone).flatMap(x => [x.certificate, x.signedData]), ...Object.values(corpus.pdfs)]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
  for (const item of Object.values(corpus.jws)) assert.equal(sha(Buffer.from(item.json, 'utf8')), item.sha256);
});

const timestamp = {tsaDer: o('tsa'), issuerDer: o('tsa-ca'), policy: {tsaSha256: t.objects.tsa.sha256,
  issuerSha256: t.objects['tsa-ca'].sha256, policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};
const issuerDer = b64(status.issuers.ca.base64);
const lt = {issuerDer, evaluatedAt: status.status.evaluatedAt, statusPolicy: {issuerSha256: sha(issuerDer),
  sourceId: status.status.sourceId, crlDistributionPoint: status.status.crlDistributionPoint, compromiseMode: status.status.compromiseMode}};

function run(vector) {
  if (vector.format === 'standalone') {
    const s = corpus.standalone[vector.item];
    return assessCadesMtcSignature({signedDataDer: b64(s.signedData.base64), documentDer: b64(status.document.base64),
      certificateDer: b64(s.certificate.base64), mtcPolicy: structuredClone(corpus.standalonePolicy), timestamp});
  }
  // The PAdES and JAdES items name the certificate variant after their level prefix.
  const label = vector.item.replace(/^b-(t|lt)-/, '');
  const cert = corpus.certificates[label];
  const common = {certificateDer: b64(cert.certificate.base64), timestamp,
    relative: {policy: structuredClone(status.policies.base), landmarkPublication: b64(rel.publication.base64),
      checkpointSignatures: cert.checkpoints.map(c => ({idHex: c.idHex, message: b64(c.message), signature: b64(c.signature)})),
      subtreeConsistencyProof: Buffer.alloc(0)},
    ...(vector.format.endsWith('-lt') ? {lt} : {})};
  if (vector.format.startsWith('jades')) return assessJadesMtcSignature({...common, jwsJson: corpus.jws[vector.item].json});
  if (vector.format.startsWith('pades')) return assessPadesMtcSignature({...common, pdfBytes: b64(corpus.pdfs[vector.item].base64)});
  return assessCadesMtcSignature({...common, signedDataDer: b64(corpus.signedData[vector.item].base64),
    documentDer: b64(status.document.base64)});
}

for (const vector of vectors.cases) test(vector.id, () => {
  const r = run(vector);
  assert.equal(r.reason ?? r.decision, vector.expected);
  if (vector.expected.endsWith('_UNSUPPORTED')) assert.equal(r.decision, 'UNSUPPORTED');
  else if (vector.expected.startsWith('SIGNER_')) assert.equal(r.decision, 'REJECTED');
});
