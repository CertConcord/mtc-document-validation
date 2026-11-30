import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcStatus} from './raw-status.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-relative-status.json');
const vectors = load('raw-relative-status-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const rel = load(corpus.relative.corpus);
const tsa = load(corpus.timestampPolicy.corpus);
const tsaDer = b64(tsa.objects.tsa.base64), tsaIssuer = b64(tsa.objects['tsa-ca'].base64);
const timestamp = {tsaDer, issuerDer: tsaIssuer, policy: {tsaSha256: sha(tsaDer), issuerSha256: sha(tsaIssuer),
  policyOid: corpus.timestampPolicy.policyOid, maxAccuracyMicros: corpus.timestampPolicy.maxAccuracyMicros}};
const mlTsa = load(corpus.archiveTimestamp.corpus);
const archive = [timestamp, {tsaDer: b64(mlTsa.tsas[corpus.archiveTimestamp.tsa].base64), issuerDer: b64(mlTsa.issuer.base64),
  policy: mlTsa.policies[corpus.archiveTimestamp.tsa]}];
const relative = (certificate, policy = 'base') => ({policy: structuredClone(corpus.policies[policy]),
  landmarkPublication: b64(rel.publication.base64),
  checkpointSignatures: corpus.certificates[certificate].checkpoints.map(c => ({idHex: c.idHex,
    message: b64(c.message), signature: b64(c.signature)})), subtreeConsistencyProof: Buffer.alloc(0)});
const statusPolicy = issuerDer => ({issuerSha256: sha(issuerDer), sourceId: corpus.status.sourceId,
  crlDistributionPoint: corpus.status.crlDistributionPoint, compromiseMode: corpus.status.compromiseMode});

test('relative status corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-relative-status-corpus-v1');
  assert.equal(vectors.format, 'original-relative-status-cases-v1');
  const items = [corpus.document, ...Object.values(corpus.certificates).map(c => c.certificate),
    ...Object.values(corpus.issuers), ...Object.values(corpus.records), ...Object.values(corpus.signedData),
    ...Object.values(corpus.pdfs)];
  for (const item of items) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
  for (const item of Object.values(corpus.jws)) assert.equal(sha(Buffer.from(item.json, 'utf8')), item.sha256);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const certificate = vector.certificate ?? 'ed25519';
  const certificateDer = b64(corpus.certificates[certificate].certificate.base64);
  const issuerDer = b64(corpus.issuers[vector.issuer ?? 'ca'].base64);
  const input = {certificateDer, relative: relative(certificate, vector.policy)};
  let code, result;
  try {
    if (vector.format === 'status') {
      const recordDer = b64(corpus.records[vector.record].base64);
      const statusInput = {kind: vector.kind, recordDer, targetDer: certificateDer, issuerDer,
        stateAt: corpus.status.stateAt, knownAt: corpus.status.knownAt, policy: statusPolicy(issuerDer),
        relative: input.relative, admittedReceipt: {recordSha256: sha(recordDer), observedAt: corpus.status.knownAt,
          sourceId: corpus.status.sourceId}};
      if (vector.mutation === 'also-mtc-policy') statusInput.mtcPolicy = {...input.relative.policy, representation: 'standalone'};
      result = assessRawMtcStatus(statusInput);
      code = result.reasons[0] ?? result.decision;
    } else {
      const lt = {issuerDer, evaluatedAt: corpus.status.evaluatedAt, statusPolicy: statusPolicy(issuerDer)};
      if (vector.mutation === 'lt-mtc-policy') lt.mtcPolicy = {...input.relative.policy, representation: 'standalone'};
      const common = {...input, timestamp, ...(vector.noLt ? {} : {lt}), ...(vector.archive ? {archive} : {})};
      if (vector.format === 'cades')
        result = assessCadesMtcSignature({...common, signedDataDer: b64(corpus.signedData[vector.item].base64),
          documentDer: b64(corpus.document.base64)});
      else if (vector.format === 'pades')
        result = assessPadesMtcSignature({...common, pdfBytes: b64(corpus.pdfs[vector.item].base64)});
      else result = assessJadesMtcSignature({...common, jwsJson: corpus.jws[vector.item].json});
      code = result.reason ?? result.decision;
    }
  } catch (error) {
    if (!error.code) throw error;
    code = error.code;
  }
  assert.equal(code, vector.expected);
  if (result && /_BOUND_CLAIMS$/.test(result.decision)) {
    assert.equal(result.issuance, 'RELATIVE');
    assert.ok(!Object.hasOwn(result, 'VALID'));
  }
});
