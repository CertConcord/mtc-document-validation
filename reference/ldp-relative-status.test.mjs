import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcStatus} from './raw-status.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-ldp-relative-status.json');
const vectors = load('raw-ldp-relative-status-cases.json');
const source = load(corpus.statusCorpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const rel = load(corpus.issuanceCorpus);
const tsa = load(source.timestampPolicy.corpus);
const tsaDer = b64(tsa.objects.tsa.base64), tsaIssuer = b64(tsa.objects['tsa-ca'].base64);
const timestamp = {tsaDer, issuerDer: tsaIssuer, policy: {tsaSha256: sha(tsaDer),
  issuerSha256: sha(tsaIssuer), policyOid: source.timestampPolicy.policyOid,
  maxAccuracyMicros: source.timestampPolicy.maxAccuracyMicros}};
const mlTsa = load(source.archiveTimestamp.corpus);
const archive = [timestamp, {tsaDer: b64(mlTsa.tsas[source.archiveTimestamp.tsa].base64),
  issuerDer: b64(mlTsa.issuer.base64), policy: mlTsa.policies[source.archiveTimestamp.tsa]}];
const relative = (certificate, response) => ({policy: structuredClone(corpus.policy),
  ldpResponseBytes: b64(corpus.responses[response ?? certificate].base64)});
const statusPolicy = issuerDer => ({issuerSha256: sha(issuerDer),
  sourceId: source.status.sourceId, crlDistributionPoint: source.status.crlDistributionPoint,
  compromiseMode: source.status.compromiseMode});

test('retained status responses and carried status originals have fixed bytes', () => {
  assert.equal(corpus.format, 'original-ldp-relative-status-corpus-v1');
  assert.equal(vectors.format, 'original-ldp-relative-status-cases-v1');
  assert.equal(corpus.policy.landmarkPublicationSha256, rel.publication.sha256);
  for (const item of Object.values(corpus.responses)) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
  for (const [name, digest] of Object.entries(corpus.certificateSha256))
    assert.equal(sha(b64(source.certificates[name].certificate.base64)), digest);
  for (const item of Object.values(source.records))
    assert.equal(sha(b64(item.base64)), item.sha256);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const certificate = vector.certificate ?? 'ed25519';
  const certificateDer = b64(source.certificates[certificate].certificate.base64);
  const issuerDer = b64(source.issuers.ca.base64);
  const proof = relative(certificate, vector.response);
  if (vector.mtcRevision) proof.policy.mtcRevision = vector.mtcRevision;
  if (vector.landmarkPublicationFormat !== undefined)
    proof.policy.landmarkPublicationFormat = vector.landmarkPublicationFormat;
  const input = {certificateDer, relative: proof};
  if (vector.mutation === 'source-digest') proof.policy.landmarkPublicationSha256 = '0'.repeat(64);
  if (vector.mutation === 'uncopyable-policy') proof.policy.unsupportedValue = () => {};
  if (vector.mutation === 'policy-mutated-after-capture' ||
      vector.mutation === 'direct-field-mutates-policy')
    proof.policy.landmarkPublicationSha256 = '0'.repeat(64);
  if (vector.mutation === 'mixed-proof') proof.landmarkPublication = b64(rel.publication.base64);
  if (vector.mutation === 'over-limit') {
    proof.ldpResponseBytes = Buffer.alloc(corpus.responseLengthBoundary.overLimitBytes);
    assert.equal(sha(proof.ldpResponseBytes), corpus.responseLengthBoundary.overLimitSha256);
  }
  const reads = {};
  const singleRead = (object, field, later) => {
    const first = object[field];
    reads[field] = 0;
    Object.defineProperty(object, field, {get() {
      reads[field]++;
      return reads[field] === 1 ? first : later;
    }});
  };
  let result, code;
  try {
    if (vector.format === 'status') {
      const recordDer = b64(source.records[vector.record].base64);
      const statusInput = {kind: vector.kind, recordDer, targetDer: certificateDer, issuerDer,
        stateAt: source.status.stateAt, knownAt: source.status.knownAt,
        policy: statusPolicy(issuerDer), relative: proof,
        admittedReceipt: {recordSha256: sha(recordDer), observedAt: source.status.knownAt,
          sourceId: source.status.sourceId}};
      if (vector.mutation === 'no-receipt') delete statusInput.admittedReceipt;
      if (vector.mutation === 'delegate') statusInput.responderDer = issuerDer;
      if (vector.mutation === 'ocsp-signer') statusInput.ocspSignerDer = issuerDer;
      if (vector.mutation === 'crl-signer') statusInput.crlSignerDer = issuerDer;
      if (vector.mutation === 'single-read') {
        singleRead(statusInput, 'mtcPolicy', {});
        singleRead(statusInput, 'relative', null);
        singleRead(statusInput, 'responderDer', issuerDer);
        singleRead(proof, 'policy', null);
        singleRead(proof, 'ldpResponseBytes', Buffer.alloc(0));
      }
      if (vector.mutation === 'policy-mutated-after-capture') {
        reads.responderDer = 0;
        Object.defineProperty(statusInput, 'responderDer', {get() {
          reads.responderDer++;
          proof.policy.landmarkPublicationSha256 = corpus.policy.landmarkPublicationSha256;
          return undefined;
        }});
      }
      if (vector.mutation === 'direct-field-mutates-policy') {
        reads.landmarkPublication = 0;
        Object.defineProperty(proof, 'landmarkPublication', {get() {
          reads.landmarkPublication++;
          proof.policy.landmarkPublicationSha256 = corpus.policy.landmarkPublicationSha256;
          return undefined;
        }});
      }
      result = assessRawMtcStatus(statusInput);
      code = result.reasons[0] ?? result.decision;
    } else {
      const lt = {issuerDer, evaluatedAt: source.status.evaluatedAt,
        statusPolicy: statusPolicy(issuerDer)};
      if (vector.mutation === 'lt-mtc-policy')
        lt.mtcPolicy = {...proof.policy, representation: 'standalone'};
      const common = {...input, timestamp,
        ...(vector.noLt ? {} : {lt}), ...(vector.archive ? {archive} : {})};
      if (vector.format === 'cades')
        result = assessCadesMtcSignature({...common,
          signedDataDer: b64(source.signedData[vector.item].base64),
          documentDer: b64(source.document.base64)});
      else if (vector.format === 'pades')
        result = assessPadesMtcSignature({...common,
          pdfBytes: b64(source.pdfs[vector.item].base64)});
      else result = assessJadesMtcSignature({...common,
        jwsJson: source.jws[vector.item].json});
      code = result.reason ?? result.decision;
    }
  } catch (error) {
    if (!error.code) throw error;
    code = error.code;
  }
  assert.equal(code, vector.expected);
  if (vector.mutation === 'single-read' || vector.mutation === 'policy-mutated-after-capture' ||
      vector.mutation === 'direct-field-mutates-policy')
    for (const count of Object.values(reads)) assert.equal(count, 1);
  if (result && /_BOUND_CLAIMS$/.test(result.decision)) {
    assert.equal(result.issuance, 'RELATIVE');
    assert.equal(result.relativeIssuance.proofSource, 'LDP_RESPONSE');
    assert.equal(result.relativeIssuance.responseSha256,
      corpus.responses[vector.response ?? certificate].sha256);
  }
});
