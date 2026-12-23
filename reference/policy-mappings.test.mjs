import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawTimestamp} from './raw-timestamp.mjs';
import {assessRawStatus, assessRawMtcStatus} from './raw-status.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-policy-mappings.json');
const vectors = load('raw-policy-mappings-cases.json');
const t = load(corpus.timestampCorpus), status = load(corpus.statusCorpus), rel = load(status.relative.corpus);
const link = load(corpus.linkCorpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const o = id => b64(t.objects[id].base64);

test('policyMappings corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-policy-mappings-corpus-v1');
  assert.equal(vectors.format, 'original-policy-mappings-cases-v1');
  for (const item of [...Object.values(corpus.tsaIssuers), corpus.tsa.certificate, corpus.tsa.response, ...Object.values(corpus.classic),
    corpus.mtc['ca-empty-mapping'], corpus.mtc['signer-map'].certificate, corpus.mtc['signer-map'].lt, corpus.mtc['own-require-bb']]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
});

const relativeOf = cert => ({policy: structuredClone(status.policies.base), landmarkPublication: b64(rel.publication.base64),
  checkpointSignatures: cert.checkpoints.map(c => ({idHex: c.idHex, message: b64(c.message), signature: b64(c.signature)})),
  subtreeConsistencyProof: Buffer.alloc(0)});
const timestamp = {tsaDer: o('tsa'), issuerDer: o('tsa-ca'), policy: {tsaSha256: t.objects.tsa.sha256,
  issuerSha256: t.objects['tsa-ca'].sha256, policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};
const statusPolicy = issuerDer => ({issuerSha256: sha(issuerDer), sourceId: status.status.sourceId,
  crlDistributionPoint: status.status.crlDistributionPoint, compromiseMode: status.status.compromiseMode});

function run(vector) {
  if (vector.format === 'response') {
    const tsaDer = vector.tsa ? b64(corpus.tsa.certificate.base64) : o('tsa');
    const responseDer = vector.tsa ? b64(corpus.tsa.response.base64) : o('response');
    const issuerDer = vector.issuer ? b64(corpus.tsaIssuers[vector.issuer].base64) : o('tsa-ca');
    const r = assessRawTimestamp({responseDer, requestDer: o('request'), coveredDer: o('document'), tsaDer, issuerDer,
      policy: {tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}});
    return r.reasons[0] ?? r.decision;
  }
  if (vector.format === 'classic') {
    const frozen = load(corpus.classicCorpus), defaults = load('raw-status-cases.json').defaults;
    const obj = id => b64(frozen.objects[id].derBase64);
    const issuerDer = vector.issuer ? b64(corpus.classic[vector.issuer].base64) : obj('ca'), recordDer = obj(vector.record);
    const r = assessRawStatus({kind: vector.kind, recordDer, targetDer: obj('leaf'), issuerDer,
      responderDer: vector.responder ? b64(corpus.classic[vector.responder].base64) : undefined,
      requestDer: vector.kind === 'OCSP' ? obj('request-no-nonce') : undefined, stateAt: defaults.stateAt, knownAt: defaults.knownAt,
      policy: {issuerSha256: sha(issuerDer), sourceId: defaults.sourceId, crlDistributionPoint: defaults.crlDistributionPoint,
        compromiseMode: defaults.compromiseMode},
      admittedReceipt: {recordSha256: sha(recordDer), observedAt: defaults.receiptAt, sourceId: defaults.sourceId}});
    return r.reasons[0] ?? r.decision;
  }
  if (vector.format === 'mtc-status') {
    const cert = status.certificates.ed25519, issuerDer = b64(corpus.mtc[vector.issuer].base64);
    const recordDer = b64(status.records['ocsp-good'].base64);
    const r = assessRawMtcStatus({kind: 'OCSP', recordDer, targetDer: b64(cert.certificate.base64), issuerDer, relative: relativeOf(cert),
      stateAt: status.status.stateAt, knownAt: status.status.knownAt, policy: statusPolicy(issuerDer),
      admittedReceipt: {recordSha256: sha(recordDer), observedAt: status.status.knownAt, sourceId: status.status.sourceId}});
    return r.reasons[0] ?? r.decision;
  }
  if (vector.format === 'mtc-lt') {
    const s = corpus.mtc['signer-map'], issuerDer = b64(status.issuers.ca.base64);
    const r = assessCadesMtcSignature({certificateDer: b64(s.certificate.base64), relative: relativeOf(s), signedDataDer: b64(s.lt.base64),
      documentDer: b64(status.document.base64), timestamp,
      lt: {issuerDer, evaluatedAt: status.status.evaluatedAt, statusPolicy: statusPolicy(issuerDer)}});
    return r.reason ?? r.decision;
  }
  // The own-requireExplicitPolicy signer of raw-mtc-link.json at B-B and at B-T.
  const s = link.signers['signer-own-require-explicit'];
  const r = assessCadesMtcSignature({certificateDer: b64(s.certificate.base64), relative: relativeOf(s),
    signedDataDer: b64((vector.format === 'bb' ? corpus.mtc['own-require-bb'] : s.bt).base64), documentDer: b64(status.document.base64),
    ...(vector.format === 'bt' ? {timestamp} : {})});
  return r.reason ?? r.decision;
}

for (const vector of vectors.cases) test(vector.id, () => assert.equal(run(vector), vector.expected));

// OpenSSL verify with user-initial-policy-set anyPolicy: it accepts every pair, including the
// anchors that map to or from anyPolicy, whose mappings it never reads (the anchor is outside
// the path); this reference rejects those two as malformed (RFC 5280 section 4.2.1.5).
test('OpenSSL results for the policyMappings pairs', () => {
  for (const [pair, line] of Object.entries(corpus.openssl)) assert.match(line, /: OK$/, pair);
});
