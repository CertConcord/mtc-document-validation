import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessRawErs} from './raw-ers.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../${name}`, import.meta.url)));
const vectors = load('vectors/raw-ca-signing-use-cases.json'), corpus = load(vectors.corpus);
const b64 = item => Buffer.from(item.base64, 'base64');

// The timestamp evidence of one TSA: under its CA certificate or another one of issuers, with the key-rollover signer when named.
const authority = ({tsa: id, issuer, admitSlhDsa, crlSigner, ocspSigner}) => {
  const {tsa, issuer: own} = corpus.tsas[id], ca = issuer ? corpus.issuers[issuer] : own;
  return {tsaDer: b64(tsa), issuerDer: b64(ca), ...(crlSigner ? {crlSignerDer: b64(corpus.issuers[crlSigner])} : {}),
    ...(ocspSigner ? {ocspSignerDer: b64(corpus.issuers[ocspSigner])} : {}),
    policy: {tsaSha256: tsa.sha256, issuerSha256: ca.sha256, policyOid: corpus.policyOid, maxAccuracyMicros: 2000000,
      ...(admitSlhDsa ? {admitSlhDsa} : {}), ...(crlSigner ? {crlSignerSha256: corpus.issuers[crlSigner].sha256} : {}),
      ...(ocspSigner ? {ocspSignerSha256: corpus.issuers[ocspSigner].sha256} : {})}};
};
const assessRetirement = c => {
  const {policy, ocspSignerDer, ...evidence} = authority({...c, admitSlhDsa: c.tsa === 's'}), record = corpus.ocsps[c.ocsp];
  return assessRawTsaRetirement({...evidence, responseDer: b64(corpus.responses[c.tsa]), coveredDer: b64(corpus.covered), ocspDer: b64(record),
    ...(ocspSignerDer ? {ocspSignerDer} : {}), timestampPolicy: policy,
    sourcePolicy: {issuerSha256: policy.issuerSha256, sourceId: vectors.sourceId, scope: 'DIRECT_ISSUER_OCSP',
      ...(ocspSignerDer ? {ocspSignerSha256: policy.ocspSignerSha256} : {})},
    admittedReceipt: {recordSha256: c.receipt === 'other-record' ? corpus.ocsps['retirement-good'].sha256 : record.sha256, sourceId: vectors.sourceId,
      observedAt: c.receipt === 'before-produced' ? corpus.times.status - 1 : corpus.times.receipt}, knownAt: corpus.times.known});
};
const assessRecord = c => assessRawErs({evidenceDer: b64(corpus.records[c.record]), objectDer: b64(corpus.covered),
  timestampEvidence: [c.evidence.map(authority)], crls: c.crls.map(id => b64(corpus.crls[id])), ocsps: c.ocsps.map(id => b64(corpus.ocsps[id]))});
const assessDocument = c => {
  const bytes = b64(corpus.documents[c.form][c.document]), {ca, target} = corpus.certificates;
  // Without the key of the witness the issuance stays open.
  const mtcPolicy = {...corpus.mtcPolicy, cosigners: corpus.mtcPolicy.cosigners.map(({publicKeySpkiBase64, ...x}) =>
    (c.witnessKey === false && x.role === 'witness' ? x : {...x, publicKeySpkiBase64}))};
  const input = {certificateDer: b64(target), mtcPolicy, timestamp: authority({tsa: 'signature'}),
    lt: {issuerDer: b64(ca), evaluatedAt: c.evaluatedAt, mtcPolicy, statusPolicy: {issuerSha256: ca.sha256,
      sourceId: vectors.sourceId, crlDistributionPoint: corpus.crlDistributionPoint, compromiseMode: vectors.compromiseMode}}};
  const list = c.archive.map(authority), archive = list.length === 1 ? list[0] : list;
  if (c.form === 'pades') return assessPadesMtcSignature({...input, archive, pdfBytes: bytes});
  if (c.form === 'jades') return assessJadesMtcSignature({...input, archive, jwsJson: bytes.toString('utf8')});
  return assessCadesMtcSignature({...input, signedDataDer: bytes, documentDer: b64(corpus.document), ...(c.form === 'cades' ? {archive} : {evidence: archive})});
};

test('the CA signing use corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-ca-signing-use-corpus-v1');
  assert.equal(vectors.format, 'original-ca-signing-use-cases-v1');
  for (const item of [corpus.document, corpus.covered, ...Object.values(corpus.certificates), ...Object.values(corpus.tsas).flatMap(t => [t.tsa, t.issuer]),
    ...['issuers', 'responses', 'records', 'crls', 'ocsps'].flatMap(k => Object.values(corpus[k])),
    ...Object.values(corpus.documents).flatMap(d => Object.values(d))]) {
    assert.equal(b64(item).length, item.bytes);
    assert.equal(createHash('sha256').update(b64(item)).digest('hex'), item.sha256);
  }
});

for (const c of vectors.cases) test(c.id, () => {
  const list = c.form === 'retirement' || c.form === 'ers', {decision, reason, tsaStatus} = c.expected;
  const r = c.form === 'retirement' ? assessRetirement(c) : c.form === 'ers' ? assessRecord(c) : assessDocument(c);
  assert.deepEqual([r.decision, (list ? r.reasons[0] : r.reason) ?? null], [decision, reason]);
  if (tsaStatus !== undefined) assert.deepEqual(r.observations.map(s => s.tsaStatus + (s.coveredBy === undefined ? '' : `>${s.coveredBy}`)), tsaStatus);
});

// Section P6.3: with a record of each kind about one TSA, the status names the unsupported one, as the result does.
test('an unsupported record gives the status before one that cannot be assessed', () => {
  for (const id of ['order-crl-scope-then-critical-extension', 'order-critical-extension-then-crl-scope']) {
    const r = assessRecord(vectors.cases.find(c => c.id === `ca-signing-use-${id}`));
    assert.deepEqual(r.observations.map(s => s.tsaStatus), ['NOT_REVOKED_IN_EVIDENCE', 'UNSUPPORTED_RECORD']);
  }
});
