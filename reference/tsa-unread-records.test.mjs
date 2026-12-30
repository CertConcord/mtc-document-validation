import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessRawErs} from './raw-ers.mjs';
import expectations from './record-exits-expectations.json' with {type: 'json'};
const accepted = expectations['raw-tsa-unread-records-cases.json'];

const load = name => JSON.parse(readFileSync(new URL(`../${name}`, import.meta.url)));
const vectors = load('vectors/raw-tsa-unread-records-cases.json'), corpus = load(vectors.corpus);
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
const assessRecord = c => assessRawErs({evidenceDer: b64(corpus.records[c.record]), objectDer: b64(corpus.covered),
  timestampEvidence: [c.evidence.map(authority)], crls: c.crls.map(id => b64(corpus.crls[id])), ocsps: c.ocsps.map(id => b64(corpus.ocsps[id]))});
const assessDocument = c => {
  const bytes = b64(corpus.documents[c.form][c.document]), {ca, target} = corpus.certificates;
  const input = {certificateDer: b64(target), mtcPolicy: corpus.mtcPolicy, timestamp: authority({tsa: 'signature'}),
    lt: {issuerDer: b64(ca), evaluatedAt: c.evaluatedAt, mtcPolicy: corpus.mtcPolicy, statusPolicy: {issuerSha256: ca.sha256,
      sourceId: vectors.sourceId, crlDistributionPoint: corpus.crlDistributionPoint, compromiseMode: vectors.compromiseMode}}};
  const list = c.archive.map(tsa => authority({tsa})), archive = list.length === 1 ? list[0] : list;
  if (c.form === 'pades') return assessPadesMtcSignature({...input, archive, pdfBytes: bytes});
  if (c.form === 'jades') return assessJadesMtcSignature({...input, archive, jwsJson: bytes.toString('utf8')});
  return assessCadesMtcSignature({...input, signedDataDer: bytes, documentDer: b64(corpus.document), ...(c.form === 'cades' ? {archive} : {evidence: archive})});
};

test('the unread TSA record corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-tsa-unread-records-corpus-v1');
  assert.equal(vectors.format, 'original-tsa-unread-records-cases-v1');
  for (const item of [corpus.document, corpus.covered, ...Object.values(corpus.certificates), ...Object.values(corpus.tsas).flatMap(t => [t.tsa, t.issuer]),
    ...['issuers', 'records', 'crls', 'ocsps'].flatMap(k => Object.values(corpus[k])), ...Object.values(corpus.documents).flatMap(d => Object.values(d))]) {
    assert.equal(b64(item).length, item.bytes);
    assert.equal(createHash('sha256').update(b64(item)).digest('hex'), item.sha256);
  }
});

for (const c of vectors.cases) test(c.id, () => {
  const r = c.form === 'ers' ? assessRecord(c) : assessDocument(c);
  const {decision, reason, newestSupported, existenceAt, tsaStatus} = accepted[c.id] ?? c.expected;
  assert.deepEqual([r.decision, (c.form === 'ers' ? r.reasons[0] : r.reason) ?? null], [decision, reason]);
  if (newestSupported !== undefined) assert.equal(r.newestSupported, newestSupported);
  if (tsaStatus !== undefined) assert.deepEqual(r.observations.map(s => s.tsaStatus + (s.coveredBy === undefined ? '' : `>${s.coveredBy}`)), tsaStatus);
  if (existenceAt !== undefined) assert.equal(r.existenceAtMicros, String(existenceAt * 1000000));
});
