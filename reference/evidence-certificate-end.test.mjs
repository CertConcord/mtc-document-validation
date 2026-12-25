import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assertTsaCertificatesCovered} from './archive-tsa-status.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {certificate} from './cert-der.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assertPreservationLifetimesMicros} from './lifetimes.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';

const load = file => JSON.parse(readFileSync(new URL(`../${file}`, import.meta.url)));
const vectors = load('vectors/raw-evidence-certificate-end-cases.json');
const corpus = load(vectors.corpus);
const b64 = item => Buffer.from(item.base64, 'base64');
const label = r => (r.reason ? `${r.decision}/${r.reason}` : r.decision);
const T = corpus.signatureTimestamp, FORMATS = ['cades', 'pades', 'jades'];

const authority = id => {
  const {tsa, issuer} = corpus.tsas[id];
  return {tsaDer: b64(tsa), issuerDer: b64(issuer), policy: {tsaSha256: tsa.sha256, issuerSha256: issuer.sha256,
    policyOid: corpus.policyOid, maxAccuracyMicros: 2000000}};
};

// receipt: when the caller first held the response, by default its issue time; null for no receipt.
function assess({format, document, at, receipt}) {
  const d = corpus.documents[document], {ca, responder} = corpus.certificates, record = corpus.records[d.record];
  const {sourceId, compromiseMode} = vectors, bytes = b64(d[format]);
  const receipts = Object.fromEntries((receipt === null ? [] : Object.values(corpus.records)).map(r => [r.sha256,
    {recordSha256: r.sha256, observedAt: receipt === undefined ? r.issuedAt : T + receipt, sourceId}]));
  const input = {certificateDer: b64(corpus.certificates[d.target]), mtcPolicy: corpus.mtcPolicy, timestamp: authority(d.timestamp),
    ...(d.archive ? {archive: d.archive.map(authority)} : {}), ...(d.evidence ? {evidence: authority(d.evidence)} : {}),
    lt: {issuerDer: b64(ca), evaluatedAt: T + at, mtcPolicy: corpus.mtcPolicy, statusPolicy: {issuerSha256: ca.sha256, sourceId,
      crlDistributionPoint: corpus.crlDistributionPoint, compromiseMode},
    ...(record.kind === 'OCSP' ? {responderDer: b64(responder), responderMtcPolicy: corpus.mtcPolicy, statusReceipts: receipts} : {})}};
  if (format === 'cades') return assessCadesMtcSignature({...input, signedDataDer: bytes, documentDer: b64(corpus.document)});
  return format === 'pades' ? assessPadesMtcSignature({...input, pdfBytes: bytes})
    : assessJadesMtcSignature({...input, jwsJson: bytes.toString('utf8')});
}

// The lifetime check of profile section P4.2 for a timestamp of the TSA whose certificate ends at notAfter. Its validUntil is an
// end that is not included, so notAfter itself as validUntil is one moment stricter than the document entries.
function lifetimes({at, renewedAt, validUntilExtraMicros}) {
  const micros = seconds => BigInt(T + seconds) * 1000000n, LATER = String(micros(1e8));
  const record = (genTime, validUntilMicros) => ({chain: 0, hashOID: 'sha256', genTimeMicros: String(micros(genTime)), accuracyMicros: '1000000',
    poeUpperBoundMicros: String(micros(genTime + 1)), validUntilMicros});
  const notAfter = BigInt(certificate(authority('middle').tsaDer).validUntil) * 1000000n;
  try {
    assertPreservationLifetimesMicros([record(500, String(notAfter + BigInt(validUntilExtraMicros))),
      ...(renewedAt === undefined ? [] : [record(renewedAt, LATER)])],
    {atMicros: String(micros(at)), dataValidUntilMicros: LATER, hashValidUntilMicros: {sha256: LATER}});
    return {decision: 'PRESERVED'};
  } catch (error) { return {decision: error.code}; }
}

test('the evidence certificate end corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-evidence-certificate-end-corpus-v1');
  assert.equal(vectors.format, 'original-evidence-certificate-end-cases-v1');
  const documents = Object.values(corpus.documents).flatMap(d => FORMATS.filter(f => d[f]).map(f => d[f]));
  for (const item of [corpus.document, ...Object.values(corpus.certificates), ...Object.values(corpus.records),
    ...Object.values(corpus.tsas).flatMap(Object.values), ...documents]) {
    assert.equal(b64(item).length, item.bytes);
    assert.equal(createHash('sha256').update(b64(item)).digest('hex'), item.sha256);
  }
});

test('the certificates of the corpus end when it says', () => {
  const end = item => certificate(b64(item)).validUntil, {tsas, ends, certificates} = corpus, last = end(certificates.ca);
  assert.deepEqual(Object.fromEntries(Object.entries(tsas).map(([id, a]) => [id, [end(a.tsa), end(a.issuer)]])), {
    short: [ends.short, last], 'short-ca': [last, ends.short], middle: [ends.middle, last], 'middle-ca': [last, ends.middle],
    last: [last, last]});
  assert.equal(end(certificates.responder), ends.responder);
  assert.equal(end(certificates['target-short']), ends.target);
});

for (const vector of vectors.cases) test(vector.id, () =>
  assert.equal(label((vector.format === 'lifetimes' ? lifetimes : assess)(vector)), vector.expected));

// Accuracy intervals may overlap, so a later timestamp can have an earlier upper bound than the one before it.
test('any later timestamp covers the end of a TSA certificate', () => {
  const step = (id, upper) => ({authorities: [authority(id)], upperMicros: BigInt(T + upper) * 1000000n}), first = step('short', 1);
  const check = (...steps) => () => assertTsaCertificatesCovered(T + 1002, steps);
  assert.doesNotThrow(check(first, step('last', 1001), step('last', 1000)));
  assert.throws(check(first, step('last', 1001), step('last', 1001)), {code: 'TSA_CERT_OUT_OF_BOUNDS'});
});
