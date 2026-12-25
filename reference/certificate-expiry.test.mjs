import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {children, one, raw} from './der.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessRawMtcStatus} from './raw-status.mjs';

const load = file => JSON.parse(readFileSync(new URL(`../${file}`, import.meta.url)));
const vectors = load('vectors/raw-certificate-expiry-cases.json');
const corpus = load(vectors.corpus);
const b64 = item => Buffer.from(item.base64, 'base64'), der = text => Buffer.from(text, 'base64');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const label = r => (r.reason ? `${r.decision}/${r.reason}` : r.decision);

const tlv = (tag, ...parts) => {
  const value = Buffer.concat(parts), size = [];
  for (let n = value.length; n > 0; n = Math.floor(n / 256)) size.unshift(n & 255);
  return Buffer.concat([Buffer.from(value.length < 128 ? [tag, value.length] : [tag, 128 | size.length, ...size]), value]);
};
const parts = node => children(node).map(n => Buffer.from(raw(n)));
const sorted = list => [...list].sort(Buffer.compare);
// Adds records to SignedData.crls and attributes to the unsigned attributes, both in DER order.
const cades = (base, later, attribute) => {
  const [type, wrapped] = children(one(base, 0x30)), fields = parts(children(wrapped)[0]);
  const at = fields.findIndex(f => f[0] === 0xa1);
  const members = [...parts(one(fields[at], 0xa1)), ...later.map(r => r.kind === 'CRL' ? b64(r)
    : tlv(0xa1, Buffer.from('06082b06010505071002', 'hex'), b64(r)))];
  fields[at] = tlv(0xa1, ...sorted(members));
  if (members.some(m => m[0] === 0xa1)) fields[0] = Buffer.from('020105', 'hex');
  if (attribute) {
    const signer = parts(children(one(fields.at(-1), 0x31))[0]);
    signer[6] = tlv(0xa1, ...sorted([...parts(one(signer[6], 0xa1)), b64(attribute)]));
    fields[fields.length - 1] = tlv(0x31, tlv(0x30, ...signer));
  }
  return tlv(0x30, Buffer.from(raw(type)), tlv(0xa0, tlv(0x30, ...fields)));
};
// Each record in its own etsiU element, in the given order.
const jades = (base, later) => {
  const jws = JSON.parse(base.toString('utf8'));
  for (const r of later) jws.header.etsiU.push(Buffer.from(JSON.stringify({anyValData: {rVals:
    {[r.kind === 'CRL' ? 'crlVals' : 'ocspVals']: [r.base64]}}})).toString('base64url'));
  return JSON.stringify(jws);
};
// One incremental update with a DSS that adds the records to those of the last DSS.
const pades = (base, later) => {
  if (!later.length) return base;
  const text = base.toString('latin1'), last = pattern => [...text.matchAll(pattern)].at(-1)[1];
  const previous = last(/startxref\n(\d+)\n%%EOF\n/g), size = Number(last(/\/Size (\d+)/g));
  const refs = kind => later.flatMap((r, i) => r.kind === kind ? [` ${size + 1 + i} 0 R`] : []).join('');
  const objects = [[1, `<</Type/Catalog/Pages 2 0 R/AcroForm<</Fields[${last(/\/Fields\[([^\]]*)\]/g)}]/SigFlags 3>>/DSS ${size} 0 R>>`],
    [size, `<</Type/DSS/Certs[${last(/\/Certs\[([^\]]*)\]/g)}]/CRLs[${last(/\/CRLs\[([^\]]*)\]/g)}${refs('CRL')}]` +
      `/OCSPs[${last(/\/OCSPs\[([^\]]*)\]/g)}${refs('OCSP')}]>>`],
    ...later.map((r, i) => [size + 1 + i, `<</Length ${r.bytes}>>\nstream\n${b64(r).toString('latin1')}\nendstream`])];
  let body = '', table = 'xref\n';
  for (const [number, object] of objects) {
    table += `${number} 1\n${String(text.length + body.length).padStart(10, '0')} 00000 n \n`;
    body += `${number} 0 obj\n${object}\nendobj\n`;
  }
  return Buffer.from(`${text}${body}${table}trailer\n<</Size ${size + 1 + later.length}/Root 1 0 R/Prev ${previous}>>\nstartxref\n` +
    `${text.length + body.length}\n%%EOF\n`, 'latin1');
};
const ENTRY = {pades: ['pdfBytes', assessPadesMtcSignature], jades: ['jwsJson', assessJadesMtcSignature]};
const assess = (format, bytes, input, documentDer) => {
  if (!ENTRY[format]) return assessCadesMtcSignature({...input, signedDataDer: bytes, documentDer});
  const [field, entry] = ENTRY[format];
  return entry({...input, [field]: format === 'jades' ? bytes.toString('utf8') : bytes});
};

const authority = id => {
  const {tsa, issuer} = corpus.tsas[id];
  return {tsaDer: b64(tsa), issuerDer: b64(issuer), policy: {tsaSha256: tsa.sha256, issuerSha256: issuer.sha256,
    policyOid: corpus.policyOid, maxAccuracyMicros: 2000000}};
};
const statusPolicy = issuer => ({issuerSha256: issuer.sha256, sourceId: vectors.sourceId,
  crlDistributionPoint: corpus.crlDistributionPoint, compromiseMode: vectors.compromiseMode});
// The receipt of every record is dated at its issue time.
const receipt = r => ({recordSha256: r.sha256, observedAt: r.issuedAt, sourceId: vectors.sourceId});

function original({format, document, at, later = [], missing = [], evidence}) {
  const id = Object.keys(corpus.bases).filter(b => document.startsWith(`${b}-`)).sort((a, b) => b.length - a.length)[0];
  const base = corpus.bases[id], c = corpus.certificates, issuer = c[base.issuer], archived = document !== `${id}-lt`;
  const receipts = Object.fromEntries([base.record, ...Object.values(corpus.records)].map(r => [r.sha256, receipt(r)]));
  for (const r of missing) delete receipts[corpus.records[r].sha256];
  const input = {certificateDer: b64(c[base.target]), mtcPolicy: corpus.mtcPolicy, timestamp: authority('signature'),
    ...(archived ? {archive: [authority('archive'), authority('second')]} : {}), ...(evidence ? {evidence: authority('archive')} : {}),
    lt: {issuerDer: b64(issuer), evaluatedAt: corpus.end + at, mtcPolicy: corpus.mtcPolicy, statusPolicy: statusPolicy(issuer),
      ...(base.record.kind === 'OCSP' ? {responderDer: b64(c.responder), responderMtcPolicy: corpus.mtcPolicy, statusReceipts: receipts} : {})}};
  const family = format === 'cades-e-ers' ? 'cades' : format, bytes = b64(corpus.documents[family][document]);
  const added = later.map(r => corpus.records[r]);
  return assess(family, family === 'cades' ? cades(bytes, added, evidence && corpus.evidence[evidence])
    : {pades, jades}[family](bytes, added), input, b64(corpus.document));
}

// Merged documents: the ML-DSA documents of the later record receipts corpus, evaluated at the end of their CA.
const END = 2082758400;
function merged({document, at}) {
  const m = load('vectors/raw-later-record-receipts.json'), c = m.certificates, relative = document.startsWith('relative'), r = m.relative;
  const tsa = id => ({tsaDer: b64(m.tsas[id].tsa), issuerDer: b64(m.tsas[id].issuer), policy: {tsaSha256: m.tsas[id].tsa.sha256,
    issuerSha256: m.tsas[id].issuer.sha256, policyOid: m.policyOid, maxAccuracyMicros: 2000000}});
  const issuance = relative ? {relative: {policy: r.policy, landmarkPublication: b64(r.landmarkPublication),
    referenceCheckpoint: {treeSize: r.referenceCheckpoint.treeSize, rootHash: Buffer.from(r.referenceCheckpoint.rootHashHex, 'hex')},
    checkpointSignatures: r.checkpointSignatures.map(s => ({idHex: s.idHex, message: b64(s.message), signature: b64(s.signature)})),
    subtreeConsistencyProof: Buffer.alloc(0)}} : {mtcPolicy: m.mtcPolicy};
  const receipts = Object.fromEntries(Object.values(m.baseRecords).map(x => [x.sha256, {recordSha256: x.sha256,
    observedAt: m.times.signatureTimestamp, sourceId: vectors.sourceId}]));
  return assessCadesMtcSignature({signedDataDer: b64(m.documents.cades[document]), documentDer: b64(m.document),
    certificateDer: b64(c[relative ? 'relative-target' : 'target']), ...issuance, timestamp: tsa('signature'), archive: tsa('archive'),
    lt: {issuerDer: b64(c.ca), evaluatedAt: END + at, ...(relative ? {} : issuance), statusPolicy: {...statusPolicy(c.ca),
      crlDistributionPoint: m.crlDistributionPoint},
      ...(document.includes('delegated') ? {responderDer: b64(c.responder), responderMtcPolicy: m.mtcPolicy, statusReceipts: receipts} : {})}});
}

const classicalTsa = () => {
  const {tsa, 'tsa-ca': issuer} = load('vectors/raw-timestamp-der.json').objects;
  return {tsaDer: b64(tsa), issuerDer: b64(issuer), policy: {tsaSha256: tsa.sha256, issuerSha256: issuer.sha256,
    policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};
};
// Post-quantum evidence of every classical signature from before the first deadline.
const COVERED = 1796000300, LDP_END = 1798761600;
// The merged landmark-relative documents that an LDP response proves.
function ldp({format, at}) {
  const a = load('vectors/raw-ldp-relative-document-archive.json'), m = load(`vectors/${a.baseCorpus}`), s = m.source, timestamp = classicalTsa();
  const list = load('vectors/raw-ldp-relative-document-archive-cases.json').cases;
  const {item, issuer: signer = 'issuer'} = list.find(x => x.format === format && x.expected.endsWith('_LTA_BOUND_CLAIMS'));
  const document = {cades: a.signedData, pades: a.pdfs, jades: a.jws}[format][item], issuer = m.certificates[signer];
  const receipts = Object.fromEntries(['good', 'direct'].map(k => m.records[k].sha256).map(h => [h, {recordSha256: h,
    observedAt: m.status.observedAt, sourceId: m.status.sourceId}]));
  return assess(format, document.base64 ? b64(document) : Buffer.from(document.json), {certificateDer: b64(m.certificates.target), timestamp,
    archive: timestamp, classicalCoverage: () => ({coverUpperBound: COVERED}),
    relative: {policy: structuredClone(m.ldpPolicy), ldpResponseBytes: b64(m.responses.valid)},
    lt: {issuerDer: b64(issuer), evaluatedAt: LDP_END + at, statusReceipts: receipts, responderDer: b64(m.certificates.responder),
      statusPolicy: {issuerSha256: issuer.sha256, sourceId: m.status.sourceId, compromiseMode: 'use-invalidity-date'},
      responderRelative: {policy: structuredClone(s.responderPolicy), landmarkPublication: b64(s.landmarkPublication),
        referenceCheckpoint: {treeSize: s.reference.treeSize, rootHash: Buffer.from(s.reference.rootHashHex, 'hex')},
        checkpointSignatures: s.responderSignatures.map(x => ({idHex: x.idHex, message: der(x.message), signature: der(x.signature)})),
        subtreeConsistencyProof: Buffer.from(s.responderConsistencyHex, 'hex')}}}, b64(m.document));
}

// Merged B-LT documents whose status record, MTC certificates and timestamp have classical signatures. other-record covers every
// signature except the status record's.
const COVERAGE = {all: () => ({coverUpperBound: COVERED}), 'too-late': q => ({coverUpperBound: q.deadline}),
  'other-record': q => (['crl', 'ocsp'].includes(q.role) ? undefined : {coverUpperBound: COVERED})};
const CLASSICAL = {cades: ['raw-cades-lt', c => b64(c.signedData['lt-ocsp-good-later'])], pades: ['raw-pades', c => b64(c.pdf['pades-b-lt'])],
  jades: ['raw-jades', c => Buffer.from(c.jws['jades-b-lt'].json)],
  'cades-e-ers': ['raw-cades-lt', () => b64(load('vectors/raw-cades-ers.json').signedData['ers-on-lt'])]};
function classical({format, at, coverage, deadlines}, observe) {
  const [file, read] = CLASSICAL[format], c = load(`vectors/${file}.json`), d = load(`vectors/${file}-cases.json`).defaults;
  const timestamp = classicalTsa(), issuer = b64(c.certificates.ca), cover = COVERAGE[coverage];
  return assess(format === 'cades-e-ers' ? 'cades' : format, read(c), {certificateDer: b64(c.certificates.target), mtcPolicy: c.mtcPolicy, timestamp,
    ...(format === 'cades-e-ers' ? {evidence: timestamp} : {}), ...(deadlines ? {classicalDeadlines: deadlines} : {}),
    ...(cover ? {classicalCoverage: q => { observe?.(q); return cover(q); }} : {}),
    lt: {issuerDer: issuer, evaluatedAt: at, mtcPolicy: c.mtcPolicy, statusPolicy: {issuerSha256: sha256(issuer), sourceId: d.sourceId,
      crlDistributionPoint: c.crlDistributionPoint, compromiseMode: d.compromiseMode}}}, c.document && b64(c.document));
}

// The status check alone, on the record of a document.
function status({document, at}) {
  const base = corpus.bases[document], issuer = corpus.certificates[base.issuer], stateAt = corpus.end + at;
  const r = assessRawMtcStatus({kind: base.record.kind, recordDer: b64(base.record), targetDer: b64(corpus.certificates[base.target]),
    issuerDer: b64(issuer), stateAt, knownAt: stateAt, mtcPolicy: corpus.mtcPolicy, policy: statusPolicy(issuer),
    admittedReceipt: receipt(base.record), responderDer: b64(corpus.certificates.responder), responderMtcPolicy: corpus.mtcPolicy});
  return {decision: r.decision, reason: r.reasons[0]};
}

test('the certificate expiry corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-certificate-expiry-corpus-v1');
  assert.equal(vectors.format, 'original-certificate-expiry-cases-v1');
  for (const item of [corpus.document, ...['certificates', 'records', 'evidence'].flatMap(k => Object.values(corpus[k])),
    ...Object.values(corpus.bases).map(b => b.record), ...Object.values(corpus.tsas).flatMap(Object.values),
    ...Object.values(corpus.documents).flatMap(Object.values)]) {
    assert.equal(b64(item).length, item.bytes);
    assert.equal(sha256(b64(item)), item.sha256);
  }
});

const SOURCES = {'later-record-receipts': merged, ldp, classical};
for (const vector of vectors.cases) test(vector.id, () => {
  const run = vector.format === 'status' ? status : SOURCES[vector.source] ?? original;
  assert.equal(label(run(vector)), vector.expected);
});

test('the coverage of a document is asked for the signature of its status record', () => {
  for (const format of Object.keys(CLASSICAL)) {
    const roles = new Set();
    classical({format, at: 1796169600, coverage: 'all'}, q => roles.add(q.role));
    assert.ok(roles.has('crl') || roles.has('ocsp'), format);
  }
});

test('a positive result does not show the values behind the expiry checks', () => {
  const vector = vectors.cases.find(x => x.id === 'certificate-expiry-jades-ca-archive-in-time-later');
  assert.deepEqual(Object.keys(original(vector).longTerm), ['stateAtMicros', 'statusRecords']);
});
