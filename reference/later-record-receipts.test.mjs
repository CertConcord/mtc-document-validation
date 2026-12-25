import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {children, one, raw} from './der.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';

const load = file => JSON.parse(readFileSync(new URL(`../${file}`, import.meta.url)));
const vectors = load('vectors/raw-later-record-receipts-cases.json');
const corpus = load(vectors.corpus), merged = load(vectors.mergedCorpus);
const b64 = item => Buffer.from(item.base64, 'base64');
const label = r => (r.reason ? `${r.decision}/${r.reason}` : r.decision);
const T = corpus.times.signatureTimestamp;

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
// One incremental update with a DSS that adds the records.
const pades = (base, later) => {
  if (!later.length) return base;
  const text = base.toString('latin1'), previous = /startxref\n(\d+)\n%%EOF\n$/.exec(text)[1];
  const refs = kind => later.flatMap((r, i) => r.kind === kind ? [` ${19 + i} 0 R`] : []).join('');
  const objects = [[1, '<</Type/Catalog/Pages 2 0 R/AcroForm<</Fields[4 0 R 16 0 R]/SigFlags 3>>/DSS 18 0 R>>'],
    [18, `<</Type/DSS/Certs[10 0 R 11 0 R 12 0 R 13 0 R 14 0 R]/CRLs[${refs('CRL')}]/OCSPs[15 0 R${refs('OCSP')}]>>`],
    ...later.map((r, i) => [19 + i, `<</Length ${r.bytes}>>\nstream\n${b64(r).toString('latin1')}\nendstream`])];
  let body = '', table = 'xref\n';
  for (const [number, object] of objects) {
    table += `${number} 1\n${String(text.length + body.length).padStart(10, '0')} 00000 n \n`;
    body += `${number} 0 obj\n${object}\nendobj\n`;
  }
  return Buffer.from(`${text}${body}${table}trailer\n<</Size ${19 + later.length}/Root 1 0 R/Prev ${previous}>>\nstartxref\n` +
    `${text.length + body.length}\n%%EOF\n`, 'latin1');
};

const authority = id => {
  const {tsa, issuer} = corpus.tsas[id];
  return {tsaDer: b64(tsa), issuerDer: b64(issuer), policy: {tsaSha256: tsa.sha256, issuerSha256: issuer.sha256,
    policyOid: corpus.policyOid, maxAccuracyMicros: 2000000}};
};
const FAULT = {missing: (r, k) => { delete r[k]; }, record: (r, k) => { r[k].recordSha256 = '0'.repeat(64); },
  source: (r, k) => { r[k].sourceId = 'another-source'; }, before: (r, k) => { r[k].observedAt = T + 400; },
  after: (r, k) => { r[k].observedAt = corpus.times.evaluation + 1; }};
const mergedRecord = id => {
  const base64 = merged.objects[id.replace('merged:', '')].derBase64;
  return {kind: 'OCSP', base64, bytes: Buffer.from(base64, 'base64').length};
};

function assess({format, base = 'delegated', later = [], faults = {}, evaluatedAt = 'evaluation'}) {
  const c = corpus.certificates, relative = base.startsWith('relative'), delegated = base.includes('delegated');
  const ca = base === 'delegated-no-signing-use' ? c['ca-no-signing-use'] : c.ca;
  const added = later.map(id => corpus.records[id] ?? mergedRecord(id)),at = corpus.times[evaluatedAt] ?? T + evaluatedAt;
  const receipts = Object.fromEntries([...Object.values(corpus.baseRecords), ...Object.values(corpus.records)].map(r => [r.sha256,
    {recordSha256: r.sha256, observedAt: T + 600, sourceId: vectors.sourceId}]));
  for (const r of Object.values(corpus.baseRecords)) receipts[r.sha256].observedAt = T + 100;
  receipts[corpus.records['crl-good-late'].sha256].observedAt = corpus.times.lateRecord;
  for (const [id, fault] of Object.entries(faults)) FAULT[fault](receipts, corpus.records[id].sha256);
  const r = corpus.relative, issuance = relative ? {relative: {policy: r.policy, landmarkPublication: b64(r.landmarkPublication),
    referenceCheckpoint: {treeSize: r.referenceCheckpoint.treeSize, rootHash: Buffer.from(r.referenceCheckpoint.rootHashHex, 'hex')},
    checkpointSignatures: r.checkpointSignatures.map(s => ({idHex: s.idHex, message: b64(s.message), signature: b64(s.signature)})),
    subtreeConsistencyProof: Buffer.alloc(0)}} : {mtcPolicy: corpus.mtcPolicy};
  const input = {certificateDer: b64(c[relative ? 'relative-target' : 'target']), ...issuance, timestamp: authority('signature'), archive: authority('archive'),
    lt: {issuerDer: b64(ca), evaluatedAt: at, ...(relative ? {} : issuance), statusPolicy: {issuerSha256: ca.sha256, sourceId: vectors.sourceId,
      crlDistributionPoint: corpus.crlDistributionPoint, compromiseMode: vectors.compromiseMode},
      ...(delegated ? {responderDer: b64(c.responder), responderMtcPolicy: corpus.mtcPolicy, statusReceipts: receipts} : {})}};
  const document = b64(corpus.documents[format === 'cades-e-ers' ? 'cades' : format][base]);
  if (format === 'pades') return assessPadesMtcSignature({...input, pdfBytes: pades(document, added)});
  if (format === 'jades') return assessJadesMtcSignature({...input, jwsJson: jades(document, added)});
  const ers = format === 'cades-e-ers';
  return assessCadesMtcSignature({...input, documentDer: b64(corpus.document), ...(ers ? {evidence: input.archive} : {}),
    signedDataDer: cades(document, added, ers ? corpus.evidence[later.join('+') || 'none'] : undefined)});
}

test('the later record receipt corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-later-record-receipts-corpus-v1');
  assert.equal(vectors.format, 'original-later-record-receipts-cases-v1');
  for (const item of [corpus.document, ...['certificates', 'baseRecords', 'records', 'evidence'].flatMap(k => Object.values(corpus[k])),
    ...Object.values(corpus.tsas).flatMap(Object.values), ...Object.values(corpus.documents).flatMap(Object.values)]) {
    assert.equal(b64(item).length, item.bytes);
    assert.equal(createHash('sha256').update(b64(item)).digest('hex'), item.sha256);
  }
});

// unauthenticated: the number of later records that a positive result reports as unproven.
for (const vector of vectors.cases) test(vector.id, () => {
  const result = assess(vector);
  assert.equal(label(result), vector.expected);
  assert.equal(Object.hasOwn(vector, 'unauthenticated'), !result.reason);
  if (vector.unauthenticated !== undefined)
    assert.equal(result.longTerm.unauthenticatedLaterRecords, vector.later.length ? vector.unauthenticated : undefined);
});
