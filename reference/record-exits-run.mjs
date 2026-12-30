import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';

import {children, one, raw} from './der.mjs';
// Runs the synthetic status records through the profile entries.
import {readFileSync} from 'node:fs';
import {archiveTsaStatus, chainTsaStatus} from './archive-tsa-status.mjs';
import {collectClassical} from './cert-der.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessRawErs} from './raw-ers.mjs';
import {documentRuleResults} from './status-rules-documents-run.mjs';
import {delegateRow, DELEGATE_ROWS} from './signature-tsa-unused-entry-run.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name + '.json', import.meta.url)));
const bytes = item => Buffer.from(item.derBase64 ?? item.base64, 'base64');
const bounds = at => ({lowerMicros: BigInt(at - 1) * 1000000n, upperMicros: BigInt(at + 1) * 1000000n});
const policy = (ca, tsa, policyOid) => ({issuerSha256: ca.sha256, tsaSha256: tsa.sha256, policyOid, maxAccuracyMicros: 2000000});
const sourceEntry = (ca, tsa, policyOid) => ({issuerDer: bytes(ca), tsaDer: bytes(tsa), policy: policy(ca, tsa, policyOid)});

const summary = (result, status, records = [], composites = []) => ({status: status?.tsaStatus ?? null,
  code: result.failure?.code ?? result.reason ?? result.reasons?.[0] ?? null,
  decision: result.failure?.decision ?? result.decision ?? null,
  at: result.latestRecordAt ?? result.latestTsaRecordAt ?? null,
  signatureHashes: records.filter(record => ['crl', 'ocsp'].includes(record.role)).map(record => record.signatureHash),
  signatures: records.filter(record => record.role === 'crl' || record.role === 'ocsp').map(record => record.role),
  composites: composites.filter(record => record.role === 'crl' || record.role === 'ocsp').map(record => record.role)});

function archiveFixture(test, cases, data, entry) {
  const v = load(cases).cases.find(row => row.id === test);
  const corpus = load(data);
  const input = entry(v, corpus);
  const {result, records, composites} = collectClassical(() => archiveTsaStatus(input));
  return summary(result, result.statuses[0], records, composites);
}

function legacyRow(v, row) {
  if (row.vector === 'slh-rollover') return archiveFixture('archive-rollover-ocsp-slh-dsa-signer-ml-dsa-ca',
    'raw-timestamp-archive-rollover-cases', 'raw-timestamp-archive-rollover', (c, data) => {
      const [{tsa, ocspSigner}] = c.entries, signer = data.signers[ocspSigner];
      const own = sourceEntry(data.cas[data.tsas[tsa].ca], data.tsas[tsa], v.policyOid);
      return {admitted: [{...own, ocspSignerDer: bytes(signer), policy: {...own.policy, admitSlhDsa: true, ocspSignerSha256: signer.sha256}}],
        stamps: [{tsa: 0, ...bounds(Date.UTC(2026, 11, 10) / 1000)}], crls: [], ocsps: c.ocsps.map(id => bytes(data.ocsp[id]))};
    });
  if (row.vector === 'slh-delegate') return archiveFixture('slh-dsa-delegate-archive-under-ml-dsa-ca',
    'raw-timestamp-slh-dsa-delegate-cases', 'raw-timestamp-slh-dsa-delegate', (c, data) => {
      const tsa = data.tsas[c.tsa], own = sourceEntry(data.cas[tsa.ca], tsa, v.policyOid);
      return {admitted: [{...own, policy: {...own.policy, admitSlhDsa: true}}],
        stamps: [{tsa: 0, ...bounds(1796083200)}], crls: [], ocsps: [bytes(data.ocsp[c.ocsp])]};
    });
  if (row.vector === 'unreadable-issuer') {
    const corpus = load('raw-status-rules-documents');
    return documentRuleResults(corpus, {entry: 'chain', signature: 'open', archive: ['open'], unused: ['unreadable'],
      records: ['tsa-ocsp-good']}).direct;
  }
  if (row.vector === 'delegate-name') return delegateRow(DELEGATE_ROWS.find(candidate => candidate.id === row.case));
  if (row.vector === 'later-signed') {
    const data = v.laterDocuments;
    return Object.fromEntries(['cades', 'jades', 'pades'].map(format => {
      const observed = collectClassical(() => assessLaterRecordFixture(data, {sourceId: 'record-exit-test', compromiseMode: 'use-invalidity-date'}, null, {...row, format}));
      if (row.details) return [format, observed];
      const result = observed.result;
      const label = result.reason ? result.decision + '/' + result.reason : result.decision.replace(/^[A-Z]+_/, '');
      return [format, row.unauthenticated === undefined ? label :
        {label, unauthenticated: result.longTerm?.unauthenticatedLaterRecords}];
    }));
  }
  if (row.vector === 'later') {
    const corpus = load(row.corpus);
    return documentRuleResults({...corpus, objects: {...corpus.objects, ...v.objects}, ocsp: [...corpus.ocsp, ...(row.ocsp ?? [])]},
      {...corpus.rows.find(candidate => candidate.id === row.case), ...row.options});
  }
  if (row.vector !== 'slh-document') throw new Error('Unknown record exit fixture ' + row.vector);
  const base = load('raw-cades-lt');
  const objects = v.objects;
  const tsa = v.authorities.slh, timestamp = sourceEntry(objects[tsa.ca], objects[tsa.tsa], v.policyOid);
  const result = assessCadesMtcSignature({signedDataDer: bytes(objects[row.record]), documentDer: bytes(base.document),
    certificateDer: bytes(base.certificates.target), mtcPolicy: base.mtcPolicy, timestamp});
  return result.reason ?? result.decision;
}

export function recordExitResult(v, row, entry = 'archive', order = 'alone') {
  if (row.vector) return legacyRow(v, entry === 'details' ? {...row, details: true} : row);
  const objects = v.objects;
  const a = v.authorities[row.family], der = id => recordFixtureBytes(v, objects[id]);
  const own = sourceEntry(objects[a.ca], objects[a.tsa], v.policyOid);
  if (row.signer === 'rollover') {
    const prefix = row.kind.toLowerCase();
    own[prefix + 'SignerDer'] = der(a.rollover);
    own.policy[prefix + 'SignerSha256'] = objects[a.rollover].sha256;
  }
  if (row.rollover) {
    own.ocspSignerDer = der(row.rollover);
    own.policy.ocspSignerSha256 = objects[row.rollover].sha256;
  }
  const ids = {alone: [row.record], before: [row.record, row.good], after: [row.good, row.record], absent: []}[order];
  const list = kind => [...(row.extra?.[kind] ?? []), ...(row.kind === kind ? ids : [])].map(der);
  const crls = list('CRL'), ocsps = list('OCSP'), stamp = {tsa: 0, ...bounds(v.epoch)};
  const {result, records, composites} = collectClassical(() => {
    if (entry === 'archive') return archiveTsaStatus({stamps: [stamp], admitted: [own], crls, ocsps});
    if (entry === 'signature') return chainTsaStatus({signature: {...own, ...stamp}, stamps: [], admitted: [], crls, ocsps});
    if (entry === 'chain') return chainTsaStatus({signature: {...own, ...stamp}, stamps: [stamp], admitted: [own], crls, ocsps});
    if (entry === 'ers') {
      const data = v.evidence[row.family];
      return assessRawErs({evidenceDer: der(data.record), objectDer: der(data.covered), timestampEvidence: [[own]], crls, ocsps});
    }
    throw new Error('Unknown record exit entry ' + entry);
  });
  const status = entry === 'signature' ? result.signatureStatus : (result.statuses ?? result.observations)?.[0];
  return summary(result, status, records, composites);
}

const b64 = item => Buffer.from(item.base64, 'base64');

export function recordFixtureBytes(corpus, record) {
  if (!record.parts) return bytes(record);
  return Buffer.concat(record.parts.map(part => Buffer.from(
    typeof part === 'string' ? part : corpus.blobs[part].base64, 'base64')));
}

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

const authority = (corpus, id) => {
  const {tsa, issuer} = corpus.tsas[id];
  return {tsaDer: recordFixtureBytes(corpus, tsa), issuerDer: recordFixtureBytes(corpus, issuer), policy: {tsaSha256: tsa.sha256, issuerSha256: issuer.sha256,
    policyOid: corpus.policyOid, maxAccuracyMicros: 2000000}};
};
const FAULT = {missing: (r, k) => { delete r[k]; }, record: (r, k) => { r[k].recordSha256 = '0'.repeat(64); },
  source: (r, k) => { r[k].sourceId = 'another-source'; }, before: (r, k, T) => { r[k].observedAt = T + 400; },
  after: (r, k, _, corpus) => { r[k].observedAt = corpus.times.evaluation + 1; }};
const mergedRecord = (merged, id) => {
  const base64 = merged.objects[id.replace('merged:', '')].derBase64;
  return {kind: 'OCSP', base64, bytes: Buffer.from(base64, 'base64').length};
};

export function assessLaterRecordFixture(corpus, vectors, merged, {format, base = 'delegated', later = [], faults = {}, evaluatedAt = 'evaluation'}) {
  const T = corpus.times.signatureTimestamp;
  const c = corpus.certificates, relative = base.startsWith('relative'), delegated = base.includes('delegated');
  const ca = base === 'delegated-no-signing-use' ? c['ca-no-signing-use'] : c.ca;
  const added = later.map(id => {
    const record = corpus.records[id] ?? mergedRecord(merged, id);
    return record.parts ? {...record, base64: recordFixtureBytes(corpus, record).toString('base64')} : record;
  });
  const at = corpus.times[evaluatedAt] ?? T + evaluatedAt;
  const receipts = Object.fromEntries([...Object.values(corpus.baseRecords), ...Object.values(corpus.records)].map(r => [r.sha256,
    {recordSha256: r.sha256, observedAt: T + 600, sourceId: vectors.sourceId}]));
  for (const r of Object.values(corpus.baseRecords)) receipts[r.sha256].observedAt = T + 100;
  if (corpus.records['crl-good-late']) receipts[corpus.records['crl-good-late'].sha256].observedAt = corpus.times.lateRecord;
  for (const [id, fault] of Object.entries(faults)) FAULT[fault](receipts, corpus.records[id].sha256, T, corpus);
  const r = corpus.relative, issuance = relative ? {relative: {policy: r.policy, landmarkPublication: b64(r.landmarkPublication),
    referenceCheckpoint: {treeSize: r.referenceCheckpoint.treeSize, rootHash: Buffer.from(r.referenceCheckpoint.rootHashHex, 'hex')},
    checkpointSignatures: r.checkpointSignatures.map(s => ({idHex: s.idHex, message: b64(s.message), signature: b64(s.signature)})),
    subtreeConsistencyProof: Buffer.alloc(0)}} : {mtcPolicy: corpus.mtcPolicy};
  const der = item => recordFixtureBytes(corpus, item);
  const input = {certificateDer: der(c[relative ? 'relative-target' : 'target']), ...issuance, timestamp: authority(corpus, 'signature'), archive: authority(corpus, 'archive'),
    lt: {issuerDer: der(ca), evaluatedAt: at, ...(relative ? {} : issuance), statusPolicy: {issuerSha256: ca.sha256, sourceId: vectors.sourceId,
      crlDistributionPoint: corpus.crlDistributionPoint, compromiseMode: vectors.compromiseMode},
      ...(delegated ? {responderDer: der(c.responder), responderMtcPolicy: corpus.mtcPolicy, statusReceipts: receipts} : {})}};
  const document = der(corpus.documents[format === 'cades-e-ers' ? 'cades' : format][base]);
  if (format === 'pades') return assessPadesMtcSignature({...input, pdfBytes: pades(document, added)});
  if (format === 'jades') return assessJadesMtcSignature({...input, jwsJson: jades(document, added)});
  const ers = format === 'cades-e-ers';
  return assessCadesMtcSignature({...input, documentDer: b64(corpus.document), ...(ers ? {evidence: input.archive} : {}),
    signedDataDer: cades(document, added, ers ? corpus.evidence[later.join('+') || 'none'] : undefined)});
}
