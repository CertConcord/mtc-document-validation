// Runs the rows of vectors/raw-status-rules-documents.json: complete CAdES, PAdES and JAdES documents, an evidence record of two
// tokens, and direct calls of the archive TSA status step. For tests only; no entry imports it.
import {chainTsaStatus} from './archive-tsa-status.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {withRecords} from './name-constraints-documents-run.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessRawErs} from './raw-ers.mjs';

const text = r => r.reason ? `${r.decision} ${r.reason}` : r.reasons?.length ? `${r.decision} ${r.reasons[0]}` : r.decision;

// A positive result with archive data names the TSA status of the signature timestamp and of each archive timestamp.
const documentText = r => {
  const archive = (r.archiveTimestamps ?? r.documentTimestamps ?? []).flatMap(a => a.tokens ?? [a]);
  const statuses = r.reason || !(archive.length || r.evidenceRecords) ? '' : ` ${[r.timestamp, ...archive].map(s => s.tsaStatus).join('/')}`;
  return `${text(r).replace(/^[CJP]ADES_/, '')}${statuses}`;
};

// The results of one row by name: a document row has one for each format, another row the one named direct.
export function documentRuleResults(corpus, row) {
  const {sourceId, times, mtcPolicy} = corpus;
  const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64'), sha = id => corpus.objects[id].sha256;
  const tsaOf = ca => ca === 'other' ? 'other-tsa' : 'tsa', minute = s => s === null ? 'none' : (s - times.signatureTimestamp) / 60;
  const rollover = row.ocspSigner;
  const authority = ca => ({tsaDer: d(tsaOf(ca)), issuerDer: d(`tsa-ca-${ca}`), ...(rollover ? {ocspSignerDer: d(rollover)} : {}), policy: {...(rollover ? {ocspSignerSha256: sha(rollover)} : {}), tsaSha256: sha(tsaOf(ca)), issuerSha256: sha(`tsa-ca-${ca}`),
    policyOid: corpus.policyOid, maxAccuracyMicros: 3600e6}});
  const records = row.records.map(r => ({kind: corpus.ocsp.includes(r) ? 'OCSP' : 'CRL', bytes: d(`record-${r}`)}));
  const [ocsps, crls] = ['OCSP', 'CRL'].map(kind => records.filter(r => r.kind === kind).map(r => r.bytes));
  if (row.entry === 'ers') {
    const r = assessRawErs({evidenceDer: d('evidence-record'), objectDer: d('evidence-object'), timestampEvidence: [row.cas.map(authority)], crls, ocsps});
    return {direct: r.decision === 'BOUND_CLAIMS' ? `BOUND_CLAIMS latest ${minute(r.latestTsaRecordAt)}` : text(r)};
  }
  if (row.entry === 'chain') {
    const archive = row.archive ?? [], micros = minutes => BigInt(times.signatureTimestamp + 60 * minutes) * 1000000n;
    const x = chainTsaStatus({signature: {...authority(row.signature), lowerMicros: micros(-30), upperMicros: micros(30)},
      admitted: [...archive, ...(row.unused ?? [])].map(authority), stamps: archive.map((_, tsa) => ({tsa, lowerMicros: micros(80 + tsa), upperMicros: micros(81 + tsa)})),
      crls, ocsps, ...(row.record ? {record: {entry: authority(row.record),
        stamps: [{attribute: 0, value: 0, lowerMicros: micros(90), upperMicros: micros(91)}]}} : {})});
    return {direct: `${[x.signatureStatus, ...x.statuses].map(s => s.tsaStatus).join('/')} ${x.failure ? `${x.failure.decision} ${x.failure.code}` : 'none'} ${
      x.recordStands ? 'stands' : 'falls'} latest ${minute(x.latestRecordAt)}`};
  }
  // In an unproven row the second cosigner of the responder has no key in the policies, and that of the responder requires it.
  const targetPolicy = structuredClone(mtcPolicy);
  if (row.unproven) delete targetPolicy.cosigners.find(c => c.role === 'witness').publicKeySpkiBase64;
  const responderMtcPolicy = structuredClone(targetPolicy);
  if (row.unproven) responderMtcPolicy.requiredRoles.push('witness');
  const evaluatedAt = times.signatureTimestamp + 60 * (row.evaluatedMinutes ?? times.evaluatedMinutes), lta = row.level === 'lta', signer = `${row.signer}-signer`;
  const receipts = Object.keys(corpus.objects).filter(o => o.startsWith('record-') && !row.unknown?.includes(o.slice(7))).map(o => [sha(o), {recordSha256: sha(o), sourceId, observedAt: evaluatedAt}]);
  // The landmark-relative signer of a relative row, whose checkpoint its CA signs.
  const issuance = () => row.relative ? {relative: {policy: structuredClone(corpus.relative.policy), landmarkPublication: d(corpus.relative.landmarkPublication),
    referenceCheckpoint: {treeSize: 1, rootHash: Buffer.from(corpus.relative.rootHashHex, 'hex')}, checkpointSignatures: [{idHex: corpus.relative.policy.caIdHex,
      message: d(corpus.relative.checkpoint), signature: d(corpus.relative.checkpointSignature)}], subtreeConsistencyProof: Buffer.alloc(0)}} : {mtcPolicy: structuredClone(targetPolicy)};
  const input = {certificateDer: d(signer), ...issuance(), timestamp: authority(row.tsa.signature),
    ...(lta ? {archive: authority(row.tsa.archive)} : {}), ...(row.level === 'ers' ? {evidence: authority(row.tsa.archive)} : {}),
    lt: {issuerDer: d('ca'), evaluatedAt, ...(row.relative ? {} : issuance()), statusPolicy: {issuerSha256: sha('ca'), sourceId,
      crlDistributionPoint: corpus.crlDistributionPoint, compromiseMode: 'use-invalidity-date', ...(row.deltaPoint ? {deltaDistributionPoint: corpus.crlDistributionPoint} : {})},
    ...(lta ? {responderDer: d('responder'), responderMtcPolicy, statusReceipts: Object.fromEntries(receipts)} : {})}};
  const {cades, jades, pades} = withRecords, run = {
    cades: base => assessCadesMtcSignature({...input, documentDer: d('cades-document'), signedDataDer: records.length ? cades(base, records) : base}),
    jades: base => assessJadesMtcSignature({...input, jwsJson: jades(base, row.level, records)}),
    pades: base => assessPadesMtcSignature({...input, pdfBytes: pades(base, row.level, records, [signer, 'ca', 'tsa', `tsa-ca-${row.tsa.signature}`].map(d))})
  };
  return Object.fromEntries(row.formats.map(format =>
    [format, documentText(run[format](d(`${row.signer}-${row.tsa.signature}-${format}-${row.document}`)))]));
}
