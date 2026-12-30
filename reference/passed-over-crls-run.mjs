// Runs the rows of vectors/raw-passed-over-crls.json: documents and the archive TSA status step (status-rules-documents-run.mjs), that step with a
// new key of the CA, status histories, and direct calls of the status and retirement entries. For tests only; no entry imports it.
import {chainTsaStatus} from './archive-tsa-status.mjs';
import {assessRawRetirementClosure, assessRetirementChain} from './raw-retirement-closure.mjs';
import {assessRawStatus} from './raw-status.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {documentRuleResults} from './status-rules-documents-run.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

const b64 = value => Buffer.from(value, 'base64');

export function passedOverResults(corpus, row) {
  if (row.entry === undefined || row.entry === 'chain') return documentRuleResults(corpus, row);
  const {sourceId, times, crlDistributionPoint} = corpus, d = id => b64(corpus.objects[id].derBase64), sha = id => corpus.objects[id].sha256, T = times.signatureTimestamp;
  const knownAt = T + 60 * times.evaluatedMinutes, minute = s => s === null || s === undefined ? 'none' : s === Number.MAX_SAFE_INTEGER ? 'end' : (s - T) / 60;
  const receipt = id => ({recordSha256: sha(id), sourceId, observedAt: knownAt}), record = id => `record-${id}`;
  const text = r => `${r.decision}${r.reasons?.length ? ` ${r.reasons[0]}` : r.reason ? ` ${r.reason}` : ''}`;
  const caught = run => { try { return {direct: run()}; } catch (error) { if (typeof error.code !== 'string') throw error; return {direct: `THROWS ${error.code}`}; } };
  const signer = row.signer === undefined ? {} : {crlSignerDer: d(row.signer)}, pinned = row.signer === undefined ? {} : {crlSignerSha256: sha(row.signer)};
  if (row.entry === 'rolled') return caught(() => {
    const micros = minutes => BigInt(T + 60 * minutes) * 1000000n;
    const entry = {tsaDer: d('tsa'), issuerDer: d('plain'), ...signer, policy: {tsaSha256: sha('tsa'), issuerSha256: sha('plain'), ...pinned, policyOid: corpus.policyOid, maxAccuracyMicros: 3600e6}};
    const x = chainTsaStatus({signature: {...entry, lowerMicros: micros(-30), upperMicros: micros(30)}, admitted: [entry], stamps: [{tsa: 0, lowerMicros: micros(80), upperMicros: micros(81)}],
      crls: row.records.map(id => d(record(id))), ocsps: []});
    return `${x.statuses.map(s => s.tsaStatus).join('/')} ${x.failure ? `${x.failure.decision} ${x.failure.code}` : 'none'} latest ${minute(x.latestRecordAt)}`;
  });
  if (row.entry === 'history') return caught(() => {
    const mtc = row.target.endsWith('-signer') || row.target.startsWith('mtc'), indirect = {indirect: 'crl-issuer', 'mtc-indirect': 'mtc-crl-issuer'}[row.target], item = corpus.heads[row.head], issuer = mtc ? 'ca' : 'plain';
    const envelope = ({rawBase64, signatureBase64}) => ({raw: b64(rawBase64), signature: b64(signatureBase64)});
    const r = resolveStatusHistory({targetDer: d(row.target), issuerDer: d(issuer), ...(mtc ? {mtcPolicy: structuredClone(corpus.mtcPolicy)} : {}), ...(indirect ? {} : signer), evaluatedAt: knownAt + 60,
      ...(indirect ? {crlIssuerDer: d(indirect), ...(mtc ? {crlIssuerProof: {mtcPolicy: structuredClone(corpus.mtcPolicy)}} : {}),
        ...(row.signer ? {crlIssuerSignerDer: d(row.signer), crlIssuerSignerProof: {mtcPolicy: structuredClone(corpus.mtcPolicy)}} : {})} : {}),
      statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'target', scope: 'issuer', kind: 'CRL', issuerSha256: sha(issuer), ...(indirect ? {} : pinned), sourceId, crlDistributionPoint,
        ...(indirect ? {crlIssuerSha256: sha(indirect), ...(row.signer ? {crlIssuerSignerSha256: sha(row.signer)} : {})} : {}), compromiseMode: 'use-invalidity-date'}, publicationPolicy: corpus.publicationPolicy,
      premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true, publicationDeadlineSeconds: 60, headObservedAt: knownAt},
      resolutionHead: {entries: item.entryIds.map(id => d(record(id))), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'), head: envelope(item.head), monitor: envelope(item.monitor)}});
    return r.decision === 'BOUNDED' ? `BOUNDED ${r.reason}` : r.facts.map(f => `${f.decision} ${minute(f.stateFrom)}/${minute(f.stateUntil)}`).join(' ');
  });
  if (row.entry === 'status') return caught(() => {
    const [id] = row.records, kind = corpus.ocsp.includes(id) ? 'OCSP' : 'CRL';
    const r = assessRawStatus({kind, recordDer: d(record(id)), targetDer: d(row.target), issuerDer: d('plain'), ...signer, stateAt: T + (row.target === 'short' ? 5900 : 6300), knownAt,
      policy: {issuerSha256: sha('plain'), ...pinned, sourceId, crlDistributionPoint, compromiseMode: 'use-invalidity-date', ...(row.delta ? {deltaDistributionPoint: crlDistributionPoint} : {}),
        ...(row.responder ? {responderCrlSha256: sha(record(row.responder)), responderCrlDistributionPoint: crlDistributionPoint} : {})}, admittedReceipt: receipt(record(id)),
      ...(row.delta ? {deltaDer: d(record(row.delta)), admittedDeltaReceipt: receipt(record(row.delta))} : {}), ...(row.part ? {reasonCrlDers: [d(record(row.part))], admittedReasonReceipts: [receipt(record(row.part))]} : {}),
      ...(row.responder ? {responderDer: d('pointed-delegate'), responderCrlDer: d(record(row.responder))} : {})});
    return r.reasons?.length ? text(r) : `${r.decision} ${r.status}`;
  });
  if (row.entry === 'closure') return caught(() => {
    const {policy, secondMonitor, checkAt, items} = corpus.closure, own = items[row.closure], item = corpus.heads.closure, publicationPolicy = structuredClone(corpus.publicationPolicy);
    const envelope = ({rawBase64, signatureBase64}) => ({raw: b64(rawBase64), signature: b64(signatureBase64)}), whole = x => Buffer.concat([b64(x.rawBase64), b64(x.signatureBase64)]);
    const {monitorId, monitorPublicKeySpkiBase64} = publicationPolicy;
    if (row.outer === 'monitors') publicationPolicy.monitorSuccession = [{monitorId, monitorPublicKeySpkiBase64}, secondMonitor];
    const authority = {tsaDer: d('tsa'), issuerDer: d('tsa-ca-open'), policy: {tsaSha256: sha('tsa'), issuerSha256: sha('tsa-ca-open'), policyOid: corpus.policyOid, maxAccuracyMicros: 3600e6}};
    const bytes = {...Object.fromEntries(Object.entries(own.objects).map(([id, object]) => [id, d(object)])), 'publication-head': whole(item.head), 'monitor-observation': whole(item.monitor),
      'consistency-proof': Buffer.alloc(0), 'log-entry:0': d(record(item.entryIds[0]))};
    const input = {policy: {...structuredClone(policy), publicationPolicy, preservationEvidence: {objectId: 'document', timestampEvidence: {'preservation-evidence': [[authority]]}}}, checkAt,
      publication: {entries: [bytes['log-entry:0']], head: envelope(item.head), monitor: envelope(item.monitor), proof: Buffer.alloc(0)},
      retrieved: Object.entries(own.receipts).map(([id, receipt]) => ({id, bytes: bytes[id], receipt: envelope(receipt)}))};
    const r = row.outer === 'chain' ? assessRetirementChain({...input, chain: own.chain.map(envelope)}) : assessRawRetirementClosure({...input, manifest: envelope(own.manifest)});
    return r.reasons.length ? `${r.decision} ${r.reasons[0].code} ${r.reasons[0].ersReason}` : r.decision;
  });
  return caught(() => {
    const source = row.crl ?? row.ocsp;
    return text(assessRawTsaRetirement({responseDer: d('timestamp-response'), coveredDer: d('timestamp-covered'), tsaDer: d('fresh-tsa'), issuerDer: d('plain'), ...signer, knownAt,
      timestampPolicy: {tsaSha256: sha('fresh-tsa'), issuerSha256: sha('plain'), policyOid: corpus.policyOid, maxAccuracyMicros: 3600e6},
      sourcePolicy: {issuerSha256: sha('plain'), sourceId, ...pinned, scope: row.crl ? 'DIRECT_ISSUER_COMPLETE_NO_CDP' : 'DIRECT_ISSUER_OCSP', ...(row.delta ? {deltaDistributionPoint: crlDistributionPoint} : {}),
        ...(row.responder ? {responderCrlSha256: sha(record(row.responder)), responderCrlDistributionPoint: crlDistributionPoint} : {})}, admittedReceipt: receipt(record(source)),
      ...(row.crl ? {crlDer: d(record(row.crl))} : {ocspDer: d(record(row.ocsp))}), ...(row.delta ? {deltaCrlDer: d(record(row.delta)), admittedDeltaReceipt: receipt(record(row.delta))} : {}),
      ...(row.responder ? {responderCrlDer: d(record(row.responder))} : {})}));
  });
}
