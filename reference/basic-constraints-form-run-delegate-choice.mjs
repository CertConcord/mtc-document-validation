// Runs the delegate-choice group of the basicConstraints and version form corpus
// (vectors/raw-basic-constraints-form-delegate-choice.json): each row through the TSA retirement entry (an OCSP source with
// carried delegates), the status history (with carried delegates and, where a row names them, caller-supplied responder
// certificates), or the chain TSA status step, and returns its result in the form of the expected results: `DECISION REASON`
// (the first reason, or the decision alone); for a status history `HISTORY_FACTS_RESOLVED, first fact DENY|ALLOW` or
// `DECISION REASON`; for the chain step the signature timestamp's tsaStatus with "supported" or with the failure code of the
// step; and `throws CODE` for a thrown DerError, or the coded Error a status history ends with. Other exceptions propagate.
import {createHash} from 'node:crypto';
import {chainTsaStatus} from './archive-tsa-status.mjs';
import {DerError} from './der.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const form = result => result.reasons?.length ? `${result.decision} ${result.reasons[0]}` : result.decision;

function retirement(vectors, c) {
  const d = id => b64(vectors.objects[id].derBase64), {sourceId, times, policyOid, maxAccuracyMicros} = vectors;
  const tsaDer = d(c.tsa), issuerDer = d('issuer'), responseDer = d(`response-${c.tsa}`), coveredDer = d('covered');
  const timestampPolicy = {tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), policyOid, maxAccuracyMicros};
  const ocspDer = d(c.record), crl = c.responderCrl ? d(c.responderCrl) : null;
  return form(assessRawTsaRetirement({responseDer, coveredDer, tsaDer, issuerDer, ocspDer, ...(crl ? {responderCrlDer: crl} : {}),
    timestampPolicy, sourcePolicy: {issuerSha256: sha(issuerDer), sourceId, scope: 'DIRECT_ISSUER_OCSP',
      ...(crl ? {responderCrlSha256: sha(crl), responderCrlDistributionPoint: vectors.responderCrlDistributionPoint} : {})},
    admittedReceipt: {recordSha256: sha(ocspDer), sourceId, observedAt: times.receipt}, knownAt: times.known}));
}

function history(vectors, c) {
  const d = id => b64(vectors.objects[id].derBase64), h = vectors.history, item = h.heads[c.head], {sourceId, times} = vectors;
  const crl = c.responderCrl ? d(c.responderCrl) : null;
  const r = resolveStatusHistory({targetDer: d('history-target'), issuerDer: d('issuer'), evaluatedAt: times.evaluation,
    ...(crl ? {responderCrlDer: crl} : {}),
    ...(c.external ? {responderCertificates: c.external.map(d)} : {}),
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:basic-constraints-form-delegate-choice',
      scope: 'issuer:basic-constraints-form-delegate-choice', sourceId, kind: 'OCSP', compromiseMode: vectors.compromiseMode,
      issuerSha256: vectors.objects.issuer.sha256,
      ...(crl ? {responderCrlSha256: sha(crl), responderCrlDistributionPoint: vectors.responderCrlDistributionPoint} : {})},
    publicationPolicy: h.publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true,
      publicationDeadlineSeconds: 60, headObservedAt: times.head},
    resolutionHead: {entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
      head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
      monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}}});
  if (r.decision === 'HISTORY_FACTS_RESOLVED') return `HISTORY_FACTS_RESOLVED, first fact ${r.facts[0].decision}`;
  return r.reason ? `${r.decision} ${r.reason}` : r.decision;
}

// The chain step with the row's TSA certificate as the signature timestamp's TSA, no archive timestamp and no record, the
// stamp one second either side of the chain time.
function chain(vectors, c) {
  const d = id => b64(vectors.objects[id].derBase64), micros = s => BigInt(s) * 1000000n;
  const status = chainTsaStatus({signature: {tsaDer: d(c.tsa), issuerDer: d(c.issuer), lowerMicros: micros(vectors.chainTimes.stamp - 1),
    upperMicros: micros(vectors.chainTimes.stamp + 1)}, stamps: [], admitted: [], crls: c.records.map(d), ocsps: []});
  const tsaStatus = status.signatureStatus.tsaStatus;
  return status.failure === null ? `${tsaStatus} supported` : `${tsaStatus} ${status.failure.code}`;
}

export function results(vectors) {
  return vectors.cases.map(c => {
    const {path} = c.inputs;
    try {
      if (path === 'chain') return {id: c.id, actual: chain(vectors, c.inputs)};
      if (path === 'hist') return {id: c.id, actual: history(vectors, c.inputs)};
      if (path === 'ret') return {id: c.id, actual: retirement(vectors, c.inputs)};
      throw new Error(`unknown path ${path}`);
    } catch (error) {
      // The status history ends a call with an Error that carries a code of its own (status-resolution.mjs fail), as the
      // merged history tests read it (assert.throws with {code}); it counts as a thrown code here as a DerError does.
      const historyCode = path === 'hist' && error?.constructor === Error && /^[A-Z][A-Z0-9_]*$/.test(error.code ?? '');
      if (!(error instanceof DerError) && !historyCode) throw error;
      return {id: c.id, actual: `throws ${error.code}`};
    }
  });
}
