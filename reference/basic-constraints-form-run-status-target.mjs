// Runs the status-target group of the basicConstraints and version form corpus (vectors/raw-basic-constraints-form-status-target.json)
// and returns each row's result in the form of the expected results: `DECISION REASON` (the first reason, or the decision alone), or for a
// status history `HISTORY_FACTS_RESOLVED, first fact DENY|ALLOW`, `DECISION REASON` for another history decision, and
// `throws CODE` for a thrown DerError (or the coded Error a status history ends with). A row that cannot be built on the ordinary entry gives null. Other exceptions propagate.
import {assessRawStatus} from './raw-status.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';
import {DerError} from './der.mjs';

const b64 = value => Buffer.from(value, 'base64');

function statusRow(vectors, vector) {
  const d = id => b64(vectors.objects[id].derBase64), {times, sourceId} = vectors;
  const r = assessRawStatus({kind: vector.kind, recordDer: d(vector.record), targetDer: d(vector.target), issuerDer: d('issuer'),
    stateAt: times.stateAt, knownAt: times.knownAt,
    policy: {issuerSha256: vectors.objects.issuer.sha256, sourceId, compromiseMode: vectors.compromiseMode,
      ...(vector.kind === 'CRL' ? {crlDistributionPoint: vectors.distributionPoint} : {})},
    ...(vector.receipt ? {admittedReceipt: {recordSha256: vectors.objects[vector.record].sha256, observedAt: times.receiptAt, sourceId}} : {})});
  return r.reasons[0] ? `${r.decision} ${r.reasons[0]}` : r.decision;
}

function historyRow(vectors, vector) {
  const d = id => b64(vectors.objects[id].derBase64), h = vectors.history, item = h.heads[vector.head], {sourceId} = vectors;
  const r = resolveStatusHistory({targetDer: d(vector.target), issuerDer: d('issuer'), evaluatedAt: h.evaluatedAt,
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: `serial:${vector.target}`,
      scope: 'issuer:basic-constraints-form-status', sourceId, kind: 'OCSP', compromiseMode: vectors.compromiseMode,
      issuerSha256: vectors.objects.issuer.sha256},
    publicationPolicy: h.publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true,
      publicationDeadlineSeconds: 60, headObservedAt: h.headObservedAt},
    resolutionHead: {entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
      head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
      monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}}});
  if (r.decision === 'HISTORY_FACTS_RESOLVED') return `HISTORY_FACTS_RESOLVED, first fact ${r.facts[0].decision}`;
  return r.reason ? `${r.decision} ${r.reason}` : r.decision;
}

export function results(vectors) {
  return vectors.cases.map(vector => {
    if (vector.entry === 'not-built') return {id: vector.id, actual: null};
    try {
      return {id: vector.id, actual: vector.entry === 'history' ? historyRow(vectors, vector) : statusRow(vectors, vector)};
    } catch (error) {
      // The status history ends a call with an Error that carries a code of its own (status-resolution.mjs fail), as the
      // merged history tests read it (assert.throws with {code}); it counts as a thrown code here as a DerError does.
      const historyCode = vector.entry === 'history' && error?.constructor === Error && /^[A-Z][A-Z0-9_]*$/.test(error.code ?? '');
      if (!(error instanceof DerError) && !historyCode) throw error;
      return {id: vector.id, actual: `throws ${error.code}`};
    }
  });
}
