// Runs the delegates group of the basicConstraints and version form corpus (vectors/raw-basic-constraints-form-delegates.json): each row
// through the TSA retirement entry (an OCSP source with carried delegates, or a CRL source), the status history, or the CAdES
// long-term values, and returns its result in the form of the expected results: `DECISION REASON` (the first reason, or the decision alone);
// for a status history `HISTORY_FACTS_RESOLVED, first fact DENY|ALLOW` or `DECISION REASON`; for the long-term values
// `CADES_LT_BOUND_CLAIMS, unauthenticated later records N`, or `DECISION CODE` for the code that ends the call, with the decision
// the CAdES entry gives it (decisionOf); and `throws CODE` for a thrown DerError, or the coded Error a status history ends with.
// Other exceptions propagate.
import {createHash} from 'node:crypto';
import {DerError} from './der.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';
import {assessLongTermValues, decisionOf} from './cades-mtc.mjs';

const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const form = result => result.reasons?.length ? `${result.decision} ${result.reasons[0]}` : result.decision;

function retirement(vectors, c) {
  const d = id => b64(vectors.objects[id].derBase64), {sourceId, times, policyOid, maxAccuracyMicros} = vectors;
  const tsaDer = d(c.tsa), issuerDer = d('issuer'), responseDer = d(`response-${c.tsa}`), coveredDer = d('covered');
  const timestampPolicy = {tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), policyOid, maxAccuracyMicros};
  if (c.path === 'crl') {
    const crlDer = d(c.crl);
    return form(assessRawTsaRetirement({responseDer, coveredDer, tsaDer, issuerDer, crlDer, timestampPolicy,
      sourcePolicy: {issuerSha256: sha(issuerDer), sourceId, scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
      admittedReceipt: {recordSha256: sha(crlDer), sourceId, observedAt: times.crlReceipt}, knownAt: times.crlKnown}));
  }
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
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:basic-constraints-form-delegates',
      scope: 'issuer:basic-constraints-form-delegates', sourceId, kind: 'OCSP', compromiseMode: vectors.compromiseMode,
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

// The long-term values of an MTC signer certificate with one protected record of the MTC CA and one later record of K. The
// timestamp's TSA and its CA are the corpus's TSA and CA; the long-term values read only that they are carried.
function longTerm(vectors, c) {
  const d = id => b64(vectors.objects[id].derBase64), {mtcTimes: t, sourceId} = vectors;
  const certificateDer = d('mtc-target'), timestamp = {tsaDer: d('tsa-v3'), issuerDer: d('issuer')};
  const micros = seconds => String(BigInt(seconds) * 1000000n);
  let value;
  try {
    value = assessLongTermValues({carried: [certificateDer, d('mtc-ca'), timestamp.tsaDer, timestamp.issuerDer], certificateDer, timestamp,
      records: [{kind: 'OCSP', bytes: d('mtc-base-record')}], laterRecords: [{kind: 'OCSP', bytes: d(c.record)}],
      stamp: {genTimeMicros: micros(t.stamp), accuracyMicros: '1000000', claimedUpperBoundMicros: micros(t.stamp + 1)},
      lt: {issuerDer: d('mtc-ca'), evaluatedAt: t.evaluation, mtcPolicy: structuredClone(vectors.mtcPolicy),
        statusPolicy: {issuerSha256: vectors.objects['mtc-ca'].sha256, sourceId, crlDistributionPoint: vectors.mtcCrlDistributionPoint,
          compromiseMode: vectors.compromiseMode}}});
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    return {actual: `${decisionOf(error.code)} ${error.code}`};
  }
  return {actual: `CADES_LT_BOUND_CLAIMS, unauthenticated later records ${value.unauthenticatedLaterRecords}`,
    unauthenticatedLaterRecords: value.unauthenticatedLaterRecords};
}

export function results(vectors) {
  return vectors.cases.map(c => {
    try {
      if (c.path === 'lt') return {id: c.id, ...longTerm(vectors, c)};
      return {id: c.id, actual: c.path === 'hist' ? history(vectors, c) : retirement(vectors, c)};
    } catch (error) {
      // The status history ends a call with an Error that carries a code of its own (status-resolution.mjs fail), as the
      // merged history tests read it (assert.throws with {code}); it counts as a thrown code here as a DerError does.
      const historyCode = c.path === 'hist' && error?.constructor === Error && /^[A-Z][A-Z0-9_]*$/.test(error.code ?? '');
      if (!(error instanceof DerError) && !historyCode) throw error;
      return {id: c.id, actual: `throws ${error.code}`};
    }
  });
}

// The value a row's expected names: a result string, {sameAs} the actual of that row, or {sameAs, reason} that
// row's decision with reason in place of its reason.
export function resolve(value, actual) {
  if (typeof value === 'string') return value;
  const other = actual.get(value.sameAs);
  if (value.reason === undefined || other === undefined || other === null) return other;
  return `${other.split(/[ ,]/)[0]} ${value.reason}`;
}
