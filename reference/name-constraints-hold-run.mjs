// Runs the name constraints hold corpus (vectors/raw-name-constraints-hold.json): each row through its entry, with the result in
// the form of the expected results: `DECISION FIRST_REASON` (or the decision alone); for the status history its facts as
// `DECISION[from,until)`, in seconds from the corpus origin, separated by spaces; for a history whose facts are then assessed,
// the two decisions with their first reason code at the two states, separated by ` / `; and `throws CODE` for a thrown DerError
// or coded Error. A case may set its own status times (its member status).
import {createHash} from 'node:crypto';
import {DerError} from './der.mjs';
import {assessRawMtcStatus, assessRawStatus, mtcStatusForHistory, statusForHistory} from './raw-status.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {assessHistory} from './history.mjs';
import {assessRawTimestampTokenHeld} from './raw-timestamp.mjs';

const form = r => r.reasons?.length ? `${r.decision} ${r.reasons[0]}` : r.decision;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

export function results(v, cases = v.cases) {
  const d = id => { const o = v.objects[id]; if (!o) throw new Error(`no object ${id}`); return Buffer.from(o.derBase64, 'base64'); };
  const {sourceId, origin, mtc, tsa: ts, history: h} = v;
  let st = v.status;
  const receipt = recordDer => ({recordSha256: sha(recordDer), observedAt: st.receiptAt, sourceId});

  const statusInput = c => {
    const recordDer = d(c.record), issuerDer = d(c.issuer);
    const crl = c.responderCrl ? d(c.responderCrl) : null;
    return {kind: c.kind, recordDer, targetDer: d(c.target), issuerDer, stateAt: st.stateAt, knownAt: st.knownAt,
      ...(c.responder ? {responderDer: d(c.responder)} : {}), ...(crl ? {responderCrlDer: crl} : {}),
      policy: {issuerSha256: sha(issuerDer), sourceId, compromiseMode: 'use-invalidity-date',
        ...(c.kind === 'CRL' ? {crlDistributionPoint: st.distributionPoint} : {}),
        ...(crl ? {responderCrlSha256: sha(crl), responderCrlDistributionPoint: st.responderCrlDistributionPoint} : {})},
      admittedReceipt: receipt(recordDer)};
  };
  const mtcInput = c => {
    const recordDer = d(c.record), issuerDer = d(c.issuer);
    return {kind: c.kind, recordDer, targetDer: d(c.target), issuerDer, mtcPolicy: structuredClone(mtc.policy),
      stateAt: st.stateAt, knownAt: st.knownAt,
      policy: {issuerSha256: sha(issuerDer), sourceId, compromiseMode: 'use-invalidity-date',
        ...(c.kind === 'CRL' ? {crlDistributionPoint: mtc.distributionPoint} : {})},
      admittedReceipt: receipt(recordDer)};
  };
  const timestampPolicy = (tsaDer, issuerDer) => ({tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), policyOid: ts.policyOid,
    maxAccuracyMicros: ts.maxAccuracyMicros});
  const retire = c => {
    const tsaDer = d(c.tsa), issuerDer = d(c.issuer), recordDer = d(c.record), ocsp = c.entry === 'retire-ocsp';
    return form(assessRawTsaRetirement({responseDer: d(c.response), coveredDer: d('covered'), tsaDer, issuerDer,
      ...(ocsp ? {ocspDer: recordDer} : {crlDer: recordDer}),
      timestampPolicy: timestampPolicy(tsaDer, issuerDer),
      sourcePolicy: {issuerSha256: sha(issuerDer), sourceId, scope: ocsp ? 'DIRECT_ISSUER_OCSP' : 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
      admittedReceipt: {recordSha256: sha(recordDer), sourceId, observedAt: ts.receiptAt}, knownAt: ts.knownAt}));
  };
  // The archive timestamp token, read as the document entries read it, with a hold object of their kind.
  const tokenHeld = c => {
    const tsaDer = d(c.tsa), issuerDer = d(c.issuer);
    return form(assessRawTimestampTokenHeld({tokenDer: d(c.token), coveredDer: d('covered'), tsaDer, issuerDer,
      policy: timestampPolicy(tsaDer, issuerDer)}, {form: null}));
  };
  const head = x => ({entries: x.entries.map(d), anchor: x.anchor, proof: Buffer.from(x.proofHex, 'hex'),
    head: {raw: d(x.head), signature: d(`${x.head}-signature`)}, monitor: {raw: d(x.monitor), signature: d(`${x.monitor}-signature`)}});
  const resolve = c => {
    const issuerDer = d(c.issuer);
    return resolveStatusHistory({targetDer: d(c.target), issuerDer, evaluatedAt: h.evaluatedAt,
      ...(c.mtc ? {mtcPolicy: structuredClone(mtc.policy)} : {}),
      statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: `serial:${c.serial}`, scope: h.scope, sourceId,
        kind: 'OCSP', compromiseMode: 'use-invalidity-date', crlDistributionPoint: null, issuerSha256: sha(issuerDer)},
      publicationPolicy: h.publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true,
        publicationDeadlineSeconds: 60, headObservedAt: h.headObservedAt},
      resolutionHead: head(c.resolution), laterHeads: (c.later ?? []).map(head)});
  };
  const facts = r => {
    if (r.decision !== 'HISTORY_FACTS_RESOLVED') return r.reason ? `${r.decision} ${r.reason}` : r.decision;
    return r.facts.map(x => `${x.decision}[${x.stateFrom - origin},${x.stateUntil === Number.MAX_SAFE_INTEGER ? 'inf'
      : x.stateUntil - origin})`).join(' ');
  };
  const assessed = c => {
    const r = resolve(c);
    if (r.decision !== 'HISTORY_FACTS_RESOLVED') return facts(r);
    return c.states.map(state => {
      const a = assessHistory({stateAt: origin + state, knownAt: origin + h.assessedKnownAt, facts: r.facts, policy: {profileId: 'documents:v1',
        requirements: [{role: 'certificate-status', subjectId: `serial:${c.serial}`, scope: h.scope, sourceId}]}});
      return `${a.decision} ${a.reasons[0]?.code ?? ''}`.trim();
    }).join(' / ');
  };

  const RUN = {
    status: c => form(assessRawStatus(statusInput(c))),
    'status-for-history': c => form(statusForHistory(statusInput(c), [], new Map())),
    'mtc-status': c => form(assessRawMtcStatus(mtcInput(c))),
    'mtc-for-history': c => form(mtcStatusForHistory(mtcInput(c), [], () => {}, new Map())),
    'retire-crl': retire, 'retire-ocsp': retire, 'token-held': tokenHeld,
    history: c => facts(resolve(c)), 'history-assessed': assessed};
  return cases.map(c => {
    st = {...v.status, ...c.status};
    try {
      return {id: c.id, actual: RUN[c.entry](c)};
    } catch (error) {
      const coded = error?.constructor === Error && /^[A-Z][A-Z0-9_]*$/.test(error.code ?? '');
      if (error instanceof DerError || coded) return {id: c.id, actual: `throws ${error.code}`};
      throw error;
    }
  });
}
