// Runs the rows of vectors/raw-status-rules.json: the direct status entries, the status history and the authority history.
import {createHash} from 'node:crypto';
import {resolveAuthorityHistory} from './history-resolution.mjs';
import {assessRawMtcStatus, assessRawStatus} from './raw-status.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

// The policy of the target or of its responder. In a row with the member open no policy has the key of the witness, and only that of the
// certificate that open names requires it.
const policyOf = (v, c, of) => {
  const policy = structuredClone(v.mtcPolicy);
  if (c.open) {
    delete policy.cosigners.find(x => x.role === 'witness').publicKeySpkiBase64;
    if (c.open !== of) policy.requiredRoles = policy.requiredRoles.filter(role => role !== 'witness');
  }
  return policy;
};
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

export function statusRuleResult(v, c) {
  const d = id => { const o = v.objects[id]; if (!o) throw new Error(`no object ${id}`); return b64(o.derBase64); };
  const {sourceId, times, publicationPolicy} = v, mtc = c.path === 'mtc' ? {mtcPolicy: policyOf(v, c, 'target')} : {};
  const signed = x => ({raw: b64(x.rawBase64), signature: b64(x.signatureBase64)});
  const head = id => { const h = v.heads[id]; return {entries: h.entryIds.map(d), anchor: h.anchor, proof: Buffer.from(h.proofHex, 'hex'),
    head: signed(h.head), monitor: signed(h.monitor)}; };
  const issuerDer = c.path && d(`${c.path}-issuer`);
  const policy = {sourceId, compromiseMode: 'use-invalidity-date', ...(issuerDer ? {issuerSha256: sha(issuerDer)} : {}),
    crlDistributionPoint: c.kind === 'CRL' ? v.crlDistributionPoint : null};
  try {
    if (c.entry === 'status') {
      const recordDer = d(c.record);
      const r = (c.path === 'mtc' ? assessRawMtcStatus : assessRawStatus)({kind: c.kind, recordDer, targetDer: d(c.target), issuerDer,
        ...mtc, ...(c.responder ? {responderDer: d(c.responder)} : {}), ...(c.open ? {responderMtcPolicy: policyOf(v, c, 'responder')} : {}),
        ...(c.negativeEvidence ? {negativeEvidence: true} : {}), stateAt: c.stateAt, knownAt: times.knownAt, policy,
        admittedReceipt: {recordSha256: sha(recordDer), observedAt: times.receiptAt, sourceId}});
      return r.reasons?.length ? `${r.decision} ${r.reasons[0]}` : r.decision;
    }
    if (c.entry === 'history') {
      const r = resolveStatusHistory({targetDer: d(c.target), issuerDer, ...mtc, evaluatedAt: c.evaluatedAt ?? times.evaluatedAt,
        statusPolicy: {...policy, profileId: 'documents:v1', role: 'certificate-status', subjectId: 'target', scope: 'issuer', kind: c.kind},
        publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true, publicationDeadlineSeconds: 60,
          headObservedAt: times.head}, resolutionHead: head(c.head), laterHeads: (c.later ?? []).map(head),
        ...(c.open ? {responderProofs: [{certificateSha256: sha(d(c.responder)), mtcPolicy: policyOf(v, c, 'responder')}]} : {})});
      return r.decision === 'BOUNDED' ? `BOUNDED ${r.reason}` : r.facts.map(f => `${f.decision}[${f.stateFrom - times.start},${
        f.stateUntil === Number.MAX_SAFE_INTEGER ? 'inf' : f.stateUntil - times.start})`).join(' ');
    }
    const a = v.authority;
    return resolveAuthorityHistory({document: b64(a.documentBase64), stateAt: a.stateAt, knownAt: a.knownAt, evaluatedAt: a.evaluatedAt,
      authorityPolicy: structuredClone(a.policy), premises: structuredClone(a.premises), publicationPolicy, resolutionHead: head('authority'),
      laterHeads: c.later.map(head)}).decision;
  } catch (error) {
    if (typeof error.code !== 'string') throw error;
    return error.code;
  }
}
