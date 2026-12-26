// Runs the seven-bit decode corpus (vectors/raw-seven-bit-decode.json): each row through its entry, with the result in the form
// of the expected results: `DECISION FIRST_REASON` (or the decision alone); for the archive TSA status step
// `tsaStatus=X supported=B failure=DECISION CODE|none`; for the status history `HISTORY_FACTS_RESOLVED, first fact X` or its
// decision and reason; for an evidence record its decision and first reason with the tsaStatus of its first observation; and
// `throws CODE` for a thrown DerError or coded Error.
import {createHash} from 'node:crypto';
import {DerError} from './der.mjs';
import {assessRawMtcStatus, assessRawStatus} from './raw-status.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';
import {assessRawTimestamp} from './raw-timestamp.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {archiveTsaStatus} from './archive-tsa-status.mjs';
import {assessRawErs} from './raw-ers.mjs';

const form = r => r.reasons?.length ? `${r.decision} ${r.reasons[0]}` : r.decision;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

export function results(v) {
  const d = id => { const o = v.objects[id]; if (!o) throw new Error(`no object ${id}`); return Buffer.from(o.derBase64, 'base64'); };
  const {sourceId, compromiseMode, status: st, tsa: ts, mtc} = v;

  const statusCrl = c => {
    const recordDer = d(c.record), issuerDer = d(c.issuer);
    const receipt = der => ({recordSha256: sha(der), observedAt: st.receiptAt, sourceId});
    return form(assessRawStatus({kind: 'CRL', recordDer, targetDer: d(c.target), issuerDer, stateAt: st.stateAt, knownAt: st.knownAt,
      policy: {issuerSha256: sha(issuerDer), sourceId, compromiseMode, crlDistributionPoint: st.distributionPoint,
        ...(c.delta ? {deltaDistributionPoint: st.deltaDistributionPoint} : {})},
      admittedReceipt: receipt(recordDer),
      ...(c.delta ? {deltaDer: d(c.delta), admittedDeltaReceipt: receipt(d(c.delta))} : {}),
      ...(c.reasonCrls ? {reasonCrlDers: c.reasonCrls.map(d), admittedReasonReceipts: c.reasonCrls.map(id => receipt(d(id)))} : {})}));
  };

  const statusOcsp = c => {
    const recordDer = d(c.record), issuerDer = d(c.issuer);
    const crl = c.responderCrl ? d(c.responderCrl) : null;
    return form(assessRawStatus({kind: 'OCSP', recordDer, targetDer: d(c.target), issuerDer, stateAt: st.stateAt, knownAt: st.knownAt,
      ...(c.responder ? {responderDer: d(c.responder)} : {}), ...(crl ? {responderCrlDer: crl} : {}),
      ...(c.keyCerts ? {responderKeyCertificates: c.keyCerts.map(d)} : {}),
      policy: {issuerSha256: sha(issuerDer), sourceId, compromiseMode,
        ...(crl ? {responderCrlSha256: sha(crl), responderCrlDistributionPoint: st.responderCrlDistributionPoint} : {})},
      admittedReceipt: {recordSha256: sha(recordDer), observedAt: st.receiptAt, sourceId}}));
  };

  const history = c => {
    const item = st.heads[c.head], issuerDer = d(c.issuer);
    const r = resolveStatusHistory({targetDer: d(c.target), issuerDer, evaluatedAt: st.evaluatedAt,
      statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: `serial:${c.target}`, scope: 'issuer:seven-bit',
        sourceId, kind: 'OCSP', compromiseMode, issuerSha256: sha(issuerDer)},
      publicationPolicy: st.publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true,
        publicationDeadlineSeconds: 60, headObservedAt: st.headObservedAt},
      resolutionHead: {entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
        head: {raw: Buffer.from(item.head.rawBase64, 'base64'), signature: Buffer.from(item.head.signatureBase64, 'base64')},
        monitor: {raw: Buffer.from(item.monitor.rawBase64, 'base64'), signature: Buffer.from(item.monitor.signatureBase64, 'base64')}}});
    if (r.decision === 'HISTORY_FACTS_RESOLVED') return `HISTORY_FACTS_RESOLVED, first fact ${r.facts[0].decision}`;
    return r.reason ? `${r.decision} ${r.reason}` : r.decision;
  };

  const timestampPolicy = (tsaDer, issuerDer) => ({tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), policyOid: ts.policyOid,
    maxAccuracyMicros: ts.maxAccuracyMicros});

  const timestamp = c => {
    const tsaDer = d(c.tsa), issuerDer = d(c.issuer);
    return form(assessRawTimestamp({responseDer: d(c.response), coveredDer: d('covered'), tsaDer, issuerDer,
      policy: timestampPolicy(tsaDer, issuerDer)}));
  };

  const retire = c => {
    const tsaDer = d(c.tsa), issuerDer = d(c.issuer), recordDer = d(c.record);
    const crl = c.responderCrl ? d(c.responderCrl) : null;
    const ocsp = c.entry === 'retire-ocsp';
    return form(assessRawTsaRetirement({responseDer: d(c.response), coveredDer: d('covered'), tsaDer, issuerDer,
      ...(ocsp ? {ocspDer: recordDer} : {crlDer: recordDer}), ...(crl ? {responderCrlDer: crl} : {}),
      timestampPolicy: timestampPolicy(tsaDer, issuerDer),
      sourcePolicy: {issuerSha256: sha(issuerDer), sourceId, scope: ocsp ? 'DIRECT_ISSUER_OCSP' : c.scope,
        ...(c.crlDistributionPoint ? {crlDistributionPoint: c.crlDistributionPoint} : {}),
        ...(crl ? {responderCrlSha256: sha(crl), responderCrlDistributionPoint: ts.responderCrlDistributionPoint} : {})},
      admittedReceipt: {recordSha256: sha(recordDer), sourceId, observedAt: ts.receiptAt}, knownAt: ts.knownAt}));
  };

  const archive = c => {
    const status = archiveTsaStatus({admitted: [{tsaDer: d(c.tsa), issuerDer: d(c.issuer)}], crls: c.crls.map(d), ocsps: c.ocsps.map(d),
      stamps: [{tsa: 0, lowerMicros: BigInt(ts.stampMicros[0]), upperMicros: BigInt(ts.stampMicros[1])}]});
    const f = status.failure;
    return `tsaStatus=${status.statuses[0].tsaStatus} supported=${status.supported[0]} failure=${f ? `${f.decision} ${f.code}` : 'none'}`;
  };

  const ers = c => {
    const tsaDer = d(c.tsa), issuerDer = d(c.issuer);
    const r = assessRawErs({evidenceDer: d(c.evidence), objectDer: d('covered'),
      timestampEvidence: [[{tsaDer, issuerDer, policy: timestampPolicy(tsaDer, issuerDer)}]], crls: c.crls.map(d), ocsps: c.ocsps.map(d)});
    const tsaStatus = r.observations?.[0]?.tsaStatus;
    return `${form(r)}${tsaStatus === undefined ? '' : ` tsaStatus=${tsaStatus}`}`;
  };

  // The MTC status entry on the direct MTC path: kind OCSP with a response of the MTC CA, or kind CRL with negativeEvidence
  // (entry mtc-negative) with a CRL of the MTC CA.
  const mtcStatus = c => {
    const recordDer = d(c.record), issuerDer = d(mtc.ca);
    return form(assessRawMtcStatus({kind: c.kind, recordDer, targetDer: d(c.target), issuerDer, mtcPolicy: structuredClone(mtc.policy),
      ...(c.entry === 'mtc-negative' ? {negativeEvidence: true} : {}), stateAt: mtc.stateAt, knownAt: mtc.knownAt,
      policy: {issuerSha256: sha(issuerDer), sourceId, compromiseMode,
        ...(c.kind === 'CRL' ? {crlDistributionPoint: mtc.distributionPoint} : {})},
      admittedReceipt: {recordSha256: sha(recordDer), observedAt: mtc.receiptAt, sourceId}}));
  };

  const RUN = {'status-crl': statusCrl, 'status-ocsp': statusOcsp, history, timestamp, 'retire-crl': retire, 'retire-ocsp': retire,
    archive, ers, 'mtc-status': mtcStatus, 'mtc-negative': mtcStatus};
  return v.cases.map(c => {
    try {
      return {id: c.id, actual: RUN[c.entry](c)};
    } catch (error) {
      const coded = error?.constructor === Error && /^[A-Z][A-Z0-9_]*$/.test(error.code ?? '');
      if (error instanceof DerError || coded) return {id: c.id, actual: `throws ${error.code}`};
      throw error;
    }
  });
}
