// Runs the MTC group of the basicConstraints and version form corpus (vectors/raw-basic-constraints-form-mtc.json): each row through
// the MTC status entry (the direct MTC path, a response of the CA or of a delegated MTC responder) or the standalone MTC
// issuance assessment, with the result in the form of the expected results.
import {createHash} from 'node:crypto';
import {DerError} from './der.mjs';
import {assessRawMtcStatus} from './raw-status.mjs';
import {assessRawMtcIssuance} from './raw-mtc-issuance.mjs';

const form = result => result.reasons?.length ? `${result.decision} ${result.reasons[0]}` : result.decision;

export function results(vectors) {
  const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');
  const sha = bytes => createHash('sha256').update(bytes).digest('hex');
  const {sourceId, times, compromiseMode} = vectors;
  const policyOf = c => ({...structuredClone(vectors.policy), ...(c.revokedRanges ? {revokedRanges: structuredClone(c.revokedRanges)} : {})});
  const run = c => {
    // The issuance assessment reports its reason, or ISSUANCE_PROVEN, which has none.
    if (c.entry === 'issuance') {
      const result = assessRawMtcIssuance({certificateDer: d(c.certificate), policy: policyOf(c)});
      return `reason ${result.reason ?? result.decision}`;
    }
    const recordDer = d(c.record), issuerDer = d(c.issuer);
    return form(assessRawMtcStatus({kind: 'OCSP', recordDer, targetDer: d(c.target), issuerDer, mtcPolicy: policyOf(c),
      ...(c.responder ? {responderDer: d(c.responder), responderMtcPolicy: policyOf(c)} : {}),
      ...(c.keys ? {responderKeyCertificates: c.keys.map(d)} : {}),
      stateAt: times.stateAt, knownAt: times.knownAt, policy: {issuerSha256: sha(issuerDer), sourceId, compromiseMode},
      admittedReceipt: {recordSha256: sha(recordDer), observedAt: times.receipt, sourceId}}));
  };
  return vectors.cases.map(c => {
    try {
      return {id: c.id, actual: run(c)};
    } catch (error) {
      if (error instanceof DerError) return {id: c.id, actual: `throws ${error.code}`};
      throw error;
    }
  });
}
