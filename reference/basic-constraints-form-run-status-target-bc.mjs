// Runs the status-target-bc group of the basicConstraints and version form corpus
// (vectors/raw-basic-constraints-form-status-target-bc.json): each row through the ordinary raw status entry
// (assessRawStatus) or the MTC raw status entry (assessRawMtcStatus, a standalone MTC target and its CA representation), and
// returns each row's result in the form of the expected results: `DECISION REASON` (the first reason, or the decision alone),
// or `throws CODE` for a thrown DerError. Other exceptions propagate.
import {assessRawMtcStatus, assessRawStatus} from './raw-status.mjs';
import {DerError} from './der.mjs';

const form = result => result.reasons?.length ? `${result.decision} ${result.reasons[0]}` : result.decision;

export function results(vectors) {
  const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');
  const sha = id => vectors.objects[id].sha256;
  const {sourceId, times, compromiseMode} = vectors;
  const run = ({entry, kind, target, issuer, record}) => {
    const input = {kind, recordDer: d(record), targetDer: d(target), issuerDer: d(issuer), stateAt: times.stateAt,
      knownAt: times.knownAt, policy: {issuerSha256: sha(issuer), sourceId, compromiseMode,
        ...(kind === 'CRL' ? {crlDistributionPoint: vectors.distributionPoint} : {})},
      admittedReceipt: {recordSha256: sha(record), observedAt: times.receiptAt, sourceId}};
    return form(entry === 'mtc' ? assessRawMtcStatus({...input, mtcPolicy: structuredClone(vectors.mtcPolicy)})
      : assessRawStatus(input));
  };
  return vectors.cases.map(c => {
    try {
      return {id: c.id, actual: run(c.inputs)};
    } catch (error) {
      if (error instanceof DerError) return {id: c.id, actual: `throws ${error.code}`};
      throw error;
    }
  });
}
