// Runs the mtc-target-order group of the basicConstraints and version form corpus
// (vectors/raw-basic-constraints-form-mtc-target-order.json): each row through the MTC raw status entry (assessRawMtcStatus,
// a standalone MTC target and its CA representation, with the corpus MTC policy), and returns each row's result in the form
// of the expected results: `DECISION REASON` (the first reason, or the decision alone), or `throws CODE` for a thrown
// DerError. Other exceptions propagate.
import {assessRawMtcStatus} from './raw-status.mjs';
import {DerError} from './der.mjs';

const form = result => result.reasons?.length ? `${result.decision} ${result.reasons[0]}` : result.decision;

export function results(vectors) {
  const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');
  const sha = id => vectors.objects[id].sha256;
  const {sourceId, times, compromiseMode} = vectors;
  const run = ({entry, kind, target, issuer, record}) => {
    if (entry !== 'mtc' || kind !== 'CRL') throw new Error(`${entry} ${kind}`);
    return form(assessRawMtcStatus({kind, recordDer: d(record), targetDer: d(target), issuerDer: d(issuer),
      stateAt: times.stateAt, knownAt: times.knownAt,
      policy: {issuerSha256: sha(issuer), sourceId, compromiseMode, crlDistributionPoint: vectors.distributionPoint},
      admittedReceipt: {recordSha256: sha(record), observedAt: times.receiptAt, sourceId},
      mtcPolicy: structuredClone(vectors.mtcPolicy)}));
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
