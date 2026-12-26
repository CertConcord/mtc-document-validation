// Runs the responder-crl-order group of the basicConstraints and version form corpus
// (vectors/raw-basic-constraints-form-responder-crl-order.json): each row through the ordinary raw status entry
// (assessRawStatus, an OCSP record with its responder and the responder CRL), and returns each row's result in the form of
// the expected results: `DECISION REASON` (the first reason, or the decision alone), or `throws CODE` for a thrown DerError.
// Other exceptions propagate.
import {assessRawStatus} from './raw-status.mjs';
import {DerError} from './der.mjs';

const form = result => result.reasons?.length ? `${result.decision} ${result.reasons[0]}` : result.decision;

export function results(vectors) {
  const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');
  const sha = id => vectors.objects[id].sha256;
  const {sourceId, times, compromiseMode} = vectors;
  const run = ({kind, record, target, issuer, responder, responderCrl}) => {
    if (kind !== 'OCSP') throw new Error(kind);
    return form(assessRawStatus({kind, recordDer: d(record), targetDer: d(target), issuerDer: d(issuer),
      responderDer: d(responder), responderCrlDer: d(responderCrl), stateAt: times.stateAt, knownAt: times.knownAt,
      policy: {issuerSha256: sha(issuer), sourceId, compromiseMode, responderCrlSha256: sha(responderCrl),
        responderCrlDistributionPoint: vectors.responderCrlDistributionPoint},
      admittedReceipt: {recordSha256: sha(record), observedAt: times.receiptAt, sourceId}}));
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
