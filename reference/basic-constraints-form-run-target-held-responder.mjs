// Runs the target-held-responder group of the basicConstraints and version form corpus
// (vectors/raw-basic-constraints-form-target-held-responder.json): each row through the ordinary raw status entry
// (assessRawStatus) or the MTC raw status entry (assessRawMtcStatus, with the corpus MTC policy), an OCSP response signed by
// the CA or by its delegate with the responder CRL that shows the delegate's status, and returns each row's result in the
// form of the expected results: `DECISION REASON` (the first reason, or the decision alone), or `throws CODE` for a thrown
// DerError. Other exceptions propagate.
import {assessRawStatus, assessRawMtcStatus} from './raw-status.mjs';
import {DerError} from './der.mjs';

const form = result => result.reasons?.length ? `${result.decision} ${result.reasons[0]}` : result.decision;

export function results(vectors) {
  const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');
  const sha = id => vectors.objects[id].sha256;
  const {sourceId, times, compromiseMode} = vectors;
  const run = ({entry, kind, target, issuer, record, responder, responderCrl}) => {
    if (!['ordinary', 'mtc'].includes(entry) || kind !== 'OCSP' || (responder === undefined) !== (responderCrl === undefined))
      throw new Error(`${entry} ${kind}`);
    const input = {kind, recordDer: d(record), targetDer: d(target), issuerDer: d(issuer),
      ...(responder === undefined ? {} : {responderDer: d(responder), responderCrlDer: d(responderCrl)}),
      stateAt: times.stateAt, knownAt: times.knownAt,
      policy: {issuerSha256: sha(issuer), sourceId, compromiseMode,
        ...(responderCrl === undefined ? {} : {responderCrlSha256: sha(responderCrl),
          responderCrlDistributionPoint: vectors.responderDistributionPoint})},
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
