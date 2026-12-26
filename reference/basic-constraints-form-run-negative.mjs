// Runs the negative group of the basicConstraints and version form corpus (vectors/raw-basic-constraints-form-negative.json): each row
// through the MTC status entry with kind CRL and negativeEvidence true (a direct CRL of the MTC CA about the MTC target), with
// the result in the form of the expected results.
import {createHash} from 'node:crypto';
import {DerError} from './der.mjs';
import {assessRawMtcStatus} from './raw-status.mjs';

const form = result => result.reasons?.length ? `${result.decision} ${result.reasons[0]}` : result.decision;

export function results(vectors) {
  const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');
  const sha = bytes => createHash('sha256').update(bytes).digest('hex');
  const {sourceId, times, compromiseMode, distributionPoint} = vectors;
  const run = c => {
    const recordDer = d(c.record), issuerDer = d('ca');
    return form(assessRawMtcStatus({kind: 'CRL', recordDer, targetDer: d('target'), issuerDer,
      mtcPolicy: structuredClone(vectors.mtcPolicy), negativeEvidence: true, stateAt: times.stateAt, knownAt: times.knownAt,
      policy: {issuerSha256: sha(issuerDer), sourceId, crlDistributionPoint: distributionPoint, compromiseMode},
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
