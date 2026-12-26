// Runs the TSA group of the basicConstraints and version form corpus (vectors/raw-basic-constraints-form-tsa.json): each row through
// the timestamp entry or the TSA retirement entry, with the result in the form of the expected results.
import {createHash} from 'node:crypto';
import {DerError} from './der.mjs';
import {assessRawTimestamp} from './raw-timestamp.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';

const form = result => result.reasons?.length ? `${result.decision} ${result.reasons[0]}` : result.decision;

export function results(vectors) {
  const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');
  const sha = bytes => createHash('sha256').update(bytes).digest('hex');
  const {sourceId, times, policyOid, maxAccuracyMicros} = vectors;
  const run = c => {
    const tsaDer = d(c.tsa), issuerDer = d('issuer'), responseDer = d(`response-${c.tsa}`), coveredDer = d('covered');
    const policy = {tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), policyOid, maxAccuracyMicros};
    if (c.entry === 'timestamp') return assessRawTimestamp({responseDer, coveredDer, tsaDer, issuerDer, policy});
    const crlDer = d(c.crl);
    return assessRawTsaRetirement({responseDer, coveredDer, tsaDer, issuerDer, crlDer, timestampPolicy: policy,
      sourcePolicy: {issuerSha256: sha(issuerDer), sourceId, scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
      admittedReceipt: {recordSha256: sha(crlDer), sourceId, observedAt: times.receipt}, knownAt: times.knownAt});
  };
  return vectors.cases.map(c => {
    try {
      return {id: c.id, actual: form(run(c))};
    } catch (error) {
      if (error instanceof DerError) return {id: c.id, actual: `throws ${error.code}`};
      throw error;
    }
  });
}
