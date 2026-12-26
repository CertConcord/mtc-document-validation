// Runs the rows of vectors/raw-basic-constraints-form-form-gaps.json: each row's inputs through the ordinary X.509 raw status
// entry (assessRawStatus). The result of each is a string: the decision and its first reason, or the decision alone; "throws
// CODE" for a DerError. Any other exception propagates.
import {assessRawStatus} from './raw-status.mjs';
import {DerError} from './der.mjs';

const outcome = run => {
  try {
    const result = run();
    if (result === undefined || result.decision === undefined) return 'returns';
    return result.reasons?.length ? `${result.decision} ${result.reasons[0]}` : result.decision;
  } catch (error) {
    if (error instanceof DerError) return `throws ${error.code}`;
    throw error;
  }
};

export function results(vectors) {
  const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');
  const sha = id => vectors.objects[id].sha256;
  const {sourceId} = vectors;
  return vectors.cases.map(({id, inputs: c}) => {
    const input = {kind: c.kind, recordDer: d(c.record), targetDer: d(c.target), issuerDer: d(c.issuer),
      ...(c.ocspSigner ? {ocspSignerDer: d(c.ocspSigner)} : {}), ...(c.crlSigner ? {crlSignerDer: d(c.crlSigner)} : {}),
      stateAt: vectors.stateAt, knownAt: vectors.knownAt,
      policy: {issuerSha256: sha(c.issuer), sourceId, compromiseMode: vectors.compromiseMode,
        ...(c.kind === 'CRL' ? {crlDistributionPoint: vectors.crlDistributionPoint} : {}),
        ...(c.ocspSigner ? {ocspSignerSha256: sha(c.ocspSigner)} : {}), ...(c.crlSigner ? {crlSignerSha256: sha(c.crlSigner)} : {})},
      admittedReceipt: {recordSha256: sha(c.record), observedAt: vectors.receiptAt, sourceId}};
    return {id, actual: outcome(() => assessRawStatus(input))};
  });
}
