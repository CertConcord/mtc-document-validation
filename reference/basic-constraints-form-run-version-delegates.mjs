// Runs the version-delegates group of the basicConstraints and version form corpus
// (vectors/raw-basic-constraints-form-version-delegates.json): each row through the MTC status entry with a standalone MTC
// target and one MTC delegate, a delegated OCSP responder, an indirect CRL issuer, or an indirect CRL issuer with its new
// key, each proven under the policy of the row. The result is the decision, with the reason when there is one.
import {createHash} from 'node:crypto';
import {DerError} from './der.mjs';
import {assessRawMtcStatus} from './raw-status.mjs';

const form = result => result.reasons?.length ? `${result.decision} ${result.reasons[0]}` : result.decision;

export function results(vectors) {
  const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');
  const sha = bytes => createHash('sha256').update(bytes).digest('hex');
  const {sourceId, times, compromiseMode, crlDistributionPoint} = vectors;
  const policy = () => structuredClone(vectors.policy);
  const run = c => {
    const recordDer = d(c.record), issuerDer = d(c.issuer);
    return form(assessRawMtcStatus({kind: c.kind, recordDer, targetDer: d(c.target), issuerDer, mtcPolicy: policy(),
      ...(c.responder ? {responderDer: d(c.responder), responderMtcPolicy: policy()} : {}),
      ...(c.crlIssuer ? {crlIssuerDer: d(c.crlIssuer), crlIssuerMtcPolicy: policy()} : {}),
      ...(c.crlIssuerSigner ? {crlIssuerSignerDer: d(c.crlIssuerSigner), crlIssuerSignerMtcPolicy: policy()} : {}),
      stateAt: times.stateAt, knownAt: times.knownAt,
      policy: {issuerSha256: sha(issuerDer), sourceId, compromiseMode,
        ...(c.kind === 'CRL' ? {crlDistributionPoint} : {}),
        ...(c.crlIssuer ? {crlIssuerSha256: sha(d(c.crlIssuer))} : {}),
        ...(c.crlIssuerSigner ? {crlIssuerSignerSha256: sha(d(c.crlIssuerSigner))} : {})},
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
