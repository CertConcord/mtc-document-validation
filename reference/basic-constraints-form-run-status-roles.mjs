// Runs the cases of vectors/raw-basic-constraints-form-status-roles.json: each case of the ordinary X.509 raw status entry
// through assessRawStatus, and v-version-structure through certificate(). The result of each is a string: the decision and
// its first reason, or the decision alone; "throws CODE" for a DerError. Any other exception propagates.
import {assessRawStatus} from './raw-status.mjs';
import {certificate} from './cert-der.mjs';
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
  return vectors.cases.map(c => {
    if (c.certificate) return {id: c.id, actual: outcome(() => { certificate(d(c.certificate)); })};
    const input = {kind: c.kind, recordDer: d(c.record), targetDer: d(c.target), issuerDer: d(c.issuer),
      ...(c.responder ? {responderDer: d(c.responder)} : {}), ...(c.responderCrl ? {responderCrlDer: d(c.responderCrl)} : {}),
      ...(c.responderKeyCertificates ? {responderKeyCertificates: c.responderKeyCertificates.map(d)} : {}),
      ...(c.ocspSigner ? {ocspSignerDer: d(c.ocspSigner)} : {}), ...(c.crlSigner ? {crlSignerDer: d(c.crlSigner)} : {}),
      ...(c.crlIssuer ? {crlIssuerDer: d(c.crlIssuer)} : {}),
      stateAt: vectors.stateAt, knownAt: vectors.knownAt,
      policy: {issuerSha256: sha(c.issuer), sourceId, compromiseMode: vectors.compromiseMode,
        ...(c.kind === 'CRL' ? {crlDistributionPoint: vectors.crlDistributionPoint} : {}),
        ...(c.responderCrl ? {responderCrlSha256: sha(c.responderCrl), responderCrlDistributionPoint: vectors.responderCrlDistributionPoint} : {}),
        ...(c.ocspSigner ? {ocspSignerSha256: sha(c.ocspSigner)} : {}), ...(c.crlSigner ? {crlSignerSha256: sha(c.crlSigner)} : {}),
        ...(c.crlIssuer ? {crlIssuerSha256: sha(c.crlIssuer)} : {})},
      admittedReceipt: {recordSha256: sha(c.record), observedAt: vectors.receiptAt, sourceId}};
    return {id: c.id, actual: outcome(() => assessRawStatus(input))};
  });
}
