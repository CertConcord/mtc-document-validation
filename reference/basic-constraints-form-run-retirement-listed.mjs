// Runs the retirement-listed group of the basicConstraints and version form corpus
// (vectors/raw-basic-constraints-form-retirement-listed.json): each row through the TSA retirement entry with an OCSP source,
// its carried delegates and a responder CRL, under the CA the row names, and returns its result in the form of the expected
// results: `DECISION REASON` (the first reason, or the decision alone), and `throws CODE` for a thrown DerError. Other
// exceptions propagate.
import {createHash} from 'node:crypto';
import {DerError} from './der.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';

const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const form = result => result.reasons?.length ? `${result.decision} ${result.reasons[0]}` : result.decision;

function retirement(vectors, c) {
  const d = id => b64(vectors.objects[id].derBase64), {sourceId, times, policyOid, maxAccuracyMicros} = vectors, ca = vectors.cas[c.ca];
  const tsaDer = d(ca.tsa), issuerDer = d(ca.issuer), responseDer = d(ca.response), coveredDer = d(ca.covered);
  const timestampPolicy = {tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), policyOid, maxAccuracyMicros};
  const ocspDer = d(c.record), crl = d(c.responderCrl);
  return form(assessRawTsaRetirement({responseDer, coveredDer, tsaDer, issuerDer, ocspDer, responderCrlDer: crl, timestampPolicy,
    sourcePolicy: {issuerSha256: sha(issuerDer), sourceId, scope: 'DIRECT_ISSUER_OCSP', responderCrlSha256: sha(crl),
      responderCrlDistributionPoint: ca.responderCrlDistributionPoint},
    admittedReceipt: {recordSha256: sha(ocspDer), sourceId, observedAt: times.receipt}, knownAt: times.known}));
}

export function results(vectors) {
  return vectors.cases.map(c => {
    try {
      if (c.inputs.path === 'ret') return {id: c.id, actual: retirement(vectors, c.inputs)};
      throw new Error(`unknown path ${c.inputs.path}`);
    } catch (error) {
      if (!(error instanceof DerError)) throw error;
      return {id: c.id, actual: `throws ${error.code}`};
    }
  });
}
