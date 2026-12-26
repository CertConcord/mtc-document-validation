// Runs the signer group of the basicConstraints and version form corpus (vectors/raw-basic-constraints-form-signer.json): each row
// through the CAdES entry (a B-B signature, or the B-LT signature with its timestamp and long-term values) or the JAdES entry
// (a B-B signature), with the signer's standalone MTC policy, and the result in the form of the expected results.
import {createHash} from 'node:crypto';
import {DerError} from './der.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';

// The containers report one reason, or none with an accepting decision.
const form = result => result.reason ? `${result.decision} ${result.reason}` : result.decision;

export function results(vectors) {
  const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');
  const sha = bytes => createHash('sha256').update(bytes).digest('hex');
  const {sourceId, times, compromiseMode} = vectors;
  const mtcPolicy = () => structuredClone(vectors.policy);
  const run = c => {
    const certificateDer = d(c.certificate);
    if (c.entry === 'jades') return form(assessJadesMtcSignature({jwsJson: vectors.jws[c.jws].json, certificateDer, mtcPolicy: mtcPolicy()}));
    const common = {signedDataDer: d(c.signedData), documentDer: d('document'), certificateDer, mtcPolicy: mtcPolicy()};
    if (c.entry === 'cades') return form(assessCadesMtcSignature(common));
    // cades-lt: the signature timestamp of the admitted TSA and the long-term values under the MTC CA representation.
    return form(assessCadesMtcSignature({...common,
      timestamp: {tsaDer: d('tsa'), issuerDer: d('tsa-ca'), policy: structuredClone(vectors.timestampPolicy)},
      lt: {issuerDer: d('ca'), evaluatedAt: times.evaluatedAt, mtcPolicy: mtcPolicy(),
        statusPolicy: {issuerSha256: sha(d('ca')), sourceId, compromiseMode}}}));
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
