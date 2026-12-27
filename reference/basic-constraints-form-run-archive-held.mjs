// Runs the archive-held rows of the basicConstraints and version form corpus
// (vectors/raw-basic-constraints-form-archive-held.json). Each row reads one document with archive timestamps by a TSA whose
// certificate has a version fault, a cA that cannot be read, or neither: a CAdES B-LTA signature, a JAdES B-LTA signature, a
// PAdES B-LTA document, an evidence record over an object, or a CAdES signature with an evidence record attribute. The result
// is the decision with the first reason, if any.
import {createHash} from 'node:crypto';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessRawErs} from './raw-ers.mjs';
import {DerError} from './der.mjs';

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

export function results(vectors) {
  const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');
  const authority = ({tsa, issuer}) => ({tsaDer: d(tsa), issuerDer: d(issuer), policy: {tsaSha256: sha256(d(tsa)),
    issuerSha256: sha256(d(issuer)), policyOid: vectors.policyOid, maxAccuracyMicros: vectors.maxAccuracyMicros}});
  const outcome = result => {
    const reason = result.reason ?? result.reasons?.[0];
    return reason ? `${result.decision} ${reason}` : result.decision;
  };
  return vectors.cases.map(c => {
    const {entry, document, archive, crls = [], ca = 'ca', evidence} = c.inputs;
    try {
      if (entry === 'ERS')
        return {id: c.id, actual: outcome(assessRawErs({evidenceDer: d(document), objectDer: d('ers-object'),
          timestampEvidence: [archive.map(authority)], crls: crls.map(d)}))};
      const issuerDer = d(ca);
      const lt = {issuerDer, evaluatedAt: vectors.times.evaluatedAt, mtcPolicy: structuredClone(vectors.mtcPolicy),
        statusPolicy: {issuerSha256: sha256(issuerDer), sourceId: vectors.sourceId, crlDistributionPoint: vectors.crlDistributionPoint,
          compromiseMode: vectors.compromiseMode}};
      const input = {certificateDer: d('target'), mtcPolicy: structuredClone(vectors.mtcPolicy),
        timestamp: authority({tsa: 'signature-tsa', issuer: 'signature-tsa-issuer'}), lt};
      const admitted = archive?.map(authority);
      if (admitted) input.archive = admitted.length === 1 ? admitted[0] : admitted;
      if (entry === 'CADES_ERS') return {id: c.id, actual: outcome(assessCadesMtcSignature({...input, evidence: authority(evidence),
        signedDataDer: d(document), documentDer: d('cades-document')}))};
      if (entry === 'CADES') return {id: c.id, actual: outcome(assessCadesMtcSignature({...input, signedDataDer: d(document),
        documentDer: d('cades-document')}))};
      if (entry === 'JADES') return {id: c.id, actual: outcome(assessJadesMtcSignature({...input,
        jwsJson: d(document).toString('utf8')}))};
      if (entry === 'PADES') return {id: c.id, actual: outcome(assessPadesMtcSignature({...input, pdfBytes: d(document)}))};
      throw new Error(`unknown entry ${entry}`);
    } catch (error) {
      if (error instanceof DerError) return {id: c.id, actual: `throws ${error.code}`};
      throw error;
    }
  });
}
