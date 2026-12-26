// Runs the jades-pades group of the basicConstraints and version form corpus (vectors/raw-basic-constraints-form-jades-pades.json): each
// row's OCSP response about the TSA of the signature timestamp, added after the archive timestamp of a JAdES B-LTA signature (path
// jades, in an anyValData element) or after the document timestamp of a PAdES B-LTA document (path pades, in a later DSS). The
// result is in the form of the expected results: the decision and the reason, or the decision alone when there is none, with the TSA status the
// entry exposes for the signature timestamp (tsaStatus, or null when it exposes none).
import {createHash} from 'node:crypto';
import {DerError} from './der.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';

export function results(vectors) {
  const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');
  const sha = bytes => createHash('sha256').update(bytes).digest('hex');
  const {times, policyOid, maxAccuracyMicros, mtcPolicy, sourceId, crlDistributionPoint, compromiseMode} = vectors;
  const authority = (tsa, issuer) => ({tsaDer: d(tsa), issuerDer: d(issuer),
    policy: {tsaSha256: sha(d(tsa)), issuerSha256: sha(d(issuer)), policyOid, maxAccuracyMicros}});
  const run = c => {
    const caDer = d('ca');
    const input = {certificateDer: d('target'), mtcPolicy, timestamp: authority('tsa', 'tsa-issuer'),
      lt: {issuerDer: caDer, evaluatedAt: times.evaluatedAt, mtcPolicy, statusPolicy: {issuerSha256: sha(caDer), sourceId,
        crlDistributionPoint, compromiseMode}},
      archive: authority('archive-tsa', 'archive-issuer')};
    const r = c.path === 'jades' ? assessJadesMtcSignature({...input, jwsJson: d(c.document).toString('utf8')})
      : assessPadesMtcSignature({...input, pdfBytes: d(c.document)});
    return {actual: r.reason ? `${r.decision} ${r.reason}` : r.decision, tsaStatus: r.timestamp?.tsaStatus ?? null};
  };
  return vectors.cases.map(c => {
    try {
      return {id: c.id, ...run(c)};
    } catch (error) {
      if (error instanceof DerError) return {id: c.id, actual: `throws ${error.code}`, tsaStatus: null};
      throw error;
    }
  });
}
