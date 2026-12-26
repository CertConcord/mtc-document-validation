// Runs the archive group of the basicConstraints and version form corpus (vectors/raw-basic-constraints-form-archive.json): each row's OCSP
// response about the TSA through the archive TSA status step on one stamp of the TSA (archive), through an evidence record of one token
// of the TSA (ers), or as a later record of a CAdES B-LTA signature whose signature timestamp is the TSA's (cades). The result is in the
// form of the expected results: for archive the stamp's tsaStatus and its failure code, or "supported"; for ers and cades the decision and the
// first reason, with the TSA status the entry exposes (tsaStatus, or null when it exposes none).
import {createHash} from 'node:crypto';
import {archiveTsaStatus} from './archive-tsa-status.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {DerError} from './der.mjs';
import {assessRawErs} from './raw-ers.mjs';

export function results(vectors) {
  const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');
  const sha = bytes => createHash('sha256').update(bytes).digest('hex');
  const {times, policyOid, maxAccuracyMicros, mtcPolicy, sourceId, crlDistributionPoint, compromiseMode} = vectors;
  const authority = (tsa, issuer) => ({tsaDer: d(tsa), issuerDer: d(issuer),
    policy: {tsaSha256: sha(d(tsa)), issuerSha256: sha(d(issuer)), policyOid, maxAccuracyMicros}});
  const micros = s => BigInt(s) * 1000000n;
  const run = c => {
    const crls = c.crls.map(d), ocsps = [d(c.ocsp)];
    if (c.path === 'archive') {
      const status = archiveTsaStatus({admitted: [{tsaDer: d('tsa'), issuerDer: d('tsa-issuer')}], crls, ocsps,
        stamps: [{tsa: 0, lowerMicros: micros(times.token - 1), upperMicros: micros(times.token + 1)}]});
      const tsaStatus = status.statuses[0].tsaStatus;
      return {actual: status.supported[0] ? `${tsaStatus} supported` : `${tsaStatus} ${status.failure?.code ?? 'unsupported-without-failure'}`,
        tsaStatus, failure: status.failure};
    }
    if (c.path === 'ers') {
      const r = assessRawErs({evidenceDer: d(c.record), objectDer: d('covered'), timestampEvidence: [[authority('tsa', 'tsa-issuer')]], crls, ocsps});
      return {actual: r.reasons?.length ? `${r.decision} ${r.reasons[0]}` : r.decision, tsaStatus: r.observations?.[0]?.tsaStatus ?? null};
    }
    const caDer = d('ca');
    const r = assessCadesMtcSignature({certificateDer: d('target'), mtcPolicy, timestamp: authority('tsa', 'tsa-issuer'),
      lt: {issuerDer: caDer, evaluatedAt: times.evaluatedAt, mtcPolicy, statusPolicy: {issuerSha256: sha(caDer), sourceId,
        crlDistributionPoint, compromiseMode}},
      archive: authority('archive-tsa', 'archive-issuer'), signedDataDer: d(c.document), documentDer: d('document')});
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
