// Runs the archive-idp rows of the basicConstraints and version form corpus (vectors/raw-basic-constraints-form-archive-idp.json):
// each row's CRLs through the archive TSA status step on one stamp of the TSA. The result is the stamp's tsaStatus with
// "supported", or with the failure code of the step.
import {archiveTsaStatus} from './archive-tsa-status.mjs';
import {DerError} from './der.mjs';

export function results(vectors) {
  const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');
  const micros = s => BigInt(s) * 1000000n;
  return vectors.cases.map(c => {
    try {
      const status = archiveTsaStatus({admitted: [{tsaDer: d('tsa'), issuerDer: d('tsa-issuer')}], crls: c.crls.map(d), ocsps: [],
        stamps: [{tsa: 0, lowerMicros: micros(vectors.times.stamp - 1), upperMicros: micros(vectors.times.stamp + 1)}]});
      const tsaStatus = status.statuses[0].tsaStatus;
      return {id: c.id, actual: status.supported[0] ? `${tsaStatus} supported`
        : `${tsaStatus} ${status.failure?.code ?? 'unsupported-without-failure'}`};
    } catch (error) {
      if (error instanceof DerError) return {id: c.id, actual: `throws ${error.code}`};
      throw error;
    }
  });
}
