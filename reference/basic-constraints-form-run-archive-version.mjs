// Runs the archive-version rows of the basicConstraints and version form corpus
// (vectors/raw-basic-constraints-form-archive-version.json). An archive row runs the archive TSA status step on one stamp of
// its TSA certificate with its CRLs and no OCSP response; a chain row runs the chain step with that certificate as the
// signature timestamp's TSA, no archive timestamp and no record. The result is the stamp's tsaStatus with "supported", or
// with the failure code of the step.
import {archiveTsaStatus, chainTsaStatus} from './archive-tsa-status.mjs';
import {DerError} from './der.mjs';

export function results(vectors) {
  const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');
  const micros = s => BigInt(s) * 1000000n;
  const lowerMicros = micros(vectors.times.stamp - 1), upperMicros = micros(vectors.times.stamp + 1);
  return vectors.cases.map(c => {
    const {step, tsa, records} = c.inputs;
    try {
      if (step === 'chain') {
        const status = chainTsaStatus({signature: {tsaDer: d(tsa), issuerDer: d('tsa-issuer'), lowerMicros, upperMicros},
          stamps: [], admitted: [], crls: records.map(d), ocsps: []});
        const tsaStatus = status.signatureStatus.tsaStatus;
        return {id: c.id, actual: status.failure === null ? `${tsaStatus} supported` : `${tsaStatus} ${status.failure.code}`};
      }
      if (step !== 'archive') throw new Error(`unknown step ${step}`);
      const status = archiveTsaStatus({admitted: [{tsaDer: d(tsa), issuerDer: d('tsa-issuer')}], crls: records.map(d), ocsps: [],
        stamps: [{tsa: 0, lowerMicros, upperMicros}]});
      const tsaStatus = status.statuses[0].tsaStatus;
      return {id: c.id, actual: status.supported[0] ? `${tsaStatus} supported`
        : `${tsaStatus} ${status.failure?.code ?? 'unsupported-without-failure'}`};
    } catch (error) {
      if (error instanceof DerError) return {id: c.id, actual: `throws ${error.code}`};
      throw error;
    }
  });
}
