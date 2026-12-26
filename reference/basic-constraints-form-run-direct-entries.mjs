// Runs the direct-entries group of the basicConstraints and version form corpus
// (vectors/raw-basic-constraints-form-direct-entries.json): each row's inputs through one exported entry called directly, the
// CAdES long-term values (assessLongTermValues), the raw evidence record entry (assessRawErs) or the CAdES entry used for a
// PDF signature (assessCadesForPdf). The result is a string: for the long-term values `returns KIND STATUS` for each status
// record, with `revoked at T` for a revocation, or `throws CODE` for the DerError that ends the call; for the other two the
// decision with its first reason, or the decision alone. Any other exception propagates.
import {createHash} from 'node:crypto';
import {DerError} from './der.mjs';
import {assessLongTermValues, assessCadesForPdf} from './cades-mtc.mjs';
import {assessRawErs} from './raw-ers.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');

export function results(vectors) {
  const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');
  const {sourceId, times, compromiseMode, crlDistributionPoint} = vectors;
  const run = c => {
    switch (c.entry) {
      case 'long-term-values': {
        // The stamp's TSA and its CA are only compared by bytes in this entry; two other corpus objects stand in their slots.
        const certificateDer = d(c.certificate), issuerDer = d(c.issuer);
        const timestamp = {tsaDer: d(c.timestampSlots[0]), issuerDer: d(c.timestampSlots[1])};
        const value = assessLongTermValues({carried: [certificateDer, issuerDer, timestamp.tsaDer, timestamp.issuerDer],
          records: [{kind: 'CRL', bytes: d(c.record)}], laterRecords: [], certificateDer, timestamp,
          stamp: structuredClone(vectors.stamps[c.stamp]),
          lt: {issuerDer, evaluatedAt: times.stateAt, mtcPolicy: structuredClone(vectors.longTermPolicy),
            statusPolicy: {issuerSha256: sha(issuerDer), sourceId, crlDistributionPoint, compromiseMode}}});
        return `returns ${value.statusRecords.map(r => `${r.kind} ${r.status}${r.effectiveRevocationAt === null ? '' :
          ` revoked at ${r.effectiveRevocationAt}`}`).join(', ')}`;
      }
      case 'ers': {
        const tsaDer = d(c.tsa), issuerDer = d(c.tsaIssuer);
        const policy = {tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), ...structuredClone(vectors.timestampPolicy)};
        const r = assessRawErs({evidenceDer: d(c.evidence), objectDer: d(c.object), timestampEvidence: [[{tsaDer, issuerDer, policy}]]});
        return r.reasons?.length ? `${r.decision} ${r.reasons[0]}` : r.decision;
      }
      case 'cades-for-pdf': {
        const r = assessCadesForPdf({signedDataDer: d(c.signedData), documentDer: d(c.document), certificateDer: d(c.certificate),
          mtcPolicy: structuredClone(vectors.cadesPolicy)});
        return r.reason ? `${r.decision} ${r.reason}` : r.decision;
      }
    }
    throw new Error(`unknown entry ${c.entry}`);
  };
  return vectors.cases.map(({id, inputs}) => {
    try {
      return {id, actual: run(inputs)};
    } catch (error) {
      if (error instanceof DerError) return {id, actual: `throws ${error.code}`};
      throw error;
    }
  });
}
