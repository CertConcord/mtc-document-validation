// Runs the version-entries group of the basicConstraints and version form corpus
// (vectors/raw-basic-constraints-form-version-entries.json): each row through its entry, the standalone issuance entry, the
// relative issuance entry with the direct checkpoint signature, the LDP response entry, the checkpoint note entry, the MTC
// status entry with a complete CRL of the CA, or the CAdES entry with a B-B signature. The result is the decision, with the
// reason when there is one.
import {createHash} from 'node:crypto';
import {DerError} from './der.mjs';
import {assessRawMtcIssuance} from './raw-mtc-issuance.mjs';
import {assessRawMtcRelativeIssuance} from './raw-mtc-relative.mjs';
import {assessRawMtcLdpResponse} from './raw-mtc-ldp.mjs';
import {assessRawMtcTlogNoteRelativeIssuance} from './raw-mtc-tlog-note.mjs';
import {assessRawMtcStatus} from './raw-status.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';

const form = result => {
  const reason = result.reason ?? result.reasons?.[0];
  return reason ? `${result.decision} ${reason}` : result.decision;
};

export function results(vectors) {
  const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');
  const sha = bytes => createHash('sha256').update(bytes).digest('hex');
  const {sourceId, times, compromiseMode, crlDistributionPoint} = vectors;
  const policy = name => structuredClone(vectors[name]);
  const run = c => {
    const certificateDer = d(c.certificate);
    switch (c.entry) {
      case 'issuance': return form(assessRawMtcIssuance({certificateDer, policy: policy('policy')}));
      case 'relative': return form(assessRawMtcRelativeIssuance({certificateDer, policy: policy('relativePolicy'),
        landmarkPublication: d(c.landmark),
        referenceCheckpoint: {treeSize: c.referenceTreeSize, rootHash: Buffer.from(c.referenceRootHex, 'hex')},
        checkpointSignatures: [{idHex: vectors.policy.caIdHex, message: d(c.checkpoint), signature: d(c.checkpointSignature)}],
        subtreeConsistencyProof: Buffer.alloc(0)}));
      case 'ldp': return form(assessRawMtcLdpResponse({certificateDer, policy: policy('ldpPolicy'), responseBytes: d(c.response)}));
      case 'tlog-note': return form(assessRawMtcTlogNoteRelativeIssuance({certificateDer,
        policy: {...policy('relativePolicy'), checkpointNoteSha256: c.checkpointNoteSha256}, landmarkPublication: d(c.landmark),
        noteBytes: d(c.checkpointNote), subtreeConsistencyProof: Buffer.alloc(0)}));
      case 'status': {
        const recordDer = d(c.record), issuerDer = d(c.issuer);
        return form(assessRawMtcStatus({kind: 'CRL', recordDer, targetDer: certificateDer, issuerDer, mtcPolicy: policy('policy'),
          stateAt: times.stateAt, knownAt: times.knownAt,
          policy: {issuerSha256: sha(issuerDer), sourceId, crlDistributionPoint, compromiseMode},
          admittedReceipt: {recordSha256: sha(recordDer), observedAt: times.receipt, sourceId}}));
      }
      case 'signer': return form(assessCadesMtcSignature({signedDataDer: d(c.signedData), documentDer: d(c.document), certificateDer,
        mtcPolicy: policy('policy')}));
    }
    throw new Error(`unknown entry ${c.entry}`);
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
