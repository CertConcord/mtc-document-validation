// Runs the issuance-bc group of the basicConstraints and version form corpus
// (vectors/raw-basic-constraints-form-issuance-bc.json): each row through the standalone issuance entry
// (assessRawMtcIssuance) or the relative issuance entry with the direct checkpoint signature (assessRawMtcRelativeIssuance),
// and returns each row's result in the form of the expected results: the decision, with the reason when there is one, or
// `throws CODE` for a thrown DerError. Other exceptions propagate.
import {DerError} from './der.mjs';
import {assessRawMtcIssuance} from './raw-mtc-issuance.mjs';
import {assessRawMtcRelativeIssuance} from './raw-mtc-relative.mjs';

const form = result => {
  const reason = result.reason ?? result.reasons?.[0];
  return reason ? `${result.decision} ${reason}` : result.decision;
};

export function results(vectors) {
  const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');
  const policy = name => structuredClone(vectors[name]);
  const run = c => {
    const certificateDer = d(c.certificate);
    switch (c.entry) {
      case 'standalone': return form(assessRawMtcIssuance({certificateDer, policy: policy('policy')}));
      case 'relative': return form(assessRawMtcRelativeIssuance({certificateDer, policy: policy('relativePolicy'),
        landmarkPublication: d(c.landmark),
        referenceCheckpoint: {treeSize: c.referenceTreeSize, rootHash: Buffer.from(c.referenceRootHex, 'hex')},
        checkpointSignatures: [{idHex: vectors.policy.caIdHex, message: d(c.checkpoint), signature: d(c.checkpointSignature)}],
        subtreeConsistencyProof: Buffer.alloc(0)}));
    }
    throw new Error(`unknown entry ${c.entry}`);
  };
  return vectors.cases.map(c => {
    try {
      return {id: c.id, actual: run(c.inputs)};
    } catch (error) {
      if (error instanceof DerError) return {id: c.id, actual: `throws ${error.code}`};
      throw error;
    }
  });
}
