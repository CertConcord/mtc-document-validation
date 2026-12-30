// Runs the rows of vectors/raw-mtc-landmark-expired-rows.json. For tests only; no entry imports it.
import {assessRawMtcActiveSubtreeSet} from './raw-mtc-active-subtrees.mjs';
import {parseMtcLandmarkPublication} from './raw-mtc-landmark.mjs';
import {assessRawMtcLdpResponse} from './raw-mtc-ldp.mjs';
import {assessRawMtcRelativeIssuance} from './raw-mtc-relative.mjs';
import {assessRawMtcTlogNoteRelativeIssuance} from './raw-mtc-tlog-note.mjs';

const bytes = item => Buffer.from(item.base64, 'base64'), hex = value => Buffer.from(value, 'hex');

export function landmarkExpiredRowResult(v, c) {
  const publication = v.publications[c.publication], landmarkPublication = bytes(publication), at = String(v.times[c.at]);
  if (c.entry === 'parse') {
    try {
      const {rows, activeCount} = parseMtcLandmarkPublication(landmarkPublication, at);
      return `active ${rows.slice(0, activeCount).map(r => r.number).join(' ') || 'none'} of ${rows.length}`;
    } catch (error) {
      if (typeof error.code !== 'string') throw error;
      return error.code;
    }
  }
  const [mtcRevision, landmarkPublicationFormat] = v.forms[c.form ?? '09-tlog'];
  const policy = {...structuredClone(v.policy), mtcRevision, ...(landmarkPublicationFormat ? {landmarkPublicationFormat} : {})};
  const referenceCheckpoint = {treeSize: v.checkpoint.treeSize, rootHash: hex(v.checkpoint.rootHex)};
  const checkpointSignatures = [{idHex: policy.caIdHex, message: bytes(v.checkpoint.message), signature: bytes(v.checkpoint.signature)}];
  if (c.entry === 'active') {
    const previous = c.previous === undefined ? undefined : v.publications[c.previous];
    const {landmarkLogOrigin, minimumTrustedTreeSize, ...rest} = policy;
    const r = assessRawMtcActiveSubtreeSet({policy: rest, landmarkPublication, ...(previous ? {previousLandmarkPublication: bytes(previous)} : {}),
      sourceAdmission: {sourceId: 'landmark-expired-rows', caIdHex: policy.caIdHex, logNumber: 1, logOrigin: landmarkLogOrigin,
        publicationSha256: publication.sha256, admittedAt: at, evaluatedAt: at, freshThrough: at, minimumTrustedTreeSize, maxActiveLandmarksForLog: c.cap,
        previousLatest: previous ? 4 : null, previousPublicationSha256: previous?.sha256 ?? null, previousEvaluatedAt: previous ? String(v.times[c.previousAt]) : null},
      acceptedHeadNumber: c.accepted, referenceCheckpoint, checkpointSignatures,
      subtreeProofs: c.proofs.flatMap(l => v.subtrees[l]).map(({hashHex, proofHex, ...s}) => ({...s, subtreeHash: hex(hashHex), proof: hex(proofHex)}))});
    const list = numbers => numbers.join(' ') || 'none';
    return r.reason ? `${r.decision} ${r.reason}` : `${r.decision} active ${list(r.activeLandmarks)} accepted ${list(r.acceptedLandmarks)}`;
  }
  const certificateDer = bytes(v.certificates[c.index]), subtreeConsistencyProof = hex(Object.values(v.subtrees).flat().find(s => s.start === c.index && s.end > s.start).proofHex);
  Object.assign(policy, {landmarkPublicationSha256: publication.sha256, landmarkAdmittedAt: at});
  const r = c.entry === 'direct' ? assessRawMtcRelativeIssuance({certificateDer, policy, landmarkPublication, referenceCheckpoint, checkpointSignatures, subtreeConsistencyProof})
    : c.entry === 'note' ? assessRawMtcTlogNoteRelativeIssuance({certificateDer, policy: {...policy, checkpointNoteSha256: v.checkpoint.note.sha256}, landmarkPublication, noteBytes: bytes(v.checkpoint.note), subtreeConsistencyProof})
    : assessRawMtcLdpResponse({certificateDer, policy: {...policy, ldpEvaluatedAt: at, ldpMaxAgeSeconds: '604800'}, responseBytes: bytes(v.responses[c.index])});
  return r.reason ? `${r.decision} ${r.reason}` : `${r.decision} landmark ${r.landmarkNumber}`;
}
