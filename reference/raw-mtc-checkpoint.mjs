import {verifyNoted} from './cert-der.mjs';
import {verify} from 'node:crypto';
import {DerError} from './der.mjs';
import {verifyMtcLogConsistencyProof} from './raw-mtc-log-consistency.mjs';
import {snapshotMtcBuffer} from './raw-mtc-native-bytes.mjs';
import {checkCosignatureLength, cosignerQuorumMet, operatorReport} from './raw-mtc-issuance.mjs';

const label = Buffer.from('subtree/v1\n\0', 'ascii');
const fail = code => { throw new DerError(code); };

function parsedCheckpoint(message, cosignerName, logOrigin) {
  if (!Buffer.isBuffer(message)) fail('MTC_CHECKPOINT_FORMAT');
  let at = 0;
  const take = length => {
    if (at + length > message.length) fail('MTC_CHECKPOINT_FORMAT');
    const bytes = message.subarray(at, at + length);
    at += length;
    return bytes;
  };
  if (!take(label.length).equals(label)) fail('MTC_CHECKPOINT_FORMAT');
  const signer = take(take(1)[0]);
  const expectedSigner = Buffer.from(`oid/1.3.6.1.4.1.${cosignerName}`,
    'ascii');
  if (!signer.equals(expectedSigner)) fail('MTC_CHECKPOINT_ORIGIN');
  const timestamp = take(8).readBigUInt64BE();
  const origin = take(take(1)[0]);
  const expectedOrigin = Buffer.from(`oid/1.3.6.1.4.1.${logOrigin}`,
    'ascii');
  if (!origin.equals(expectedOrigin)) fail('MTC_CHECKPOINT_ORIGIN');
  const start = take(8).readBigUInt64BE();
  const end = take(8).readBigUInt64BE();
  const root = take(32);
  if (at !== message.length || timestamp === 0n || start !== 0n ||
      end === 0n || end >= (1n << 48n)) fail('MTC_CHECKPOINT_FORMAT');
  return {timestamp, treeSize: Number(end), root};
}

// The caller must obtain admitted from an independent CA/cosigner policy.
// A supplied reference tuple is untrusted until every required cosigner's
// signed direct checkpoint or signed later checkpoint plus RFC 9162 edge
// binds it. When omitted, the first direct signature supplies that tuple.
// Only independently admitted IDs participate; an unadmitted extra record
// cannot add a role or veto the admitted quorum.
// unavailableCosigners lists admitted IDs whose cosignature names a key the policy
// does not state. A record of a member without a key for the policy's keyStateTime
// is treated the same. They verify nothing. When only their roles or operators are missing, or when
// more operators count as failed than the policy assumes, the result carries the reason in issuanceOpen and the
// caller must not treat the checkpoint as authenticated.
export function verifyMtcReferenceCheckpoint({reference, signatures, admitted,
  logOrigin, minimumTreeSize, unavailableCosigners = []}) {
  if (!Array.isArray(signatures) || !admitted ||
      !Number.isSafeInteger(minimumTreeSize) || minimumTreeSize < 1 ||
      minimumTreeSize >= 2 ** 48 || typeof logOrigin !== 'string')
    fail('MTC_CHECKPOINT_POLICY');
  const cosigners = admitted.cosigners;
  if (!(cosigners instanceof Map) || !Array.isArray(admitted.requiredRoles))
    fail('MTC_CHECKPOINT_POLICY');
  let selected = null;
  if (reference !== undefined) {
    if (!reference) fail('MTC_CHECKPOINT_POLICY');
    const treeSize = reference.treeSize;
    const rootHash = snapshotMtcBuffer(reference.rootHash,
      'MTC_CHECKPOINT_POLICY');
    if (!Number.isSafeInteger(treeSize) || treeSize < 1 ||
        treeSize >= 2 ** 48 ||
        rootHash.length !== 32) fail('MTC_CHECKPOINT_POLICY');
    selected = {treeSize, rootHash};
  }
  const seen = new Set(), roles = new Set(), parsedSignatures = [], unverified = [], unavailable = [...unavailableCosigners];
  for (const item of signatures) {
    if (!item) fail('MTC_CHECKPOINT_FORMAT');
    const idHex = item.idHex;
    if (typeof idHex !== 'string')
      fail('MTC_CHECKPOINT_FORMAT');
    const cosigner = cosigners.get(idHex);
    if (!cosigner) continue;
    if (seen.has(idHex)) fail('MTC_CHECKPOINT_FORMAT');
    const message = snapshotMtcBuffer(item.message, 'MTC_CHECKPOINT_FORMAT');
    const signature = snapshotMtcBuffer(item.signature, 'MTC_CHECKPOINT_FORMAT');
    // The admitted key fixes the algorithm and the signature length.
    checkCosignatureLength(cosigner, signature, 'MTC_CHECKPOINT_FORMAT');
    const rawProof = item.consistencyProof;
    const consistencyProof = rawProof === undefined ? undefined :
      snapshotMtcBuffer(rawProof, 'MTC_CHECKPOINT_FORMAT');
    seen.add(idHex);
    const parsed = parsedCheckpoint(message, cosigner.name, logOrigin);
    // Without its key a record is still held to every other check, but it establishes nothing.
    if (!cosigner.available) {
      unavailable.push(idHex);
      unverified.push({...parsed, consistencyProof});
      continue;
    }
    if (!verifyNoted(`checkpoint-${cosigner.role}`, null, message, cosigner.key, signature))
      fail('MTC_CHECKPOINT_SIGNATURE');
    if (!selected && consistencyProof === undefined)
      selected = {treeSize: parsed.treeSize, rootHash: Buffer.from(parsed.root)};
    roles.add(cosigner.role);
    parsedSignatures.push({idHex, role: cosigner.role, algorithm: cosigner.algorithm, signature, ...parsed, consistencyProof});
  }
  const signers = parsedSignatures.map(item => item.idHex);
  const keyUnavailable = !cosignerQuorumMet(admitted, signers);
  if (!cosignerQuorumMet(admitted, [...signers, ...unavailable])) fail('MTC_CHECKPOINT_QUORUM');
  // Only a verified direct signature can supply an omitted reference.
  if (!selected) fail(keyUnavailable ? 'MTC_CHECKPOINT_KEY_UNAVAILABLE' : 'MTC_CHECKPOINT_QUORUM');
  if (selected.treeSize < minimumTreeSize) fail('MTC_CHECKPOINT_SIZE');
  for (const parsed of [...parsedSignatures, ...unverified]) {
    if (parsed.treeSize === selected.treeSize) {
      if (parsed.consistencyProof !== undefined)
        fail('MTC_CHECKPOINT_FORMAT');
      if (!parsed.root.equals(selected.rootHash))
        fail('MTC_CHECKPOINT_MISMATCH');
    } else if (parsed.treeSize > selected.treeSize) {
      if (!parsed.consistencyProof) fail('MTC_CHECKPOINT_CONSISTENCY');
      verifyMtcLogConsistencyProof({firstSize: selected.treeSize,
        secondSize: parsed.treeSize, firstRoot: selected.rootHash,
        secondRoot: parsed.root, proof: parsed.consistencyProof});
    } else fail('MTC_CHECKPOINT_SIZE');
  }
  const {exceeded, report} = operatorReport(admitted, parsedSignatures);
  return {treeSize: selected.treeSize, rootHash: Buffer.from(selected.rootHash),
    issuanceOpen: keyUnavailable ? 'MTC_CHECKPOINT_KEY_UNAVAILABLE' : exceeded ? 'MTC_OPERATOR_FAILURE_BOUND' : null,
    admittedRoles: [...roles].sort(),
    claimedTimestamps: parsedSignatures.map(item => ({idHex: item.idHex,
      timestamp: item.timestamp.toString()})),
    cosignatures: parsedSignatures.map(item => ({cosignerIdHex: item.idHex,
      role: item.role, algorithm: item.algorithm})),
    operatorReport: report};
}
