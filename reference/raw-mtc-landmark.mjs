import {createHash} from 'node:crypto';
import {DerError} from './der.mjs';
import {selectMtcCoveringSubtrees} from './raw-mtc-consistency.mjs';

const bad = () => { throw new DerError('MTC_LANDMARK_FORMAT'); };
const decimal = value => /^(?:[0-9]+)$/.test(value);
const maximum = (1n << 48n) - 1n;

// MTC -07/-08 section 6.4.3 LF publication syntax, retained as an explicit
// application format selection for MTC -09. The result is parsed source
// claims, not an authenticated trusted-subtree admission.
export function parseMtcLandmarkPublication(bytes, admittedAt) {
  if (!Buffer.isBuffer(bytes) || bytes.length === 0 || bytes.length > 1048576 ||
      bytes.some(byte => byte > 0x7f) || typeof admittedAt !== 'string' ||
      !decimal(admittedAt) || BigInt(admittedAt) === 0n) bad();
  const raw = bytes.toString('ascii');
  if (!raw.endsWith('\n') || raw.includes('\r')) bad();
  const lines = raw.slice(0, -1).split('\n');
  if (lines.length < 2 || !decimal(lines[0])) bad();
  const latest = BigInt(lines[0]);
  if (latest > maximum || BigInt(lines.length - 1) > latest + 1n) bad();
  const time = BigInt(admittedAt);
  const rows = [];
  for (let i = 1; i < lines.length; i++) {
    const fields = lines[i].split(' ');
    if (fields.length !== 2 || !fields.every(decimal)) bad();
    const size = BigInt(fields[0]), expiration = BigInt(fields[1]);
    const number = latest - BigInt(i - 1);
    // Every earlier landmark had a strictly smaller integral tree size;
    // this necessary bound survives a publication that omits older rows.
    if (size > maximum || size < number) bad();
    if (number === 0n ? (size !== 0n || expiration !== 0n) : size === 0n)
      bad();
    if (rows.length && (size >= rows.at(-1).treeSize ||
        expiration > rows.at(-1).expiration)) bad();
    rows.push({number: Number(number), treeSize: Number(size), expiration});
  }
  // At least one row must have expired *before* the current time; equality is
  // still active. Expirations never increase, so the active rows come first
  // and the row after them is the expired predecessor.
  const firstExpired = rows.findIndex(row => row.expiration < time);
  if (firstExpired < 0) bad();
  return {latest: Number(latest), rows, activeCount: firstExpired,
    publicationSha256: createHash('sha256').update(bytes).digest('hex')};
}

// The publication still needs an independent source admission. This only
// identifies the lowest listed landmark covering the entry and its subtree.
export function selectMtcLandmarkSubtree(publication, index) {
  if (!Number.isSafeInteger(index) || index < 0 || index >= 2 ** 48 ||
      !publication || !Array.isArray(publication.rows) ||
      !Number.isSafeInteger(publication.activeCount) ||
      publication.activeCount >= publication.rows.length)
    throw new DerError('MTC_LANDMARK_RANGE');
  for (let i = 0; i < publication.activeCount; i++) {
    const selected = publication.rows[i], previous = publication.rows[i + 1];
    if (previous.treeSize <= index && index < selected.treeSize) {
      const subtrees = selectMtcCoveringSubtrees(previous.treeSize,
        selected.treeSize);
      const subtree = subtrees.find(({start, end}) =>
        start <= index && index < end);
      if (!subtree) break;
      return {landmarkNumber: selected.number,
        landmarkTreeSize: selected.treeSize,
        landmarkExpiration: selected.expiration,
        previousTreeSize: previous.treeSize, subtree};
    }
  }
  throw new DerError('MTC_LANDMARK_RANGE');
}
