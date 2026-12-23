import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcTlogNoteRelativeIssuance} from './raw-mtc-tlog-note.mjs';
import {assessRawMtcRelativeIssuance} from './raw-mtc-relative.mjs';

const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-mtc-tlog-note.json', import.meta.url)));
const vectors = JSON.parse(readFileSync(new URL('../vectors/raw-mtc-tlog-note-cases.json', import.meta.url)));
const decode = item => Buffer.from(item.base64, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const caLine = decode(corpus.original.caNote).toString('utf8').split('\n')[4];
const extractUnknown = complete => {
  const separator = complete.indexOf(Buffer.from('\n\n'));
  assert(separator > 0);
  const noteText = complete.subarray(0, separator + 1);
  const signedLines = complete.subarray(separator + 2).toString('utf8').slice(0, -1).split('\n');
  assert.equal(signedLines.length, 2);
  const match = /^— ([^ ]+) ([A-Za-z0-9+/=]+)$/.exec(signedLines[1]);
  assert(match);
  const [, name, encoded] = match;
  const payload = Buffer.from(encoded, 'base64');
  return {noteText, name, encoded, payload};
};
const embeddedUnknown = (original, expectedName, expectedKeyId, publicKeySpkiBase64) => {
  const complete = decode(original);
  const {noteText, name, encoded, payload} = extractUnknown(complete);
  assert.equal(name, expectedName);
  assert.equal(payload.subarray(0, 4).toString('hex'), expectedKeyId);
  const spki = Buffer.from(publicKeySpkiBase64, 'base64');
  const key = createPublicKey({key: spki, format: 'der', type: 'spki'});
  const derivedId = createHash('sha256').update(`${name}\n`)
    .update(Buffer.from([1])).update(spki.subarray(-32)).digest().subarray(0, 4);
  assert(derivedId.equals(payload.subarray(0, 4)));
  assert.equal(verify(null, noteText, key, payload.subarray(4)), true);
  const changedPayload = Buffer.from(payload);
  changedPayload[4] ^= 1;
  const tampered = Buffer.from(complete.toString('utf8').replace(encoded,
    changedPayload.toString('base64')), 'utf8');
  const changed = extractUnknown(tampered);
  assert(changed.noteText.equals(noteText));
  assert.equal(changed.name, name);
  assert.equal(verify(null, changed.noteText, key, changed.payload.subarray(4)), false);
  return {noteText, signature: payload.subarray(4)};
};
const replacePayload = (note, lineIndex, change) => {
  const lines = note.toString('utf8').split('\n');
  const [prefix, encoded] = lines[lineIndex].split(/ (?=[A-Za-z0-9+/=]+$)/);
  const payload = Buffer.from(encoded, 'base64');
  change(payload);
  lines[lineIndex] = `${prefix} ${payload.toString('base64')}`;
  return Buffer.from(lines.join('\n'), 'utf8');
};

function mutate(note, kind) {
  if (!kind) return note;
  const text = note.toString('utf8');
  switch (kind) {
    case 'remove-ca': return Buffer.from(text.replace(`${caLine}\n`, ''), 'utf8');
    case 'duplicate-ca': return Buffer.from(`${text}${caLine}\n`, 'utf8');
    case 'duplicate-unknown': {
      const line = text.split('\n')[5];
      return Buffer.from(`${text}${line}\n`, 'utf8');
    }
    case 'unknown-shared-name': return Buffer.from(text.replace('— unknown.example ',
      `— ${corpus.identities.caName} `), 'utf8');
    case 'sixteen-signatures': return Buffer.from(text +
      Array.from({length: 15}, (_, index) =>
        `— unknown.example/${index} ${Buffer.from([0, 0, 0, index + 1, 1]).toString('base64')}\n`).join(''), 'utf8');
    case 'too-many-signatures': return Buffer.from(text +
      Array.from({length: 32}, (_, index) =>
        `— unknown.example/${index} ${Buffer.from([0, 0, 0, index + 1, 1]).toString('base64')}\n`).join(''), 'utf8');
    case 'origin': return Buffer.from(text.replace(corpus.identities.logOrigin,
      `${corpus.identities.logOrigin.slice(0, -1)}2`), 'utf8');
    case 'name': return Buffer.from(text.replace(`— ${corpus.identities.caName} `,
      '— unknown.example '), 'utf8');
    case 'key-id': return replacePayload(note, 4, bytes => { bytes[0] ^= 1; });
    case 'mirror-key-id': return replacePayload(note, 5, bytes => { bytes[0] ^= 1; });
    case 'key-id-mirror-signature': return mutate(mutate(note, 'key-id'), 'mirror-signature');
    case 'extra-key-id': return Buffer.from(text +
      mutate(note, 'key-id').toString('utf8').split('\n')[4] + '\n', 'utf8');
    case 'other-type-shared-name-only': return mutate(mutate(note, 'unknown-shared-name'), 'remove-ca');
    case 'signature': return replacePayload(note, 4, bytes => { bytes[bytes.length - 1] ^= 1; });
    case 'mirror-signature': return replacePayload(note, 5, bytes => { bytes[bytes.length - 1] ^= 1; });
    case 'timestamp': return replacePayload(note, 4, bytes => { bytes.fill(0, 4, 12); });
    case 'root': {
      const lines = text.split('\n');
      lines[2] = (lines[2][0] === 'A' ? 'B' : 'A') + lines[2].slice(1);
      return Buffer.from(lines.join('\n'), 'utf8');
    }
    case 'size-zero': return Buffer.from(text.replace('\n1\n', '\n0\n'), 'utf8');
    case 'size-leading-zero': return Buffer.from(text.replace('\n1\n', '\n01\n'), 'utf8');
    case 'size-enormous': return Buffer.from(text.replace('\n1\n', `\n${'9'.repeat(1000)}\n`), 'utf8');
    case 'root-base64': {
      const lines = text.split('\n');
      const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
      const at = lines[2].length - 2;
      const index = alphabet.indexOf(lines[2][at]);
      lines[2] = lines[2].slice(0, at) + alphabet[index ^ 1] + lines[2].slice(at + 1);
      assert.deepEqual(Buffer.from(lines[2], 'base64'), Buffer.from(text.split('\n')[2], 'base64'));
      return Buffer.from(lines.join('\n'), 'utf8');
    }
    case 'final-lf': return note.subarray(0, note.length - 1);
    case 'separator': return Buffer.from(text.replace('\n\n', '\n'), 'utf8');
    case 'extension': return Buffer.from(text.replace('\n\n', '\nx\n\n'), 'utf8');
    case 'utf8': { const bytes = Buffer.from(note); bytes[0] = 0xff; return bytes; }
    case 'oversize': return Buffer.alloc(200_001, 0x61);
    default: throw new Error(`unknown mutation ${kind}`);
  }
}

test('retained note bytes, message and signatures are independent originals', () => {
  for (const item of Object.values(corpus.original)) {
    assert.equal(decode(item).length, item.bytes);
    assert.equal(sha(decode(item)), item.sha256);
  }
  assert.equal(sha(decode(corpus.certificate)), corpus.certificate.sha256);
  assert.equal(sha(decode(corpus.publication)), corpus.publication.sha256);
  const note = decode(corpus.original.caNote).toString('utf8');
  assert(note.startsWith(decode(corpus.original.noteText).toString('utf8')));
  for (const role of ['ca', 'mirror']) {
    const row = corpus.policy.cosigners.find(item => item.role === role);
    const spki = Buffer.from(row.publicKeySpkiBase64, 'base64');
    const key = createPublicKey({key: spki,
      format: 'der', type: 'spki'});
    const name = corpus.identities[`${role}Name`];
    const keyId = createHash('sha256').update(`${name}\n`)
      .update(Buffer.from([6])).update(spki.subarray(spki.length - 1312))
      .digest().subarray(0, 4).toString('hex');
    assert.equal(keyId, corpus.identities[`${role}KeyIdHex`]);
    const signature = role === 'ca'
      ? Buffer.from(caLine.split(' ').at(-1), 'base64').subarray(12)
      : decode(corpus.original.mirrorSignature);
    assert.equal(verify(null, decode(corpus.original[`${role}Message`]), key,
      signature), true);
  }
  const shortUnknown = embeddedUnknown(corpus.original.caUnknownNote,
    corpus.identities.unknownName, corpus.identities.unknownKeyIdHex,
    corpus.identities.unknownPublicKeySpkiBase64);
  assert(shortUnknown.noteText.equals(decode(corpus.original.noteText)));
  assert(shortUnknown.signature.equals(decode(corpus.original.unknownSignature)));
  const longUnknown = embeddedUnknown(corpus.original.caLongUnknownNote,
    corpus.identities.longUnknownName, corpus.identities.longUnknownKeyIdHex,
    corpus.identities.longUnknownPublicKeySpkiBase64);
  assert(longUnknown.noteText.equals(shortUnknown.noteText));
  assert.equal(Buffer.byteLength(corpus.identities.longUnknownName, 'utf8'), 256);
});

test('native note bytes are captured before an admitted policy getter runs', () => {
  const noteBytes = decode(corpus.original.caNote);
  const policy = structuredClone(corpus.policy);
  policy.cosigners = policy.cosigners.filter(item => item.role === 'ca');
  policy.requiredRoles = ['ca'];
  let reads = 0;
  Object.defineProperty(policy, 'checkpointNoteSha256', {enumerable: true, get() {
    reads++;
    noteBytes[0] ^= 1;
    return corpus.original.caNote.sha256;
  }});
  const result = assessRawMtcTlogNoteRelativeIssuance({
    certificateDer: decode(corpus.certificate), policy,
    landmarkPublication: decode(corpus.publication), noteBytes,
    subtreeConsistencyProof: Buffer.from(corpus.subtreeProofHex, 'hex')
  });
  assert.equal(reads, 1);
  assert.equal(result.decision, 'RELATIVE_ISSUANCE_BOUND');
  assert.equal(result.noteSha256, corpus.original.caNote.sha256);
});

// Only a parsed note can report an unavailable cosigner. The direct entry ignores a caller's field of that name.
test('the direct entry takes no unavailable cosigners from its caller', () => {
  const assess = extra => assessRawMtcRelativeIssuance({
    certificateDer: decode(corpus.certificate), policy: structuredClone(corpus.policy),
    landmarkPublication: decode(corpus.publication),
    referenceCheckpoint: {treeSize: 1, rootHash: Buffer.from(corpus.expected.rootHashHex, 'hex')},
    checkpointSignatures: [], subtreeConsistencyProof: Buffer.from(corpus.subtreeProofHex, 'hex'), ...extra});
  const plain = assess({});
  assert.equal(plain.decision, 'REJECTED');
  assert.equal(plain.reason, 'MTC_CHECKPOINT_QUORUM');
  for (const unavailableCosigners of [corpus.policy.cosigners.map(item => item.idHex), null])
    assert.deepEqual(assess({unavailableCosigners}), plain);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const policy = structuredClone(corpus.policy);
  if (vector.onlyCa) {
    policy.cosigners = policy.cosigners.filter(item => item.role === 'ca');
    policy.requiredRoles = ['ca'];
  }
  if (vector.mtcRevision) policy.mtcRevision = vector.mtcRevision;
  if (vector.landmarkFormat) policy.landmarkPublicationFormat = vector.landmarkFormat;
  if (vector.minimumTrustedTreeSize)
    policy.minimumTrustedTreeSize = vector.minimumTrustedTreeSize;
  if (vector.ed25519Mirror)
    policy.cosigners.find(item => item.role === 'mirror').publicKeySpkiBase64 =
      JSON.parse(readFileSync(new URL('../vectors/raw-mtc-relative.json', import.meta.url)))
        .policy.cosigners[0].publicKeySpkiBase64;
  if (vector.ed25519Ca)
    policy.cosigners[0].publicKeySpkiBase64 =
      JSON.parse(readFileSync(new URL('../vectors/raw-mtc-relative.json', import.meta.url)))
        .policy.cosigners[0].publicKeySpkiBase64;
  const noteBytes = mutate(decode(corpus.original[vector.note]), vector.mutation);
  policy.checkpointNoteSha256 = vector.sourceMismatch ? '0'.repeat(64) : sha(noteBytes);
  if (vector.publicationMismatch) policy.landmarkPublicationSha256 = '0'.repeat(64);
  const result = assessRawMtcTlogNoteRelativeIssuance({
    certificateDer: decode(corpus.certificate), policy: vector.nullPolicy ? null : policy,
    landmarkPublication: decode(corpus.publication), noteBytes,
    subtreeConsistencyProof: Buffer.from(corpus.subtreeProofHex + (vector.extraProofNode ? '00'.repeat(32) : ''), 'hex')
  });
  assert.equal(result.reason ?? result.decision, vector.expected);
  assert.equal(result.decision, vector.expected === 'RELATIVE_ISSUANCE_BOUND' ? vector.expected :
    vector.expected === 'MTC_CHECKPOINT_KEY_UNAVAILABLE' ? 'INDETERMINATE' : 'REJECTED');
  if (vector.expected === 'RELATIVE_ISSUANCE_BOUND') {
    assert.equal(result.noteSha256, sha(noteBytes));
    assert.equal(result.mtcRevision, '09');
    assert.equal(result.referenceTreeSize, 1);
    assert.equal(result.referenceRootSha256, corpus.expected.rootHashHex);
    assert.deepEqual(result.admittedRoles,
      vector.onlyCa ? ['ca'] : ['ca', 'mirror']);
  }
});
