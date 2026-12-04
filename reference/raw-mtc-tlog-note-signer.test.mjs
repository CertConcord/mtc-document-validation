import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessMtcSignerIssuance, captureMtcSignerRelative} from './raw-mtc-relative.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-mtc-tlog-note-signer.json');
const vectors = load('raw-mtc-tlog-note-signer-cases.json');
const issuance = load(corpus.source.issuanceCorpus);
const signed = load(corpus.source.documentCorpus);
const timestampSource = load(corpus.source.timestampCorpus);
const b64 = item => Buffer.from(item.base64, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const noteOriginal = b64(corpus.note);
const noteRootHex = Buffer.from(noteOriginal.toString('utf8').split('\n')[2], 'base64').toString('hex');
const certificateDer = b64(issuance.certificate);
const publication = b64(issuance.publication);
const timestamp = (() => {
  const tsaDer = b64(timestampSource.objects.tsa);
  const issuerDer = b64(timestampSource.objects['tsa-ca']);
  return {tsaDer, issuerDer, policy: {tsaSha256: sha(tsaDer),
    issuerSha256: sha(issuerDer), policyOid: signed.timestampPolicy.policyOid,
    maxAccuracyMicros: signed.timestampPolicy.maxAccuracyMicros}};
})();

const changeNote = (original, mutation) => {
  if (!['ca-signature', 'origin', 'remove-ca', 'remove-mirror'].includes(mutation))
    return original;
  const lines = original.toString('utf8').split('\n');
  if (mutation === 'origin') lines[0] = `${lines[0].slice(0, -1)}2`;
  if (mutation === 'remove-ca') lines.splice(4, 1);
  if (mutation === 'remove-mirror') lines.splice(5, 1);
  if (mutation === 'ca-signature') {
    const [prefix, encoded] = lines[4].split(/ (?=[A-Za-z0-9+/=]+$)/);
    const payload = Buffer.from(encoded, 'base64');
    payload[payload.length - 1] ^= 1;
    lines[4] = `${prefix} ${payload.toString('base64')}`;
  }
  return Buffer.from(lines.join('\n'), 'utf8');
};

test('the retained note and document inputs bind exact original signed bytes', () => {
  assert.equal(noteOriginal.length, corpus.note.bytes);
  assert.equal(sha(noteOriginal), corpus.note.sha256);
  assert.equal(sha(certificateDer), corpus.certificateSha256);
  assert.equal(sha(publication), corpus.publicationSha256);
  assert.equal(sha(b64(signed.signedData.cades)), corpus.originals.cades);
  assert.equal(sha(b64(signed.signedData['cades-timestamp'])), corpus.originals.cadesTimestamp);
  assert.equal(sha(b64(signed.pdfs.pades)), corpus.originals.pades);
  assert.equal(sha(Buffer.from(signed.jws.jades.json)), corpus.originals.jades);
  assert.equal(sha(Buffer.from(signed.jws['jades-timestamp'].json)), corpus.originals.jadesTimestamp);
  const lines = noteOriginal.toString('utf8').split('\n');
  assert.equal(lines.length, 7);
  assert.equal(lines[3], '');
  for (const [index, id] of ['ca', 'mirrorMl'].entries()) {
    const row = corpus.checkpointRows[index];
    const source = issuance.checkpoints[id];
    const match = /^— ([^ ]+) ([A-Za-z0-9+/=]+)$/.exec(lines[4 + index]);
    assert(match);
    const payload = Buffer.from(match[2], 'base64');
    const message = b64(source.message);
    const signature = b64(source.signature);
    const signerLength = message[12];
    const timestampOffset = 13 + signerLength;
    assert.equal(match[1], message.subarray(13, timestampOffset).toString('utf8'));
    assert.equal(match[1], row.signer);
    assert.equal(payload.subarray(0, 4).toString('hex'), row.keyIdHex);
    assert(payload.subarray(4, 12).equals(message.subarray(timestampOffset, timestampOffset + 8)));
    assert(payload.subarray(12).equals(signature));
    assert.equal(sha(message), row.messageSha256);
    assert.equal(sha(signature), row.signatureSha256);
    const admitted = issuance.policies.bothMl.cosigners.find(key => key.idHex === source.idHex);
    assert(admitted);
    const key = createPublicKey({key: Buffer.from(admitted.publicKeySpkiBase64, 'base64'),
      format: 'der', type: 'spki'});
    assert.equal(verify(null, message, key, payload.subarray(12)), true);
  }
});

test('the outer document call keeps note and publication bytes before policy access', () => {
  const policy = structuredClone(issuance.policies.bothMl);
  policy.mtcRevision = '09';
  policy.landmarkPublicationFormat = 'mtc-08-section-6.4.3-lf';
  const noteBytes = Buffer.from(noteOriginal);
  const landmarkPublication = Buffer.from(publication);
  let reads = 0;
  Object.defineProperty(policy, 'checkpointNoteSha256', {enumerable: true, get() {
    reads++;
    noteBytes[0] ^= 1;
    landmarkPublication[0] ^= 1;
    return corpus.note.sha256;
  }});
  const result = assessCadesMtcSignature({certificateDer,
    relative: {policy, checkpointNoteBytes: noteBytes,
      landmarkPublication, subtreeConsistencyProof: Buffer.alloc(0)},
    signedDataDer: b64(signed.signedData.cades), documentDer: b64(signed.document)});
  assert.equal(reads, 1);
  assert.equal(result.decision, 'CADES_BOUND_CLAIMS');
  assert.equal(result.relativeIssuance.noteSha256, corpus.note.sha256);
  assert.equal(result.relativeIssuance.landmarkPublicationSha256,
    corpus.publicationSha256);
});

test('existing direct and LDP inputs read policy before direct proof fields', () => {
  for (const mode of ['direct', 'ldp']) for (const selector of ['omitted', 'explicit', 'getter']) {
    const order = [];
    const values = {ldpResponseBytes: mode === 'ldp' ? Buffer.from([0]) : undefined,
      policy: {mtcRevision: '09'},
      landmarkPublication: mode === 'direct' ? Buffer.from(publication) : undefined,
      referenceCheckpoint: undefined,
      checkpointSignatures: mode === 'direct' ? [] : undefined,
      subtreeConsistencyProof: mode === 'direct' ? Buffer.alloc(0) : undefined};
    const input = {};
    for (const [name, value] of Object.entries(values))
      Object.defineProperty(input, name, {get() { order.push(name); return value; }});
    let noteReads = 0;
    if (selector === 'explicit') input.checkpointNoteBytes = undefined;
    if (selector === 'getter')
      Object.defineProperty(input, 'checkpointNoteBytes', {get() {
        noteReads++;
        order.push('checkpointNoteBytes');
        return undefined;
      }});
    const captured = captureMtcSignerRelative(input);
    assert.equal(captured.ldp, mode === 'ldp');
    assert.equal(captured.note, false);
    assert.equal(noteReads, selector === 'getter' ? 1 : 0);
    const expected = Object.keys(values);
    if (selector === 'getter') expected.splice(1, 0, 'checkpointNoteBytes');
    assert.deepEqual(order, expected);
    const uncloneable = {...values, policy: {value: () => {}}};
    if (selector === 'explicit') uncloneable.checkpointNoteBytes = undefined;
    if (selector === 'getter')
      Object.defineProperty(uncloneable, 'checkpointNoteBytes', {get() {
        return undefined;
      }});
    const failedClone = captureMtcSignerRelative(uncloneable);
    assert.equal(failedClone.ldp, mode === 'ldp');
    assert.equal(failedClone.note, false);
    assert.equal(failedClone.relative.policy, null);
  }
});

for (const vector of vectors.cases) test(vector.id, () => {
  const policy = structuredClone(issuance.policies.bothMl);
  policy.mtcRevision = '09';
  policy.landmarkPublicationFormat = 'mtc-08-section-6.4.3-lf';
  let note = changeNote(Buffer.from(noteOriginal), vector.mutation);
  if (vector.mutation === 'oversize') note = Buffer.alloc(200_001);
  policy.checkpointNoteSha256 = vector.mutation === 'source-mismatch' ? '0'.repeat(64) : sha(note);
  if (vector.mutation === 'uncloneable-policy') policy.uncloneable = () => {};
  const relative = {policy, landmarkPublication: Buffer.from(publication),
    checkpointNoteBytes: note, subtreeConsistencyProof: Buffer.alloc(0)};
  if (vector.mutation === 'publication-nonbuffer')
    relative.landmarkPublication = new Uint8Array(publication);
  if (vector.mutation === 'publication-over-limit')
    relative.landmarkPublication = Buffer.alloc(1048577);
  if (vector.mutation === 'proof-nonbuffer')
    relative.subtreeConsistencyProof = new Uint8Array(0);
  if (vector.mutation === 'proof-over-limit')
    relative.subtreeConsistencyProof = Buffer.alloc(49 * 32 + 1);
  if (vector.mutation === 'mixed-ldp') relative.ldpResponseBytes = Buffer.from([0]);
  if (vector.mutation === 'mixed-direct') relative.referenceCheckpoint = {treeSize: 1};
  const reads = {};
  if (vector.mutation === 'single-read') {
    for (const field of ['policy', 'landmarkPublication', 'checkpointNoteBytes',
      'subtreeConsistencyProof']) {
      const first = relative[field];
      reads[field] = 0;
      Object.defineProperty(relative, field, {get() {
        reads[field]++;
        return reads[field] === 1 ? first : Buffer.alloc(0);
      }});
    }
  }
  const input = {certificateDer, relative,
    ...(vector.timestamp ? {timestamp} : {})};
  let result, actual;
  try {
    if (vector.format === 'issuance') result = assessMtcSignerIssuance(input)?.result;
    else if (vector.format === 'cades') result = assessCadesMtcSignature({...input,
      signedDataDer: b64(signed.signedData[vector.item]), documentDer: b64(signed.document)});
    else if (vector.format === 'pades') result = assessPadesMtcSignature({...input,
      pdfBytes: b64(signed.pdfs[vector.item])});
    else result = assessJadesMtcSignature({...input, jwsJson: signed.jws[vector.item].json});
    actual = result.reason ?? result.decision;
  } catch (error) {
    if (!error.code) throw error;
    actual = error.code;
  }
  assert.equal(actual, vector.expected);
  if (vector.mutation === 'single-read')
    for (const count of Object.values(reads)) assert.equal(count, 1);
  if (result && /(?:_BOUND_CLAIMS|_ISSUANCE_BOUND)$/.test(result.decision)) {
    const proof = vector.format === 'issuance' ? result : result.relativeIssuance;
    assert.equal(vector.format === 'issuance' ? result.noteSha256 : proof.noteSha256, sha(note));
    if (vector.format !== 'issuance') {
      assert.equal(result.issuance, 'RELATIVE');
      assert.equal(result.certificateSha256, corpus.certificateSha256);
      assert.equal(proof.proofSource, 'C2SP_NOTE');
    }
    assert.equal(proof.referenceTreeSize, 1);
    assert.equal(proof.referenceRootSha256, noteRootHex);
    assert.deepEqual(proof.admittedRoles, ['ca', 'mirror']);
  }
});
