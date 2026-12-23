import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, generateKeyPairSync, sign, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessMtcSignerIssuance, captureMtcSignerRelative} from './raw-mtc-relative.mjs';
import {classicalAdmitted} from './cert-der.mjs';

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
  if (!['ca-signature', 'origin', 'remove-ca', 'remove-mirror', 'mirror-key-id'].includes(mutation))
    return original;
  const lines = original.toString('utf8').split('\n');
  if (mutation === 'origin') lines[0] = `${lines[0].slice(0, -1)}2`;
  if (mutation === 'remove-ca') lines.splice(4, 1);
  if (mutation === 'remove-mirror') lines.splice(5, 1);
  if (mutation === 'mirror-key-id') {
    const [dash, name, value] = lines[5].split(' ');
    const payload = Buffer.from(value, 'base64');
    payload[0] ^= 1;
    lines[5] = `${dash} ${name} ${payload.toString('base64')}`;
  }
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
    ...(vector.timestamp ? {timestamp} : {}),
    // Complete long-term input, so only the note form is left to refuse.
    ...(vector.mutation === 'long-term' ? {lt: {issuerDer: timestamp.issuerDer, evaluatedAt: 1796000100,
      statusPolicy: {sourceId: 'status-source'}}} : {})};
  // One changed content byte, outside the CMS signature.
  const change = bytes => {
    if (vector.document === 'changed') bytes[vector.format === 'pades' ? bytes.indexOf('/MediaBox') + 1 : 0] ^= 1;
    return bytes;
  };
  let result, actual;
  try {
    if (vector.format === 'issuance') result = assessMtcSignerIssuance(input)?.result;
    else if (vector.format === 'cades') result = assessCadesMtcSignature({...input,
      signedDataDer: b64(signed.signedData[vector.item]), documentDer: change(b64(signed.document))});
    else if (vector.format === 'pades') result = assessPadesMtcSignature({...input,
      pdfBytes: change(b64(signed.pdfs[vector.item]))});
    else result = assessJadesMtcSignature({...input, jwsJson: signed.jws[vector.item].json});
    actual = result.reason ?? result.decision;
  } catch (error) {
    if (!error.code) throw error;
    actual = error.code;
  }
  assert.equal(actual, vector.expected);
  if (vector.expected === 'MTC_CHECKPOINT_KEY_UNAVAILABLE') assert.equal(result.decision, 'INDETERMINATE');
  if (vector.mutation === 'single-read')
    for (const count of Object.values(reads)) assert.equal(count, 1);
  if (result && /(?:_BOUND_CLAIMS|_ISSUANCE_BOUND)$/.test(result.decision)) {
    const proof = vector.format === 'issuance' ? result : result.relativeIssuance;
    assert.equal(vector.format === 'issuance' ? result.noteSha256 : proof.noteSha256, sha(note));
    if (vector.format !== 'issuance') {
      assert.equal(result.issuance, 'RELATIVE');
      assert.equal(result.certificateSha256, corpus.certificateSha256);
      assert.equal(proof.proofSource, 'C2SP_NOTE');
      // Without lt there is no state time, so the entry lists the classical signatures and gates nothing. The document
      // signer is Ed25519: at its deadline, without coverage, a caller that applies classicalAdmitted refuses it.
      assert.deepEqual(result.classicalSignatures.map(s => `${s.role}:${s.algorithm}`).sort(),
        ['document-signer:ed25519', ...(vector.timestamp ? ['certificate:rsa', 'timestamp:rsa'] : [])].sort());
      const signer = result.classicalSignatures.find(s => s.role === 'document-signer');
      assert.equal(classicalAdmitted({...signer, stateTime: 1796169599}).admitted, true);
      assert.deepEqual(classicalAdmitted({...signer, stateTime: 1796169600}),
        {admitted: false, basis: 'no-coverage', deadline: 1796169600});
    }
    assert.equal(proof.referenceTreeSize, 1);
    assert.equal(proof.referenceRootSha256, noteRootHex);
    assert.deepEqual(proof.admittedRoles, ['ca', 'mirror']);
  }
});

const noteLine = (name, publicKey, timestamp, signature) => {
  const keyId = createHash('sha256').update(name).update(Buffer.from([0x0a, 0x06])).update(publicKey).digest().subarray(0, 4);
  return `\u2014 ${name} ${Buffer.concat([keyId, timestamp, signature]).toString('base64')}`;
};
const cadesWithNote = (note, changePolicy, item = 'cades', certificate = certificateDer) => {
  const policy = structuredClone(issuance.policies.bothMl);
  policy.mtcRevision = '09';
  policy.landmarkPublicationFormat = 'mtc-08-section-6.4.3-lf';
  policy.checkpointNoteSha256 = sha(note);
  changePolicy(policy);
  return assessCadesMtcSignature({certificateDer: certificate, relative: {policy, checkpointNoteBytes: note,
    landmarkPublication: publication, subtreeConsistencyProof: Buffer.alloc(0)},
  signedDataDer: b64(signed.signedData[item]), documentDer: b64(signed.document)});
};

// All retained note rows share one second. A mirror key made here, never stored, signs one second later.
test('each note row is verified and reported at its own signing time', () => {
  const {publicKey, privateKey} = generateKeyPairSync('ml-dsa-44');
  const spki = publicKey.export({format: 'der', type: 'spki'});
  const message = b64(issuance.checkpoints.mirrorMl.message);
  const at = 13 + message[12];
  const name = message.subarray(13, at).toString('utf8');
  const caTime = message.readBigUInt64BE(at);
  message.writeBigUInt64BE(caTime + 1n, at);
  const signature = sign(null, message, privateKey);
  const run = timestamp => {
    const lines = noteOriginal.toString('utf8').split('\n');
    const time = Buffer.alloc(8);
    time.writeBigUInt64BE(timestamp);
    lines[5] = noteLine(name, spki.subarray(-1312), time, signature);
    return cadesWithNote(Buffer.from(lines.join('\n')), policy => {
      policy.cosigners.find(c => c.role === 'mirror').publicKeySpkiBase64 = spki.toString('base64');
    });
  };
  const result = run(caTime + 1n);
  assert.equal(result.decision, 'CADES_BOUND_CLAIMS');
  assert.deepEqual(result.relativeIssuance.claimedTimestamps,
    [{idHex: '0102', timestamp: String(caTime)}, {idHex: '0103', timestamp: String(caTime + 1n)}]);
  assert.equal(run(caTime).reason, 'MTC_CHECKPOINT_SIGNATURE');
});

// A retained B-LT PDF whose DSS is not admitted without lt. Its CA checkpoint is a note here, under a changed key ID.
test('an unadmitted DSS rejects before an unavailable cosigner key', () => {
  const status = load('raw-relative-status.json');
  const {certificate, checkpoints} = status.certificates.ed25519;
  const row = checkpoints.find(c => c.idHex === '0102');
  const message = Buffer.from(row.message, 'base64');
  const at = 13 + message[12];
  const head = noteOriginal.toString('utf8').split('\n');
  const policy = structuredClone(issuance.policies.bothMl);
  policy.mtcRevision = '09';
  policy.landmarkPublicationFormat = 'mtc-08-section-6.4.3-lf';
  policy.cosigners = structuredClone(status.policies.base.cosigners.filter(c => c.role === 'ca'));
  policy.requiredRoles = ['ca'];
  const key = Buffer.from(policy.cosigners[0].publicKeySpkiBase64, 'base64');
  const run = (item, changedKeyId) => {
    const line = noteLine(message.subarray(13, at).toString('utf8'), key.subarray(-1312), message.subarray(at, at + 8),
      Buffer.from(row.signature, 'base64'));
    const note = Buffer.from([head[0], message.readBigUInt64BE(message.length - 40).toString(),
      message.subarray(-32).toString('base64'), '', line, ''].join('\n'));
    const bytes = changedKeyId ? Buffer.from(note.toString('utf8').replace(/ ([A-Za-z0-9+/=]+)\n$/, (_, value) => {
      const payload = Buffer.from(value, 'base64');
      payload[0] ^= 1;
      return ` ${payload.toString('base64')}\n`;
    })) : note;
    return assessPadesMtcSignature({certificateDer: b64(certificate), timestamp, pdfBytes: b64(status.pdfs[item]),
      relative: {policy: {...policy, checkpointNoteSha256: sha(bytes)}, checkpointNoteBytes: bytes,
        landmarkPublication: publication, subtreeConsistencyProof: Buffer.alloc(0)}});
  };
  assert.equal(run('pades-relative-b-t', false).decision, 'PADES_BOUND_CLAIMS');
  assert.equal(run('pades-relative-b-t', true).reason, 'MTC_CHECKPOINT_KEY_UNAVAILABLE');
  assert.equal(run('pades-relative-b-lt', true).reason, 'PADES_DSS_UNADMITTED');
});

// The ML-DSA-87 signer's retained CA checkpoint as a note. Its retained mirror row is Ed25519, which a note of this
// form cannot carry, so the policy here admits the CA alone.
test('an ML-DSA-87 document signer with a CA note verifies no classical signature', () => {
  const [row] = signed.relativeMlDsa87.checkpoints;
  const message = Buffer.from(row.message, 'base64');
  const at = 13 + message[12];
  const name = message.subarray(13, at).toString('utf8');
  const head = noteOriginal.toString('utf8').split('\n');
  const key = Buffer.from(issuance.policies.bothMl.cosigners.find(c => c.idHex === row.idHex).publicKeySpkiBase64, 'base64');
  const note = Buffer.from([head[0], message.readBigUInt64BE(message.length - 40).toString(),
    message.subarray(-32).toString('base64'), '', noteLine(name, key.subarray(-1312), message.subarray(at, at + 8),
      Buffer.from(row.signature, 'base64')), ''].join('\n'));
  const result = cadesWithNote(note, policy => {
    policy.cosigners = policy.cosigners.filter(c => c.role === 'ca');
    policy.requiredRoles = ['ca'];
  }, 'cades-mldsa87', Buffer.from(signed.relativeMlDsa87.certificate.base64, 'base64'));
  assert.equal(result.decision, 'CADES_BOUND_CLAIMS', result.reason);
  assert.equal(Object.hasOwn(result, 'classicalSignatures'), false);
});
