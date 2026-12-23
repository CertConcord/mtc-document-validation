import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcIssuance} from './raw-mtc-issuance.mjs';
import {assessRawMtcLdpResponse} from './raw-mtc-ldp.mjs';

// An admitted cosigner that the policy does not require: a cosignature of it that does not verify is not counted by a
// standalone certificate and rejects an LDP response as a whole.
const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-mtc-optional-cosigner.json');
const {cases, requiredRoles} = load('raw-mtc-optional-cosigner-cases.json');
const quorumBytes = readFileSync(new URL(`../vectors/${corpus.source.quorumCorpus}`, import.meta.url));
const quorum = JSON.parse(quorumBytes);
const issuance = load(quorum.source.issuanceCorpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const uint = (value, width) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(value)); return b.subarray(8 - width); };
const vector = (bytes, width) => Buffer.concat([uint(bytes.length, width), bytes]);
const root = Buffer.from(quorum.rootHashHex, 'hex');
const relativeCertificate = b64(issuance.certificate.base64);
const publication = b64(issuance.publication.base64);
const later = corpus.laterMirror;
const cosigners = [...quorum.cosigners, later];
const cosigner = name => cosigners.find(c => c.name === name);
const nameOf = idHex => `oid/1.3.6.1.4.1.${[...Buffer.from(idHex, 'hex')].join('.')}`;
const message = (idHex, timestamp) => Buffer.concat([Buffer.from('subtree/v1\n\0'), vector(Buffer.from(nameOf(idHex)), 1),
  uint(timestamp, 8), vector(Buffer.from(issuance.identities.logOrigin), 1), uint(0, 8), uint(quorum.treeSize, 8), root]);
const der = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  const length = body.length < 0x80 ? Buffer.from([body.length])
    : body.length < 0x100 ? Buffer.from([0x81, body.length]) : Buffer.from([0x82, body.length >> 8, body.length & 0xff]);
  return Buffer.concat([Buffer.from([tag]), length, body]);
};
// Byte 0 of an ML-DSA signature lies in the commitment hash, so the altered signature still decodes and fails verification.
const altered = bytes => { const b = Buffer.from(bytes); b[corpus.alteredByte] ^= 1; return b; };
const signatureOf = (c, item, field) => {
  const bytes = item.nextSecond === c.name ? b64(c.nextSecondSignatureBase64) : b64(c[field]);
  return item.altered === c.name ? altered(bytes) : bytes;
};
// The relative certificate with cosignatures in its MTCProof, whose last field is the empty cosignature vector.
function standaloneCertificate(item) {
  const body = relativeCertificate.subarray(relativeCertificate[1] === 0x81 ? 3 : 2);
  const tbsLength = body[1] === 0x81 ? 3 + body[2] : 2 + body[1];
  const algorithmLength = 2 + body[tbsLength + 1];
  const proof = body.subarray(tbsLength + algorithmLength + 3);
  assert.equal(proof.subarray(-3).toString('hex'), '000000');
  const signatures = Buffer.concat(item.signers.map(cosigner).flatMap(c => [vector(Buffer.from(c.idHex, 'hex'), 1),
    vector(signatureOf(c, item, 'subtreeSignatureBase64'), 2)]));
  return der(0x30, body.subarray(0, tbsLength + algorithmLength), der(0x03, Buffer.from([0]), proof.subarray(0, -3), vector(signatures, 3)));
}
function ldpResponse(item) {
  const signatures = Buffer.concat(item.signers.map(cosigner).flatMap(c => [vector(Buffer.from(c.idHex, 'hex'), 1),
    vector(signatureOf(c, item, 'checkpointSignatureBase64'), 2)]));
  const checkpoint = Buffer.concat([uint(quorum.treeSize, 6), root, uint(quorum.timestamp, 8), vector(signatures, 3)]);
  const proof = Buffer.concat([uint(0, 6), uint(1, 6), root, uint(1, 6), root, uint(0, 2)]);
  return Buffer.concat([vector(publication, 3), vector(checkpoint, 3), vector(proof, 2)]);
}
const policy = () => {
  const p = structuredClone(issuance.policy);
  p.cosigners = cosigners.map(({idHex, role, publicKeySpkiBase64, operatorId}) => ({idHex, role, publicKeySpkiBase64, operatorId}));
  p.requiredRoles = requiredRoles;
  return p;
};
const PATHS = {
  standalone: item => {
    const p = policy();
    delete p.landmarkPublicationFormat;
    return assessRawMtcIssuance({certificateDer: standaloneCertificate(item), policy: {...p, representation: 'standalone'}});
  },
  ldp: item => assessRawMtcLdpResponse({certificateDer: relativeCertificate, responseBytes: ldpResponse(item),
    policy: {...policy(), ldpEvaluatedAt: quorum.timestamp, ldpMaxAgeSeconds: '0'}}),
};

test('optional-cosigner corpus names its source and requires only the CA', () => {
  assert.equal(sha(quorumBytes), corpus.source.quorumCorpusSha256);
  assert.deepEqual(requiredRoles, ['ca']);
  assert(quorum.cosigners.every(c => c.idHex !== later.idHex));
  assert.equal(createPublicKey({key: b64(later.publicKeySpkiBase64), format: 'der', type: 'spki'}).asymmetricKeyType, 'ml-dsa-87');
});
test('the later mirror signature is valid over its own second, so only the timestamp differs', () => {
  const key = createPublicKey({key: b64(later.publicKeySpkiBase64), format: 'der', type: 'spki'});
  const T = Number(quorum.timestamp);
  assert(verify(null, message(later.idHex, T + 1), key, b64(later.nextSecondSignatureBase64)));
  assert(!verify(null, message(later.idHex, T), key, b64(later.nextSecondSignatureBase64)));
  assert(verify(null, message(later.idHex, T), key, b64(later.checkpointSignatureBase64)));
});
test('an altered signature still has its length and fails only verification', () => {
  const c = cosigner('a-mirror');
  const original = b64(c.checkpointSignatureBase64), changed = altered(original);
  assert.equal(changed.length, original.length);
  const key = createPublicKey({key: b64(c.publicKeySpkiBase64), format: 'der', type: 'spki'});
  assert(verify(null, message(c.idHex, Number(quorum.timestamp)), key, original));
  assert(!verify(null, message(c.idHex, Number(quorum.timestamp)), key, changed));
});
for (const item of cases) test(item.id, () => {
  const result = PATHS[item.path](item);
  if (item.roles) {
    assert.equal(result.decision, item.expected, JSON.stringify(result));
    assert.deepEqual([...result.admittedRoles].sort(), [...item.roles].sort());
  } else {
    assert.equal(result.decision, 'REJECTED');
    assert.equal(result.reason, item.expected);
  }
});
