import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {children, one, raw} from './der.mjs';
import {assessRawErs} from './raw-ers.mjs';

// RFC 4998 evidence records with three chains, each timestamped by an ML-DSA-87 TSA made in memory here and never
// stored: SHA-256, then a SHA-512 hash-tree renewal, then a third renewal that covers H(d) || H(the two chains before
// it) correctly. In SHA-256 it is a downgrade, rejected only by the profile's no-downgrade rule; in SHA-512 it binds.
const H = (alg, b) => createHash(alg).update(b).digest();
const sha = b => H('sha256', b).toString('hex');
const tlv = (tag, value) => { const n = value.length; const len = n < 128 ? [n] : n < 256 ? [0x81, n] : n < 65536 ? [0x82, n >> 8, n & 255]
  : [0x83, n >> 16, (n >> 8) & 255, n & 255]; return Buffer.concat([Buffer.from([tag, ...len]), value]); };
const seq = (...v) => tlv(0x30, Buffer.concat(v)), set = (...v) => tlv(0x31, Buffer.concat(v));
const hex = h => Buffer.from(h, 'hex');
const num = n => { let h = BigInt(n).toString(16); if (h.length % 2) h = '0' + h; let b = Buffer.from(h, 'hex');
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]); return tlv(0x02, b); };
const octet = b => tlv(0x04, b);
const bit = b => tlv(0x03, Buffer.concat([Buffer.from([0]), b]));
const O = {sha256: hex('0609608648016503040201'), sha512: hex('0609608648016503040203'),
  signedData: hex('06092a864886f70d010702'), tstInfo: hex('060b2a864886f70d0109100104'), contentType: hex('06092a864886f70d010903'),
  messageDigest: hex('06092a864886f70d010904'), signingCertificateV2: hex('060b2a864886f70d010910022f'),
  mlDsa87: hex('0609608648016503040313'), policy: hex('060b2b0601040183b203985909')};
const ML87 = seq(O.mlDsa87);
const name = label => seq(set(seq(hex('0603550403'), tlv(0x0c, Buffer.from(label)))));
const validity = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const ext = (o, v) => seq(hex(o), hex('0101ff'), octet(hex(v)));
const caKey = generateKeyPairSync('ml-dsa-87'), tsaKey = generateKeyPairSync('ml-dsa-87');
const caName = name('ERS downgrade ML-DSA-87 TSA CA');
const issue = (serial, subject, key, extensions) => {
  const tbs = seq(hex('a003020102'), num(serial), ML87, caName, validity, subject, key.publicKey.export({type: 'spki', format: 'der'}),
    tlv(0xa3, seq(...extensions)));
  return seq(tbs, ML87, bit(sign(null, tbs, caKey.privateKey)));
};
const issuer = issue(1, caName, caKey, [ext('0603551d13', '30030101ff'), ext('0603551d0f', '03020106')]);
const tsa = issue(2, name('ERS downgrade ML-DSA-87 TSA'), tsaKey,
  [ext('0603551d13', '3000'), ext('0603551d0f', '03020780'), ext('0603551d25', '300a06082b06010505070308')]);
const tsaTbs = children(children(one(tsa, 0x30))[0]);
const evidence = {tsaDer: tsa, issuerDer: issuer,
  policy: {issuerSha256: sha(issuer), tsaSha256: sha(tsa), policyOid: '1.3.6.1.4.1.55555.3161.9', maxAccuracyMicros: 2000000}};

let serial = 0x4e530000;
const token = (covered, imprint, time) => {
  const info = seq(num(1), O.policy, seq(seq(O[imprint]), octet(H(imprint, covered))), num(serial++), tlv(0x18, Buffer.from(time)), seq(num(1)));
  const attrs = [seq(O.contentType, set(O.tstInfo)), seq(O.messageDigest, set(octet(H('sha512', info)))),
    seq(O.signingCertificateV2, set(seq(seq(seq(octet(H('sha256', tsa)))))))].sort(Buffer.compare);
  const signedSet = set(...attrs);
  const signerInfo = seq(num(1), seq(raw(tsaTbs[3]), raw(tsaTbs[1])), seq(O.sha512),
    Buffer.concat([Buffer.from([0xa0]), signedSet.subarray(1)]), ML87, octet(sign(null, signedSet, tsaKey.privateKey)));
  return seq(O.signedData, tlv(0xa0, seq(num(3), set(seq(O.sha512)), seq(O.tstInfo, tlv(0xa0, octet(info))), tlv(0xa0, tsa), set(signerInfo))));
};
// An ArchiveTimeStamp names its algorithm explicitly unless it is SHA-256, the default.
const ats = (tok, imprint) => seq(...(imprint === 'sha256' ? [] : [tlv(0xa0, O[imprint])]), tok);
const object = Buffer.from('CertConcord synthetic object preserved by an evidence record renewed three times\n', 'utf8');
// Renewal source: H'(d) || H'(DER of the ArchiveTimeStampSequence so far), RFC 4998 section 5.2 steps 2-4.
const renew = (chains, imprint, time) => ats(token(Buffer.concat([H(imprint, object), H(imprint, seq(...chains))]), imprint, time), imprint);
const first = seq(ats(token(object, 'sha256', '20261201000000Z'), 'sha256'));
const second = seq(renew([first], 'sha512', '20300101000000Z'));
const record = third => seq(num(1), seq(seq(O.sha256), seq(O.sha512)), seq(first, second, seq(third)));
const assess = third => assessRawErs({evidenceDer: record(third), objectDer: object, timestampEvidence: [[evidence], [evidence], [evidence]]});

test('ers-sha512-then-sha256-bound-downgrade', () => {
  const result = assess(renew([first, second], 'sha256', '20310101000000Z'));
  assert.equal(result.decision, 'REJECTED');
  assert.deepEqual(result.reasons, ['ERS_ALGORITHM_DOWNGRADE']);
});

test('ers-sha512-then-sha512-bound-control', () => {
  const result = assess(renew([first, second], 'sha512', '20310101000000Z'));
  assert.equal(result.decision, 'BOUND_CLAIMS');
  assert.deepEqual(result.reasons, []);
  assert.equal(result.observations.length, 3);
});
