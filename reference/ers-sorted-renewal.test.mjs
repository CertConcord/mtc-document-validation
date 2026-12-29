import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {children, one, raw} from './der.mjs';
import {assessRawErs} from './raw-ers.mjs';

// RFC 4998 evidence records with a hash-tree renewal, timestamped by an ML-DSA-87 TSA made in memory here and never stored. The
// renewal source is H'(d) || H'(P) in this order (section 5.2). The sorted order of Figure 4 is not supported (profile section
// P4.2): a record that uses it, with every hash of the renewal chain in that chain's algorithm, is UNSUPPORTED, and one that does
// not bind in that order either is REJECTED.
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
const caName = name('ERS sorted renewal ML-DSA-87 TSA CA');
const issue = (serial, subject, key, extensions) => {
  const tbs = seq(hex('a003020102'), num(serial), ML87, caName, validity, subject, key.publicKey.export({type: 'spki', format: 'der'}),
    tlv(0xa3, seq(...extensions)));
  return seq(tbs, ML87, bit(sign(null, tbs, caKey.privateKey)));
};
const issuer = issue(1, caName, caKey, [ext('0603551d13', '30030101ff'), ext('0603551d0f', '03020106')]);
const tsa = issue(2, name('ERS sorted renewal ML-DSA-87 TSA'), tsaKey,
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
// An ArchiveTimeStamp without a digestAlgorithm has that of its timestamp's imprint, so only a SHA-512 one names it here.
const ats = (tok, imprint, tree) => seq(...(imprint === 'sha256' ? [] : [tlv(0xa0, O[imprint])]),
  ...(tree ? [tlv(0xa2, Buffer.concat(tree.map(level => seq(...level.map(octet)))))] : []), tok);
const OTHER = Buffer.from('CertConcord synthetic neighbour of the renewed object\n', 'utf8');
// A renewal by the second ArchiveTimeStampChain. order: numbered, H'(d) || H'(P); sorted, the smaller hash first; or reversed,
// H'(P) || H'(d). The object is chosen so that H'(d) sorts after H'(P), where the numbered and the sorted order differ, or before
// it for reversed, where the sorted order is the numbered one. This holds for the object of the record and for the hashed one.
// hashes: the algorithms of the object hash, the tree and the imprint; by default that of the chain. object: another hashed
// object; signed: other bytes that the timestamp covers; leaf: other bytes whose hash stands in the tree in place of the source's;
// levels: the levels of the tree; broken: the timestamp's signature is changed; policy: the policy the caller gives for it.
function renewal(chain, {order = 'sorted', tree = false, levels = 1, object: named, hashes = [chain, chain, chain], signed, leaf,
  broken = false, policy = {}} = {}) {
  const [objectHash, treeHash, imprint] = hashes, after = order !== 'reversed';
  for (let i = 0; i < 1000; i++) {
    const object = Buffer.from(`CertConcord synthetic object preserved by a renewed evidence record ${i}\n`, 'utf8');
    const first = seq(ats(token(object, 'sha256', '20261201000000Z'), 'sha256')), history = H(chain, seq(first));
    const parts = [H(objectHash, named ?? object), history];
    if ([parts[0], H(chain, object)].some(hash => Buffer.compare(hash, history) > 0 !== after)) continue;
    const source = Buffer.concat(order === 'numbered' ? parts : parts.reverse()), nodes = [];
    let covered = source;
    for (let level = 0; tree && level < levels; level++) {
      const sibling = H(treeHash, Buffer.concat([OTHER, Buffer.from([level])])), node = H(treeHash, level ? covered : leaf ?? source);
      nodes.push(level ? [sibling] : [node, sibling].sort(Buffer.compare));
      covered = Buffer.concat([node, sibling].sort(Buffer.compare));
    }
    const stamp = token(signed ?? covered, imprint, '20300101000000Z');
    if (broken) stamp[stamp.length - 1] ^= 1;
    const second = seq(ats(stamp, chain, tree ? nodes : undefined));
    const evidenceDer = seq(num(1), seq(seq(O.sha256), ...(chain === 'sha256' ? [] : [seq(O[chain])])), seq(first, second));
    const {decision, reasons} = assessRawErs({evidenceDer, objectDer: object,
      timestampEvidence: [[evidence], [{...evidence, policy: {...evidence.policy, ...policy}}]]});
    return [decision, ...reasons];
  }
  throw new Error('no object with this order of the hashes');
}
const SORTED = ['UNSUPPORTED', 'ERS_HASH_RENEWAL_SORTED_VARIANT_UNSUPPORTED'];

for (const chain of ['sha256', 'sha512']) for (const tree of [false, true]) {
  const label = `${chain}${tree ? ' with a reduced hash tree' : ''}`, refused = ['REJECTED', tree ? 'ERS_TREE_BINDING' : 'TIMESTAMP_IMPRINT_MISMATCH'];
  test(`a renewal in the sorted order is unsupported: ${label}`, () => assert.deepEqual(renewal(chain, {tree}), SORTED));
  test(`a renewal in the numbered order binds: ${label}`, () => assert.deepEqual(renewal(chain, {tree, order: 'numbered'}), ['BOUND_CLAIMS']));
  test(`a renewal in the sorted order over another object is rejected: ${label}`, () =>
    assert.deepEqual(renewal(chain, {tree, object: OTHER}), refused));
}

// Two levels of the tree: every node has the algorithm of the chain.
for (const chain of ['sha256', 'sha512']) for (const [order, result] of [['sorted', SORTED], ['numbered', ['BOUND_CLAIMS']]])
  test(`a renewal in the ${order} order with a tree of two levels: ${chain}`, () =>
    assert.deepEqual(renewal(chain, {order, tree: true, levels: 2}), result));

// The sorted order puts the smaller hash first; the history hash first where it is the greater one is neither order.
for (const chain of ['sha256', 'sha512']) for (const tree of [false, true])
  test(`a renewal with the greater history hash first is rejected: ${chain}${tree ? ' with a reduced hash tree' : ''}`, () =>
    assert.deepEqual(renewal(chain, {order: 'reversed', tree}), ['REJECTED', tree ? 'ERS_TREE_BINDING' : 'TIMESTAMP_IMPRINT_MISMATCH']));

// The sorted order is recognised only under a timestamp that is valid in itself.
for (const chain of ['sha256', 'sha512']) for (const [label, change] of [['a changed signature', {broken: true}],
  ['another policy', {policy: {policyOid: '1.3.6.1.4.1.55555.3161.10'}}], ['another TSA', {policy: {tsaSha256: sha(issuer)}}]])
  test(`a sorted hash tree under a timestamp with ${label} is rejected: ${chain}`, () =>
    assert.deepEqual(renewal(chain, {tree: true, ...change}), ['REJECTED', 'ERS_TREE_BINDING']));

// With the hashes of the chain, a timestamp over other bytes, or a tree without the hash of the source, binds in neither order.
for (const chain of ['sha256', 'sha512']) {
  test(`a sorted renewal under a timestamp over other bytes is rejected: ${chain}`, () =>
    assert.deepEqual(renewal(chain, {signed: OTHER}), ['REJECTED', 'TIMESTAMP_IMPRINT_MISMATCH']));
  test(`a sorted hash tree under a timestamp over other bytes is rejected: ${chain}`, () =>
    assert.deepEqual(renewal(chain, {tree: true, signed: OTHER}), ['REJECTED', 'ERS_TREE_BINDING']));
  test(`a sorted renewal whose tree lacks its hash is rejected: ${chain}`, () =>
    assert.deepEqual(renewal(chain, {tree: true, leaf: Buffer.from('another source')}), ['REJECTED', 'ERS_TREE_BINDING']));
}

// A SHA-256 object hash in a SHA-512 chain binds in neither order.
for (const [tree, code] of [[false, 'TIMESTAMP_IMPRINT_MISMATCH'], [true, 'ERS_TREE_BINDING']])
  test(`a sorted SHA-512 renewal with a SHA-256 object hash is rejected: ${code}`, () =>
    assert.deepEqual(renewal('sha512', {tree, hashes: ['sha256', 'sha512', 'sha512']}), ['REJECTED', code]));

// A SHA-256 tree node or imprint in a SHA-512 chain is refused when the record is read, before either order is tried.
for (const [label, hashes, tree, code] of [['tree', ['sha512', 'sha256', 'sha512'], true, 'ERS_HASH_LENGTH'],
  ['imprint', ['sha512', 'sha512', 'sha256'], false, 'ERS_TIMESTAMP_IMPRINT_ALGORITHM'],
  ['imprint, with a tree', ['sha512', 'sha512', 'sha256'], true, 'ERS_TIMESTAMP_IMPRINT_ALGORITHM']])
  test(`a SHA-512 renewal with SHA-256 is refused on reading: ${label}`, () =>
    assert.deepEqual(renewal('sha512', {tree, hashes}), ['REJECTED', code]));
