// The point of an id-ecPublicKey key (cert-der.mjs ecPointFault, certificate() keyFault, certificatePublicKey) and the
// boundary that keeps every reading of a certificate key behind cert-der.mjs.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createECDH} from 'node:crypto';
import {readdirSync, readFileSync} from 'node:fs';
import {certificate, certificateKey, certificatePublicKey, samePointMarked, spkiKeyFault} from './cert-der.mjs';
import {DerError, children, node, raw} from './der.mjs';

const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-status-der.json', import.meta.url), 'utf8'));
const leaf = Buffer.from(corpus.objects.leaf.derBase64, 'base64');

const enc = (tag, value) => {
  const n = value.length, size = [];
  for (let x = n; x > 0; x = Math.floor(x / 256)) size.unshift(x & 255);
  return Buffer.concat([Buffer.from(n < 128 ? [tag, n] : [tag, 0x80 | size.length, ...size]), value]);
};
const hex = text => Buffer.from(text, 'hex');
const EC = hex('06072a8648ce3d0201');
const CURVES = {'P-256': ['06082a8648ce3d030107', 'prime256v1', 32], 'P-384': ['06052b81040022', 'secp384r1', 48],
  'P-521': ['06052b81040023', 'secp521r1', 66], secp256k1: ['06052b8104000a', 'secp256k1', 32]};
const spki = (curve, point) => enc(0x30, Buffer.concat([enc(0x30, Buffer.concat([EC, hex(CURVES[curve][0])])),
  enc(0x03, Buffer.concat([Buffer.from([0]), point]))]));
const point = (curve, form, prefix) => {
  for (;;) {
    const e = createECDH(CURVES[curve][1]);
    e.generateKeys();
    const p = e.getPublicKey(null, form);
    if (prefix === undefined || p[0] === prefix) return p;
  }
};
// The hybrid form (06 or 07 with both coordinates), which RFC 5480 section 2.2 does not admit.
const hybrid = curve => { const p = point(curve, 'uncompressed'); return Buffer.concat([Buffer.from([6 | (p[p.length - 1] & 1)]), p.subarray(1)]); };
// The leaf certificate with its SubjectPublicKeyInfo replaced; its signature no longer verifies, which certificate() does not read.
// negativeSerial: the serial INTEGER -1, which certificate() refuses.
const withKey = (key, negativeSerial = false) => {
  const [tbs, algorithm, signature] = children(node(leaf)).map(raw);
  const fields = children(node(tbs)).map(raw), at = fields[0][0] === 0xa0 ? 1 : 0;
  fields[at + 5] = key;
  if (negativeSerial) fields[at] = Buffer.from('0201ff', 'hex');
  return enc(0x30, Buffer.concat([enc(0x30, Buffer.concat(fields)), algorithm, signature]));
};

test('a point that is no public key is marked, every other form is not', () => {
  const rows = [];
  for (const curve of ['P-256', 'P-384', 'P-521']) {
    const size = CURVES[curve][2];
    rows.push([curve, 'uncompressed', point(curve, 'uncompressed'), null], [curve, 'compressed 02', point(curve, 'compressed', 2), null],
      [curve, 'compressed 03', point(curve, 'compressed', 3), null], [curve, 'hybrid', hybrid(curve), 'ec-point'],
      [curve, 'compressed short', point(curve, 'compressed').subarray(0, size), 'ec-point'],
      [curve, 'infinity', hex('00'), 'ec-point'], [curve, 'empty', Buffer.alloc(0), 'ec-point'],
      [curve, 'short', Buffer.concat([hex('04'), Buffer.alloc(2 * size - 1, 7)]), 'ec-point'],
      [curve, 'long', Buffer.concat([hex('04'), Buffer.alloc(2 * size + 1, 7)]), 'ec-point'],
      [curve, 'compressed long', Buffer.concat([hex('02'), Buffer.alloc(2 * size, 7)]), 'ec-point'],
      [curve, 'form 05', Buffer.concat([hex('05'), Buffer.alloc(2 * size, 7)]), 'ec-point'],
      [curve, 'hybrid 06', Buffer.concat([hex('06'), Buffer.alloc(2 * size, 7)]), 'ec-point']);
  }
  // Another named curve: only an empty value and the point at infinity are marked.
  rows.push(['secp256k1', 'uncompressed', point('secp256k1', 'uncompressed'), null], ['secp256k1', 'infinity', hex('00'), 'ec-point'],
    ['secp256k1', 'empty', Buffer.alloc(0), 'ec-point'], ['secp256k1', '00 ff', hex('00ff'), 'ec-point'],
    ['secp256k1', 'form 05', Buffer.concat([hex('05'), Buffer.alloc(10, 7)]), null]);
  for (const [curve, form, bytes, fault] of rows) {
    const der = withKey(spki(curve, bytes)), cert = certificate(der);
    assert.equal(cert.keyFault, fault, `${curve} ${form}`);
    assert.equal(spkiKeyFault(der), fault, `${curve} ${form}`);
    if (!fault && curve !== 'secp256k1') assert.equal(certificatePublicKey(cert).asymmetricKeyType, 'ec', `${curve} ${form}`);
    if (fault) {
      assert.throws(() => certificatePublicKey(cert), e => e instanceof DerError && e.code === 'CERT_MALFORMED', `${curve} ${form}`);
      assert.throws(() => certificateKey(cert, 'UNSUPPORTED'), e => e instanceof DerError && e.code === 'CERT_MALFORMED', `${curve} ${form}`);
    }
  }
  assert.equal(certificate(leaf).keyFault, null);
  assert.equal(spkiKeyFault(leaf), null);
});

// A point of the right length off its curve is not marked; certificateKey refuses it with CERT_MALFORMED when it is read.
test('a point off its curve is refused where it is read', () => {
  const cert = certificate(withKey(spki('P-256', Buffer.concat([hex('04'), Buffer.alloc(64, 7)]))));
  assert.equal(cert.keyFault, null);
  assert.throws(() => certificateKey(cert, 'UNSUPPORTED'), e => e instanceof DerError && e.code === 'CERT_MALFORMED');
});

// spkiKeyFault reads the key of a certificate that certificate() refuses: a hybrid point with one unused bit is not read
// strictly, and a hybrid point in a certificate refused for its serial is marked.
test('the key mark is read from the SubjectPublicKeyInfo of a certificate that certificate() refuses', () => {
  const p = hybrid('P-256');
  const key = enc(0x30, Buffer.concat([enc(0x30, Buffer.concat([EC, hex(CURVES['P-256'][0])])), enc(0x03, Buffer.concat([hex('01'), p]))]));
  const der = withKey(key);
  assert.throws(() => certificate(der), e => e instanceof DerError);
  assert.equal(spkiKeyFault(der), 'unread');
  const negative = withKey(spki('P-256', p), true);
  assert.throws(() => certificate(negative), e => e instanceof DerError);
  assert.equal(spkiKeyFault(negative), 'ec-point');
  assert.equal(spkiKeyFault(Buffer.from('3000', 'hex')), 'unread');
  // A BIT STRING with an unused bit, explicit or absent curve parameters, and a third field are not read strictly.
  const good = point('P-256', 'uncompressed'), curve = hex(CURVES['P-256'][0]);
  for (const key of [enc(0x30, Buffer.concat([enc(0x30, Buffer.concat([EC, curve])), enc(0x03, Buffer.concat([hex('01'), good]))])),
    enc(0x30, Buffer.concat([enc(0x30, Buffer.concat([EC, enc(0x30, hex('020101'))])), enc(0x03, Buffer.concat([hex('00'), good]))])),
    enc(0x30, Buffer.concat([enc(0x30, EC), enc(0x03, Buffer.concat([hex('00'), good]))])),
    enc(0x30, Buffer.concat([enc(0x30, Buffer.concat([EC, curve])), enc(0x03, Buffer.concat([hex('00'), good])), hex('0500')]))])
    assert.equal(spkiKeyFault(withKey(key)), 'unread');
  // An outer SEQUENCE of one or four fields, an empty AlgorithmIdentifier, and a first field that is no OID.
  const [tbs, algorithm, signature] = children(node(leaf)).map(raw);
  for (const der of [enc(0x30, tbs), enc(0x30, Buffer.concat([tbs, algorithm, signature, hex('0500')]))]) assert.equal(spkiKeyFault(der), 'unread');
  for (const id of [Buffer.alloc(0), hex('0500')])
    assert.equal(spkiKeyFault(withKey(enc(0x30, Buffer.concat([enc(0x30, id), enc(0x03, Buffer.concat([hex('00'), good]))])))), 'unread');
});

// The hybrid form of a responder's point is the same key, compared by coordinates; anything else is not.
test('a marked hybrid key is compared with a responder key by its coordinates', () => {
  const asCert = (curve, bytes) => certificate(withKey(spki(curve, bytes)));
  for (const curve of ['P-256', 'P-384', 'P-521']) {
    const u = point(curve, 'uncompressed'), size = CURVES[curve][2], y = u.subarray(1 + size);
    const hybridOf = (p, prefix) => Buffer.concat([Buffer.from([prefix]), p.subarray(1)]);
    const right = 6 | (y[size - 1] & 1), wrongPrefix = right ^ 1;
    const compressed = Buffer.concat([Buffer.from([2 | (y[size - 1] & 1)]), u.subarray(1, 1 + size)]);
    const otherParity = Buffer.concat([Buffer.from([compressed[0] ^ 1]), compressed.subarray(1)]);
    const responder = asCert(curve, u), small = asCert(curve, compressed);
    assert.equal(samePointMarked(asCert(curve, hybridOf(u, right)), responder), true, curve);
    assert.equal(samePointMarked(asCert(curve, hybridOf(u, wrongPrefix)), responder), true, `${curve} prefix bit`);
    assert.equal(samePointMarked(asCert(curve, hybridOf(u, right)), small), true, `${curve} compressed`);
    assert.equal(samePointMarked(asCert(curve, hybridOf(u, right)), asCert(curve, otherParity)), false, `${curve} parity`);
    assert.equal(samePointMarked(asCert(curve, hybridOf(point(curve, 'uncompressed'), 6)), responder), false, `${curve} other point`);
    assert.equal(samePointMarked(responder, responder), false, `${curve} unmarked`);
  }
  const u256 = point('P-256', 'uncompressed');
  assert.equal(samePointMarked(asCert('P-384', Buffer.concat([hex('06'), Buffer.alloc(96, 1)])), asCert('P-256', u256)), false, 'curve');
});

// Every place in reference/ (tests excepted) that may read a key: by file, the count of reads of .publicKey, of
// new X509Certificate( and of createPublicKey(. cert-der.mjs holds certificatePublicKey and certificateKey, the only readers
// of a certificate's key. status-resolution.mjs reads the key of a certificate whose SubjectPublicKeyInfo spkiKeyFault has read
// (spkiOf) and the validity of the target (no key). cert-der.mjs also holds subjectPublicKey, the one import of a
// SubjectPublicKeyInfo outside a certificate, which applies the RSA key rules. Keys of caller policy, records or signer
// certificates are imported through subjectPublicKey (cades-mtc.mjs, jades-mtc.mjs, raw-authority-history.mjs, raw-mtc-issuance.mjs, raw-publication-witness.mjs,
// raw-retirement-closure.mjs, raw-transfer-claims.mjs, history-resolution.mjs). composite-mldsa.mjs imports the parts of a
// composite key: its EC part is 04 and both coordinates, and its RSA part keeps the exponent rule, before it is imported.
const ALLOWED = {'cert-der.mjs': [2, 1, 1], 'composite-mldsa.mjs': [0, 0, 4], 'status-resolution.mjs': [1, 2, 0]};
const FORBIDDEN = [/\bKeyObject\b/, /\bimportKey\s*\(/, /\bsubtle\b/];

test('no module reads a key outside the listed places', () => {
  const dir = new URL('./', import.meta.url);
  const found = {};
  for (const file of readdirSync(dir).filter(f => f.endsWith('.mjs') && !f.endsWith('.test.mjs')).sort()) {
    const text = readFileSync(new URL(file, dir), 'utf8');
    const counts = [/\.publicKey\b/g, /new X509Certificate\(/g, /createPublicKey\(/g].map(r => (text.match(r) ?? []).length);
    if (counts.some(Boolean)) found[file] = counts;
    for (const r of FORBIDDEN) assert.doesNotMatch(text, r, file);
  }
  assert.deepEqual(found, ALLOWED);
});
