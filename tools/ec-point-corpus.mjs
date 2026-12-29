// Writes vectors/raw-ec-point.json: certificates whose id-ecPublicKey key is no public key (cert-der.mjs ecPointFault), as
// delegated OCSP responders of a TSA CA, as certificates that nobody signed beside a responder in a response, and as targets of
// the status entries. The responder inf is certified over the P-256 point at infinity; its responses carry an ECDSA signature
// made without a private key. Every CA, TSA and other certificate signature is ML-DSA-87. Every key
// is generated in memory and discarded; only public certificates and records are written. The corpus is generated once and
// frozen.
// The list of cases is named rows: reference/classical-deadline.test.mjs digests every top-level list named cases.
// Usage: node tools/ec-point-corpus.mjs
import {createECDH, createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const root = new URL('../', import.meta.url);

// DER
const cat = (...parts) => Buffer.concat(parts);
const hex = value => Buffer.from(value, 'hex');
const tlv = (tag, ...parts) => {
  const value = cat(...parts), size = [];
  for (let n = value.length; n > 0; n = Math.floor(n / 256)) size.unshift(n & 255);
  return cat(Buffer.from(value.length < 128 ? [tag, value.length] : [tag, 128 | size.length, ...size]), value);
};
const seq = (...parts) => tlv(0x30, ...parts);
const set = (...parts) => tlv(0x31, ...[...parts].sort(Buffer.compare));
const octets = bytes => tlv(0x04, bytes);
const bits = (bytes, unused = 0) => tlv(0x03, Buffer.from([unused]), bytes);
const integer = value => {
  let digits = BigInt(value).toString(16);
  if (digits.length % 2) digits = `0${digits}`;
  const bytes = hex(digits);
  return tlv(0x02, bytes[0] & 0x80 ? cat(Buffer.from([0]), bytes) : bytes);
};
const oid = dotted => {
  const [a, b, ...rest] = dotted.split('.').map(Number);
  const out = [a * 40 + b];
  for (const arc of rest) {
    const group = [arc % 128];
    for (let v = Math.floor(arc / 128); v > 0; v = Math.floor(v / 128)) group.unshift(128 | v % 128);
    out.push(...group);
  }
  return tlv(0x06, Buffer.from(out));
};
const enumerated = value => tlv(0x0a, Buffer.from([value]));
const digest = (name, ...parts) => createHash(name).update(cat(...parts)).digest();
const sha256 = (...parts) => digest('sha256', ...parts), sha512 = (...parts) => digest('sha512', ...parts);
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1')), SHA512 = seq(oid('2.16.840.1.101.3.4.2.3'));
const stampText = seconds => `${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const time = seconds => tlv(0x18, Buffer.from(stampText(seconds)));

// Keys. RFC 9881 section 2: ML-DSA-87 without parameters; its public key has 2592 bytes and its signature 4627.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19')), SIGNATURE_BYTES = 4627;
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, algorithm: ALGORITHM, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// RFC 5480: id-ecPublicKey and the named curves; RFC 5758: ecdsa-with-SHA256.
const EC = oid('1.2.840.10045.2.1'), ECDSA = seq(oid('1.2.840.10045.4.3.2'));
const CURVE = {p256: oid('1.2.840.10045.3.1.7'), p384: oid('1.3.132.0.34'), secp256k1: oid('1.3.132.0.10')};
const ecSpki = (parameters, point) => seq(seq(EC, parameters), bits(point));
const INFINITY = hex('00');
// SEC 2 section 2.4.2, secp256r1.
const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const A = hex('ffffffff00000001000000000000000000000000fffffffffffffffffffffffc');
const B = hex('5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b');
const G = hex('046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296' +
  '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5');
// SEC 1 appendix C.2: ECParameters as SpecifiedECDomain.
const EXPLICIT = seq(integer(1), seq(oid('1.2.840.10045.1.1'), integer(P)), seq(octets(A), octets(B)), octets(G), integer(N), integer(1));
// An ECDSA signature made without a private key, for the key at infinity; changed, the same signature with one value changed.
const keyless = (data, changed) => {
  const e = BigInt(`0x${sha256(data).toString('hex')}`) % N, ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(hex(e.toString(16).padStart(64, '0')));
  const r = BigInt(`0x${ecdh.getPublicKey().subarray(1, 33).toString('hex')}`) % N;
  return seq(integer(changed ? (r + 1n) % N : r), integer(1));
};

// Certificates
const VERSION = tlv(0xa0, integer(2));
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const tbsOf = (serial, issuer, subject, spki, extensions) => seq(VERSION, integer(serial), ALGORITHM, issuer, VALIDITY, subject,
  spki, tlv(0xa3, seq(...extensions)));
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions) =>
  signed(tbsOf(serial, issuer, subject, subjectKey.spki, extensions), issuerKey);
const uri = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'ascii'))));
const point = text => extension('2.5.29.31', seq(seq(uri(text))), false);
const LEAF = extension('2.5.29.19', seq()), SIGNS = keyUsage(0x80, 7);
const RESPONDER_URI = 'https://status.example.test/ec-point-responder.crl', STATUS_URI = 'https://status.example.test/ec-point-target.crl';
const RESPONDER = [LEAF, SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false), point(RESPONDER_URI)];

// Times in seconds. Every accuracy is one second. The responses are produced at status.
const T = 1796000000, DAY = 86400, WEEK = 7 * DAY, S = T + 25 * DAY;
const times = {token: T, before: T + 5 * DAY, after: T + 24 * DAY, status: S, receipt: S + 60, crl: S + 3600, known: S + DAY};

// The TSA CA M and its TSA m.
const POLICY = '1.3.6.1.4.1.55555.3161.37', TSA_SERIAL = 3412;
const mName = name('EC point TSA CA'), mKey = key(), tsaKey = key();
const issuer = certify(1, mName, mKey, mName, mKey, CA);
const tsa = certify(TSA_SERIAL, mName, mKey, name('EC point TSA'), tsaKey,
  [LEAF, SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))]);

// RFC 3161 section 2.4.2: one granted TimeStampResp of m over the covered object.
const covered = Buffer.from('CertConcord synthetic object of the EC point corpus\n', 'utf8');
const info = seq(integer(1), oid(POLICY), seq(SHA256, octets(sha256(covered))), integer(1), time(T), seq(integer(1)));
const attributes = set(seq(oid('1.2.840.113549.1.9.3'), set(oid('1.2.840.113549.1.9.16.1.4'))),
  seq(oid('1.2.840.113549.1.9.4'), set(octets(sha512(info)))),
  seq(oid('1.2.840.113549.1.9.16.2.47'), set(seq(seq(seq(octets(sha256(tsa))))))));
const token = seq(oid('1.2.840.113549.1.7.2'), tlv(0xa0, seq(integer(3), set(SHA512),
  seq(oid('1.2.840.113549.1.9.16.1.4'), tlv(0xa0, octets(info))), tlv(0xa0, tsa),
  set(seq(integer(1), seq(mName, integer(TSA_SERIAL)), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, tsaKey.privateKey)))))));
const response = seq(seq(integer(0)), token);

// Delegated responders of M.
const responder = (serial, k, extensions = RESPONDER, by = {name: mName, key: mKey}) => {
  const subject = name(`EC point responder ${serial}`), own = certify(serial, by.name, by.key, subject, k, extensions);
  return {serial, key: k, name: subject, own, certificates: [own]};
};
const infKey = {spki: ecSpki(CURVE.p256, INFINITY), algorithm: ECDSA, keyless: true};
const ecPair = generateKeyPairSync('ec', {namedCurve: 'P-256'});
const p256Key = {spki: ecPair.publicKey.export({format: 'der', type: 'spki'}), algorithm: ECDSA, privateKey: ecPair.privateKey, digest: 'sha256'};
const r = responder(21, key()), inf = responder(41, infKey), p256 = responder(42, p256Key);
const infChanged = {...inf, key: {...infKey, changed: true}};

// Carried certificates that nobody signed: r's certificate and signature value with another SubjectPublicKeyInfo.
const compressed = createECDH('prime256v1');
compressed.generateKeys();
const unsignedKeys = {
  'p256-infinity': ecSpki(CURVE.p256, INFINITY),
  'p384-infinity': ecSpki(CURVE.p384, INFINITY),
  'secp256k1-infinity': ecSpki(CURVE.secp256k1, INFINITY),
  'p256-explicit': ecSpki(EXPLICIT, G),
  'p256-short': ecSpki(CURVE.p256, cat(hex('04'), Buffer.alloc(10, 7))),
  'p256-form05': ecSpki(CURVE.p256, cat(hex('05'), Buffer.alloc(64, 7))),
  'p256-compressed': ecSpki(CURVE.p256, compressed.getPublicKey(null, 'compressed')),
  // Of the right length but off the curve: not marked, refused as CERT_MALFORMED where the key is read.
  'p256-offcurve': ecSpki(CURVE.p256, cat(hex('04'), Buffer.alloc(64, 7))),
  // The hybrid form, which RFC 5480 section 2.2 does not admit, with the coordinates of a point on the curve.
  // A composite ML-DSA-44 with RSA-2048 key (RFC 10073, 1.3.6.1.5.5.7.6.37) whose RSA part begins with a tag that the DER reader
  // does not support (DER_UNSUPPORTED), not with an RSAPublicKey.
  'composite-broken': seq(seq(oid('1.3.6.1.5.5.7.6.37')), bits(cat(generateKeyPairSync('ml-dsa-44').publicKey
    .export({format: 'der', type: 'spki'}).subarray(-1312), hex('3f0100')))),

  'p256-hybrid': ecSpki(CURVE.p256, (() => { const p = compressed.getPublicKey(null, 'uncompressed'); return cat(Buffer.from([6 | (p[64] & 1)]), p.subarray(1)); })())
};
const unsigned = Object.fromEntries(Object.entries(unsignedKeys).map(([id, spki]) =>
  [id, seq(tbsOf(r.serial, mName, r.name, spki, RESPONDER), ALGORITHM, bits(r.own.subarray(-SIGNATURE_BYTES)))]));

// CRLs of M. An entry: [serial, time, reason].
const ANOTHER = 9999, SUPERSEDED = 4, HOLD = 6;
const crl = (issued, entries) => signed(seq(integer(1), ALGORITHM, mName, time(issued), time(issued + WEEK),
  ...(entries.length ? [seq(...entries.map(([serial, at, reason]) =>
    seq(integer(serial), time(at), seq(extension('2.5.29.21', enumerated(reason), false)))))] : []),
  tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), mKey);
const listed = (serial, reason = SUPERSEDED) => [serial, times.before, reason];
const responderCrls = {good: crl(times.crl, [[ANOTHER, T - DAY, SUPERSEDED]]), 'r-revoked': crl(times.crl, [listed(r.serial)]),
  'r-held': crl(times.crl, [listed(r.serial, HOLD)]), 'inf-revoked': crl(times.crl, [listed(inf.serial)]),
  'inf-held': crl(times.crl, [listed(inf.serial, HOLD)])};

// OCSP responses about serial, by M or by a responder (from). status: 'good' or {at, reason}. The CertID names the CA key.
const ocsp = (serial, status, from) => {
  const k = from?.key ?? mKey;
  const certId = seq(SHA256, octets(sha256(mName)), octets(sha256(mKey.bits)), integer(serial));
  const certStatus = status === 'good' ? hex('8000') : tlv(0xa1, time(status.at), tlv(0xa0, enumerated(status.reason)));
  const data = seq(tlv(0xa1, from?.name ?? mName), time(S), seq(seq(certId, certStatus, time(S), tlv(0xa0, time(S + WEEK)))));
  const value = k.keyless ? keyless(data, k.changed) : sign(k.digest ?? null, data, k.privateKey);
  const basic = seq(data, k.algorithm, bits(value), ...(from ? [tlv(0xa0, seq(...from.certificates))] : []));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(basic))));
};
const STATEMENTS = {cessation: {at: times.after, reason: 5}, revoked: {at: times.before, reason: SUPERSEDED}};
const signers = {r, inf, 'inf-changed': infChanged, p256, 'r-then-inf': {...r, certificates: [r.own, inf.own]},
  'inf-then-r': {...r, certificates: [inf.own, r.own]},
  ...Object.fromEntries(Object.entries(unsigned).map(([id, own]) => [`r-with-${id}`, {...r, certificates: [r.own, own]}]))};

// Status targets of M: end-entity certificates over the P-256 point at infinity, a valid P-256 key and an ML-DSA-87 key.
const targetKeys = {inf: infKey, p256: p256Key, mldsa: key(), 'p384-inf': {spki: ecSpki(CURVE.p384, INFINITY)},
  'secp256k1-inf': {spki: ecSpki(CURVE.secp256k1, INFINITY)}};
const targetSerials = {inf: 51, p256: 52, mldsa: 53, 'p384-inf': 54, 'secp256k1-inf': 55};
const targets = Object.fromEntries(Object.entries(targetKeys).map(([id, k]) =>
  [id, certify(targetSerials[id], mName, mKey, name(`EC point target ${targetSerials[id]}`), k, [LEAF, SIGNS, point(STATUS_URI)])]));

const objects = new Map();
const put = (id, bytes) => { if (objects.has(id)) throw new Error(id); objects.set(id, bytes); };
put('issuer', issuer);
put('tsa', tsa);
put('covered', covered);
put('response', response);
for (const [id, x] of Object.entries({r, inf, p256})) put(`responder-${id}`, x.own);
for (const [id, bytes] of Object.entries(unsigned)) put(`carried-${id}`, bytes);
for (const [id, bytes] of Object.entries(responderCrls)) put(`crl-${id}`, bytes);
for (const [id, from] of Object.entries(signers))
  for (const [statement, status] of Object.entries(STATEMENTS)) put(`ocsp-${id}-${statement}`, ocsp(TSA_SERIAL, status, from));
for (const [id, bytes] of Object.entries(targets)) {
  put(`target-${id}`, bytes);
  put(`status-ocsp-${id}-revoked`, ocsp(targetSerials[id], STATEMENTS.revoked));
  put(`status-ocsp-${id}-good`, ocsp(targetSerials[id], 'good'));
}
// Responses about the ML-DSA-87 target from the delegated responders inf (signature made without a private key) and p256, for the status entry
// with the caller's responder certificate.
for (const id of ['inf', 'p256']) put(`status-ocsp-mldsa-revoked-by-${id}`, ocsp(targetSerials.mldsa, STATEMENTS.revoked, {inf, p256}[id]));
put('status-crl-revoked', crl(times.status, Object.values(targetSerials).map(serial => listed(serial))));
put('status-crl-good', crl(times.status, []));

// Rows. expected is {decision, reason}; on the archive TSA status step decision is the tsaStatus of the one timestamp and
// reason the code of its failure. sameAs names the row without the certificate that the response carries beside r's.
const rows = [];
const row = (id, fields) => rows.push({id, ...fields});
const outcome = (decision, reason = null) => ({decision, reason});
const BOUNDED = outcome('BOUNDED_PRE_REVOCATION_CLAIM');
// RFC 6960 section 4.2.2.2.1: what the responder CRL shows about r.
const OF_R = {good: BOUNDED, 'r-revoked': outcome('REJECTED', 'RESPONDER_REVOKED'), 'r-held': outcome('INDETERMINATE', 'RESPONDER_HELD')};
const MALFORMED = outcome('REJECTED', 'CERT_MALFORMED');
const beside = ['r-then-inf', 'inf-then-r', ...Object.keys(unsigned).map(id => `r-with-${id}`)];
for (const statement of Object.keys(STATEMENTS)) {
  const retirement = (signer, responderCrl, expected, more = {}, suffix = '') => row(`retirement-${signer}-${statement}-${responderCrl}${suffix}`,
    {entry: 'retirement', ocsp: `ocsp-${signer}-${statement}`, crl: `crl-${responderCrl}`, ...more, expected});
  for (const [responderCrl, expected] of Object.entries(OF_R)) {
    retirement('r', responderCrl, expected);
    for (const signer of beside) retirement(signer, responderCrl, expected, {sameAs: `retirement-r-${statement}-${responderCrl}`});
  }
  // A marked key is refused before the signature, whatever it is and whatever the responder CRL says.
  // signature names the signature of the response: one made without a private key, and beside it the same with one value changed.
  const SIGNATURE = {inf: 'made without a private key', 'inf-changed': 'the same signature with one value changed'};
  for (const signer of ['inf', 'inf-changed'])
    for (const responderCrl of ['good', 'inf-revoked', 'inf-held']) retirement(signer, responderCrl, MALFORMED, {signature: SIGNATURE[signer]});
  // ECDSA P-256 is tier A: at knownAt, after its deadline, a positive result needs coverage; a later configured deadline admits it.
  retirement('p256', 'good', outcome('INDETERMINATE', 'TSA_RETIREMENT_CLASSICAL_DEADLINE_NO_POE'));
  retirement('p256', 'good', BOUNDED, {classicalDeadlines: {'ecdsa-p256': times.known + 1}}, '-before-deadline');
  // The archive TSA status step: r's revocation statement counts when the CRL shows r in order; otherwise the response has no effect.
  for (const responderCrl of Object.keys(OF_R)) {
    const archive = (signer, more = {}) => row(`archive-${signer}-${statement}-${responderCrl}`, {entry: 'archive',
      ocsp: `ocsp-${signer}-${statement}`, crl: `crl-${responderCrl}`, ...more,
      expected: outcome(responderCrl === 'good' ? 'REVOKED_AFTER' : 'NOT_REVOKED_IN_EVIDENCE')});
    archive('r');
    for (const id of Object.keys(unsigned)) archive(`r-with-${id}`, {sameAs: `archive-r-${statement}-${responderCrl}`});
  }
}
// The status of a certificate never uses its own key.
for (const target of Object.keys(targets))
  for (const state of ['revoked', 'good']) {
    const expected = outcome(state === 'good' ? 'GOOD' : 'REVOKED');
    row(`status-${target}-ocsp-${state}`, {entry: 'status', kind: 'OCSP', target: `target-${target}`, record: `status-ocsp-${target}-${state}`, expected});
    row(`status-${target}-crl-${state}`, {entry: 'status', kind: 'CRL', target: `target-${target}`, record: `status-crl-${state}`, expected});
  }
// The caller's responder certificate: over the point at infinity it is refused before the signature profile is read; a
// valid P-256 responder is outside the signature algorithms of this entry.
row('status-mldsa-ocsp-by-inf', {entry: 'status', kind: 'OCSP', target: 'target-mldsa', record: 'status-ocsp-mldsa-revoked-by-inf',
  responder: 'responder-inf', signature: 'made without a private key', expected: MALFORMED});
row('status-mldsa-ocsp-by-p256', {entry: 'status', kind: 'OCSP', target: 'target-mldsa', record: 'status-ocsp-mldsa-revoked-by-p256',
  responder: 'responder-p256', expected: outcome('UNSUPPORTED', 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED')});

// Supplement 3 (A, A2, B, C). Delegates of M with a P-256 key in the hybrid form, with real signatures; with nocheck (hn, infn);
// without id-kp-OCSPSigning (roleless); under M's name by another key (self); issued by M's admitted rollover signer (hs).
const NOCHECK = extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false);
const uncompressedOf = pair => pair.publicKey.export({format: 'der', type: 'spki'}).subarray(-65);
const hybridOf = p => cat(Buffer.from([6 | (p[64] & 1)]), p.subarray(1));
const compressedOf = p => cat(Buffer.from([2 | (p[64] & 1)]), p.subarray(1, 33));
const hPair = generateKeyPairSync('ec', {namedCurve: 'P-256'});
const hKey = {spki: ecSpki(CURVE.p256, hybridOf(uncompressedOf(hPair))), algorithm: ECDSA, privateKey: hPair.privateKey, digest: 'sha256'};
const rollKey = key(), roll = certify(2, mName, mKey, mName, rollKey, CA);
const more = {h: responder(43, hKey), hn: responder(44, hKey, [...RESPONDER, NOCHECK]), infn: responder(45, infKey, [...RESPONDER, NOCHECK]),
  roleless: responder(46, hKey, [LEAF, SIGNS, point(RESPONDER_URI)]), self: responder(47, hKey, RESPONDER, {name: mName, key: key()}),
  hs: responder(48, hKey, [...RESPONDER, NOCHECK], {name: mName, key: rollKey})};
more['r-with-hn'] = {...r, certificates: [r.own, more.hn.own]};
// hr: a delegate with r's name and a hybrid key, so that it passes the ResponderID check of r's responses; r2: r's key and name
// under another serial, so that r's response has two delegates that verify.
const hr = certify(50, mName, mKey, r.name, hKey, [...RESPONDER, NOCHECK]), r2 = certify(22, mName, mKey, r.name, r.key, RESPONDER);
Object.assign(more, {'r-with-hr': {...r, certificates: [r.own, hr]}, 'hr-then-r': {...r, certificates: [hr, r.own]},
  'hr-alone': {...r, certificates: [hr]}, 'r-r2': {...r, certificates: [r.own, r2]}, 'r-r2-hr': {...r, certificates: [r.own, r2, hr]},
  'hr-r-r2': {...r, certificates: [hr, r.own, r2]}});
put('roll-ocsp-signer', roll);
put('marked-crl-signer', certify(3, mName, mKey, mName, hKey, CA));
put('marked-ocsp-signer', certify(4, mName, mKey, mName, hKey, CA));
put('crl-h-revoked', crl(times.crl, [listed(more.h.serial)]));
put('crl-none-listed', crl(times.status, []));
for (const [id, from] of Object.entries({...more, inf: {...inf}}))
  for (const [statement, status] of Object.entries({revoked: STATEMENTS.revoked, good: 'good'}))
    if (!objects.has(`ocsp-${id}-${statement}`)) put(`ocsp-${id}-${statement}`, ocsp(TSA_SERIAL, status, from));
put('ocsp-m-cessation', ocsp(TSA_SERIAL, STATEMENTS.cessation));
const UNREAD = outcome('UNREAD_RECORD', 'CERT_MALFORMED'), NONE = outcome('NOT_REVOKED_IN_EVIDENCE');
const archiveRow = (id, ocspId, crls, expected, extra = {}) => row(`archive-s3-${id}`, {entry: 'archive', ocsp: ocspId, crls, ...extra, expected});
// A: a delegate of M whose role and status hold and whose key is marked leaves the status unread.
for (const id of ['hn', 'infn']) for (const statement of ['revoked', 'good']) archiveRow(`${id}-${statement}`, `ocsp-${id}-${statement}`, ['crl-good'], UNREAD);
for (const id of ['h', 'inf']) for (const statement of ['revoked', 'good']) archiveRow(`${id}-${statement}-crl-in-order`, `ocsp-${id}-${statement}`, ['crl-good'], UNREAD);
archiveRow('h-revoked-crl-revoked', 'ocsp-h-revoked', ['crl-h-revoked'], NONE);
archiveRow('inf-revoked-crl-revoked', 'ocsp-inf-revoked', ['crl-inf-revoked'], NONE);
archiveRow('h-revoked-no-crl', 'ocsp-h-revoked', [], NONE);
archiveRow('inf-revoked-no-crl', 'ocsp-inf-revoked', [], NONE);
archiveRow('roleless-revoked', 'ocsp-roleless-revoked', ['crl-good'], NONE);
archiveRow('self-revoked', 'ocsp-self-revoked', ['crl-good'], NONE);
archiveRow('r-with-hn-revoked', 'ocsp-r-with-hn-revoked', ['crl-good'], outcome('REVOKED_AFTER'), {sameAs: 'archive-r-revoked-good'});
for (const id of ['r-with-hr', 'hr-then-r'])
  archiveRow(`${id}-revoked`, `ocsp-${id}-revoked`, ['crl-good'], outcome('REVOKED_AFTER'), {sameAs: 'archive-r-revoked-good'});
archiveRow('hr-alone-revoked', 'ocsp-hr-alone-revoked', [], UNREAD, {latestRecordAt: null});
// Two delegates that verify make the response ambiguous with its time; a marked one beside them changes nothing.
archiveRow('r-r2-revoked', 'ocsp-r-r2-revoked', ['crl-good'], outcome('UNREAD_RECORD', 'TSA_OCSP_RESPONDER'));
for (const id of ['r-r2-hr', 'hr-r-r2'])
  archiveRow(`${id}-revoked`, `ocsp-${id}-revoked`, ['crl-good'], outcome('UNREAD_RECORD', 'TSA_OCSP_RESPONDER'), {sameAs: 'archive-s3-r-r2-revoked'});
// S1: no time of such a response counts.
archiveRow('hn-revoked-alone', 'ocsp-hn-revoked', [], UNREAD, {latestRecordAt: null});
// S3: a marked delegate that the admitted rollover signer issued.
archiveRow('hs-revoked', 'ocsp-hs-revoked', ['crl-good'], UNREAD, {ocspSigner: 'roll-ocsp-signer'});
// A2: a marked pinned rollover signer is refused at admission.
const THROWN = outcome('THROWN', 'CERT_MALFORMED'), MALFORMED_AT = outcome('REJECTED', 'CERT_MALFORMED');
archiveRow('marked-crl-signer', 'ocsp-r-revoked', ['crl-good'], THROWN, {crlSigner: 'marked-crl-signer'});
archiveRow('marked-ocsp-signer', 'ocsp-r-revoked', ['crl-good'], THROWN, {ocspSigner: 'marked-ocsp-signer'});
// B: TSA retirement and the status entry.
row('retirement-s3-r-marked-ocsp-signer', {entry: 'retirement', ocsp: 'ocsp-r-cessation', crl: 'crl-good', ocspSigner: 'marked-ocsp-signer', expected: MALFORMED_AT});
row('retirement-s3-m-marked-ocsp-signer', {entry: 'retirement', ocsp: 'ocsp-m-cessation', crl: 'crl-good', ocspSigner: 'marked-ocsp-signer', expected: MALFORMED_AT});
row('retirement-s3-crl-marked-crl-signer', {entry: 'retirement', source: 'crl', record: 'crl-none-listed', crlSigner: 'marked-crl-signer', expected: MALFORMED_AT});
row('status-s3-crl-marked-crl-signer', {entry: 'status', kind: 'CRL', target: 'target-mldsa', record: 'status-crl-revoked', crlSigner: 'marked-crl-signer', expected: MALFORMED_AT});
row('status-s3-ocsp-marked-ocsp-signer', {entry: 'status', kind: 'OCSP', target: 'target-mldsa', record: 'status-ocsp-mldsa-revoked', ocspSigner: 'marked-ocsp-signer', expected: MALFORMED_AT});
// C: a certificate of M over the hybrid form of the responder's point, listed in the responder CRL.
const cPair = generateKeyPairSync('ec', {namedCurve: 'P-256'}), cPoint = uncompressedOf(cPair);
const p256c = responder(49, {spki: ecSpki(CURVE.p256, compressedOf(cPoint)), algorithm: ECDSA, privateKey: cPair.privateKey, digest: 'sha256'});
put('responder-p256c', p256c.own);
const otherPoint = uncompressedOf(generateKeyPairSync('ec', {namedCurve: 'P-256'}));
// S2: the same x and the other y of that x, so the parity of y differs.
const flipped = point => {
  const y = BigInt(`0x${point.subarray(33).toString('hex')}`);
  return cat(point.subarray(0, 33), hex((P - y).toString(16).padStart(64, '0')));
};
const REASONS = {kc: 1, hold: HOLD, superseded: SUPERSEDED};
const C_EXPECTED = {kc: outcome('REJECTED', 'RESPONDER_REVOKED'), hold: outcome('INDETERMINATE', 'RESPONDER_HELD'), superseded: BOUNDED};
let cSerial = 60;
const DEADLINE = {'ecdsa-p256': times.known + 1};
for (const [rid, resp, pointOf] of [['p256', p256, uncompressedOf(ecPair)], ['p256c', p256c, cPoint]]) {
  const cases = [...Object.keys(REASONS).map(reason => [reason, hybridOf(pointOf), REASONS[reason], C_EXPECTED[reason]]),
    ['other-point', hybridOf(otherPoint), 1, BOUNDED], ['other-y', hybridOf(flipped(pointOf)), 1, BOUNDED]];
  for (const [label, hybrid, reason, expected] of cases) {
    const serial = ++cSerial, certId = `same-${rid}-${label}`;
    put(certId, certify(serial, mName, mKey, name(`EC point same key ${serial}`), {spki: ecSpki(CURVE.p256, hybrid)}, RESPONDER));
    put(`crl-${certId}`, crl(times.crl, [listed(serial, reason)]));
    put(`ocsp-${rid}-with-${certId}`, ocsp(TSA_SERIAL, STATEMENTS.cessation, {...resp, certificates: [resp.own, objects.get(certId)]}));
    if (!objects.has(`ocsp-${rid}-alone-cessation`)) put(`ocsp-${rid}-alone-cessation`, ocsp(TSA_SERIAL, STATEMENTS.cessation, resp));
    row(`retirement-s3-${rid}-carried-${label}`, {entry: 'retirement', ocsp: `ocsp-${rid}-with-${certId}`, crl: `crl-${certId}`, classicalDeadlines: DEADLINE, expected});
    row(`retirement-s3-${rid}-given-${label}`, {entry: 'retirement', ocsp: `ocsp-${rid}-alone-cessation`, crl: `crl-${certId}`, keyCertificates: [certId], classicalDeadlines: DEADLINE, expected});
  }
}

const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
writeFileSync(new URL('vectors/raw-ec-point.json', root), `${JSON.stringify({format: 'ec-point-v1',
  description: 'OCSP responses about a TSA from delegated responders, one certified over the P-256 point at infinity and signing ' +
    'by an ECDSA signature made without a private key, or carrying beside the responder a certificate that nobody signed whose EC key is no public ' +
    'key (or, p256-compressed, is one), with CRLs that show the responders; and status records about certificates with such a key. ' +
    'Every key was generated in memory and discarded.',
  sourceId: 'ec-point-source', policyOid: POLICY, responderCrlDistributionPoint: RESPONDER_URI, statusCrlDistributionPoint: STATUS_URI,
  times, rows, objects: Object.fromEntries([...objects].map(([id, bytes]) => [id, item(bytes)]))}, null, 1)}\n`);
console.log(objects.size, 'objects;', rows.length, 'rows');
