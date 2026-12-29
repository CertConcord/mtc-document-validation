// Generator of vectors/raw-rsa-pinned.json: RSA keys that the caller pins by hash (MTC_RSA_KEY_CHECKS). The TSA key and the
// TSA CA key of a timestamp token, and the key of a CRL signed by the CA itself or by an indirect CRL issuer, each with the
// exponent 65537, the exponent 1 (an RSAPublicKey that RFC 8017 section 3.1 refuses) and the exponent 1 with one byte of the
// signature changed; and controls where the RSA key (65537 or the exponent 1) is the target's, which verifies nothing. Each row keeps the result of
// main 0e2d1087, before this rule (before), and the expected result.
// Usage: node tools/rsa-pinned-corpus.mjs
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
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
const RESPONDER_URI = 'https://status.example.test/rsa-key-responder.crl', STATUS_URI = 'https://status.example.test/rsa-key-target.crl';
const RESPONDER = [LEAF, SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false), point(RESPONDER_URI)];

// Times in seconds. Every accuracy is one second. The responses are produced at status.
const T = 1796000000, DAY = 86400, WEEK = 7 * DAY, S = T + 25 * DAY;
const times = {token: T, before: T + 5 * DAY, after: T + 24 * DAY, status: S, receipt: S + 60, crl: S + 3600, known: S + DAY};


const pair = generateKeyPairSync('rsa', {modulusLength: 2048});
const n = BigInt('0x' + Buffer.from(pair.publicKey.export({format: 'jwk'}).n, 'base64url').toString('hex'));
const RSA = seq(oid('1.2.840.113549.1.1.11'), hex('0500'));
const rsa = e => ({e, algorithm: RSA, privateKey: e === 65537 ? pair.privateKey : null,
  spki: seq(seq(oid('1.2.840.113549.1.1.1'), hex('0500')), bits(seq(integer(n), integer(e))))});
const sig = (k, data, change) => {
  if (k.algorithm === ALGORITHM) return sign(null, data, k.privateKey);
  let v;
  if (k.privateKey) v = sign('sha256', data, k.privateKey);
  else {
    const info = cat(hex('3031300d060960864801650304020105000420'), sha256(data));
    v = cat(Buffer.from([0, 1]), Buffer.alloc(256 - 3 - info.length, 255), Buffer.from([0]), info);
  }
  if (change) v[255] ^= 1;
  return v;
};
const cert = (serial, iName, ik, sName, sk, ext, change) => {
  const tbs = seq(VERSION, integer(serial), ik.algorithm, iName, VALIDITY, sName, sk.spki, tlv(0xa3, seq(...ext)));
  return seq(tbs, ik.algorithm, bits(sig(ik, tbs, change)));
};
const POLICY = '1.3.6.1.4.1.55555.3161.38', mName = name('CA'), sha = b => sha256(b).toString('hex');
const covered = Buffer.from('covered');
const DEADLINES = {rsa: times.known + 1};
// A timestamp token; change alters the token signature (TSA key) or the TSA certificate's signature (TSA CA key).
function stamp(tk, ck, changeToken, changeCert) {
  const issuer = cert(1, mName, ck, mName, ck, CA);
  const tsa = cert(5, mName, ck, name('TSA'), tk, [LEAF, SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))], changeCert);
  const info = seq(integer(1), oid(POLICY), seq(SHA256, octets(sha256(covered))), integer(1), time(T), seq(integer(1)));
  const D = tk.algorithm === ALGORITHM ? SHA512 : SHA256, d = tk.algorithm === ALGORITHM ? sha512 : sha256;
  const at = set(seq(oid('1.2.840.113549.1.9.3'), set(oid('1.2.840.113549.1.9.16.1.4'))),
    seq(oid('1.2.840.113549.1.9.4'), set(octets(d(info)))),
    seq(oid('1.2.840.113549.1.9.16.2.47'), set(seq(seq(seq(octets(sha256(tsa))))))));
  const token = seq(oid('1.2.840.113549.1.7.2'), tlv(0xa0, seq(integer(3), set(D),
    seq(oid('1.2.840.113549.1.9.16.1.4'), tlv(0xa0, octets(info))), tlv(0xa0, tsa),
    set(seq(integer(1), seq(mName, integer(5)), D, cat(hex('a0'), at.subarray(1)), tk.algorithm, octets(sig(tk, at, changeToken)))))));
  return {tokenDer: token, coveredDer: covered, tsaDer: tsa, issuerDer: issuer,
    policy: {tsaSha256: sha(tsa), issuerSha256: sha(issuer), policyOid: POLICY, maxAccuracyMicros: 2000000},
    classicalDeadlines: DEADLINES, stateAt: times.known, knownAt: times.known};
}
// A complete CRL of an ordinary target, signed by the CA (ik null) or by an indirect CRL issuer; listed names the target;
// tk is the target's key.
function crl(ck, ik, change, listed, tk = key()) {
  const issuer = cert(1, mName, ck, mName, ck, CA), iName = name('CRL issuer');
  const dp = ik ? extension('2.5.29.31', seq(seq(uri(STATUS_URI), tlv(0xa2, tlv(0xa4, iName)))), false) : point(STATUS_URI);
  const target = cert(53, mName, ck, name('target'), tk, [LEAF, SIGNS, dp]);
  const own = ik && cert(7, mName, ck, iName, ik, [LEAF, keyUsage(0x02, 1)]);
  const sk = ik ?? ck, sn = ik ? iName : mName;
  const entry = seq(integer(53), time(times.before),
    seq(extension('2.5.29.21', enumerated(4), false), ...(ik ? [extension('2.5.29.29', seq(tlv(0xa4, mName)))] : [])));
  const idp = ik ? [extension('2.5.29.28', seq(uri(STATUS_URI), tlv(0x84, Buffer.from([255]))))] : [];
  const tbs = seq(integer(1), sk.algorithm, sn, time(times.status), time(times.status + WEEK), ...(listed ? [seq(entry)] : []),
    tlv(0xa0, seq(extension('2.5.29.20', integer(1), false), ...idp)));
  const record = seq(tbs, sk.algorithm, bits(sig(sk, tbs, change)));
  return {kind: 'CRL', recordDer: record, targetDer: target, issuerDer: issuer, ...(ik ? {crlIssuerDer: own} : {}),
    stateAt: times.receipt, knownAt: times.known, classicalDeadlines: DEADLINES,
    policy: {issuerSha256: sha(issuer), sourceId: 's', crlDistributionPoint: STATUS_URI, compromiseMode: 'use-invalidity-date',
      ...(ik ? {crlIssuerSha256: sha(own)} : {})},
    admittedReceipt: {recordSha256: sha(record), observedAt: times.receipt, sourceId: 's'}};
}

const outcome = (decision, reason = null) => ({decision, reason});
const ROLES = {
  'tsa-key': (k, change) => ['timestamp', stamp(k, key(), change, false)],
  'tsa-ca-key': (k, change) => ['timestamp', stamp(key(), k, false, change)],
  'crl-ca-key-good': (k, change) => ['status', crl(k, null, change, false)],
  'crl-ca-key-revoked': (k, change) => ['status', crl(k, null, change, true)],
  'crl-issuer-key-good': (k, change) => ['status', crl(key(), k, change, false)],
  'crl-issuer-key-revoked': (k, change) => ['status', crl(key(), k, change, true)],
  'crl-target-key-good': k => ['status', crl(key(), null, false, false, k)],
  'crl-target-key-revoked': k => ['status', crl(key(), null, false, true, k)]};
const KEPT = {'tsa-key': outcome('SIGNED_CLAIM'), 'tsa-ca-key': outcome('SIGNED_CLAIM'), 'crl-ca-key-good': outcome('GOOD'),
  'crl-ca-key-revoked': outcome('REVOKED'), 'crl-issuer-key-good': outcome('GOOD'), 'crl-issuer-key-revoked': outcome('REVOKED'),
  'crl-target-key-good': outcome('GOOD'), 'crl-target-key-revoked': outcome('REVOKED')};
const CHANGED = {'tsa-key': outcome('REJECTED', 'TIMESTAMP_SIGNATURE_INVALID'), 'tsa-ca-key': outcome('REJECTED', 'TARGET_ISSUER_MISMATCH'),
  'crl-ca-key-good': outcome('REJECTED', 'CRL_SIGNATURE_INVALID'), 'crl-ca-key-revoked': outcome('REJECTED', 'CRL_SIGNATURE_INVALID'),
  'crl-issuer-key-good': outcome('REJECTED', 'CRL_SIGNATURE_INVALID'),
  'crl-issuer-key-revoked': outcome('REJECTED', 'CRL_SIGNATURE_INVALID')};
const MALFORMED = outcome('REJECTED', 'CERT_MALFORMED');
const KEYS = {'rsa-65537': [rsa(65537), false, 'kept'], 'rsa-1': [rsa(1), false, 'malformed'],
  'rsa-1-changed': [rsa(1), true, 'malformed']};
const encode = input => Object.fromEntries(Object.entries(input).map(([k, v]) => [k, Buffer.isBuffer(v) ? v.toString('hex') : v]));
const rows = [];
for (const [label, [k, change, rule]] of Object.entries(KEYS))
  for (const [role, build] of Object.entries(ROLES)) {
    // A target's key verifies nothing, so a changed signature value has no meaning for it: no such row.
    if (role.startsWith('crl-target-') && change) continue;
    const [entry, input] = build(k, change);
    // The target's key verifies nothing: its rows keep their result whatever the key.
    const unused = role.startsWith('crl-target-'), ruleOf = unused ? 'kept' : rule;
    const before = label === 'rsa-1-changed' && !unused ? CHANGED[role] : KEPT[role];
    rows.push({id: `${role}-${label}`, entry, role, key: label, rule: ruleOf, before, expected: ruleOf === 'kept' ? before : MALFORMED,
      input: encode(input)});
  }
writeFileSync(new URL('../vectors/raw-rsa-pinned.json', import.meta.url), `${JSON.stringify({format: 'rsa-pinned-v1',
  description: 'RSA keys pinned by the caller: TSA and TSA CA keys of a timestamp token, CA and indirect CRL issuer keys of a CRL',
  rows}, null, 1)}\n`);
console.log(`${rows.length} rows`);
