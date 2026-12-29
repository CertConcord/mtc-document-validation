// Writes vectors/raw-rsa-archive.json: cases of the archive TSA status step for the RSA public key rules of cert-der.mjs. A
// delegated responder of a TSA CA whose directoryName cannot be compared with the CA's nameConstraints, with an RSA key that
// breaks or keeps the rules; and a TSA CA whose own key is RSA (keeping or breaking the rules), the P-256 point at infinity
// or ML-DSA-87, which signs the TSA certificate and a CRL that lists the TSA. Each row keeps the result without
// the RSA key rules, with the EC key rule (before), and the expected result. Every key is generated in memory and discarded.
// Usage: node tools/rsa-archive-corpus.mjs
import {createECDH, createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const root = new URL('../', import.meta.url);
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

// The TSA CA M and its TSA m.

// RSA and EC keys.
const RSA_SHA256 = seq(oid('1.2.840.113549.1.1.11'), hex('0500')), ECDSA = seq(oid('1.2.840.10045.4.3.2'));
const rsaPair = generateKeyPairSync('rsa', {modulusLength: 2048});
const n = BigInt(`0x${Buffer.from(rsaPair.publicKey.export({format: 'jwk'}).n, 'base64url').toString('hex')}`);
const rsaSpki = e => seq(seq(oid('1.2.840.113549.1.1.1'), hex('0500')), bits(seq(integer(n), integer(e))));
const N = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
const ecValueFor = data => {
  const e = BigInt(`0x${sha256(data).toString('hex')}`) % N, ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(hex(e.toString(16).padStart(64, '0')));
  return seq(integer(BigInt(`0x${ecdh.getPublicKey().subarray(1, 33).toString('hex')}`) % N), integer(1));
};
const valueFor = data => {
  const info = cat(hex('3031300d060960864801650304020105000420'), sha256(data));
  return cat(Buffer.from([0, 1]), Buffer.alloc(256 - 3 - info.length, 255), Buffer.from([0]), info);
};
const KEYS = {
  'rsa-65537': {spki: rsaSpki(65537), algorithm: RSA_SHA256, value: data => sign('sha256', data, rsaPair.privateKey)},
  'rsa-1': {spki: rsaSpki(1), algorithm: RSA_SHA256, value: valueFor},
  'p256-infinity': {spki: seq(seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7')), bits(hex('00'))), algorithm: ECDSA, value: ecValueFor}};
const mlKey = () => { const k = key(); return {...k, value: data => sign(null, data, k.privateKey)}; };
const signedBy = (tbs, k) => seq(tbs, k.algorithm, bits(k.value(tbs)));
const cert = (serial, iName, ik, sName, sk, extensions) =>
  signedBy(seq(VERSION, integer(serial), ik.algorithm, iName, VALIDITY, sName, sk.spki, tlv(0xa3, seq(...extensions))), ik);

const CN = '2.5.4.3', ORG = '2.5.4.10';
const utf8Rdn = (type, text) => set(seq(oid(type), tlv(0x0c, Buffer.from(text, 'utf8'))));
const teletexRdn = (type, text) => set(seq(oid(type), tlv(0x14, Buffer.from(text, 'latin1'))));
const POLICY = '1.3.6.1.4.1.55555.3161.38', TSA_SERIAL = 3412;
const covered = Buffer.from('CertConcord synthetic object of the RSA archive corpus\n', 'utf8');
const NOCHECK = extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false);

// A TSA under CA (name, key, extensions) and its token at T; the TSA key is ML-DSA-87.
function site(caName, caKey, caExtensions) {
  const tsaKey = mlKey(), tsaName = name('RSA archive TSA');
  const issuer = cert(1, caName, caKey, caName, caKey, [...CA, ...caExtensions]);
  const tsa = cert(TSA_SERIAL, caName, caKey, tsaName, tsaKey, [LEAF, SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))]);
  const info = seq(integer(1), oid(POLICY), seq(SHA256, octets(sha256(covered))), integer(1), time(T), seq(integer(1)));
  const attributes = set(seq(oid('1.2.840.113549.1.9.3'), set(oid('1.2.840.113549.1.9.16.1.4'))),
    seq(oid('1.2.840.113549.1.9.4'), set(octets(sha512(info)))),
    seq(oid('1.2.840.113549.1.9.16.2.47'), set(seq(seq(seq(octets(sha256(tsa))))))));
  const token = seq(oid('1.2.840.113549.1.7.2'), tlv(0xa0, seq(integer(3), set(SHA512),
    seq(oid('1.2.840.113549.1.9.16.1.4'), tlv(0xa0, octets(info))), tlv(0xa0, tsa),
    set(seq(integer(1), seq(caName, integer(TSA_SERIAL)), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
      octets(tsaKey.value(attributes)))))));
  return {issuer, tsa, token, caName, caKey};
}
const revokedEntry = seq(integer(TSA_SERIAL), time(T + 5 * DAY), seq(extension('2.5.29.21', enumerated(1), false)));

const rows = [];
const outcome = (decision, reason = null) => ({decision, reason});
const hexOf = b => b.toString('hex');
const add = (id, s, {crls = [], ocsps = []}, before, expected, rule) =>
  rows.push({id, rule, before, expected, input: {issuer: hexOf(s.issuer), tsa: hexOf(s.tsa),
    crls: crls.map(hexOf), ocsps: ocsps.map(hexOf)}});

// A delegate whose O cannot be compared with the CA's excluded TeletexString O.
const nameForm = {before: outcome('UNREAD_RECORD', 'RESPONDER_NAME_FORM_UNSUPPORTED')};
for (const label of ['rsa-65537', 'rsa-1']) {
  const caName = name('RSA archive CA'), caKey = mlKey();
  const excluded = extension('2.5.29.30', seq(tlv(0xa1, seq(tlv(0xa4, seq(teletexRdn(ORG, 'Fixture Org\u00e9')))))));
  const s = site(caName, caKey, [excluded]);
  const k = KEYS[label], dName = seq(utf8Rdn(ORG, 'Fixture Org'), utf8Rdn(CN, 'RSA archive responder'));
  const delegate = cert(31, caName, caKey, dName, k, [LEAF, SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false), NOCHECK]);
  const certId = seq(SHA256, octets(sha256(caName)), octets(sha256(caKey.bits)), integer(TSA_SERIAL));
  const data = seq(tlv(0xa1, dName), time(S), seq(seq(certId, tlv(0xa1, time(T + 5 * DAY), tlv(0xa0, enumerated(1))), time(S),
    tlv(0xa0, time(S + WEEK)))));
  const response = seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'),
    octets(seq(data, k.algorithm, bits(k.value(data)), tlv(0xa0, seq(delegate)))))));
  add(`name-form-delegate-${label}`, s, {ocsps: [response]}, nameForm.before,
    label === 'rsa-1' ? outcome('NOT_REVOKED_IN_EVIDENCE') : nameForm.before, label === 'rsa-1' ? 'malformed' : 'kept');
}
// The TSA CA's own key signs the TSA certificate and a complete CRL that lists the TSA.
// The CRL lists the TSA with keyCompromise. A marked CA key verifies nothing, so the status is unread.
const COMPROMISED = outcome('COMPROMISED', 'ARCHIVE_TSA_COMPROMISED'), REFUSED = outcome('UNREAD_RECORD', 'CERT_MALFORMED');
const CA_BEFORE = {'ml-dsa': COMPROMISED, 'rsa-65537': COMPROMISED, 'rsa-1': COMPROMISED, 'p256-infinity': outcome('NOT_REVOKED_IN_EVIDENCE')};
const CA_AFTER = {...CA_BEFORE, 'rsa-1': REFUSED, 'p256-infinity': REFUSED};
for (const label of Object.keys(CA_BEFORE)) {
  const caName = name('RSA archive CA'), caKey = label === 'ml-dsa' ? {...mlKey(), algorithm: ALGORITHM} : KEYS[label];
  const s = site(caName, caKey, []);
  const crl = signedBy(seq(integer(1), caKey.algorithm, caName, time(S), time(S + WEEK), seq(revokedEntry),
    tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), caKey);
  add(`ca-key-${label}`, s, {crls: [crl]}, CA_BEFORE[label], CA_AFTER[label],
    ['rsa-1', 'p256-infinity'].includes(label) ? 'malformed' : 'kept');
}
writeFileSync(new URL('vectors/raw-rsa-archive.json', root), `${JSON.stringify({format: 'rsa-archive-v1', policyOid: POLICY,
  token: T, rows}, null, 1)}\n`);
console.log(`${rows.length} rows`);
