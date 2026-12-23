// Writes vectors/raw-timestamp-slh-dsa-archive.json: an SLH-DSA (FIPS 205; RFC 9909, pure mode, empty context) TSA CA,
// a second certificate for the same CA key without cRLSign, and an ML-DSA-87 TSA CA; ML-DSA-87 TSAs under them; RFC
// 3161 tokens of those TSAs chained into RFC 4998 evidence records; and CRLs and OCSP responses (RFC 5280, RFC 6960)
// those CAs or their delegated responders sign, for the archive TSA status of section 6.3. Every key is generated in
// memory and discarded; only public certificates and signed objects are written. The corpus is generated once and frozen.
// Usage: node tools/timestamp-slh-dsa-archive-corpus.mjs
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const root = new URL('../', import.meta.url);

// DER
const cat = (...parts) => Buffer.concat(parts.map(p => (Buffer.isBuffer(p) ? p : Buffer.from(p))));
const length = n => {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  for (let v = n; v > 0; v = Math.floor(v / 256)) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
};
const tlv = (tag, ...parts) => { const value = cat(...parts); return cat([tag], length(value.length), value); };
const seq = (...parts) => tlv(0x30, ...parts);
const setOf = items => tlv(0x31, ...[...items].sort(Buffer.compare));
const octets = bytes => tlv(0x04, bytes);
const NULL = Buffer.from('0500', 'hex');
const bool = Buffer.from('0101ff', 'hex');
const integer = value => {
  let v = BigInt(value);
  const bytes = [];
  do { bytes.unshift(Number(v & 0xffn)); v >>= 8n; } while (v > 0n);
  if (bytes[0] & 0x80) bytes.unshift(0);
  return tlv(0x02, Buffer.from(bytes));
};
const oid = dotted => {
  const arcs = dotted.split('.').map(BigInt);
  const out = [Number(arcs[0] * 40n + arcs[1])];
  for (const arc of arcs.slice(2)) {
    const group = [];
    let v = arc;
    do { group.unshift(Number(v & 0x7fn)); v >>= 7n; } while (v > 0n);
    for (let i = 0; i < group.length - 1; i++) group[i] |= 0x80;
    out.push(...group);
  }
  return tlv(0x06, Buffer.from(out));
};
const algorithm = (id, parameters) => (parameters ? seq(oid(id), parameters) : seq(oid(id)));
const bits = (bytes, unused = 0) => tlv(0x03, [unused], bytes);
const name = cn => seq(setOf([seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(cn, 'utf8')))]));
const utc = iso => tlv(0x17, Buffer.from(iso.replace(/[-:T]/g, '').slice(2, 14) + 'Z', 'ascii'));
const generalized = iso => tlv(0x18, Buffer.from(iso.replace(/[-:T]/g, '').slice(0, 14) + 'Z', 'ascii'));
const extension = (id, value, critical = true) => (critical ? seq(oid(id), bool, octets(value)) : seq(oid(id), octets(value)));
const read = (bytes, at = 0) => {
  let len = bytes[at + 1], start = at + 2;
  if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = len * 256 + bytes[start + i]; start += n; }
  return {start, end: start + len};
};
// The subjectPublicKey bits of an SPKI (its BIT STRING content after the unused-bits byte).
const keyBits = spki => {
  const outer = read(spki);
  const alg = read(spki, outer.start);
  const key = read(spki, alg.end);
  return spki.subarray(key.start + 1, key.end);
};

const OID = {
  sha256: '2.16.840.1.101.3.4.2.1', sha512: '2.16.840.1.101.3.4.2.3',
  signedData: '1.2.840.113549.1.7.2', tstInfo: '1.2.840.113549.1.9.16.1.4', contentType: '1.2.840.113549.1.9.3',
  messageDigest: '1.2.840.113549.1.9.4', signingCertificateV2: '1.2.840.113549.1.9.16.2.47', basicConstraints: '2.5.29.19',
  keyUsage: '2.5.29.15', extendedKeyUsage: '2.5.29.37', timeStamping: '1.3.6.1.5.5.7.3.8', ocspSigning: '1.3.6.1.5.5.7.3.9',
  ocspNoCheck: '1.3.6.1.5.5.7.48.1.5', ocspBasic: '1.3.6.1.5.5.7.48.1.1', crlNumber: '2.5.29.20', reasonCode: '2.5.29.21',
  toBeRevoked: '2.5.29.58', revokedGroups: '2.5.29.59', crlScope: '2.5.29.44', policy: '1.3.6.1.4.1.55555.3161.24'
};
// RFC 9909 section 3 identifiers (ML-DSA-87: RFC 9881).
const ALGORITHMS = {'ml-dsa-87': '2.16.840.1.101.3.4.3.19', 'slh-dsa-sha2-192s': '2.16.840.1.101.3.4.3.22'};
const sha256 = bytes => createHash('sha256').update(bytes).digest();
const sha1 = bytes => createHash('sha1').update(bytes).digest();
const sha256hex = bytes => sha256(bytes).toString('hex');
const item = bytes => ({bytes: bytes.length, sha256: sha256hex(bytes), base64: bytes.toString('base64')});
const spkiOf = key => key.export({format: 'der', type: 'spki'});
const VALIDITY = seq(utc('2026-01-01T00:00:00Z'), utc('2036-01-01T00:00:00Z'));

const certify = (ca, serial, subject, spki, extensions) => {
  const tbs = seq(tlv(0xa0, integer(2)), integer(serial), ca.identifier, ca.name, VALIDITY, subject, spki,
    tlv(0xa3, seq(...extensions)));
  return seq(tbs, ca.identifier, bits(sign(null, tbs, ca.keys.privateKey)));
};
// digitalSignature, keyCertSign and cRLSign; the second certificate for the SLH-DSA key omits cRLSign.
const CA_USAGE = bits(Buffer.from([0x86]), 1);
const NO_CRL_SIGN = bits(Buffer.from([0x84]), 2);
const cas = {};
const addCa = (id, type, {keys = generateKeyPairSync(type), serial = 1, usage = CA_USAGE, cn = id} = {}) => {
  const ca = {id, type, keys, name: name(`Synthetic ${cn} archive status TSA CA`), identifier: algorithm(ALGORITHMS[type])};
  ca.spki = spkiOf(keys.publicKey);
  ca.der = certify(ca, serial, ca.name, ca.spki, [extension(OID.basicConstraints, seq(bool)), extension(OID.keyUsage, usage)]);
  cas[id] = ca;
  return ca;
};
const s192 = addCa('slh-dsa-sha2-192s', 'slh-dsa-sha2-192s');
addCa('slh-dsa-sha2-192s-no-crl-sign', 'slh-dsa-sha2-192s', {keys: s192.keys, serial: 2, usage: NO_CRL_SIGN,
  cn: 'slh-dsa-sha2-192s'});
const ml = addCa('ml-dsa-87', 'ml-dsa-87');

const tsaExtensions = () => [extension(OID.basicConstraints, seq()),
  extension(OID.keyUsage, bits(Buffer.from([0x80]), 7)), extension(OID.extendedKeyUsage, seq(oid(OID.timeStamping)))];
const tsas = {};
let serial = 600;
const addTsa = (id, ca) => {
  const keys = generateKeyPairSync('ml-dsa-87');
  tsas[id] = {id, ca: ca.id, keys, serial, der: certify(ca, serial++, name(`Synthetic ${id} archive status TSA`),
    spkiOf(keys.publicKey), tsaExtensions())};
};
// Two TSAs under the SLH-DSA CA and one under the ML-DSA-87 CA.
addTsa('slh-a', s192);
addTsa('slh-b', s192);
addTsa('ml', ml);

// RFC 3161 tokens: SHA-256 imprint, accuracy one second, ML-DSA-87 with SHA-512.
const covered = Buffer.from('original SLH-DSA archive TSA status object, 2026-12-23\n', 'utf8');
const attribute = (id, value) => seq(oid(id), setOf([value]));
let number = 1;
function token(tsa, at, subject) {
  const info = seq(integer(1), oid(OID.policy), seq(algorithm(OID.sha256), octets(sha256(subject))),
    integer(number++), generalized(at), seq(integer(1)));
  const attributes = [attribute(OID.contentType, oid(OID.tstInfo)),
    attribute(OID.messageDigest, octets(createHash('sha512').update(info).digest())),
    attribute(OID.signingCertificateV2, seq(seq(seq(octets(sha256(tsa.der))))))];
  const signature = sign(null, setOf(attributes), tsa.keys.privateKey);
  const signerInfo = seq(integer(1), seq(cas[tsa.ca].name, integer(tsa.serial)), algorithm(OID.sha512),
    tlv(0xa0, ...[...attributes].sort(Buffer.compare)), algorithm(ALGORITHMS['ml-dsa-87']), octets(signature));
  return seq(oid(OID.signedData), tlv(0xa0, seq(integer(3), setOf([algorithm(OID.sha512)]),
    seq(oid(OID.tstInfo), tlv(0xa0, octets(info))), setOf([signerInfo]))));
}
// RFC 4998: one SHA-256 chain; each renewal timestamp covers the previous token.
const TIMES = ['2026-12-01T00:00:00Z', '2026-12-10T00:00:00Z', '2026-12-20T00:00:00Z'];
const record = ids => {
  const chain = [];
  let subject = covered;
  ids.forEach((id, k) => { const t = token(tsas[id], TIMES[k], subject); chain.push(seq(t)); subject = t; });
  return seq(integer(1), seq(algorithm(OID.sha256)), seq(seq(...chain)));
};
const records = {
  'ml,slh-a': record(['ml', 'slh-a']),
  'ml,slh-a,ml': record(['ml', 'slh-a', 'ml']),
  'ml,slh-a,slh-a': record(['ml', 'slh-a', 'slh-a'])
};

// CRLs: version 2, thisUpdate 2026-12-25, nextUpdate 2027-01-25, CRL number; entries for TSA serials with a reason;
// extensions adds CRL extensions; flip corrupts the signature.
const entry = (tsaSerial, revoked, reason) => seq(integer(tsaSerial), utc(revoked),
  seq(extension(OID.reasonCode, tlv(0x0a, [reason]), false)));
let crlNumber = 1;
function crl(signer, {entries = [], extensions = [], flip = false} = {}) {
  const tbs = seq(integer(1), signer.identifier, signer.name, utc('2026-12-25T00:00:00Z'), utc('2027-01-25T00:00:00Z'),
    ...(entries.length ? [seq(...entries)] : []),
    tlv(0xa0, seq(extension(OID.crlNumber, integer(crlNumber++), false), ...extensions)));
  const signature = sign(null, tbs, signer.keys.privateKey);
  if (flip) signature[signature.length - 1] ^= 0x01;
  return seq(tbs, signer.identifier, bits(signature));
}
const A = tsas['slh-a'].serial, B = tsas['slh-b'].serial;
const BEFORE = '2026-12-05T00:00:00Z', AFTER = '2026-12-24T00:00:00Z', COMPROMISE = '2026-12-22T00:00:00Z';
// ITU-T X.509 (10/2019) sections 9.5.2.6 and 9.5.2.7 and Annex L.1: a toBeRevoked group by name subtree (R 2026-12-26,
// after thisUpdate and before nextUpdate), a revokedGroups group by name subtree, and a crlScope.
const subtree = tlv(0xa2, seq(seq(tlv(0xa4, s192.name))));
const toBeRevoked = extension(OID.toBeRevoked, seq(seq(generalized('2026-12-26T00:00:00Z'), subtree)), false);
const revokedGroups = extension(OID.revokedGroups, seq(seq(tlv(0xa3, tlv(0xa1, seq(seq(tlv(0xa4, s192.name))))))), false);
const crlScope = extension(OID.crlScope, seq(seq(tlv(0xa0, tlv(0xa4, s192.name)))), false);
const crls = {
  'slh-dsa-sha2-192s/slh-a-revoked-before': crl(s192, {entries: [entry(A, BEFORE, 5)]}),
  'slh-dsa-sha2-192s/slh-a-revoked-after': crl(s192, {entries: [entry(A, AFTER, 5)]}),
  'slh-dsa-sha2-192s/slh-a-key-compromise': crl(s192, {entries: [entry(A, COMPROMISE, 1)]}),
  'slh-dsa-sha2-192s/slh-a-bad-signature': crl(s192, {entries: [entry(A, BEFORE, 5)], flip: true}),
  'slh-dsa-sha2-192s/slh-a-reason-ca-compromise': crl(s192, {entries: [entry(A, BEFORE, 2)]}),
  'slh-dsa-sha2-192s/to-be-revoked-subtree': crl(s192, {extensions: [toBeRevoked]}),
  'slh-dsa-sha2-192s/revoked-groups-subtree': crl(s192, {extensions: [revokedGroups]}),
  'slh-dsa-sha2-192s/crl-scope': crl(s192, {entries: [entry(A, BEFORE, 5)], extensions: [crlScope]}),
  'slh-dsa-sha2-192s/slh-a-and-slh-b-revoked-before': crl(s192, {entries: [entry(A, BEFORE, 5), entry(B, BEFORE, 5)]}),
  'ml-dsa-87/ml-revoked-before': crl(ml, {entries: [entry(tsas.ml.serial, BEFORE, 5)]})
};

// Delegated responders under the SLH-DSA CA (RFC 6960 section 4.2.2.2): ML-DSA-87, digitalSignature, id-kp-OCSPSigning,
// id-pkix-ocsp-nocheck. The two twin certificates share one key and one name.
const delegates = {};
let delegateSerial = 700;
const addDelegate = (id, keys = generateKeyPairSync('ml-dsa-87'), cn = id) => {
  const subject = name(`Synthetic ${cn} archive status OCSP responder`);
  const spki = spkiOf(keys.publicKey);
  const der = certify(s192, delegateSerial++, subject, spki, [extension(OID.basicConstraints, seq()),
    extension(OID.keyUsage, bits(Buffer.from([0x80]), 7)), extension(OID.extendedKeyUsage, seq(oid(OID.ocspSigning)), false),
    extension(OID.ocspNoCheck, NULL, false)]);
  delegates[id] = {id, keys, name: subject, spki, der, identifier: algorithm(ALGORITHMS['ml-dsa-87'])};
};
addDelegate('slh-dsa-sha2-192s/ml-dsa-87');
const twin = generateKeyPairSync('ml-dsa-87');
addDelegate('slh-dsa-sha2-192s/twin-1', twin, 'slh-dsa-sha2-192s/twin');
addDelegate('slh-dsa-sha2-192s/twin-2', twin, 'slh-dsa-sha2-192s/twin');

// OCSP: one SingleResponse for the TSA (CertID with SHA-256), producedAt and thisUpdate 2026-12-25, nextUpdate
// 2027-01-25; responder by name, or by key for the twins.
const certId = (ca, tsaSerial) => seq(algorithm(OID.sha256, NULL), octets(sha256(ca.name)), octets(sha256(keyBits(ca.spki))),
  integer(tsaSerial));
const revoked = (at, reason) => tlv(0xa1, generalized(at), tlv(0xa0, tlv(0x0a, [reason])));
function ocsp(signer, status, {byKey = false, certs = []} = {}) {
  const responderId = byKey ? tlv(0xa2, octets(sha1(keyBits(signer.spki)))) : tlv(0xa1, signer.name);
  const single = seq(certId(s192, A), status, generalized('2026-12-25T00:00:00Z'), tlv(0xa0, generalized('2027-01-25T00:00:00Z')));
  const data = seq(responderId, generalized('2026-12-25T00:00:00Z'), seq(single));
  const basic = seq(data, signer.identifier, bits(sign(null, data, signer.keys.privateKey)),
    ...(certs.length ? [tlv(0xa0, seq(...certs))] : []));
  return seq(tlv(0x0a, [0]), tlv(0xa0, seq(oid(OID.ocspBasic), octets(basic))));
}
const d = id => delegates[id];
const ocsps = {
  'slh-dsa-sha2-192s/slh-a-revoked-before': ocsp(s192, revoked(BEFORE, 5)),
  'delegate:slh-dsa-sha2-192s/ml-dsa-87/slh-a-revoked-before': ocsp(d('slh-dsa-sha2-192s/ml-dsa-87'), revoked(BEFORE, 5),
    {certs: [d('slh-dsa-sha2-192s/ml-dsa-87').der]}),
  // Both carried twins verify the signature: no single delegate (ambiguous).
  'delegate:slh-dsa-sha2-192s/twins/slh-a-revoked-before': ocsp(d('slh-dsa-sha2-192s/twin-1'), revoked(BEFORE, 5),
    {byKey: true, certs: [d('slh-dsa-sha2-192s/twin-1').der, d('slh-dsa-sha2-192s/twin-2').der]})
};

const policy = (t, ca = cas[t.ca]) => ({issuerSha256: sha256hex(ca.der), tsaSha256: sha256hex(t.der), policyOid: OID.policy,
  maxAccuracyMicros: 2000000});
const corpus = {
  format: 'original-timestamp-slh-dsa-archive-corpus-v1',
  description: 'An SLH-DSA TSA CA (RFC 9909; FIPS 205 pure mode with the empty context), a second certificate for the ' +
    'same CA key and name without cRLSign, and an ML-DSA-87 TSA CA; ML-DSA-87 TSAs under them; RFC 3161 tokens of those ' +
    'TSAs at 2026-12-01, 2026-12-10 and 2026-12-20 chained into RFC 4998 evidence records over the covered object; and ' +
    'CRLs and OCSP responses dated 2026-12-25 that the CAs or delegated responders of the SLH-DSA CA sign, for archive TSA ' +
    'status. The test keys were generated in memory and discarded; the SHA-256 of each public key is recorded here. ' +
    'Policies omit the SLH-DSA selection; the cases add it.',
  covered: item(covered),
  cas: Object.fromEntries(Object.values(cas).map(c => [c.id, {...item(c.der), type: c.type,
    publicKeySha256: sha256hex(c.spki)}])),
  tsas: Object.fromEntries(Object.values(tsas).map(t => [t.id, {...item(t.der), ca: t.ca, serial: t.serial,
    publicKeySha256: sha256hex(spkiOf(t.keys.publicKey))}])),
  policies: Object.fromEntries(Object.values(tsas).map(t => [t.id, policy(t)])),
  reissuedPolicy: policy(tsas['slh-a'], cas['slh-dsa-sha2-192s-no-crl-sign']),
  times: TIMES,
  records: Object.fromEntries(Object.entries(records).map(([id, der]) => [id, item(der)])),
  delegates: Object.fromEntries(Object.values(delegates).map(x => [x.id, {...item(x.der), publicKeySha256: sha256hex(x.spki)}])),
  crls: Object.fromEntries(Object.entries(crls).map(([id, der]) => [id, item(der)])),
  ocsp: Object.fromEntries(Object.entries(ocsps).map(([id, der]) => [id, item(der)]))
};
writeFileSync(new URL('vectors/raw-timestamp-slh-dsa-archive.json', root), JSON.stringify(corpus, null, 1) + '\n');
console.log(Object.keys(records).length, 'records;', Object.keys(crls).length, 'CRLs;', Object.keys(ocsps).length, 'OCSP');
