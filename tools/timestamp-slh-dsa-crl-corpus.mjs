// Writes vectors/raw-timestamp-slh-dsa-crl.json: TSA CAs whose keys are SLH-DSA (FIPS 205; RFC 9909, pure mode, empty
// context) or ML-DSA-87, an ML-DSA-87 TSA under each, RFC 3161 responses of those TSAs, CRLs those CAs sign for the TSA
// retirement path (complete, delta, malformed signature fields), and key-rollover CRL signers with ML-DSA-87 and SLH-DSA
// keys and the CRLs they sign. Every key is generated in memory and discarded; only public certificates and signed
// objects are written. The corpus is generated once and frozen.
// Usage: node tools/timestamp-slh-dsa-crl-corpus.mjs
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
const uriPoint = uri => seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(uri, 'ascii'))))));

const OID = {
  sha256: '2.16.840.1.101.3.4.2.1', sha512: '2.16.840.1.101.3.4.2.3',
  signedData: '1.2.840.113549.1.7.2', tstInfo: '1.2.840.113549.1.9.16.1.4', contentType: '1.2.840.113549.1.9.3',
  messageDigest: '1.2.840.113549.1.9.4', signingCertificateV2: '1.2.840.113549.1.9.16.2.47', basicConstraints: '2.5.29.19',
  keyUsage: '2.5.29.15', extendedKeyUsage: '2.5.29.37', timeStamping: '1.3.6.1.5.5.7.3.8', crlDistributionPoints: '2.5.29.31',
  freshestCrl: '2.5.29.46', crlNumber: '2.5.29.20', deltaCrlIndicator: '2.5.29.27', reasonCode: '2.5.29.21',
  policy: '1.3.6.1.4.1.55555.3161.22', hashSlhDsaSha2192sWithSha512: '2.16.840.1.101.3.4.3.37'
};
// RFC 9909 section 3 identifiers (ML-DSA-87: RFC 9881).
const ALGORITHMS = {
  'ml-dsa-87': '2.16.840.1.101.3.4.3.19', 'slh-dsa-sha2-192s': '2.16.840.1.101.3.4.3.22',
  'slh-dsa-sha2-192f': '2.16.840.1.101.3.4.3.23', 'slh-dsa-shake-256s': '2.16.840.1.101.3.4.3.30'
};
const sha256 = bytes => createHash('sha256').update(bytes).digest();
const sha256hex = bytes => sha256(bytes).toString('hex');
const item = bytes => ({bytes: bytes.length, sha256: sha256hex(bytes), base64: bytes.toString('base64')});
const spkiOf = key => key.export({format: 'der', type: 'spki'});
const VALIDITY = seq(utc('2026-01-01T00:00:00Z'), utc('2036-01-01T00:00:00Z'));
const POINT = 'http://crl.example/synthetic-slh-dsa-sha2-192s-tsa-ca.crl';
const DELTA_POINT = 'http://crl.example/synthetic-slh-dsa-sha2-192s-tsa-ca-delta.crl';

// A certificate that ca signs with both signature fields its identifier.
const certify = (ca, serial, subject, spki, extensions) => {
  const tbs = seq(tlv(0xa0, integer(2)), integer(serial), ca.identifier, ca.name, VALIDITY, subject, spki,
    tlv(0xa3, seq(...extensions)));
  return seq(tbs, ca.identifier, bits(sign(null, tbs, ca.keys.privateKey)));
};
const CA_USAGE = bits(Buffer.from([0x06]), 1); // keyCertSign, cRLSign
const cas = {};
const addCa = (id, type, usage = CA_USAGE) => {
  const keys = generateKeyPairSync(type);
  const ca = {id, type, keys, name: name(`Synthetic ${id} retirement TSA CA`), identifier: algorithm(ALGORITHMS[type])};
  ca.der = certify(ca, 1, ca.name, spkiOf(keys.publicKey),
    [extension(OID.basicConstraints, seq(bool)), extension(OID.keyUsage, usage)]);
  cas[id] = ca;
};
addCa('slh-dsa-sha2-192s', 'slh-dsa-sha2-192s');
addCa('slh-dsa-shake-256s', 'slh-dsa-shake-256s');
// keyCertSign only: the CA may certify the TSA (RFC 9909 section 6) but not sign a CRL (RFC 5280 section 4.2.1.3).
addCa('slh-dsa-sha2-192s-no-crl-sign', 'slh-dsa-sha2-192s', bits(Buffer.from([0x04]), 2));
addCa('ml-dsa-87', 'ml-dsa-87');

const tsaExtensions = (more = []) => [extension(OID.basicConstraints, seq()),
  extension(OID.keyUsage, bits(Buffer.from([0x80]), 7)), extension(OID.extendedKeyUsage, seq(oid(OID.timeStamping))), ...more];
const tsas = {};
let serial = 500;
const addTsa = (id, caId, more) => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const ca = cas[caId];
  tsas[id] = {id, ca: caId, keys, serial, der: certify(ca, serial++, name(`Synthetic ${id} TSA`), spkiOf(keys.publicKey),
    tsaExtensions(more))};
};
for (const caId of Object.keys(cas)) addTsa(caId, caId);
// A TSA naming a complete CRL and a delta CRL by URI (RFC 5280 sections 4.2.1.13 and 4.2.1.15).
addTsa('slh-dsa-sha2-192s-delta', 'slh-dsa-sha2-192s', [extension(OID.crlDistributionPoints, uriPoint(POINT), false),
  extension(OID.freshestCrl, uriPoint(DELTA_POINT), false)]);

// Responses: RFC 3161 TimeStampResp, genTime 2026-12-01, accuracy one second, ML-DSA-87 with SHA-512.
const covered = Buffer.from('original SLH-DSA TSA CA retirement object, 2026-12-23\n', 'utf8');
const attribute = (id, value) => seq(oid(id), setOf([value]));
let number = 1;
function response(tsa) {
  const info = seq(integer(1), oid(OID.policy), seq(algorithm(OID.sha256), octets(sha256(covered))),
    integer(number++), generalized('2026-12-01T00:00:00Z'), seq(integer(1)));
  const attributes = [attribute(OID.contentType, oid(OID.tstInfo)),
    attribute(OID.messageDigest, octets(createHash('sha512').update(info).digest())),
    attribute(OID.signingCertificateV2, seq(seq(seq(octets(sha256(tsa.der))))))];
  const signature = sign(null, setOf(attributes), tsa.keys.privateKey);
  const signerInfo = seq(integer(1), seq(cas[tsa.ca].name, integer(tsa.serial)), algorithm(OID.sha512),
    tlv(0xa0, ...[...attributes].sort(Buffer.compare)), algorithm(ALGORITHMS['ml-dsa-87']), octets(signature));
  const token = seq(oid(OID.signedData), tlv(0xa0, seq(integer(3), setOf([algorithm(OID.sha512)]),
    seq(oid(OID.tstInfo), tlv(0xa0, octets(info))), setOf([signerInfo]))));
  return seq(seq(integer(0)), token);
}
const responses = Object.fromEntries(Object.values(tsas).map(t => [t.id, response(t)]));

// Key-rollover CRL signers (RFC 5280 section 5.2.1): the CA's name, another key, cA and cRLSign; each self-signed.
const signers = {};
const addSigner = (id, caId, type) => {
  const keys = generateKeyPairSync(type);
  const self = {keys, name: cas[caId].name, identifier: algorithm(ALGORITHMS[type])};
  signers[id] = {id, ca: caId, type, keys, name: self.name, identifier: self.identifier,
    der: certify(self, 2, self.name, spkiOf(keys.publicKey),
      [extension(OID.basicConstraints, seq(bool)), extension(OID.keyUsage, bits(Buffer.from([0x02]), 1))])};
};
addSigner('slh-dsa-sha2-192s/ml-dsa-87', 'slh-dsa-sha2-192s', 'ml-dsa-87');
addSigner('slh-dsa-sha2-192s/slh-dsa-sha2-192s', 'slh-dsa-sha2-192s', 'slh-dsa-sha2-192s');
addSigner('ml-dsa-87/slh-dsa-sha2-192s', 'ml-dsa-87', 'slh-dsa-sha2-192s');

// CRLs: version 2, thisUpdate 2026-12-06, nextUpdate 2027-01-06, CRL number; an entry for TSA serial at revoked with
// reason. inner and outer replace a signature field; flip corrupts the signature; unused writes a BIT STRING with one
// unused bit (re-signed until its last bit is zero, so the DER stays valid).
const entry = (tsaSerial, revoked, reason) => seq(integer(tsaSerial), utc(revoked),
  seq(extension(OID.reasonCode, tlv(0x0a, [reason]), false)));
function crl(signer, {entries = [], crlNumber = 1, delta, inner, outer, flip = false, unused = false} = {}) {
  // A re-signed attempt raises the CRL number (only the unused-bits CRL, a complete CRL, retries).
  for (let attempt = 0; ; attempt++) {
    const extensions = [extension(OID.crlNumber, integer(crlNumber + attempt), false),
      ...(delta === undefined ? [] : [extension(OID.deltaCrlIndicator, integer(delta))])];
    const tbs = seq(integer(1), inner ?? signer.identifier, signer.name, utc('2026-12-06T00:00:00Z'),
      utc('2027-01-06T00:00:00Z'), ...(entries.length ? [seq(...entries)] : []), tlv(0xa0, seq(...extensions)));
    const signature = sign(null, tbs, signer.keys.privateKey);
    if (unused && (signature.at(-1) & 1)) continue;
    if (flip) signature[signature.length - 1] ^= 0x01;
    return seq(tbs, outer ?? signer.identifier, bits(signature, unused ? 1 : 0));
  }
}
const s192 = cas['slh-dsa-sha2-192s'];
const tsa192 = tsas['slh-dsa-sha2-192s'].serial;
const revokedAfter = serialOf => [entry(serialOf, '2026-12-05T00:00:00Z', 5)];
const id192f = algorithm(ALGORITHMS['slh-dsa-sha2-192f']);
const id192sNull = algorithm(ALGORITHMS['slh-dsa-sha2-192s'], NULL);
const idHash = algorithm(OID.hashSlhDsaSha2192sWithSha512);
const tsaDelta = tsas['slh-dsa-sha2-192s-delta'].serial;
const crls = {
  'slh-dsa-sha2-192s/empty': crl(s192),
  'slh-dsa-sha2-192s/revoked-after': crl(s192, {entries: revokedAfter(tsa192)}),
  'slh-dsa-sha2-192s/revoked-before': crl(s192, {entries: [entry(tsa192, '2026-11-20T00:00:00Z', 5)]}),
  'slh-dsa-sha2-192s/key-compromise': crl(s192, {entries: [entry(tsa192, '2026-12-05T00:00:00Z', 1)]}),
  'slh-dsa-sha2-192s/bad-signature': crl(s192, {entries: revokedAfter(tsa192), flip: true}),
  'slh-dsa-sha2-192s/inner-sha2-192f': crl(s192, {entries: revokedAfter(tsa192), inner: id192f}),
  'slh-dsa-sha2-192s/both-sha2-192f': crl(s192, {entries: revokedAfter(tsa192), inner: id192f, outer: id192f}),
  'slh-dsa-sha2-192s/null-parameters': crl(s192, {entries: revokedAfter(tsa192), inner: id192sNull, outer: id192sNull}),
  'slh-dsa-sha2-192s/hash-slh-dsa': crl(s192, {entries: revokedAfter(tsa192), inner: idHash, outer: idHash}),
  'slh-dsa-sha2-192s/unused-bits': crl(s192, {entries: revokedAfter(tsa192), unused: true}),
  'slh-dsa-shake-256s/revoked-after': crl(cas['slh-dsa-shake-256s'],
    {entries: revokedAfter(tsas['slh-dsa-shake-256s'].serial)}),
  'slh-dsa-sha2-192s-no-crl-sign/revoked-after': crl(cas['slh-dsa-sha2-192s-no-crl-sign'],
    {entries: revokedAfter(tsas['slh-dsa-sha2-192s-no-crl-sign'].serial)}),
  'signer:slh-dsa-sha2-192s/ml-dsa-87/revoked-after': crl(signers['slh-dsa-sha2-192s/ml-dsa-87'],
    {entries: revokedAfter(tsa192)}),
  'signer:slh-dsa-sha2-192s/slh-dsa-sha2-192s/revoked-after': crl(signers['slh-dsa-sha2-192s/slh-dsa-sha2-192s'],
    {entries: revokedAfter(tsa192)}),
  'signer:ml-dsa-87/slh-dsa-sha2-192s/revoked-after': crl(signers['ml-dsa-87/slh-dsa-sha2-192s'],
    {entries: revokedAfter(tsas['ml-dsa-87'].serial)}),
  // Base and delta CRLs for the delta TSA (RFC 5280 section 5.2.4): base number 10, delta number 11 naming base 10.
  'delta/base': crl(s192, {crlNumber: 10}),
  'delta/base-bad-signature': crl(s192, {crlNumber: 10, flip: true}),
  'delta/delta-cessation': crl(s192, {crlNumber: 11, delta: 10, entries: revokedAfter(tsaDelta)}),
  'delta/delta-bad-signature': crl(s192, {crlNumber: 11, delta: 10, entries: revokedAfter(tsaDelta), flip: true})
};

const policy = t => ({issuerSha256: sha256hex(cas[t.ca].der), tsaSha256: sha256hex(t.der), policyOid: OID.policy,
  maxAccuracyMicros: 2000000});
const corpus = {
  format: 'original-timestamp-slh-dsa-crl-corpus-v1',
  description: 'TSA CAs with SLH-DSA (RFC 9909; FIPS 205 pure mode with the empty context) and ML-DSA-87 keys, an ' +
    'ML-DSA-87 TSA under each, RFC 3161 responses of those TSAs, CRLs those CAs sign for the TSA retirement path ' +
    '(complete, delta and malformed signature fields), and key-rollover CRL signers with ML-DSA-87 and SLH-DSA keys and ' +
    'the CRLs they sign. The test keys were generated in memory and discarded; the SHA-256 of each public key is recorded ' +
    'here. Policies omit the SLH-DSA selection; the cases add it.',
  covered: item(covered),
  distributionPoint: POINT, deltaDistributionPoint: DELTA_POINT,
  cas: Object.fromEntries(Object.values(cas).map(c => [c.id, {...item(c.der), type: c.type,
    publicKeySha256: sha256hex(spkiOf(c.keys.publicKey))}])),
  tsas: Object.fromEntries(Object.values(tsas).map(t => [t.id, {...item(t.der), ca: t.ca, serial: t.serial,
    publicKeySha256: sha256hex(spkiOf(t.keys.publicKey))}])),
  policies: Object.fromEntries(Object.values(tsas).map(t => [t.id, policy(t)])),
  responses: Object.fromEntries(Object.entries(responses).map(([id, der]) => [id, {tsa: id, ...item(der)}])),
  signers: Object.fromEntries(Object.values(signers).map(s => [s.id, {...item(s.der), ca: s.ca, type: s.type,
    publicKeySha256: sha256hex(spkiOf(s.keys.publicKey))}])),
  crls: Object.fromEntries(Object.entries(crls).map(([id, der]) => [id, item(der)]))
};
writeFileSync(new URL('vectors/raw-timestamp-slh-dsa-crl.json', root), JSON.stringify(corpus, null, 1) + '\n');
console.log(Object.keys(crls).length, 'CRLs;', Object.values(cas).map(c => `${c.id} ${c.der.length}`).join('; '));
