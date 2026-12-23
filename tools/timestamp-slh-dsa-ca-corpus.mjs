// Writes vectors/raw-timestamp-slh-dsa-ca.json: TSA CAs whose keys are SLH-DSA (FIPS 205; RFC 9909 certificates,
// pure mode, empty context), the ML-DSA-87 and SLH-DSA TSAs they certify, RFC 3161 tokens of those TSAs, an ERS record
// whose first timestamp chain is ML-DSA-87 and whose renewal chain is SLH-DSA, and certificates and a CRL that an
// SLH-DSA CA signs for the other links (target, OCSP responder, indirect CRL issuer, CRL). Every key is generated in
// memory and discarded; only public certificates and signed objects are written. The corpus is generated once and frozen.
// Usage: node tools/timestamp-slh-dsa-ca-corpus.mjs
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
const extension = (id, value) => seq(oid(id), bool, octets(value));

const OID = {
  sha256: '2.16.840.1.101.3.4.2.1', sha512: '2.16.840.1.101.3.4.2.3', shake256: '2.16.840.1.101.3.4.2.12',
  signedData: '1.2.840.113549.1.7.2', tstInfo: '1.2.840.113549.1.9.16.1.4', contentType: '1.2.840.113549.1.9.3',
  messageDigest: '1.2.840.113549.1.9.4', signingCertificateV2: '1.2.840.113549.1.9.16.2.47', basicConstraints: '2.5.29.19',
  keyUsage: '2.5.29.15', extendedKeyUsage: '2.5.29.37', timeStamping: '1.3.6.1.5.5.7.3.8', ocspSigning: '1.3.6.1.5.5.7.3.9',
  policy: '1.3.6.1.4.1.55555.3161.21', hashSlhDsaSha2192sWithSha512: '2.16.840.1.101.3.4.3.37'
};
// RFC 9909 section 3 identifiers (ML-DSA-87: RFC 9881) and, for a TSA key, the digest RFC 9814 section 4 pairs with it.
const ALGORITHMS = {
  'ml-dsa-87': {oid: '2.16.840.1.101.3.4.3.19', digest: 'sha512'},
  'slh-dsa-sha2-128s': {oid: '2.16.840.1.101.3.4.3.20', digest: 'sha256'},
  'slh-dsa-sha2-192s': {oid: '2.16.840.1.101.3.4.3.22', digest: 'sha512'},
  'slh-dsa-sha2-192f': {oid: '2.16.840.1.101.3.4.3.23', digest: 'sha512'},
  'slh-dsa-shake-256s': {oid: '2.16.840.1.101.3.4.3.30', digest: 'shake256'}
};
const hash = (alg, bytes) =>
  (alg === 'shake256' ? createHash('shake256', {outputLength: 64}) : createHash(alg)).update(bytes).digest();
const sha256hex = bytes => createHash('sha256').update(bytes).digest('hex');
const item = bytes => ({bytes: bytes.length, sha256: sha256hex(bytes), base64: bytes.toString('base64')});
const spkiOf = key => key.export({format: 'der', type: 'spki'});
const VALIDITY = seq(utc('2026-01-01T00:00:00Z'), utc('2036-01-01T00:00:00Z'));

// A certificate that ca signs: both signature fields are ca's identifier unless outer or inner replace one.
const certify = (ca, serial, subject, spki, extensions, {outer, inner, signer} = {}) => {
  const tbs = seq(tlv(0xa0, integer(2)), integer(serial), inner ?? ca.identifier, ca.name, VALIDITY, subject, spki,
    tlv(0xa3, seq(...extensions)));
  return seq(tbs, outer ?? ca.identifier, bits(sign(null, tbs, (signer ?? ca.keys).privateKey)));
};
const CA_USAGE = bits(Buffer.from([0x06]), 1); // keyCertSign, cRLSign
const cas = {};
// A self-signed TSA CA. spki rewrites the SubjectPublicKeyInfo; usage replaces its keyUsage.
const addCa = (id, type, {usage = CA_USAGE, spki} = {}) => {
  const keys = generateKeyPairSync(type);
  const ca = {id, type, keys, name: name(`Synthetic ${id} TSA CA`), identifier: algorithm(ALGORITHMS[type].oid)};
  ca.der = certify(ca, 1, ca.name, spki ? spki(spkiOf(keys.publicKey)) : spkiOf(keys.publicKey),
    [extension(OID.basicConstraints, seq(bool)), extension(OID.keyUsage, usage)]);
  cas[id] = ca;
};
addCa('ml-dsa-87', 'ml-dsa-87');
addCa('slh-dsa-sha2-192s', 'slh-dsa-sha2-192s');
addCa('slh-dsa-shake-256s', 'slh-dsa-shake-256s');
addCa('slh-dsa-sha2-128s', 'slh-dsa-sha2-128s');
// keyCertSign, cRLSign and keyEncipherment: RFC 9909 section 6 forbids keyEncipherment for an SLH-DSA key.
addCa('slh-dsa-sha2-192s-key-encipherment', 'slh-dsa-sha2-192s', {usage: bits(Buffer.from([0x26]), 1)});
// An SLH-DSA SubjectPublicKeyInfo whose AlgorithmIdentifier carries NULL parameters (RFC 9909 section 5: absent).
addCa('slh-dsa-sha2-192s-key-null-parameters', 'slh-dsa-sha2-192s', {spki: der =>
  seq(algorithm(ALGORITHMS['slh-dsa-sha2-192s'].oid, NULL), der.subarray(2 + 13))});

const tsaExtensions = () => [extension(OID.basicConstraints, seq()), extension(OID.keyUsage, bits(Buffer.from([0x80]), 7)),
  extension(OID.extendedKeyUsage, seq(oid(OID.timeStamping)))];
const tsas = {};
let serial = 300;
const addTsa = (id, caId, type, certOptions) => {
  const keys = generateKeyPairSync(type);
  const ca = cas[caId];
  tsas[id] = {id, ca: caId, type, keys, serial, der: certify(ca, serial++, name(`Synthetic ${id} TSA`), spkiOf(keys.publicKey),
    tsaExtensions(), certOptions)};
};
for (const caId of Object.keys(cas)) addTsa(`${caId}/ml-dsa-87`, caId, 'ml-dsa-87');
addTsa('slh-dsa-sha2-192s/slh-dsa-sha2-192s', 'slh-dsa-sha2-192s', 'slh-dsa-sha2-192s');
addTsa('slh-dsa-shake-256s/slh-dsa-shake-256s', 'slh-dsa-shake-256s', 'slh-dsa-shake-256s');
// TSA certificates of the SLH-DSA sha2-192s CA whose signature fields are not its exact identifier.
const ca192s = cas['slh-dsa-sha2-192s'];
const id192f = algorithm(ALGORITHMS['slh-dsa-sha2-192f'].oid);
addTsa('slh-dsa-sha2-192s/inner-sha2-192f', 'slh-dsa-sha2-192s', 'ml-dsa-87', {inner: id192f});
addTsa('slh-dsa-sha2-192s/both-sha2-192f', 'slh-dsa-sha2-192s', 'ml-dsa-87', {inner: id192f, outer: id192f});
const id192sNull = algorithm(ALGORITHMS['slh-dsa-sha2-192s'].oid, NULL);
addTsa('slh-dsa-sha2-192s/null-parameters', 'slh-dsa-sha2-192s', 'ml-dsa-87', {inner: id192sNull, outer: id192sNull});
const idHash = algorithm(OID.hashSlhDsaSha2192sWithSha512);
addTsa('slh-dsa-sha2-192s/hash-slh-dsa', 'slh-dsa-sha2-192s', 'ml-dsa-87', {inner: idHash, outer: idHash});
addTsa('slh-dsa-sha2-192s/other-key', 'slh-dsa-sha2-192s', 'ml-dsa-87', {signer: generateKeyPairSync('slh-dsa-sha2-192s')});

// Tokens.
const covered = Buffer.from('original SLH-DSA TSA CA object, 2026-12-23\n', 'utf8');
const essV2 = der => seq(seq(seq(octets(createHash('sha256').update(der).digest()))));
const attribute = (id, value) => seq(oid(id), setOf([value]));
let number = 1;
function token(tsa, {at = '2026-12-01T00:00:00Z', subject = covered} = {}) {
  const {digest, oid: signatureOid} = ALGORITHMS[tsa.type];
  const info = seq(integer(1), oid(OID.policy), seq(algorithm(OID.sha256), octets(hash('sha256', subject))),
    integer(number++), generalized(at), seq(integer(1)));
  const attributes = [attribute(OID.contentType, oid(OID.tstInfo)), attribute(OID.messageDigest, octets(hash(digest, info))),
    attribute(OID.signingCertificateV2, essV2(tsa.der))];
  const signature = sign(null, setOf(attributes), tsa.keys.privateKey);
  const digestAlgorithm = algorithm(OID[digest]);
  const signerInfo = seq(integer(1), seq(cas[tsa.ca].name, integer(tsa.serial)), digestAlgorithm,
    tlv(0xa0, ...[...attributes].sort(Buffer.compare)), algorithm(signatureOid), octets(signature));
  return seq(oid(OID.signedData), tlv(0xa0, seq(integer(3), setOf([digestAlgorithm]),
    seq(oid(OID.tstInfo), tlv(0xa0, octets(info))), setOf([signerInfo]))));
}
const tokens = Object.fromEntries(Object.values(tsas).map(t => [t.id, token(t)]));
const response = der => seq(seq(integer(0)), der);

// ERS (RFC 4998): one SHA-256 chain whose first timestamp is ML-DSA-87 under the ML-DSA-87 CA and whose renewal is
// SLH-DSA under the SLH-DSA CA.
const first = token(tsas['ml-dsa-87/ml-dsa-87']);
const renewal = token(tsas['slh-dsa-shake-256s/slh-dsa-shake-256s'], {at: '2026-12-10T00:00:00Z', subject: first});
const ersRecord = seq(integer(1), seq(algorithm(OID.sha256)), seq(seq(seq(first), seq(renewal))));

// The other links, all under the SLH-DSA sha2-192s CA: a target certificate, an OCSP responder, an indirect CRL
// issuer and a CRL it signs itself (RFC 5280 section 5.1, version 2, no entries).
const leaf = (cn, usage, more = []) => certify(ca192s, serial++, name(cn), spkiOf(generateKeyPairSync('ml-dsa-87').publicKey),
  [extension(OID.basicConstraints, seq()), extension(OID.keyUsage, usage), ...more]);
const others = {
  target: leaf('Synthetic SLH-DSA CA target', bits(Buffer.from([0x80]), 7)),
  'ocsp-responder': leaf('Synthetic SLH-DSA CA OCSP responder', bits(Buffer.from([0x80]), 7),
    [extension(OID.extendedKeyUsage, seq(oid(OID.ocspSigning)))]),
  'crl-issuer': leaf('Synthetic SLH-DSA CA CRL issuer', bits(Buffer.from([0x02]), 1))
};
const crlTbs = seq(integer(1), ca192s.identifier, ca192s.name, utc('2026-12-01T00:00:00Z'), utc('2027-01-01T00:00:00Z'));
const crl = seq(crlTbs, ca192s.identifier, bits(sign(null, crlTbs, ca192s.keys.privateKey)));

const policy = t => ({issuerSha256: sha256hex(cas[t.ca].der), tsaSha256: sha256hex(t.der), policyOid: OID.policy,
  maxAccuracyMicros: 2000000});
const corpus = {
  format: 'original-timestamp-slh-dsa-ca-corpus-v1',
  description: 'TSA CAs with ML-DSA-87 and SLH-DSA keys (RFC 9909 certificates; FIPS 205 pure mode with the empty context), ' +
    'the TSAs they certify, RFC 3161 tokens of those TSAs, an ERS record (RFC 4998) whose first timestamp chain is ML-DSA-87 ' +
    'and whose renewal chain is SLH-DSA, and certificates and a CRL that an SLH-DSA CA signs for the other links. The test ' +
    'keys were generated in memory and discarded; the SHA-256 of each public key is recorded here. Policies omit the SLH-DSA ' +
    'selection; the cases add it.',
  covered: item(covered),
  cas: Object.fromEntries(Object.values(cas).map(c => [c.id, {...item(c.der), type: c.type,
    publicKeySha256: sha256hex(spkiOf(c.keys.publicKey))}])),
  tsas: Object.fromEntries(Object.values(tsas).map(t => [t.id, {...item(t.der), ca: t.ca, type: t.type,
    publicKeySha256: sha256hex(spkiOf(t.keys.publicKey))}])),
  policies: Object.fromEntries(Object.values(tsas).map(t => [t.id, policy(t)])),
  tokens: Object.fromEntries(Object.entries(tokens).map(([id, der]) => [id, {tsa: id, ...item(der)}])),
  responses: Object.fromEntries(['ml-dsa-87/ml-dsa-87', 'slh-dsa-sha2-192s/ml-dsa-87', 'slh-dsa-sha2-192s/slh-dsa-sha2-192s']
    .map(id => [id, {tsa: id, ...item(response(tokens[id]))}])),
  ers: {record: item(ersRecord), tsas: ['ml-dsa-87/ml-dsa-87', 'slh-dsa-shake-256s/slh-dsa-shake-256s']},
  others: {ca: 'slh-dsa-sha2-192s', ...Object.fromEntries(Object.entries(others).map(([id, der]) => [id, item(der)])),
    crl: item(crl)}
};
writeFileSync(new URL('vectors/raw-timestamp-slh-dsa-ca.json', root), JSON.stringify(corpus, null, 1) + '\n');
console.log(Object.keys(tokens).length, 'tokens;', Object.values(cas).map(c => `${c.id} ${c.der.length}`).join('; '));
