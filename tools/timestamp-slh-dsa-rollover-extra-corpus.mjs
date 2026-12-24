// Writes vectors/raw-timestamp-slh-dsa-rollover-extra.json, a supplement to vectors/raw-timestamp-slh-dsa-rollover.json:
// an slh-dsa-sha2-192s TSA CA, an ML-DSA-87 TSA under it, its RFC 3161 response, slh-dsa-sha2-192s key-rollover signers
// whose keyUsage holds keyEncipherment (RFC 9909 section 6), and the CRLs and OCSP responses they and a delegate sign.
// Every key is generated in memory and discarded; only public certificates and signed objects are written. The corpus is
// generated once and frozen.
// Usage: node tools/timestamp-slh-dsa-rollover-extra-corpus.mjs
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
  ocspNoCheck: '1.3.6.1.5.5.7.48.1.5', ocspBasic: '1.3.6.1.5.5.7.48.1.1', crlDistributionPoints: '2.5.29.31',
  freshestCrl: '2.5.29.46', crlNumber: '2.5.29.20', deltaCrlIndicator: '2.5.29.27', reasonCode: '2.5.29.21',
  policy: '1.3.6.1.4.1.55555.3161.28', hashSlhDsaSha2192sWithSha512: '2.16.840.1.101.3.4.3.37'
};
// RFC 9909 section 3 identifiers (ML-DSA-87: RFC 9881). sha2-128s is outside the sets the profile admits.
const ALGORITHMS = {
  'ml-dsa-87': '2.16.840.1.101.3.4.3.19', 'slh-dsa-sha2-128s': '2.16.840.1.101.3.4.3.20',
  'slh-dsa-sha2-192s': '2.16.840.1.101.3.4.3.22', 'slh-dsa-sha2-192f': '2.16.840.1.101.3.4.3.23',
  'slh-dsa-sha2-256f': '2.16.840.1.101.3.4.3.25', 'slh-dsa-shake-256s': '2.16.840.1.101.3.4.3.30'
};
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
// digitalSignature, keyCertSign and cRLSign.
const CA_USAGE = bits(Buffer.from([0x86]), 1);
const S = 'slh-dsa-sha2-192s', M = 'ml-dsa-87';
const caKeys = generateKeyPairSync(S);
const ca = {id: S, type: S, keys: caKeys, name: name(`Synthetic ${S} rollover supplement TSA CA`), identifier: algorithm(ALGORITHMS[S])};
ca.spki = spkiOf(caKeys.publicKey);
ca.der = certify(ca, 1, ca.name, ca.spki, [extension(OID.basicConstraints, seq(bool)), extension(OID.keyUsage, CA_USAGE)]);
const cas = {[S]: ca};
const tsaKeys = generateKeyPairSync(M);
const tsa = {id: S, ca: S, keys: tsaKeys, serial: 1400, der: certify(ca, 1400, name(`Synthetic ${S} rollover supplement TSA`),
  spkiOf(tsaKeys.publicKey), [extension(OID.basicConstraints, seq()), extension(OID.keyUsage, bits(Buffer.from([0x80]), 7)),
    extension(OID.extendedKeyUsage, seq(oid(OID.timeStamping)))])};
const tsas = {[S]: tsa};

// RFC 3161 TimeStampResp, genTime 2026-12-01, accuracy one second, ML-DSA-87 with SHA-512.
const covered = Buffer.from('original SLH-DSA rollover signer supplement object, 2026-12-24\n', 'utf8');
const attribute = (id, value) => seq(oid(id), setOf([value]));
const info = seq(integer(1), oid(OID.policy), seq(algorithm(OID.sha256), octets(sha256(covered))),
  integer(1), generalized('2026-12-01T00:00:00Z'), seq(integer(1)));
const attributes = [attribute(OID.contentType, oid(OID.tstInfo)),
  attribute(OID.messageDigest, octets(createHash('sha512').update(info).digest())),
  attribute(OID.signingCertificateV2, seq(seq(seq(octets(sha256(tsa.der))))))];
const signerInfo = seq(integer(1), seq(ca.name, integer(tsa.serial)), algorithm(OID.sha512),
  tlv(0xa0, ...[...attributes].sort(Buffer.compare)), algorithm(ALGORITHMS[M]), octets(sign(null, setOf(attributes), tsaKeys.privateKey)));
const responses = {[S]: seq(seq(integer(0)), seq(oid(OID.signedData), tlv(0xa0, seq(integer(3), setOf([algorithm(OID.sha512)]),
  seq(oid(OID.tstInfo), tlv(0xa0, octets(info))), setOf([signerInfo])))))};

// Key-rollover signers: the CA's name, an slh-dsa-sha2-192s key, cA, self-signed; usage is the keyUsage BIT STRING.
// keyEncipherment is one of the bits RFC 9909 section 6 forbids for an SLH-DSA key.
const signers = {};
const addSigner = (id, usage) => {
  const keys = generateKeyPairSync(S);
  const self = {id, keys, name: ca.name, identifier: algorithm(ALGORITHMS[S]), spki: spkiOf(keys.publicKey)};
  self.der = certify(self, 2, self.name, self.spki, [extension(OID.basicConstraints, seq(bool)), extension(OID.keyUsage, usage)]);
  signers[id] = {...self, ca: S, type: S};
};
addSigner(`${S}/${S}`, CA_USAGE);
addSigner(`${S}/crl-sign-key-encipherment`, bits(Buffer.from([0x22]), 1));
addSigner(`${S}/digital-signature-key-encipherment`, bits(Buffer.from([0xa0]), 5));
addSigner(`${S}/key-cert-sign-key-encipherment`, bits(Buffer.from([0x24]), 2));

// An ML-DSA-87 delegated responder (RFC 6960 section 4.2.2.2) that the keyCertSign signer issues.
const dKeys = generateKeyPairSync(M);
const dId = `signer:${S}/key-cert-sign-key-encipherment/${M}`;
const delegate = {id: dId, issuer: `${S}/key-cert-sign-key-encipherment`, type: M, keys: dKeys,
  name: name(`Synthetic ${dId} OCSP responder`), spki: spkiOf(dKeys.publicKey), identifier: algorithm(ALGORITHMS[M])};
delegate.der = certify(signers[`${S}/key-cert-sign-key-encipherment`], 1500, delegate.name, delegate.spki,
  [extension(OID.basicConstraints, seq()), extension(OID.keyUsage, bits(Buffer.from([0x80]), 7)),
    extension(OID.extendedKeyUsage, seq(oid(OID.ocspSigning)), false), extension(OID.ocspNoCheck, NULL, false)]);
const delegates = {[dId]: delegate};

// A CRL (version 2, thisUpdate 2026-12-06, nextUpdate 2027-01-06, number 1) listing the TSA revoked at 2026-12-05 with
// reason cessationOfOperation.
const crl = signer => {
  const tbs = seq(integer(1), signer.identifier, signer.name, utc('2026-12-06T00:00:00Z'), utc('2027-01-06T00:00:00Z'),
    seq(seq(integer(tsa.serial), utc('2026-12-05T00:00:00Z'), seq(extension(OID.reasonCode, tlv(0x0a, [5]), false)))),
    tlv(0xa0, seq(extension(OID.crlNumber, integer(1), false))));
  return seq(tbs, signer.identifier, bits(sign(null, tbs, signer.keys.privateKey)));
};
// An OCSP response for the TSA, revoked at 2026-12-05, produced 2026-12-06; a delegate's carries its certificate.
const ocsp = (signer, certs = []) => {
  const single = seq(seq(algorithm(OID.sha256, NULL), octets(sha256(ca.name)), octets(sha256(keyBits(ca.spki))), integer(tsa.serial)),
    tlv(0xa1, generalized('2026-12-05T00:00:00Z'), tlv(0xa0, tlv(0x0a, [5]))), generalized('2026-12-06T00:00:00Z'),
    tlv(0xa0, generalized('2027-01-06T00:00:00Z')));
  const data = seq(tlv(0xa1, signer.name), generalized('2026-12-06T00:00:00Z'), seq(single));
  const basic = seq(data, signer.identifier, bits(sign(null, data, signer.keys.privateKey)),
    ...(certs.length ? [tlv(0xa0, seq(...certs))] : []));
  return seq(tlv(0x0a, [0]), tlv(0xa0, seq(oid(OID.ocspBasic), octets(basic))));
};
const crls = {
  [`signer:${S}/${S}/revoked-after`]: crl(signers[`${S}/${S}`]),
  [`signer:${S}/crl-sign-key-encipherment/revoked-after`]: crl(signers[`${S}/crl-sign-key-encipherment`])
};
const ocsps = {
  [`signer:${S}/digital-signature-key-encipherment/revoked-after`]: ocsp(signers[`${S}/digital-signature-key-encipherment`]),
  [`delegate:${dId}/revoked-after`]: ocsp(delegate, [delegate.der])
};

const corpus = {
  format: 'original-timestamp-slh-dsa-rollover-extra-corpus-v1',
  description: 'A supplement to the SLH-DSA rollover corpus: an slh-dsa-sha2-192s TSA CA (RFC 9909; FIPS 205 pure mode ' +
    'with the empty context), an ML-DSA-87 TSA under it, its RFC 3161 response, slh-dsa-sha2-192s key-rollover signers ' +
    'whose keyUsage adds keyEncipherment to cRLSign, digitalSignature or keyCertSign (and a control), an ML-DSA-87 delegate ' +
    'the keyCertSign one issues, and the CRLs and OCSP responses they sign. The test keys were generated in memory and ' +
    'discarded; the SHA-256 of each public key is recorded here. Policies omit the SLH-DSA selection; the cases add it.',
  covered: item(covered),
  cas: {[S]: {...item(ca.der), type: S, publicKeySha256: sha256hex(ca.spki)}},
  tsas: {[S]: {...item(tsa.der), ca: S, serial: tsa.serial, publicKeySha256: sha256hex(spkiOf(tsaKeys.publicKey))}},
  policies: {[S]: {issuerSha256: sha256hex(ca.der), tsaSha256: sha256hex(tsa.der), policyOid: OID.policy, maxAccuracyMicros: 2000000}},
  responses: {[S]: {tsa: S, ...item(responses[S])}},
  signers: Object.fromEntries(Object.values(signers).map(s => [s.id, {...item(s.der), ca: s.ca, type: s.type,
    publicKeySha256: sha256hex(s.spki)}])),
  delegates: {[dId]: {...item(delegate.der), issuer: delegate.issuer, type: M, publicKeySha256: sha256hex(delegate.spki)}},
  crls: Object.fromEntries(Object.entries(crls).map(([id, der]) => [id, item(der)])),
  ocsp: Object.fromEntries(Object.entries(ocsps).map(([id, der]) => [id, item(der)]))
};
writeFileSync(new URL('vectors/raw-timestamp-slh-dsa-rollover-extra.json', root), JSON.stringify(corpus, null, 1) + '\n');
console.log(Object.keys(crls).length, 'CRLs;', Object.keys(ocsps).length, 'OCSP responses');
