// Writes vectors/raw-timestamp-slh-dsa-delegate-extra.json, a supplement to vectors/raw-timestamp-slh-dsa-delegate.json:
// an slh-dsa-sha2-192s TSA CA, an ML-DSA-87 TSA under it, its RFC 3161 response, delegated OCSP responders that CA
// certifies (one SLH-DSA control, one without id-kp-OCSPSigning, and keys under a HashSLH-DSA and an unregistered
// identifier), and OCSP responses they sign. Every key is generated in memory and discarded; only public certificates
// and signed objects are written. The corpus is generated once and frozen.
// Usage: node tools/timestamp-slh-dsa-delegate-extra-corpus.mjs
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
  ocspNoCheck: '1.3.6.1.5.5.7.48.1.5', ocspBasic: '1.3.6.1.5.5.7.48.1.1',
  policy: '1.3.6.1.4.1.55555.3161.26', hashSlhDsaSha2192sWithSha512: '2.16.840.1.101.3.4.3.37'
};
// RFC 9909 section 3 identifiers (ML-DSA-87: RFC 9881). sha2-128s is outside the sets the profile admits.
const ALGORITHMS = {
  'ml-dsa-87': '2.16.840.1.101.3.4.3.19', 'slh-dsa-sha2-128s': '2.16.840.1.101.3.4.3.20',
  'slh-dsa-sha2-192s': '2.16.840.1.101.3.4.3.22', 'slh-dsa-sha2-192f': '2.16.840.1.101.3.4.3.23',
  'slh-dsa-sha2-256f': '2.16.840.1.101.3.4.3.25', 'slh-dsa-shake-256s': '2.16.840.1.101.3.4.3.30'
};
// Key identifiers that name no admitted set: a HashSLH-DSA one (RFC 9909 section 3) and an unregistered one.
const KEY_IDENTIFIERS = {'hash-slh-dsa': '2.16.840.1.101.3.4.3.37', unregistered: '1.3.6.1.4.1.55555.9999.1'};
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
const cas = {};
const addCa = (id, type) => {
  const keys = generateKeyPairSync(type);
  const ca = {id, type, keys, name: name(`Synthetic ${id} delegate supplement TSA CA`), identifier: algorithm(ALGORITHMS[type])};
  ca.spki = spkiOf(keys.publicKey);
  ca.der = certify(ca, 1, ca.name, ca.spki, [extension(OID.basicConstraints, seq(bool)), extension(OID.keyUsage, CA_USAGE)]);
  cas[id] = ca;
};
const S = 'slh-dsa-sha2-192s';
addCa(S, S);
const tsas = {};
{
  const keys = generateKeyPairSync('ml-dsa-87');
  tsas[S] = {id: S, ca: S, keys, serial: 1000, der: certify(cas[S], 1000, name(`Synthetic ${S} delegate supplement TSA`),
    spkiOf(keys.publicKey), [extension(OID.basicConstraints, seq()), extension(OID.keyUsage, bits(Buffer.from([0x80]), 7)),
      extension(OID.extendedKeyUsage, seq(oid(OID.timeStamping)))])};
}
// RFC 3161 TimeStampResp, genTime 2026-12-01, accuracy one second, ML-DSA-87 with SHA-512.
const covered = Buffer.from('original SLH-DSA OCSP delegate supplement object, 2026-12-23\n', 'utf8');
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

// Delegated responders (RFC 6960 section 4.2.2.2): digitalSignature only, id-kp-OCSPSigning unless omitted, and
// id-pkix-ocsp-nocheck. keyIdentifier replaces the OID of the key's AlgorithmIdentifier (the key bits stay).
const delegates = {};
let delegateSerial = 1100;
const addDelegate = (id, issuer, type, {eku = true, keyIdentifier} = {}) => {
  const keys = generateKeyPairSync(type);
  const subject = name(`Synthetic ${id} OCSP responder`);
  const exact = spkiOf(keys.publicKey);
  const spki = keyIdentifier ? seq(algorithm(keyIdentifier), bits(keyBits(exact))) : exact;
  const der = certify(issuer, delegateSerial++, subject, spki, [extension(OID.basicConstraints, seq()),
    extension(OID.keyUsage, bits(Buffer.from([0x80]), 7)),
    ...(eku ? [extension(OID.extendedKeyUsage, seq(oid(OID.ocspSigning)), false)] : []),
    extension(OID.ocspNoCheck, NULL, false)]);
  delegates[id] = {id, issuer: issuer.id, type, keys, name: subject, spki, der, identifier: algorithm(ALGORITHMS[type])};
};
addDelegate(`${S}/${S}`, cas[S], S);
addDelegate(`${S}/${S}-no-ocsp-signing`, cas[S], S, {eku: false});
addDelegate(`${S}/hash-slh-dsa-key`, cas[S], S, {keyIdentifier: KEY_IDENTIFIERS['hash-slh-dsa']});
addDelegate(`${S}/unregistered-key`, cas[S], S, {keyIdentifier: KEY_IDENTIFIERS.unregistered});

// OCSP responses: one SingleResponse for the TSA (CertID with SHA-256 over the CA's name and key), producedAt and
// thisUpdate 2026-12-06, nextUpdate 2027-01-06; status good, or revoked at a time with a reason. signer signs and the
// response carries certs; byKey names the signer by key; algorithmField replaces signatureAlgorithm; unused writes a
// BIT STRING with one unused bit (re-signed until its last bit is zero).
const certId = (ca, tsaSerial) => seq(algorithm(OID.sha256, NULL), octets(sha256(ca.name)), octets(sha256(keyBits(ca.spki))),
  integer(tsaSerial));
const good = tlv(0x80);
const revoked = (at, reason) => tlv(0xa1, generalized(at), tlv(0xa0, tlv(0x0a, [reason])));
const after = revoked('2026-12-05T00:00:00Z', 5), before = revoked('2026-11-20T00:00:00Z', 5);
function ocsp(caId, signer, {status = after, byKey = false, certs = [signer.der], algorithmField, unused = false} = {}) {
  for (let attempt = 0; ; attempt++) {
    const responderId = byKey ? tlv(0xa2, octets(sha1(keyBits(signer.spki)))) : tlv(0xa1, signer.name);
    const single = seq(certId(cas[caId], tsas[caId].serial), status, generalized('2026-12-06T00:00:00Z'),
      tlv(0xa0, generalized('2027-01-06T00:00:00Z')));
    const producedAt = `2026-12-06T00:00:${String(attempt).padStart(2, '0')}Z`;
    const data = seq(responderId, generalized(producedAt), seq(single));
    const signature = sign(null, data, signer.keys.privateKey);
    if (unused && (signature.at(-1) & 1)) continue;
    const basic = seq(data, algorithmField ?? signer.identifier, bits(signature, unused ? 1 : 0),
      ...(certs.length ? [tlv(0xa0, seq(...certs))] : []));
    return seq(tlv(0x0a, [0]), tlv(0xa0, seq(oid(OID.ocspBasic), octets(basic))));
  }
}
const d = id => delegates[id];
const ocsps = {
  [`${S}/${S}/revoked-after`]: ocsp(S, d(`${S}/${S}`)),
  [`${S}/${S}-no-ocsp-signing/revoked-after`]: ocsp(S, d(`${S}/${S}-no-ocsp-signing`)),
  [`${S}/${S}-no-ocsp-signing/revoked-before`]: ocsp(S, d(`${S}/${S}-no-ocsp-signing`), {status: before}),
  [`${S}/hash-slh-dsa-key/revoked-after`]: ocsp(S, d(`${S}/hash-slh-dsa-key`)),
  [`${S}/unregistered-key/revoked-after`]: ocsp(S, d(`${S}/unregistered-key`))
};

const policy = t => ({issuerSha256: sha256hex(cas[t.ca].der), tsaSha256: sha256hex(t.der), policyOid: OID.policy,
  maxAccuracyMicros: 2000000});
const corpus = {
  format: 'original-timestamp-slh-dsa-delegate-extra-corpus-v1',
  description: 'A supplement to the SLH-DSA delegate corpus: an slh-dsa-sha2-192s TSA CA (RFC 9909; FIPS 205 pure mode ' +
    'with the empty context), an ML-DSA-87 TSA under it, its RFC 3161 response, delegated OCSP responders that CA ' +
    'certifies (an SLH-DSA control, one without id-kp-OCSPSigning, and keys under a HashSLH-DSA and an unregistered ' +
    'identifier), and OCSP responses they sign. The test keys were generated in memory and discarded; the SHA-256 of ' +
    'each public key is recorded here. Policies omit the SLH-DSA selection; the cases add it.',
  covered: item(covered),
  cas: Object.fromEntries(Object.values(cas).map(c => [c.id, {...item(c.der), type: c.type,
    publicKeySha256: sha256hex(c.spki)}])),
  tsas: Object.fromEntries(Object.values(tsas).map(t => [t.id, {...item(t.der), ca: t.ca, serial: t.serial,
    publicKeySha256: sha256hex(spkiOf(t.keys.publicKey))}])),
  policies: Object.fromEntries(Object.values(tsas).map(t => [t.id, policy(t)])),
  responses: Object.fromEntries(Object.entries(responses).map(([id, der]) => [id, {tsa: id, ...item(der)}])),
  signers: {},
  delegates: Object.fromEntries(Object.values(delegates).map(x => [x.id, {...item(x.der), issuer: x.issuer, type: x.type,
    publicKeySha256: sha256hex(x.spki)}])),
  ocsp: Object.fromEntries(Object.entries(ocsps).map(([id, der]) => [id, item(der)]))
};
writeFileSync(new URL('vectors/raw-timestamp-slh-dsa-delegate-extra.json', root), JSON.stringify(corpus, null, 1) + '\n');
console.log(Object.keys(ocsps).length, 'OCSP responses');
