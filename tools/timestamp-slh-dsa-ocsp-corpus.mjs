// Writes vectors/raw-timestamp-slh-dsa-ocsp.json: TSA CAs whose keys are SLH-DSA (FIPS 205; RFC 9909, pure mode, empty
// context) or ML-DSA-87, an ML-DSA-87 TSA under each, RFC 3161 responses of those TSAs, OCSP responses (RFC 6960) for
// the TSA retirement path signed by those CAs directly or by delegated responders they certify, and key-rollover OCSP
// signers with ML-DSA-87 and SLH-DSA keys. Every key is generated in memory and discarded; only public certificates and
// signed objects are written. The corpus is generated once and frozen.
// Usage: node tools/timestamp-slh-dsa-ocsp-corpus.mjs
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
// The subjectPublicKey bits of an SPKI (its BIT STRING content after the unused-bits byte).
const read = (bytes, at = 0) => {
  let len = bytes[at + 1], start = at + 2;
  if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = len * 256 + bytes[start + i]; start += n; }
  return {start, end: start + len};
};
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
  policy: '1.3.6.1.4.1.55555.3161.23', hashSlhDsaSha2192sWithSha512: '2.16.840.1.101.3.4.3.37'
};
// RFC 9909 section 3 identifiers (ML-DSA-87: RFC 9881).
const ALGORITHMS = {
  'ml-dsa-87': '2.16.840.1.101.3.4.3.19', 'slh-dsa-sha2-192s': '2.16.840.1.101.3.4.3.22',
  'slh-dsa-sha2-192f': '2.16.840.1.101.3.4.3.23', 'slh-dsa-sha2-256f': '2.16.840.1.101.3.4.3.25',
  'slh-dsa-shake-256s': '2.16.840.1.101.3.4.3.30'
};
const sha256 = bytes => createHash('sha256').update(bytes).digest();
const sha1 = bytes => createHash('sha1').update(bytes).digest();
const sha256hex = bytes => sha256(bytes).toString('hex');
const item = bytes => ({bytes: bytes.length, sha256: sha256hex(bytes), base64: bytes.toString('base64')});
const spkiOf = key => key.export({format: 'der', type: 'spki'});
const VALIDITY = seq(utc('2026-01-01T00:00:00Z'), utc('2036-01-01T00:00:00Z'));

// A certificate that ca signs; outer replaces the outer signatureAlgorithm (a malformed certificate).
const certify = (ca, serial, subject, spki, extensions, outer) => {
  const tbs = seq(tlv(0xa0, integer(2)), integer(serial), ca.identifier, ca.name, VALIDITY, subject, spki,
    tlv(0xa3, seq(...extensions)));
  return seq(tbs, outer ?? ca.identifier, bits(sign(null, tbs, ca.keys.privateKey)));
};
// digitalSignature (a response the CA signs itself), keyCertSign and cRLSign.
const CA_USAGE = bits(Buffer.from([0x86]), 1);
const cas = {};
const addCa = (id, type, usage = CA_USAGE) => {
  const keys = generateKeyPairSync(type);
  const ca = {id, type, keys, name: name(`Synthetic ${id} OCSP retirement TSA CA`), identifier: algorithm(ALGORITHMS[type])};
  ca.spki = spkiOf(keys.publicKey);
  ca.der = certify(ca, 1, ca.name, ca.spki, [extension(OID.basicConstraints, seq(bool)), extension(OID.keyUsage, usage)]);
  cas[id] = ca;
};
addCa('slh-dsa-sha2-192s', 'slh-dsa-sha2-192s');
addCa('slh-dsa-shake-256s', 'slh-dsa-shake-256s');
// The largest SLH-DSA signature of the admitted sets: 49856 bytes.
addCa('slh-dsa-sha2-256f', 'slh-dsa-sha2-256f');
// keyCertSign and cRLSign only: the CA certifies a delegated responder but does not sign a response itself.
addCa('slh-dsa-sha2-192s-no-digital-signature', 'slh-dsa-sha2-192s', bits(Buffer.from([0x06]), 1));
addCa('ml-dsa-87', 'ml-dsa-87');

const tsaExtensions = () => [extension(OID.basicConstraints, seq()),
  extension(OID.keyUsage, bits(Buffer.from([0x80]), 7)), extension(OID.extendedKeyUsage, seq(oid(OID.timeStamping)))];
const tsas = {};
let serial = 600;
for (const ca of Object.values(cas)) {
  const keys = generateKeyPairSync('ml-dsa-87');
  tsas[ca.id] = {id: ca.id, ca: ca.id, keys, serial, der: certify(ca, serial++, name(`Synthetic ${ca.id} OCSP TSA`),
    spkiOf(keys.publicKey), tsaExtensions())};
}

// Responses: RFC 3161 TimeStampResp, genTime 2026-12-01, accuracy one second, ML-DSA-87 with SHA-512.
const covered = Buffer.from('original SLH-DSA TSA CA OCSP retirement object, 2026-12-23\n', 'utf8');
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

// Delegated responders (RFC 6960 section 4.2.2.2): digitalSignature, id-kp-OCSPSigning and id-pkix-ocsp-nocheck unless
// omitted; outer writes a malformed outer signatureAlgorithm.
const delegates = {};
let delegateSerial = 700;
const addDelegate = (id, issuer, type, {eku = true, noCheck = true, outer} = {}) => {
  const keys = generateKeyPairSync(type);
  const subject = name(`Synthetic ${id} OCSP responder`);
  const spki = spkiOf(keys.publicKey);
  const der = certify(issuer, delegateSerial++, subject, spki, [extension(OID.basicConstraints, seq()),
    extension(OID.keyUsage, bits(Buffer.from([0x80]), 7)),
    ...(eku ? [extension(OID.extendedKeyUsage, seq(oid(OID.ocspSigning)), false)] : []),
    ...(noCheck ? [extension(OID.ocspNoCheck, NULL, false)] : [])], outer);
  delegates[id] = {id, issuer: issuer.id, type, keys, name: subject, spki, der, identifier: algorithm(ALGORITHMS[type])};
};

// Key-rollover OCSP signers (RFC 6960 section 4.2.2.2 with RFC 5280 section 5.2.1 naming): the CA's name, another key,
// cA, digitalSignature and keyCertSign; each self-signed.
const signers = {};
const addSigner = (id, caId, type) => {
  const keys = generateKeyPairSync(type);
  const self = {id, keys, name: cas[caId].name, identifier: algorithm(ALGORITHMS[type])};
  self.spki = spkiOf(keys.publicKey);
  self.der = certify(self, 2, self.name, self.spki,
    [extension(OID.basicConstraints, seq(bool)), extension(OID.keyUsage, bits(Buffer.from([0x84]), 2))]);
  signers[id] = {...self, ca: caId, type};
};
addSigner('slh-dsa-sha2-192s/ml-dsa-87', 'slh-dsa-sha2-192s', 'ml-dsa-87');
addSigner('slh-dsa-sha2-192s/slh-dsa-sha2-192s', 'slh-dsa-sha2-192s', 'slh-dsa-sha2-192s');

const s192 = cas['slh-dsa-sha2-192s'];
addDelegate('slh-dsa-sha2-192s/ml-dsa-87', s192, 'ml-dsa-87');
addDelegate('slh-dsa-sha2-192s/no-eku', s192, 'ml-dsa-87', {eku: false});
addDelegate('slh-dsa-sha2-192s/no-nocheck', s192, 'ml-dsa-87', {noCheck: false});
addDelegate('slh-dsa-sha2-192s/outer-sha2-192f', s192, 'ml-dsa-87', {outer: algorithm(ALGORITHMS['slh-dsa-sha2-192f'])});
addDelegate('slh-dsa-sha2-192s/slh-dsa-sha2-192s', s192, 'slh-dsa-sha2-192s');
addDelegate('slh-dsa-sha2-192s-no-digital-signature/ml-dsa-87', cas['slh-dsa-sha2-192s-no-digital-signature'], 'ml-dsa-87');
addDelegate('slh-dsa-sha2-256f/ml-dsa-87', cas['slh-dsa-sha2-256f'], 'ml-dsa-87');
addDelegate('signer:slh-dsa-sha2-192s/ml-dsa-87/ml-dsa-87', signers['slh-dsa-sha2-192s/ml-dsa-87'], 'ml-dsa-87');
addDelegate('signer:slh-dsa-sha2-192s/slh-dsa-sha2-192s/ml-dsa-87', signers['slh-dsa-sha2-192s/slh-dsa-sha2-192s'], 'ml-dsa-87');

// OCSP responses: one SingleResponse for the TSA (CertID with SHA-256 over the CA's name and key), producedAt and
// thisUpdate 2026-12-06, nextUpdate 2027-01-06. status good, or revoked at a time with a reason. signer signs; responder
// names it by name or key; certs carries certificates; algorithmField replaces signatureAlgorithm; flip corrupts the
// signature; unused writes a BIT STRING with one unused bit (re-signed until its last bit is zero).
const certId = (ca, tsaSerial) => seq(algorithm(OID.sha256, NULL), octets(sha256(ca.name)), octets(sha256(keyBits(ca.spki))),
  integer(tsaSerial));
const good = tlv(0x80);
const revoked = (at, reason) => tlv(0xa1, generalized(at), tlv(0xa0, tlv(0x0a, [reason])));
function ocsp(ca, tsaSerial, signer, {status = good, byKey = false, certs = [], algorithmField, flip = false, unused = false,
  nonce = 0} = {}) {
  for (let attempt = 0; ; attempt++) {
    const responderId = byKey ? tlv(0xa2, octets(sha1(keyBits(signer.spki)))) : tlv(0xa1, signer.name);
    const single = seq(certId(ca, tsaSerial), status, generalized('2026-12-06T00:00:00Z'),
      tlv(0xa0, generalized('2027-01-06T00:00:00Z')));
    // A re-signed attempt changes producedAt by one second (only the unused-bits response retries).
    const producedAt = `2026-12-06T00:00:${String(nonce + attempt).padStart(2, '0')}Z`;
    const data = seq(responderId, generalized(producedAt), seq(single));
    const signature = sign(null, data, signer.keys.privateKey);
    if (unused && (signature.at(-1) & 1)) continue;
    if (flip) signature[signature.length - 1] ^= 0x01;
    const basic = seq(data, algorithmField ?? signer.identifier, bits(signature, unused ? 1 : 0),
      ...(certs.length ? [tlv(0xa0, seq(...certs))] : []));
    return seq(tlv(0x0a, [0]), tlv(0xa0, seq(oid(OID.ocspBasic), octets(basic))));
  }
}
const tsa192 = tsas['slh-dsa-sha2-192s'].serial;
const after = revoked('2026-12-05T00:00:00Z', 5);
const d = id => delegates[id];
const sg = id => signers[id];
const ocsps = {
  'slh-dsa-sha2-192s/good': ocsp(s192, tsa192, s192),
  'slh-dsa-sha2-192s/revoked-after': ocsp(s192, tsa192, s192, {status: after}),
  'slh-dsa-sha2-192s/revoked-after-by-key': ocsp(s192, tsa192, s192, {status: after, byKey: true}),
  'slh-dsa-sha2-192s/revoked-before': ocsp(s192, tsa192, s192, {status: revoked('2026-11-20T00:00:00Z', 5)}),
  'slh-dsa-sha2-192s/key-compromise': ocsp(s192, tsa192, s192, {status: revoked('2026-12-05T00:00:00Z', 1)}),
  'slh-dsa-sha2-192s/bad-signature': ocsp(s192, tsa192, s192, {status: after, flip: true}),
  'slh-dsa-sha2-192s/sha2-192f': ocsp(s192, tsa192, s192, {status: after,
    algorithmField: algorithm(ALGORITHMS['slh-dsa-sha2-192f'])}),
  'slh-dsa-sha2-192s/null-parameters': ocsp(s192, tsa192, s192, {status: after,
    algorithmField: algorithm(ALGORITHMS['slh-dsa-sha2-192s'], NULL)}),
  'slh-dsa-sha2-192s/hash-slh-dsa': ocsp(s192, tsa192, s192, {status: after,
    algorithmField: algorithm(OID.hashSlhDsaSha2192sWithSha512)}),
  'slh-dsa-sha2-192s/unused-bits': ocsp(s192, tsa192, s192, {status: after, unused: true}),
  // The CA's own response is corrupt but carries a valid delegate certificate: the delegate did not sign it.
  'slh-dsa-sha2-192s/bad-signature-carrying-delegate': ocsp(s192, tsa192, s192, {status: after, flip: true,
    certs: [d('slh-dsa-sha2-192s/ml-dsa-87').der]}),
  'slh-dsa-shake-256s/revoked-after': ocsp(cas['slh-dsa-shake-256s'], tsas['slh-dsa-shake-256s'].serial,
    cas['slh-dsa-shake-256s'], {status: after}),
  'slh-dsa-sha2-256f/revoked-after': ocsp(cas['slh-dsa-sha2-256f'], tsas['slh-dsa-sha2-256f'].serial,
    cas['slh-dsa-sha2-256f'], {status: after}),
  // Both the CA signature and the carried delegate certificate's signature are 49856 bytes.
  'slh-dsa-sha2-256f/revoked-after-carrying-delegate': ocsp(cas['slh-dsa-sha2-256f'], tsas['slh-dsa-sha2-256f'].serial,
    cas['slh-dsa-sha2-256f'], {status: after, certs: [d('slh-dsa-sha2-256f/ml-dsa-87').der]}),
  'delegate:slh-dsa-sha2-256f/ml-dsa-87/revoked-after': ocsp(cas['slh-dsa-sha2-256f'], tsas['slh-dsa-sha2-256f'].serial,
    d('slh-dsa-sha2-256f/ml-dsa-87'), {status: after, certs: [d('slh-dsa-sha2-256f/ml-dsa-87').der]}),
  'slh-dsa-sha2-192s-no-digital-signature/revoked-after': ocsp(cas['slh-dsa-sha2-192s-no-digital-signature'],
    tsas['slh-dsa-sha2-192s-no-digital-signature'].serial, cas['slh-dsa-sha2-192s-no-digital-signature'], {status: after}),
  'delegate:slh-dsa-sha2-192s-no-digital-signature/ml-dsa-87/revoked-after': ocsp(
    cas['slh-dsa-sha2-192s-no-digital-signature'], tsas['slh-dsa-sha2-192s-no-digital-signature'].serial,
    d('slh-dsa-sha2-192s-no-digital-signature/ml-dsa-87'),
    {status: after, certs: [d('slh-dsa-sha2-192s-no-digital-signature/ml-dsa-87').der]}),
  'ml-dsa-87/good': ocsp(cas['ml-dsa-87'], tsas['ml-dsa-87'].serial, cas['ml-dsa-87']),
  'ml-dsa-87/revoked-after': ocsp(cas['ml-dsa-87'], tsas['ml-dsa-87'].serial, cas['ml-dsa-87'], {status: after})
};
for (const [id, extra] of [['ml-dsa-87', {}], ['ml-dsa-87', {byKey: true, suffix: '-by-key'}], ['no-eku', {}],
  ['no-nocheck', {}], ['outer-sha2-192f', {}], ['slh-dsa-sha2-192s', {}]]) {
  const delegate = d(`slh-dsa-sha2-192s/${id}`);
  ocsps[`delegate:slh-dsa-sha2-192s/${id}${extra.suffix ?? ''}/revoked-after`] = ocsp(s192, tsa192, delegate,
    {status: after, byKey: extra.byKey === true, certs: [delegate.der]});
}
// The delegate's certificate not carried: the caller supplies it to parseOcsp.
ocsps['delegate:slh-dsa-sha2-192s/ml-dsa-87/revoked-after-not-carried'] = ocsp(s192, tsa192, d('slh-dsa-sha2-192s/ml-dsa-87'),
  {status: after});
// Rollover: each new-key signer signs a response itself; the ML-DSA-87 signer also certifies a delegate that signs one.
for (const id of Object.keys(signers)) ocsps[`signer:${id}/revoked-after`] = ocsp(s192, tsa192, sg(id), {status: after});
for (const id of Object.keys(signers)) {
  const rolled = d(`signer:${id}/ml-dsa-87`);
  ocsps[`delegate:signer:${id}/ml-dsa-87/revoked-after`] = ocsp(s192, tsa192, rolled, {status: after, certs: [rolled.der]});
}

const policy = t => ({issuerSha256: sha256hex(cas[t.ca].der), tsaSha256: sha256hex(t.der), policyOid: OID.policy,
  maxAccuracyMicros: 2000000});
const corpus = {
  format: 'original-timestamp-slh-dsa-ocsp-corpus-v1',
  description: 'TSA CAs with SLH-DSA (RFC 9909; FIPS 205 pure mode with the empty context) and ML-DSA-87 keys, an ' +
    'ML-DSA-87 TSA under each, RFC 3161 responses of those TSAs, OCSP responses for the TSA retirement path signed by ' +
    'those CAs or by delegated responders they certify (and malformed signature fields), and key-rollover OCSP signers ' +
    'with ML-DSA-87 and SLH-DSA keys. The test keys were generated in memory and discarded; the SHA-256 of each public ' +
    'key is recorded here. Policies omit the SLH-DSA selection; the cases add it.',
  covered: item(covered),
  cas: Object.fromEntries(Object.values(cas).map(c => [c.id, {...item(c.der), type: c.type,
    publicKeySha256: sha256hex(c.spki)}])),
  tsas: Object.fromEntries(Object.values(tsas).map(t => [t.id, {...item(t.der), ca: t.ca, serial: t.serial,
    publicKeySha256: sha256hex(spkiOf(t.keys.publicKey))}])),
  policies: Object.fromEntries(Object.values(tsas).map(t => [t.id, policy(t)])),
  responses: Object.fromEntries(Object.entries(responses).map(([id, der]) => [id, {tsa: id, ...item(der)}])),
  delegates: Object.fromEntries(Object.values(delegates).map(x => [x.id, {...item(x.der), issuer: x.issuer, type: x.type,
    publicKeySha256: sha256hex(x.spki)}])),
  signers: Object.fromEntries(Object.values(signers).map(s => [s.id, {...item(s.der), ca: s.ca, type: s.type,
    publicKeySha256: sha256hex(s.spki)}])),
  ocsp: Object.fromEntries(Object.entries(ocsps).map(([id, der]) => [id, item(der)]))
};
writeFileSync(new URL('vectors/raw-timestamp-slh-dsa-ocsp.json', root), JSON.stringify(corpus, null, 1) + '\n');
console.log(Object.keys(ocsps).length, 'OCSP responses;', Object.entries(ocsps).filter(([id]) => id.includes('256f'))
  .map(([id, der]) => `${id} ${der.length}`).join('; '));
