// Writes vectors/raw-timestamp-slh-dsa-rollover.json: TSA CAs whose keys are SLH-DSA (FIPS 205; RFC 9909, pure mode,
// empty context) or ML-DSA-87, an ML-DSA-87 TSA under each, RFC 3161 responses of those TSAs, key-rollover signers of
// those CAs with SLH-DSA keys, delegated OCSP responders, and the CRLs and OCSP responses (RFC 6960) they sign for the TSA
// retirement and archive TSA status paths. Every key is generated in memory and discarded; only public certificates and
// signed objects are written. The corpus is generated once and frozen.
// Usage: node tools/timestamp-slh-dsa-rollover-corpus.mjs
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
  policy: '1.3.6.1.4.1.55555.3161.27', hashSlhDsaSha2192sWithSha512: '2.16.840.1.101.3.4.3.37'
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
const POINT = 'http://crl.example/synthetic-slh-dsa-rollover-tsa-ca.crl';
const DELTA_POINT = 'http://crl.example/synthetic-slh-dsa-rollover-tsa-ca-delta.crl';
const uriPoint = uri => seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(uri, 'ascii'))))));
const cas = {};
const addCa = (id, type) => {
  const keys = generateKeyPairSync(type);
  const ca = {id, type, keys, name: name(`Synthetic ${id} rollover TSA CA`), identifier: algorithm(ALGORITHMS[type])};
  ca.spki = spkiOf(keys.publicKey);
  ca.der = certify(ca, 1, ca.name, ca.spki, [extension(OID.basicConstraints, seq(bool)), extension(OID.keyUsage, CA_USAGE)]);
  cas[id] = ca;
};
const S = 'slh-dsa-sha2-192s', F = 'slh-dsa-sha2-256f', M = 'ml-dsa-87';
addCa(S, S);
// The largest SLH-DSA signature of the admitted sets: 49856 bytes.
addCa(F, F);
addCa(M, M);
// An SLH-DSA CA outside the TSA's chain, under another name: it certifies a delegate that neither CA key issued.
addCa('unrelated', S);

const tsaExtensions = (more = []) => [extension(OID.basicConstraints, seq()),
  extension(OID.keyUsage, bits(Buffer.from([0x80]), 7)), extension(OID.extendedKeyUsage, seq(oid(OID.timeStamping))), ...more];
const tsas = {};
let serial = 1200;
const addTsa = (id, caId, more) => {
  const keys = generateKeyPairSync('ml-dsa-87');
  tsas[id] = {id, ca: caId, keys, serial, der: certify(cas[caId], serial++, name(`Synthetic ${id} rollover TSA`),
    spkiOf(keys.publicKey), tsaExtensions(more))};
};
for (const id of [S, F, M]) addTsa(id, id);
// A TSA naming a complete CRL and a delta CRL by URI (RFC 5280 sections 4.2.1.13 and 4.2.1.15).
addTsa(`${S}-delta`, S, [extension(OID.crlDistributionPoints, uriPoint(POINT), false),
  extension(OID.freshestCrl, uriPoint(DELTA_POINT), false)]);

// RFC 3161 TimeStampResp, genTime 2026-12-01, accuracy one second, ML-DSA-87 with SHA-512.
const covered = Buffer.from('original SLH-DSA rollover signer object, 2026-12-24\n', 'utf8');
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

// Key-rollover signers (RFC 5280 section 5.2.1, RFC 6960 section 4.2.2.2): the CA's name, another key, cA and keyUsage
// digitalSignature, keyCertSign and cRLSign unless changed; each self-signed. keyIdentifier replaces the OID of the
// key's AlgorithmIdentifier (the key bits stay).
const signers = {};
const addSigner = (id, caId, type, {usage = CA_USAGE, keyIdentifier} = {}) => {
  const keys = generateKeyPairSync(type);
  const exact = spkiOf(keys.publicKey);
  const self = {id, keys, name: cas[caId].name, identifier: algorithm(ALGORITHMS[type]),
    spki: keyIdentifier ? seq(algorithm(keyIdentifier), bits(keyBits(exact))) : exact};
  self.der = certify(self, 2, self.name, self.spki,
    [extension(OID.basicConstraints, seq(bool)), extension(OID.keyUsage, usage)]);
  signers[id] = {...self, ca: caId, type};
};
addSigner(`${S}/${S}`, S, S);
addSigner(`${S}/slh-dsa-shake-256s`, S, 'slh-dsa-shake-256s');
addSigner(`${S}/slh-dsa-sha2-128s`, S, 'slh-dsa-sha2-128s');
addSigner(`${S}/hash-slh-dsa-key`, S, S, {keyIdentifier: OID.hashSlhDsaSha2192sWithSha512});
addSigner(`${S}/${S}-no-crl-sign`, S, S, {usage: bits(Buffer.from([0x84]), 2)});
addSigner(`${S}/${S}-no-digital-signature`, S, S, {usage: bits(Buffer.from([0x06]), 1)});
addSigner(`${S}/${S}-no-key-cert-sign`, S, S, {usage: bits(Buffer.from([0x82]), 1)});
addSigner(`${M}/${S}`, M, S);
addSigner(`${F}/${F}`, F, F);

// Delegated responders (RFC 6960 section 4.2.2.2): digitalSignature only, id-kp-OCSPSigning and id-pkix-ocsp-nocheck
// unless omitted.
const delegates = {};
let delegateSerial = 1300;
const addDelegate = (id, issuer, type, {noCheck = true} = {}) => {
  const keys = generateKeyPairSync(type);
  const subject = name(`Synthetic ${id} OCSP responder`);
  const spki = spkiOf(keys.publicKey);
  const der = certify(issuer, delegateSerial++, subject, spki, [extension(OID.basicConstraints, seq()),
    extension(OID.keyUsage, bits(Buffer.from([0x80]), 7)), extension(OID.extendedKeyUsage, seq(oid(OID.ocspSigning)), false),
    ...(noCheck ? [extension(OID.ocspNoCheck, NULL, false)] : [])]);
  delegates[id] = {id, issuer: issuer.id, type, keys, name: subject, spki, der, identifier: algorithm(ALGORITHMS[type])};
};
const sg = id => signers[id];
addDelegate(`signer:${S}/${S}/${M}`, sg(`${S}/${S}`), M);
addDelegate(`signer:${S}/${S}/${S}`, sg(`${S}/${S}`), S);
addDelegate(`signer:${S}/${S}/${S}-no-nocheck`, sg(`${S}/${S}`), S, {noCheck: false});
addDelegate(`signer:${S}/${S}-no-key-cert-sign/${M}`, sg(`${S}/${S}-no-key-cert-sign`), M);
addDelegate(`${S}/${S}`, cas[S], S);
addDelegate(`unrelated/${S}`, cas.unrelated, S);
addDelegate(`signer:${F}/${F}/${F}`, sg(`${F}/${F}`), F);

// CRLs: version 2, thisUpdate 2026-12-06, nextUpdate 2027-01-06, CRL number; an entry for the TSA revoked at
// 2026-12-05 with reason cessationOfOperation. identifierField replaces both signature fields; unused writes a BIT
// STRING with one unused bit (re-signed until its last bit is zero, so the DER stays valid).
const entry = (tsaSerial, revoked, reason) => seq(integer(tsaSerial), utc(revoked),
  seq(extension(OID.reasonCode, tlv(0x0a, [reason]), false)));
function crl(signer, tsaSerial, {crlNumber = 1, delta, identifierField, unused = false, entries = true} = {}) {
  for (let attempt = 0; ; attempt++) {
    const extensions = [extension(OID.crlNumber, integer(crlNumber + attempt), false),
      ...(delta === undefined ? [] : [extension(OID.deltaCrlIndicator, integer(delta))])];
    const field = identifierField ?? signer.identifier;
    const tbs = seq(integer(1), field, signer.name, utc('2026-12-06T00:00:00Z'), utc('2027-01-06T00:00:00Z'),
      ...(entries ? [seq(entry(tsaSerial, '2026-12-05T00:00:00Z', 5))] : []), tlv(0xa0, seq(...extensions)));
    const signature = sign(null, tbs, signer.keys.privateKey);
    if (unused && (signature.at(-1) & 1)) continue;
    return seq(tbs, field, bits(signature, unused ? 1 : 0));
  }
}
const t = id => tsas[id].serial;
const other = algorithm(ALGORITHMS['slh-dsa-sha2-192f']);
const crls = {
  [`signer:${S}/${S}/revoked-after`]: crl(sg(`${S}/${S}`), t(S)),
  [`signer:${S}/slh-dsa-shake-256s/revoked-after`]: crl(sg(`${S}/slh-dsa-shake-256s`), t(S)),
  [`signer:${S}/slh-dsa-sha2-128s/revoked-after`]: crl(sg(`${S}/slh-dsa-sha2-128s`), t(S)),
  [`signer:${S}/hash-slh-dsa-key/revoked-after`]: crl(sg(`${S}/hash-slh-dsa-key`), t(S)),
  [`signer:${S}/${S}-no-crl-sign/revoked-after`]: crl(sg(`${S}/${S}-no-crl-sign`), t(S)),
  [`signer:${S}/${S}-no-digital-signature/revoked-after`]: crl(sg(`${S}/${S}-no-digital-signature`), t(S)),
  [`signer:${S}/${S}/sha2-192f-identifier`]: crl(sg(`${S}/${S}`), t(S), {identifierField: other}),
  [`signer:${S}/${S}/unused-bits`]: crl(sg(`${S}/${S}`), t(S), {unused: true}),
  [`${S}/revoked-after`]: crl(cas[S], t(S)),
  [`signer:${M}/${S}/revoked-after`]: crl(sg(`${M}/${S}`), t(M)),
  [`signer:${F}/${F}/revoked-after`]: crl(sg(`${F}/${F}`), t(F)),
  // A base the CA signs (number 10, no entry) and a delta the S/S signer signs (number 11, base 10) listing the TSA.
  'delta/base': crl(cas[S], t(`${S}-delta`), {crlNumber: 10, entries: false}),
  'delta/signer-delta': crl(sg(`${S}/${S}`), t(`${S}-delta`), {crlNumber: 11, delta: 10})
};

// OCSP responses: one SingleResponse for the TSA (CertID with SHA-256 over the CA's name and key), producedAt and
// thisUpdate 2026-12-06, nextUpdate 2027-01-06, revoked at a time with reason cessationOfOperation; a delegate's
// response carries its certificate.
const certId = (ca, tsaSerial) => seq(algorithm(OID.sha256, NULL), octets(sha256(ca.name)), octets(sha256(keyBits(ca.spki))),
  integer(tsaSerial));
const revoked = at => tlv(0xa1, generalized(at), tlv(0xa0, tlv(0x0a, [5])));
const after = revoked('2026-12-05T00:00:00Z'), before = revoked('2026-11-20T00:00:00Z');
function ocsp(tsaId, signer, {status = after, certs = [], identifierField, unused = false} = {}) {
  const tsa = tsas[tsaId];
  for (let attempt = 0; ; attempt++) {
    const single = seq(certId(cas[tsa.ca], tsa.serial), status, generalized('2026-12-06T00:00:00Z'),
      tlv(0xa0, generalized('2027-01-06T00:00:00Z')));
    const producedAt = `2026-12-06T00:00:${String(attempt).padStart(2, '0')}Z`;
    const data = seq(tlv(0xa1, signer.name), generalized(producedAt), seq(single));
    const signature = sign(null, data, signer.keys.privateKey);
    if (unused && (signature.at(-1) & 1)) continue;
    const basic = seq(data, identifierField ?? signer.identifier, bits(signature, unused ? 1 : 0),
      ...(certs.length ? [tlv(0xa0, seq(...certs))] : []));
    return seq(tlv(0x0a, [0]), tlv(0xa0, seq(oid(OID.ocspBasic), octets(basic))));
  }
}
const d = id => delegates[id];
const viaDelegate = (tsaId, id) => ocsp(tsaId, d(id), {certs: [d(id).der]});
const ocsps = {
  [`signer:${S}/${S}/revoked-after`]: ocsp(S, sg(`${S}/${S}`)),
  [`signer:${S}/slh-dsa-shake-256s/revoked-after`]: ocsp(S, sg(`${S}/slh-dsa-shake-256s`)),
  [`signer:${S}/slh-dsa-sha2-128s/revoked-after`]: ocsp(S, sg(`${S}/slh-dsa-sha2-128s`)),
  [`signer:${S}/hash-slh-dsa-key/revoked-after`]: ocsp(S, sg(`${S}/hash-slh-dsa-key`)),
  [`signer:${S}/${S}-no-digital-signature/revoked-after`]: ocsp(S, sg(`${S}/${S}-no-digital-signature`)),
  [`signer:${S}/${S}-no-crl-sign/revoked-after`]: ocsp(S, sg(`${S}/${S}-no-crl-sign`)),
  [`signer:${S}/${S}/sha2-192f-identifier`]: ocsp(S, sg(`${S}/${S}`), {identifierField: other}),
  [`signer:${S}/${S}/unused-bits`]: ocsp(S, sg(`${S}/${S}`), {unused: true}),
  [`delegate:signer:${S}/${S}/${M}/revoked-after`]: viaDelegate(S, `signer:${S}/${S}/${M}`),
  [`delegate:signer:${S}/${S}/${S}/revoked-after`]: viaDelegate(S, `signer:${S}/${S}/${S}`),
  [`delegate:signer:${S}/${S}/${S}-no-nocheck/revoked-after`]: viaDelegate(S, `signer:${S}/${S}/${S}-no-nocheck`),
  [`delegate:signer:${S}/${S}-no-key-cert-sign/${M}/revoked-after`]: viaDelegate(S, `signer:${S}/${S}-no-key-cert-sign/${M}`),
  [`delegate:${S}/${S}/revoked-after`]: viaDelegate(S, `${S}/${S}`),
  [`delegate:unrelated/${S}/revoked-after`]: viaDelegate(S, `unrelated/${S}`),
  [`${S}/revoked-after`]: ocsp(S, cas[S]),
  [`signer:${M}/${S}/revoked-after`]: ocsp(M, sg(`${M}/${S}`)),
  // CA, signer, delegate and response all slh-dsa-sha2-256f.
  [`delegate:signer:${F}/${F}/${F}/revoked-after`]: viaDelegate(F, `signer:${F}/${F}/${F}`),
  // Archive TSA status: the S/S signer signs and carries its own certificate; revoked before the timestamp.
  [`signer:${S}/${S}/revoked-before-carried`]: ocsp(S, sg(`${S}/${S}`), {status: before, certs: [sg(`${S}/${S}`).der]})
};

const policy = x => ({issuerSha256: sha256hex(cas[x.ca].der), tsaSha256: sha256hex(x.der), policyOid: OID.policy,
  maxAccuracyMicros: 2000000});
const corpus = {
  format: 'original-timestamp-slh-dsa-rollover-corpus-v1',
  description: 'TSA CAs with SLH-DSA (RFC 9909; FIPS 205 pure mode with the empty context) and ML-DSA-87 keys, an ' +
    'ML-DSA-87 TSA under each, RFC 3161 responses of those TSAs, key-rollover signers with SLH-DSA keys (other sets, ' +
    'a 128 set, a HashSLH-DSA identifier, missing key usages), delegated OCSP responders those signers and the CAs ' +
    'certify, and the CRLs and OCSP responses they sign. The test keys were generated in memory and discarded; the ' +
    'SHA-256 of each public key is recorded here. Policies omit the SLH-DSA selection; the cases add it.',
  covered: item(covered),
  distributionPoint: POINT, deltaDistributionPoint: DELTA_POINT,
  cas: Object.fromEntries(Object.values(cas).map(c => [c.id, {...item(c.der), type: c.type,
    publicKeySha256: sha256hex(c.spki)}])),
  tsas: Object.fromEntries(Object.values(tsas).map(x => [x.id, {...item(x.der), ca: x.ca, serial: x.serial,
    publicKeySha256: sha256hex(spkiOf(x.keys.publicKey))}])),
  policies: Object.fromEntries(Object.values(tsas).map(x => [x.id, policy(x)])),
  responses: Object.fromEntries(Object.entries(responses).map(([id, der]) => [id, {tsa: id, ...item(der)}])),
  signers: Object.fromEntries(Object.values(signers).map(s => [s.id, {...item(s.der), ca: s.ca, type: s.type,
    publicKeySha256: sha256hex(s.spki)}])),
  delegates: Object.fromEntries(Object.values(delegates).map(x => [x.id, {...item(x.der), issuer: x.issuer, type: x.type,
    publicKeySha256: sha256hex(x.spki)}])),
  crls: Object.fromEntries(Object.entries(crls).map(([id, der]) => [id, item(der)])),
  ocsp: Object.fromEntries(Object.entries(ocsps).map(([id, der]) => [id, item(der)]))
};
writeFileSync(new URL('vectors/raw-timestamp-slh-dsa-rollover.json', root), JSON.stringify(corpus, null, 1) + '\n');
console.log(Object.keys(crls).length, 'CRLs;', Object.keys(ocsps).length, 'OCSP responses;',
  `${F} CRL`, crls[`signer:${F}/${F}/revoked-after`].length, `${F} response`,
  ocsps[`delegate:signer:${F}/${F}/${F}/revoked-after`].length);
