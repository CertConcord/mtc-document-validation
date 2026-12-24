// Writes vectors/raw-timestamp-archive-rollover.json: TSA CAs, ML-DSA-87 TSAs under them, key-rollover signers with the
// CA names, delegated responders, and the CRLs and OCSP responses they sign, for archive TSA status (profile section P6.3),
// and a signer with a CRL for the evidence record of vectors/raw-ers-tsa-status.json. Every key is generated in memory and
// discarded; only public certificates and signed objects are written. The corpus is generated once and frozen.
// Usage: node tools/timestamp-archive-rollover-corpus.mjs
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';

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
  hashSlhDsaSha2192sWithSha512: '2.16.840.1.101.3.4.3.37'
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
const OID2 = {subjectKeyIdentifier: '2.5.29.14', authorityKeyIdentifier: '2.5.29.35', crlScope: '2.5.29.44'};
// digitalSignature, keyCertSign and cRLSign.
const CA_USAGE = bits(Buffer.from([0x86]), 1);
const M = 'ml-dsa-87', S = 'slh-dsa-sha2-192s';
const keyId = spki => sha256(keyBits(spki)).subarray(0, 20);
const makeKey = type => {
  const keys = generateKeyPairSync(type);
  return {type, keys, spki: spkiOf(keys.publicKey), identifier: algorithm(ALGORITHMS[type])};
};

// TSA CAs: A and B are ML-DSA-87 CAs with one subject name and two keys; S is an slh-dsa-sha2-192s CA.
const cas = {};
const addCa = (id, type, cn) => {
  const ca = {id, ...makeKey(type), name: name(cn)};
  ca.der = certify(ca, 1, ca.name, ca.spki, [extension(OID.basicConstraints, seq(bool)), extension(OID.keyUsage, CA_USAGE)]);
  cas[id] = ca;
};
addCa('A', M, 'Synthetic archive rollover TSA CA');
addCa('B', M, 'Synthetic archive rollover TSA CA');
addCa('S', S, 'Synthetic archive rollover SLH-DSA TSA CA');

// ML-DSA-87 TSAs.
const tsas = {};
const addTsa = (id, ca, serial) => {
  const t = {id, ca, serial, ...makeKey(M)};
  t.der = certify(cas[ca], serial, name(`Synthetic archive rollover TSA ${id}`), t.spki, [extension(OID.basicConstraints, seq()),
    extension(OID.keyUsage, bits(Buffer.from([0x80]), 7)), extension(OID.extendedKeyUsage, seq(oid(OID.timeStamping)))]);
  tsas[id] = t;
};
addTsa('tA', 'A', 1600); addTsa('tA2', 'A', 1601); addTsa('tB', 'B', 1602); addTsa('tS', 'S', 1603);

// Key-rollover signers: self-signed, cA, with a subjectKeyIdentifier; usage is the keyUsage BIT STRING.
const signers = {};
const addSigner = (id, ca, type, usage, subject = cas[ca]?.name, {key = makeKey(type), cA = true, extra = []} = {}) => {
  const s = {id, ca, ...key, name: subject};
  s.der = certify(s, 2, s.name, s.spki, [extension(OID.basicConstraints, cA ? seq(bool) : seq()), extension(OID.keyUsage, usage),
    extension(OID2.subjectKeyIdentifier, octets(keyId(s.spki)), false), ...extra]);
  signers[id] = s;
};
addSigner('A/new', 'A', M, CA_USAGE);
addSigner('A/other', 'A', M, CA_USAGE);
addSigner('A/no-crl-sign', 'A', M, bits(Buffer.from([0x84]), 2));
addSigner('A/no-digital-signature', 'A', M, bits(Buffer.from([0x06]), 1));
addSigner('A/other-name', 'A', M, CA_USAGE, name('Synthetic archive rollover other CA'));
addSigner('A/slh-dsa', 'A', S, CA_USAGE);
addSigner('A/no-key-cert-sign', 'A', M, bits(Buffer.from([0x82]), 1));
addSigner('A/not-ca', 'A', M, CA_USAGE, undefined, {cA: false});
// A critical extension no reader knows, and noRevAvail (RFC 9608).
addSigner('A/critical-extension', 'A', M, CA_USAGE, undefined, {extra: [extension('1.3.6.1.4.1.55555.3161.99', NULL)]});
addSigner('A/no-rev-avail', 'A', M, CA_USAGE, undefined, {extra: [extension('2.5.29.56', NULL, false)]});
// A certificate of CA A's own key, with its name, signed by that key.
addSigner('A/same-key', 'A', M, CA_USAGE, undefined, {key: {type: M, keys: cas.A.keys, spki: cas.A.spki, identifier: cas.A.identifier}});
addSigner('S/slh-dsa', 'S', S, CA_USAGE);
// keyEncipherment is one of the bits RFC 9909 section 6 forbids for an SLH-DSA key.
addSigner('S/slh-dsa-key-encipherment', 'S', S, bits(Buffer.from([0xa6]), 1));

// ML-DSA-87 delegated responders: one the A/new signer issued, one CA A issued.
const delegates = {};
const addDelegate = (id, issuer, serial) => {
  const d = {id, issuer: issuer.id, ...makeKey(M), name: name(`Synthetic archive rollover responder ${id}`)};
  d.der = certify(issuer, serial, d.name, d.spki, [extension(OID.basicConstraints, seq()),
    extension(OID.keyUsage, bits(Buffer.from([0x80]), 7)), extension(OID.extendedKeyUsage, seq(oid(OID.ocspSigning)), false),
    extension(OID.ocspNoCheck, NULL, false)]);
  delegates[id] = d;
};
addDelegate('D/A-new', signers['A/new'], 1700);
addDelegate('D/A', cas.A, 1701);
addDelegate('D/A-no-key-cert-sign', signers['A/no-key-cert-sign'], 1702);
addDelegate('D/A-not-ca', signers['A/not-ca'], 1703);

// A CRL (version 2, thisUpdate 2026-12-06, nextUpdate 2027-01-06, cRLNumber 1, or 2 with BaseCRLNumber 1 as a delta) that
// lists one serial revoked at 2026-12-05, reason cessationOfOperation unless given; scope adds a cRLScope extension, aki an
// authorityKeyIdentifier.
const crl = (signer, serial, {delta = false, reason = 5, scope = false, aki = null, times = ['2026-12-05', '2026-12-06', '2027-01-06']} = {}) => {
  const [revoked, thisUpdate, nextUpdate] = times.map(d => utc(`${d}T00:00:00Z`));
  const exts = [extension(OID.crlNumber, integer(delta ? 2 : 1), false),
    ...(delta ? [extension(OID.deltaCrlIndicator, integer(1))] : []),
    ...(aki ? [extension(OID2.authorityKeyIdentifier, seq(tlv(0x80, aki)), false)] : []),
    ...(scope ? [extension(OID2.crlScope, seq(seq()), false)] : [])];
  const tbs = seq(integer(1), signer.identifier, signer.name, thisUpdate, nextUpdate,
    seq(seq(integer(serial), revoked, seq(extension(OID.reasonCode, tlv(0x0a, [reason]), false)))), tlv(0xa0, seq(...exts)));
  return seq(tbs, signer.identifier, bits(sign(null, tbs, signer.keys.privateKey)));
};
// An OCSP response for a TSA of a CA, revoked at 2026-12-05, produced 2026-12-06; a delegate's carries its certificate.
const ocsp = (ca, serial, signer, certs = []) => {
  const single = seq(seq(algorithm(OID.sha256, NULL), octets(sha256(ca.name)), octets(sha256(keyBits(ca.spki))), integer(serial)),
    tlv(0xa1, generalized('2026-12-05T00:00:00Z'), tlv(0xa0, tlv(0x0a, [5]))), generalized('2026-12-06T00:00:00Z'),
    tlv(0xa0, generalized('2027-01-06T00:00:00Z')));
  const data = seq(tlv(0xa1, signer.name), generalized('2026-12-06T00:00:00Z'), seq(single));
  const basic = seq(data, signer.identifier, bits(sign(null, data, signer.keys.privateKey)),
    ...(certs.length ? [tlv(0xa0, seq(...certs))] : []));
  return seq(tlv(0x0a, [0]), tlv(0xa0, seq(oid(OID.ocspBasic), octets(basic))));
};
const sA = signers['A/new'];
const crls = {
  'ca:A/tA': crl(cas.A, 1600),
  'A/new/tA': crl(sA, 1600),
  'A/new/tA-delta': crl(sA, 1600, {delta: true}),
  'A/new/tA2': crl(sA, 1601),
  'A/new/tB': crl(sA, 1602),
  'A/new/tA-key-identifier': crl(sA, 1600, {aki: Buffer.alloc(20, 0x5a)}),
  'A/new/tA-scope': crl(sA, 1600, {scope: true}),
  'A/new/tA-ca-compromise': crl(sA, 1600, {reason: 2}),
  'A/no-crl-sign/tA': crl(signers['A/no-crl-sign'], 1600),
  'A/other-name/tA': crl(signers['A/other-name'], 1600),
  'A/slh-dsa/tA': crl(signers['A/slh-dsa'], 1600),
  'S/slh-dsa/tS': crl(signers['S/slh-dsa'], 1603),
  'S/slh-dsa-key-encipherment/tS': crl(signers['S/slh-dsa-key-encipherment'], 1603),
  'A/same-key/tA': crl(signers['A/same-key'], 1600),
  'A/critical-extension/tA': crl(signers['A/critical-extension'], 1600),
  'A/no-rev-avail/tA': crl(signers['A/no-rev-avail'], 1600)
};
const ocsps = {
  'A/new/tA': ocsp(cas.A, 1600, sA),
  'A/no-digital-signature/tA': ocsp(cas.A, 1600, signers['A/no-digital-signature']),
  'delegate:D/A-new/tA': ocsp(cas.A, 1600, delegates['D/A-new'], [delegates['D/A-new'].der]),
  'delegate:D/A/tA': ocsp(cas.A, 1600, delegates['D/A'], [delegates['D/A'].der]),
  'A/other-name/tA': ocsp(cas.A, 1600, signers['A/other-name']),
  'A/slh-dsa/tA': ocsp(cas.A, 1600, signers['A/slh-dsa']),
  'A/critical-extension/tA': ocsp(cas.A, 1600, signers['A/critical-extension']),
  'A/no-rev-avail/tA': ocsp(cas.A, 1600, signers['A/no-rev-avail']),
  'delegate:D/A-no-key-cert-sign/tA': ocsp(cas.A, 1600, delegates['D/A-no-key-cert-sign'], [delegates['D/A-no-key-cert-sign'].der]),
  'delegate:D/A-not-ca/tA': ocsp(cas.A, 1600, delegates['D/A-not-ca'], [delegates['D/A-not-ca'].der])
};

// The evidence record case: a signer with the subject name of the merged ML-DSA TSA CA of raw-timestamp-mldsa.json and a
// CRL that lists its ML-DSA-87 TSA (serial 0x87) revoked at 2029-06-01, for vectors/raw-ers-tsa-status.json.
const raw = item => Buffer.from(item.base64, 'base64');
const mlCorpus = JSON.parse(readFileSync(new URL('vectors/raw-timestamp-mldsa.json', root)));
const mlIssuer = raw(mlCorpus.issuer);
const subjectOf = der => { // tbsCertificate fields: [0] version, serial, signature, issuer, validity, subject
  const tbs = read(der, read(der).start);
  let at = tbs.start;
  const fields = [];
  while (at < tbs.end && fields.length < 6) { const f = read(der, at); fields.push(der.subarray(at, f.end)); at = f.end; }
  return fields[5];
};
addSigner('ers/new', null, M, CA_USAGE, subjectOf(mlIssuer));
crls['ers/new/ml-dsa-87'] = crl(signers['ers/new'], 0x87, {times: ['2029-06-01', '2029-06-02', '2029-07-02']});

const corpus = {
  format: 'original-timestamp-archive-rollover-corpus-v1',
  description: 'Archive TSA status with key-rollover signers: ML-DSA-87 TSA CAs A and B with one subject name, an ' +
    'slh-dsa-sha2-192s TSA CA S (RFC 9909), ML-DSA-87 TSAs under them, self-signed key-rollover signers with the CA ' +
    'names (and one with another name), ML-DSA-87 delegated responders, and the CRLs and OCSP responses they sign; and a ' +
    'signer with the name of the ML-DSA TSA CA of raw-timestamp-mldsa.json with a CRL for its TSA, for the evidence record ' +
    'of raw-ers-tsa-status.json. The test keys were generated in memory and discarded; the SHA-256 of each public key is ' +
    'recorded here.',
  cas: Object.fromEntries(Object.values(cas).map(c => [c.id, {...item(c.der), type: c.type, publicKeySha256: sha256hex(c.spki)}])),
  tsas: Object.fromEntries(Object.values(tsas).map(t => [t.id, {...item(t.der), ca: t.ca, serial: t.serial,
    publicKeySha256: sha256hex(t.spki)}])),
  signers: Object.fromEntries(Object.values(signers).map(s => [s.id, {...item(s.der), ...(s.ca ? {ca: s.ca} : {}), type: s.type,
    publicKeySha256: sha256hex(s.spki)}])),
  delegates: Object.fromEntries(Object.values(delegates).map(d => [d.id, {...item(d.der), issuer: d.issuer, type: M,
    publicKeySha256: sha256hex(d.spki)}])),
  crls: Object.fromEntries(Object.entries(crls).map(([id, der]) => [id, item(der)])),
  ocsp: Object.fromEntries(Object.entries(ocsps).map(([id, der]) => [id, item(der)]))
};
writeFileSync(new URL('vectors/raw-timestamp-archive-rollover.json', root), JSON.stringify(corpus, null, 1) + '\n');
console.log(Object.keys(crls).length, 'CRLs;', Object.keys(ocsps).length, 'OCSP responses');
