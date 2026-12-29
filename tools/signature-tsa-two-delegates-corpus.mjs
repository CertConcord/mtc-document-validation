// Writes vectors/raw-signature-tsa-two-delegates.json: OCSP responses about a TSA that carry delegated responders of two CA
// certificates with one name and two keys, A (the CA of the signature entry) and B (the CA of an archive entry of the same TSA
// that no archive timestamp uses), for the archive TSA status step (profile section P6.3). Every key is generated in memory and
// discarded; no classical signature is made. The corpus is generated once and frozen.
// Usage: node tools/signature-tsa-two-delegates-corpus.mjs
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {children, content, one, raw} from '../reference/der.mjs';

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
  ocspNoCheck: '1.3.6.1.5.5.7.48.1.5', ocspBasic: '1.3.6.1.5.5.7.48.1.1', crlNumber: '2.5.29.20', reasonCode: '2.5.29.21'
};
// RFC 9909 section 3 identifiers (ML-DSA-87: RFC 9881).
const ALGORITHMS = {
  'ml-dsa-87': '2.16.840.1.101.3.4.3.19', 'slh-dsa-sha2-192s': '2.16.840.1.101.3.4.3.22',
  'slh-dsa-sha2-256f': '2.16.840.1.101.3.4.3.25'
};
const sha256 = bytes => createHash('sha256').update(bytes).digest();
const sha256hex = bytes => sha256(bytes).toString('hex');
const item = bytes => ({bytes: bytes.length, sha256: sha256hex(bytes), base64: bytes.toString('base64')});
const spkiOf = key => key.export({format: 'der', type: 'spki'});
const VALIDITY = seq(utc('2026-01-01T00:00:00Z'), utc('2036-01-01T00:00:00Z'));

const certify = (ca, serial, subject, spki, extensions) => {
  const tbs = seq(tlv(0xa0, integer(2)), integer(serial), ca.identifier, ca.name, VALIDITY, subject, spki,
    tlv(0xa3, seq(...extensions)));
  return seq(tbs, ca.identifier, bits(sign(null, tbs, ca.keys.privateKey)));
};
const OID2 = {subjectKeyIdentifier: '2.5.29.14'};
// digitalSignature, keyCertSign and cRLSign.
const CA_USAGE = bits(Buffer.from([0x86]), 1);
const M = 'ml-dsa-87', S = 'slh-dsa-sha2-192s', L = 'slh-dsa-sha2-256f';
const keyId = spki => sha256(keyBits(spki)).subarray(0, 20);
const makeKey = type => {
  const keys = generateKeyPairSync(type);
  return {type, keys, spki: spkiOf(keys.publicKey), identifier: algorithm(ALGORITHMS[type])};
};

// SHA-512 of the archive timestamps; policy OID of the archive TSAs.
const sha512 = bytes => createHash('sha512').update(bytes).digest();
const iso = seconds => new Date(seconds * 1000).toISOString();
const gt = seconds => generalized(iso(seconds)), ut = seconds => utc(iso(seconds));


const caExtensions = spki => [extension(OID.basicConstraints, seq(bool)), extension(OID.keyUsage, CA_USAGE),
  extension(OID2.subjectKeyIdentifier, octets(keyId(spki)), false)];
const T = 1795743220, CN = name('Synthetic two delegates TSA CA'), SERIAL = 77;
const ca = (serial, subject = CN) => {
  const c = {...makeKey(M), name: subject};
  c.der = certify(c, serial, subject, c.spki, caExtensions(c.spki));
  return c;
};
const A = ca(1), B = ca(2), C = ca(3, name('Synthetic two delegates other CA'));
// B2: the name and a key of its own, with name constraints that permit the responder's UTF8String name only.
const B2 = {...makeKey(M), name: CN};
B2.der = certify(B2, 4, CN, B2.spki, [...caExtensions(B2.spki),
  extension('2.5.29.30', seq(tlv(0xa0, seq(tlv(0xa4, name('Synthetic two delegates responder'))))))]);
const tsaKey = makeKey(M);
const tsaDer = certify(A, SERIAL, name('Synthetic two delegates TSA'), tsaKey.spki, [extension(OID.basicConstraints, seq()),
  extension(OID.keyUsage, bits(Buffer.from([0x80]), 7)), extension(OID.extendedKeyUsage, seq(oid(OID.timeStamping)))]);
// One responder key under two subjects: a UTF8String name (the responder ID), and a TeletexString name that ends in the byte
// c1, which cannot be converted for comparison.
const responder = makeKey(M);
const utf8Name = name('Synthetic two delegates responder');
const teletexName = seq(setOf([seq(oid('2.5.4.3'), tlv(0x14, Buffer.from('Synthetic two delegates responder\u00c1', 'latin1')))]));
// An EC P-256 key that is the point at infinity: no public key.
const infinity = seq(seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7')), bits(Buffer.from([0x00])));
const delegate = (issuer, serial, subject = utf8Name, spki = responder.spki) => certify(issuer, serial, subject, spki,
  [extension(OID.basicConstraints, seq()), extension(OID.keyUsage, bits(Buffer.from([0x80]), 7)),
    extension(OID.extendedKeyUsage, seq(oid(OID.ocspSigning)), false), extension(OID.ocspNoCheck, NULL, false)]);
const certificates = {
  dA: delegate(A, 91), dA2: delegate(A, 97), dB: delegate(B, 92), dB2: delegate(B, 93), dBmarked: delegate(B, 94, utf8Name, infinity),
  dAteletex: delegate(A, 95, teletexName), dB2teletex: delegate(B2, 96, teletexName)
};
// A response signed by the responder key with the responder ID by name (the UTF8String one unless given), carrying the
// delegates named, with one SingleResponse about the TSA per statement: under the CA about (its name and key in the CertID),
// good, or revoked (cessationOfOperation) at the time given.
const single = ([about, revokedAt]) => seq(seq(algorithm(OID.sha256, NULL), octets(sha256(about.name)), octets(sha256(keyBits(about.spki))),
  integer(SERIAL)), revokedAt === null ? tlv(0x80) : tlv(0xa1, gt(revokedAt), tlv(0xa0, tlv(0x0a, [5]))), gt(T + 300),
  tlv(0xa0, gt(T + 300 + 31 * 86400)));
const statements = (list, carried, responderName = utf8Name) => {
  const data = seq(tlv(0xa1, responderName),
    gt(T + 300), seq(...list.map(single)));
  const basic = seq(data, responder.identifier, bits(sign(null, data, responder.keys.privateKey)),
    tlv(0xa0, seq(...carried.map(id => certificates[id]))));
  return seq(tlv(0x0a, [0]), tlv(0xa0, seq(oid(OID.ocspBasic), octets(basic))));
};
// One statement about the TSA under about, revoked 100 seconds before T.
const response = (about, carried, responderName) => statements([[about, T - 100]], carried, responderName);
// Each response with the CA of the unused archive entry of its rows.
const responses = {
  'about-b-delegate-of-a-first': [response(B, ['dA', 'dB', 'dB2']), 'B'],
  'about-b-delegate-of-a-last': [response(B, ['dB', 'dB2', 'dA']), 'B'],
  'about-b-marked-delegate-of-b': [response(B, ['dA', 'dBmarked']), 'B'],
  'about-b2-name-form': [response(B2, ['dAteletex', 'dB2teletex'], teletexName), 'B2'],
  'about-other-ca': [response(C, ['dA', 'dB']), 'B'],
  'a-good-b-revoked': [statements([[A, null], [B, T - 100]], ['dA', 'dB']), 'B'],
  'b-revoked-a-good': [statements([[B, T - 100], [A, null]], ['dA', 'dB']), 'B'],
  'a-revoked-b-good': [statements([[A, T - 100], [B, null]], ['dA', 'dB']), 'B'],
  'a-revoked-earlier-b-later': [statements([[A, T - 100], [B, T + 100]], ['dA', 'dB']), 'B'],
  'a-revoked-later-b-earlier': [statements([[A, T + 100], [B, T - 100]], ['dA', 'dB']), 'B'],
  'a-good-b-two-delegates': [statements([[A, null], [B, T - 100]], ['dA', 'dB', 'dB2']), 'B'],
  'a-two-delegates-b-good': [statements([[A, T - 100], [B, null]], ['dA', 'dA2', 'dB']), 'B']
};
// CRLs of B about the TSA, issued 300 seconds after T, listing it 100 seconds before T (or at the time given) with the
// reason given (6 certificateHold, 1 keyCompromise, 2 cACompromise, which this step does not support).
const crl = (reason, revokedAt = T - 100) => {
  const tbs = seq(integer(1), B.identifier, B.name, ut(T + 300), ut(T + 300 + 31 * 86400),
    seq(seq(integer(SERIAL), ut(revokedAt), seq(extension(OID.reasonCode, tlv(0x0a, [reason]), false)))),
    tlv(0xa0, seq(extension(OID.crlNumber, integer(1), false))));
  return seq(tbs, B.identifier, bits(sign(null, tbs, B.keys.privateKey)));
};
const crls = {'b-hold': crl(6), 'b-key-compromise': crl(1), 'b-ca-compromise': crl(2), 'b-key-compromise-later': crl(1, T + 100)};
const corpus = {
  format: 'original-signature-tsa-two-delegates-corpus-v1',
  description: 'OCSP responses about the TSA tsa (serial 77, issued by A), produced 300 seconds after signatureTime and signed by ' +
    'one ML-DSA-87 responder key with the responder ID by name. A and B are CA ' +
    'certificates with one name and two ML-DSA-87 keys, B2 a third with that name and name constraints that permit only the ' +
    'responder name as a UTF8String, C another CA. A response whose id starts with about has one statement, revoking the TSA ' +
    '100 seconds before signatureTime under the CA its id names; the others have a statement under A and one under B, in ' +
    'the order of their id, good, or revoked 100 seconds before signatureTime, or 100 seconds after it where the id says ' +
    'later. unused names the CA of the unused archive entry of the rows of a response. The name-form response gives its ' +
    'responder by the TeletexString name. The responses carry delegates of the responder key: dA and dA2 of A, dB and dB2 of B, ' +
    'dBmarked of B over an EC key that is the point at infinity, ' +
    'and dAteletex of A and dB2teletex of B2 with a TeletexString subject ending in the byte c1, which the name ' +
    'constraints of B2 cannot compare. The CRLs of B list the TSA 100 seconds before signatureTime with certificateHold, ' +
    'keyCompromise or cACompromise, and b-key-compromise-later lists it 100 seconds after signatureTime with keyCompromise. ' +
    'All keys were generated in memory ' +
    'and discarded.',
  signatureTime: T,
  cas: {A: item(A.der), B: item(B.der), B2: item(B2.der), C: item(C.der)}, tsa: item(tsaDer),
  certificates: Object.fromEntries(Object.entries(certificates).map(([id, der]) => [id, item(der)])),
  responses: Object.fromEntries(Object.entries(responses).map(([id, [der, unused]]) => [id, {unused, ...item(der)}])),
  crls: Object.fromEntries(Object.entries(crls).map(([id, der]) => [id, item(der)]))
};
writeFileSync(new URL('vectors/raw-signature-tsa-two-delegates.json', root), JSON.stringify(corpus, null, 1) + '\n');
console.log(Object.keys(responses).join(' '));
