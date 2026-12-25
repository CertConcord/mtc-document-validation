// Writes vectors/raw-tsa-responder-key.json: a TSA, a token over a covered object, one delegated OCSP responder key of the TSA's CA
// with several certificates, OCSP responses about the TSA that key signs, and CRLs of the CA that list certificates of the key
// (profile sections P1.2.7 and P4.3), with the same for a TSA under an SLH-DSA-SHA2-192s CA. Every other signature is ML-DSA-87.
// Every key is generated in memory and discarded; only public certificates and records are written. The corpus is generated once
// and frozen.
// Usage: node tools/tsa-responder-key-corpus.mjs
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const root = new URL('../', import.meta.url);

// DER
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
const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), base64: bytes.toString('base64')});

// RFC 9881 section 2 and RFC 9882: ML-DSA-87 without parameters; an ML-DSA-87 public key has 2592 bytes. RFC 9909 section 3:
// SLH-DSA-SHA2-192s without parameters, pure mode with the empty context; its public key has 48 bytes.
const ML = {type: 'ml-dsa-87', algorithm: seq(oid('2.16.840.1.101.3.4.3.19')), bytes: 2592};
const SLH = {type: 'slh-dsa-sha2-192s', algorithm: seq(oid('2.16.840.1.101.3.4.3.22')), bytes: 48};
const ALGORITHM = ML.algorithm;
const key = ({type, algorithm, bytes} = ML) => {
  const keys = generateKeyPairSync(type);
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, algorithm, bits: spki.subarray(-bytes)};
};
const signed = (tbs, k) => seq(tbs, k.algorithm, bits(sign(null, tbs, k.privateKey)));

// Certificates
const VERSION = tlv(0xa0, integer(2));
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions, validity = VALIDITY) => signed(seq(VERSION, integer(serial),
  issuerKey.algorithm, issuer, validity, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);
const TSA_EXTENSIONS = [extension('2.5.29.19', seq()), keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))];

// Times in seconds. Every accuracy is one second. The responses are produced at S, the receipt is a minute later.
const T = 1796000000, DAY = 86400, WEEK = 7 * DAY, S = T + 25 * DAY;
const times = {revokedBeforeToken: T - DAY, token: T, before: T + 5 * DAY, after: T + 24 * DAY, status: S, later: S + 30, receipt: S + 60, crl: S + 3600, known: S + DAY};
const until = at => seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from(stampText(at).slice(2))));

// The TSA and its CA, another CA, and one responder key with certificates a (21) and b (22) without id-pkix-ocsp-nocheck,
// b-expired (22, ended before S), c (24), other-key (23, another key), other-ca (22 of another CA), and sixteen more of the key
// that another CA signed (j1 to j16).
const POLICY = '1.3.6.1.4.1.55555.3161.35';
const cName = name('Synthetic responder key TSA CA'), cKey = key(), oName = name('Synthetic responder key other CA'), oKey = key();
const issuer = certify(1, cName, cKey, cName, cKey, CA), tsaKey = key(), TSA_SERIAL = 3421;
const tsa = certify(TSA_SERIAL, cName, cKey, name('Synthetic responder key TSA'), tsaKey, TSA_EXTENSIONS);
const uri = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'ascii'))));
const RESPONDER_URI = 'https://status.example.test/tsa-responder-key.crl';
const LEAF = extension('2.5.29.19', seq()), SIGNS = keyUsage(0x80, 7);
const RESPONDER = [LEAF, SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false), extension('2.5.29.31', seq(seq(uri(RESPONDER_URI))), false)];
const rKey = key(), rName = name('Synthetic responder key responder');
const certificates = {a: certify(21, cName, cKey, rName, rKey, RESPONDER), b: certify(22, cName, cKey, rName, rKey, RESPONDER),
  'b-expired': certify(22, cName, cKey, rName, rKey, RESPONDER, until(S - DAY)), c: certify(24, cName, cKey, rName, rKey, RESPONDER),
  'other-key': certify(23, cName, cKey, name('Synthetic responder key other responder'), key(), RESPONDER),
  'other-ca': certify(22, oName, oKey, rName, rKey, RESPONDER),
  ...Object.fromEntries(Array.from({length: 16}, (_, i) => [`j${i + 1}`, certify(101 + i, cName, oKey, rName, rKey, RESPONDER)]))};

// The SLH-DSA part: a CA with an SLH-DSA key, its TSA (3431) and responder certificates a (31) and b (32) of one ML-DSA-87 key.
const sName = name('Synthetic responder key SLH-DSA TSA CA'), sKey = key(SLH);
const slhIssuer = certify(1, sName, sKey, sName, sKey, CA), slhTsaKey = key(), SLH_TSA_SERIAL = 3431;
const slhTsa = certify(SLH_TSA_SERIAL, sName, sKey, name('Synthetic responder key SLH-DSA TSA'), slhTsaKey, TSA_EXTENSIONS);
const sRKey = key(), sRName = name('Synthetic responder key SLH-DSA responder');
const slhCertificates = {a: certify(31, sName, sKey, sRName, sRKey, RESPONDER), b: certify(32, sName, sKey, sRName, sRKey, RESPONDER)};

// RFC 3161 section 2.4.2: a granted TimeStampResp over the covered object.
const covered = Buffer.from('CertConcord synthetic object with one responder key of a TSA CA\n', 'utf8');
const info = seq(integer(1), oid(POLICY), seq(SHA256, octets(sha256(covered))), integer(1), time(T), seq(integer(1)));
// The signed attributes name the certificate ess by its SHA-256 (ESSCertIDv2, RFC 5816), or no certificate when ess is null. The
// SignerInfo names the certificate carried, by issuer and serial; neither is under the signature.
const attributesOf = ess => set(seq(oid('1.2.840.113549.1.9.3'), set(oid('1.2.840.113549.1.9.16.1.4'))),
  seq(oid('1.2.840.113549.1.9.4'), set(octets(sha512(info)))),
  ...(ess ? [seq(oid('1.2.840.113549.1.9.16.2.47'), set(seq(seq(seq(octets(sha256(ess)))))))] : []));
const tokenOf = (attributes, signature, carried, serial, issuerName = cName) => seq(oid('1.2.840.113549.1.7.2'), tlv(0xa0, seq(integer(3), set(SHA512),
  seq(oid('1.2.840.113549.1.9.16.1.4'), tlv(0xa0, octets(info))), tlv(0xa0, carried),
  set(seq(integer(1), seq(issuerName, integer(serial)), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM, octets(signature))))));
const attributes = attributesOf(tsa), signature = sign(null, attributes, tsaKey.privateKey);
const token = tokenOf(attributes, signature, tsa, TSA_SERIAL);
// tsa-b is a second certificate of the TSA key from the same CA. swapped is token moved to tsa-b without any key: the SignerInfo and
// the certificate carried name tsa-b, the signed attributes still name tsa. no-ess is a token of tsa without a certificate identifier.
const TSA_B_SERIAL = 3422;
const tsaB = certify(TSA_B_SERIAL, cName, cKey, name('Synthetic responder key TSA'), tsaKey, TSA_EXTENSIONS);
const bare = attributesOf(null);
const tokens = {swapped: tokenOf(attributes, signature, tsaB, TSA_B_SERIAL), 'no-ess': tokenOf(bare, sign(null, bare, tsaKey.privateKey), tsa, TSA_SERIAL)};
const response = seq(seq(integer(0)), token);
const slhAttributes = attributesOf(slhTsa);
const slhResponse = seq(seq(integer(0)), tokenOf(slhAttributes, sign(null, slhAttributes, slhTsaKey.privateKey), slhTsa, SLH_TSA_SERIAL, sName));

// OCSP responses about a TSA that a responder key signs: the TSA revoked for cessationOfOperation after the token, ResponderID byKey.
const ocsp = (carried, at = times.after, {ca = [cName, cKey], serial = TSA_SERIAL, k = rKey, list = certificates} = {}) => {
  const certId = seq(SHA256, octets(sha256(ca[0])), octets(sha256(ca[1].bits)), integer(serial));
  const single = seq(certId, tlv(0xa1, time(at), tlv(0xa0, enumerated(5))), time(S), tlv(0xa0, time(S + WEEK)));
  const data = seq(tlv(0xa2, octets(digest('sha1', k.bits))), time(S), seq(single));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(seq(data, ALGORITHM, bits(sign(null, data, k.privateKey)),
    tlv(0xa0, seq(...carried.map(id => list[id]))))))));
};
const SLH_OCSP = {ca: [sName, sKey], serial: SLH_TSA_SERIAL, k: sRKey, list: slhCertificates};
const ocsps = {a: ocsp(['a']), b: ocsp(['b']), 'a-b': ocsp(['a', 'b']), 'b-a': ocsp(['b', 'a']), 'a-b-c': ocsp(['a', 'b', 'c']),
  'a-b-expired': ocsp(['a', 'b-expired']), 'b-expired-a': ocsp(['b-expired', 'a']),
  'a-before-token': ocsp(['a'], times.revokedBeforeToken), 'b-before-token': ocsp(['b'], times.revokedBeforeToken),
  'slh-a': ocsp(['a'], times.after, SLH_OCSP)};

// RFC 4998: an evidence record over the covered object with the token alone.
const record = seq(integer(1), seq(SHA256), seq(seq(seq(token))));

// CRLs of a CA. An entry: [serial, time, reason]; a null reason is absent.
const crl = (entries, [issuerName, k] = [cName, cKey]) => signed(seq(integer(1), k.algorithm, issuerName, time(times.crl), time(times.crl + WEEK),
  seq(...entries.map(([serial, at, reason]) => seq(integer(serial), time(at),
    ...(reason === null ? [] : [seq(extension('2.5.29.21', enumerated(reason), false))])))),
  tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), k);
const REASONS = {'no-reason': null, unspecified: 0, 'key-compromise': 1, 'ca-compromise': 2, 'affiliation-changed': 3, superseded: 4,
  cessation: 5, hold: 6, 'privilege-withdrawn': 9, 'aa-compromise': 10};
const crls = {clean: crl([[9999, T - DAY, 4]]),
  ...Object.fromEntries(Object.entries(REASONS).flatMap(([id, reason]) => [[`b-early-${id}`, crl([[22, times.before, reason]])],
    [`b-late-${id}`, crl([[22, times.later, reason]])]])),
  'other-key-early-key-compromise': crl([[23, times.before, 1]]),
  'b-c-early-superseded': crl([[22, times.before, 4], [24, times.before, 4]]), 'a-superseded-b-hold': crl([[21, times.before, 4], [22, times.before, 6]]),
  'slh-clean': crl([[9999, T - DAY, 4]], [sName, sKey]), 'slh-b-early-key-compromise': crl([[32, times.before, 1]], [sName, sKey])};

const items = object => Object.fromEntries(Object.entries(object).map(([id, b]) => [id, item(b)]));
const corpus = {format: 'tsa-responder-key-corpus-v1',
  description: 'One TSA under one CA, a TimeStampResp at times.token over the covered object, and OCSP responses produced at times.status that one ' +
    'delegated responder key signs, naming it by key and carrying the named certificates of that key; each says the TSA was revoked for ' +
    'cessationOfOperation at times.after, or at times.revokedBeforeToken in those named before-token. record is an evidence record with the ' +
    'token alone. tsa-b is a second certificate of the TSA key; tokens holds that token moved to tsa-b (swapped) and a token without a ' +
    'certificate identifier (no-ess), each with a TimeStampResp and an evidence record. The CRLs of the CA are issued at times.crl and list ' +
    'the named certificates (a 21, b and b-expired 22, c 24) at times.before or times.later for the named reason. slh holds the same for a TSA ' +
    'under an SLH-DSA-SHA2-192s CA, with responder certificates a (31) and b (32); its CRLs and certificates are signed with that key. Every ' +
    'other signature is ML-DSA-87; every key was generated in memory and discarded.',
  policyOid: POLICY, responderCrlDistributionPoint: RESPONDER_URI, times, covered: item(covered), tsa: item(tsa), issuer: item(issuer),
  response: item(response), record: item(record), 'tsa-b': item(tsaB), tokens: Object.fromEntries(Object.entries(tokens).map(([id, b]) => [id, {token: item(b), response: item(seq(seq(integer(0)), b)),
    record: item(seq(integer(1), seq(SHA256), seq(seq(seq(b)))))}])), certificates: items(certificates),
  slh: {tsa: item(slhTsa), issuer: item(slhIssuer), response: item(slhResponse), certificates: items(slhCertificates)},
  ocsps: items(ocsps), crls: items(crls)};
writeFileSync(new URL('vectors/raw-tsa-responder-key.json', root), `${JSON.stringify(corpus, null, 1)}\n`);
