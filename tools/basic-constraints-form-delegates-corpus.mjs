// Writes vectors/raw-basic-constraints-form-delegates.json: the delegates group of the basicConstraints and version form
// corpus. OCSP responses that one delegated responder key signs and that carry two certificates of that key, a right
// delegate certificate (good) and one of the same key, name and CA with a form fault (bad: the version written as [0] 00 with extensions, or a
// basicConstraints value 3003010101), or one of them alone, or none: about a TSA, read by the TSA retirement entry with and
// without a responder CRL (profile sections P1.2.7 and P4.3); about an ordinary target, logged in monitored heads and read by the
// status history (section 3.3.2); and, as MTC responder certificates, in a later OCSP record of CAdES long-term values (section
// 6.2). Also complete CRLs of a TSA's CA that list a TSA with reason privilegeWithdrawn, read by the TSA retirement entry. Only
// the named field differs from the right certificate; every TBSCertificate is built in its form and signed by its issuer. Every
// signature is ML-DSA-87. Every key is generated in memory and discarded; only public certificates, policies and records are
// written. The corpus is generated once and frozen.
// Usage: node tools/basic-constraints-form-delegates-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {assessRawMtcIssuance} from '../reference/raw-mtc-issuance.mjs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-delegates.json', root);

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
const uint = (value, width) => hex(BigInt(value).toString(16).padStart(2 * width, '0'));
const enumerated = value => tlv(0x0a, Buffer.from([value]));
const digest = (algorithm, ...parts) => createHash(algorithm).update(cat(...parts)).digest();
const sha256 = (...parts) => digest('sha256', ...parts), sha512 = (...parts) => digest('sha512', ...parts);
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1')), SHA512 = seq(oid('2.16.840.1.101.3.4.2.3'));
const stampText = seconds => `${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const time = seconds => tlv(0x18, Buffer.from(stampText(seconds)));

// RFC 9881 section 2: ML-DSA-87 without parameters; its public key has 2592 bytes.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// Certificates. The version field is written v3 ([0] 02) or as v1 ([0] 00), each with extensions.
const VERSIONS = {v3: tlv(0xa0, integer(2)), v1: tlv(0xa0, integer(0))};
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions, version = 'v3') => signed(seq(VERSIONS[version],
  integer(serial), ALGORITHM, issuer, VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const SIGNS = keyUsage(0x80, 7), TIME_STAMPING = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')));
const OCSP_SIGNING = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false);
const NOCHECK = extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false), NO_REV_AVAIL = extension('2.5.29.56', hex('0500'), false);
const uri = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'ascii'))));
const RESPONDER_URI = 'https://status.example.test/basic-constraints-form-delegates-responder.crl';
const RESPONDER_CDP = extension('2.5.29.31', seq(seq(uri(RESPONDER_URI))), false);
// basicConstraints values, written as the extnValue's content: 3000 the right one, ca01 the fault, ca-ff a CA (refused for its role).
const BC = {right: '3000', ca01: '3003010101', 'ca-ff': '30030101ff', ca00: '3003010100'};
const bc = form => extension('2.5.29.19', hex(BC[form]));

// The TSA CA, and another CA key under the same name that signs the unsigned certificates.
const cName = name('Basic constraints form delegates CA'), cKey = key(), oKey = key();
const issuer = certify(1, cName, cKey, cName, cKey, CA);

// Times in seconds: the token at T with an accuracy of one second; the OCSP responses produced at S, the responder CRL at
// S + 3600; the TSA revoked with reason 0 at T + 24 days; a delegate listed at T + 5 days.
const T = 1796000000, DAY = 86400, WEEK = 7 * DAY, S = T + 25 * DAY;
const times = {token: T, listed: T + 5 * DAY, tsaRevoked: T + 24 * DAY, status: S, receipt: S + 60, responderCrl: S + 3600,
  known: S + DAY, crl: S, crlReceipt: S + 120, crlKnown: S + 9 * DAY, head: S + DAY, evaluation: S + 2 * DAY};

// TSAs: a v3 TSA (the retirement OCSP rows and a reason 9 row), and two TSAs with noRevAvail, basicConstraints 3000 and
// 3003010100.
const POLICY = '1.3.6.1.4.1.55555.3161.37', TST_INFO = oid('1.2.840.113549.1.9.16.1.4');
const covered = Buffer.from('CertConcord synthetic object for carried delegate certificates of one key\n', 'utf8');
let nextSerial = 4201;
const tsaOf = ({form = 'right', noRev = false}) => {
  const serial = nextSerial++, own = key();
  return {serial, own, certificate: certify(serial, cName, cKey, name(`Basic constraints form delegates TSA ${serial}`), own,
    [bc(form), SIGNS, TIME_STAMPING, ...(noRev ? [NO_REV_AVAIL] : [])])};
};
const token = ({serial, own, certificate}) => {
  const info = seq(integer(1), oid(POLICY), seq(SHA256, octets(sha256(covered))), integer(serial), time(T), seq(integer(1)));
  const attributes = set(seq(oid('1.2.840.113549.1.9.3'), set(TST_INFO)), seq(oid('1.2.840.113549.1.9.4'), set(octets(sha512(info)))),
    seq(oid('1.2.840.113549.1.9.16.2.47'), set(seq(seq(seq(octets(sha256(certificate))))))));
  const signerInfo = seq(integer(1), seq(cName, integer(serial)), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, own.privateKey)));
  return seq(oid('1.2.840.113549.1.7.2'), tlv(0xa0, seq(integer(3), set(SHA512), seq(TST_INFO, tlv(0xa0, octets(info))),
    tlv(0xa0, certificate), set(signerInfo))));
};
const tsas = {'tsa-v3': tsaOf({}), 'tsa-norev-seq-empty': tsaOf({noRev: true}), 'tsa-norev-ca00': tsaOf({form: 'ca00', noRev: true})};

// Delegated responders of the CA (RFC 6960 section 4.2.2.2): set c without id-pkix-ocsp-nocheck and with a CRL distribution point
// (read with a responder CRL), set n with id-pkix-ocsp-nocheck. Each set has one key and one name; good is the right
// certificate, v1 and ca01 the faulty ones, *-unsigned a faulty one that another CA key signed under the CA's name, refused a
// certificate of the key with basicConstraints 30030101ff.
const delegateSet = (label, base, extra) => {
  const own = key(), subject = name(`Basic constraints form delegates responder ${label}`);
  const of = (serial, form, version = 'v3', by = cKey) => certify(serial, cName, by, subject, own,
    [bc(form), SIGNS, OCSP_SIGNING, ...extra], version);
  return {own, serials: {good: base, v1: base + 1, ca01: base + 2, 'v1-unsigned': base + 3, 'ca01-unsigned': base + 4, refused: base + 5},
    certificates: {good: of(base, 'right'), v1: of(base + 1, 'right', 'v1'), ca01: of(base + 2, 'ca01'),
      'v1-unsigned': of(base + 3, 'right', 'v1', oKey), 'ca01-unsigned': of(base + 4, 'ca01', 'v3', oKey), refused: of(base + 5, 'ca-ff')}};
};
const delegates = {c: delegateSet('c', 21, [RESPONDER_CDP]), n: delegateSet('n', 31, [NOCHECK])};

// OCSP responses that a delegate key signs (ResponderID byKey), carrying the named certificates of its set in order.
const ocsp = (set, serial, status, carried) => {
  const {own, certificates} = delegates[set];
  const certId = seq(SHA256, octets(sha256(cName)), octets(sha256(cKey.bits)), integer(serial));
  const data = seq(tlv(0xa2, octets(digest('sha1', own.bits))), time(S), seq(seq(certId, status, time(S), tlv(0xa0, time(S + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(seq(data, ALGORITHM, bits(sign(null, data, own.privateKey)),
    ...(carried.length ? [tlv(0xa0, seq(...carried.map(id => certificates[id])))] : []))))));
};
// The TSA revoked with reason unspecified (0) after the token; the history target good.
const TSA_REVOKED = tlv(0xa1, time(times.tsaRevoked), tlv(0xa0, enumerated(0))), GOOD = hex('8000');

// Responder CRLs of the CA, issued at S + 3600: clean lists no certificate of the corpus; listed-X lists certificate X of set c
// with keyCompromise at T + 5 days.
const ANOTHER = 9999;
const responderCrl = serial => signed(seq(integer(1), ALGORITHM, cName, time(times.responderCrl), time(times.responderCrl + WEEK),
  seq(seq(integer(serial), time(times.listed), seq(extension('2.5.29.21', enumerated(1), false)))),
  tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), cKey);
const responderCrls = {'responder-crl-clean': responderCrl(ANOTHER), 'responder-crl-listed-good': responderCrl(delegates.c.serials.good),
  'responder-crl-listed-v1': responderCrl(delegates.c.serials.v1), 'responder-crl-listed-ca01': responderCrl(delegates.c.serials.ca01)};

// Complete CRLs of the TSA's CA, issued at S, that list one TSA with reason privilegeWithdrawn (9) at T + 5 days.
const tsaCrl = serial => signed(seq(integer(1), ALGORITHM, cName, time(times.crl), time(times.crl + WEEK),
  seq(seq(integer(serial), time(times.listed), seq(extension('2.5.29.21', enumerated(9), false)))),
  tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), cKey);

// The history target: an ordinary certificate of the CA.
const HISTORY_TARGET_SERIAL = 7201;
const historyTarget = certify(HISTORY_TARGET_SERIAL, cName, cKey, name('Basic constraints form delegates status target'), key(), [bc('right'), SIGNS]);

// The MTC part (long-term values): an MTC CA under a superior, an MTC target, and certificates of one MTC delegate key K.
const FIRST = 1n << 48n, LAST = FIRST + 255n, ARC = 'oid/1.3.6.1.4.1.32473.26', CA_ID = hex('81fd591a');
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), mtcCaKey = key(), signerKey = key(), K = key();
const superiorName = name('Basic constraints form delegates MTC superior');
const superior = certify(1, superiorName, superiorKey, superiorName, superiorKey, CA);
const mtcCa = certify(2, superiorName, superiorKey, caName, mtcCaKey, [...CA, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(FIRST), integer(LAST)))]);
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const LABEL = Buffer.from('subtree/v1\n\0', 'ascii');
const MTC_URI = 'https://status.example.test/basic-constraints-form-delegates-mtc.crl';
const MTC_CDP = extension('2.5.29.31', seq(seq(uri(MTC_URI))), false);
// A standalone MTC certificate with one CA cosignature row; the version is written in the TBSCertificate and in the entry alike.
const mtc = (serial, subject, k, extensions, version = 'v3') => {
  const index = Number(serial & (FIRST - 1n)), fields = tlv(0xa3, seq(...extensions)), v = VERSIONS[version];
  const leaf = sha256(hex('00'), hex('00000001'), v, caName, VALIDITY, subject, ALGORITHM, octets(sha256(k.spki)), fields);
  const cosigner = Buffer.from(ARC), origin = Buffer.from(`${ARC}.0.1`);
  const statement = cat(LABEL, Buffer.from([cosigner.length]), cosigner, uint(0, 8), Buffer.from([origin.length]), origin,
    uint(index, 8), uint(index + 1, 8), leaf);
  const signature = sign(null, statement, mtcCaKey.privateKey);
  const rows = cat(Buffer.from([CA_ID.length]), CA_ID, uint(signature.length, 2), signature);
  return seq(seq(v, integer(serial), MTC_PROOF, caName, VALIDITY, subject, k.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(index, 6), uint(index + 1, 6), uint(0, 2), uint(rows.length, 3), rows)));
};
const mtcResponderName = name('Basic constraints form delegates MTC responder');
const MTC_RESPONDER = [SIGNS, OCSP_SIGNING, NOCHECK, MTC_CDP];
const mtcTarget = mtc(FIRST, name('Basic constraints form delegates MTC signer'), signerKey, [SIGNS, MTC_CDP]);
const mtcDelegates = {good: mtc(FIRST + 1n, mtcResponderName, K, MTC_RESPONDER),
  v1: mtc(FIRST + 2n, mtcResponderName, K, MTC_RESPONDER, 'v1'), ca01: mtc(FIRST + 3n, mtcResponderName, K, [bc('ca01'), ...MTC_RESPONDER])};
const mtcPolicy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(FIRST), maxSerial: String(LAST),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: mtcCaKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};
// The protected record: a GOOD response the MTC CA signs (ResponderID byName) one second before the token. The later record: a
// response of K (ResponderID byName) at T + 500 with the status unknown, carrying the named MTC certificates of K.
const mtcTimes = {stamp: T, baseRecord: T - 1, laterRecord: T + 500, evaluation: T + 1000};
const mtcOcsp = (issued, status, by, signer, carried) => {
  const certId = seq(SHA256, octets(sha256(caName)), octets(sha256(mtcCaKey.bits)), integer(FIRST));
  const data = seq(tlv(0xa1, by), time(issued), seq(seq(certId, status, time(issued), tlv(0xa0, time(issued + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(seq(data, ALGORITHM, bits(sign(null, data, signer.privateKey)),
    ...(carried.length ? [tlv(0xa0, seq(...carried.map(id => mtcDelegates[id])))] : []))))));
};
const mtcBase = mtcOcsp(mtcTimes.baseRecord, GOOD, caName, mtcCaKey, []);

// The rows. A value is a result string, '=id' for "as id", or '=id:CODE' for "as id with CODE in place of its reason".
// Fields: id | path | set (or TSA) | carried certificates | responder CRL | expected | asserted fields.
// A delegate certificate with a form fault (v1: the version written as [0] 00 with extensions; ca01: basicConstraints
// 3003010101, a BOOLEAN not written as 00 or ff) is not DER. Carried beside the right delegate, it does not change the result,
// unless a responder CRL lists it: the faulty certificate is of the delegate key, so its listing revokes the responder. Carried
// alone, it is REJECTED DER_MALFORMED (in the status history, the refusal of hist-refused with DER_MALFORMED as its reason),
// except that in the long-term values a later record carrying only a faulty MTC delegate (v1 or ca01) is proven by no
// certificate and has no effect, as lt-none.
const B = 'BOUNDED_PRE_REVOCATION_CLAIM', TR = 'REJECTED TSA_OCSP_RESPONDER', RR = 'REJECTED RESPONDER_REVOKED';
const M = 'REJECTED DER_MALFORMED', R9 = 'UNSUPPORTED TSA_CRL_REASON_UNSUPPORTED';
const TRR = 'throws RESPONDER_REVOKED';
// The baseline rows of the history and long-term paths, with their results:
// hist-good: the logged response says the target is good and carries only the right delegate (nocheck), which signed it; the
//   history gives one ALLOW fact.
// hist-none: the logged response is signed by the delegate key and carries no certificate; no signer is found, and the history
//   ends with the CA attempt reason.
// hist-refused: the only carried certificate of the delegate key has basicConstraints 30030101ff; it signs and is selected,
//   and its role check ends the history.
// hist-c-good: as hist-good with the right delegate without nocheck; the responder CRL lists neither delegate.
// lt-good: the later record of K says the status of the target is unknown and carries only the right MTC delegate, which the
//   policy proves; it makes no usable statement, so the long-term values are bound and no later record is unauthenticated.
// lt-none: the later record of K carries no certificate; nothing proves it, so it has no effect and is counted in
//   unauthenticatedLaterRecords.
const BASELINE = {
  'hist-good': 'HISTORY_FACTS_RESOLVED, first fact ALLOW', 'hist-none': 'throws OCSP_RESPONDER_ID_MISMATCH',
  'hist-refused': 'throws RESPONDER_CA_CONSTRAINT', 'hist-c-good': 'HISTORY_FACTS_RESOLVED, first fact ALLOW',
  'lt-good': 'CADES_LT_BOUND_CLAIMS, unauthenticated later records 0', 'lt-none': 'CADES_LT_BOUND_CLAIMS, unauthenticated later records 1'};
const C = id => BASELINE[id];
const rows = [
  // TSA retirement, OCSP source, with a responder CRL (set c).
  ['ret-c-good', 'ret', 'c', ['good'], 'clean', B],
  ['ret-c-none', 'ret', 'c', [], 'clean', TR],
  ['ret-c-v1-good-bad', 'ret', 'c', ['good', 'v1'], 'clean', '=ret-c-good'],
  ['ret-c-v1-bad-good', 'ret', 'c', ['v1', 'good'], 'clean', '=ret-c-good'],
  ['ret-c-v1-bad-listed', 'ret', 'c', ['good', 'v1'], 'listed-v1', RR],
  ['ret-c-v1-bad-listed-reversed', 'ret', 'c', ['v1', 'good'], 'listed-v1', RR],
  ['ret-c-v1-bad-unsigned', 'ret', 'c', ['good', 'v1-unsigned'], 'clean', '=ret-c-good'],
  ['ret-c-v1-bad-alone', 'ret', 'c', ['v1'], 'clean', M],
  ['ret-c-ca01-good-bad', 'ret', 'c', ['good', 'ca01'], 'clean', '=ret-c-good'],
  ['ret-c-ca01-bad-good', 'ret', 'c', ['ca01', 'good'], 'clean', '=ret-c-good'],
  ['ret-c-ca01-bad-listed', 'ret', 'c', ['good', 'ca01'], 'listed-ca01', RR],
  ['ret-c-ca01-bad-unsigned', 'ret', 'c', ['good', 'ca01-unsigned'], 'clean', '=ret-c-good'],
  ['ret-c-ca01-bad-alone', 'ret', 'c', ['ca01'], 'clean', M],
  // TSA retirement, OCSP source, without a responder CRL (set n).
  ['ret-n-good', 'ret', 'n', ['good'], null, B],
  ['ret-n-none', 'ret', 'n', [], null, TR],
  ['ret-n-v1-good-bad', 'ret', 'n', ['good', 'v1'], null, '=ret-n-good'],
  ['ret-n-v1-bad-good', 'ret', 'n', ['v1', 'good'], null, '=ret-n-good'],
  ['ret-n-v1-bad-unsigned', 'ret', 'n', ['good', 'v1-unsigned'], null, '=ret-n-good'],
  ['ret-n-v1-bad-alone', 'ret', 'n', ['v1'], null, M],
  ['ret-n-ca01-good-bad', 'ret', 'n', ['good', 'ca01'], null, '=ret-n-good'],
  ['ret-n-ca01-bad-good', 'ret', 'n', ['ca01', 'good'], null, '=ret-n-good'],
  ['ret-n-ca01-bad-unsigned', 'ret', 'n', ['good', 'ca01-unsigned'], null, '=ret-n-good'],
  ['ret-n-ca01-bad-alone', 'ret', 'n', ['ca01'], null, M],
  // Status history, an OCSP stream whose logged response carries delegates with nocheck (set n), no responder CRL.
  ['hist-good', 'hist', 'n', ['good'], null, C('hist-good')],
  ['hist-none', 'hist', 'n', [], null, C('hist-none')],
  ['hist-refused', 'hist', 'n', ['refused'], null, C('hist-refused')],
  ['hist-v1-good-bad', 'hist', 'n', ['good', 'v1'], null, '=hist-good'],
  ['hist-v1-bad-good', 'hist', 'n', ['v1', 'good'], null, '=hist-good'],
  ['hist-v1-bad-unsigned', 'hist', 'n', ['good', 'v1-unsigned'], null, '=hist-good'],
  ['hist-v1-bad-alone', 'hist', 'n', ['v1'], null, '=hist-refused:DER_MALFORMED'],
  ['hist-ca01-good-bad', 'hist', 'n', ['good', 'ca01'], null, '=hist-good'],
  ['hist-ca01-bad-good', 'hist', 'n', ['ca01', 'good'], null, '=hist-good'],
  ['hist-ca01-bad-unsigned', 'hist', 'n', ['good', 'ca01-unsigned'], null, '=hist-good'],
  ['hist-ca01-bad-alone', 'hist', 'n', ['ca01'], null, '=hist-refused:DER_MALFORMED'],
  // Status history with a responder CRL (set c).
  ['hist-c-good', 'hist', 'c', ['good'], 'clean', C('hist-c-good')],
  ['hist-c-good-listed', 'hist', 'c', ['good'], 'listed-good', TRR],
  ['hist-c-v1-good-bad', 'hist', 'c', ['good', 'v1'], 'clean', '=hist-c-good'],
  ['hist-c-v1-bad-listed', 'hist', 'c', ['good', 'v1'], 'listed-v1', TRR],
  ['hist-c-v1-bad-listed-reversed', 'hist', 'c', ['v1', 'good'], 'listed-v1', TRR],
  ['hist-c-v1-bad-alone', 'hist', 'c', ['v1'], 'clean', '=hist-refused:DER_MALFORMED'],
  ['hist-c-ca01-good-bad', 'hist', 'c', ['good', 'ca01'], 'clean', '=hist-c-good'],
  ['hist-c-ca01-bad-listed', 'hist', 'c', ['good', 'ca01'], 'listed-ca01', TRR],
  ['hist-c-ca01-bad-alone', 'hist', 'c', ['ca01'], 'clean', '=hist-refused:DER_MALFORMED'],
  // CAdES long-term values, a later OCSP record of K.
  ['lt-good', 'lt', 'mtc', ['good'], null, C('lt-good')],
  ['lt-none', 'lt', 'mtc', [], null, C('lt-none')],
  ['lt-v1-good-bad', 'lt', 'mtc', ['good', 'v1'], null, '=lt-good'],
  ['lt-v1-bad-good', 'lt', 'mtc', ['v1', 'good'], null, '=lt-good'],
  ['lt-v1-bad-alone', 'lt', 'mtc', ['v1'], null, '=lt-none', {unauthenticatedLaterRecords: 1}],
  ['lt-ca01-good-bad', 'lt', 'mtc', ['good', 'ca01'], null, '=lt-good'],
  ['lt-ca01-bad-good', 'lt', 'mtc', ['ca01', 'good'], null, '=lt-good'],
  ['lt-ca01-bad-alone', 'lt', 'mtc', ['ca01'], null, '=lt-none', {unauthenticatedLaterRecords: 1}],
  // TSA retirement, CRL source: a complete CRL that lists the TSA with reason privilegeWithdrawn (9), which the retirement
  // entry does not support; a TSA whose basicConstraints value is not DER is refused first.
  ['s-tsa-v3-reason-privilege-withdrawn', 'crl', 'tsa-v3', null, null, R9],
  ['s-norev-tsa-seq-empty-reason-privilege-withdrawn', 'crl', 'tsa-norev-seq-empty', null, null, R9],
  ['s-norev-tsa-ca00-reason-privilege-withdrawn', 'crl', 'tsa-norev-ca00', null, null, M]];

// One record per row's set and carried list.
const records = {}, heads = {};
const listId = carried => carried.length ? carried.join('-') : 'none';
for (const [, path, set, carried] of rows) {
  if (path === 'ret') records[`ocsp-tsa-${set}-${listId(carried)}`] ??= ocsp(set, tsas['tsa-v3'].serial, TSA_REVOKED, carried);
  if (path === 'hist') records[`ocsp-target-${set}-${listId(carried)}`] ??= ocsp(set, HISTORY_TARGET_SERIAL, GOOD, carried);
  if (path === 'lt') records[`ocsp-later-${listId(carried)}`] ??= mtcOcsp(mtcTimes.laterRecord, hex('8200'), mtcResponderName, K, carried);
}
for (const [id, tsa] of Object.entries(tsas)) records[`crl-reason-9-${id}`] = tsaCrl(tsa.serial);

// Monitored heads (profile section P2.1) with ML-DSA-87 log and monitor keys, one per history record.
const logKey = key(), monitorKey = key(), logId = 'basic-constraints-form-delegates-log', monitorId = 'basic-constraints-form-delegates-monitor';
const head = entryId => {
  const leaf = sha256(hex('00'), records[entryId]);
  const record = (domain, value, k) => {
    const raw = Buffer.from(JSON.stringify(value), 'utf8');
    return {raw, item: {rawBase64: raw.toString('base64'), signatureBase64: sign(null, cat(Buffer.from(domain, 'ascii'), raw), k.privateKey).toString('base64')}};
  };
  const published = record('MTC-DV-PUBLICATION-HEAD-v1\0', {version: 1, logId, treeSize: 1, rootSha256: leaf.toString('hex'), issuedAt: times.head}, logKey);
  const monitor = record('MTC-DV-PUBLICATION-MONITOR-v1\0', {version: 1, monitorId, logId, headSha256: sha256(published.raw).toString('hex'),
    observedAt: times.head}, monitorKey);
  return {entryIds: [entryId], anchor: {treeSize: 0, rootSha256: sha256().toString('hex')}, proofHex: '', head: published.item, monitor: monitor.item};
};
for (const id of Object.keys(records)) if (id.startsWith('ocsp-target-')) heads[`head-${id}`] = head(id);

// Checks of the construction before anything is written: the MTC target and the right and ca01 MTC delegates are proven under
// the policy, and the v1 one is not proven.
const check = (label, value, expected) => { if (value !== expected) throw new Error(`${label}: ${value}, expected ${expected}`); };
const issuance = der => { try { return assessRawMtcIssuance({certificateDer: der, policy: mtcPolicy}).decision; } catch (error) { return `throws ${error.code}`; } };
check('mtc target', issuance(mtcTarget), 'ISSUANCE_PROVEN');
check('mtc good', issuance(mtcDelegates.good), 'ISSUANCE_PROVEN');
check('mtc ca01', issuance(mtcDelegates.ca01), 'ISSUANCE_PROVEN');
if (issuance(mtcDelegates.v1) === 'ISSUANCE_PROVEN') throw new Error('mtc v1 is proven');

const value = text => {
  if (!text.startsWith('=')) return text;
  const [sameAs, reason] = text.slice(1).split(':');
  return reason ? {sameAs, reason} : {sameAs};
};
const cases = rows.map(([id, path, set, carried, crl, expected, more]) => ({id, path,
  ...(path === 'crl' ? {tsa: set, crl: `crl-reason-9-${set}`} : {set, carried}),
  ...(path === 'ret' ? {tsa: 'tsa-v3', record: `ocsp-tsa-${set}-${listId(carried)}`} : {}),
  ...(path === 'hist' ? {record: `ocsp-target-${set}-${listId(carried)}`, head: `head-ocsp-target-${set}-${listId(carried)}`} : {}),
  ...(path === 'lt' ? {record: `ocsp-later-${listId(carried)}`} : {}),
  ...(crl ? {responderCrl: `responder-crl-${crl}`} : {}),
  expected: value(expected), ...(more ? {assert: more} : {})}));

const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
const objects = {issuer, covered, 'history-target': historyTarget, superior, 'mtc-ca': mtcCa, 'mtc-target': mtcTarget, 'mtc-base-record': mtcBase,
  ...Object.fromEntries(Object.entries(tsas).flatMap(([id, t]) => [[id, t.certificate], [`response-${id}`, seq(seq(integer(0)), token(t))]])),
  ...Object.fromEntries(Object.entries(delegates).flatMap(([s, d]) => Object.entries(d.certificates).map(([id, der]) => [`delegate-${s}-${id}`, der]))),
  ...Object.fromEntries(Object.entries(mtcDelegates).map(([id, der]) => [`mtc-delegate-${id}`, der])), ...responderCrls, ...records};
writeFileSync(OUTPUT, `${JSON.stringify({format: 'basic-constraints-form-delegates-v1',
  sourceId: 'basic-constraints-form-delegates-source', policyOid: POLICY, maxAccuracyMicros: 2000000, responderCrlDistributionPoint: RESPONDER_URI,
  mtcCrlDistributionPoint: MTC_URI, compromiseMode: 'use-invalidity-date', times, mtcTimes, mtcPolicy,
  history: {publicationPolicy: {logId, monitorId, logPublicKeySpkiBase64: logKey.spki.toString('base64'),
    monitorPublicKeySpkiBase64: monitorKey.spki.toString('base64')}, heads},
  rows: cases.length, objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, item(bytes)])), cases}, null, 2)}\n`);
