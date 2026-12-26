// Writes vectors/raw-basic-constraints-form-delegate-choice.json: the delegate-choice group of the basicConstraints and version
// form corpus. OCSP responses that one delegated responder key signs (ResponderID byKey) and that carry the right delegate
// certificate of that key (good) beside a second certificate of the same key, name and CA, or that carry only such second
// certificates: the second one has a version or basicConstraints form fault, or the right form with another defect
// (signed by another key under the CA name, expired, a wrong extendedKeyUsage or keyUsage, cA TRUE, listed on the responder
// CRL), or both, or is a second right delegate. They are about a TSA, read by the TSA retirement entry (profile sections
// P1.2.7 and P4.3), or about an ordinary target, logged in monitored heads and read by the status history (section 3.3.2).
// Two history rows give one of the two certificates as a caller-supplied responder certificate in place of carrying it, and two
// carry an MTC certificate of the same key whose issuance the stated policy does not prove (its CA cosignature is made by
// another key). Two chain rows run the chain TSA status step on the TSA certificates of the archive-version group with the
// version written as 0 and as 3; those certificates and their CA are copied byte for byte from
// vectors/raw-basic-constraints-form-archive-version.json. Only the named field differs from the right certificate; every
// other TBSCertificate is built in its form and signed by its issuer. Every signature is ML-DSA-87. Every key is generated
// in memory and discarded; only public certificates, policies and records are written. The corpus is generated once and
// frozen.
// Usage: node tools/basic-constraints-form-delegate-choice-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {assessRawMtcIssuance} from '../reference/raw-mtc-issuance.mjs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-delegate-choice.json', root);
const ARCHIVE_VERSION = 'vectors/raw-basic-constraints-form-archive-version.json';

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

// Certificates. The version field is written v3 ([0] 02), as 0, 1 or 3, or omitted; each form has extensions.
const VERSIONS = {v3: hex('a003020102'), w0: hex('a003020100'), w1: hex('a003020101'), w3: hex('a003020103'), omit: Buffer.alloc(0)};
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const EXPIRED = seq(tlv(0x17, Buffer.from('200101000000Z')), tlv(0x17, Buffer.from('250101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions, version = 'v3', validity = VALIDITY) =>
  signed(seq(VERSIONS[version], integer(serial), ALGORITHM, issuer, validity, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const SIGNS = keyUsage(0x80, 7), KU_CERT = keyUsage(0x04, 2), TIME_STAMPING = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')));
const OCSP_SIGNING = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false);
const EKU_TS = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')), false);
const NOCHECK = extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false);
const uri = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'ascii'))));
const RESPONDER_URI = 'https://status.example.test/basic-constraints-form-delegate-choice-responder.crl';
const RESPONDER_CDP = extension('2.5.29.31', seq(seq(uri(RESPONDER_URI))), false);
// basicConstraints values, written as the extnValue's content: 3000 the right one; ca-ff a CA (refused for its role); the
// others are not DER: a cA BOOLEAN of value 01 or 00 (DEFAULT FALSE written), of length 2 or 0, two BOOLEANs, an INTEGER
// before the BOOLEAN, a third field, a pathLenConstraint that is not minimal.
const BC = {right: '3000', ca01: '3003010101', 'ca-ff': '30030101ff', ca00: '3003010100', len2: '30040102ff00', 'bool-empty': '30020100',
  'bool-twice': '30060101ff0101ff', 'int-first': '30060201000101ff', 'extra-field': '30080101ff0201000500', 'pl-nonmin': '30070101ff02020000'};
const bc = form => extension('2.5.29.19', hex(BC[form]));

// The TSA CA, and another CA key under the same name that signs the unsigned certificates.
const cName = name('Basic constraints form delegate-choice CA'), cKey = key(), oKey = key();
const issuer = certify(1, cName, cKey, cName, cKey, CA);

// Times in seconds: the token at T with an accuracy of one second; the OCSP responses produced at S, the responder CRL at
// S + 3600; the TSA revoked with reason 0 at T + 24 days; a delegate listed at T + 5 days.
const T = 1796000000, DAY = 86400, WEEK = 7 * DAY, S = T + 25 * DAY;
const times = {token: T, listed: T + 5 * DAY, tsaRevoked: T + 24 * DAY, status: S, receipt: S + 60, responderCrl: S + 3600,
  known: S + DAY, head: S + DAY, evaluation: S + 2 * DAY};

// The TSA, v3, whose token covers one object.
const POLICY = '1.3.6.1.4.1.55555.3161.38', TST_INFO = oid('1.2.840.113549.1.9.16.1.4');
const covered = Buffer.from('CertConcord synthetic object for the choice among carried delegate certificates of one key\n', 'utf8');
const tsaOwn = key(), TSA_SERIAL = 4301;
const tsaCert = certify(TSA_SERIAL, cName, cKey, name(`Basic constraints form delegate-choice TSA ${TSA_SERIAL}`), tsaOwn,
  [bc('right'), SIGNS, TIME_STAMPING]);
const token = () => {
  const info = seq(integer(1), oid(POLICY), seq(SHA256, octets(sha256(covered))), integer(TSA_SERIAL), time(T), seq(integer(1)));
  const attributes = set(seq(oid('1.2.840.113549.1.9.3'), set(TST_INFO)), seq(oid('1.2.840.113549.1.9.4'), set(octets(sha512(info)))),
    seq(oid('1.2.840.113549.1.9.16.2.47'), set(seq(seq(seq(octets(sha256(tsaCert))))))));
  const signerInfo = seq(integer(1), seq(cName, integer(TSA_SERIAL)), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, tsaOwn.privateKey)));
  return seq(oid('1.2.840.113549.1.7.2'), tlv(0xa0, seq(integer(3), set(SHA512), seq(TST_INFO, tlv(0xa0, octets(info))),
    tlv(0xa0, tsaCert), set(signerInfo))));
};

// Certificates of one delegated responder key (RFC 6960 section 4.2.2.2) per set: set c without id-pkix-ocsp-nocheck and with a
// CRL distribution point (read with a responder CRL), set n with id-pkix-ocsp-nocheck. Each set has one key and one name.
// A variant is [basicConstraints form, version, signing key (ca or other), validity, extendedKeyUsage, keyUsage] and a text.
const VARIANTS = {
  good: [['right'], 'the right delegate'],
  good2: [['right'], 'a second right delegate (another serial)'],
  w0: [['right', 'w0'], 'the version written as 0, with extensions'],
  w1: [['right', 'w1'], 'the version written as 1, with extensions'],
  w3: [['right', 'w3'], 'the version written as 3'],
  omit: [['right', 'omit'], 'the version omitted, with extensions'],
  ca01: [['ca01'], 'basicConstraints 3003010101 (a cA BOOLEAN 01)'],
  ca00: [['ca00'], 'basicConstraints 3003010100 (a cA BOOLEAN 00, the DEFAULT written)'],
  len2: [['len2'], 'basicConstraints 30040102ff00 (a cA BOOLEAN of length 2)'],
  'bool-empty': [['bool-empty'], 'basicConstraints 30020100 (a cA BOOLEAN of length 0)'],
  'bool-twice': [['bool-twice'], 'basicConstraints 30060101ff0101ff (two BOOLEANs)'],
  'int-first': [['int-first'], 'basicConstraints 30060201000101ff (an INTEGER before the BOOLEAN)'],
  'extra-field': [['extra-field'], 'basicConstraints 30080101ff0201000500 (a third field)'],
  'pl-nonmin': [['pl-nonmin'], 'basicConstraints 30070101ff02020000 (a pathLenConstraint that is not minimal)'],
  unsigned: [['right', 'v3', 'other'], 'the right form, signed by another key under the CA name'],
  expired: [['right', 'v3', 'ca', 'expired'], 'the right form, valid from 2020 to 2025'],
  'eku-ts': [['right', 'v3', 'ca', 'valid', 'ts'], 'the right form, extendedKeyUsage timeStamping only'],
  'ku-cert': [['right', 'v3', 'ca', 'valid', 'ocsp', 'cert'], 'the right form, keyUsage keyCertSign only'],
  catrue: [['ca-ff'], 'basicConstraints 30030101ff (cA TRUE)'],
  listed: [['right'], 'the right form, listed on the responder CRL'],
  'ca00-listed': [['ca00'], 'basicConstraints 3003010100, listed on the responder CRL'],
  'w0-listed': [['right', 'w0'], 'the version written as 0, listed on the responder CRL'],
  'ca01-unsigned': [['ca01', 'v3', 'other'], 'basicConstraints 3003010101, signed by another key under the CA name'],
  'ca01-expired': [['ca01', 'v3', 'ca', 'expired'], 'basicConstraints 3003010101, valid from 2020 to 2025']};
const delegateSet = (label, base, extra) => {
  const own = key(), subject = name(`Basic constraints form delegate-choice responder ${label}`);
  const serials = {}, certificates = {};
  let n = base;
  for (const [id, [[form, version = 'v3', by = 'ca', validity = 'valid', eku = 'ocsp', ku = 'sign']]] of Object.entries(VARIANTS)) {
    serials[id] = n++;
    certificates[id] = certify(serials[id], cName, by === 'ca' ? cKey : oKey, subject, own,
      [bc(form), ku === 'sign' ? SIGNS : KU_CERT, eku === 'ocsp' ? OCSP_SIGNING : EKU_TS, ...extra], version,
      validity === 'valid' ? VALIDITY : EXPIRED);
  }
  return {own, subject, serials, certificates};
};
const delegates = {c: delegateSet('c', 300, [RESPONDER_CDP]), n: delegateSet('n', 400, [NOCHECK])};

// MTC certificates of the set n key: a standalone MTC certificate with one CA cosignature row, made by another key than the
// cosigner key of the stated policy, so the policy proves neither; mtc-right has basicConstraints 3000, mtc-ca01 3003010101.
const FIRST = 1n << 48n, LAST = FIRST + 255n, ARC = 'oid/1.3.6.1.4.1.32473.27', CA_ID = hex('81fd591b');
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const mtcCaKey = key(), otherCosignerKey = key();
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const LABEL = Buffer.from('subtree/v1\n\0', 'ascii');
const mtc = (serial, subject, k, extensions) => {
  const index = Number(serial & (FIRST - 1n)), fields = tlv(0xa3, seq(...extensions)), v = VERSIONS.v3;
  const leaf = sha256(hex('00'), hex('00000001'), v, caName, VALIDITY, subject, ALGORITHM, octets(sha256(k.spki)), fields);
  const cosigner = Buffer.from(ARC), origin = Buffer.from(`${ARC}.0.1`);
  const statement = cat(LABEL, Buffer.from([cosigner.length]), cosigner, uint(0, 8), Buffer.from([origin.length]), origin,
    uint(index, 8), uint(index + 1, 8), leaf);
  const signature = sign(null, statement, otherCosignerKey.privateKey);
  const rows = cat(Buffer.from([CA_ID.length]), CA_ID, uint(signature.length, 2), signature);
  return seq(seq(v, integer(serial), MTC_PROOF, caName, VALIDITY, subject, k.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(index, 6), uint(index + 1, 6), uint(0, 2), uint(rows.length, 3), rows)));
};
const MTC_RESPONDER = [SIGNS, OCSP_SIGNING, NOCHECK];
const mtcDelegates = {right: mtc(FIRST + 1n, delegates.n.subject, delegates.n.own, [bc('right'), ...MTC_RESPONDER]),
  ca01: mtc(FIRST + 2n, delegates.n.subject, delegates.n.own, [bc('ca01'), ...MTC_RESPONDER])};
const mtcPolicy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(FIRST), maxSerial: String(LAST),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: mtcCaKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};
const MTC_TEXT = {right: 'an MTC certificate of the key with basicConstraints 3000 whose issuance the policy does not prove',
  ca01: 'an MTC certificate of the key with basicConstraints 3003010101 whose issuance the policy does not prove'};

// A carried or supplied certificate by its short name: a delegate variant of the row's set, or mtc-right or mtc-ca01.
const certificateOf = (s, id) => id.startsWith('mtc-') ? mtcDelegates[id.slice(4)] : delegates[s].certificates[id];
const objectOf = (s, id) => id.startsWith('mtc-') ? `mtc-delegate-${id.slice(4)}` : `delegate-${s}-${id}`;
const textOf = id => id.startsWith('mtc-') ? MTC_TEXT[id.slice(4)] : VARIANTS[id][1];

// OCSP responses that the delegate key of a set signs (ResponderID byKey), carrying the named certificates in order.
const ocsp = (s, serial, status, carried) => {
  const {own} = delegates[s];
  const certId = seq(SHA256, octets(sha256(cName)), octets(sha256(cKey.bits)), integer(serial));
  const data = seq(tlv(0xa2, octets(digest('sha1', own.bits))), time(S), seq(seq(certId, status, time(S), tlv(0xa0, time(S + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(seq(data, ALGORITHM, bits(sign(null, data, own.privateKey)),
    ...(carried.length ? [tlv(0xa0, seq(...carried.map(id => certificateOf(s, id))))] : []))))));
};
// The TSA revoked with reason unspecified (0) after the token; the history target good.
const TSA_REVOKED = tlv(0xa1, time(times.tsaRevoked), tlv(0xa0, enumerated(0))), GOOD = hex('8000');

// Responder CRLs of the CA, issued at S + 3600: listed-X lists certificate X of set c with keyCompromise at T + 5 days.
const responderCrl = serial => signed(seq(integer(1), ALGORITHM, cName, time(times.responderCrl), time(times.responderCrl + WEEK),
  seq(seq(integer(serial), time(times.listed), seq(extension('2.5.29.21', enumerated(1), false)))),
  tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), cKey);

// The history target: an ordinary certificate of the CA.
const HISTORY_TARGET_SERIAL = 7301;
const historyTarget = certify(HISTORY_TARGET_SERIAL, cName, cKey, name('Basic constraints form delegate-choice status target'), key(),
  [bc('right'), SIGNS]);

// The rows: [path, set, carried, expected, supplied responder certificates]. A row's id is dc-PATH-SET- and its carried
// certificates joined by '-' (three joined by '-and-'), with -alone for one; a row with supplied certificates is dc-ext-SET-
// CARRIED-external-SUPPLIED, a row that carries an MTC certificate dc-mtc-SET-good-mtc-FORM.
// Results: retirement `DECISION REASON`; history `HISTORY_FACTS_RESOLVED, first fact ALLOW` or `throws CODE`.
const B = 'BOUNDED_PRE_REVOCATION_CLAIM', TR = 'REJECTED TSA_OCSP_RESPONDER', RR = 'REJECTED RESPONDER_REVOKED', M = 'REJECTED DER_MALFORMED';
const ALLOW = 'HISTORY_FACTS_RESOLVED, first fact ALLOW', AMB = 'throws OCSP_RESPONDER_AMBIGUOUS', HRR = 'throws RESPONDER_REVOKED';
const HM = 'throws DER_MALFORMED';
const rows = [];
const add = (path, s, carried, expected, external = []) => rows.push({path, s, carried, expected, external});
const BESIDE_DROPPED = ['omit', 'ca00', 'len2', 'bool-empty'];
const BESIDE_SAME = ['w1', 'w3', 'bool-twice', 'int-first', 'extra-field', 'pl-nonmin'];
const BESIDE_REFUSED = ['unsigned', 'expired', 'eku-ts', 'ku-cert', 'catrue', 'ca01-unsigned', 'ca01-expired'];
const ALONE = ['omit', 'ca00', 'len2', 'bool-empty', 'w1', 'w3', 'bool-twice', 'int-first', 'extra-field', 'pl-nonmin'];
const FAULTY_PAIRS = [['ca01', 'ca00'], ['w0', 'w1'], ['w0', 'ca01']];
const CA01_PAIRS = ['unsigned', 'expired', 'catrue', 'eku-ts'];
// TSA retirement, OCSP source, the right delegate and a second certificate of its key.
add('ret', 'n', ['good'], B);
for (const x of BESIDE_DROPPED) { add('ret', 'n', ['good', x], B); add('ret', 'n', [x, 'good'], B); }
for (const x of [...BESIDE_SAME, ...BESIDE_REFUSED]) add('ret', 'n', ['good', x], B);
add('ret', 'n', ['good', 'good2'], TR);
add('ret', 'c', ['good', 'listed'], RR);
add('ret', 'c', ['good', 'ca00-listed'], RR);
add('ret', 'c', ['good', 'w0-listed'], RR);
for (const x of ['unsigned', 'catrue']) { add('ret', 'n', ['good', 'ca01', x], B); add('ret', 'n', ['ca01', x, 'good'], B); }
add('ret', 'n', ['good', 'ca01', 'good2'], TR);
// TSA retirement without the right delegate.
for (const x of ALONE) add('ret', 'n', [x], M);
for (const pair of FAULTY_PAIRS) add('ret', 'n', pair, TR);
for (const x of CA01_PAIRS) add('ret', 'n', ['ca01', x], M);
add('ret', 'c', ['ca01', 'listed'], RR);
add('ret', 'c', ['ca00-listed', 'unsigned'], RR);
// Status history, the right delegate and a second certificate of its key.
add('hist', 'n', ['good'], ALLOW);
for (const x of ['omit', 'ca00', 'len2', 'bool-empty', 'bool-twice', 'int-first', 'extra-field', 'pl-nonmin', 'ca01-expired']) {
  add('hist', 'n', ['good', x], ALLOW); add('hist', 'n', [x, 'good'], ALLOW);
}
for (const x of ['w1', 'w3']) add('hist', 'n', ['good', x], ALLOW);
for (const x of ['unsigned', 'expired', 'eku-ts', 'ku-cert', 'catrue', 'good2']) add('hist', 'n', ['good', x], AMB);
add('hist', 'c', ['good', 'listed'], AMB);
add('hist', 'c', ['good', 'ca00-listed'], HRR);
add('hist', 'c', ['good', 'w0-listed'], HRR);
for (const x of ['unsigned', 'good2', 'catrue']) add('hist', 'n', ['good', 'ca01', x], AMB);
// Status history without the right delegate.
for (const x of ALONE) add('hist', 'n', [x], HM);
for (const pair of FAULTY_PAIRS) add('hist', 'n', pair, AMB);
add('hist', 'n', ['ca01', 'unsigned'], 'throws RESPONDER_NOT_DELEGATED');
add('hist', 'n', ['ca01', 'expired'], 'throws OCSP_SIGNER_CERT_TIME');
add('hist', 'n', ['ca01', 'catrue'], 'throws RESPONDER_CA_CONSTRAINT');
add('hist', 'n', ['ca01', 'eku-ts'], 'throws RESPONDER_EKU');
add('hist', 'c', ['ca01', 'listed'], HRR);
add('hist', 'c', ['ca00-listed', 'unsigned'], HRR);
// Status history with a caller-supplied responder certificate of the key, and with a carried MTC certificate of the key.
add('hist', 'n', ['good'], AMB, ['ca01']);
add('hist', 'n', ['ca01'], ALLOW, ['good']);
add('hist', 'n', ['good', 'mtc-ca01'], ALLOW);
add('hist', 'n', ['good', 'mtc-right'], AMB);

const idOf = ({path, s, carried, external}) => {
  if (external.length) return `dc-ext-${s}-${carried.join('-')}-external-${external.join('-')}`;
  if (carried.some(x => x.startsWith('mtc-'))) return `dc-mtc-${s}-${carried.join('-')}`;
  return `dc-${path}-${s}-${carried.length === 1 ? `${carried[0]}-alone` : carried.join(carried.length > 2 ? '-and-' : '-')}`;
};
const listId = carried => carried.join('+');
const listedIn = carried => carried.find(x => x === 'listed' || x.endsWith('-listed'));

const records = {}, heads = {}, responderCrls = {};
for (const {path, s, carried} of rows) {
  if (path === 'ret') records[`ocsp-tsa-${s}-${listId(carried)}`] ??= ocsp(s, TSA_SERIAL, TSA_REVOKED, carried);
  if (path === 'hist') records[`ocsp-target-${s}-${listId(carried)}`] ??= ocsp(s, HISTORY_TARGET_SERIAL, GOOD, carried);
  const listed = listedIn(carried);
  if (s === 'c') {
    if (!listed) throw new Error(`set c row without a listed certificate: ${carried}`);
    responderCrls[`responder-crl-listed-${listed}`] ??= responderCrl(delegates.c.serials[listed]);
  }
}

// Monitored heads (profile section P2.1) with ML-DSA-87 log and monitor keys, one per history record.
const logKey = key(), monitorKey = key(), logId = 'basic-constraints-form-delegate-choice-log', monitorId = 'basic-constraints-form-delegate-choice-monitor';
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

// The chain rows: the archive-version TSA certificates with the version written as 0 and as 3, and their CA, copied.
const archiveVersion = JSON.parse(readFileSync(new URL(ARCHIVE_VERSION, root), 'utf8'));
const copied = {'chain-tsa-issuer': 'tsa-issuer', 'chain-tsa-w0': 'tsa-w0', 'chain-tsa-w3': 'tsa-w3'};
const copiedBytes = Object.fromEntries(Object.entries(copied).map(([id, from]) => {
  const item = archiveVersion.objects[from], bytes = Buffer.from(item.derBase64, 'base64');
  if (bytes.length !== item.bytes || sha256(bytes).toString('hex') !== item.sha256) throw new Error(`copied ${from} does not match its record`);
  return [id, bytes];
}));
const chainTimes = {stamp: archiveVersion.times.stamp};

// Checks of the construction before anything is written: the policy proves neither MTC certificate, and the ids are distinct.
const issuance = der => { try { return assessRawMtcIssuance({certificateDer: der, policy: structuredClone(mtcPolicy)}).decision; } catch (error) { return `throws ${error.code}`; } };
for (const [id, der] of Object.entries(mtcDelegates)) if (issuance(der) === 'ISSUANCE_PROVEN') throw new Error(`mtc ${id} is proven`);

const SET_TEXT = {n: 'set n (id-pkix-ocsp-nocheck, no responder CRL)', c: 'set c (a CRL distribution point and a responder CRL that lists the certificate named listed)'};
const noteOf = ({path, s, carried, external}) => {
  const where = path === 'ret'
    ? `TSA retirement, OCSP source: a response about the TSA (revoked after the token) that the delegate key of ${SET_TEXT[s]} signs`
    : `status history of an ordinary target: one logged response (good) that the delegate key of ${SET_TEXT[s]} signs`;
  const list = carried.map(textOf).join('; then ');
  return `${where}; carried: ${list}${external.length ? `; supplied as a responder certificate: ${external.map(textOf).join('; then ')}` : ''}`;
};
const cases = rows.map(row => {
  const {path, s, carried, expected, external} = row;
  const listed = listedIn(carried);
  return {id: idOf(row), inputs: {path, set: s, carried: carried.map(x => objectOf(s, x)),
    ...(external.length ? {external: external.map(x => objectOf(s, x))} : {}),
    ...(path === 'ret' ? {tsa: 'tsa-v3', record: `ocsp-tsa-${s}-${listId(carried)}`}
      : {record: `ocsp-target-${s}-${listId(carried)}`, head: `head-ocsp-target-${s}-${listId(carried)}`}),
    ...(s === 'c' ? {responderCrl: `responder-crl-listed-${listed}`} : {})}, expected, note: noteOf(row)};
});
for (const form of ['w0', 'w3'])
  cases.push({id: `dc-chain-${form}`, inputs: {path: 'chain', tsa: `chain-tsa-${form}`, issuer: 'chain-tsa-issuer', records: []},
    expected: 'UNREAD_RECORD DER_MALFORMED',
    note: `the chain TSA status step with only the signature timestamp; its TSA certificate (archive-version tsa-${form}) with the version written as ${form.slice(1)}; no record`});
const ids = new Set(cases.map(c => c.id));
if (ids.size !== cases.length) throw new Error('row ids are not distinct');

const used = new Set(rows.flatMap(({s, carried, external}) => [...carried, ...external].map(x => objectOf(s, x))));
const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
const objects = {issuer, covered, 'history-target': historyTarget, 'tsa-v3': tsaCert, 'response-tsa-v3': seq(seq(integer(0)), token()),
  ...Object.fromEntries(Object.entries(delegates).flatMap(([s, d]) => Object.entries(d.certificates).map(([id, der]) => [`delegate-${s}-${id}`, der])
    .filter(([id]) => used.has(id)))),
  ...Object.fromEntries(Object.entries(mtcDelegates).map(([id, der]) => [`mtc-delegate-${id}`, der])),
  ...responderCrls, ...records, ...copiedBytes};
writeFileSync(OUTPUT, `${JSON.stringify({format: 'basic-constraints-form-delegate-choice-v1',
  sourceId: 'basic-constraints-form-delegate-choice-source', policyOid: POLICY, maxAccuracyMicros: 2000000,
  responderCrlDistributionPoint: RESPONDER_URI, compromiseMode: 'use-invalidity-date', times, chainTimes, mtcPolicy,
  history: {publicationPolicy: {logId, monitorId, logPublicKeySpkiBase64: logKey.spki.toString('base64'),
    monitorPublicKeySpkiBase64: monitorKey.spki.toString('base64')}, heads},
  copied: Object.fromEntries(Object.entries(copied).map(([id, from]) => [id, {vector: ARCHIVE_VERSION, object: from}])),
  rows: cases.length, objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, item(bytes)])), cases}, null, 2)}\n`);
