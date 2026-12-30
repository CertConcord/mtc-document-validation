// Writes vectors/raw-name-constraints-delegates.json: a delegated responder whose link to its CA has a name constraints fault (RFC
// 5280 section 4.2.1.10), read by TSA retirement over OCSP, by the archive TSA status step and, for the certificate of a TSA, by the
// direct status entry. One CA excludes a directoryName and a dNSName. The delegate certificates of one key are clean; existing and existing2, whose subject cannot be compared with the
// directoryName; new and new2, with a dNSName outside the name syntax; seven, with an octet above 0x7f in a dNSName; both, with one in a dNSName that the CA excludes; version, with
// its version written 0; ca, with a cA that is not a DER BOOLEAN; and new-noeku and seven-noeku, without id-kp-OCSPSigning. Those of a second key have no id-pkix-ocsp-nocheck and are
// read with a CRL of the CA. The responses carry one, two or three of them, in several orders; a certificate of a third key, which signs no
// response, is carried beside a clean one.
// A response is stored as its BasicOCSPResponse without certs, which its signature does not cover (RFC 6960 section 4.2.1); the
// runner adds the certificates that a row names.
// Every signature is ML-DSA-87, and those of a second CA with the same constraints and of its delegates (L, and Lc without
// id-pkix-ocsp-nocheck; R, issued by the new key of that CA) are slh-dsa-sha2-192s; other-slh-short has a key of 47 octets; every key is a fresh in-memory key and is discarded, and only public objects are written.
// Each row carries `expected`, its result. The generator runs every row on the reference it is run with and writes the corpus only
// when every one gives its result. The corpus is generated once and frozen.
// Usage: node tools/name-constraints-delegates-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {results} from '../reference/name-constraints-delegates-run.mjs';

const OUTPUT = process.argv[2] ?? new URL('../vectors/raw-name-constraints-delegates.json', import.meta.url);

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
const digest = (algorithm, ...parts) => createHash(algorithm).update(cat(...parts)).digest();
const sha256 = (...parts) => digest('sha256', ...parts), sha512 = (...parts) => digest('sha512', ...parts);
const shaHex = bytes => sha256(bytes).toString('hex');
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1')), SHA512 = seq(oid('2.16.840.1.101.3.4.2.3'));
const stampText = seconds => `${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const time = seconds => tlv(0x18, Buffer.from(stampText(seconds)));
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const SLH_ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.22'));
const slhKey = () => {
  const keys = generateKeyPairSync('slh-dsa-sha2-192s'), spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-48), algorithm: SLH_ALGORITHM};
};
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, k.algorithm ?? ALGORITHM, bits(sign(null, tbs, k.privateKey)));
const V3 = tlv(0xa0, integer(2)), V1_WRITTEN = tlv(0xa0, integer(0));
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const teletex = bytes => seq(set(seq(oid('2.5.4.3'), tlv(0x14, bytes))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions, version = V3) =>
  signed(seq(version, integer(serial), issuerKey.algorithm ?? ALGORITHM, issuer, VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const SIGNS = keyUsage(0x80, 7), RIGHT = extension('2.5.29.19', hex('3000'));
const TIME_STAMPING = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')));
const OCSP_SIGNING = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false);
const NOCHECK = extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false);
const dnsName = text => tlv(0x82, Buffer.from(text, 'latin1'));
const san = text => extension('2.5.29.17', seq(dnsName(text)), false);
const TELETEX = teletex(hex('48e97374'));
const NAME_CONSTRAINTS = extension('2.5.29.30', seq(tlv(0xa1, seq(tlv(0xa4, name('Evil target'))), seq(dnsName('example.com')))));
const NO_REV_AVAIL = extension('2.5.29.56', hex('0500'), false);
const RESPONDER_URI = 'https://status.example.test/nc-delegates-responder.crl';
const RESPONDER_CDP = extension('2.5.29.31', seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(RESPONDER_URI, 'ascii')))))), false);

// The token at T; the responses produced at S; a revocation of the TSA after the token at T + 24 days.
const T = 1796000000, DAY = 86400, WEEK = 7 * DAY, S = T + 25 * DAY, REVOKED = T + 24 * DAY;
const POLICY = '1.3.6.1.4.1.55555.3161.43', TST_INFO = oid('1.2.840.113549.1.9.16.1.4');

const obj = {};
const put = (id, bytes) => { if (obj[id]) throw new Error(`object ${id} twice`); obj[id] = bytes; return id; };
const covered = put('covered', Buffer.from('CertConcord synthetic object for the name constraints delegates corpus\n', 'utf8'));

let serial = 6101;
const caKey = key(), caName = name('Name constraints delegates CA');
const ca = put('ca', certify(serial++, caName, caKey, caName, caKey, [...CA, NAME_CONSTRAINTS]));
const ML = {key: caKey, name: caName, ca}, SLH = {key: slhKey(), name: name('Name constraints delegates SLH-DSA CA')};
SLH.ca = put('ca-slh', certify(serial++, SLH.name, SLH.key, SLH.name, SLH.key, [...CA, NAME_CONSTRAINTS]));
const FORMS = {clean: {}, existing: {subject: TELETEX}, existing2: {subject: TELETEX}, new: {san: 'www.example.com.'},
  new2: {san: 'www2.example.com.'}, seven: {san: 'w\x80w.other.org'}, both: {san: 'w\x80w.example.com'}, version: {version: V1_WRITTEN},
  ca: {basic: extension('2.5.29.19', hex('3003010101'))}, 'new-noeku': {san: 'www.example.com.', eku: false},
  'seven-noeku': {san: 'w\x80w.other.org', eku: false}};
const KEYS = {K: key(), Kc: key(), other: key(), L: slhKey(), Lc: slhKey(), R: slhKey()}, serials = {};
KEYS.short = {spki: seq(SLH_ALGORITHM, bits(KEYS.L.bits.subarray(0, 47)))};
// The new key of the SLH-DSA CA after a rollover, whose certificate the caller admits.
const NEW = {key: slhKey(), name: SLH.name};
NEW.ca = put('signer-slh', certify(serial++, NEW.name, NEW.key, NEW.name, NEW.key, CA));
const delegate = (of, form, id, extra) => {
  const f = FORMS[form];
  serials[id] = serial;
  const by = of === 'R' ? NEW : of.startsWith('L') || of === 'short' ? SLH : ML;
  put(id, certify(serial++, by.name, by.key, f.subject ?? name('Name constraints delegates responder'), KEYS[of],
    [f.basic ?? RIGHT, SIGNS, ...(f.eku === false ? [] : [OCSP_SIGNING]), ...extra, ...(f.san ? [san(f.san)] : [])], f.version));
};
for (const form of Object.keys(FORMS)) delegate('K', form, `K-${form}`, [NOCHECK]);
for (const form of ['clean', 'existing', 'new', 'version', 'seven']) delegate('Kc', form, `Kc-${form}`, [RESPONDER_CDP]);
for (const form of ['clean', 'existing', 'new']) delegate('Kc', form, `Kc-${form}-norev`, [RESPONDER_CDP, NO_REV_AVAIL]);

for (const form of ['clean', 'seven', 'version']) delegate('short', form, `other-slh-short-${form}`, [NOCHECK]);
for (const form of ['version', 'ca']) delegate('L', form, `L-${form}`, [NOCHECK]);
for (const form of ['clean', 'version']) delegate('R', form, `R-${form}`, [NOCHECK]);
for (const form of ['clean', 'seven']) {
  delegate('L', form, `L-${form}`, [NOCHECK]);
  delegate('Lc', form, `Lc-${form}`, [RESPONDER_CDP]);
}
delegate('other', 'seven', 'other-seven', [NOCHECK]);
delegate('other', 'new', 'other-new', [NOCHECK]);

// The TSAs: clean, with a subject that cannot be compared, and with its version written 0; each with one token.
const TSAS = {};
for (const [id, subject, version] of [['clean'], ['existing', TELETEX], ['version', undefined, V1_WRITTEN], ['slh']]) {
  const own = key(), s = serial++, by = id === 'slh' ? SLH : ML;
  const der = certify(s, by.name, by.key, subject ?? name(`Name constraints delegates TSA ${id}`), own, [RIGHT, SIGNS, TIME_STAMPING], version);
  const info = seq(integer(1), oid(POLICY), seq(SHA256, octets(sha256(obj[covered]))), integer(s), time(T), seq(integer(1)));
  const attributes = set(seq(oid('1.2.840.113549.1.9.3'), set(TST_INFO)), seq(oid('1.2.840.113549.1.9.4'), set(octets(sha512(info)))),
    seq(oid('1.2.840.113549.1.9.16.2.47'), set(seq(seq(seq(octets(sha256(der))))))));
  const signerInfo = seq(integer(1), seq(by.name, integer(s)), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, own.privateKey)));
  const token = seq(oid('1.2.840.113549.1.7.2'), tlv(0xa0, seq(integer(3), set(SHA512), seq(TST_INFO, tlv(0xa0, octets(info))),
    tlv(0xa0, der), set(signerInfo))));
  TSAS[id] = {by, serial: s, tsa: put(`tsa-${id}`, der), response: put(`tsa-${id}-token`, seq(seq(integer(0)), token))};
}

// The statements about the TSA, each with the result of retirement and of the archive status step for a clean delegate.
const STATEMENTS = {
  good: {retire: 'INDETERMINATE TSA_CRL_NO_TARGET_REVOCATION', archive: 'NOT_REVOKED_IN_EVIDENCE supported'},
  compromise: {at: REVOKED, reason: 1, retire: 'REJECTED TSA_KEY_COMPROMISE', archive: 'COMPROMISED INDETERMINATE ARCHIVE_TSA_COMPROMISED'},
  before: {at: T - DAY, reason: 0, retire: 'REJECTED TSA_TOKEN_NOT_BEFORE_REVOCATION', archive: 'REVOKED REJECTED ARCHIVE_TSA_REVOKED'},
  after: {at: REVOKED, reason: 0, retire: 'BOUNDED_PRE_REVOCATION_CLAIM', archive: 'REVOKED_AFTER supported'},
  noreason: {at: REVOKED, retire: 'REJECTED TSA_CRL_REASON_MISSING'},
  // The reason in RevokedInfo and another one in singleExtensions.
  conflict: {at: REVOKED, reason: 0, stated: 4, retire: 'REJECTED OCSP_REASON_CONFLICT'},
  hold: {at: REVOKED, reason: 6, retire: 'INDETERMINATE TSA_CRL_CERTIFICATE_ON_HOLD'},
  // The month of thisUpdate is 13.
  broken: {thisUpdate: tlv(0x18, Buffer.from('20261301000000Z')), retire: 'REJECTED DER_MALFORMED'}};
const responseId = (tsa, statement, of, byName = false) => {
  const id = `ocsp-${tsa}-${statement}-${of}${byName ? '-by-name' : ''}`;
  if (obj[id]) return id;
  const s = STATEMENTS[statement], k = KEYS[of];
  const {by} = TSAS[tsa], certId = seq(SHA256, octets(sha256(by.name)), octets(sha256(by.key.bits)), integer(TSAS[tsa].serial));
  const stated = s.stated === undefined ? [] : [tlv(0xa1, seq(extension('2.5.29.21', enumerated(s.stated), false)))];
  const status = s.at === undefined ? hex('8000')
    : tlv(0xa1, time(s.at), ...(s.reason === undefined ? [] : [tlv(0xa0, enumerated(s.reason))]));
  // The responder is named by its key, or by its name (RFC 6960 section 4.2.1).
  const data = seq(byName ? tlv(0xa1, name('Name constraints delegates responder')) : tlv(0xa2, octets(digest('sha1', k.bits))), time(S), seq(seq(certId, status, s.thisUpdate ?? time(S), tlv(0xa0, time(S + WEEK)), ...stated)));
  return put(id, seq(data, k.algorithm ?? ALGORITHM, bits(sign(null, data, k.privateKey))));
};
// CRLs of the CA for the delegates of the second key: listing another certificate, or one of them.
const crlId = (listed, reason) => {
  const id = listed ? `crl-${listed}-${reason === 6 ? 'hold' : 'compromise'}` : 'crl-other';
  const by = listed?.startsWith('Lc-') ? SLH : ML;
  return obj[id] ? id : put(id, signed(seq(integer(1), by.key.algorithm ?? ALGORITHM, by.name, time(S + 3600), time(S + 3600 + WEEK),
    seq(seq(integer(listed ? serials[listed] : 99999), time(T + 5 * DAY), seq(extension('2.5.29.21', enumerated(reason ?? 1), false)))),
    tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), by.key));
};

const cases = [];
const row = (entry, group, tsa, of, forms, statement, crl, expected) => cases.push({
  id: `${entry} ${group}: TSA ${tsa}, ${of} ${forms.join(' + ')}, ${statement}${crl ? `, ${crl}` : ''}`, entry, tsa: TSAS[tsa].tsa,
  token: TSAS[tsa].response, record: responseId(tsa, statement, of, forms[0].startsWith('other-') || forms[1]?.startsWith('other-')), carried: forms.map(f => f.startsWith('other-') || f.startsWith('Kc-') ? f : `${of}-${f}`), ...(crl ? {responderCrl: crl} : {}), expected});

// Retirement. The results that refuse for the revocation stand for a delegate with a name form fault; every other one is
// TSA_OCSP_RESPONDER. An octet above 0x7f is DER_MALFORMED whatever the response states.
const RESPONDER = 'REJECTED TSA_OCSP_RESPONDER', DER = 'REJECTED DER_MALFORMED';
const STANDS = ['compromise', 'before', 'noreason'];
const ofClean = s => STATEMENTS[s].retire, ofHeld = s => STANDS.includes(s) ? ofClean(s) : RESPONDER;
const FOUR = ['good', 'compromise', 'before', 'after'], THREE = ['good', 'compromise', 'after'];
const retire = (group, tsa, of, forms, statement, crl, expected) => row('retire', group, tsa, of, forms, statement, crl, expected);
for (const [form, result] of [['clean', ofClean], ['existing', ofHeld], ['new', ofHeld], ['seven', () => DER]])
  for (const s of Object.keys(STATEMENTS)) retire('one', 'clean', 'K', [form], s, null, result(s));
// The delegate's own status comes first: revoked, RESPONDER_REVOKED; on hold or with noRevAvail, the response states nothing.
for (const form of ['clean', 'existing', 'new']) for (const s of ['good', 'compromise']) {
  const clean = form === 'clean', id = `Kc-${form}`;
  retire('status', 'clean', 'Kc', [form], s, crlId(null), clean ? ofClean(s) : ofHeld(s));
  retire('status', 'clean', 'Kc', [form], s, crlId(id, 1), 'REJECTED RESPONDER_REVOKED');
  retire('status', 'clean', 'Kc', [form], s, crlId(id, 6), clean ? 'INDETERMINATE RESPONDER_HELD' : RESPONDER);
  retire('status', 'clean', 'Kc', [`${form}-norev`], s, crlId(null), clean ? 'REJECTED RESPONDER_NO_REVOCATION_CONFLICT' : RESPONDER);
}
// An octet above 0x7f: only the delegate's proven revocation comes before DER_MALFORMED.
for (const s of ['good', 'compromise']) for (const [crl, result] of [[crlId(null), DER], [crlId('Kc-seven', 1), 'REJECTED RESPONDER_REVOKED'],
  [crlId('Kc-seven', 6), DER]]) retire('status', 'clean', 'Kc', ['seven'], s, crl, result);
// Two certificates of one key. One with a version or cA fault takes no part beside another; then one with a name form fault takes
// no part beside a clean one. Two with a name form fault, or a clean one and one with an octet above 0x7f, leave no single delegate.
const both = pairs => pairs.flatMap(([a, b]) => [[a, b], [b, a]]);
for (const forms of both([['existing', 'clean'], ['new', 'clean']])) for (const s of FOUR) retire('two', 'clean', 'K', forms, s, null, ofClean(s));
for (const forms of [['existing', 'existing2'], ['new', 'new2'], ...both([['existing', 'new'], ['seven', 'clean']])])
  for (const s of FOUR) retire('two', 'clean', 'K', forms, s, null, RESPONDER);
for (const form of ['version', 'ca']) for (const [other, result] of [['new', ofHeld], ['existing', ofHeld], ['seven', () => DER]])
  for (const forms of both([[form, other]])) for (const s of FOUR) retire('two', 'clean', 'K', forms, s, null, result(s));
for (const forms of both([['seven', 'existing']])) for (const s of FOUR) retire('two', 'clean', 'K', forms, s, null, RESPONDER);
// One with an octet above 0x7f and the responder's name whose key does not verify the response is no signer.
const BESIDE = both([['clean', 'other-seven']]);
for (const forms of BESIDE) for (const s of FOUR) retire('two', 'clean', 'K', forms, s, null, ofClean(s));
// The TSA has a fault too: a key compromise stands; the TSA's DER_MALFORMED comes before the delegate's fault, and that before the
// TSA's name form fault.
for (const [tsa, form, code] of [['existing', 'clean', 'UNSUPPORTED TIMESTAMP_TSA_NAME_FORM_UNSUPPORTED'], ['existing', 'existing', RESPONDER],
  ['existing', 'new', RESPONDER], ['version', 'clean', DER], ['version', 'existing', DER], ['version', 'new', DER]])
  for (const s of THREE) retire('tsa', tsa, 'K', [form], s, null, s === 'compromise' ? ofClean(s) : code);
// So does the refusal of a choice with such a delegate.
for (const [forms, result] of [[['new', 'new2'], RESPONDER], [['seven'], DER], ...both([['seven', 'clean'], ['new', 'seven']]).map(f => [f, RESPONDER])])
  for (const s of THREE) retire('tsa', 'existing', 'K', forms, s, null, result);
for (const forms of both([['seven', 'clean']])) for (const s of THREE) for (const f of forms) {
  retire('tsa', 'existing', 'Kc', forms, s, crlId(`Kc-${f}`, 1), 'REJECTED RESPONDER_REVOKED');
  retire('tsa', 'existing', 'Kc', forms, s, crlId(`Kc-${f}`, 6), RESPONDER);
}
// The refusal of a delegate without a fault, alone or beside one that takes no part, does not come before the TSA's fault.
for (const forms of [['clean'], ...both([['new', 'clean']])]) for (const s of THREE) for (const f of forms)
  retire('tsa', 'existing', 'Kc', forms, s, crlId(`Kc-${f}`, 1), 'UNSUPPORTED TIMESTAMP_TSA_NAME_FORM_UNSUPPORTED');
// A certificate that did not sign the response has no part in the refusal.
for (const s of THREE) for (const other of ['Kc-new', 'other-new'])
  retire('tsa', 'existing', 'K', [other], s, null, 'UNSUPPORTED TIMESTAMP_TSA_NAME_FORM_UNSUPPORTED');
// Three certificates: the version or cA fault first, then the name constraints faults.
const turns = ([a, b, c]) => [[a, b, c], [b, c, a], [c, a, b]];
for (const forms of turns(['version', 'new', 'new2'])) for (const s of THREE) retire('three', 'clean', 'K', forms, s, null, RESPONDER);
for (const forms of turns(['version', 'new', 'clean'])) for (const s of THREE) retire('three', 'clean', 'K', forms, s, null, ofClean(s));
// A certificate without id-kp-OCSPSigning: its link is read first, so an octet above 0x7f there leaves no single delegate.
for (const [form, result] of [['new-noeku', ofClean], ['seven-noeku', () => RESPONDER]])
  for (const forms of both([[form, 'clean']])) for (const s of THREE) retire('two', 'clean', 'K', forms, s, null, result(s));
// Two with a name form fault, of which the CRL lists one: the result of the key's status.
for (const forms of both([['existing', 'new']])) for (const s of THREE) {
  retire('listed', 'clean', 'Kc', forms, s, crlId('Kc-existing', 1), 'REJECTED RESPONDER_REVOKED');
  retire('listed', 'clean', 'Kc', forms, s, crlId('Kc-existing', 6), RESPONDER);
}
// The responder CRL is compared with every carried certificate, those that take no part included.
for (const form of ['existing', 'new', 'version']) for (const forms of both([[form, 'clean']])) for (const s of THREE) {
  retire('listed', 'clean', 'Kc', forms, s, crlId(`Kc-${form}`, 1), 'REJECTED RESPONDER_REVOKED');
  retire('listed', 'clean', 'Kc', forms, s, crlId(`Kc-${form}`, 6), 'INDETERMINATE RESPONDER_HELD');
  retire('listed', 'clean', 'Kc', forms, s, crlId(null), ofClean(s));
}

// An SLH-DSA CA whose delegates hold SLH-DSA keys: the same rules.
for (const s of FOUR) {
  retire('slh-dsa', 'slh', 'L', ['clean'], s, null, ofClean(s));
  retire('slh-dsa', 'slh', 'L', ['seven'], s, null, DER);
  for (const forms of both([['seven', 'clean']])) retire('slh-dsa', 'slh', 'L', forms, s, null, RESPONDER);
  retire('slh-dsa', 'slh', 'Lc', ['seven'], s, crlId('Lc-seven', 1), 'REJECTED RESPONDER_REVOKED');
  for (const form of ['version', 'ca']) {
    retire('slh-dsa', 'slh', 'L', [form], s, null, DER);
    for (const forms of both([[form, 'clean']])) retire('slh-dsa', 'slh', 'L', forms, s, null, ofClean(s));
  }
  // A key that cannot be read signs nothing.
  for (const form of ['other-slh-short-clean', 'other-slh-short-seven', 'other-slh-short-version']) {
    retire('slh-dsa', 'slh', 'L', [form], s, null, RESPONDER);
    for (const forms of both([[form, 'clean']])) retire('slh-dsa', 'slh', 'L', forms, s, null, ofClean(s));
  }
  // Issued by the admitted new key of the CA, whose certificate carries no name constraints.
  for (const [forms, result] of [[['clean'], ofClean(s)], [['version'], DER], ...both([['version', 'clean']]).map(f => [f, ofClean(s)])]) {
    retire('rollover', 'slh', 'R', forms, s, null, result);
    cases.at(-1).signer = 'signer-slh';
  }
  // An octet above 0x7f in a name that the CA excludes too.
  retire('one', 'clean', 'K', ['both'], s, null, DER);
  for (const forms of both([['both', 'clean']])) retire('two', 'clean', 'K', forms, s, null, RESPONDER);
}
// Two different reasons refuse the response, also for a TSA with a name form fault.
retire('tsa', 'existing', 'K', ['clean'], 'conflict', null, 'REJECTED OCSP_REASON_CONFLICT');
retire('tsa', 'version', 'K', ['clean'], 'conflict', null, DER);

// The direct status of the certificate of a TSA through one delegate. An octet above 0x7f in the delegate's link comes before the
// name form fault of the certificate, and two different reasons refuse the response whichever of the two has such a fault.
const direct = (tsa, form, statement, expected) => row('status', 'one', tsa, 'K', [form], statement, null, expected);
const TARGET_FORM = 'UNSUPPORTED ISSUER_NAME_FORM_UNSUPPORTED', CONFLICT = 'REJECTED OCSP_REASON_CONFLICT';
for (const tsa of ['clean', 'existing']) for (const form of ['clean', 'new', 'seven', 'both']) {
  const octet = ['seven', 'both'].includes(form);
  direct(tsa, form, 'good', octet ? DER : tsa === 'existing' ? TARGET_FORM : form === 'new' ? 'UNSUPPORTED RESPONDER_NAME_FORM_UNSUPPORTED' : 'GOOD');
  direct(tsa, form, 'after', octet ? DER : 'REVOKED');
  direct(tsa, form, 'conflict', octet ? DER : CONFLICT);
}
// A version fault of the certificate comes before two different reasons, and a revocation with one reason before it.
direct('version', 'clean', 'conflict', DER);
direct('version', 'clean', 'after', 'REVOKED');

// The archive status step: beside a clean certificate one with any name constraints fault takes no part; alone, an existing name
// form leaves the response unread, and the other faults are read.
const archive = (group, of, forms, statement, crl, expected = STATEMENTS[statement].archive) =>
  row('archive', group, 'clean', of, forms, statement, crl, expected);
const UNREAD = 'UNREAD_RECORD INDETERMINATE RESPONDER_NAME_FORM_UNSUPPORTED', NO_SINGLE = 'UNREAD_RECORD INDETERMINATE TSA_OCSP_RESPONDER';
for (const forms of [['clean'], ['new'], ['seven'], ['version'], ['ca'], ...both([['existing', 'clean'], ['new', 'clean'], ['seven', 'clean'],
  ['version', 'clean'], ['ca', 'clean'], ['existing', 'new'], ['seven', 'existing'], ['version', 'new'], ['version', 'seven'],
  ['version', 'existing'], ['ca', 'new'], ['ca', 'seven'], ['ca', 'existing']])])
  for (const s of FOUR) archive(forms.length === 1 ? 'one' : 'two', 'K', forms, s, null);
for (const s of FOUR) {
  archive('one', 'K', ['existing'], s, null, UNREAD);
  archive('two', 'K', ['existing', 'existing2'], s, null, UNREAD);
  archive('two', 'K', ['new', 'new2'], s, null, NO_SINGLE);
  for (const forms of BESIDE) archive('two', 'K', forms, s, null);
}
for (const s of THREE) {
  for (const forms of turns(['version', 'new', 'new2'])) archive('three', 'K', forms, s, null, NO_SINGLE);
  for (const forms of turns(['version', 'new', 'clean'])) archive('three', 'K', forms, s, null);
  for (const form of ['new-noeku', 'seven-noeku']) for (const forms of both([[form, 'clean']])) archive('two', 'K', forms, s, null);
}
// The delegate's status is read for the certificate in use only: a CRL that lists the other one does not change the result.
for (const form of ['existing', 'new', 'version']) for (const forms of both([[form, 'clean']])) for (const s of FOUR)
  for (const crl of [crlId(`Kc-${form}`, 1), crlId(`Kc-${form}`, 6), crlId(null)]) archive('listed', 'Kc', forms, s, crl);
for (const s of THREE) for (const reason of [1, 6])
  archive('listed', 'Kc', ['clean'], s, crlId('Kc-clean', reason), STATEMENTS.good.archive);

const corpus = {format: 'name-constraints-delegates-v1',
  description: 'Delegated responders with a name constraints fault of their link (RFC 5280 section 4.2.1.10), read by TSA retirement over ' +
    'OCSP, by the archive TSA status step and by the direct status entry; ML-DSA-87 and SLH-DSA objects only.',
  sourceId: 'nc-delegates-source', issuers: {[TSAS.slh.tsa]: SLH.ca}, issuer: ca, covered, policyOid: POLICY, maxAccuracyMicros: 2000000, tokenAt: T, receiptAt: S + 60,
  knownAt: S + DAY, responderCrlDistributionPoint: RESPONDER_URI, rows: cases.length,
  objects: Object.fromEntries(Object.entries(obj).map(([id, bytes]) => [id, {bytes: bytes.length, sha256: shaHex(bytes),
    derBase64: bytes.toString('base64')}])), cases};
const wrong = results(corpus).map((r, i) => [r.id, cases[i].expected, r.actual]).filter(([, want, got]) => want !== got);
if (wrong.length) {
  for (const [id, want, got] of wrong) console.log(`${id}: stated ${want}, measured ${got}`);
  throw new Error(`${wrong.length} rows differ`);
}
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
console.log(`${cases.length} rows, ${Object.keys(obj).length} objects`);
