// Writes vectors/raw-tsa-several-revocations.json: CRLs that state the revocation of one TSA certificate more than once, by a listed
// entry, by revokedGroups and toBeRevoked groups (ITU-T X.509 (10/2019) sections 9.5.2.6 and 9.5.2.7), or by a base and a delta CRL,
// and two complete CRLs of different times about it,
// with tokens and an evidence record (profile sections P1.2.9, P4.3 and P6.3), and good responses about certificates with noRevAvail
// from a responder whose key was compromised later (section P1.2.7). Every signature is ML-DSA-87. Every key is generated in memory
// and discarded; only public certificates and records are written. The corpus is generated once and frozen.
// Usage: node tools/tsa-several-revocations-corpus.mjs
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
const uint = (value, width) => hex(BigInt(value).toString(16).padStart(2 * width, '0'));
const enumerated = value => tlv(0x0a, Buffer.from([value]));
const sha256 = (...parts) => createHash('sha256').update(cat(...parts)).digest();
const sha512 = (...parts) => createHash('sha512').update(cat(...parts)).digest();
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

// Certificates
const VERSION = tlv(0xa0, integer(2));
const until = text => seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from(text)));
const VALIDITY = until('360101000000Z');
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions, validity = VALIDITY) => signed(seq(VERSION, integer(serial), ALGORITHM, issuer,
  validity, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);
const uri = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'ascii'))));
const RESPONDER_URI = 'https://status.example.test/tsa-several-revocations-responder.crl';
// A delegated responder (RFC 6960 section 4.2.2.2) that names a CRL distribution point and has no id-pkix-ocsp-nocheck.
const LEAF = extension('2.5.29.19', seq()), SIGNS = keyUsage(0x80, 7);
const RESPONDER = [LEAF, SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false), extension('2.5.29.31', seq(seq(uri(RESPONDER_URI))), false)];

// Times in seconds: the token at T with an accuracy of one second, the CRLs at N, and the times a statement can have.
const T = 1796000000, DAY = 86400, WEEK = 7 * DAY, N = T + 25 * DAY;
const TIMES = {'before-token': T - DAY, overlap: T + 1, early: T + 5 * DAY, late: T + 24 * DAY, undated: null, 'day-1': N + DAY, 'day-2': N + 2 * DAY,
  'day-3': N + 3 * DAY, 'next-update': N + WEEK, 'after-next-update': N + WEEK + 1};
const REASONS = {'no-reason': null, 'key-compromise': 1, 'ca-compromise': 2, superseded: 4, cessation: 5, hold: 6, removed: 8, 'privilege-withdrawn': 9};

// The TSAs under one CA: m names no distribution point; d names one and a freshestCRL.
const URI = 'https://status.example.test/tsa-several-revocations.crl', DELTA_URI = 'https://status.example.test/tsa-several-revocations-delta.crl';
const cName = name('Several revocations CA'), cKey = key(), issuer = certify(1, cName, cKey, cName, cKey, CA);
const tsa = (serial, extensions = []) => {
  const own = key();
  return {serial, own, certificate: certify(serial, cName, cKey, name(`Several revocations TSA ${serial}`), own,
    [LEAF, SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8'))), ...extensions])};
};
const tsas = {m: tsa(3501), d: tsa(3502, [extension('2.5.29.31', seq(seq(uri(URI))), false), extension('2.5.29.46', seq(seq(uri(DELTA_URI))), false)])};
const POLICY = '1.3.6.1.4.1.55555.3161.35', TST_INFO = oid('1.2.840.113549.1.9.16.1.4');
const covered = Buffer.from('CertConcord synthetic object with several revocations of its TSA\n', 'utf8');
const token = ({serial, own, certificate}) => {
  const info = seq(integer(1), oid(POLICY), seq(SHA256, octets(sha256(covered))), integer(serial), time(T), seq(integer(1)));
  const attributes = set(seq(oid('1.2.840.113549.1.9.3'), set(TST_INFO)), seq(oid('1.2.840.113549.1.9.4'), set(octets(sha512(info)))),
    seq(oid('1.2.840.113549.1.9.16.2.47'), set(seq(seq(seq(octets(sha256(certificate))))))));
  const signerInfo = seq(integer(1), seq(cName, integer(serial)), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM, octets(sign(null, attributes, own.privateKey)));
  return seq(oid('1.2.840.113549.1.7.2'), tlv(0xa0, seq(integer(3), set(SHA512), seq(TST_INFO, tlv(0xa0, octets(info))), tlv(0xa0, certificate), set(signerInfo))));
};
const tokens = {m: token(tsas.m), d: token(tsas.d)};

// CRLs. A statement is [reason, time, {serial, issuer, invalidity}]. ANOTHER is no serial number of the corpus.
const ANOTHER = 9999, OTHER_NAME = name('Several revocations other CA');
const reasonCode = reason => REASONS[reason] === null ? [] : [tlv(0xa1, enumerated(REASONS[reason]))];
const issuedBy = value => value === undefined ? [] : [tlv(0xa0, tlv(0xa4, value))];
const two = value => Buffer.from([value >> 8, value & 255]);
const entryOf = own => ([reason, at, {serial = own, invalidity} = {}]) => {
  const list = [...(REASONS[reason] === null ? [] : [extension('2.5.29.21', enumerated(REASONS[reason]), false)]),
    ...(invalidity === undefined ? [] : [extension('2.5.29.24', time(TIMES[invalidity]), false)])];
  return seq(integer(serial), time(TIMES[at]), ...(list.length ? [seq(...list)] : []));
};
// A revokedGroups range holds startingNumber and not endingNumber.
const revokedGroup = own => ([reason, at, {serial = own, issuer: of} = {}]) => seq(...issuedBy(of), ...reasonCode(reason),
  ...(TIMES[at] === null ? [] : [tlv(0x82, Buffer.from(stampText(TIMES[at])))]), tlv(0xa3, seq(tlv(0x80, two(serial)), tlv(0x81, two(serial + 1)))));
const toBeRevokedGroup = own => ([reason, at, {serial = own, issuer: of} = {}]) => seq(...issuedBy(of), ...reasonCode(reason), time(TIMES[at]), tlv(0xa0, integer(serial)));
const crl = ({entries = [], groups = [], toBe = []}, {serial = tsas.m.serial, issued = N, number = 1, base} = {}, t = {issuerName: cName, issuerKey: cKey}) => signed(seq(integer(1), ALGORITHM,
  t.issuerName, time(issued), time(issued + WEEK), ...(entries.length ? [seq(...entries.map(entryOf(serial)))] : []),
  tlv(0xa0, seq(extension('2.5.29.20', integer(number), false), ...(base === undefined ? [] : [extension('2.5.29.27', integer(base))]),
    ...(toBe.length ? [extension('2.5.29.58', seq(...toBe.map(toBeRevokedGroup(serial))), false)] : []),
    ...(groups.length ? [extension('2.5.29.59', seq(...groups.map(revokedGroup(serial))))] : [])))), t.issuerKey);
const both = (id, kind, first, second) => [[id, {[kind]: [first, second]}], [`${id}-reversed`, {[kind]: [second, first]}]];
const COMPARED = ['key-compromise', 'no-reason', 'privilege-withdrawn', 'hold', 'superseded'];
const pairs = COMPARED.flatMap(a => COMPARED.filter(b => b !== a).map(b => [a, b]));
const three = (kind, at) => ['first', 'middle', 'last'].map((id, k) => [`${kind === 'groups' ? 'groups' : 'to-be'}-three-key-compromise-${id}`,
  {[kind]: at.map((when, i) => [i === k ? 'key-compromise' : i ? 'cessation' : 'superseded', when])}]);
const superseded = ['superseded', 'late'], compromised = ['key-compromise', 'day-1'];
const statements = Object.fromEntries([
  ...['superseded', 'key-compromise'].flatMap(x => [[`entry-${x}`, {entries: [[x, 'late']]}], [`groups-${x}`, {groups: [[x, 'late']]}], [`to-be-${x}`, {toBe: [[x, 'day-1']]}]]),
  ...pairs.flatMap(([a, b]) => both(`groups-${a}-early-${b}-late`, 'groups', [a, 'early'], [b, 'late'])),
  ...both('groups-same-time-superseded-key-compromise', 'groups', superseded, ['key-compromise', 'late']),
  ...both('groups-same-time-superseded-cessation', 'groups', superseded, ['cessation', 'late']),
  ...both('to-be-superseded-day-1-key-compromise-day-2', 'toBe', ['superseded', 'day-1'], ['key-compromise', 'day-2']),
  ...both('to-be-key-compromise-day-1-superseded-day-2', 'toBe', compromised, ['superseded', 'day-2']),
  ...both('to-be-superseded-day-1-cessation-day-2', 'toBe', ['superseded', 'day-1'], ['cessation', 'day-2']),
  ...COMPARED.slice(0, 4).flatMap(x => [[`entry-superseded-to-be-${x}`, {entries: [superseded], toBe: [[x, 'day-1']]}], [`entry-${x}-to-be-superseded`, {entries: [[x, 'late']], toBe: [['superseded', 'day-1']]}]]),
  ['entry-superseded-to-be-cessation', {entries: [superseded], toBe: [['cessation', 'day-1']]}],
  ...three('groups', ['early', 'late', 'undated']), ...three('toBe', ['day-1', 'day-2', 'day-3']),
  ['entry-superseded-to-be-key-compromise-cessation', {entries: [superseded], toBe: [compromised, ['cessation', 'day-2']]}],
  ['entry-superseded-to-be-cessation-key-compromise', {entries: [superseded], toBe: [['cessation', 'day-1'], ['key-compromise', 'day-2']]}],
  ['groups-superseded-to-be-key-compromise', {groups: [superseded], toBe: [compromised]}], ['groups-key-compromise-to-be-superseded', {groups: [['key-compromise', 'late']], toBe: [['superseded', 'day-1']]}],
  ['groups-superseded-to-be-cessation', {groups: [superseded], toBe: [['cessation', 'day-1']]}],
  ...both('groups-superseded-early-cessation-late', 'groups', ['superseded', 'early'], ['cessation', 'late']),
  ...both('groups-cessation-before-token-superseded-late', 'groups', ['cessation', 'before-token'], superseded),
  ...both('groups-cessation-overlap-superseded-late', 'groups', ['cessation', 'overlap'], superseded),
  ...both('groups-superseded-early-cessation-undated', 'groups', ['superseded', 'early'], ['cessation', 'undated']),
  ...both('groups-superseded-early-key-compromise-undated', 'groups', ['superseded', 'early'], ['key-compromise', 'undated']),
  ...both('groups-superseded-overlap-hold-late', 'groups', ['superseded', 'overlap'], ['hold', 'late']),
  ...both('groups-superseded-before-token-no-reason-late', 'groups', ['superseded', 'before-token'], ['no-reason', 'late']),
  // The other kinds of result that a second statement changes.
  ...[['superseded', 'early', 'hold', 'undated'], ['superseded', 'early', 'no-reason', 'undated'], ['superseded', 'early', 'privilege-withdrawn', 'undated'],
    ['hold', 'undated', 'superseded', 'undated'], ['hold', 'overlap', 'superseded', 'overlap'], ['hold', 'before-token', 'superseded', 'before-token'],
    ['superseded', 'overlap', 'no-reason', 'late'], ['superseded', 'overlap', 'key-compromise', 'late'], ['superseded', 'overlap', 'privilege-withdrawn', 'late'],
    ['superseded', 'before-token', 'key-compromise', 'late'], ['superseded', 'before-token', 'no-reason', 'before-token'], ['privilege-withdrawn', 'before-token', 'superseded', 'before-token']]
    .flatMap(([a, at, b, bt]) => both(`groups-${a}-${at}-${b}-${bt}`, 'groups', [a, at], [b, bt])),
  ...['no-reason', 'privilege-withdrawn'].map(x => [`entry-dated-before-token-to-be-${x}`, {entries: [[...superseded, {invalidity: 'before-token'}]], toBe: [[x, 'day-1']]}]),
  ['entry-dated-before-token-to-be-cessation', {entries: [[...superseded, {invalidity: 'before-token'}]], toBe: [['cessation', 'day-1']]}],
  ['entry-dated-before-token-to-be-key-compromise', {entries: [[...superseded, {invalidity: 'before-token'}]], toBe: [compromised]}],
  ...both('groups-superseded-key-compromise-of-another-serial', 'groups', superseded, ['key-compromise', 'late', {serial: ANOTHER}]),
  ['groups-superseded-key-compromise-of-another-issuer', {groups: [superseded, ['key-compromise', 'late', {issuer: OTHER_NAME}]]}],
  ['entry-superseded-to-be-key-compromise-of-another-serial', {entries: [superseded], toBe: [[...compromised, {serial: ANOTHER}]]}],
  ['entry-superseded-to-be-key-compromise-at-next-update', {entries: [superseded], toBe: [['key-compromise', 'next-update']]}],
  ['entry-superseded-to-be-key-compromise-after-next-update', {entries: [superseded], toBe: [['key-compromise', 'after-next-update']]}],
  ['entry-superseded-groups-key-compromise', {entries: [superseded], groups: [['key-compromise', 'late']]}],
  ['silent', {entries: [['superseded', 'early', {serial: ANOTHER}]]}]]);
const crls = Object.fromEntries(Object.entries(statements).map(([id, x]) => [id, crl(x)]));
// The base and the delta CRLs for d, each with one entry or none for it.
const listing = (reason, at) => ({entries: reason === 'silent' ? [['superseded', 'early', {serial: ANOTHER}]] : [[reason, at]]});
for (const x of [...COMPARED, 'ca-compromise', 'silent']) crls[`base-${x}`] = crl(listing(x, 'early'), {serial: tsas.d.serial});
for (const x of [...COMPARED, 'removed', 'silent']) crls[`delta-${x}`] = crl(listing(x, 'late'), {serial: tsas.d.serial, issued: N + 60, number: 2, base: 1});
// Two complete CRLs, each with an entry for m and for d: a key compromise in the earlier one, and only superseded in the later one.
const listsBoth = (reason, at) => ({entries: Object.values(tsas).map(({serial}) => [reason, at, {serial}])});
crls['complete-earlier-key-compromise'] = crl(listsBoth('key-compromise', 'early'), {issued: N - DAY});
crls['complete-later-superseded'] = crl(listsBoth('superseded', 'late'), {number: 2});

// RFC 4998: one SHA-256 chain with one timestamp by m.
const evidenceRecord = seq(integer(1), seq(SHA256), seq(seq(seq(tokens.m))));

// Targets with noRevAvail (RFC 9608 section 2), and responders whose certificate has no id-pkix-ocsp-nocheck.
const NO_REV_AVAIL = extension('2.5.29.56', hex('0500'), false);
const SERIAL = 1n << 48n, CA_ID = hex('81fd5917'), ARC = 'oid/1.3.6.1.4.1.32473.23';
const WITNESS_ID = hex('81fd5918'), WITNESS_ARC = 'oid/1.3.6.1.4.1.32473.24';
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), witnessKey = key(), superiorName = name('Several revocations superior');
const ca = certify(2, superiorName, superiorKey, caName, caKey, [...CA, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(SERIAL), integer(2n * SERIAL)))]);
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const mtcCertificate = (log, subject, k, extensionList) => {
  const extensions = tlv(0xa3, seq(...extensionList)), origin = Buffer.from(`${ARC}.0.${log}`);
  const entry = sha256(hex('00'), hex('00000001'), VERSION, caName, VALIDITY, subject, ALGORITHM, octets(sha256(k.spki)), extensions);
  const row = (id, arc, cosignerKey) => {
    const cosigner = Buffer.from(arc), subtree = cat(Buffer.from('subtree/v1\n\0', 'ascii'), Buffer.from([cosigner.length]), cosigner,
      Buffer.alloc(8), Buffer.from([origin.length]), origin, Buffer.alloc(8), uint(1, 8), entry);
    const value = sign(null, subtree, cosignerKey.privateKey);
    return cat(Buffer.from([id.length]), id, uint(value.length, 2), value);
  };
  const rows = cat(row(CA_ID, ARC, caKey), row(WITNESS_ID, WITNESS_ARC, witnessKey));
  return seq(seq(VERSION, integer(BigInt(log) << 48n), MTC_PROOF, caName, VALIDITY, subject, k.spki, extensions), MTC_PROOF,
    bits(cat(uint(0, 2), uint(0, 6), uint(1, 6), uint(0, 2), uint(rows.length, 3), rows)));
};
const mtcPolicy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(SERIAL), maxSerial: String(2n * SERIAL),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')},
    {idHex: WITNESS_ID.toString('hex'), role: 'witness', publicKeySpkiBase64: witnessKey.spki.toString('base64')}],
  requiredRoles: ['ca', 'witness'], revokedRanges: []};

const responderKey = key(), responderName = name('Several revocations responder'), mKey = key(), mName = name('Several revocations MTC responder');
const paths = {ordinary: {issuerName: cName, issuerKey: cKey, serial: 7001n, issuer, target: certify(7001n, cName, cKey, name('Several revocations document signer'), key(), [LEAF, SIGNS, NO_REV_AVAIL]),
  responder: {serial: 21, key: responderKey, name: responderName, certificate: certify(21, cName, cKey, responderName, responderKey, RESPONDER)}},
mtc: {issuerName: caName, issuerKey: caKey, serial: SERIAL, issuer: ca, target: mtcCertificate(1, name('Several revocations MTC signer'), key(), [SIGNS, NO_REV_AVAIL]),
  responder: {serial: 2n * SERIAL, key: mKey, name: mName, certificate: mtcCertificate(2, mName, mKey, RESPONDER)}}};
// OCSP responses about the target of t.
const ocsp = (t, from, status, {producedAt = N, next = producedAt + WEEK} = {}) => {
  const certId = seq(SHA256, octets(sha256(t.issuerName)), octets(sha256(t.issuerKey.bits)), integer(t.serial));
  const certStatus = status === 'good' ? hex('8000') : status === 'unknown' ? hex('8200') : tlv(0xa1, time(status.at), tlv(0xa0, enumerated(status.reason)));
  const data = seq(tlv(0xa1, from?.name ?? t.issuerName), time(producedAt),
    seq(seq(certId, certStatus, time(producedAt), ...(next === null ? [] : [tlv(0xa0, time(next))]))));
  const basic = seq(data, ALGORITHM, bits(sign(null, data, (from?.key ?? t.issuerKey).privateKey)), ...(from ? [tlv(0xa0, seq(from.certificate))] : []));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(basic))));
};
const responderCrl = (t, reason, serial) => signed(seq(integer(1), ALGORITHM, t.issuerName, time(N + 3600), time(N + WEEK),
  seq(seq(integer(serial), time(N + 1800), seq(extension('2.5.29.21', enumerated(reason), false)))), tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), t.issuerKey);

const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
const objects = {issuer, covered, 'evidence-record': evidenceRecord, ...Object.fromEntries(Object.entries(tsas).flatMap(([id, t]) =>
  [[`tsa-${id}`, t.certificate], [`response-${id}`, seq(seq(integer(0)), tokens[id])]])),
...Object.fromEntries(Object.entries(paths).flatMap(([id, t]) => [[`${id}-issuer`, t.issuer], [`${id}-target`, t.target], [`${id}-responder`, t.responder.certificate],
  [`${id}-ocsp`, ocsp(t, t.responder, 'good')], [`${id}-responder-crl-key-compromise`, responderCrl(t, 1, t.responder.serial)], [`${id}-responder-crl-clean`, responderCrl(t, 1, ANOTHER)]])),
...Object.fromEntries(Object.entries(crls).map(([id, bytes]) => [`crl-${id}`, bytes]))};
writeFileSync(new URL('vectors/raw-tsa-several-revocations.json', root), `${JSON.stringify({format: 'tsa-several-revocations-v1', sourceId: 'tsa-several-revocations-source',
  policyOid: POLICY, crlDistributionPoint: URI, deltaDistributionPoint: DELTA_URI, responderCrlDistributionPoint: RESPONDER_URI, mtcPolicy,
  times: {token: T, crl: N, ...TIMES}, objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, item(bytes)]))}, null, 2)}\n`);
