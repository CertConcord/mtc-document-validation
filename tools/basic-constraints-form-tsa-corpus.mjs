// Writes vectors/raw-basic-constraints-form-tsa.json: the TSA group of the basicConstraints and version form corpus. TSA
// certificates whose basicConstraints value or version field is written in one form each, with or without noRevAvail
// (RFC 9608), with a timestamp token by each, read by the timestamp entry, and complete CRLs of the TSA's CA that list each
// TSA in one way or do not list it, read by the TSA retirement entry (profile section P4.3). Only the named field differs
// from the baseline certificate (basicConstraints 3000, v3); every TBSCertificate is built in its form and signed by its
// issuer. Every signature is ML-DSA-87. Every key is generated in
// memory and discarded; only public certificates and records are written. The corpus is generated once and frozen.
// Usage: node tools/basic-constraints-form-tsa-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-tsa.json', root);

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
const sha256 = (...parts) => createHash('sha256').update(cat(...parts)).digest();
const sha512 = (...parts) => createHash('sha512').update(cat(...parts)).digest();
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1')), SHA512 = seq(oid('2.16.840.1.101.3.4.2.3'));
const stampText = seconds => `${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const time = seconds => tlv(0x18, Buffer.from(stampText(seconds)));

// RFC 9881 section 2: ML-DSA-87 without parameters.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  return {privateKey: keys.privateKey, spki: keys.publicKey.export({format: 'der', type: 'spki'})};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// Certificates. The version field is written v3 ([0] 02), as v1 ([0] 00), as v2 ([0] 01), or omitted.
const VERSIONS = {v3: [tlv(0xa0, integer(2))], 'v1-written': [tlv(0xa0, integer(0))], 'v2-extensions': [tlv(0xa0, integer(1))],
  'omitted-extensions': []};
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions, version = 'v3') => signed(seq(...VERSIONS[version],
  integer(serial), ALGORITHM, issuer, VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const cName = name('Basic constraints form TSA CA'), cKey = key(), issuer = certify(1, cName, cKey, cName, cKey, CA);

// The basicConstraints values of the rows, written as the extnValue's content. 3000 is the baseline.
const FORMS = {'seq-empty': '3000', 'ca-ff': '30030101ff', 'ca-ff-path': '30060101ff020100', 'path-only': '3003020100',
  ca01: '3003010101', ca00: '3003010100', len2: '30040102ff00', 'bool-empty': '30020100', 'bool-twice': '30060101ff0101ff',
  'int-first': '30060201000101ff', 'extra-field': '30080101ff0201000500'};
const SIGNS = keyUsage(0x80, 7), TIME_STAMPING = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')));
const NO_REV_AVAIL = extension('2.5.29.56', hex('0500'), false);

// Times in seconds: the token at T with an accuracy of one second, the CRLs at N.
const T = 1796000000, DAY = 86400, WEEK = 7 * DAY, N = T + 25 * DAY;
const POLICY = '1.3.6.1.4.1.55555.3161.36', TST_INFO = oid('1.2.840.113549.1.9.16.1.4');
const covered = Buffer.from('CertConcord synthetic object for basicConstraints forms of a TSA\n', 'utf8');

// A TSA certificate: the basicConstraints value bc (critical, as the baseline's), keyUsage digitalSignature, the critical
// timeStamping extendedKeyUsage, and noRevAvail when asked.
let nextSerial = 4101;
const tsaOf = ({bc = FORMS['seq-empty'], version = 'v3', noRev = false}) => {
  const serial = nextSerial++, own = key();
  return {serial, own, certificate: certify(serial, cName, cKey, name(`Basic constraints form TSA ${serial}`), own,
    [extension('2.5.29.19', hex(bc)), SIGNS, TIME_STAMPING, ...(noRev ? [NO_REV_AVAIL] : [])], version)};
};
const token = ({serial, own, certificate}) => {
  const info = seq(integer(1), oid(POLICY), seq(SHA256, octets(sha256(covered))), integer(serial), time(T), seq(integer(1)));
  const attributes = set(seq(oid('1.2.840.113549.1.9.3'), set(TST_INFO)), seq(oid('1.2.840.113549.1.9.4'), set(octets(sha512(info)))),
    seq(oid('1.2.840.113549.1.9.16.2.47'), set(seq(seq(seq(octets(sha256(certificate))))))));
  const signerInfo = seq(integer(1), seq(cName, integer(serial)), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, own.privateKey)));
  return seq(oid('1.2.840.113549.1.7.2'), tlv(0xa0, seq(integer(3), set(SHA512), seq(TST_INFO, tlv(0xa0, octets(info))), tlv(0xa0, certificate),
    set(signerInfo))));
};

// The TSAs: one per basicConstraints form, with and without noRevAvail, and one per other version form.
const tsas = {
  ...Object.fromEntries(Object.entries(FORMS).map(([form, bc]) => [`tsa-bc-${form}`, tsaOf({bc})])),
  ...Object.fromEntries(Object.entries(FORMS).map(([form, bc]) => [`tsa-norev-bc-${form}`, tsaOf({bc, noRev: true})])),
  ...Object.fromEntries(['v1-written', 'v2-extensions', 'omitted-extensions'].map(version => [`tsa-version-${version}`, tsaOf({version})]))};

// The listings a CRL of the TSA's CA can hold for a TSA: [reason or null, revocation time].
const LISTINGS = {listed: [0, T + 5 * DAY], hold: [6, T + 5 * DAY], overlap: [0, T + 1], 'reason-unsupported': [8, T + 5 * DAY],
  'key-compromise': [1, T + 5 * DAY], 'not-before': [0, T - DAY], 'reason-missing': [null, T + 5 * DAY]};
const crl = entries => signed(seq(integer(1), ALGORITHM, cName, time(N), time(N + WEEK),
  ...(entries.length ? [seq(...entries.map(([serial, reason, at]) => seq(integer(serial), time(at),
    ...(reason === null ? [] : [seq(extension('2.5.29.21', enumerated(reason), false))]))))] : []),
  tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), cKey);

// The rows. A value is a result string, or '=id' for "as id". A row of the timestamp entry names its TSA; a row of the
// retirement entry names its TSA and its listing ('unlisted' is a CRL without an entry for the TSA).
// Fields: id | entry | TSA object | listing | expected.
// A TSA whose basicConstraints value is not DER (a BOOLEAN written with its DEFAULT FALSE or not as 00/ff, a wrong length, an
// empty BOOLEAN, a field twice, out of order or unknown) or whose version field is written as v1 or v2 or omitted while it
// carries extensions is REJECTED DER_MALFORMED; a TSA with cA TRUE is REJECTED TIMESTAMP_TSA_CA_CONSTRAINT, also when it
// carries noRevAvail. Otherwise a TSA listed with reason 0 after the token gives BOUNDED_PRE_REVOCATION_CLAIM, with or without
// noRevAvail; unlisted, a TSA without noRevAvail gives INDETERMINATE TSA_CRL_NO_TARGET_REVOCATION and one with it
// INDETERMINATE TSA_NO_REVOCATION_AVAILABLE.
const B = 'BOUNDED_PRE_REVOCATION_CLAIM', M = 'REJECTED DER_MALFORMED';
const CA_C = 'REJECTED TIMESTAMP_TSA_CA_CONSTRAINT', NRA = 'INDETERMINATE TSA_NO_REVOCATION_AVAILABLE';
const NTR = 'INDETERMINATE TSA_CRL_NO_TARGET_REVOCATION';
const HOLD = 'INDETERMINATE TSA_CRL_CERTIFICATE_ON_HOLD', OVERLAP = 'INDETERMINATE TSA_TOKEN_INTERVAL_OVERLAPS_REVOCATION';
const R8 = 'UNSUPPORTED CRL_REMOVE_FROM_COMPLETE_UNSUPPORTED', KC = 'REJECTED TSA_KEY_COMPROMISE';
const NB = 'REJECTED TSA_TOKEN_NOT_BEFORE_REVOCATION', RM = 'REJECTED TSA_CRL_REASON_MISSING';
// The baseline row of the timestamp entry: a token of an admitted ML-DSA-87 TSA under an admitted CA, with its imprint,
// policy and accuracy as the policy asks, gives SIGNED_CLAIM.
const SIGNED = 'SIGNED_CLAIM';
const rows = [
  ['tsa-seq-empty', 'timestamp', 'tsa-bc-seq-empty', null, SIGNED],
  ['tsa-ca-ff', 'timestamp', 'tsa-bc-ca-ff', null, CA_C],
  ['tsa-ca-ff-path', 'timestamp', 'tsa-bc-ca-ff-path', null, CA_C],
  ['tsa-path-only', 'timestamp', 'tsa-bc-path-only', null, '=tsa-seq-empty'],
  ['tsa-ca01', 'timestamp', 'tsa-bc-ca01', null, M],
  ['tsa-ca00', 'timestamp', 'tsa-bc-ca00', null, M],
  ['tsa-len2', 'timestamp', 'tsa-bc-len2', null, M],
  ['tsa-bool-empty', 'timestamp', 'tsa-bc-bool-empty', null, M],
  ['tsa-bool-twice', 'timestamp', 'tsa-bc-bool-twice', null, M],
  ['tsa-int-first', 'timestamp', 'tsa-bc-int-first', null, M],
  ['tsa-extra-field', 'timestamp', 'tsa-bc-extra-field', null, M],
  ['v-tsa-v1-written', 'timestamp', 'tsa-version-v1-written', null, M],
  ['v-tsa-v2-extensions', 'timestamp', 'tsa-version-v2-extensions', null, M],
  ['v-tsa-omitted-extensions', 'timestamp', 'tsa-version-omitted-extensions', null, M],
  ['v-tsa-target-v3-listed', 'retirement', 'tsa-bc-seq-empty', 'listed', B],
  ['v-tsa-target-v1-written-listed', 'retirement', 'tsa-version-v1-written', 'listed', M],
  ['v-tsa-target-v2-extensions-listed', 'retirement', 'tsa-version-v2-extensions', 'listed', M],
  ['v-tsa-target-omitted-extensions-listed', 'retirement', 'tsa-version-omitted-extensions', 'listed', M],
  ['v-tsa-target-v3-unlisted', 'retirement', 'tsa-bc-seq-empty', 'unlisted', NTR],
  ['v-tsa-target-v1-written-unlisted', 'retirement', 'tsa-version-v1-written', 'unlisted', M],
  ['v-tsa-target-v2-extensions-unlisted', 'retirement', 'tsa-version-v2-extensions', 'unlisted', M],
  ['v-tsa-target-omitted-extensions-unlisted', 'retirement', 'tsa-version-omitted-extensions', 'unlisted', M],
  // The noRevAvail TSAs of each basicConstraints form, listed (reason 0 after the token) and unlisted.
  ...[['seq-empty', B, NRA], ['ca-ff', CA_C, CA_C], ['ca-ff-path', CA_C, CA_C], ['path-only', B, NRA], ['ca01', M, M],
    ['ca00', M, M], ['len2', M, M], ['bool-empty', M, M], ['bool-twice', M, M], ['int-first', M, M], ['extra-field', M, M]]
    .flatMap(([form, listed, unlisted]) => [
      [`norev-tsa-${form}-listed`, 'retirement', `tsa-norev-bc-${form}`, 'listed', listed],
      [`norev-tsa-${form}-unlisted`, 'retirement', `tsa-norev-bc-${form}`, 'unlisted', unlisted]]),
  // Other listings of five TSAs: on hold (reason 6), revoked one second after the token (the token interval overlaps the
  // revocation), removeFromCRL (reason 8, which a complete CRL may not carry), keyCompromise, revoked before the token, and
  // without a reason code. The v3 TSA and the noRevAvail TSA with basicConstraints 3000 give the result of the listing; the
  // v1-written TSA and the noRevAvail TSAs with a basicConstraints value that is not DER give REJECTED DER_MALFORMED, except
  // where the listing alone already rejects the token.
  ...[['hold', HOLD, HOLD, M, M, M],
    ['overlap', OVERLAP, OVERLAP, M, M, M],
    ['reason-unsupported', R8, R8, M, M, M],
    ['key-compromise', KC, KC, KC, KC, KC],
    ['not-before', NB, NB, NB, NB, NB],
    ['reason-missing', RM, RM, RM, RM, RM]]
    .flatMap(([listing, v3, norev, v1, ca00, len2]) => [
      [`s-tsa-v3-${listing}`, 'retirement', 'tsa-bc-seq-empty', listing, v3],
      [`s-tsa-v1-written-${listing}`, 'retirement', 'tsa-version-v1-written', listing, v1],
      [`s-norev-tsa-seq-empty-${listing}`, 'retirement', 'tsa-norev-bc-seq-empty', listing, norev],
      [`s-norev-tsa-ca00-${listing}`, 'retirement', 'tsa-norev-bc-ca00', listing, ca00],
      [`s-norev-tsa-len2-${listing}`, 'retirement', 'tsa-norev-bc-len2', listing, len2]])];

// One CRL per TSA and listing that a row reads, and one CRL that lists no certificate.
const crls = {'crl-unlisted': crl([])};
for (const [, entry, tsa, listing] of rows) if (entry === 'retirement' && listing !== 'unlisted')
  crls[`crl-${listing}-${tsa}`] ??= crl([[tsas[tsa].serial, ...LISTINGS[listing]]]);

const value = text => text.startsWith('=') ? {sameAs: text.slice(1)} : text;
const field = id => {
  const form = id.match(/^tsa-(?:norev-)?bc-(.+)$/)?.[1];
  return {basicConstraints: form ? FORMS[form] : FORMS['seq-empty'], version: id.match(/^tsa-version-(.+)$/)?.[1] ?? 'v3',
    noRevAvail: id.startsWith('tsa-norev-')};
};
const cases = rows.map(([id, entry, tsa, listing, expected]) => ({id, entry, tsa, ...field(tsa),
  ...(listing ? {listing, crl: listing === 'unlisted' ? 'crl-unlisted' : `crl-${listing}-${tsa}`} : {}),
  expected: value(expected)}));

const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
const objects = {issuer, covered, ...Object.fromEntries(Object.entries(tsas).flatMap(([id, t]) =>
  [[id, t.certificate], [`response-${id}`, seq(seq(integer(0)), token(t))]])), ...crls};
writeFileSync(OUTPUT, `${JSON.stringify({format: 'basic-constraints-form-tsa-v1',
  sourceId: 'basic-constraints-form-tsa-source', policyOid: POLICY, maxAccuracyMicros: 2000000,
  times: {token: T, crl: N, receipt: N + 120, knownAt: N + 9 * DAY}, rows: cases.length,
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, item(bytes)])), cases}, null, 2)}\n`);
