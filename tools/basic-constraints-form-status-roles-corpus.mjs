// Writes vectors/raw-basic-constraints-form-status-roles.json: certificates in the status roles of the ordinary X.509 raw
// status entry (the issuing CA, the CA's key-rollover OCSP and CRL signers, an indirect CRL issuer and delegated OCSP
// responders) whose basicConstraints value or version field is written in one of several forms, with the CRLs and OCSP
// responses those roles sign, and one certificate whose version field holds a BOOLEAN. Every certificate is signed by its
// issuer over the TBSCertificate bytes in the form the case names. Every signature is ML-DSA-87. Every key is generated in
// memory and discarded; only public certificates and records are written. The corpus is generated once and frozen.
// Usage: node tools/basic-constraints-form-status-roles-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-status-roles.json', root);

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
const sha1 = bytes => createHash('sha1').update(bytes).digest();
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1'));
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

// The basicConstraints values of the cases: the whole extension value, as hex.
const BASIC_CONSTRAINTS = {'seq-empty': '3000', 'ca-ff': '30030101ff', 'ca-ff-path': '30060101ff020100', 'path-only': '3003020100',
  ca01: '3003010101', ca00: '3003010100', len2: '30040102ff00', 'bool-empty': '30020100', 'bool-twice': '30060101ff0101ff',
  'int-first': '30060201000101ff', 'extra-field': '30080101ff0201000500'};
// The version fields of the cases: v3 ([0] INTEGER 2), [0] INTEGER 0 written, [0] INTEGER 1, absent; every one with
// extensions. structure is a [0] that holds a BOOLEAN.
const VERSIONS = {v3: tlv(0xa0, integer(2)), 'v1-written': tlv(0xa0, integer(0)), 'v2-extensions': tlv(0xa0, integer(1)),
  'omitted-extensions': null, structure: tlv(0xa0, hex('0101ff'))};

// Certificates
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const basic = value => extension('2.5.29.19', hex(value));
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions, version = 'v3') => signed(seq(
  ...(VERSIONS[version] ? [VERSIONS[version]] : []), integer(serial), ALGORITHM, issuer, VALIDITY, subject, subjectKey.spki,
  tlv(0xa3, seq(...extensions))), issuerKey);
const uri = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'ascii'))));
const CRL_URI = 'https://status.example.test/basic-constraints-form.crl';
const RESPONDER_URI = 'https://status.example.test/basic-constraints-form-responder.crl';
// A CA: basicConstraints cA TRUE and keyUsage digitalSignature, keyCertSign, cRLSign, both critical.
const CA_USAGE = keyUsage(0x86, 1);
const CA = value => [basic(value), CA_USAGE];
// An end-entity: basicConstraints empty, digitalSignature; a delegated responder (RFC 6960 section 4.2.2.2) adds
// id-kp-OCSPSigning, and either id-pkix-ocsp-nocheck, noRevAvail (RFC 9608) or a CRL distribution point.
const SIGNS = keyUsage(0x80, 7), EKU = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false);
const NOCHECK = extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false), NO_REV_AVAIL = extension('2.5.29.56', hex('0500'), false);
const RESPONDER_POINT = extension('2.5.29.31', seq(seq(uri(RESPONDER_URI))), false);
const responderWith = (value, last) => [basic(value), SIGNS, EKU, last];

// Times in seconds. The responses are produced at S; the CRLs are issued an hour later; the state time, the receipts and the
// knowledge cutoff are two days after S.
const S = 1798000000, DAY = 86400, WEEK = 7 * DAY, STATE = S + 2 * DAY, EARLY = S - 600, OTHER = [9999, S - DAY, 4];

// The CA, its target, and the target of the indirect CRL, whose distribution point names the CRL issuer.
const cName = name('Basic constraints form CA'), cKey = key();
const iName = name('Basic constraints form CRL issuer'), iKey = key();
const target = certify(7001, cName, cKey, name('Basic constraints form document signer'), key(),
  [basic('3000'), SIGNS, extension('2.5.29.31', seq(seq(uri(CRL_URI))), false)]);
const indirectTarget = certify(7002, cName, cKey, name('Basic constraints form indirect document signer'), key(),
  [basic('3000'), SIGNS, extension('2.5.29.31', seq(seq(uri(CRL_URI), tlv(0xa2, tlv(0xa4, iName)))), false)]);
const ca = certify(1, cName, cKey, cName, cKey, CA('30030101ff'));

// Responses about the target, ResponderID byKey, signed by k; nothing carried.
const ocsp = k => {
  const certId = seq(SHA256, octets(sha256(cName)), octets(sha256(cKey.bits)), integer(7001));
  const data = seq(tlv(0xa2, octets(sha1(k.bits))), time(S), seq(seq(certId, hex('8000'), time(S), tlv(0xa0, time(S + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(seq(data, ALGORITHM, bits(sign(null, data, k.privateKey)))))));
};
// CRLs issued an hour after S. An entry: [serial, time, reason].
const crl = (issuerName, k, entries, more = []) => signed(seq(integer(1), ALGORITHM, issuerName, time(S + 3600), time(S + 3600 + WEEK),
  seq(...entries.map(([serial, at, reason]) => seq(integer(serial), time(at), seq(extension('2.5.29.21', enumerated(reason), false))))),
  tlv(0xa0, seq(extension('2.5.29.20', integer(1), false), ...more))), k);

const objects = new Map([['target', target], ['target-indirect', indirectTarget], ['ca', ca], ['crl-clean', crl(cName, cKey, [OTHER])]]);
const forms = (prefix, make) => {
  for (const [id, value] of Object.entries(BASIC_CONSTRAINTS)) objects.set(`${prefix}-${id}`, make(value, 'v3'));
  for (const version of ['v1-written', 'v2-extensions', 'omitted-extensions']) objects.set(`v-${prefix}-${version}`, make('30030101ff', version));
};
// The issuing CA in each form, for the same name and key.
forms('issuer', (value, version) => certify(1, cName, cKey, cName, cKey, CA(value), version));
// The CA's new key after a rollover as an OCSP signer: it issues a delegated responder with id-pkix-ocsp-nocheck.
const oKey = key(), dKey = key();
forms('ocsp-signer', (value, version) => certify(11, cName, cKey, cName, oKey, CA(value), version));
objects.set('delegate', certify(21, cName, oKey, name('Basic constraints form rollover delegate'), dKey, responderWith('3000', NOCHECK)));
objects.set('ocsp-delegate', ocsp(dKey));
// The CA's new key after a rollover as a CRL signer, and a complete CRL it signs.
const lKey = key();
forms('crl-signer', (value, version) => certify(12, cName, cKey, cName, lKey, CA(value), version));
objects.set('crl-by-signer', crl(cName, lKey, [OTHER]));
// An indirect CRL issuer one level below the CA, with cRLSign, and its indirect CRL (IDP with the distribution point and
// indirectCRL TRUE, critical).
for (const [id, value] of Object.entries(BASIC_CONSTRAINTS))
  objects.set(`crl-issuer-${id}`, certify(13, cName, cKey, iName, iKey, [basic(value), keyUsage(0x02, 1)]));
objects.set('crl-indirect', crl(iName, iKey, [OTHER], [extension('2.5.29.28', seq(uri(CRL_URI), hex('8401ff')))]));
// Delegated responders of the CA: with id-pkix-ocsp-nocheck, and with noRevAvail shown by the clean CA CRL.
const nKey = key(), qKey = key();
for (const [id, value] of Object.entries(BASIC_CONSTRAINTS)) {
  objects.set(`responder-${id}`, certify(22, cName, cKey, name('Basic constraints form nocheck responder'), nKey, responderWith(value, NOCHECK)));
  objects.set(`norev-responder-${id}`, certify(23, cName, cKey, name('Basic constraints form no revocation responder'), qKey,
    responderWith(value, NO_REV_AVAIL)));
}
objects.set('ocsp-nocheck', ocsp(nKey));
objects.set('ocsp-norev', ocsp(qKey));
// A delegated responder whose status the CA CRL shows (serial 24) in each version form; CRLs of the CA that list it with
// keyCompromise or certificateHold before S.
const vKey = key(), vName = name('Basic constraints form responder');
for (const version of ['v3', 'v1-written', 'v2-extensions', 'omitted-extensions'])
  objects.set(`v-responder-${version}`, certify(24, cName, cKey, vName, vKey, responderWith('3000', RESPONDER_POINT), version));
objects.set('ocsp-v', ocsp(vKey));
objects.set('crl-v-listed', crl(cName, cKey, [[24, EARLY, 1]]));
objects.set('crl-v-held', crl(cName, cKey, [[24, EARLY, 6]]));
// Responder a (31) and a same-key certificate b (32) in each form; a CRL of the CA that lists b with keyCompromise before S.
const kKey = key(), kName = name('Basic constraints form same-key responder');
objects.set('k-a', certify(31, cName, cKey, kName, kKey, responderWith('3000', RESPONDER_POINT)));
for (const version of ['v3', 'v1-written', 'v2-extensions', 'omitted-extensions'])
  objects.set(`k-b-${version}`, certify(32, cName, cKey, kName, kKey, responderWith('3000', RESPONDER_POINT), version));
for (const id of ['ca00', 'ca01'])
  objects.set(`k-b-${id}`, certify(32, cName, cKey, kName, kKey, responderWith(BASIC_CONSTRAINTS[id], RESPONDER_POINT)));
objects.set('ocsp-k', ocsp(kKey));
objects.set('crl-k-listed', crl(cName, cKey, [[32, EARLY, 1]]));
// A certificate whose version field is a [0] holding a BOOLEAN, otherwise the responder of serial 24.
objects.set('version-structure', certify(25, cName, cKey, vName, vKey, responderWith('3000', RESPONDER_POINT), 'structure'));

// Expectations: the expected result of each case under the current rules; {sameAs: id} is the result of that case in the
// same run. No record lists the target, so a case whose roles are all accepted gives GOOD. A basicConstraints value that is
// not DER (a BOOLEAN written with its DEFAULT FALSE or not as 00/ff, a wrong length, an empty BOOLEAN, a field twice, out of
// order or unknown) and a version field written as v1 or v2 or omitted while the certificate carries extensions are
// REJECTED DER_MALFORMED in every role. A CA role (the issuer and the rollover OCSP signer) without cA TRUE is refused; the
// CRL signer and the indirect CRL issuer do not need cA TRUE; a delegated responder with cA TRUE is refused, and with
// noRevAvail it conflicts with the CA's CRL.
const ACCEPTED = 'GOOD', M = 'REJECTED DER_MALFORMED', same = id => ({sameAs: id});
const MALFORMED = ['ca01', 'ca00', 'len2', 'bool-empty', 'bool-twice', 'int-first', 'extra-field'];
const malformed = Object.fromEntries(MALFORMED.map(id => [id, M]));
const table = {
  issuer: {'seq-empty': 'REJECTED ISSUER_CA_UNPROVEN', 'ca-ff': ACCEPTED, 'ca-ff-path': same('issuer-ca-ff'),
    'path-only': 'REJECTED ISSUER_CA_UNPROVEN', ...malformed},
  'ocsp-signer': {'seq-empty': 'REJECTED OCSP_SIGNER_CA_CONSTRAINT', 'ca-ff': ACCEPTED, 'ca-ff-path': same('ocsp-signer-ca-ff'),
    'path-only': 'REJECTED OCSP_SIGNER_CA_CONSTRAINT', ...malformed},
  ...Object.fromEntries(['crl-signer', 'crl-issuer'].map(role => [role, {'seq-empty': ACCEPTED,
    ...Object.fromEntries(['ca-ff', 'ca-ff-path', 'path-only'].map(id => [id, same(`${role}-seq-empty`)])), ...malformed}])),
  responder: {'seq-empty': ACCEPTED,
    ...Object.fromEntries(['ca-ff', 'ca-ff-path'].map(id => [id, 'REJECTED RESPONDER_CA_CONSTRAINT'])),
    'path-only': same('responder-seq-empty'), ...malformed},
  'norev-responder': {'seq-empty': 'INDETERMINATE RESPONDER_NO_REVOCATION_AVAILABLE',
    ...Object.fromEntries(['ca-ff', 'ca-ff-path'].map(id => [id, 'REJECTED RESPONDER_NO_REVOCATION_CONFLICT'])),
    'path-only': 'INDETERMINATE RESPONDER_NO_REVOCATION_AVAILABLE', ...malformed}
};
const VERSION_ROLES = ['issuer', 'ocsp-signer', 'crl-signer'];

// The inputs of each role. Every case of the ordinary entry is an OCSP or CRL record about the target of the CA.
const role = {
  issuer: id => ({kind: 'CRL', record: 'crl-clean', target: 'target', issuer: id}),
  'ocsp-signer': id => ({kind: 'OCSP', record: 'ocsp-delegate', target: 'target', issuer: 'ca', responder: 'delegate', ocspSigner: id}),
  'crl-signer': id => ({kind: 'CRL', record: 'crl-by-signer', target: 'target', issuer: 'ca', crlSigner: id}),
  'crl-issuer': id => ({kind: 'CRL', record: 'crl-indirect', target: 'target-indirect', issuer: 'ca', crlIssuer: id}),
  responder: id => ({kind: 'OCSP', record: 'ocsp-nocheck', target: 'target', issuer: 'ca', responder: id}),
  'norev-responder': id => ({kind: 'OCSP', record: 'ocsp-norev', target: 'target', issuer: 'ca', responder: id, responderCrl: 'crl-clean'})
};
const caseOf = (id, inputs, expected) => ({id, ...inputs, expected});
const cases = [];
for (const [prefix, rows] of Object.entries(table))
  for (const id of Object.keys(BASIC_CONSTRAINTS)) cases.push(caseOf(`${prefix}-${id}`, role[prefix](`${prefix}-${id}`), rows[id]));
for (const prefix of VERSION_ROLES)
  for (const version of ['v1-written', 'v2-extensions', 'omitted-extensions'])
    cases.push(caseOf(`v-${prefix}-${version}`, role[prefix](`v-${prefix}-${version}`), M));
const responderCase = (id, responder, responderCrl, expected, more = {}) =>
  caseOf(id, {kind: 'OCSP', record: responder.startsWith('k-') ? 'ocsp-k' : 'ocsp-v', target: 'target', issuer: 'ca', responder, responderCrl, ...more}, expected);
// The responder of serial 24 in each version form: listed by the CA's CRL it is revoked in every form; unlisted, a responder
// not in the v3 form is REJECTED DER_MALFORMED. Fields: version | listed | unlisted.
const V = [['v3', 'REJECTED RESPONDER_REVOKED', 'GOOD'], ['v1-written', 'REJECTED RESPONDER_REVOKED', M],
  ['v2-extensions', 'REJECTED RESPONDER_REVOKED', M], ['omitted-extensions', 'REJECTED RESPONDER_REVOKED', M]];
for (const [version, listed, unlisted] of V) {
  cases.push(responderCase(`v-responder-${version}-listed`, `v-responder-${version}`, 'crl-v-listed', listed));
  cases.push(responderCase(`v-responder-${version}-unlisted`, `v-responder-${version}`, 'crl-clean', unlisted));
}
cases.push(responderCase('s-responder-v3-held', 'v-responder-v3', 'crl-v-held', 'INDETERMINATE RESPONDER_HELD'));
cases.push(responderCase('s-responder-v1-written-held', 'v-responder-v1-written', 'crl-v-held', M));
// Responder a with a same-key certificate b given by the caller: a listed b revokes the responder in every form of b; an
// unlisted b leaves GOOD. Fields: id | form of b | CRL | expected.
const K = [['v3-listed', 'v3', 'crl-k-listed', 'REJECTED RESPONDER_REVOKED'],
  ['v1-written-listed', 'v1-written', 'crl-k-listed', 'REJECTED RESPONDER_REVOKED'],
  ['v2-extensions-listed', 'v2-extensions', 'crl-k-listed', 'REJECTED RESPONDER_REVOKED'],
  ['omitted-extensions-listed', 'omitted-extensions', 'crl-k-listed', 'REJECTED RESPONDER_REVOKED'],
  ['v1-written-unlisted', 'v1-written', 'crl-clean', 'GOOD'],
  ['ca00-listed', 'ca00', 'crl-k-listed', 'REJECTED RESPONDER_REVOKED'],
  ['ca01-listed', 'ca01', 'crl-k-listed', 'REJECTED RESPONDER_REVOKED']];
for (const [id, b, list, expected] of K)
  cases.push(responderCase(`k-x509-${id}`, 'k-a', list, expected, {responderKeyCertificates: [`k-b-${b}`]}));
// A version field that is a [0] holding a BOOLEAN is not a TBSCertificate: its parse throws DER_MALFORMED.
cases.push({id: 'v-version-structure', certificate: 'version-structure', expected: 'throws DER_MALFORMED'});

writeFileSync(OUTPUT, `${JSON.stringify({
  format: 'basic-constraints-form-status-roles-v1', sourceId: 'basic-constraints-form-source', crlDistributionPoint: CRL_URI,
  responderCrlDistributionPoint: RESPONDER_URI, compromiseMode: 'use-invalidity-date', producedAt: S, stateAt: STATE, knownAt: STATE,
  receiptAt: STATE,
  objects: Object.fromEntries([...objects].map(([id, bytes]) => [id, {bytes: bytes.length, sha256: sha256(bytes).toString('hex'),
    derBase64: bytes.toString('base64')}])), cases}, null, 1)}\n`);
console.log(objects.size, 'objects;', cases.length, 'cases');
