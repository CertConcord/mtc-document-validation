// Writes vectors/raw-basic-constraints-form-mtc.json: the MTC group of the basicConstraints and version form corpus. One MTC
// CA (CA ID 81fd5918, standalone log 1) with its X.509 CA representations under one superior, MTC target certificates,
// delegated MTC OCSP responders of one key K and other MTC certificates of K, each written in the form a row asks for: the
// version as v3, written as [0] 00 or [0] 01, or omitted, and a basicConstraints value given as hex. Every X.509 certificate
// is signed by its issuer over the bytes in that form; every MTC certificate carries a standalone issuance proof (a one-entry
// subtree and the CA cosignature) computed over its own log entry in that form. OCSP responses are signed by the CA or by K.
// Every signature is ML-DSA-87; every key is generated in memory and discarded, and only public certificates, policies and
// records are written. The rows mtc-responder-*, mtc-ca-*, v-mtc-target-*, k-mtc-*, v-mtc-ca-* and v-mtc-issuance-* each
// carry their expected result under the current rules. The corpus is generated once and frozen.
// Usage: node tools/basic-constraints-form-mtc-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {assessRawMtcIssuance, assessRawMtcIssuanceBeforeFormCheck} from '../reference/raw-mtc-issuance.mjs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-mtc.json', root);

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
const sha256 = (...parts) => createHash('sha256').update(cat(...parts)).digest();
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

// The version field of a TBSCertificate in each form a row names.
const VERSIONS = {v3: tlv(0xa0, integer(2)), 'v1-written': tlv(0xa0, integer(0)), v2: tlv(0xa0, integer(1)), omitted: Buffer.alloc(0)};
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
// basicConstraints, critical, whose extnValue is the given bytes (hex) exactly.
const basicConstraints = value => extension('2.5.29.19', hex(value));
const CA_FORM = '30030101ff';
const certify = ({version = 'v3', serial, issuer, issuerKey, subject, subjectKey, extensions}) => signed(seq(VERSIONS[version],
  integer(serial), ALGORITHM, issuer, VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);

// The MTC CA and its log. Its CA representation names the CA by its CA ID and states the serial range of the policy.
const FIRST = 1n << 48n, LAST = (2n << 48n) + 255n, ARC = 'oid/1.3.6.1.4.1.32473.24';
const CA_ID = hex('81fd5918');
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), K = key(), targetKey = key();
const superiorName = name('Synthetic basicConstraints form MTC superior');
const targetName = name('Basicconstraints form MTC target'), responderName = name('Basicconstraints form MTC OCSP responder');
const serialRange = extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(FIRST), integer(LAST)));
const superior = certify({serial: 1, issuer: superiorName, issuerKey: superiorKey, subject: superiorName, subjectKey: superiorKey,
  extensions: [basicConstraints(CA_FORM), keyUsage(0x86, 1)]});
const caRepresentation = (serial, {version = 'v3', form = CA_FORM} = {}) => certify({version, serial, issuer: superiorName,
  issuerKey: superiorKey, subject: caName, subjectKey: caKey, extensions: [basicConstraints(form), keyUsage(0x86, 1), serialRange]});

// An MTC certificate: the log entry copies the version field as written (absent when omitted), and its proof is a one-entry
// subtree [index, index + 1) with the CA cosignature over it, so the certificate in that form is what the CA issued.
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const LABEL = Buffer.from('subtree/v1\n\0', 'ascii');
const statement = (log, start, end, top) => {
  const cosigner = Buffer.from(ARC), origin = Buffer.from(`${ARC}.0.${log}`);
  return cat(LABEL, Buffer.from([cosigner.length]), cosigner, uint(0, 8), Buffer.from([origin.length]), origin, uint(start, 8),
    uint(end, 8), top);
};
const row = (id, signature) => cat(Buffer.from([id.length]), id, uint(signature.length, 2), signature);
const mtc = ({version = 'v3', serial, subject, subjectKey, extensions}) => {
  const log = Number(serial >> 48n), index = Number(serial & (FIRST - 1n)), fields = tlv(0xa3, seq(...extensions));
  const leaf = sha256(hex('00'), hex('00000001'), VERSIONS[version], caName, VALIDITY, subject, ALGORITHM,
    octets(sha256(subjectKey.spki)), fields);
  const rows = row(CA_ID, sign(null, statement(log, index, index + 1, leaf), caKey.privateKey));
  return seq(seq(VERSIONS[version], integer(serial), MTC_PROOF, caName, VALIDITY, subject, subjectKey.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(index, 6), uint(index + 1, 6), uint(0, 2), uint(rows.length, 3), rows)));
};
const TARGET = [keyUsage(0x80, 7)];
const RESPONDER = [keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false),
  extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false)];

// The basicConstraints values of the rows.
const FORMS = {'seq-empty': '3000', 'ca-ff': '30030101ff', 'ca-ff-path': '30060101ff020100', 'path-only': '3003020100',
  ca01: '3003010101', ca00: '3003010100', len2: '30040102ff00', 'bool-empty': '30020100', 'bool-twice': '30060101ff0101ff',
  'int-first': '30060201000101ff', 'extra-field': '30080101ff0201000500'};
const VERSION_FORMS = ['v1-written', 'v2', 'omitted'];

const objects = {superior};
// CA representations: ca (the merged form, cA TRUE, v3), ca-FORM for each basicConstraints value, ca-VERSION for each version.
objects.ca = caRepresentation(2);
let caSerial = 10;
for (const [id, form] of Object.entries(FORMS)) objects[`ca-${id}`] = caRepresentation(caSerial++, {form});
for (const version of VERSION_FORMS) objects[`ca-${version}`] = caRepresentation(caSerial++, {version});
// MTC targets in each version form.
const serials = {};
const issue = (id, serial, spec) => { serials[id] = serial; objects[id] = mtc({serial, ...spec}); };
[['v3', 0n], ['v1-written', 1n], ['v2', 2n], ['omitted', 3n]].forEach(([version, n]) =>
  issue(`target-${version}`, FIRST + n, {version, subject: targetName, subjectKey: targetKey, extensions: TARGET}));
// Delegated responders of K: responder (the merged form, no basicConstraints) and responder-FORM for each value.
issue('responder', FIRST + 10n, {subject: responderName, subjectKey: K, extensions: RESPONDER});
let responderSerial = FIRST + 11n;
for (const [id, form] of Object.entries(FORMS))
  issue(`responder-${id}`, responderSerial++, {subject: responderName, subjectKey: K, extensions: [basicConstraints(form), ...RESPONDER]});
// Other MTC certificates of K, with the same name: key-VERSION in each version form, key-ca00 and key-ca01 (v3).
[['v3', 40n], ['v1-written', 41n], ['v2', 42n], ['omitted', 43n]].forEach(([version, n]) =>
  issue(`key-${version}`, FIRST + n, {version, subject: responderName, subjectKey: K, extensions: RESPONDER}));
issue('key-ca00', FIRST + 44n, {subject: responderName, subjectKey: K, extensions: [basicConstraints(FORMS.ca00), ...RESPONDER]});
issue('key-ca01', FIRST + 45n, {subject: responderName, subjectKey: K, extensions: [basicConstraints(FORMS.ca01), ...RESPONDER]});

// OCSP responses. Times in seconds.
const T = 1796000000;
const times = {stateAt: T, record: T - 1, revokedAt: T - 10, receipt: T + 100, knownAt: T + 1000};
const WEEK = 7 * 86400;
const single = (serial, status) => seq(seq(seq(oid('2.16.840.1.101.3.4.2.1')), octets(sha256(caName)), octets(sha256(caKey.bits)),
  integer(serial)), status, time(times.record), tlv(0xa0, time(times.record + WEEK)));
const GOOD = hex('8000'), REVOKED = tlv(0xa1, time(times.revokedAt));
const ocsp = (serial, status, {by, signer}) => {
  const data = seq(tlv(0xa1, by), time(times.record), seq(single(serial, status))), signature = bits(sign(null, data, signer.privateKey));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(seq(data, ALGORITHM, signature)))));
};
const byCa = {by: caName, signer: caKey}, byK = {by: responderName, signer: K};
for (const version of ['v3', 'v1-written', 'v2', 'omitted']) {
  objects[`ocsp-ca-good-${version}`] = ocsp(serials[`target-${version}`], GOOD, byCa);
  objects[`ocsp-ca-revoked-${version}`] = ocsp(serials[`target-${version}`], REVOKED, byCa);
}
objects['ocsp-k-good'] = ocsp(serials['target-v3'], GOOD, byK);

// The policy of every row; a k-mtc row adds the revoked range of its other certificate of K.
const policy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(FIRST), maxSerial: String(LAST),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};
const range = id => [{start: String(serials[id]), end: String(serials[id] + 1n)}];

// Rows: the inputs of a row and its expected result, a result string or {sameAs: id} (the result of row id). A basicConstraints
// value that is not DER (a BOOLEAN written with its DEFAULT FALSE or not as 00/ff, a wrong length, an empty BOOLEAN, a field
// twice, out of order or unknown) is REJECTED DER_MALFORMED; so is a certificate whose version field is written as v1 or v2
// or is omitted while it carries extensions, where the row reads that certificate in full (the comments of each group below
// say where it does not).
const as = id => ({sameAs: id});
const cases = [];
const add = (id, inputs, expected) => cases.push({id, ...inputs, expected});
const status = (target, issuer, record, more = {}) => ({entry: 'status', target, issuer, record, ...more});

// mtc-responder-*: the delegated responder with the row's basicConstraints value signs a GOOD response for target-v3. A
// responder without basicConstraints or with cA absent gives GOOD; one with cA TRUE is REJECTED RESPONDER_CA_CONSTRAINT.
const responderRows = {
  'seq-empty': 'GOOD', 'ca-ff': 'REJECTED RESPONDER_CA_CONSTRAINT', 'ca-ff-path': 'REJECTED RESPONDER_CA_CONSTRAINT',
  'path-only': as('mtc-responder-seq-empty'), ca01: 'REJECTED DER_MALFORMED', ca00: 'REJECTED DER_MALFORMED',
  len2: 'REJECTED DER_MALFORMED', 'bool-empty': 'REJECTED DER_MALFORMED', 'bool-twice': 'REJECTED DER_MALFORMED',
  'int-first': 'REJECTED DER_MALFORMED', 'extra-field': 'REJECTED DER_MALFORMED'};
for (const [id, expected] of Object.entries(responderRows))
  add(`mtc-responder-${id}`, status('target-v3', 'ca', 'ocsp-k-good', {responder: `responder-${id}`, basicConstraintsHex: FORMS[id]}),
    expected);

// mtc-ca-*: the CA representation with the row's basicConstraints value; the CA signs a GOOD response for target-v3. A CA
// representation with cA TRUE gives GOOD; one without cA TRUE is REJECTED ISSUER_CA_UNPROVEN.
const caRows = {
  'seq-empty': 'REJECTED ISSUER_CA_UNPROVEN', 'ca-ff': 'GOOD', 'ca-ff-path': as('mtc-ca-ca-ff'),
  'path-only': 'REJECTED ISSUER_CA_UNPROVEN', ca01: 'REJECTED DER_MALFORMED', ca00: 'REJECTED DER_MALFORMED',
  len2: 'REJECTED DER_MALFORMED', 'bool-empty': 'REJECTED DER_MALFORMED', 'bool-twice': 'REJECTED DER_MALFORMED',
  'int-first': 'REJECTED DER_MALFORMED', 'extra-field': 'REJECTED DER_MALFORMED'};
for (const [id, expected] of Object.entries(caRows))
  add(`mtc-ca-${id}`, status('target-v3', `ca-${id}`, 'ocsp-ca-good-v3', {basicConstraintsHex: FORMS[id]}), expected);

// v-mtc-target-*: the target in the row's version form; the CA's response revokes it (listed) or says good (unlisted). A
// revoking response gives REVOKED in every form; a good response about a target not in the v3 form is REJECTED DER_MALFORMED.
const targetRows = [
  ['v3-listed', 'v3', 'revoked', 'REVOKED'],
  ['v1-written-listed', 'v1-written', 'revoked', 'REVOKED'],
  ['v2-extensions-listed', 'v2', 'revoked', 'REVOKED'],
  ['omitted-extensions-listed', 'omitted', 'revoked', 'REVOKED'],
  ['v3-unlisted', 'v3', 'good', 'GOOD'],
  ['v1-written-unlisted', 'v1-written', 'good', 'REJECTED DER_MALFORMED'],
  ['v2-extensions-unlisted', 'v2', 'good', 'REJECTED DER_MALFORMED'],
  ['omitted-extensions-unlisted', 'omitted', 'good', 'REJECTED DER_MALFORMED']];
for (const [id, version, state, expected] of targetRows)
  add(`v-mtc-target-${id}`, status(`target-${version}`, 'ca', `ocsp-ca-${state}-${version}`, {version}), expected);

// k-mtc-*: the responder (merged form) signs a GOOD response for target-v3; the caller gives one other MTC certificate of K,
// whose serial a revoked range of the policy holds (listed) or that no range holds (unlisted). A listed certificate of K
// revokes the responder in every form (REJECTED RESPONDER_REVOKED); an unlisted one leaves GOOD.
const keyRows = [
  ['v3-listed', 'key-v3', true, 'REJECTED RESPONDER_REVOKED'],
  ['v1-written-listed', 'key-v1-written', true, 'REJECTED RESPONDER_REVOKED'],
  ['v2-extensions-listed', 'key-v2', true, 'REJECTED RESPONDER_REVOKED'],
  ['omitted-extensions-listed', 'key-omitted', true, 'REJECTED RESPONDER_REVOKED'],
  ['v1-written-unlisted', 'key-v1-written', false, 'GOOD'],
  ['ca00-listed', 'key-ca00', true, 'REJECTED RESPONDER_REVOKED'],
  ['ca01-listed', 'key-ca01', true, 'REJECTED RESPONDER_REVOKED']];
for (const [id, keyCertificate, listed, expected] of keyRows)
  add(`k-mtc-${id}`, status('target-v3', 'ca', 'ocsp-k-good', {responder: 'responder', keys: [keyCertificate],
    revokedRanges: listed ? range(keyCertificate) : []}), expected);

// v-mtc-ca-*: the CA representation in the row's version form; the CA signs a GOOD response for target-v3.
const caVersionRows = [['v1-written', 'v1-written', 'REJECTED DER_MALFORMED'], ['v2-extensions', 'v2', 'REJECTED DER_MALFORMED'],
  ['omitted-extensions', 'omitted', 'REJECTED DER_MALFORMED']];
for (const [id, version, expected] of caVersionRows)
  add(`v-mtc-ca-${id}`, status('target-v3', `ca-${version}`, 'ocsp-ca-good-v3', {version}), expected);

// v-mtc-issuance-*: the standalone issuance assessment of the target in the row's version form.
for (const [id, version, expected] of [['v2-extensions', 'v2', 'reason DER_MALFORMED'],
  ['omitted-extensions', 'omitted', 'reason DER_MALFORMED'], ['v3', 'v3', 'reason ISSUANCE_PROVEN']])
  add(`v-mtc-issuance-${id}`, {entry: 'issuance', certificate: `target-${version}`, version}, expected);

// Checks of the construction before anything is written: the issuance proof of each MTC certificate in the v3 or omitted
// version form is proven when the version field is not judged (the entry without the version check), and each one in the v3
// form is proven by the issuance entry itself.
const check = (label, value, wanted) => { if (value !== wanted) throw new Error(`${label}: ${value}, expected ${wanted}`); };
for (const [id, der] of Object.entries(objects))
  if (/^(target|responder|key)-?/.test(id) && !/v1-written|v2/.test(id)) {
    check(id, assessRawMtcIssuanceBeforeFormCheck({certificateDer: der, policy}).decision, 'ISSUANCE_PROVEN');
    if (!/omitted/.test(id)) check(id, assessRawMtcIssuance({certificateDer: der, policy}).decision, 'ISSUANCE_PROVEN');
  }
check('rows', cases.length, 43);

const corpus = {
  format: 'basic-constraints-form-mtc-v1',
  description: 'The MTC group of the basicConstraints and version form corpus. superior issues the X.509 CA representations of ' +
    'the MTC CA (CA ID 81fd5918): ca in the merged form (basicConstraints 30030101ff, v3), ca-FORM with each basicConstraints value of ' +
    'the rows, ca-VERSION written as [0] 00 (v1-written), [0] 01 (v2) or without a version (omitted). The CA issues MTC ' +
    'certificates with standalone proofs: target-VERSION, the delegated OCSP responder of key K (responder, without ' +
    'basicConstraints) and responder-FORM, and other certificates of K with the same name (key-VERSION, key-ca00, key-ca01). ' +
    'ocsp-ca-STATE-VERSION are responses of the CA about target-VERSION; ocsp-k-good is a GOOD response of K about target-v3. ' +
    'policy is the policy of every row, a row revokedRanges replacing its ranges. Every signature is ML-DSA-87 and every key ' +
    'was generated in memory and discarded.',
  rows: cases.length, times, sourceId: 'basic-constraints-form-mtc-source', compromiseMode: 'use-invalidity-date', policy,
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, {bytes: bytes.length,
    sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')}])),
  serials: Object.fromEntries(Object.entries(serials).map(([id, s]) => [id, String(s)])),
  cases
};
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
console.log(`${Object.keys(objects).length} objects, ${cases.length} rows`);
