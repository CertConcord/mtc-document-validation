// Writes vectors/raw-basic-constraints-form-archive-version.json: the archive-version group of the basicConstraints and version
// form corpus. One TSA certificate under its CA is written in five forms of its TBSCertificate version field [0]: v3 (a0 03 02 01
// 02), w0 (a0 03 02 01 00), w1 (a0 03 02 01 01), w3 (a0 03 02 01 03) and noint (a0 03 04 01 02, an OCTET STRING); each form is the
// same certificate (serial, names, key and extensions) signed by the CA over its own TBSCertificate. The archive TSA status step
// reads one stamp of the TSA (profile sections 6.3 and P6.3) with no record, with a complete CRL of the CA that does not list the
// TSA, with one that lists it before the stamp, or with one that lists it after the stamp; every CRL is without
// issuingDistributionPoint. A TSA certificate with a version fault shows no absence of revocation, while a revocation that a CRL
// lists still counts where the certificate can be read (profile section P1.2.19). Two further rows run the chain step with the v3
// or w1 form as the signature timestamp's TSA and no record. Every signature is ML-DSA-87; every key is generated in memory and
// discarded, and only public certificates and records are written. The corpus is generated once and frozen.
// Usage: node tools/basic-constraints-form-archive-version-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {results} from '../reference/basic-constraints-form-run-archive-version.mjs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-archive-version.json', root);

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
const time = seconds => tlv(0x18, Buffer.from(`${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`));

// RFC 9881 section 2: ML-DSA-87 without parameters.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  return {privateKey: keys.privateKey, spki: keys.publicKey.export({format: 'der', type: 'spki'})};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// The version field [0] of the TBSCertificate in each form of the TSA certificate.
const FORMS = {v3: 'a003020102', w0: 'a003020100', w1: 'a003020101', w3: 'a003020103', noint: 'a003040102'};
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const certify = (form, serial, issuer, issuerKey, subject, subjectKey, extensions) => signed(seq(hex(FORMS[form]), integer(serial),
  ALGORITHM, issuer, VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);

// The TSA under its CA: the CA (v3) has keyCertSign and cRLSign; the TSA certificate is an end-entity certificate with
// timeStamping, written in each form and signed by the CA over that form's TBSCertificate.
const TSA_SERIAL = 3702, OTHER_SERIAL = 9999;
const issuerKey = key(), tsaKey = key();
const issuerName = name('Basic constraints form archive version TSA CA');
const issuer = certify('v3', 1, issuerName, issuerKey, issuerName, issuerKey,
  [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)]);
const tsaName = name('Basic constraints form archive version TSA');
const TSA_EXTENSIONS = [extension('2.5.29.19', seq()), keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))];

// Times in seconds: the stamp is at T with an accuracy of one second, the CRLs are issued at T + 600. before: the TSA revoked one day
// before the stamp; after: revoked 100 seconds after it, with reason superseded.
const T = 1796000000, DAY = 86400, WEEK = 7 * DAY;
const times = {stamp: T, crl: T + 600, revokedBefore: T - DAY, revokedAfter: T + 100, other: T - 2 * DAY};
const LISTINGS = {unlisted: [], before: [[TSA_SERIAL, times.revokedBefore, null]], after: [[TSA_SERIAL, times.revokedAfter, 4]]};

// A complete CRL (v2) of the CA without issuingDistributionPoint: it always lists OTHER_SERIAL, a serial no certificate of the
// corpus has, with reason superseded, then the listing; cRLNumber non-critical.
let crlNumber = 1;
const entryOf = ([serial, at, reason]) => seq(integer(serial), time(at),
  ...(reason === null ? [] : [seq(extension('2.5.29.21', enumerated(reason), false))]));
const crl = listing => signed(seq(integer(1), ALGORITHM, issuerName, time(times.crl), time(times.crl + WEEK),
  seq(...[[OTHER_SERIAL, times.other, 4], ...LISTINGS[listing]].map(entryOf)),
  tlv(0xa0, seq(extension('2.5.29.20', integer(crlNumber++), false)))), issuerKey);

const objects = {'tsa-issuer': issuer};
for (const form of Object.keys(FORMS)) objects[`tsa-${form}`] = certify(form, TSA_SERIAL, issuerName, issuerKey, tsaName, tsaKey, TSA_EXTENSIONS);
for (const listing of Object.keys(LISTINGS)) objects[`crl-${listing}`] = crl(listing);

// The rows: the step, the TSA certificate and the records.
const RECORDS = {none: [], unlisted: ['crl-unlisted'], 'listed-before': ['crl-before'], 'listed-after': ['crl-after']};
const RECORD_NOTES = {none: 'no record', unlisted: 'a complete CRL of the CA that does not list the TSA',
  'listed-before': 'a complete CRL of the CA that lists the TSA as revoked before the stamp',
  'listed-after': 'a complete CRL of the CA that lists the TSA as revoked after the stamp, reason superseded'};
const FORM_NOTES = {v3: 'version v3', w0: 'version written as 0', w1: 'version written as 1', w3: 'version written as 3',
  noint: 'version field holding an OCTET STRING'};
const cases = [];
for (const form of Object.keys(FORMS))
  for (const [records, list] of Object.entries(RECORDS))
    cases.push({id: `av-${form}-${records}`, inputs: {step: 'archive', tsa: `tsa-${form}`, records: list},
      expected: null, note: `the archive TSA status step on one stamp; TSA certificate with ${FORM_NOTES[form]}; ${RECORD_NOTES[records]}`});
for (const form of ['v3', 'w1'])
  cases.push({id: `av-chain-${form}`, inputs: {step: 'chain', tsa: `tsa-${form}`, records: []}, expected: null,
    note: `the chain step with only the signature timestamp; its TSA certificate with ${FORM_NOTES[form]}; no record`});

const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
const corpus = {format: 'basic-constraints-form-archive-version-v1',
  description: 'One TSA certificate under its CA (tsa-issuer) in five forms of its version field [0]: tsa-v3, tsa-w0 (a003020100), ' +
    'tsa-w1 (a003020101), tsa-w3 (a003020103) and tsa-noint (a003040102), each signed by the CA over its own TBSCertificate. ' +
    'crl-unlisted, crl-before and crl-after are complete CRLs of the CA without issuingDistributionPoint that do not list the TSA ' +
    'serial, list it before the stamp, or list it after the stamp. An archive row runs the archive TSA status step on one stamp of ' +
    'its TSA at times.stamp with an accuracy of one second, with its records and no OCSP response; a chain row runs the chain step ' +
    'with that TSA as the signature timestamp\'s TSA at the same time, no archive timestamp and no record. Every signature is ' +
    'ML-DSA-87; every key was generated in memory and discarded.',
  times, tsaSerial: TSA_SERIAL, rows: cases.length,
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, item(bytes)])), cases};

// Checks of the construction before anything is written: the v3 rows reach their control results.
const CONTROL = {'av-v3-none': 'NOT_REVOKED_IN_EVIDENCE supported', 'av-v3-unlisted': 'NOT_REVOKED_IN_EVIDENCE supported',
  'av-v3-listed-before': 'REVOKED ARCHIVE_TSA_REVOKED', 'av-v3-listed-after': 'REVOKED_AFTER supported',
  'av-chain-v3': 'NOT_REVOKED_IN_EVIDENCE supported'};
const actual = new Map(results(corpus).map(r => [r.id, r.actual]));
for (const [id, value] of Object.entries(CONTROL))
  if (actual.get(id) !== value) throw new Error(`${id}: ${actual.get(id)}, expected ${value}`);
if (cases.length !== 22) throw new Error(`rows: ${cases.length}`);
for (const c of corpus.cases) c.expected = actual.get(c.id);
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
console.log(`${Object.keys(objects).length} objects, ${cases.length} rows`);
for (const c of corpus.cases) console.log(`${c.id}: ${actual.get(c.id)}`);
