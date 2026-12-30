// Writes vectors/raw-basic-constraints-form-archive-idp.json: CRLs about one TSA read by the archive TSA status step on one stamp of
// the TSA (profile sections 6.3 and P6.3), each a complete CRL of the TSA's CA, with no issuingDistributionPoint, with one whose only
// field is onlyContainsUserCerts written TRUE (81 01 ff), or with one whose only field is onlyContainsUserCerts written FALSE (81 01
// 00), which DER never encodes (X.690 (02/2021) section 11.5). A CRL lists the TSA's serial before the stamp, after it, or not at all.
// A revocation before the stamp that a CRL with the FALSE flag lists still counts; when it lists none or a later one, the CRL cannot be
// assessed (DER_MALFORMED), so it shows no absence of revocation. Every certificate and CRL is signed by its issuer over its final bytes; every signature is
// ML-DSA-87; every key is generated in memory and discarded, and only public certificates and records are written. The corpus is
// generated once and frozen.
// Usage: node tools/basic-constraints-form-archive-idp-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {results} from '../reference/basic-constraints-form-run-archive-idp.mjs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-archive-idp.json', root);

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

const VERSION = tlv(0xa0, integer(2));
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions) => signed(seq(VERSION, integer(serial),
  ALGORITHM, issuer, VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);

// The TSA under its CA: the CA has keyCertSign and cRLSign; the TSA certificate is an end-entity certificate with timeStamping.
const TSA_SERIAL = 3701, OTHER_SERIAL = 9999;
const issuerKey = key(), tsaKey = key();
const issuerName = name('Basic constraints form archive IDP TSA CA');
const issuer = certify(1, issuerName, issuerKey, issuerName, issuerKey, [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)]);
const tsa = certify(TSA_SERIAL, issuerName, issuerKey, name('Basic constraints form archive IDP TSA'), tsaKey,
  [extension('2.5.29.19', seq()), keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))]);

// Times in seconds: the stamp is at T with an accuracy of one second, the CRLs are issued at T + 600. before: the TSA revoked one day
// before the stamp; after: revoked 100 seconds after it, with reason superseded.
const T = 1796000000, DAY = 86400, WEEK = 7 * DAY;
const times = {stamp: T, crl: T + 600, revokedBefore: T - DAY, revokedAfter: T + 100, other: T - 2 * DAY};
const LISTINGS = {unlisted: [], before: [[TSA_SERIAL, times.revokedBefore, null]], after: [[TSA_SERIAL, times.revokedAfter, 4]]};
// The issuingDistributionPoint forms: none, onlyContainsUserCerts TRUE, onlyContainsUserCerts written FALSE.
const IDP = {none: null, ff: '8101ff', '00': '810100'};

// A complete CRL (v2) of the CA: it always lists OTHER_SERIAL, a serial no certificate of the corpus has, with reason superseded,
// then the listing; cRLNumber non-critical, issuingDistributionPoint critical when present.
let crlNumber = 1;
const entryOf = ([serial, at, reason]) => seq(integer(serial), time(at),
  ...(reason === null ? [] : [seq(extension('2.5.29.21', enumerated(reason), false))]));
const crl = (idp, listing) => signed(seq(integer(1), ALGORITHM, issuerName, time(times.crl), time(times.crl + WEEK),
  seq(...[[OTHER_SERIAL, times.other, 4], ...LISTINGS[listing]].map(entryOf)),
  tlv(0xa0, seq(extension('2.5.29.20', integer(crlNumber++), false),
    ...(IDP[idp] ? [extension('2.5.29.28', seq(hex(IDP[idp])))] : [])))), issuerKey);

const objects = {'tsa-issuer': issuer, tsa};
const crlId = (idp, listing) => `crl-${idp}-${listing}`;
for (const [idp, listing] of [['none', 'unlisted'], ['ff', 'unlisted'], ['00', 'unlisted'], ['none', 'before'], ['00', 'before'],
  ['none', 'after'], ['00', 'after']]) objects[crlId(idp, listing)] = crl(idp, listing);

// The rows. expected null: the result of the row as this generator computes it (written as expected); {sameAs}: the result of that
// row in the same run.
const as = id => ({sameAs: id});
const cases = [];
const add = (id, crls, note, expected) => cases.push({id, crls, note, expected});
add('ai-noidp-unlisted', [crlId('none', 'unlisted')], 'no issuingDistributionPoint; the TSA is not listed', null);
add('ai-ff-unlisted', [crlId('ff', 'unlisted')], 'onlyContainsUserCerts TRUE; the TSA is not listed', as('ai-noidp-unlisted'));
add('ai-00-unlisted', [crlId('00', 'unlisted')], 'onlyContainsUserCerts written FALSE; the TSA is not listed, so the CRL cannot be assessed',
  'UNREAD_RECORD DER_MALFORMED');
add('ai-noidp-listed-before', [crlId('none', 'before')], 'no issuingDistributionPoint; the TSA revoked before the stamp', null);
add('ai-00-listed-before', [crlId('00', 'before')], 'onlyContainsUserCerts written FALSE; the revocation listed before the stamp counts',
  as('ai-noidp-listed-before'));
add('ai-noidp-listed-after', [crlId('none', 'after')], 'no issuingDistributionPoint; the TSA revoked after the stamp', null);
add('ai-00-listed-after', [crlId('00', 'after')], 'onlyContainsUserCerts written FALSE; the revocation listed after the stamp does not refuse it, so the CRL cannot be assessed',
  'UNREAD_RECORD DER_MALFORMED');
add('ai-00-unlisted-plus-right', [crlId('00', 'unlisted'), crlId('none', 'unlisted')],
  'the FALSE-flag CRL that lists nothing beside a right complete CRL that lists nothing: it still cannot be assessed',
  'UNREAD_RECORD DER_MALFORMED');

const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
const corpus = {format: 'basic-constraints-form-archive-idp-v1',
  description: 'Complete CRLs of the CA of one TSA, with no issuingDistributionPoint, with onlyContainsUserCerts TRUE, or with ' +
    'onlyContainsUserCerts written FALSE; each lists the TSA serial before the stamp, after it, or not at all. Each row runs the ' +
    'archive TSA status step on one stamp of the TSA at times.stamp with an accuracy of one second, with its CRLs and no OCSP ' +
    'response. Every signature is ML-DSA-87; every key was generated in memory and discarded.',
  times, tsaSerial: TSA_SERIAL, rows: cases.length,
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, item(bytes)])), cases};
const actual = new Map(results(corpus).map(r => [r.id, r.actual]));
for (const c of corpus.cases) if (c.expected === null) c.expected = actual.get(c.id);
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
console.log(`${Object.keys(objects).length} objects, ${cases.length} rows`);
for (const c of corpus.cases) console.log(`${c.id}: ${actual.get(c.id)}`);
