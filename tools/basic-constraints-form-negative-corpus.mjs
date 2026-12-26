// Writes vectors/raw-basic-constraints-form-negative.json: the negative group of the basicConstraints and version form corpus.
// One MTC CA (CA ID 81fd5918, standalone log 1) with its X.509 CA representation under one superior, one MTC target
// certificate with a standalone issuance proof, and direct CRLs of the CA, each carrying a critical issuingDistributionPoint
// with a fullName URI and, per row, one boolean written FALSE (81 01 00, 82 01 00, 84 01 00 or 85 01 00) or none; a CRL lists
// the target's serial with no reason at a time before stateAt, or lists nothing. The rows run through the MTC status entry with
// kind CRL and negativeEvidence true. Every certificate and CRL is signed by its issuer over its final bytes; every signature
// is ML-DSA-87; every key is generated in memory and discarded, and only public certificates, policies and records are
// written. The two baseline rows (no boolean written) take the result of the status entry on their CRL, which this generator
// computes and writes as their expected result. The corpus is generated once and frozen.
// Usage: node tools/basic-constraints-form-negative-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {assessRawMtcIssuance} from '../reference/raw-mtc-issuance.mjs';
import {results} from '../reference/basic-constraints-form-run-negative.mjs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-negative.json', root);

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
// UTCTime (RFC 5280 section 5.1.2.4: dates before 2050).
const utc = seconds => tlv(0x17, Buffer.from(`${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(2, 14)}Z`));

// RFC 9881 section 2: ML-DSA-87 without parameters; its public key has 2592 bytes.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

const V3 = tlv(0xa0, integer(2));
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const certify = ({serial, issuer, issuerKey, subject, subjectKey, extensions}) => signed(seq(V3,
  integer(serial), ALGORITHM, issuer, VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);

// The MTC CA and its log. Its CA representation names the CA by its CA ID and states the serial range of the policy.
const FIRST = 1n << 48n, LAST = (2n << 48n) + 255n, ARC = 'oid/1.3.6.1.4.1.32473.24';
const CA_ID = hex('81fd5918');
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), targetKey = key();
const superiorName = name('Synthetic basicConstraints form negative superior');
const targetName = name('Basicconstraints form negative target');
const serialRange = extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(FIRST), integer(LAST)));
const superior = certify({serial: 1, issuer: superiorName, issuerKey: superiorKey, subject: superiorName, subjectKey: superiorKey,
  extensions: [extension('2.5.29.19', hex('30030101ff')), keyUsage(0x86, 1)]});
// keyUsage digitalSignature, keyCertSign and cRLSign.
const ca = certify({serial: 2, issuer: superiorName, issuerKey: superiorKey, subject: caName, subjectKey: caKey,
  extensions: [extension('2.5.29.19', hex('30030101ff')), keyUsage(0x86, 1), serialRange]});

// An MTC certificate with a standalone proof: a one-entry subtree [index, index + 1) with the CA cosignature over it.
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const LABEL = Buffer.from('subtree/v1\n\0', 'ascii');
const statement = (log, start, end, top) => {
  const cosigner = Buffer.from(ARC), origin = Buffer.from(`${ARC}.0.${log}`);
  return cat(LABEL, Buffer.from([cosigner.length]), cosigner, uint(0, 8), Buffer.from([origin.length]), origin, uint(start, 8),
    uint(end, 8), top);
};
const row = (id, signature) => cat(Buffer.from([id.length]), id, uint(signature.length, 2), signature);
const mtc = ({serial, subject, subjectKey, extensions}) => {
  const log = Number(serial >> 48n), index = Number(serial & (FIRST - 1n)), fields = tlv(0xa3, seq(...extensions));
  const leaf = sha256(hex('00'), hex('00000001'), V3, caName, VALIDITY, subject, ALGORITHM, octets(sha256(subjectKey.spki)), fields);
  const rows = row(CA_ID, sign(null, statement(log, index, index + 1, leaf), caKey.privateKey));
  return seq(seq(V3, integer(serial), MTC_PROOF, caName, VALIDITY, subject, subjectKey.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(index, 6), uint(index + 1, 6), uint(0, 2), uint(rows.length, 3), rows)));
};
const TARGET_SERIAL = FIRST + 5n;
const target = mtc({serial: TARGET_SERIAL, subject: targetName, subjectKey: targetKey, extensions: [keyUsage(0x80, 7)]});

// Times in seconds: the CRL is issued at thisUpdate, before stateAt, and the listing is earlier still.
const T = 1796000000;
const WEEK = 7 * 86400;
const times = {stateAt: T, thisUpdate: T - 1, revokedAt: T - 10, nextUpdate: T - 1 + WEEK, receipt: T + 100, knownAt: T + 1000};
const DISTRIBUTION_POINT = 'http://crl.example.test/basic-constraints-form-negative.crl';

// A direct complete CRL of the CA (v2) with a critical issuingDistributionPoint: a fullName URI and, when flag is given, the
// boolean of that context tag written FALSE (tag 01 00); cRLNumber non-critical. listed: one entry for the target's serial,
// without entry extensions (no reason).
const idp = flag => seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(DISTRIBUTION_POINT, 'ascii')))),
  ...(flag ? [hex(`${flag}0100`)] : []));
let crlNumber = 1;
const crl = (flag, listed) => signed(seq(integer(1), ALGORITHM, caName, utc(times.thisUpdate), utc(times.nextUpdate),
  ...(listed ? [seq(seq(integer(TARGET_SERIAL), utc(times.revokedAt)))] : []),
  tlv(0xa0, seq(extension('2.5.29.28', idp(flag)), extension('2.5.29.20', integer(crlNumber++), false)))), caKey);

const objects = {superior, ca, target};
const FLAGS = {'81': 'onlyContainsUserCerts', '82': 'onlyContainsCACerts', '84': 'indirectCRL', '85': 'onlyContainsAttributeCerts'};
objects['crl-control-unlisted'] = crl(null, false);
objects['crl-control-listed'] = crl(null, true);
for (const flag of Object.keys(FLAGS)) {
  objects[`crl-${flag}-00-unlisted`] = crl(flag, false);
  objects[`crl-${flag}-00-listed`] = crl(flag, true);
}

// The MTC policy of every row.
const mtcPolicy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(FIRST), maxSerial: String(LAST),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};

// The rows. A boolean of the issuingDistributionPoint written FALSE is its DEFAULT value, which DER forbids writing, so an
// unlisted CRL that carries one is REJECTED DER_MALFORMED; a listed CRL with it gives the same result as the listed baseline
// row. The baseline rows' expected results are computed below (null here).
const as = id => ({sameAs: id});
const cases = [];
const add = (id, record, idpBoolean, listed, expected) => cases.push({id, record,
  idpBoolean: idpBoolean ? `${idpBoolean}0100` : null, listed, expected});
add('neg-control-unlisted', 'crl-control-unlisted', null, false, null);
add('neg-control-listed', 'crl-control-listed', null, true, null);
for (const flag of Object.keys(FLAGS)) {
  add(`neg-${flag}-00-unlisted`, `crl-${flag}-00-unlisted`, flag, false, 'REJECTED DER_MALFORMED');
  add(`neg-${flag}-00-listed`, `crl-${flag}-00-listed`, flag, true, as('neg-control-listed'));
}

// Checks of the construction before anything is written.
const check = (label, value, wanted) => { if (value !== wanted) throw new Error(`${label}: ${value}, expected ${wanted}`); };
check('target', assessRawMtcIssuance({certificateDer: target, policy: mtcPolicy}).decision, 'ISSUANCE_PROVEN');
check('rows', cases.length, 10);

const corpus = {
  format: 'basic-constraints-form-negative-v1',
  description: 'The negative group of the basicConstraints and version form corpus. superior issues the X.509 CA ' +
    'representation ca of the MTC CA (CA ID 81fd5918); the CA issues the MTC certificate target with a standalone proof and ' +
    'the direct CRLs crl-control-STATE (issuingDistributionPoint with a fullName URI only) and crl-FLAG-00-STATE (the same with ' +
    'the boolean of context tag FLAG written FALSE: 81 onlyContainsUserCerts, 82 onlyContainsCACerts, 84 indirectCRL, 85 ' +
    'onlyContainsAttributeCerts). A listed CRL lists the target serial with no reason at revokedAt; an unlisted CRL lists ' +
    'nothing. Each row runs the MTC status entry with kind CRL and negativeEvidence true under mtcPolicy and compromiseMode ' +
    'revocation-time-only. Every signature is ML-DSA-87 and every key was generated in memory and discarded.',
  rows: cases.length, times, sourceId: 'basic-constraints-form-negative-source', compromiseMode: 'revocation-time-only',
  distributionPoint: DISTRIBUTION_POINT, mtcPolicy, targetSerial: String(TARGET_SERIAL),
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, {bytes: bytes.length,
    sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')}])),
  cases
};

// The baseline rows: their result on the status entry, recorded as expected.
const baseline = cases.filter(c => c.expected === null).map(c => c.id);
const actual = new Map(results(corpus).map(r => [r.id, r.actual]));
for (const c of corpus.cases) if (c.expected === null) c.expected = actual.get(c.id);
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
console.log(`${Object.keys(objects).length} objects, ${cases.length} rows`);
for (const c of corpus.cases) if (baseline.includes(c.id)) console.log(`${c.id}: ${c.expected}`);
