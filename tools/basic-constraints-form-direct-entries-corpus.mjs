// Writes vectors/raw-basic-constraints-form-direct-entries.json: the direct-entries group of the basicConstraints and version
// form corpus. Three exported entries are called directly, each with a certificate in a version or basicConstraints form:
// the CAdES long-term values (assessLongTermValues) with an MTC signer as the status target, the raw evidence record entry
// (assessRawErs) with a TSA as the stamp's signer, and the CAdES entry used for a PDF signature (assessCadesForPdf) with an MTC
// signer.
// Long-term values: one MTC CA (CA ID 81fd5919) issues one document signing MTC certificate as a standalone certificate in
// log 1, in the version forms of the version-entries group, v3 (a0 03 02 01 02), w0 (a0 03 02 01 00), w1 (a0 03 02 01 01) and
// w3 (a0 03 02 01 03), without basicConstraints, and in version v3 with a critical basicConstraints written in one of the
// forms of the status-roles group, ca01 (30 03 01 01 01), ca00 (30 03 01 01 00) or len2 (30 04 01 02 ff 00). Each proof is a
// one-entry subtree over the log entry of the certificate as written, with the CA cosignature. Two complete CRLs of the CA:
// lt-crl-unlisted lists no certificate, lt-crl-listed lists the signer, revoked ten minutes before the state time. Two stamps:
// after, whose upper bound is one second before that revocation, and before, whose lower bound is 100 seconds after it. The
// CA key is ML-DSA-44; every other key is ML-DSA-87. Every key is generated in memory and discarded.
// Evidence records and the PDF CAdES entry use merged objects, copied with their source named in the vector: the TSA group
// tokens of tsa-bc-seq-empty (v3), tsa-version-v1-written (w0) and tsa-version-v2-extensions (w1) over its object covered,
// each inside a new unsigned RFC 4998 EvidenceRecord without a hash tree, and the version-entries B-B signatures cades-FORM of
// standalone-FORM over document. No w3 TSA token exists in the merged corpora.
// The generator records each row's result as its expected result, after checking that every v3 row gives its control result.
// The corpus is generated once and frozen.
// Usage: node tools/basic-constraints-form-direct-entries-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {results} from '../reference/basic-constraints-form-run-direct-entries.mjs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-direct-entries.json', root);
const SOURCES = {'version-entries': 'vectors/raw-basic-constraints-form-version-entries.json',
  tsa: 'vectors/raw-basic-constraints-form-tsa.json'};
const merged = Object.fromEntries(Object.entries(SOURCES).map(([name, path]) => [name, JSON.parse(readFileSync(new URL(path, root)))]));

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
const time = seconds => tlv(0x18, Buffer.from(`${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`));
// The elements of a DER SEQUENCE (definite lengths only).
const elements = der => {
  const header = at => {
    const first = der[at + 1];
    if (first < 128) return {start: at + 2, length: first};
    let length = 0;
    for (let i = 0; i < (first & 127); i++) length = length * 256 + der[at + 2 + i];
    return {start: at + 2 + (first & 127), length};
  };
  const outer = header(0), out = [];
  for (let at = outer.start; at < outer.start + outer.length;) {
    const {start, length} = header(at);
    out.push(der.subarray(at, start + length));
    at = start + length;
  }
  return out;
};

// RFC 9881 section 2: ML-DSA-87 and ML-DSA-44 without parameters.
const ALGORITHMS = {'ml-dsa-87': seq(oid('2.16.840.1.101.3.4.3.19')), 'ml-dsa-44': seq(oid('2.16.840.1.101.3.4.3.17'))};
const key = (type = 'ml-dsa-87') => {
  const keys = generateKeyPairSync(type);
  return {type, privateKey: keys.privateKey, spki: keys.publicKey.export({format: 'der', type: 'spki'}), algorithm: ALGORITHMS[type]};
};
const signed = (tbs, k) => seq(tbs, k.algorithm, bits(sign(null, tbs, k.privateKey)));

// The forms of the long-term rows: the version field [0] of the TBSCertificate, and the basicConstraints value, if any.
const VERSIONS = {v3: 'a003020102', w0: 'a003020100', w1: 'a003020101', w3: 'a003020103'};
const BASIC_CONSTRAINTS = {ca01: '3003010101', ca00: '3003010100', len2: '30040102ff00'};
const FORMS = {...Object.fromEntries(Object.entries(VERSIONS).map(([id, version]) => [id, {version}])),
  ...Object.fromEntries(Object.entries(BASIC_CONSTRAINTS).map(([id, basic]) => [id, {version: VERSIONS.v3, basic}]))};
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const uri = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'ascii'))));
const certify = ({serial, issuer, issuerKey, subject, subjectKey, extensions}) => signed(seq(hex(VERSIONS.v3), integer(serial),
  issuerKey.algorithm, issuer, VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);

// The MTC CA. Its CA representation names the CA by its CA ID and states the serial range of the policy.
const FIRST = 1n << 48n, LAST = (2n << 48n) + 255n, ARC = 'oid/1.3.6.1.4.1.32473.25';
const CA_ID = hex('81fd5919');
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key('ml-dsa-44'), signerKey = key();
const superiorName = name('Synthetic direct entries MTC superior');
const signerName = name('Direct entries document signer');
const superior = certify({serial: 1, issuer: superiorName, issuerKey: superiorKey, subject: superiorName, subjectKey: superiorKey,
  extensions: [extension('2.5.29.19', hex('30030101ff')), keyUsage(0x86, 1)]});
const ca = certify({serial: 2, issuer: superiorName, issuerKey: superiorKey, subject: caName, subjectKey: caKey,
  extensions: [extension('2.5.29.19', hex('30030101ff')), keyUsage(0x86, 1),
    extension('1.3.6.1.5.5.7.1.38', seq(caKey.algorithm, integer(FIRST), integer(LAST)))]});

// The document signer: a critical basicConstraints in the form of the row if it has one, keyUsage digitalSignature (critical)
// and a CRL distribution point of the CA.
const CRL_URI = 'https://status.example.test/direct-entries.crl';
const signerExtensions = basic => [...(basic ? [extension('2.5.29.19', hex(basic))] : []), keyUsage(0x80, 7),
  extension('2.5.29.31', seq(seq(uri(CRL_URI))), false)];

// A standalone MTC certificate: the log entry copies the version field and the extensions as written, and its leaf hash is
// over that entry; the proof is the one-entry subtree [index, index + 1) and the CA cosignature over it.
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const LABEL = Buffer.from('subtree/v1\n\0', 'ascii');
const statement = (log, start, end, top) => {
  const cosigner = Buffer.from(ARC), origin = Buffer.from(`${ARC}.0.${log}`);
  return cat(LABEL, Buffer.from([cosigner.length]), cosigner, uint(0, 8), Buffer.from([origin.length]), origin, uint(start, 8),
    uint(end, 8), top);
};
const mtc = ({version, basic}) => {
  const serial = FIRST, log = Number(serial >> 48n), index = Number(serial & (FIRST - 1n));
  const fields = tlv(0xa3, seq(...signerExtensions(basic)));
  const leaf = sha256(hex('00'), hex('00000001'), hex(version), caName, VALIDITY, signerName, signerKey.algorithm,
    octets(sha256(signerKey.spki)), fields);
  const signature = sign(null, statement(log, index, index + 1, leaf), caKey.privateKey);
  const rows = cat(Buffer.from([CA_ID.length]), CA_ID, uint(signature.length, 2), signature);
  return seq(seq(hex(version), integer(serial), MTC_PROOF, caName, VALIDITY, signerName, signerKey.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(index, 6), uint(index + 1, 6), uint(0, 2), uint(rows.length, 3), rows)));
};

// Times in seconds: the CRLs issued a minute before T, the listed certificate revoked ten minutes before T, the state at T.
// Stamps in microseconds: after ends one second before the revocation; before starts 100 seconds after it, before the CRLs.
const T = 1796000000, WEEK = 7 * 86400;
const times = {crl: T - 60, revokedAt: T - 600, stateAt: T};
const micros = seconds => BigInt(seconds) * 1000000n;
const stampOf = (lower, upper) => ({genTimeMicros: String((micros(lower) + micros(upper)) / 2n),
  accuracyMicros: String((micros(upper) - micros(lower)) / 2n), claimedUpperBoundMicros: String(micros(upper))});
const stamps = {after: stampOf(times.revokedAt - 2, times.revokedAt - 1), before: stampOf(times.revokedAt + 100, times.revokedAt + 101)};
const longTermPolicy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(FIRST),
  maxSerial: String(LAST), caIdHex: CA_ID.toString('hex'),
  cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};

// Complete CRLs (v2) of the CA, signed with its key, without issuingDistributionPoint.
const crl = entries => signed(seq(integer(1), caKey.algorithm, caName, time(times.crl), time(times.crl + WEEK),
  ...(entries.length ? [seq(...entries.map(serial => seq(integer(serial), time(times.revokedAt))))] : []),
  tlv(0xa0, seq(extension('2.5.29.20', integer(entries.length + 1), false)))), caKey);

const objects = new Map([['lt-superior', superior], ['lt-ca', ca], ['lt-crl-unlisted', crl([])], ['lt-crl-listed', crl([FIRST])]]);
for (const [form, spec] of Object.entries(FORMS)) objects.set(`lt-signer-${form}`, mtc(spec));

// Merged objects, copied: each names the vector and the object it is copied from.
const from = new Map();
const copy = (source, id, as = id) => {
  objects.set(as, Buffer.from(merged[source].objects[id].derBase64, 'base64'));
  from.set(as, {vector: SOURCES[source], id});
};
copy('version-entries', 'document');
for (const form of ['v3', 'w0', 'w1', 'w3']) {
  copy('version-entries', `standalone-${form}`);
  copy('version-entries', `cades-${form}`);
}
copy('tsa', 'issuer', 'tsa-issuer');
copy('tsa', 'covered');
// An RFC 4998 EvidenceRecord with one ArchiveTimeStamp and no reducedHashtree: version 1, digestAlgorithms SHA-256 (no
// parameters), the TimeStampToken of the merged response, whose imprint is the SHA-256 of covered.
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1'));
const TSAS = {v3: 'tsa-bc-seq-empty', w0: 'tsa-version-v1-written', w1: 'tsa-version-v2-extensions'};
for (const tsa of Object.values(TSAS)) {
  copy('tsa', tsa);
  copy('tsa', `response-${tsa}`);
  const token = elements(objects.get(`response-${tsa}`))[1];
  objects.set(`er-${tsa}`, seq(integer(1), seq(SHA256), seq(seq(seq(token)))));
}

// Rows, with expected null: the result of the row as this generator computes it (written as expected).
const FORM_NOTES = {v3: 'version v3', w0: 'version written as 0', w1: 'version written as 1', w3: 'version written as 3',
  ca01: 'version v3, basicConstraints cA written 01', ca00: 'version v3, basicConstraints cA written 00, its DEFAULT FALSE written out',
  len2: 'version v3, basicConstraints cA a BOOLEAN of two bytes'};
const RECORD_NOTES = {unlisted: 'a complete CRL of the CA that does not list the signer, the stamp ending before the revocation time of lt-crl-listed',
  'revoked-after': 'a complete CRL of the CA that lists the signer revoked after the stamp\'s upper bound',
  'revoked-before': 'a complete CRL of the CA that lists the signer revoked before the stamp\'s lower bound'};
const RECORDS = {unlisted: ['lt-crl-unlisted', 'after'], 'revoked-after': ['lt-crl-listed', 'after'],
  'revoked-before': ['lt-crl-listed', 'before']};
const cases = [];
const longTerm = (form, record) => cases.push({id: `lt-direct-${form}-${record}`,
  inputs: {entry: 'long-term-values', certificate: `lt-signer-${form}`, issuer: 'lt-ca', record: RECORDS[record][0],
    stamp: RECORDS[record][1], timestampSlots: ['lt-superior', 'document']},
  expected: null, note: `assessLongTermValues called directly, the MTC signer as status target; ${FORM_NOTES[form]}; ${RECORD_NOTES[record]}`});
for (const form of ['v3', 'w0', 'w1', 'w3']) for (const record of Object.keys(RECORDS)) longTerm(form, record);
for (const form of ['ca01', 'ca00', 'len2']) longTerm(form, 'revoked-after');
longTerm('ca01', 'unlisted');
for (const [form, tsa] of Object.entries(TSAS))
  cases.push({id: `ers-${form}`, inputs: {entry: 'ers', evidence: `er-${tsa}`, tsa, tsaIssuer: 'tsa-issuer', object: 'covered'},
    expected: null, note: `assessRawErs with an EvidenceRecord without a hash tree over covered; the TSA ${tsa}, ${FORM_NOTES[form]}`});
for (const form of ['v3', 'w0', 'w1', 'w3'])
  cases.push({id: `pdf-${form}`, inputs: {entry: 'cades-for-pdf', signedData: `cades-${form}`, certificate: `standalone-${form}`,
    document: 'document'}, expected: null,
    note: `assessCadesForPdf with the version-entries B-B signature of standalone-${form} over document; ${FORM_NOTES[form]}`});

const item = (id, bytes) => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64'),
  ...(from.has(id) ? {from: from.get(id)} : {})});
const ve = merged['version-entries'], tc = merged.tsa;
const corpus = {
  format: 'basic-constraints-form-direct-entries-v1',
  description: 'The direct-entries group of the basicConstraints and version form corpus. lt-superior issues lt-ca, the X.509 CA ' +
    'representation of an MTC CA (CA ID 81fd5919, ML-DSA-44 key), which issues one document signing certificate lt-signer-FORM ' +
    'in log 1 with a standalone proof, in the version forms v3, w0, w1 and w3 and, in version v3, with a critical ' +
    'basicConstraints in the forms ca01, ca00 and len2. lt-crl-unlisted and lt-crl-listed are complete CRLs of that CA; stamps ' +
    'after and before are the stamp objects of the long-term rows, whose policy is longTermPolicy. er-TSA is an unsigned ' +
    'EvidenceRecord without a hash tree around the token of response-TSA, judged under timestampPolicy. Objects with from are ' +
    'copies of merged objects of the named vector; cadesPolicy is the policy of the version-entries vector. Every key was ' +
    'generated in memory and discarded.',
  rows: cases.length, sources: SOURCES, times, stamps, sourceId: 'basic-constraints-form-direct-entries-source',
  compromiseMode: 'use-invalidity-date', crlDistributionPoint: CRL_URI, longTermPolicy, cadesPolicy: ve.policy,
  timestampPolicy: {policyOid: tc.policyOid, maxAccuracyMicros: tc.maxAccuracyMicros},
  objects: Object.fromEntries([...objects].map(([id, bytes]) => [id, item(id, bytes)])), cases};

// Checks before anything is written: every copy has the bytes of its merged object, and every v3 row gives its control result.
for (const [id, source] of from) {
  const original = Object.entries(SOURCES).find(([, path]) => path === source.vector)[0];
  if (corpus.objects[id].sha256 !== merged[original].objects[source.id].sha256) throw new Error(`copy ${id}`);
}
const actual = new Map(results(corpus).map(r => [r.id, r.actual]));
const CONTROLS = {'lt-direct-v3-unlisted': 'returns CRL GOOD', 'lt-direct-v3-revoked-after': `returns CRL REVOKED revoked at ${times.revokedAt}`,
  'lt-direct-v3-revoked-before': 'throws CADES_LT_REVOKED', 'ers-v3': 'BOUND_CLAIMS', 'pdf-v3': 'CADES_BOUND_CLAIMS'};
for (const [id, value] of Object.entries(CONTROLS))
  if (actual.get(id) !== value) throw new Error(`control row ${id} gives ${actual.get(id)}, not ${value}`);
if (cases.length !== 23) throw new Error(`rows: ${cases.length}`);
for (const c of corpus.cases) if (c.expected === null) c.expected = actual.get(c.id);
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
console.log(`${objects.size} objects, ${cases.length} rows`);
for (const c of corpus.cases) console.log(`${c.id}: ${actual.get(c.id)}`);
