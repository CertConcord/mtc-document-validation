// Writes vectors/raw-basic-constraints-form-status-target-bc.json: the status-target-bc group of the basicConstraints and
// version form corpus. Status targets whose basicConstraints value is written in one form each (absent, the empty SEQUENCE,
// or a value that cannot be read), each read with four status records: a CRL that lists the target without a reason, a CRL
// that lists it with certificateHold, an OCSP response with status unknown, and a CRL that does not list it. Each pair is read
// by the ordinary raw status entry (an ordinary X.509 target of one CA) and by the MTC raw status entry (a standalone MTC
// target of one MTC CA, whose issuance proof is computed over its own log entry in that form). Only the basicConstraints
// value differs between the targets of one entry; every TBSCertificate is built in its form and signed by its issuer. Every
// signature is ML-DSA-87. Every key is generated in memory and discarded; only public certificates, policies and records are
// written. The corpus is generated once and frozen.
// Usage: node tools/basic-constraints-form-status-target-bc-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {assessRawMtcIssuance} from '../reference/raw-mtc-issuance.mjs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-status-target-bc.json', root);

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
const uint = (value, width) => hex(BigInt(value).toString(16).padStart(2 * width, '0'));
const sha256 = (...parts) => createHash('sha256').update(cat(...parts)).digest();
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

// The basicConstraints values of the rows, written as the extnValue's content; none writes no basicConstraints. The values
// from seq-empty to extra-field are those of the status-roles corpus; pl-nonmin is cA TRUE with a pathLenConstraint
// written 02 02 00 00 (not minimal).
const FORMS = {none: null, 'seq-empty': '3000', ca01: '3003010101', ca00: '3003010100', len2: '30040102ff00',
  'bool-empty': '30020100', 'bool-twice': '30060101ff0101ff', 'int-first': '30060201000101ff',
  'extra-field': '30080101ff0201000500', 'pl-nonmin': '30070101ff02020000'};
const CONTROLS = ['none', 'seq-empty'];
const STATUSES = ['crl-revoked', 'crl-hold', 'ocsp-unknown', 'crl-good'];

// Certificates
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const V3 = tlv(0xa0, integer(2));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const basic = form => FORMS[form] === null ? [] : [extension('2.5.29.19', hex(FORMS[form]))];
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions) => signed(seq(V3, integer(serial), ALGORITHM, issuer,
  VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);
const URI = 'https://status.example.test/basic-constraints-form-target-bc.crl';
const uriName = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'ascii'))));
const CDP = extension('2.5.29.31', seq(seq(uriName(URI))), false);
const CA_USAGE = keyUsage(0x86, 1), SIGNS = keyUsage(0x80, 7);

// Times in seconds: records issued at S, the state time S + 600, receipts at S + 1800, knowledge through S + 3600; a listed
// target was revoked a day before S.
const S = 1798000000, DAY = 86400, WEEK = 7 * DAY;
const STATE = S + 600, RECEIPT = S + 1800, KNOWN = S + 3600;

// Records of an issuer (its name and key) about its targets. A CRL lists every given serial (no reason, or certificateHold)
// or none; an OCSP response about one serial with status unknown is signed by the issuer directly (ResponderID byName).
const crl = (issuerName, k, serials, listing) => {
  const entries = listing === 'good' ? [] : serials.map(serial => seq(integer(serial), time(S - DAY),
    ...(listing === 'hold' ? [seq(extension('2.5.29.21', enumerated(6), false))] : [])));
  return signed(seq(integer(1), ALGORITHM, issuerName, time(S), time(S + WEEK), ...(entries.length ? [seq(...entries)] : []),
    tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), k);
};
const unknown = (issuerName, k, serial) => {
  const certId = seq(SHA256, octets(sha256(issuerName)), octets(sha256(k.bits)), integer(serial));
  const data = seq(tlv(0xa1, issuerName), time(S), seq(seq(certId, hex('8200'), time(S), tlv(0xa0, time(S + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(seq(data, ALGORITHM,
    bits(sign(null, data, k.privateKey)))))));
};
const objects = {};
const recordsOf = (prefix, issuerName, k, serials) => {
  for (const [status, listing] of [['crl-revoked', 'revoked'], ['crl-hold', 'hold'], ['crl-good', 'good']])
    objects[`${prefix}-${status}`] = crl(issuerName, k, Object.values(serials), listing);
  for (const [form, serial] of Object.entries(serials)) objects[`${prefix}-ocsp-unknown-${form}`] = unknown(issuerName, k, serial);
};

// The ordinary CA (cA TRUE, keyCertSign, cRLSign, digitalSignature) and its targets: the row's basicConstraints (critical),
// keyUsage digitalSignature and a CRL distribution point naming URI.
const cName = name('Basic constraints form target bc CA'), cKey = key();
objects['ordinary-issuer'] = certify(1, cName, cKey, cName, cKey, [extension('2.5.29.19', hex('30030101ff')), CA_USAGE]);
const ordinarySerials = {};
let serial = 7201;
for (const form of Object.keys(FORMS)) {
  ordinarySerials[form] = serial;
  objects[`ordinary-target-${form}`] = certify(serial, cName, cKey, name(`Basic constraints form target bc ${serial}`), key(),
    [...basic(form), SIGNS, CDP]);
  serial++;
}
recordsOf('ordinary', cName, cKey, ordinarySerials);

// The MTC CA (CA ID 81fd5918, standalone log 1) and its X.509 CA representation under one superior, as in the MTC group.
const FIRST = 1n << 48n, LAST = (2n << 48n) + 255n, ARC = 'oid/1.3.6.1.4.1.32473.24';
const CA_ID = hex('81fd5918');
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), targetKey = key();
const superiorName = name('Synthetic basicConstraints form target bc MTC superior');
objects['mtc-superior'] = certify(1, superiorName, superiorKey, superiorName, superiorKey,
  [extension('2.5.29.19', hex('30030101ff')), CA_USAGE]);
objects['mtc-issuer'] = certify(2, superiorName, superiorKey, caName, caKey, [extension('2.5.29.19', hex('30030101ff')), CA_USAGE,
  extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(FIRST), integer(LAST)))]);
// An MTC certificate: the log entry holds the TBSCertificate fields as written, and its proof is a one-entry subtree
// [index, index + 1) with the CA cosignature over it.
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const LABEL = Buffer.from('subtree/v1\n\0', 'ascii');
const statement = (log, start, end, top) => {
  const cosigner = Buffer.from(ARC), origin = Buffer.from(`${ARC}.0.${log}`);
  return cat(LABEL, Buffer.from([cosigner.length]), cosigner, uint(0, 8), Buffer.from([origin.length]), origin, uint(start, 8),
    uint(end, 8), top);
};
const cosignature = (id, signature) => cat(Buffer.from([id.length]), id, uint(signature.length, 2), signature);
const mtc = (mtcSerial, subject, subjectKey, extensions) => {
  const log = Number(mtcSerial >> 48n), index = Number(mtcSerial & (FIRST - 1n)), fields = tlv(0xa3, seq(...extensions));
  const leaf = sha256(hex('00'), hex('00000001'), V3, caName, VALIDITY, subject, ALGORITHM, octets(sha256(subjectKey.spki)), fields);
  const rows = cosignature(CA_ID, sign(null, statement(log, index, index + 1, leaf), caKey.privateKey));
  return seq(seq(V3, integer(mtcSerial), MTC_PROOF, caName, VALIDITY, subject, subjectKey.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(index, 6), uint(index + 1, 6), uint(0, 2), uint(rows.length, 3), rows)));
};
const policy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(FIRST), maxSerial: String(LAST),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};
const mtcSerials = {};
let n = 20n;
for (const form of Object.keys(FORMS)) {
  mtcSerials[form] = FIRST + n;
  objects[`mtc-target-${form}`] = mtc(FIRST + n, name(`Basic constraints form target bc MTC ${n}`), targetKey,
    [...basic(form), SIGNS, CDP]);
  n++;
}
recordsOf('mtc', caName, caKey, mtcSerials);

// Checks of the construction before anything is written: every MTC target's issuance is proven under the policy.
for (const form of Object.keys(FORMS)) {
  const result = assessRawMtcIssuance({certificateDer: objects[`mtc-target-${form}`], policy: structuredClone(policy)});
  if (result.decision !== 'ISSUANCE_PROVEN') throw new Error(`mtc-target-${form}: ${result.decision} ${result.reason}`);
}

// The rows: id st-ENTRY-FORM-STATUS, its inputs, its expected result (the decision and its first reason, or the decision
// alone) and a note. On both entries, a target without basicConstraints or with the empty SEQUENCE gives the record's own
// result: REVOKED, INDETERMINATE CRL_CERTIFICATE_ON_HOLD, UNKNOWN or GOOD. A target whose basicConstraints value cannot be
// read (a BOOLEAN written as 01 or with its DEFAULT FALSE, a wrong length, an empty BOOLEAN, a BOOLEAN twice, an INTEGER
// before the BOOLEAN, an extra field, a pathLenConstraint that is not minimal) still gives REVOKED for a CRL that lists it
// without a reason, and REJECTED DER_MALFORMED for every other record.
const R = 'REVOKED', HOLD = 'INDETERMINATE CRL_CERTIFICATE_ON_HOLD', UNK = 'UNKNOWN', G = 'GOOD', M = 'REJECTED DER_MALFORMED';
const OWN = {'crl-revoked': R, 'crl-hold': HOLD, 'ocsp-unknown': UNK, 'crl-good': G};
const expectedOf = (entry, form, status) => CONTROLS.includes(form) || status === 'crl-revoked' ? OWN[status] : M;
const FORM_NOTES = {none: 'no basicConstraints', 'seq-empty': 'basicConstraints 3000',
  ...Object.fromEntries(Object.entries(FORMS).filter(([form]) => !CONTROLS.includes(form))
    .map(([form, value]) => [form, `basicConstraints ${value}, cannot be read`]))};
const STATUS_NOTES = {'crl-revoked': 'a CRL listing the target without a reason',
  'crl-hold': 'a CRL listing the target with certificateHold', 'ocsp-unknown': 'an OCSP response with status unknown',
  'crl-good': 'a CRL not listing the target'};
const cases = [];
for (const entry of ['ordinary', 'mtc'])
  for (const form of Object.keys(FORMS))
    for (const status of STATUSES) {
      const kind = status.startsWith('crl-') ? 'CRL' : 'OCSP';
      cases.push({id: `st-${entry}-${form}-${status}`,
        inputs: {entry, kind, target: `${entry}-target-${form}`, issuer: `${entry}-issuer`,
          record: kind === 'CRL' ? `${entry}-${status}` : `${entry}-ocsp-unknown-${form}`},
        expected: expectedOf(entry, form, status),
        note: `${entry === 'mtc' ? 'standalone MTC' : 'ordinary'} target, ${FORM_NOTES[form]}; ${STATUS_NOTES[status]}`});
    }
if (cases.length !== 80) throw new Error(`rows: ${cases.length}`);

const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
writeFileSync(OUTPUT, `${JSON.stringify({
  format: 'basic-constraints-form-status-target-bc-v1', sourceId: 'basic-constraints-form-status-target-bc-source',
  distributionPoint: URI, compromiseMode: 'revocation-time-only', times: {stateAt: STATE, knownAt: KNOWN, receiptAt: RECEIPT},
  mtcPolicy: policy, rows: cases.length,
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, item(bytes)])), cases}, null, 1)}\n`);
console.log(`${Object.keys(objects).length} objects, ${cases.length} rows`);
