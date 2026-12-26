// Writes vectors/raw-basic-constraints-form-target-held-responder.json: the target-held-responder group of the basicConstraints
// and version form corpus. Status targets with a form fault that the status entry holds back until the record has decided
// (a version omitted while extensions are present, a cA BOOLEAN written 01, a noRevAvail beside a cA BOOLEAN written 01), and
// targets in the right form, each read with an OCSP response that says good. The response is signed by a delegated responder
// whose own status a complete CRL of the CA shows (RFC 6960 section 4.2.2.2.1), or by the CA itself. The responder CRL lists
// the delegate with keyCompromise before the response was produced (listed), or lists nothing (unlisted); the delegate
// certificate and the response are the same in both. Ordinary X.509 targets of one CA are read by the ordinary raw status
// entry; standalone MTC targets of one MTC CA, whose delegate is an MTC certificate of that CA and whose responder CRL that
// CA signs, are read by the MTC raw status entry. No existing vector holds a delegate or a CA-signed response for a target
// in these forms, and the keys of the earlier groups were discarded, so every object here is built: every TBSCertificate is
// built in its form and signed by its issuer, every MTC certificate carries a standalone issuance proof computed over its own
// log entry, and every signature is ML-DSA-87. Every key is generated in memory and discarded; only public certificates,
// policies and records are written. The corpus is generated once and frozen.
// Usage: node tools/basic-constraints-form-target-held-responder-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {assessRawMtcIssuanceBeforeFormCheck} from '../reference/raw-mtc-issuance.mjs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-target-held-responder.json', root);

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

// Certificates. A version field written as v3, or omitted (w0) while extensions are present.
const VERSIONS = {v3: tlv(0xa0, integer(2)), w0: Buffer.alloc(0)};
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const basic = value => extension('2.5.29.19', hex(value));
const certify = ({version = 'v3', serial, issuer, issuerKey, subject, subjectKey, extensions}) => signed(seq(VERSIONS[version],
  integer(serial), ALGORITHM, issuer, VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);
const CA_FORM = '30030101ff', CA01 = '3003010101', EMPTY = '3000';
const CA_USAGE = keyUsage(0x86, 1), SIGNS = keyUsage(0x80, 7);
// noRevAvail (RFC 9608, id-ce 56), non-critical, value NULL.
const NO_REV_AVAIL = extension('2.5.29.56', hex('0500'), false);
const RESPONDER_URI = 'https://status.example.test/basic-constraints-form-target-held-responder.crl';
const uriName = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'ascii'))));
const RESPONDER_CDP = extension('2.5.29.31', seq(seq(uriName(RESPONDER_URI))), false);
// A delegated responder (RFC 6960 section 4.2.2.2): basicConstraints 3000, digitalSignature, id-kp-OCSPSigning, no
// id-pkix-ocsp-nocheck, and a CRL distribution point for its own status.
const RESPONDER = [basic(EMPTY), SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false), RESPONDER_CDP];

// Times in seconds: the responses produced at S, the state time S + 600, receipts at S + 1800, knowledge through S + 3600;
// the responder CRL issued at S + 60, after the response; a listed delegate revoked with keyCompromise a day before S.
const S = 1798000000, DAY = 86400, WEEK = 7 * DAY;
const STATE = S + 600, RECEIPT = S + 1800, KNOWN = S + 3600, RESPONDER_CRL = S + 60;

// A good OCSP response about one serial, ResponderID byName, signed by the given name and key; the CertID names the
// target's issuer and its key.
const good = (issuerName, issuerKey, serial, by, signer) => {
  const certId = seq(SHA256, octets(sha256(issuerName)), octets(sha256(issuerKey.bits)), integer(serial));
  const data = seq(tlv(0xa1, by), time(S), seq(seq(certId, hex('8000'), time(S), tlv(0xa0, time(S + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(seq(data, ALGORITHM,
    bits(sign(null, data, signer.privateKey)))))));
};
// A complete CRL of the CA about the delegate: it lists the given serial with keyCompromise, or lists nothing.
const responderCrl = (issuerName, k, serial) => {
  const entries = serial === null ? [] : [seq(seq(integer(serial), time(S - DAY), seq(extension('2.5.29.21', enumerated(1), false))))];
  return signed(seq(integer(1), ALGORITHM, issuerName, time(RESPONDER_CRL), time(RESPONDER_CRL + WEEK), ...entries,
    tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), k);
};

const objects = {};

// The ordinary CA (cA TRUE, keyCertSign, cRLSign, digitalSignature), its delegate, its targets and their records.
const cName = name('Basic constraints form target held responder CA'), cKey = key();
const delegateName = name('Basic constraints form target held responder delegate'), delegateKey = key();
const DELEGATE_SERIAL = 8100;
objects['ordinary-issuer'] = certify({serial: 1, issuer: cName, issuerKey: cKey, subject: cName, subjectKey: cKey,
  extensions: [basic(CA_FORM), CA_USAGE]});
objects['ordinary-delegate'] = certify({serial: DELEGATE_SERIAL, issuer: cName, issuerKey: cKey, subject: delegateName,
  subjectKey: delegateKey, extensions: RESPONDER});
objects['ordinary-responder-crl-listed'] = responderCrl(cName, cKey, DELEGATE_SERIAL);
objects['ordinary-responder-crl-unlisted'] = responderCrl(cName, cKey, null);
// Targets: w0 (no version field, no basicConstraints), ca01 (basicConstraints 3003010101), norev-ca01 (noRevAvail and
// basicConstraints 3003010101), v3 (no basicConstraints); each with digitalSignature.
const ORDINARY = {w0: {version: 'w0', extensions: [SIGNS]}, ca01: {extensions: [basic(CA01), SIGNS]},
  'norev-ca01': {extensions: [basic(CA01), SIGNS, NO_REV_AVAIL]}, v3: {extensions: [SIGNS]}};
let serial = 8201;
for (const [form, {version = 'v3', extensions}] of Object.entries(ORDINARY)) {
  objects[`ordinary-target-${form}`] = certify({version, serial, issuer: cName, issuerKey: cKey,
    subject: name(`Basic constraints form target held responder ${serial}`), subjectKey: key(), extensions});
  objects[`ordinary-ocsp-delegate-${form}`] = good(cName, cKey, serial, delegateName, delegateKey);
  objects[`ordinary-ocsp-ca-${form}`] = good(cName, cKey, serial, cName, cKey);
  serial++;
}

// The MTC CA (CA ID 81fd5918, standalone log 1) and its X.509 CA representation under one superior.
const FIRST = 1n << 48n, LAST = (2n << 48n) + 255n, ARC = 'oid/1.3.6.1.4.1.32473.24';
const CA_ID = hex('81fd5918');
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), targetKey = key(), mtcDelegateKey = key();
const superiorName = name('Synthetic basicConstraints form target held responder MTC superior');
objects['mtc-superior'] = certify({serial: 1, issuer: superiorName, issuerKey: superiorKey, subject: superiorName,
  subjectKey: superiorKey, extensions: [basic(CA_FORM), CA_USAGE]});
objects['mtc-issuer'] = certify({serial: 2, issuer: superiorName, issuerKey: superiorKey, subject: caName, subjectKey: caKey,
  extensions: [basic(CA_FORM), CA_USAGE, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(FIRST), integer(LAST)))]});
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
  const leaf = sha256(hex('00'), hex('00000001'), VERSIONS.v3, caName, VALIDITY, subject, ALGORITHM, octets(sha256(subjectKey.spki)), fields);
  const rows = cosignature(CA_ID, sign(null, statement(log, index, index + 1, leaf), caKey.privateKey));
  return seq(seq(VERSIONS.v3, integer(mtcSerial), MTC_PROOF, caName, VALIDITY, subject, subjectKey.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(index, 6), uint(index + 1, 6), uint(0, 2), uint(rows.length, 3), rows)));
};
const policy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(FIRST), maxSerial: String(LAST),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};
// The MTC delegate: an MTC certificate of the CA with the delegate extensions, and the CA's responder CRLs about it.
const mtcDelegateName = name('Basic constraints form target held responder MTC delegate');
const MTC_DELEGATE_SERIAL = FIRST + 30n;
objects['mtc-delegate'] = mtc(MTC_DELEGATE_SERIAL, mtcDelegateName, mtcDelegateKey, RESPONDER);
objects['mtc-responder-crl-listed'] = responderCrl(caName, caKey, MTC_DELEGATE_SERIAL);
objects['mtc-responder-crl-unlisted'] = responderCrl(caName, caKey, null);
// MTC targets: ca01 (basicConstraints 3003010101) and v3 (no basicConstraints); each with digitalSignature.
const MTC_TARGETS = {ca01: [basic(CA01), SIGNS], v3: [SIGNS]};
let n = 40n;
for (const [form, extensions] of Object.entries(MTC_TARGETS)) {
  objects[`mtc-target-${form}`] = mtc(FIRST + n, name(`Basic constraints form target held responder MTC ${n}`), targetKey, extensions);
  objects[`mtc-ocsp-delegate-${form}`] = good(caName, caKey, FIRST + n, mtcDelegateName, mtcDelegateKey);
  objects[`mtc-ocsp-ca-${form}`] = good(caName, caKey, FIRST + n, caName, caKey);
  n++;
}

// Checks of the construction before anything is written: the issuance of every MTC certificate is proven under the policy,
// with the form fault of the target whose basicConstraints cannot be read carried apart.
const FAULTS = {'mtc-delegate': null, 'mtc-target-ca01': 'DER_MALFORMED', 'mtc-target-v3': null};
for (const [id, fault] of Object.entries(FAULTS)) {
  const result = assessRawMtcIssuanceBeforeFormCheck({certificateDer: objects[id], policy: structuredClone(policy)});
  if (result.decision !== 'ISSUANCE_PROVEN' || result.formFault !== fault)
    throw new Error(`${id}: ${result.decision} ${result.reason} ${result.formFault}`);
}

// The rows: id thr-TARGET-RESPONDER, its inputs, its expected result (the decision and its first reason, or the decision
// alone) and a note. A listed delegate gives REJECTED RESPONDER_REVOKED for every target, in a held form or not. With the
// unlisted delegate or the CA, a target in a held form gives REJECTED DER_MALFORMED, and a target in the right form GOOD.
const TARGET_NOTES = {w0: 'ordinary target, version omitted with extensions', ca01: 'ordinary target, basicConstraints 3003010101',
  'norev-ca01': 'ordinary target, noRevAvail and basicConstraints 3003010101', v3: 'ordinary target, v3, no basicConstraints',
  'mtc-ca01': 'standalone MTC target, basicConstraints 3003010101, issuance proven',
  'mtc-v3': 'standalone MTC target, v3, no basicConstraints, issuance proven'};
const RESPONDER_NOTES = {listed: 'a good OCSP response of the delegate, which the responder CRL lists with keyCompromise',
  unlisted: 'a good OCSP response of the delegate, whose responder CRL lists nothing',
  ca: 'a good OCSP response the CA signs itself'};
const RR = 'REJECTED RESPONDER_REVOKED', M = 'REJECTED DER_MALFORMED', G = 'GOOD';
const ROWS = [['w0', 'listed', RR], ['w0', 'unlisted', M], ['w0', 'ca', M],
  ['ca01', 'listed', RR], ['ca01', 'unlisted', M], ['ca01', 'ca', M],
  ['mtc-ca01', 'listed', RR], ['mtc-ca01', 'unlisted', M], ['mtc-ca01', 'ca', M],
  ['v3', 'listed', RR], ['v3', 'ca', G], ['mtc-v3', 'listed', RR], ['norev-ca01', 'listed', RR]];
const cases = ROWS.map(([target, responder, expected]) => {
  const entry = target.startsWith('mtc-') ? 'mtc' : 'ordinary', form = target.replace(/^mtc-/, '');
  const inputs = {entry, kind: 'OCSP', target: `${entry}-target-${form}`, issuer: `${entry}-issuer`,
    record: `${entry}-ocsp-${responder === 'ca' ? 'ca' : 'delegate'}-${form}`,
    ...(responder === 'ca' ? {} : {responder: `${entry}-delegate`, responderCrl: `${entry}-responder-crl-${responder}`})};
  return {id: `thr-${target}-${responder}`, inputs, expected, note: `${TARGET_NOTES[target]}; ${RESPONDER_NOTES[responder]}`};
});
if (cases.length !== 13) throw new Error(`rows: ${cases.length}`);

const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
writeFileSync(OUTPUT, `${JSON.stringify({
  format: 'basic-constraints-form-target-held-responder-v1', sourceId: 'basic-constraints-form-target-held-responder-source',
  responderDistributionPoint: RESPONDER_URI, compromiseMode: 'revocation-time-only',
  times: {stateAt: STATE, knownAt: KNOWN, receiptAt: RECEIPT}, mtcPolicy: policy, rows: cases.length,
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, item(bytes)])), cases}, null, 1)}\n`);
console.log(`${Object.keys(objects).length} objects, ${cases.length} rows`);
