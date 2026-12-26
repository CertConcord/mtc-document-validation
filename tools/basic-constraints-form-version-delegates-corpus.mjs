// Writes vectors/raw-basic-constraints-form-version-delegates.json: the version-delegates group of the basicConstraints and
// version form corpus. One MTC CA (CA ID 81fd5918, standalone log 1) issues a standalone MTC target and three kinds of MTC
// delegate, each in four forms of its TBSCertificate version field [0], all with extensions: v3 (a0 03 02 01 02), w0
// (a0 03 02 01 00), w1 (a0 03 02 01 01) and w3 (a0 03 02 01 03). The delegates are a delegated OCSP responder of key K, an
// indirect CRL issuer of key I, and the new key J of that CRL issuer after its own rollover (same name, another key). Every
// delegate carries a standalone issuance proof (a one-entry subtree and the CA cosignature) computed over its own log entry
// as written, so its issuance is proven in every form. K signs a GOOD OCSP response about the target; I signs indirect
// CRLs that do not list or list the target; J signs an indirect CRL that does not list it. Each row reads the target through
// the MTC status entry with one delegate in one form. Every signature is ML-DSA-87; every key is generated in memory and
// discarded, and only public certificates, policies and records are written. The corpus is generated once and frozen.
// Usage: node tools/basic-constraints-form-version-delegates-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {results} from '../reference/basic-constraints-form-run-version-delegates.mjs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-version-delegates.json', root);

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

// RFC 9881 section 2: ML-DSA-87 without parameters; its public key has 2592 bytes.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// The version field [0] of the TBSCertificate in each form of the rows.
const FORMS = {v3: 'a003020102', w0: 'a003020100', w1: 'a003020101', w3: 'a003020103'};
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const certify = ({serial, issuer, issuerKey, subject, subjectKey, extensions}) => signed(seq(hex(FORMS.v3), integer(serial),
  ALGORITHM, issuer, VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);

// The MTC CA and its log. Its CA representation names the CA by its CA ID and states the serial range of the policy.
const FIRST = 1n << 48n, LAST = (2n << 48n) + 255n, ARC = 'oid/1.3.6.1.4.1.32473.24';
const CA_ID = hex('81fd5918');
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), targetKey = key(), K = key(), I = key(), J = key();
const superiorName = name('Synthetic version delegates MTC superior');
const targetName = name('Version delegates MTC target'), responderName = name('Version delegates MTC OCSP responder');
const issuerName = name('Version delegates MTC CRL issuer');
const superior = certify({serial: 1, issuer: superiorName, issuerKey: superiorKey, subject: superiorName, subjectKey: superiorKey,
  extensions: [extension('2.5.29.19', hex('30030101ff')), keyUsage(0x86, 1)]});
const ca = certify({serial: 2, issuer: superiorName, issuerKey: superiorKey, subject: caName, subjectKey: caKey,
  extensions: [extension('2.5.29.19', hex('30030101ff')), keyUsage(0x86, 1),
    extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(FIRST), integer(LAST)))]});

// An MTC certificate: the log entry copies the version field as written, and its leaf hash is over that entry; its proof is
// a one-entry subtree [index, index + 1) with the CA cosignature over it, so the certificate in that form is what the CA
// issued.
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const LABEL = Buffer.from('subtree/v1\n\0', 'ascii');
const statement = (log, start, end, top) => {
  const cosigner = Buffer.from(ARC), origin = Buffer.from(`${ARC}.0.${log}`);
  return cat(LABEL, Buffer.from([cosigner.length]), cosigner, uint(0, 8), Buffer.from([origin.length]), origin, uint(start, 8),
    uint(end, 8), top);
};
const mtc = ({form = 'v3', serial, subject, subjectKey, extensions}) => {
  const log = Number(serial >> 48n), index = Number(serial & (FIRST - 1n)), fields = tlv(0xa3, seq(...extensions));
  const leaf = sha256(hex('00'), hex('00000001'), hex(FORMS[form]), caName, VALIDITY, subject, ALGORITHM,
    octets(sha256(subjectKey.spki)), fields);
  const signature = sign(null, statement(log, index, index + 1, leaf), caKey.privateKey);
  const rows = cat(Buffer.from([CA_ID.length]), CA_ID, uint(signature.length, 2), signature);
  return seq(seq(hex(FORMS[form]), integer(serial), MTC_PROOF, caName, VALIDITY, subject, subjectKey.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(index, 6), uint(index + 1, 6), uint(0, 2), uint(rows.length, 3), rows)));
};

// The target: keyUsage digitalSignature (critical) and a CRL distribution point whose cRLIssuer names the CRL issuer. The
// responder: digitalSignature, id-kp-OCSPSigning and id-pkix-ocsp-nocheck. The CRL issuer and its new key: cRLSign.
const CRL_URI = 'https://status.example.test/version-delegates.crl';
const uri = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'ascii'))));
const TARGET = [keyUsage(0x80, 7), extension('2.5.29.31', seq(seq(uri(CRL_URI), tlv(0xa2, tlv(0xa4, issuerName)))), false)];
const RESPONDER = [keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false),
  extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false)];
const CRL_SIGNS = [keyUsage(0x02, 1)];

const objects = {superior, ca, target: mtc({serial: FIRST, subject: targetName, subjectKey: targetKey, extensions: TARGET})};
let n = 10n;
for (const form of Object.keys(FORMS)) {
  objects[`responder-${form}`] = mtc({form, serial: FIRST + n++, subject: responderName, subjectKey: K, extensions: RESPONDER});
  objects[`crl-issuer-${form}`] = mtc({form, serial: FIRST + n++, subject: issuerName, subjectKey: I, extensions: CRL_SIGNS});
  objects[`crl-issuer-signer-${form}`] = mtc({form, serial: FIRST + n++, subject: issuerName, subjectKey: J, extensions: CRL_SIGNS});
}

// Times in seconds: the OCSP response produced and the CRLs issued a minute before T, the listed target revoked ten minutes
// before T, the state at T.
const T = 1796000000, WEEK = 7 * 86400;
const times = {record: T - 60, revokedAt: T - 600, stateAt: T, receipt: T + 100, knownAt: T + 1000};

// A GOOD OCSP response about the target, ResponderID byName, signed by K.
const certId = seq(seq(oid('2.16.840.1.101.3.4.2.1')), octets(sha256(caName)), octets(sha256(caKey.bits)), integer(FIRST));
const data = seq(tlv(0xa1, responderName), time(times.record),
  seq(seq(certId, hex('8000'), time(times.record), tlv(0xa0, time(times.record + WEEK)))));
objects['ocsp-k-good'] = seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'),
  octets(seq(data, ALGORITHM, bits(sign(null, data, K.privateKey)))))));

// Indirect complete CRLs (v2) of the CRL issuer's name: an IDP with the distribution point and indirectCRL TRUE, critical.
// crl-indirect lists nothing and is signed by I; crl-indirect-listed lists the target, its certificateIssuer entry
// extension naming the CA, and is signed by I; crl-indirect-new lists nothing and is signed by J.
const crl = (k, entries) => signed(seq(integer(1), ALGORITHM, issuerName, time(times.record), time(times.record + WEEK),
  ...(entries.length ? [seq(...entries.map(serial => seq(integer(serial), time(times.revokedAt),
    seq(extension('2.5.29.29', seq(tlv(0xa4, caName)))))))] : []),
  tlv(0xa0, seq(extension('2.5.29.20', integer(1), false), extension('2.5.29.28', seq(uri(CRL_URI), hex('8401ff')))))), k);
objects['crl-indirect'] = crl(I, []);
objects['crl-indirect-listed'] = crl(I, [FIRST]);
objects['crl-indirect-new'] = crl(J, []);

// The policy of every row and of every delegate's proof.
const policy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(FIRST), maxSerial: String(LAST),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};

// Rows: the delegate, its form, the inputs and the expected result: the decision, with the reason when there is one. A
// delegate whose version is written in any form but v3 is refused by its role check, before its record is read.
const M = 'REJECTED DER_MALFORMED';
const FORM_NOTES = {v3: 'version v3', w0: 'version written as 0', w1: 'version written as 1', w3: 'version written as 3'};
const ROLES = {
  responder: {note: 'the delegated OCSP responder signs a GOOD response about the target',
    inputs: form => ({kind: 'OCSP', record: 'ocsp-k-good', responder: `responder-${form}`})},
  'crl-issuer': {note: 'the indirect CRL issuer signs a CRL that does not list the target',
    inputs: form => ({kind: 'CRL', record: 'crl-indirect', crlIssuer: `crl-issuer-${form}`})},
  'crl-issuer-signer': {note: 'the new key of the indirect CRL issuer (v3) signs a CRL that does not list the target',
    inputs: form => ({kind: 'CRL', record: 'crl-indirect-new', crlIssuer: 'crl-issuer-v3', crlIssuerSigner: `crl-issuer-signer-${form}`})}
};
const cases = [];
for (const [role, {note, inputs}] of Object.entries(ROLES))
  for (const form of Object.keys(FORMS))
    cases.push({id: `vd-${role}-${form}`, target: 'target', issuer: 'ca', ...inputs(form), note: `${note}; ${FORM_NOTES[form]}`,
      expected: form === 'v3' ? 'GOOD' : M});
cases.push({id: 'vd-crl-issuer-w1-listed', target: 'target', issuer: 'ca', kind: 'CRL', record: 'crl-indirect-listed',
  crlIssuer: 'crl-issuer-w1', note: `the indirect CRL issuer signs a CRL that lists the target; ${FORM_NOTES.w1}`, expected: M});

const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
const corpus = {
  format: 'basic-constraints-form-version-delegates-v1',
  description: 'The version-delegates group of the basicConstraints and version form corpus. superior issues ca, the X.509 CA ' +
    'representation of the MTC CA (CA ID 81fd5918). The CA issues MTC certificates with standalone proofs: target, whose CRL ' +
    'distribution point names the CRL issuer in cRLIssuer; responder-FORM, a delegated OCSP responder of key K; crl-issuer-FORM, ' +
    'an indirect CRL issuer of key I; and crl-issuer-signer-FORM, the same name with key J. FORM is the version field [0]: v3, ' +
    'w0 (a003020100), w1 (a003020101) or w3 (a003020103). ocsp-k-good is a GOOD response of K about target; crl-indirect and ' +
    'crl-indirect-listed are indirect CRLs signed by I that do not list or list target; crl-indirect-new is one signed by J ' +
    'that does not list it. policy is the policy of every row and of every delegate proof. Every signature is ML-DSA-87 and ' +
    'every key was generated in memory and discarded.',
  rows: cases.length, times, sourceId: 'basic-constraints-form-version-delegates-source', compromiseMode: 'use-invalidity-date',
  crlDistributionPoint: CRL_URI, policy,
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, item(bytes)])), cases};

// Checks of the construction before anything is written: the v3 row of every role reaches GOOD, and the v3 CRL issuer with
// the CRL that lists the target reaches REVOKED, so the listing of that CRL is read.
const actual = new Map(results(corpus).map(r => [r.id, r.actual]));
for (const role of Object.keys(ROLES)) {
  const value = actual.get(`vd-${role}-v3`);
  if (value !== 'GOOD') throw new Error(`vd-${role}-v3: ${value}, expected GOOD`);
}
const [listed] = results({...corpus, cases: [{...cases.at(-1), id: 'listed-v3', crlIssuer: 'crl-issuer-v3'}]});
if (listed.actual !== 'REVOKED') throw new Error(`listed-v3: ${listed.actual}, expected REVOKED`);
if (cases.length !== 13) throw new Error(`rows: ${cases.length}`);
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
console.log(`${Object.keys(objects).length} objects, ${cases.length} rows`);
for (const c of cases) console.log(`${c.id}: ${actual.get(c.id)}${actual.get(c.id) === c.expected ? '' : ` (expected ${c.expected})`}`);
