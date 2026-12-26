// Writes vectors/raw-basic-constraints-form-version-entries.json: the version-entries group of the basicConstraints and version
// form corpus. One MTC CA (CA ID 81fd5918) issues one document signing MTC certificate in seven forms of its TBSCertificate
// version field [0], all with extensions: v3 (a0 03 02 01 02), w0 (a0 03 02 01 00), w1 (a0 03 02 01 01), w3 (a0 03 02 01 03),
// noint (a0 03 04 01 02, an OCTET STRING), empty (a0 00) and two (a0 06 02 01 02 02 01 02, two INTEGERs). Each form is the same
// certificate (same serial, subject, key and extensions) as a standalone certificate in log 1 and as a landmark-relative
// certificate in log 2, and every proof is computed over the log entry of the certificate as written: the standalone proof is
// a one-entry subtree with the CA cosignature; the relative certificate is the only entry of a log of size 1, so the landmark
// subtree [0, 1) is the whole tree, and the CA signs that checkpoint directly, inside an LDP response and in a C2SP checkpoint
// note. Each form is read by the standalone issuance entry, the relative issuance entry, the LDP response entry, the
// checkpoint note entry, the MTC status entry with a complete CRL of the CA that does not list or lists the certificate, and a
// detached CAdES B-B signature whose signer is the standalone certificate. Four further rows pair the w1 or v3 form with a
// serial outside the policy range. The CA key is ML-DSA-44, which the checkpoint note form requires of the CA; every other key
// is ML-DSA-87. Every key is generated in memory and discarded, and only public certificates, policies, signatures and records
// are written. The corpus is generated once and frozen.
// Usage: node tools/basic-constraints-form-version-entries-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {results} from '../reference/basic-constraints-form-run-version-entries.mjs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-version-entries.json', root);

// DER
const cat = (...parts) => Buffer.concat(parts);
const hex = value => Buffer.from(value, 'hex');
const tlv = (tag, ...parts) => {
  const value = cat(...parts), size = [];
  for (let n = value.length; n > 0; n = Math.floor(n / 256)) size.unshift(n & 255);
  return cat(Buffer.from(value.length < 128 ? [tag, value.length] : [tag, 128 | size.length, ...size]), value);
};
const seq = (...parts) => tlv(0x30, ...parts);
const sorted = parts => [...parts].sort(Buffer.compare);
const set = (...parts) => tlv(0x31, ...sorted(parts));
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
const sha512 = (...parts) => createHash('sha512').update(cat(...parts)).digest();
const SHA512 = seq(oid('2.16.840.1.101.3.4.2.3'));
const time = seconds => tlv(0x18, Buffer.from(`${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`));
// TLS presentation-language vectors with a length prefix of the given width.
const vector = (width, ...parts) => { const value = cat(...parts); return cat(uint(value.length, width), value); };

// RFC 9881 section 2: ML-DSA-87 and ML-DSA-44 without parameters.
const ALGORITHMS = {'ml-dsa-87': seq(oid('2.16.840.1.101.3.4.3.19')), 'ml-dsa-44': seq(oid('2.16.840.1.101.3.4.3.17'))};
const PUBLIC_KEY_BYTES = {'ml-dsa-87': 2592, 'ml-dsa-44': 1312};
const key = (type = 'ml-dsa-87') => {
  const keys = generateKeyPairSync(type);
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {type, privateKey: keys.privateKey, spki, bits: spki.subarray(-PUBLIC_KEY_BYTES[type]), algorithm: ALGORITHMS[type]};
};
const signed = (tbs, k) => seq(tbs, k.algorithm, bits(sign(null, tbs, k.privateKey)));

// The version field [0] of the TBSCertificate in each form of the rows.
const FORMS = {v3: 'a003020102', w0: 'a003020100', w1: 'a003020101', w3: 'a003020103', noint: 'a003040102', empty: 'a000',
  two: 'a006020102020102'};
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const uri = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'ascii'))));
const certify = ({serial, issuer, issuerKey, subject, subjectKey, extensions}) => signed(seq(hex(FORMS.v3), integer(serial),
  issuerKey.algorithm, issuer, VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);

// The MTC CA and its logs. Its CA representation names the CA by its CA ID and states the serial range of the policy.
const FIRST = 1n << 48n, SECOND = 2n << 48n, LAST = SECOND + 255n, OUTSIDE = LAST + 1n, ARC = 'oid/1.3.6.1.4.1.32473.24';
const CA_ID = hex('81fd5918');
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key('ml-dsa-44'), signerKey = key();
const superiorName = name('Synthetic version entries MTC superior');
const signerName = name('Version entries document signer');
const superior = certify({serial: 1, issuer: superiorName, issuerKey: superiorKey, subject: superiorName, subjectKey: superiorKey,
  extensions: [extension('2.5.29.19', hex('30030101ff')), keyUsage(0x86, 1)]});
const ca = certify({serial: 2, issuer: superiorName, issuerKey: superiorKey, subject: caName, subjectKey: caKey,
  extensions: [extension('2.5.29.19', hex('30030101ff')), keyUsage(0x86, 1),
    extension('1.3.6.1.5.5.7.1.38', seq(caKey.algorithm, integer(FIRST), integer(LAST)))]});

// The document signer: keyUsage digitalSignature (critical) and a CRL distribution point of the CA.
const CRL_URI = 'https://status.example.test/version-entries.crl';
const SIGNER_EXTENSIONS = [keyUsage(0x80, 7), extension('2.5.29.31', seq(seq(uri(CRL_URI))), false)];

// An MTC certificate: the log entry copies the version field as written, and its leaf hash is over that entry. A standalone
// certificate carries a one-entry subtree [index, index + 1) and the CA cosignature over it; a relative one carries the
// subtree [index, index + 1) and no cosignature.
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const LABEL = Buffer.from('subtree/v1\n\0', 'ascii');
const statement = (log, start, end, top, at = 0) => {
  const cosigner = Buffer.from(ARC), origin = Buffer.from(`${ARC}.0.${log}`);
  return cat(LABEL, Buffer.from([cosigner.length]), cosigner, uint(at, 8), Buffer.from([origin.length]), origin, uint(start, 8),
    uint(end, 8), top);
};
const mtc = ({form, serial, standalone}) => {
  const log = Number(serial >> 48n), index = Number(serial & (FIRST - 1n)), fields = tlv(0xa3, seq(...SIGNER_EXTENSIONS));
  const leaf = sha256(hex('00'), hex('00000001'), hex(FORMS[form]), caName, VALIDITY, signerName, signerKey.algorithm,
    octets(sha256(signerKey.spki)), fields);
  let rows = Buffer.alloc(0);
  if (standalone) {
    const signature = sign(null, statement(log, index, index + 1, leaf), caKey.privateKey);
    rows = cat(Buffer.from([CA_ID.length]), CA_ID, uint(signature.length, 2), signature);
  }
  const der = seq(seq(hex(FORMS[form]), integer(serial), MTC_PROOF, caName, VALIDITY, signerName, signerKey.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(index, 6), uint(index + 1, 6), uint(0, 2), uint(rows.length, 3), rows)));
  return {der, leaf, log};
};

// Times in seconds. The relative proofs: the landmark publication admitted an hour before T, the checkpoint of log 2 at
// that time, the LDP response evaluated at T. The status: the CRL issued a minute before T, the listed certificate revoked
// ten minutes before T, the state at T.
const T = 1796000000, WEEK = 7 * 86400;
const times = {landmarkAdmittedAt: T - 3600, checkpoint: T - 3600, ldpEvaluatedAt: T, crl: T - 60, revokedAt: T - 600, stateAt: T,
  receipt: T + 100, knownAt: T + 1000};

// The policies: standalone for the issuance, status and signer entries; relative for the relative entry; the LDP and note
// entries add their own fields.
const policy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(FIRST), maxSerial: String(LAST),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};
// Landmark 1 has tree size 1 and expires after the certificate; landmark 0 is the empty tree.
const landmark = Buffer.from('1\n1 2100000000\n0 0\n', 'ascii');
const relativePolicy = {...policy, representation: 'relative', landmarkPublicationFormat: 'mtc-08-section-6.4.3-lf',
  landmarkPublicationSha256: sha256(landmark).toString('hex'), landmarkAdmittedAt: String(times.landmarkAdmittedAt),
  minimumTrustedTreeSize: '1', landmarkLogOrigin: `${ARC.slice(16)}.0.2`};
const ldpPolicy = {...relativePolicy, ldpEvaluatedAt: String(times.ldpEvaluatedAt), ldpMaxAgeSeconds: String(86400)};

// The relative proofs of a certificate of log 2 whose leaf is the root of a tree of size 1: the CA's direct checkpoint
// signature, an LDP response (draft-ietf-plants-mtc-ldp-00 sections 5.2 to 5.4) with one proof [0, 1) -> 1, and a C2SP
// checkpoint note (mtc-tlog v0.1.0) whose one ML-DSA-44 line is the CA's.
const checkpointMessage = leaf => statement(2, 0, 1, leaf, times.checkpoint);
const ldpResponse = leaf => {
  const signature = sign(null, checkpointMessage(leaf), caKey.privateKey);
  const checkpoint = cat(uint(1, 6), leaf, uint(times.checkpoint, 8), vector(3, vector(1, CA_ID), vector(2, signature)));
  const proof = cat(uint(0, 6), uint(1, 6), leaf, uint(1, 6), leaf, vector(2));
  return cat(vector(3, landmark), vector(3, checkpoint), vector(2, proof));
};
const NOTE_NAME = ARC, NOTE_ORIGIN = `${ARC}.0.2`;
const noteKeyId = sha256(Buffer.from(NOTE_NAME, 'utf8'), hex('0a06'), caKey.bits).subarray(0, 4);
const note = leaf => {
  const signature = sign(null, checkpointMessage(leaf), caKey.privateKey);
  const line = cat(noteKeyId, uint(times.checkpoint, 8), signature).toString('base64');
  return Buffer.from(`${NOTE_ORIGIN}\n1\n${leaf.toString('base64')}\n\n\u2014 ${NOTE_NAME} ${line}\n`, 'utf8');
};

// CAdES (RFC 5652): SignedData with SHA-512 digests and the three signed attributes (contentType data, messageDigest of the
// document, signingCertificateV2 with the SHA-256 hash of the certificate); the ML-DSA-87 signature is over the DER SET of
// the signed attributes.
const document = Buffer.from('CertConcord synthetic document for version field forms of a signer\n', 'utf8');
const OIDS = {data: oid('1.2.840.113549.1.7.1'), signedData: oid('1.2.840.113549.1.7.2'), contentType: oid('1.2.840.113549.1.9.3'),
  messageDigest: oid('1.2.840.113549.1.9.4'), signingCertificateV2: oid('1.2.840.113549.1.9.16.2.47')};
const cades = (certificate, serial) => {
  const attributes = set(seq(OIDS.contentType, set(OIDS.data)), seq(OIDS.messageDigest, set(octets(sha512(document)))),
    seq(OIDS.signingCertificateV2, set(seq(seq(seq(octets(sha256(certificate))))))));
  const signerInfo = seq(integer(1), seq(caName, integer(serial)), SHA512, cat(hex('a0'), attributes.subarray(1)), signerKey.algorithm,
    octets(sign(null, attributes, signerKey.privateKey)));
  return seq(OIDS.signedData, tlv(0xa0, seq(integer(1), set(SHA512), seq(OIDS.data), set(signerInfo))));
};

// Complete CRLs (v2) of the CA, signed with its key, without issuingDistributionPoint: crl-unlisted lists no certificate,
// crl-listed lists the standalone serial without a reason.
const crl = entries => signed(seq(integer(1), caKey.algorithm, caName, time(times.crl), time(times.crl + WEEK),
  ...(entries.length ? [seq(...entries.map(serial => seq(integer(serial), time(times.revokedAt))))] : []),
  tlv(0xa0, seq(extension('2.5.29.20', integer(entries.length + 1), false)))), caKey);

const objects = {superior, ca, document, landmark, 'crl-unlisted': crl([]), 'crl-listed': crl([FIRST])};
const leaves = {};
const relativeObjects = (id, leaf) => {
  leaves[id] = leaf;
  objects[`checkpoint-${id}`] = checkpointMessage(leaf);
  objects[`checkpoint-signature-${id}`] = sign(null, checkpointMessage(leaf), caKey.privateKey);
  objects[`ldp-${id}`] = ldpResponse(leaf);
  objects[`note-${id}`] = note(leaf);
};
for (const form of Object.keys(FORMS)) {
  objects[`standalone-${form}`] = mtc({form, serial: FIRST, standalone: true}).der;
  objects[`cades-${form}`] = cades(objects[`standalone-${form}`], FIRST);
  const relative = mtc({form, serial: SECOND, standalone: false});
  objects[`relative-${form}`] = relative.der;
  relativeObjects(`relative-${form}`, relative.leaf);
}
// The serial outside the policy range: a standalone certificate in log 2 at index 256 and a relative one with the proofs of
// its own leaf, in the w1 and v3 forms.
for (const form of ['w1', 'v3']) {
  objects[`standalone-outside-${form}`] = mtc({form, serial: OUTSIDE, standalone: true}).der;
  const relative = mtc({form, serial: OUTSIDE, standalone: false});
  objects[`relative-outside-${form}`] = relative.der;
  relativeObjects(`relative-outside-${form}`, relative.leaf);
}

// Rows: the entry, the form, the inputs and the expected result: the decision, with the reason when there is one.
const M = 'REJECTED DER_MALFORMED';
const PROVEN = {issuance: 'ISSUANCE_PROVEN', relative: 'RELATIVE_ISSUANCE_BOUND', ldp: 'LDP_RELATIVE_ISSUANCE_BOUND',
  'tlog-note': 'RELATIVE_ISSUANCE_BOUND', 'status-unlisted': 'GOOD', 'status-listed': 'REVOKED', signer: 'CADES_BOUND_CLAIMS'};
const NOTES = {issuance: 'the standalone issuance entry', relative: 'the relative issuance entry with the direct checkpoint signature',
  ldp: 'the LDP response entry', 'tlog-note': 'the checkpoint note entry',
  'status-unlisted': 'the MTC status entry with a CRL of the CA that does not list the certificate',
  'status-listed': 'the MTC status entry with a CRL of the CA that lists the certificate before the state time',
  signer: 'a CAdES B-B signature whose signer is the standalone certificate'};
const FORM_NOTES = {v3: 'version v3', w0: 'version written as 0', w1: 'version written as 1', w3: 'version written as 3',
  noint: 'version field holding an OCTET STRING', empty: 'empty version field', two: 'version field holding two INTEGERs'};
const relativeInputs = id => ({checkpoint: `checkpoint-${id}`, checkpointSignature: `checkpoint-signature-${id}`,
  referenceTreeSize: 1, referenceRootHex: leaves[id].toString('hex')});
const inputs = (entry, form, outside = false) => {
  const s = outside ? `standalone-outside-${form}` : `standalone-${form}`, r = outside ? `relative-outside-${form}` : `relative-${form}`;
  switch (entry) {
    case 'issuance': return {certificate: s};
    case 'relative': return {certificate: r, landmark: 'landmark', ...relativeInputs(r)};
    case 'ldp': return {certificate: r, response: `ldp-${r}`};
    case 'tlog-note': return {certificate: r, landmark: 'landmark', checkpointNote: `note-${r}`,
      checkpointNoteSha256: sha256(objects[`note-${r}`]).toString('hex')};
    case 'status-unlisted': return {certificate: s, issuer: 'ca', record: 'crl-unlisted'};
    case 'status-listed': return {certificate: s, issuer: 'ca', record: 'crl-listed'};
    case 'signer': return {certificate: s, signedData: `cades-${form}`, document: 'document'};
  }
  throw new Error(entry);
};
const predicted = (entry, form) => form === 'v3' ? PROVEN[entry]
  : entry === 'status-listed' && ['w0', 'w1', 'w3'].includes(form) ? 'REVOKED' : M;
const cases = [];
for (const entry of Object.keys(PROVEN))
  for (const form of Object.keys(FORMS))
    cases.push({id: `${entry}-${form}`, entry: entry.startsWith('status') ? 'status' : entry, form, ...inputs(entry, form),
      note: `${NOTES[entry]}; ${FORM_NOTES[form]}`, expected: predicted(entry, form)});
for (const [entry, form, expected] of [['issuance', 'w1', M], ['issuance', 'v3', 'REJECTED MTC_SERIAL'], ['relative', 'w1', M],
  ['relative', 'v3', 'REJECTED MTC_SERIAL']])
  cases.push({id: `q2-${entry}-${form}-serial`, entry, form, ...inputs(entry, form, true),
    note: `${NOTES[entry]}; ${FORM_NOTES[form]} and a serial outside the policy range`, expected});

const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
const corpus = {
  format: 'basic-constraints-form-version-entries-v1',
  description: 'The version-entries group of the basicConstraints and version form corpus. superior issues ca, the X.509 CA ' +
    'representation of the MTC CA (CA ID 81fd5918, ML-DSA-44 key). The CA issues one document signing certificate in seven forms ' +
    'of its version field [0]: v3, w0 (a003020100), w1 (a003020101), w3 (a003020103), noint (a003040102), empty (a000) and two ' +
    '(a006020102020102). standalone-FORM is the certificate in log 1 with a standalone proof; relative-FORM is the same certificate ' +
    'in log 2, the only entry of a tree of size 1. checkpoint-ID and checkpoint-signature-ID are the CA\'s direct checkpoint of ' +
    'that tree and its signature, ldp-ID an LDP response and note-ID a checkpoint note over it; landmark is the landmark ' +
    'publication. crl-unlisted and crl-listed are complete CRLs of the CA. cades-FORM is a detached CAdES B-B signature of ' +
    'standalone-FORM over document. The -outside- certificates carry a serial outside the policy range. Each row names its ' +
    'entry and inputs; policy is the standalone policy, relativePolicy and ldpPolicy the relative ones, a note row adding its ' +
    'checkpointNoteSha256. Every key was generated in memory and discarded.',
  rows: cases.length, times, sourceId: 'basic-constraints-form-version-entries-source', compromiseMode: 'use-invalidity-date',
  crlDistributionPoint: CRL_URI, policy, relativePolicy, ldpPolicy,
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, item(bytes)])), cases};

// Checks of the construction before anything is written: the v3 row of every entry reaches its proven or positive result.
const actual = new Map(results(corpus).map(r => [r.id, r.actual]));
for (const entry of Object.keys(PROVEN)) {
  const value = actual.get(`${entry}-v3`);
  if (value !== PROVEN[entry]) throw new Error(`${entry}-v3: ${value}, expected ${PROVEN[entry]}`);
}
if (cases.length !== 53) throw new Error(`rows: ${cases.length}`);
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
console.log(`${Object.keys(objects).length} objects, ${cases.length} rows`);
for (const c of cases) console.log(`${c.id}: ${actual.get(c.id)}${actual.get(c.id) === c.expected ? '' : ` (expected ${c.expected})`}`);
