// Writes vectors/raw-basic-constraints-form-issuance-bc.json: the issuance-bc group of the basicConstraints and version form
// corpus. One MTC CA (CA ID 81fd5918) issues one document signing MTC certificate in four forms of its basicConstraints: v3
// (no basicConstraints), ca01 (3003010101, cA written as 01), ca00 (3003010100, cA FALSE written out) and len2 (30040102ff00,
// a BOOLEAN of length 2), the values of the status-roles corpus. Each form is the same certificate (same serial, subject, key
// and other extensions) as a standalone certificate in log 1 and as a landmark-relative certificate in log 2, and every proof
// is computed over the log entry of the certificate as written: the standalone proof is a one-entry subtree with the CA
// cosignature; the relative certificate is the only entry of a log of size 1, so the landmark subtree [0, 1) is the whole
// tree, and the CA signs that checkpoint directly. Each form is read by the standalone issuance entry and by the relative
// issuance entry. Every key is ML-DSA-87, generated in memory and discarded; only public certificates, policies, signatures
// and records are written. The corpus is generated once and frozen.
// Usage: node tools/basic-constraints-form-issuance-bc-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {assessRawMtcIssuanceBeforeFormCheck} from '../reference/raw-mtc-issuance.mjs';
import {assessRawMtcRelativeIssuanceBeforeFormCheck} from '../reference/raw-mtc-relative.mjs';
import {results} from '../reference/basic-constraints-form-run-issuance-bc.mjs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-issuance-bc.json', root);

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

// RFC 9881 section 2: ML-DSA-87 without parameters.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  return {privateKey: keys.privateKey, spki: keys.publicKey.export({format: 'der', type: 'spki'})};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// The basicConstraints values of the rows, written as the extnValue's content; v3 writes no basicConstraints.
const FORMS = {v3: null, ca01: '3003010101', ca00: '3003010100', len2: '30040102ff00'};
const FORM_NOTES = {v3: 'no basicConstraints', ca01: 'basicConstraints 3003010101, cannot be read',
  ca00: 'basicConstraints 3003010100, cannot be read', len2: 'basicConstraints 30040102ff00, cannot be read'};

// Certificates
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const V3 = tlv(0xa0, integer(2));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const basic = form => FORMS[form] === null ? [] : [extension('2.5.29.19', hex(FORMS[form]))];
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions) => signed(seq(V3, integer(serial), ALGORITHM, issuer,
  VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);
const URI = 'https://status.example.test/basic-constraints-form-issuance-bc.crl';
const uriName = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'ascii'))));
const CDP = extension('2.5.29.31', seq(seq(uriName(URI))), false);
const CA_USAGE = keyUsage(0x86, 1), SIGNS = keyUsage(0x80, 7);

// The MTC CA and its logs, and its X.509 CA representation under one superior. The CA representation names the CA by its CA
// ID and states the serial range of the policy.
const FIRST = 1n << 48n, SECOND = 2n << 48n, LAST = SECOND + 255n, ARC = 'oid/1.3.6.1.4.1.32473.24';
const CA_ID = hex('81fd5918');
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), signerKey = key();
const superiorName = name('Synthetic basicConstraints form issuance bc MTC superior');
const signerName = name('Basic constraints form issuance bc document signer');
const objects = {};
objects.superior = certify(1, superiorName, superiorKey, superiorName, superiorKey,
  [extension('2.5.29.19', hex('30030101ff')), CA_USAGE]);
objects.ca = certify(2, superiorName, superiorKey, caName, caKey, [extension('2.5.29.19', hex('30030101ff')), CA_USAGE,
  extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(FIRST), integer(LAST)))]);

// An MTC certificate: the log entry holds the TBSCertificate fields as written, and its leaf hash is over that entry. A
// standalone certificate carries a one-entry subtree [index, index + 1) and the CA cosignature over it; a relative one carries
// the subtree [index, index + 1) and no cosignature.
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const LABEL = Buffer.from('subtree/v1\n\0', 'ascii');
const statement = (log, start, end, top, at = 0) => {
  const cosigner = Buffer.from(ARC), origin = Buffer.from(`${ARC}.0.${log}`);
  return cat(LABEL, Buffer.from([cosigner.length]), cosigner, uint(at, 8), Buffer.from([origin.length]), origin, uint(start, 8),
    uint(end, 8), top);
};
const mtc = ({form, serial, standalone}) => {
  const log = Number(serial >> 48n), index = Number(serial & (FIRST - 1n));
  const fields = tlv(0xa3, seq(...basic(form), SIGNS, CDP));
  const leaf = sha256(hex('00'), hex('00000001'), V3, caName, VALIDITY, signerName, ALGORITHM, octets(sha256(signerKey.spki)), fields);
  let rows = Buffer.alloc(0);
  if (standalone) {
    const signature = sign(null, statement(log, index, index + 1, leaf), caKey.privateKey);
    rows = cat(Buffer.from([CA_ID.length]), CA_ID, uint(signature.length, 2), signature);
  }
  const der = seq(seq(V3, integer(serial), MTC_PROOF, caName, VALIDITY, signerName, signerKey.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(index, 6), uint(index + 1, 6), uint(0, 2), uint(rows.length, 3), rows)));
  return {der, leaf};
};

// Times in seconds: the landmark publication admitted an hour before T, and the checkpoint of log 2 at that time.
const T = 1796000000;
const times = {landmarkAdmittedAt: T - 3600, checkpoint: T - 3600};

// The policies: standalone for the standalone entry, relative for the relative entry.
const policy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(FIRST), maxSerial: String(LAST),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};
// Landmark 1 has tree size 1 and expires after the certificate; landmark 0 is the empty tree.
const landmark = Buffer.from('1\n1 2100000000\n0 0\n', 'ascii');
objects.landmark = landmark;
const relativePolicy = {...policy, representation: 'relative', landmarkPublicationFormat: 'mtc-08-section-6.4.3-lf',
  landmarkPublicationSha256: sha256(landmark).toString('hex'), landmarkAdmittedAt: String(times.landmarkAdmittedAt),
  minimumTrustedTreeSize: '1', landmarkLogOrigin: `${ARC.slice(16)}.0.2`};

// The relative proof of a certificate of log 2 whose leaf is the root of a tree of size 1: the CA's direct checkpoint
// signature.
const checkpointMessage = leaf => statement(2, 0, 1, leaf, times.checkpoint);
const leaves = {};
for (const form of Object.keys(FORMS)) {
  objects[`standalone-${form}`] = mtc({form, serial: FIRST, standalone: true}).der;
  const relative = mtc({form, serial: SECOND, standalone: false});
  objects[`relative-${form}`] = relative.der;
  leaves[form] = relative.leaf;
  objects[`checkpoint-relative-${form}`] = checkpointMessage(relative.leaf);
  objects[`checkpoint-signature-relative-${form}`] = sign(null, checkpointMessage(relative.leaf), caKey.privateKey);
}

// Checks of the construction before anything is written: on the entries that return the result before the form check, every
// form reaches its proven result, with a form fault for every form but v3.
const PROVEN = {standalone: 'ISSUANCE_PROVEN', relative: 'RELATIVE_ISSUANCE_BOUND'};
const relativeInput = form => ({certificateDer: objects[`relative-${form}`], policy: structuredClone(relativePolicy),
  landmarkPublication: landmark, referenceCheckpoint: {treeSize: 1, rootHash: leaves[form]},
  checkpointSignatures: [{idHex: policy.caIdHex, message: objects[`checkpoint-relative-${form}`],
    signature: objects[`checkpoint-signature-relative-${form}`]}], subtreeConsistencyProof: Buffer.alloc(0)});
for (const form of Object.keys(FORMS)) {
  const held = {standalone: assessRawMtcIssuanceBeforeFormCheck({certificateDer: objects[`standalone-${form}`],
    policy: structuredClone(policy)}), relative: assessRawMtcRelativeIssuanceBeforeFormCheck(relativeInput(form))};
  for (const [entry, result] of Object.entries(held)) {
    if (result.decision !== PROVEN[entry]) throw new Error(`${entry}-${form}: ${result.decision} ${result.reason}`);
    if ((form === 'v3') !== (result.formFault === null)) throw new Error(`${entry}-${form}: formFault ${result.formFault}`);
  }
}

// The rows: id iss-ENTRY-FORM, its inputs, its expected result (the decision, with the reason when there is one) and a note.
const NOTES = {standalone: 'the standalone issuance entry', relative: 'the relative issuance entry with the direct checkpoint signature'};
const inputs = (entry, form) => entry === 'standalone' ? {entry, certificate: `standalone-${form}`}
  : {entry, certificate: `relative-${form}`, landmark: 'landmark', checkpoint: `checkpoint-relative-${form}`,
    checkpointSignature: `checkpoint-signature-relative-${form}`, referenceTreeSize: 1, referenceRootHex: leaves[form].toString('hex')};
const cases = [];
for (const entry of Object.keys(NOTES))
  for (const form of Object.keys(FORMS))
    cases.push({id: `iss-${entry}-${form}`, inputs: inputs(entry, form), expected: null,
      note: `${NOTES[entry]}; the MTC certificate with ${FORM_NOTES[form]}, its issuance otherwise proven`});
if (cases.length !== 8) throw new Error(`rows: ${cases.length}`);

const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
const corpus = {
  format: 'basic-constraints-form-issuance-bc-v1',
  description: 'The issuance-bc group of the basicConstraints and version form corpus. superior issues ca, the X.509 CA ' +
    'representation of the MTC CA (CA ID 81fd5918). The CA issues one document signing certificate in four forms of its ' +
    'basicConstraints: v3 (none), ca01 (3003010101), ca00 (3003010100) and len2 (30040102ff00). standalone-FORM is the ' +
    'certificate in log 1 with a standalone proof; relative-FORM is the same certificate in log 2, the only entry of a tree of ' +
    'size 1. checkpoint-relative-FORM and checkpoint-signature-relative-FORM are the CA\'s direct checkpoint of that tree and ' +
    'its signature; landmark is the landmark publication. Each row names its entry and inputs; policy is the standalone ' +
    'policy, relativePolicy the relative one. Every key was generated in memory and discarded.',
  rows: cases.length, times, policy, relativePolicy,
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, item(bytes)])), cases};

// The expected results are those of the entries on this corpus.
const actual = new Map(results(corpus).map(r => [r.id, r.actual]));
for (const c of cases) c.expected = actual.get(c.id);
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
console.log(`${Object.keys(objects).length} objects, ${cases.length} rows`);
for (const c of cases) console.log(`${c.id}: ${c.expected}`);
