// Writes vectors/raw-basic-constraints-form-signer.json: the signer group of the basicConstraints and version form corpus. One
// MTC CA (CA ID 81fd5918, standalone log 1) issues document signing MTC certificates of one key, each written in the form a
// row asks for: a basicConstraints value given as hex (with the version v3), or the version written as v3, as [0] 00, as
// [0] 01 or omitted (with basicConstraints 3000, the baseline value). Every MTC certificate carries a standalone issuance proof (a one-entry
// subtree and the CA cosignature) computed over its own log entry in that form; every X.509 certificate (the CA representation
// under one superior, the TSA and its CA) is signed by its issuer over its TBSCertificate. Each certificate signs a detached
// CAdES signature (B-B) and a flattened JWS JSON JAdES signature (B-B) over one document, made after the certificate. One
// CAdES B-LT signature of the [0] 00 certificate carries a signature timestamp, the four certificates and an OCSP response of
// the CA that revokes the signer before the timestamp; a B-LT signature of the v3 certificate in the same construction checks
// that the long-term path reaches the revocation. Every signature is ML-DSA-87; every key is generated in memory and discarded,
// and only public certificates, policies, signatures and records are written. The rows signer-cades-*, signer-jades-* and
// v-signer-* each carry their expected result under the current rules. The corpus is generated once and frozen.
// Usage: node tools/basic-constraints-form-signer-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {assessRawMtcIssuance, assessRawMtcIssuanceBeforeFormCheck} from '../reference/raw-mtc-issuance.mjs';
import {assessCadesMtcSignature} from '../reference/cades-mtc.mjs';
import {assessJadesMtcSignature} from '../reference/jades-mtc.mjs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-signer.json', root);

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
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1')), SHA512 = seq(oid('2.16.840.1.101.3.4.2.3'));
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
const certify = ({serial, issuer, issuerKey, subject, subjectKey, extensions}) => signed(seq(VERSIONS.v3,
  integer(serial), ALGORITHM, issuer, VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);

// The MTC CA and its log. Its CA representation names the CA by its CA ID and states the serial range of the policy.
const FIRST = 1n << 48n, LAST = (2n << 48n) + 255n, ARC = 'oid/1.3.6.1.4.1.32473.24';
const CA_ID = hex('81fd5918');
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), signerKey = key(), tsaCaKey = key(), tsaKey = key();
const superiorName = name('Synthetic basicConstraints form signer superior');
const signerName = name('Basicconstraints form document signer');
const serialRange = extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(FIRST), integer(LAST)));
const superior = certify({serial: 1, issuer: superiorName, issuerKey: superiorKey, subject: superiorName, subjectKey: superiorKey,
  extensions: [basicConstraints(CA_FORM), keyUsage(0x86, 1)]});
const ca = certify({serial: 2, issuer: superiorName, issuerKey: superiorKey, subject: caName, subjectKey: caKey,
  extensions: [basicConstraints(CA_FORM), keyUsage(0x86, 1), serialRange]});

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
// The document signer: keyUsage digitalSignature (critical) and the row's basicConstraints value (critical).
const signerExtensions = form => [basicConstraints(form), keyUsage(0x80, 7)];

// The basicConstraints values of the rows.
const FORMS = {'seq-empty': '3000', 'ca-ff': '30030101ff', 'ca-ff-path': '30060101ff020100', 'path-only': '3003020100',
  ca01: '3003010101', ca00: '3003010100', len2: '30040102ff00', 'bool-empty': '30020100', 'bool-twice': '30060101ff0101ff',
  'int-first': '30060201000101ff', 'extra-field': '30080101ff0201000500'};
const CONTROL_FORM = FORMS['seq-empty'];
// The version forms of the v-signer rows, by row suffix.
const VERSION_ROWS = {v3: 'v3', 'v1-written': 'v1-written', 'v2-extensions': 'v2', 'omitted-extensions': 'omitted'};

const objects = {superior, ca};
const serials = {};
const issue = (id, serial, spec) => { serials[id] = serial; objects[id] = mtc({serial, subject: signerName, subjectKey: signerKey, ...spec}); };
let next = FIRST + 1n;
for (const [id, form] of Object.entries(FORMS)) issue(`signer-bc-${id}`, next++, {extensions: signerExtensions(form)});
for (const version of Object.values(VERSION_ROWS))
  issue(`signer-version-${version}`, next++, {version, extensions: signerExtensions(CONTROL_FORM)});

// Times in seconds: the JAdES iat and the signature timestamp at T, the OCSP response a minute later, the signer revoked an
// hour before T, the evaluation an hour after T.
const T = 1796000000, WEEK = 7 * 86400;
const times = {signing: T, timestamp: T, revokedAt: T - 3600, record: T + 60, evaluatedAt: T + 3600};

// The document and the policy of every row.
const document = Buffer.from('CertConcord synthetic document for basicConstraints forms of a signer\n', 'utf8');
objects.document = document;
const policy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(FIRST), maxSerial: String(LAST),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};

// CAdES (RFC 5652): SignedData with SHA-512 digests and the three signed attributes (contentType data, messageDigest of the
// document, signingCertificateV2 with the SHA-256 hash of the certificate); the ML-DSA-87 signature is over the DER SET of
// the signed attributes. B-LT adds the certificates, the revocation values and the signature timestamp.
const OIDS = {data: oid('1.2.840.113549.1.7.1'), signedData: oid('1.2.840.113549.1.7.2'), contentType: oid('1.2.840.113549.1.9.3'),
  messageDigest: oid('1.2.840.113549.1.9.4'), signingCertificateV2: oid('1.2.840.113549.1.9.16.2.47'),
  signatureTimeStamp: oid('1.2.840.113549.1.9.16.2.14'), ocspResponse: oid('1.3.6.1.5.5.7.16.2'),
  tstInfo: oid('1.2.840.113549.1.9.16.1.4')};
const cades = ({certificate, serial, lt}) => {
  const attributes = set(seq(OIDS.contentType, set(OIDS.data)), seq(OIDS.messageDigest, set(octets(sha512(document)))),
    seq(OIDS.signingCertificateV2, set(seq(seq(seq(octets(sha256(certificate))))))));
  const signature = sign(null, attributes, signerKey.privateKey);
  const unsigned = lt ? [tlv(0xa1, seq(OIDS.signatureTimeStamp, set(lt.token(signature))))] : [];
  const signerInfo = seq(integer(1), seq(caName, integer(serial)), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(signature), ...unsigned);
  const longTerm = lt ? [tlv(0xa0, ...sorted([certificate, ...lt.certificates])),
    tlv(0xa1, ...sorted(lt.ocsps.map(r => tlv(0xa1, OIDS.ocspResponse, r))))] : [];
  return seq(OIDS.signedData, tlv(0xa0, seq(integer(lt ? 5 : 1), set(SHA512), seq(OIDS.data), ...longTerm, set(signerInfo))));
};

// JAdES (TS 119 182-1): flattened JWS JSON serialization with the attached payload; the protected header carries alg, x5t#S256
// and iat. The ML-DSA-87 signature is over the JWS Signing Input.
const jades = certificate => {
  const header = Buffer.from(JSON.stringify({alg: 'ML-DSA-87', 'x5t#S256': sha256(certificate).toString('base64url'),
    iat: times.signing}), 'utf8').toString('base64url');
  const payload = document.toString('base64url');
  const signature = sign(null, Buffer.from(`${header}.${payload}`, 'ascii'), signerKey.privateKey).toString('base64url');
  return JSON.stringify({payload, protected: header, signature});
};

// The TSA (RFC 3161): its CA and the TSA certificate (basicConstraints 3000, digitalSignature, critical timeStamping), and a
// token over the CAdES signature value with an accuracy of one second.
const TSA_POLICY = '1.3.6.1.4.1.55555.3161.37';
const tsaCaName = name('Basic constraints form signer TSA CA'), tsaName = name('Basic constraints form signer TSA');
const tsaIssuer = certify({serial: 1, issuer: tsaCaName, issuerKey: tsaCaKey, subject: tsaCaName, subjectKey: tsaCaKey,
  extensions: [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)]});
const tsa = certify({serial: 4201, issuer: tsaCaName, issuerKey: tsaCaKey, subject: tsaName, subjectKey: tsaKey,
  extensions: [extension('2.5.29.19', hex('3000')), keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))]});
objects.tsa = tsa;
objects['tsa-ca'] = tsaIssuer;
const token = covered => {
  const info = seq(integer(1), oid(TSA_POLICY), seq(SHA256, octets(sha256(covered))), integer(4201), time(times.timestamp),
    seq(integer(1)));
  const attributes = set(seq(OIDS.contentType, set(OIDS.tstInfo)), seq(OIDS.messageDigest, set(octets(sha512(info)))),
    seq(OIDS.signingCertificateV2, set(seq(seq(seq(octets(sha256(tsa))))))));
  const signerInfo = seq(integer(1), seq(tsaCaName, integer(4201)), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, tsaKey.privateKey)));
  return seq(OIDS.signedData, tlv(0xa0, seq(integer(3), set(SHA512), seq(OIDS.tstInfo, tlv(0xa0, octets(info))), tlv(0xa0, tsa),
    set(signerInfo))));
};

// An OCSP response of the CA (responder by name) that revokes the given serial at times.revokedAt.
const ocspRevoking = serial => {
  const single = seq(seq(SHA256, octets(sha256(caName)), octets(sha256(caKey.bits)), integer(serial)),
    tlv(0xa1, time(times.revokedAt)), time(times.record), tlv(0xa0, time(times.record + WEEK)));
  const data = seq(tlv(0xa1, caName), time(times.record), seq(single));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'),
    octets(seq(data, ALGORITHM, bits(sign(null, data, caKey.privateKey)))))));
};

// Signatures: cades-ID and jades-ID for every signer certificate; the B-LT signature of signer-version-v1-written and the check
// of signer-version-v3, each with the OCSP response that revokes its signer.
const jws = {};
for (const id of Object.keys(serials)) {
  objects[`cades-${id}`] = cades({certificate: objects[id], serial: serials[id]});
  jws[`jades-${id}`] = jades(objects[id]);
}
for (const version of ['v1-written', 'v3']) {
  const id = `signer-version-${version}`, record = ocspRevoking(serials[id]);
  objects[`ocsp-revoked-${version}`] = record;
  objects[`cades-lt-${id}`] = cades({certificate: objects[id], serial: serials[id],
    lt: {token, certificates: [ca, tsa, tsaIssuer], ocsps: [record]}});
}

// Rows: the inputs of a row and its expected result, a result string or {sameAs: id} (the result of row id). A B-B signature
// of a signer whose issuance is proven and whose signature verifies gives CADES_BOUND_CLAIMS or JADES_BOUND_CLAIMS; a signer
// with cA TRUE is REJECTED SIGNER_CA_CONSTRAINT; a basicConstraints value that is not DER (a BOOLEAN written with its DEFAULT
// FALSE or not as 00/ff, a wrong length, an empty BOOLEAN, a field twice, out of order or unknown) and a version field written
// as v1 or v2 or omitted while the certificate carries extensions are REJECTED DER_MALFORMED, also on the B-LT path.
const M = 'REJECTED DER_MALFORMED', SC = 'REJECTED SIGNER_CA_CONSTRAINT';
const ACCEPTED = {cades: 'CADES_BOUND_CLAIMS', jades: 'JADES_BOUND_CLAIMS'};
const cases = [];
const add = (id, inputs, expected) => cases.push({id, ...inputs, expected});
for (const format of ['cades', 'jades']) {
  const as = {sameAs: `signer-${format}-seq-empty`};
  const signature = id => format === 'cades' ? {signedData: `cades-${id}`} : {jws: `jades-${id}`};
  const formRows = {'seq-empty': ACCEPTED[format], 'ca-ff': SC, 'ca-ff-path': SC, 'path-only': as, ca01: M, ca00: M, len2: M,
    'bool-empty': M, 'bool-twice': M, 'int-first': M, 'extra-field': M};
  for (const [form, expected] of Object.entries(formRows))
    add(`signer-${format}-${form}`, {entry: format, certificate: `signer-bc-${form}`, ...signature(`signer-bc-${form}`),
      basicConstraintsHex: FORMS[form], version: 'v3'}, expected);
  const versionRows = {v3: as, 'v1-written': M, 'v2-extensions': M, 'omitted-extensions': M};
  for (const [suffix, expected] of Object.entries(versionRows)) {
    const id = `signer-version-${VERSION_ROWS[suffix]}`;
    add(`v-signer-${format}-${suffix}`, {entry: format, certificate: id, ...signature(id), basicConstraintsHex: CONTROL_FORM,
      version: VERSION_ROWS[suffix]}, expected);
  }
}
add('v-signer-lt-v1-written-revoked', {entry: 'cades-lt', certificate: 'signer-version-v1-written',
  signedData: 'cades-lt-signer-version-v1-written', record: 'ocsp-revoked-v1-written', basicConstraintsHex: CONTROL_FORM,
  version: 'v1-written'}, M);

// Checks of the construction before anything is written: the issuance proof of each signer certificate in the v3 or omitted
// version form is proven when the version field is not judged, and each one in the v3 form by the issuance entry itself;
// the B-B signatures of signer-bc-seq-empty give their accepted result, and the v3 B-LT check reaches the revocation.
const check = (label, value, wanted) => { if (value !== wanted) throw new Error(`${label}: ${value}, expected ${wanted}`); };
for (const id of Object.keys(serials))
  if (!/v1-written|v2/.test(id)) {
    check(id, assessRawMtcIssuanceBeforeFormCheck({certificateDer: objects[id], policy}).decision, 'ISSUANCE_PROVEN');
    if (!/omitted/.test(id)) check(id, assessRawMtcIssuance({certificateDer: objects[id], policy}).decision, 'ISSUANCE_PROVEN');
  }
const baseline = 'signer-bc-seq-empty';
check('cades baseline', assessCadesMtcSignature({signedDataDer: objects[`cades-${baseline}`], documentDer: document,
  certificateDer: objects[baseline], mtcPolicy: structuredClone(policy)}).decision, ACCEPTED.cades);
check('jades baseline', assessJadesMtcSignature({jwsJson: jws[`jades-${baseline}`], certificateDer: objects[baseline],
  mtcPolicy: structuredClone(policy)}).decision, ACCEPTED.jades);
const timestampPolicy = {tsaSha256: sha256(tsa).toString('hex'), issuerSha256: sha256(tsaIssuer).toString('hex'), policyOid: TSA_POLICY,
  maxAccuracyMicros: 2000000};
const sourceId = 'basic-constraints-form-signer-source', compromiseMode = 'use-invalidity-date';
const ltCheck = assessCadesMtcSignature({signedDataDer: objects['cades-lt-signer-version-v3'], documentDer: document,
  certificateDer: objects['signer-version-v3'], mtcPolicy: structuredClone(policy),
  timestamp: {tsaDer: tsa, issuerDer: tsaIssuer, policy: structuredClone(timestampPolicy)},
  lt: {issuerDer: ca, evaluatedAt: times.evaluatedAt, mtcPolicy: structuredClone(policy),
    statusPolicy: {issuerSha256: sha256(ca).toString('hex'), sourceId, compromiseMode}}});
check('lt check', `${ltCheck.decision} ${ltCheck.reason}`, 'REJECTED CADES_LT_REVOKED');
check('rows', cases.length, 31);

const corpus = {
  format: 'basic-constraints-form-signer-v1',
  description: 'The signer group of the basicConstraints and version form corpus. superior issues the X.509 CA representation ' +
    'ca of the MTC CA (CA ID 81fd5918, basicConstraints 30030101ff, v3). The CA issues document signing MTC certificates of one key ' +
    'with standalone proofs: signer-bc-FORM (v3) with each basicConstraints value of the rows, and signer-version-VERSION ' +
    '(basicConstraints 3000) written v3, as [0] 00 (v1-written), as [0] 01 (v2) or without a version (omitted). cades-ID is a ' +
    'detached CAdES B-B signature of the certificate ID over document; jws holds jades-ID, the JAdES B-B signature of ID. ' +
    'cades-lt-signer-version-VERSION is a CAdES B-LT signature with a timestamp of tsa (under tsa-ca), the certificates and ' +
    'ocsp-revoked-VERSION, a response of the CA that revokes the signer at times.revokedAt; the v3 one is a construction check ' +
    '(REJECTED CADES_LT_REVOKED), not a row. policy is the MTC policy of every row. Every signature is ML-DSA-87 and every key ' +
    'was generated in memory and discarded.',
  rows: cases.length, times, sourceId, compromiseMode, policy, timestampPolicy,
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, {bytes: bytes.length,
    sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')}])),
  jws: Object.fromEntries(Object.entries(jws).map(([id, json]) => [id, {bytes: Buffer.byteLength(json),
    sha256: sha256(Buffer.from(json, 'utf8')).toString('hex'), json}])),
  serials: Object.fromEntries(Object.entries(serials).map(([id, s]) => [id, String(s)])),
  cases
};
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
console.log(`${Object.keys(objects).length} objects, ${Object.keys(jws).length} JWS, ${cases.length} rows`);
