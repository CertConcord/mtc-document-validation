import {createHash, verify} from 'node:crypto';
import {MTC_ALGORITHMS, certificate, admittedIssuer, digest, rejectUnprocessedCritical,
  OID as certOID, outsideKeyUsage, verifyNoted, reportClassical, notCaKeyUsage, certificateKey, SLH_DSA_SETS,
  slhDsaForbiddenUsage, basicConstraintsValue} from './cert-der.mjs';
import {SUBJECT_EXTENSIONS} from './pinned-constraints.mjs';
import {DerError, bitString, children, content, expect, one, oid,
  positiveInteger, raw, sevenBit, smallInteger} from './der.mjs';

const OID = {
  signedData: '1.2.840.113549.1.7.2',
  tstInfo: '1.2.840.113549.1.9.16.1.4',
  sha256: '2.16.840.1.101.3.4.2.1',
  rsa: '1.2.840.113549.1.1.1',
  rsaSha256: '1.2.840.113549.1.1.11',
  contentType: '1.2.840.113549.1.9.3',
  messageDigest: '1.2.840.113549.1.9.4',
  signingCertificate: '1.2.840.113549.1.9.16.2.12',
  signingCertificateV2: '1.2.840.113549.1.9.16.2.47',
  timeStamping: '1.3.6.1.5.5.7.3.8',
  atsHashIndexV3: '0.4.0.19122.1.5'
};
const bad = code => { throw new DerError(code); };
const sha256 = bytes => createHash('sha256').update(bytes).digest();
const sha512 = bytes => createHash('sha512').update(bytes).digest();
const SHA512_OID = '2.16.840.1.101.3.4.2.3';
const DIGESTS = {sha256: OID.sha256, sha384: '2.16.840.1.101.3.4.2.2', sha512: SHA512_OID};
const RSA_WITH = {sha256: OID.rsaSha256, sha384: '1.2.840.113549.1.1.12', sha512: '1.2.840.113549.1.1.13'};
const ECDSA = {prime256v1: {digest: 'sha256', oid: '1.2.840.10045.4.3.2'},
  secp384r1: {digest: 'sha384', oid: '1.2.840.10045.4.3.3'}};
const validDigest = value => value === undefined || Object.hasOwn(DIGESTS, value);
const SHAKE256_OID = '2.16.840.1.101.3.4.2.12';
// SLH-DSA (FIPS 205) in CMS (RFC 9814), admitted only when the policy sets admitSlhDsa: the sets of SLH_DSA_SETS, pure
// mode, each with the one digest RFC 9814 section 4 lists for it (SHA-512, or SHAKE256 with 512-bit output). The key's
// AlgorithmIdentifier is the exact RFC 9909 section 3 identifier.
export const SLH_DSA_TIMESTAMP = Object.freeze(Object.fromEntries(Object.entries(SLH_DSA_SETS).map(([type, set]) =>
  [type, Object.freeze({...set, digestOid: set.digest === 'sha512' ? SHA512_OID : SHAKE256_OID})])));
const SLH_DSA_KEYS = new Map(Object.values(SLH_DSA_TIMESTAMP).map(set => [set.oid, set.identifier]));
const messageHash = (name, bytes) =>
  (name === 'shake256' ? createHash('shake256', {outputLength: 64}) : createHash(name)).update(bytes).digest();

// The TSA signature admitted by the policy and the admitted TSA certificate (section 4.1):
// RSA PKCS #1 v1.5 with SHA-256, SHA-384 or SHA-512 (policy.signatureDigest, default SHA-256);
// ECDSA P-256 with SHA-256 or P-384 with SHA-384; ML-DSA-44, ML-DSA-65 or ML-DSA-87 with SHA-512; with
// policy.admitSlhDsa, an SLH-DSA set of SLH_DSA_TIMESTAMP with its digest.
function signatureProfile(tsa, policy) {
  if (policy.admitSlhDsa === true) {
    const [keyAlgorithm] = children(one(tsa.spkiDer, 0x30));
    const identifier = SLH_DSA_KEYS.get(oid(children(keyAlgorithm)[0]));
    if (identifier && !raw(keyAlgorithm).equals(identifier)) bad('CERT_MALFORMED');
  }
  const key = certificateKey(tsa, 'TIMESTAMP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  const keyType = key.asymmetricKeyType;
  if (keyType === 'rsa') {
    const digest = policy.signatureDigest ?? 'sha256';
    return {kind: 'rsa', digest, digestOid: DIGESTS[digest]};
  }
  if (keyType === 'ec') {
    const curve = ECDSA[key.asymmetricKeyDetails?.namedCurve];
    if (!curve || (policy.signatureDigest !== undefined && policy.signatureDigest !== curve.digest))
      bad('TIMESTAMP_SIGNATURE_ALGORITHM_UNSUPPORTED');
    return {kind: 'ecdsa', digest: curve.digest, digestOid: DIGESTS[curve.digest], signatureOid: curve.oid};
  }
  const slh = policy.admitSlhDsa === true && Object.hasOwn(SLH_DSA_TIMESTAMP, keyType) ? SLH_DSA_TIMESTAMP[keyType] : null;
  if (slh) {
    if (policy.signatureDigest !== undefined && policy.signatureDigest !== slh.digest)
      bad('TIMESTAMP_SIGNATURE_ALGORITHM_UNSUPPORTED');
    return {kind: 'slhdsa', digest: slh.digest, digestOid: slh.digestOid, signatureOid: slh.oid};
  }
  const mlDsa = keyType.startsWith('ml-dsa-') ? MTC_ALGORITHMS[keyType] : null;
  if (!mlDsa || (policy.signatureDigest !== undefined && policy.signatureDigest !== 'sha512'))
    bad('TIMESTAMP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  return {kind: 'mldsa', digest: 'sha512', digestOid: SHA512_OID, signatureOid: mlDsa.oid};
}

// A strict DER ECDSA-Sig-Value: SEQUENCE of two positive, minimally encoded INTEGERs.
function strictEcdsaSignature(signature) {
  const fields = children(one(signature, 0x30));
  if (fields.length !== 2) bad('DER_MALFORMED');
  for (const field of fields) {
    const v = content(expect(field, 0x02));
    if (!v.length || v[0] & 0x80 || (v.length > 1 && v[0] === 0 && !(v[1] & 0x80))) bad('DER_MALFORMED');
  }
}

function explicit(value, tag, inside) {
  expect(value, tag);
  const values = children(value);
  if (values.length !== 1) bad('DER_MALFORMED');
  return expect(values[0], inside);
}

function algorithm(value) {
  const fields = children(expect(value, 0x30));
  if (fields.length < 1 || fields.length > 2) bad('DER_MALFORMED');
  if (fields.length === 2 && !raw(fields[1]).equals(Buffer.from('0500', 'hex')))
    bad('DER_UNSUPPORTED');
  return oid(fields[0]);
}

// A SHA-256 or SHA-512 imprint; the caller states which one it admits.
function imprint(value) {
  const fields = children(expect(value, 0x30));
  if (fields.length !== 2) bad('DER_MALFORMED');
  const hashOid = algorithm(fields[0]);
  const name = hashOid === OID.sha256 ? 'sha256' : hashOid === SHA512_OID ? 'sha512' : null;
  if (!name) bad('TIMESTAMP_IMPRINT_ALGORITHM_UNSUPPORTED');
  const hash = content(expect(fields[1], 0x04));
  if (hash.length !== (name === 'sha256' ? 32 : 64)) bad('TIMESTAMP_IMPRINT_LENGTH');
  return {name, hash};
}

function integer(value, tag, min, max) {
  expect(value, tag);
  const bytes = content(value);
  if (!bytes.length || bytes[0] & 0x80 ||
      (bytes.length > 1 && bytes[0] === 0 && !(bytes[1] & 0x80)) ||
      bytes.length > 5) bad('DER_MALFORMED');
  let number = 0;
  for (const byte of bytes) number = number * 256 + byte;
  if (number < min || number > max) bad('TIMESTAMP_ACCURACY_UNSUPPORTED');
  return number;
}

function generalizedTime(value) {
  expect(value, 0x18);
  // Every octet is at most 0x7f before the form is matched (der.mjs sevenBit): DER_MALFORMED.
  const time = sevenBit(content(value));
  const match = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d{1,6}))?Z$/.exec(time);
  if (!match || match[7]?.endsWith('0')) bad('TIMESTAMP_TIME_UNSUPPORTED');
  const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number);
  if (year < 100 || second === 60) bad('TIMESTAMP_TIME_UNSUPPORTED');
  const millis = Date.UTC(year, month - 1, day, hour, minute, second);
  const date = new Date(millis);
  if (date.getUTCFullYear() !== year || date.getUTCMonth() + 1 !== month ||
      date.getUTCDate() !== day || date.getUTCHours() !== hour ||
      date.getUTCMinutes() !== minute || date.getUTCSeconds() !== second)
    bad('DER_MALFORMED');
  const fractionalMicros = Number((match[7] ?? '').padEnd(6, '0'));
  return {seconds: millis / 1000 + fractionalMicros / 1e6,
    micros: (BigInt(millis / 1000) * 1_000_000n + BigInt(fractionalMicros)).toString()};
}

function accuracy(value) {
  const fields = children(expect(value, 0x30));
  let at = 0, micros = 0;
  if (fields[at]?.tag === 0x02) micros += integer(fields[at++], 0x02, 0, 86400) * 1e6;
  if (fields[at]?.tag === 0x80) micros += integer(fields[at++], 0x80, 1, 999) * 1000;
  if (fields[at]?.tag === 0x81) micros += integer(fields[at++], 0x81, 1, 999);
  if (at !== fields.length) bad('DER_MALFORMED');
  return micros;
}

function request(bytes) {
  const fields = children(one(Buffer.from(bytes), 0x30));
  let at = 0;
  if (smallInteger(fields[at++]) !== 1) bad('TIMESTAMP_VERSION_UNSUPPORTED');
  const requestImprint = imprint(fields[at++]);
  const policyOid = fields[at]?.tag === 0x06 ? oid(fields[at++]) : null;
  const nonce = fields[at]?.tag === 0x02 ? positiveInteger(fields[at++]) : null;
  let certReq = false;
  if (fields[at]?.tag === 0x01) {
    const flag = content(fields[at++]);
    if (flag.length !== 1 || flag[0] !== 0xff) bad('DER_MALFORMED');
    certReq = true;
  }
  if (at < fields.length) bad('TIMESTAMP_REQUEST_EXTENSION_UNSUPPORTED');
  return {imprint: requestImprint, policyOid, nonce, certReq};
}

function tstInfo(bytes) {
  const fields = children(one(bytes, 0x30));
  let at = 0;
  if (smallInteger(fields[at++]) !== 1) bad('TIMESTAMP_VERSION_UNSUPPORTED');
  const policyOid = oid(fields[at++]);
  const messageImprint = imprint(fields[at++]);
  const serial = positiveInteger(fields[at++]);
  const genTime = generalizedTime(fields[at++]);
  const accuracyMicros = fields[at]?.tag === 0x30 ? accuracy(fields[at++]) : null;
  let ordering = false;
  if (fields[at]?.tag === 0x01) {
    const flag = content(fields[at++]);
    if (flag.length !== 1 || flag[0] !== 0xff) bad('DER_MALFORMED');
    ordering = true;
  }
  const nonce = fields[at]?.tag === 0x02 ? positiveInteger(fields[at++]) : null;
  let tsaName = null;
  if (fields[at]?.tag === 0xa0) {
    const generalName = explicit(fields[at++], 0xa0, 0xa4);
    tsaName = raw(explicit(generalName, 0xa4, 0x30));
  }
  if (at < fields.length) bad('TIMESTAMP_TST_EXTENSION_UNSUPPORTED');
  return {policyOid, messageImprint, serial, genTime: genTime.seconds,
    genTimeMicros: genTime.micros, accuracyMicros,
    ordering, nonce, tsaName};
}

function attributes(value) {
  expect(value, 0xa0); // SignerInfo.signedAttrs is IMPLICIT SET OF.
  const entries = children(value);
  const attrs = new Map();
  let previous = null;
  for (const entry of entries) {
    if (previous && Buffer.compare(previous, raw(entry)) > 0) bad('DER_MALFORMED');
    previous = raw(entry);
    const fields = children(expect(entry, 0x30));
    if (fields.length !== 2) bad('DER_MALFORMED');
    const id = oid(fields[0]);
    if (attrs.has(id)) bad('DER_MALFORMED');
    const values = children(expect(fields[1], 0x31));
    if (values.length !== 1) bad('TIMESTAMP_ATTRIBUTE_UNSUPPORTED');
    attrs.set(id, values[0]);
  }
  return attrs;
}

// Only section 6.3 admits one unsigned ats-hash-index-v3 attribute on the TSA
// SignerInfo; every other caller accepts no unsigned attribute.
function atsHashIndex(value) {
  const attributes = children(expect(value, 0xa1));
  if (attributes.length !== 1) bad('TIMESTAMP_ATS_HASH_INDEX');
  const fields = children(expect(attributes[0], 0x30));
  if (fields.length !== 2 || oid(fields[0]) !== OID.atsHashIndexV3) bad('TIMESTAMP_ATS_HASH_INDEX');
  const values = children(expect(fields[1], 0x31));
  if (values.length !== 1) bad('TIMESTAMP_ATS_HASH_INDEX');
  return Buffer.from(raw(expect(values[0], 0x30)));
}

function signerInfo(value, tsa, signedContent, admitAtsHashIndex, policy) {
  const fields = children(expect(value, 0x30));
  if (admitAtsHashIndex && fields.length === 6) bad('TIMESTAMP_ATS_HASH_INDEX_MISSING');
  if (fields.length !== (admitAtsHashIndex ? 7 : 6) || smallInteger(fields[0]) !== 1)
    bad('TIMESTAMP_SIGNER_UNSUPPORTED');
  const sid = children(expect(fields[1], 0x30));
  if (sid.length !== 2 || !raw(expect(sid[0], 0x30)).equals(tsa.issuer) ||
      positiveInteger(sid[1]) !== tsa.serial) bad('TIMESTAMP_SIGNER_MISMATCH');
  // The digest and signature algorithms must both be those of the admitted profile. RSA:
  // rsaEncryption (RFC 5754) or the matching shaNNNWithRSAEncryption, with NULL or absent
  // parameters (RFC 4055 section 5; anything else is DER_UNSUPPORTED);
  // ECDSA, ML-DSA and SLH-DSA: signature parameters absent (RFC 5758 section 3.2, RFC 9882, RFC 9814 section 4).
  const profile = signatureProfile(tsa, policy);
  const signatureFields = children(expect(fields[4], 0x30));
  const signatureOid = algorithm(fields[4]);
  if (algorithm(fields[2]) !== profile.digestOid ||
      (profile.kind === 'rsa' ? ![OID.rsa, RSA_WITH[profile.digest]].includes(signatureOid)
        : signatureOid !== profile.signatureOid || signatureFields.length !== 1))
    bad('TIMESTAMP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  const attrs = attributes(fields[3]);
  const signature = content(expect(fields[5], 0x04));
  const signedAttrs = Buffer.from(raw(fields[3]));
  signedAttrs[0] = 0x31; // CMS signs the DER SET OF tag, not the IMPLICIT [0].
  if (profile.kind === 'ecdsa') strictEcdsaSignature(signature);
  try {
    const key = certificateKey(tsa, 'TIMESTAMP_SIGNATURE_ALGORITHM_UNSUPPORTED');
    // SLH-DSA is post-quantum and signs the DER signed attributes in pure mode with the empty context.
    if (!(profile.kind === 'slhdsa' ? verify(null, signedAttrs, key, signature)
      : verifyNoted('timestamp', profile.kind === 'mldsa' ? null : profile.digest, signedAttrs, key, signature, tsa)))
      bad('TIMESTAMP_SIGNATURE_INVALID');
  } catch (error) {
    if (error instanceof DerError) throw error;
    bad('TIMESTAMP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  }
  if (oid(attrs.get(OID.contentType)) !== OID.tstInfo)
    bad('TIMESTAMP_CONTENT_TYPE_MISMATCH');
  if (!content(expect(attrs.get(OID.messageDigest), 0x04)).equals(messageHash(profile.digest, signedContent)))
    bad('TIMESTAMP_CONTENT_DIGEST_MISMATCH');
  // ESSCertIDv2 (RFC 5816) binds the signer with SHA-256, SHA-384 or SHA-512. An explicit SHA-256 is accepted even without
  // parameters, although DER omits that DEFAULT. The RFC 3161 ESSCertID (SHA-1) is
  // admitted only when the policy says legacyEssCertId; the TSA certificate is already fixed by
  // its SHA-256 in the policy, so the binding only has to name that certificate. When both are
  // present, both must name it.
  const signingCert = attrs.get(OID.signingCertificateV2);
  const legacy = attrs.get(OID.signingCertificate);
  if (legacy && policy.legacyEssCertId !== true)
    bad(signingCert ? 'TIMESTAMP_ESS_DUAL_UNSUPPORTED' : 'TIMESTAMP_ESS_LEGACY_UNSUPPORTED');
  if (!signingCert && !legacy) bad('TIMESTAMP_ESS_MISSING');
  const essCertId = (attribute, v2) => {
    const signingFields = children(expect(attribute, 0x30));
    if (signingFields.length !== 1) bad('TIMESTAMP_ESS_UNSUPPORTED');
    const certs = children(expect(signingFields[0], 0x30));
    if (certs.length !== 1) bad('TIMESTAMP_ESS_UNSUPPORTED');
    const identifier = children(expect(certs[0], 0x30));
    let index = 0, essHash = v2 ? 'sha256' : 'sha1';
    if (v2 && identifier[index]?.tag === 0x30) {
      essHash = new Map([[OID.sha256, 'sha256'], [DIGESTS.sha384, 'sha384'], [SHA512_OID, 'sha512']]).get(algorithm(identifier[index++]));
      if (!essHash) bad('TIMESTAMP_ESS_ALGORITHM_UNSUPPORTED');
    }
    if (identifier.length !== index + 1 && identifier.length !== index + 2) bad('TIMESTAMP_ESS_UNSUPPORTED');
    const certHash = content(expect(identifier[index++], 0x04));
    const expected = createHash(essHash).update(tsa.encoded).digest();
    if (!certHash.equals(expected)) bad('TIMESTAMP_ESS_CERT_MISMATCH');
    // An issuerSerial (RFC 5035) must name the same certificate: one directoryName equal byte for
    // byte to the TSA certificate's issuer, and its serial number. It is another signer
    // identifier, so a mismatch rejects even when the hash matches.
    if (index === identifier.length) return;
    const issuerSerial = children(expect(identifier[index], 0x30));
    if (issuerSerial.length !== 2) bad('TIMESTAMP_ESS_UNSUPPORTED');
    const names = children(expect(issuerSerial[0], 0x30));
    if (names.length !== 1 || names[0].tag !== 0xa4) bad('TIMESTAMP_ESS_UNSUPPORTED');
    if (!Buffer.from(content(names[0])).equals(tsa.issuer) || positiveInteger(issuerSerial[1]) !== tsa.serial)
      bad('TIMESTAMP_ESS_CERT_MISMATCH');
  };
  if (legacy) essCertId(legacy, false);
  if (signingCert) essCertId(signingCert, true);
  return admitAtsHashIndex ? atsHashIndex(fields[6]) : null;
}

// hold (TSA retirement, and the archive timestamps of the document entries): the TSA certificate's form mark, its versionFault
// or a cA that cannot be read, is not refused here but kept in hold.form and reported after the retirement's revocation step or
// the archive TSA status step; a signature timestamp or a timestamp token alone refuses it here (DER_MALFORMED). A readable cA
// TRUE refuses here on all of them. With hold.link (TSA retirement only) a name constraints fault of the TSA's link (RFC 5280
// section 4.2.1.10) is held too, in hold.linkForm: an octet above 0x7f as DER_MALFORMED, any other fault as
// TIMESTAMP_TSA_NAME_FORM_UNSUPPORTED.
export function tsaAuthority(tsa, issuer, policy, genTime, hold = null) {
  const marked = () => { if (!hold) bad('DER_MALFORMED'); hold.form ??= 'DER_MALFORMED'; };
  if (tsa.versionFault) marked();
  if (tsa.sha256 !== policy.tsaSha256) bad('TIMESTAMP_TSA_NOT_ADMITTED');
  // ETSI TS 119 312 V2.2.1 Table A.9: with admitSlhDsa the TSA CA key may also be SLH-DSA. Only this link admits it.
  admittedIssuer(tsa, issuer, policy.issuerSha256, genTime, 'TIMESTAMP_ISSUER_CRITICAL_EXTENSION_UNSUPPORTED', 'TIMESTAMP_TSA',
    {admitSlhDsa: policy.admitSlhDsa === true, ...(hold?.link ? {holdForm: form => { hold.linkForm ??= form; }} : {})});
  // Sections 4.3 and 6.3 read the TSA certificate's cRLDistributionPoints.
  rejectUnprocessedCritical(tsa, [certOID.basicConstraints, certOID.keyUsage, certOID.extendedKeyUsage,
    certOID.crlDistributionPoints, ...SUBJECT_EXTENSIONS], 'TIMESTAMP_TSA_CRITICAL_EXTENSION_UNSUPPORTED');
  // The TSA signs the token at genTime, which must lie in its private key usage period (X.509 section 9.2.2.5).
  if (outsideKeyUsage(tsa, genTime)) bad('TIMESTAMP_TSA_PRIVATE_KEY_USAGE');
  const eku = tsa.extensions.get(certOID.extendedKeyUsage);
  if (!eku || !eku.critical) bad('TIMESTAMP_TSA_EKU');
  const usages = children(one(eku.value, 0x30));
  if (usages.length !== 1 || oid(usages[0]) !== OID.timeStamping)
    bad('TIMESTAMP_TSA_EKU');
  const usage = tsa.extensions.get(certOID.keyUsage);
  if (!usage || !(bitString(one(usage.value, 0x03)).bytes[0] & 0x80))
    bad('TIMESTAMP_TSA_KEY_USAGE');
  let basic;
  try { basic = basicConstraintsValue(tsa); }
  catch (error) { if (!(error instanceof DerError)) throw error; marked(); basic = {present: true, ca: false}; }
  if (!basic.present || basic.ca) bad('TIMESTAMP_TSA_CA_CONSTRAINT');
  if (notCaKeyUsage(tsa, bitString(one(usage.value, 0x03)).bytes)) bad('TIMESTAMP_TSA_KEY_USAGE');
}

function signedData(value, tsa, issuer, policy, covered, requestBytes,
  requireRequestForNonce = true, admitAtsHashIndex = false, imprintAlgorithm = 'sha256', hold = null) {
  const contentInfo = children(expect(value, 0x30));
  if (contentInfo.length !== 2 || oid(contentInfo[0]) !== OID.signedData)
    bad('TIMESTAMP_CONTENT_TYPE_UNSUPPORTED');
  const fields = children(explicit(contentInfo[1], 0xa0, 0x30));
  if (fields.length < 4 || fields.length > 6 || smallInteger(fields[0]) !== 3)
    bad('TIMESTAMP_CMS_UNSUPPORTED');
  const algorithms = children(expect(fields[1], 0x31));
  // The SignedData digest is the TSA signer's under the admitted profile.
  const profile = signatureProfile(tsa, policy);
  if (algorithms.length !== 1 || algorithm(algorithms[0]) !== profile.digestOid)
    bad('TIMESTAMP_CMS_DIGEST_UNSUPPORTED');
  const encapsulated = children(expect(fields[2], 0x30));
  if (encapsulated.length !== 2 || oid(encapsulated[0]) !== OID.tstInfo)
    bad('TIMESTAMP_CONTENT_TYPE_UNSUPPORTED');
  const signedContent = content(explicit(encapsulated[1], 0xa0, 0x04));
  const info = tstInfo(signedContent);
  let at = 3, embedded = [], certificatesPresent = false;
  if (fields[at]?.tag === 0xa0) {
    certificatesPresent = true;
    embedded = children(fields[at++]).map(raw);
  }
  if (fields[at]?.tag === 0xa1) bad('TIMESTAMP_CMS_CRL_UNSUPPORTED');
  if (at !== fields.length - 1) bad('TIMESTAMP_CMS_UNSUPPORTED');
  const signerInfos = children(expect(fields[at], 0x31));
  if (signerInfos.length !== 1) bad('TIMESTAMP_SIGNER_UNSUPPORTED');
  tsaAuthority(tsa, issuer, policy, info.genTime, hold);
  // RFC 9909 section 6: an SLH-DSA key's keyUsage holds no encipherment, key agreement, encipherOnly or decipherOnly.
  if (profile.kind === 'slhdsa' &&
      slhDsaForbiddenUsage(bitString(one(tsa.extensions.get(certOID.keyUsage).value, 0x03)).bytes))
    bad('TIMESTAMP_TSA_KEY_USAGE');
  if (info.tsaName && !info.tsaName.equals(tsa.subject))
    bad('TIMESTAMP_TSA_NAME_MISMATCH');
  const atsHashIndexDer = signerInfo(signerInfos[0], tsa, signedContent, admitAtsHashIndex, policy);
  if (info.policyOid !== policy.policyOid) bad('TIMESTAMP_POLICY_MISMATCH');
  if (info.messageImprint.name !== imprintAlgorithm) bad('TIMESTAMP_IMPRINT_ALGORITHM_UNSUPPORTED');
  if (!info.messageImprint.hash.equals(createHash(imprintAlgorithm).update(covered).digest()))
    bad('TIMESTAMP_IMPRINT_MISMATCH');
  if (requestBytes) {
    const asked = request(requestBytes);
    if (asked.imprint.name !== info.messageImprint.name || !asked.imprint.hash.equals(info.messageImprint.hash))
      bad('TIMESTAMP_REQUEST_IMPRINT_MISMATCH');
    if (asked.policyOid && asked.policyOid !== info.policyOid)
      bad('TIMESTAMP_REQUEST_POLICY_MISMATCH');
    if (asked.nonce !== info.nonce) bad('TIMESTAMP_NONCE_MISMATCH');
    if (asked.certReq && !embedded.some(bytes => bytes.equals(tsa.encoded)))
      bad('TIMESTAMP_REQUEST_CERT_MISSING');
    if (!asked.certReq && certificatesPresent)
      bad('TIMESTAMP_UNREQUESTED_CERTIFICATES');
  } else if (info.nonce && requireRequestForNonce) bad('TIMESTAMP_REQUEST_MISSING');
  // RFC 3161 section 2.4.2: without accuracy in the token, the accuracy can only come from the
  // TSA's policy; the admitting policy may declare it (declaredAccuracyMicros), and the result
  // then says that the accuracy is the policy's, not a signed claim.
  const declared = info.accuracyMicros === null ? policy.declaredAccuracyMicros : undefined;
  if (info.accuracyMicros === null && declared === undefined) bad('TIMESTAMP_ACCURACY_MISSING');
  const accuracyMicros = info.accuracyMicros ?? declared;
  if (accuracyMicros > policy.maxAccuracyMicros)
    bad('TIMESTAMP_ACCURACY_EXCEEDS_POLICY');
  return {tsaSha256: tsa.sha256, issuerSha256: issuer.sha256,
    policyOid: info.policyOid, serial: info.serial, genTime: info.genTime,
    genTimeMicros: info.genTimeMicros,
    accuracyMicros, accuracySource: declared === undefined ? 'token' : 'policy',
    claimedUpperBoundMicros:
      (BigInt(info.genTimeMicros) + BigInt(accuracyMicros)).toString(),
    ordering: info.ordering, nonce: info.nonce,
    coveredSha256: sha256(covered).toString('hex'),
    ...(admitAtsHashIndex ? {atsHashIndexDer} : {})};
}

function assessRawTimestamp_unchecked({responseDer, requestDer, coveredDer,
  tsaDer, issuerDer, policy}, hold = null) {
  if (![responseDer, coveredDer, tsaDer, issuerDer].every(Buffer.isBuffer) ||
      (requestDer !== undefined && !Buffer.isBuffer(requestDer)) ||
      !policy || !/^[a-f0-9]{64}$/.test(policy.issuerSha256 ?? '') ||
      !/^[a-f0-9]{64}$/.test(policy.tsaSha256 ?? '') ||
      typeof policy.policyOid !== 'string' || !/^\d+(?:\.\d+)+$/.test(policy.policyOid) ||
      !Number.isSafeInteger(policy.maxAccuracyMicros) || policy.maxAccuracyMicros < 0 ||
      !validDigest(policy.signatureDigest) ||
      (policy.legacyEssCertId !== undefined && typeof policy.legacyEssCertId !== 'boolean') ||
      (policy.admitSlhDsa !== undefined && typeof policy.admitSlhDsa !== 'boolean') ||
      (policy.declaredAccuracyMicros !== undefined && (!Number.isSafeInteger(policy.declaredAccuracyMicros) ||
        policy.declaredAccuracyMicros < 0 || policy.declaredAccuracyMicros > policy.maxAccuracyMicros)))
    throw Object.assign(new Error('TIMESTAMP_INPUT'), {code: 'TIMESTAMP_INPUT'});
  const recordSha256 = digest(responseDer);
  try {
    const fields = children(one(Buffer.from(responseDer), 0x30));
    if (fields.length < 1 || fields.length > 2) bad('DER_MALFORMED');
    const status = children(expect(fields[0], 0x30));
    if (!status.length || status.length > 3) bad('DER_MALFORMED');
    const code = smallInteger(status[0]);
    if (![0, 1, 2, 3, 4, 5].includes(code)) bad('TIMESTAMP_RESPONSE_STATUS_UNSUPPORTED');
    if (code > 1) {
      if (fields.length !== 1) bad('TIMESTAMP_UNEXPECTED_TOKEN');
      return {decision: 'NO_TOKEN', reasons: ['TIMESTAMP_RESPONSE_NOT_GRANTED'], recordSha256};
    }
    if (fields.length !== 2) bad('TIMESTAMP_GRANTED_WITHOUT_TOKEN');
    if (code === 1) bad('TIMESTAMP_GRANTED_WITH_MODS_UNSUPPORTED');
    const tsa = certificate(tsaDer);
    const issuer = certificate(issuerDer);
    return {decision: 'SIGNED_CLAIM', reasons: [], recordSha256,
      ...signedData(fields[1], tsa, issuer, policy, coveredDer, requestDer, true, false, 'sha256', hold)};
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    const unresolved = ['TIMESTAMP_REQUEST_MISSING', 'TIMESTAMP_ACCURACY_MISSING']
      .includes(error.code);
    const unsupported = error.code.endsWith('_UNSUPPORTED') || error.code === 'DER_UNSUPPORTED';
    return {decision: unresolved ? 'INDETERMINATE' : unsupported ? 'UNSUPPORTED' : 'REJECTED',
      reasons: [error.code], recordSha256};
  }
}

// The imprint hash of a token's TSTInfo: 'sha256', 'sha512', or null for any
// other algorithm or structure, which the token check then reports itself.
export function tokenImprintAlgorithm(tokenDer) {
  try {
    const contentInfo = children(expect(one(Buffer.from(tokenDer), 0x30), 0x30));
    const signed = children(expect(children(expect(contentInfo[1], 0xa0))[0], 0x30));
    const encapsulated = children(expect(signed[2], 0x30));
    const info = children(one(content(expect(children(expect(encapsulated[1], 0xa0))[0], 0x04)), 0x30));
    const name = oid(children(expect(children(expect(info[2], 0x30))[0], 0x30))[0]);
    return name === OID.sha256 ? 'sha256' : name === SHA512_OID ? 'sha512' : null;
  } catch (error) {
    if (error instanceof DerError || error instanceof TypeError) return null;
    throw error;
  }
}

// One admitted archive TSA or a list of one to four distinct ones, as a list;
// null when the input is malformed (sections 6.3, 6.5 and 6.6). TSAs are distinct
// by issuer and serial number, so that a sid selects at most one; a certificate
// that does not parse counts by its bytes and is left to the token check.
export function archiveAuthorities(archive) {
  const list = Array.isArray(archive) ? archive : [archive];
  if (!list.length || list.length > 4 ||
      list.some(a => !a || !Buffer.isBuffer(a.tsaDer) || !Buffer.isBuffer(a.issuerDer) || !a.policy)) return null;
  const names = list.map(a => {
    try {
      const tsa = certificate(a.tsaDer);
      return `${tsa.issuer.toString('hex')}:${tsa.serial}`;
    } catch (error) {
      if (error instanceof DerError) return `bytes:${digest(a.tsaDer)}`;
      throw error;
    }
  });
  return new Set(names).size === list.length ? list : null;
}

// The index of the admitted TSA that the token's SignerInfo sid (issuer and
// serial, RFC 5652 section 5.3) names, or -1 when it names none of them. A token
// whose sid cannot be read selects the first TSA, whose check then reports it.
export function selectTimestampAuthority(tokenDer, admitted) {
  let issuer, serial;
  try {
    const contentInfo = children(expect(one(Buffer.from(tokenDer), 0x30), 0x30));
    const signed = children(expect(children(expect(contentInfo[1], 0xa0))[0], 0x30));
    const sid = children(expect(children(expect(children(expect(signed.at(-1), 0x31))[0], 0x30))[1], 0x30));
    issuer = raw(expect(sid[0], 0x30));
    serial = positiveInteger(sid[1]);
  } catch (error) {
    if (error instanceof DerError || error instanceof TypeError) return 0;
    throw error;
  }
  return admitted.findIndex(a => {
    try {
      const tsa = certificate(a.tsaDer);
      return tsa.issuer.equals(issuer) && tsa.serial === serial;
    } catch (error) {
      if (error instanceof DerError) return false;
      throw error;
    }
  });
}

// ERS embeds the original CMS ContentInfo, not a TimeStampResp. The request is
// checked when retained; no response status is inferred from a bare token.
// imprintAlgorithm: 'sha512' admits a SHA-512 imprint instead of SHA-256, for section
// 4.2 renewal chains and for archive timestamps (sections 6.3, 6.5, 6.6).
function assessRawTimestampToken_unchecked({tokenDer, requestDer, coveredDer,
  tsaDer, issuerDer, policy, admitAtsHashIndex = false, imprintAlgorithm = 'sha256'}, hold = null) {
  if (![tokenDer, coveredDer, tsaDer, issuerDer].every(Buffer.isBuffer) ||
      (requestDer !== undefined && !Buffer.isBuffer(requestDer)) ||
      !policy || !/^[a-f0-9]{64}$/.test(policy.issuerSha256 ?? '') ||
      !/^[a-f0-9]{64}$/.test(policy.tsaSha256 ?? '') ||
      typeof policy.policyOid !== 'string' || !/^\d+(?:\.\d+)+$/.test(policy.policyOid) ||
      !Number.isSafeInteger(policy.maxAccuracyMicros) || policy.maxAccuracyMicros < 0 ||
      !validDigest(policy.signatureDigest) ||
      (policy.legacyEssCertId !== undefined && typeof policy.legacyEssCertId !== 'boolean') ||
      (policy.admitSlhDsa !== undefined && typeof policy.admitSlhDsa !== 'boolean') ||
      (policy.declaredAccuracyMicros !== undefined && (!Number.isSafeInteger(policy.declaredAccuracyMicros) ||
        policy.declaredAccuracyMicros < 0 || policy.declaredAccuracyMicros > policy.maxAccuracyMicros)))
    throw Object.assign(new Error('TIMESTAMP_INPUT'), {code: 'TIMESTAMP_INPUT'});
  const tokenSha256 = digest(tokenDer);
  try {
    const tsa = certificate(tsaDer);
    const issuer = certificate(issuerDer);
    return {decision: 'SIGNED_CLAIM', reasons: [], tokenSha256,
      ...signedData(one(Buffer.from(tokenDer), 0x30), tsa, issuer, policy,
        coveredDer, requestDer, false, admitAtsHashIndex === true,
        imprintAlgorithm === 'sha512' ? 'sha512' : 'sha256', hold),
      requestBinding: requestDer ? 'CHECKED' : 'NOT_PROVIDED'};
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    const unresolved = error.code === 'TIMESTAMP_ACCURACY_MISSING';
    const unsupported = error.code.endsWith('_UNSUPPORTED') || error.code === 'DER_UNSUPPORTED';
    return {decision: unresolved ? 'INDETERMINATE' : unsupported ? 'UNSUPPORTED' : 'REJECTED',
      reasons: [error.code], tokenSha256};
  }
}

// PQ-first S2: classical signatures verified by this entry pass the single deadline gate in cert-der.mjs.
export function assessRawTimestamp(input) {
  return reportClassical(() => assessRawTimestamp_unchecked(input));
}

// For TSA retirement (raw-tsa-retirement.mjs): the TSA certificate's form mark is kept in hold.form (tsaAuthority).
// Its result is not a conclusion: a held form fault of the TSA certificate is in hold.form and in the result as
// tsaFormFault, a name constraints fault of its link in hold.linkForm alone, and the caller reports it after its revocation step.
export function assessRawTimestampHeld(input, hold) {
  if (!hold || typeof hold !== 'object') throw new TypeError('assessRawTimestampHeld needs a hold object');
  const result = reportClassical(() => assessRawTimestamp_unchecked(input, hold));
  return result && hold.form ? {...result, tsaFormFault: hold.form} : result;
}

export function assessRawTimestampToken(input) {
  return reportClassical(() => assessRawTimestampToken_unchecked(input));
}

// For the archive timestamps of the document entries (profile section P1.2.19): the TSA certificate's form mark is kept in
// hold.form (tsaAuthority), and the entry reports it after its archive TSA status step. Its result is not a conclusion.
export function assessRawTimestampTokenHeld(input, hold) {
  if (!hold || typeof hold !== 'object') throw new TypeError('assessRawTimestampTokenHeld needs a hold object');
  return reportClassical(() => assessRawTimestampToken_unchecked(input, hold));
}
