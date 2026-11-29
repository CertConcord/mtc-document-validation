import {createHash, createPublicKey, verify} from 'node:crypto';
import {DerError, children, content, expect, one, oid, positiveInteger, raw, smallInteger} from './der.mjs';
import {certificate} from './cert-der.mjs';
import {assessRawMtcIssuance} from './raw-mtc-issuance.mjs';
import {assessRawTimestampToken} from './raw-timestamp.mjs';
import {assessRawMtcStatus} from './raw-status.mjs';

const OID = {
  signedData: '1.2.840.113549.1.7.2', data: '1.2.840.113549.1.7.1',
  contentType: '1.2.840.113549.1.9.3', messageDigest: '1.2.840.113549.1.9.4',
  signingCertificateV2: '1.2.840.113549.1.9.16.2.47',
  signatureTimeStamp: '1.2.840.113549.1.9.16.2.14',
  certificateValues: '1.2.840.113549.1.9.16.2.23', revocationValues: '1.2.840.113549.1.9.16.2.24',
  sha256: '2.16.840.1.101.3.4.2.1', sha512: '2.16.840.1.101.3.4.2.3', ed25519: '1.3.101.112'
};
const fail = code => { throw new DerError(code); };
const digest = (alg, bytes) => createHash(alg).update(bytes).digest();

function algorithm(node, expected) {
  const fields = children(expect(node, 0x30));
  if (fields.length !== 1 || oid(fields[0]) !== expected) fail('CADES_ALGORITHM');
}

function signedAttributes(node) {
  const attributes = children(node);
  const found = new Map();
  let previous = null;
  for (const attribute of attributes) {
    const encoded = raw(attribute);
    if (previous && Buffer.compare(previous, encoded) >= 0) fail('CADES_ATTRIBUTE_ORDER');
    previous = encoded;
    const fields = children(expect(attribute, 0x30));
    if (fields.length !== 2) fail('CADES_ATTRIBUTE');
    const type = oid(fields[0]);
    const values = children(expect(fields[1], 0x31));
    if (found.has(type) || values.length !== 1) fail('CADES_ATTRIBUTE');
    found.set(type, values[0]);
  }
  for (const type of found.keys())
    if (![OID.contentType, OID.messageDigest, OID.signingCertificateV2].includes(type))
      fail('CADES_ATTRIBUTE_UNSUPPORTED');
  return found;
}

const TIME_ONLY = ['STATUS_INTERVAL_NOT_COVERED', 'REVOCATION_AFTER_STATE_TIME'];
const RI_OCSP_RESPONSE = '1.3.6.1.5.5.7.16.2';

// DER SET OF members in ascending order; equal neighbours are duplicates.
function derSetMembers(nodes, duplicate, order) {
  let previous = null;
  return nodes.map(node => {
    const encoded = Buffer.from(raw(node));
    const compared = previous ? Buffer.compare(previous, encoded) : -1;
    if (compared === 0) fail(duplicate);
    if (compared > 0) fail(order);
    previous = encoded;
    return encoded;
  });
}

// At B-LT the only unsigned attribute is the signature timestamp; the legacy
// certificate-values and revocation-values attributes shall not be present
// (EN 319 122-1 V1.3.1, clause 6.3, table 1).
function longTermUnsigned(nodes) {
  derSetMembers(nodes, 'CADES_ATTRIBUTE_DUPLICATE', 'CADES_ATTRIBUTE_ORDER');
  let token = null;
  for (const attribute of nodes) {
    const fields = children(expect(attribute, 0x30));
    if (fields.length !== 2) fail('CADES_ATTRIBUTE');
    const type = oid(fields[0]);
    const values = children(expect(fields[1], 0x31));
    if (type === OID.certificateValues || type === OID.revocationValues) fail('CADES_LT_LEGACY_ATTRIBUTE');
    if (type !== OID.signatureTimeStamp) fail('CADES_UNSIGNED_ATTRIBUTE');
    if (token || values.length !== 1) fail('CADES_TIMESTAMP_ATTRIBUTE');
    token = Buffer.from(raw(values[0]));
  }
  if (!token) fail('CADES_LT_TIMESTAMP_MISSING');
  return token;
}

// RevocationInfoChoices: a CRL is a CertificateList; an OCSP response is
// OtherRevocationInfoFormat [1] with id-ri-ocsp-response (RFC 5940).
function revocationRecords(node) {
  if (!node) fail('CADES_LT_REVOCATION_VALUES');
  const members = children(node);
  if (!members.length) fail('CADES_LT_REVOCATION_VALUES');
  derSetMembers(members, 'CADES_LT_REVOCATION_VALUES', 'CADES_LT_REVOCATION_ORDER');
  return members.map(member => {
    const tag = raw(member)[0];
    if (tag === 0x30) return {kind: 'CRL', bytes: Buffer.from(raw(member))};
    if (tag !== 0xa1) fail('CADES_LT_REVOCATION_FORMAT_UNSUPPORTED');
    const fields = children(member);
    if (fields.length !== 2 || oid(fields[0]) !== RI_OCSP_RESPONSE)
      fail('CADES_LT_REVOCATION_FORMAT_UNSUPPORTED');
    return {kind: 'OCSP', bytes: Buffer.from(raw(fields[1]))};
  });
}

// Section 6.2. SignedData.certificates holds exactly the retained certificate,
// the admitted CA representation and the admitted TSA certificate and issuer;
// each record in SignedData.crls goes through the section 3.2 MTC target
// path. The state time is the timestamp upper bound and no record may be
// issued before the timestamp lower bound.
function longTerm({certificatesNode, crlsNode, lt, timestamp, certificateDer, stamp}) {
  if (!certificatesNode) fail('CADES_LT_CERTIFICATES');
  const carried = derSetMembers(children(certificatesNode), 'CADES_LT_CERTIFICATES',
    'CADES_LT_CERTIFICATE_ORDER');
  const required = [certificateDer, lt.issuerDer, timestamp.tsaDer, timestamp.issuerDer];
  if (carried.length !== required.length || !required.every(r => carried.some(c => c.equals(r))))
    fail('CADES_LT_CERTIFICATES');
  const micros = seconds => BigInt(seconds) * 1000000n;
  const lower = BigInt(stamp.genTimeMicros) - BigInt(stamp.accuracyMicros);
  const upper = BigInt(stamp.claimedUpperBoundMicros);
  if (micros(lt.evaluatedAt) < upper) fail('CADES_LT_EVALUATION_TIME');
  const records = revocationRecords(crlsNode).map(({kind, bytes}) => {
    const result = assessRawMtcStatus({kind, recordDer: bytes, targetDer: certificateDer,
      issuerDer: lt.issuerDer, stateAt: lt.evaluatedAt, knownAt: lt.evaluatedAt,
      mtcPolicy: lt.mtcPolicy, policy: lt.statusPolicy,
      admittedReceipt: {recordSha256: digest('sha256', bytes).toString('hex'),
        observedAt: lt.evaluatedAt, sourceId: lt.statusPolicy.sourceId}});
    if (result.reasons.length && !TIME_ONLY.includes(result.reasons[0])) fail(result.reasons[0]);
    const issuedAt = kind === 'OCSP' ? result.producedAt : result.thisUpdate;
    if (micros(issuedAt) < lower) fail('CADES_LT_STATUS_BEFORE_TIMESTAMP');
    if (result.status !== 'GOOD' && result.status !== 'REVOKED') fail('CADES_LT_STATUS_UNKNOWN');
    const effective = result.status !== 'REVOKED' ? null :
      lt.statusPolicy.compromiseMode === 'use-invalidity-date' && result.invalidityDate !== null
        ? Math.min(result.revocationTime, result.invalidityDate) : result.revocationTime;
    return {kind, status: result.status, issuedAt, thisUpdate: result.thisUpdate,
      effectiveRevocationAt: effective, recordSha256: digest('sha256', bytes).toString('hex')};
  });
  const revoked = records.filter(r => r.status === 'REVOKED');
  // A GOOD record for a time at or after a carried revocation contradicts it.
  if (records.some(g => g.status === 'GOOD' &&
      revoked.some(r => g.thisUpdate >= r.effectiveRevocationAt))) fail('CADES_LT_STATUS_CONFLICT');
  if (revoked.some(r => micros(r.effectiveRevocationAt) <= upper)) fail('CADES_LT_REVOKED');
  return {stateAtMicros: upper.toString(), statusRecords: records,
    otherRevocationInfo: records.some(r => r.kind === 'OCSP')};
}

// Binds a detached CMS signature (RFC 5652, Ed25519 per RFC 8419) and its
// optional signature timestamp to one retained standalone MTC certificate.
// MTC issuance comes from section 3.4; status, authority, history and
// preservation stay with their own sections.
export function assessCadesMtcSignature({signedDataDer, documentDer, certificateDer, mtcPolicy,
  timestamp, lt}) {
  if (![signedDataDer, documentDer, certificateDer].every(Buffer.isBuffer)) fail('CADES_INPUT');
  if (lt !== undefined && (timestamp === undefined || !lt || !Buffer.isBuffer(lt.issuerDer) ||
      !Number.isSafeInteger(lt.evaluatedAt) || lt.evaluatedAt < 0 || !lt.statusPolicy ||
      typeof lt.statusPolicy.sourceId !== 'string')) fail('CADES_INPUT');
  const signedDataSha256 = digest('sha256', signedDataDer).toString('hex');
  const issuance = assessRawMtcIssuance({certificateDer, policy: mtcPolicy});
  try {
    if (issuance.decision !== 'ISSUANCE_PROVEN') fail(issuance.reason);
    const cert = certificate(certificateDer);
    const info = children(one(signedDataDer, 0x30));
    if (info.length !== 2 || oid(info[0]) !== OID.signedData) fail('CADES_STRUCTURE');
    const sd = children(children(expect(info[1], 0xa0))[0]);
    let at = 0;
    const version = smallInteger(sd[at++]);
    if (version !== 1 && !(lt !== undefined && version === 5)) fail('CADES_STRUCTURE');
    const digestAlgorithms = children(expect(sd[at++], 0x31));
    if (digestAlgorithms.length !== 1) fail('CADES_ALGORITHM');
    algorithm(digestAlgorithms[0], OID.sha512);
    const encap = children(expect(sd[at++], 0x30));
    if (encap.length !== 1 || oid(encap[0]) !== OID.data) fail('CADES_DETACHED_CONTENT');
    const certificatesNode = sd[at] && raw(sd[at])[0] === 0xa0 ? sd[at++] : null;
    const crlsNode = sd[at] && raw(sd[at])[0] === 0xa1 ? sd[at++] : null;
    if (crlsNode && lt === undefined) fail('CADES_STRUCTURE');
    const signerInfos = children(expect(sd[at++], 0x31));
    if (at !== sd.length || signerInfos.length !== 1) fail('CADES_STRUCTURE');
    const si = children(expect(signerInfos[0], 0x30));
    if (smallInteger(si[0]) !== 1) fail('CADES_STRUCTURE');
    const sid = children(expect(si[1], 0x30));
    if (sid.length !== 2 || !raw(sid[0]).equals(cert.issuer) || positiveInteger(sid[1]) !== cert.serial)
      fail('CADES_SIGNER_IDENTIFIER');
    algorithm(si[2], OID.sha512);
    const attributesNode = expect(si[3], 0xa0);
    const attributes = signedAttributes(attributesNode);
    algorithm(si[4], OID.ed25519);
    const signature = Buffer.from(content(expect(si[5], 0x04)));
    if (signature.length !== 64) fail('CADES_SIGNATURE');
    const unsigned = si[6] ? children(expect(si[6], 0xa1)) : [];
    if (si.length > 7) fail('CADES_STRUCTURE');

    const contentType = attributes.get(OID.contentType);
    if (!contentType || oid(contentType) !== OID.data) fail('CADES_CONTENT_TYPE');
    const messageDigest = attributes.get(OID.messageDigest);
    if (!messageDigest || !Buffer.from(content(expect(messageDigest, 0x04)))
      .equals(digest('sha512', documentDer))) fail('CADES_MESSAGE_DIGEST');
    const ess = attributes.get(OID.signingCertificateV2);
    if (!ess) fail('CADES_SIGNING_CERTIFICATE');
    const essCerts = children(children(expect(ess, 0x30))[0]);
    const first = children(expect(essCerts[0], 0x30));
    // DER omits the DEFAULT SHA-256 hashAlgorithm, so any explicit value is rejected.
    let field = 0;
    if (raw(first[field])[0] === 0x30) fail('CADES_ALGORITHM');
    if (!Buffer.from(content(expect(first[field++], 0x04))).equals(digest('sha256', certificateDer)))
      fail('CADES_SIGNING_CERTIFICATE');
    if (first[field]) {
      const issuerSerial = children(expect(first[field++], 0x30));
      const names = children(expect(issuerSerial[0], 0x30));
      if (issuerSerial.length !== 2 || names.length !== 1 ||
          !Buffer.from(content(expect(names[0], 0xa4))).equals(cert.issuer) ||
          positiveInteger(issuerSerial[1]) !== cert.serial) fail('CADES_SIGNING_CERTIFICATE');
    }
    if (field !== first.length) fail('CADES_SIGNING_CERTIFICATE');

    const signed = Buffer.from(raw(attributesNode));
    signed[0] = 0x31;
    const key = createPublicKey({key: cert.spkiDer, format: 'der', type: 'spki'});
    if (key.asymmetricKeyType !== 'ed25519' || !verify(null, signed, key, signature))
      fail('CADES_SIGNATURE');

    let timestampResult = null, longTermResult = null;
    if (lt !== undefined) {
      const token = longTermUnsigned(unsigned);
      timestampResult = assessRawTimestampToken({tokenDer: token, coveredDer: signature,
        tsaDer: timestamp.tsaDer, issuerDer: timestamp.issuerDer, policy: timestamp.policy});
      if (timestampResult.decision !== 'SIGNED_CLAIM')
        fail(timestampResult.reasons[0] ?? 'CADES_TIMESTAMP');
      longTermResult = longTerm({certificatesNode, crlsNode, lt, timestamp, certificateDer,
        stamp: timestampResult});
      // RFC 5652 section 5.1: version 5 exactly when crls holds an other entry.
      if (version !== (longTermResult.otherRevocationInfo ? 5 : 1)) fail('CADES_STRUCTURE');
      delete longTermResult.otherRevocationInfo;
    } else if (timestamp !== undefined) {
      const tokens = unsigned.filter(a => oid(children(a)[0]) === OID.signatureTimeStamp);
      if (tokens.length !== 1 || unsigned.length !== 1) fail('CADES_TIMESTAMP_ATTRIBUTE');
      const values = children(expect(children(tokens[0])[1], 0x31));
      if (values.length !== 1) fail('CADES_TIMESTAMP_ATTRIBUTE');
      timestampResult = assessRawTimestampToken({tokenDer: Buffer.from(raw(values[0])),
        coveredDer: signature, tsaDer: timestamp.tsaDer, issuerDer: timestamp.issuerDer,
        policy: timestamp.policy});
      if (timestampResult.decision !== 'SIGNED_CLAIM')
        fail(timestampResult.reasons[0] ?? 'CADES_TIMESTAMP');
    } else if (unsigned.length) fail('CADES_UNSIGNED_ATTRIBUTE');
    return {decision: longTermResult ? 'CADES_LT_BOUND_CLAIMS' : 'CADES_BOUND_CLAIMS', reason: null,
      signedDataSha256,
      certificateSha256: cert.sha256, mtcRevision: issuance.mtcRevision,
      signatureSha256: digest('sha256', signature).toString('hex'),
      timestamp: timestampResult && {genTime: timestampResult.genTime,
        claimedUpperBoundMicros: timestampResult.claimedUpperBoundMicros},
      ...(longTermResult ? {longTerm: longTermResult} : {})};
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    return {decision: error.code.endsWith('_UNSUPPORTED') ? 'UNSUPPORTED' : 'REJECTED',
      reason: error.code, signedDataSha256};
  }
}
