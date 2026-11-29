import {createHash, createPublicKey, verify} from 'node:crypto';
import {DerError, children, content, expect, one, oid, positiveInteger, raw, smallInteger} from './der.mjs';
import {certificate} from './cert-der.mjs';
import {assessRawMtcIssuance} from './raw-mtc-issuance.mjs';
import {assessRawTimestampToken} from './raw-timestamp.mjs';

const OID = {
  signedData: '1.2.840.113549.1.7.2', data: '1.2.840.113549.1.7.1',
  contentType: '1.2.840.113549.1.9.3', messageDigest: '1.2.840.113549.1.9.4',
  signingCertificateV2: '1.2.840.113549.1.9.16.2.47',
  signatureTimeStamp: '1.2.840.113549.1.9.16.2.14',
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

// Binds a detached CMS signature (RFC 5652, Ed25519 per RFC 8419) and its
// optional signature timestamp to one retained standalone MTC certificate.
// MTC issuance comes from section 3.4; status, authority, history and
// preservation stay with their own sections.
export function assessCadesMtcSignature({signedDataDer, documentDer, certificateDer, mtcPolicy,
  timestamp}) {
  if (![signedDataDer, documentDer, certificateDer].every(Buffer.isBuffer)) fail('CADES_INPUT');
  const signedDataSha256 = digest('sha256', signedDataDer).toString('hex');
  const issuance = assessRawMtcIssuance({certificateDer, policy: mtcPolicy});
  try {
    if (issuance.decision !== 'ISSUANCE_PROVEN') fail(issuance.reason);
    const cert = certificate(certificateDer);
    const info = children(one(signedDataDer, 0x30));
    if (info.length !== 2 || oid(info[0]) !== OID.signedData) fail('CADES_STRUCTURE');
    const sd = children(children(expect(info[1], 0xa0))[0]);
    let at = 0;
    if (smallInteger(sd[at++]) !== 1) fail('CADES_STRUCTURE');
    const digestAlgorithms = children(expect(sd[at++], 0x31));
    if (digestAlgorithms.length !== 1) fail('CADES_ALGORITHM');
    algorithm(digestAlgorithms[0], OID.sha512);
    const encap = children(expect(sd[at++], 0x30));
    if (encap.length !== 1 || oid(encap[0]) !== OID.data) fail('CADES_DETACHED_CONTENT');
    if (sd[at] && raw(sd[at])[0] === 0xa0) at++;
    if (sd[at] && raw(sd[at])[0] === 0xa1) fail('CADES_STRUCTURE');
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

    let timestampResult = null;
    if (timestamp !== undefined) {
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
    return {decision: 'CADES_BOUND_CLAIMS', reason: null, signedDataSha256,
      certificateSha256: cert.sha256, mtcRevision: issuance.mtcRevision,
      signatureSha256: digest('sha256', signature).toString('hex'),
      timestamp: timestampResult && {genTime: timestampResult.genTime,
        claimedUpperBoundMicros: timestampResult.claimedUpperBoundMicros}};
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    return {decision: error.code.endsWith('_UNSUPPORTED') ? 'UNSUPPORTED' : 'REJECTED',
      reason: error.code, signedDataSha256};
  }
}
