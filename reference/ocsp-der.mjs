import {createHash, verify} from 'node:crypto';
import {MTC_ALGORITHMS, certificate, privateKeyUsagePeriod, samePointMarked, admittedResponder, admittedMtcResponder, digest, classicSignatureProfile,
  noRevocationAvailable, strictEcdsaSignature, outsideKeyUsage, rejectUnprocessedCritical, basicConstraintsValue, assertVersionForm, verifyNoted, x509Verified,
  CLASSICAL_ALGORITHM_UNSUPPORTED, certificateKey, certificatePublicKey, compositeCertificateKey, noteComposite, slhDsaKeySet, slhDsaForbiddenUsage} from './cert-der.mjs';
import {statusRecordParts, statusRecordSigner} from './status-record-signature.mjs';
import {compositeVerify, exactCompositeIdentifier} from './composite-mldsa.mjs';
import {DerError, bitString, children, content, encodedTime, expect, extensions, heldTime,
  greatest, one, oid, positiveInteger, raw, smallInteger} from './der.mjs';

import {assertCrlSignerAki, crlCoversExpired, issuerNaming, parseCrl} from './crl-der.mjs';
import {compareDirectoryNames, sameDirectoryName} from './pinned-constraints.mjs';

const bad = code => { throw new DerError(code); };
const OID = {
  basic: '1.3.6.1.5.5.7.48.1.1',
  sha1: '1.3.14.3.2.26',
  sha256: '2.16.840.1.101.3.4.2.1',
  rsaSha256: '1.2.840.113549.1.1.11',
  nonce: '1.3.6.1.5.5.7.48.1.2',
  reason: '2.5.29.21',
  invalidityDate: '2.5.29.24',
  archiveCutoff: '1.3.6.1.5.5.7.48.1.6'
};

function explicit(value, tag, inside = 0x30) {
  expect(value, tag);
  const items = children(value);
  if (items.length !== 1) bad('DER_MALFORMED');
  return expect(items[0], inside);
}

function algorithm(value) {
  const fields = children(expect(value, 0x30));
  if (fields.length < 1 || fields.length > 2) bad('DER_MALFORMED');
  if (fields.length === 2 && !raw(fields[1]).equals(Buffer.from('0500', 'hex')))
    bad('DER_UNSUPPORTED');
  return oid(fields[0]);
}

function certId(value) {
  const fields = children(expect(value, 0x30));
  if (fields.length !== 4) bad('DER_MALFORMED');
  return {raw: raw(value), hashOid: algorithm(fields[0]),
    nameHash: content(expect(fields[1], 0x04)),
    keyHash: content(expect(fields[2], 0x04)),
    serial: positiveInteger(fields[3])};
}

function targetIdMatches(id, target, issuer) {
  const hash = id.hashOid === OID.sha256 ? 'sha256' : id.hashOid === OID.sha1 ? 'sha1' : null;
  if (!hash) bad('OCSP_CERTID_HASH_UNSUPPORTED');
  const nameHash = createHash(hash).update(issuer.subject).digest();
  const keyHash = createHash(hash).update(issuer.publicKeyBits).digest();
  return id.nameHash.equals(nameHash) && id.keyHash.equals(keyHash) && id.serial === target.serial;
}

function knownExtensions(ext, known) {
  for (const [id, item] of ext) if (item.critical && !known.includes(id))
    bad('OCSP_CRITICAL_EXTENSION_UNSUPPORTED');
}

function nonce(ext) {
  const item = ext.get(OID.nonce);
  return item ? content(one(item.value, 0x04)) : null;
}

function requestCertIdAndNonce(bytes) {
  const fields = children(one(Buffer.from(bytes), 0x30));
  if (fields.length < 1 || fields.length > 2) bad('DER_MALFORMED');
  if (fields.length === 2) bad('OCSP_SIGNED_REQUEST_UNSUPPORTED');
  const tbs = children(expect(fields[0], 0x30));
  let at = 0;
  if (tbs[at]?.tag === 0xa0) {
    const v = explicit(tbs[at++], 0xa0, 0x02);
    if (smallInteger(v) !== 0) bad('OCSP_VERSION_UNSUPPORTED');
  }
  if (tbs[at]?.tag === 0xa1) bad('OCSP_REQUESTOR_UNSUPPORTED');
  const list = children(expect(tbs[at++], 0x30));
  if (list.length !== 1) bad('OCSP_MULTITARGET_REQUEST_UNSUPPORTED');
  const request = children(expect(list[0], 0x30));
  if (request.length !== 1) bad('OCSP_REQUEST_EXTENSION_UNSUPPORTED');
  const id = certId(request[0]);
  let requestNonce = null;
  if (at < tbs.length) {
    const ext = extensions(explicit(tbs[at++], 0xa2));
    knownExtensions(ext, [OID.nonce]);
    requestNonce = nonce(ext);
  }
  if (at !== tbs.length) bad('DER_MALFORMED');
  return {id, nonce: requestNonce};
}

// The time readers of singleResponse: every time through encodedTime, or (parseOcsp holdTimes) through der.mjs heldTime, whose
// seven-bit faults (faults, by field) parseOcsp judges once it knows which SingleResponse is the target's.
// The reason may stand in RevokedInfo and in the reasonCode of singleExtensions. reason is the one that is stated, and with
// two different ones the first that is no hold (6), so that a reader that leaves the conflict open does not take a hold for it;
// conflictingReasons holds both, that of RevokedInfo first, when they differ, else null; the result of parseOcsp has the member only
// with a conflict. It is no fault here: each entry that reads a status through parseOcsp judges it.
const strictTime = value => ({time: encodedTime(value), fault: null});
function singleResponse(value, readTime = strictTime) {
  const fields = children(expect(value, 0x30));
  if (fields.length < 3 || fields.length > 5) bad('DER_MALFORMED');
  const id = certId(fields[0]);
  const faults = {};
  const read = (field, node) => { const {time, fault} = readTime(node); if (fault) faults[field] = fault; return time; };
  const statusField = fields[1];
  let status, revocationTime = null, reason = null, stated = null;
  if (statusField.tag === 0x80 && !content(statusField).length) status = 'GOOD';
  else if (statusField.tag === 0x82 && !content(statusField).length) status = 'UNKNOWN';
  else if (statusField.tag === 0xa1) {
    status = 'REVOKED';
    const details = children(statusField); // IMPLICIT RevokedInfo
    if (details.length < 1 || details.length > 2) bad('DER_MALFORMED');
    revocationTime = read('revocationTime', expect(details[0], 0x18));
    if (details.length === 2) reason = smallInteger(explicit(details[1], 0xa0, 0x0a), 0x0a);
  } else bad('OCSP_STATUS_UNSUPPORTED');
  const thisUpdate = read('thisUpdate', expect(fields[2], 0x18));
  let at = 3, nextUpdate = null, invalidityDate = null, archiveCutoff = null;
  if (fields[at]?.tag === 0xa0) nextUpdate = read('nextUpdate', explicit(fields[at++], 0xa0, 0x18));
  if (fields[at]?.tag === 0xa1) {
    const ext = extensions(explicit(fields[at++], 0xa1));
    knownExtensions(ext, [OID.reason, OID.invalidityDate]);
    if (ext.has(OID.reason)) stated = smallInteger(one(ext.get(OID.reason).value, 0x0a), 0x0a);
    if (ext.has(OID.invalidityDate)) invalidityDate = read('invalidityDate', one(ext.get(OID.invalidityDate).value, 0x18));
    // archiveCutoff (RFC 6960 section 4.4.4): the responder keeps the status of certificates that expired at or
    // after this GeneralizedTime.
    if (ext.has(OID.archiveCutoff)) archiveCutoff = read('archiveCutoff', one(ext.get(OID.archiveCutoff).value, 0x18));
  }
  if (at !== fields.length || (nextUpdate !== null && nextUpdate <= thisUpdate)) bad('DER_MALFORMED');
  const conflict = reason !== null && stated !== null && reason !== stated;
  return {id, status, thisUpdate, nextUpdate, revocationTime, reason: conflict && reason === 6 ? stated : reason ?? stated,
    conflictingReasons: conflict ? [reason, stated] : null, invalidityDate, archiveCutoff, faults};
}

// Whether an OCSP response speaks for a certificate with this notAfter (shared by every path):
// produced at or before it, or with an archiveCutoff in its SingleResponse at or before it (RFC 6960 section 4.4.4).
export function ocspCoversExpired(observed, notAfter) {
  return observed.producedAt <= notAfter || (observed.archiveCutoff !== null && observed.archiveCutoff <= notAfter);
}

function responderIdValue(value) {
  if (value.tag === 0xa1) return {name: raw(explicit(value, 0xa1))};
  if (value.tag === 0xa2) return {keyHash: content(explicit(value, 0xa2, 0x04))};
  bad('OCSP_RESPONDER_ID_UNSUPPORTED');
}

function responderMatches(value, signer) {
  const {name, keyHash} = responderIdValue(value);
  if (name === undefined) {
    return keyHash.equals(createHash('sha1').update(signer.publicKeyBits).digest());
  }
  return name.equals(signer.subject);
}

// The certificates a BasicOCSPResponse carries in certs, or none if it does not parse. attribution: also those of a response whose
// outer form has a fault, which statusRecordParts can still read.
export function ocspCertificates(recordDer, attribution = false) {
  try {
    if (attribution) {
      return statusRecordParts('OCSP', recordDer)?.certificates ?? [];
    }
    const outer = children(one(Buffer.from(recordDer), 0x30));
    const responseBytes = children(explicit(outer[1], 0xa0));
    const basic = children(one(content(expect(responseBytes[1], 0x04)), 0x30));
    return basic.length === 4 ? children(explicit(basic[3], 0xa0)).map(c => Buffer.from(raw(expect(c, 0x30)))) : [];
  } catch (error) {
    if (error instanceof DerError || error instanceof TypeError) return [];
    throw error;
  }
}

// The OCSP signature profiles a path admits, shared by parseOcsp and ocspSignedBy, for the signer key (the issuer, a
// new-key signer or a delegated responder) and the BasicOCSPResponse signatureAlgorithm: a direct MTC CA or its
// responder signs with its key's algorithm, pure and without parameters; on every other path an ML-DSA-44, ML-DSA-65
// or ML-DSA-87 key signs as pure ML-DSA without parameters; a TSA path (mlDsaIssuer) also admits the section 4.1 RSA
// and ECDSA profiles; otherwise sha256WithRSAEncryption with an RSA key (rsaKey, checked by parseOcsp after the
// responder checks). Returns {digest, ecdsa, rsaKey} for verify, or null when the path does not admit it. A composite
// ML-DSA key is handled by ocspCompositeProfile.
export function ocspSignatureProfile(key, algorithmNode, {directMtcCa = false, mlDsaIssuer = false} = {}) {
  const keyType = key.asymmetricKeyType;
  const pureFor = profile => profile && algorithm(algorithmNode) === profile.oid && children(algorithmNode).length === 1
    ? {digest: null, ecdsa: false, rsaKey: false} : null;
  if (directMtcCa) return pureFor(MTC_ALGORITHMS[keyType]);
  if (keyType.startsWith('ml-dsa-')) return pureFor(MTC_ALGORITHMS[keyType] ?? null);
  const classic = mlDsaIssuer ? classicSignatureProfile(key, algorithmNode) : null;
  if (classic) return {digest: classic.digest, ecdsa: classic.ecdsa === true, rsaKey: false};
  return algorithm(algorithmNode) === OID.rsaSha256 ? {digest: 'RSA-SHA256', ecdsa: false, rsaKey: true} : null;
}

// A signer with a composite ML-DSA key (RFC 10073) signs a response only under its own composite algorithm, without
// parameters, on every path but the direct MTC CA path; this profile chooses that use for OCSP. null when the
// signer's key is not composite; OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED for a combination outside the supported set,
// another algorithm identifier or the direct MTC CA path.
function ocspCompositeKey(signer, algorithmNode, directMtcCa) {
  const composite = compositeCertificateKey(signer, 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  if (composite && (directMtcCa || !exactCompositeIdentifier(algorithmNode, composite.algorithm)))
    bad('OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  return composite;
}

// Whether the admitted SLH-DSA TSA CA certificate, or its admitted SLH-DSA rollover signer, itself issued this delegate's
// certificate, so that the delegate's own SLH-DSA key is admitted (parseOcsp slhDsaCa and slhDsaSigner).
function slhDsaIssued(delegate, {issuer, ocspSigner = null, slhDsaCa = null, slhDsaSigner = null}) {
  if (slhDsaCa == null || slhDsaCa !== issuer) return false;
  return (slhDsaKeySet(issuer) !== null && signedBy(delegate, issuer, true)) ||
    (slhDsaSigner != null && slhDsaSigner === ocspSigner && signedBy(delegate, ocspSigner, true));
}

// Whether the key of certificateDer verifies the BasicOCSPResponse signature of recordDer under a profile that
// ocspSignatureProfile admits on that path; false for anything else. It decides only which
// carried certificate signed the record; every other rule is checked when that certificate is used.
// path.slhDsaSigner: the certificate hash of an admitted SLH-DSA rollover signer (raw-tsa-retirement.mjs,
// archive-tsa-status.mjs); only that certificate is read under its SLH-DSA key, with the exact identifier of its set, as
// parseOcsp reads it.
// path.slhDsaDelegate {issuer, ocspSigner, slhDsaCa, slhDsaSigner}, as given to parseOcsp: a delegate that slhDsaIssued admits is
// read in the same way.
export function ocspSignedBy(recordDer, certificateDer, path = {}) {
  try {
    const outer = children(one(Buffer.from(recordDer), 0x30));
    const responseBytes = children(explicit(outer[1], 0xa0));
    const basic = children(one(content(expect(responseBytes[1], 0x04)), 0x30));
    const signer = certificate(certificateDer);
    // Direct MTC attribution uses the unread-record path for a certs form fault, even under a profile algorithm.
    if (path.directMtcCa && basic[3]?.tag === 0xa0)
      children(explicit(basic[3], 0xa0)).forEach(candidate => expect(candidate, 0x30));
    const signature = bitString(basic[2]);
    const composite = ocspCompositeKey(signer, basic[1], path.directMtcCa ?? false);
    if (composite) {
      if (signature.unused !== 0 || !compositeVerify(composite, raw(basic[0]), signature.bytes)) return false;
      noteComposite(composite.algorithm, 'ocsp', signature.bytes, signer);
      return true;
    }
    const pinned = path.slhDsaSigner !== undefined && signer.sha256 === path.slhDsaSigner;
    const slhDsa = !path.directMtcCa && (pinned ||
      (path.slhDsaDelegate !== undefined && slhDsaIssued(signer, path.slhDsaDelegate)))
      ? slhDsaKeySet(signer) : null;
    if (slhDsa) {
      if (signature.unused !== 0 || !raw(basic[1]).equals(slhDsa.identifier)) return false;
      let own;
      // A carried delegate whose key the platform cannot read signs nothing; the signer that the caller admitted is not passed over.
      try { own = certificatePublicKey(signer); } catch (error) { if (pinned) throw error; return false; }
      return verify(null, raw(basic[0]), own, signature.bytes);
    }
    const key = certificateKey(signer, 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
    const profile = ocspSignatureProfile(key, basic[1], path);
    if (signature.unused !== 0 || !profile || (profile.rsaKey && key.asymmetricKeyType !== 'rsa')) return false;
    return verifyNoted('ocsp', profile.digest, raw(basic[0]), key, signature.bytes, signer);
  } catch (error) {
    if (error instanceof DerError || error instanceof TypeError) return false;
    // The platform does not read the key or the signature: nothing shows who signed, and the caller does not pass the record over.
    bad('OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  }
}

// A CA's new-key OCSP signer after a key rollover (shared by the ordinary and TSA paths): admitted
// by its certificate hash, naming the target's issuer under the RFC 4518 comparison, and holding another key.
export function admitOcspSigner(signer, issuer, admittedSha256) {
  assertVersionForm(signer);
  if (signer.sha256 !== admittedSha256) bad('OCSP_SIGNER_NOT_ADMITTED');
  if (!sameDirectoryName(signer.subject, issuer.subject, 'CRL_ISSUER_NAME_FORM_UNSUPPORTED')) bad('OCSP_SIGNER_NAME');
  if (signer.spkiDer.equals(issuer.spkiDer)) bad('OCSP_SIGNER_SAME_KEY');
  // It reads basicConstraints (cA when it issues a delegate), keyUsage (digitalSignature, keyCertSign for a delegate it
  // issues, cRLSign for that delegate's CRL) and subjectKeyIdentifier (the AKI rule of that CRL); any other critical
  // extension is unsupported (section 2.2).
  rejectUnprocessedCritical(signer, ['2.5.29.19', '2.5.29.15', '2.5.29.14'], 'OCSP_SIGNER_CRITICAL_EXTENSION_UNSUPPORTED');
  basicConstraintsValue(signer);
  if (signer.extensions.has('2.5.29.56')) bad('OCSP_SIGNER_NO_REVOCATION_CONFLICT');
  // A pinned key that certificate() marked (keyFault) is no public key: refused after the checks above keep their codes.
  if (signer.keyFault) bad('CERT_MALFORMED');
  return signer;
}

// When the new key signs a response itself it needs digitalSignature; its other roles (issuing a delegate, signing the
// delegate's CRL) are checked where they are used.
export function assertOcspSigningUsage(signer) {
  if (!keyUsageBit(signer, 0x80)) bad('OCSP_SIGNING_KEY_USAGE');
}

const signedBy = (cert, issuer, admitSlhDsa = false) => {
  try { return x509Verified('certificate', cert, issuer, {admitSlhDsa}); }
  catch (error) { if (error?.code === CLASSICAL_ALGORITHM_UNSUPPORTED) throw error; return false; }
};
const keyUsageBit = (cert, mask) => {
  const usage = cert.extensions.get('2.5.29.15');
  return !!usage && (bitString(one(usage.value, 0x03)).bytes[0] & mask) !== 0;
};

// RFC 6960 section 4.2.2.2.1, the CRL option: a delegated responder's own status shown by one complete CRL
// that its issuer signs directly, one level, with no OCSP check of the responder. The CRL is issued at or
// after producedAt, so that a revocation published only after the response but dated before it is shown,
// and no later than the responder's notAfter, since RFC 5280 section 3.3 lets a CA drop an expired
// certificate (RESPONDER_CRL_TIME), unless it keeps expired certificates under expiredCertsOnCRL. An entry whose time, under the
// compromise mode, is at or before producedAt revokes (RESPONDER_REVOKED) or holds (RESPONDER_HELD) it; the
// caller reads a later one from the returned observation with laterRevocation. A CRL with an entry dated after its own
// thisUpdate contradicts itself and shows nothing (RESPONDER_CRL_TIME).
// The CRL is read under the ordinary path's algorithms (RSA with SHA-256, ML-DSA and composite ML-DSA), or the direct
// MTC CA's own, never the section 4.1 profiles.
// tsaPath {slhDsaCa} (sections P4.3 and P6.3): the CRL is read under the algorithms of a CRL about a TSA, slhDsaCa being the
// issuer object when its SLH-DSA key is admitted. Without crl.distributionPoint any URI that the responder certificate lists serves.
// keyCertificates (profile section P1.2.7): certificates that may show the responder's key under other certificates, the
// caller's own (given) before those that a response or another record carries (carried). Every item is read, with no limit:
// bytes that are not a certificate, the responder itself, a repeat, another key and another issuer name are skipped, so a
// certificate both given and carried is read as given. matters(cert, item) then says from the serial alone whether the
// certificate could change the result (a CRL entry with a reason that counts for the key, or a revoked range); only one that
// matters is verified, so one that does not verify, or does not matter, takes no place and changes nothing. An X.509 candidate
// is proven when it verifies under the issuer's key and fails otherwise. An MTC candidate is judged by proveMtc, which the MTC
// status entry gives: 'proven', 'failed', or {decision, reason} when its issuance cannot be decided; without proveMtc it fails.
// An item is a certificate or an entry {certificateDer, mtcPolicy} or {certificateDer, relative} that only proveMtc reads.
// memo, a Map that a status history keeps for one call (its head and its later heads), and TSA retirement for one choice of
// the response's signer (selectOcsp), holds the judgement of each certificate given as bytes by what the judgement depends on
// (below), and the parse of each, so that a certificate many records or delegates carry is verified once for each set of
// policies. found holds the proven
// candidates; undecided holds {certificate, given, decision, reason} for the others that cannot be decided. A statement of
// this CRL about a proven one counts for the key when its reason is a possible compromise or a hold, and is then judged as if
// about the responder.
// RESPONDER_KEY_CERTIFICATES limits only the caller's input responderKeyCertificates, refused beyond it.
export const RESPONDER_KEY_CERTIFICATES = 16;
const KEY_REASONS = [null, 1, 2, 6, 10]; // none stated, keyCompromise, cACompromise, certificateHold, aACompromise
const MTC_PROOF_SIGNATURE = Buffer.from('300a06082b06010505070643', 'hex');
const isMtcCertificate = der => {
  try { return raw(children(one(der, 0x30))[1]).equals(MTC_PROOF_SIGNATURE); } catch { return false; }
};
export function sameKeyCertificates(responder, issuer, given, carried, admitSlhDsa, proveMtc, matters = () => true, memo) {
  const seen = new Set([responder.sha256]), found = [], undecided = [];
  for (const [index, item] of [...given, ...carried].entries()) {
    const der = Buffer.isBuffer(item) ? item : item.certificateDer;
    // With a memo a certificate given as the same Buffer is parsed once; certificate() depends on the bytes alone.
    const parsed = memo && Buffer.isBuffer(item) ? (memo.parsed ??= new WeakMap()) : undefined;
    let cert = parsed?.get(der);
    if (cert === undefined) {
      try { cert = certificate(der); } catch (error) { if (error instanceof DerError) cert = null; else throw error; }
      parsed?.set(der, cert);
    }
    if (cert === null) continue;
    // seen keeps each certificate judged once in a call and the responder unjudged; it changes no result, since the callers
    // keep the first of each undecided certificate by its hash (the given first) and count the carried ones by hash.
    // A marked key in the hybrid form is compared by its coordinates (samePointMarked); every other key byte for byte.
    if (seen.has(cert.sha256) || !(cert.spkiDer.equals(responder.spkiDer) || samePointMarked(cert, responder))) continue;
    seen.add(cert.sha256);
    // The certificate's issuer under RFC 4518: proven unequal (also by another RDN or attribute beside a legacy form) is
    // another issuer's certificate; one that cannot be compared is judged as the others are, and if the issuer's key proves it,
    // it is undecided (nameForm) rather than skipped, since its revocation would count for the key.
    const naming = issuerNaming(cert.issuer, issuer.subject);
    if (naming === 'UNEQUAL' || !matters(cert, item)) continue;
    // An entry object holds an MTC certificate (the MTC status entry refuses one that does not), so an X.509 one is bytes.
    const judge = () => !isMtcCertificate(der) ? (signedBy(cert, issuer, admitSlhDsa) ? 'proven' : 'failed')
      : proveMtc ? proveMtc(item, cert) : 'failed';
    // A judgement is kept by what it depends on: an X.509 one by the certificate, the issuer and admitSlhDsa; an MTC one by the
    // certificate and the policies of the record that judges it (proveMtc.memoKey; none, and nothing kept, without it). An
    // entry object is never kept: its own policy is not in the key. The status history gives no entries (status-resolution.mjs
    // builds each record's input without responderKeyCertificates); TSA retirement gives no proveMtc.
    // The name outcome is part of the key and of the judgement kept.
    const key = !memo || !Buffer.isBuffer(item) ? undefined
      : !isMtcCertificate(der) ? `x509:${cert.sha256}:${issuer.sha256}:${admitSlhDsa}:${naming}`
      : proveMtc?.memoKey ? `mtc:${cert.sha256}:${proveMtc.memoKey}:${issuer.sha256}:${naming}` : undefined;
    let judged = key === undefined ? undefined : memo.get(key);
    if (judged === undefined) {
      judged = judge();
      if (judged === 'proven' && naming === 'INCOMPARABLE')
        judged = {decision: 'UNSUPPORTED', reason: 'CRL_ISSUER_NAME_FORM_UNSUPPORTED', nameForm: true};
      if (key !== undefined) memo.set(key, judged);
    }
    if (judged === 'proven') found.push(cert);
    else if (judged !== 'failed') undecided.push({certificate: cert, given: index < given.length, ...judged});
  }
  return {found, undecided};
}
// The DER INTEGER of a certificate serial given in hex (a leading zero byte when the high bit is set).
export const serialInteger = hex => {
  let value = Buffer.from(hex.length % 2 ? `0${hex}` : hex, 'hex');
  if (value[0] & 0x80) value = Buffer.concat([Buffer.from([0]), value]);
  // The shortest length form, the only one node() in der.mjs reads: short below 128, else 0x80 + n and n bytes.
  const n = value.length, size = [];
  for (let rest = n; rest > 0; rest = Math.floor(rest / 256)) size.unshift(rest % 256);
  return Buffer.concat([Buffer.from([0x02, ...(n < 128 ? [n] : [0x80 | size.length, ...size])]), value]);
};
const effectiveTime = (crl, observed) => crl.compromiseMode === 'use-invalidity-date' && observed.invalidityDate !== null
  ? Math.min(observed.revocationTime, observed.invalidityDate) : observed.revocationTime;
// The less favourable of two later statements under laterRevocation: an undated one, else the earlier.
const laterOf = (a, b) => {
  const la = laterRevocation(a), lb = laterRevocation(b);
  if (lb === null) return a;
  if (la === null) return b;
  if (la.undated !== lb.undated) return la.undated ? a : b;
  return lb.revokedAt < la.revokedAt ? b : a;
};

// undecidedKeyCertificates of the result: the candidates that cannot be decided and that this CRL lists with a reason that
// would count for the key, each {certificate, given, decision, reason}; the caller decides what they change.
// A responder with a form mark (its versionFault, or a noRevAvail beside a cA that cannot be read) is read as any other, so
// that its proven revocation (RESPONDER_REVOKED) still decides; every other result here is then DER_MALFORMED. A noRevAvail
// responder never returns a status (RESPONDER_NO_REVOCATION_AVAILABLE at the latest), so only a version fault reaches the
// return. It is refused there, before parseOcsp hands the status to the caller's onStatus, whose own refusal of a CRL issued
// after knownAt would otherwise come before the role check's DER_MALFORMED.
// formAdmitted (the archive path only) keeps the results unchanged, as a right responder's.
export function responderStatusByCrl(input) {
  const {responder, formAdmitted = false} = input;
  let marked = false;
  try {
    const noRevocation = noRevocationAvailable(responder, 'RESPONDER');
    marked = !formAdmitted && (Boolean(responder.versionFault) || noRevocation?.form !== undefined);
    const shown = responderCrlStatus(input, noRevocation);
    if (marked) bad('DER_MALFORMED');
    return shown;
  } catch (error) {
    if (marked && error instanceof DerError && error.code !== 'RESPONDER_REVOKED') bad('DER_MALFORMED');
    throw error;
  }
}

// crlReading (TSA retirement only): the reading map of crl-der.mjs parseCrl that one selectOcsp call keeps.
// The CRL is read once per issuer and set of options, or whole for each target when it has an issuingDistributionPoint;
// each target still has its own distribution point and serial.
function responderCrlStatus({crl, responder, issuer, producedAt, directMtcCa = false, tsaPath = null, keyCertificates = [],
  carriedCertificates = [], proveMtc, keyMemo, formAdmitted = false, crlReading = null}, noRevocation) {
  // A noRevAvail responder has no status a CRL can show, and names no distribution point.
  let observed;
  const index = new Map();
  try {
    // The archive TSA status step (formAdmitted) admits a delegate whose own distribution point has a URI with an octet
    // above 0x7f as a right one (profile section P1.2.20): that step never compares the URI, and its response can only take
    // a positive result away. This is the one place that admits it.
    observed = parseCrl({recordDer: crl.der, target: responder, issuer, directMtcCa, uriFormAdmitted: formAdmitted,
      serialIndex: index, reading: crlReading, ...(tsaPath ? {mlDsaIssuer: true, slhDsaCa: tsaPath.slhDsaCa} : {})});
  } catch (error) {
    if (error instanceof DerError && ['CRL_TARGET_SCOPE_UNPROVEN', 'CRL_DISTRIBUTION_SCOPE_UNSUPPORTED'].includes(error.code))
      bad(noRevocation ? 'RESPONDER_NO_REVOCATION_AVAILABLE' : 'RESPONDER_CRL_SCOPE');
    throw error;
  }
  if (observed.partitionDer !== null || observed.baseCrlNumber !== null) bad('RESPONDER_CRL_UNSUPPORTED');
  if (observed.toBeRevoked.length) bad('CRL_TO_BE_REVOKED_UNSUPPORTED');
  if (observed.revokedGroups.length) bad('CRL_REVOKED_GROUPS_UNSUPPORTED');
  if (!(tsaPath && crl.distributionPoint === undefined) && !observed.distributionPoints?.includes(crl.distributionPoint)) bad('RESPONDER_CRL_SCOPE');
  if (observed.thisUpdate < producedAt || observed.hasFutureRevocation) bad('RESPONDER_CRL_TIME');
  // After the responder's notAfter the CRL shows its status only when it keeps expired certificates from a time at or
  // before that notAfter (expiredCertsOnCRL).
  if (!crlCoversExpired(observed, responder.validUntil)) bad('RESPONDER_CRL_TIME');
  // The same CRL, already admitted for the responder as complete and in scope, read for each same-key certificate by serial,
  // from the entries of the one reading above (serialIndex). A reading of this CRL for another certificate, under the same
  // issuer and options and without its distribution point, differs from the responder's only in the entries it matches by
  // serial: the CRL has no issuingDistributionPoint, delta indicator, toBeRevoked or revokedGroups (refused above), every
  // other check of such a reading is the one the responder's passed, and its times are read strictly, so no entry time is
  // held. It lists a serial at most once (CRL_DUPLICATE_TARGET, as that reading refuses it), and it holds no removeFromCRL
  // entry, refused in a CRL that is not a delta (crl-der.mjs). Read once per serial. A candidate matters only when this CRL
  // lists its serial with a reason that counts for the key. The byte search only skips lookups: this CRL has no
  // toBeRevoked or revokedGroups, so a listing is a revokedCertificates serial, read by positiveInteger and node() in der.mjs,
  // which take only the shortest INTEGER and length; a listed serial is therefore always this exact TLV in crl.der, and a CRL
  // holding another form of it has been refused. The TLV found elsewhere (another field, inside a longer value) only costs a
  // lookup, which then shows the serial is not listed.
  const bySerial = new Map();
  const read = other => {
    if (!bySerial.has(other.serial)) {
      const matches = index.get(other.serial) ?? [];
      if (matches.length > 1) bad('CRL_DUPLICATE_TARGET');
      const [entry = null] = matches;
      bySerial.set(other.serial, {status: entry ? 'REVOKED' : 'GOOD', revocationTime: entry?.revocationTime ?? null,
        reason: entry?.reason ?? null, invalidityDate: entry?.invalidityDate ?? null, targetSerial: other.serial});
    }
    return bySerial.get(other.serial);
  };
  const counts = shown => shown.status === 'REVOKED' && KEY_REASONS.includes(shown.reason);
  const matters = other => crl.der.includes(serialInteger(other.serial)) && counts(read(other));
  const candidates = sameKeyCertificates(responder, issuer, keyCertificates, carriedCertificates,
    tsaPath?.slhDsaCa === issuer && tsaPath?.slhDsaCa != null, proveMtc, matters, keyMemo);
  // matters let only a candidate whose statement here counts be judged, so each one found or undecided counts.
  const others = candidates.found.map(read);
  const undecidedKeyCertificates = candidates.undecided;
  const statements = [...(observed.status === 'REVOKED' ? [observed] : []), ...others];
  // Least favourable first: a revocation at or before producedAt, then a hold, whatever the order of the statements.
  const early = statements.filter(shown => effectiveTime(crl, shown) <= producedAt);
  if (early.some(shown => shown.reason !== 6)) bad('RESPONDER_REVOKED');
  if (early.length) bad('RESPONDER_HELD');
  if (noRevocation) bad('RESPONDER_NO_REVOCATION_AVAILABLE');
  const later = others.reduce(laterOf, observed);
  return {...(later === observed ? observed : {...observed, status: later.status, reason: later.reason,
    revocationTime: later.revocationTime, invalidityDate: later.invalidityDate, sameKeySerial: later.targetSerial}),
  undecidedKeyCertificates};
}

// The responder writes producedAt itself, so whoever holds its key can date a response earlier. laterRevocation reads an entry
// for the responder dated after producedAt from the observation of responderStatusByCrl: null without one or with a harmless
// reason. revokedAt is the earlier of its revocation time and invalidityDate, whatever the compromise mode. undated: a possible
// compromise without invalidityDate, whose revocation time does not say when the key was lost. mayBeBackdated: the receipt,
// the only evidence that the response existed earlier, does not show it earlier than that.
const HARMLESS_REASONS = [3, 4, 5]; // affiliationChanged, superseded, cessationOfOperation
const POSSIBLE_COMPROMISE = [null, 1, 2, 10]; // no reason stated, keyCompromise, cACompromise, aACompromise
export const laterRevocation = crl => crl.status !== 'REVOKED' || HARMLESS_REASONS.includes(crl.reason) ? null
  : {revokedAt: Math.min(crl.revocationTime, crl.invalidityDate ?? crl.revocationTime), undated: POSSIBLE_COMPROMISE.includes(crl.reason) && crl.invalidityDate === null};
export const mayBeBackdated = (later, receipt) => later !== null && (later.undated || receipt.observedAt >= later.revokedAt);

// The fields of ResponseData. With hold, the first fault is returned as held {code, timeless} and a field that cannot be read is
// null; timeless: the fault is in the version, producedAt or the number of fields, so the response gives no time.
function responseData(node, hold) {
  let held = null;
  const read = (timeless, f) => {
    try { return f(); }
    catch (error) {
      if (!hold || !(error instanceof DerError || error instanceof TypeError)) throw error;
      held = {code: held?.code ?? (error instanceof DerError ? error.code : 'DER_MALFORMED'), timeless: timeless || (held?.timeless ?? false)};
      return null;
    }
  };
  const data = read(true, () => children(expect(node, 0x30))) ?? [];
  let at = 0;
  if (data[at]?.tag === 0xa0) {
    const version = data[at++];
    read(true, () => { if (smallInteger(explicit(version, 0xa0, 0x02)) !== 0) bad('OCSP_VERSION_UNSUPPORTED'); });
  }
  const id = data[at++], produced = data[at++], list = data[at++];
  const responderId = hold ? read(false, () => { responderIdValue(id); return id; }) : id;
  const producedAt = read(true, () => encodedTime(expect(produced, 0x18)));
  const responseList = read(false, () => expect(list, 0x30));
  const responseExtensions = data[at]?.tag === 0xa1 ? data[at++] : null;
  read(true, () => { if (at !== data.length) bad('DER_MALFORMED'); });
  return {responderId, producedAt, responseList, responseExtensions, held};
}

// The first fault of the content of an OCSP response, whatever certificate it is read for, or null: its version, its
// responderID, its times, its SingleResponses, of which there is at least one, and its extensions as parseOcsp reads them,
// and an unknown critical extension. Not a fault here: what it states.
export function ocspContentFault(recordDer) {
  try {
    const responseBytes = children(explicit(children(one(Buffer.from(recordDer), 0x30))[1], 0xa0));
    const data = children(children(one(content(expect(responseBytes[1], 0x04)), 0x30))[0]);
    let at = 0;
    if (data[at]?.tag === 0xa0 && smallInteger(explicit(data[at++], 0xa0, 0x02)) !== 0) bad('OCSP_VERSION_UNSUPPORTED');
    responderIdValue(data[at]);
    encodedTime(expect(data[++at], 0x18));
    const responses = children(expect(data[++at], 0x30));
    if (!responses.length) bad('OCSP_EMPTY_RESPONSE');
    responses.forEach(single => singleResponse(single));
    if (data[++at]?.tag === 0xa1) {
      const ext = extensions(explicit(data[at++], 0xa1));
      knownExtensions(ext, [OID.nonce]);
      nonce(ext);
    }
    if (at !== data.length) bad('DER_MALFORMED');
    return null;
  } catch (error) {
    if (error instanceof DerError) return error.code;
    if (error instanceof TypeError) return 'DER_MALFORMED';
    throw error;
  }
}

// For a response whose signature the caller has verified: at is the latest of producedAt and the thisUpdate of each
// SingleResponse for the target, as far as they can be read, or null; silent when the content has no fault
// (ocspContentFault) and no SingleResponse is for the target; unknown when it has none and each one for the target says unknown.
export function ocspAbout(recordDer, target, issuer) {
  let latest = null, silent = false, unknown = false;
  try {
    const responseBytes = children(explicit(children(one(Buffer.from(recordDer), 0x30))[1], 0xa0));
    const data = children(children(one(content(expect(responseBytes[1], 0x04)), 0x30))[0]);
    const at = data[0].tag === 0xa0 ? 2 : 1;
    latest = encodedTime(data[at]);
    const own = children(data[at + 1]).map(single => singleResponse(single)).filter(single => targetIdMatches(single.id, target, issuer));
    const clean = ocspContentFault(recordDer) === null;
    silent = clean && own.length === 0;
    unknown = clean && own.length > 0 && own.every(single => single.status === 'UNKNOWN');
    latest = Math.max(latest, greatest(own.map(single => single.thisUpdate)));
  } catch (error) {
    if (!(error instanceof DerError) && !(error instanceof TypeError)) throw error;
  }
  return {at: latest, silent, unknown};
}

// The refusal of a response that ocspSignedBy does not verify under signer, or null when it has no effect (profile section P6.3): as
// unreadCrl for a CRL. signed: whether the key of signer made the signature.
export function unreadOcsp(recordDer, target, issuer, signer, {slhDsaSigner = null, crossAlgorithm = false, directMtcCa = false,
  mlDsaIssuer = false} = {}) {
  const slh = slhDsaKeySet(signer);
  if (slh && !crossAlgorithm && slhDsaSigner !== signer) return null;
  const parts = statusRecordParts('OCSP', recordDer);
  if (!parts) return null;
  const answer = statusRecordSigner(parts, signer);
  if (answer.answer === 'OTHER') return null;
  if (answer.answer === 'OPEN') {
    try {
      const fields = children(parts.signed);
      const id = fields[fields[0]?.tag === 0xa0 ? 1 : 0], {name} = responderIdValue(id);
      if (name === undefined ? !responderMatches(id, signer) : compareDirectoryNames(name, signer.subject) === 'UNEQUAL') return null;
    } catch (error) {
      if (!(error instanceof DerError) && !(error instanceof TypeError)) throw error;
    }
  }
  if (answer.malformed) {
    let at = null;
    try {
      const composite = slh ? null : ocspCompositeKey(signer, parts.algorithm, directMtcCa);
      const profile = slh ? slhDsaSigner === signer && raw(parts.algorithm).equals(slh.identifier) :
        composite || ocspSignatureProfile(certificatePublicKey(signer), parts.algorithm, {directMtcCa, mlDsaIssuer});
      if (profile && (!profile.rsaKey || certificatePublicKey(signer).asymmetricKeyType === 'rsa')) at = ocspAbout(parts.content, target, issuer).at;
    } catch (error) {
      if (!(error instanceof DerError)) throw error;
    }
    return {code: 'DER_MALFORMED', at, signed: true, malformed: true};
  }
  const about = ocspAbout(parts.content, target, issuer);
  if (about.silent || about.unknown) return null;
  return {code: 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED', at: null, signed: answer.answer === 'SIGNED'};
}

// RFC 6960 section 4.2.1 lets any signer, the issuer included, carry certificates in certs. A caller first
// tries the record as signed by the issuer and only then each carried certificate as its delegate:
// attempt(der) tries one certificate, and verified(outcome) says that the certificate signed the record,
// whatever else the outcome reports. selected is the one such outcome when exactly one exists.
export function carriedDelegates(recordDer, attempt, verified, attribution = false) {
  const outcomes = ocspCertificates(recordDer, attribution).map(attempt);
  const signers = outcomes.filter(verified);
  return {outcomes, signers, selected: signers.length === 1 ? signers[0] : null};
}

function basicOcspResponse(record) {
  const outer = children(one(record, 0x30));
  if (outer.length < 1 || outer.length > 2) bad('DER_MALFORMED');
  const responseStatus = smallInteger(outer[0], 0x0a);
  if (responseStatus !== 0) {
    if (outer.length !== 1) bad('DER_MALFORMED');
    if ([2, 3, 5].includes(responseStatus)) bad('OCSP_RESPONSE_UNAVAILABLE');
    bad('OCSP_RESPONSE_NOT_SUCCESSFUL');
  }
  if (outer.length !== 2) bad('DER_MALFORMED');
  const responseBytes = children(explicit(outer[1], 0xa0));
  if (responseBytes.length !== 2 || oid(responseBytes[0]) !== OID.basic)
    bad('OCSP_RESPONSE_TYPE_UNSUPPORTED');
  return children(one(content(expect(responseBytes[1], 0x04)), 0x30));
}

// negativeEvidence (section 6.3 negative evidence only): more than one SingleResponse for the
// target is accepted and every one is returned in targetResponses.
// mtcResponder (section 3.2): on the direct MTC path, responderDer is a delegated responder whose MTC
// certificate the caller has already proven under the admitted issuance policy.
// slhDsaCa (section 4.3, OCSP source with admitSlhDsa): the TSA CA certificate object whose SLH-DSA key is admitted. It
// applies only when it is the issuer object itself, never to ocspSigner, and never on the direct MTC CA path; a delegate
// that object itself certified may then hold an SLH-DSA key too.
// slhDsaSigner: the admitted key-rollover signer whose SLH-DSA key raw-tsa-retirement.mjs or archive-tsa-status.mjs
// admits under that CA. It applies only when it is ocspSigner itself and slhDsaCa applies; a delegate that signer itself
// certified may then hold an SLH-DSA key too.
// onVerified is called once the signer's role and the signature hold, before the responses are read.
// formAdmitted (archive-tsa-status.mjs only): a delegate with a version or cA form fault is not refused for it (admittedResponder).
// markedDelegate (archive-tsa-status.mjs only): a carried delegate whose key certificate() marked (keyFault), or is no public key, is not refused at its
// key. Its role checks and responderStatus are made first; then the response is refused with CERT_MALFORMED and the error carries
// markedDelegate. Without a key, the response's signature algorithm is not checked at all, neither by its identifier nor against
// the key; the signature BIT STRING is read for its form only. A delegate whose directoryName cannot be compared with the name
// constraints (deferResponderNameForm) has a role that is not proven: the error then carries markedNoEffect instead.
// holdTimes (given by the negative readings only: the archive TSA status step and the status entries' negative reading): a time with an
// octet above 0x7f in another SingleResponse, or in the nextUpdate, archiveCutoff or invalidityDate of the target's, is held
// as timeForm 'DER_MALFORMED' (profile section P1.2.20): a revocation the response states still counts, and the caller reports
// the record as one it cannot read when that does not decide. producedAt and the target's thisUpdate and revocationTime are
// never held.
// holdResponderNameForm (ordinary status, the status history and TSA retirement): a name constraints fault of an X.509 delegate's link is passed to it and not
// refused (admittedResponder holdNameForm).
// responderStatus(responder, delegateIssuer, producedAt, slhDsaCa) (the two TSA paths): the caller decides the status of a
// delegate itself, here or in onVerified, so id-pkix-ocsp-nocheck is not required; slhDsaCa is the delegate's issuer when its
// SLH-DSA key is admitted, else null.
// holdData (the archive TSA status step only): for a carried delegate, a fault of the version, the responderID, producedAt, the tag
// of the list of responses or the number of fields of ResponseData is held (responseData) while the delegate's status, its role and the signature are
// checked in their order. Then the response is refused with that code, or with that of a held name form, and the error carries heldData. A producedAt that
// cannot be read is replaced for these checks by the first moment at which the delegate could sign.
// attributeOnly: the signature is not accepted. The role and the status of the delegate are checked, and the error carries
// recordAttribution, the refusal that unreadOcsp gives.
export function parseOcsp({recordDer, target, issuer, responderDer, requestDer,
  directMtcCa = false, mlDsaIssuer = false, negativeEvidence = false, mtcResponder = false, responderCrl = null,
  ocspSigner = null, slhDsaCa = null, slhDsaSigner = null, onVerified = () => {}, responderStatus = null, formAdmitted = false,
  holdTimes = false, deferResponderNameForm = false, holdResponderNameForm = null, markedDelegate = false, uncheckedThisUpdate = false, holdData = false, attributeOnly = false}) {
  // ocspSigner: the CA's new key after a key rollover signs in place of the target's issuer; the
  // CertID still names the target's issuer and its key (RFC 6960 section 4.1.1).
  const caSigner = ocspSigner ?? issuer;
  const slhDsaAdmitted = cert => !directMtcCa && slhDsaCa != null && slhDsaCa === issuer && cert === slhDsaCa;
  const slhDsaSignerAdmitted = cert => !directMtcCa && slhDsaCa != null && slhDsaCa === issuer && slhDsaSigner != null &&
    slhDsaSigner === ocspSigner && cert === slhDsaSigner;
  // The CA objects whose SLH-DSA key is admitted: the TSA CA and its admitted SLH-DSA rollover signer.
  const slhDsaKeyAdmitted = cert => slhDsaAdmitted(cert) || slhDsaSignerAdmitted(cert);
  if (directMtcCa && responderDer && !mtcResponder) bad('OCSP_RESPONDER_CERT_UNSUPPORTED');
  const record = Buffer.from(recordDer);
  const parts = attributeOnly ? statusRecordParts('OCSP', record) : null;
  if (attributeOnly && !parts) bad('OCSP_RESPONSE_TYPE_UNSUPPORTED');
  const basic = parts?.fields ?? basicOcspResponse(record);
  if (basic.length < 3 || (basic.length > 4 && !attributeOnly)) bad('DER_MALFORMED');
  const signerCert = responderDer ? certificate(responderDer) : caSigner;
  // RFC 9909: a response the admitted SLH-DSA CA signs itself names its key's exact identifier, without parameters.
  // A delegate may hold an SLH-DSA key of one of the same eight sets only when the admitted CA's own key is SLH-DSA and
  // that CA certificate, or the admitted SLH-DSA rollover signer certificate, itself issued the delegate's certificate;
  // ETSI TS 119 312 sets no rule for responder keys, so this is a rule of this component. Any other delegate takes the
  // general path, as before.
  const slhDsaDelegate = responderDer !== undefined && !directMtcCa && slhDsaIssued(signerCert, {issuer, ocspSigner, slhDsaCa, slhDsaSigner});
  const slhDsa = slhDsaKeyAdmitted(signerCert) || slhDsaDelegate ? slhDsaKeySet(signerCert) : null;
  const composite = attributeOnly || slhDsa ? null : ocspCompositeKey(signerCert, basic[1], directMtcCa);
  let marked = markedDelegate && responderDer !== undefined && signerCert.keyFault != null;
  // A key of the right form that is no public key, such as an EC point off its curve, counts as marked too.
  if (markedDelegate && responderDer !== undefined && !marked) {
    try {
      certificateKey(signerCert, 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
    } catch (error) {
      if (!(error instanceof DerError)) throw error;
      marked = error.code === 'CERT_MALFORMED';
    }
  }
  const signerKey = attributeOnly || composite || slhDsa || marked ? null : certificateKey(signerCert, 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  const pure = {digest: null, ecdsa: false, rsaKey: false};
  const profile = attributeOnly ? null : slhDsa ? (raw(basic[1]).equals(slhDsa.identifier) ? pure : null)
    : composite || marked ? pure : ocspSignatureProfile(signerKey, basic[1], {directMtcCa, mlDsaIssuer});
  if (!attributeOnly && !profile) bad('OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  const signed = raw(basic[0]);
  const signature = attributeOnly ? null : bitString(basic[2]);
  if (signature && signature.unused !== 0) bad('DER_MALFORMED');
  if (basic.length === 4 && !attributeOnly) {
    const candidates = children(explicit(basic[3], 0xa0));
    for (const candidate of candidates) expect(candidate, 0x30);
  }
  const {responderId, producedAt: statedAt, responseList, responseExtensions, held} =
    responseData(basic[0], attributeOnly || (holdData && responderDer !== undefined));
  const signer = responderDer ? certificate(responderDer) : caSigner;
  if (responderId !== null && !responderMatches(responderId, signer)) bad('OCSP_RESPONDER_ID_MISMATCH');
  let producedAt = statedAt;
  if (producedAt !== null && (producedAt < signer.validFrom || producedAt > signer.validUntil))
    bad('OCSP_SIGNER_CERT_TIME');
  // A CA key signs the response at producedAt, inside its privateKeyUsagePeriod (X.509 section 9.2.2.5).
  if (!responderDer && outsideKeyUsage(signer, producedAt)) bad('OCSP_SIGNER_PRIVATE_KEY_USAGE');
  // responderCrl {der, distributionPoint, compromiseMode, onStatus}: the CA CRL that shows the responder's own status; onStatus,
  // when given, receives what it shows.
  // A delegate's issuer is the target's issuer or, after a key rollover, the CA's new key when the old
  // key did not sign the delegate's certificate; a certificate verifies under at most one of two distinct keys. The
  // new key then needs keyCertSign, and the delegate's CRL is read under it with cRLSign and the new-key signer AKI rule.
  let delegateIssuer = issuer;
  // Only the admitted SLH-DSA CA object, or the admitted SLH-DSA rollover signer, verifies a delegate's certificate under
  // an SLH-DSA key.
  if (responderDer && ocspSigner && !directMtcCa && !signedBy(signer, issuer, slhDsaAdmitted(issuer)) &&
      signedBy(signer, ocspSigner, slhDsaSignerAdmitted(ocspSigner))) {
    delegateIssuer = ocspSigner;
    if (!keyUsageBit(ocspSigner, 0x04)) bad('OCSP_SIGNER_KEY_USAGE');
    // A key that signs a certificate is a CA key (RFC 5280 section 6.1.4 (k)).
    if (!basicConstraintsValue(ocspSigner).ca) bad('OCSP_SIGNER_CA_CONSTRAINT');
    if (responderCrl) assertCrlSignerAki(responderCrl.der, ocspSigner);
  }
  // The least time inside the validity and the privateKeyUsagePeriod of the delegate, the two periods that producedAt is held to.
  if (producedAt === null)
    producedAt = Math.max(signer.validFrom, privateKeyUsagePeriod(signer)?.notBefore ?? signer.validFrom);
  if (responderDer && responderCrl) {
    // responderCrl.keyCertificates: the caller's same-key candidates; carriedCertificates: those another record carried, read
    // after them and before the certificates this response carries; proveMtc: the MTC entry's judge of an MTC candidate.
    const shown = responderStatusByCrl({crl: responderCrl, responder: signer, issuer: delegateIssuer, producedAt, directMtcCa,
      keyCertificates: responderCrl.keyCertificates ?? [], carriedCertificates: [...(responderCrl.carriedCertificates ?? []),
        ...ocspCertificates(record)], proveMtc: responderCrl.proveMtc, keyMemo: responderCrl.keyMemo});
    responderCrl.onStatus?.(shown);
  }
  if (responderDer && responderStatus)
    responderStatus(signer, delegateIssuer, producedAt, slhDsaKeyAdmitted(delegateIssuer) ? delegateIssuer : null);
  const nameForm = responderDer ? (directMtcCa ? admittedMtcResponder : admittedResponder)(signer, delegateIssuer, producedAt,
    responderCrl !== null || responderStatus !== null, ...(directMtcCa ? [] : [{admitSlhDsa: slhDsaKeyAdmitted(delegateIssuer), formAdmitted,
      deferNameForm: deferResponderNameForm, holdNameForm: holdResponderNameForm}])) : null;
  // RFC 9909 section 6: an SLH-DSA delegate key's keyUsage holds no encipherment, key agreement, encipherOnly or
  // decipherOnly bit (admittedResponder already requires digitalSignature).
  if (responderDer && (slhDsa || (attributeOnly && slhDsaKeySet(signerCert))) &&
      slhDsaForbiddenUsage(bitString(one(signer.extensions.get('2.5.29.15').value, 0x03)).bytes)) bad('RESPONDER_USAGE');
  if (marked) {
    const error = new DerError(deferResponderNameForm && nameForm ? nameForm : 'CERT_MALFORMED');
    if (error.code === 'CERT_MALFORMED') error.markedDelegate = true; else error.markedNoEffect = true;
    throw error;
  }
  if (attributeOnly) {
    const fault = unreadOcsp(record, target, issuer, signer, {slhDsaSigner: slhDsa ? signer : null,
      crossAlgorithm: responderDer !== undefined && slhDsaKeySet(issuer) === null,
      directMtcCa, mlDsaIssuer});
    if (!fault) bad('OCSP_SIGNATURE_INVALID');
    // A delegate whose name cannot be compared counts only for a response that its key signed.
    if (nameForm && nameForm !== 'RESPONDER_NAME_CONSTRAINTS') {
      if (!fault.signed) bad(nameForm);
      if (fault.code !== 'DER_MALFORMED') fault.code = nameForm;
    }
    if (held?.timeless) fault.at = null;
    throw Object.assign(new DerError(fault.code), {recordAttribution: fault});
  }
  if (profile.rsaKey && signerKey.asymmetricKeyType !== 'rsa')
    bad('OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  if (profile.ecdsa) strictEcdsaSignature(signature.bytes);
  try {
    if (slhDsa) {
      // Pure SLH-DSA over ResponseData with the empty context; no classical record.
      if (!verify(null, signed, certificatePublicKey(signerCert), signature.bytes)) bad('OCSP_SIGNATURE_INVALID');
      // RFC 5280 section 4.2.1.3: the CA key signs the response itself only with digitalSignature. Negative evidence about a
      // TSA counts without it (profile section P6.3).
      if (!negativeEvidence && !keyUsageBit(signerCert, 0x80)) bad('OCSP_SIGNING_KEY_USAGE');
    } else if (composite) {
      if (!compositeVerify(composite, signed, signature.bytes)) bad('OCSP_SIGNATURE_INVALID');
      noteComposite(composite.algorithm, 'ocsp', signature.bytes, signer);
    } else if (!verifyNoted('ocsp', profile.digest, signed,
      signerKey, signature.bytes, signer))
      bad('OCSP_SIGNATURE_INVALID');
  } catch (error) {
    if (error instanceof DerError) throw error;
    bad('OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  }
  // deferResponderNameForm (the archive TSA status step): a delegate whose role and signature hold but whose directoryName
  // cannot be compared with the issuer's name constraints leaves the response unread, after every other check. A delegate whose
  // link has only a fault that pinnedLink returns as RESPONDER_NAME_CONSTRAINTS (an empty excluded base, the name syntax, a base
  // that never matches, an octet above 0x7f) is held: its response is read, and the result says so (heldLink).
  const heldLink = nameForm === 'RESPONDER_NAME_CONSTRAINTS';
  if (deferResponderNameForm && nameForm && !heldLink) throw Object.assign(new DerError(nameForm), held ? {heldData: held} : {});
  if (held) throw Object.assign(new DerError(held.code), {heldData: held});
  onVerified();
  const responses = children(responseList).map(single => singleResponse(single, holdTimes ? heldTime : strictTime));
  if (!responses.length) bad('OCSP_EMPTY_RESPONSE');
  let responseNonce = null;
  if (responseExtensions) {
    const ext = extensions(explicit(responseExtensions, 0xa1));
    knownExtensions(ext, [OID.nonce]);
    responseNonce = nonce(ext);
  }
  const matches = responses.filter(x => targetIdMatches(x.id, target, issuer));
  if (!matches.length) bad('OCSP_TARGET_NOT_FOUND');
  if (matches.length > 1 && (!negativeEvidence || requestDer)) bad('OCSP_DUPLICATE_TARGET');
  // A status cannot be known at a time after the response was made (profile section P1.2.16). TSA retirement (mlDsaIssuer) has
  // its own check with its own code, negative evidence keeps its rule (profile section P6.3), and uncheckedThisUpdate marks a
  // record that a document carries after its archive timestamp, or one whose delegated responder has an open issuance.
  if (!negativeEvidence && !mlDsaIssuer && !uncheckedThisUpdate && matches[0].thisUpdate > producedAt) bad('OCSP_THIS_UPDATE_AFTER_PRODUCED');
  // Held seven-bit faults (holdTimes): the thisUpdate and revocationTime of a SingleResponse for the target are what state its
  // status and are refused; its nextUpdate, archiveCutoff and invalidityDate are held (timeForm) and the invalidityDate is not
  // used; every time of another SingleResponse is held.
  let timeForm = null;
  for (const single of responses) {
    const fault = Object.values(single.faults)[0];
    if (!fault) continue;
    if (matches.includes(single)) {
      if (single.faults.thisUpdate || single.faults.revocationTime) bad('DER_MALFORMED');
      if (single.faults.invalidityDate) single.invalidityDate = null;
    }
    timeForm = fault;
  }
  let requestNonce = null;
  if (requestDer) {
    const request = requestCertIdAndNonce(requestDer);
    if (!request.id.raw.equals(matches[0].id.raw)) bad('OCSP_REQUEST_TARGET_MISMATCH');
    requestNonce = request.nonce;
    if (requestNonce && (!responseNonce || !requestNonce.equals(responseNonce)))
      bad('OCSP_NONCE_MISMATCH');
    if (!requestNonce && responseNonce) bad('OCSP_UNSOLICITED_NONCE_UNSUPPORTED');
  // Under negativeEvidence a nonce is replay protection only and need not be matched.
  } else if (responseNonce && !negativeEvidence) bad('OCSP_NONCE_REQUEST_MISSING');
  const shown = ({id, faults, conflictingReasons, ...single}) => ({...single, ...(conflictingReasons ? {conflictingReasons} : {})});
  return {recordSha256: digest(record), signerSha256: signer.sha256,
    targetSerial: target.serial, producedAt, responseNonce: responseNonce?.toString('hex') ?? null,
    requestNonce: requestNonce?.toString('hex') ?? null,
    ...shown(matches[0]),
    ...(negativeEvidence ? {targetResponses: matches.map(shown)} : {}),
    ...(holdTimes ? {timeForm} : {}), ...(heldLink ? {heldLink} : {})};
}
