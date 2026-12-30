import {verify} from 'node:crypto';
import {compareDirectoryNames, sameDirectoryName} from './pinned-constraints.mjs';
import {MTC_ALGORITHMS, classicSignatureProfile, digest, strictEcdsaSignature,
  OID as certificateOid, outsideKeyUsage, rejectUnprocessedCritical, basicConstraintsValue, assertVersionForm, verifyNoted, certificateKey, certificatePublicKey,
  compositeCertificateKey, noteComposite, slhDsaKeySet} from './cert-der.mjs';
import {statusRecordParts, statusRecordSigner} from './status-record-signature.mjs';
import {compositeVerify, exactCompositeIdentifier} from './composite-mldsa.mjs';
import {DerError, bitString, children, content, encodedTime, expect, extensions, heldTime,
  one, oid, positiveInteger, raw, sevenBit, sevenBitFault, smallInteger} from './der.mjs';

const bad = code => { throw new DerError(code); };
const OID = {
  rsaSha256: '1.2.840.113549.1.1.11',
  authorityKeyIdentifier: '2.5.29.35',
  crlNumber: '2.5.29.20',
  issuingDistributionPoint: '2.5.29.28',
  deltaCrlIndicator: '2.5.29.27',
  certificateIssuer: '2.5.29.29',
  reason: '2.5.29.21',
  invalidityDate: '2.5.29.24',
  toBeRevoked: '2.5.29.58',
  revokedGroups: '2.5.29.59',
  crlStreamIdentifier: '2.5.29.40',
  crlScope: '2.5.29.44',
  statusReferrals: '2.5.29.45',
  aaIssuingDistributionPoint: '2.5.29.63',
  soaIdentifier: '2.5.29.50'
};

// toBeRevoked (ITU-T X.509 (10/2019) section 9.5.2.6): groups of certificates the CRL issuer announces it
// will revoke at revocationTime R. A group takes effect at R when R is at or before nextUpdate. Each group gives its issuer
// (null for the CRL issuer, the directoryName, or 'other' for another GeneralName form), its reason (or null), R and
// either serial numbers, an inclusive serial range, or a name subtree ('subtree', which this reference cannot
// evaluate). R must be later than thisUpdate (DER_MALFORMED).
// readTime: the caller's time reader (timeReader), which holds a seven-bit fault only on a negative reading.
function toBeRevokedGroups(value, thisUpdate, readTime = strictTime) {
  const integer = node => BigInt('0x' + positiveInteger(node));
  return children(one(value, 0x30)).map(group => {
    const fields = children(expect(group, 0x30));
    let at = 0, issuer = null, reason = null;
    if (fields[at]?.tag === 0xa0) {
      const names = children(fields[at++]);
      if (names.length !== 1) bad('DER_MALFORMED');
      issuer = names[0].tag === 0xa4 ? Buffer.from(raw(one(content(names[0]), 0x30))) : 'other';
    }
    if (fields[at]?.tag === 0xa1) {
      const info = children(fields[at++]);
      if (!info.length || info[0].tag !== 0x0a) bad('DER_MALFORMED');
      reason = smallInteger(info[0], 0x0a);
    }
    const {time, fault: timeFault} = readTime(expect(fields[at++], 0x18));
    if (time <= thisUpdate) bad('DER_MALFORMED');
    const choice = fields[at++];
    if (!choice || at !== fields.length) bad('DER_MALFORMED');
    if (choice.tag === 0xa0) {
      const serials = children(choice).map(x => integer(expect(x, 0x02)));
      if (!serials.length) bad('DER_MALFORMED');
      return {issuer, reason, time, timeFault, serials};
    }
    if (choice.tag === 0xa1) {
      const ends = children(choice);
      if (ends.length !== 2 || ends[0].tag !== 0x80 || ends[1].tag !== 0x81) bad('DER_MALFORMED');
      const start = BigInt('0x' + (content(ends[0]).toString('hex') || '0')), end = BigInt('0x' + (content(ends[1]).toString('hex') || '0'));
      if (start > end) bad('DER_MALFORMED');
      return {issuer, reason, time, timeFault, start, end};
    }
    if (choice.tag === 0xa2) return {issuer, reason, time, timeFault, subtree: true};
    bad('DER_MALFORMED');
  });
}

// revokedGroups (ITU-T X.509 (10/2019) section 9.5.2.7): groups of certificates the CRL issuer has revoked.
// Each group gives its issuer (null for the CRL issuer, the directoryName, or 'other' for another GeneralName form), its
// reason (or null), its invalidityDate (or null; it must be earlier than thisUpdate, DER_MALFORMED otherwise) and either
// a serialNumberRange, whose startingNumber and endingNumber may each be absent and which may carry a modulus, or a name
// subtree ('subtree'). A range whose start follows its end is DER_MALFORMED.
function revokedGroupsList(value, thisUpdate, readTime = strictTime) {
  const number = node => content(node).equals(Buffer.from([0])) ? 0n : BigInt('0x' + positiveInteger({...node, tag: 0x02}));
  return children(one(value, 0x30)).map(group => {
    const fields = children(expect(group, 0x30));
    let at = 0, issuer = null, reason = null, invalidityDate = null, timeFault = null;
    if (fields[at]?.tag === 0xa0) {
      const names = children(fields[at++]);
      if (names.length !== 1) bad('DER_MALFORMED');
      issuer = names[0].tag === 0xa4 ? Buffer.from(raw(one(content(names[0]), 0x30))) : 'other';
    }
    if (fields[at]?.tag === 0xa1) {
      const info = children(fields[at++]);
      if (!info.length || info[0].tag !== 0x0a) bad('DER_MALFORMED');
      reason = smallInteger(info[0], 0x0a);
    }
    if (fields[at]?.tag === 0x82) {
      ({time: invalidityDate, fault: timeFault} = readTime({...fields[at++], tag: 0x18}));
      if (invalidityDate >= thisUpdate) bad('DER_MALFORMED');
    }
    const choice = expect(fields[at++], 0xa3);
    if (at !== fields.length) bad('DER_MALFORMED');
    const members = children(choice);
    if (members.length !== 1) bad('DER_MALFORMED');
    if (members[0].tag !== 0x30) return {issuer, reason, invalidityDate, timeFault, subtree: true};
    const parts = children(members[0]);
    let i = 0, start = null, end = null, modulus = false;
    if (parts[i]?.tag === 0x80) start = number(parts[i++]);
    if (parts[i]?.tag === 0x81) end = number(parts[i++]);
    if (parts[i]?.tag === 0x02) { number(parts[i++]); modulus = true; }
    if (i !== parts.length || (start !== null && end !== null && start > end)) bad('DER_MALFORMED');
    return {issuer, reason, invalidityDate, timeFault, start, end, modulus};
  });
}

// What a revokedGroups or toBeRevoked group says of a certificate, given by its serial number and its issuer: 'NAMED'; 'OTHER',
// other certificates only; 'INCOMPARABLE', an issuer that cannot be compared under RFC 4518, whatever the range; or 'UNREADABLE', a
// name subtree, a modulus, an issuer that is not a directoryName, or a serial number equal to the endingNumber of a revokedGroups
// range. The end of a revokedGroups range is exclusive and may be absent; that of a toBeRevoked range is inclusive.
// unreadableGroup: the groups that cannot be read whatever the certificate.
export const unreadableGroup = group => group.issuer === 'other' || group.subtree === true || group.modulus === true;
export function groupNaming(group, serial, issuer) {
  if (unreadableGroup(group)) return 'UNREADABLE';
  const compared = group.issuer === null ? 'EQUAL' : compareDirectoryNames(group.issuer, issuer);
  if (compared !== 'EQUAL') return compared === 'INCOMPARABLE' ? 'INCOMPARABLE' : 'OTHER';
  let named;
  if (group.serials) named = group.serials.includes(serial);
  else {
    const {start, end} = group, exclusive = group.modulus !== undefined;
    named = (start === null || start <= serial) && (end === null || serial <= end);
    if (named && exclusive && serial === end) return 'UNREADABLE';
  }
  return named ? 'NAMED' : 'OTHER';
}

// The time readers of parseCrl: strictTime reads every time through encodedTime (a seven-bit fault is DER_MALFORMED);
// heldTime (holdTimes, the negative readings only) reads a time with an octet above 0x7f as before and returns its fault,
// which parseCrl holds when it is outside what lists the target (timeForm) and refuses when it is not.
const strictTime = value => ({time: encodedTime(value), fault: null});

// The one read of the URIs of a distribution point name (cRLDistributionPoints, freshestCRL, issuingDistributionPoint and
// the reasons of a point): the http(s) URIs among GeneralNames (RFC 5280 section 4.2.1.6, uniformResourceIdentifier [6]
// IA5String), as {uris, skipped}. A URI with a content octet above 0x7f is skipped (der.mjs sevenBit) and skipped is then
// true; a name of another form, or a URI that is not http(s), is ignored as before. admitted: such a URI is read as before
// the check, with bit 7 cleared, and not skipped (parseCrl uriFormAdmitted).
function httpUris(names, admitted = false) {
  const uris = [];
  let skipped = false;
  for (const name of names) {
    if (name.tag !== 0x86) continue;
    let uri;
    try { uri = sevenBit(content(name)); }
    catch (error) {
      if (!sevenBitFault(error)) throw error;
      if (!admitted) { skipped = true; continue; }
      uri = content(name).toString('ascii');
    }
    if (/^https?:\/\/[^\s]+$/.test(uri)) uris.push(uri);
  }
  return {uris, skipped};
}

function algorithm(value) {
  const fields = children(expect(value, 0x30));
  if (fields.length < 1 || fields.length > 2) bad('DER_MALFORMED');
  if (fields.length === 2 && !raw(fields[1]).equals(Buffer.from('0500', 'hex')))
    bad('DER_UNSUPPORTED');
  return oid(fields[0]);
}

// The http(s) URIs of the target's cRLDistributionPoints (RFC 5280 section 4.2.1.13): one or more
// DistributionPoints, each only a fullName (mirrors of the same CRL); reasons, cRLIssuer
// or nameRelativeToCRLIssuer anywhere is out of scope. Names other than http(s) URIs are
// ignored: listed by the certificate but never admitted.
// crlIssuerName (indirect CRLs): only points that carry a fullName and a cRLIssuer whose
// directoryName is that CRL issuer count (RFC 5280 sections 4.2.1.13 and 6.3.3(b)(1)); other points of the
// certificate are not about this CRL issuer and are skipped.
// A URI with an octet above 0x7f is skipped (der.mjs httpUris); when that leaves no http(s) URI in the extension, it is
// DER_MALFORMED rather than the scope code (profile section P1.2.20). uriFormAdmitted: see parseCrl.
function distributionUris(target, extensionOid = certificateOid.crlDistributionPoints, crlIssuerName = null, pointReasons = false,
  uriFormAdmitted = false) {
  const extension = target.extensions.get(extensionOid);
  if (!extension) bad('CRL_TARGET_SCOPE_UNPROVEN');
  const points = children(one(extension.value, 0x30));
  if (!points.length) bad('CRL_DISTRIBUTION_SCOPE_UNSUPPORTED');
  const uris = [];
  let skipped = false;
  for (const point of points) {
    let fields = children(expect(point, 0x30));
    if (crlIssuerName) {
      const issuerField = fields.find(f => f.tag === 0xa2);
      if (!issuerField || fields.some(f => f.tag === 0xa1)) continue;
      if (!children(issuerField).some(n => n.tag === 0xa4 &&
          sameDirectoryName(raw(one(content(n), 0x30)), crlIssuerName, 'CRL_ISSUER_NAME_FORM_UNSUPPORTED'))) continue;
      fields = fields.filter(f => f.tag !== 0xa2);
    }
    if (pointReasons && !crlIssuerName) fields = fields.filter(f => f.tag !== 0x81);
    if (fields.length !== 1 || fields[0].tag !== 0xa0)
      bad('CRL_DISTRIBUTION_SCOPE_UNSUPPORTED');
    const names = children(fields[0]);
    if (names.length !== 1 || names[0].tag !== 0xa0)
      bad('CRL_DISTRIBUTION_SCOPE_UNSUPPORTED');
    const generalNames = children(names[0]);
    if (!generalNames.length) bad('CRL_DISTRIBUTION_SCOPE_UNSUPPORTED');
    const read = httpUris(generalNames, uriFormAdmitted);
    for (const uri of read.uris) uris.push(uri);
    skipped ||= read.skipped;
  }
  if (!uris.length) bad(skipped ? 'DER_MALFORMED' : crlIssuerName ? 'CRL_ISSUER_NOT_AUTHORIZED' : 'CRL_DISTRIBUTION_SCOPE_UNSUPPORTED');
  return uris;
}

// indirect: a certificateIssuer entry extension (RFC 5280 section 5.3.3) names the issuer of this entry and of
// the entries after it; its directoryName is returned as certificateIssuer.
// readTime: strictTime, or heldTime on a negative reading; the faults are returned for parseCrl to judge once it knows
// whether the entry is the target's.
function revokedEntry(value, indirect = false, readTime = strictTime) {
  const fields = children(expect(value, 0x30));
  if (fields.length < 2 || fields.length > 3) bad('DER_MALFORMED');
  const serial = positiveInteger(fields[0]);
  const {time: revocationTime, fault: revocationTimeFault} = readTime(fields[1]);
  let reason = null, invalidityDate = null, invalidityDateFault = null, certificateIssuer = null;
  if (fields.length === 3) {
    const ext = extensions(expect(fields[2], 0x30));
    if (ext.has(OID.certificateIssuer) && !indirect) bad('CRL_INDIRECT_UNSUPPORTED');
    if (ext.has(OID.certificateIssuer)) {
      // RFC 5280 section 5.3.3: the extension is always critical.
      if (!ext.get(OID.certificateIssuer).critical) bad('CRL_CERTIFICATE_ISSUER_NOT_CRITICAL');
      const names = children(one(ext.get(OID.certificateIssuer).value, 0x30));
      const directory = names.filter(n => n.tag === 0xa4);
      if (directory.length !== 1 || names.length !== 1) bad('CRL_INDIRECT_UNSUPPORTED');
      certificateIssuer = Buffer.from(raw(one(content(directory[0]), 0x30)));
    }
    for (const [id, item] of ext) if (item.critical && ![OID.reason, OID.invalidityDate, ...(indirect ? [OID.certificateIssuer] : [])].includes(id))
      bad('CRL_CRITICAL_ENTRY_EXTENSION_UNSUPPORTED');
    if (ext.has(OID.reason)) reason = smallInteger(one(ext.get(OID.reason).value, 0x0a), 0x0a);
    if (ext.has(OID.invalidityDate))
      ({time: invalidityDate, fault: invalidityDateFault} = readTime(one(ext.get(OID.invalidityDate).value, 0x18)));
  }
  return {serial, revocationTime, reason, invalidityDate, certificateIssuer, revocationTimeFault, invalidityDateFault,
    hasExtensions: fields.length === 3};
}

// negativeEvidence (section 6.3 only): a revocation the issuer lists for the target's serial
// is evidence about that certificate even in a partitioned (IDP) or delta CRL; an indirect
// CRL and a partition of CA or attribute certificates stay unsupported.
// Nothing is read from a serial the CRL does not list.
// A BOOLEAN written 00 is the DEFAULT, which DER never encodes (X.690 (02/2021) section 11.5): it is not refused here but
// returned as the scope form ('DER_MALFORMED', else null), which the caller reports after its revocation step.
// Whether an issuingDistributionPoint fullName holds a URI that httpUris skips for an octet above 0x7f and no http(s) URI
// beside it, as the positive reading refuses it; a name of another form, or a field that cannot be read this far, has no
// such fault (the negative reading does not read it).
function partitionUriFault(field) {
  try {
    const names = children(field);
    if (names.length !== 1 || names[0].tag !== 0xa0) return false;
    const {uris, skipped} = httpUris(children(names[0]));
    return skipped && !uris.length;
  } catch (error) {
    if (error instanceof DerError) return false;
    throw error;
  }
}
// limits false: only the form of the fields is read, not what they limit the CRL to.
function partitionScope(value, limits = true) {
  let scopeForm = null;
  for (const field of children(one(value, 0x30))) {
    // The distributionPoint is not matched on a negative reading; a fullName URI with an octet above 0x7f (httpUris) is
    // still a fault of the record outside what lists the target, held as a flag written 00 is.
    if (field.tag === 0xa0) { if (partitionUriFault(field)) scopeForm = 'DER_MALFORMED'; continue; }
    if (field.tag === 0x83) continue;
    if (![0x81, 0x82, 0x84, 0x85].includes(field.tag) || content(field).length !== 1 ||
        ![0x00, 0xff].includes(content(field)[0])) bad('DER_MALFORMED');
    if (content(field)[0] === 0x00) scopeForm = 'DER_MALFORMED';
    // Only onlyContainsUserCerts may be set: an indirect CRL, or a partition of CA or
    // attribute certificates, is not evidence about this TSA certificate here.
    if (limits && content(field)[0] === 0xff && field.tag !== 0x81) bad('CRL_PARTITION_UNSUPPORTED');
  }
  return scopeForm;
}

// Positive use of a partitioned CRL (RFC 5280 section 6.3.3(b)): the IDP must name a
// fullName distribution point, whose http(s) URIs are returned for the caller to match against
// the admitted URI; onlySomeReasons, an indirect CRL, or a partition of CA or attribute
// certificates is out of scope, and onlyContainsUserCerts excludes a CA target.
// A target is a CA certificate when its basicConstraints asserts cA (RFC 5280 section 4.2.1.9). A cA that cannot be read
// (basicConstraintsValue), like a flag written 00, leaves the scope unchecked and is returned as scopeForm 'DER_MALFORMED',
// which the caller reports after its revocation step, so a listed revocation still decides.
const isCaCertificate = target => {
  try { return basicConstraintsValue(target).ca; }
  catch (error) { if (error instanceof DerError) return null; throw error; }
};
function positivePartition(value, target, indirect = false) {
  let uris = null, skipped = false, userOnly = false, caOnly = false, indirectCrl = false, scopeForm = null;
  for (const field of children(one(value, 0x30))) {
    if (field.tag === 0xa0) {
      const names = children(field);
      if (names.length !== 1 || names[0].tag !== 0xa0) bad('CRL_PARTITION_UNSUPPORTED');
      // A URI with an octet above 0x7f is skipped (der.mjs httpUris).
      ({uris, skipped} = httpUris(children(names[0])));
      continue;
    }
    // onlySomeReasons is read by idpReasons; an indirect CRL limited to some reasons stays unsupported.
    if (field.tag === 0x83) { if (indirect) bad('CRL_PARTITION_UNSUPPORTED'); continue; }
    if (![0x81, 0x82, 0x84, 0x85].includes(field.tag) || content(field).length !== 1 ||
        ![0x00, 0xff].includes(content(field)[0])) bad('DER_MALFORMED');
    if (content(field)[0] !== 0xff) { scopeForm = 'DER_MALFORMED'; continue; }
    if (field.tag === 0x84 && indirect) { indirectCrl = true; continue; }
    // onlyContainsCACerts: an authority revocation list for CA certificates; an indirect one stays unsupported.
    if (field.tag === 0x82 && !indirect) { caOnly = true; continue; }
    if (field.tag !== 0x81) bad('CRL_PARTITION_UNSUPPORTED');
    userOnly = true;
  }
  // At most one certificate kind may be asserted (RFC 5280 section 5.2.5), so two are malformed scope, as an empty
  // issuing distribution point is below; a partition of the other kind does not cover the target.
  if (userOnly && caOnly) bad('DER_MALFORMED');
  const ca = userOnly || caOnly ? isCaCertificate(target) : false;
  if (ca === null) scopeForm = 'DER_MALFORMED';
  else if ((userOnly && ca) || (caOnly && !ca)) bad('CRL_TARGET_SCOPE_UNPROVEN');
  // An indirect CRL must say so in its IDP (RFC 5280 section 5.2.5).
  if (indirect && !indirectCrl) bad('CRL_INDIRECT_FLAG_MISSING');
  // Without a distributionPoint, a partition of all end-entity certificates (onlyContainsUserCerts)
  // covers an end-entity target as a complete CRL does (RFC 5280 section 6.3.3(b)(2)).
  if (uris === null && (userOnly || caOnly)) return {uris: null, scopeForm};
  // An IDP with no distribution point and no TRUE flag is empty, which RFC 5280 section 5.2.5
  // forbids issuers to produce.
  if (uris === null) bad('DER_MALFORMED');
  // No http(s) URI left after a skip for an octet above 0x7f is DER_MALFORMED, not the scope code.
  if (!uris.length) bad(skipped ? 'DER_MALFORMED' : 'CRL_PARTITION_UNSUPPORTED');
  return {uris, scopeForm};
}

// ReasonFlags (RFC 5280 section 4.2.1.13) as the set of flag numbers 1 (keyCompromise) to 8 (aACompromise).
// The BIT STRING must be DER: at least one bit, unused bits zero, no trailing zero bit; flag 0 (unused) is no reason.
export const ALL_REASON_FLAGS = [1, 2, 3, 4, 5, 6, 7, 8];
function reasonFlags(bytes) {
  const unused = bytes[0];
  if (bytes.length < 2 || unused > 7 || (bytes[bytes.length - 1] & ((1 << unused) - 1)) !== 0 ||
      !(bytes[bytes.length - 1] & (1 << unused))) bad('DER_MALFORMED');
  const flags = [];
  for (let i = 0; i < (bytes.length - 1) * 8 - unused; i++) if (bytes[1 + (i >> 3)] & (0x80 >> (i & 7))) flags.push(i);
  if (flags.includes(0) || flags.some(f => f > 8)) bad('CRL_PARTITION_UNSUPPORTED');
  return flags;
}
// The onlySomeReasons of an issuing distribution point, or null when the CRL covers every reason.
function idpReasons(value) {
  const field = children(one(value, 0x30)).find(f => f.tag === 0x83);
  return field ? reasonFlags(content(field)) : null;
}
// The reasons for which a target's cRLDistributionPoints admit a URI (RFC 5280 section 4.2.1.13): the union over the
// points that list it, each its `reasons` or every reason; null when one covers every reason. Only a URI of seven-bit
// octets lists it (der.mjs httpUris), so a point that names it only with an octet above 0x7f adds no reason.
export function distributionReasons(target, uri) {
  const extension = target.extensions.get(certificateOid.crlDistributionPoints);
  if (!extension) return null;
  const flags = new Set();
  for (const point of children(one(extension.value, 0x30))) {
    const fields = children(expect(point, 0x30));
    const names = fields.find(f => f.tag === 0xa0);
    if (!names || !children(names).some(n => n.tag === 0xa0 && httpUris(children(n)).uris.includes(uri)))
      continue;
    const reasons = fields.find(f => f.tag === 0x81);
    if (!reasons) return null;
    for (const f of reasonFlags(content(reasons))) flags.add(f);
  }
  return [...flags].sort((a, b) => a - b);
}

// The CRL signature profile a path admits for a signer key (one list for parseCrl, crlSignedBy, crlReadKey and the
// responder CRL of an OCSP response): a direct MTC CA signs with the algorithm of its admitted key; on every other
// path an ML-DSA-44, ML-DSA-65 or ML-DSA-87 key signs as pure ML-DSA (RFC 9881); the TSA paths (mlDsaIssuer) also
// admit the section 4.1 RSA and ECDSA profiles; otherwise RSA-SHA256. null when a direct MTC CA's key has no admitted
// algorithm; algorithmMatches says whether signatureAlgorithm is the profile's, keyMatches whether the key fits it.
export function crlSignatureProfile(publicKey, signatureAlgorithm, {directMtcCa = false, mlDsaIssuer = false} = {}) {
  const keyType = publicKey.asymmetricKeyType;
  const direct = directMtcCa ? MTC_ALGORITHMS[keyType] : null;
  if (directMtcCa && !direct) return null;
  const ml = !directMtcCa && keyType.startsWith('ml-dsa-') ? MTC_ALGORITHMS[keyType] ?? null : null;
  const pure = directMtcCa || ml !== null;
  const classic = !pure && mlDsaIssuer ? classicSignatureProfile(publicKey, signatureAlgorithm) : null;
  const algorithmMatches = !((classic === null && algorithm(signatureAlgorithm) !== (directMtcCa ? direct.oid : ml ? ml.oid : OID.rsaSha256)) ||
    (pure && children(signatureAlgorithm).length !== 1));
  return {pure, classic, algorithmMatches, keyMatches: pure || classic !== null || keyType === 'rsa',
    digest: pure ? null : classic ? classic.digest : 'RSA-SHA256'};
}

// mlDsaIssuer (TSA paths only) governs three rules: the section 4.1 RSA and ECDSA signature profiles, the rejection of
// reason-partitioned CRLs and the reading of toBeRevoked. It does not decide ML-DSA: an ML-DSA or composite ML-DSA
// issuer signs on every path but the direct MTC CA path, under its own algorithm without parameters (RFC 9881,
// RFC 10073).
// crlIssuer: an indirect CRL signed by this separately authorized CRL issuer, not by the
// target's issuer. Its IDP must set indirectCRL, the target's distribution point must name it in cRLIssuer,
// and only entries whose certificateIssuer, carried over from the entries before them and initially the CRL
// issuer itself, is the target's issuer are about the target.
// slhDsaCa: the SLH-DSA TSA CA certificate, or its SLH-DSA rollover signer, that TSA retirement
// (raw-tsa-retirement.mjs) or archive TSA status (archive-tsa-status.mjs) admitted; see slhDsaCrlVerified.
// holdTimes (given by the negative readings only: the archive TSA status step and the status entries' negative reading): a time with an
// octet above 0x7f outside what lists the target (another entry's revocationTime or invalidityDate, nextUpdate,
// expiredCertsOnCRL, a toBeRevoked or revokedGroups group that does not name the target, and the target's own
// invalidityDate) is held as timeForm 'DER_MALFORMED', as scopeForm is: a revocation the CRL lists still counts, and the
// caller reports the record as one it cannot read when that revocation does not decide. The target's invalidityDate is then
// not used, so its revocation counts from its revocationTime. thisUpdate, the target's revocationTime and the time of a group
// that names the target are never held: a seven-bit fault there is DER_MALFORMED, as on every other reading.
// A CRL's issuer field against a name: EQUAL (identical DER, or equal as compared), UNEQUAL (also for a field
// that is not a Name) or INCOMPARABLE.
export function issuerNaming(field, subject) {
  if (Buffer.from(field).equals(subject)) return 'EQUAL';
  try {
    return compareDirectoryNames(field, subject, {legacyUnequal: true});
  } catch (error) {
    if (error instanceof DerError) return 'UNEQUAL';
    throw error;
  }
}
// The issuer field of a CRL, or null when the record cannot be read that far.
export function crlIssuerField(recordDer) {
  try {
    const fields = children(expect(children(one(Buffer.from(recordDer), 0x30))[0], 0x30));
    return raw(expect(fields[fields[0]?.tag === 0x02 ? 2 : 1], 0x30));
  } catch (error) {
    if (error instanceof DerError) return null;
    throw error;
  }
}
// uriFormAdmitted (the archive TSA status step only, through responderStatusByCrl): the target's own distribution point
// URIs are read as before the seven-bit check (der.mjs httpUris admitted).
// serialIndex (responderStatusByCrl only): a Map that a reading which returns fills with the revokedCertificates entries of
// the record by serial, each {reason, revocationTime, invalidityDate}, so that the caller can see how the record lists
// another serial without reading the record again.
// reading (TSA retirement only, through responderStatusByCrl): a Map that one call keeps for its own duration. It holds the
// part of a reading that does not depend on the target (the signature, the algorithm profile, the times, the entries and
// the extensions), or the first error of that part, by the record bytes, the issuer certificate and the options that part
// depends on. A different issuer or set of options requires another reading.
// Each target then gets the steps that depend on it (its distribution point, the entries for its serial with
// the duplicate listing, the groups) in their place: in a whole reading every one of them comes after that part, so the
// first error a target gets is the one a whole reading gives it. A record with an issuingDistributionPoint is compared
// with the target inside its extensions and is read whole for each target, as is an indirect record, a negative reading
// or a reading with held times (holdTimes), whose target steps change the time of an entry.
export function parseCrl(options) {
  const {reading = null, negativeEvidence = false, crlIssuer = null, holdTimes = false} = options;
  const part = reading === null || negativeEvidence || crlIssuer !== null || holdTimes ? crlRecord(options)
    : storedCrlRecord(options, reading);
  return crlForTarget(part, options);
}
// The target-independent part of a reading kept in reading (above), given to each target as it is: without held times the
// target steps change nothing in it. One whose reading met an issuingDistributionPoint is not kept (null).
function storedCrlRecord(options, reading) {
  const {recordDer, issuer, directMtcCa = false, mlDsaIssuer = false, slhDsaCa = null, allowDelta = false} = options;
  const key = [digest(Buffer.from(recordDer)), issuer.sha256, directMtcCa, mlDsaIssuer, slhDsaCa != null && slhDsaCa === issuer,
    allowDelta].join('|');
  const stored = reading.get(key);
  if (stored === undefined) {
    const seen = {partition: false};
    try {
      const part = crlRecord(options, seen);
      reading.set(key, seen.partition ? null : {part});
      return part;
    } catch (error) {
      if (error instanceof DerError) reading.set(key, seen.partition ? null : {code: error.code});
      throw error;
    }
  }
  if (stored === null) return crlRecord(options);
  if (stored.code !== undefined) bad(stored.code);
  return stored.part;
}
// seen.partition: set when the record has an issuingDistributionPoint, which a positive reading compares with the target.
function crlRecord({recordDer, target, issuer: targetIssuer, directMtcCa = false,
  allowNoDistributionPoint = false, mlDsaIssuer = false, ignoreTargetDistributionPoint = false,
  negativeEvidence = false, allowDelta = false, crlIssuer = null, slhDsaCa = null, holdTimes = false}, seen = {partition: false}) {
  const readTime = holdTimes ? heldTime : strictTime;
  const issuer = crlIssuer ?? targetIssuer;
  if (crlIssuer && (negativeEvidence || allowNoDistributionPoint || ignoreTargetDistributionPoint))
    bad('CRL_INDIRECT_UNSUPPORTED');
  const record = Buffer.from(recordDer);
  const outer = children(one(record, 0x30));
  if (outer.length !== 3) bad('DER_MALFORMED');
  const signedAlgorithm = algorithm(outer[1]);
  // An issuer with a composite ML-DSA key (RFC 10073) signs only under its own composite algorithm, without
  // parameters, on every path but the direct MTC CA path, which admits only the MTC CA's own algorithm.
  const composite = compositeCertificateKey(issuer, 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED');
  if (composite && directMtcCa) bad('CRL_SIGNATURE_ALGORITHM_UNSUPPORTED');
  const issuerKey = composite ?? certificateKey(issuer, 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED');
  const slhDsa = composite || directMtcCa ? null : slhDsaCrlSet(issuer, slhDsaCa);
  const profile = composite ? {pure: true, classic: null, keyMatches: true,
    algorithmMatches: exactCompositeIdentifier(outer[1], composite.algorithm)} :
    slhDsa ? {pure: true, classic: null, keyMatches: true, algorithmMatches: raw(outer[1]).equals(slhDsa.identifier)} :
    crlSignatureProfile(issuerKey, outer[1], {directMtcCa, mlDsaIssuer});
  if (!profile?.algorithmMatches) bad('CRL_SIGNATURE_ALGORITHM_UNSUPPORTED');
  const {pure, classic} = profile;
  const signature = bitString(outer[2]);
  if (signature.unused !== 0) bad('DER_MALFORMED');
  const fields = children(expect(outer[0], 0x30));
  let at = 0;
  const hasVersion = fields[at]?.tag === 0x02;
  if (hasVersion && smallInteger(fields[at++]) !== 1) bad('CRL_VERSION_UNSUPPORTED');
  const inner = fields[at++];
  if (algorithm(inner) !== signedAlgorithm ||
      ((pure || classic) && !raw(inner).equals(raw(outer[1]))))
    bad('CRL_SIGNATURE_ALGORITHM_UNSUPPORTED');
  // The CRL's issuer field against its signer's subject, compared as RFC 5280 section 7.1 compares names (an
  // RDN count, an attribute type or another attribute proven unequal decides, whatever the other values). A
  // name proven unequal is another issuer's CRL. One that cannot be compared is judged by the signature: under
  // another key it is another issuer's CRL as well; under the signer's key it cannot be read.
  const naming = issuerNaming(raw(expect(fields[at++], 0x30)), issuer.subject);
  if (naming === 'UNEQUAL') bad('CRL_ISSUER_MISMATCH');
  const unverified = naming === 'INCOMPARABLE' ? 'CRL_ISSUER_MISMATCH' : 'CRL_SIGNATURE_INVALID';
  const usage = issuer.extensions.get(certificateOid.keyUsage);
  if (!usage || !(bitString(one(usage.value, 0x03)).bytes[0] & 0x02))
    bad('CRL_SIGNING_KEY_USAGE');
  if (!profile.keyMatches) bad('CRL_SIGNATURE_ALGORITHM_UNSUPPORTED');
  if (classic?.ecdsa) strictEcdsaSignature(signature.bytes);
  try {
    if (composite) {
      if (!compositeVerify(composite, raw(outer[0]), signature.bytes)) bad(unverified);
      noteComposite(composite.algorithm, 'crl', signature.bytes, issuer);
    } else if (slhDsa) {
      if (!slhDsaCrlVerified(outer, slhDsa, issuer)) bad(unverified);
    } else if (!verifyNoted('crl', profile.digest, raw(outer[0]),
      issuerKey, signature.bytes, issuer))
      bad(unverified);
  } catch (error) {
    if (error instanceof DerError) throw error;
    bad('CRL_SIGNATURE_ALGORITHM_UNSUPPORTED');
  }
  if (naming === 'INCOMPARABLE') bad('CRL_ISSUER_NAME_FORM_UNSUPPORTED');
  const thisUpdate = encodedTime(fields[at++]);
  if (thisUpdate < issuer.validFrom || thisUpdate > issuer.validUntil)
    bad('CRL_SIGNER_CERT_TIME');
  // The CRL is signed at thisUpdate, which must lie in the signing key's privateKeyUsagePeriod (X.509 section 9.2.2.5).
  if (outsideKeyUsage(issuer, thisUpdate)) bad('CRL_SIGNER_PRIVATE_KEY_USAGE');
  let nextUpdate = null, timeForm = null;
  const held = ({time, fault}) => { if (fault) timeForm = fault; return time; };
  if ([0x17, 0x18].includes(fields[at]?.tag)) nextUpdate = held(readTime(fields[at++]));
  // nextUpdate is freshness only; under negativeEvidence it may be absent, never before thisUpdate.
  if ((nextUpdate === null && !negativeEvidence) || (nextUpdate !== null && nextUpdate <= thisUpdate))
    bad('CRL_TIME_UNSUPPORTED');
  let entries = [], partitionUris = null, crlNumber = null, baseCrlNumber = null, partitionDer = null, reasonsMask = null,
    expiredCertsOnCrl = null, toBeRevoked = [], revokedGroups = [], crlStream = null, scopeForm = null;
  if (fields[at]?.tag === 0x30) entries = children(fields[at++]).map(entry => revokedEntry(entry, crlIssuer !== null, readTime));
  // Each entry's issuer: the certificateIssuer it or an earlier entry names, else the CRL issuer.
  let entryIssuer = issuer.subject;
  for (const entry of entries) { if (entry.certificateIssuer) entryIssuer = entry.certificateIssuer; entry.issuer = entryIssuer; }
  if (!hasVersion && entries.some(entry => entry.hasExtensions))
    bad('CRL_VERSION_REQUIRED');
  const hasFutureRevocation = entries.some(entry => entry.revocationTime > thisUpdate);
  if (fields[at]?.tag === 0xa0) {
    if (!hasVersion) bad('CRL_VERSION_REQUIRED');
    const wrapper = children(fields[at++]);
    if (wrapper.length !== 1) bad('DER_MALFORMED');
    const ext = extensions(wrapper[0]);
    const partition = ext.get(OID.issuingDistributionPoint);
    if (partition) { partitionDer = Buffer.from(partition.value); seen.partition = true; }
    if (partition && !negativeEvidence) ({uris: partitionUris, scopeForm} = positivePartition(partition.value, target, crlIssuer !== null));
    if (partition && !negativeEvidence) reasonsMask = idpReasons(partition.value);
    else if (partition) scopeForm = partitionScope(partition.value);
    const delta = ext.get(OID.deltaCrlIndicator);
    // allowDelta: a caller that pairs this delta with its base reads it.
    if (delta && !negativeEvidence && !allowDelta) bad('CRL_DELTA_UNSUPPORTED');
    if (delta) baseCrlNumber = positiveInteger(one(delta.value, 0x02));
    // expiredCertsOnCRL (ITU-T X.509 (10/2019) CertificateExtensions, id-ce 60): a GeneralizedTime T; revoked
    // certificates whose notAfter is at or after T stay listed after they expire. T differs per issuer, so an
    // indirect CRL carrying it is not read.
    const expired = ext.get('2.5.29.60');
    if (expired && crlIssuer) bad('CRL_INDIRECT_UNSUPPORTED');
    if (expired) expiredCertsOnCrl = held(readTime(one(expired.value, 0x18)));
    const number = ext.get(OID.crlNumber);
    if (number) crlNumber = positiveInteger(one(number.value, 0x02));
    // Read both group extensions on complete direct CRLs. This module applies the groups on the negative-evidence
    // and TSA paths. revokedGroups is read whether or not it is marked critical.
    const announced = ext.get(OID.toBeRevoked), grouped = ext.get(OID.revokedGroups);
    if (announced || grouped) {
      if (crlIssuer) bad('CRL_INDIRECT_UNSUPPORTED');
      if (allowDelta) bad('CRL_DELTA_UNSUPPORTED');
    }
    if (announced) toBeRevoked = toBeRevokedGroups(announced.value, thisUpdate, readTime);
    if (grouped) revokedGroups = revokedGroupsList(grouped.value, thisUpdate, readTime);
    // Extensions X.509 requires critical because a relying party that does not recognize them would misuse the CRL are
    // handled whatever their criticality, on every path. A CRL with statusReferrals (section 9.5.2.2) "shall not
    // be used as the source" of revocation status, and one with aAissuingDistributionPoint (section 17.2.2.2) is a partition
    // of attribute certificates: as negative evidence either has no effect. crlScope (Annex L.1) is a scope statement this
    // subset does not evaluate; dropping it could miss a revocation, so negative evidence refuses it too.
    if (ext.has(OID.statusReferrals)) bad('CRL_STATUS_REFERRAL_UNSUPPORTED');
    if (ext.has(OID.aaIssuingDistributionPoint)) bad('CRL_PARTITION_UNSUPPORTED');
    if (ext.has(OID.crlScope)) bad('CRL_SCOPE_UNSUPPORTED');
    // cRLStreamIdentifier (section 9.5.2.3): a CRL number is unique only within its stream.
    const stream = ext.get(OID.crlStreamIdentifier);
    if (stream) crlStream = content(one(stream.value, 0x02)).toString('hex');
    for (const [id, item] of ext) if (item.critical &&
        !(id === OID.issuingDistributionPoint && partition) && id !== OID.toBeRevoked && id !== OID.revokedGroups &&
        id !== OID.crlScope && id !== OID.aaIssuingDistributionPoint &&
        !((negativeEvidence || allowDelta) && id === OID.deltaCrlIndicator))
      bad('CRL_CRITICAL_EXTENSION_UNSUPPORTED');
  }
  if (at !== fields.length) bad('DER_MALFORMED');
  if (crlIssuer && partitionUris === null) bad('CRL_INDIRECT_FLAG_MISSING');
  // removeFromCRL (RFC 5280 section 5.3.1) appears only in a delta CRL, which this record must be
  // and read for pairing. Section 6.3 negative evidence cannot assess such a record; on the direct MTC CA path (section 6.2)
  // only one that releases the target is refused, as its release says nothing on its own.
  const removedEntries = entries.filter(entry => entry.reason === 8).map(({serial, issuer: name}) => ({serial, issuer: name}));
  if (removedEntries.length && (baseCrlNumber === null ||
      (negativeEvidence && (!directMtcCa || removedEntries.some(entry => entry.serial === target.serial)))))
    bad('CRL_REMOVE_FROM_COMPLETE_UNSUPPORTED');
  const heldEntries = entries.filter(entry => entry.reason === 6).map(({serial, issuer: name}) => ({serial, issuer: name}));
  return {recordSha256: digest(record), signerSha256: issuer.sha256, thisUpdate, nextUpdate, timeForm, entries, partitionUris,
    partitionDer, crlNumber, baseCrlNumber, reasonsMask, expiredCertsOnCrl, toBeRevoked, revokedGroups, crlStream, scopeForm,
    removedEntries, heldEntries, hasFutureRevocation};
}
// The steps of a reading that depend on the target, after crlRecord.
function crlForTarget(part, {target, directMtcCa = false, allowNoDistributionPoint = false, mlDsaIssuer = false,
  ignoreTargetDistributionPoint = false, negativeEvidence = false, crlIssuer = null, pointReasons = false, uriFormAdmitted = false,
  serialIndex = null}) {
  const {thisUpdate, nextUpdate, entries, partitionUris, reasonsMask, toBeRevoked, revokedGroups} = part;
  let {timeForm} = part;
  // The issuer-wide, no-CDP path is used only by a caller that explicitly
  // admits this direct complete CRL source. IDP and delta CRLs were rejected
  // above, and the caller must bind the target to this issuer independently.
  // ignoreTargetDistributionPoint (section 6.3 negative evidence only): a complete CRL covers every
  // certificate of its issuer (RFC 5280 section 5.2.5), whatever the target's CDP form.
  const distributionPoints = ignoreTargetDistributionPoint || (allowNoDistributionPoint &&
    !target.extensions.has(certificateOid.crlDistributionPoints))
    ? null : distributionUris(target, undefined, crlIssuer ? crlIssuer.subject : null, pointReasons, uriFormAdmitted);
  const distributionPoint = distributionPoints?.[0] ?? null;
  // A partition covers only certificates that name one of its points.
  if (partitionUris && distributionPoints === null) bad('CRL_PARTITION_UNSUPPORTED');
  // The statements beside the target whose issuer cannot be compared with the target's under RFC 4518 (an entry for its
  // serial, a revokedGroups or toBeRevoked group whatever its range), each with its time. A proven listing of the target
  // still decides beside them; without one the CRL is refused (CRL_ISSUER_NAME_FORM_UNSUPPORTED).
  const incomparable = [];
  const ofTargetIssuer = (name, statement) => {
    const outcome = compareDirectoryNames(name, target.issuer);
    if (outcome === 'INCOMPARABLE') incomparable.push(statement());
    return outcome === 'EQUAL';
  };
  const matches = entries.filter(entry => entry.serial === target.serial && (!crlIssuer || ofTargetIssuer(entry.issuer,
    () => ({revocationTime: entry.revocationTime, invalidityDate: entry.invalidityDate, timeBound: false}))));
  // Under negativeEvidence each listed entry for the serial is an issuer-signed revocation.
  if (matches.length > 1 && !negativeEvidence) bad('CRL_DUPLICATE_TARGET');
  // Held seven-bit faults (holdTimes): the target's revocationTime is what lists it and is refused; its invalidityDate is
  // held and not used; every other entry's time is held.
  for (const entry of entries) {
    if (matches.includes(entry)) {
      if (entry.revocationTimeFault) bad('DER_MALFORMED');
      if (entry.invalidityDateFault) { entry.invalidityDate = null; timeForm = entry.invalidityDateFault; }
    } else if (entry.revocationTimeFault || entry.invalidityDateFault) timeForm = 'DER_MALFORMED';
  }
  // The MTC and TSA paths do not read a CRL limited to some reasons.
  if (reasonsMask && (directMtcCa || mlDsaIssuer)) bad('CRL_PARTITION_UNSUPPORTED');
  // A revokedGroups group of the target's issuer (omitted, or equal under RFC 4518) whose range holds the target's serial
  // is a listing, revoked from its invalidityDate or else from thisUpdate. The ends of the range are read as X.509 reads a
  // NumberRange for CRL scope: startingNumber <= serial < endingNumber, an absent end unbounded. A serial equal to
  // endingNumber, a modulus, a name subtree or an issuer that is not a directoryName cannot be evaluated here and is
  // refused on every path (CRL_REVOKED_GROUPS_UNSUPPORTED). On the negative-evidence and TSA paths a toBeRevoked group
  // whose R is not after nextUpdate is a revocation at R, and one that cannot be evaluated is refused
  // (CRL_TO_BE_REVOKED_UNSUPPORTED). On the other paths raw-status applies the group from R if R is within the
  // CRL interval; public single-status entries also require the state time to be no later than nextUpdate.
  // Without an invalidityDate a revokedGroups time, thisUpdate, is only an upper bound (timeBound, and revocationTimeBound on the result).
  const serialNumber = BigInt('0x' + target.serial);
  const groupHits = [];
  for (const g of revokedGroups) {
    const naming = groupNaming(g, serialNumber, target.issuer);
    if (naming === 'UNREADABLE') bad('CRL_REVOKED_GROUPS_UNSUPPORTED');
    // Without an invalidityDate a group's time, thisUpdate, is only an upper bound.
    if (naming === 'INCOMPARABLE')
      incomparable.push({revocationTime: g.invalidityDate ?? thisUpdate, invalidityDate: g.invalidityDate, timeBound: g.invalidityDate === null});
    if (naming === 'NAMED') {
      // A held seven-bit fault in the time of a group that names the target is what lists it: refused.
      if (g.timeFault) bad('DER_MALFORMED');
      groupHits.push({revocationTime: g.invalidityDate ?? thisUpdate, reason: g.reason, invalidityDate: g.invalidityDate,
        timeBound: g.invalidityDate === null});
    }
  }
  // A held fault in a group that does not name the target is held (timeForm).
  for (const g of [...revokedGroups, ...toBeRevoked]) if (g.timeFault) timeForm = g.timeFault;
  // A revoked certificate "shall not be listed both" in revokedCertificates and in revokedGroups (section 9.5.2.7): outside
  // negative evidence, which counts every statement, that is CRL_DUPLICATE_TARGET.
  if (matches.length && groupHits.length && !negativeEvidence) bad('CRL_DUPLICATE_TARGET');
  if (negativeEvidence || mlDsaIssuer) for (const g of toBeRevoked) {
    if (nextUpdate !== null && g.time > nextUpdate) continue;
    const naming = groupNaming(g, serialNumber, target.issuer);
    if (naming === 'UNREADABLE') bad('CRL_TO_BE_REVOKED_UNSUPPORTED');
    if (naming === 'INCOMPARABLE') incomparable.push({revocationTime: g.time, invalidityDate: null, timeBound: false});
    if (naming === 'NAMED') {
      if (g.timeFault) bad('DER_MALFORMED');
      groupHits.push({revocationTime: g.time, reason: g.reason, invalidityDate: null});
    }
  }
  // status, revocationTime, reason and invalidityDate are those of the earliest statement; targetEntries has every one, for
  // the callers that count them all.
  const listed = matches.length && matches[0].reason !== 8 ? [matches[0]] : [];
  const first = [...listed, ...groupHits].sort((a, b) => a.revocationTime - b.revocationTime)[0];
  // A hold is not a proven revocation: beside a statement that cannot be compared it does not decide.
  if (incomparable.length && ![...listed, ...groupHits].some(s => s.reason !== 6)) bad('CRL_ISSUER_NAME_FORM_UNSUPPORTED');
  // The entries as a reading for another serial matches them (above, without crlIssuer): by serial alone.
  if (serialIndex) for (const {serial, reason, revocationTime, invalidityDate} of entries)
    (serialIndex.get(serial) ?? serialIndex.set(serial, []).get(serial)).push({reason, revocationTime, invalidityDate});
  const {recordSha256, signerSha256, partitionDer, crlNumber, baseCrlNumber, removedEntries, heldEntries, expiredCertsOnCrl, crlStream,
    scopeForm, hasFutureRevocation} = part;
  return {recordSha256, signerSha256,
    targetSerial: target.serial, distributionPoint, distributionPoints, partitionDistributionPoints: partitionUris, partitionDer, crlNumber, baseCrlNumber, thisUpdate, nextUpdate,
    removedEntries, heldEntries, released: matches[0]?.reason === 8, reasonsMask, expiredCertsOnCrl, toBeRevoked, revokedGroups, crlStream, scopeForm, timeForm,
    // entryListed: an entry, and not only a group, lists the target, so the CRL still keeps the certificate.
    entryListed: listed.length > 0, status: first ? 'REVOKED' : 'GOOD', hasFutureRevocation,
    revocationTime: (first ?? matches[0])?.revocationTime ?? null,
    reason: (first ?? matches[0])?.reason ?? null,
    invalidityDate: (first ?? matches[0])?.invalidityDate ?? null,
    revocationTimeBound: groupHits.some(h => h.timeBound),
    targetEntries: [...matches, ...groupHits].map(({revocationTime, reason, invalidityDate, timeBound}) =>
      ({revocationTime, reason, invalidityDate, timeBound: timeBound === true})),
    // nameFormNeighbour: the CRL lists the target and also holds a statement beside it whose issuer cannot be compared
    // (nameFormNeighbours, with their times), whatever its time.
    ...(incomparable.length ? {nameFormNeighbour: true, nameFormNeighbours: incomparable} : {})};
}

// A CRL that names its key by authorityKeyIdentifier must name the signer's subjectKeyIdentifier, so a CRL of one CA
// key is never read as another's; without one, the signature decides.
export function assertCrlSignerAki(recordDer, signer, code = 'CRL_SIGNER_AKI') {
  const aki = crlAuthorityKeyId(recordDer);
  const ski = signer.extensions.get('2.5.29.14');
  if (aki && (!ski || !Buffer.from(content(one(ski.value, 0x04))).equals(aki))) bad(code);
}

// A CRL signed with an SLH-DSA key (FIPS 205) is read only under slhDsaCa, the certificate object that TSA
// retirement or archive TSA status admits with the SLH-DSA option (the TSA CA, or under an SLH-DSA CA key its admitted
// SLH-DSA rollover signer), and
// only when cert is that same certificate: never an indirect CRL issuer or the CA of any other path. Its set, or null, which leaves the general profile (it refuses
// SLH-DSA).
const slhDsaCrlSet = (cert, slhDsaCa) => (slhDsaCa != null && cert === slhDsaCa ? slhDsaKeySet(cert) : null);
// The one SLH-DSA CRL check for crlSignedBy and parseCrl. RFC 9909 sections 3 and 4: both signature fields are byte for
// byte the set's identifier, without parameters (CRL_SIGNATURE_ALGORITHM_UNSUPPORTED); the signature BIT STRING has no
// unused bits (DER_MALFORMED); the signature is pure SLH-DSA over the TBSCertList with the empty context. It writes no
// classical record.
function slhDsaCrlVerified(outer, set, cert) {
  const fields = children(expect(outer[0], 0x30));
  const inner = fields[fields[0]?.tag === 0x02 ? 1 : 0];
  if (!raw(outer[1]).equals(set.identifier) || !inner || !raw(inner).equals(set.identifier))
    bad('CRL_SIGNATURE_ALGORITHM_UNSUPPORTED');
  const signature = bitString(outer[2]);
  if (signature.unused !== 0) bad('DER_MALFORMED');
  return verify(null, raw(outer[0]), certificatePublicKey(cert), signature.bytes);
}

// Whether a CRL's signature verifies under a certificate's key with the profile crlSignatureProfile gives the path
//: it selects which of the two CA keys a base or delta CRL is read under, and decides nothing else.
export function crlSignedBy(recordDer, cert, path = {}) {
  try {
    const outer = children(one(Buffer.from(recordDer), 0x30));
    if (outer.length !== 3) return false;
    const composite = compositeCertificateKey(cert, 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED');
    if (composite) {
      const signature = bitString(outer[2]);
      if (path.directMtcCa || !exactCompositeIdentifier(outer[1], composite.algorithm) || signature.unused !== 0 ||
          !compositeVerify(composite, raw(outer[0]), signature.bytes)) return false;
      noteComposite(composite.algorithm, 'crl', signature.bytes, cert);
      return true;
    }
    const slhDsa = path.directMtcCa ? null : slhDsaCrlSet(cert, path.slhDsaCa);
    if (slhDsa) return slhDsaCrlVerified(outer, slhDsa, cert);
    const key = certificateKey(cert, 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED');
    const profile = crlSignatureProfile(key, outer[1], path);
    const signature = bitString(outer[2]);
    if (!profile?.algorithmMatches || !profile.keyMatches || signature.unused !== 0) return false;
    if (profile.classic?.ecdsa) strictEcdsaSignature(signature.bytes);
    return verifyNoted('crl', profile.digest, raw(outer[0]), key, signature.bytes, cert);
  } catch (error) {
    if (error instanceof DerError || error instanceof TypeError) return false;
    // The platform does not read the key or the signature: nothing shows who signed, and the caller does not pass the record over.
    bad('CRL_SIGNATURE_ALGORITHM_UNSUPPORTED');
  }
}

// Whether a CRL refers to other CRLs (statusReferrals), or is limited by a distribution point and does not speak about the target:
// its time does not count then.
function limitedElsewhere(recordDer, target) {
  const fields = children(children(one(recordDer, 0x30))[0]), last = fields.at(-1);
  if (last.tag !== 0xa0) return false;
  const ext = extensions(one(content(last), 0x30));
  return ext.has(OID.statusReferrals) || ([OID.issuingDistributionPoint, OID.aaIssuingDistributionPoint].some(id => ext.has(id)) &&
    !crlMayNameTarget(recordDer, target));
}

// The refusal of a CRL that crlSignedBy does not verify under signer, or null when it has no effect (profile section P6.3): the key
// of signer made its signature all the same, under an algorithm outside the profile or with a fault of the outer form, or nothing
// shows whether it did. at: its issue time, only for a signature under an algorithm of the profile and not when limitedElsewhere.
export function unreadCrl(recordDer, target, signer, path = {}) {
  if (slhDsaKeySet(signer) && !slhDsaCrlSet(signer, path.slhDsaCa)) return null;
  const parts = statusRecordParts('CRL', recordDer);
  if (!parts) return null;
  const answer = statusRecordSigner(parts, signer);
  if (answer.answer === 'OTHER') return null;
  let at = null, naming = null, inProfile = false;
  try {
    const fields = children(parts.signed), index = fields[0]?.tag === 0x02 ? 1 : 0;
    if (answer.answer === 'OPEN') naming = compareDirectoryNames(raw(expect(fields[index + 1], 0x30)), signer.subject);
    if (answer.malformed && raw(fields[index]).equals(raw(parts.algorithm))) {
      const composite = compositeCertificateKey(signer, 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED');
      const slh = slhDsaCrlSet(signer, path.slhDsaCa);
      if (composite) inProfile = !path.directMtcCa && exactCompositeIdentifier(parts.algorithm, composite.algorithm);
      else if (slh) inProfile = raw(parts.algorithm).equals(slh.identifier);
      else {
        algorithm(parts.algorithm);
        const profile = crlSignatureProfile(certificatePublicKey(signer), parts.algorithm, path);
        inProfile = profile?.algorithmMatches && profile.keyMatches;
      }
      if (inProfile && !limitedElsewhere(parts.content, target)) at = encodedTime(fields[index + 2]);
    }
  } catch (error) {
    // A field that is missing or cannot be read leaves the name or the time open.
    if (!(error instanceof DerError) && !(error instanceof TypeError)) throw error;
  }
  // Who signed it is not known, so only its issuer says whose it may be.
  if (naming === 'UNEQUAL') return null;
  if (answer.malformed) return {code: 'DER_MALFORMED', at};
  if (!crlMayNameTarget(parts.content, target) && crlContentFault(parts.content, signer.subject) === null) return null;
  return {code: 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED', at: null};
}

// A CA's new-key CRL signer after a key rollover (shared by the ordinary and TSA paths): admitted
// by its certificate hash, naming the target's issuer under the RFC 4518 comparison, and holding another key. It has
// no link to the old key that the inputs could check; its admission is the premise.
// role: CRL_SIGNER for the CA's new key, CRL_ISSUER_SIGNER for an indirect issuer's new key.
export function admitCrlSigner(signer, issuer, admittedSha256, role = 'CRL_SIGNER') {
  assertVersionForm(signer);
  if (signer.sha256 !== admittedSha256) bad('CRL_SIGNER_NOT_ADMITTED');
  if (!sameDirectoryName(signer.subject, issuer.subject, 'CRL_ISSUER_NAME_FORM_UNSUPPORTED')) bad('CRL_SIGNER_NAME');
  if (signer.spkiDer.equals(issuer.spkiDer)) bad('CRL_SIGNER_SAME_KEY');
  // The key is relied on, so a critical extension its role does not read is unsupported (section 2.2): it reads
  // basicConstraints (here; its cA decides nothing for a key that only signs CRLs), keyUsage (cRLSign, parseCrl) and
  // subjectKeyIdentifier (the AKI rule of crlReadKey).
  rejectUnprocessedCritical(signer, ['2.5.29.19', '2.5.29.15', '2.5.29.14'], `${role}_CRITICAL_EXTENSION_UNSUPPORTED`);
  basicConstraintsValue(signer);
  // A CA certificate never carries noRevAvail (RFC 9608 section 3).
  if (signer.extensions.has('2.5.29.56')) bad(`${role}_NO_REVOCATION_CONFLICT`);
  // A pinned key that certificate() marked (keyFault) is no public key: refused after the checks above keep their codes.
  if (signer.keyFault) bad('CERT_MALFORMED');
  return signer;
}

// The key a CRL, base or delta, is read under: the target's issuer when its signature verifies with the
// path's profile, otherwise the admitted new-key signer, whose subjectKeyIdentifier a CRL that names its key by
// authorityKeyIdentifier must name (CRL_SIGNER_AKI).
export function crlReadKey(recordDer, issuer, signer, path = {}) {
  if (!signer || crlSignedBy(recordDer, issuer, path)) return issuer;
  assertCrlSignerAki(recordDer, signer);
  return signer;
}

// A base and a delta across a rollover: an old-key delta after a new-key base would let the retired key
// extend a newer base (CRL_SIGNER_UNSUPPORTED); checked before the delta is parsed.
export function assertRolloverOrder(baseKey, deltaKey, issuer, signer) {
  if (signer && baseKey === signer && deltaKey === issuer) bad('CRL_SIGNER_UNSUPPORTED');
}

// One CRL issuer for a base and its delta (RFC 5280 section 5.2.4): each issuer field equals its key's certificate
// subject, and the two are compared under the RFC 4518 rule (CRL_DELTA_UNSUPPORTED).
export function assertSameCrlIssuer(baseKey, deltaKey) {
  if (!sameDirectoryName(deltaKey.subject, baseKey.subject, 'CRL_ISSUER_NAME_FORM_UNSUPPORTED')) bad('CRL_DELTA_UNSUPPORTED');
}

// The keyIdentifier of a CRL's authorityKeyIdentifier (RFC 5280 section 5.2.1), or null when it has none.
export function crlAuthorityKeyId(recordDer) {
  const fields = children(expect(children(one(Buffer.from(recordDer), 0x30))[0], 0x30));
  const wrapper = fields[fields.length - 1];
  if (wrapper?.tag !== 0xa0) return null;
  const aki = extensions(children(wrapper)[0]).get('2.5.29.35');
  if (!aki) return null;
  const id = children(one(aki.value, 0x30)).find(x => x.tag === 0x80);
  return id ? Buffer.from(content(id)) : null;
}

// Whether a CRL's crlExtensions carry deltaCRLIndicator (RFC 5280 section 5.2.4), read by structure
// only; a record this cannot read is not a delta here and fails its own parse.
export function isDeltaCrl(recordDer) {
  try {
    const fields = children(expect(children(one(Buffer.from(recordDer), 0x30))[0], 0x30));
    const wrapper = fields[fields.length - 1];
    if (wrapper?.tag !== 0xa0) return false;
    const list = children(wrapper);
    return list.length === 1 && extensions(list[0]).has(OID.deltaCrlIndicator);
  } catch (error) {
    if (error instanceof DerError) return false;
    throw error;
  }
}

// Whether a CRL of the target's issuer may say something about the target: an entry with its serial number for that issuer
// (RFC 5280 section 5.3.3 for an indirect CRL), or an extension that speaks of certificates outside the entries. A CRL that
// cannot be read this far may. groupsAt, for a CRL refused for its statusReferrals: only what the CRL states itself counts, and
// that is an entry or a group (groupNaming) that does not name other certificates only, a toBeRevoked group from its time R
// if R is not after groupsAt and not after nextUpdate.
export function crlMayNameTarget(recordDer, target, {groupsAt} = {}) {
  try {
    const fields = children(expect(children(one(Buffer.from(recordDer), 0x30))[0], 0x30));
    let at = fields[0].tag === 0x02 ? 1 : 0;
    let entryIssuer = Buffer.from(raw(expect(fields[at + 1], 0x30)));
    at += 3;
    const thisUpdate = fields[at - 1], nextUpdate = [0x17, 0x18].includes(fields[at]?.tag) ? fields[at++] : null;
    const entries = fields[at]?.tag === 0x30 ? children(fields[at++]).map(entry => revokedEntry(entry, true)) : [];
    if (fields[at]?.tag === 0xa0) {
      const ext = extensions(one(content(fields[at++]), 0x30));
      // The entries of a CRL of attribute certificates only are not about a public-key certificate, whatever their serial numbers: one
      // whose issuingDistributionPoint says so, or one with an aAissuingDistributionPoint and no issuingDistributionPoint (X.509 annex L.1).
      // The latter still covers a public-key certificate with sOAIdentifier unless containsSOAPublicKeyCerts is FALSE (section 17.2.2.2).
      const scope = ext.get(OID.issuingDistributionPoint), attributes = ext.get(OID.aaIssuingDistributionPoint);
      const has = (extension, tag, value) => children(one(extension.value, 0x30)).some(field => field.tag === tag && content(field).equals(Buffer.from([value])));
      if (scope ? has(scope, 0x85, 0xff) : attributes && (!target.extensions.has(OID.soaIdentifier) || has(attributes, 0x85, 0x00))) return false;
      const announced = ext.get(OID.toBeRevoked), grouped = ext.get(OID.revokedGroups);
      if (groupsAt === undefined) {
        if (announced || grouped || ext.has(OID.crlScope)) return true;
      } else if (announced || grouped) {
        const issuedAt = encodedTime(thisUpdate), until = Math.min(groupsAt, nextUpdate === null ? Infinity : encodedTime(nextUpdate));
        const groups = [...(grouped ? revokedGroupsList(grouped.value, issuedAt) : []),
          ...(announced ? toBeRevokedGroups(announced.value, issuedAt).filter(g => g.time <= until) : [])];
        if (groups.some(g => groupNaming(g, BigInt('0x' + target.serial), target.issuer) !== 'OTHER')) return true;
      }
    }
    if (at !== fields.length) return true;
    return entries.some(entry => {
      entryIssuer = entry.certificateIssuer ?? entryIssuer;
      return entry.serial === target.serial && sameDirectoryName(entryIssuer, target.issuer, 'CRL_ISSUER_NAME_FORM_UNSUPPORTED');
    });
  } catch (error) {
    if (error instanceof DerError || error instanceof TypeError) return true;
    throw error;
  }
}

const GENERAL_NAME_TAGS = [0xa0, 0x81, 0x82, 0xa3, 0xa4, 0xa5, 0x86, 0x87, 0x88];
// An attribute of a name: its type and one value.
function attributeForm(value) {
  const attribute = children(expect(value, 0x30));
  if (attribute.length !== 2) bad('DER_MALFORMED');
  oid(attribute[0]);
}
// A distributionPoint: one name, which is a fullName of GeneralNames (section 4.2.1.6) or the attributes of one RDN.
function pointForm(point) {
  const names = children(point);
  if (names.length !== 1 || ![0xa0, 0xa1].includes(names[0].tag) || !children(names[0]).length) bad('DER_MALFORMED');
  for (const part of children(names[0])) {
    if (names[0].tag === 0xa0) {
      if (!GENERAL_NAME_TAGS.includes(part.tag)) bad('DER_MALFORMED');
      // The constructed forms: a directoryName holds one Name of RDNs, an otherName its type and one value; the others can at least be read.
      if (part.tag === 0xa4) for (const rdn of children(one(content(part), 0x30))) {
        const attributes = children(expect(rdn, 0x31));
        if (!attributes.length) bad('DER_MALFORMED');
        attributes.forEach(attributeForm);
      }
      else if (part.tag === 0xa0) {
        const other = children(part);
        if (other.length !== 2 || other[1].tag !== 0xa0 || children(other[1]).length !== 1) bad('DER_MALFORMED');
        oid(other[0]);
      } else if (part.tag & 0x20) children(part);
      continue;
    }
    attributeForm(part);
  }
}

// The form of an aAissuingDistributionPoint (X.509 section 17.2.2.2): fields [0] to [5], each at most once and in order. The last four
// are BOOLEAN, [2] with the default FALSE and [3] to [5] with the default TRUE, which is not written. A field of a later edition is not read.
export function attributePartitionForm(value) {
  let last = -1;
  for (const field of children(one(value, 0x30))) {
    const number = field.tag & 0x1f;
    if ((field.tag & 0xc0) === 0x80 && number > 5 && number > last) bad('CRL_PARTITION_UNSUPPORTED');
    if (field.tag !== (number ? 0x80 : 0xa0) + number || number <= last) bad('DER_MALFORMED');
    if (number === 0) { if (partitionUriFault(field)) bad('DER_MALFORMED'); pointForm(field); }
    if (number === 1) reasonFlags(content(field));
    if (number > 1 && !content(field).equals(Buffer.from([number === 2 ? 0xff : 0x00]))) bad('DER_MALFORMED');
    last = number;
  }
}

// The form of an issuingDistributionPoint whatever it limits the CRL to (RFC 5280 section 5.2.5): it is not empty, its
// fields stand once and in order, its distributionPoint and its onlySomeReasons can be read, and at most one kind of certificate is asserted.
export function partitionForm(value) {
  const fields = children(one(value, 0x30)), point = fields.find(f => f.tag === 0xa0), reasons = fields.find(f => f.tag === 0x83);
  if (!fields.length || partitionScope(value, false)) bad('DER_MALFORMED');
  // Each field once, in the order of its tag number.
  if (fields.some((field, i) => i && (field.tag & 0x1f) <= (fields[i - 1].tag & 0x1f))) bad('DER_MALFORMED');
  if (point) pointForm(point);
  if (reasons) reasonFlags(content(reasons));
  if (fields.filter(f => [0x81, 0x82, 0x85].includes(f.tag) && content(f)[0] === 0xff).length > 1) bad('DER_MALFORMED');
}

// The first fault of the content of a CRL, whatever certificate it is read under, or null: its version, its times, its entries, its
// extensions and their values as crlRecord reads them, an unknown critical extension, a crlScope, which is not evaluated, and an issuer name
// that cannot be compared with issuerName. Not a fault here: what the CRL is limited to or refers to, the order of its times, and a statement about a certificate.
export function crlContentFault(recordDer, issuerName) {
  try {
    const fields = children(expect(children(one(Buffer.from(recordDer), 0x30))[0], 0x30));
    let at = 0;
    const hasVersion = fields[at]?.tag === 0x02;
    if (hasVersion && smallInteger(fields[at++]) !== 1) bad('CRL_VERSION_UNSUPPORTED');
    at++;
    if (issuerNaming(raw(expect(fields[at++], 0x30)), issuerName) === 'INCOMPARABLE') bad('CRL_ISSUER_NAME_FORM_UNSUPPORTED');
    const thisUpdate = encodedTime(fields[at++]);
    if ([0x17, 0x18].includes(fields[at]?.tag)) encodedTime(fields[at++]);
    if (fields[at]?.tag === 0x30 && children(fields[at++]).map(entry => revokedEntry(entry, true)).some(entry => entry.hasExtensions) && !hasVersion)
      bad('CRL_VERSION_REQUIRED');
    if (fields[at]?.tag === 0xa0) {
      if (!hasVersion) bad('CRL_VERSION_REQUIRED');
      const ext = extensions(one(content(fields[at++]), 0x30)), value = id => ext.get(id)?.value;
      if (ext.has(OID.issuingDistributionPoint)) partitionForm(value(OID.issuingDistributionPoint));
      if (ext.has(OID.aaIssuingDistributionPoint)) attributePartitionForm(value(OID.aaIssuingDistributionPoint));
      // CRLNumber and BaseCRLNumber are INTEGER (0..MAX) (RFC 5280 sections 5.2.3 and 5.2.4).
      for (const id of [OID.deltaCrlIndicator, OID.crlNumber]) if (ext.has(id)) {
        const number = one(value(id), 0x02);
        if (!content(number).equals(Buffer.from([0]))) positiveInteger(number);
      }
      if (ext.has('2.5.29.60')) encodedTime(one(value('2.5.29.60'), 0x18));
      if (ext.has(OID.toBeRevoked)) toBeRevokedGroups(value(OID.toBeRevoked), thisUpdate);
      if (ext.has(OID.revokedGroups)) revokedGroupsList(value(OID.revokedGroups), thisUpdate);
      if (ext.has(OID.crlStreamIdentifier)) one(value(OID.crlStreamIdentifier), 0x02);
      if ([...ext].some(([id, item]) => item.critical && ![OID.issuingDistributionPoint, OID.toBeRevoked, OID.revokedGroups, OID.crlScope,
        OID.aaIssuingDistributionPoint, OID.deltaCrlIndicator, OID.statusReferrals].includes(id))) bad('CRL_CRITICAL_EXTENSION_UNSUPPORTED');
      // A scope statement that is not evaluated could name the certificate, whatever else limits the CRL.
      if (ext.has(OID.crlScope)) bad('CRL_SCOPE_UNSUPPORTED');
    }
    if (at !== fields.length) bad('DER_MALFORMED');
    return null;
  } catch (error) {
    if (error instanceof DerError) return error.code;
    if (error instanceof TypeError) return 'DER_MALFORMED';
    throw error;
  }
}

// The thisUpdate of a CRL whose signature the caller has verified, or null when it cannot be read.
export function crlIssueTime(recordDer) {
  try {
    const fields = children(children(one(Buffer.from(recordDer), 0x30))[0]);
    return encodedTime(fields[fields[0].tag === 0x02 ? 3 : 2]);
  } catch (error) {
    if (error instanceof DerError || error instanceof TypeError) return null;
    throw error;
  }
}

// The http(s) URIs of the target's freshestCRL (RFC 5280 section 4.2.1.15), same syntax as the CDP.
export function freshestUris(target, crlIssuerName = null) {
  return distributionUris(target, certificateOid.freshestCrl, crlIssuerName);
}

// A complete base CRL and a delta CRL for it (RFC 5280 sections 5.2.4 and 6.3.3): both
// parsed for the same target and issuer; both carry cRLNumber, the delta's greater than the
// base's, and the base's at least the delta's BaseCRLNumber; the delta is not older than the base
// and has the byte-identical scope (no IDP on either, or the same IDP). Otherwise the delta is
// unsupported and nothing is combined. An entry the delta lists for the target decides; otherwise
// the base does. Freshness comes from the delta.
// Whether a CRL speaks for a certificate with this notAfter (shared by every path): issued at or
// before it, or keeping expired certificates from a time at or before it (expiredCertsOnCRL, ITU-T X.509 (10/2019)
// section 9.5.2.8), since RFC 5280 section 3.3 lets a CA drop an expired certificate.
export function crlCoversExpired(observed, notAfter) {
  return observed.thisUpdate <= notAfter || (observed.expiredCertsOnCrl !== null && observed.expiredCertsOnCrl <= notAfter);
}

// rolloverSigners: the certificate hashes of the target's issuer and of the admitted new-key signer; a base
// and a delta signed by these two keys of one CA are combined, the caller having checked their order and names.
export function combineBaseAndDelta(base, delta, rolloverSigners = []) {
  const signers = delta.signerSha256 === base.signerSha256 ||
    (rolloverSigners.includes(base.signerSha256) && rolloverSigners.includes(delta.signerSha256));
  const big = hex => BigInt(`0x${hex}`);
  // A base carrying toBeRevoked or revokedGroups is not combined with a delta.
  if (base.toBeRevoked.length || base.revokedGroups.length) bad('CRL_DELTA_UNSUPPORTED');
  // A base and delta of different CRL streams, or only one of them in a stream, are not combined.
  if (base.crlStream !== delta.crlStream) bad('CRL_DELTA_UNSUPPORTED');
  // A base or delta limited to some reasons is not combined.
  if (base.reasonsMask || delta.reasonsMask) bad('CRL_PARTITION_UNSUPPORTED');
  if (base.baseCrlNumber !== null || delta.baseCrlNumber === null || base.crlNumber === null ||
      delta.crlNumber === null || big(delta.crlNumber) <= big(base.crlNumber) ||
      big(base.crlNumber) < big(delta.baseCrlNumber) || !signers ||
      delta.thisUpdate < base.thisUpdate ||
      !(base.partitionDer === null ? delta.partitionDer === null : delta.partitionDer?.equals(base.partitionDer)))
    bad('CRL_DELTA_UNSUPPORTED');
  // A delta releases only a certificate its base holds (RFC 5280 section 6.3.3); an entry is its serial and its
  // attributed issuer, so in an indirect CRL a serial under another issuer is another certificate.
  if (delta.removedEntries.some(r => !base.heldEntries.some(h => h.serial === r.serial &&
      sameDirectoryName(h.issuer, r.issuer, 'CRL_ISSUER_NAME_FORM_UNSUPPORTED'))))
    bad('CRL_REMOVE_FROM_COMPLETE_UNSUPPORTED');
  const decided = delta.status === 'REVOKED' ? delta : base;
  const release = delta.released ? {status: 'GOOD', revocationTime: null, reason: null, invalidityDate: null,
    releasedHold: {holdTime: base.revocationTime, releasedBy: delta.thisUpdate}} : {};
  // A statement whose issuer cannot be compared, in either CRL, stays beside the revocation the pair decides on; without one,
  // or beside a hold only, the pair is refused.
  const nameFormNeighbours = [...(base.nameFormNeighbours ?? []), ...(delta.nameFormNeighbours ?? [])];
  if (nameFormNeighbours.length && (release.status || decided.status !== 'REVOKED' || decided.reason === 6)) bad('CRL_ISSUER_NAME_FORM_UNSUPPORTED');
  return {...decided, ...release, ...(nameFormNeighbours.length ? {nameFormNeighbour: true, nameFormNeighbours} : {}),
    recordSha256: base.recordSha256, deltaSha256: delta.recordSha256,
    crlNumber: base.crlNumber, deltaCrlNumber: delta.crlNumber, baseCrlNumber: delta.baseCrlNumber,
    baseThisUpdate: base.thisUpdate, thisUpdate: delta.thisUpdate, nextUpdate: delta.nextUpdate,
    hasFutureRevocation: base.hasFutureRevocation || delta.hasFutureRevocation};
}
