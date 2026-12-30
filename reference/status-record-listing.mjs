import {createHash} from 'node:crypto';
import {attributePartitionForm, partitionForm} from './crl-der.mjs';
import {DerError, bitString, byteKeys, children, content, expect, oid, one, raw} from './der.mjs';
import {compareDirectoryNames} from './pinned-constraints.mjs';
import {statusRecordParts} from './status-record-signature.mjs';

// Whether a CRL or an OCSP response that leaves the status of a certificate open lists that certificate for a possible compromise of its
// key (profile section P6.3). The caller has settled that the record counts, also as one of which nothing shows who signed it. Only
// content that is read in full and in its exact form excludes a certificate: crlStatements and ocspStatements read the whole signed
// content and throw DerError at the first part of another form, and the record then lists every certificate that it leaves open.
const REASON = '2.5.29.21', INVALIDITY_DATE = '2.5.29.24', CERTIFICATE_ISSUER = '2.5.29.29';
const TO_BE_REVOKED = '2.5.29.58', REVOKED_GROUPS = '2.5.29.59';
const ISSUING_DISTRIBUTION_POINT = '2.5.29.28', AA_ISSUING_DISTRIBUTION_POINT = '2.5.29.63', SOA_IDENTIFIER = '2.5.29.50';
const bad = () => { throw new DerError('DER_MALFORMED'); };

// The fields of value by name. form: a name and the tags it may have for each field, in their order; a name with "?" may be absent.
function fieldsOf(value, form) {
  const parts = children(value), found = {};
  for (const [name, ...tags] of form) {
    if (tags.includes(parts[0]?.tag)) found[name.replace(/\?$/, '')] = parts.shift();
    else if (!name.endsWith('?')) bad();
  }
  if (parts.length) bad();
  return found;
}
const TIME = [0x17, 0x18];
const CRL_FORM = [['version?', 0x02], ['algorithm', 0x30], ['issuer', 0x30], ['thisUpdate', ...TIME], ['nextUpdate?', ...TIME], ['entries?', 0x30], ['extensions?', 0xa0]];
const ENTRY_FORM = [['serial', 0x02], ['time', ...TIME], ['extensions?', 0x30]];
const EXTENSION_FORM = [['id', 0x06], ['critical?', 0x01], ['value', 0x04]];
const TO_BE_REVOKED_FORM = [['issuer?', 0xa0], ['info?', 0xa1], ['time', 0x18], ['certificates', 0xa0, 0xa1, 0xa2]];
const REVOKED_GROUP_FORM = [['issuer?', 0xa0], ['info?', 0xa1], ['date?', 0x82], ['certificates', 0xa3]];
const INFO_FORM = [['reason', 0x0a], ['instruction?', 0x06]];
const RESPONSE_FORM = [['version?', 0xa0], ['responder', 0xa1, 0xa2], ['producedAt', 0x18], ['responses', 0x30], ['extensions?', 0xa1]];
const SINGLE_FORM = [['id', 0x30], ['status', 0x80, 0xa1, 0x82], ['thisUpdate', 0x18], ['nextUpdate?', 0xa0], ['extensions?', 0xa1]];
const CERT_ID_FORM = [['algorithm', 0x30], ['nameHash', 0x04], ['keyHash', 0x04], ['serial', 0x02]];
const REVOKED_FORM = [['time', 0x18], ['reason?', 0xa0]];
// An AlgorithmIdentifier: its OBJECT IDENTIFIER and its parameters, if any.
const algorithmOf = value => {
  const [id, ...parameters] = children(value);
  if (!id || parameters.length > 1) bad();
  return {id: oid(id), parameters: parameters[0]};
};

const listOf = value => {
  const list = children(value);
  if (!list.length) bad();
  return list;
};
const inner = (value, ...tags) => {
  const [part, ...more] = children(value);
  if (more.length || !tags.includes(part?.tag)) bad();
  return part;
};
// A BOOLEAN is 00 or ff. A default value that is written out keeps the form, as it says the same.
function flag(value) {
  const bits = content(value);
  if (bits.length !== 1 || ![0x00, 0xff].includes(bits[0])) bad();
  return bits[0] === 0xff;
}
// The octets of an INTEGER or ENUMERATED: at least one, and none that is redundant.
function shortest(value) {
  const bits = content(value);
  if (!bits.length || (bits.length > 1 && ((bits[0] === 0 && !(bits[1] & 0x80)) || (bits[0] === 0xff && bits[1] & 0x80)))) bad();
  return bits;
}
// Reads value and everything in it that is not in an OCTET STRING: each constructed value to its end, and each BOOLEAN, INTEGER, BIT
// STRING, NULL, OBJECT IDENTIFIER and ENUMERATED as DER writes it.
function readThrough(value) {
  const open = [value];
  while (open.length) {
    const part = open.pop();
    if (part.tag & 0x20) for (const child of children(part)) open.push(child);
    else if (part.tag === 0x01) flag(part);
    else if (part.tag === 0x02 || part.tag === 0x0a) shortest(part);
    else if (part.tag === 0x03) bitString(part);
    else if (part.tag === 0x05 && content(part).length) bad();
    else if (part.tag === 0x06) oid(part);
  }
  return value;
}
// The content of an extension that is read here.
const valueOf = (octets, tag) => readThrough(one(octets, tag));
// A serial number or a range end. A negative one has another form, as the parsers of these records read its octets without a sign.
function number(value) {
  const bits = shortest(value);
  if (bits[0] & 0x80) bad();
  return BigInt(`0x${bits.toString('hex')}`);
}
// The CRLReason of an ENUMERATED, or undefined for one that cannot be read.
function reasonOf(value) {
  const bits = content(expect(value, 0x0a));
  return bits.length === 1 && bits[0] < 0x80 ? bits[0] : undefined;
}

// Extensions by identifier: the content of each value.
function extensionsOf(list) {
  const map = new Map();
  for (const extension of listOf(expect(list, 0x30))) {
    const {id, critical, value} = fieldsOf(expect(extension, 0x30), EXTENSION_FORM), name = oid(id);
    if (critical) flag(critical);
    if (map.has(name)) bad();
    map.set(name, content(value));
  }
  return map;
}
// The reasons that the extensions state, and whether they carry an invalidityDate, also one that cannot be read.
const statedIn = map => ({reasons: map.has(REASON) ? [reasonOf(valueOf(map.get(REASON), 0x0a))] : [], dated: map.has(INVALIDITY_DATE)});

// The name of a GeneralName that is a directoryName, or null for one of another kind.
function directoryName(value) {
  if (value.tag === 0xa4) return raw(inner(value, 0x30));
  if (![0xa0, 0x81, 0x82, 0xa3, 0xa5, 0x86, 0x87, 0x88].includes(value.tag)) bad();
  return null;
}
// The issuer of an entry: its GeneralNames, which name one issuer only when they are one directoryName.
function certificateIssuer(octets) {
  const names = listOf(valueOf(octets, 0x30)).map(directoryName);
  return names.length === 1 ? names[0] : null;
}

// The certificates of a group: {serials}, {start, end} (null for one that is absent) or {subtree}, null for a subtree of another kind
// than directoryName. A modulus is not evaluated: a number inside the limits may be listed.
function range(value, form) {
  const ends = fieldsOf(value, form);
  if (ends.modulus) number(ends.modulus);
  const [start, end] = [ends.start, ends.end].map(part => part ? number(part) : null);
  if (start !== null && end !== null && start > end) bad();
  return {start, end};
}
function certificatesOf(value) {
  switch (value.tag) {
    case 0xa0: return {serials: listOf(value).map(part => number(expect(part, 0x02)))};
    case 0xa1: return range(value, [['start', 0x80], ['end', 0x81]]);
    case 0xa2: return {subtree: directoryName(inner(value, 0xa0, 0x81, 0x82, 0xa3, 0xa4, 0xa5, 0x86, 0x87, 0x88))};
    default: {
      const [member, ...more] = children(value);
      if (!member || more.length) bad();
      return member.tag === 0x30 ? range(member, [['start?', 0x80], ['end?', 0x81], ['modulus?', 0x02]]) : {subtree: directoryName(member)};
    }
  }
}
// The groups of toBeRevoked or revokedGroups (ITU-T X.509 (10/2019) sections 9.5.2.6 and 9.5.2.7) as statements.
function groupsOf(octets, form, crlIssuer) {
  return listOf(valueOf(octets, 0x30)).map(group => {
    const {issuer, info, date, certificates} = fieldsOf(expect(group, 0x30), form);
    const {reason, instruction} = info ? fieldsOf(info, INFO_FORM) : {};
    if (instruction) oid(instruction);
    const names = issuer ? children(issuer).map(directoryName) : [crlIssuer];
    if (names.length !== 1) bad();
    return {issuer: names[0], ...certificatesOf(certificates), reasons: reason ? [reasonOf(reason)] : [], dated: date !== undefined};
  });
}

// The signed content, whose own length is as DER writes it too.
function signedContent(signed) {
  if (signed.nonminimal) bad();
  return readThrough(expect(signed, 0x30));
}

// Every statement of the signed content of a CRL about a certificate, as {issuer, certificates, reasons, dated}, issuer null for one
// that is no directoryName; and the values of the two scope extensions, for attributesOnly. Throws DerError at a part of another form.
export function crlStatements(signed) {
  const {version, algorithm, issuer, entries, extensions} = fieldsOf(signedContent(signed), CRL_FORM);
  if (version) number(version);
  algorithmOf(algorithm);
  const map = extensions ? extensionsOf(inner(extensions, 0x30)) : new Map(), statements = [];
  // An entry without certificateIssuer has the issuer of the one before it (RFC 5280 section 5.3.3).
  let current = raw(issuer);
  for (const entry of entries ? children(entries) : []) {
    const parts = fieldsOf(expect(entry, 0x30), ENTRY_FORM), own = parts.extensions ? extensionsOf(parts.extensions) : new Map();
    if (own.has(CERTIFICATE_ISSUER)) current = certificateIssuer(own.get(CERTIFICATE_ISSUER));
    statements.push({issuer: current, serials: [number(parts.serial)], ...statedIn(own)});
  }
  for (const [id, form] of [[TO_BE_REVOKED, TO_BE_REVOKED_FORM], [REVOKED_GROUPS, REVOKED_GROUP_FORM]]) {
    if (map.has(id)) for (const group of groupsOf(map.get(id), form, raw(issuer))) statements.push(group);
  }
  const [scope, attributeScope] = [[ISSUING_DISTRIBUTION_POINT, partitionForm], [AA_ISSUING_DISTRIBUTION_POINT, attributePartitionForm]].map(([id, form]) => {
    if (!map.has(id)) return null;
    const value = valueOf(map.get(id), 0x30);
    form(map.get(id));
    const last = children(value).find(part => part.tag === 0x85);
    return {last: last ? flag(last) : null};
  });
  return {statements, scope, attributeScope};
}

// Every SingleResponse of the signed content of a response, as {id, revoked, reasons, dated}. Throws DerError at a part of another form.
export function ocspStatements(signed) {
  const {version, responder, responses, extensions} = fieldsOf(signedContent(signed), RESPONSE_FORM);
  if (version) number(inner(version, 0x02));
  inner(responder, responder.tag === 0xa1 ? 0x30 : 0x04);
  if (extensions) extensionsOf(inner(extensions, 0x30));
  return children(responses).map(single => {
    const parts = fieldsOf(expect(single, 0x30), SINGLE_FORM), {algorithm, nameHash, keyHash, serial} = fieldsOf(parts.id, CERT_ID_FORM);
    if (parts.nextUpdate) inner(parts.nextUpdate, 0x18);
    const own = statedIn(parts.extensions ? extensionsOf(inner(parts.extensions, 0x30)) : new Map()), revoked = parts.status.tag === 0xa1;
    if (!revoked && content(parts.status).length) bad();
    const {reason} = revoked ? fieldsOf(parts.status, REVOKED_FORM) : {};
    // Two different reasons (OCSP_REASON_CONFLICT) each count.
    return {id: {algorithm: algorithmOf(algorithm), nameHash: content(nameHash), keyHash: content(keyHash), serial: number(serial)},
      revoked, dated: own.dated, reasons: [...(reason ? [reasonOf(inner(reason, 0x0a))] : []), ...own.reasons]};
  });
}

// No stated reason, any reason but unspecified, affiliationChanged, superseded, cessationOfOperation, certificateHold, removeFromCRL and
// privilegeWithdrawn, or an invalidityDate with any reason but certificateHold.
const NO_COMPROMISE = [0, 3, 4, 5, 6, 8, 9];
const mayBeCompromise = ({reasons, dated}) => !reasons.length || reasons.some(reason => !NO_COMPROMISE.includes(reason) || (dated && reason !== 6));

// Whether two names are read and are not equal. A name is read when it has an RDN and every attribute value is a UTF8String,
// PrintableString, TeletexString, IA5String, UniversalString or BMPString.
const STRINGS = [0x0c, 0x13, 0x14, 0x16, 0x1c, 0x1e];
const isRead = name => listOf(one(name, 0x30)).every(rdn => listOf(expect(rdn, 0x31)).every(attribute => {
  const parts = children(expect(attribute, 0x30));
  return parts.length === 2 && STRINGS.includes(parts[1].tag);
}));
// The answer of ask, or false when what it reads cannot be read.
function holds(ask) {
  try {
    return ask();
  } catch (error) {
    if (error instanceof DerError) return false;
    throw error;
  }
}
const unequal = (a, b) => holds(() => isRead(a) && isRead(b) && compareDirectoryNames(a, b) === 'UNEQUAL');
// Whether a name is read and is not equal to own. Each distinct name is compared once, and own is read once.
function unequalTo(own) {
  const key = byteKeys(), answers = new Map();
  let read;
  return name => {
    const id = key(name);
    if (!answers.has(id)) answers.set(id, holds(() => isRead(name)) && (read ??= holds(() => isRead(own))) &&
      holds(() => compareDirectoryNames(name, own) === 'UNEQUAL'));
    return answers.get(id);
  };
}
// The name of the first count RDNs of name.
function firstRdns(name, count) {
  const body = Buffer.concat(children(one(name, 0x30)).slice(0, count).map(raw)), size = [];
  for (let n = body.length; n > 0; n = Math.floor(n / 256)) size.unshift(n & 255);
  return Buffer.concat([Buffer.from(body.length < 128 ? [0x30, body.length] : [0x30, 0x80 | size.length, ...size]), body]);
}
// Whether the certificates of a statement exclude the target by its number or its subject. A subtree excludes it only when it is a
// directoryName that is read and is not the start of the subject.
function excludes({serials, start, end, subtree}, target) {
  const serial = BigInt(`0x${target.serial}`);
  if (serials) return !serials.includes(serial);
  if (subtree === undefined) return (start !== null && serial < start) || (end !== null && serial > end);
  return subtree !== null && unequal(subtree, firstRdns(target.subject, children(one(subtree, 0x30)).length));
}

// What read says of the signed content of the record; true when that content is not found or has a part of another form.
function listed(kind, recordDer, read) {
  const parts = statusRecordParts(kind, recordDer);
  if (!parts) return true;
  try {
    return read(parts.signed);
  } catch (error) {
    if (error instanceof DerError) return true;
    throw error;
  }
}

// Whether the CRL lists target for a possible compromise.
export const crlListsCompromise = (recordDer, target) => listed('CRL', recordDer, signed => {
  const {statements, scope, attributeScope} = crlStatements(signed);
  // A CRL of attribute certificates only lists no public-key certificate (as crlMayNameTarget).
  if (scope ? scope.last === true : attributeScope && (!target.extensions.has(SOA_IDENTIFIER) || attributeScope.last === false)) return false;
  const otherIssuer = unequalTo(target.issuer);
  return statements.some(statement => mayBeCompromise(statement) && !excludes(statement, target) && !(statement.issuer && otherIssuer(statement.issuer)));
});

// Whether a CertID names another certificate than target under issuer. A hash identifier that is not known or has other parameters
// than NULL, and hashes that do not both have the length of the hash, compare nothing beside the serial number.
function otherCertificate({algorithm: {id, parameters}, nameHash, keyHash, serial}, target, issuer) {
  if (serial !== BigInt(`0x${target.serial}`)) return true;
  const hash = {'1.3.14.3.2.26': 'sha1', '2.16.840.1.101.3.4.2.1': 'sha256'}[id];
  if (!hash || (parameters && (parameters.tag !== 0x05 || content(parameters).length))) return false;
  const digests = [issuer.subject, issuer.publicKeyBits].map(value => createHash(hash).update(value).digest()), stated = [nameHash, keyHash];
  return stated.every((value, i) => value.length === digests[i].length) && stated.some((value, i) => !value.equals(digests[i]));
}

// Whether the OCSP response states target revoked for a possible compromise in one of its SingleResponses. issuer: the CA whose
// name and key the CertID is compared with.
export const ocspListsCompromise = (recordDer, target, issuer) => listed('OCSP', recordDer, signed => ocspStatements(signed)
  .some(single => single.revoked && !otherCertificate(single.id, target, issuer) && mayBeCompromise(single)));
