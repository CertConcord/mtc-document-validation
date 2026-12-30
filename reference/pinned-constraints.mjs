import {DerError, children, childrenOfAnyTag, content, expect, one, oid, raw, sevenBit, smallInteger, textKey} from './der.mjs';
import * as T from './name-preparation-tables.mjs';

// Section 4.1: each pinned link of this draft, an issuer the policy fixes by SHA-256
// and a certificate it issued directly, is processed as RFC 5280 section 6.1 over the
// one-certificate path, with the issuer as trust anchor. Under RFC 5937 the anchor's
// nameConstraints apply; as in section 6.1, where the anchor is not in the path, its
// policyConstraints and inhibitAnyPolicy are structure-checked but not applied. Inputs:
// user-initial-policy-set {anyPolicy}, and initial explicit policy, policy mapping inhibit and
// any-policy inhibit all false. policyMappings is not processed.
const bad = code => { throw new DerError(code); };
export const OID = Object.freeze({
  certificatePolicies: '2.5.29.32', nameConstraints: '2.5.29.30', subjectAltName: '2.5.29.17',
  policyConstraints: '2.5.29.36', inhibitAnyPolicy: '2.5.29.54', policyMappings: '2.5.29.33',
  anyPolicy: '2.5.29.32.0', cps: '1.3.6.1.5.5.7.2.1', userNotice: '1.3.6.1.5.5.7.2.2',
  emailAddress: '1.2.840.113549.1.9.1'
});
// The extensions this processing reads, by side of the link.
export const ISSUER_EXTENSIONS = [OID.nameConstraints, OID.policyConstraints, OID.inhibitAnyPolicy, OID.policyMappings];
export const SUBJECT_EXTENSIONS = [OID.certificatePolicies, OID.policyConstraints, OID.policyMappings];

// certificatePolicies (RFC 5280 section 4.2.1.4): distinct policy OIDs; qualifiers, only CPS or
// userNotice, are not interpreted. Returns the policy OIDs, or null without the extension.
function certificatePolicies(cert) {
  const extension = cert.extensions.get(OID.certificatePolicies);
  if (!extension) return null;
  const seen = new Set();
  const list = children(one(extension.value, 0x30));
  if (!list.length) bad('DER_MALFORMED');
  for (const info of list) {
    const fields = children(expect(info, 0x30));
    if (fields.length < 1 || fields.length > 2) bad('DER_MALFORMED');
    const id = oid(fields[0]);
    if (seen.has(id)) bad('DER_MALFORMED');
    seen.add(id);
    if (fields.length === 2) {
      const qualifiers = children(expect(fields[1], 0x30));
      if (!qualifiers.length) bad('DER_MALFORMED');
      for (const q of qualifiers) {
        const parts = children(expect(q, 0x30));
        if (parts.length !== 2 || ![OID.cps, OID.userNotice].includes(oid(parts[0]))) bad('DER_MALFORMED');
      }
    }
  }
  return [...seen];
}

// policyConstraints (section 4.2.1.11): requireExplicitPolicy [0] and inhibitPolicyMapping [1],
// at least one. inhibitAnyPolicy (section 4.2.1.14): an INTEGER.
function policyConstraints(cert) {
  const extension = cert.extensions.get(OID.policyConstraints);
  if (!extension) return null;
  const fields = children(one(extension.value, 0x30));
  if (!fields.length || fields.length > 2) bad('DER_MALFORMED');
  const result = {};
  for (const f of fields) {
    if (f.tag === 0x80 && !('requireExplicitPolicy' in result) && !('inhibitPolicyMapping' in result))
      result.requireExplicitPolicy = smallInteger(f, 0x80);
    else if (f.tag === 0x81 && !('inhibitPolicyMapping' in result)) result.inhibitPolicyMapping = smallInteger(f, 0x81);
    else bad('DER_MALFORMED');
  }
  return result;
}
// policyMappings (section 4.2.1.5): one or more (issuerDomainPolicy, subjectDomainPolicy) pairs,
// neither anyPolicy. Section 6.1.4 applies mappings only when preparing for a following
// certificate, so on a one-certificate path they are checked for structure and not applied
//.
function policyMappings(cert) {
  const extension = cert.extensions.get(OID.policyMappings);
  if (!extension) return;
  const pairs = children(one(extension.value, 0x30));
  if (!pairs.length) bad('DER_MALFORMED');
  for (const pair of pairs) {
    const fields = children(expect(pair, 0x30));
    if (fields.length !== 2 || fields.some(f => oid(f) === OID.anyPolicy)) bad('DER_MALFORMED');
  }
}
function inhibitAnyPolicy(cert) {
  const extension = cert.extensions.get(OID.inhibitAnyPolicy);
  if (extension) smallInteger(one(extension.value, 0x02));
}

// Names by GeneralName tag: [1] rfc822Name (also a subject DN emailAddress), [2] dNSName,
// [4] directoryName (the subject, when not empty), [6] uniformResourceIdentifier, [7] iPAddress;
// any other form is kept by its tag.
const SUPPORTED = new Set([0x81, 0x82, 0xa4, 0x86, 0x87]);
// GeneralName is a CHOICE of nine context tags (RFC 5280 section 4.2.1.6; Appendix A.2 is an IMPLICIT TAGS module, and the Name of a
// directoryName, itself a CHOICE, is tagged explicitly). A name or base with any other tag is DER_MALFORMED.
const GENERAL_NAME_TAGS = new Set([0xa0, 0x81, 0x82, 0xa3, 0xa4, 0xa5, 0x86, 0x87, 0x88]);
const rdnsOf = nameDer => children(one(nameDer, 0x30));
function names(cert) {
  const result = [];
  const rdns = rdnsOf(cert.subject);
  if (rdns.length) result.push({tag: 0xa4, value: rdns.map(r => raw(r))});
  for (const rdn of rdns) for (const atv of children(rdn)) {
    const [type, value] = children(atv);
    if (oid(type) === OID.emailAddress) result.push({tag: 0x81, subject: true, value: Buffer.from(content(value))});
  }
  const san = cert.extensions.get(OID.subjectAltName);
  if (san) for (const name of childrenOfAnyTag(one(san.value, 0x30)))
    result.push(name.tag === 0xa4 ? {tag: 0xa4, value: rdnsOf(content(name)).map(r => raw(r))}
      : {tag: name.tag, value: Buffer.from(content(name))});
  return result;
}

// directoryName comparison (RFC 5280 section 7.1): an RDN matches when it has the same attribute
// types with matching values. A directory string is converted to Unicode and prepared as RFC 4518
// section 2 prepares an attribute value for caseIgnoreMatch, with the tables of RFC 3454 and RFC 4518
// (name-preparation-tables.mjs); any other value is compared as its DER. Attribute types are not
// distinguished by matching rule: every directory string is compared ignoring case.
//
// A comparison has three outcomes: equal, unequal, or cannot compare.
// - A value that cannot be converted to Unicode (UTF-8 that does not decode, a TeletexString or another
//   ASCII string type outside ASCII, a BMPString or UniversalString of a wrong length) cannot be compared,
//   and the comparison stops there (LEGACY): an earlier RDN proven unequal still decides.
// - A value whose preparation meets a prohibited code point (RFC 4518 section 2.4) or a longRun cannot be compared
//   (PROHIBITED), unless the two values have identical DER. A later RDN may still prove the names unequal:
//   another RDN count, another attribute type, or another attribute value proven unequal.
const ASCII_TYPES = [0x12, 0x13, 0x16, 0x1a, 0x14];
const LEGACY = 'LEGACY', PROHIBITED = 'PROHIBITED';
const inRuns = runs => {
  const set = new Set();
  for (const [a, b] of runs) for (let c = a; c <= b; c++) set.add(c);
  return set;
};
const NOTHING = inRuns(T.NOTHING), SPACE = inRuns(T.SPACE), COMBINING = inRuns(T.COMBINING), A1 = inRuns(T.A1);
const FOLD = new Map(T.B2);
// RFC 4518 section 2.4 prohibits the code points of RFC 3454 tables A.1, C.3, C.4, C.5 and C.8 and U+FFFD.
// C.8 is not checked: every one of its code points is mapped to nothing by section 2.2 or changed by NFKC
// (name-preparation.test.mjs shows it), so it cannot remain after step 3.
const FORBIDDEN = inRuns([...T.A1, ...T.C3, ...T.C4, ...T.C5, [0xfffd, 0xfffd]]);
const codePoints = text => Array.from(text, ch => ch.codePointAt(0));
// The text of a list of code points or 16-bit units of any length, made in parts.
const textOf = (list, make = String.fromCodePoint) => {
  let text = '';
  for (let i = 0; i < list.length; i += 4096) text += make(...list.slice(i, i + 4096));
  return text;
};
// Whether more than 30 successive marks stand in the text in which each character is replaced by its own NFKD form. The bound and
// the decomposition are those of the Stream-Safe Text Format (Unicode Standard Annex 15), which counts the characters with a combining
// class other than 0 and inserts a character at that place. Here every mark counts, and the refusal is a limit of this profile. Equal
// names have one count, however their characters are composed.
const MARK = /\p{M}/u;
const longRun = list => {
  let run = 0;
  for (const c of list) {
    if (c < 0x80) { run = 0; continue; }
    for (const ch of String.fromCodePoint(c).normalize('NFKD')) {
      run = MARK.test(ch) ? run + 1 : 0;
      if (run > 30) return true;
    }
  }
  return false;
};
// Steps 2 to 6 of RFC 4518 section 2 for a stored value, or PROHIBITED, also for one with a longRun after step 2.
export function prepareString(text) {
  const mapped = [];
  for (const c of codePoints(text)) {
    // Section 2 works on Unicode 3.2: a code point unassigned there (A.1) is refused on the original
    // characters, so that the platform's later Unicode does not decompose it first.
    if (A1.has(c)) return PROHIBITED;
    if (NOTHING.has(c)) continue;
    if (SPACE.has(c)) mapped.push(0x20);
    else if (FOLD.has(c)) mapped.push(...FOLD.get(c));
    else mapped.push(c);
  }
  if (longRun(mapped)) return PROHIBITED;
  const list = codePoints(textOf(mapped).normalize('NFKC'));
  if (list.some(c => FORBIDDEN.has(c))) return PROHIBITED;
  // Step 5 (bidi) has nothing to check for stored values. Step 6, section 2.6.1: a space is U+0020 not
  // followed by a combining mark of Appendix A; leading and trailing spaces go, an inner run becomes two,
  // and the result starts and ends with one space (a value of spaces only is two).
  const isSpace = list.map((c, i) => c === 0x20 && !COMBINING.has(list[i + 1]));
  if (isSpace.every(Boolean)) return '  ';
  const last = isSpace.lastIndexOf(false);
  let out = ' ', run = false;
  for (let i = isSpace.indexOf(false); i <= last; i++) {
    if (isSpace[i]) { run = true; continue; }
    if (run) { out += '  '; run = false; }
    out += String.fromCodePoint(list[i]);
  }
  return `${out} `;
}
const surrogate = c => c >= 0xd800 && c <= 0xdfff;
// A directory string as Unicode text, LEGACY, PROHIBITED (a surrogate code), or null for a value of another syntax.
function directoryText(node) {
  const b = Buffer.from(content(node));
  if (ASCII_TYPES.includes(node.tag)) return b.some(x => x > 0x7f) ? LEGACY : b.toString('latin1');
  switch (node.tag) {
    case 0x0c:
      try { return new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(b); } catch { return LEGACY; }
    case 0x1e: {
      if (b.length % 2) return LEGACY;
      const units = [];
      for (let i = 0; i < b.length; i += 2) units.push(b.readUInt16BE(i));
      // Each 16-bit unit is one character (UCS-2): a surrogate code, paired or not, is prohibited (C.5).
      return units.some(surrogate) ? PROHIBITED : textOf(units, String.fromCharCode);
    }
    case 0x1c: {
      if (b.length % 4) return LEGACY;
      const points = [];
      for (let i = 0; i < b.length; i += 4) points.push(b.readUInt32BE(i));
      if (points.some(p => p > 0x10ffff)) return LEGACY;
      return points.some(surrogate) ? PROHIBITED : textOf(points);
    }
    default: return null;
  }
}
const attributes = rdn => children(one(rdn, 0x31)).map(atv => {
  const [type, value] = children(expect(atv, 0x30));
  return {type: oid(type), der: raw(value), text: directoryText(value)};
});
// A value prepared once, before any pair is compared: its RFC 4518 form, or its text when that is LEGACY, PROHIBITED or
// null (a value of another syntax).
const prepared = v => ({...v, form: typeof v.text === 'string' && v.text !== LEGACY && v.text !== PROHIBITED ? prepareString(v.text) : v.text});
// The class of a prepared value that can be equal to another one: its prepared form, or its DER when it has no text or is
// PROHIBITED, since two values with identical DER are equal, whatever their characters. Null for a LEGACY value.
const classOf = v => v.text === LEGACY ? null : v.text === null || v.form === PROHIBITED ? `der ${textKey(v.der.toString('latin1'))}` : `text ${textKey(v.form)}`;
const countBy = (list, key) => list.reduce((counts, v) => counts.set(key(v), (counts.get(key(v)) ?? 0) + 1), new Map());
const byType = list => {
  const groups = new Map();
  for (const v of list) {
    if (!groups.has(v.type)) groups.set(v.type, []);
    groups.get(v.type).push(v);
  }
  return groups;
};
// The values of one type on the two sides, equally many, paired one to one: EQUAL when every value can have an equal one, UNEQUAL
// when there is no pairing even through the pairs not proven unequal, else OPEN. A LEGACY value is open against every value; a
// PROHIBITED one against every value with a text, unless both have identical DER; other values of different classes are
// unequal. So equal classes are paired first; then the rest without a text needs LEGACY values of the other side, and it and the
// rest of the ordinary values together its LEGACY and PROHIBITED ones.
function groupOutcome(xs, ys) {
  const kind = v => v.text === LEGACY ? LEGACY : v.text === null ? 'NO_TEXT' : v.form === PROHIBITED ? PROHIBITED : 'TEXT';
  const [cx, cy] = [xs, ys].map(list => countBy(list, classOf)), [kx, ky] = [xs, ys].map(list => countBy(list, kind));
  if (!kx.has(LEGACY) && !ky.has(LEGACY) && cx.size === cy.size && [...cx].every(([key, n]) => cy.get(key) === n)) return 'EQUAL';
  const left = (list, other) => {
    const spare = new Map(other), rest = {NO_TEXT: 0, TEXT: 0};
    for (const v of list) {
      const k = kind(v), key = classOf(v), n = spare.get(key) ?? 0;
      if (k === LEGACY || k === PROHIBITED) continue;
      if (n) spare.set(key, n - 1); else rest[k]++;
    }
    return rest;
  };
  const fits = (rest, counts) => {
    const legacy = counts.get(LEGACY) ?? 0;
    return rest.NO_TEXT <= legacy && rest.NO_TEXT + rest.TEXT <= legacy + (counts.get(PROHIBITED) ?? 0);
  };
  return fits(left(xs, cy), ky) && fits(left(ys, cx), kx) ? 'OPEN' : 'UNEQUAL';
}
// One RDN against another (RFC 5280 section 7.1): the attributes are matched one to one within each type, whatever
// their order. UNEQUAL when the attribute types or the number of values of a type differ (both checked before any value
// is compared, so the work is bounded by the other side's size), or when a type has no pairing even through the pairs
// not proven unequal; EQUAL when each type has a pairing of equal values; otherwise LEGACY when a value of either RDN
// cannot be converted, else PROHIBITED. legacy: a value of either RDN cannot be converted (checked first).
function rdnOutcome(a, b) {
  const x = attributes(a), y = attributes(b);
  const legacy = [...x, ...y].some(v => v.text === LEGACY);
  const gx = byType(x), gy = byType(y);
  if (gx.size !== gy.size || [...gx].some(([type, list]) => gy.get(type)?.length !== list.length)) return {outcome: 'UNEQUAL', legacy};
  let open = false;
  for (const [type, list] of gx) {
    const outcome = groupOutcome(list.map(prepared), gy.get(type).map(prepared));
    if (outcome === 'UNEQUAL') return {outcome, legacy};
    if (outcome === 'OPEN') open = true;
  }
  return {outcome: open ? (legacy ? LEGACY : PROHIBITED) : 'EQUAL', legacy};
}
// RDN sequences x and y compared in order: EQUAL, UNEQUAL or INCOMPARABLE.
// legacyUnequal: an RDN holding a value that cannot be converted does not stop the comparison, so that a
// later RDN may prove the names unequal (used where the names were compared as DER before, crl-der.mjs
// and ocsp-der.mjs). Without it the comparison stops at that RDN with INCOMPARABLE.
function rdnsOutcome(x, y, {legacyUnequal = false} = {}) {
  if (x.length !== y.length) return 'UNEQUAL';
  let open = false;
  for (let i = 0; i < x.length; i++) {
    const {outcome, legacy} = rdnOutcome(x[i], y[i]);
    if (legacy && !legacyUnequal) return 'INCOMPARABLE';
    if (outcome === 'UNEQUAL') return 'UNEQUAL';
    if (outcome !== 'EQUAL') open = true;
  }
  return open ? 'INCOMPARABLE' : 'EQUAL';
}
const rdnList = nameDer => rdnsOf(nameDer).map(r => raw(r));
// Whole directoryName comparison: EQUAL, UNEQUAL or INCOMPARABLE (RFC 5280 sections 6.3.3 and 7.1).
export function compareDirectoryNames(a, b, options) {
  return rdnsOutcome(rdnList(a), rdnList(b), options);
}
// Whole directoryName equality; a pair that cannot be compared is refused with formCode.
export function sameDirectoryName(a, b, formCode) {
  const outcome = compareDirectoryNames(a, b);
  if (outcome === 'INCOMPARABLE') bad(formCode);
  return outcome === 'EQUAL';
}

const lower = b => b.toString('latin1').toLowerCase();
const hostWithin = (host, base) => base.startsWith('.') ? host.endsWith(base) : host === base;
// The host of a URI (RFC 3986 section 3.2) after its userinfo, whole: an authority with an "@" is never read without its userinfo,
// so an IP literal, an empty host, a second "@", a port that is no number or a percent-encoded octet gives no host.
const URI_HOST = /^[a-z][a-z0-9+.-]*:\/\/(?:[^@/?#]*@)?([^:/?#[\]@%]+)(?=(?::[0-9]*)?(?:[/?#]|$))/i;

// The bases and names of forms rfc822Name, dNSName and uniformResourceIdentifier are IA5Strings (RFC 5280 section 4.2.1.6),
// and so is the emailAddress attribute (RFC 5280 Appendix A.1): an octet above 0x7f is DER_MALFORMED (der.mjs sevenBit).
const IA5_FORMS = new Set([0x81, 0x82, 0x86]);
// The preferred name syntax (RFC 5280 section 4.2.1.6, RFC 1034 section 3.5) as far as it is checked here, of a dNSName, the
// domain of an rfc822Name and the host of a URI: no control octet (00 to 1f, 7f), no trailing dot and no empty label. A base
// may start with one dot. Other printable octets (an underscore, a "*") and single labels are not refused.
const CONTROL = /[\x00-\x1f\x7f]/;
function hostFault(text, base) {
  const host = base && text.startsWith('.') ? text.slice(1) : text;
  if (CONTROL.test(host)) return true;
  const labels = host.split('.');
  // A trailing dot: an empty last label (also the empty value).
  if (labels.at(-1) === '') return true;
  // An empty label before it: a leading dot or two dots in a row.
  return labels.slice(0, -1).includes('');
}
// An IPv4address of RFC 3986 section 3.2.2: four dec-octets.
const DEC_OCTET = '(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])';
const IPV4 = new RegExp(`^${DEC_OCTET}(?:\\.${DEC_OCTET}){3}$`);
// The domain of an rfc822Name, or null without "@": such a value is compared as a domain and has only the seven-bit check.
const mailDomain = text => text.includes('@') ? text.slice(text.lastIndexOf('@') + 1) : null;
// Whether a name of a constrained form is outside that syntax. The local part of an rfc822Name is not checked, nor a URI
// whose host cannot be read (refused when it is compared). A URI host must not be an IPv4address; an IP literal has no host
// here.
function nameFault(name) {
  const text = name.value.toString('latin1');
  switch (name.tag) {
    case 0x82: return hostFault(text, false);
    case 0x81: {
      const domain = mailDomain(text);
      return domain !== null && hostFault(domain, false);
    }
    case 0x86: {
      const match = URI_HOST.exec(text);
      return match !== null && (hostFault(match[1], false) || IPV4.test(match[1]));
    }
  }
  return false;
}
// Whether a base is outside that syntax: a host or domain that may start with one dot, the domain of a mailbox, and for a
// URI a host that is not an IPv4address (RFC 5280 section 4.2.1.10 constrains a URI by its host as a domain).
function baseFault(base) {
  const text = base.value.toString('latin1');
  switch (base.tag) {
    case 0x82: return hostFault(text, true);
    case 0x81: {
      const domain = mailDomain(text);
      return domain === null ? hostFault(text, true) : hostFault(domain, false);
    }
    case 0x86: return hostFault(text, true) || IPV4.test(text);
  }
  return false;
}

// An empty base (length zero) of an IA5String form. RFC 5280 section 4.2.1.10: a dNSName satisfies a constraint when zero or
// more labels can be added to its left, so an empty excluded dNSName base excludes every dNSName; an empty excluded rfc822Name or
// URI base is read the same way here (the RFC does not define them; a stricter rule of this component). An empty permitted base
// is compared as written. A base "." is not empty: it is an empty label (baseFault).
const emptyBase = base => IA5_FORMS.has(base.tag) && base.value.length === 0;
// An excluded base that matches no name except one written identically (RFC 5280 section 4.2.1.10 compares a dNSName, and a URI
// by its host, label by label, and an rfc822Name base starting with "@" is neither a mailbox nor a domain): a dNSName or URI base
// with a printable octet other than a letter, digit, hyphen, underscore, dot or asterisk, or an rfc822Name base starting with "@".
// A permitted base written so is compared as written: matching nothing there can only refuse.
const OUTSIDE_HOST = /[^A-Za-z0-9._*\x00-\x1f\x7f-]/;
function neverMatches(base) {
  // A base of an unsupported form has no value here; it is a name form fault of its own (nameConstraints).
  if (base.unsupported) return false;
  const text = base.value.toString('latin1');
  return base.tag === 0x81 ? text.startsWith('@') : [0x82, 0x86].includes(base.tag) && OUTSIDE_HOST.test(text);
}

// true, false, or INCOMPARABLE for a directoryName that cannot be compared with the subtree. permitted: the base is of the
// permitted subtrees.
function within(name, base, formCode, permitted) {
  switch (base.tag) {
    case 0xa4: {
      if (base.value.length > name.value.length) return false;
      const outcome = rdnsOutcome(base.value, name.value.slice(0, base.value.length));
      return outcome === 'INCOMPARABLE' ? outcome : outcome === 'EQUAL';
    }
    case 0x82: {
      const host = lower(name.value), b = lower(base.value);
      return host === b || host.endsWith('.' + b.replace(/^\./, ''));
    }
    case 0x81: {
      const mail = lower(name.value), b = lower(base.value);
      if (b.includes('@')) {
        // A mailbox: an rfc822Name of the subjectAltName matches a permitted one with its local part exactly and its domain
        // without ASCII case (RFC 9549 section 2.5); against an excluded one, and for the subject emailAddress (RFC 5280
        // section 4.1.2.6), the whole address matches without ASCII case.
        if (!permitted || name.subject) return mail === b;
        const text = name.value.toString('latin1'), written = base.value.toString('latin1');
        const at = text.lastIndexOf('@'), baseAt = written.lastIndexOf('@');
        return at >= 0 && text.slice(0, at) === written.slice(0, baseAt) && mail.slice(at + 1) === b.slice(baseAt + 1);
      }
      return hostWithin(mail.slice(mail.lastIndexOf('@') + 1), b);
    }
    // Only a URI with a host is compared (nameConstraints).
    case 0x86: return hostWithin(URI_HOST.exec(name.value.toString('latin1'))[1].toLowerCase(), lower(base.value));
    case 0x87: {
      const half = base.value.length / 2;
      if (name.value.length !== half) return false;
      for (let i = 0; i < half; i++) if ((name.value[i] & base.value[half + i]) !== (base.value[i] & base.value[half + i])) return false;
      return true;
    }
  }
  return false;
}

// The seven-bit check of a base or name: refused, or with a hold (nameConstraints) marked in hold.malformed.
const checkSevenBit = (bytes, hold) => {
  if (!hold) sevenBit(bytes);
  else if (bytes.some(byte => byte > 0x7f)) hold.malformed = true;
};
// Whether a base or name has a tag of GeneralName; any other is refused, or marked in the same way.
const checkTag = (tag, hold) => {
  if (GENERAL_NAME_TAGS.has(tag)) return true;
  if (!hold) bad('DER_MALFORMED');
  hold.malformed = true;
  return false;
};

function subtrees(node, hold = null) {
  const list = children(node);
  // GeneralSubtrees has at least one member (section 4.2.1.10).
  if (!list.length) bad('DER_MALFORMED');
  return list.map(tree => {
    const fields = childrenOfAnyTag(expect(tree, 0x30));
    // minimum must be absent (0) and maximum absent (section 4.2.1.10).
    if (fields.length !== 1) bad('DER_MALFORMED');
    const base = fields[0];
    if (!checkTag(base.tag, hold)) return {tag: base.tag, malformed: true};
    if (!SUPPORTED.has(base.tag)) return {tag: base.tag, unsupported: true};
    if (base.tag === 0x87 && ![8, 32].includes(content(base).length)) bad('DER_MALFORMED');
    if (base.tag === 0xa4) return {tag: 0xa4, value: rdnsOf(content(base)).map(r => raw(r))};
    // Every base of an IA5String form is checked, whether or not the certificate has a name of its form.
    if (IA5_FORMS.has(base.tag)) checkSevenBit(content(base), hold);
    const value = {tag: base.tag, value: Buffer.from(content(base))};
    return {...value, fault: !emptyBase(value) && baseFault(value)};
  });
}

// A name of a form some subtree constrains must fall within a permitted subtree of that form, if
// any, and within no excluded one. A constraint of an unsupported form matters only when the
// certificate has a name of that form (section 4.2.1.10).
// Before any comparison, every base and every name of the subjectAltName, of a constrained form or not, has the tag check
// (GENERAL_NAME_TAGS), and every base of an IA5String form and every name of such a form that a subtree constrains (the
// subject emailAddress included, whatever its string type) has the seven-bit check; of a name of a form no subtree constrains
// only the tag, and the outer form of a directoryName, is read. The names are then compared with the bases as written. A base or a name outside the name syntax (baseFault,
// nameFault) refuses only a link this comparison accepts, with formCode; such a base refuses it whether or not the
// certificate has a name of its form. An empty excluded base (emptyBase) is no such base: it covers every name of its form
// (`<ROLE>_NAME_CONSTRAINTS`) and refuses nothing else. An excluded base that never matches (neverMatches) refuses with formCode
// a link this comparison accepts, only when the certificate has a name of its form. A URI without a host cannot be compared:
// the other URI names are compared first, and a violation they prove decides; otherwise it refuses with formCode.
// deferForm: a directoryName that cannot be compared is returned as formCode (null otherwise) instead of refused, so that the
// caller can finish its other checks first. A link that only an empty excluded base violates, or that has only a fault of the
// name syntax, a base that never matches, an octet above 0x7f or a tag of no GeneralName, is then not refused either: `<ROLE>_NAME_CONSTRAINTS` is
// returned (held), unless formCode is. The archive TSA status step uses this form: there a delegate with such a fault is still read, and
// one beside a clean certificate of the same key takes no part.
// holdForm (the entries that read the record after the link: ordinary and MTC status, TSA retirement, the status history): a
// fault is not refused but passed to holdForm and the comparison goes on, so that the caller reports it after its revocation
// step. An octet above 0x7f or a tag of no GeneralName is passed as DER_MALFORMED, before any name form code; a base or name outside the name syntax, an
// excluded base that never matches and a directoryName that cannot be compared as formCode; a URI without a host and a name of
// an unsupported form are skipped and passed as formCode, so a violation another name proves still refuses. A violation refuses
// as without holdForm: with DER_MALFORMED when such an octet or tag was seen (for a RESPONDER passed to holdForm first), else with
// `<ROLE>_NAME_CONSTRAINTS`.
function nameConstraints(issuer, cert, role, deferForm = false, holdForm = null) {
  const hold = holdForm ? {malformed: false} : null, marks = hold ?? (deferForm ? {malformed: false} : null);
  const extension = issuer.extensions.get(OID.nameConstraints);
  if (!extension) return null;
  let permitted = [], excluded = [];
  const fields = children(one(extension.value, 0x30));
  if (!fields.length || fields.length > 2) bad('DER_MALFORMED');
  for (const f of fields) {
    if (f.tag === 0xa0 && !permitted.length && !excluded.length) permitted = subtrees(f, marks);
    else if (f.tag === 0xa1 && !excluded.length) excluded = subtrees(f, marks);
    else bad('DER_MALFORMED');
  }
  // A base with a tag of no GeneralName is compared with nothing.
  [permitted, excluded] = [permitted, excluded].map(list => list.filter(b => !b.malformed));
  const formCode = `${role}_NAME_FORM_UNSUPPORTED`;
  // A name proven within an excluded subtree, or proven outside every permitted subtree of its form, is
  // refused whatever the order of the names and subtrees; one proven-equal permitted subtree is enough. Only
  // without such a proof does a directoryName that cannot be compared refuse the link with formCode.
  const list = names(cert).filter(name => checkTag(name.tag, marks));
  const constrained = name => [...permitted, ...excluded].some(b => b.tag === name.tag);
  for (const name of list) if (IA5_FORMS.has(name.tag) && constrained(name)) checkSevenBit(name.value, marks);
  let open = false, held = false, skipped = false, fault = [...permitted, ...excluded].some(b => b.fault);
  const violation = `${role}_NAME_CONSTRAINTS`;
  // The entry learns of the octet or tag in a delegate's link too, so that a violation beside it gives no better result than it alone.
  const refuse = () => {
    if (hold?.malformed && role === 'RESPONDER') holdForm('DER_MALFORMED');
    bad(hold?.malformed ? 'DER_MALFORMED' : violation);
  };
  const hasHost = name => URI_HOST.test(name.value.toString('latin1'));
  const compare = name => {
    if (nameFault(name)) fault = true;
    const own = excluded.filter(b => b.tag === name.tag);
    const out = own.filter(b => !emptyBase(b)).map(b => within(name, b, formCode, false));
    if (out.includes(true)) refuse();
    if (own.some(emptyBase)) {
      if (!deferForm) refuse();
      held = true;
    }
    if (out.includes('INCOMPARABLE')) open = true;
    const scoped = permitted.filter(b => b.tag === name.tag).map(b => within(name, b, formCode, true));
    if (scoped.length && !scoped.includes(true)) {
      if (!scoped.includes('INCOMPARABLE')) refuse();
      open = true;
    }
  };
  for (const name of list) {
    const relevant = [...permitted, ...excluded].filter(b => b.tag === name.tag);
    if (!relevant.length) continue;
    const unread = !SUPPORTED.has(name.tag) || relevant.some(b => b.unsupported) || (name.tag === 0x86 && !hasHost(name));
    if (unread && hold) { skipped = true; continue; }
    if (!SUPPORTED.has(name.tag) || relevant.some(b => b.unsupported)) bad(formCode);
    if (name.tag === 0x86 && !hasHost(name)) {
      for (const other of list) if (other.tag === 0x86 && hasHost(other)) compare(other);
      bad(formCode);
    }
    compare(name);
  }
  if (excluded.some(b => neverMatches(b) && list.some(name => name.tag === b.tag))) fault = true;
  if (hold) {
    if (hold.malformed) holdForm('DER_MALFORMED');
    if (fault || open || skipped) holdForm(formCode);
    return null;
  }
  if ((fault || open) && !deferForm) bad(formCode);
  return open ? formCode : held || fault || marks?.malformed ? violation : null;
}

// The issued certificate's own policy extensions, which do not depend on the anchor; also the
// section 6 signer's at every level.
export function subjectPolicies(cert, role) {
  policyMappings(cert);
  // Section 6.1.3 for the one certificate with valid_policy_tree {anyPolicy}: the tree is empty
  // only without certificatePolicies (anyPolicy is not inhibited, so it is acceptable). Wrap-up
  // (section 6.1.5): explicit_policy 2 - 1 = 1, set to 0 by the certificate's own
  // requireExplicitPolicy 0; an empty tree with explicit_policy 0 fails.
  const policies = certificatePolicies(cert);
  const own = policyConstraints(cert);
  if (own?.requireExplicitPolicy === 0 && policies === null) bad(`${role}_POLICY_REQUIRED`);
}

// The link issuer -> cert, with role the code prefix of the issued certificate. deferNameForm: as deferForm of nameConstraints;
// the deferred or held code, or null, is returned after the other link checks. holdForm: as holdForm of nameConstraints.
export function pinnedLink(issuer, cert, role, {deferNameForm = false, holdForm = null} = {}) {
  policyMappings(issuer);
  // The anchor's policy constraints: structure only.
  policyConstraints(issuer);
  inhibitAnyPolicy(issuer);
  const nameForm = nameConstraints(issuer, cert, role, deferNameForm, holdForm);
  subjectPolicies(cert, role);
  return nameForm;
}
