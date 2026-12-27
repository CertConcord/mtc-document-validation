import {DerError, children, content, expect, one, oid, raw, smallInteger} from './der.mjs';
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
const rdnsOf = nameDer => children(one(nameDer, 0x30));
function names(cert) {
  const result = [];
  const rdns = rdnsOf(cert.subject);
  if (rdns.length) result.push({tag: 0xa4, value: rdns.map(r => raw(r))});
  for (const rdn of rdns) for (const atv of children(rdn)) {
    const [type, value] = children(atv);
    if (oid(type) === OID.emailAddress) result.push({tag: 0x81, value: Buffer.from(content(value))});
  }
  const san = cert.extensions.get(OID.subjectAltName);
  if (san) for (const name of children(one(san.value, 0x30)))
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
// - A value whose preparation meets a prohibited code point (RFC 4518 section 2.4) cannot be compared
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
const codePoints = text => [...text].map(ch => ch.codePointAt(0));
// Steps 2 to 6 of RFC 4518 section 2 for a stored value, or PROHIBITED.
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
  const list = codePoints(String.fromCodePoint(...mapped).normalize('NFKC'));
  if (list.some(c => FORBIDDEN.has(c))) return PROHIBITED;
  // Step 5 (bidi) has nothing to check for stored values. Step 6, section 2.6.1: a space is U+0020 not
  // followed by a combining mark of Appendix A; leading and trailing spaces go, an inner run becomes two,
  // and the result starts and ends with one space (a value of spaces only is two).
  const isSpace = list.map((c, i) => c === 0x20 && !COMBINING.has(list[i + 1]));
  if (isSpace.every(Boolean)) return '  ';
  let out = ' ', run = false;
  for (let i = isSpace.indexOf(false); i <= isSpace.lastIndexOf(false); i++) {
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
      return units.some(surrogate) ? PROHIBITED : String.fromCharCode(...units);
    }
    case 0x1c: {
      if (b.length % 4) return LEGACY;
      const points = [];
      for (let i = 0; i < b.length; i += 4) points.push(b.readUInt32BE(i));
      if (points.some(p => p > 0x10ffff)) return LEGACY;
      return points.some(surrogate) ? PROHIBITED : String.fromCodePoint(...points);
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
// One prepared attribute value against another: EQUAL, UNEQUAL, PROHIBITED or LEGACY.
function valueOutcome(x, y) {
  if (x.text === LEGACY || y.text === LEGACY) return LEGACY;
  if (x.text === null || y.text === null) return x.text === null && y.text === null && x.der.equals(y.der) ? 'EQUAL' : 'UNEQUAL';
  // Two values with identical DER are equal, whatever their characters.
  if (x.der.equals(y.der)) return 'EQUAL';
  if (x.form === PROHIBITED || y.form === PROHIBITED) return PROHIBITED;
  return x.form === y.form ? 'EQUAL' : 'UNEQUAL';
}
const byType = list => {
  const groups = new Map();
  for (const v of list) {
    if (!groups.has(v.type)) groups.set(v.type, []);
    groups.get(v.type).push(v);
  }
  return groups;
};
// Whether the n values of one group can be paired one to one through allowed pairs: a bipartite matching grown by
// augmenting paths, at most n * n pair lookups for each value.
function perfectMatching(n, allowed) {
  const owner = new Array(n).fill(-1);
  const augment = (i, seen) => {
    for (let j = 0; j < n; j++) {
      if (seen[j] || !allowed(i, j)) continue;
      seen[j] = true;
      if (owner[j] < 0 || augment(owner[j], seen)) { owner[j] = i; return true; }
    }
    return false;
  };
  for (let i = 0; i < n; i++) if (!augment(i, new Array(n).fill(false))) return false;
  return true;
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
    const xs = list.map(prepared), ys = gy.get(type).map(prepared);
    const pair = xs.map(v => ys.map(w => valueOutcome(v, w)));
    if (!perfectMatching(xs.length, (i, j) => pair[i][j] !== 'UNEQUAL')) return {outcome: 'UNEQUAL', legacy};
    if (!perfectMatching(xs.length, (i, j) => pair[i][j] === 'EQUAL')) open = true;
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
// true, false, or INCOMPARABLE for a directoryName that cannot be compared with the subtree.
function within(name, base, formCode) {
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
      if (b.includes('@')) return mail === b;
      return hostWithin(mail.slice(mail.lastIndexOf('@') + 1), b);
    }
    case 0x86: {
      const match = /^[a-z][a-z0-9+.-]*:\/\/(?:[^@/?#]*@)?([^:/?#[\]]+)/i.exec(name.value.toString('latin1'));
      if (!match) bad(formCode);
      return hostWithin(match[1].toLowerCase(), lower(base.value));
    }
    case 0x87: {
      const half = base.value.length / 2;
      if (name.value.length !== half) return false;
      for (let i = 0; i < half; i++) if ((name.value[i] & base.value[half + i]) !== (base.value[i] & base.value[half + i])) return false;
      return true;
    }
  }
  return false;
}

function subtrees(node) {
  return children(node).map(tree => {
    const fields = children(expect(tree, 0x30));
    // minimum must be absent (0) and maximum absent (section 4.2.1.10).
    if (fields.length !== 1) bad('DER_MALFORMED');
    const base = fields[0];
    if (!SUPPORTED.has(base.tag)) return {tag: base.tag, unsupported: true};
    if (base.tag === 0x87 && ![8, 32].includes(content(base).length)) bad('DER_MALFORMED');
    return base.tag === 0xa4 ? {tag: 0xa4, value: rdnsOf(content(base)).map(r => raw(r))}
      : {tag: base.tag, value: Buffer.from(content(base))};
  });
}

// A name of a form some subtree constrains must fall within a permitted subtree of that form, if
// any, and within no excluded one. A constraint of an unsupported form matters only when the
// certificate has a name of that form (section 4.2.1.10).
// deferForm: a directoryName that cannot be compared is returned as formCode (null otherwise) instead of refused, so that the
// caller can finish its other checks first.
function nameConstraints(issuer, cert, role, deferForm = false) {
  const extension = issuer.extensions.get(OID.nameConstraints);
  if (!extension) return null;
  let permitted = [], excluded = [];
  const fields = children(one(extension.value, 0x30));
  if (!fields.length || fields.length > 2) bad('DER_MALFORMED');
  for (const f of fields) {
    if (f.tag === 0xa0 && !permitted.length && !excluded.length) permitted = subtrees(f);
    else if (f.tag === 0xa1 && !excluded.length) excluded = subtrees(f);
    else bad('DER_MALFORMED');
  }
  const formCode = `${role}_NAME_FORM_UNSUPPORTED`;
  // A name proven within an excluded subtree, or proven outside every permitted subtree of its form, is
  // refused whatever the order of the names and subtrees; one proven-equal permitted subtree is enough. Only
  // without such a proof does a directoryName that cannot be compared refuse the link with formCode.
  let open = false;
  for (const name of names(cert)) {
    const relevant = [...permitted, ...excluded].filter(b => b.tag === name.tag);
    if (!relevant.length) continue;
    if (!SUPPORTED.has(name.tag) || relevant.some(b => b.unsupported)) bad(formCode);
    const out = excluded.filter(b => b.tag === name.tag).map(b => within(name, b, formCode));
    if (out.includes(true)) bad(`${role}_NAME_CONSTRAINTS`);
    if (out.includes('INCOMPARABLE')) open = true;
    const scoped = permitted.filter(b => b.tag === name.tag).map(b => within(name, b, formCode));
    if (scoped.length && !scoped.includes(true)) {
      if (!scoped.includes('INCOMPARABLE')) bad(`${role}_NAME_CONSTRAINTS`);
      open = true;
    }
  }
  if (open && !deferForm) bad(formCode);
  return open ? formCode : null;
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
// the deferred code, or null, is returned after the other link checks.
export function pinnedLink(issuer, cert, role, {deferNameForm = false} = {}) {
  policyMappings(issuer);
  // The anchor's policy constraints: structure only.
  policyConstraints(issuer);
  inhibitAnyPolicy(issuer);
  const nameForm = nameConstraints(issuer, cert, role, deferNameForm);
  subjectPolicies(cert, role);
  return nameForm;
}
