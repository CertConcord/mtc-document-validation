import {DerError, children, content, expect, one, oid, raw, smallInteger} from './der.mjs';

// Section 4.1 (draft-59): each pinned link of this draft, an issuer the policy fixes by SHA-256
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
// (draft-62).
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
// types with matching values. A directory string is converted to Unicode, normalized (NFKC), case
// folded, trimmed and its internal white space collapsed (RFC 4518, as OpenSSL canonicalizes);
// any other value is compared as its DER. A string that cannot be converted, such as a
// TeletexString outside ASCII, cannot be shown to match or differ.
const ascii = (b, formCode) => { if (b.some(x => x > 0x7f)) bad(formCode); return b.toString('latin1'); };
function directoryString(node, formCode) {
  const b = Buffer.from(content(node));
  let text;
  switch (node.tag) {
    case 0x0c:
      try { text = new TextDecoder('utf-8', {fatal: true}).decode(b); } catch { bad(formCode); }
      break;
    case 0x12: case 0x13: case 0x16: case 0x1a: case 0x14: text = ascii(b, formCode); break;
    case 0x1e: {
      if (b.length % 2) bad(formCode);
      const swapped = Buffer.from(b); swapped.swap16(); text = swapped.toString('utf16le');
      break;
    }
    case 0x1c: {
      if (b.length % 4) bad(formCode);
      const points = [];
      for (let i = 0; i < b.length; i += 4) points.push(b.readUInt32BE(i));
      try { text = String.fromCodePoint(...points); } catch { bad(formCode); }
      break;
    }
    default: return null;
  }
  return text.normalize('NFKC').toLowerCase().trim().replace(/\s+/g, ' ');
}
function canonicalRdn(rdn, formCode) {
  return children(one(rdn, 0x31)).map(atv => {
    const [type, value] = children(expect(atv, 0x30));
    const text = directoryString(value, formCode);
    return `${oid(type)}=${text === null ? 'der:' + Buffer.from(raw(value)).toString('hex') : 'str:' + text}`;
  }).sort();
}
const sameRdn = (a, b, formCode) => {
  const x = canonicalRdn(a, formCode), y = canonicalRdn(b, formCode);
  return x.length === y.length && x.every((v, i) => v === y[i]);
};

// Whole directoryName equality under the same comparison, RDN by RDN in order (the cRLIssuer and
// certificateIssuer names of an indirect CRL, RFC 5280 sections 6.3.3 and 7.1).
export function sameDirectoryName(a, b, formCode) {
  const x = rdnsOf(a).map(r => raw(r)), y = rdnsOf(b).map(r => raw(r));
  return x.length === y.length && x.every((rdn, i) => sameRdn(rdn, y[i], formCode));
}

const lower = b => b.toString('latin1').toLowerCase();
const hostWithin = (host, base) => base.startsWith('.') ? host.endsWith(base) : host === base;
function within(name, base, formCode) {
  switch (base.tag) {
    case 0xa4: return base.value.length <= name.value.length && base.value.every((rdn, i) => sameRdn(rdn, name.value[i], formCode));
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
function nameConstraints(issuer, cert, role) {
  const extension = issuer.extensions.get(OID.nameConstraints);
  if (!extension) return;
  let permitted = [], excluded = [];
  const fields = children(one(extension.value, 0x30));
  if (!fields.length || fields.length > 2) bad('DER_MALFORMED');
  for (const f of fields) {
    if (f.tag === 0xa0 && !permitted.length && !excluded.length) permitted = subtrees(f);
    else if (f.tag === 0xa1 && !excluded.length) excluded = subtrees(f);
    else bad('DER_MALFORMED');
  }
  const formCode = `${role}_NAME_FORM_UNSUPPORTED`;
  for (const name of names(cert)) {
    const relevant = [...permitted, ...excluded].filter(b => b.tag === name.tag);
    if (!relevant.length) continue;
    if (!SUPPORTED.has(name.tag) || relevant.some(b => b.unsupported)) bad(formCode);
    if (excluded.some(b => b.tag === name.tag && within(name, b, formCode))) bad(`${role}_NAME_CONSTRAINTS`);
    const scoped = permitted.filter(b => b.tag === name.tag);
    if (scoped.length && !scoped.some(b => within(name, b, formCode))) bad(`${role}_NAME_CONSTRAINTS`);
  }
}

// The issued certificate's own policy extensions, which do not depend on the anchor; also the
// section 6 signer's at every level (draft-62).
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

// The link issuer -> cert, with role the code prefix of the issued certificate.
export function pinnedLink(issuer, cert, role) {
  policyMappings(issuer);
  // The anchor's policy constraints: structure only.
  policyConstraints(issuer);
  inhibitAnyPolicy(issuer);
  nameConstraints(issuer, cert, role);
  subjectPolicies(cert, role);
}
