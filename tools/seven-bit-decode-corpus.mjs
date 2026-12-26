// Writes vectors/raw-seven-bit-decode.json: the seven-bit decode corpus for DER times and URIs (profile section P1.2.20).
// Every object is built here, with one content octet of a time or a URI set above 0x7f (or to 0x7f / 0x80), and signed after
// the change, so every signature verifies over the faulty bytes. Each faulty row has a legal control built the same way
// without the fault. The rows run through the status entry (CRL and OCSP, direct and delegated), the status history, the
// timestamp entry, TSA retirement, the archive TSA status step, an evidence record and the MTC status entry (OCSP, and CRL
// with negativeEvidence). Every signature is ML-DSA-87; every key is a fresh in-memory key and is discarded, and only public
// objects are written. Each expected result is the result of this reference at the commit that added the corpus, computed
// below and written once; the corpus is generated once and frozen.
// Usage: node tools/seven-bit-decode-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {assessRawMtcIssuance} from '../reference/raw-mtc-issuance.mjs';
import {results} from '../reference/seven-bit-decode-run.mjs';

const OUTPUT = process.argv[2] ?? new URL('../vectors/raw-seven-bit-decode.json', import.meta.url);

// DER
const cat = (...parts) => Buffer.concat(parts);
const hex = value => Buffer.from(value, 'hex');
const tlv = (tag, ...parts) => {
  const value = cat(...parts), size = [];
  for (let n = value.length; n > 0; n = Math.floor(n / 256)) size.unshift(n & 255);
  return cat(Buffer.from(value.length < 128 ? [tag, value.length] : [tag, 128 | size.length, ...size]), value);
};
const seq = (...parts) => tlv(0x30, ...parts);
const set = (...parts) => tlv(0x31, ...[...parts].sort(Buffer.compare));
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
const enumerated = value => tlv(0x0a, Buffer.from([value]));
const digest = (algorithm, ...parts) => createHash(algorithm).update(cat(...parts)).digest();
const sha256 = (...parts) => digest('sha256', ...parts), sha512 = (...parts) => digest('sha512', ...parts);
const sha1 = (...parts) => digest('sha1', ...parts);
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1')), SHA512 = seq(oid('2.16.840.1.101.3.4.2.3'));

// RFC 9881: ML-DSA-87 without parameters; the public key has 2592 bytes.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// The fault. at: 'first', 'last', 'mid' (a digit in the middle of a time; the last '/' of a URI), 'dot' (the fraction dot of
// a genTime) or an index; v: the octet written there, or absent to set bit 7 of the octet that is there.
const M = {first: {at: 'first'}, mid: {at: 'mid'}, last: {at: 'last'}, dot: {at: 'dot'}, x7f: {at: 'mid', v: 0x7f}, x80: {at: 'mid', v: 0x80}};
const place = (text, at) => at === 'first' ? 0 : at === 'last' ? text.length - 1 : at === 'dot' ? text.indexOf('.')
  : at === 'mid' ? (text.startsWith('http') ? text.lastIndexOf('/') : text.length >= 15 ? 7 : 5) : at;
const bytesOf = (text, m) => {
  const b = Buffer.from(text, 'latin1');
  if (m) { const i = place(text, m.at); b[i] = m.v ?? (b[i] | 0x80); }
  return b;
};
const gText = s => `${new Date(s * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const gt = (s, m) => tlv(0x18, bytesOf(gText(s), m));
const ut = (s, m) => tlv(0x17, bytesOf(gText(s).slice(2), m));
const u = (text, m) => tlv(0x86, bytesOf(text, m));

// Names and extensions
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const BC_EE = extension('2.5.29.19', hex('3000'));
const CA_EXT = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const SIGNS = keyUsage(0x80, 7);
const OCSP_SIGNING = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false);
const TIME_STAMPING = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')));
const fullName = uris => tlv(0xa0, tlv(0xa0, ...uris));
// points: [{uris: [0x86 TLV...], reasons: ReasonFlags content (unused octet first)}]
const points = list => seq(...list.map(p => seq(fullName(p.uris), ...(p.reasons ? [tlv(0x81, p.reasons)] : []))));
const cdpExt = list => extension('2.5.29.31', points(list), false);
const freshExt = list => extension('2.5.29.46', points(list), false);
const idpExt = (uris, reasons) => extension('2.5.29.28', seq(fullName(uris), ...(reasons ? [tlv(0x83, reasons)] : [])));
// ReasonFlags: r1 = keyCompromise, cACompromise, affiliationChanged, superseded; r2 = cessationOfOperation, certificateHold,
// privilegeWithdrawn, aACompromise. Together every reason.
const REASONS_1 = hex('0378'), REASONS_2 = hex('070780');
// toBeRevoked (2.5.29.58): one group of the CRL issuer announcing serial 9998 at `at` (a GeneralizedTime). revokedGroups
// (2.5.29.59): one group of the CRL issuer with invalidityDate [2] `inv` and the serial range [9998, 10000). Neither names a
// target of this corpus; the fault is in the middle of that time.
const tbrExt = (at, m) => extension('2.5.29.58', seq(seq(gt(at, m), tlv(0xa0, integer(9998)))), false);
const rgExt = (inv, m) => extension('2.5.29.59', seq(seq(tlv(0x82, bytesOf(gText(inv), m)),
  tlv(0xa3, seq(tlv(0x80, hex('270e')), tlv(0x81, hex('2710')))))), false);

// Certificates
const DAY = 86400, WEEK = 7 * DAY;
const NB0 = Date.UTC(2026, 0, 1) / 1000, NA0 = Date.UTC(2036, 0, 1) / 1000, NA_G = Date.UTC(2060, 0, 1) / 1000;
const PKUP_END = Date.UTC(2035, 0, 1) / 1000;
const VERSION = tlv(0xa0, integer(2));
const certify = ({serial, issuerName, issuerKey, subject, subjectKey, ext, nb = ut(NB0), na = ut(NA0)}) =>
  signed(seq(VERSION, integer(serial), ALGORITHM, issuerName, seq(nb, na), subject, subjectKey.spki, tlv(0xa3, seq(...ext))), issuerKey);
// privateKeyUsagePeriod: notBefore [0] and notAfter [1], GeneralizedTime content; the fault is in notAfter, or with nb in
// notBefore.
const pkup = (m, nb = false) => extension('2.5.29.16', seq(tlv(0x80, bytesOf(gText(NB0), nb ? m : undefined)),
  tlv(0x81, bytesOf(gText(PKUP_END), nb ? undefined : m))), false);

// CRLs. entries: {serial, at, atM, reason, inv, invM}. expired: [seconds, m] for expiredCertsOnCRL. more: further extensions.
const crl = ({iname, ik, thisUpdate, tuM, nextUpdate = thisUpdate + WEEK, nuM, entries = [], idp = null, number = 1,
  delta = null, expired = null, more = []}) => {
  const ents = entries.map(e => {
    const ext = [...(e.reason != null ? [extension('2.5.29.21', enumerated(e.reason), false)] : []),
      ...(e.inv !== undefined ? [extension('2.5.29.24', gt(e.inv, e.invM), false)] : [])];
    return seq(integer(e.serial), gt(e.at, e.atM), ...(ext.length ? [seq(...ext)] : []));
  });
  const ext = [extension('2.5.29.20', integer(number), false), ...(delta !== null ? [extension('2.5.29.27', integer(delta))] : []),
    ...(idp ? [idp] : []), ...(expired ? [extension('2.5.29.60', gt(expired[0], expired[1]), false)] : []), ...more];
  return signed(seq(integer(1), ALGORITHM, iname, gt(thisUpdate, tuM), gt(nextUpdate, nuM), ...(ents.length ? [seq(...ents)] : []),
    tlv(0xa0, seq(...ext))), ik);
};

// OCSP. singles: {serial, status: 'good' | 'revoked', at, atM, reason, thisUpdate, tuM, nuM, inv, invM, cutoff, cutoffM}.
const ocsp = ({signerKey, rid, producedAt, paM, singles, certs = [], caName, caKeyBits}) => {
  const single = s => {
    const certId = seq(SHA256, octets(sha256(caName)), octets(sha256(caKeyBits)), integer(s.serial));
    const status = s.status === 'good' ? hex('8000')
      : tlv(0xa1, gt(s.at, s.atM), ...(s.reason != null ? [tlv(0xa0, enumerated(s.reason))] : []));
    const ext = [...(s.inv !== undefined ? [extension('2.5.29.24', gt(s.inv, s.invM), false)] : []),
      ...(s.cutoff !== undefined ? [extension('1.3.6.1.5.5.7.48.1.6', gt(s.cutoff, s.cutoffM), false)] : [])];
    return seq(certId, status, gt(s.thisUpdate, s.tuM), tlv(0xa0, gt(s.thisUpdate + WEEK, s.nuM)), ...(ext.length ? [tlv(0xa1, seq(...ext))] : []));
  };
  const data = seq(rid, gt(producedAt, paM), seq(...singles.map(single)));
  const basic = seq(data, ALGORITHM, bits(sign(null, data, signerKey.privateKey)), ...(certs.length ? [tlv(0xa0, seq(...certs))] : []));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(basic))));
};

const obj = {};
const put = (id, make) => { if (!(id in obj)) obj[id] = make(); return id; };
const rows = [];
const row = (id, entry, fields) => {
  if (rows.some(r => r.id === `sb-${id}`)) throw new Error(`duplicate row ${id}`);
  rows.push({id: `sb-${id}`, entry, ...fields});
};

// ---------------------------------------------------------------------------------------------------------------------
// Status world: an ordinary CA, its targets, CRLs, OCSP responses (direct and delegated), read by assessRawStatus and the
// status history. Records issued at S, state time S + 600, receipts at S + 1800, knowledge through S + 3600.
const S = 1798000000, STATE = S + 600, RECEIPT = S + 1800, KNOWN = S + 3600;
const URI = 'https://status.example.test/seven-bit.crl', OTHER_URI = 'https://status.example.test/seven-bit-other.crl';
const DELTA_URI = 'https://status.example.test/seven-bit-delta.crl', RESP_URI = 'https://status.example.test/seven-bit-responder.crl';
const cName = name('Seven-bit probe status CA'), cKey = key();
put('issuer', () => certify({serial: 1, issuerName: cName, issuerKey: cKey, subject: cName, subjectKey: cKey, ext: CA_EXT}));
put('issuer-pkup-legal', () => certify({serial: 2, issuerName: cName, issuerKey: cKey, subject: cName, subjectKey: cKey, ext: [...CA_EXT, pkup()]}));
put('issuer-pkup-hi', () => certify({serial: 3, issuerName: cName, issuerKey: cKey, subject: cName, subjectKey: cKey, ext: [...CA_EXT, pkup(M.mid)]}));
put('issuer-pkup-nb-hi', () => certify({serial: 4, issuerName: cName, issuerKey: cKey, subject: cName, subjectKey: cKey, ext: [...CA_EXT, pkup(M.mid, true)]}));
const subjectKey = key();
const serials = {};
let nextSerial = 7001;
const target = (id, {nb, na, cdp = [{uris: [u(URI)]}], fresh = null}) => {
  const serial = nextSerial++;
  serials[id] = serial;
  put(id, () => certify({serial, issuerName: cName, issuerKey: cKey, subject: name(`Seven-bit probe target ${serial}`), subjectKey,
    nb, na, ext: [BC_EE, SIGNS, cdpExt(cdp), ...(fresh ? [freshExt(fresh)] : [])]}));
};
target('t', {});
for (const p of ['mid', 'first', 'last', 'x7f', 'x80']) target(`t-nb-${p}`, {nb: ut(NB0, M[p])});
target('t-na-legal', {na: gt(NA_G)});
target('t-na-mid', {na: gt(NA_G, M.mid)});
for (const p of ['first', 'mid', 'last', 'x7f', 'x80']) {
  target(`t-cdp-bad-${p}`, {cdp: [{uris: [u(URI, M[p])]}]});
  if (['first', 'mid', 'last'].includes(p)) target(`t-cdp-badgood-${p}`, {cdp: [{uris: [u(URI, M[p]), u(URI)]}]});
}
target('t-cdp-other-good', {cdp: [{uris: [u(OTHER_URI), u(URI)]}]});
target('t-cdp-otherbad-good', {cdp: [{uris: [u(OTHER_URI, M.mid), u(URI)]}]});
target('t-fr-legal', {fresh: [{uris: [u(DELTA_URI)]}]});
target('t-fr-bad', {fresh: [{uris: [u(DELTA_URI, M.mid)]}]});
target('t-fr-badgood', {fresh: [{uris: [u(DELTA_URI, M.mid), u(DELTA_URI)]}]});
target('t-rs-legal', {cdp: [{uris: [u(URI)], reasons: REASONS_1}, {uris: [u(URI)], reasons: REASONS_2}]});
target('t-rs-bad', {cdp: [{uris: [u(URI, M.mid)], reasons: REASONS_1}, {uris: [u(URI)], reasons: REASONS_2}]});

const OTHER = {serial: 9999, at: S - 2 * DAY, reason: 4};
const listing = (serial, extra = {}) => ({serial, at: S - DAY, ...extra});
const sCrl = (id, opts) => put(id, () => crl({iname: cName, ik: cKey, thisUpdate: S, ...opts}));
const entriesFor = (L, tid = 't', extra = {}) => L ? [OTHER, listing(serials[tid], extra)] : [OTHER];
sCrl('crl-U', {entries: entriesFor(false)});
const crlL = tid => sCrl(`crl-L-${tid}`, {entries: entriesFor(true, tid)});

const statusCrl = (id, tid, record, fields = {}) => row(id, 'status-crl', {target: tid, record, issuer: 'issuer', ...fields});
const statusOcsp = (id, tid, record, fields = {}) => row(id, 'status-ocsp', {target: tid, record, issuer: 'issuer', ...fields});

// Certificate times of a status target: notBefore UTCTime (positions and bounds), notAfter GeneralizedTime.
statusCrl('st-control-L', 't', crlL('t'));
statusCrl('st-control-U', 't', 'crl-U');
for (const p of ['mid', 'first', 'last', 'x7f', 'x80']) {
  statusCrl(`st-nb-${p}-L`, `t-nb-${p}`, crlL(`t-nb-${p}`));
  statusCrl(`st-nb-${p}-U`, `t-nb-${p}`, 'crl-U');
}
for (const p of ['legal', 'mid']) {
  statusCrl(`st-na-${p}-L`, `t-na-${p}`, crlL(`t-na-${p}`));
  statusCrl(`st-na-${p}-U`, `t-na-${p}`, 'crl-U');
}

// Record times of a CRL on assessRawStatus (target t), listed (L) and not (U).
for (const p of ['mid', 'first', 'last', 'x7f', 'x80']) for (const L of [true, false]) {
  const id = sCrl(`crl-tu-${p}-${L ? 'L' : 'U'}`, {tuM: M[p], entries: entriesFor(L)});
  statusCrl(`st-crl-thisupdate-${p}-${L ? 'L' : 'U'}`, 't', id);
}
statusCrl('st-crl-revtime-mid-L', 't', sCrl('crl-rt-mid-L', {entries: [OTHER, listing(serials.t, {atM: M.mid})]}));
statusCrl('st-crl-inv-legal-L', 't', sCrl('crl-inv-legal-L', {entries: [OTHER, listing(serials.t, {inv: S - 2 * DAY})]}));
statusCrl('st-crl-inv-mid-L', 't', sCrl('crl-inv-mid-L', {entries: [OTHER, listing(serials.t, {inv: S - 2 * DAY, invM: M.mid})]}));
for (const L of [true, false]) {
  const s = L ? 'L' : 'U';
  statusCrl(`st-crl-nextupdate-mid-${s}`, 't', sCrl(`crl-nu-mid-${s}`, {nuM: M.mid, entries: entriesFor(L)}));
  statusCrl(`st-crl-other-revtime-mid-${s}`, 't', sCrl(`crl-ort-mid-${s}`, {entries: [{...OTHER, atM: M.mid}, ...(L ? [listing(serials.t)] : [])]}));
  statusCrl(`st-crl-other-inv-legal-${s}`, 't', sCrl(`crl-oinv-legal-${s}`, {entries: [{...OTHER, inv: S - 3 * DAY}, ...(L ? [listing(serials.t)] : [])]}));
  statusCrl(`st-crl-other-inv-mid-${s}`, 't', sCrl(`crl-oinv-mid-${s}`, {entries: [{...OTHER, inv: S - 3 * DAY, invM: M.mid}, ...(L ? [listing(serials.t)] : [])]}));
  statusCrl(`st-crl-expired-legal-${s}`, 't', sCrl(`crl-exp-legal-${s}`, {expired: [NB0], entries: entriesFor(L)}));
  statusCrl(`st-crl-expired-mid-${s}`, 't', sCrl(`crl-exp-mid-${s}`, {expired: [NB0, M.mid], entries: entriesFor(L)}));
}
// A toBeRevoked or revokedGroups group that does not name the target, with a time in the middle above 0x7f.
for (const p of ['legal', 'mid']) for (const L of [true, false]) {
  const s = L ? 'L' : 'U';
  statusCrl(`st-tbr-time-${p}-${s}`, 't', sCrl(`crl-tbr-${p}-${s}`, {entries: entriesFor(L), more: [tbrExt(S + DAY, M[p])]}));
  statusCrl(`st-rg-inv-${p}-${s}`, 't', sCrl(`crl-rg-${p}-${s}`, {entries: entriesFor(L), more: [rgExt(S - 3 * DAY, M[p])]}));
}
// PKUP of the CRL signer (parseCrl outsideKeyUsage) and of the OCSP signer (parseOcsp, the CA signing itself).
for (const p of ['legal', 'hi', 'nb-hi']) {
  statusCrl(`st-crl-pkup-${p}-L`, 't', crlL('t'), {issuer: `issuer-pkup-${p}`});
  statusCrl(`st-crl-pkup-${p}-U`, 't', 'crl-U', {issuer: `issuer-pkup-${p}`});
}

// The target's CDP on assessRawStatus (positions and bounds).
for (const p of ['first', 'mid', 'last', 'x7f', 'x80']) for (const L of [true, false]) {
  const s = L ? 'L' : 'U';
  statusCrl(`st-cdp-bad-${p}-${s}`, `t-cdp-bad-${p}`, L ? crlL(`t-cdp-bad-${p}`) : 'crl-U');
  if (['first', 'mid', 'last'].includes(p))
    statusCrl(`st-cdp-badgood-${p}-${s}`, `t-cdp-badgood-${p}`, L ? crlL(`t-cdp-badgood-${p}`) : 'crl-U');
}
for (const L of [true, false]) {
  const s = L ? 'L' : 'U';
  statusCrl(`st-cdp-other-good-${s}`, 't-cdp-other-good', L ? crlL('t-cdp-other-good') : 'crl-U');
  statusCrl(`st-cdp-otherbad-good-${s}`, 't-cdp-otherbad-good', L ? crlL('t-cdp-otherbad-good') : 'crl-U');
}

// The CRL's IDP on assessRawStatus (positions and bounds).
const IDP_FORMS = {legal: [u(URI)], 'bad-last': [u(URI, M.last)], 'badgood-last': [u(URI, M.last), u(URI)], 'bad-first': [u(URI, M.first)],
  'bad-mid': [u(URI, M.mid)], 'badgood-mid': [u(URI, M.mid), u(URI)], 'bad-x7f': [u(URI, M.x7f)], 'bad-x80': [u(URI, M.x80)]};
for (const [form, uris] of Object.entries(IDP_FORMS)) for (const L of [true, false]) {
  const s = L ? 'L' : 'U';
  const id = sCrl(`crl-idp-${form}-${s}`, {idp: idpExt(uris), entries: entriesFor(L)});
  statusCrl(`st-idp-${form}-${s}`, 't', id);
}

// The target's freshestCRL on assessRawStatus with a delta.
sCrl('crl-delta', {thisUpdate: S + 60, number: 2, delta: 1, entries: []});
for (const tid of ['t-fr-legal', 't-fr-bad', 't-fr-badgood']) for (const L of [true, false]) {
  const s = L ? 'L' : 'U';
  const base = L ? sCrl(`crl-base-L-${tid}`, {entries: entriesFor(true, tid)}) : sCrl('crl-base-U', {entries: entriesFor(false)});
  statusCrl(`st-fresh-${tid.slice(5)}-${s}`, tid, base, {delta: 'crl-delta'});
}
// A time of the delta CRL in the middle above 0x7f (the base and the target legal).
sCrl('crl-delta-tu-mid', {thisUpdate: S + 60, tuM: M.mid, number: 2, delta: 1, entries: []});
sCrl('crl-delta-nu-mid', {thisUpdate: S + 60, nuM: M.mid, number: 2, delta: 1, entries: []});
for (const v of ['tu', 'nu']) for (const L of [true, false]) {
  const s = L ? 'L' : 'U';
  const base = L ? sCrl('crl-base-L-t-fr-legal', {}) : sCrl('crl-base-U', {});
  statusCrl(`st-fresh-legal-delta-${v === 'tu' ? 'thisupdate' : 'nextupdate'}-mid-${s}`, 't-fr-legal', base, {delta: `crl-delta-${v}-mid`});
}

// Reason-partitioned points on assessRawStatus: point A {X, r1}, point B {X, r2}, X bad in point A. The record is the r1 CRL
// (IDP X, onlySomeReasons r1); the reason part is the r2 CRL.
for (const tid of ['t-rs-legal', 't-rs-bad']) for (const [lst, l1, l2] of [['none', false, false], ['r1-lists', true, false], ['r2-lists', false, true]]) {
  const r1 = l1 ? sCrl(`crl-r1-L-${tid}`, {idp: idpExt([u(URI)], REASONS_1), entries: entriesFor(true, tid)}) : sCrl('crl-r1-U', {idp: idpExt([u(URI)], REASONS_1), entries: entriesFor(false)});
  const r2 = l2 ? sCrl(`crl-r2-L-${tid}`, {idp: idpExt([u(URI)], REASONS_2), entries: entriesFor(true, tid)}) : sCrl('crl-r2-U', {idp: idpExt([u(URI)], REASONS_2), entries: entriesFor(false)});
  statusCrl(`st-reasons-${tid.slice(5)}-${lst}`, tid, r1, {reasonCrls: [r2]});
}
// The nextUpdate of the reason part (the r2 CRL) in the middle above 0x7f.
for (const [lst, l1] of [['none', false], ['r1-lists', true]]) {
  const r1 = l1 ? sCrl('crl-r1-L-t-rs-legal', {}) : sCrl('crl-r1-U', {});
  const r2 = sCrl('crl-r2-nu-mid-U', {idp: idpExt([u(URI)], REASONS_2), nuM: M.mid, entries: entriesFor(false)});
  statusCrl(`st-reasons-legal-r2-nextupdate-mid-${lst}`, 't-rs-legal', r1, {reasonCrls: [r2]});
}

// OCSP responses the CA signs itself, about t (and a second SingleResponse about 9999 where named).
const tS = serials.t;
const sOcsp = (id, {paM, singles}) => put(id, () => ocsp({signerKey: cKey, rid: tlv(0xa1, cName), producedAt: S, paM, singles,
  caName: cName, caKeyBits: cKey.bits}));
const single = (R, extra = {}) => ({serial: tS, status: R ? 'revoked' : 'good', at: S - DAY, thisUpdate: S, ...extra});
const otherSingle = (extra = {}) => ({serial: 9999, status: 'revoked', at: S - 2 * DAY, reason: 4, thisUpdate: S, ...extra});
const OCSP_VARIANTS = {
  '': R => ({singles: [single(R)]}),
  'pa-mid': R => ({paM: M.mid, singles: [single(R)]}),
  'tu-mid': R => ({singles: [single(R, {tuM: M.mid})]}),
  'rt-mid': R => R && {singles: [single(R, {atM: M.mid})]},
  'nu-mid': R => ({singles: [single(R, {nuM: M.mid})]}),
  'inv-legal': R => R && {singles: [single(R, {inv: S - 2 * DAY})]},
  'inv-mid': R => R && {singles: [single(R, {inv: S - 2 * DAY, invM: M.mid})]},
  'cut-legal': R => ({singles: [single(R, {cutoff: NB0})]}),
  'cut-mid': R => ({singles: [single(R, {cutoff: NB0, cutoffM: M.mid})]}),
  two: R => ({singles: [single(R), otherSingle()]}),
  'two-otu-mid': R => ({singles: [single(R), otherSingle({tuM: M.mid})]}),
  'two-ort-mid': R => ({singles: [single(R), otherSingle({atM: M.mid})]}),
  'two-onu-mid': R => ({singles: [single(R), otherSingle({nuM: M.mid})]})};
const ocspIds = {};
for (const [v, make] of Object.entries(OCSP_VARIANTS)) for (const R of [true, false]) {
  const spec = make(R);
  if (!spec) continue;
  const id = sOcsp(`ocsp${v ? `-${v}` : ''}-${R ? 'R' : 'G'}`, spec);
  ocspIds[`${v}|${R}`] = id;
  statusOcsp(`so${v ? `-${v}` : '-control'}-${R ? 'R' : 'G'}`, 't', id);
}
for (const p of ['legal', 'hi', 'nb-hi']) for (const R of [true, false])
  statusOcsp(`so-pkup-${p}-${R ? 'R' : 'G'}`, 't', ocspIds[`|${R}`], {issuer: `issuer-pkup-${p}`});

// Delegated responders of the CA (one key and name), their CRL (the CA's, issued at S + 1200) and their responses about t.
const rKey = key(), rName = name('Seven-bit probe status responder');
const responders = {};
let rSerial = 7501;
const responder = (id, {cdp = [{uris: [u(RESP_URI)]}], nb} = {}) => {
  const serial = rSerial++;
  responders[id] = serial;
  put(id, () => certify({serial, issuerName: cName, issuerKey: cKey, subject: rName, subjectKey: rKey, nb,
    ext: [BC_EE, SIGNS, OCSP_SIGNING, cdpExt(cdp)]}));
};
responder('r-legal');
responder('r-cdp-bad-first', {cdp: [{uris: [u(RESP_URI, M.first)]}]});
responder('r-cdp-badgood-first', {cdp: [{uris: [u(RESP_URI, M.first), u(RESP_URI)]}]});
responder('r-cdp-bad-mid', {cdp: [{uris: [u(RESP_URI, M.mid)]}]});
responder('r-cdp-bad-x7f', {cdp: [{uris: [u(RESP_URI, M.x7f)]}]});
responder('r-cdp-bad-x80', {cdp: [{uris: [u(RESP_URI, M.x80)]}]});
responder('r-nb-mid', {nb: ut(NB0, M.mid)});
responder('cand-legal');
responder('cand-mid', {nb: ut(NB0, M.mid)});
// A candidate whose notBefore has 0x80 in the middle: read with bit 7 cleared it is a NUL, which no time reading admits.
responder('cand-x80', {nb: ut(NB0, M.x80)});
const rCrl = (id, opts) => put(id, () => crl({iname: cName, ik: cKey, thisUpdate: S + 1200, ...opts}));
rCrl('rcrl-clean', {entries: [OTHER]});
const rcrlL = rid => rCrl(`rcrl-L-${rid}`, {entries: [OTHER, {serial: responders[rid], at: S - DAY, reason: 1}]});
rCrl('rcrl-tu-mid', {tuM: M.mid, entries: [OTHER]});
rCrl('rcrl-nu-mid', {nuM: M.mid, entries: [OTHER]});
const dOcsp = R => put(`docsp-${R ? 'R' : 'G'}`, () => ocsp({signerKey: rKey, rid: tlv(0xa2, octets(sha1(rKey.bits))), producedAt: S,
  singles: [single(R)], caName: cName, caKeyBits: cKey.bits}));
const delegated = (id, rid, rcrl, R, extra = {}) =>
  statusOcsp(id, 't', dOcsp(R), {responder: rid, responderCrl: rcrl, ...extra});
for (const rid of ['r-legal', 'r-cdp-bad-first', 'r-cdp-badgood-first', 'r-cdp-bad-mid', 'r-cdp-bad-x7f', 'r-cdp-bad-x80', 'r-nb-mid']) {
  const tag = rid.slice(2);
  delegated(`sd-${tag}-clean-G`, rid, 'rcrl-clean', false);
  delegated(`sd-${tag}-clean-R`, rid, 'rcrl-clean', true);
  delegated(`sd-${tag}-listed-G`, rid, rcrlL(rid), false);
}
delegated('sd-legal-rcrl-thisupdate-mid-R', 'r-legal', 'rcrl-tu-mid', true);
delegated('sd-legal-rcrl-thisupdate-mid-G', 'r-legal', 'rcrl-tu-mid', false);
delegated('sd-legal-rcrl-nextupdate-mid-R', 'r-legal', 'rcrl-nu-mid', true);
for (const c of ['cand-legal', 'cand-mid', 'cand-x80']) {
  delegated(`sd-samekey-${c}-listed-G`, 'r-legal', rcrlL(c), false, {keyCerts: [c]});
  delegated(`sd-samekey-${c}-clean-G`, 'r-legal', 'rcrl-clean', false, {keyCerts: [c]});
}
// The same-key read with a faulty responder CRL: the responder CRL is read first, strictly.
delegated('sd-samekey-cand-legal-rcrl-nextupdate-mid-G', 'r-legal', 'rcrl-nu-mid', false, {keyCerts: ['cand-legal']});

// Status history: monitored heads holding one direct OCSP response about t.
const logKey = key(), monitorKey = key(), logId = 'seven-bit-probe-log', monitorId = 'seven-bit-probe-monitor';
const HEAD = S + DAY;
const heads = {};
const head = entryId => {
  const leaf = sha256(hex('00'), obj[entryId]);
  const record = (domain, value, k) => {
    const raw = Buffer.from(JSON.stringify(value), 'utf8');
    return {raw, item: {rawBase64: raw.toString('base64'), signatureBase64: sign(null, cat(Buffer.from(domain, 'ascii'), raw), k.privateKey).toString('base64')}};
  };
  const published = record('MTC-DV-PUBLICATION-HEAD-v1\0', {version: 1, logId, treeSize: 1, rootSha256: leaf.toString('hex'), issuedAt: HEAD}, logKey);
  const monitor = record('MTC-DV-PUBLICATION-MONITOR-v1\0', {version: 1, monitorId, logId, headSha256: sha256(published.raw).toString('hex'), observedAt: HEAD}, monitorKey);
  return {entryIds: [entryId], anchor: {treeSize: 0, rootSha256: sha256().toString('hex')}, proofHex: '', head: published.item, monitor: monitor.item};
};
for (const v of ['', 'pa-mid', 'tu-mid', 'rt-mid', 'nu-mid', 'inv-mid', 'two-ort-mid', 'two-otu-mid']) for (const R of [true, false]) {
  const rec = ocspIds[`${v}|${R}`];
  if (!rec) continue;
  heads[`head-${rec}`] ??= head(rec);
  row(`hist${v ? `-${v}` : '-control'}-${R ? 'R' : 'G'}`, 'history', {target: 't', record: rec, head: `head-${rec}`, issuer: 'issuer'});
}

// ---------------------------------------------------------------------------------------------------------------------
// TSA world: one TSA CA, TSAs, tokens at T, CRLs and OCSP responses issued at N = T + 25 days, delegated responders and their
// CRL at N + 600; read by the timestamp entry, TSA retirement, the archive TSA status step and an evidence record.
const T = 1796000000, N = T + 25 * DAY, TKNOWN = N + 3600, TRECEIPT = N + 120;
const TSA_URI = 'https://status.example.test/seven-bit-tsa.crl', D_URI = 'https://status.example.test/seven-bit-tsa-responder.crl';
const POLICY = '1.3.6.1.4.1.55555.3161.38', TST_INFO = oid('1.2.840.113549.1.9.16.1.4');
const covered = Buffer.from('CertConcord synthetic object for the seven-bit decode probe\n', 'utf8');
put('covered', () => covered);
const tName = name('Seven-bit probe TSA CA'), tKey = key();
put('tsa-issuer', () => certify({serial: 1, issuerName: tName, issuerKey: tKey, subject: tName, subjectKey: tKey, ext: CA_EXT}));
put('tsa-issuer-pkup-legal', () => certify({serial: 2, issuerName: tName, issuerKey: tKey, subject: tName, subjectKey: tKey, ext: [...CA_EXT, pkup()]}));
put('tsa-issuer-pkup-hi', () => certify({serial: 3, issuerName: tName, issuerKey: tKey, subject: tName, subjectKey: tKey, ext: [...CA_EXT, pkup(M.mid)]}));
put('tsa-issuer-pkup-nb-hi', () => certify({serial: 4, issuerName: tName, issuerKey: tKey, subject: tName, subjectKey: tKey, ext: [...CA_EXT, pkup(M.mid, true)]}));
const tsaKey = key();
let tsaSerial = 4001;
const tsa = (id, {nb, cdp = null} = {}) => {
  const serial = tsaSerial++;
  serials[id] = serial;
  put(id, () => certify({serial, issuerName: tName, issuerKey: tKey, subject: name(`Seven-bit probe TSA ${serial}`), subjectKey: tsaKey, nb,
    ext: [BC_EE, SIGNS, TIME_STAMPING, ...(cdp ? [cdpExt(cdp)] : [])]}));
};
tsa('tsa');
tsa('tsa-nb-mid', {nb: ut(NB0, M.mid)});
tsa('tsa-cdp', {cdp: [{uris: [u(TSA_URI)]}]});
tsa('tsa-cdp-bad-first', {cdp: [{uris: [u(TSA_URI, M.first)]}]});
tsa('tsa-cdp-badgood-first', {cdp: [{uris: [u(TSA_URI, M.first), u(TSA_URI)]}]});
tsa('tsa-cdp-bad-mid', {cdp: [{uris: [u(TSA_URI, M.mid)]}]});

// genTime forms: text and fault.
const GEN = {legal: [gText(T)], first: [gText(T), M.first], mid: [gText(T), M.mid], last: [gText(T), M.last], x7f: [gText(T), M.x7f],
  x80: [gText(T), M.x80], 'frac-legal': [`${gText(T).slice(0, 14)}.5Z`], 'frac-dot': [`${gText(T).slice(0, 14)}.5Z`, M.dot],
  'frac-z': [`${gText(T).slice(0, 14)}.5Z`, M.last], 'frac-x80': [`${gText(T).slice(0, 14)}.5Z`, {at: 14, v: 0x80}]};
let tokenSerial = 1;
const token = (tsaId, g) => put(`token-${tsaId}-${g}`, () => {
  const [text, m] = GEN[g];
  const info = seq(integer(1), oid(POLICY), seq(SHA256, octets(sha256(covered))), integer(tokenSerial++), tlv(0x18, bytesOf(text, m)), seq(integer(1)));
  const tsaDer = obj[tsaId];
  const attributes = set(seq(oid('1.2.840.113549.1.9.3'), set(TST_INFO)), seq(oid('1.2.840.113549.1.9.4'), set(octets(sha512(info)))),
    seq(oid('1.2.840.113549.1.9.16.2.47'), set(seq(seq(seq(octets(sha256(tsaDer))))))));
  const signerInfo = seq(integer(1), seq(tName, integer(serials[tsaId])), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, tsaKey.privateKey)));
  return seq(oid('1.2.840.113549.1.7.2'), tlv(0xa0, seq(integer(3), set(SHA512), seq(TST_INFO, tlv(0xa0, octets(info))), tlv(0xa0, tsaDer),
    set(signerInfo))));
});
const response = (tsaId, g) => put(`response-${tsaId}-${g}`, () => seq(seq(integer(0)), obj[token(tsaId, g)]));
const evidence = g => put(`ers-${g}`, () => seq(integer(1), seq(SHA256), seq(seq(seq(obj[token('tsa', g)])))));

const T_OTHER = {serial: 9999, at: T - 2 * DAY, reason: 4};
const tListing = (tid, extra = {}) => ({serial: serials[tid], at: T - DAY, reason: 0, ...extra});
const tCrl = (id, opts) => put(id, () => crl({iname: tName, ik: tKey, thisUpdate: N, ...opts}));
const tEntries = (L, tid = 'tsa', extra = {}) => L ? [T_OTHER, tListing(tid, extra)] : [T_OTHER];
tCrl('tcrl-U', {entries: tEntries(false)});
const tcrlL = tid => tCrl(`tcrl-L-${tid}`, {entries: tEntries(true, tid)});
// Record-time variants about tsa.
const TCRL = {};
for (const L of [true, false]) {
  const s = L ? 'L' : 'U';
  TCRL[`thisupdate-mid-${s}`] = tCrl(`tcrl-tu-mid-${s}`, {tuM: M.mid, entries: tEntries(L)});
  TCRL[`nextupdate-mid-${s}`] = tCrl(`tcrl-nu-mid-${s}`, {nuM: M.mid, entries: tEntries(L)});
  TCRL[`other-revtime-mid-${s}`] = tCrl(`tcrl-ort-mid-${s}`, {entries: [{...T_OTHER, atM: M.mid}, ...(L ? [tListing('tsa')] : [])]});
  TCRL[`other-inv-legal-${s}`] = tCrl(`tcrl-oinv-legal-${s}`, {entries: [{...T_OTHER, inv: T - 3 * DAY}, ...(L ? [tListing('tsa')] : [])]});
  TCRL[`other-inv-mid-${s}`] = tCrl(`tcrl-oinv-mid-${s}`, {entries: [{...T_OTHER, inv: T - 3 * DAY, invM: M.mid}, ...(L ? [tListing('tsa')] : [])]});
  TCRL[`expired-legal-${s}`] = tCrl(`tcrl-exp-legal-${s}`, {expired: [NB0], entries: tEntries(L)});
  TCRL[`expired-mid-${s}`] = tCrl(`tcrl-exp-mid-${s}`, {expired: [NB0, M.mid], entries: tEntries(L)});
}
TCRL['revtime-mid-L'] = tCrl('tcrl-rt-mid-L', {entries: [T_OTHER, tListing('tsa', {atM: M.mid})]});
TCRL['inv-legal-L'] = tCrl('tcrl-inv-legal-L', {entries: [T_OTHER, tListing('tsa', {inv: T - 2 * DAY})]});
TCRL['inv-mid-L'] = tCrl('tcrl-inv-mid-L', {entries: [T_OTHER, tListing('tsa', {inv: T - 2 * DAY, invM: M.mid})]});
// A toBeRevoked or revokedGroups group that does not name tsa (rows rt-crl-* and ar-crl-* below).
for (const p of ['legal', 'mid']) for (const L of [true, false]) {
  const s = L ? 'L' : 'U';
  TCRL[`tbr-time-${p}-${s}`] = tCrl(`tcrl-tbr-${p}-${s}`, {entries: tEntries(L), more: [tbrExt(N + DAY, M[p])]});
  TCRL[`rg-inv-${p}-${s}`] = tCrl(`tcrl-rg-${p}-${s}`, {entries: tEntries(L), more: [rgExt(T - 3 * DAY, M[p])]});
}
// IDP variants (TSA URI), listing tsa-cdp or tsa.
const TIDP = {legal: [u(TSA_URI)], 'bad-last': [u(TSA_URI, M.last)], 'badgood-last': [u(TSA_URI, M.last), u(TSA_URI)]};
const tcrlIdp = (form, tid) => tCrl(`tcrl-idp-${form}-${tid ? `L-${tid}` : 'U'}`, {idp: idpExt(TIDP[form]), entries: tid ? [T_OTHER, tListing(tid)] : [T_OTHER]});

// OCSP responses the TSA CA signs itself about tsa; revoked a day before the token with reason 0.
const tSingle = (R, extra = {}) => ({serial: serials.tsa, status: R ? 'revoked' : 'good', at: T - DAY, reason: 0, thisUpdate: N, ...extra});
const tOther = (extra = {}) => ({serial: 9999, status: 'revoked', at: T - 2 * DAY, reason: 4, thisUpdate: N, ...extra});
const tOcsp = (id, {paM, singles}) => put(id, () => ocsp({signerKey: tKey, rid: tlv(0xa1, tName), producedAt: N, paM, singles,
  caName: tName, caKeyBits: tKey.bits}));
const TOCSP = {};
const T_OCSP_VARIANTS = {
  '': R => ({singles: [tSingle(R)]}),
  'pa-mid': R => ({paM: M.mid, singles: [tSingle(R)]}),
  'tu-mid': R => ({singles: [tSingle(R, {tuM: M.mid})]}),
  'rt-mid': R => R && {singles: [tSingle(R, {atM: M.mid})]},
  'nu-mid': R => ({singles: [tSingle(R, {nuM: M.mid})]}),
  'inv-legal': R => R && {singles: [tSingle(R, {inv: T - 2 * DAY})]},
  'inv-mid': R => R && {singles: [tSingle(R, {inv: T - 2 * DAY, invM: M.mid})]},
  'cut-legal': R => ({singles: [tSingle(R, {cutoff: NB0})]}),
  'cut-mid': R => ({singles: [tSingle(R, {cutoff: NB0, cutoffM: M.mid})]}),
  two: R => ({singles: [tSingle(R), tOther()]}),
  'two-otu-mid': R => ({singles: [tSingle(R), tOther({tuM: M.mid})]}),
  'two-ort-mid': R => ({singles: [tSingle(R), tOther({atM: M.mid})]}),
  'two-onu-mid': R => ({singles: [tSingle(R), tOther({nuM: M.mid})]})};
for (const [v, make] of Object.entries(T_OCSP_VARIANTS)) for (const R of [true, false]) {
  const spec = make(R);
  if (spec) TOCSP[`${v || 'control'}-${R ? 'R' : 'G'}`] = tOcsp(`tocsp${v ? `-${v}` : ''}-${R ? 'R' : 'G'}`, spec);
}

// Delegated responders of the TSA CA (one key and name), no id-pkix-ocsp-nocheck; their CRL is the TSA CA's at N + 600.
const dKey = key(), dName = name('Seven-bit probe TSA responder');
let dSerial = 4501;
const delegate = (id, {cdp = [{uris: [u(D_URI)]}], nb} = {}) => {
  const serial = dSerial++;
  serials[id] = serial;
  put(id, () => certify({serial, issuerName: tName, issuerKey: tKey, subject: dName, subjectKey: dKey, nb,
    ext: [BC_EE, SIGNS, OCSP_SIGNING, cdpExt(cdp)]}));
};
delegate('d-legal');
delegate('d-cdp-bad-first', {cdp: [{uris: [u(D_URI, M.first)]}]});
delegate('d-cdp-badgood-first', {cdp: [{uris: [u(D_URI, M.first), u(D_URI)]}]});
delegate('d-cdp-bad-mid', {cdp: [{uris: [u(D_URI, M.mid)]}]});
delegate('d-cdp-otherbad-good', {cdp: [{uris: [u(TSA_URI, M.mid), u(D_URI)]}]});
delegate('d-nb-mid', {nb: ut(NB0, M.mid)});
const dCrl = (id, opts) => put(id, () => crl({iname: tName, ik: tKey, thisUpdate: N + 600, ...opts}));
dCrl('dcrl-clean', {entries: [T_OTHER]});
const dcrlL = did => dCrl(`dcrl-L-${did}`, {entries: [T_OTHER, {serial: serials[did], at: T - DAY, reason: 1}]});
dCrl('dcrl-tu-mid', {tuM: M.mid, entries: [T_OTHER]});
dCrl('dcrl-nu-mid', {nuM: M.mid, entries: [T_OTHER]});
const dResp = (did, R) => put(`dresp-${did}-${R ? 'R' : 'G'}`, () => ocsp({signerKey: dKey, rid: tlv(0xa2, octets(sha1(dKey.bits))), producedAt: N,
  singles: [tSingle(R)], certs: [obj[did]], caName: tName, caKeyBits: tKey.bits}));

// Rows of the timestamp entry: genTime forms and a TSA certificate with a faulty notBefore.
for (const g of Object.keys(GEN)) row(`ts-gentime-${g}`, 'timestamp', {tsa: 'tsa', response: response('tsa', g), issuer: 'tsa-issuer'});
row('ts-tsa-nb-mid', 'timestamp', {tsa: 'tsa-nb-mid', response: response('tsa-nb-mid', 'legal'), issuer: 'tsa-issuer'});

// TSA retirement, CRL source.
const retireCrl = (id, tsaId, record, fields = {}) => row(id, 'retire-crl', {tsa: tsaId, response: response(tsaId, fields.g ?? 'legal'),
  issuer: fields.issuer ?? 'tsa-issuer', record, scope: fields.cdp ? 'DIRECT_ISSUER_COMPLETE_CDP' : 'DIRECT_ISSUER_COMPLETE_NO_CDP',
  ...(fields.cdp ? {crlDistributionPoint: TSA_URI} : {})});
retireCrl('rt-control-L', 'tsa', tcrlL('tsa'));
retireCrl('rt-control-U', 'tsa', 'tcrl-U');
for (const [v, id] of Object.entries(TCRL)) retireCrl(`rt-crl-${v}`, 'tsa', id);
retireCrl('rt-tsa-nb-mid-L', 'tsa-nb-mid', tcrlL('tsa-nb-mid'));
retireCrl('rt-tsa-nb-mid-U', 'tsa-nb-mid', 'tcrl-U');
for (const p of ['legal', 'hi', 'nb-hi']) {
  retireCrl(`rt-pkup-${p}-L`, 'tsa', tcrlL('tsa'), {issuer: `tsa-issuer-pkup-${p}`});
  retireCrl(`rt-pkup-${p}-U`, 'tsa', 'tcrl-U', {issuer: `tsa-issuer-pkup-${p}`});
}
retireCrl('rt-gentime-mid-L', 'tsa', tcrlL('tsa'), {g: 'mid'});
retireCrl('rt-gentime-mid-U', 'tsa', 'tcrl-U', {g: 'mid'});
for (const tid of ['tsa-cdp', 'tsa-cdp-bad-first', 'tsa-cdp-badgood-first', 'tsa-cdp-bad-mid']) {
  retireCrl(`rt-${tid}-L`, tid, tcrlL(tid), {cdp: true});
  retireCrl(`rt-${tid}-U`, tid, 'tcrl-U', {cdp: true});
}
for (const form of Object.keys(TIDP)) {
  retireCrl(`rt-idp-${form}-L`, 'tsa-cdp', tcrlIdp(form, 'tsa-cdp'), {cdp: true});
  retireCrl(`rt-idp-${form}-U`, 'tsa-cdp', tcrlIdp(form, null), {cdp: true});
}

// TSA retirement, OCSP source: the CA's own responses, and delegated ones with the responder CRL.
for (const [v, id] of Object.entries(TOCSP)) row(`ro-${v}`, 'retire-ocsp', {tsa: 'tsa', response: response('tsa', 'legal'), issuer: 'tsa-issuer', record: id});
const retireDelegated = (id, did, dcrl, R) => row(id, 'retire-ocsp', {tsa: 'tsa', response: response('tsa', 'legal'), issuer: 'tsa-issuer',
  record: dResp(did, R), responderCrl: dcrl});
for (const did of ['d-legal', 'd-cdp-bad-first', 'd-cdp-badgood-first', 'd-cdp-bad-mid', 'd-cdp-otherbad-good', 'd-nb-mid']) {
  retireDelegated(`rd-${did.slice(2)}-clean-R`, did, 'dcrl-clean', true);
  retireDelegated(`rd-${did.slice(2)}-listed-R`, did, dcrlL(did), true);
}
retireDelegated('rd-legal-clean-G', 'd-legal', 'dcrl-clean', false);
retireDelegated('rd-legal-dcrl-thisupdate-mid-R', 'd-legal', 'dcrl-tu-mid', true);
retireDelegated('rd-legal-dcrl-nextupdate-mid-R', 'd-legal', 'dcrl-nu-mid', true);

// The archive TSA status step on one stamp of tsa at T.
const archive = (id, {tsaId = 'tsa', issuer = 'tsa-issuer', crls = [], ocsps = []}) =>
  row(id, 'archive', {tsa: tsaId, issuer, crls, ocsps});
archive('ar-none', {});
archive('ar-crl-control-L', {crls: [tcrlL('tsa')]});
archive('ar-crl-control-U', {crls: ['tcrl-U']});
for (const [v, id] of Object.entries(TCRL)) archive(`ar-crl-${v}`, {crls: [id]});
for (const v of ['thisupdate-mid-U', 'nextupdate-mid-U', 'other-revtime-mid-U', 'other-inv-mid-U', 'expired-mid-U', 'revtime-mid-L', 'inv-mid-L', 'thisupdate-mid-L'])
  archive(`ar-crl-${v}-beside-listed`, {crls: [TCRL[v], tcrlL('tsa')]});
for (const [v, id] of Object.entries(TOCSP)) archive(`ar-ocsp-${v}`, {ocsps: [id]});
for (const v of ['pa-mid-R', 'tu-mid-R', 'rt-mid-R', 'nu-mid-R', 'pa-mid-G'])
  archive(`ar-ocsp-${v}-beside-listed-crl`, {ocsps: [TOCSP[v]], crls: [tcrlL('tsa')]});
archive('ar-ocsp-pa-mid-R-beside-ocsp-R', {ocsps: [TOCSP['pa-mid-R'], TOCSP['control-R']]});
for (const form of Object.keys(TIDP)) {
  archive(`ar-idp-${form}-L`, {crls: [tcrlIdp(form, 'tsa')]});
  archive(`ar-idp-${form}-U`, {crls: [tcrlIdp(form, null)]});
}
archive('ar-tsa-nb-mid-L', {tsaId: 'tsa-nb-mid', crls: [tcrlL('tsa-nb-mid')]});
archive('ar-tsa-nb-mid-U', {tsaId: 'tsa-nb-mid', crls: ['tcrl-U']});
archive('ar-tsa-nb-mid-none', {tsaId: 'tsa-nb-mid'});
for (const p of ['legal', 'hi', 'nb-hi']) {
  archive(`ar-pkup-${p}-L`, {issuer: `tsa-issuer-pkup-${p}`, crls: [tcrlL('tsa')]});
  archive(`ar-pkup-${p}-U`, {issuer: `tsa-issuer-pkup-${p}`, crls: ['tcrl-U']});
  archive(`ar-pkup-${p}-ocsp-R`, {issuer: `tsa-issuer-pkup-${p}`, ocsps: [TOCSP['control-R']]});
}
// Delegated responses (revoked before the token) with the responder CRL among the CRLs.
for (const did of ['d-legal', 'd-cdp-bad-first', 'd-cdp-badgood-first', 'd-cdp-bad-mid', 'd-cdp-otherbad-good', 'd-nb-mid']) {
  const t = did.slice(2);
  archive(`ar-dlg-${t}-clean-R`, {ocsps: [dResp(did, true)], crls: ['dcrl-clean']});
  archive(`ar-dlg-${t}-listed-R`, {ocsps: [dResp(did, true)], crls: [dcrlL(did)]});
  archive(`ar-dlg-${t}-nocrl-R`, {ocsps: [dResp(did, true)]});
}
archive('ar-dlg-legal-clean-G', {ocsps: [dResp('d-legal', false)], crls: ['dcrl-clean']});
archive('ar-dlg-legal-dcrl-thisupdate-mid-R', {ocsps: [dResp('d-legal', true)], crls: ['dcrl-tu-mid']});
archive('ar-dlg-legal-dcrl-nextupdate-mid-R', {ocsps: [dResp('d-legal', true)], crls: ['dcrl-nu-mid']});
archive('ar-dlg-legal-dcrl-thisupdate-mid-and-clean-R', {ocsps: [dResp('d-legal', true)], crls: ['dcrl-tu-mid', 'dcrl-clean']});

// The evidence record of one token of tsa: genTime and records.
const ers = (id, g, crls) => row(id, 'ers', {tsa: 'tsa', issuer: 'tsa-issuer', evidence: evidence(g), crls, ocsps: []});
ers('er-control-none', 'legal', []);
ers('er-control-L', 'legal', [tcrlL('tsa')]);
ers('er-crl-thisupdate-mid-L', 'legal', [TCRL['thisupdate-mid-L']]);
ers('er-crl-other-revtime-mid-L', 'legal', [TCRL['other-revtime-mid-L']]);
ers('er-crl-other-revtime-mid-U', 'legal', [TCRL['other-revtime-mid-U']]);
ers('er-gentime-mid-none', 'mid', []);
ers('er-gentime-mid-L', 'mid', [tcrlL('tsa')]);
ers('er-gentime-frac-dot-none', 'frac-dot', []);
ers('er-gentime-frac-legal-none', 'frac-legal', []);

// ---------------------------------------------------------------------------------------------------------------------
// MTC world: one MTC CA (CA ID 81fd5918, standalone log 1) with its X.509 CA representation under one superior, MTC
// certificates with standalone issuance proofs, direct CRLs of the CA (a critical issuingDistributionPoint with a fullName URI)
// read by the MTC status entry with negativeEvidence, and OCSP responses of the CA read by the MTC status entry.
const FIRST = 1n << 48n, LAST = (2n << 48n) + 255n, ARC = 'oid/1.3.6.1.4.1.32473.24';
const CA_ID = hex('81fd5918');
const mCaName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const supKey = key(), mKey = key(), mTargetKey = key();
const supName = name('Seven-bit MTC superior');
put('mtc-superior', () => certify({serial: 1, issuerName: supName, issuerKey: supKey, subject: supName, subjectKey: supKey, ext: CA_EXT}));
put('mtc-ca', () => certify({serial: 2, issuerName: supName, issuerKey: supKey, subject: mCaName, subjectKey: mKey,
  ext: [...CA_EXT, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(FIRST), integer(LAST)))]}));
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const LABEL = Buffer.from('subtree/v1\n\0', 'ascii');
const uint = (value, width) => hex(BigInt(value).toString(16).padStart(2 * width, '0'));
const statement = (log, start, end, top) => {
  const cosigner = Buffer.from(ARC), origin = Buffer.from(`${ARC}.0.${log}`);
  return cat(LABEL, Buffer.from([cosigner.length]), cosigner, uint(0, 8), Buffer.from([origin.length]), origin, uint(start, 8),
    uint(end, 8), top);
};
const proofRow = (id, signature) => cat(Buffer.from([id.length]), id, uint(signature.length, 2), signature);
// An MTC certificate: a one-entry subtree [index, index + 1) with the CA cosignature over its log entry, which copies the
// validity as written (so a faulty notBefore is what the CA issued).
const mtcCert = ({serial, subject, nb = ut(NB0)}) => {
  const log = Number(serial >> 48n), index = Number(serial & (FIRST - 1n)), fields = tlv(0xa3, seq(SIGNS));
  const validity = seq(nb, ut(NA0));
  const leaf = sha256(hex('00'), hex('00000001'), VERSION, mCaName, validity, subject, ALGORITHM, octets(sha256(mTargetKey.spki)), fields);
  const sig = proofRow(CA_ID, sign(null, statement(log, index, index + 1, leaf), mKey.privateKey));
  return seq(seq(VERSION, integer(serial), MTC_PROOF, mCaName, validity, subject, mTargetKey.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(index, 6), uint(index + 1, 6), uint(0, 2), uint(sig.length, 3), sig)));
};
const mtcSerials = {'mtc-target': FIRST + 5n, 'mtc-target-nb-mid': FIRST + 6n};
put('mtc-target', () => mtcCert({serial: mtcSerials['mtc-target'], subject: name('Seven-bit MTC target')}));
put('mtc-target-nb-mid', () => mtcCert({serial: mtcSerials['mtc-target-nb-mid'], subject: name('Seven-bit MTC target nb'), nb: ut(NB0, M.mid)}));
for (const [id, s] of Object.entries(mtcSerials)) serials[id] = String(s);
const MT = 1797000000, M_URI = 'http://crl.example.test/seven-bit-mtc.crl';
const mtcPolicy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(FIRST), maxSerial: String(LAST),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: mKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};
const M_OTHER = {serial: FIRST + 200n, at: MT - 20};
const mListing = (tid, extra = {}) => ({serial: mtcSerials[tid], at: MT - 10, ...extra});
const mEntries = (L, tid = 'mtc-target', extra = {}) => L ? [M_OTHER, mListing(tid, extra)] : [M_OTHER];
const mCrl = (id, {idpUris = [u(M_URI)], ...opts}) => put(id, () => crl({iname: mCaName, ik: mKey, thisUpdate: MT - 1, idp: idpExt(idpUris), ...opts}));
const mtcNegative = (id, tid, record) => row(id, 'mtc-negative', {kind: 'CRL', target: tid, record});
const mtcStatus = (id, tid, record) => row(id, 'mtc-status', {kind: 'OCSP', target: tid, record});
for (const L of [true, false]) {
  const s = L ? 'L' : 'U';
  mtcNegative(`mtc-neg-control-${s}`, 'mtc-target', mCrl(`mcrl-${s}`, {entries: mEntries(L)}));
  mtcNegative(`mtc-neg-crl-thisupdate-mid-${s}`, 'mtc-target', mCrl(`mcrl-tu-mid-${s}`, {tuM: M.mid, entries: mEntries(L)}));
  mtcNegative(`mtc-neg-crl-nextupdate-mid-${s}`, 'mtc-target', mCrl(`mcrl-nu-mid-${s}`, {nuM: M.mid, entries: mEntries(L)}));
  mtcNegative(`mtc-neg-crl-other-revtime-mid-${s}`, 'mtc-target', mCrl(`mcrl-ort-mid-${s}`, {entries: [{...M_OTHER, atM: M.mid}, ...(L ? [mListing('mtc-target')] : [])]}));
  mtcNegative(`mtc-neg-crl-tbr-time-mid-${s}`, 'mtc-target', mCrl(`mcrl-tbr-mid-${s}`, {entries: mEntries(L), more: [tbrExt(MT + DAY, M.mid)]}));
  mtcNegative(`mtc-neg-crl-tbr-time-legal-${s}`, 'mtc-target', mCrl(`mcrl-tbr-legal-${s}`, {entries: mEntries(L), more: [tbrExt(MT + DAY)]}));
  mtcNegative(`mtc-neg-idp-bad-last-${s}`, 'mtc-target', mCrl(`mcrl-idp-bad-last-${s}`, {idpUris: [u(M_URI, M.last)], entries: mEntries(L)}));
  mtcNegative(`mtc-neg-idp-badgood-last-${s}`, 'mtc-target', mCrl(`mcrl-idp-badgood-last-${s}`, {idpUris: [u(M_URI, M.last), u(M_URI)], entries: mEntries(L)}));
  mtcNegative(`mtc-neg-target-nb-mid-${s}`, 'mtc-target-nb-mid', mCrl(`mcrl-nb-${s}`, {entries: mEntries(L, 'mtc-target-nb-mid')}));
}
mtcNegative('mtc-neg-crl-revtime-mid-L', 'mtc-target', mCrl('mcrl-rt-mid-L', {entries: mEntries(true, 'mtc-target', {atM: M.mid})}));
const mOcsp = (id, {paM, tid = 'mtc-target', R, ...single}) => put(id, () => ocsp({signerKey: mKey, rid: tlv(0xa1, mCaName), producedAt: MT - 1, paM,
  singles: [{serial: mtcSerials[tid], status: R ? 'revoked' : 'good', at: MT - 10, thisUpdate: MT - 1, ...single}], caName: mCaName, caKeyBits: mKey.bits}));
for (const R of [true, false]) {
  const s = R ? 'R' : 'G';
  mtcStatus(`mtc-st-control-${s}`, 'mtc-target', mOcsp(`mocsp-${s}`, {R}));
  mtcStatus(`mtc-st-pa-mid-${s}`, 'mtc-target', mOcsp(`mocsp-pa-mid-${s}`, {R, paM: M.mid}));
  mtcStatus(`mtc-st-tu-mid-${s}`, 'mtc-target', mOcsp(`mocsp-tu-mid-${s}`, {R, tuM: M.mid}));
  mtcStatus(`mtc-st-nu-mid-${s}`, 'mtc-target', mOcsp(`mocsp-nu-mid-${s}`, {R, nuM: M.mid}));
  mtcStatus(`mtc-st-target-nb-mid-${s}`, 'mtc-target-nb-mid', mOcsp(`mocsp-nb-${s}`, {R, tid: 'mtc-target-nb-mid'}));
}
mtcStatus('mtc-st-rt-mid-R', 'mtc-target', mOcsp('mocsp-rt-mid-R', {R: true, atM: M.mid}));

// Checks of the construction before anything is written.
const check = (label, value, wanted) => { if (value !== wanted) throw new Error(`${label}: ${value}, expected ${wanted}`); };
const issuance = assessRawMtcIssuance({certificateDer: obj['mtc-target'], policy: mtcPolicy});
check('mtc-target', `${issuance.decision} ${issuance.reason ?? ''}`.trim(), 'ISSUANCE_PROVEN');

const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
const corpus = {format: 'seven-bit-decode-v1',
  description: 'The seven-bit decode corpus for DER times and URIs (profile section P1.2.20). Each faulty object has one content ' +
    'octet of a UTCTime, GeneralizedTime or IA5String URI above 0x7f (first, middle or last position, or 0x80) or at 0x7f, and ' +
    'is signed over those bytes; each has a legal control. Rows run the status entry (status-crl, status-ocsp), the status ' +
    'history, the timestamp entry, TSA retirement (retire-crl, retire-ocsp), the archive TSA status step, an evidence record ' +
    '(ers) and the MTC status entry (mtc-status: OCSP of the MTC CA; mtc-negative: CRL of the MTC CA with negativeEvidence). ' +
    'Every signature is ML-DSA-87 and every key was generated in memory and discarded. Each expected result is the result of ' +
    'the reference at the commit that added the corpus.',
  sourceId: 'seven-bit-decode-source', compromiseMode: 'use-invalidity-date',
  status: {stateAt: STATE, knownAt: KNOWN, receiptAt: RECEIPT, distributionPoint: URI, deltaDistributionPoint: DELTA_URI,
    responderCrlDistributionPoint: RESP_URI, evaluatedAt: S + 2 * DAY, headObservedAt: HEAD,
    publicationPolicy: {logId, monitorId, logPublicKeySpkiBase64: logKey.spki.toString('base64'), monitorPublicKeySpkiBase64: monitorKey.spki.toString('base64')}, heads},
  tsa: {policyOid: POLICY, maxAccuracyMicros: 2000000, knownAt: TKNOWN, receiptAt: TRECEIPT, crlDistributionPoint: TSA_URI,
    responderCrlDistributionPoint: D_URI, stampMicros: [String(BigInt(T - 1) * 1000000n), String(BigInt(T + 1) * 1000000n)]},
  mtc: {ca: 'mtc-ca', policy: mtcPolicy, stateAt: MT, knownAt: MT + 1000, receiptAt: MT + 100, distributionPoint: M_URI},
  serials: Object.fromEntries(Object.entries(serials).map(([id, s]) => [id, String(s)])), rows: rows.length,
  objects: Object.fromEntries(Object.entries(obj).map(([id, bytes]) => [id, item(bytes)])), cases: rows};
// The expected result of each row: its result on this reference, written once.
const actual = new Map(results(corpus).map(r => [r.id, r.actual]));
for (const c of corpus.cases) c.expected = actual.get(c.id);
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
console.log(`${rows.length} rows, ${Object.keys(obj).length} objects`);
