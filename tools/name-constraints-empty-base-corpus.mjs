// Writes vectors/raw-name-constraints-empty-base.json: the name constraints corpus for empty bases and bases that never match
// (RFC 5280 section 4.2.1.10): an empty excluded dNSName, rfc822Name or URI base, an empty permitted base, an excluded or
// permitted base that matches no name except one written identically, a base ".", single-label bases with one leading dot,
// and a URI without a host beside other URI names. Each row is read by one entry: the timestamp entry (F), ordinary status by
// CRL (A), MTC status by OCSP (B), ordinary status by a delegated responder (C), the archive TSA status step (D), TSA
// retirement over OCSP with a delegated responder (E) or over a CRL (G), and the status history (H), with the subtrees on the
// issuer of the certificate whose link the row judges. The delegate rows on D and E also carry two certificates of one
// delegate key in one response, in both orders.
// Every signature is ML-DSA-87; every key is a fresh in-memory key and is discarded, and only public objects are written.
// Each row carries `expected`, its result. The generator runs every row on the reference it is run with and writes the corpus
// only when every row gives it; the corpus is generated once and frozen.
// Usage: node tools/name-constraints-empty-base-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {DerError} from '../reference/der.mjs';
import {results} from '../reference/seven-bit-decode-run.mjs';
import {archiveTsaStatus} from '../reference/archive-tsa-status.mjs';
import {resolveStatusHistory} from '../reference/status-resolution.mjs';
import {assessRawMtcIssuance} from '../reference/raw-mtc-issuance.mjs';

const OUTPUT = process.argv[2] ?? new URL('../vectors/raw-name-constraints-empty-base.json', import.meta.url);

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

// RFC 9881: ML-DSA-87 without parameters.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));
const gText = s => `${new Date(s * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const gt = s => tlv(0x18, Buffer.from(gText(s), 'latin1'));
const ut = s => tlv(0x17, Buffer.from(gText(s).slice(2), 'latin1'));
const u = text => tlv(0x86, Buffer.from(text, 'latin1'));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const BC_EE = extension('2.5.29.19', hex('3000'));
const CA_EXT = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const SIGNS = keyUsage(0x80, 7);
const OCSP_SIGNING = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false);
const NOCHECK = extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false);
const TIME_STAMPING = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')));
const cdpExt = uri => extension('2.5.29.31', seq(seq(tlv(0xa0, tlv(0xa0, u(uri))))), false);
// GeneralName forms: D dNSName [2], M rfc822Name [1], U uniformResourceIdentifier [6].
const TAG = {D: 0x82, M: 0x81, U: 0x86};
const gn = ([form, text]) => tlv(TAG[form], Buffer.from(text, 'latin1'));
// nameConstraints (RFC 5280 section 4.2.1.10), critical unless crit is false.
const ncExt = ({P = [], E = [], crit = true}) => extension('2.5.29.30', seq(...(P.length ? [tlv(0xa0, ...P.map(b => seq(gn(b))))] : []),
  ...(E.length ? [tlv(0xa1, ...E.map(b => seq(gn(b))))] : [])), crit);
const sanExt = list => extension('2.5.29.17', seq(...list.map(gn)), false);
// A subject with a commonName and, when given, an IA5String emailAddress.
const subjectOf = (label, email) => email
  ? seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))), set(seq(oid('1.2.840.113549.1.9.1'), tlv(0x16, Buffer.from(email, 'latin1')))))
  : name(label);
const DAY = 86400, WEEK = 7 * DAY;
const NB0 = Date.UTC(2026, 0, 1) / 1000, NA0 = Date.UTC(2036, 0, 1) / 1000;
// A delegate written as v1 with extensions has a version form fault.
const V3 = tlv(0xa0, integer(2)), V1_WRITTEN = tlv(0xa0, integer(0));
const certify = ({serial, issuerName, issuerKey, subject, subjectKey, ext, version = V3}) =>
  signed(seq(version, integer(serial), ALGORITHM, issuerName, seq(ut(NB0), ut(NA0)), subject, subjectKey.spki, tlv(0xa3, seq(...ext))), issuerKey);
const crl = ({iname, ik, thisUpdate, entries = []}) => {
  const ents = entries.map(e => seq(integer(e.serial), gt(e.at), ...(e.reason != null ? [seq(extension('2.5.29.21', enumerated(e.reason), false))] : [])));
  return signed(seq(integer(1), ALGORITHM, iname, gt(thisUpdate), gt(thisUpdate + WEEK), ...(ents.length ? [seq(...ents)] : []),
    tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), ik);
};
const ocsp = ({signerKey, rid, producedAt, single, certs = [], caName, caKeyBits}) => {
  const s = single;
  const response = seq(seq(SHA256, octets(sha256(caName)), octets(sha256(caKeyBits)), integer(s.serial)),
    s.status === 'good' ? hex('8000') : tlv(0xa1, gt(s.at), ...(s.reason != null ? [tlv(0xa0, enumerated(s.reason))] : [])),
    gt(s.thisUpdate), tlv(0xa0, gt(s.thisUpdate + WEEK)));
  const data = seq(rid, gt(producedAt), seq(response));
  const basic = seq(data, ALGORITHM, bits(sign(null, data, signerKey.privateKey)), ...(certs.length ? [tlv(0xa0, seq(...certs))] : []));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(basic))));
};
const byKey = k => tlv(0xa2, octets(sha1(k.bits)));

const obj = {};
const put = (id, make) => { if (!(id in obj)) obj[id] = make(); return id; };
const ncId = n => JSON.stringify(n);

// Status world (entries A, C and H).
const S = 1798000000, HEAD = S + DAY;
const URI = 'https://status.example.test/empty-base.crl', RESP_URI = 'https://status.example.test/empty-base-responder.crl';
const cName = name('Empty base probe status CA'), cKey = key(), targetKey = key(), rKey = key(), rName = name('Empty base probe status responder');
const statusCas = new Map();
const statusCa = n => {
  if (!statusCas.has(ncId(n))) statusCas.set(ncId(n), put(`status-ca-${statusCas.size + 1}`, () =>
    certify({serial: 100 + statusCas.size, issuerName: cName, issuerKey: cKey, subject: cName, subjectKey: cKey, ext: [...CA_EXT, ncExt(n)]})));
  return statusCas.get(ncId(n));
};
const serials = {};
let targetSerial = 7001, rSerial = 7501;
const targets = new Map();
const target = (san, email = null, cdp = true) => {
  const k = JSON.stringify([san, email, cdp]);
  if (!targets.has(k)) {
    const serial = targetSerial++, id = `target-${serial}`;
    serials[id] = serial;
    put(id, () => certify({serial, issuerName: cName, issuerKey: cKey, subject: subjectOf(`Empty base probe target ${serial}`, email),
      subjectKey: targetKey, ext: [BC_EE, SIGNS, ...(cdp ? [cdpExt(URI)] : []), ...(san.length ? [sanExt(san)] : [])]}));
    targets.set(k, id);
  }
  return targets.get(k);
};
const responders = new Map();
const responder = (san, nocheck = false) => {
  const k = JSON.stringify([san, nocheck]);
  if (!responders.has(k)) {
    const serial = rSerial++, id = `responder-${serial}`;
    serials[id] = serial;
    put(id, () => certify({serial, issuerName: cName, issuerKey: cKey, subject: rName, subjectKey: rKey,
      ext: [BC_EE, SIGNS, OCSP_SIGNING, nocheck ? NOCHECK : cdpExt(RESP_URI), ...(san.length ? [sanExt(san)] : [])]}));
    responders.set(k, id);
  }
  return responders.get(k);
};
const OTHER = {serial: 9999, at: S - 2 * DAY, reason: 4};
const statusCrl = listed => put(`status-crl-${listed ?? 'none'}`, () =>
  crl({iname: cName, ik: cKey, thisUpdate: S, entries: [OTHER, ...(listed ? [{serial: serials[listed], at: S - DAY}] : [])]}));
const responderCrl = listed => put(`responder-crl-${listed ?? 'none'}`, () =>
  crl({iname: cName, ik: cKey, thisUpdate: S + 1200, entries: [OTHER, ...(listed ? [{serial: serials[listed], at: S - DAY, reason: 1}] : [])]}));
const T0 = target([]);
const delegatedResponse = good => put(`status-delegate-${good ? 'good' : 'revoked'}`, () => ocsp({signerKey: rKey, rid: byKey(rKey),
  producedAt: S, single: {serial: serials[T0], status: good ? 'good' : 'revoked', at: S - DAY, thisUpdate: S}, caName: cName, caKeyBits: cKey.bits}));

// History heads: one publication head and monitor record over the records, as the documents profile reads them.
const logKey = key(), monitorKey = key(), logId = 'empty-base-log', monitorId = 'empty-base-monitor';
const rootOf = leaves => {
  if (leaves.length < 2) return leaves[0] ?? sha256();
  let split = 1;
  while (split * 2 < leaves.length) split *= 2;
  return sha256(hex('01'), rootOf(leaves.slice(0, split)), rootOf(leaves.slice(split)));
};
const head = (id, entries) => {
  const leaves = entries.map(e => sha256(hex('00'), obj[e]));
  const record = (domain, value, k) => {
    const raw = Buffer.from(JSON.stringify(value), 'utf8');
    return [raw, sign(null, cat(Buffer.from(domain, 'ascii'), raw), k.privateKey)];
  };
  const [headRaw, headSignature] = record('MTC-DV-PUBLICATION-HEAD-v1\0', {version: 1, logId, treeSize: leaves.length,
    rootSha256: rootOf(leaves).toString('hex'), issuedAt: HEAD}, logKey);
  const [monitorRaw, monitorSignature] = record('MTC-DV-PUBLICATION-MONITOR-v1\0', {version: 1, monitorId, logId,
    headSha256: sha256(headRaw).toString('hex'), observedAt: HEAD}, monitorKey);
  Object.assign(obj, {[`${id}-head`]: headRaw, [`${id}-head-signature`]: headSignature, [`${id}-monitor`]: monitorRaw,
    [`${id}-monitor-signature`]: monitorSignature});
  return {entries, head: `${id}-head`};
};
const caOcsp = (t, good, producedAt, at) => put(`ca-ocsp-${t}-${good ? 'good' : 'revoked'}`, () => ocsp({signerKey: cKey, rid: tlv(0xa1, cName),
  producedAt, single: {serial: serials[t], status: good ? 'good' : 'revoked', at, thisUpdate: producedAt}, caName: cName, caKeyBits: cKey.bits}));
const HT = target([], null, false);
const delegateGood = certs => put(`history-delegate-good-${certs.join('-')}`, () => ocsp({signerKey: rKey, rid: byKey(rKey), producedAt: S,
  single: {serial: serials[HT], status: 'good', thisUpdate: S}, certs: certs.map(c => obj[c]), caName: cName, caKeyBits: cKey.bits}));

// TSA world (entries D, E, F and G).
const T = 1796000000, N = T + 25 * DAY;
const D_URI = 'https://status.example.test/empty-base-tsa-responder.crl';
const POLICY = '1.3.6.1.4.1.55555.3161.40', TST_INFO = oid('1.2.840.113549.1.9.16.1.4');
const covered = Buffer.from('CertConcord synthetic object for the name constraints empty-base corpus\n', 'utf8');
obj.covered = covered;
const tName = name('Empty base probe TSA CA'), tKey = key(), tsaKey = key(), dKey = key(), dName = name('Empty base probe TSA responder');
const tsaCas = new Map();
const tsaCa = n => {
  if (!tsaCas.has(ncId(n))) tsaCas.set(ncId(n), put(`tsa-ca-${tsaCas.size + 1}`, () =>
    certify({serial: 100 + tsaCas.size, issuerName: tName, issuerKey: tKey, subject: tName, subjectKey: tKey, ext: [...CA_EXT, ncExt(n)]})));
  return tsaCas.get(ncId(n));
};
let tsaSerial = 4001, dSerial = 4501, tokenSerial = 1;
const tsas = new Map();
const tsa = (san, email = null) => {
  const k = JSON.stringify([san, email]);
  if (!tsas.has(k)) {
    const serial = tsaSerial++, id = `tsa-${serial}`;
    serials[id] = serial;
    put(id, () => certify({serial, issuerName: tName, issuerKey: tKey, subject: subjectOf(`Empty base probe TSA ${serial}`, email),
      subjectKey: tsaKey, ext: [BC_EE, SIGNS, TIME_STAMPING, ...(san.length ? [sanExt(san)] : [])]}));
    tsas.set(k, id);
  }
  return tsas.get(k);
};
const token = t => put(`token-${t}`, () => {
  const info = seq(integer(1), oid(POLICY), seq(SHA256, octets(sha256(covered))), integer(tokenSerial++), gt(T), seq(integer(1)));
  const attributes = set(seq(oid('1.2.840.113549.1.9.3'), set(TST_INFO)), seq(oid('1.2.840.113549.1.9.4'), set(octets(sha512(info)))),
    seq(oid('1.2.840.113549.1.9.16.2.47'), set(seq(seq(seq(octets(sha256(obj[t]))))))));
  const signerInfo = seq(integer(1), seq(tName, integer(serials[t])), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, tsaKey.privateKey)));
  return seq(seq(integer(0)), seq(oid('1.2.840.113549.1.7.2'), tlv(0xa0, seq(integer(3), set(SHA512), seq(TST_INFO, tlv(0xa0, octets(info))),
    tlv(0xa0, obj[t]), set(signerInfo)))));
});
const T_OTHER = {serial: 9999, at: T - 2 * DAY, reason: 4};
const tsaCrl = listed => put(`tsa-crl-${listed ?? 'none'}`, () =>
  crl({iname: tName, ik: tKey, thisUpdate: N, entries: [T_OTHER, ...(listed ? [{serial: serials[listed], at: T - DAY, reason: 1}] : [])]}));
const TSA0 = tsa([]);
const delegates = new Map();
// A delegate of the TSA CA, all of one key: with a CRL distribution point, or with id-pkix-ocsp-nocheck.
const delegate = (san, {version = V3, nocheck = false} = {}) => {
  const k = JSON.stringify([san, version.toString('hex'), nocheck]);
  if (!delegates.has(k)) {
    const serial = dSerial++, id = `delegate-${serial}`;
    serials[id] = serial;
    put(id, () => certify({serial, version, issuerName: tName, issuerKey: tKey, subject: dName, subjectKey: dKey,
      ext: [BC_EE, SIGNS, OCSP_SIGNING, nocheck ? NOCHECK : cdpExt(D_URI), ...(san.length ? [sanExt(san)] : [])]}));
    delegates.set(k, id);
  }
  return delegates.get(k);
};
const delegateCrl = listed => put(`delegate-crl-${listed ?? 'none'}`, () =>
  crl({iname: tName, ik: tKey, thisUpdate: N + 600, entries: [T_OTHER, ...(listed ? [{serial: serials[listed], at: T - DAY, reason: 1}] : [])]}));
// Responses of the delegate key about the TSA: good; revoked a day before the token (reason unspecified); a day after it
// (unspecified, or keyCompromise).
const STATUS = {good: {status: 'good'}, before: {status: 'revoked', at: T - DAY, reason: 0}, after: {status: 'revoked', at: T + DAY, reason: 0},
  keyCompromise: {status: 'revoked', at: T + DAY, reason: 1}};
const delegateResponse = (certs, r) => put(`delegate-ocsp-${r}-${certs.join('-')}`, () => ocsp({signerKey: dKey, rid: byKey(dKey),
  producedAt: N, single: {serial: serials[TSA0], thisUpdate: N, ...STATUS[r]}, certs: certs.map(c => obj[c]), caName: tName, caKeyBits: tKey.bits}));

// MTC world (entry B): standalone MTC certificates of one MTC CA key, its representation with the row's subtrees.
const FIRST = 1n << 48n, LAST = (2n << 48n) + 255n, ARC = 'oid/1.3.6.1.4.1.32473.24';
const CA_ID = hex('81fd5918');
const mCaName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const supKey = key(), mKey = key(), mTargetKey = key(), supName = name('Empty base MTC superior');
const mtcCas = new Map();
const mtcCa = n => {
  if (!mtcCas.has(ncId(n))) mtcCas.set(ncId(n), put(`mtc-ca-${mtcCas.size + 1}`, () => certify({serial: 200 + mtcCas.size, issuerName: supName,
    issuerKey: supKey, subject: mCaName, subjectKey: mKey, ext: [...CA_EXT, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(FIRST), integer(LAST))), ncExt(n)]})));
  return mtcCas.get(ncId(n));
};
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const LABEL = Buffer.from('subtree/v1\n\0', 'ascii');
const uint = (value, width) => hex(BigInt(value).toString(16).padStart(2 * width, '0'));
const statement = (log, start, end, top) => {
  const cosigner = Buffer.from(ARC), origin = Buffer.from(`${ARC}.0.${log}`);
  return cat(LABEL, Buffer.from([cosigner.length]), cosigner, uint(0, 8), Buffer.from([origin.length]), origin, uint(start, 8), uint(end, 8), top);
};
const proofRow = (id, signature) => cat(Buffer.from([id.length]), id, uint(signature.length, 2), signature);
const mtcCert = ({serial, subject, san}) => {
  const log = Number(serial >> 48n), index = Number(serial & (FIRST - 1n)), fields = tlv(0xa3, seq(SIGNS, ...(san.length ? [sanExt(san)] : [])));
  const validity = seq(ut(NB0), ut(NA0));
  const leaf = sha256(hex('00'), hex('00000001'), V3, mCaName, validity, subject, ALGORITHM, octets(sha256(mTargetKey.spki)), fields);
  const sig = proofRow(CA_ID, sign(null, statement(log, index, index + 1, leaf), mKey.privateKey));
  return seq(seq(V3, integer(serial), MTC_PROOF, mCaName, validity, subject, mTargetKey.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(index, 6), uint(index + 1, 6), uint(0, 2), uint(sig.length, 3), sig)));
};
const MT = 1797000000;
const mtcPolicy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(FIRST), maxSerial: String(LAST),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: mKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};
let mtcIndex = 5n;
const mtcTargets = new Map();
const mtcTarget = san => {
  const k = JSON.stringify(san);
  if (!mtcTargets.has(k)) {
    const serial = FIRST + mtcIndex++, id = `mtc-target-${serial}`;
    serials[id] = serial;
    put(id, () => mtcCert({serial, subject: name(`Empty base MTC target ${serial}`), san}));
    const issuance = assessRawMtcIssuance({certificateDer: obj[id], policy: mtcPolicy});
    if (issuance.decision !== 'ISSUANCE_PROVEN') throw new Error(`${id}: ${issuance.decision}`);
    mtcTargets.set(k, id);
  }
  return mtcTargets.get(k);
};
const mtcOcsp = (t, revoked) => put(`mtc-ocsp-${t}-${revoked ? 'revoked' : 'good'}`, () => ocsp({signerKey: mKey, rid: tlv(0xa1, mCaName),
  producedAt: MT - 1, single: {serial: serials[t], status: revoked ? 'revoked' : 'good', at: MT - 10, thisUpdate: MT - 1}, caName: mCaName, caKeyBits: mKey.bits}));

// Results as the entries give them.
const ACCEPT = 'SIGNED_CLAIM', F_NC = 'REJECTED TIMESTAMP_TSA_NAME_CONSTRAINTS', F_NF = 'UNSUPPORTED TIMESTAMP_TSA_NAME_FORM_UNSUPPORTED';
const A_NC = 'REJECTED ISSUER_NAME_CONSTRAINTS', A_NF = 'UNSUPPORTED ISSUER_NAME_FORM_UNSUPPORTED';
const B_NC = 'REJECTED MTC_TARGET_NAME_CONSTRAINTS', B_NF = 'UNSUPPORTED MTC_TARGET_NAME_FORM_UNSUPPORTED';
const C_NC = 'REJECTED RESPONDER_NAME_CONSTRAINTS', RESPONDER_REVOKED = 'REJECTED RESPONDER_REVOKED';
const E_RESPONDER = 'REJECTED TSA_OCSP_RESPONDER', E_BEFORE = 'REJECTED TSA_TOKEN_NOT_BEFORE_REVOCATION', E_KEY = 'REJECTED TSA_KEY_COMPROMISE';
const E_OPEN = 'INDETERMINATE TSA_CRL_NO_TARGET_REVOCATION', E_BOUNDED = 'BOUNDED_PRE_REVOCATION_CLAIM';
const archiveResult = (status, supported, failure) => `tsaStatus=${status} supported=${supported} failure=${failure}`;
const D_REVOKED = archiveResult('REVOKED', false, 'REJECTED ARCHIVE_TSA_REVOKED'), D_NONE = archiveResult('NOT_REVOKED_IN_EVIDENCE', true, 'none');
const D_AFTER = archiveResult('REVOKED_AFTER', true, 'none'), D_COMPROMISED = archiveResult('COMPROMISED', false, 'INDETERMINATE ARCHIVE_TSA_COMPROMISED');
const DENY = 'facts DENY[1800,inf)', ALLOW = 'facts ALLOW[0,604800)';

// Subtrees: [side, form, value] lists; names: SAN [form, value] lists.
const nc = (P, E, crit = true) => ({P, E, crit});
const W = ['D', 'www.example.com'], WO = ['D', 'www.other.org'], WDOT = ['D', 'www.example.com.'];
const A = ['M', 'a@example.com'], UW = ['U', 'https://www.example.com/'], URN = ['U', 'urn:example:a'];
const Q2 = '""', SP = 'example.com ';
const E1 = nc([], [['D', '']]), E3 = nc([], [['D', Q2]]), P1 = nc([['D', '']], []), EXN = nc([], [['U', '.example.com']]);
const cases = [];
const add = (row, entry, refs, expected) => cases.push({id: `nceb-${row.toLowerCase()}`, row, entry, ...refs, expected});
const F = (row, n, san, expected, email = null) => {
  const t = tsa(san, email);
  add(row, 'timestamp', {tsa: t, response: token(t), issuer: tsaCa(n)}, expected);
};
const G = (row, n, san, listed, expected) => {
  const t = tsa(san);
  add(row, 'retire-crl', {tsa: t, response: token(t), issuer: tsaCa(n), record: tsaCrl(listed ? t : null), scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
    expected);
};
const Ar = (row, n, san, listed, expected) => {
  const t = target(san);
  add(row, 'status-crl', {target: t, record: statusCrl(listed ? t : null), issuer: statusCa(n)}, expected);
};
const Br = (row, n, san, listed, expected) => {
  const t = mtcTarget(san);
  add(row, 'mtc-status', {kind: 'OCSP', target: t, record: mtcOcsp(t, listed), mtcCa: mtcCa(n)}, expected);
};
// rec: good, revoked (the response revokes the target), listed (and the responder CRL lists the delegate).
const Cr = (row, n, san, rec, expected) => {
  const r = responder(san);
  add(row, 'status-ocsp', {target: T0, record: delegatedResponse(rec === 'good'), issuer: statusCa(n), responder: r,
    responderCrl: responderCrl(rec === 'listed' ? r : null)}, expected);
};
const Dr = (row, n, certs, r, expected) =>
  add(row, 'archive', {tsa: TSA0, issuer: tsaCa(n), crls: [delegateCrl(null)], ocsps: [delegateResponse(certs, r)]}, expected);
// Delegates with id-pkix-ocsp-nocheck and no CRL: the result also states latestRecordAt (N, the response's producedAt).
const DLr = (row, n, certs, r, expected) =>
  add(row, 'archive', {tsa: TSA0, issuer: tsaCa(n), crls: [], ocsps: [delegateResponse(certs, r)], latestRecordAt: true}, expected);
const Er = (row, n, certs, r, listed, expected) =>
  add(row, 'retire-ocsp', {tsa: TSA0, response: token(TSA0), issuer: tsaCa(n), record: delegateResponse(certs, r), responderCrl: delegateCrl(listed)},
    expected);
const Hr = (row, n, san, expected) => {
  const t = target(san);
  add(row, 'history', {target: t, serial: String(serials[t]), issuer: statusCa(n),
    ...head(`history-${row}`, [caOcsp(t, true, S), caOcsp(t, false, S + 3600, S + 1800)])}, expected);
};
const Qr = (row, n, certs, expected) =>
  add(row, 'history', {target: HT, serial: String(serials[HT]), issuer: statusCa(n), ...head(`history-${row}`, [delegateGood(certs)])},
    expected);

// Controls.
F('CT1', nc([], [['D', 'example.com']]), [W], F_NC);
F('CT2', nc([], [['M', 'example.com']]), [A], F_NC);
// An empty excluded base covers every name of its form, with or without a permitted base, critical or not.
F('1D1', E1, [W], F_NC);
F('1D2', E1, [A], ACCEPT);
F('1D3', E1, [], ACCEPT);
F('1D4', nc([['D', 'example.com']], [['D', '']]), [W], F_NC);
F('1D5', nc([], [['D', '']], false), [W], F_NC);
F('1D6', nc([], [['D', ''], ['D', 'example.com']]), [WO], F_NC);
F('1D7', E1, [WDOT], F_NC);
F('1D8', nc([], [['D', '']], false), [A], ACCEPT);
F('1M1', nc([], [['M', '']]), [A], F_NC);
F('1M2', nc([], [['M', '']]), [W], ACCEPT);
F('1M3', nc([], [['M', '']]), [], F_NC, 'a@example.com');
F('1M4', nc([['M', 'example.com']], [['M', '']]), [A], F_NC);
F('1M5', nc([], [['M', '']], false), [A], F_NC);
F('1M6', nc([], [['M', '']], false), [W], ACCEPT);
F('1U1', nc([], [['U', '']]), [UW], F_NC);
F('1U2', nc([], [['U', '']]), [W], ACCEPT);
F('1U3', nc([['U', '.example.com']], [['U', '']]), [UW], F_NC);
F('1U4', nc([], [['U', '']]), [URN], F_NF);
F('1U5', nc([], [['U', '']], false), [UW], F_NC);
F('1U6', nc([], [['U', '']], false), [W], ACCEPT);
// A URI without a host beside one with a host, in either order.
F('1U7', nc([], [['U', '']]), [URN, UW], F_NC);
F('1U8', nc([], [['U', '']]), [UW, URN], F_NC);
// An empty permitted base is compared as written.
F('2D1', P1, [W], F_NC);
F('2D2', P1, [A], ACCEPT);
F('2D3', nc([['D', ''], ['D', 'example.com']], []), [W], ACCEPT);
F('2D4', P1, [WDOT], F_NF);
F('2D5', nc([['D', '']], [], false), [W], F_NC);
F('2M1', nc([['M', '']], []), [A], F_NC);
F('2M2', nc([['M', '']], []), [W], ACCEPT);
F('2M3', nc([['M', ''], ['M', 'example.com']], []), [A], ACCEPT);
F('2U1', nc([['U', '']], []), [UW], F_NC);
F('2U2', nc([['U', '']], []), [W], ACCEPT);
F('2U3', nc([['U', ''], ['U', '.example.com']], []), [UW], ACCEPT);
// An excluded base that never matches refuses only a certificate with a name of its form, after the comparison.
F('3D1', E3, [W], F_NF);
F('3D2', E3, [A], ACCEPT);
F('3D3', E3, [], ACCEPT);
F('3D4', nc([], [['D', Q2], ['D', 'example.com']]), [W], F_NC);
F('3D5', nc([['D', 'example.com']], [['D', Q2]]), [W], F_NF);
F('3D6', nc([], [['D', SP]]), [WO], F_NF);
F('3D7', nc([], [['D', Q2]], false), [W], F_NF);
F('3D8', nc([], [['D', '*.example.com']]), [WO], ACCEPT);
F('3D9', nc([], [['D', '_dmarc.example.com']]), [WO], ACCEPT);
F('3D10', nc([], [['D', Q2]], false), [A], ACCEPT);
F('3M1', nc([], [['M', '@example.com']]), [A], F_NF);
F('3M2', nc([], [['M', '@example.com']]), [W], ACCEPT);
F('3M3', nc([], [['M', '@example.com'], ['M', 'example.com']]), [A], F_NC);
F('3M4', nc([], [['M', '@example.com']]), [], F_NF, 'a@example.com');
F('3M5', nc([], [['M', '@example.com']], false), [A], F_NF);
F('3M6', nc([], [['M', 'b@example.com']]), [A], ACCEPT);
F('3M7', nc([], [['M', '@example.com']], false), [W], ACCEPT);
F('3M8', nc([], [['M', '@example.com']]), [['M', '@example.com']], F_NC);
F('3U1', nc([], [['U', Q2]]), [UW], F_NF);
F('3U2', nc([], [['U', Q2]]), [W], ACCEPT);
// A permitted base written so is compared as written.
F('4D1', nc([['D', SP]], []), [W], F_NC);
F('4D2', nc([['D', SP], ['D', 'example.com']], []), [W], ACCEPT);
F('4D3', nc([['D', SP]], []), [A], ACCEPT);
F('4D4', nc([['D', Q2]], []), [W], F_NC);
F('4D5', nc([['D', Q2], ['D', 'example.com']], []), [W], ACCEPT);
F('4M1', nc([['M', '@example.com']], []), [A], F_NC);
F('4M2', nc([['M', '@example.com'], ['M', 'example.com']], []), [A], ACCEPT);
F('4M3', nc([['M', '@example.com']], []), [W], ACCEPT);
F('4M4', nc([['M', '@example.com'], ['M', 'example.com']], [], false), [A], ACCEPT);
F('4U1', nc([['U', Q2]], []), [UW], F_NC);
F('4U2', nc([['U', Q2], ['U', '.example.com']], []), [UW], ACCEPT);
// Other bases outside the name syntax refuse the link whatever its names; "." is an empty label.
F('5D1', nc([], [['D', 'example..com']]), [A], F_NF);
F('5D2', nc([], [['D', 'example.com.']]), [A], F_NF);
F('5D3', nc([], [['D', 'exa\x01mple.com']]), [A], F_NF);
F('5D4', nc([], [['D', ''], ['D', 'example..com']]), [A], F_NF);
F('5D5', nc([], [['D', '.']]), [A], F_NF);
F('5M1', nc([], [['M', 'example.com.']]), [W], F_NF);
F('5M2', nc([], [['M', '.']]), [W], F_NF);
F('5U1', nc([], [['U', '192.0.2.1']]), [W], F_NF);
F('5U2', nc([], [['U', '.']]), [W], F_NF);
// Single-label bases with one leading dot.
F('6D1', nc([['D', '.gr']], []), [['D', 'www.example.gr']], ACCEPT);
F('6D2', nc([['D', '.gr']], []), [W], F_NC);
F('6D3', nc([], [['D', '.mil']]), [['D', 'www.army.mil']], F_NC);
F('6D4', nc([], [['D', '.mil']]), [W], ACCEPT);
F('6D5', nc([['D', '.gr']], [], false), [['D', 'www.example.gr']], ACCEPT);
F('6M1', nc([['M', '.gr']], []), [['M', 'a@mail.example.gr']], ACCEPT);
F('6U1', nc([['U', '.gr']], []), [['U', 'https://www.example.gr/']], ACCEPT);
F('FX', EXN, [URN], F_NF);
// Ordinary status by CRL (the target's link).
Ar('A1', E1, [W], false, A_NC);
Ar('A2', E1, [W], true, A_NC);
Ar('A3', E3, [W], false, A_NF);
Ar('A5', E1, [], true, 'REVOKED');
Ar('A6', P1, [W], true, A_NC);
Ar('A8', nc([], [['M', '']]), [A], false, A_NC);
Ar('A9', E3, [], false, 'GOOD');
Ar('A10', nc([], [['U', '']]), [UW], true, A_NC);
Ar('AX', EXN, [URN], false, A_NF);
// MTC status (the MTC target's link).
Br('B1', E1, [W], false, B_NC);
Br('B2', E1, [W], true, B_NC);
Br('B3', E3, [W], false, B_NF);
Br('B5', P1, [W], true, B_NC);
Br('B6', E1, [], true, 'REVOKED');
Br('BX', EXN, [URN], false, B_NF);
// Ordinary status by a delegated responder (the delegate's link; the target has no SAN).
Cr('C1', E1, [W], 'good', C_NC);
Cr('C2', E1, [W], 'listed', RESPONDER_REVOKED);
Cr('C3', E3, [W], 'revoked', 'REVOKED');
Cr('C4', E3, [W], 'listed', RESPONDER_REVOKED);
Cr('C5', P1, [W], 'revoked', C_NC);
Cr('C5L', P1, [W], 'listed', RESPONDER_REVOKED);
Cr('C6', E1, [], 'revoked', 'REVOKED');
Cr('C7', E1, [W], 'revoked', C_NC);
Cr('CX', EXN, [URN], 'revoked', 'REVOKED');
// The archive TSA status step: a delegate whose link violates only an empty excluded base, or has a base that never matches, is read; beside a certificate of the
// same key without that fault it takes no part; a version fault is removed first.
const dW = delegate([W]), dClean = delegate([]), dVersion = delegate([], {version: V1_WRITTEN});
Dr('D1', E1, [dW], 'before', D_REVOKED);
Dr('D2', E3, [dW], 'before', D_REVOKED);
Dr('D3', E1, [dClean], 'before', D_REVOKED);
Dr('D4', P1, [dW], 'before', D_NONE);
Dr('D5', E1, [dW], 'good', D_NONE);
Dr('D6', P1, [dW], 'good', D_NONE);
Dr('D7', E3, [dW], 'good', D_NONE);
Dr('DX', EXN, [delegate([URN])], 'before', archiveResult('UNREAD_RECORD', false, 'INDETERMINATE RESPONDER_NAME_FORM_UNSUPPORTED'));
Dr('DP1', E1, [dW, dClean], 'before', D_REVOKED);
Dr('DP2', E1, [dClean, dW], 'before', D_REVOKED);
Dr('DP3', E1, [dW, dVersion], 'before', D_REVOKED);
Dr('DP4', E1, [dVersion, dW], 'before', D_REVOKED);
Dr('DP5', E1, [dW, dClean], 'good', D_NONE);
Dr('DP6', E1, [dClean, dW], 'good', D_NONE);
Dr('DP7', E1, [dW, dVersion], 'good', D_NONE);
Dr('DP8', E1, [dVersion, dW], 'good', D_NONE);
Dr('DC1', E1, [dClean], 'good', D_NONE);
Dr('DC2', E1, [dVersion], 'before', D_REVOKED);
Dr('DC3', E1, [dVersion], 'good', D_NONE);
Dr('DQA1', E1, [dW, dClean], 'after', D_AFTER);
Dr('DQA2', E1, [dClean, dW], 'after', D_AFTER);
Dr('DQK1', E1, [dW, dClean], 'keyCompromise', D_COMPROMISED);
Dr('DQK2', E1, [dClean, dW], 'keyCompromise', D_COMPROMISED);
Dr('DQCA', E1, [dClean], 'after', D_AFTER);
Dr('DQCK', E1, [dClean], 'keyCompromise', D_COMPROMISED);
const dWn = delegate([W], {nocheck: true});
DLr('D5L', E1, [dWn], 'good', `${D_NONE} latestRecordAt=N`);
DLr('D6L', P1, [dWn], 'good', `${D_NONE} latestRecordAt=null`);
// TSA retirement over OCSP: a delegate whose link violates an empty excluded base is no signer; the name form fault of a base that
// never matches is held. The responder CRL compares every carried certificate.
Er('E1', E1, [dW], 'before', null, E_RESPONDER);
Er('E2', E1, [dW], 'before', dW, E_RESPONDER);
Er('E3', E3, [dW], 'before', null, E_BEFORE);
Er('E4', P1, [dW], 'before', null, E_RESPONDER);
Er('E4L', P1, [dW], 'before', dW, E_RESPONDER);
Er('E5', E1, [dClean], 'before', null, E_BEFORE);
Er('E6', E3, [dW], 'before', dW, RESPONDER_REVOKED);
Er('EX', EXN, [delegate([URN])], 'before', null, E_BEFORE);
Er('EPG1', E1, [dW, dClean], 'good', null, E_OPEN);
Er('EPG2', E1, [dClean, dW], 'good', null, E_OPEN);
Er('EPA1', E1, [dW, dClean], 'after', null, E_BOUNDED);
Er('EPA2', E1, [dClean, dW], 'after', null, E_BOUNDED);
Er('EPB1', E1, [dW, dClean], 'before', null, E_BEFORE);
Er('EPB2', E1, [dClean, dW], 'before', null, E_BEFORE);
Er('EPK1', E1, [dW, dClean], 'keyCompromise', null, E_KEY);
Er('EPK2', E1, [dClean, dW], 'keyCompromise', null, E_KEY);
Er('EPL1', E1, [dW, dClean], 'good', dW, RESPONDER_REVOKED);
Er('EPL2', E1, [dClean, dW], 'good', dW, RESPONDER_REVOKED);
Er('ECG', E1, [dClean], 'good', null, E_OPEN);
Er('ECA', E1, [dClean], 'after', null, E_BOUNDED);
Er('ECB', E1, [dClean], 'before', null, E_BEFORE);
Er('ECK', E1, [dClean], 'keyCompromise', null, E_KEY);
Er('ECL', E1, [dClean], 'good', dW, E_OPEN);
Er('ERA1', P1, [dW, dClean], 'after', null, E_BOUNDED);
Er('ERA2', P1, [dClean, dW], 'after', null, E_BOUNDED);
// TSA retirement over a CRL (the TSA's own link).
G('G1', E1, [W], false, F_NC);
G('G2', E1, [W], true, F_NC);
G('G3', E3, [W], false, F_NF);
G('G5', P1, [W], true, F_NC);
G('G6', E1, [], true, E_KEY);
G('G7', E3, [], false, E_OPEN);
G('GX', EXN, [URN], false, F_NF);
// The status history: the target's link over [GOOD, REVOKED], and one GOOD record of a delegate key whose certificates the record
// carries (id-pkix-ocsp-nocheck).
Hr('H1', E1, [W], 'throws ISSUER_NAME_CONSTRAINTS');
Hr('HC', E1, [], DENY);
Hr('HR', P1, [W], 'throws ISSUER_NAME_CONSTRAINTS');
const hEmpty = responder([W], true), hClean = responder([], true);
Qr('CQ1', E1, [hEmpty, hClean], 'throws OCSP_RESPONDER_AMBIGUOUS');
Qr('CQ2', E1, [hClean, hEmpty], 'throws OCSP_RESPONDER_AMBIGUOUS');
Qr('CQC', E1, [hClean], ALLOW);
Qr('CQE', E1, [hEmpty], 'throws RESPONDER_NAME_CONSTRAINTS');
Qr('CQR', P1, [hEmpty], 'throws RESPONDER_NAME_CONSTRAINTS');
Qr('CQRC', P1, [hClean], ALLOW);

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const corpus = {format: 'name-constraints-empty-base-v1',
  description: 'Name constraints with empty bases and bases that never match: an empty excluded dNSName, rfc822Name or URI ' +
    'base, an empty permitted base, an excluded or permitted base that matches no name except one written identically, a base ' +
    '".", single-label bases with one leading dot and a URI without a host beside other URI names, each on the link one entry ' +
    'judges: the timestamp, ordinary status by CRL and by a delegated responder, MTC status, the archive TSA status step, TSA ' +
    'retirement over OCSP and over a CRL, and the status history; the delegate rows also carry two certificates of one key in ' +
    'one response, in both orders. Every signature is ML-DSA-87 and every key was generated in memory and discarded.',
  sourceId: 'empty-base-source', compromiseMode: 'use-invalidity-date',
  status: {stateAt: S + 600, knownAt: S + 3600, receiptAt: S + 1800, distributionPoint: URI, responderCrlDistributionPoint: RESP_URI},
  tsa: {policyOid: POLICY, maxAccuracyMicros: 2000000, knownAt: N + 3600, receiptAt: N + 120, responderCrlDistributionPoint: D_URI,
    stampMicros: [String(BigInt(T - 1) * 1000000n), String(BigInt(T + 1) * 1000000n)], producedAt: N},
  mtc: {policy: mtcPolicy, stateAt: MT, knownAt: MT + 1000, receiptAt: MT + 100},
  history: {origin: S, evaluatedAt: S + 2 * DAY, headObservedAt: HEAD, publicationPolicy: {logId, monitorId,
    logPublicKeySpkiBase64: logKey.spki.toString('base64'), monitorPublicKeySpkiBase64: monitorKey.spki.toString('base64')}},
  rows: cases.length,
  objects: Object.fromEntries(Object.entries(obj).map(([id, bytes]) => [id, {bytes: bytes.length, sha256: sha(bytes),
    derBase64: bytes.toString('base64')}])), cases};

// The result of every row on this reference, in the form of `expected` (as the corpus test reads it).
const der = id => Buffer.from(corpus.objects[id].derBase64, 'base64');
const historyResult = c => {
  const h = corpus.history, issuerDer = der(c.issuer), origin = h.origin;
  const r = resolveStatusHistory({targetDer: der(c.target), issuerDer, evaluatedAt: h.evaluatedAt,
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: `serial:${c.serial}`, scope: 'issuer:empty-base',
      sourceId: corpus.sourceId, kind: 'OCSP', compromiseMode: 'revocation-time-only', crlDistributionPoint: null, issuerSha256: sha(issuerDer)},
    publicationPolicy: h.publicationPolicy, premises: {sourceRoster: [corpus.sourceId], rosterComplete: true, noBypass: true,
      publicationDeadlineSeconds: 60, headObservedAt: h.headObservedAt},
    resolutionHead: {entries: c.entries.map(der), anchor: {treeSize: 0, rootSha256: sha(Buffer.alloc(0))}, proof: Buffer.alloc(0),
      head: {raw: der(c.head), signature: der(`${c.head}-signature`)},
      monitor: {raw: der(c.head.replace(/-head$/, '-monitor')), signature: der(c.head.replace(/-head$/, '-monitor-signature'))}}});
  if (r.decision !== 'HISTORY_FACTS_RESOLVED') return `${r.decision} ${r.reason ?? ''}`.trim();
  const end = x => x.stateUntil === Number.MAX_SAFE_INTEGER ? 'inf' : x.stateUntil - origin;
  return `facts ${r.facts.map(x => `${x.decision}[${x.stateFrom - origin},${end(x)})`).join(' ')}`;
};
const archiveResultOf = c => {
  const ts = corpus.tsa;
  const s = archiveTsaStatus({admitted: [{tsaDer: der(c.tsa), issuerDer: der(c.issuer)}], crls: c.crls.map(der), ocsps: c.ocsps.map(der),
    stamps: [{tsa: 0, lowerMicros: BigInt(ts.stampMicros[0]), upperMicros: BigInt(ts.stampMicros[1])}]});
  const f = s.failure;
  const latest = s.latestRecordAt === null ? 'null' : s.latestRecordAt === ts.producedAt ? 'N' : String(s.latestRecordAt);
  return `${archiveResult(s.statuses[0].tsaStatus, s.supported[0], f ? `${f.decision} ${f.code}` : 'none')}` +
    (c.latestRecordAt ? ` latestRecordAt=${latest}` : '');
};
const result = c => {
  try {
    if (c.entry === 'history') return historyResult(c);
    if (c.entry === 'archive') return archiveResultOf(c);
    return results({...corpus, mtc: {...corpus.mtc, ca: c.mtcCa}, cases: [c]})[0].actual;
  } catch (error) {
    if (error instanceof DerError || /^[A-Z][A-Z0-9_]*$/.test(error?.code ?? '')) return `throws ${error.code}`;
    throw error;
  }
};
const actual = cases.map(result);
const wrong = cases.map((c, i) => [c.row, c.expected, actual[i]]).filter(([, want, got]) => want !== got);
if (wrong.length) {
  for (const [row, want, got] of wrong) console.log(`${row}: stated ${want}, measured ${got}`);
  throw new Error(`${wrong.length} rows differ`);
}
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
console.log(`${cases.length} rows, ${Object.keys(obj).length} objects`);
