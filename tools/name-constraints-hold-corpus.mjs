// Writes vectors/raw-name-constraints-hold.json: the name constraints corpus of the entries that hold a fault of the link they
// judge (RFC 5280 section 4.2.1.10) and read on, so that a revocation the record proves still decides: ordinary status by CRL
// and by a delegated responder (A), MTC status by CRL and by OCSP (B), TSA retirement over a CRL or an OCSP response (G) and the status history (H),
// whose delegated responders are held the same way. The faults are an octet above 0x7f in a base or a name, a base or name
// outside the name syntax, an excluded base that matches no name except one written identically, a name the comparison cannot
// read (a URI without a host, a name of an unsupported form, a directoryName that cannot be compared), and names of two kinds
// together. Each MTC target read by CRL carries a cRLDistributionPoints URI equal to the CRL's issuing distribution point, so its
// scope is proven. Of the rows with names of two kinds, K1 to K3 and K6 give the same result whether or not the target is listed;
// K4 and K5 do not: a listed target is REVOKED there. One row reads an entry this corpus does not change (the archive
// timestamp token).
// Every signature is ML-DSA-87; every key is a fresh in-memory key and is discarded, and only public objects are written.
// Each row carries `expected`, its result, and an interim row `unchanged`, the result of an entry this corpus does not change. The
// generator runs every row on the reference it is run with and writes the corpus only when every one gives its result. The corpus is generated once and frozen.
// Usage: node tools/name-constraints-hold-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {results} from '../reference/name-constraints-hold-run.mjs';
import {assessRawMtcIssuance} from '../reference/raw-mtc-issuance.mjs';

const OUTPUT = process.argv[2] ?? new URL('../vectors/raw-name-constraints-hold.json', import.meta.url);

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
const uint = (value, width) => hex(BigInt(value).toString(16).padStart(2 * width, '0'));
const enumerated = value => tlv(0x0a, Buffer.from([value]));
const digest = (algorithm, ...parts) => createHash(algorithm).update(cat(...parts)).digest();
const sha256 = (...parts) => digest('sha256', ...parts), sha512 = (...parts) => digest('sha512', ...parts);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1')), SHA512 = seq(oid('2.16.840.1.101.3.4.2.3'));
const stampText = seconds => `${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const time = seconds => tlv(0x18, Buffer.from(stampText(seconds)));
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));
const V3 = tlv(0xa0, integer(2)), V1_WRITTEN = tlv(0xa0, integer(0));
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
// A TeletexString common name with an octet outside ASCII: a directoryName that cannot be compared (RFC 4518).
const teletex = bytes => seq(set(seq(oid('2.5.4.3'), tlv(0x14, bytes))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const SIGNS = keyUsage(0x80, 7), RIGHT = extension('2.5.29.19', hex('3000'));
const TIME_STAMPING = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')));
const OCSP_SIGNING = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false);
const NOCHECK = extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false);
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions, version = V3) =>
  signed(seq(version, integer(serial), ALGORITHM, issuer, VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);
const uriName = text => tlv(0x86, Buffer.from(text, 'latin1'));
const dnsName = text => tlv(0x82, Buffer.from(text, 'latin1'));
const mailName = text => tlv(0x81, Buffer.from(text, 'latin1'));
const ridName = () => tlv(0x88, hex('2a03'));
const dirName = label => tlv(0xa4, name(label));
const cdpExt = uri => extension('2.5.29.31', seq(seq(tlv(0xa0, tlv(0xa0, uriName(uri))))), false);
const idpExt = (uri, ...flags) => extension('2.5.29.28', seq(tlv(0xa0, tlv(0xa0, uriName(uri))), ...flags));
const sanExt = names => extension('2.5.29.17', seq(...names), false);
const ncExt = ({permitted = [], excluded = []}) => extension('2.5.29.30', seq(
  ...(permitted.length ? [tlv(0xa0, ...permitted.map(b => seq(b)))] : []), ...(excluded.length ? [tlv(0xa1, ...excluded.map(b => seq(b)))] : [])));

// The fault classes: nc, the issuer's nameConstraints; san, the certificate's subjectAltName names; teletex, a subject that
// cannot be compared.
const CLASSES = {
  clean: {},
  // An octet above 0x7f in an excluded dNSName base.
  s1: {nc: {excluded: [dnsName('exa\x80mple.com')]}},
  // A dNSName with a trailing dot, outside the name syntax, under an excluded base it does not match.
  new: {nc: {excluded: [dnsName('example.com')]}, san: [dnsName('www.example.com.')]},
  // A subject that cannot be compared with an excluded directoryName base.
  existing: {nc: {excluded: [dirName('Evil target')]}, teletex: true},
  // Excluded bases that never match: a dNSName '""' and an rfc822Name '@example.com'.
  ebDns: {nc: {excluded: [dnsName('""')]}, san: [dnsName('www.example.com')]},
  ebMail: {nc: {excluded: [mailName('@example.com')]}, san: [mailName('a@example.com')]},
  // A name the comparison cannot read beside a name a base excludes, permits or ignores, in both orders.
  K1: {nc: {excluded: [uriName('.example.com'), dnsName('example.com')]}, san: [uriName('urn:example:a'), dnsName('www.example.com')]},
  K2: {nc: {excluded: [ridName(), dnsName('example.com')]}, san: [ridName(), dnsName('www.example.com')]},
  K3: {nc: {excluded: [uriName('.example.com'), dnsName('example.com')]}, san: [dnsName('www.example.com'), uriName('urn:example:a')]},
  K4: {nc: {excluded: [uriName('.example.com'), dnsName('example.com')]}, san: [uriName('urn:example:a'), dnsName('www.other.org')]},
  K5: {nc: {excluded: [ridName(), dnsName('example.com')]}, san: [ridName(), dnsName('www.other.org')]},
  K6: {nc: {permitted: [dnsName('example.com')], excluded: [uriName('.example.com')]}, san: [uriName('urn:example:a'), dnsName('www.other.org')]},
  // A base of an unsupported form while the target has no name of that form.
  RID: {nc: {excluded: [ridName()]}, san: [dnsName('www.example.com')]},
  // A seven-bit name and a name outside the syntax together under one excluded base.
  mo3: {nc: {excluded: [dnsName('example.com')]}, san: [dnsName('w\x80w.other.org'), dnsName('www.example.com.')]},
  // An octet above 0x7f in one excluded base and a name another excluded base covers.
  s1v: {nc: {excluded: [dnsName('exa\x80mple.com'), dnsName('example.com')]}, san: [dnsName('www.example.com')]},
  // A seven-bit name of a delegated responder.
  seven: {nc: {excluded: [dnsName('example.com')]}, san: [dnsName('w\x80w.other.org')]}};
const ncOf = c => c.nc ? [ncExt(c.nc)] : [];
const subjectOf = (c, label) => c.teletex ? teletex(hex('48e97374')) : name(label);
const sanOf = c => c.san ? [sanExt(c.san)] : [];

const obj = {};
const put = (id, bytes) => { if (obj[id]) throw new Error(`object ${id} twice`); obj[id] = bytes; return id; };
const cases = [];
const row = (id, expected, c) => cases.push({id, row: id, ...c, expected});

const S = 1798000000, DAY = 86400, WEEK = 7 * DAY, HEAD = S + DAY;
const STATE = S + 600, RECEIPT = S + 1800, KNOWN = S + 3600;
const URI = 'https://status.example.test/nc-hold.crl', M_URI = 'http://crl.example.test/nc-hold-mtc.crl';
const RESP_URI = 'https://status.example.test/nc-hold-responder.crl';
const sourceId = 'nc-hold-source';
const OTHER = {serial: 9999, at: S - 2 * DAY, reason: 4};
const crl = ({iname, ik, thisUpdate, entries, idp = null}) => signed(seq(integer(1), ALGORITHM, iname, time(thisUpdate), time(thisUpdate + WEEK),
  ...(entries.length ? [seq(...entries.map(e => seq(integer(e.serial), time(e.at),
    ...(e.reason == null ? [] : [seq(extension('2.5.29.21', enumerated(e.reason), false))]))))] : []),
  tlv(0xa0, seq(extension('2.5.29.20', integer(1), false), ...(idp ? [idp] : [])))), ik);
// An OCSP response the CA key signs (or a delegate, whose certificate it carries). status: good, revoked (at), hold (at),
// compromise (at).
const ocsp = (caName, caKey, targetSerial, status, producedAt, delegate = null) => {
  const certId = seq(SHA256, octets(sha256(caName)), octets(sha256(caKey.bits)), integer(targetSerial));
  const s = status.kind === 'good' ? hex('8000') : tlv(0xa1, time(status.at), ...(status.kind === 'hold' ? [tlv(0xa0, enumerated(6))]
    : status.kind === 'compromise' ? [tlv(0xa0, enumerated(1))] : []));
  const single = status.invalidity === undefined ? [] : [tlv(0xa1, seq(extension('2.5.29.24', time(status.invalidity), false)))];
  const id = delegate ? tlv(0xa2, octets(digest('sha1', delegate.key.bits))) : tlv(0xa1, caName);
  const data = seq(id, time(producedAt), seq(seq(certId, s, time(producedAt), tlv(0xa0, time(producedAt + WEEK)), ...single)));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(seq(data, ALGORITHM,
    bits(sign(null, data, (delegate ? delegate.key : caKey).privateKey)), ...(delegate ? [tlv(0xa0, seq(delegate.der))] : []))))));
};

// =====================================================================================================================
// A: ordinary status by CRL (the ISSUER link). One CA per class; the target carries the CRL's URI.
let serial = 6101;
const NF_A = 'UNSUPPORTED ISSUER_NAME_FORM_UNSUPPORTED', NC_A = 'REJECTED ISSUER_NAME_CONSTRAINTS', DER = 'REJECTED DER_MALFORMED';
const A = {};
for (const id of ['clean', 's1', 'new', 'existing', 'ebDns', 'ebMail', 'K1', 'K2', 'K3', 'K4', 'K5', 'K6', 'mo3', 's1v', 'RID']) {
  const c = CLASSES[id], caKey = key(), caName = name(`Name constraints hold CA ${id}`);
  const ca = put(`a-${id}-ca`, certify(serial++, caName, caKey, caName, caKey, [...CA, ...ncOf(c)]));
  const targetSerial = serial++;
  const target = put(`a-${id}-target`, certify(targetSerial, caName, caKey, subjectOf(c, `Name constraints hold target ${targetSerial}`), key(),
    [RIGHT, SIGNS, cdpExt(URI), ...sanOf(c)]));
  const U = put(`a-${id}-crl-U`, crl({iname: caName, ik: caKey, thisUpdate: S, entries: [OTHER]}));
  const L = put(`a-${id}-crl-L`, crl({iname: caName, ik: caKey, thisUpdate: S, entries: [OTHER, {serial: targetSerial, at: S - DAY}]}));
  A[id] = {caKey, caName, ca, target, targetSerial, U, L};
}
const statusCrl = (id, listed) => ({entry: 'status', kind: 'CRL', target: A[id].target, issuer: A[id].ca, record: A[id][listed ? 'L' : 'U']});
row('control-A-U', 'GOOD', statusCrl('clean', false));
row('control-A-L', 'REVOKED', statusCrl('clean', true));
row('R-A1', DER, statusCrl('s1', false));
row('R-A2', 'REVOKED', statusCrl('s1', true));
row('R-A4', 'REVOKED', {...statusCrl('s1', true), entry: 'status-for-history'});
row('R-A5', 'REVOKED', statusCrl('new', true));
row('R-A6', NF_A, statusCrl('new', false));
row('R-A7', 'REVOKED', statusCrl('existing', true));
row('R-A8', NF_A, statusCrl('existing', false));
row('A4', 'REVOKED', statusCrl('ebDns', true));
row('A4-U', NF_A, statusCrl('ebDns', false));
row('A7', 'REVOKED', statusCrl('ebMail', true));
row('A7-U', NF_A, statusCrl('ebMail', false));
// K rows: the hold column on entry A, with and without a listing.
const K_ROWS = {K1: [NC_A, NC_A], K2: [NC_A, NC_A], K3: [NC_A, NC_A], K4: ['REVOKED', NF_A], K5: ['REVOKED', NF_A], K6: [NC_A, NC_A]};
for (const [k, [listed, unlisted]] of Object.entries(K_ROWS)) {
  row(`${k}-A-L`, listed, statusCrl(k, true));
  row(`${k}-A-U`, unlisted, statusCrl(k, false));
}
// An excluded registeredID base covers no name of another form.
row('RID-A-L', 'REVOKED', statusCrl('RID', true));
row('RID-A-U', 'GOOD', statusCrl('RID', false));
row('MO3-A-L', 'REVOKED', statusCrl('mo3', true));
row('MO3-A-U', DER, statusCrl('mo3', false));
// A seven-bit base beside a base that excludes the target's name: the octet decides, as without a hold.
row('HP-A2', DER, statusCrl('s1v', true));
// A target outside the name syntax read with a CRL whose scope form is DER_MALFORMED (onlyContainsUserCerts written 00): the
// DER_MALFORMED mark comes before the name form code.
{
  const w = A.new;
  const record = put('a-new-crl-idp00', crl({iname: w.caName, ik: w.caKey, thisUpdate: S, entries: [OTHER], idp: idpExt(URI, tlv(0x81, hex('00')))}));
  row('HP-A1', DER, {entry: 'status', kind: 'CRL', target: w.target, issuer: w.ca, record});
}
// R-A3: an OCSP response of a clean delegate (cRLDistributionPoints, no nocheck) about the seven-bit target; the responder CRL
// lists the delegate.
{
  const w = A.s1, delegateKey = key(), delegateSerial = serial++;
  const delegate = put('a-s1-delegate', certify(delegateSerial, w.caName, w.caKey, name('Name constraints hold responder'), delegateKey,
    [RIGHT, SIGNS, OCSP_SIGNING, cdpExt(RESP_URI)]));
  const record = put('a-s1-delegate-ocsp', ocsp(w.caName, w.caKey, w.targetSerial, {kind: 'good'}, S, {key: delegateKey, der: obj[delegate]}));
  const responderCrl = put('a-s1-responder-crl', crl({iname: w.caName, ik: w.caKey, thisUpdate: S + 300,
    entries: [OTHER, {serial: delegateSerial, at: S - DAY, reason: 1}]}));
  row('R-A3', 'REJECTED RESPONDER_REVOKED', {entry: 'status', kind: 'OCSP', target: w.target, issuer: w.ca, record, responder: delegate,
    responderCrl});
}

// =====================================================================================================================
// MTC targets (B and the history): one MTC CA key and one witness; one CA certificate per class over the same key.
const SERIAL = 1n << 48n, MAX = 64n * SERIAL, CA_ID = hex('81fd5917'), ARC = 'oid/1.3.6.1.4.1.32473.23';
const WITNESS_ID = hex('81fd5918'), WITNESS_ARC = 'oid/1.3.6.1.4.1.32473.24';
const mtcCaName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), mtcCaKey = key(), witnessKey = key(), superiorName = name('Name constraints hold MTC superior');
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const mtcCertificate = (log, c, k, label, extra = []) => {
  const subject = subjectOf(c, label);
  const extensions = tlv(0xa3, seq(RIGHT, SIGNS, ...extra, ...sanOf(c))), origin = Buffer.from(`${ARC}.0.${log}`);
  const entry = sha256(hex('00'), hex('00000001'), V3, mtcCaName, VALIDITY, subject, ALGORITHM, octets(sha256(k.spki)), extensions);
  const proofRow = (id, arc, cosignerKey) => {
    const cosigner = Buffer.from(arc), subtree = cat(Buffer.from('subtree/v1\n\0', 'ascii'), Buffer.from([cosigner.length]), cosigner,
      Buffer.alloc(8), Buffer.from([origin.length]), origin, Buffer.alloc(8), uint(1, 8), entry);
    const value = sign(null, subtree, cosignerKey.privateKey);
    return cat(Buffer.from([id.length]), id, uint(value.length, 2), value);
  };
  const proofRows = cat(proofRow(CA_ID, ARC, mtcCaKey), proofRow(WITNESS_ID, WITNESS_ARC, witnessKey));
  return seq(seq(V3, integer(BigInt(log) << 48n), MTC_PROOF, mtcCaName, VALIDITY, subject, k.spki, extensions), MTC_PROOF,
    bits(cat(uint(0, 2), uint(0, 6), uint(1, 6), uint(0, 2), uint(proofRows.length, 3), proofRows)));
};
const mtcPolicy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(SERIAL), maxSerial: String(MAX),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: mtcCaKey.spki.toString('base64')},
    {idHex: WITNESS_ID.toString('hex'), role: 'witness', publicKeySpkiBase64: witnessKey.spki.toString('base64')}],
  requiredRoles: ['ca', 'witness'], revokedRanges: []};
const mtcCa = {};
let caSerial = 2, log = 1;
const mtcCaFor = id => mtcCa[id] ??= put(`mtc-ca-${id}`, certify(caSerial++, superiorName, superiorKey, mtcCaName, mtcCaKey,
  [...CA, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(SERIAL), integer(MAX))), ...ncOf(CLASSES[id])]));
const mtcTarget = (id, prefix, extra) => {
  const l = log++, der = mtcCertificate(l, CLASSES[id], key(), `Name constraints hold MTC target ${l}`, extra);
  if (assessRawMtcIssuance({certificateDer: der, policy: mtcPolicy}).decision !== 'ISSUANCE_PROVEN') throw new Error(`mtc issuance ${id}`);
  return {der: put(`${prefix}-${id}-target`, der), serial: BigInt(l) << 48n, ca: mtcCaFor(id)};
};

// B: MTC status (the MTC_TARGET link) by a CRL with an issuing distribution point equal to the target's cRLDistributionPoints
// URI, and by OCSP of the MTC CA.
const NF_B = 'UNSUPPORTED MTC_TARGET_NAME_FORM_UNSUPPORTED';
const B = {};
for (const id of ['clean', 's1', 'new', 'existing', 'ebDns']) {
  const t = mtcTarget(id, 'b', [cdpExt(M_URI)]);
  const listed = [{serial: SERIAL + 200n, at: S - 2 * DAY}, {serial: t.serial, at: S - DAY}];
  B[id] = {...t,
    crlU: put(`b-${id}-crl-U`, crl({iname: mtcCaName, ik: mtcCaKey, thisUpdate: S, entries: listed.slice(0, 1), idp: idpExt(M_URI)})),
    crlL: put(`b-${id}-crl-L`, crl({iname: mtcCaName, ik: mtcCaKey, thisUpdate: S, entries: listed, idp: idpExt(M_URI)})),
    ocspU: put(`b-${id}-ocsp-U`, ocsp(mtcCaName, mtcCaKey, t.serial, {kind: 'good'}, S)),
    ocspL: put(`b-${id}-ocsp-L`, ocsp(mtcCaName, mtcCaKey, t.serial, {kind: 'revoked', at: S - DAY}, S))};
}
const mtcRow = (id, kind, listed, entry = 'mtc-status') => ({entry, kind, target: B[id].der, issuer: B[id].ca,
  record: B[id][`${kind === 'CRL' ? 'crl' : 'ocsp'}${listed ? 'L' : 'U'}`]});
row('control-B-U', 'GOOD', mtcRow('clean', 'CRL', false));
row('control-B-L', 'REVOKED', mtcRow('clean', 'CRL', true));
row('R-B1', DER, mtcRow('s1', 'CRL', false));
row('R-B2', 'REVOKED', mtcRow('s1', 'CRL', true));
row('R-B3', 'REVOKED', mtcRow('s1', 'CRL', true, 'mtc-for-history'));
row('W12-B', 'REVOKED', mtcRow('new', 'CRL', true));
row('B-new-U', NF_B, mtcRow('new', 'CRL', false));
row('R-B8', 'REVOKED', mtcRow('existing', 'CRL', true));
row('B-existing-U', NF_B, mtcRow('existing', 'CRL', false));
row('R-B1 (OCSP)', DER, mtcRow('s1', 'OCSP', false));
row('R-B2 (OCSP)', 'REVOKED', mtcRow('s1', 'OCSP', true));
row('B4', 'REVOKED', mtcRow('ebDns', 'OCSP', true));
row('B4-U', NF_B, mtcRow('ebDns', 'OCSP', false));

// =====================================================================================================================
// G: TSA retirement over a CRL or an OCSP response (the TIMESTAMP_TSA link). Token at T; CRL issued at N = T + 25 days.
const T = 1796000000, N = T + 25 * DAY;
const POLICY = '1.3.6.1.4.1.55555.3161.41', TST_INFO = oid('1.2.840.113549.1.9.16.1.4');
const covered = put('covered', Buffer.from('CertConcord synthetic object for the name constraints hold corpus\n', 'utf8'));
const token = (tsa, caName) => {
  const info = seq(integer(1), oid(POLICY), seq(SHA256, octets(sha256(obj[covered]))), integer(tsa.serial), time(T), seq(integer(1)));
  const attributes = set(seq(oid('1.2.840.113549.1.9.3'), set(TST_INFO)), seq(oid('1.2.840.113549.1.9.4'), set(octets(sha512(info)))),
    seq(oid('1.2.840.113549.1.9.16.2.47'), set(seq(seq(seq(octets(sha256(tsa.der))))))));
  const signerInfo = seq(integer(1), seq(caName, integer(tsa.serial)), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, tsa.key.privateKey)));
  return seq(oid('1.2.840.113549.1.7.2'), tlv(0xa0, seq(integer(3), set(SHA512), seq(TST_INFO, tlv(0xa0, octets(info))),
    tlv(0xa0, tsa.der), set(signerInfo))));
};
const G = {};
const KEY_COMPROMISE = {at: T + DAY, reason: 1}, SUPERSEDED_AFTER = {at: T + DAY, reason: 4};
for (const [id, cls, version] of [['clean', 'clean'], ['s1', 's1'], ['new', 'new'], ['existing', 'existing'], ['ebDns', 'ebDns'],
  ['v1new', 'new', V1_WRITTEN]]) {
  const c = CLASSES[cls], caKey = key(), caName = name(`Name constraints hold TSA CA ${id}`);
  const ca = put(`g-${id}-ca`, certify(serial++, caName, caKey, caName, caKey, [...CA, ...ncOf(c)]));
  const tsaKey = key(), tsaSerial = serial++;
  const tsa = {serial: tsaSerial, key: tsaKey,
    der: certify(tsaSerial, caName, caKey, subjectOf(c, `Name constraints hold TSA ${tsaSerial}`), tsaKey, [RIGHT, SIGNS, TIME_STAMPING, ...sanOf(c)], version)};
  const tokenDer = token(tsa, caName);
  const listing = l => crl({iname: caName, ik: caKey, thisUpdate: N, entries: [{serial: 9999, at: T - 2 * DAY, reason: 4},
    ...(l ? [{serial: tsaSerial, ...l}] : [])]});
  G[id] = {ca, tsa: put(`g-${id}-tsa`, tsa.der), token: put(`g-${id}-token`, tokenDer),
    response: put(`g-${id}-response`, seq(seq(integer(0)), tokenDer)),
    none: put(`g-${id}-crl-none`, listing(null)), kc: put(`g-${id}-crl-kc`, listing(KEY_COMPROMISE)),
    after: put(`g-${id}-crl-after`, listing(SUPERSEDED_AFTER)),
    ...(['clean', 's1'].includes(id) ? {ocspGood: put(`g-${id}-ocsp-good`, ocsp(caName, caKey, tsaSerial, {kind: 'good'}, N)),
      ocspKc: put(`g-${id}-ocsp-kc`, ocsp(caName, caKey, tsaSerial, {kind: 'compromise', at: T + DAY}, N))} : {})};
}
const NF_G = 'UNSUPPORTED TIMESTAMP_TSA_NAME_FORM_UNSUPPORTED', KC = 'REJECTED TSA_KEY_COMPROMISE';
const NONE = 'INDETERMINATE TSA_CRL_NO_TARGET_REVOCATION', BOUNDED = 'BOUNDED_PRE_REVOCATION_CLAIM';
const retire = (id, record) => ({entry: 'retire-crl', tsa: G[id].tsa, issuer: G[id].ca, response: G[id].response, record: G[id][record]});
row('control-G-none', NONE, retire('clean', 'none'));
row('control-G-kc', KC, retire('clean', 'kc'));
row('control-G-after', BOUNDED, retire('clean', 'after'));
row('R-G1', DER, retire('s1', 'none'));
row('R-G2', KC, retire('s1', 'kc'));
row('R-G3', DER, retire('s1', 'after'));
row('R-G4', KC, retire('new', 'kc'));
row('R-G5', KC, retire('existing', 'kc'));
row('R-G6', NF_G, retire('existing', 'none'));
row('R-G7', NF_G, retire('new', 'none'));
row('R-G8', NF_G, retire('new', 'after'));
row('R-G9', NF_G, retire('existing', 'after'));
row('G4', KC, retire('ebDns', 'kc'));
row('G4-U', NF_G, retire('ebDns', 'none'));
const retireOcsp = (id, record) => ({...retire(id, record), entry: 'retire-ocsp'});
row('control-G-ocsp-good', NONE, retireOcsp('clean', 'ocspGood'));
row('control-G-ocsp-kc', KC, retireOcsp('clean', 'ocspKc'));
row('R-G10', KC, retireOcsp('s1', 'ocspKc'));
row('R-G11', DER, retireOcsp('s1', 'ocspGood'));
// A TSA certificate with its version written 0 and a name outside the syntax: the version's DER_MALFORMED mark comes before the
// name form code.
row('HP-G1', DER, retire('v1new', 'none'));
// The archive timestamp token of the document entries, which this corpus does not change: its result is in `unchanged`.
cases.push({id: 'token-G-new', row: 'token-G-new', interim: true, unchanged: NF_G, entry: 'token-held', tsa: G.new.tsa, issuer: G.new.ca, token: G.new.token});

// =====================================================================================================================
// H: the status history. Publication heads signed by one log key and one monitor key.
const logKey = key(), monitorKey = key(), logId = 'nc-hold-log', monitorId = 'nc-hold-monitor';
const rootOf = leaves => {
  if (leaves.length < 2) return leaves[0] ?? sha256();
  let split = 1;
  while (split * 2 < leaves.length) split *= 2;
  return sha256(hex('01'), rootOf(leaves.slice(0, split)), rootOf(leaves.slice(split)));
};
let heads = 0;
const headOf = (entryIds, issuedAt = HEAD, anchorSize = 0) => {
  const leaves = entryIds.map(id => sha256(hex('00'), obj[id]));
  const n = heads++;
  const record = (id, domain, value, k) => {
    const raw = Buffer.from(JSON.stringify(value), 'utf8');
    put(id, raw);
    put(`${id}-signature`, sign(null, cat(Buffer.from(domain, 'ascii'), raw), k.privateKey));
    return {raw, id};
  };
  const published = record(`head-${n}`, 'MTC-DV-PUBLICATION-HEAD-v1\0',
    {version: 1, logId, treeSize: leaves.length, rootSha256: rootOf(leaves).toString('hex'), issuedAt}, logKey);
  const monitor = record(`head-${n}-monitor`, 'MTC-DV-PUBLICATION-MONITOR-v1\0',
    {version: 1, monitorId, logId, headSha256: sha256(published.raw).toString('hex'), observedAt: issuedAt}, monitorKey);
  return {entries: entryIds, anchor: {treeSize: anchorSize, rootSha256: rootOf(leaves.slice(0, anchorSize)).toString('hex')},
    proofHex: anchorSize ? leaves[anchorSize].toString('hex') : '', head: published.id, monitor: monitor.id};
};
const historyRow = (id, expected, t, entryIds, later = null) => row(id, expected, {entry: 'history', target: t.der,
  issuer: t.ca, serial: String(t.serial), ...(t.mtc ? {mtc: true} : {}), resolution: headOf(entryIds),
  ...(later ? {later: [headOf([...entryIds, ...later], HEAD + 300, entryIds.length)]} : {})});

// Ordinary history targets (no cRLDistributionPoints), one CA per class, and MTC targets.
const hTargets = {};
for (const id of ['clean', 's1', 'new', 'existing']) {
  const c = CLASSES[id], caKey = key(), caName = name(`Name constraints hold history CA ${id}`);
  const ca = put(`h-${id}-ca`, certify(serial++, caName, caKey, caName, caKey, [...CA, ...ncOf(c)]));
  const ts = serial++;
  const ordinary = {der: put(`h-${id}-target`, certify(ts, caName, caKey, subjectOf(c, `Name constraints hold history target ${ts}`), key(),
    [RIGHT, SIGNS, ...sanOf(c)])), serial: ts, ca, caName, caKey};
  hTargets[id] = {ordinary, mtc: {...mtcTarget(id, 'hm'), caName: mtcCaName, caKey: mtcCaKey, mtc: true}};
}
const STATUS = {good: {kind: 'good', produced: S}, revoked: {kind: 'revoked', at: S + 1800, produced: S + 3600},
  laterGood: {kind: 'good', produced: S + 7200}, hold: {kind: 'hold', at: S + 1800, produced: S + 3600},
  headRevoked: {kind: 'revoked', at: HEAD + 50, invalidity: S + 1800, produced: HEAD + 100}, headGood: {kind: 'good', produced: HEAD + 100}};
const records = {};
const recordOf = (id, kind, status) => records[`${id}|${kind}|${status}`] ??= (() => {
  const t = hTargets[id][kind], s = STATUS[status];
  return put(`h-${id}-${kind}-${status}`, ocsp(t.caName, t.caKey, t.serial, s, s.produced));
})();
const HEADS = {'[GOOD]': ['good'], '[REVOKED]': ['revoked'], '[GOOD, REVOKED]': ['good', 'revoked'],
  '[REVOKED, later GOOD]': ['revoked', 'laterGood'], '[hold]': ['hold']};
const CLEAN = {'[GOOD]': 'ALLOW[0,604800)', '[REVOKED]': 'DENY[1800,inf)', '[GOOD, REVOKED]': 'DENY[1800,inf)',
  '[REVOKED, later GOOD]': 'throws HISTORY_STATUS_CONFLICT', '[hold]': 'UNKNOWN[1800,608400)'};
const NAMED = {'existing|ordinary|[REVOKED]': 'HX7', 'existing|mtc|[REVOKED]': 'HX8', 'existing|ordinary|[GOOD, REVOKED]': 'HX9',
  'existing|mtc|[GOOD, REVOKED]': 'HX10', 'existing|ordinary|[REVOKED, later GOOD]': 'HC7', 'existing|mtc|[REVOKED, later GOOD]': 'HC8',
  'new|ordinary|[GOOD, REVOKED]': 'W1', 'new|mtc|[GOOD, REVOKED]': 'W1', 's1|ordinary|[GOOD, REVOKED]': 'W2', 's1|mtc|[GOOD, REVOKED]': 'W2',
  'new|ordinary|[REVOKED, later GOOD]': 'W3', 'new|mtc|[REVOKED, later GOOD]': 'W3', 's1|ordinary|[REVOKED, later GOOD]': 'W3',
  's1|mtc|[REVOKED, later GOOD]': 'W3'};
const heldCode = (id, kind) => id === 's1' ? 'DER_MALFORMED' : `${kind === 'mtc' ? 'MTC_TARGET' : 'ISSUER'}_NAME_FORM_UNSUPPORTED`;
for (const id of ['clean', 's1', 'new', 'existing']) for (const kind of ['ordinary', 'mtc']) for (const [h, list] of Object.entries(HEADS)) {
  const held = `throws ${heldCode(id, kind)}`;
  const expected = id === 'clean' ? CLEAN[h] : {'[GOOD]': held, '[REVOKED]': 'DENY[1800,inf)', '[GOOD, REVOKED]': 'DENY[1800,inf)',
    '[REVOKED, later GOOD]': 'throws HISTORY_STATUS_CONFLICT', '[hold]': held}[h];
  const label = NAMED[`${id}|${kind}|${h}`];
  historyRow(`${label ? `${label} ` : ''}H ${id} ${kind} ${h}`, expected, hTargets[id][kind], list.map(s => recordOf(id, kind, s)));
}
// Later heads: a first head [GOOD], and a later head that adds a revocation or a good response.
const LATER_ROWS = [['control', 'clean', 'revoked'], ['control', 'clean', 'good'], ['HL13', 's1', 'revoked', 'ordinary'],
  ['HL14', 's1', 'revoked', 'mtc'], ['HL15', 'new', 'revoked', 'ordinary'], ['HL16', 'new', 'revoked', 'mtc'],
  ['HL17', 'existing', 'revoked', 'ordinary'], ['HL18', 'existing', 'revoked', 'mtc'], ['HL19', 's1', 'good'], ['HL20', 'new', 'good'],
  ['HL20', 'existing', 'good']];
for (const [label, id, add, only] of LATER_ROWS) for (const kind of only ? [only] : ['ordinary', 'mtc']) {
  const held = `throws ${heldCode(id, kind)}`;
  const expected = id === 'clean' ? (add === 'revoked' ? 'ALLOW[0,604800) DENY[1800,inf)' : 'ALLOW[0,604800)') : add === 'revoked' ? 'DENY[1800,inf)' : held;
  historyRow(`${label} H later ${id} ${kind} ${add}`, expected, hTargets[id][kind], [recordOf(id, kind, 'good')],
    [recordOf(id, kind, add === 'revoked' ? 'headRevoked' : 'headGood')]);
}
// R-A12, R-B15: the facts of a head [REVOKED] of the seven-bit target, assessed at a state before and at the revocation.
for (const [label, kind] of [['R-A12', 'ordinary'], ['R-B15', 'mtc']]) {
  const t = hTargets.s1[kind];
  row(label, 'INDETERMINATE HISTORY_COVERAGE_MISSING / REJECTED HISTORY_DENIED', {entry: 'history-assessed',
    target: t.der, issuer: t.ca, serial: String(t.serial), ...(kind === 'mtc' ? {mtc: true} : {}),
    resolution: headOf([recordOf('s1', kind, 'revoked')]), states: [600, 1800]});
}

// HD1 to HD7: a delegated responder (nocheck, carried in its responses, named by key) in the history of an ordinary target with no
// subjectAltName; the delegate's issuer carries the class's nameConstraints and the delegate its subject and names.
const HD_CLEAN = {HD1: 'DENY[1800,inf)', HD2: 'DENY[1800,inf)', HD3: 'ALLOW[0,604800) DENY[1800,inf)', HD4: 'ALLOW[0,604800) DENY[1800,inf)',
  HD5: 'DENY[1800,inf)', HD6: 'ALLOW[0,604800)', HD7: 'ALLOW[0,604800) DENY[1800,inf)'};
const HD_HELD = {...Object.fromEntries(['HD1', 'HD2', 'HD3', 'HD4', 'HD5'].map(x => [x, 'DENY[1800,inf)'])),
  HD6: 'throws RESPONDER_NAME_FORM_UNSUPPORTED', HD7: HD_CLEAN.HD7};
const HD_SEVEN = {...Object.fromEntries(['HD1', 'HD2', 'HD3', 'HD4', 'HD5', 'HD6'].map(x => [x, 'throws DER_MALFORMED'])), HD7: HD_CLEAN.HD7};
const HD_EXPECTED = {clean: HD_CLEAN, existing: HD_HELD, new: HD_HELD, seven: HD_SEVEN};
for (const id of ['clean', 'existing', 'new', 'seven']) {
  const c = CLASSES[id], caKey = key(), caName = name(`Name constraints hold delegate CA ${id}`), delegateKey = key();
  const caDer = certify(serial++, caName, caKey, caName, caKey, [...CA, ...ncOf(c)]);
  const ca = put(`hd-${id}-ca`, caDer);
  const delegate = {key: delegateKey, der: certify(serial++, caName, caKey, subjectOf(c, `Name constraints hold responder ${id}`), delegateKey,
    [RIGHT, SIGNS, OCSP_SIGNING, NOCHECK, ...sanOf(c)])};
  put(`hd-${id}-delegate`, delegate.der);
  const ts = serial++;
  const t = {der: put(`hd-${id}-target`, certify(ts, caName, caKey, name(`Name constraints hold delegate target ${ts}`), key(), [RIGHT, SIGNS])),
    serial: ts, ca};
  const r = (label, status, produced, by) => put(`hd-${id}-${label}-${by}`, ocsp(caName, caKey, ts, status, produced, by === 'delegate' ? delegate : null));
  const good = by => r('good', {kind: 'good'}, S, by), revoked = by => r('revoked', {kind: 'revoked', at: S + 1800}, S + 3600, by);
  const laterRevoked = by => r('later-revoked', STATUS.headRevoked, HEAD + 100, by);
  const ids = {goodCa: good('ca'), goodDelegate: good('delegate'), revokedCa: revoked('ca'), revokedDelegate: revoked('delegate'),
    laterCa: laterRevoked('ca'), laterDelegate: laterRevoked('delegate')};
  const HD = {HD1: [[ids.goodDelegate, ids.revokedCa]], HD2: [[ids.goodCa, ids.revokedDelegate]], HD3: [[ids.goodCa], [ids.laterDelegate]],
    HD4: [[ids.goodDelegate], [ids.laterCa]], HD5: [[ids.revokedDelegate]], HD6: [[ids.goodDelegate]], HD7: [[ids.goodCa], [ids.laterCa]]};
  for (const [label, [first, later]] of Object.entries(HD))
    historyRow(`${label} ${id}`, HD_EXPECTED[id][label], t, first, later);
  // R-C1 to R-C7: ordinary status by this delegate, at a state after the revocation. A name form fault is held, so a response that
  // lists the target is REVOKED and every other one has the fault's code; an octet above 0x7f is refused at once.
  const direct = (label, record, expected) => row(`${label} ${id}`, expected, {entry: 'status', kind: 'OCSP', target: t.der, issuer: ca, record,
    responder: `hd-${id}-delegate`, status: {stateAt: S + 3600, knownAt: S + 7200, receiptAt: S + 3660}});
  const [listed, unlisted] = {clean: ['control C listed', 'control C good'], existing: ['R-C4', 'R-C5'], new: ['R-C6', 'R-C7'],
    seven: ['R-C3', 'R-C1']}[id];
  // R-C2: a delegate of the same link without id-pkix-ocsp-nocheck, listed by the responder CRL, whatever its response states.
  {
    const own = key(), listedSerial = serial++;
    const der = put(`hd-${id}-crl-delegate`, certify(listedSerial, caName, caKey, subjectOf(c, `Name constraints hold listed responder ${id}`), own,
      [RIGHT, SIGNS, OCSP_SIGNING, cdpExt(RESP_URI), ...sanOf(c)]));
    const record = put(`hd-${id}-crl-delegate-ocsp`, ocsp(caName, caKey, ts, {kind: 'good'}, S, {key: own, der: obj[der]}));
    const responderCrl = put(`hd-${id}-responder-crl`, crl({iname: caName, ik: caKey, thisUpdate: S + 300,
      entries: [OTHER, {serial: listedSerial, at: S - DAY, reason: 1}]}));
    row(`R-C2 ${id}`, 'REJECTED RESPONDER_REVOKED', {entry: 'status', kind: 'OCSP', target: t.der, issuer: ca, record, responder: der, responderCrl});
  }
  direct(listed, ids.revokedDelegate, id === 'seven' ? DER : 'REVOKED');
  direct(unlisted, ids.goodDelegate, id === 'seven' ? DER : id === 'clean' ? 'GOOD' : 'UNSUPPORTED RESPONDER_NAME_FORM_UNSUPPORTED');
}

const corpus = {format: 'name-constraints-hold-v1',
  description: 'Name constraints faults held on the ordinary status, MTC status, TSA retirement and status history entries ' +
    '(RFC 5280 section 4.2.1.10): the record is read and a revocation it proves decides; ML-DSA-87 objects only.',
  sourceId, origin: S,
  status: {stateAt: STATE, knownAt: KNOWN, receiptAt: RECEIPT, distributionPoint: URI, responderCrlDistributionPoint: RESP_URI},
  mtc: {policy: mtcPolicy, distributionPoint: M_URI},
  tsa: {policyOid: POLICY, maxAccuracyMicros: 2000000, receiptAt: N + 60, knownAt: N + DAY},
  history: {evaluatedAt: S + 2 * DAY, headObservedAt: HEAD, assessedKnownAt: 7200, scope: 'issuer:nc-hold',
    publicationPolicy: {logId, monitorId, logPublicKeySpkiBase64: logKey.spki.toString('base64'),
      monitorPublicKeySpkiBase64: monitorKey.spki.toString('base64')}},
  rows: cases.filter(c => !c.interim).length,
  objects: Object.fromEntries(Object.entries(obj).map(([id, bytes]) => [id, {bytes: bytes.length, sha256: sha(bytes),
    derBase64: bytes.toString('base64')}])), cases};

const scored = cases.filter(c => !c.interim);
const actual = results(corpus, scored).map(r => r.actual);
const wrong = scored.map((c, i) => [c.row, c.expected, actual[i]]).filter(([, want, got]) => want !== got);
const interim = cases.filter(c => c.interim);
for (const [i, r] of results(corpus, interim).entries())
  if (r.actual !== interim[i].unchanged) throw new Error(`${r.id}: stated ${interim[i].unchanged}, measured ${r.actual}`);
if (wrong.length) {
  for (const [id, want, got] of wrong) console.log(`${id}: stated ${want}, measured ${got}`);
  throw new Error(`${wrong.length} rows differ`);
}
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
console.log(`${scored.length} rows, ${cases.length - scored.length} interim, ${Object.keys(obj).length} objects`);
