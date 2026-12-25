// Writes vectors/raw-evaluation-time.json: CAdES, PAdES and JAdES B-LTA and CAdES-E-ERS documents whose archive evidence or
// status records are later than an early evaluation time (profile section P6.2). Every signature is ML-DSA. Every key is
// generated in memory and discarded; only public certificates and documents are written. The corpus is generated once and frozen.
// With tsa-ocsp it writes vectors/raw-evaluation-time-tsa-ocsp.json: documents with an OCSP response about the archive TSA.
// Usage: node tools/evaluation-time-corpus.mjs [tsa-ocsp]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const root = new URL('../', import.meta.url);
const TYPE = 'ml-dsa-87';
const TSA_OCSP = process.argv[2] === 'tsa-ocsp';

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
const digest = (name, ...parts) => createHash(name).update(cat(...parts)).digest();
const sha256 = (...parts) => digest('sha256', ...parts), sha512 = (...parts) => digest('sha512', ...parts);
const hash = {sha256: [sha256, seq(oid('2.16.840.1.101.3.4.2.1'))], sha512: [sha512, seq(oid('2.16.840.1.101.3.4.2.3'))]};
const stampText = seconds => `${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const time = seconds => tlv(0x18, Buffer.from(stampText(seconds)));
const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), base64: bytes.toString('base64')});

const OID = {signedData: oid('1.2.840.113549.1.7.2'), data: oid('1.2.840.113549.1.7.1'), tstInfo: oid('1.2.840.113549.1.9.16.1.4'),
  contentType: oid('1.2.840.113549.1.9.3'), messageDigest: oid('1.2.840.113549.1.9.4'),
  signingCertificateV2: oid('1.2.840.113549.1.9.16.2.47'), signatureTimeStamp: oid('1.2.840.113549.1.9.16.2.14'),
  archiveTimeStampV3: oid('0.4.0.1733.2.4'), hashIndexV3: oid('0.4.0.19122.1.5'), externalEvidence: oid('1.2.840.113549.1.9.16.2.50'),
  revocationValues: oid('1.2.840.113549.1.9.16.2.24'), riOcsp: oid('1.3.6.1.5.5.7.16.2'), ocspBasic: oid('1.3.6.1.5.5.7.48.1.1')};
// RFC 9881 section 2 and RFC 9882: ML-DSA-87 without parameters.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync(TYPE);
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  // An ML-DSA-87 public key has 2592 bytes.
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// Certificates
const VERSION = tlv(0xa0, integer(2));
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions) => signed(seq(VERSION, integer(serial), ALGORITHM, issuer,
  VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);

// The MTC issuance: a superior, the CA representation with the MTC CA extension, and one standalone target.
const SERIAL = 1n << 48n, CA_ID = hex('81fd5917'), ARC = 'oid/1.3.6.1.4.1.32473.23';
const CRL_URI = 'https://status.example.test/evaluation-time.crl';
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), signerKey = key();
const superiorName = name('Synthetic evaluation time superior'), signerName = name('Evaluation time document signer');
const superior = certify(1, superiorName, superiorKey, superiorName, superiorKey, CA);
const ca = certify(2, superiorName, superiorKey, caName, caKey,
  [...CA, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(SERIAL), integer(SERIAL)))]);
const targetExtensions = tlv(0xa3, seq(keyUsage(0x80, 7),
  extension('2.5.29.31', seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(CRL_URI, 'ascii')))))), false)));
const leaf = sha256(hex('00'), hex('00000001'), VERSION, caName, VALIDITY, signerName, ALGORITHM, octets(sha256(signerKey.spki)), targetExtensions);
const origin = Buffer.from(`${ARC}.0.1`), cosigner = Buffer.from(ARC);
const subtree = cat(Buffer.from('subtree/v1\n\0', 'ascii'), Buffer.from([cosigner.length]), cosigner, Buffer.alloc(8),
  Buffer.from([origin.length]), origin, Buffer.alloc(8), uint(1, 8), leaf);
const cosignature = sign(null, subtree, caKey.privateKey);
const row = cat(Buffer.from([CA_ID.length]), CA_ID, uint(cosignature.length, 2), cosignature);
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const target = seq(seq(VERSION, integer(SERIAL), MTC_PROOF, caName, VALIDITY, signerName, signerKey.spki, targetExtensions), MTC_PROOF,
  bits(cat(uint(0, 2), uint(0, 6), uint(1, 6), uint(0, 2), uint(row.length, 3), row)));
const mtcPolicy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(SERIAL), maxSerial: String(SERIAL),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};

// Two TSAs, each under its own CA: one for the signature timestamp, one for the archive evidence.
const POLICY = '1.3.6.1.4.1.55555.3161.31';
const authority = (label, serial) => {
  const issuerKey = key(), own = key(), issuerName = name(`Synthetic evaluation time ${label} TSA CA`);
  return {serial, issuerKey, issuerName, own, issuer: certify(1, issuerName, issuerKey, issuerName, issuerKey, CA),
    tsa: certify(serial, issuerName, issuerKey, name(`Synthetic evaluation time ${label} TSA`), own, [extension('2.5.29.19', seq()),
      keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))])};
};
const tsas = {signature: authority('signature', 3101), archive: authority('archive', 3102)};
let tokenSerial = 1;
const token = (id, covered, genTime, imprint, unsigned = []) => {
  const a = tsas[id], [imprintOf, imprintAlgorithm] = hash[imprint];
  const info = seq(integer(1), oid(POLICY), seq(imprintAlgorithm, octets(imprintOf(covered))), integer(tokenSerial++), time(genTime), seq(integer(1)));
  const attributes = set(seq(OID.contentType, set(OID.tstInfo)), seq(OID.messageDigest, set(octets(sha512(info)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(a.tsa))))))));
  const signerInfo = seq(integer(1), seq(a.issuerName, integer(a.serial)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, a.own.privateKey)), ...(unsigned.length ? [tlv(0xa1, ...unsigned)] : []));
  return seq(OID.signedData, tlv(0xa0, seq(integer(3), set(hash.sha512[1]), seq(OID.tstInfo, tlv(0xa0, octets(info))), tlv(0xa0, a.tsa), set(signerInfo))));
};

// Times in seconds. Every accuracy is one second.
const T = 1796000000;
const times = {signatureTimestamp: T, goodEarly: T - 1, goodLater: T + 61, archiveTimestamp: T + 200, laterRecord: T + 500,
  evidenceRecord: T + 800, cryptoInfosRecord: T + 900};
const WEEK = 7 * 86400;

// Status records. entry: null, or {at, reason}.
const crl = (issuerName, issuerKey, issued, entry = null) => signed(seq(integer(1), ALGORITHM, issuerName, time(issued), time(issued + WEEK),
  ...(entry ? [seq(seq(integer(SERIAL), time(entry.at)))] : [])), issuerKey);
const ocsp = (issued, entry = null) => {
  const certId = seq(hash.sha256[1], octets(sha256(caName)), octets(sha256(caKey.bits)), integer(SERIAL));
  const status = entry ? tlv(0xa1, time(entry.at), ...(entry.reason === undefined ? [] : [tlv(0xa0, tlv(0x0a, Buffer.from([entry.reason])))])) : hex('8000');
  const data = seq(tlv(0xa1, caName), time(issued), seq(seq(certId, status, time(issued), tlv(0xa0, time(issued + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(signed(data, caKey)))));
};
// A response about the archive TSA that its CA signs directly; thisUpdate is a minute before producedAt.
const tsaOcsp = (producedAt, status) => {
  const a = tsas.archive, certId = seq(hash.sha256[1], octets(sha256(a.issuerName)), octets(sha256(a.issuerKey.bits)), integer(a.serial));
  const data = seq(tlv(0xa1, a.issuerName), time(producedAt), seq(seq(certId, hex(status === 'good' ? '8000' : '8200'), time(producedAt - 60),
    tlv(0xa0, time(producedAt + WEEK)))));
  const basic = signed(data, a.issuerKey);
  return {basic, ocsp: seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(basic))))};
};
const good = issued => ({crl: crl(caName, caKey, issued), ocsp: ocsp(issued)});
const goodEarly = good(times.goodEarly), goodLater = good(times.goodLater);
// Each document: the GOOD records its B-LT part carries, and the record added after the archive timestamp.
const kinds = TSA_OCSP ? Object.fromEntries(['good', 'unknown'].map(status =>
  [`later-tsa-ocsp-${status}`, [goodLater, {ocsp: tsaOcsp(times.laterRecord, status).ocsp}]])) : {
  none: [goodLater, null],
  'later-revoked': [goodEarly, {crl: crl(caName, caKey, times.laterRecord, {at: T})}],
  'later-hold': [goodEarly, {ocsp: ocsp(times.laterRecord, {at: T, reason: 6})}],
  'later-conflict': [goodLater, {ocsp: ocsp(times.laterRecord, {at: T})}],
  'later-good': [goodLater, {crl: crl(caName, caKey, times.laterRecord)}],
  'later-tsa-good': [goodLater, {crl: crl(tsas.archive.issuerName, tsas.archive.issuerKey, times.laterRecord)}]
};
const certificates = [target, ca, tsas.signature.tsa, tsas.signature.issuer];

// CMS signature over a detached document; the signature timestamp has a SHA-256 imprint.
const cms = (content, {certs, records = [], extra = []}, reuse) => {
  const attributes = set(seq(OID.contentType, set(OID.data)), seq(OID.messageDigest, set(octets(sha512(content)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(target))))))));
  const s = reuse ?? (() => {
    const signature = sign(null, attributes, signerKey.privateKey);
    const value = token('signature', signature, T, 'sha256');
    return {signature, value, stamp: seq(OID.signatureTimeStamp, set(value))};
  })();
  const fields = [integer(1), seq(caName, integer(SERIAL)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM, octets(s.signature)];
  const members = [...records].sort(Buffer.compare);
  const bytes = seq(OID.signedData, tlv(0xa0, seq(integer(members.some(m => m[0] === 0xa1) ? 5 : 1), set(hash.sha512[1]), seq(OID.data),
    tlv(0xa0, ...[...certs].sort(Buffer.compare)), ...(members.length ? [tlv(0xa1, ...members)] : []),
    set(seq(...fields, tlv(0xa1, ...[s.stamp, ...extra].sort(Buffer.compare)))))));
  return {...s, bytes, fields};
};
const member = r => (r.crl ? r.crl : tlv(0xa1, OID.riOcsp, r.ocsp));

// CAdES: EN 319 122-1 clause 5.5.3, archive-time-stamp-v3 with ats-hash-index-v3.
const cadesDocument = Buffer.from('CertConcord synthetic CAdES document for evaluation time checks\n', 'utf8');
const cades = ([base, later], evidence) => {
  const records = [base.crl, member({ocsp: base.ocsp})];
  const lt = cms(cadesDocument, {certs: certificates, records});
  if (evidence === 'on-lt') return {lt, records, extra: []};
  const over = value => octets(sha512(value));
  const index = seq(hash.sha512[1], seq(...[...certificates].sort(Buffer.compare).map(over)), seq(...[...records].sort(Buffer.compare).map(over)),
    seq(octets(sha512(OID.signatureTimeStamp, lt.value))));
  const covered = cat(OID.data, sha512(cadesDocument), ...lt.fields, index);
  const archive = seq(OID.archiveTimeStampV3, set(token('archive', covered, times.archiveTimestamp, 'sha512', [seq(OID.hashIndexV3, set(index))])));
  return {lt, records: [...records, ...(later ? [member(later)] : [])], extra: [archive]};
};
const cadesBytes = ({lt, records, extra}, more = []) => cms(cadesDocument, {certs: certificates, records, extra: [...extra, ...more]}, lt).bytes;
// CAdES-E-ERS: one external-evidence-records attribute over the ContentInfo without it and the document (RFC 4998).
const withRecord = (parts, {crl: cryptoInfosCrl, basic} = {}) => {
  const leaves = [sha256(cadesBytes(parts)), sha256(cadesDocument)].sort(Buffer.compare);
  const stamp = seq(tlv(0xa2, seq(...leaves.map(octets))), token('archive', cat(...leaves), times.evidenceRecord, 'sha256'));
  const values = [...(cryptoInfosCrl ? [tlv(0xa0, seq(cryptoInfosCrl))] : []), ...(basic ? [tlv(0xa1, seq(basic))] : [])];
  const infos = values.length ? [tlv(0xa0, seq(OID.revocationValues, set(seq(...values))))] : [];
  return cadesBytes(parts, [seq(OID.externalEvidence, set(seq(integer(1), seq(hash.sha256[1]), ...infos, seq(seq(stamp)))))]);
};

// JAdES: ETSI TS 119 182-1, ML-DSA per RFC 9964; a later record follows the arcTst in anyValData.
const jades = ([base, later]) => {
  const encode = object => Buffer.from(JSON.stringify(object)).toString('base64url'), b64 = bytes => bytes.toString('base64');
  const values = list => list.map(c => ({x509Cert: b64(c)}));
  const revocation = r => ({...(r.crl ? {crlVals: [b64(r.crl)]} : {}), ...(r.ocsp ? {ocspVals: [b64(r.ocsp)]} : {})});
  const protectedHeader = encode({alg: 'ML-DSA-87', 'x5t#S256': sha256(target).toString('base64url'), x5c: [b64(target)], iat: T - 60});
  const payload = Buffer.from('CertConcord synthetic JAdES document for evaluation time checks\n', 'utf8').toString('base64url');
  const signature = sign(null, Buffer.from(`${protectedHeader}.${payload}`, 'ascii'), signerKey.privateKey).toString('base64url');
  const stamp = (id, covered, at, imprint) => ({tstTokens: [{val: b64(token(id, Buffer.from(covered, 'ascii'), at, imprint))}]});
  const etsiU = [encode({sigTst: stamp('signature', signature, T, 'sha256')}), encode({tstVD: {xVals: values([tsas.signature.tsa, tsas.signature.issuer])}}),
    encode({xVals: values([ca])}), encode({rVals: revocation(base)})];
  etsiU.push(encode({arcTst: stamp('archive', `${payload}.${protectedHeader}.${signature}.${etsiU.join('')}`, times.archiveTimestamp, 'sha512')}));
  if (later) etsiU.push(encode({anyValData: {rVals: revocation(later)}}));
  return Buffer.from(JSON.stringify({payload, protected: protectedHeader, header: {etsiU}, signature}), 'utf8');
};

// PAdES: a signed PDF 1.7 file, then incremental updates with the DSS, the document timestamp and the DSS with the later record.
const append = (bytes, objects, size) => {
  const prefix = bytes.toString('latin1'), previous = /startxref\n(\d+)\n%%EOF\n$/.exec(prefix)?.[1];
  let body = '';
  const offsets = [];
  for (const [number, object] of objects) {
    offsets.push([number, prefix.length + body.length]);
    body += `${number} 0 obj\n${object}\nendobj\n`;
  }
  const at = prefix.length + body.length;
  body += `xref\n${previous === undefined ? '0 1\n0000000000 65535 f \n' : ''}` +
    offsets.sort((a, b) => a[0] - b[0]).map(([n, o]) => `${n} 1\n${String(o).padStart(10, '0')} 00000 n \n`).join('') +
    `trailer\n<</Size ${size}/Root 1 0 R${previous === undefined ? '' : `/Prev ${previous}`}>>\nstartxref\n${at}\n%%EOF\n`;
  return Buffer.from(prefix + body, 'latin1');
};
const RANGE = '/ByteRange [0 0000000000 0000000000 0000000000]';
const reserved = size => Math.ceil((size + 64) / 1024) * 1024;
// Fills the last /ByteRange and /Contents of out with what make returns for the bytes outside /Contents.
const fill = (out, reserve, make) => {
  const text = out.toString('latin1'), empty = `/Contents<${'0'.repeat(2 * reserve)}>`;
  const a = text.lastIndexOf(empty) + 9, b = a + 2 * reserve + 2, digits = v => String(v).padStart(10, '0');
  out.write(`/ByteRange [0 ${digits(a)} ${digits(b)} ${digits(out.length - b)}]`, text.lastIndexOf(RANGE), 'latin1');
  const value = make(cat(out.subarray(0, a), out.subarray(b)));
  if (value.length > reserve) throw new Error('value exceeds /Contents');
  out.write(value.toString('hex'), a + 1, 'latin1');
  return out;
};
const stream = bytes => `<</Length ${bytes.length}>>\nstream\n${bytes.toString('latin1')}\nendstream`;
const catalog = (fields, dss) => `<</Type/Catalog/Pages 2 0 R/AcroForm<</Fields[${fields}]/SigFlags 3>>${dss ? `/DSS ${dss} 0 R` : ''}>>`;
const page = annotations => `<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]/Annots[${annotations}]>>`;
const widget = (label, value) => `<</Type/Annot/Subtype/Widget/FT/Sig/Rect[0 0 0 0]/F 132/P 3 0 R/T(${label})/V ${value} 0 R>>`;
const pades = ([base, later]) => {
  const signature = content => cms(content, {certs: [target]}).bytes;
  const room = reserved(signature(Buffer.alloc(0)).length);
  let out = append(Buffer.from('%PDF-1.7\n%\xe2\xe3\xcf\xd3\n', 'latin1'), [[1, catalog('4 0 R')], [2, '<</Type/Pages/Kids[3 0 R]/Count 1>>'],
    [3, page('4 0 R')], [4, widget('Signature1', 5)],
    [5, `<</Type/Sig/Filter/Adobe.PPKLite/SubFilter/ETSI.CAdES.detached/M(D:${stampText(T - 60)})${RANGE}/Contents<${'0'.repeat(2 * room)}>>>`]], 9);
  out = fill(out, room, signature);
  out = append(out, [[1, catalog('4 0 R', 9)], [9, '<</Type/DSS/Certs[10 0 R 11 0 R 12 0 R 13 0 R]/CRLs[14 0 R]/OCSPs[15 0 R]>>'],
    ...[...certificates, base.crl, base.ocsp].map((bytes, i) => [10 + i, stream(bytes)])], 16);
  const stampRoom = reserved(token('archive', Buffer.alloc(0), times.archiveTimestamp, 'sha512').length);
  out = append(out, [[1, catalog('4 0 R 16 0 R', 9)], [3, page('4 0 R 16 0 R')], [16, widget('DocTimeStamp16', 17)],
    [17, `<</Type/DocTimeStamp/Filter/Adobe.PPKLite/SubFilter/ETSI.RFC3161${RANGE}/Contents<${'0'.repeat(2 * stampRoom)}>>>`]], 18);
  out = fill(out, stampRoom, covered => token('archive', covered, times.archiveTimestamp, 'sha512'));
  if (!later) return out;
  return append(out, [[1, catalog('4 0 R 16 0 R', 18)], [18, '<</Type/DSS/Certs[10 0 R 11 0 R 12 0 R 13 0 R]/CRLs[14 0 R' +
    `${later.crl ? ' 19 0 R' : ''}]/OCSPs[15 0 R${later.ocsp ? ' 19 0 R' : ''}]>>`], [19, stream(later.crl ?? later.ocsp)]], 20);
};

const cadesParts = Object.fromEntries(Object.entries(kinds).map(([id, k]) => [id, cades(k)]));
const build = f => Object.fromEntries(Object.entries(kinds).map(([id, k]) => [id, item(f(k, id))]));
const onLt = cades([goodLater, null], 'on-lt');
const documents = {
  cades: build((k, id) => cadesBytes(cadesParts[id])), pades: build(pades), jades: build(jades),
  'cades-e-ers': TSA_OCSP ? Object.fromEntries(['good', 'unknown'].map(status =>
    [`crypto-infos-tsa-ocsp-${status}`, item(withRecord(onLt, tsaOcsp(times.cryptoInfosRecord, status)))])) : {none: item(withRecord(onLt)),
    ...Object.fromEntries(['later-revoked', 'later-hold', 'later-conflict', 'later-good'].map(id => [id, item(withRecord(cadesParts[id]))])),
    'crypto-infos-tsa-good': item(withRecord(onLt, {crl: crl(tsas.archive.issuerName, tsas.archive.issuerKey, times.cryptoInfosRecord)}))}
};
const corpus = {
  format: 'original-evaluation-time-corpus-v1',
  description: TSA_OCSP ? 'CAdES, PAdES and JAdES B-LTA and CAdES-E-ERS documents with an OCSP response about the archive TSA, good or ' +
    'unknown as the name states, signed by the TSA CA with thisUpdate a minute before producedAt. In later-tsa-ocsp-* it is produced at ' +
    'laterRecord and added after the archive timestamp; in crypto-infos-tsa-ocsp-* it is produced at cryptoInfosRecord and is in the ' +
    'cryptoInfos of an evidence record over a B-LT signature. Issuance, TSAs and times are made as in raw-evaluation-time.json, with ' +
    'other keys; every signature is ML-DSA-87 and every key was generated in memory and discarded.' :
    'CAdES, PAdES and JAdES B-LTA and CAdES-E-ERS documents for evaluation times before and after their archive evidence and status ' +
    'records. One MTC issuance (superior, CA representation, standalone target) and two TSAs under their own CAs; every signature is ' +
    'ML-DSA-87 and every key was generated in memory and discarded. times is in seconds and every timestamp has one-second accuracy. ' +
    'A B-LT part has a CRL and an OCSP response, both GOOD, issued at goodEarly in later-revoked and later-hold and at goodLater in the ' +
    'others. The record a document name states is issued at laterRecord and added after the archive timestamp: later-revoked revokes the ' +
    'signer at the signature timestamp, later-hold holds it from then, later-conflict revokes it although a GOOD record is later than ' +
    'that revocation, later-good is GOOD, and later-tsa-good is a CRL of the archive TSA CA that lists nothing. In cades-e-ers the ' +
    'evidence record covers the whole CAdES document of the same name, with its archive timestamp and later record, or for none and ' +
    'crypto-infos-tsa-good a B-LT signature; the last carries the CRL of the TSA CA, issued at cryptoInfosRecord, in cryptoInfos.',
  policyOid: POLICY, crlDistributionPoint: CRL_URI, times, mtcPolicy, document: item(cadesDocument),
  certificates: {superior: item(superior), ca: item(ca), target: item(target)},
  tsas: Object.fromEntries(Object.entries(tsas).map(([id, a]) => [id, {tsa: item(a.tsa), issuer: item(a.issuer)}])), documents
};
writeFileSync(new URL(`vectors/raw-evaluation-time${TSA_OCSP ? '-tsa-ocsp' : ''}.json`, root), `${JSON.stringify(corpus, null, 1)}\n`);
console.log(Object.entries(documents).map(([f, d]) => `${f} ${Object.values(d).map(x => x.bytes).join(' ')}`).join('\n'));
