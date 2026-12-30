// Generates a public corpus for announced CRL revocations and holds.
// Usage: node tools/announced-revocations-corpus.mjs [output file]
import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {deflateRawSync} from 'node:zlib';
import {withRecords} from '../reference/name-constraints-documents-run.mjs';

const TYPE = 'ml-dsa-44';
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

const OID = {signedData: oid('1.2.840.113549.1.7.2'), data: oid('1.2.840.113549.1.7.1'), tstInfo: oid('1.2.840.113549.1.9.16.1.4'),
  contentType: oid('1.2.840.113549.1.9.3'), messageDigest: oid('1.2.840.113549.1.9.4'),
  signingCertificateV2: oid('1.2.840.113549.1.9.16.2.47'), signatureTimeStamp: oid('1.2.840.113549.1.9.16.2.14'),
  archiveTimeStampV3: oid('0.4.0.1733.2.4'), hashIndexV3: oid('0.4.0.19122.1.5'),
  riOcsp: oid('1.3.6.1.5.5.7.16.2'), ocspBasic: oid('1.3.6.1.5.5.7.48.1.1')};
// RFC 9881 section 2 and RFC 9882: ML-DSA-44 without parameters.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.17'));
const key = () => {
  const keys = generateKeyPairSync(TYPE);
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  // An ML-DSA-44 public key has 1312 bytes.
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-1312)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// Times
const T = 1796000000, ARCHIVED = 90;
const at = minutes => T + 60 * minutes;

// Certificates
const VERSION = tlv(0xa0, integer(2));
let VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions) => signed(seq(VERSION, integer(serial), ALGORITHM, issuer,
  VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);

// The certificates. A standalone MTC certificate is cosigned as its own one-entry subtree.
const FIRST = 1n << 48n, LAST = FIRST + 255n, CA_ID = hex('81fd5919'), ARC = 'oid/1.3.6.1.4.1.32473.25';
const CRL_URI = 'https://status.example.test/announced.crl';
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), signerKey = key();
const superiorName = name('Announced revocations superior'), signerName = name('Status rules document signer');
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67')), origin = Buffer.from(`${ARC}.0.1`);
const mtc = (serial, subject, k, extensions, version = VERSION) => {
  const index = Number(serial - FIRST), fields = tlv(0xa3, seq(...extensions));
  const leaf = sha256(hex('00'), hex('00000001'), version, caName, VALIDITY, subject, ALGORITHM, octets(sha256(k.spki)), fields);
  const rowOf = (id, arc, cosignerKey) => {
    const cosigner = Buffer.from(arc), value = sign(null, cat(Buffer.from('subtree/v1\n\0', 'ascii'), Buffer.from([cosigner.length]), cosigner, uint(0, 8),
      Buffer.from([origin.length]), origin, uint(index, 8), uint(index + 1, 8), leaf), cosignerKey.privateKey);
    return cat(Buffer.from([id.length]), id, uint(value.length, 2), value);
  };
  const row = rowOf(CA_ID, ARC, caKey);
  return seq(seq(version, integer(serial), MTC_PROOF, caName, VALIDITY, subject, k.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(index, 6), uint(index + 1, 6), uint(0, 2), uint(row.length, 3), row)));
};
const point = tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(CRL_URI, 'ascii'))));
const policy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(FIRST), maxSerial: String(LAST),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};
const ca = certify(2, superiorName, superiorKey, caName, caKey, [...CA, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(FIRST), integer(LAST)))]);
const crlPoints = extension('2.5.29.31', seq(seq(point)), false);
const signer = mtc(FIRST, signerName, signerKey, [keyUsage(0x80, 7), crlPoints]);
const relativeSigner = () => {
  const fields = tlv(0xa3, seq(keyUsage(0x80, 7), crlPoints)), cosigner = Buffer.from(ARC), landmark = Buffer.from('1\n1 2100000000\n0 0\n', 'ascii');
  const leaf = sha256(hex('00'), hex('00000001'), VERSION, caName, VALIDITY, signerName, ALGORITHM, octets(sha256(signerKey.spki)), fields);
  const checkpoint = cat(Buffer.from('subtree/v1\n\0', 'ascii'), Buffer.from([cosigner.length]), cosigner, uint(T, 8), Buffer.from([origin.length]), origin, uint(0, 8), uint(1, 8), leaf);
  return {landmark, checkpoint, signature: sign(null, checkpoint, caKey.privateKey), leaf, der: seq(seq(VERSION, integer(FIRST), MTC_PROOF, caName, VALIDITY, signerName, signerKey.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(0, 6), uint(1, 6), uint(0, 2), uint(0, 3)))),
  policy: {...policy, representation: 'relative', landmarkPublicationFormat: 'mtc-08-section-6.4.3-lf', landmarkPublicationSha256: sha256(landmark).toString('hex'), landmarkAdmittedAt: String(T),
    minimumTrustedTreeSize: '1', landmarkLogOrigin: `${ARC.slice(16)}.0.1`}};
};
// One TSA; its archive tokens state one second of accuracy.
const POLICY = '1.3.6.1.4.1.55555.3161.38';
const authority = (label, serial, accuracy) => {
  const issuerKey = key(), own = key(), issuerName = name(`Announced revocations ${label} TSA CA`);
  return {serial, accuracy, issuerKey, issuerName, own, issuer: certify(1, issuerName, issuerKey, issuerName, issuerKey, CA),
    tsa: certify(serial, issuerName, issuerKey, name(`Announced revocations ${label} TSA`), own, [extension('2.5.29.19', seq()),
      keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))])};
};
const signatureTsa = authority('signature', 3801, 1800);
const tsas = {signature: signatureTsa, archive: {...signatureTsa, accuracy: 1}};
let tokenSerial = 1;
const token = (id, covered, genTime, imprint, unsigned = [], a = tsas[id]) => {
  const [imprintOf, imprintAlgorithm] = hash[imprint];
  const info = seq(integer(1), oid(POLICY), seq(imprintAlgorithm, octets(imprintOf(covered))), integer(tokenSerial++), time(genTime), seq(integer(a.accuracy)));
  const attributes = set(seq(OID.contentType, set(OID.tstInfo)), seq(OID.messageDigest, set(octets(sha512(info)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(a.tsa))))))));
  const signerInfo = seq(integer(1), seq(a.issuerName, integer(a.serial)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, a.own.privateKey)), ...(unsigned.length ? [tlv(0xa1, ...unsigned)] : []));
  return seq(OID.signedData, tlv(0xa0, seq(integer(3), set(hash.sha512[1]), seq(OID.tstInfo, tlv(0xa0, octets(info))), tlv(0xa0, a.tsa), set(signerInfo))));
};

function ocspAt(producedAt, status, by, signer, certs, about, thisUpdate, nextUpdate, archiveCutoff) {
  const certId = seq(hash.sha256[1], octets(sha256(about.issuerName)), octets(sha256(about.issuerKey.bits)), integer(about.serial));
  const extensions = archiveCutoff === undefined ? [] :
    [tlv(0xa1, seq(extension('1.3.6.1.5.5.7.48.1.6', time(archiveCutoff), false)))];
  const single = seq(certId, status, time(thisUpdate), tlv(0xa0, time(nextUpdate)), ...extensions);
  const data = seq(tlv(0xa1, by), time(producedAt), seq(single));
  return seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(seq(data, ALGORITHM, bits(sign(null, data, signer.privateKey)),
    ...(certs.length ? [tlv(0xa0, seq(...certs))] : []))))));
}
const ocsp = (issued, status, by, signer, certs = [], about = {issuerName: caName, issuerKey: caKey, serial: FIRST},
  {update = issued, until = update + 10080} = {}) =>
  ocspAt(at(issued), status, by, signer, certs, about, at(update), at(until));
const GOOD = hex('8000'), byCa = (issued, status) => ocsp(issued, status, caName, caKey);
const T1 = [signatureTsa.tsa, signatureTsa.issuer];
// CMS signature over a detached document; the signature timestamp has a SHA-256 imprint.
const member = response => tlv(0xa1, OID.riOcsp, response);
const cmsSignatures = new Map();
const cms = ({signer, certs}, content, {records: carried = [], crls: lists = [], extra = [], only = false}, reuse) => {
  const attributes = set(seq(OID.contentType, set(OID.data)), seq(OID.messageDigest, set(octets(sha512(content)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(signer))))))));
  const signatureId = sha256(attributes).toString('hex');
  let s = reuse ?? cmsSignatures.get(signatureId);
  if (!s) {
    const signature = sign(null, attributes, signerKey.privateKey), value = token('signature', signature, T, 'sha256');
    s = {signature, value, stamp: seq(OID.signatureTimeStamp, set(value))};
    cmsSignatures.set(signatureId, s);
  }
  const fields = [integer(1), seq(caName, integer(FIRST)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM, octets(s.signature)];
  const members = [...lists, ...carried.map(member)].sort(Buffer.compare);
  const bytes = seq(OID.signedData, tlv(0xa0, seq(integer(members.some(m => m[0] === 0xa1) ? 5 : 1), set(hash.sha512[1]), seq(OID.data),
    tlv(0xa0, ...(only ? [signer] : [...certs]).sort(Buffer.compare)), ...(members.length ? [tlv(0xa1, ...members)] : []),
    set(seq(...fields, tlv(0xa1, ...[s.stamp, ...extra].sort(Buffer.compare)))))));
  return {...s, bytes, fields};
};

// CAdES: EN 319 122-1 clause 5.5.3, archive-time-stamp-v3 with ats-hash-index-v3. The B-LT document has no crls field.
const cadesDocument = Buffer.from('CertConcord synthetic CAdES document for announced revocations\n', 'utf8');
const cades = (direct, delegated, response, lists, laterResponse = null) => {
  const carried = response ? [response] : [], lt = cms(delegated, cadesDocument, {records: carried, crls: lists}), over = value => octets(sha512(value));
  const index = seq(hash.sha512[1], seq(...[...delegated.certs].sort(Buffer.compare).map(over)), seq(...[...lists, ...carried.map(member)].sort(Buffer.compare).map(over)),
    seq(octets(sha512(OID.signatureTimeStamp, lt.value))));
  const covered = cat(OID.data, sha512(cadesDocument), ...lt.fields, index);
  const archive = seq(OID.archiveTimeStampV3, set(token('archive', covered, at(ARCHIVED), 'sha512', [seq(OID.hashIndexV3, set(index))])));
  // CAdES-E-ERS: the external-evidence-records attribute over the ContentInfo without it and the document (RFC 4998). own: CRLs in
  // the cryptoInfos of the record.
  const ers = (list, own = []) => {
    const leaves = [sha256(cms(delegated, cadesDocument, {crls: list, records: [...carried, ...(laterResponse ? [laterResponse] : [])], extra: [archive]}, lt).bytes), sha256(cadesDocument)].sort(Buffer.compare);
    const stamp = seq(tlv(0xa2, seq(...leaves.map(octets))), token('archive', cat(...leaves), at(ARCHIVED), 'sha256'));
    const record = seq(oid('1.2.840.113549.1.9.16.2.50'), set(seq(integer(1), seq(hash.sha256[1]),
      ...(own.length ? [tlv(0xa0, seq(oid('1.2.840.113549.1.9.16.2.24'), set(seq(tlv(0xa0, seq(...own))))))] : []), seq(seq(stamp)))));
    return cms(delegated, cadesDocument, {crls: list, records: [...carried, ...(laterResponse ? [laterResponse] : [])], extra: [archive, record]}, lt).bytes;
  };
  return {ers, lt: cms(direct, cadesDocument, {}, lt).bytes, lta: cms(delegated, cadesDocument, {records: carried, crls: lists, extra: [archive]}, lt).bytes};
};

// JAdES: ETSI TS 119 182-1, ML-DSA per RFC 9964.
const jadesSignatures = new Map();
const jades = (direct, delegated, response, stampCerts = T1, lists = []) => {
  const encode = object => Buffer.from(JSON.stringify(object)).toString('base64url'), b64 = bytes => bytes.toString('base64');
  const values = list => list.map(c => ({x509Cert: b64(c)}));
  const protectedHeader = encode({alg: 'ML-DSA-44', 'x5t#S256': sha256(direct.signer).toString('base64url'), x5c: [b64(direct.signer)], iat: T - 60});
  const payload = Buffer.from('CertConcord synthetic JAdES document for announced revocations\n', 'utf8').toString('base64url');
  const stamp = (id, covered, at, imprint) => ({tstTokens: [{val: b64(token(id, Buffer.from(covered, 'ascii'), at, imprint))}]});
  let captured = jadesSignatures.get(protectedHeader);
  if (!captured) {
    const signature = sign(null, Buffer.from(`${protectedHeader}.${payload}`, 'ascii'), signerKey.privateKey).toString('base64url');
    captured = {signature, signatureStamp: encode({sigTst: stamp('signature', signature, T, 'sha256')})};
    jadesSignatures.set(protectedHeader, captured);
  }
  const {signature, signatureStamp} = captured;
  const stamped = [signatureStamp, encode({tstVD: {xVals: values(stampCerts)}})];
  const path = ({signer, certs}) => encode({xVals: values(certs.filter(c => c !== signer && !stampCerts.includes(c)))});
  const jws = etsiU => Buffer.from(JSON.stringify({payload, protected: protectedHeader, header: {etsiU}, signature}), 'utf8');
  const covered = [...stamped, path(delegated), encode({rVals: {...(response ? {ocspVals: [b64(response)]} : {}), crlVals: lists.map(b64)}})];
  return {lt: jws([...stamped, path(direct)]), lta: jws([...covered,
    encode({arcTst: stamp('archive', `${payload}.${protectedHeader}.${signature}.${covered.join('')}`, at(ARCHIVED), 'sha512')})])};
};

// PAdES: a signed PDF 1.7 file, then incremental updates with the DSS and the document timestamp.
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
const signedPdfs = new Map();
const pades = (direct, delegated, response, lists = []) => {
  const signerId = sha256(direct.signer).toString('hex');
  let lt = signedPdfs.get(signerId);
  if (!lt) {
    const signature = content => cms(direct, content, {only: true}).bytes;
    const room = reserved(signature(Buffer.alloc(0)).length);
    const revision = append(Buffer.from('%PDF-1.7\n%\xe2\xe3\xcf\xd3\n', 'latin1'), [[1, catalog('4 0 R')], [2, '<</Type/Pages/Kids[3 0 R]/Count 1>>'],
      [3, page('4 0 R')], [4, widget('Signature1', 5)],
      [5, `<</Type/Sig/Filter/Adobe.PPKLite/SubFilter/ETSI.CAdES.detached/M(D:${stampText(T - 60)})${RANGE}/Contents<${'0'.repeat(2 * room)}>>>`]], 9);
    lt = fill(revision, room, signature);
    signedPdfs.set(signerId, lt);
  }
  let out;
  out = append(lt, [[1, catalog('4 0 R', 9)], [9, `<</Type/DSS/Certs[${delegated.certs.map((_, i) => `${10 + i} 0 R`).join(' ')}]/CRLs[${lists.map((_, i) => `${19 + i} 0 R`).join(' ')}]/OCSPs[${response ? '15 0 R' : ''}]>>`],
    ...delegated.certs.map((bytes, i) => [10 + i, stream(bytes)]), ...(response ? [[15, stream(response)]] : []),
    ...lists.map((bytes, i) => [19 + i, stream(bytes)])], 19 + lists.length);
  const stampRoom = reserved(token('archive', Buffer.alloc(0), at(ARCHIVED), 'sha512').length);
  out = append(out, [[1, catalog('4 0 R 16 0 R', 9)], [3, page('4 0 R 16 0 R')], [16, widget('DocTimeStamp16', 17)],
    [17, `<</Type/DocTimeStamp/Filter/Adobe.PPKLite/SubFilter/ETSI.RFC3161${RANGE}/Contents<${'0'.repeat(2 * stampRoom)}>>>`]], 19 + lists.length);
  return {lt, lta: fill(out, stampRoom, covered => token('archive', covered, at(ARCHIVED), 'sha512'))};
};


const sha = bytes => sha256(bytes).toString('hex');
const SOURCE = 'announced-table-source', PROFILE = 'documents:v1';
const N = T + 12000, r = T + 1800;
const cases = [];
const objects = new Map();
// Large public objects share blocks even when a container field changes their offsets.
function retain(bytes) {
  const id = sha(bytes);
  if (objects.has(id)) return id;
  if (bytes.length <= 16384) {
    const compressed = bytes.length >= 512 ? deflateRawSync(bytes) : bytes;
    objects.set(id, compressed.length < bytes.length
      ? {bytes: bytes.length, deflateBase64: compressed.toString('base64')}
      : {bytes: bytes.length, base64: bytes.toString('base64')});
    return id;
  }
  const parts = [];
  let start = 0;
  for (let i = 512; i < bytes.length; i++) {
    const boundary = (bytes[i] * 17 ^ bytes[i - 1] * 31 ^ bytes[i - 2] * 257 ^ bytes[i - 3] * 65537) & 1023;
    if (i - start >= 4096 || (i - start >= 512 && boundary === 137)) {
      parts.push(retain(bytes.subarray(start, i)));
      start = i;
    }
  }
  if (start < bytes.length) parts.push(retain(bytes.subarray(start)));
  objects.set(id, {bytes: bytes.length, parts});
  return id;
}
function pack(value) {
  if (Buffer.isBuffer(value)) return {der: retain(value)};
  if (Array.isArray(value)) return value.map(pack);
  if (value && typeof value === 'object')
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, pack(item)]));
  return value;
}
const pair = [N, N + 1];
function add(id, entry, input, times, expected, details = {}) {
  cases.push({id, entry, input: pack(input), times, expected, ...details});
}
const FOREVER = Number.MAX_SAFE_INTEGER;
const MISSING = 'INDETERMINATE HISTORY_COVERAGE_MISSING';
function historyExpected(label, {R, H, D, entry, reason, expiry, retained, groupKind, issued = T + 60}) {
  const through = Math.min(N, H - D);
  const decision = 'HISTORY_FACTS_RESOLVED';
  const fact = (status, from, until, fromKnown = issued, throughKnown = through) =>
    [status, from, until, fromKnown, throughKnown];
  const outcome = (result, facts = []) => ({
    result, facts, answers: [R - 1, R, R + 3600].map(at => {
      const f = facts.find(([, from, until, start, end]) =>
        from <= at && at < until && start <= Math.max(at, H - D) && Math.max(at, H - D) <= end);
      return f ? {ALLOW: 'SATISFIED', DENY: 'REJECTED HISTORY_DENIED',
        UNKNOWN: 'INDETERMINATE HISTORY_UNKNOWN'}[f[0]] : MISSING;
    })
  });
  if (entry !== undefined && entry > issued) return outcome('throws CRL_REVOCATION_AFTER_ISSUE');
  if (label === 'later-head/at-seal') return outcome('throws HISTORY_BACKDATED_RECORD');
  if (label === 'later-head/after-seal') return outcome(decision, [fact('ALLOW', T + 60, H, T + 60, H)]);
  if (label.startsWith('later-good/')) return outcome('throws HISTORY_STATUS_CONFLICT');
  if (expiry !== undefined && expiry < issued) {
    if (retained === undefined) return outcome('BOUNDED CRL_TARGET_EXPIRED_BEFORE_CRL');
    return outcome(decision, [fact('ALLOW', T - 100000, expiry)]);
  }
  if (R > N) return outcome(decision, [fact('ALLOW', issued, N)]);
  if (groupKind === 'incomparable') return outcome('throws CRL_ISSUER_NAME_FORM_UNSUPPORTED');
  if (groupKind === 'subtree' || groupKind === 'other-name') return outcome('throws CRL_TO_BE_REVOKED_UNSUPPORTED');
  if (reason === 6) return outcome(decision, [fact('UNKNOWN', R, N)]);
  return outcome(decision, [fact('DENY', entry ?? R, FOREVER)]);
}

const forValidity = (until, make) => {
  const saved = VALIDITY;
  VALIDITY = seq(time(T - 100000), time(until));
  try { return make(); } finally { VALIDITY = saved; }
};
const ordinary = {name: signatureTsa.issuerName, key: signatureTsa.issuerKey, der: signatureTsa.issuer, serial: 810};
const mtcIssuer = {name: caName, key: caKey, der: ca, serial: FIRST};
const issuerOf = {ordinary, standalone: mtcIssuer, relative: mtcIssuer};
const expired = (until, make) => until === undefined ? make() : forValidity(until, make);
function targetOf(kind, until) {
  const issuer = issuerOf[kind];
  if (kind === 'ordinary') return {targetDer: expired(until, () => certify(issuer.serial, issuer.name, issuer.key,
    name('Announced ordinary target'), signerKey, [crlPoints]))};
  if (kind === 'standalone') return {targetDer: until === undefined ? signer : expired(until, () => mtc(FIRST, signerName, signerKey, [keyUsage(0x80, 7), crlPoints])),
    mtcPolicy: policy};
  const rel = expired(until, relativeSigner);
  return {targetDer: rel.der, relative: {policy: rel.policy, landmarkPublication: rel.landmark,
    referenceCheckpoint: {treeSize: 1, rootHash: rel.leaf}, checkpointSignatures: [{idHex: rel.policy.caIdHex,
      message: rel.checkpoint, signature: rel.signature}], subtreeConsistencyProof: Buffer.alloc(0)}};
}
const notComparable = seq(tlv(0x31, seq(Buffer.from('0603550403','hex'), tlv(0x14, Buffer.from([233])))));
const group = (issuer, R, kind, reason, timeDer = time(R)) => seq(
  ...(kind === 'other-name' ? [tlv(0xa0, tlv(0x82, Buffer.from('issuer.example.test')))]
    : kind === 'incomparable' ? [tlv(0xa0, tlv(0xa4, notComparable))]
      : kind === 'equal' ? [tlv(0xa0, tlv(0xa4, issuer.name))] : []),
  tlv(0xa1, tlv(0x0a, Buffer.from([reason]))), timeDer,
  kind === 'subtree' ? tlv(0xa2, tlv(0xa4, issuer.name))
    : kind === 'range' ? tlv(0xa1, tlv(0x80, uint(issuer.serial, 8)), tlv(0x81, uint(BigInt(issuer.serial) + 1n, 8)))
      : tlv(0xa0, integer(issuer.serial)));
let number = 1;
const crlEntry = (serial, date, reason, invalidityDate, extra = []) => seq(integer(serial), date,
  seq(extension('2.5.29.21', tlv(0x0a, Buffer.from([reason])), false),
    ...(invalidityDate === undefined ? [] : [extension('2.5.29.24', invalidityDate, false)]), ...extra));
function record(issuer, {R, issued = T + 60, next = N, groupKind = 'serial', reason = 4, entry, entryReason = 4, retained,
  groups = R === undefined ? [] : [{R, groupKind, reason}], idp, crlNumber = number++, extras = [],
  entryInvalidityDate, entries = [], issuedDer = time(issued), nextDer, retainedDer} = {}) {
  const exts = [extension('2.5.29.20', integer(crlNumber), false)];
  if (groups.length) exts.push(extension('2.5.29.58',
    seq(...groups.map(g => group(g.issuer ?? issuer, g.R, g.groupKind ?? 'serial', g.reason ?? 4, g.timeDer))), false));
  if (idp !== undefined) exts.push(extension('2.5.29.28', idp));
  if (retained !== undefined) exts.push(extension('2.5.29.60', retainedDer ?? time(retained), false));
  const listed = entry === undefined ? entries : [crlEntry(issuer.serial, time(entry), entryReason,
    entryInvalidityDate === undefined ? undefined : time(entryInvalidityDate)), ...entries];
  return signed(seq(integer(1), ALGORITHM, issuer.name, issuedDer, ...(next === null ? [] : [nextDer ?? time(next)]),
    ...(listed.length ? [seq(...listed)] : []), tlv(0xa0, seq(...exts, ...extras))), issuer.key);
}
const log = key(), monitor = key();
const spki = k => k.spki.toString('base64');
const publicationPolicy = {logId: 'announced-log', logPublicKeySpkiBase64: spki(log),
  monitorId: 'announced-monitor', monitorPublicKeySpkiBase64: spki(monitor)};
function tree(leaves) {
  if (!leaves.length) return sha256(Buffer.alloc(0));
  if (leaves.length === 1) return leaves[0];
  const split = 2 ** Math.floor(Math.log2(leaves.length - 1));
  return sha256(Buffer.from([1]), tree(leaves.slice(0, split)), tree(leaves.slice(split)));
}
function head(entries, observedAt, prior = []) {
  const leaves = entries.map(bytes => sha256(Buffer.from([0]), bytes));
  const priorLeaves = leaves.slice(0, prior.length);
  assert.ok(prior.length === 0 || (prior.length === 1 && entries.length === 2));
  const signed = (domain, value, k) => {
    const raw = Buffer.from(JSON.stringify(value));
    return {raw, signature: sign(null, Buffer.concat([Buffer.from(`MTC-DV-PUBLICATION-${domain}-v1\0`), raw]), k.privateKey)};
  };
  const h = signed('HEAD', {version: 1, logId: publicationPolicy.logId, treeSize: entries.length,
    rootSha256: tree(leaves).toString('hex'), issuedAt: observedAt}, log);
  return {entries, head: h, monitor: signed('MONITOR', {version: 1, monitorId: publicationPolicy.monitorId,
    logId: publicationPolicy.logId, headSha256: sha(h.raw), observedAt}, monitor),
    anchor: {treeSize: prior.length, rootSha256: tree(priorLeaves).toString('hex')},
    proof: prior.length ? leaves[1] : Buffer.alloc(0)};
}
const statusPolicy = issuer => ({issuerSha256: sha(issuer.der), sourceId: SOURCE,
  crlDistributionPoint: CRL_URI, compromiseMode: 'revocation-time-only'});
const streamOf = issuer => ({...statusPolicy(issuer), profileId: PROFILE, role: 'certificate-status',
  subjectId: 'announced-target', scope: 'issuer:announced-table', kind: 'CRL'});
function addHistory(kind, label, options) {
  const {R = r, H = N, D = 0, expiry, first, later, ...crlOptions} = options;
  const issuer = issuerOf[kind], target = targetOf(kind, expiry), groupRecord = record(issuer, {R, ...crlOptions});
  const resolution = first ? first(issuer, groupRecord) : [groupRecord];
  const laterHeads = later ? [head([...resolution, groupRecord], N, resolution)] : [];
  const input = {...target, issuerDer: issuer.der, statusPolicy: streamOf(issuer), publicationPolicy,
    premises: {sourceRoster: [SOURCE], rosterComplete: true, noBypass: true,
      publicationDeadlineSeconds: D, headObservedAt: H},
    resolutionHead: head(resolution, H), laterHeads};
  const expected = historyExpected(label, {R, H, D, expiry, ...crlOptions});
  add(`history/${kind}/${label}`, 'history', input, pair, expected, {R, knownThrough: H - D});
}
for (const kind of Object.keys(issuerOf)) {
  addHistory(kind, 'group-alone', {});
  addHistory(kind, 'entry-earlier', {entry: T + 59});
  addHistory(kind, 'entry-later/invalid', {entry: r + 1});
  for (const [edge, R] of [['before-next', N - 1], ['at-next', N], ['after-next', N + 1], ['after-evaluation', N + 2]])
    for (const groupKind of edge === 'after-evaluation' ? ['serial'] : ['serial', 'subtree', 'other-name', 'incomparable'])
      addHistory(kind, `${groupKind}/${edge}`, {R, groupKind});
  addHistory(kind, 'hold', {reason: 6});
  for (const retained of [undefined, T - 20])
    addHistory(kind, retained === undefined ? 'expired/no-retention' : 'expired/retained',
      {expiry: T - 10, retained});
  addHistory(kind, 'expired/after-R', {expiry: N - 10});
  for (const issued of [r - 1, r + 1])
    addHistory(kind, issued < r ? 'later-good/before-R' : 'later-good/after-R',
      {first: (issuer, groupRecord) => [groupRecord, record(issuer, {issued})]});
  for (const sealed of [r - 2, r])
    addHistory(kind, sealed < r ? 'later-head/after-seal' : 'later-head/at-seal',
      {H: sealed, issued: r - 1, first: issuer => [record(issuer, {next: sealed})], later: true});
  addHistory(kind, 'observed-before-R', {H: r - 1});
}

function historyRecords(kind, label, R, expiry, entries, expectedFacts, {
  recordKind = 'CRL', knownThrough = N, queryAt = [R - 1, R, R + 3600], compromiseMode = 'revocation-time-only',
} = {}) {
  const issuer = issuerOf[kind];
  const input = {...targetOf(kind, expiry), issuerDer: issuer.der,
    statusPolicy: {...streamOf(issuer), kind: recordKind, compromiseMode}, publicationPolicy,
    premises: {sourceRoster: [SOURCE], rosterComplete: true, noBypass: true, publicationDeadlineSeconds: 0,
      headObservedAt: N}, resolutionHead: head(entries, N)};
  if (recordKind === 'OCSP') delete input.statusPolicy.crlDistributionPoint;
  const answers = queryAt.map(at => {
    const match = expectedFacts.find(([, from, until, start, end]) =>
      from <= at && at < until && start <= Math.max(at, knownThrough) && Math.max(at, knownThrough) <= end);
    return match ? {ALLOW: 'SATISFIED', DENY: 'REJECTED HISTORY_DENIED', UNKNOWN: 'INDETERMINATE HISTORY_UNKNOWN'}[match[0]] : MISSING;
  });
  add(`history/${kind}/${label}`, 'history', input, pair,
    {result: 'HISTORY_FACTS_RESOLVED', facts: expectedFacts, answers},
    {R, knownThrough, checkIntervals: true, queryAt});
}

function holdHistory(kind, label, R, expiry, descriptions, expectedFacts, options) {
  historyRecords(kind, label, R, expiry, descriptions.map(fields => record(issuerOf[kind], fields)), expectedFacts, options);
}

for (const kind of Object.keys(issuerOf)) {
  for (const offset of [-1, 0, 1]) {
    const issued = r + offset;
    const announcement = {R: r, reason: 6};
    const good = {issued};
    const facts = offset > 0 ? [['ALLOW', issued, N, issued, N]]
      : [...(issued < r ? [['ALLOW', issued, r, issued, N]] : []), ['UNKNOWN', r, N, issued, N]];
    holdHistory(kind, `hold-release/good-${offset}`, r, undefined, [announcement, good], facts);
    const expiry = r + 300, retainedGood = {issued: expiry + 1, retained: expiry};
    for (const firstNext of [r + 10, N]) {
      const recovery = offset > 0 ? issued : expiry;
      const k = retainedGood.issued;
      // The retained record covers validity. The intervening good record supplies the earlier possible release.
      const facts = [['ALLOW', T - 100000, r, k, N], ['UNKNOWN', r, recovery, k, N]];
      if (recovery < expiry) facts.push(['ALLOW', recovery, expiry, k, N]);
      holdHistory(kind, `hold-expired/good-${offset}/${firstNext === N ? 'long' : 'short'}`, r, expiry,
        [{...announcement, next: firstNext}, good, retainedGood], facts);
    }
  }
  const first = {R: r, reason: 6};
  const between = {issued: r + 1}, second = {R: r + 2, issued: T + 61, reason: 6};
  holdHistory(kind, 'two-holds/good-between', second.R, undefined, [first, between, second],
    [['ALLOW', between.issued, second.R, between.issued, N], ['UNKNOWN', second.R, N, between.issued, N]]);
  const revocation = {issued: r + 10, entry: r + 9};
  holdHistory(kind, 'hold-and-revocation/good-before', r, undefined, [first, {issued: r - 1}, revocation],
    [['DENY', revocation.entry, FOREVER, revocation.issued, N], ['UNKNOWN', r, revocation.entry, revocation.issued, N]]);
  const expiry = r - 1;
  holdHistory(kind, 'expired/announcement-after-not-after', r, expiry, [{R: r}],
    [['ALLOW', T + 60, N, T + 60, N]]);
}

for (const kind of Object.keys(issuerOf)) {
  const R = r, second = R + 2, released = R + 1, expiry = R + 300, retainedAt = expiry + 1;
  const groups = [{R, reason: 6}, {R: second, reason: 6}];
  const split = [['ALLOW', released, second, released, N], ['UNKNOWN', second, N, released, N]];
  for (const reverse of [false, true]) {
    const order = reverse ? 'descending' : 'ascending';
    const announcement = {groups: reverse ? [...groups].reverse() : groups};
    holdHistory(kind, `same-crl-holds/${order}`, second, undefined, [announcement, {issued: released}], split);
    holdHistory(kind, `same-crl-holds/expired/${order}`, second, expiry,
      [announcement, {issued: released}, {issued: retainedAt, retained: expiry}],
      [['ALLOW', T - 100000, R, retainedAt, N], ['UNKNOWN', R, released, retainedAt, N],
        ['ALLOW', released, second, retainedAt, N], ['UNKNOWN', second, expiry, retainedAt, N]]);
  }
  holdHistory(kind, 'entry-and-announced-hold', second, undefined,
    [{R: second, reason: 6, entry: T + 59, entryReason: 6}, {issued: released}], split);
  holdHistory(kind, 'hold-at-next-update', N, undefined, [{R: N, reason: 6}], []);
  holdHistory(kind, 'latest-hold-interval', second, undefined,
    [{R, reason: 6}, {R: second, issued: R - 1, reason: 6}],
    [['UNKNOWN', second, N, R - 1, N]], {queryAt: [R, R + 1, second]});
  const shortEnd = R - 50, goodAt = R - 100;
  holdHistory(kind, 'hold-after-good-interval', R, undefined, [{R, reason: 6}, {issued: goodAt, next: shortEnd}],
    [['ALLOW', goodAt, shortEnd, goodAt, shortEnd]],
    {knownThrough: shortEnd, queryAt: [shortEnd - 1, shortEnd, R]});
}

function ocspHoldHistory(kind, label, heldAt, holdUpdate, holdIssued, goodRecords, intervals, expiry) {
  const issuer = issuerOf[kind];
  const about = {issuerName: issuer.name, issuerKey: issuer.key, serial: issuer.serial};
  const response = (produced, update, status, cutoff) =>
    ocspAt(produced, status, issuer.name, issuer.key, [], about, update, N, cutoff);
  const hold = tlv(0xa1, time(heldAt), tlv(0xa0, tlv(0x0a, Buffer.from([6]))));
  const entries = [response(holdIssued, holdUpdate, hold),
    ...goodRecords.map(([issued, update, cutoff]) => response(issued, update, GOOD, cutoff))];
  const latest = Math.max(...goodRecords.map(([issued]) => issued));
  const facts = intervals.map(([status, from, until]) => [status, from, until, latest, N]);
  const queryAt = [...new Set([heldAt - 1, heldAt, heldAt + 1, holdUpdate, at(25) - 1,
    at(25), at(28), ...intervals.map(([, from]) => from)])].sort((a, b) => a - b);
  historyRecords(kind, `ocsp-hold/${label}`, heldAt, expiry, entries, facts, {recordKind: 'OCSP', queryAt});
}
for (const kind of Object.keys(issuerOf)) {
  const start = at(10), update = at(20), produced = at(20), goodAt = at(30), laterAt = at(40);
  const add = (label, goodRecords, intervals, expiry) =>
    ocspHoldHistory(kind, label, start, update, produced, goodRecords, intervals, expiry);
  add('good-for-5', [[goodAt, at(5)]], [['ALLOW', at(5), start], ['UNKNOWN', start, N]]);
  add('good-for-15', [[goodAt, at(15)]], [['UNKNOWN', start, N]]);
  add('good-for-20', [[goodAt, update]], [['UNKNOWN', start, N]]);
  add('good-for-25', [[goodAt, at(25)]], [['ALLOW', at(25), N]]);
  add('later-good-for-5', [[goodAt, at(25)], [laterAt, at(5)]], [['ALLOW', at(25), N]]);
  add('later-good-for-28', [[goodAt, at(25)], [laterAt, at(28)]], [['ALLOW', at(28), N]]);
  for (const updates of [[25, 5], [5, 25]])
    add(`same-production-${updates.join('-')}`, updates.map(m => [goodAt, at(m)]), [['ALLOW', at(25), N]]);
  ocspHoldHistory(kind, 'good-issued-with-hold', start, start, produced,
    [[produced, at(15)], [goodAt, at(5)]], [['ALLOW', at(5), start], ['UNKNOWN', start, N]]);
  for (const adjustment of [0, 1]) {
    const goodUpdate = start + adjustment;
    ocspHoldHistory(kind, `good-update-at-hold-plus-${adjustment}`, start, at(5), at(5),
      [[goodAt, goodUpdate]], [[adjustment ? 'ALLOW' : 'UNKNOWN', goodUpdate, N]]);
  }
}
ocspHoldHistory('ordinary', 'expired-with-cutoff', at(10), at(20), at(20),
  [[at(30), at(5), at(25)]], [['ALLOW', T - 100000, at(10)], ['UNKNOWN', at(10), at(25)]], at(25));

const receipt = (bytes, at) => ({recordSha256: sha(bytes), observedAt: at, sourceId: SOURCE});
const status = (kind, bytes, negativeEvidence = false) => {
  const issuer = issuerOf[kind];
  return {...targetOf(kind), kind: 'CRL', recordDer: bytes, issuerDer: issuer.der, negativeEvidence,
    policy: statusPolicy(issuer)};
};
const revoked = {result: 'REVOKED', status: 'REVOKED', revokedAt: r};
const fresh = {result: 'GOOD', status: 'GOOD'};
const stale = {result: 'INDETERMINATE STATUS_INTERVAL_NOT_COVERED', status: 'GOOD'};
for (const kind of Object.keys(issuerOf)) {
  const bytes = record(issuerOf[kind], {R: r});
  add(`single/${kind}/group`, kind === 'ordinary' ? 'ordinary' : 'mtc',
    status(kind, bytes), [r - 1, r, r + 1, ...pair], [fresh, revoked, revoked, revoked, stale]);
}
for (const [label, options, expected] of [
  ['group', {R: r}, revoked],
  ['unreadable', {R: r, groupKind: 'subtree'}, {result: 'UNSUPPORTED CRL_TO_BE_REVOKED_UNSUPPORTED', status: 'GOOD'}],
  ['no-group', {}, [fresh, stale]],
]) add(`document-reader/${label}`, 'document-status', status('standalone', record(mtcIssuer, options)), pair, expected);

add('control/negative', 'mtc', status('standalone', record(mtcIssuer, {R: r}), true), [N + 1], revoked);
add('control/no-group', 'ordinary', status('ordinary', record(ordinary)), [N + 1], stale);
const noNext = record(mtcIssuer, {R: r, next: null});
add('control/no-next-update/negative', 'mtc', status('standalone', noNext, true), pair, revoked);
add('control/no-next-update/document-negative', 'document-status', status('standalone', noNext, true), pair, revoked);

const tsa = {tsaDer: signatureTsa.tsa, issuerDer: signatureTsa.issuer,
  policy: {tsaSha256: sha(signatureTsa.tsa), issuerSha256: sha(signatureTsa.issuer), policyOid: POLICY, maxAccuracyMicros: 1800e6}};
const archiveIssuer = {...ordinary, serial: signatureTsa.serial};
const tsaRevoked = record(archiveIssuer, {R: r});
const tsaNoNext = record(archiveIssuer, {R: r, next: null});
const tsaStamp = {tsa: 0, lowerMicros: (T + 2000) * 1000000, upperMicros: (T + 2001) * 1000000};
const archiveExpected = {result: 'REJECTED ARCHIVE_TSA_REVOKED', status: 'REVOKED'};
add('control/archive-tsa', 'archive', {admitted: [tsa], crls: [tsaRevoked], stamps: [tsaStamp]}, [N + 1], archiveExpected);
add('control/no-next-update/archive-tsa', 'archive', {admitted: [tsa], crls: [tsaNoNext], stamps: [tsaStamp]}, [N + 1], archiveExpected);
const covered = Buffer.from('announced retirement original');
const tokenDer = seq(seq(integer(0)), token('signature', covered, T, 'sha256'));
add('control/retire-tsa', 'retirement', {responseDer: tokenDer, coveredDer: covered, tsaDer: tsa.tsaDer,
  issuerDer: tsa.issuerDer, crlDer: tsaRevoked, timestampPolicy: tsa.policy,
  sourcePolicy: {issuerSha256: tsa.policy.issuerSha256, sourceId: SOURCE, scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
  admittedReceipt: receipt(tsaRevoked, T + 70)}, [N + 1], {result: 'INDETERMINATE TSA_TOKEN_INTERVAL_OVERLAPS_REVOCATION'});

const direct = {signer: signer, certs: [signer, ca, ...T1]};
const good = byCa(5, GOOD);
const cleanProtected = record(mtcIssuer);
function completeDocument(format, target, protectedLists, response, additions) {
  if (format === 'cades-ers')
    return cades(target, target, response, protectedLists, additions.find(x => x.kind === 'OCSP')?.bytes)
      .ers([...protectedLists, ...additions.filter(x => x.kind === 'CRL').map(x => x.bytes)]);
  if (format === 'cades')
    return withRecords.cades(cades(target, target, response, protectedLists).lta, additions);
  if (format === 'jades')
    return withRecords.jades(jades(target, target, response, T1, protectedLists).lta, 'lta', additions);
  const base = pades(target, target, response, protectedLists).lta;
  if (!additions.length) return base;
  const dss = Math.max(20, 19 + protectedLists.length);
  const octets = additions.map((x, i) => [dss + 1 + i, stream(x.bytes)]);
  const refs = kind => additions.flatMap((x, i) => x.kind === kind ? [dss + 1 + i] : []);
  const pdfRefs = numbers => numbers.map(n => `${n} 0 R`).join(' ');
  return append(base, [[1, catalog('4 0 R 16 0 R', dss)],
    [dss, `<</Type/DSS/Certs[${pdfRefs(target.certs.map((_, i) => 10 + i))}]/CRLs[${pdfRefs([
      ...protectedLists.map((_, i) => 19 + i), ...refs('CRL')])}]/OCSPs[${pdfRefs([...(response ? [15] : []), ...refs('OCSP')])}]>>`],
    ...octets], dss + 1 + octets.length);
}
function documentWithRecords(format, {target = direct, protectedLists, response = null, additions = [], delta = false}) {
  const document = completeDocument(format, target, protectedLists, response, additions);
  const input = {certificateDer: target.signer, mtcPolicy: policy, timestamp: tsa, archive: tsa,
    ...(format === 'cades-ers' ? {evidence: tsa} : {}),
    lt: {issuerDer: ca, mtcPolicy: policy, statusPolicy: {...statusPolicy(mtcIssuer),
      ...(delta ? {deltaDistributionPoint: CRL_URI} : {})}}};
  if (format === 'pades') input.pdfBytes = document;
  else if (format === 'jades') input.jwsJson = Buffer.from(document, 'utf8');
  else Object.assign(input, {signedDataDer: document, documentDer: cadesDocument});
  return input;
}
function documentInput(format, placement, bytes, companion, target = direct, responseBytes = good) {
  const protectedLists = placement === 'protected' ? [bytes].flat() : [cleanProtected];
  const response = placement === 'protected' && companion ? responseBytes : null;
  const additions = placement === 'later'
    ? [{kind: 'CRL', bytes}, ...(companion ? [{kind: 'OCSP', bytes: responseBytes}] : [])] : [];
  return documentWithRecords(format, {target, protectedLists, response, additions});
}
function addDocument(format, placement, label, bytes, companion, expected, times = pair) {
  const input = documentInput(format, placement, bytes, companion);
  add(`document/${format}/${placement}/${label}${companion ? '/good-ocsp' : ''}`, 'document', input, times, expected,
    {format, placement});
}
for (const [format, positive] of [
  ['cades', 'CADES_LTA_BOUND_CLAIMS'], ['cades-ers', 'CADES_ERS_BOUND_CLAIMS'],
  ['jades', 'JADES_LTA_BOUND_CLAIMS'], ['pades', 'PADES_LTA_BOUND_CLAIMS'],
]) {
  for (const placement of ['protected', 'later']) for (const [label, R, groupKind, result] of [
    ['inside', r - 1, 'serial', 'REJECTED CADES_LT_REVOKED'],
    ['at-upper', r, 'serial', 'REJECTED CADES_LT_REVOKED'],
    ['after-upper', r + 1, 'serial', positive],
    ['unreadable', r - 1, 'subtree', 'UNSUPPORTED CRL_TO_BE_REVOKED_UNSUPPORTED'],
    ['unreadable-after-upper', r + 1, 'subtree', 'UNSUPPORTED CRL_TO_BE_REVOKED_UNSUPPORTED'],
  ]) for (const companion of [false, true])
    addDocument(format, placement, label, record(mtcIssuer, {R, groupKind}), companion, {
      result, ...(result === positive ? {protected: placement === 'protected'
        ? (companion ? [['REVOKED', R], ['GOOD', null]] : [['REVOKED', R]])
        : [['GOOD', null]], later: placement === 'later' ? (companion ? 2 : 1) : 0} : {})
    });
  for (const placement of ['protected', 'later'])
    addDocument(format, placement, 'hold', record(mtcIssuer, {R: r - 1, reason: 6}), false, {result: 'INDETERMINATE CADES_LT_CERTIFICATE_ON_HOLD'});
  addDocument(format, 'later', 'negative-reread', record(mtcIssuer, {R: r - 1, issued: T - 1801}), true,
    {result: 'REJECTED CADES_LT_REVOKED'});
  addDocument(format, 'later', 'issued-after-archive', record(mtcIssuer, {R: T + 5501, issued: T + 5500}), true, {result: positive, protected: [['GOOD', null]], later: 2});
  addDocument(format, 'later', 'no-next-update', noNext, true, {result: 'REJECTED CADES_LT_REVOKED'});
  for (const [label, groupKind, R, result, times] of [
    ['other-name', 'other-name', r + 1, 'UNSUPPORTED CRL_TO_BE_REVOKED_UNSUPPORTED', pair],
    ['incomparable', 'incomparable', r + 1, 'UNSUPPORTED CRL_ISSUER_NAME_FORM_UNSUPPORTED', pair],
    ['equal', 'equal', r - 1, 'REJECTED CADES_LT_REVOKED', pair],
    ['unreadable-at-next-update', 'subtree', N, 'UNSUPPORTED CRL_TO_BE_REVOKED_UNSUPPORTED', pair],
    ['unreadable-after-next-update', 'subtree', N + 1, positive, pair],
    ['serial-after-next-update', 'serial', N + 1, positive, pair],
    ['unreadable-before-R', 'subtree', T + 8000, positive, [T + 7000, T + 7001]],
    ['serial-before-R', 'serial', T + 8000, positive, [T + 7000, T + 7001]],
  ]) addDocument(format, 'protected', label, record(mtcIssuer, {R, groupKind}), false,
    {result, ...(result === positive ? {protected: [['GOOD', null]], later: 0} : {})}, times);

}

// Protected records with an announcement or listed entry after the signature upper bound.
function afterUpperCases() {
  const expiry = r + 60;
  const short = forValidity(expiry, () => mtc(FIRST, signerName, signerKey, [keyUsage(0x80, 7), crlPoints]));
  const freshest = mtc(FIRST, signerName, signerKey, [keyUsage(0x80, 7), crlPoints, extension('2.5.29.46', seq(seq(point)))]);
  const noRevAvail = mtc(FIRST, signerName, signerKey, [keyUsage(0x80, 7), extension('2.5.29.56', hex('0500'), false)]);
  const formats = {cades: 'CADES_LTA_BOUND_CLAIMS', 'cades-ers': 'CADES_ERS_BOUND_CLAIMS',
    jades: 'JADES_LTA_BOUND_CLAIMS', pades: 'PADES_LTA_BOUND_CLAIMS'};
  const rows = [];
  for (const [scenario, certificate, retained, refusal] of [
    ['expired/no-retention', short, undefined, 'INDETERMINATE CRL_TARGET_EXPIRED_BEFORE_CRL'],
    ['expired/retained', short, expiry, null],
    ['expired/retention-after-expiry', short, expiry + 1, 'INDETERMINATE CRL_TARGET_EXPIRED_BEFORE_CRL'],
    ['freshest', freshest, undefined, 'INDETERMINATE CRL_FRESHEST_REQUIRED'],
    ['no-rev-avail', noRevAvail, undefined, 'INDETERMINATE TARGET_NO_REVOCATION_AVAILABLE'],
  ]) {
    const target = {signer: certificate, certs: [certificate, ca, ...T1]};
    const posted = r + 120, R = posted + 1;
    for (const [label, fields] of [
      ['serial', {R}], ['range', {R, groupKind: 'range'}], ['hold', {R, reason: 6}],
      ['listed', {entry: r + 1}], ['listed-hold', {entry: r + 1, entryReason: 6}],
    ]) {
      const listed = label.startsWith('listed');
      const bytes = record(mtcIssuer, {issued: posted, retained, ...fields});
      for (const companion of [false, true]) for (const [format, positive] of Object.entries(formats)) {
        const code = scenario === 'no-rev-avail' || (scenario === 'freshest' && companion) || !listed ? refusal : null;
        const effective = listed ? r + 1 : R;
        const status = label.endsWith('hold') ? ['GOOD', null] : ['REVOKED', effective];
        const expected = scenario === 'freshest' ? {result: 'UNSUPPORTED SIGNER_CRITICAL_EXTENSION_UNSUPPORTED'}
          : code ? {result: code} : {result: positive, protected: companion ? [status, ['GOOD', null]] : [status], later: 0};
        rows.push({id: `after-upper/${format}/${scenario}/${label}${companion ? '/good-ocsp' : ''}`,
          entry: 'document', format, placement: 'protected', times: pair, expected,
          input: documentInput(format, 'protected', bytes, companion, target)});
      }
    }
  }
  return rows;
}

// Both protected CRLs name the target. The later GOOD statement contradicts
// the announcement even when that announcement supplies no good coverage.
{
  const expiry = r + 60, R = r + 121;
  const short = forValidity(expiry, () => mtc(FIRST, signerName, signerKey, [keyUsage(0x80, 7), crlPoints]));
  const target = {signer: short, certs: [short, ca, ...T1]};
  const announced = record(mtcIssuer, {R, issued: R - 1});
  const retained = record(mtcIssuer, {issued: R + 1, retained: expiry});
  for (const format of ['cades', 'cades-ers', 'jades', 'pades'])
    add(`after-upper/${format}/expired/status-conflict`, 'document',
      documentInput(format, 'protected', [announced, retained], false, target), pair,
      {result: 'REJECTED CADES_LT_STATUS_CONFLICT'}, {format, placement: 'protected'});
}

{
  const idp = seq(point, hex('810100'));
  const issued = r + 2, afterUpper = r + 1;
  // The announced date follows the CRL issue time.
  const group = record(mtcIssuer, {R: afterUpper, issued: r, idp});
  const listed = record(mtcIssuer, {entry: afterUpper, issued, idp});
  const unlisted = record(mtcIssuer, {idp});
  for (const [format, result] of [
    ['cades', 'CADES_LTA_BOUND_CLAIMS'], ['cades-ers', 'CADES_ERS_BOUND_CLAIMS'],
    ['jades', 'JADES_LTA_BOUND_CLAIMS'], ['pades', 'PADES_LTA_BOUND_CLAIMS'],
  ]) {
    addDocument(format, 'protected', 'idp-false/announced', group, false, {result: 'REJECTED DER_MALFORMED'});
    addDocument(format, 'protected', 'idp-false/listed', listed, false, {result, protected: [['REVOKED', afterUpper]], later: 0});
    addDocument(format, 'protected', 'idp-false/unlisted', unlisted, false, {result: 'REJECTED DER_MALFORMED'});
  }
}
{
  const expiry = r + 60;
  const short = forValidity(expiry, () => mtc(FIRST, signerName, signerKey, [keyUsage(0x80, 7), crlPoints]));
  const target = {signer: short, certs: [short, ca, ...T1]};
  const revocation = r + 1;
  const combo = record(mtcIssuer, {issued: r + 120, entry: revocation, entryReason: 6, R: r + 200});
  const positive = {result: 'CADES_LTA_BOUND_CLAIMS', protected: [['REVOKED', r + 200]], later: 0};
  add('document/cades/protected/listed-hold-and-announced-revocation', 'document',
    documentInput('cades', 'protected', combo, false, target), pair, positive, {format: 'cades', placement: 'protected'});

  const listed = record(mtcIssuer, {issued: r + 2, entry: revocation});
  const base = cades(target, target, null, [listed]).lta;
  for (const [label, groups] of [['announced-hold', [{R: r + 200, reason: 6}]],
    ['announced-hold-and-revocation', [{R: r + 200}, {R: r + 210, reason: 6}]], ['unlisted', []]]) {
    const later = record(mtcIssuer, {issued: r + 120, groups});
    const input = documentInput('cades', 'protected', listed, false, target);
    input.signedDataDer = withRecords.cades(base, [{kind: 'CRL', bytes: later}]);
    add(`document/cades/later/expired/${label}`, 'document', input, pair,
      groups.length ? {result: 'REJECTED CADES_LT_STATUS_CONFLICT'}
        : {result: 'CADES_LTA_BOUND_CLAIMS', protected: [['REVOKED', revocation]], later: 0},
      {format: 'cades', placement: 'later'});
  }
}

for (const row of afterUpperCases())
  add(row.id, row.entry, row.input, row.times, row.expected, {format: row.format, placement: row.placement});

const positiveByFormat = {
  cades: 'CADES_LTA_BOUND_CLAIMS', 'cades-ers': 'CADES_ERS_BOUND_CLAIMS',
  jades: 'JADES_LTA_BOUND_CLAIMS', pades: 'PADES_LTA_BOUND_CLAIMS',
};
const falseUser = hex('810100');
const protectedFirst = record(mtcIssuer, {issued: r + 2, entry: r + 1});
const protectedSecond = [
  ['unlisted', {}], ['hold', {R: r + 20, reason: 6}], ['revocation', {R: r + 20}], ['listed', {entry: r + 5}],
].map(([label, fields]) => [label, record(mtcIssuer, {issued: r + 10, ...fields})]);
const malformedLater = [
  ['unlisted', {}, 'REJECTED DER_MALFORMED'],
  ['hold', {R: r + 1, reason: 6}, 'REJECTED DER_MALFORMED'],
  ['revocation', {R: r + 1}, 'REJECTED DER_MALFORMED'],
  ['at-upper', {R: r}, 'REJECTED CADES_LT_REVOKED'],
  ['listed', {entry: r + 1, issued: r + 2}, null],
].map(([label, fields, result]) => [label, record(mtcIssuer, {idp: seq(point, falseUser), ...fields}), result]);
for (const [format, result] of Object.entries(positiveByFormat)) {
  for (const [label, bytes] of protectedSecond) {
    const protectedRows = [[protectedFirst, ['REVOKED', r + 1]], [bytes, ['REVOKED', r + 5]]];
    if (format.startsWith('cades')) protectedRows.sort(([a], [b]) => Buffer.compare(a, b));
    addDocument(format, 'protected', `pair/${label}`, [protectedFirst, bytes], false,
      label === 'listed' ? {result, protected: protectedRows.map(([, row]) => row), later: 0}
        : {result: 'REJECTED CADES_LT_STATUS_CONFLICT'});
  }
  for (const [label, bytes, reason] of malformedLater)
    addDocument(format, 'later', `held-idp/${label}`, bytes, false, reason ? {result: reason}
      : {result, protected: [['GOOD', null]], later: 1});
}

const listedHoldIssue = r + 10, announcedAfterHold = r + 20;
const holdAndAnnouncement = {issued: listedHoldIssue, entry: r + 5, entryReason: 6, R: announcedAfterHold};
const listedHold = record(mtcIssuer, holdAndAnnouncement);
const listedHoldWithFault = record(mtcIssuer, {...holdAndAnnouncement, idp: seq(point, falseUser)});
const otherRevocation = [listedHoldIssue - 1, listedHoldIssue].map(entry =>
  record(mtcIssuer, {issued: r + 12, entry}));
for (const [format, result] of Object.entries(positiveByFormat))
  for (const placement of ['protected', 'later']) {
    for (const [label, records, expected] of [
      ['revocation-before-issue', [listedHold, otherRevocation[0]], {result: 'REJECTED CADES_LT_STATUS_CONFLICT'}],
      ['revocation-at-issue', [listedHold, otherRevocation[1]], {result: 'REJECTED CADES_LT_STATUS_CONFLICT'}],
      ['held-idp', [listedHoldWithFault], {result: 'REJECTED DER_MALFORMED'}],
      ['alone', [listedHold], placement === 'protected'
        ? {result, protected: [['REVOKED', announcedAfterHold]], later: 0}
        : {result, protected: [['GOOD', null]], later: 1}],
    ]) {
      const input = documentWithRecords(format, {protectedLists: placement === 'protected' ? records : [cleanProtected],
        additions: placement === 'later' ? records.map(bytes => ({kind: 'CRL', bytes})) : []});
      add(`document/${format}/${placement}/listed-hold/${label}`, 'document', input, pair, expected, {format, placement});
    }
  }

const certificateStart = T - 100000;
const ordinaryResponse = (issue, update = issue, effective, reason, cutoff) => ocspAt(at(issue),
  effective === undefined ? GOOD : tlv(0xa1, time(at(effective)), tlv(0xa0, tlv(0x0a, Buffer.from([reason])))),
  ordinary.name, ordinary.key, [], {issuerName: ordinary.name, issuerKey: ordinary.key, serial: ordinary.serial},
  at(update), N, cutoff === undefined ? undefined : at(cutoff));
const earlyHold = ordinaryResponse(2, 2, 1, 6);
const factAt = (knowledge, intervals) => intervals.map(([decision, from, until]) => [decision, from, until, at(knowledge), N]);
const minHistory = (label, entries, knowledge, intervals, expiry) =>
  historyRecords('ordinary', `separate-holds/${label}`, at(1), expiry, entries, factAt(knowledge, intervals),
    {recordKind: 'OCSP', queryAt: [at(0), at(1), at(3), at(5), at(6)]});
minHistory('first-releasing-update', [earlyHold, ordinaryResponse(3), ordinaryResponse(4), ordinaryResponse(5, 0)], 5,
  [['ALLOW', at(3), N]]);
for (const update of [3, 0]) {
  const release = update === 3 ? at(5) : at(6);
  minHistory(`expired-good-for-${update}`, [earlyHold, ordinaryResponse(5, update), ordinaryResponse(7, 7, undefined, undefined, 6)], 7,
    [['ALLOW', certificateStart, at(1)], ['UNKNOWN', at(1), release],
      ...(release < at(6) ? [['ALLOW', release, at(6)]] : [])], at(6));
}
minHistory('revocation-and-backdated-good', [earlyHold, ordinaryResponse(5, 0), ordinaryResponse(7, 7, 6, 4)], 7,
  [['DENY', at(6), FOREVER], ['UNKNOWN', at(1), at(6)]]);
holdHistory('ordinary', 'separate-holds/revoking-record', at(4), undefined, [
  {issued: at(2), entry: at(1), entryReason: 6, groups: [{R: at(4), reason: 6}, {R: at(6)}]},
  {issued: at(3)}, {issued: at(8), entry: at(6)},
], factAt(8, [['DENY', at(6), FOREVER], ['UNKNOWN', at(4), at(6)]]), {queryAt: [at(1), at(4), at(6)]});
holdHistory('ordinary', 'separate-holds/invalidity-date', at(2), at(6), [
  {issued: at(4), entry: at(4), entryReason: 6, entryInvalidityDate: at(2), groups: [{R: at(5), reason: 6}]},
  {issued: at(7), retained: at(6)},
], factAt(7, [['ALLOW', certificateStart, at(2)], ['UNKNOWN', at(2), at(6)]]),
{compromiseMode: 'use-invalidity-date', queryAt: [at(1), at(2), at(4), at(5), at(6)]});

export {
  T, N, r, mtcIssuer, direct, forValidity, mtc, signerName, signerKey, keyUsage, crlPoints, T1, ca,
  extension, seq, tlv, hex, time, integer, point, falseUser, GOOD, ocspAt, crlEntry, record, documentWithRecords,
  SOURCE, FOREVER, CRL_URI, issuerOf, targetOf, certify, name, key, cleanProtected, statusPolicy, streamOf, publicationPolicy, head, receipt, sha, tsa,
  archiveIssuer, add, cases, objects,
};

const corpus = {format: 'announced-revocations-v1',
  description: 'Announced revocation and hold in status history, document status and public single-status entries.',
  nextUpdate: N, objects: Object.fromEntries(objects), cases};
if (import.meta.main) {
  if (process.argv.length > 3) throw new Error('Expected at most one output file');
  writeFileSync(process.argv[2] ?? new URL('../vectors/raw-announced-revocations.json', import.meta.url),
    `${JSON.stringify(corpus, null, 1)}\n`);
  console.log(`${cases.length} cases, ${objects.size} public objects`);
}
