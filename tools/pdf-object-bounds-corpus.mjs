// Writes signed PAdES documents with objects bounded by their revision's cross-reference section.
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const TYPE = 'ml-dsa-44';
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

const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.17'));
const key = () => {
  const keys = generateKeyPairSync(TYPE);
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  // An ML-DSA-44 public key has 1312 bytes.
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-1312)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// Times
const T = 1796000000, WEEK = 7 * 86400, ARCHIVED = 90, EVALUATED = 1440;
const at = minutes => T + 60 * minutes;

// Certificates
const VERSION = tlv(0xa0, integer(2));
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions) => signed(seq(VERSION, integer(serial), ALGORITHM, issuer,
  VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);

const OID = {signedData: oid('1.2.840.113549.1.7.2'), data: oid('1.2.840.113549.1.7.1'), tstInfo: oid('1.2.840.113549.1.9.16.1.4'),
  contentType: oid('1.2.840.113549.1.9.3'), messageDigest: oid('1.2.840.113549.1.9.4'),
  signingCertificateV2: oid('1.2.840.113549.1.9.16.2.47'), signatureTimeStamp: oid('1.2.840.113549.1.9.16.2.14')};
const serial = 1n << 48n, caId = hex('81fd5919'), arc = 'oid/1.3.6.1.4.1.32473.25';
const crlDistributionPoint = 'https://status.example.test/pdf-object-bounds.crl';
const superiorKey = key(), caKey = key(), signerKey = key(), tsaKey = key(), tsaCaKey = key();
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, caId))));
const ca = certify(2, name('PDF object bounds superior'), superiorKey, caName, caKey,
  [...CA, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(serial), integer(serial + 255n)))]);
const subject = name('PDF object bounds signer'), proof = seq(oid('1.3.6.1.5.5.7.6.67'));
const point = tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(crlDistributionPoint))));
const extensions = tlv(0xa3, seq(keyUsage(0x80, 7), extension('2.5.29.31', seq(seq(point)), false)));
const leaf = sha256(hex('00'), hex('00000001'), VERSION, caName, VALIDITY, subject, ALGORITHM, octets(sha256(signerKey.spki)), extensions);
const origin = Buffer.from(`${arc}.0.1`), cosigner = Buffer.from(arc);
const signature = sign(null, cat(Buffer.from('subtree/v1\n\0'), Buffer.from([cosigner.length]), cosigner, uint(0, 8),
  Buffer.from([origin.length]), origin, uint(0, 8), uint(1, 8), leaf), caKey.privateKey);
const row = cat(Buffer.from([caId.length]), caId, uint(signature.length, 2), signature);
const signer = seq(seq(VERSION, integer(serial), proof, caName, VALIDITY, subject, signerKey.spki, extensions), proof,
  bits(cat(uint(0, 2), uint(0, 6), uint(1, 6), uint(0, 2), uint(row.length, 3), row)));
const mtcPolicy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(serial), maxSerial: String(serial + 255n),
  caIdHex: caId.toString('hex'), cosigners: [{idHex: caId.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};
const good = signed(seq(integer(1), ALGORITHM, caName, time(T), time(T + WEEK),
  tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), caKey);

const policyOid = '1.3.6.1.4.1.32473.3161', tsaName = name('PDF object bounds TSA CA'), tsaSerial = 3;
const tsaCa = certify(1, tsaName, tsaCaKey, tsaName, tsaCaKey, CA);
const tsa = certify(tsaSerial, tsaName, tsaCaKey, name('PDF object bounds TSA'), tsaKey,
  [extension('2.5.29.19', seq()), keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))]);
const attrs = (type, value, cert) => set(seq(OID.contentType, set(type)), seq(OID.messageDigest, set(octets(sha512(value)))),
  seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(cert))))))));
const signerInfo = (issuer, id, attributes, s, ...unsigned) =>
  seq(integer(1), seq(issuer, integer(id)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM, octets(s), ...unsigned);
const cms = (version, content, cert, info) =>
  seq(OID.signedData, tlv(0xa0, seq(integer(version), set(hash.sha512[1]), content, tlv(0xa0, cert), set(info))));
const token = (covered, archive) => {
  const [imprint, algorithm] = archive ? hash.sha512 : hash.sha256;
  const info = seq(integer(1), oid(policyOid), seq(algorithm, octets(imprint(covered))), integer(archive ? 2 : 1),
    time(archive ? at(ARCHIVED) : T), seq(integer(archive ? 1 : 1800)));
  const attributes = attrs(OID.tstInfo, info, tsa);
  return cms(3, seq(OID.tstInfo, tlv(0xa0, octets(info))), tsa, signerInfo(tsaName, tsaSerial, attributes, sign(null, attributes, tsaKey.privateKey)));
};
const detached = content => {
  const attributes = attrs(OID.data, content, signer), s = sign(null, attributes, signerKey.privateKey);
  return cms(1, seq(OID.data), signer, signerInfo(caName, serial, attributes, s, tlv(0xa1, seq(OID.signatureTimeStamp, set(token(s, false))))));
};

const digits = n => String(n).padStart(10, '0');
const RANGE = '/ByteRange [0 0000000000 0000000000 0000000000]';
const reserved = value => Math.ceil((value.length + 64) / 1024) * 1024;
const room = reserved(detached(Buffer.alloc(0))), stampRoom = reserved(token(Buffer.alloc(0), true));
const placeholder = room => `${RANGE}/Contents<${'0'.repeat(2 * room)}>`;
const fill = (out, room, make) => {
  const text = out.toString('latin1'), a = text.lastIndexOf(placeholder(room)) + RANGE.length + 9, b = a + 2 * room + 2;
  out.write(`/ByteRange [0 ${digits(a)} ${digits(b)} ${digits(out.length - b)}]`, text.lastIndexOf(RANGE), 'latin1');
  const value = make(cat(out.subarray(0, a), out.subarray(b)));
  if (value.length > room) throw new Error('value exceeds Contents');
  out.write(value.toString('hex'), a + 1, 'latin1');
  return out;
};
const stream = (value, length = value.length) => `<</Length ${digits(length)}>>\nstream\n${value.toString('latin1')}\nendstream`;
const catalog = (fields, dss = '') => `<</Type/Catalog/Pages 2 0 R/AcroForm<</Fields[${fields}]/SigFlags 3>>${dss}>>`;
const page = fields => `<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]/Contents 6 0 R/Annots[${fields}]>>`;
const widget = (label, value) => `<</Type/Annot/Subtype/Widget/FT/Sig/Rect[0 0 0 0]/F 132/P 3 0 R/T(${label})/V ${value} 0 R>>`;

function append(prefix, objects, {size, reverse = false, nested = false, trailer = ''}) {
  const previous = /startxref\n(\d+)\n%%EOF\n$/.exec(prefix)?.[1];
  const offsets = [];
  let body = prefix;
  for (const [number, value] of objects) {
    offsets.push([number, body.length]);
    body += `${number} 0 obj\n${value}\nendobj\n`;
  }
  if (nested) offsets.push([7, body.indexOf('7 0 obj\n')]);
  if (reverse) offsets.reverse();
  const at = body.length;
  body += `xref\n${previous === undefined ? '0 1\n0000000000 65535 f \n' : ''}`;
  for (const [number, offset] of offsets) body += `${number} 1\n${digits(offset)} 00000 n \n`;
  return `${body}trailer\n<</Size ${size}/Root 1 0 R${previous === undefined ? '' : `/Prev ${previous}`}${trailer}>>\nstartxref\n${at}\n%%EOF\n`;
}
const first = (variant, length) => append('%PDF-1.7\n', [[1, catalog('4 0 R')], [2, '<</Type/Pages/Kids[3 0 R]/Count 1>>'], [3, page('4 0 R')],
  [4, widget('Signature1', 5)], [5, `<</Type/Sig/Filter/Adobe.PPKLite/SubFilter/ETSI.CAdES.detached/M(D:${stampText(T - 60)})${placeholder(room)}>>`],
  [6, stream(Buffer.from(variant === 'overlap' ? 'q\n7 0 obj\n(null)\nendobj\nQ' : 'q Q'), length)]],
  {size: 8, reverse: variant === 'out-of-order', nested: variant === 'overlap', trailer: variant === 'signed-xref' ? '/Bounds(endstream endobj )' : ''});
const dss = (prefix, variant, length) => append(prefix, [[1, catalog('4 0 R', '/DSS 8 0 R')],
  [8, '<</Type/DSS/Certs[9 0 R 10 0 R 11 0 R 12 0 R]/CRLs[13 0 R]/OCSPs[]>>'],
  ...[signer, ca, tsa, tsaCa].map((bytes, i) => [9 + i, stream(bytes)]), [13, stream(good, length)]],
  {size: 14, reverse: variant === 'out-of-order', trailer: variant === 'dss-xref' ? '/Bounds(endstream endobj )' : ''});
const docStamp = (prefix, variant) => append(prefix, [[1, catalog('4 0 R 14 0 R', '/DSS 8 0 R')], [3, page('4 0 R 14 0 R')],
  [14, widget('DocTimeStamp14', 15)], [15, `<</Type/DocTimeStamp/Filter/Adobe.PPKLite/SubFilter/ETSI.RFC3161${placeholder(stampRoom)}>>`]],
  {size: 16, reverse: variant === 'out-of-order'});

function pdf(variant) {
  let signedRevision = first(variant), withDss = dss(signedRevision, variant);
  if (variant === 'signed-xref' || variant === 'signed-later-revision') {
    const start = signedRevision.indexOf('\nstream\n') + '\nstream\n'.length;
    const end = variant === 'signed-xref' ? signedRevision.indexOf('/Bounds(') + '/Bounds('.length : withDss.indexOf('endstream', signedRevision.length);
    signedRevision = first(variant, end - start);
  }
  const filled = fill(Buffer.from(signedRevision, 'latin1'), room, detached).toString('latin1');
  withDss = dss(filled, variant);
  if (variant === 'dss-xref') {
    const start = withDss.lastIndexOf('\nstream\n') + '\nstream\n'.length;
    withDss = dss(filled, variant, withDss.indexOf('/Bounds(') + '/Bounds('.length - start);
  }
  return fill(Buffer.from(docStamp(withDss, variant), 'latin1'), stampRoom, bytes => token(bytes, true));
}

const rows = [
  {id: 'signed-later-revision', expected: 'PADES_XREF'},
  {id: 'correct-length', expected: 'PADES_LTA_BOUND_CLAIMS'},
  {id: 'signed-xref', expected: 'PADES_XREF'},
  {id: 'overlap', expected: 'PADES_XREF'},
  {id: 'dss-xref', expected: 'PADES_XREF'},
  {id: 'out-of-order', expected: 'PADES_LTA_BOUND_CLAIMS'},
].map(row => ({...row, pdf: item(pdf(row.id))}));
writeFileSync(process.argv[2] ?? new URL('../vectors/raw-pdf-object-bounds.json', import.meta.url), `${JSON.stringify({
  format: 'original-signed-pdf-object-bounds-v1', sourceId: 'pdf-object-bounds-source', evaluatedAt: at(EVALUATED),
  crlDistributionPoint, policyOid, mtcPolicy, objects: {signer: item(signer), ca: item(ca), tsa: item(tsa), tsaCa: item(tsaCa)}, rows}, null, 1)}\n`);
