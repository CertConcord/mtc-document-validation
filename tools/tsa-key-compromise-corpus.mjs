// Writes the two corpora of a revoked TSA certificate in the archive TSA status step (profile section P6.3):
//   vectors/raw-tsa-revocation-reason.json: revocations of a TSA certificate with and without a reason.
//   vectors/raw-tsa-same-key.json: several TSA certificates of one public key.
// Complete CAdES, JAdES and PAdES B-LTA documents and RFC 4998 evidence records. S is a TSA of its own; A, A2 and A3 are three
// certificates of one key, A and A2 under one CA and A3 under another; B is a TSA with another key; E and E2 hold one P-256 key,
// its point uncompressed and compressed, and EH the same point in the hybrid form; R, RX and RP hold one RSA key under rsaEncryption, 2.5.8.1.1 and id-RSASSA-PSS. The
// signature timestamp is at T, the archive timestamps at T + 200 and T + 300. The records about the TSAs are kept apart from the
// documents, and the runner adds them after the last archive timestamp. The expected results are written from the profile rule
// before any run. Every key is generated in memory and discarded; only public certificates, records and documents are written.
// The corpora are generated once and frozen.
// Usage: node tools/tsa-key-compromise-corpus.mjs reason|same-key [output file]
import {ECDH, createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const GROUP = process.argv[2], FILES = {reason: 'raw-tsa-revocation-reason', 'same-key': 'raw-tsa-same-key'};
if (!Object.hasOwn(FILES, GROUP)) throw new Error('usage: tsa-key-compromise-corpus.mjs reason|same-key [output file]');
const OUTPUT = process.argv[3] ?? new URL(`../vectors/${FILES[GROUP]}.json`, import.meta.url);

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
const uint = (value, width) => hex(BigInt(value).toString(16).padStart(2 * width, '0'));
const digest = (n, ...parts) => createHash(n).update(cat(...parts)).digest();
const sha256 = (...parts) => digest('sha256', ...parts), sha512 = (...parts) => digest('sha512', ...parts);
const hash = {sha256: [sha256, seq(oid('2.16.840.1.101.3.4.2.1'))], sha512: [sha512, seq(oid('2.16.840.1.101.3.4.2.3'))]};
const stampText = seconds => `${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const time = seconds => tlv(0x18, Buffer.from(stampText(seconds)));
const OID = {signedData: oid('1.2.840.113549.1.7.2'), data: oid('1.2.840.113549.1.7.1'), tstInfo: oid('1.2.840.113549.1.9.16.1.4'),
  contentType: oid('1.2.840.113549.1.9.3'), messageDigest: oid('1.2.840.113549.1.9.4'),
  signingCertificateV2: oid('1.2.840.113549.1.9.16.2.47'), signatureTimeStamp: oid('1.2.840.113549.1.9.16.2.14'),
  archiveTimeStampV3: oid('0.4.0.1733.2.4'), hashIndexV3: oid('0.4.0.19122.1.5')};
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));
const VERSION = tlv(0xa0, integer(2));
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions) =>
  signed(seq(VERSION, integer(serial), ALGORITHM, issuer, VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))),
    issuerKey);

// Times (seconds).
const T = 1796000000, DAY = 86400, WEEK = 7 * DAY;
const times = {signature: T, first: T + 200, second: T + 300, crl: T + 600, evaluatedAt: T + 1000};

// The MTC signer: a standalone MTC certificate of the CA (CA ID 81fd5917) with the CA and witness cosignatures.
const SERIAL = 1n << 48n, CA_ID = hex('81fd5917'), ARC = 'oid/1.3.6.1.4.1.32473.23';
const WITNESS_ID = hex('81fd5918'), WITNESS_ARC = 'oid/1.3.6.1.4.1.32473.24';
const CRL_URI = 'https://status.example.test/tsa-key-compromise.crl';
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), witnessKey = key(), signerKey = key();
const superiorName = name('TSA key superior'), signerName = name('TSA key document signer');
const caExtensions = [...CA, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(SERIAL), integer(SERIAL)))];
const ca = certify(2, superiorName, superiorKey, caName, caKey, caExtensions);
const targetExtensions = tlv(0xa3, seq(keyUsage(0x80, 7), extension('2.5.29.31', seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86,
  Buffer.from(CRL_URI, 'ascii')))))), false)));
const leaf = sha256(hex('00'), hex('00000001'), VERSION, caName, VALIDITY, signerName, ALGORITHM, octets(sha256(signerKey.spki)),
  targetExtensions);
const origin = Buffer.from(`${ARC}.0.1`);
const cosignerRow = (id, arc, k) => {
  const cosigner = Buffer.from(arc), subtree = cat(Buffer.from('subtree/v1\n\0', 'ascii'), Buffer.from([cosigner.length]), cosigner,
    Buffer.alloc(8), Buffer.from([origin.length]), origin, Buffer.alloc(8), uint(1, 8), leaf);
  const cosignature = sign(null, subtree, k.privateKey);
  return cat(Buffer.from([id.length]), id, uint(cosignature.length, 2), cosignature);
};
const cosignatures = cat(cosignerRow(CA_ID, ARC, caKey), cosignerRow(WITNESS_ID, WITNESS_ARC, witnessKey));
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const target = seq(seq(VERSION, integer(SERIAL), MTC_PROOF, caName, VALIDITY, signerName, signerKey.spki, targetExtensions), MTC_PROOF,
  bits(cat(uint(0, 2), uint(0, 6), uint(1, 6), uint(0, 2), uint(cosignatures.length, 3), cosignatures)));
const mtcPolicy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(SERIAL),
  maxSerial: String(SERIAL), caIdHex: CA_ID.toString('hex'),
  cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')},
    {idHex: WITNESS_ID.toString('hex'), role: 'witness', publicKeySpkiBase64: witnessKey.spki.toString('base64')}],
  requiredRoles: ['ca', 'witness'], revokedRanges: []};

// TSAs.
const POLICY = '1.3.6.1.4.1.55555.3161.42';
const TSA_EXT = [extension('2.5.29.19', hex('3000')), keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))];
const caOf = label => {
  const issuerKey = key(), issuerName = name(`TSA key ${label} CA`);
  return {issuerKey, issuerName, issuer: certify(1, issuerName, issuerKey, issuerName, issuerKey, CA)};
};
const tsas = {};
const tsaOf = (id, authority, serial, own) => {
  tsas[id] = {id, ...authority, serial, own, tsa: certify(serial, authority.issuerName, authority.issuerKey, name(`TSA key ${id}`), own, TSA_EXT)};
};
const caA = caOf('A'), caA3 = caOf('A3'), caB = caOf('B'), caS = caOf('S'), caE = caOf('E'), caR = caOf('R');
const keyA = key();
tsaOf('s', caS, 3801, key());
tsaOf('a', caA, 3802, keyA);
tsaOf('a2', caA, 3813, keyA);
tsaOf('a3', caA3, 3804, keyA);
tsaOf('b', caB, 3805, key());
const ec = generateKeyPairSync('ec', {namedCurve: 'P-256'}), point = ec.publicKey.export({format: 'der', type: 'spki'}).subarray(-65);
const ecSpki = value => seq(seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7')), bits(value));
const EC = {digest: 'sha256', algorithm: seq(oid('1.2.840.10045.4.3.2')), privateKey: ec.privateKey};
tsaOf('e', caE, 3806, {...EC, spki: ecSpki(point)});
tsaOf('eh', caE, 3811, {...EC, spki: ecSpki(cat(Buffer.from([6 | (point[64] & 1)]), point.subarray(1)))});
tsaOf('e2', caE, 3807, {...EC, spki: ecSpki(ECDH.convertKey(point, 'prime256v1', undefined, undefined, 'compressed'))});
const rsa = generateKeyPairSync('rsa', {modulusLength: 3072}), rsaKey = rsa.publicKey.export({format: 'der', type: 'pkcs1'});
const NULL = hex('0500');
const RSA = {digest: 'sha256', algorithm: seq(oid('1.2.840.113549.1.1.11'), NULL), privateKey: rsa.privateKey};
tsaOf('r', caR, 3808, {...RSA, spki: seq(seq(oid('1.2.840.113549.1.1.1'), NULL), bits(rsaKey))});
tsaOf('rx', caR, 3809, {...RSA, spki: seq(seq(oid('2.5.8.1.1'), NULL), bits(rsaKey))});
tsaOf('rp', caR, 3810, {...RSA, spki: seq(seq(oid('1.2.840.113549.1.1.10')), bits(rsaKey))});

// A stamp is {a (TSA), at, short}: the accuracy is one second, or with short one microsecond less.
let tokenSerial = 1;
const token = ({a, at, short = false}, covered, imprint, unsigned = []) => {
  const [imprintOf, imprintAlgorithm] = hash[imprint], {digest = 'sha512', algorithm = ALGORITHM, privateKey} = a.own;
  const [digestOf, digestAlgorithm] = hash[digest];
  const accuracy = short ? seq(tlv(0x80, hex('03e7')), tlv(0x81, hex('03e7'))) : seq(integer(1));
  const info = seq(integer(1), oid(POLICY), seq(imprintAlgorithm, octets(imprintOf(covered))), integer(tokenSerial++), time(at), accuracy);
  const attributes = set(seq(OID.contentType, set(OID.tstInfo)), seq(OID.messageDigest, set(octets(digestOf(info)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(a.tsa))))))));
  const signerInfo = seq(integer(1), seq(a.issuerName, integer(a.serial)), digestAlgorithm, cat(hex('a0'), attributes.subarray(1)),
    algorithm, octets(sign(digest === 'sha512' ? null : digest, attributes, privateKey)), ...(unsigned.length ? [tlv(0xa1, ...unsigned)] : []));
  // The token carries no certificates: the TSA certificate is the admitted one.
  return seq(OID.signedData, tlv(0xa0, seq(integer(3), set(digestAlgorithm), seq(OID.tstInfo, tlv(0xa0, octets(info))), set(signerInfo))));
};

// Records about the TSAs, issued at times.crl. An entry is [TSA, seconds after T, reason or null, invalidityDate or undefined].
const records = {};
const reasonOf = reason => reason === null ? [] : [extension('2.5.29.21', enumerated(reason), false)];
const entryOf = ([a, after, reason, invalidity]) => {
  const extensions = [...reasonOf(reason), ...(invalidity === undefined ? [] : [extension('2.5.29.24', time(T + invalidity), false)])];
  return seq(integer(a.serial), time(T + after), ...(extensions.length ? [seq(...extensions)] : []));
};
const crl = (id, authority, entries, group) => {
  records[id] = {kind: 'CRL', bytes: signed(seq(integer(1), ALGORITHM, authority.issuerName, time(times.crl), time(times.crl + WEEK),
    ...(entries.length ? [seq(...entries.map(entryOf))] : []), tlv(0xa0, seq(extension('2.5.29.20', integer(1), false), ...(group ? [group] : [])))), authority.issuerKey)};
  return id;
};
const RI_OCSP = oid('1.3.6.1.5.5.7.48.1.1');
const ocsp = (id, a, after, reason) => {
  // The CertID names the CA by SHA-256.
  const certId = seq(hash.sha256[1], octets(sha256(a.issuerName)), octets(sha256(a.issuerKey.spki.subarray(-2592))), integer(a.serial));
  const revoked = tlv(0xa1, time(T + after), ...(reason === null ? [] : [tlv(0xa0, enumerated(reason))]));
  const data = seq(tlv(0xa1, a.issuerName), time(times.crl), seq(seq(certId, revoked, time(times.crl), tlv(0xa0, time(times.crl + WEEK)))));
  records[id] = {kind: 'OCSP', bytes: seq(enumerated(0), tlv(0xa0, seq(RI_OCSP, octets(seq(data, ALGORITHM,
    bits(sign(null, data, a.issuerKey.privateKey)))))))};
  return id;
};

// The MTC CA's CRL about the signer.
const statusGood = signed(seq(integer(1), ALGORITHM, caName, time(T + 61), time(T + 61 + WEEK)), caKey);

// CAdES B-LTA (EN 319 122-1 clause 5.5.3).
const cadesDocument = Buffer.from('CertConcord synthetic CAdES document for the TSA key corpus\n', 'utf8');
const signerFields = content => {
  const attributes = set(seq(OID.contentType, set(OID.data)), seq(OID.messageDigest, set(octets(sha512(content)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(target))))))));
  const signature = sign(null, attributes, signerKey.privateKey);
  return {signature, fields: [integer(1), seq(caName, integer(SERIAL)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(signature)]};
};
const cades = ([first, ...stamps]) => {
  const certificates = [target, ca, first.a.tsa, first.a.issuer].sort(Buffer.compare), {signature, fields} = signerFields(cadesDocument);
  const unsigned = [[OID.signatureTimeStamp, token(first, signature, 'sha256')]];
  // The index lists the unsigned attributes in the order of the SET.
  const members = () => unsigned.map(([type, value]) => ({attribute: seq(type, set(value)), value: cat(type, value)}))
    .sort((x, y) => Buffer.compare(x.attribute, y.attribute));
  const [f, algorithm] = hash.sha512, over = v => octets(f(v));
  for (const s of stamps) {
    const index = seq(algorithm, seq(...certificates.map(over)), seq(over(statusGood)), seq(...members().map(m => over(m.value))));
    const value = token(s, cat(OID.data, f(cadesDocument), ...fields, index), 'sha512', [seq(OID.hashIndexV3, set(index))]);
    unsigned.push([OID.archiveTimeStampV3, value]);
  }
  return seq(OID.signedData, tlv(0xa0, seq(integer(1), set(hash.sha512[1]), seq(OID.data), tlv(0xa0, ...certificates),
    tlv(0xa1, statusGood), set(seq(...fields, tlv(0xa1, ...members().map(m => m.attribute)))))));
};

// JAdES B-LTA (ETSI TS 119 182-1).
const jades = ([first, ...stamps]) => {
  const encode = object => Buffer.from(JSON.stringify(object)).toString('base64url'), b64 = bytes => bytes.toString('base64');
  const values = list => list.map(c => ({x509Cert: b64(c)}));
  const protectedHeader = encode({alg: 'ML-DSA-87', 'x5t#S256': sha256(target).toString('base64url'), x5c: [b64(target)], iat: T - 60});
  const payload = Buffer.from('CertConcord synthetic JAdES document for the TSA key corpus\n', 'utf8').toString('base64url');
  const signature = sign(null, Buffer.from(`${protectedHeader}.${payload}`, 'ascii'), signerKey.privateKey).toString('base64url');
  const stamp = (s, text, imprint) => ({tstTokens: [{val: b64(token(s, Buffer.from(text, 'ascii'), imprint))}]});
  const etsiU = [encode({sigTst: stamp(first, signature, 'sha256')}), encode({tstVD: {xVals: values([first.a.tsa, first.a.issuer])}}),
    encode({xVals: values([ca])}), encode({rVals: {crlVals: [b64(statusGood)]}})];
  for (const s of stamps) etsiU.push(encode({arcTst: stamp(s, `${payload}.${protectedHeader}.${signature}.${etsiU.join('')}`, 'sha512')}));
  return Buffer.from(JSON.stringify({payload, protected: protectedHeader, header: {etsiU}, signature}), 'utf8');
};

// PAdES B-LTA: a signed PDF, a DSS and the document timestamps, with a DSS revision before each later one.
const append = (bytes, objects, size) => {
  const prefix = bytes.toString('latin1'), previous = /startxref\n(\d+)\n%%EOF\n$/.exec(prefix)?.[1];
  let body = '';
  const offsets = [];
  for (const [number, object] of objects) {
    offsets.push([number, prefix.length + body.length]);
    body += `${number} 0 obj\n${object}\nendobj\n`;
  }
  const where = prefix.length + body.length;
  body += `xref\n${previous === undefined ? '0 1\n0000000000 65535 f \n' : ''}` +
    offsets.sort((a, b) => a[0] - b[0]).map(([n, o]) => `${n} 1\n${String(o).padStart(10, '0')} 00000 n \n`).join('') +
    `trailer\n<</Size ${size}/Root 1 0 R${previous === undefined ? '' : `/Prev ${previous}`}>>\nstartxref\n${where}\n%%EOF\n`;
  return Buffer.from(prefix + body, 'latin1');
};
const RANGE = '/ByteRange [0 0000000000 0000000000 0000000000]';
const reserved = size => Math.ceil((size + 64) / 1024) * 1024;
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
const pades = ([first, ...stamps]) => {
  const certificates = [target, ca, first.a.tsa, first.a.issuer];
  const cms = content => {
    const {signature, fields} = signerFields(content);
    const stamp = seq(OID.signatureTimeStamp, set(token(first, signature, 'sha256')));
    return seq(OID.signedData, tlv(0xa0, seq(integer(1), set(hash.sha512[1]), seq(OID.data), tlv(0xa0, target), set(seq(...fields, tlv(0xa1, stamp))))));
  };
  const room = reserved(cms(Buffer.alloc(0)).length), dss = '<</Type/DSS/Certs[10 0 R 11 0 R 12 0 R 13 0 R]/CRLs[14 0 R]>>';
  let out = append(Buffer.from('%PDF-1.7\n%\xe2\xe3\xcf\xd3\n', 'latin1'), [[1, catalog('4 0 R')], [2, '<</Type/Pages/Kids[3 0 R]/Count 1>>'],
    [3, page('4 0 R')], [4, widget('Signature1', 5)],
    [5, `<</Type/Sig/Filter/Adobe.PPKLite/SubFilter/ETSI.CAdES.detached/M(D:${stampText(T - 60)})${RANGE}/Contents<${'0'.repeat(2 * room)}>>>`]], 9);
  out = append(fill(out, room, cms), [[1, catalog('4 0 R', 9)], [9, dss], ...[...certificates, statusGood].map((bytes, i) => [10 + i, stream(bytes)])], 15);
  let n = 15, current = 9;
  const widgets = ['4 0 R'];
  for (const [k, s] of stamps.entries()) {
    if (k > 0) {
      out = append(out, [[1, catalog(widgets.join(' '), n)], [n, dss]], n + 1);
      current = n;
      n += 1;
    }
    const w = n, v = n + 1, stampRoom = reserved(token(s, Buffer.alloc(0), 'sha512').length);
    widgets.push(`${w} 0 R`);
    out = append(out, [[1, catalog(widgets.join(' '), current)], [3, page(widgets.join(' '))], [w, widget(`DocTimeStamp${w}`, v)],
      [v, `<</Type/DocTimeStamp/Filter/Adobe.PPKLite/SubFilter/ETSI.RFC3161${RANGE}/Contents<${'0'.repeat(2 * stampRoom)}>>>`]], n + 2);
    out = fill(out, stampRoom, covered => token(s, covered, 'sha512'));
    n += 2;
  }
  return out;
};

// ERS (RFC 4998): one SHA-256 chain; the first ArchiveTimeStamp covers the object, each next one the previous token.
const ersObject = Buffer.from('CertConcord synthetic object for the TSA key corpus\n', 'utf8');
const ers = stamps => {
  let covered = ersObject;
  return seq(integer(1), seq(hash.sha256[1]), seq(seq(...stamps.map(s => seq(covered = token(s, covered, 'sha256'))))));
};

// Rows. chain: the TSA of the signature timestamp at T, then those of the archive timestamps at T + 200 and T + 300; a name with
// a hyphen has the accuracy that is one microsecond less than a second. An evidence record has the same timestamps in its chain,
// without S. archive: the archive list, by default the TSAs of the archive timestamps. An evidence record names the TSA of each
// timestamp and has no further list, so a row with an archive list of its own has no evidence record.
const make = {cades, jades, pades, ers}, documents = {}, rows = [];
const OK = 'BOUND_CLAIMS', COMPROMISED = 'INDETERMINATE ARCHIVE_TSA_COMPROMISED';
const ARCHIVE = 'REJECTED ARCHIVE_TSA_KEY_COMPROMISE', SIGNATURE = 'REJECTED SIGNATURE_TSA_KEY_COMPROMISE';
const row = (group, chain, list, expected, {archive, ersExpected = expected.replace('SIGNATURE_', 'ARCHIVE_')} = {}) => {
  if (group !== GROUP) return;
  const parts = chain.split(' ').map((id, k) => ({a: tsas[id.replace('-', '')], at: T + [0, 200, 300][k], short: id.endsWith('-')}));
  const document = chain.replaceAll(' ', '_'), authorities = archive ?? [...new Set(parts.slice(1).map(p => p.a.id))];
  for (const format of ['cades', 'jades', 'pades', ...(archive ? [] : ['ers'])]) {
    const own = format === 'ers' && parts[0].a.id === 's' ? parts.slice(1) : parts;
    documents[`${format}-${document}`] ??= make[format](own);
    rows.push({id: `${format}: ${chain}${archive ? ` [${archive.join(' ')}]` : ''}, ${list.join(' + ')}`, format, document: `${format}-${document}`,
      signature: parts[0].a.id, archive: format === 'ers' ? own.map(p => p.a.id) : authorities, records: list,
      expected: format === 'ers' ? ersExpected : expected});
  }
};
const {a: A, a2: A2, e: E, eh: EH, r: R, rp: RP} = tsas;
const listed = (a, after, reason, invalidity) => crl(`crl-${a.id}-${after}-${reason ?? 'none'}${invalidity === undefined ? '' : `-invalid-${invalidity}`}`,
  a, [[a, after, reason, invalidity]]);
const answered = (a, after, reason) => ocsp(`ocsp-${a.id}-${after}-${reason ?? 'none'}`, a, after, reason);

// A revocation between the two archive timestamps: without a reason, or with keyCompromise, it is a compromise, which B does not
// cover; with the reason 0, 3, 4 or 5 it leaves the timestamp before it standing.
for (const [reason, expected] of [[null, ARCHIVE], [0, OK], [1, ARCHIVE], [3, OK], [4, OK], [5, OK]]) row('reason', 's a b', [listed(A, 250, reason)], expected);
for (const [reason, expected] of [[null, ARCHIVE], [0, OK], [1, ARCHIVE]]) row('reason', 's a b', [answered(A, 250, reason)], expected);
// Covered by B, and on the last archive timestamp.
row('reason', 's a b', [listed(A, 500, null)], OK);
row('reason', 's a b', [listed(A, 500, null, 250)], ARCHIVE);
row('reason', 's a', [listed(A, 500, null)], COMPROMISED);
row('reason', 's a', [answered(A, 500, null)], COMPROMISED);
row('reason', 's a', [listed(A, 500, 0)], OK);
row('reason', 's a', [listed(A, 100, null)], 'REJECTED ARCHIVE_TSA_REVOKED');
// Each statement counts for itself.
for (const other of [listed(A, 250, 4), listed(A, 240, 0), answered(A, 250, 5)]) {
  row('reason', 's a b', [listed(A, 250, null), other], ARCHIVE);
  row('reason', 's a b', [other, listed(A, 250, null)], ARCHIVE);
}
// The TSA of the signature timestamp.
for (const [after, reason, expected] of [[100, null, SIGNATURE], [250, null, OK], [100, 0, OK], [100, 4, OK], [100, 1, SIGNATURE]])
  row('reason', 'a b', [listed(A, after, reason)], expected);
row('reason', 'a b', [answered(A, 100, null)], SIGNATURE);

// One key: a certificate of it covers no other, under one CA and under two.
for (const other of ['a2', 'a3']) {
  row('same-key', `s a ${other}`, [listed(A, 500, 1)], ARCHIVE);
  row('same-key', `s ${other} a`, [listed(A, 500, 1)], ARCHIVE);
  row('same-key', `a ${other}`, [listed(A, 500, 1)], SIGNATURE);
  row('same-key', `${other} a`, [listed(A, 500, 1)], SIGNATURE);
}
row('same-key', 's a a2', [listed(A, 500, null)], ARCHIVE);
row('same-key', 's a a2', [answered(A, 500, 1)], ARCHIVE);
row('same-key', 's a a2', [listed(A, 500, 4)], OK);
for (const archive of [['a', 'a2'], ['a2', 'a']]) {
  row('same-key', 's a a2', [listed(A, 500, 1)], ARCHIVE, {archive});
  // The certificate that no timestamp used is the compromised one.
  row('same-key', 's a2', [listed(A, 500, 1)], COMPROMISED, {archive});
}
// The earliest compromise of the key counts.
for (const archive of [['a', 'a2', 'b'], ['b', 'a2', 'a']])
  row('same-key', 's a b', [listed(A, 500, 1), listed(A2, 250, 1)], ARCHIVE, {archive});
// B covers both certificates when its upper bound is before the compromise: one microsecond before, at it, after it.
row('same-key', 'a a2 b', [listed(A, 500, 1)], OK);
row('same-key', 'a a2 b-', [listed(A, 301, 1)], OK);
row('same-key', 'a a2 b', [listed(A, 301, 1)], ARCHIVE);
row('same-key', 'a a2 b', [listed(A, 300, 1)], ARCHIVE);
// A revocation that is no compromise and a hold stay with their certificate.
for (const reason of [0, 3, 4, 5, 6]) row('same-key', 's b a2', [listed(A, 250, reason)], OK, {archive: ['b', 'a2', 'a']});
row('same-key', 's b a2', [listed(A, 250, null)], COMPROMISED, {archive: ['b', 'a2', 'a']});
// A lists keyCompromise at T + 250 and also a superseded group without a time: the unknown time stays with A, the compromise does not.
const groupOf = reason => extension('2.5.29.59', seq(seq(...(reason === null ? [] : [tlv(0xa1, enumerated(reason))]), tlv(0xa3, seq(tlv(0x80, hex('0eda')), tlv(0x81, hex('0edb')))))), false);
row('same-key', 's a2 b', [crl('crl-a-250-1-group', A, [[A, 250, 1]], groupOf(4))], ARCHIVE, {archive: ['a2', 'b', 'a']});
// With the compromise at T + 500 the timestamp of B covers it, and the unknown time still stays with A.
row('same-key', 's a2 b', [crl('crl-a-500-1-group', A, [[A, 500, 1]], groupOf(4))], OK, {archive: ['a2', 'b', 'a']});
row('same-key', 's a b', ['crl-a-250-1-group'], 'INDETERMINATE CRL_REVOKED_GROUP_TIME_UNKNOWN');
// A compromise of A whose time is unknown is one for A2 too.
row('same-key', 's a2 b', [crl('crl-a-group-1', A, [], groupOf(1))], 'INDETERMINATE CRL_REVOKED_GROUP_TIME_UNKNOWN', {archive: ['a2', 'b', 'a']});
row('same-key', 's a2 b', [crl('crl-a-group-none', A, [], groupOf(null))], 'INDETERMINATE CRL_REVOKED_GROUP_TIME_UNKNOWN', {archive: ['a2', 'b', 'a']});
// The unknown time does not take the place of a known one that nothing covers.
row('same-key', 's a2 b', ['crl-a-group-1', listed(A2, 250, 1)], ARCHIVE, {archive: ['a2', 'b', 'a']});
// The unknown time is an upper bound also beside a known compromise that has a cover.
row('same-key', 's a2 b', ['crl-a-group-1', listed(A2, 500, 1)], 'INDETERMINATE CRL_REVOKED_GROUP_TIME_UNKNOWN', {archive: ['a2', 'b', 'a']});
// A CRL of the CA of A that cannot be assessed, for its unknown critical extension, does not count for A3 of another CA.
row('same-key', 's a3 b', [crl('crl-a-unread', A, [[A, 250, 1]], extension('1.3.6.1.4.1.99999.1', integer(1), true))], OK, {archive: ['a3', 'b', 'a']});
row('same-key', 's a b', ['crl-a-unread'], 'INDETERMINATE CRL_CRITICAL_EXTENSION_UNSUPPORTED');
// The hold of a certificate stays its own beside the compromise of the other.
row('same-key', 's a2 b', [listed(A2, 100, 6), listed(A, 500, 1)], 'INDETERMINATE ARCHIVE_TSA_ON_HOLD', {archive: ['a2', 'b', 'a']});
// A was on hold from T + 100 and is compromised at T + 500: the hold stays with A.
row('same-key', 's a2 b', [listed(A, 100, 6), listed(A, 500, 1)], OK, {archive: ['a2', 'b', 'a']});
// One EC point in two forms, and one RSA key under three identifiers.
row('same-key', 's e e2', [listed(E, 500, 1)], ARCHIVE);
row('same-key', 's e2 e', [listed(E, 500, 1)], ARCHIVE);
row('same-key', 'e2 e', [listed(E, 500, 1)], SIGNATURE);
// The hybrid form (06 or 07) is not admitted for a token, but its certificate can be the one that is listed.
for (const id of ['e', 'e2']) row('same-key', `s ${id}`, [listed(EH, 500, 1)], COMPROMISED, {archive: [id, 'eh']});
row('same-key', 's r rx', [listed(R, 500, 1)], ARCHIVE);
row('same-key', 's rx r', [listed(R, 500, 1)], ARCHIVE);
row('same-key', 's r', [listed(RP, 500, 1)], COMPROMISED, {archive: ['r', 'rp']});
row('same-key', 's r', [listed(RP, 500, 4)], OK, {archive: ['r', 'rp']});

if (new Set(rows.map(r => r.id)).size !== rows.length) throw new Error('duplicate id');
const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
const usedTsas = new Set(rows.flatMap(r => [r.signature, ...r.archive])), usedRecords = new Set(rows.flatMap(r => r.records));
const objects = {ca, target, 'cades-document': cadesDocument, 'ers-object': ersObject,
  ...Object.fromEntries([...usedTsas].flatMap(id => [[`tsa-${id}`, tsas[id].tsa], [`tsa-ca-${id}`, tsas[id].issuer]])),
  ...Object.fromEntries([...usedRecords].map(id => [id, records[id].bytes])), ...documents};
const description = {reason: 'Revocations of a TSA certificate with and without a reason, read by the CAdES, JAdES and PAdES B-LTA entries and ' +
  'the evidence record entry.', 'same-key': 'TSA certificates of one public key, one of them revoked, read by the CAdES, JAdES and PAdES ' +
  'B-LTA entries and the evidence record entry.'}[GROUP] + ' The generator states the certificates and the names of the rows.';
writeFileSync(OUTPUT, `${JSON.stringify({format: `${FILES[GROUP].slice(4)}-v1`, description, sourceId: 'tsa-key-compromise-source', policyOid: POLICY,
  maxAccuracyMicros: 2000000, crlDistributionPoint: CRL_URI, times: {...times, T}, mtcPolicy,
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, item(bytes)])),
  kinds: Object.fromEntries([...usedRecords].map(id => [id, records[id].kind])), rows}, null, 1)}\n`);
console.log(`${rows.length} rows, ${Object.keys(objects).length} objects`);
