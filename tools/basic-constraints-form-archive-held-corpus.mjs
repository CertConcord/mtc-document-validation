// Writes vectors/raw-basic-constraints-form-archive-held.json: the archive-held group of the basicConstraints and version form
// corpus. An archive TSA A under its own CA in three forms of one certificate: v3 (the control), v1 (the version written
// a0 03 02 01 00 with extensions) and ca01 (the basicConstraints value 30 03 01 01 01, a cA that cannot be read); B, a clean
// second archive TSA; and the signature timestamp's TSA. The archive timestamps of A, alone or beside one of B, are read by the
// four document archive entries: a CAdES B-LTA signature, a JAdES B-LTA signature, a PAdES B-LTA document with document
// timestamps, and an evidence record (RFC 4998) over an object; and by a CAdES signature with one external evidence record
// attribute and no archive timestamp. CRLs of A's CA carried after the archive timestamps list A before every stamp, between
// two stamps, after every stamp, or not at all; further rows revoke the signature timestamp's TSA, B or the signer, add an
// archive fault (an algorithm downgrade, a time order fault, a hash index that omits a value, an imprint fault), or end the MTC
// CA certificate before the evaluation time so that the records must be shown to have existed by that end (profile sections
// 6.3, 6.4, P1.2.19 and P6.3). Each v3 row is read here and its result kept as the control of its v1 and ca01 twins; its
// document is not kept. The expected result of a v1 or ca01 row is written from the profile rule: a proven revocation of A, a key compromise of an archive TSA that the faulty stamp's time
// is not needed for, or a signature TSA key compromise of that kind decides, and every other result is REJECTED DER_MALFORMED.
// Every signature is ML-DSA-87; every key is generated in memory and discarded, and only public certificates, records and
// documents are written. The corpus is generated once and frozen.
// Usage: node tools/basic-constraints-form-archive-held-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {results} from '../reference/basic-constraints-form-run-archive-held.mjs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-archive-held.json', root);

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
const utc = seconds => tlv(0x17, Buffer.from(stampText(seconds).slice(2)));
const OID = {signedData: oid('1.2.840.113549.1.7.2'), data: oid('1.2.840.113549.1.7.1'), tstInfo: oid('1.2.840.113549.1.9.16.1.4'),
  contentType: oid('1.2.840.113549.1.9.3'), messageDigest: oid('1.2.840.113549.1.9.4'),
  signingCertificateV2: oid('1.2.840.113549.1.9.16.2.47'), signatureTimeStamp: oid('1.2.840.113549.1.9.16.2.14'),
  archiveTimeStampV3: oid('0.4.0.1733.2.4'), hashIndexV3: oid('0.4.0.19122.1.5'), erExternal: oid('1.2.840.113549.1.9.16.2.50')};
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));
const VERSIONS = {v3: tlv(0xa0, integer(2)), v1: tlv(0xa0, integer(0))};
const VERSION = VERSIONS.v3;
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions, version = 'v3', validity = VALIDITY) =>
  signed(seq(VERSIONS[version], integer(serial), ALGORITHM, issuer, validity, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))),
    issuerKey);

// Times (seconds; every accuracy one second).
const T = 1796000000, DAY = 86400, WEEK = 7 * DAY;
const times = {signature: T, first: T + 200, second: T + 300, crl: T + 600, evaluatedAt: T + 1000};

// The MTC signer: a standalone MTC certificate of the CA (CA ID 81fd5917) with the CA and witness cosignatures. The CA
// certificate is written three times with the same key: valid to 2036, and ending at T + 500 or T + 150.
const SERIAL = 1n << 48n, CA_ID = hex('81fd5917'), ARC = 'oid/1.3.6.1.4.1.32473.23';
const WITNESS_ID = hex('81fd5918'), WITNESS_ARC = 'oid/1.3.6.1.4.1.32473.24';
const CRL_URI = 'https://status.example.test/archive-held.crl';
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), witnessKey = key(), signerKey = key();
const superiorName = name('Archive held superior'), signerName = name('Archive held document signer');
const caExtensions = [...CA, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(SERIAL), integer(SERIAL)))];
const cas = {ca: certify(2, superiorName, superiorKey, caName, caKey, caExtensions),
  'ca-end-500': certify(2, superiorName, superiorKey, caName, caKey, caExtensions, 'v3', seq(utc(1767225600), utc(T + 500))),
  'ca-end-150': certify(2, superiorName, superiorKey, caName, caKey, caExtensions, 'v3', seq(utc(1767225600), utc(T + 150)))};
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

// TSAs, each under its own CA.
const POLICY = '1.3.6.1.4.1.55555.3161.41';
const TSA_EXT = bc => [extension('2.5.29.19', hex(bc)), keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))];
const authorityOf = (label, serial, forms = {v3: ['3000', 'v3']}) => {
  const issuerKey = key(), issuerName = name(`Archive held ${label} TSA CA`), own = key();
  const issuer = certify(1, issuerName, issuerKey, issuerName, issuerKey, CA);
  const out = {};
  for (const [form, [bc, version]] of Object.entries(forms))
    out[form] = {label, issuerKey, issuerName, issuer, serial, own, form,
      tsa: certify(serial, issuerName, issuerKey, name(`Archive held ${label} TSA`), own, TSA_EXT(bc), version)};
  return out;
};
const A = authorityOf('archive A', 3802, {v3: ['3000', 'v3'], v1: ['3000', 'v1'], ca01: ['3003010101', 'v3']});
const B = authorityOf('archive B', 3803).v3, SIG = authorityOf('signature', 3801).v3;
const idOf = a => a === SIG ? 'signature-tsa' : a === B ? 'b-tsa' : `a-tsa-${a.form}`;
const issuerIdOf = a => a === SIG ? 'signature-tsa-issuer' : a === B ? 'b-tsa-issuer' : 'a-tsa-issuer';
let tokenSerial = 1;
const token = (a, covered, genTime, imprint, unsigned = []) => {
  const [imprintOf, imprintAlgorithm] = hash[imprint];
  const info = seq(integer(1), oid(POLICY), seq(imprintAlgorithm, octets(imprintOf(covered))), integer(tokenSerial++), time(genTime),
    seq(integer(1)));
  const attributes = set(seq(OID.contentType, set(OID.tstInfo)), seq(OID.messageDigest, set(octets(sha512(info)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(a.tsa))))))));
  const signerInfo = seq(integer(1), seq(a.issuerName, integer(a.serial)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)),
    ALGORITHM, octets(sign(null, attributes, a.own.privateKey)), ...(unsigned.length ? [tlv(0xa1, ...unsigned)] : []));
  // The token carries no certificates: the TSA certificate is the admitted one.
  return seq(OID.signedData, tlv(0xa0, seq(integer(3), set(hash.sha512[1]), seq(OID.tstInfo, tlv(0xa0, octets(info))), set(signerInfo))));
};

// CRLs of a TSA's CA, issued at times.crl: entries [serial, revocationTime, reason].
const entryOf = ([serial, at, reason]) => seq(integer(serial), time(at), seq(extension('2.5.29.21', enumerated(reason), false)));
const crls = {};
const tsaCrl = (id, a, entries) => {
  crls[id] = signed(seq(integer(1), ALGORITHM, a.issuerName, time(times.crl), time(times.crl + WEEK), seq(...entries.map(entryOf)),
    tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), a.issuerKey);
  return id;
};
const ANOTHER = 9999;
const aCrls = {none: [], clean: [tsaCrl('crl-a-clean', A.v3, [[ANOTHER, T - 2 * DAY, 4]])],
  before: [tsaCrl('crl-a-before', A.v3, [[ANOTHER, T - 2 * DAY, 4], [A.v3.serial, T - DAY, 1]])],
  after: [tsaCrl('crl-a-after', A.v3, [[ANOTHER, T - 2 * DAY, 4], [A.v3.serial, T + 500, 1]])],
  between: [tsaCrl('crl-a-between', A.v3, [[ANOTHER, T - 2 * DAY, 4], [A.v3.serial, T + 250, 1]])]};
const sigRevoked = at => tsaCrl(`crl-signature-tsa-${at - T}`, SIG, [[SIG.serial, at, 1]]);
const bRevoked = at => tsaCrl(`crl-b-${at - T}`, B, [[B.serial, at, 1]]);

// MTC CA status CRLs about the signer: good at T + 61, or revoking it at T + 100 (issued T + 150).
const statusGood = signed(seq(integer(1), ALGORITHM, caName, time(T + 61), time(T + 61 + WEEK)), caKey);
const statusRevoked = signed(seq(integer(1), ALGORITHM, caName, time(T + 150), time(T + 150 + WEEK), seq(entryOf([SERIAL, T + 100, 4])),
  tlv(0xa0, seq(extension('2.5.29.20', integer(2), false)))), caKey);

// Archive stamp spec: {a, at, alg: 'sha512' | 'sha256', indexFault, imprintFault}.
// CAdES B-LTA (EN 319 122-1 clause 5.5.3); the later CRLs follow the archive timestamps and are in no index.
const cadesDocument = Buffer.from('CertConcord synthetic CAdES document for the archive-held corpus\n', 'utf8');
const cadesSigned = () => {
  const attributes = set(seq(OID.contentType, set(OID.data)), seq(OID.messageDigest, set(octets(sha512(cadesDocument)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(target))))))));
  const signature = sign(null, attributes, signerKey.privateKey);
  const fields = [integer(1), seq(caName, integer(SERIAL)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(signature)];
  return {fields, sigToken: token(SIG, signature, T, 'sha256')};
};
const cades = (stamps, {later = [], status = statusGood, ca = cas.ca} = {}) => {
  const certificates = [target, ca, SIG.tsa, SIG.issuer];
  const {fields, sigToken} = cadesSigned();
  const baseRecords = [status];
  const values = [cat(OID.signatureTimeStamp, sigToken)], extra = [];
  for (const s of stamps) {
    const [f, alg] = hash[s.alg];
    const over = v => octets(f(v));
    const index = seq(alg, seq(...[...certificates].sort(Buffer.compare).map(over)), seq(...[...baseRecords].sort(Buffer.compare).map(over)),
      seq(...(s.indexFault ? [] : values).map(over)));
    const value = token(s.a, cat(OID.data, f(cadesDocument), ...fields, index), s.at, s.alg, [seq(OID.hashIndexV3, set(index))]);
    extra.push(seq(OID.archiveTimeStampV3, set(value)));
    values.push(cat(OID.archiveTimeStampV3, value));
  }
  const records = [...baseRecords, ...later].sort(Buffer.compare);
  return seq(OID.signedData, tlv(0xa0, seq(integer(1), set(hash.sha512[1]), seq(OID.data), tlv(0xa0, ...[...certificates].sort(Buffer.compare)),
    tlv(0xa1, ...records), set(seq(...fields, tlv(0xa1, ...[seq(OID.signatureTimeStamp, set(sigToken)), ...extra].sort(Buffer.compare)))))));
};
// CAdES with one external evidence record attribute and no archive timestamp: the initial ArchiveTimeStamp by a at genTime at has a
// reduced hash tree whose first level holds the SHA-256 of the ContentInfo without the attribute and of the document.
const cadesErs = (a, at, ca) => {
  const certificates = [target, ca, SIG.tsa, SIG.issuer];
  const {fields, sigToken} = cadesSigned();
  const sigAttr = seq(OID.signatureTimeStamp, set(sigToken));
  const build = unsigned => seq(OID.signedData, tlv(0xa0, seq(integer(1), set(hash.sha512[1]), seq(OID.data),
    tlv(0xa0, ...[...certificates].sort(Buffer.compare)), tlv(0xa1, statusGood),
    set(seq(...fields, tlv(0xa1, ...[...unsigned].sort(Buffer.compare)))))));
  const level = [sha256(build([sigAttr])), sha256(cadesDocument)].sort(Buffer.compare);
  const recordDer = seq(integer(1), seq(hash.sha256[1]), seq(seq(seq(tlv(0xa2, seq(...level.map(octets))),
    token(a, cat(...level), at, 'sha256')))));
  return build([sigAttr, seq(OID.erExternal, set(recordDer))]);
};

// JAdES B-LTA (ETSI TS 119 182-1): arcTst elements, then the later records in one anyValData element.
const jades = (stamps, {later = [], status = statusGood} = {}) => {
  const encode = object => Buffer.from(JSON.stringify(object)).toString('base64url'), b64 = bytes => bytes.toString('base64');
  const values = list => list.map(c => ({x509Cert: b64(c)}));
  const protectedHeader = encode({alg: 'ML-DSA-87', 'x5t#S256': sha256(target).toString('base64url'), x5c: [b64(target)], iat: T - 60});
  const payload = Buffer.from('CertConcord synthetic JAdES document for the archive-held corpus\n', 'utf8').toString('base64url');
  const signature = sign(null, Buffer.from(`${protectedHeader}.${payload}`, 'ascii'), signerKey.privateKey).toString('base64url');
  const stamp = (a, coveredText, at, imprint) => ({tstTokens: [{val: b64(token(a, Buffer.from(coveredText, 'ascii'), at, imprint))}]});
  const etsiU = [encode({sigTst: stamp(SIG, signature, T, 'sha256')}), encode({tstVD: {xVals: values([SIG.tsa, SIG.issuer])}}),
    encode({xVals: values([cas.ca])}), encode({rVals: {crlVals: [b64(status)]}})];
  for (const s of stamps)
    etsiU.push(encode({arcTst: stamp(s.a, `${payload}.${protectedHeader}.${signature}.${etsiU.join('')}`, s.at, s.alg)}));
  if (later.length) etsiU.push(encode({anyValData: {rVals: {crlVals: later.map(b64)}}}));
  return Buffer.from(JSON.stringify({payload, protected: protectedHeader, header: {etsiU}, signature}), 'utf8');
};

// PAdES B-LTA: a signed PDF, a DSS, one or more document timestamps (a DSS revision before each later one), then a DSS with the
// later CRLs.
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
const cmsPdf = content => {
  const attributes = set(seq(OID.contentType, set(OID.data)), seq(OID.messageDigest, set(octets(sha512(content)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(target))))))));
  const signature = sign(null, attributes, signerKey.privateKey);
  const st = seq(OID.signatureTimeStamp, set(token(SIG, signature, T, 'sha256')));
  const fields = [integer(1), seq(caName, integer(SERIAL)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM, octets(signature)];
  return seq(OID.signedData, tlv(0xa0, seq(integer(1), set(hash.sha512[1]), seq(OID.data), tlv(0xa0, target), set(seq(...fields, tlv(0xa1, st))))));
};
const pades = (stamps, {later = [], status = statusGood} = {}) => {
  const certificates = [target, cas.ca, SIG.tsa, SIG.issuer];
  const room = reserved(cmsPdf(Buffer.alloc(0)).length);
  let out = append(Buffer.from('%PDF-1.7\n%\xe2\xe3\xcf\xd3\n', 'latin1'), [[1, catalog('4 0 R')], [2, '<</Type/Pages/Kids[3 0 R]/Count 1>>'],
    [3, page('4 0 R')], [4, widget('Signature1', 5)],
    [5, `<</Type/Sig/Filter/Adobe.PPKLite/SubFilter/ETSI.CAdES.detached/M(D:${stampText(T - 60)})${RANGE}/Contents<${'0'.repeat(2 * room)}>>>`]], 9);
  out = fill(out, room, cmsPdf);
  out = append(out, [[1, catalog('4 0 R', 9)], [9, '<</Type/DSS/Certs[10 0 R 11 0 R 12 0 R 13 0 R]/CRLs[14 0 R]>>'],
    ...[...certificates, status].map((bytes, i) => [10 + i, stream(bytes)])], 15);
  let n = 15, current = 9;
  const widgets = ['4 0 R'];
  for (const [k, s] of stamps.entries()) {
    if (k > 0) {
      out = append(out, [[1, catalog(widgets.join(' '), n)], [n, '<</Type/DSS/Certs[10 0 R 11 0 R 12 0 R 13 0 R]/CRLs[14 0 R]>>']], n + 1);
      current = n;
      n += 1;
    }
    const w = n, v = n + 1;
    widgets.push(`${w} 0 R`);
    const stampRoom = reserved(token(s.a, Buffer.alloc(0), s.at, s.alg).length);
    out = append(out, [[1, catalog(widgets.join(' '), current)], [3, page(widgets.join(' '))], [w, widget(`DocTimeStamp${w}`, v)],
      [v, `<</Type/DocTimeStamp/Filter/Adobe.PPKLite/SubFilter/ETSI.RFC3161${RANGE}/Contents<${'0'.repeat(2 * stampRoom)}>>>`]], n + 2);
    out = fill(out, stampRoom, covered => token(s.a, covered, s.at, s.alg));
    n += 2;
  }
  if (!later.length) return out;
  const dssNo = n, refs = later.map((_, k) => ` ${n + 1 + k} 0 R`).join('');
  return append(out, [[1, catalog(widgets.join(' '), dssNo)], [dssNo, `<</Type/DSS/Certs[10 0 R 11 0 R 12 0 R 13 0 R]/CRLs[14 0 R${refs}]>>`],
    ...later.map((bytes, k) => [n + 1 + k, stream(bytes)])], n + 1 + later.length);
};

// ERS (RFC 4998): one SHA-256 chain; the first ArchiveTimeStamp covers the object, each next one the previous token.
const ersObject = Buffer.from('CertConcord synthetic object for the archive-held corpus\n', 'utf8');
const ers = stamps => {
  const tokens = [];
  stamps.forEach((s, i) => {
    const over = i === 0 ? ersObject : tokens[i - 1];
    tokens.push(token(s.a, s.imprintFault ? Buffer.from('another object') : over, s.at, 'sha256'));
  });
  return seq(integer(1), seq(hash.sha256[1]), seq(seq(...tokens.map(t => seq(t)))));
};

// Rows.
const ENTRIES = ['CADES', 'JADES', 'PADES', 'ERS'], FORMS = ['v3', 'v1', 'ca01'];
const ENTRY_ID = {CADES: 'cades', JADES: 'jades', PADES: 'pades', ERS: 'ers', CADES_ERS: 'cades-ers'};
const documents = {}, rows = [];
const add = (group, entry, form, situation, slug, stamps, opts = {}, predicted = null) => {
  const id = `ah-${ENTRY_ID[entry]}-${form}-${slug}`;
  const crlIds = opts.later ?? [];
  const later = crlIds.map(c => crls[c]);
  let document, inputs;
  if (entry === 'CADES_ERS') {
    document = cadesErs(stamps[0].a, stamps[0].at, cas[opts.ca]);
    inputs = {entry, document: id, ca: opts.ca, evidence: {tsa: idOf(stamps[0].a), issuer: issuerIdOf(stamps[0].a)}};
  } else if (entry === 'ERS') {
    document = ers(stamps);
    inputs = {entry, document: id, archive: stamps.map(s => ({tsa: idOf(s.a), issuer: issuerIdOf(s.a)})), crls: crlIds};
  } else {
    const status = opts.status ?? statusGood;
    document = entry === 'CADES' ? cades(stamps, {later, status, ca: cas[opts.ca ?? 'ca']})
      : entry === 'JADES' ? jades(stamps, {later, status}) : pades(stamps, {later, status});
    const archive = [...new Map(stamps.map(s => [idOf(s.a), {tsa: idOf(s.a), issuer: issuerIdOf(s.a)}])).values()];
    inputs = {entry, document: id, archive, ...(opts.ca ? {ca: opts.ca} : {})};
  }
  documents[id] = document;
  rows.push({id, group, entry, form, situation, inputs, predicted: form === 'v3' ? null : predicted,
    twin: id.replace(/-(v1|ca01)-/, '-v3-')});
};
const held = 'REJECTED DER_MALFORMED';
const one = (f, ers) => [{a: A[f], at: times.first, ...(ers ? {} : {alg: 'sha512'})}];
const SINGLE = {none: held, clean: held, before: 'REJECTED ARCHIVE_TSA_REVOKED', after: held};
for (const e of ENTRIES) for (const f of FORMS) for (const s of ['none', 'clean', 'before', 'after'])
  add('single', e, f, `A ${s}`, `single-${s}`, one(f, e === 'ERS'), {later: aCrls[s]}, SINGLE[s]);
// Two archive timestamps, A first or second beside B; A's CRL in five situations.
const TWO = {none: [held, held], before: ['REJECTED ARCHIVE_TSA_REVOKED', 'REJECTED ARCHIVE_TSA_REVOKED'], clean: [held, held],
  after: [held, held], between: ['REJECTED ARCHIVE_TSA_KEY_COMPROMISE', 'REJECTED ARCHIVE_TSA_REVOKED']};
for (const e of ENTRIES) for (const f of FORMS) for (const s of ['none', 'before', 'clean', 'after', 'between']) {
  const alg = e === 'ERS' ? undefined : 'sha512';
  add('two', e, f, `A first, B second; A ${s}`, `a-first-${s}`, [{a: A[f], at: times.first, alg}, {a: B, at: times.second, alg}],
    {later: aCrls[s]}, TWO[s][0]);
  add('two', e, f, `B first, A second; A ${s}`, `b-first-${s}`, [{a: B, at: times.first, alg}, {a: A[f], at: times.second, alg}],
    {later: aCrls[s]}, TWO[s][1]);
}
// A's time used as a bound: for the signature TSA's or B's compromise, and for the signer's revocation.
for (const f of FORMS) {
  for (const e of ['CADES', 'JADES', 'PADES']) {
    add('time', e, f, 'signature TSA revoked T+250 (after A stamp T+200)', 'signature-tsa-250', one(f), {later: [sigRevoked(T + 250)]}, held);
    add('time', e, f, 'signature TSA revoked T+100 (before A stamp)', 'signature-tsa-100', one(f), {later: [sigRevoked(T + 100)]},
      'REJECTED SIGNATURE_TSA_KEY_COMPROMISE');
    add('time', e, f, 'signer revoked T+100 by the MTC CA (status record before A stamp)', 'signer-100', one(f), {status: statusRevoked}, held);
  }
  add('time', 'ERS', f, 'B (first, T) revoked T+250 (after A stamp T+200)', 'b-250', [{a: B, at: T}, {a: A[f], at: times.first}],
    {later: [bRevoked(T + 250)]}, held);
  add('time', 'ERS', f, 'B (first, T) revoked T+100 (before A stamp)', 'b-100', [{a: B, at: T}, {a: A[f], at: times.first}],
    {later: [bRevoked(T + 100)]}, 'REJECTED ARCHIVE_TSA_KEY_COMPROMISE');
}
// Archive faults with A's fault.
const DOWN = {JADES: 'REJECTED JADES_ARCHIVE_ALGORITHM_DOWNGRADE', PADES: 'REJECTED PADES_DOC_TIMESTAMP_ALGORITHM_DOWNGRADE', CADES: held};
for (const f of FORMS) {
  for (const e of ['CADES', 'JADES', 'PADES']) {
    add('archive-fault', e, f, 'downgrade (B sha512 then A sha256)', 'downgrade-b-a',
      [{a: B, at: times.first, alg: 'sha512'}, {a: A[f], at: times.second, alg: 'sha256'}], {}, DOWN[e]);
    add('archive-fault', e, f, 'downgrade (A sha512 then B sha256)', 'downgrade-a-b',
      [{a: A[f], at: times.first, alg: 'sha512'}, {a: B, at: times.second, alg: 'sha256'}], {}, held);
    add('archive-fault', e, f, 'order (B at T+200 then A at T+100)', 'order-b-a',
      [{a: B, at: times.first, alg: 'sha512'}, {a: A[f], at: T + 100, alg: 'sha512'}], {}, held);
    add('archive-fault', e, f, 'order (A at T+200 then B at T+100)', 'order-a-b',
      [{a: A[f], at: times.first, alg: 'sha512'}, {a: B, at: T + 100, alg: 'sha512'}], {}, held);
  }
  add('archive-fault', 'CADES', f, 'hash index omits the signature timestamp (A, single)', 'index',
    [{a: A[f], at: times.first, alg: 'sha512', indexFault: true}], {}, held);
  add('archive-fault', 'ERS', f, 'imprint fault on A (single)', 'imprint', [{a: A[f], at: times.first, imprintFault: true}], {}, held);
  add('archive-fault', 'ERS', f, 'order (B at T+200 then A at T+100)', 'order-b-a', [{a: B, at: times.first}, {a: A[f], at: T + 100}], {}, held);
  add('archive-fault', 'ERS', f, 'order (A at T+200 then B at T+100)', 'order-a-b', [{a: A[f], at: times.first}, {a: B, at: T + 100}], {}, held);
}
// The signer's status bound from A's time: the MTC CA certificate ends at T + 500 or T + 150, before the evaluation time.
for (const f of FORMS) for (const end of ['500', '150']) {
  add('signer-bound', 'CADES_ERS', f, `CA ends T+${end}; evidence record by A at T+200`, `ca-end-${end}`, one(f, true), {ca: `ca-end-${end}`}, held);
  add('signer-bound', 'CADES', f, `CA ends T+${end}; archive stamp by A at T+200`, `ca-end-${end}`, one(f), {ca: `ca-end-${end}`}, held);
}
// A revoked before every stamp, A first, then B with a hash index that omits a value.
for (const f of FORMS)
  add('index-after-revocation', 'CADES', f, 'A before; A first, B second with an index fault', 'before-b-index',
    [{a: A[f], at: times.first, alg: 'sha512'}, {a: B, at: times.second, alg: 'sha512', indexFault: true}], {later: aCrls.before}, held);

const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
const objects = {...cas, target, 'signature-tsa': SIG.tsa, 'signature-tsa-issuer': SIG.issuer, 'a-tsa-v3': A.v3.tsa, 'a-tsa-v1': A.v1.tsa,
  'a-tsa-ca01': A.ca01.tsa, 'a-tsa-issuer': A.v3.issuer, 'b-tsa': B.tsa, 'b-tsa-issuer': B.issuer, 'status-good': statusGood,
  'status-revoked': statusRevoked, ...crls, 'cades-document': cadesDocument, 'ers-object': ersObject, ...documents};
const description = (
  'Archive timestamps by a TSA A in three forms of one certificate (a-tsa-v3; a-tsa-v1, the version written a0 03 02 01 ' +
    '00 with extensions; a-tsa-ca01, the basicConstraints value 30 03 01 01 01), alone or beside a clean TSA B, read by the CAdES, ' +
    'JAdES, PAdES and ERS archive entries and by a CAdES signature with an external evidence record attribute. crl-a-* are CRLs of ' +
    'A\'s CA issued at times.crl: clean (another serial), before (A at T - 1 day), between (A at T + 250), after (A at T + 500), each ' +
    'reason keyCompromise for A; crl-signature-tsa-* and crl-b-* revoke the signature timestamp\'s TSA or B with keyCompromise at T ' +
    'plus the number. status-good and status-revoked are CRLs of the MTC CA about the signer; ca-end-500 and ca-end-150 are the MTC CA ' +
    'certificate with the same key ending at T + 500 or T + 150. Archive stamps are at T + 200 and T + 300 with an accuracy of one ' +
    'second; the signature timestamp is at T. A row with A in form v1 or ca01 carries in control the result of the same document ' +
    'with A in form v3, read when the corpus was made; that document is not kept. No timestamp token carries certificates. Every ' +
    'signature is ML-DSA-87; every key was generated in memory and discarded.');
const header = {format: 'basic-constraints-form-archive-held-v1', description,
  sourceId: 'basic-constraints-form-archive-held-source', policyOid: POLICY, maxAccuracyMicros: 2000000, crlDistributionPoint: CRL_URI,
  compromiseMode: 'use-invalidity-date', times: {...times, T}, mtcPolicy};
const caseOf = r => ({id: r.id, group: r.group, entry: r.entry, form: r.form, situation: r.situation, inputs: r.inputs});
const objectsOf = list => Object.fromEntries(list.map(([id, bytes]) => [id, item(bytes)]));

// Every row, v3 included, is read once; the v3 result becomes the control of its v1 and ca01 twins.
if (new Set(rows.map(r => r.id)).size !== rows.length) throw new Error('duplicate id');
const all = {...header, objects: objectsOf(Object.entries(objects)), cases: rows.map(caseOf)};
const actual = new Map(results(all).map(r => [r.id, r.actual]));
const kept = rows.filter(r => r.form !== 'v3');
const v3Documents = new Set(rows.filter(r => r.form === 'v3').map(r => r.inputs.document));
const corpus = {...header, rows: kept.length,
  objects: objectsOf(Object.entries(objects).filter(([id]) => !v3Documents.has(id))),
  cases: kept.map(r => ({...caseOf(r), control: actual.get(r.twin), expected: r.predicted}))};
if (corpus.cases.some(c => c.control === undefined || c.expected === null)) throw new Error('row without control or expected');
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
console.log(`${Object.keys(corpus.objects).length} objects, ${kept.length} rows`);
for (const r of rows) console.log(`${r.id}\t${r.predicted ?? '-'}\t${actual.get(r.id)}`);
