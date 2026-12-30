// Synthetic records and complete documents for profile P6.3.
// Usage: node tools/shared-key-listing-corpus.mjs [output.json]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {certificate} from '../reference/cert-der.mjs';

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
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.18'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-65');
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
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions, validity = VALIDITY) =>
  signed(seq(VERSION, integer(serial), ALGORITHM, issuer, validity, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))),
    issuerKey);

// Times (seconds).
const T = 1796000000, WEEK = 7 * 86400;
const times = {signature: T, first: T + 200, second: T + 300, crl: T + 600, evaluatedAt: T + 1000};

// The MTC signer: a standalone MTC certificate of the CA (CA ID 81fd5917) with the CA and witness cosignatures.
const SERIAL = 1n << 48n, LAST_SERIAL = SERIAL, CA_ID = hex('81fd5917'), ARC = 'oid/1.3.6.1.4.1.32473.23';
const WITNESS_ID = hex('81fd5918'), WITNESS_ARC = 'oid/1.3.6.1.4.1.32473.24';
const CRL_URI = 'https://status.example.test/tsa-key-compromise.crl';
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), witnessKey = key(), signerKey = key();
const superiorName = name('TSA key superior'), signerName = name('TSA key document signer');
const caExtensions = [...CA, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(SERIAL), integer(LAST_SERIAL)))];
const ca = certify(2, superiorName, superiorKey, caName, caKey, caExtensions);
const targetExtensions = tlv(0xa3, seq(keyUsage(0x80, 7), extension('2.5.29.31', seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86,
  Buffer.from(CRL_URI, 'ascii')))))), false)));
const origin = Buffer.from(`${ARC}.0.1`);
// A standalone certificate at one index of the log, with the cosignatures of the CA and the witness and other rows given.
const mtcCertificate = (index, subject, subjectKey, extensions, more = []) => {
  const leaf = sha256(hex('00'), hex('00000001'), VERSION, caName, VALIDITY, subject, ALGORITHM, octets(sha256(subjectKey.spki)), extensions);
  const row = ([id, arc, k]) => {
    const cosigner = Buffer.from(arc), subtree = cat(Buffer.from('subtree/v1\n\0', 'ascii'), Buffer.from([cosigner.length]), cosigner,
      Buffer.alloc(8), Buffer.from([origin.length]), origin, uint(index, 8), uint(index + 1, 8), leaf);
    const cosignature = sign(null, subtree, k.privateKey);
    return cat(Buffer.from([id.length]), id, uint(cosignature.length, 2), cosignature);
  };
  const cosignatures = cat(...[[CA_ID, ARC, caKey], [WITNESS_ID, WITNESS_ARC, witnessKey], ...more].map(row));
  return seq(seq(VERSION, integer(SERIAL + BigInt(index)), MTC_PROOF, caName, VALIDITY, subject, subjectKey.spki, extensions), MTC_PROOF,
    bits(cat(uint(0, 2), uint(index, 6), uint(index + 1, 6), uint(0, 2), uint(cosignatures.length, 3), cosignatures)));
};
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const target = mtcCertificate(0, signerName, signerKey, targetExtensions);
const mtcPolicy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(SERIAL),
  maxSerial: String(LAST_SERIAL), caIdHex: CA_ID.toString('hex'),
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
const tsaOf = (id, authority, serial, own, extensions = TSA_EXT, validity = VALIDITY) => {
  tsas[id] = {id, ...authority, serial, own, tsa: certify(serial, authority.issuerName, authority.issuerKey, name(`TSA key ${id}`), own, extensions, validity)};
};
const caA = caOf('A'), caOther = caOf('Other'), caS = caOf('S');
const keyA = key();
tsaOf('s', caS, 3801, key());
tsaOf('a', caA, 3802, keyA);
tsaOf('a2', caA, 3813, keyA);
tsaOf('a3', caOther, 3804, keyA);
tsaOf('w', caOf('Witness TSA'), 3809, key());
tsaOf('b', caA, 3805, key());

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

// The MTC CA's CRL about the signer.
const statusGood = signed(seq(integer(1), ALGORITHM, caName, time(T + 61), time(T + 61 + WEEK)), caKey);

// CAdES B-LTA (EN 319 122-1 clause 5.5.3).
const cadesDocument = Buffer.from('CertConcord synthetic CAdES document for the shared-key listing corpus\n', 'utf8');
const signerFields = content => {
  const attributes = set(seq(OID.contentType, set(OID.data)), seq(OID.messageDigest, set(octets(sha512(content)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(target))))))));
  const signature = sign(null, attributes, signerKey.privateKey);
  return {signature, fields: [integer(1), seq(caName, integer(SERIAL)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(signature)]};
};
// revocation: the first revocation value, a CRL or an OCSP response as an other entry (RFC 5940), which makes the version 5.
const cades = ([first, ...stamps]) => {
  const more = [], revocation = statusGood;
  const certificates = [target, ca, first.a.tsa, first.a.issuer, ...more].sort(Buffer.compare), {signature, fields} = signerFields(cadesDocument);
  const unsigned = [[OID.signatureTimeStamp, token(first, signature, 'sha256')]];
  // The index lists the unsigned attributes in the order of the SET.
  const members = () => unsigned.map(([type, value]) => ({attribute: seq(type, set(value)), value: cat(type, value)}))
    .sort((x, y) => Buffer.compare(x.attribute, y.attribute));
  const [f, algorithm] = hash.sha512, over = v => octets(f(v));
  for (const s of stamps) {
    const index = seq(algorithm, seq(...certificates.map(over)), seq(over(revocation)), seq(...members().map(m => over(m.value))));
    const value = token(s, cat(OID.data, f(cadesDocument), ...fields, index), 'sha512', [seq(OID.hashIndexV3, set(index))]);
    unsigned.push([OID.archiveTimeStampV3, value]);
  }
  return seq(OID.signedData, tlv(0xa0, seq(integer(1), set(hash.sha512[1]), seq(OID.data), tlv(0xa0, ...certificates),
    tlv(0xa1, revocation), set(seq(...fields, tlv(0xa1, ...members().map(m => m.attribute)))))));
};

// JAdES B-LTA (ETSI TS 119 182-1).
const jades = ([first, ...stamps]) => {
  const encode = object => Buffer.from(JSON.stringify(object)).toString('base64url'), b64 = bytes => bytes.toString('base64');
  const values = list => list.map(c => ({x509Cert: b64(c)}));
  const protectedHeader = encode({alg: 'ML-DSA-65', 'x5t#S256': sha256(target).toString('base64url'), x5c: [b64(target)], iat: T - 60});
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
const ersObject = Buffer.from('CertConcord synthetic object for the shared-key listing corpus\n', 'utf8');
const ers = stamps => {
  let covered = ersObject;
  return seq(integer(1), seq(hash.sha256[1]), seq(seq(...stamps.map(s => seq(covered = token(s, covered, 'sha256'))))));
};

const critical = extension('1.3.6.1.4.1.32473.99', integer(1));
const reasonExt = value => extension('2.5.29.21', value, false);
const dateExt = at => extension('2.5.29.24', time(at), false);
const badName = seq(set(seq(oid('2.5.4.3'), tlv(0x0c, hex('ff')))));
const badTime = at => {
  const bytes = time(at);
  bytes[2] |= 0x80;
  return bytes;
};
const names = {keyCompromise: 1, cACompromise: 2, aACompromise: 10, none: null,
  'invalidityDate beside superseded': 4, superseded: 4, certificateHold: 6, 'dated hold': 6, 'unreadable date': 4, removeFromCRL: 8, unreadableReason: null};
const AFTER = T + 500;
const LATER = T + 650;
function makeCrl(a, reason, fault, authority = a ?? tsas.a, more = {}) {
  const entryReason = names[reason];
  const value = reason === 'unreadableReason' ? integer(1) : entryReason == null ? null : enumerated(entryReason);
  const after = more.after ?? (fault === 'future' ? LATER : AFTER);
  const ext = [
    ...(value ? [reasonExt(value)] : []),
    ...(reason === 'invalidityDate beside superseded' || reason === 'dated hold' ? [dateExt(AFTER - 15)] : []),
    ...(reason === 'unreadable date' ? [extension('2.5.29.24', integer(1), false)] : []),
    ...(more.entryIssuer === undefined ? [] : [extension('2.5.29.29', more.entryIssuer)]),
    ...(fault === 'entry-critical' ? [critical] : []),
    ...(fault === 'indirect' ? [extension('2.5.29.29', seq(tlv(0xa4, a.issuerName)))] : [])];
  const entries = a ? [seq(integer(a.serial), time(after), ...(ext.length ? [seq(...ext)] : []))] : [];
  if (fault === 'secondary-reason') entries.push(seq(integer(a.serial), time(AFTER), seq(reasonExt(enumerated(9)))));
  if (fault === 'additional-release') entries.push(seq(integer(3891), time(AFTER), seq(reasonExt(enumerated(8)))));
  if (more.leadingIssuer) entries.unshift(seq(integer(3890), time(AFTER),
    seq(extension('2.5.29.29', more.leadingIssuer))));
  const idp = (...fields) => extension('2.5.29.28', seq(...fields));
  const scope = {
    time: null, partition: idp(tlv(0x82, hex('ff'))), 'scope-form': idp(tlv(0x81, hex('00'))),
    critical, 'issuer-mismatch': critical, scope: extension('2.5.29.44', seq()), referral: extension('2.5.29.45', seq()),
    'group-announce': extension('2.5.29.58', seq(seq(time(LATER), tlv(0xa2, seq())))),
    'group-revoked': extension('2.5.29.59', seq(seq(tlv(0xa3, seq(tlv(0x80, hex('0ffe')), integer(2)))))),
  }[fault];
  const outer = fault === 'unknown-algorithm' ? seq(oid('1.3.6.1.4.1.32473.555')) : ALGORITHM;
  const scopes = [...(scope ? [scope] : []), ...(more.groups ?? [])];
  const tbs = seq(...(more.beforeVersion ?? []), ...(fault === 'no-version' ? [] : [integer(fault === 'version' ? 2 : 1)]),
    outer, ...(more.beforeIssuer ?? []), more.issuer ?? (fault === 'issuer-mismatch' ? caS.issuerName : fault === 'issuer-form' ? badName : authority.issuerName),
    time(times.crl), more.next ?? (fault === 'malformed-time' ? tlv(0x18, Buffer.from('20261301000000Z')) : fault === 'time-form' ? tlv(0x18, Buffer.from('20261201001100.000Z')) : fault === 'time' ? time(times.crl) : fault === 'held-time' ? badTime(times.crl + WEEK) : time(times.crl + WEEK)),
    ...(more.beforeEntries ?? []), ...(more.lists ?? (entries.length ? [seq(...entries)] : [])),
    ...(scopes.length ? [tlv(0xa0, seq(...scopes))] : []), ...(more.afterEntries ?? []));
  return {kind: 'CRL', bytes: seq(tbs, outer, bits(sign(null, tbs, authority.issuerKey.privateKey)))};
}

const RI_OCSP = oid('1.3.6.1.5.5.7.48.1.1');
const HASH_BITS = new Map();
const issuerBits = a => {
  if (!HASH_BITS.has(a.issuer)) HASH_BITS.set(a.issuer, certificate(a.issuer).publicKeyBits);
  return HASH_BITS.get(a.issuer);
};
function makeResponse(a, reason, fault, more = {}) {
  const authority = a ?? tsas.a;
  const entryReason = names[reason];
  const value = reason === 'unreadableReason' ? integer(1) : entryReason == null ? null : enumerated(entryReason);
  const certId = (own, hashAlgorithm = hash.sha256[1]) => seq(hashAlgorithm, octets(more.nameHash ?? sha256(own.issuerName)),
    octets(more.keyHash ?? sha256(issuerBits(own))), integer(own.serial), ...(more.certIdTail ?? []));
  const sidHash = fault === 'certid-hash' ? seq(oid('1.2.3.4')) : fault === 'certid-parameters' ?
    seq(oid('2.16.840.1.101.3.4.2.1'), integer(1)) : hash.sha256[1];
  const delegation = more.delegate !== undefined || ['ambiguous', 'marked-delegate', 'name-form', 'checked-delegate'].includes(fault);
  const responder = more.delegate ?? (fault === 'marked-delegate' ? authority.marked : fault === 'name-form' ? authority.nameFormDelegate : fault === 'checked-delegate' ? authority.checked : authority.delegate);
  const signer = delegation ? responder.own : authority.issuerKey;
  const single = a && fault !== 'no-target' ? seq(certId(a, sidHash),
    reason === 'good' ? tlv(0x80) : tlv(0xa1, time(fault === 'future' ? LATER : AFTER), ...(value ? [tlv(0xa0, value)] : []), ...(more.revokedTail ?? [])),
    time(fault === 'early' ? LATER : times.crl), tlv(0xa0, fault === 'held-time' ? badTime(times.crl + WEEK) : time(times.crl + WEEK)),
    ...(fault === 'conflict' ? [tlv(0xa1, seq(reasonExt(enumerated(more.secondReason ?? (entryReason === 3 ? 4 : 3)))))] : []),
    ...(reason === 'invalidityDate beside superseded' || reason === 'dated hold' ?
      [tlv(0xa1, seq(dateExt(AFTER - 15)))] : []),
    ...(reason === 'unreadable date' ? [tlv(0xa1, seq(extension('2.5.29.24', integer(1), false)))] : []),
    ...(more.singleTail ?? [])) :
    seq(certId({...authority, serial: 3896}), tlv(0x80), time(times.crl),
      ...(fault === 'no-target' ? [tlv(0xa0, badTime(times.crl + WEEK))] : []));
  const neighbor = seq(certId({...authority, serial: 3895}), tlv(0x83), time(times.crl));
  const secondary = fault === 'secondary-reason'
    ? [seq(certId(a), tlv(0xa1, time(AFTER), tlv(0xa0, enumerated(9))), time(times.crl))] : [];
  const data = seq(...(fault === 'version' ? [tlv(0xa0, integer(1))] : []),
    fault === 'bad-id-sequence' ? seq(integer(1)) : fault === 'name-form' ? tlv(0xa2, octets(digest('sha1', certificate(responder.tsa).publicKeyBits))) :
      tlv(0xa1, fault === 'id-mismatch' ? caS.issuerName : delegation ? responder.subject : authority.issuerName),
    time(times.crl), seq(...(fault === 'empty' ? [] : [...(more.responsesBefore ?? []), ...Array(more.repeat ?? 1).fill(single), ...secondary, ...(fault === 'bad-status' ? [neighbor] : []), ...(more.responsesTail ?? [])])),
    ...(fault === 'critical' ? [tlv(0xa1, seq(critical))] : []), ...(fault === 'bad-data' ? [hex('0500')] : []));
  const algorithm = fault === 'unknown-algorithm' ? seq(oid('1.3.6.1.4.1.32473.555')) : ALGORITHM;
  return {kind: 'OCSP', bytes: seq(enumerated(0), tlv(0xa0, seq(more.responseType ?? RI_OCSP,
    octets(seq(data, algorithm, bits(sign(null, data, signer.privateKey)),
      ...(delegation ? [tlv(0xa0, seq(responder.tsa, ...(more.carried ?? []), ...(fault === 'ambiguous' ? [authority.alternate.tsa] : fault === 'checked-delegate' ? [authority.checkedAlias.tsa] : [])))] : []))),
    ...(fault === 'response-type' ? [hex('0500')] : []))))};
}

// Alter the CA inputs independently of the record and give delegates the usual OCSP signing role.
const SIMPLE_SIGNER = extension('2.5.29.15', bits(hex('84'), 2));
const dp = extension('2.5.29.31', seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(CRL_URI)))))), false);
const ocspRole = [TSA_EXT[0], keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9'))),
  extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false), dp];

for (const authority of [caA, caOther]) {
  const {issuerName, issuerKey} = authority;
  const override = (ext, validity) => certify(1, issuerName, issuerKey, issuerName, issuerKey, ext, validity);
  authority.badUsage = override([CA[0], SIMPLE_SIGNER]);
  // A future privateKeyUsagePeriod does not alter certificate validity or admission.
  authority.badPeriod = override([...CA, extension('2.5.29.16',
    seq(tlv(0x80, Buffer.from(stampText(T + 750)))), false)]);
  authority.badValidity = override(CA, seq(tlv(0x17, Buffer.from('260101000000Z')),
    tlv(0x17, Buffer.from(stampText(T + 520).slice(2)))));
  const own = key(), subject = name('Shared-key response delegate');
  const issue = (serial, extensions = ocspRole, validity = VALIDITY, subjectKey = own) =>
    ({own, subject, tsa: certify(serial, issuerName, issuerKey, subject, subjectKey, extensions, validity)});
  authority.delegate = issue(3901);
  authority.alternate = issue(3902);
  const checkedRole = ocspRole.filter((_, i) => i !== 3);
  authority.checked = issue(3905, checkedRole);
  const otherSubject = name('Shared-key alternate response delegate');
  authority.checkedAlias = {own, subject: otherSubject, tsa: certify(3906, issuerName, issuerKey, otherSubject, own, checkedRole)};
  const org = set(seq(oid('2.5.4.10'), tlv(0x0c, Buffer.from('Shared-key delegate group'))));
  const teletex = seq(org, set(seq(oid('2.5.4.3'), tlv(0x14, cat(Buffer.from('Shared-key response delegate'), hex('c1'))))));
  const base = seq(org, set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from('Shared-key response delegate')))));

  authority.nameFormDelegate = {own, subject: teletex, tsa: certify(3903, issuerName, issuerKey, teletex, own, ocspRole)};
  authority.constrained = override([...CA, extension('2.5.29.30', seq(tlv(0xa1, seq(tlv(0xa4, base)))))]);
  const ecSpki = seq(seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7')), bits(hex('00')));
  authority.marked = issue(3904, ocspRole, VALIDITY, {spki: ecSpki});
}
for (const a of [tsas.a, tsas.a2, tsas.a3, tsas.b]) Object.assign(a, a === tsas.a3 ? caOther : caA);

const exits = [
  // [kind, status code, synthetic record fault, special condition]
  ['CRL', 'DER_MALFORMED', 'malformed-time'],
  ['CRL', 'DER_UNSUPPORTED', 'time-form'],
  ['CRL', 'CRL_VERSION_UNSUPPORTED', 'version'],
  ['CRL', 'CRL_VERSION_REQUIRED', 'no-version'],
  ['CRL', 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED', 'unknown-algorithm'],
  ['CRL', 'CRL_ISSUER_MISMATCH', 'issuer-mismatch'],
  ['CRL', 'CRL_ISSUER_NAME_FORM_UNSUPPORTED', 'issuer-form'],
  ['CRL', 'CRL_SIGNING_KEY_USAGE', null, 'badUsage'],
  ['CRL', 'CRL_SIGNER_CERT_TIME', null, 'badValidity'],
  ['CRL', 'CRL_SIGNER_PRIVATE_KEY_USAGE', null, 'badPeriod'],
  ['CRL', 'CRL_TIME_UNSUPPORTED', 'time'],
  ['CRL', 'CRL_INDIRECT_UNSUPPORTED', 'indirect'],
  ['CRL', 'CRL_CRITICAL_ENTRY_EXTENSION_UNSUPPORTED', 'entry-critical'],
  ['CRL', 'CRL_CRITICAL_EXTENSION_UNSUPPORTED', 'critical'],
  ['CRL', 'CRL_PARTITION_UNSUPPORTED', 'partition'],
  ['CRL', 'CRL_STATUS_REFERRAL_UNSUPPORTED', 'referral'],
  ['CRL', 'TSA_CRL_REVOCATION_AFTER_ISSUE', 'future'],
  ['CRL', 'CRL_REMOVE_FROM_COMPLETE_UNSUPPORTED', 'additional-release'],
  ['CRL', 'CRL_SCOPE_UNSUPPORTED', 'scope', 'unsupported'],
  ['CRL', 'CRL_TO_BE_REVOKED_UNSUPPORTED', 'group-announce', 'unsupported'],
  ['CRL', 'CRL_REVOKED_GROUPS_UNSUPPORTED', 'group-revoked', 'unsupported'],
  ['CRL', 'ARCHIVE_TSA_REASON_UNSUPPORTED', null, 'reason2'],
  ['OCSP', 'DER_MALFORMED', 'bad-data'],
  ['OCSP', 'DER_UNSUPPORTED', 'certid-parameters'],
  ['OCSP', 'OCSP_CERTID_HASH_UNSUPPORTED', 'certid-hash'],
  ['OCSP', 'OCSP_VERSION_UNSUPPORTED', 'version'],
  ['OCSP', 'OCSP_STATUS_UNSUPPORTED', 'bad-status'],
  ['OCSP', 'OCSP_EMPTY_RESPONSE', 'empty'],
  ['OCSP', 'OCSP_TARGET_NOT_FOUND', 'no-target'],
  ['OCSP', 'OCSP_CRITICAL_EXTENSION_UNSUPPORTED', 'critical'],
  ['OCSP', 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED', 'unknown-algorithm'],
  ['OCSP', 'OCSP_RESPONSE_TYPE_UNSUPPORTED', 'response-type'],
  ['OCSP', 'OCSP_RESPONDER_ID_MISMATCH', 'id-mismatch'],
  ['OCSP', 'OCSP_SIGNER_CERT_TIME', null, 'badValidity'],
  ['OCSP', 'OCSP_SIGNER_PRIVATE_KEY_USAGE', null, 'badPeriod'],
  ['OCSP', 'CERT_MALFORMED', 'marked-delegate'],
  ['OCSP', 'RESPONDER_NAME_FORM_UNSUPPORTED', 'name-form', 'constrained'],
  ['OCSP', 'TSA_OCSP_RESPONDER', 'ambiguous'],
  ['OCSP', 'TSA_OCSP_THIS_UPDATE_AFTER_PRODUCED', 'early'],
  ['OCSP', 'TSA_OCSP_REVOCATION_AFTER_THIS_UPDATE', 'future'],
  ['OCSP', 'OCSP_REASON_CONFLICT', 'conflict'],
  ['OCSP', 'ARCHIVE_TSA_REASON_UNSUPPORTED', null, 'reason2']
];

const objects = {}, kinds = {}, rows = [];
const keep = (id, bytes) => {
  objects[id] ??= {bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')};
  return id;
};
function record(id, input) {
  kinds[id] = input.kind;
  return keep(id, input.bytes);
}
const builders = {cades, jades, pades, ers};
const OK = 'BOUND_CLAIMS';
const open = code => 'INDETERMINATE ' + code;
const unsupported = code => 'UNSUPPORTED ' + code;
const rejected = code => 'REJECTED ' + code;
const resolve = code => code.startsWith('CRL_SCOPE_') || code === 'CRL_TO_BE_REVOKED_UNSUPPORTED' ||
  code === 'CRL_REVOKED_GROUPS_UNSUPPORTED' || code === 'ARCHIVE_TSA_REASON_UNSUPPORTED' ? unsupported(code) : open(code);
const stampAt = i => T + 200 + i * 100;
const a = tsas.a, peer = tsas.a3, other = tsas.b;
const authority = (id, tsa, issuer = tsa.issuer) => {
  keep('tsa-' + id, tsa.tsa);
  keep('tsa-ca-' + id, issuer);
};
for (const [id, tsa] of Object.entries(tsas)) authority(id, tsa);
for (const field of ['badUsage', 'badValidity', 'badPeriod', 'constrained']) authority('a-' + field, a, a[field]);
keep('ca', ca);
keep('target', target);
keep('cades-document', cadesDocument);
keep('ers-object', ersObject);
const alternates = {a: ['a-alt']};
authority('a-alt', a, caS.issuer);

function row(id, records, expected, options = {}) {
  const {format = 'cades', signature = 's', archive = ['a', 'a3'], stamps = ['a3'], probe, statuses} = options;
  const document = format + '-' + (signature === 's' ? '' : signature + '-') + stamps.join('-');
  if (!objects[document]) {
    const stamped = stamps.map((name, i) => ({a: tsas[name], at: stampAt(i)}));
    keep(document, builders[format](format === 'ers' ? stamped : [{a: tsas[signature], at: T}, ...stamped]));
  }
  rows.push({id, format, document, signature, archive: format === 'ers' ? stamps : archive, stamps,
    records, expected, ...(probe ? {probe} : {}), ...(statuses ? {statuses} : {})});
}

const makeRecord = (kind, ...args) => (kind === 'CRL' ? makeCrl : makeResponse)(...args);
for (const [kind, code, fault, special] of exits) {
  const id = 'exit-' + kind.toLowerCase() + '-' + code.toLowerCase().replaceAll('_', '-');
  const archive = [a[special] ? 'a-' + special : 'a', 'a3'];
  const noListing = ['empty', 'no-target', 'issuer-mismatch'].includes(fault);
  const alwaysUnsupported = special === 'unsupported' || special === 'reason2';
  const reasonFault = special === 'reason2' ? 'secondary-reason' : fault;
  const cover = fault === 'conflict' || special === 'reason2';
  const stamps = cover ? ['a3', 'b'] : ['a3'];
  if (cover) archive.push('b');
  for (const reason of ['keyCompromise', 'superseded']) {
    const conservative = kind === 'CRL' && code === 'CRL_TO_BE_REVOKED_UNSUPPORTED' ||
      kind === 'OCSP' && ['DER_MALFORMED', 'OCSP_STATUS_UNSUPPORTED'].includes(code);
    const listing = conservative || (reason === 'keyCompromise' && !noListing);
    const ownStatus = alwaysUnsupported ? 'UNSUPPORTED_RECORD' : 'UNREAD_RECORD';
    const expected = alwaysUnsupported || listing ? resolve(code) : OK;
    const input = record(id + '-' + reason, makeRecord(kind, a, reason, reasonFault));
    row(id + '-' + reason, [input], expected, {archive, stamps,
      probe: {admitted: archive, peer: listing ? ownStatus : 'NOT_REVOKED_IN_EVIDENCE'}});
  }
  row(id + '-absent', [], OK, {archive, stamps});
}

const encodedReason = reason => [tlv(0xa1, enumerated(names[reason]))];
const limit = (tag, n) => tlv(tag, integer(n).subarray(2));
const range = (choice, start, end) => tlv(choice,
  ...(start !== null ? [limit(0x80, start)] : []), ...(end !== null ? [limit(0x81, end)] : []));
const versionCode = 'CRL_VERSION_UNSUPPORTED';
const criticalCode = 'CRL_CRITICAL_EXTENSION_UNSUPPORTED';
const unread = record('a-critical', makeCrl(a, 'keyCompromise', 'critical'));
const otherKey = record('listed-other-key', makeCrl(other, 'keyCompromise', 'version'));
row('listed-other-key', [otherKey], OK, {archive: ['b', 'a3']});
const empty = record('a-unread-no-listing', makeCrl(null, 'none', 'malformed-time'));
const readable = record('a-readable-superseded', makeCrl(a, 'superseded'));
for (const archive of [['a', 'a3'], ['a3', 'a']]) {
  const prefix = 'order-' + archive.join('-');
  for (const pair of [[readable, unread], [unread, readable], [empty, unread], [unread, empty]]) {
    const id = prefix + '-' + pair.join('-');
    // The direct path preserves the supplied order of CRLs.
    rows.push({id: id + '-archive', format: 'archive', stamps: ['a3'], records: pair, expected: open(criticalCode),
      probe: {admitted: archive, peer: 'UNREAD_RECORD'}});
    if (pair.includes(empty)) {
      rows.push({id: id + '-own-code', format: 'archive', stamps: ['a'], records: pair,
        expected: open(pair[0] === empty ? 'DER_MALFORMED' : criticalCode),
        probe: {admitted: archive, peer: 'UNREAD_RECORD'}});
    }
  }
}
const donor2 = record('a2-time', makeCrl(tsas.a2, 'keyCompromise', 'time'));
const donor1 = record('a-future', makeCrl(a, 'keyCompromise', 'future'));
for (const [first, second, code] of [['a', 'a2', 'TSA_CRL_REVOCATION_AFTER_ISSUE'], ['a2', 'a', 'CRL_TIME_UNSUPPORTED']]) {
  row('order-first-donor-' + first, [donor2, donor1], open(code), {archive: [first, second, 'a3']});
}
row('order-own-before-donor', [unread, donor2], open('CRL_TIME_UNSUPPORTED'),
  {archive: ['a', 'a2'], stamps: ['a2']});
const scope = record('a2-scope', makeCrl(tsas.a2, 'keyCompromise', 'scope'));
for (const archive of [['a', 'a2', 'a3'], ['a2', 'a', 'a3']]) {
  row('order-unread-unsupported-' + archive[0], [unread, scope], unsupported('CRL_SCOPE_UNSUPPORTED'), {archive,
    probe: {admitted: archive, peer: archive[0] === 'a' ? 'UNREAD_RECORD' : 'UNSUPPORTED_RECORD'}});
}

const proved = record('a-proved', makeCrl(a, 'keyCompromise', null, a, {after: T + 250}));
row('cover-proved-compromise', [proved, unread], rejected('ARCHIVE_TSA_KEY_COMPROMISE'),
  {archive: ['a', 'a3', 'w'], stamps: ['a3', 'w']});
row('cover-later-other-key-ers', [unread], open(criticalCode), {format: 'ers',
  stamps: ['a', 'a3', 'w'], statuses: ['UNREAD_RECORD', 'UNREAD_RECORD', 'NOT_REVOKED_IN_EVIDENCE']});
const provedW = record('w-proved', makeCrl(tsas.w, 'keyCompromise'));
row('cover-open-peer-covers-nothing', [provedW, unread], open(criticalCode), {archive: ['a', 'a3', 'w'], stamps: ['w', 'a3'],
  probe: {admitted: ['a', 'a3', 'w'], statuses: ['UNREAD_RECORD', 'UNREAD_RECORD']}});
row('cover-supported-peer', [provedW], OK, {archive: ['a', 'a3', 'w'], stamps: ['w', 'a3']});

const malformedCA = certify(1, a.issuerName, a.issuerKey, a.issuerName, a.issuerKey, CA,
  seq(badTime(T - WEEK), time(T + WEEK)));
authority('a-held-ca', a, malformedCA);
row('certificate-ca-time-stays-own', [], OK, {archive: ['a-held-ca', 'a3']});
const heldTsa = certify(a.serial, a.issuerName, a.issuerKey, name('TSA key a'), a.own, TSA_EXT,
  seq(badTime(T - WEEK), time(T + WEEK)));
authority('a-held-tsa', {...a, tsa: heldTsa});
for (const id of ['a-held-ca', 'a-held-tsa']) {
  rows.push({id: 'certificate-peer-' + id, format: 'archive', stamps: ['a3'], records: [], expected: OK,
    probe: {admitted: [id, 'a3'], peer: 'NOT_REVOKED_IN_EVIDENCE'}});
  rows.push({id: 'certificate-own-' + id, format: 'archive', stamps: [id, 'a3'], records: [], expected: open('DER_MALFORMED'),
    probe: {admitted: [id, 'a3'], statuses: ['UNREAD_RECORD', 'NOT_REVOKED_IN_EVIDENCE']}});
}


const conflict = record('ocsp-second-reason', makeResponse(a, 'superseded', 'conflict', {secondReason: 1}));
row('reason-response-second-reason', [conflict], open('OCSP_REASON_CONFLICT'),
  {archive: ['a', 'a3', 'b'], stamps: ['a3', 'b']});

const crossDelegate = (home, template, serial, marked = false) => ({...template,
  tsa: certify(serial, home.issuerName, home.issuerKey, template.subject,
    marked ? {spki: seq(seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7')), bits(hex('00')))} : template.own,
    ocspRole)});
const crossSecond = {...a, ...caS};
const firstDelegate = caA.delegate;
const secondDelegate = crossDelegate(caS, firstDelegate, 3991);
const firstMarked = crossDelegate(caA, firstDelegate, 3992, true);
const secondMarked = crossDelegate(caS, firstDelegate, 3993, true);
for (const [label, first, second, fault, code] of [
  ['two-refusals', firstDelegate, secondDelegate, 'critical', 'OCSP_CRITICAL_EXTENSION_UNSUPPORTED'],
  ['two-marks', firstMarked, secondMarked, 'critical', 'CERT_MALFORMED'],
  ['refusal-and-mark', firstDelegate, secondMarked, 'critical', 'OCSP_CRITICAL_EXTENSION_UNSUPPORTED']
]) {
  const id = 'response-groups-' + label;
  const input = record(id, makeResponse(crossSecond, 'keyCompromise', fault, {delegate: first, carried: [second.tsa]}));
  rows.push({id, format: 'archive', stamps: ['a3'], records: [input], expected: open(code),
    probe: {admitted: ['a', 'a3'], otherIssuers: alternates, peer: 'UNREAD_RECORD'}});
}

const brokenTail = hex('04ff');
const superseded = reasonExt(enumerated(4));
const compromise = reasonExt(enumerated(1));
const entry = (reason, extra = []) =>
  seq(integer(a.serial), time(AFTER), seq(reasonExt(enumerated(names[reason]))), ...extra);
const group = (family, reason, members, tail = []) => seq(...encodedReason(reason),
  ...(family === 'toBeRevoked' ? [time(LATER)] : []), members, ...tail);
const groups = (family, ...items) => extension(family === 'toBeRevoked' ? '2.5.29.58' : '2.5.29.59', seq(...items), false);
const serials = tlv(0xa0, integer(a.serial));
const probeRow = (id, records, expected, options = {}) => rows.push({id, format: 'archive', records, expected,
  stamps: options.stamps ?? ['a3'], probe: {admitted: options.admitted ?? ['a', 'a3'],
    ...(options.open ? {peer: options.open} : {}), ...(options.counts ? {counts: options.counts} : {})},
  ...(options.donorExpected ? {donorExpected: options.donorExpected} : {})});
const crlWith = options => makeCrl(null, 'none', null, a, options);
const malformed = 'DER_MALFORMED';

const regular = record('reason-entry-keycompromise', makeCrl(a, 'keyCompromise', 'version'));
row('reason-entry-keycompromise', [regular], open(versionCode));
const assertedSuperseded = record('reason-entry-superseded', makeCrl(a, 'superseded', 'version'));
row('reason-entry-superseded', [assertedSuperseded], OK, {probe: {admitted: ['a', 'a3'], peer: 'NOT_REVOKED_IN_EVIDENCE'}});

const announced = record('reason-toBeRevoked-keycompromise', makeCrl(null, 'none', 'version', a,
  {groups: [groups('toBeRevoked', group('toBeRevoked', 'keyCompromise', serials))]}));
row('reason-toBeRevoked-keycompromise', [announced], open(versionCode), {format: 'jades'});
const revoked = record('reason-revokedGroups-keycompromise', makeCrl(null, 'none', 'version', a,
  {groups: [groups('revokedGroups', group('revokedGroups', 'keyCompromise', tlv(0xa3, range(0x30, a.serial, a.serial + 1))))]}));
row('reason-revokedGroups-keycompromise', [revoked], open(versionCode), {format: 'pades'});
const revokedResponse = record('reason-response-keycompromise', makeResponse(a, 'keyCompromise', 'version'));
row('reason-response-keycompromise', [revokedResponse], open('OCSP_VERSION_UNSUPPORTED'));

const brokenCrl = record('partial-crl-second-entry-list-superseded', crlWith({lists: [seq(), seq(entry('superseded'))]}));
row('partial-crl-second-entry-list-superseded', [brokenCrl], open(malformed));
const brokenOcsp = record('partial-ocsp-broken-second-response-superseded',
  makeResponse(a, 'superseded', null, {responsesTail: [seq(brokenTail)]}));
row('partial-ocsp-broken-second-response-superseded', [brokenOcsp], open(malformed));
const noSignedContent = record('ocsp-signed-content-not-found',
  makeResponse(a, 'superseded', null, {responseType: oid('1.2.3.4')}));
row('ocsp-signed-content-not-found', [noSignedContent], open('OCSP_RESPONSE_TYPE_UNSUPPORTED'));

const sameCa = record('listed-same-ca', makeCrl(a, 'keyCompromise', 'time'));
row('listed-same-ca', [sameCa], open('CRL_TIME_UNSUPPORTED'), {archive: ['a', 'a2'], stamps: ['a2']});
row('cover-proved-compromise-last-peer', [proved, unread], open('ARCHIVE_TSA_COMPROMISED'),
  {probe: {admitted: ['a', 'a3'], peer: 'COMPROMISED'}});

const softGroup = groups('toBeRevoked', group('toBeRevoked', 'keyCompromise', serials));
const lateGroup = {next: time(times.crl + 1), groups: [softGroup]};
const scopeForm = record('scope-form-with-listing', makeCrl(null, 'none', 'scope-form', a, lateGroup));
probeRow('leave-crl-scope-form', [scopeForm], open(malformed), {donorExpected: open(malformed)});
const heldNext = record('held-next-with-listing', makeCrl(null, 'none', 'held-time', a,
  {...lateGroup, next: badTime(times.crl + 1)}));
probeRow('leave-crl-time-form', [heldNext], open(malformed), {donorExpected: open(malformed)});

const neighbour = groups('toBeRevoked', seq(tlv(0xa0, tlv(0xa4, badName)),
  ...encodedReason('keyCompromise'), time(LATER), serials));
const neighbourRecord = record('neighbour-with-listing', makeCrl(a, 'superseded', null, a, {groups: [neighbour]}));
probeRow('leave-crl-name-form-neighbour', [neighbourRecord], open('CRL_ISSUER_NAME_FORM_UNSUPPORTED'),
  {donorExpected: open('CRL_ISSUER_NAME_FORM_UNSUPPORTED')});
const contentOnly = record('scope-form-entry', makeCrl(a, 'keyCompromise', 'scope-form'));
probeRow('leave-crl-content-fault', [contentOnly], open(malformed), {admitted: ['a', 'a3', 'w'], stamps: ['a3', 'w']});
const heldResponse = record('ocsp-held-next', makeResponse(a, 'keyCompromise', 'held-time'));
probeRow('leave-ocsp-time-form', [heldResponse], open(malformed), {admitted: ['a', 'a3', 'w'], stamps: ['a3', 'w']});

const manyEntries = [
  ...Array.from({length: 96}, () => seq(integer(a.serial), time(AFTER), seq(superseded))),
  ...Array.from({length: 96}, (_, i) => seq(integer(4000 + i), badTime(AFTER), seq(superseded)))
];
const costCrl = record('cost-crl', makeCrl(null, 'none', 'held-time', a,
  {lists: [seq(...manyEntries)], next: badTime(times.crl + 1)}));
const costResponse = record('cost-ocsp', makeResponse(a, 'superseded', 'conflict', {repeat: 96}));
probeRow('cost-crl-listing', [costCrl, costCrl], OK,
  {admitted: ['a', 'a2', 'a3'], counts: {crlListsCompromise: 4, ocspListsCompromise: 0}, donorExpected: open(malformed)});
probeRow('cost-ocsp-listing', [costResponse], OK,
  {counts: {crlListsCompromise: 0, ocspListsCompromise: 1}, donorExpected: open('OCSP_REASON_CONFLICT')});


const reasonOnlyCrl = record('reason-only-crl', makeCrl(a, 'cACompromise'));
probeRow('leave-crl-unsupported-reason', [reasonOnlyCrl], unsupported('ARCHIVE_TSA_REASON_UNSUPPORTED'),
  {open: 'UNSUPPORTED_RECORD'});
const reasonOnlyOcsp = record('reason-only-ocsp', makeResponse(a, 'cACompromise'));
probeRow('leave-ocsp-unsupported-reason', [reasonOnlyOcsp], unsupported('ARCHIVE_TSA_REASON_UNSUPPORTED'),
  {open: 'UNSUPPORTED_RECORD'});
const contentNumber = record('content-critical-number', makeCrl(a, 'keyCompromise', null, a,
  {groups: [extension('2.5.29.20', integer(1))]}));
probeRow('leave-crl-critical-number', [contentNumber], open('CRL_CRITICAL_EXTENSION_UNSUPPORTED'),
  {admitted: ['a', 'a3', 'w'], stamps: ['a3', 'w']});
// An inexact unit with a readable serial leaves the same key open.
const nullField = hex('0500');
const reasonId = '2.5.29.21';
const announcedId = '2.5.29.58';
const revokedGroupsId = '2.5.29.59';
const partitionId = '2.5.29.28';
const attributePartition = extension('2.5.29.63', seq());
const attributeScope = extension(partitionId, seq(tlv(0x85, hex('ff'))));
const userScope = extension(partitionId, seq(tlv(0x81, hex('ff'))));
const announcedTime = time(LATER);
const reasonInfo = number => tlv(0xa1, enumerated(number));
const announcedListing = seq(reasonInfo(1), announcedTime, serials);
const announcedList = seq(announcedListing);
const revokedListing = group('revokedGroups', 'keyCompromise', tlv(0xa3, range(0x30, a.serial, a.serial + 1)));
const signedEntry = seq(entry('keyCompromise'));
const ownIssuer = tlv(0xa0, tlv(0xa4, a.issuerName));
const differentIssuer = tlv(0xa0, tlv(0xa4, peer.issuerName));
function brokenForm(name, input, code = malformed) {
  const recordId = 'form-' + name;
  record(recordId, input);
  row(recordId + '-cades', [recordId], open(code), {probe: {admitted: ['a', 'a3']}});
  Object.assign(rows.at(-1), {donorExpected: open(code), peerExpected: 'UNREAD_RECORD'});
}
for (const [name, values] of [['compromise-first', [1, 4]], ['compromise-last', [4, 1]]]) {
  const reasonExtension = seq(oid(reasonId), ...values.map(value => octets(enumerated(value))));
  brokenForm('crl-reason-' + name, crlWith({lists: [seq(seq(integer(a.serial), time(AFTER), seq(reasonExtension)))]}));
  brokenForm('ocsp-reason-' + name, makeResponse(a, 'none', null,
    {singleTail: [tlv(0xa1, seq(reasonExtension))]}));
}
brokenForm('group-two-extension-values', crlWith({groups: [
  seq(oid(announcedId), octets(announcedList), octets(seq()))]}));
brokenForm('aaidp-broken-extension-tail', crlWith({lists: [signedEntry], groups: [attributePartition, brokenTail]}));
brokenForm('aaidp-unreadable-idp-value', crlWith({lists: [signedEntry],
  groups: [attributePartition, seq(oid(partitionId), nullField)]}));
brokenForm('idp-broken-extension-tail', crlWith({lists: [signedEntry], groups: [attributeScope, brokenTail]}));
for (const [name, scopes] of [['attributes-first', [attributeScope, userScope]], ['users-first', [userScope, attributeScope]]]) {
  brokenForm(name, crlWith({lists: [signedEntry], groups: scopes}));
}
brokenForm('group-reason-info-tail', crlWith({groups: [groups('toBeRevoked',
  seq(tlv(0xa1, enumerated(4), brokenTail), announcedTime, serials))]}));
const utc = tlv(0x17, Buffer.from('261201000000Z'));
for (const [name, fields] of [
  ['utc-time-with-tail', [utc, serials, nullField]],
  ['utc-time', [utc, serials]],
  ['generalized-time-with-tail', [announcedTime, serials, nullField]],
  ['serials-before-time', [serials, announcedTime]]
]) {
  brokenForm(name, crlWith({groups: [groups('toBeRevoked', seq(reasonInfo(1), ...fields))]}));
}
brokenForm('to-be-revoked-value-tail', crlWith({groups: [extension(announcedId, cat(announcedList, nullField), false)]}));
brokenForm('revoked-groups-value-tail', crlWith({groups: [extension(revokedGroupsId, cat(seq(revokedListing), nullField), false)]}));
for (const [name, numbers] of [['superseded-first', [4, 1]], ['compromise-first', [1, 4]]]) {
  brokenForm('group-' + name, crlWith({groups: [groups('toBeRevoked', seq(...numbers.map(reasonInfo), announcedTime, serials))]}));
}
brokenForm('group-two-issuers', crlWith({groups: [groups('toBeRevoked', seq(differentIssuer, ownIssuer, ...encodedReason('keyCompromise'),
  announcedTime, serials))]}));
brokenForm('field-before-serial', crlWith({lists: [seq(seq(nullField, integer(a.serial), time(AFTER), seq(compromise)))]}));
brokenForm('field-before-crl-issuer', crlWith({lists: [signedEntry], beforeIssuer: [seq()]}), 'CRL_ISSUER_MISMATCH');

const priorityCrl = record('order-mixed-crl', makeCrl(a, 'keyCompromise', 'version'));
const priorityOcsp = record('order-mixed-ocsp', makeResponse(a, 'keyCompromise', 'critical'));
const otherOcsp = record('order-second-ocsp', makeResponse(a, 'keyCompromise', 'version'));
for (const [id, ids, code] of [
  ['order-crl-before-response', [priorityCrl, priorityOcsp], 'CRL_VERSION_UNSUPPORTED'],
  ['order-response-before-crl', [priorityOcsp, priorityCrl], 'CRL_VERSION_UNSUPPORTED'],
  ['order-two-responses-critical-first', [priorityOcsp, otherOcsp], 'OCSP_CRITICAL_EXTENSION_UNSUPPORTED'],
  ['order-two-responses-version-first', [otherOcsp, priorityOcsp], 'OCSP_VERSION_UNSUPPORTED']
]) probeRow(id, ids, open(code), {open: 'UNREAD_RECORD', donorExpected: open(code)});

const issuerExtension = name => extension('2.5.29.29', seq(tlv(0xa4, name)));
const firstIssuer = seq(integer(a.serial + 1), time(AFTER), seq(issuerExtension(peer.issuerName)));
const uncertainIssuer = seq(integer(a.serial + 2), time(AFTER),
  seq(issuerExtension(peer.issuerName), issuerExtension(a.issuerName)));
const inherited = record('crl-inherit-unknown-after-inexact-entry',
  crlWith({lists: [seq(firstIssuer, uncertainIssuer, entry('keyCompromise'))]}));
probeRow('crl-inherit-unknown-after-inexact-entry', [inherited], open('CRL_INDIRECT_UNSUPPORTED'),
  {open: 'UNREAD_RECORD', donorExpected: open('CRL_INDIRECT_UNSUPPORTED')});

const objectAliases = {};
const byDigest = new Map();
for (const [id, object] of Object.entries(objects)) {
  const original = byDigest.get(object.sha256);
  if (original === undefined) byDigest.set(object.sha256, id);
  else {
    objectAliases[id] = original;
    delete objects[id];
  }
}
const corpus = {format: 'shared-key-listing-v1', sourceId: 'shared-key-listing-source', policyOid: POLICY,
  maxAccuracyMicros: 2000000, crlDistributionPoint: CRL_URI, mtcPolicy, times: {...times, T}, alternates, objects, objectAliases, kinds, rows};
const json = JSON.stringify(corpus) + '\n';
if (Buffer.byteLength(json) >= 3000000) throw new Error('Corpus must be below 3 MB: ' + Buffer.byteLength(json));
writeFileSync(process.argv[2] ?? new URL('../vectors/raw-shared-key-listing.json', import.meta.url), json);
console.log(rows.length + ' rows, ' + Object.keys(objects).length + ' objects, ' + Buffer.byteLength(json) + ' bytes');
