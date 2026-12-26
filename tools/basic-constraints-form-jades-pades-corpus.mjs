// Writes vectors/raw-basic-constraints-form-jades-pades.json: the jades-pades group of the basicConstraints and version form
// corpus. One TSA under its CA, and delegated OCSP responders of that CA (RFC 6960 section 4.2.2.2) of one key and one name:
// a right delegate, and the same delegate with a form fault (the version written as v1 [0] 00 with extensions, or a
// basicConstraints value 3003010101 or 3003010100). Each OCSP response about the TSA carries one of them or none, and states the TSA revoked with reason 0 before the
// token's lower bound. Delegates of the c rows have no id-pkix-ocsp-nocheck and come with a complete CRL of the CA that lists neither
// the delegate nor the TSA; those of the n rows have nocheck and come with no CRL. The records are read by a JAdES B-LTA signature
// (path jades; the records follow the arcTst in one anyValData element) and by a PAdES B-LTA document (path pades; the records are in
// a DSS added after the document timestamp), each with a signature timestamp by the TSA and an archive or document timestamp of
// another TSA. Every TBSCertificate is built in its form and signed by its issuer. Every signature is ML-DSA-87. Every key is
// generated in memory and discarded; only public certificates, records and documents are written. The corpus is generated once and
// frozen. The expected results of the rows with the right delegate and with no certificate are read here by running the rows.
// Usage: node tools/basic-constraints-form-jades-pades-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {results} from '../reference/basic-constraints-form-run-jades-pades.mjs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-jades-pades.json', root);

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
const digest = (name, ...parts) => createHash(name).update(cat(...parts)).digest();
const sha256 = (...parts) => digest('sha256', ...parts), sha512 = (...parts) => digest('sha512', ...parts);
const hash = {sha256: [sha256, seq(oid('2.16.840.1.101.3.4.2.1'))], sha512: [sha512, seq(oid('2.16.840.1.101.3.4.2.3'))]};
const stampText = seconds => `${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const time = seconds => tlv(0x18, Buffer.from(stampText(seconds)));

const OID = {signedData: oid('1.2.840.113549.1.7.2'), data: oid('1.2.840.113549.1.7.1'), tstInfo: oid('1.2.840.113549.1.9.16.1.4'),
  contentType: oid('1.2.840.113549.1.9.3'), messageDigest: oid('1.2.840.113549.1.9.4'),
  signingCertificateV2: oid('1.2.840.113549.1.9.16.2.47'), signatureTimeStamp: oid('1.2.840.113549.1.9.16.2.14'),
  ocspBasic: oid('1.3.6.1.5.5.7.48.1.1')};
// RFC 9881 section 2 and RFC 9882: ML-DSA-87 without parameters; its public key has 2592 bytes.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// Certificates. The version field is written v3 ([0] 02) or as v1 ([0] 00) with extensions.
const VERSIONS = {v3: tlv(0xa0, integer(2)), v1: tlv(0xa0, integer(0))};
const VERSION = VERSIONS.v3;
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions, version = 'v3') => signed(seq(VERSIONS[version], integer(serial),
  ALGORITHM, issuer, VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);

// The MTC issuance of the document signer: a superior, the CA representation with the MTC CA extension, and one standalone target.
const SERIAL = 1n << 48n, CA_ID = hex('81fd5917'), ARC = 'oid/1.3.6.1.4.1.32473.23';
const WITNESS_ID = hex('81fd5918'), WITNESS_ARC = 'oid/1.3.6.1.4.1.32473.24';
const CRL_URI = 'https://status.example.test/basic-constraints-form-jades-pades.crl';
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), witnessKey = key(), signerKey = key();
const superiorName = name('Basic constraints form jades-pades superior'), signerName = name('Basic constraints form jades-pades document signer');
const superior = certify(1, superiorName, superiorKey, superiorName, superiorKey, CA);
const ca = certify(2, superiorName, superiorKey, caName, caKey,
  [...CA, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(SERIAL), integer(SERIAL)))]);
const targetExtensions = tlv(0xa3, seq(keyUsage(0x80, 7),
  extension('2.5.29.31', seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(CRL_URI, 'ascii')))))), false)));
const leaf = sha256(hex('00'), hex('00000001'), VERSION, caName, VALIDITY, signerName, ALGORITHM, octets(sha256(signerKey.spki)), targetExtensions);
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
const mtcPolicy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(SERIAL), maxSerial: String(SERIAL),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')},
    {idHex: WITNESS_ID.toString('hex'), role: 'witness', publicKeySpkiBase64: witnessKey.spki.toString('base64')}],
  requiredRoles: ['ca', 'witness'], revokedRanges: []};

// The TSAs, each under its own CA: tsa, of the signature timestamp, whose records the rows read, and archive, the TSA of the JAdES
// arcTst and of the PAdES document timestamp.
const POLICY = '1.3.6.1.4.1.55555.3161.38';
const authority = (label, serial) => {
  const issuerKey = key(), issuerName = name(`Basic constraints form jades-pades ${label} TSA CA`), own = key();
  return {issuerKey, issuerName, issuer: certify(1, issuerName, issuerKey, issuerName, issuerKey, CA), serial, own,
    tsa: certify(serial, issuerName, issuerKey, name(`Basic constraints form jades-pades ${label} TSA`), own,
      [extension('2.5.29.19', seq()), keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))])};
};
const tsas = {tsa: authority('status', 3701), archive: authority('archive', 3702)};
let tokenSerial = 1;
const token = (id, covered, genTime, imprint) => {
  const a = tsas[id], [imprintOf, imprintAlgorithm] = hash[imprint];
  const info = seq(integer(1), oid(POLICY), seq(imprintAlgorithm, octets(imprintOf(covered))), integer(tokenSerial++), time(genTime), seq(integer(1)));
  const attributes = set(seq(OID.contentType, set(OID.tstInfo)), seq(OID.messageDigest, set(octets(sha512(info)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(a.tsa))))))));
  const signerInfo = seq(integer(1), seq(a.issuerName, integer(a.serial)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, a.own.privateKey)));
  return seq(OID.signedData, tlv(0xa0, seq(integer(3), set(hash.sha512[1]), seq(OID.tstInfo, tlv(0xa0, octets(info))), tlv(0xa0, a.tsa), set(signerInfo))));
};

// Times in seconds. Every accuracy is one second. The signature timestamp is at T, so its lower bound is T - 1; the archive or
// document timestamp at T + 200; the OCSP responses are produced at T + 500 and the CRL of the c rows is issued at T + 600.
const T = 1796000000, DAY = 86400, WEEK = 7 * DAY;
const times = {token: T, archiveTimestamp: T + 200, record: T + 500, crl: T + 600, evaluatedAt: T + 1000, revokedBefore: T - DAY};
const STATEMENTS = {before: {at: times.revokedBefore, reason: 0}};

// Delegated responders of the CA of tsa, all of one key and one name. Each names a CRL distribution point; the n delegates also have
// id-pkix-ocsp-nocheck. The faults: v1, the version [0] 00 with extensions; ca01 and ca00, the basicConstraints values 3003010101
// and 3003010100.
const S = tsas.tsa;
const RESPONDER_URI = 'https://status.example.test/basic-constraints-form-jades-pades-responder.crl';
const POINT = extension('2.5.29.31', seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(RESPONDER_URI, 'ascii')))))), false);
const NO_CHECK = extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false);
const SIGNS = keyUsage(0x80, 7), OCSP_SIGNING = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false);
const BC = {right: '3000', v1: '3000', ca01: '3003010101', ca00: '3003010100'};
const responderKey = key(), responderName = name('Basic constraints form jades-pades responder');
let nextSerial = 3801;
const delegates = {};
for (const mode of ['c', 'n']) for (const fault of ['right', 'v1', 'ca01', 'ca00']) {
  const serial = nextSerial++;
  delegates[`${mode}-${fault}`] = {serial, fault, mode, signedBy: 'ca', basicConstraints: BC[fault], version: fault === 'v1' ? 'v1' : 'v3',
    certificate: certify(serial, S.issuerName, S.issuerKey, responderName, responderKey,
      [extension('2.5.29.19', hex(BC[fault])), SIGNS, OCSP_SIGNING, POINT, ...(mode === 'n' ? [NO_CHECK] : [])], fault === 'v1' ? 'v1' : 'v3')};
}

// The CRL of the CA of tsa (c rows): complete, issued at times.crl; it lists only a serial number no certificate of the corpus has.
const ANOTHER = 9999;
const entryOf = ([serial, at, reason]) => seq(integer(serial), time(at), seq(extension('2.5.29.21', enumerated(reason), false)));
const crl = entries => signed(seq(integer(1), ALGORITHM, S.issuerName, time(times.crl), time(times.crl + WEEK), seq(...entries.map(entryOf)),
  tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), S.issuerKey);
const crls = {'crl-clean': crl([[ANOTHER, T - 2 * DAY, 4]])};

// OCSP responses about tsa, signed by the responder key, produced at times.record, carrying the named delegates in order. The CertID
// names the CA key.
const ocsp = (status, carried) => {
  const certId = seq(hash.sha256[1], octets(sha256(S.issuerName)), octets(sha256(S.issuerKey.bits)), integer(S.serial));
  const certStatus = status === 'good' ? hex('8000') : tlv(0xa1, time(status.at), tlv(0xa0, enumerated(status.reason)));
  const single = seq(certId, certStatus, time(times.record), tlv(0xa0, time(times.record + WEEK)));
  const data = seq(tlv(0xa1, responderName), time(times.record), seq(single));
  const basic = seq(data, ALGORITHM, bits(sign(null, data, responderKey.privateKey)),
    ...(carried.length ? [tlv(0xa0, seq(...carried.map(id => delegates[id].certificate)))] : []));
  return seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(basic))));
};

// The carried sets: a name, and the delegates (with the mode prefix added) in order.
const SETS = {right: ['right'], none: [], v1: ['v1'], ca01: ['ca01'], ca00: ['ca00']};

// The rows. Fields: id | path | mode | carried set | expected. A value is a result string, '=id' for "as id", or COMPUTED for
// the result that the run below records. The record carrying the right delegate refuses the entry for the revoked TSA; the
// record carrying no certificate has no effect; a record carrying only a delegate with a form fault (v1, ca01 or ca00) gives
// the result of the same record with the right delegate.
const COMPUTED = Symbol('computed');
const rows = [];
const add = (id, path, mode, carried, expected) => rows.push({id, path, mode, carried, statement: 'before',
  crls: mode === 'c' ? ['crl-clean'] : [], expected});
for (const E of ['jades', 'pades']) for (const X of ['c', 'n']) {
  const right = `${E}-${X}-right-before`, none = `${E}-${X}-none-before`;
  add(right, E, X, 'right', COMPUTED);
  add(none, E, X, 'none', COMPUTED);
  add(`${E}-${X}-v1-alone-before`, E, X, 'v1', `=${right}`);
  add(`${E}-${X}-ca01-alone-before`, E, X, 'ca01', `=${right}`);
  add(`${E}-${X}-ca00-alone-before`, E, X, 'ca00', `=${right}`);
}

// One response per mode and carried set.
const ocsps = {};
const ocspId = r => `ocsp-${r.mode}-${r.carried}-${r.statement}`;
for (const r of rows) ocsps[ocspId(r)] ??= ocsp(STATEMENTS[r.statement], SETS[r.carried].map(f => `${r.mode}-${f}`));

// The status records of the MTC CA about the target at T + 61, in the long-term values of both documents.
const statusCrl = signed(seq(integer(1), ALGORITHM, caName, time(T + 61), time(T + 61 + WEEK)), caKey);
const statusOcsp = (() => {
  const certId = seq(hash.sha256[1], octets(sha256(caName)), octets(sha256(caKey.bits)), integer(SERIAL));
  const data = seq(tlv(0xa1, caName), time(T + 61), seq(seq(certId, hex('8000'), time(T + 61), tlv(0xa0, time(T + 61 + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(signed(data, caKey)))));
})();
const certificates = [target, ca, tsas.tsa.tsa, tsas.tsa.issuer];

// CMS signature over a detached document (the signed byte ranges of the PDF); the signature timestamp, by tsa at T, has a SHA-256
// imprint.
const cms = content => {
  const attributes = set(seq(OID.contentType, set(OID.data)), seq(OID.messageDigest, set(octets(sha512(content)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(target))))))));
  const signature = sign(null, attributes, signerKey.privateKey);
  const stamp = seq(OID.signatureTimeStamp, set(token('tsa', signature, T, 'sha256')));
  const fields = [integer(1), seq(caName, integer(SERIAL)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM, octets(signature)];
  return seq(OID.signedData, tlv(0xa0, seq(integer(1), set(hash.sha512[1]), seq(OID.data), tlv(0xa0, target),
    set(seq(...fields, tlv(0xa1, stamp))))));
};

// JAdES: ETSI TS 119 182-1, ML-DSA per RFC 9964; the later records follow the arcTst in one anyValData element.
const jades = later => {
  const encode = object => Buffer.from(JSON.stringify(object)).toString('base64url'), b64 = bytes => bytes.toString('base64');
  const values = list => list.map(c => ({x509Cert: b64(c)}));
  const revocation = r => ({...(r.crls.length ? {crlVals: r.crls.map(b64)} : {}), ...(r.ocsps.length ? {ocspVals: r.ocsps.map(b64)} : {})});
  const protectedHeader = encode({alg: 'ML-DSA-87', 'x5t#S256': sha256(target).toString('base64url'), x5c: [b64(target)], iat: T - 60});
  const payload = Buffer.from('CertConcord synthetic JAdES document for basicConstraints forms of OCSP delegates\n', 'utf8').toString('base64url');
  const signature = sign(null, Buffer.from(`${protectedHeader}.${payload}`, 'ascii'), signerKey.privateKey).toString('base64url');
  const stamp = (id, covered, at, imprint) => ({tstTokens: [{val: b64(token(id, Buffer.from(covered, 'ascii'), at, imprint))}]});
  const etsiU = [encode({sigTst: stamp('tsa', signature, T, 'sha256')}), encode({tstVD: {xVals: values([tsas.tsa.tsa, tsas.tsa.issuer])}}),
    encode({xVals: values([ca])}), encode({rVals: revocation({crls: [statusCrl], ocsps: [statusOcsp]})})];
  etsiU.push(encode({arcTst: stamp('archive', `${payload}.${protectedHeader}.${signature}.${etsiU.join('')}`, times.archiveTimestamp, 'sha512')}));
  etsiU.push(encode({anyValData: {rVals: revocation(later)}}));
  return Buffer.from(JSON.stringify({payload, protected: protectedHeader, header: {etsiU}, signature}), 'utf8');
};

// PAdES: a signed PDF 1.7 file, then incremental updates with the DSS, the document timestamp and the DSS with the later records.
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
const pades = later => {
  const room = reserved(cms(Buffer.alloc(0)).length);
  let out = append(Buffer.from('%PDF-1.7\n%\xe2\xe3\xcf\xd3\n', 'latin1'), [[1, catalog('4 0 R')], [2, '<</Type/Pages/Kids[3 0 R]/Count 1>>'],
    [3, page('4 0 R')], [4, widget('Signature1', 5)],
    [5, `<</Type/Sig/Filter/Adobe.PPKLite/SubFilter/ETSI.CAdES.detached/M(D:${stampText(T - 60)})${RANGE}/Contents<${'0'.repeat(2 * room)}>>>`]], 9);
  out = fill(out, room, cms);
  out = append(out, [[1, catalog('4 0 R', 9)], [9, '<</Type/DSS/Certs[10 0 R 11 0 R 12 0 R 13 0 R]/CRLs[14 0 R]/OCSPs[15 0 R]>>'],
    ...[...certificates, statusCrl, statusOcsp].map((bytes, i) => [10 + i, stream(bytes)])], 16);
  const stampRoom = reserved(token('archive', Buffer.alloc(0), times.archiveTimestamp, 'sha512').length);
  out = append(out, [[1, catalog('4 0 R 16 0 R', 9)], [3, page('4 0 R 16 0 R')], [16, widget('DocTimeStamp16', 17)],
    [17, `<</Type/DocTimeStamp/Filter/Adobe.PPKLite/SubFilter/ETSI.RFC3161${RANGE}/Contents<${'0'.repeat(2 * stampRoom)}>>>`]], 18);
  out = fill(out, stampRoom, covered => token('archive', covered, times.archiveTimestamp, 'sha512'));
  // The later DSS: object 19 onwards holds the later OCSP responses, then the later CRLs.
  const added = [...later.ocsps, ...later.crls], number = k => 19 + k;
  const refs = (list, offset) => list.map((_, k) => ` ${number(offset + k)} 0 R`).join('');
  return append(out, [[1, catalog('4 0 R 16 0 R', 18)], [18, '<</Type/DSS/Certs[10 0 R 11 0 R 12 0 R 13 0 R]/CRLs[14 0 R' +
    `${refs(later.crls, later.ocsps.length)}]/OCSPs[15 0 R${refs(later.ocsps, 0)}]>>`], ...added.map((bytes, k) => [number(k), stream(bytes)])],
  19 + added.length);
};

const documents = {};
const documentId = r => `${r.path}-${r.mode}-${r.carried}-${r.statement}`;
for (const r of rows) {
  const later = {ocsps: [ocsps[ocspId(r)]], crls: r.crls.map(id => crls[id])};
  documents[documentId(r)] ??= r.path === 'jades' ? jades(later) : pades(later);
}

const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
const value = text => text.startsWith('=') ? {sameAs: text.slice(1)} : text;
const objects = {superior, ca, target, 'tsa-issuer': tsas.tsa.issuer, tsa: tsas.tsa.tsa, 'archive-issuer': tsas.archive.issuer,
  'archive-tsa': tsas.archive.tsa, ...Object.fromEntries(Object.entries(delegates).map(([id, x]) => [`delegate-${id}`, x.certificate])),
  ...crls, ...ocsps, ...documents};
const vectors = {format: 'basic-constraints-form-jades-pades-v1',
  description: 'OCSP responses about the TSA of a signature timestamp from delegated responders of its CA, all of one key and one name, ' +
    'carrying a right delegate, a delegate with a form fault, or none; each states the TSA revoked with reason 0 before the token\'s ' +
    'lower bound. Read by a JAdES B-LTA signature (path jades; the records in an anyValData element after the arcTst) and by a PAdES ' +
    'B-LTA document (path pades; the records in a DSS added after the document timestamp). c rows: delegates without ' +
    'id-pkix-ocsp-nocheck and a complete CRL of the CA listing neither the delegate nor the TSA; n rows: delegates with nocheck and ' +
    'no CRL of the CA. Every signature is ML-DSA-87; every key was generated in memory and discarded.',
  sourceId: 'basic-constraints-form-jades-pades-source', policyOid: POLICY, maxAccuracyMicros: 2000000, crlDistributionPoint: CRL_URI,
  compromiseMode: 'use-invalidity-date', times, mtcPolicy, rows: rows.length,
  delegates: Object.fromEntries(Object.entries(delegates).map(([id, x]) => [`delegate-${id}`, {serial: x.serial, mode: x.mode, fault: x.fault,
    version: x.version, basicConstraints: x.basicConstraints, signedBy: x.signedBy, noCheck: x.mode === 'n'}])),
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, item(bytes)])),
  cases: rows.map(r => ({id: r.id, path: r.path, mode: r.mode, carried: SETS[r.carried].map(f => `${r.mode}-${f}`), set: r.carried,
    statement: r.statement, ocsp: ocspId(r), crls: r.crls, document: documentId(r)}))};

// The rows of the right delegate and of no certificate take the result of the run as expected.
const actual = new Map(results(vectors).map(({id, actual: result}) => [id, result]));
vectors.cases.forEach((c, k) => {
  const r = rows[k];
  c.expected = r.expected === COMPUTED ? actual.get(r.id) : value(r.expected);
});
writeFileSync(OUTPUT, `${JSON.stringify(vectors, null, 2)}\n`);
console.log(rows.length, 'rows;', Object.keys(ocsps).length, 'OCSP;', Object.keys(documents).length, 'documents');
for (const r of rows) if (r.expected === COMPUTED) console.log(r.id, '->', actual.get(r.id));
