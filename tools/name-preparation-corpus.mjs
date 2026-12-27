// Writes vectors/raw-name-preparation.json: CRLs of the statement-order layout in which a statement about the document signer,
// a listed entry, a revokedGroups group or a toBeRevoked group (ITU-T X.509 (10/2019) sections 9.5.2.6 and 9.5.2.7), sits
// beside a group whose issuer cannot be compared with the CA's name under RFC 4518 (a TeletexString commonName outside ASCII),
// or beside one of another issuer, with one CAdES, PAdES and JAdES document each at B-LT and B-LTA, and two reason-partitioned
// CRLs of an ordinary CA. The cases run them through the documents, the status entry, its negative reading and the reason
// shards (reference/name-preparation-run.mjs). The site cases give each call site that reads a directory name its own CA and
// records, one pair of names per case, through the status entry, the archive TSA status step or the status history. Every
// signature is ML-DSA-87; every key is generated in memory and discarded,
// and only public certificates, records and documents are written. Each expected result is the result of this reference at
// the commit that added the corpus, computed below and written once; the corpus is generated once and frozen.
// It writes only its own file: an output that exists and is not a corpus of its format is refused before any key is made.
// Usage: node tools/name-preparation-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {existsSync, readFileSync, writeFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {results} from '../reference/name-preparation-run.mjs';

const FORMAT = 'name-preparation-v1';
const OUTPUT = process.argv[2] ?? fileURLToPath(new URL('../vectors/raw-name-preparation.json', import.meta.url));
const ownFile = file => { try { return JSON.parse(readFileSync(file, 'utf8')).format === FORMAT; } catch { return false; } };
if (existsSync(OUTPUT) && !ownFile(OUTPUT)) {
  console.error(`refused: ${OUTPUT} exists and is not a ${FORMAT} corpus`);
  process.exit(2);
}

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
const sha256 = (...parts) => createHash('sha256').update(cat(...parts)).digest();
const sha512 = (...parts) => createHash('sha512').update(cat(...parts)).digest();
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1')), SHA512 = seq(oid('2.16.840.1.101.3.4.2.3'));
const stampText = seconds => `${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const time = seconds => tlv(0x18, Buffer.from(stampText(seconds)));

// RFC 9881 section 2: ML-DSA-87 without parameters; its public key has 2592 bytes.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// Certificates
const VERSION = tlv(0xa0, integer(2));
const until = text => seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from(text)));
const VALIDITY = until('360101000000Z');
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions, validity = VALIDITY) => signed(seq(VERSION, integer(serial), ALGORITHM, issuer,
  validity, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);
const uri = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'ascii'))));
const LEAF = extension('2.5.29.19', seq()), SIGNS = keyUsage(0x80, 7);

// Every time below is in minutes from the signature timestamp at T, whose accuracy is 30 minutes.
const T = 1796000000, WEEK = 7 * 86400, UPPER = 30, EVALUATED = 1440;
const at = minutes => T + 60 * minutes;

const SERIAL = 1n << 48n, CA_ID = hex('81fd5917'), ARC = 'oid/1.3.6.1.4.1.32473.23';
const WITNESS_ID = hex('81fd5918'), WITNESS_ARC = 'oid/1.3.6.1.4.1.32473.24';
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), witnessKey = key(), superiorName = name('Statement order superior');
const ca = certify(2, superiorName, superiorKey, caName, caKey, [...CA, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(SERIAL), integer(2n * SERIAL)))]);
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const mtcCertificate = (log, subject, k, extensionList) => {
  const extensions = tlv(0xa3, seq(...extensionList)), origin = Buffer.from(`${ARC}.0.${log}`);
  const entry = sha256(hex('00'), hex('00000001'), VERSION, caName, VALIDITY, subject, ALGORITHM, octets(sha256(k.spki)), extensions);
  const row = (id, arc, cosignerKey) => {
    const cosigner = Buffer.from(arc), subtree = cat(Buffer.from('subtree/v1\n\0', 'ascii'), Buffer.from([cosigner.length]), cosigner,
      Buffer.alloc(8), Buffer.from([origin.length]), origin, Buffer.alloc(8), uint(1, 8), entry);
    const value = sign(null, subtree, cosignerKey.privateKey);
    return cat(Buffer.from([id.length]), id, uint(value.length, 2), value);
  };
  const rows = cat(row(CA_ID, ARC, caKey), row(WITNESS_ID, WITNESS_ARC, witnessKey));
  return seq(seq(VERSION, integer(BigInt(log) << 48n), MTC_PROOF, caName, VALIDITY, subject, k.spki, extensions), MTC_PROOF,
    bits(cat(uint(0, 2), uint(0, 6), uint(1, 6), uint(0, 2), uint(rows.length, 3), rows)));
};
const mtcPolicy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(SERIAL), maxSerial: String(2n * SERIAL),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')},
    {idHex: WITNESS_ID.toString('hex'), role: 'witness', publicKeySpkiBase64: witnessKey.spki.toString('base64')}],
  requiredRoles: ['ca', 'witness'], revokedRanges: []};

// The signer names a distribution point. The ordinary signer, for the reason-partitioned CRLs, has an ML-DSA CA.
const URI = 'https://status.example.test/statement-order.crl';
const signerKey = key();
const target = mtcCertificate(1, name('Statement order document signer'), signerKey, [SIGNS, extension('2.5.29.31', seq(seq(uri(URI))), false)]);
const cName = name('Statement order ordinary CA'), cKey = key(), ordinaryCa = certify(1, cName, cKey, cName, cKey, CA), ORDINARY = 7001n;
const ordinary = certify(ORDINARY, cName, cKey, name('Statement order ordinary signer'), key(), [LEAF, SIGNS, extension('2.5.29.31', seq(seq(uri(URI))), false)]);

// A statement is [reason, minutes, {invalidity, serial, issuer}]; minutes is null for a group without invalidityDate and UNREADABLE for a
// toBeRevoked group with a name subtree.
const REASONS = {'no-reason': null, 'key-compromise': 1, superseded: 4, cessation: 5, hold: 6, 'privilege-withdrawn': 9}, UNREADABLE = 'subtree', ANOTHER = 9999n;
// A TeletexString outside ASCII cannot be compared.
const INCOMPARABLE = seq(set(seq(oid('2.5.4.3'), tlv(0x14, hex('e9')))));
// A dNSName names no CRL issuer.
const DNS_ISSUER = tlv(0x82, Buffer.from('ca.example.test', 'ascii'));
// A comparable name proven unequal to the CA's.
const OTHER = seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from('Other CA', 'utf8')))));
const code = reason => REASONS[reason] === null ? [] : [tlv(0xa1, enumerated(REASONS[reason]))];
const issuedBy = value => value === undefined ? [] : [tlv(0xa0, value === DNS_ISSUER ? value : tlv(0xa4, value))];
const content = value => { const bytes = integer(value); return bytes.subarray(2); };
const entry = own => ([reason, when, {invalidity, serial = own} = {}]) => {
  const list = [...(REASONS[reason] === null ? [] : [extension('2.5.29.21', enumerated(REASONS[reason]), false)]),
    ...(invalidity === undefined ? [] : [extension('2.5.29.24', time(at(invalidity)), false)])];
  return seq(integer(serial), time(at(when)), ...(list.length ? [seq(...list)] : []));
};
const kinds = {
  toBe: list => extension('2.5.29.58', seq(...list.map(([reason, when, {serial = SERIAL, issuer} = {}]) => when === UNREADABLE
    ? seq(...code(reason), time(at(60)), tlv(0xa2, tlv(0x82, Buffer.from('signer.example.test')))) : seq(...issuedBy(issuer), ...code(reason), time(at(when)), tlv(0xa0, integer(serial))))), false),
  // A revokedGroups range holds startingNumber and not endingNumber.
  groups: list => extension('2.5.29.59', seq(...list.map(([reason, when, {serial = SERIAL, issuer} = {}]) => seq(...issuedBy(issuer), ...code(reason),
    ...(when === null ? [] : [tlv(0x82, Buffer.from(stampText(at(when))))]), tlv(0xa3, seq(tlv(0x80, content(serial)), tlv(0x81, content(serial + 1n))))))))
};
const FLAGS = {compromise: hex('0560'), rest: hex('071f80')};
// signer: [name, key, serial of its entries] of another CA, the archive TSA's CA.
const crl = ({issued = 0, entries = [], extensions = [], number = 1, reasons, signer}) => {
  const [issuerName, issuerKey, own] = signer ?? (reasons ? [cName, cKey, ORDINARY] : [caName, caKey, SERIAL]);
  return signed(seq(integer(1), ALGORITHM, issuerName, time(at(issued)), time(at(issued) + WEEK),
    ...(entries.length ? [seq(...entries.map(entry(own)))] : []), tlv(0xa0, seq(extension('2.5.29.20', integer(number), false),
      ...(reasons ? [extension('2.5.29.28', seq(uri(URI), tlv(0x83, FLAGS[reasons])))] : []), ...extensions.map(([kind, list]) => kinds[kind](list))))), issuerKey);
};

// The CRLs. An id names the statements in their order.
const word = ([reason, when, {invalidity, serial, issuer} = {}]) => [reason, when ?? 'undated', ...(invalidity === undefined ? [] : ['invalidity', invalidity]),
  ...(serial === undefined ? [] : ['other-serial']), ...(issuer === undefined ? [] : [issuer === DNS_ISSUER ? 'dns-issuer' : issuer === OTHER ? 'other-issuer' : 'incomparable-issuer'])].join('-');
const NAMES = {toBe: 'to-be', groups: 'groups'};
const spec = (issued, entries, ...extensions) => [[...(entries.length ? ['entry', ...entries.map(word)] : []),
  ...extensions.flatMap(([kind, list]) => [NAMES[kind], ...list.map(word)])].join('-') || 'silent', {issued, entries, extensions}];
const orders = list => [list, [...list].reverse()];
const K = 'key-compromise', S = 'superseded', H = 'hold', N = 'no-reason', C = 'cessation', P = 'privilege-withdrawn';
const specs = Object.fromEntries([
  ['good', {issued: 0}],
  // A toBeRevoked hit beside an uncomparable group, later, at the same time or earlier, and its controls: the hit alone and one of
  // another issuer.
  spec(0, [], ['toBe', [[K, 60]]]), spec(0, [], ['toBe', [[K, 10]]]),
  ...[[K, 60, S, 90], [K, 60, K, 90], [K, 60, S, 60], [K, 60, S, 10], [K, 10, S, 90], [K, 10, S, 60], [H, 60, S, 90]].flatMap(([x, t, y, u]) =>
    orders([[x, t], [y, u, {issuer: INCOMPARABLE}]]).map(list => spec(0, [], ['toBe', list]))),
  ...orders([[K, 60], [S, 60, {issuer: OTHER}]]).map(list => spec(0, [], ['toBe', list])),
  // A revokedGroups hit with invalidityDate beside an undated uncomparable group, whose time is only an upper bound.
  ...orders([[K, 60], [S, null, {issuer: INCOMPARABLE}]]).map(list => spec(70, [], ['groups', list])), spec(70, [], ['groups', [[K, 60]]]),
  // An undated revokedGroups hit beside an undated uncomparable group: both times are only upper bounds.
  spec(70, [], ['groups', [[K, null], [S, null, {issuer: INCOMPARABLE}]]]),
  // A listed entry, a revokedGroups hit or a hold beside a later uncomparable toBeRevoked group, and beside one of another issuer.
  ...[{issuer: INCOMPARABLE}, {issuer: OTHER}].flatMap(n => [spec(70, [[S, 60]], ['toBe', [[S, 90, n]]]), spec(70, [], ['groups', [[K, 60]]], ['toBe', [[S, 90, n]]]),
    spec(70, [[H, 60]], ['toBe', [[S, 90, n]]])]),
  // A listed entry beside an uncomparable revokedGroups group, dated earlier, dated later or undated.
  spec(70, [[S, 60]], ['groups', [[S, 10, {issuer: INCOMPARABLE}]]]), spec(70, [[S, 60]], ['groups', [[S, 65, {issuer: INCOMPARABLE}]]]), spec(70, [[S, 60]], ['groups', [[S, null, {issuer: INCOMPARABLE}]]]), spec(70, [[S, 60]]), spec(70, [[H, 60]])]);
const pair = (kind, more) => ([reason, when, options]) => [`${kind}-${reason === null ? 'silent' : word([reason, when, options])}`, {...more, entries: reason === null ? [] : [[reason, when, options]]}];
// Two CRLs of the ordinary CA: compromise, with CRL number 1, covers keyCompromise and cACompromise, and rest, with number 2, every other reason.
for (const [reasons, list] of [['compromise', [[null], [K, 5]]], ['rest', [[null], [S, 5]]]])
  Object.assign(specs, Object.fromEntries(list.map(pair(`part-${reasons}`, {issued: 20, reasons, number: reasons === 'rest' ? 2 : 1}))));
// A shard beside the other one with an uncomparable group for the ordinary signer: toBeRevoked at 60, or revokedGroups with
// invalidityDate 10 (before thisUpdate 20).
for (const [reasons, number] of [['compromise', 1], ['rest', 2]]) {
  specs[`part-${reasons}-to-be-superseded-60-incomparable-issuer`] = {issued: 20, reasons, number, extensions: [['toBe', [[S, 60, {serial: ORDINARY, issuer: INCOMPARABLE}]]]]};
  specs[`part-${reasons}-groups-superseded-10-incomparable-issuer`] = {issued: 20, reasons, number, extensions: [['groups', [[S, 10, {serial: ORDINARY, issuer: INCOMPARABLE}]]]]};
}
const records = Object.fromEntries(Object.entries(specs).map(([id, s]) => [`crl-${id}`, crl(s)]));

// One TSA for the signature timestamps, with an accuracy of 30 minutes, and one for the archive timestamps, with one second.
const POLICY = '1.3.6.1.4.1.55555.3161.36', TST_INFO = oid('1.2.840.113549.1.9.16.1.4'), CONTENT_TYPE = oid('1.2.840.113549.1.9.3'), MESSAGE_DIGEST = oid('1.2.840.113549.1.9.4');
const SIGNING_CERTIFICATE = oid('1.2.840.113549.1.9.16.2.47'), SIGNED_DATA = oid('1.2.840.113549.1.7.2'), DATA = oid('1.2.840.113549.1.7.1');
const SIGNATURE_STAMP = oid('1.2.840.113549.1.9.16.2.14'), ARCHIVE_STAMP = oid('0.4.0.1733.2.4'), HASH_INDEX = oid('0.4.0.19122.1.5');
const authority = (label, serial, accuracy) => {
  const issuerKey = key(), own = key(), issuerName = name(`Statement order ${label} TSA CA`);
  return {serial, own, accuracy, issuerName, issuerKeyPair: issuerKey, issuer: certify(1, issuerName, issuerKey, issuerName, issuerKey, CA),
    tsa: certify(serial, issuerName, issuerKey, name(`Statement order ${label} TSA`), own, [LEAF, SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))])};
};
const tsas = {signature: authority('signature', 3601, 60 * UPPER), archive: authority('archive', 3602, 1)};
let tokenSerial = 1;
// sha256Imprint: a SHA-256 message imprint from the archive TSA, as TSA retirement reads one.
const token = (id, covered, genTime, unsigned = [], sha256Imprint = false) => {
  const a = tsas[id], [imprintOf, imprintAlgorithm] = id === 'archive' && !sha256Imprint ? [sha512, SHA512] : [sha256, SHA256];
  const info = seq(integer(1), oid(POLICY), seq(imprintAlgorithm, octets(imprintOf(covered))), integer(tokenSerial++), time(genTime), seq(integer(a.accuracy)));
  const attributes = set(seq(CONTENT_TYPE, set(TST_INFO)), seq(MESSAGE_DIGEST, set(octets(sha512(info)))), seq(SIGNING_CERTIFICATE, set(seq(seq(seq(octets(sha256(a.tsa))))))));
  const signerInfo = seq(integer(1), seq(a.issuerName, integer(a.serial)), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, a.own.privateKey)), ...(unsigned.length ? [tlv(0xa1, ...unsigned)] : []));
  return seq(SIGNED_DATA, tlv(0xa0, seq(integer(3), set(SHA512), seq(TST_INFO, tlv(0xa0, octets(info))), tlv(0xa0, a.tsa), set(signerInfo))));
};
const certificates = [target, ca, tsas.signature.tsa, tsas.signature.issuer], good = records['crl-good'], ARCHIVED = at(UPPER + 10);

// CAdES: the SignedData fields before crls and the signerInfos after it. The archive timestamp covers the good CRL (EN 319 122-1 clause 5.5.3).
const signerFields = document => {
  const attributes = set(seq(CONTENT_TYPE, set(DATA)), seq(MESSAGE_DIGEST, set(octets(sha512(document)))), seq(SIGNING_CERTIFICATE, set(seq(seq(seq(octets(sha256(target))))))));
  const signature = sign(null, attributes, signerKey.privateKey);
  return {signature, fields: [integer(1), seq(caName, integer(SERIAL)), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM, octets(signature)]};
};
const cadesDocument = Buffer.from('CertConcord synthetic CAdES document with several revocations of its signer\n', 'utf8');
const cades = signerFields(cadesDocument), cadesStamp = token('signature', cades.signature, T);
const signerInfos = extra => set(seq(...cades.fields, tlv(0xa1, ...[seq(SIGNATURE_STAMP, set(cadesStamp)), ...extra].sort(Buffer.compare))));
const over = value => octets(sha512(value));
const index = seq(SHA512, seq(...[...certificates].sort(Buffer.compare).map(over)), seq(over(good)), seq(octets(sha512(SIGNATURE_STAMP, cadesStamp))));
const archive = seq(ARCHIVE_STAMP, set(token('archive', cat(DATA, sha512(cadesDocument), ...cades.fields, index), ARCHIVED, [seq(HASH_INDEX, set(index))])));

// JAdES (ETSI TS 119 182-1, ML-DSA per RFC 9964): the B-LT one has no rVals.
const encode = object => Buffer.from(JSON.stringify(object)).toString('base64url'), b64 = bytes => bytes.toString('base64');
const protectedHeader = encode({alg: 'ML-DSA-87', 'x5t#S256': sha256(target).toString('base64url'), x5c: [b64(target)], iat: T - 60});
const payload = Buffer.from('CertConcord synthetic JAdES document with several revocations of its signer\n', 'utf8').toString('base64url');
const jwsSignature = sign(null, Buffer.from(`${protectedHeader}.${payload}`, 'ascii'), signerKey.privateKey).toString('base64url');
const tokens = (id, covered, genTime) => ({tstTokens: [{val: b64(token(id, Buffer.from(covered, 'ascii'), genTime))}]});
const etsiU = [encode({sigTst: tokens('signature', jwsSignature, T)}), encode({tstVD: {xVals: [tsas.signature.tsa, tsas.signature.issuer].map(c => ({x509Cert: b64(c)}))}}), encode({xVals: [{x509Cert: b64(ca)}]})];
const jws = values => Buffer.from(JSON.stringify({payload, protected: protectedHeader, header: {etsiU: values}, signature: jwsSignature}), 'utf8');
const withGood = [...etsiU, encode({rVals: {crlVals: [b64(good)]}})];
const jadesArchive = encode({arcTst: tokens('archive', `${payload}.${protectedHeader}.${jwsSignature}.${withGood.join('')}`, ARCHIVED)});

// PAdES: a signed PDF 1.7 file; the B-LTA one has a DSS with the good CRL and a document timestamp.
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
const cms = document => {
  const s = signerFields(document);
  return seq(SIGNED_DATA, tlv(0xa0, seq(integer(1), set(SHA512), seq(DATA), tlv(0xa0, target), set(seq(...s.fields, tlv(0xa1, seq(SIGNATURE_STAMP, set(token('signature', s.signature, T)))))))));
};
const room = reserved(cms(Buffer.alloc(0)).length), stampRoom = reserved(token('archive', Buffer.alloc(0), ARCHIVED).length);
const signedPdf = fill(append(Buffer.from('%PDF-1.7\n%\xe2\xe3\xcf\xd3\n', 'latin1'), [[1, catalog('4 0 R')], [2, '<</Type/Pages/Kids[3 0 R]/Count 1>>'], [3, page('4 0 R')], [4, widget('Signature1', 5)],
  [5, `<</Type/Sig/Filter/Adobe.PPKLite/SubFilter/ETSI.CAdES.detached/M(D:${stampText(T - 60)})${RANGE}/Contents<${'0'.repeat(2 * room)}>>>`]], 9), room, cms);
const dssPdf = append(signedPdf, [[1, catalog('4 0 R', 9)], [9, '<</Type/DSS/Certs[10 0 R 11 0 R 12 0 R 13 0 R]/CRLs[14 0 R]>>'], ...[...certificates, good].map((bytes, i) => [10 + i, stream(bytes)])], 15);
const archivedPdf = fill(append(dssPdf, [[1, catalog('4 0 R 16 0 R', 9)], [3, page('4 0 R 16 0 R')], [16, widget('DocTimeStamp16', 17)],
  [17, `<</Type/DocTimeStamp/Filter/Adobe.PPKLite/SubFilter/ETSI.RFC3161${RANGE}/Contents<${'0'.repeat(2 * stampRoom)}>>>`]], 18), stampRoom, covered => token('archive', covered, ARCHIVED));

// CRLs of the archive TSA's CA, for the archive TSA status step and TSA retirement: the TSA listed with keyCompromise before
// the archive timestamp at 40 or after it, or with superseded at 60, alone or beside a toBeRevoked group at 90 whose issuer
// cannot be compared or is another one. A retirement response of that TSA at 50 covers a fixed text.
const STAMP_TSA = tsas.archive, archiveSigner = [STAMP_TSA.issuerName, STAMP_TSA.issuerKeyPair, BigInt(STAMP_TSA.serial)];
for (const [reason, when] of [[K, 30], [K, 60], [S, 60]])
  for (const beside of [undefined, INCOMPARABLE, OTHER]) {
    const neighbour = beside === undefined ? [] : [['toBe', [[S, 90, {serial: BigInt(STAMP_TSA.serial), issuer: beside}]]]];
    records[`crl-tsa-entry-${word([reason, when])}${beside === undefined ? '' : `-to-be-${word([S, 90, {issuer: beside}])}`}`] =
      crl({issued: 70, entries: [[reason, when]], extensions: neighbour, signer: archiveSigner});
  }
// The TSA in an undated revokedGroups group (its time only an upper bound) beside an uncomparable toBeRevoked group.
records['crl-tsa-groups-superseded-undated-to-be-superseded-90-incomparable-issuer'] = crl({issued: 70, signer: archiveSigner,
  extensions: [['groups', [[S, null, {serial: BigInt(STAMP_TSA.serial)}]]], ['toBe', [[S, 90, {serial: BigInt(STAMP_TSA.serial), issuer: INCOMPARABLE}]]]]});
const retirementCovered = Buffer.from('CertConcord synthetic text covered by a retirement token\n', 'utf8'), RETIRED = at(50);
// A granted TimeStampResp (RFC 3161 section 2.4.2).
const retirementToken = seq(seq(integer(0)), token('archive', retirementCovered, RETIRED, [], true));

// Sites: each call site that reads a directory name, on its own CA, with one pair of names per case (site- cases). Times are
// in seconds from T: CRLs an hour after it, the state two days after it; the archive and retirement CRLs 25 days after it.
const DAY = 86400, SITE_CRL = T + 3600, SITE_STATE = T + 2 * DAY, BEFORE = T - 600, LATER = T + 25 * DAY, PRODUCED = LATER + 3600;
const SITE_URI = 'https://status.example.test/name-preparation-site.crl', DELTA_URI = 'https://status.example.test/name-preparation-delta.crl';
const RESPONDER_URI = 'https://status.example.test/name-preparation-responder.crl', SOURCE = 'name-preparation-source';
const sha1 = bytes => createHash('sha1').update(bytes).digest();
const CN = '2.5.4.3', ORG = '2.5.4.10';
const utf8Rdn = (type, text) => set(seq(oid(type), tlv(0x0c, Buffer.from(text, 'utf8'))));
const teletexRdn = (type, text) => set(seq(oid(type), tlv(0x14, Buffer.from(text, 'latin1'))));
const dn = (...rdns) => seq(...rdns);
// The pairs: BASE as the CA writes it; U+00AD and U+0301 are mapped or kept by RFC 4518 sections 2.2 and 2.6.1, U+FEFF is mapped
// to nothing (so it joins the words), U+0221 is unassigned in Unicode 3.2 (RFC 3454 table A.1), and a TeletexString outside ASCII
// cannot be converted.
const BASE = name('Fixture DN CA'), TWO = dn(utf8Rdn(ORG, 'Fixture Org'), utf8Rdn(CN, 'Fixture DN CA'));
const TELETEX_THEN_OTHER = dn(teletexRdn(ORG, 'Fixture Org\u00e9'), utf8Rdn(CN, 'Other DN CA'));
const SOFT_HYPHEN = name('Fix\u00adture DN CA'), JOINED = name('Fixture\ufeffDN CA'), UNASSIGNED = name('Fixture\u0221 DN CA');
const TELETEX = dn(teletexRdn(CN, 'Fixture DN CA\u00e9')), UNASSIGNED_CA = name('Fix\u0221ture DN CA'), UNASSIGNED_UPPER = name('FIX\u0221TURE DN CA');
const siteObjects = {}, siteCases = [];
const keep = (id, bytes) => { siteObjects[`site-${id}`] = bytes; return `@site-${id}`; };
const digestOf = ref => `#${ref.slice(1)}`;
const receiptOf = (ref, observedAt = SITE_STATE) => ({recordSha256: digestOf(ref), observedAt, sourceId: SOURCE});
const siteCase = (id, kind, input) => siteCases.push({id: `site-${id}`, kind, input});
const SITE_CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
// A CRL: entries [{serial, at, reason, certIssuer}]; more: extensions after cRLNumber (and deltaCRLIndicator for deltaOf).
const siteCrl = ({issuerName, k, entries = [], more = [], issued = SITE_CRL, number = 1, deltaOf = null}) => signed(seq(integer(1), ALGORITHM, issuerName,
  time(issued), time(issued + WEEK), ...(entries.length ? [seq(...entries.map(e => {
    const list = [...(e.reason === undefined ? [] : [extension('2.5.29.21', enumerated(e.reason), false)]),
      ...(e.certIssuer ? [extension('2.5.29.29', seq(tlv(0xa4, e.certIssuer)))] : [])];
    return seq(integer(e.serial), time(e.at), ...(list.length ? [seq(...list)] : []));
  }))] : []), tlv(0xa0, seq(extension('2.5.29.20', integer(number), false), ...(deltaOf === null ? [] : [extension('2.5.29.27', integer(deltaOf))]),
    ...more))), k);
const OTHER_ENTRY = {serial: 9999, at: BEFORE, reason: 0};
const siteTarget = (id, caName, caKey, extensions, subject = name('Fixture DN target')) =>
  keep(id, certify(7001, caName, caKey, subject, key(), [LEAF, SIGNS, ...extensions]));
const statusPolicy = (ca, more = {}) => ({issuerSha256: digestOf(ca), sourceId: SOURCE, crlDistributionPoint: SITE_URI, compromiseMode: 'revocation-time-only', ...more});

// The certificateIssuer of an entry of an indirect CRL against the target's issuer, and the indirect CRL's issuer field
// against its issuer's certificate (RFC 5280 sections 5.3.3 and 7.1).
const indirectSite = (id, {caName = BASE, entries, field = null}) => {
  const caKey = key(), crlKey = key(), crlName = name('Fixture DN CRL issuer');
  const ca = keep(`${id}-ca`, certify(1, caName, caKey, caName, caKey, SITE_CA));
  const crlIssuer = keep(`${id}-crl-issuer`, certify(13, caName, caKey, crlName, crlKey, [LEAF, keyUsage(0x02, 1)]));
  const target = siteTarget(`${id}-target`, caName, caKey, [extension('2.5.29.31', seq(seq(uri(SITE_URI), tlv(0xa2, tlv(0xa4, crlName)))), false)]);
  const record = keep(`${id}-crl`, siteCrl({issuerName: field ?? crlName, k: crlKey, entries: [OTHER_ENTRY,
    ...entries.map(certIssuer => ({serial: 7001, at: BEFORE, reason: 1, certIssuer: certIssuer ?? caName}))],
  more: [extension('2.5.29.28', seq(uri(SITE_URI), hex('8401ff')))]}));
  siteCase(id, 'site-status', {kind: 'CRL', recordDer: record, targetDer: target, issuerDer: ca, crlIssuerDer: crlIssuer, stateAt: SITE_STATE,
    knownAt: SITE_STATE, policy: statusPolicy(ca, {crlIssuerSha256: digestOf(crlIssuer)}), admittedReceipt: receiptOf(record)});
};
indirectSite('indirect-entry-issuer-soft-hyphen', {entries: [SOFT_HYPHEN]});
indirectSite('indirect-entry-issuer-joined-words', {entries: [JOINED]});
indirectSite('indirect-entry-issuer-two-spaces-before-combining-mark', {caName: name('Fixture  \u0301DN CA'), entries: [name('Fixture \u0301DN CA')]});
indirectSite('indirect-entry-issuer-unassigned-then-equal', {entries: [UNASSIGNED, null]});
indirectSite('indirect-entry-issuer-equal-then-unassigned', {entries: [null, UNASSIGNED]});
indirectSite('indirect-entry-issuer-teletex-then-equal', {entries: [TELETEX, null]});
indirectSite('indirect-entry-issuer-equal-then-teletex', {entries: [null, TELETEX]});
indirectSite('indirect-crl-issuer-field-ascii-case', {entries: [null], field: name('FIXTURE dn crl ISSUER')});
indirectSite('indirect-crl-issuer-field-soft-hyphen', {entries: [null], field: name('Fix\u00adture DN CRL issuer')});

// The CRL's issuer field against the CA's subject when the CA signs it, or another key does (RFC 5280 section 6.3.3).
const fieldSite = (id, {caName, field, own = true, listed = true}) => {
  const caKey = key();
  const ca = keep(`${id}-ca`, certify(1, caName, caKey, caName, caKey, SITE_CA));
  const target = siteTarget(`${id}-target`, caName, caKey, [extension('2.5.29.31', seq(seq(uri(SITE_URI))), false)]);
  const record = keep(`${id}-crl`, siteCrl({issuerName: field, k: own ? caKey : key(),
    entries: [OTHER_ENTRY, ...(listed ? [{serial: 7001, at: BEFORE, reason: 1}] : [])]}));
  siteCase(id, 'site-status', {kind: 'CRL', recordDer: record, targetDer: target, issuerDer: ca, stateAt: SITE_STATE, knownAt: SITE_STATE,
    policy: statusPolicy(ca), admittedReceipt: receiptOf(record)});
};
fieldSite('crl-issuer-field-unassigned-ascii-case-ca-key', {caName: UNASSIGNED_CA, field: UNASSIGNED_UPPER});
fieldSite('crl-issuer-field-unassigned-ascii-case-other-key', {caName: UNASSIGNED_CA, field: UNASSIGNED_UPPER, own: false});
fieldSite('crl-issuer-field-teletex-beside-other-organization-ca-key', {caName: TWO, field: dn(utf8Rdn(ORG, 'Other Org'), teletexRdn(CN, 'Fixture DN CA\u00e9'))});
// The legacy value first: only the later RDN proves the names unequal.
fieldSite('crl-issuer-field-teletex-organization-then-other-name-ca-key', {caName: TWO, field: TELETEX_THEN_OTHER});
// The attributes of one RDN are matched one to one within each type, whatever their order (RFC 5280 section 7.1); each RDN
// is in DER order. U+E000 is prohibited (RFC 3454 table C.3). The CRL does not list the target.
const PRIVATE_USE = '\ue000';
const rdnName = (...atvs) => seq(set(...atvs.map(([type, text]) => seq(oid(type), tlv(0x0c, Buffer.from(text, 'utf8'))))));
const rdnField = (id, field, caName) => fieldSite(id, {caName: rdnName(...caName), field: rdnName(...field), listed: false});
rdnField('crl-issuer-field-rdn-values-in-other-order-ca-key', [[CN, 'A'], [CN, 'b']], [[CN, 'a'], [CN, 'B']]);
rdnField('crl-issuer-field-rdn-values-one-unequal-ca-key', [[CN, 'A'], [CN, 'b']], [[CN, 'a'], [CN, 'C']]);
rdnField('crl-issuer-field-rdn-values-prohibited-pair-ca-key', [[CN, 'a'], [CN, `X${PRIVATE_USE}`]], [[CN, 'A'], [CN, `x${PRIVATE_USE}`]]);
rdnField('crl-issuer-field-rdn-values-prohibited-beside-unequal-ca-key', [[CN, 'A'], [CN, `X${PRIVATE_USE}`]], [[CN, 'b'], [CN, 'c']]);
rdnField('crl-issuer-field-rdn-values-swapped-between-types-ca-key', [[CN, 'a'], [ORG, 'b']], [[CN, 'b'], [ORG, 'a']]);
rdnField('crl-issuer-field-rdn-two-types-values-in-other-order-ca-key', [[CN, 'A'], [CN, 'b'], [ORG, 'X']], [[CN, 'a'], [CN, 'B'], [ORG, 'x']]);
rdnField('crl-issuer-field-rdn-repeated-value-ca-key', [[CN, 'a'], [CN, 'a']], [[CN, 'A'], [CN, 'a']]);
rdnField('crl-issuer-field-rdn-repeated-value-unequal-ca-key', [[CN, 'a'], [CN, 'a']], [[CN, 'a'], [CN, 'b']]);
// A BMPString of odd length and a UniversalString whose length is not a multiple of 4 cannot be converted; a TeletexString
// outside ASCII cannot be compared, but a CRL issuer field byte-identical to the CA's subject is that name.
const oddString = (tag, bytes) => seq(set(seq(oid(CN), tlv(tag, Buffer.from(bytes, 'hex')))));
const TELETEX_ONLY = seq(set(seq(oid(CN), tlv(0x14, Buffer.from('41e9', 'hex')))));
fieldSite('crl-issuer-field-bmp-string-odd-length-ca-key', {caName: BASE, field: oddString(0x1e, '004100'), listed: false});
fieldSite('crl-issuer-field-universal-string-six-octets-ca-key', {caName: BASE, field: oddString(0x1c, '000000410000'), listed: false});
fieldSite('crl-issuer-field-teletex-byte-identical-ca-key', {caName: TELETEX_ONLY, field: Buffer.from(TELETEX_ONLY), listed: false});
fieldSite('crl-issuer-field-teletex-byte-identical-listed-ca-key', {caName: TELETEX_ONLY, field: Buffer.from(TELETEX_ONLY)});
// A pairing that a greedy matcher misses: P (UTF8String U+E000, prohibited) is encoded first and takes A, so only an
// augmenting path frees A for a ("a" and two spaces, equal to A under RFC 4518 section 2.6.1); a against b is unequal.
const taggedName = (...atvs) => seq(set(...atvs.map(([tag, hex]) => seq(oid(CN), tlv(tag, Buffer.from(hex, 'hex'))))));
const P_A = taggedName([0x0c, 'ee8080'], [0x13, '612020']), A_B = taggedName([0x13, '41'], [0x13, '62']);
fieldSite('crl-issuer-field-rdn-prohibited-value-needs-augmenting-path-ca-key', {caName: A_B, field: P_A, listed: false});
fieldSite('crl-issuer-field-rdn-augmenting-path-against-prohibited-subject-ca-key', {caName: P_A, field: A_B, listed: false});

// The CA's nameConstraints (RFC 5280 section 4.2.1.10) against the target's subject and its directoryName alternative names.
const constraintSite = (id, {permitted = null, excluded = null, subject, alternative = []}) => {
  const caKey = key(), constraints = extension('2.5.29.30', seq(...(permitted ? [tlv(0xa0, ...permitted.map(n => seq(tlv(0xa4, n))))] : []),
    ...(excluded ? [tlv(0xa1, ...excluded.map(n => seq(tlv(0xa4, n))))] : [])));
  const ca = keep(`${id}-ca`, certify(1, BASE, caKey, BASE, caKey, [...SITE_CA, constraints]));
  const target = siteTarget(`${id}-target`, BASE, caKey, [extension('2.5.29.31', seq(seq(uri(SITE_URI))), false),
    ...(alternative.length ? [extension('2.5.29.17', seq(...alternative.map(n => tlv(0xa4, n))), false)] : [])], subject);
  const record = keep(`${id}-crl`, siteCrl({issuerName: BASE, k: caKey, entries: [OTHER_ENTRY]}));
  siteCase(id, 'site-status', {kind: 'CRL', recordDer: record, targetDer: target, issuerDer: ca, stateAt: SITE_STATE, knownAt: SITE_STATE,
    policy: statusPolicy(ca), admittedReceipt: receiptOf(record)});
};
const SUBJECT = dn(utf8Rdn(ORG, 'Fixture Org'), utf8Rdn(CN, 'Fixture DN target')), ORG_ONLY = dn(utf8Rdn(ORG, 'Fixture Org'));
const ORG_UNASSIGNED = dn(utf8Rdn(ORG, 'Fixture\u0221 Org'));
constraintSite('permitted-subtree-soft-hyphen', {permitted: [name('Fix\u00adture DN target')], subject: name('Fixture DN target')});
constraintSite('permitted-subtree-rdn-values-in-other-order', {permitted: [rdnName([CN, 'A'], [CN, 'b'])], subject: rdnName([CN, 'a'], [CN, 'B'])});
constraintSite('permitted-subtree-rdn-three-values-in-other-order', {permitted: [rdnName([CN, 'A'], [CN, 'B'], [CN, 'c'])], subject: rdnName([CN, 'a'], [CN, 'b'], [CN, 'C'])});
constraintSite('excluded-subtrees-unassigned-then-equal', {excluded: [ORG_UNASSIGNED, ORG_ONLY], subject: SUBJECT});
constraintSite('excluded-subtree-unassigned', {excluded: [ORG_UNASSIGNED], subject: SUBJECT});
constraintSite('permitted-subtrees-unassigned-then-equal', {permitted: [ORG_UNASSIGNED, ORG_ONLY], subject: SUBJECT});
constraintSite('excluded-subtree-teletex-subject-then-excluded-alternative-name', {excluded: [ORG_ONLY],
  subject: dn(teletexRdn(ORG, 'Fixture Org\u00e9'), utf8Rdn(CN, 'Fixture DN target')), alternative: [dn(utf8Rdn(ORG, 'Fixture Org'), utf8Rdn(CN, 'Fixture DN target alt'))]});

// A delta CRL that releases a hold of its base (RFC 5280 section 5.2.4), the two entries under certificateIssuer names.
const deltaSite = (id, {held, released}) => {
  const caKey = key(), crlKey = key(), crlName = name('Fixture DN CRL issuer'), point = seq(uri(SITE_URI), hex('8401ff'));
  const ca = keep(`${id}-ca`, certify(1, BASE, caKey, BASE, caKey, SITE_CA));
  const crlIssuer = keep(`${id}-crl-issuer`, certify(13, BASE, caKey, crlName, crlKey, [LEAF, keyUsage(0x02, 1)]));
  const target = siteTarget(`${id}-target`, BASE, caKey, [extension('2.5.29.31', seq(seq(uri(SITE_URI), tlv(0xa2, tlv(0xa4, crlName)))), false),
    extension('2.5.29.46', seq(seq(uri(DELTA_URI), tlv(0xa2, tlv(0xa4, crlName)))), false)]);
  const base = keep(`${id}-base`, siteCrl({issuerName: crlName, k: crlKey, more: [extension('2.5.29.28', point)],
    entries: [OTHER_ENTRY, {serial: 7001, at: BEFORE, reason: 6, certIssuer: held}]}));
  const delta = keep(`${id}-delta`, siteCrl({issuerName: crlName, k: crlKey, number: 2, deltaOf: 1, issued: SITE_CRL + 1800, more: [extension('2.5.29.28', point)],
    entries: [{serial: 7001, at: SITE_CRL, reason: 8, certIssuer: released}]}));
  siteCase(id, 'site-status', {kind: 'CRL', recordDer: base, deltaDer: delta, targetDer: target, issuerDer: ca, crlIssuerDer: crlIssuer,
    stateAt: SITE_STATE, knownAt: SITE_STATE, policy: statusPolicy(ca, {deltaDistributionPoint: DELTA_URI, crlIssuerSha256: digestOf(crlIssuer)}),
    admittedReceipt: receiptOf(base), admittedDeltaReceipt: receiptOf(delta)});
};
deltaSite('delta-release-under-soft-hyphen', {held: BASE, released: SOFT_HYPHEN});
deltaSite('delta-hold-under-soft-hyphen', {held: SOFT_HYPHEN, released: BASE});

// A base and its delta across an ordinary CRL key rollover (RFC 5280 sections 5.2.4 and 6.3.3(f)): the base under the CA's old
// key, the delta under the admitted new key, whose certificate subject is the CA's name with a U+00AD in the organizationName.
{
  const id = 'rollover-delta-key-subject-soft-hyphen', caKey = key(), newKey = key(), keyId = sha1(newKey.bits);
  const newName = dn(utf8Rdn(ORG, 'Fix\u00adture Org'), utf8Rdn(CN, 'Fixture DN CA'));
  const ca = keep(`${id}-ca`, certify(1, TWO, caKey, TWO, caKey, SITE_CA));
  const signer = keep(`${id}-crl-signer`, certify(2, TWO, caKey, newName, newKey, [...SITE_CA, extension('2.5.29.14', octets(keyId), false)]));
  const target = siteTarget(`${id}-target`, TWO, caKey, [extension('2.5.29.31', seq(seq(uri(SITE_URI))), false),
    extension('2.5.29.46', seq(seq(uri(DELTA_URI))), false)]);
  const base = keep(`${id}-base`, siteCrl({issuerName: TWO, k: caKey, entries: [OTHER_ENTRY]}));
  const delta = keep(`${id}-delta`, siteCrl({issuerName: newName, k: newKey, number: 2, deltaOf: 1, issued: SITE_CRL + 1800,
    more: [extension('2.5.29.35', seq(tlv(0x80, keyId)), false)], entries: [{serial: 7001, at: BEFORE, reason: 1}]}));
  siteCase(id, 'site-status', {kind: 'CRL', recordDer: base, deltaDer: delta, targetDer: target, issuerDer: ca, crlSignerDer: signer,
    stateAt: SITE_STATE, knownAt: SITE_STATE, policy: statusPolicy(ca, {deltaDistributionPoint: DELTA_URI, crlSignerSha256: digestOf(signer)}),
    admittedReceipt: receiptOf(base), admittedDeltaReceipt: receiptOf(delta)});
}

// OCSP (RFC 6960): a GOOD response about the target, signed by signer (ResponderID byKey), carrying certificates.
const RESPONDER = [LEAF, SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false), extension('2.5.29.31', seq(seq(uri(RESPONDER_URI))), false)];
const goodResponse = ({caName, caKey, signer, carried = []}) => {
  const certId = seq(SHA256, octets(sha256(caName)), octets(sha256(caKey.bits)), integer(7001));
  const data = seq(tlv(0xa2, octets(sha1(signer.bits))), time(T), seq(seq(certId, hex('8000'), time(T), tlv(0xa0, time(T + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(seq(data, ALGORITHM, bits(sign(null, data, signer.privateKey)),
    ...(carried.length ? [tlv(0xa0, seq(...carried))] : []))))));
};
// The CA's new key signs the response itself; its certificate's subject is written another way (RFC 6960 section 4.2.2.2).
{
  const id = 'ocsp-signer-subject-soft-hyphen', caKey = key(), newKey = key();
  const ca = keep(`${id}-ca`, certify(1, BASE, caKey, BASE, caKey, SITE_CA));
  const signer = keep(`${id}-signer`, certify(12, BASE, caKey, SOFT_HYPHEN, newKey, SITE_CA));
  const target = siteTarget(`${id}-target`, BASE, caKey, []);
  const record = keep(`${id}-ocsp`, goodResponse({caName: BASE, caKey, signer: newKey}));
  siteCase(id, 'site-status', {kind: 'OCSP', recordDer: record, targetDer: target, issuerDer: ca, ocspSignerDer: signer, stateAt: SITE_STATE, knownAt: SITE_STATE,
    policy: {issuerSha256: digestOf(ca), sourceId: SOURCE, compromiseMode: 'revocation-time-only', ocspSignerSha256: digestOf(signer)}, admittedReceipt: receiptOf(record)});
}
// A delegated responder (serial 24) and another certificate of its key (serial 25), which the responder's CRL lists
// keyCompromise; the second certificate's issuer field is written another way, and it is given or carried.
const sameKeySite = (id, {caName, issuerField, own = true, carried = false, listed = true}) => {
  const caKey = key(), responderKey = key(), responderName = name('Fixture DN responder');
  const ca = keep(`${id}-ca`, certify(1, caName, caKey, caName, caKey, SITE_CA));
  const target = siteTarget(`${id}-target`, caName, caKey, []);
  const responderBytes = certify(24, caName, caKey, responderName, responderKey, RESPONDER);
  const responder = keep(`${id}-responder`, responderBytes);
  const sameKeyBytes = certify(25, issuerField, own ? caKey : key(), responderName, responderKey, RESPONDER);
  const sameKey = keep(`${id}-same-key`, sameKeyBytes);
  const record = keep(`${id}-ocsp`, goodResponse({caName, caKey, signer: responderKey, carried: carried ? [responderBytes, sameKeyBytes] : [responderBytes]}));
  const responderCrl = keep(`${id}-responder-crl`, siteCrl({issuerName: caName, k: caKey, entries: [OTHER_ENTRY, ...(listed ? [{serial: 25, at: BEFORE, reason: 1}] : [])]}));
  siteCase(id, 'site-status', {kind: 'OCSP', recordDer: record, targetDer: target, issuerDer: ca, responderDer: responder, responderCrlDer: responderCrl,
    ...(carried ? {} : {responderKeyCertificates: [sameKey]}), stateAt: SITE_STATE, knownAt: SITE_STATE,
    policy: {issuerSha256: digestOf(ca), sourceId: SOURCE, compromiseMode: 'use-invalidity-date', responderCrlSha256: digestOf(responderCrl),
      responderCrlDistributionPoint: RESPONDER_URI}, admittedReceipt: receiptOf(record)});
};
for (const carried of [false, true]) {
  const how = carried ? 'carried' : 'given';
  sameKeySite(`same-key-issuer-unassigned-ascii-case-ca-key-${how}`, {caName: UNASSIGNED_CA, issuerField: UNASSIGNED_UPPER, carried});
  sameKeySite(`same-key-issuer-unassigned-ascii-case-other-key-${how}`, {caName: UNASSIGNED_CA, issuerField: UNASSIGNED_UPPER, own: false, carried});
  sameKeySite(`same-key-issuer-teletex-beside-other-organization-${how}`, {caName: TWO, issuerField: dn(utf8Rdn(ORG, 'Other Org'), teletexRdn(CN, 'Fixture DN CA\u00e9')), carried});
  sameKeySite(`same-key-issuer-teletex-one-name-against-two-${how}`, {caName: TWO, issuerField: TELETEX, carried});
  sameKeySite(`same-key-issuer-teletex-organization-then-other-name-${how}`, {caName: TWO, issuerField: TELETEX_THEN_OTHER, carried});
}
// The other certificate's issuer byte-identical to a CA subject that cannot be compared.
sameKeySite('same-key-issuer-teletex-byte-identical-given', {caName: TELETEX_ONLY, issuerField: Buffer.from(TELETEX_ONLY)});
sameKeySite('same-key-issuer-teletex-byte-identical-unlisted-given', {caName: TELETEX_ONLY, issuerField: Buffer.from(TELETEX_ONLY), listed: false});

// The archive TSA status step: a TSA of a CA, with CRLs and OCSP responses about it, for one timestamp two days after LATER.
const tsaSite = (id, {caName = BASE, caExtensions = [], tsaSubject = name('Fixture DN TSA')} = {}) => {
  const caKey = key(), caBytes = certify(1, caName, caKey, caName, caKey, [...SITE_CA, ...caExtensions]);
  const tsa = keep(`${id}-tsa`, certify(4101, caName, caKey, tsaSubject, key(), [LEAF, SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))]));
  return {caName, caKey, issuer: keep(`${id}-tsa-ca`, caBytes), tsa, serial: 4101};
};
const archiveCase = (id, s, crls, ocsps = []) => siteCase(id, 'site-archive', {admitted: [{tsaDer: s.tsa, issuerDer: s.issuer}], crls, ocsps,
  stamps: [{tsa: 0, lower: LATER + 2 * DAY, upper: LATER + 2 * DAY + 2}]});
for (const [id, caName, field, listed] of [['archive-crl-issuer-field-unassigned-ascii-case', UNASSIGNED_CA, UNASSIGNED_UPPER, true],
  ['archive-crl-issuer-field-unassigned-ascii-case-unlisted', UNASSIGNED_CA, UNASSIGNED_UPPER, false], ['archive-crl-issuer-field-joined-words', BASE, JOINED, true]]) {
  const s = tsaSite(id, {caName});
  archiveCase(id, s, [keep(`${id}-crl`, siteCrl({issuerName: field, k: s.caKey, issued: LATER, entries: [{serial: 9999, at: T - DAY, reason: 0},
    ...(listed ? [{serial: s.serial, at: T + DAY, reason: 1}] : [])]}))]);
}
{
  const id = 'archive-certificate-issuer-joined-words', s = tsaSite(id);
  archiveCase(id, s, [keep(`${id}-crl`, siteCrl({issuerName: BASE, k: s.caKey, issued: LATER, entries: [{serial: 9999, at: T - DAY, reason: 0},
    {serial: s.serial, at: T + DAY, reason: 1, certIssuer: JOINED}]}))]);
}
// A delegated responder of the TSA's CA, carried by a response about the TSA: A (O=Fixture Org) under the CA's nameConstraints,
// B (CN only) outside them; both with id-pkix-ocsp-nocheck unless the CA's CRL decides their status.
const constraints = ({permitted = null, excluded = null}) => extension('2.5.29.30', seq(...(permitted ? [tlv(0xa0, ...permitted.map(n => seq(tlv(0xa4, n))))] : []),
  ...(excluded ? [tlv(0xa1, ...excluded.map(n => seq(tlv(0xa4, n))))] : [])));
const ORG_TELETEX = dn(teletexRdn(ORG, 'Fixture Org\u00e9'));
const delegateSite = (id, {limits = null, signing = true, nocheck = true, carry = ['A'], status = 'REVOKED', broken = false, crls = () => [], tsaOrg = false}) => {
  const s = tsaSite(id, {caName: TWO, caExtensions: limits ? [constraints(limits)] : [],
    tsaSubject: tsaOrg ? dn(utf8Rdn(ORG, 'TSA Org'), utf8Rdn(CN, 'Fixture DN TSA')) : name('Fixture DN TSA')});
  const responderKey = key(), use = withSigning => [LEAF, SIGNS, ...(withSigning ? [extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false)] : []),
    ...(nocheck ? [extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false)] : [extension('2.5.29.31', seq(seq(uri(RESPONDER_URI))), false)])];
  const delegates = {A: certify(31, TWO, s.caKey, dn(utf8Rdn(ORG, 'Fixture Org'), utf8Rdn(CN, 'Fixture DN responder')), responderKey, use(signing)),
    B: certify(32, TWO, s.caKey, name('Fixture DN responder B'), responderKey, use(true))};
  const certId = seq(SHA256, octets(sha256(TWO)), octets(sha256(s.caKey.bits)), integer(s.serial));
  const said = status === 'GOOD' ? hex('8000') : tlv(0xa1, cat(time(T + DAY), tlv(0xa0, enumerated(1))));
  const data = seq(tlv(0xa2, octets(sha1(responderKey.bits))), time(PRODUCED), seq(seq(certId, said, time(PRODUCED), tlv(0xa0, time(PRODUCED + WEEK)))));
  const signature = sign(null, data, responderKey.privateKey);
  if (broken) signature[0] ^= 0x01;
  const response = keep(`${id}-ocsp`, seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(seq(data, ALGORITHM, bits(signature),
    tlv(0xa0, seq(...carry.map(x => delegates[x])))))))));
  archiveCase(id, s, crls(s).map((bytes, i) => keep(`${id}-crl-${i + 1}`, bytes)), [response]);
};
delegateSite('archive-delegate-excluded-unassigned', {limits: {excluded: [ORG_UNASSIGNED]}});
delegateSite('archive-delegate-excluded-teletex', {limits: {excluded: [ORG_TELETEX]}});
delegateSite('archive-delegate-excluded-unassigned-carried-with-another', {limits: {excluded: [ORG_UNASSIGNED]}, carry: ['A', 'B']});
delegateSite('archive-delegate-excluded-unassigned-carried-after-another', {limits: {excluded: [ORG_UNASSIGNED]}, carry: ['B', 'A']});
delegateSite('archive-delegate-excluded-unassigned-carried-with-another-good', {limits: {excluded: [ORG_UNASSIGNED]}, carry: ['A', 'B'], status: 'GOOD'});
delegateSite('archive-delegate-excluded-unassigned-without-ocsp-signing', {limits: {excluded: [ORG_UNASSIGNED]}, signing: false});
delegateSite('archive-delegate-excluded-unassigned-signature-broken', {limits: {excluded: [ORG_UNASSIGNED]}, broken: true});
delegateSite('archive-delegate-excluded-unassigned-good', {limits: {excluded: [ORG_UNASSIGNED]}, status: 'GOOD'});
delegateSite('archive-delegate-permitted-unassigned', {limits: {permitted: [ORG_UNASSIGNED, dn(utf8Rdn(ORG, 'TSA Org'))]}, tsaOrg: true});
delegateSite('archive-delegate-own-crl-issuer-field-unassigned', {nocheck: false, crls: s => [siteCrl({issuerName: dn(utf8Rdn(ORG, 'Fixture\u0221 Org'),
  utf8Rdn(CN, 'Fixture DN CA')), k: s.caKey, issued: LATER + 7200, entries: [{serial: 9999, at: T - DAY, reason: 0}]})]});

// The status history (profile section P2.1): a GOOD CRL under the CA's key at T + 1 hour, then a second CRL at T + 1 day (second
// gives its issuer field, key and statements); with rollover the second is signed by the CA's admitted new CRL key. Monitored
// heads with ML-DSA-87 log and monitor keys.
const logKey = key(), monitorKey = key(), logId = 'name-preparation-log', monitorId = 'name-preparation-monitor', HEAD = T + DAY + 600;
const historySite = (id, second, rollover = false) => {
  const caKey = key(), newKey = key();
  const ca = keep(`${id}-ca`, certify(1, BASE, caKey, BASE, caKey, SITE_CA));
  const signer = rollover ? keep(`${id}-signer`, certify(2, BASE, caKey, BASE, newKey, SITE_CA)) : null;
  const target = siteTarget(`${id}-target`, BASE, caKey, [extension('2.5.29.31', seq(seq(uri(SITE_URI))), false)]);
  const entries = [siteCrl({issuerName: BASE, k: caKey, entries: [{serial: 9999, at: T - DAY, reason: 4}]}),
    siteCrl({number: 2, issued: T + DAY, ...second({caKey, newKey})})];
  const leaves = entries.map(e => sha256(hex('00'), e));
  const signedValue = (part, domain, value, k) => {
    const raw = Buffer.from(JSON.stringify(value), 'utf8');
    return {raw: keep(`${id}-${part}`, raw), signature: keep(`${id}-${part}-signature`, sign(null, cat(Buffer.from(domain, 'ascii'), raw), k.privateKey))};
  };
  const head = signedValue('head', 'MTC-DV-PUBLICATION-HEAD-v1\0', {version: 1, logId, treeSize: 2, rootSha256: sha256(hex('01'), ...leaves).toString('hex'), issuedAt: HEAD}, logKey);
  const monitor = signedValue('monitor', 'MTC-DV-PUBLICATION-MONITOR-v1\0', {version: 1, monitorId, logId,
    headSha256: sha256(siteObjects[`site-${id}-head`]).toString('hex'), observedAt: HEAD + 30}, monitorKey);
  siteCase(id, 'site-history', {targetDer: target, issuerDer: ca, ...(signer ? {crlSignerDer: signer} : {}), evaluatedAt: HEAD + 3600,
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'target:name-preparation', scope: 'issuer:name-preparation', kind: 'CRL',
      issuerSha256: digestOf(ca), sourceId: SOURCE, compromiseMode: 'revocation-time-only', crlDistributionPoint: SITE_URI, ...(signer ? {crlSignerSha256: digestOf(signer)} : {})},
    publicationPolicy: {logId, monitorId, logPublicKeySpkiBase64: logKey.spki.toString('base64'), monitorPublicKeySpkiBase64: monitorKey.spki.toString('base64')},
    premises: {sourceRoster: [SOURCE], rosterComplete: true, noBypass: true, publicationDeadlineSeconds: 60, headObservedAt: HEAD + 30},
    resolutionHead: {entries: entries.map((bytes, i) => keep(`${id}-crl-${i + 1}`, bytes)), head, monitor, anchor: {treeSize: 0, rootSha256: sha256().toString('hex')},
      proof: keep(`${id}-proof`, Buffer.alloc(0))}});
};
historySite('history-rollover-crl-issuer-field-unassigned', ({newKey}) => ({issuerName: UNASSIGNED, k: newKey,
  entries: [{serial: 9999, at: T - DAY, reason: 4}, {serial: 7001, at: T + DAY - 300, reason: 1}]}), true);
// A revokedGroups hit with invalidityDate 5 minutes before the second CRL beside an uncomparable group without one, or with
// one a minute before it: no ALLOW may follow the GOOD CRL over a time the uncomparable group may cover.
const groupOf = (issuer, invalidity) => seq(tlv(0xa0, tlv(0xa4, issuer)), tlv(0xa1, enumerated(1)),
  ...(invalidity === null ? [] : [tlv(0x82, Buffer.from(stampText(invalidity)))]), tlv(0xa3, seq(tlv(0x80, hex('1b59')), tlv(0x81, hex('1b5a')))));
for (const [form, neighbour] of [['unassigned', UNASSIGNED], ['teletex', TELETEX]])
  for (const [when, invalidity] of [['undated', null], ['dated-after-the-hit', T + DAY - 60]])
    historySite(`history-groups-hit-beside-${form}-group-${when}`, ({caKey}) => ({issuerName: BASE, k: caKey, entries: [{serial: 9999, at: T - DAY, reason: 4}],
      more: [extension('2.5.29.59', seq(groupOf(neighbour, invalidity), groupOf(BASE, T + DAY - 300)), false)]}));

const objects = {target, ca, ordinary, 'ordinary-ca': ordinaryCa, 'retirement-covered': retirementCovered, 'retirement-token': retirementToken, ...Object.fromEntries(Object.entries(tsas).flatMap(([id, a]) => [[`${id}-tsa`, a.tsa], [`${id}-tsa-ca`, a.issuer]])),
  'cades-document': cadesDocument, 'cades-before-crls': cat(integer(1), set(SHA512), seq(DATA), tlv(0xa0, ...[...certificates].sort(Buffer.compare))), 'cades-signer-infos-lt': signerInfos([]),
  'cades-signer-infos-lta': signerInfos([archive]), 'jades-lt': jws(etsiU), 'jades-lta': jws([...withGood, jadesArchive]), 'pades-signed': signedPdf, 'pades-lta': archivedPdf, ...records, ...siteObjects};
// The cases: each CRL id without its crl- prefix. document: B-LT with the CRL; later: B-LTA with the CRL as a later record;
// status: the MTC status entry at the evaluation time, or at stateMinutes; negative: its negative reading (mtcStatusForDocument
// with negativeEvidence); shards: the ordinary status entry over two reason-partitioned CRLs.
const crlIds = Object.keys(specs).filter(id => id !== 'good' && !id.startsWith('part-'));
const cases = [...crlIds.flatMap(id => [{id: `document-${id}`, kind: 'document', crl: id}, {id: `later-${id}`, kind: 'later', crl: id},
    {id: `status-${id}`, kind: 'status', crl: id}]),
  ...['entry-superseded-60-groups-superseded-65-incomparable-issuer', 'entry-superseded-60-groups-superseded-10-incomparable-issuer',
    'groups-key-compromise-60-superseded-undated-incomparable-issuer', 'to-be-key-compromise-60-superseded-10-incomparable-issuer',
    'groups-key-compromise-undated-superseded-undated-incomparable-issuer']
    .flatMap(id => [{id: `status-at-30-${id}`, kind: 'status', crl: id, stateMinutes: 30}, {id: `negative-${id}`, kind: 'negative', crl: id}]),
  ...[['compromise-key-compromise-5', 'rest-to-be-superseded-60-incomparable-issuer'], ['rest-superseded-5', 'compromise-to-be-superseded-60-incomparable-issuer'],
    ['compromise-key-compromise-5', 'rest-groups-superseded-10-incomparable-issuer'], ['rest-superseded-5', 'compromise-groups-superseded-10-incomparable-issuer'],
    ['compromise-key-compromise-5', 'rest-silent'], ['rest-superseded-5', 'compromise-silent']]
    .map(([first, second]) => ({id: `shards-${first}-beside-${second}`, kind: 'shards', crls: [first, second]})),
  // archive: the archive TSA status step for one timestamp at 40; retirement: TSA retirement of the token at 50.
  ...Object.keys(records).filter(id => id.startsWith('crl-tsa-')).flatMap(id => [{id: `archive-${id.slice(8)}`, kind: 'archive', crl: id.slice(4)},
    {id: `retirement-${id.slice(8)}`, kind: 'retirement', crl: id.slice(4)}]), ...siteCases];
const corpus = {format: FORMAT, sourceId: 'name-preparation-source', policyOid: POLICY,
  crlDistributionPoint: URI, times: {signatureTimestamp: T, upperBoundMinutes: UPPER, evaluatedMinutes: EVALUATED, archiveStampMinutes: UPPER + 10, retirementMinutes: 50}, mtcPolicy,
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, {bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')}])),
  cases};
const actual = new Map(results(corpus).map(({id, actual: value}) => [id, value]));
for (const c of cases) c.expected = actual.get(c.id);
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
