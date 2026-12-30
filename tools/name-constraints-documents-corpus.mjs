// Writes vectors/raw-name-constraints-documents.json: CAdES, PAdES and JAdES documents of one signer whose link to the MTC CA has a name
// constraints fault (RFC 5280 section 4.2.1.10), for the long-term values (profile sections P6.2 and P6.5). Four links share one CA
// key and one signer key: clean; sevenBit, an octet above 0x7f in an excluded dNSName base; newForm, a dNSName with a trailing dot; and
// existingForm, a subject with a TeletexString under an excluded directoryName. Each has a B-LT document whose status records no
// signature covers, so the test puts them in, and a B-LTA document with a response of the responder that the caller names, to
// which the test adds later records. Further rows have a clean signer and a name constraints fault of the link between a TSA and its CA,
// or between the archive TSA's CA and a delegated responder. Times are minutes from the signature timestamp, whose upper bound is minute 30.
// Every signature is ML-DSA-44. Every key is generated in memory and discarded; only public certificates, documents and
// records are written. The corpus is generated once and frozen.
// Usage: node tools/name-constraints-documents-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const OUTPUT = process.argv[2] ?? new URL('../vectors/raw-name-constraints-documents.json', import.meta.url);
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
const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), base64: bytes.toString('base64')});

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

// Certificates
const VERSION = tlv(0xa0, integer(2));
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions) => signed(seq(VERSION, integer(serial), ALGORITHM, issuer,
  VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);

// The certificates. A standalone MTC certificate is cosigned as its own one-entry subtree.
const FIRST = 1n << 48n, LAST = FIRST + 255n, CA_ID = hex('81fd5919'), ARC = 'oid/1.3.6.1.4.1.32473.25';
const CRL_URI = 'https://status.example.test/name-constraints-documents.crl';
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), signerKey = key(), responderKey = key(), otherKey = key();
const superiorName = name('Name constraints documents superior'), signerName = name('Name constraints document signer');
const responderName = name('Name constraints documents OCSP responder'), otherName = name('Name constraints documents second OCSP responder');
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67')), cosigner = Buffer.from(ARC), origin = Buffer.from(`${ARC}.0.1`);
const mtc = (serial, subject, k, extensions) => {
  const index = Number(serial - FIRST), fields = tlv(0xa3, seq(...extensions));
  const leaf = sha256(hex('00'), hex('00000001'), VERSION, caName, VALIDITY, subject, ALGORITHM, octets(sha256(k.spki)), fields);
  const subtree = cat(Buffer.from('subtree/v1\n\0', 'ascii'), Buffer.from([cosigner.length]), cosigner, uint(0, 8),
    Buffer.from([origin.length]), origin, uint(index, 8), uint(index + 1, 8), leaf);
  const signature = sign(null, subtree, caKey.privateKey), row = cat(Buffer.from([CA_ID.length]), CA_ID, uint(signature.length, 2), signature);
  return seq(seq(VERSION, integer(serial), MTC_PROOF, caName, VALIDITY, subject, k.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(index, 6), uint(index + 1, 6), uint(0, 2), uint(row.length, 3), row)));
};
const point = tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(CRL_URI, 'ascii'))));
const responderExtensions = [keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false),
  extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false)];
const responder = mtc(FIRST + 1n, responderName, responderKey, responderExtensions);
// A responder that no caller names; its response carries its certificate.
const other = mtc(FIRST + 2n, otherName, otherKey, responderExtensions);
const policy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(FIRST), maxSerial: String(LAST),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};
// The links: the excluded base of the CA certificate, and the subject and the dNSName of the signer.
const dns = text => tlv(0x82, Buffer.from(text, 'latin1'));
const LINKS = {
  clean: {base: dns('example.com')},
  sevenBit: {base: dns('exa\x80mple.com')},
  newForm: {base: dns('example.com'), dnsName: 'www.example.org.'},
  existingForm: {base: tlv(0xa4, name('Another subject')), subject: seq(set(seq(oid('2.5.4.3'), tlv(0x14, Buffer.from('Sign\xe9', 'latin1')))))}
};
const links = Object.fromEntries(Object.entries(LINKS).map(([id, {base, dnsName, subject = signerName}], i) => [id, {
  ca: certify(2 + i, superiorName, superiorKey, caName, caKey, [...CA, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(FIRST), integer(LAST))),
    extension('2.5.29.30', seq(tlv(0xa1, seq(base))))]),
  target: mtc(FIRST, subject, signerKey, [keyUsage(0x80, 7), extension('2.5.29.31', seq(seq(point)), false),
    ...(dnsName ? [extension('2.5.29.17', seq(dns(dnsName)), false)] : [])])}]));

// Two TSAs, each under its own CA: one for the signature timestamp, one for the archive timestamp.
const POLICY = '1.3.6.1.4.1.55555.3161.38';
const authority = (label, serial, accuracy) => {
  const issuerKey = key(), own = key(), issuerName = name(`Name constraints documents ${label} TSA CA`);
  return {serial, accuracy, issuerKey, issuerName, own, issuer: certify(1, issuerName, issuerKey, issuerName, issuerKey, CA),
    tsa: certify(serial, issuerName, issuerKey, name(`Name constraints documents ${label} TSA`), own, [extension('2.5.29.19', seq()),
      keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))])};
};
const tsas = {signature: authority('signature', 3801, 1800), archive: authority('archive', 3802, 1)};
// Further certificates of the two TSA CAs, over the same key: with an excluded base that no name of the TSA meets (plain), with an
// octet above 0x7f in it (sevenBit), and with a trailing dot (newForm).
const TSA_BASES = {plain: dns('example.com'), sevenBit: dns('exa\x80mple.com'), newForm: dns('example.com.')};
for (const a of Object.values(tsas)) a.issuers = Object.fromEntries(Object.entries(TSA_BASES).map(([id, base], i) =>
  [id, certify(2 + i, a.issuerName, a.issuerKey, a.issuerName, a.issuerKey, [...CA, extension('2.5.29.30', seq(tlv(0xa1, seq(base))))])]));
let tokenSerial = 1;
const token = (id, covered, genTime, imprint, unsigned = []) => {
  const a = tsas[id], [imprintOf, imprintAlgorithm] = hash[imprint];
  const info = seq(integer(1), oid(POLICY), seq(imprintAlgorithm, octets(imprintOf(covered))), integer(tokenSerial++), time(genTime), seq(integer(a.accuracy)));
  const attributes = set(seq(OID.contentType, set(OID.tstInfo)), seq(OID.messageDigest, set(octets(sha512(info)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(a.tsa))))))));
  const signerInfo = seq(integer(1), seq(a.issuerName, integer(a.serial)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, a.own.privateKey)), ...(unsigned.length ? [tlv(0xa1, ...unsigned)] : []));
  return seq(OID.signedData, tlv(0xa0, seq(integer(3), set(hash.sha512[1]), seq(OID.tstInfo, tlv(0xa0, octets(info))), tlv(0xa0, a.tsa), set(signerInfo))));
};

// Status records of the CA and of the two responders. Times are minutes from the signature timestamp.
const T = 1796000000, WEEK = 7 * 86400, ARCHIVED = 90, EVALUATED = 1440;
const at = minutes => T + 60 * minutes;
const reasonCode = reason => tlv(0x0a, Buffer.from([reason])), SUPERSEDED = 4, HOLD = 6;
const crl = (issued, number, {entry, toBeRevoked, scope} = {}) => signed(seq(integer(1), ALGORITHM, caName, time(at(issued)), time(at(issued) + WEEK),
  ...(entry ? [seq(seq(integer(FIRST), time(at(entry[0])), seq(extension('2.5.29.21', reasonCode(entry[1]), false))))] : []),
  tlv(0xa0, seq(extension('2.5.29.20', integer(number), false), ...(scope ? [extension('2.5.29.28', seq(point, scope))] : []),
    ...(toBeRevoked === undefined ? [] : [extension('2.5.29.58', seq(seq(tlv(0xa1, reasonCode(SUPERSEDED)), time(at(toBeRevoked)), tlv(0xa0, integer(FIRST)))), false)])))), caKey);
const ocsp = (issued, status, by, signer, certs = [], about = {issuerName: caName, issuerKey: caKey, serial: FIRST}) => {
  const certId = seq(hash.sha256[1], octets(sha256(about.issuerName)), octets(sha256(about.issuerKey.bits)), integer(about.serial));
  const data = seq(tlv(0xa1, by), time(at(issued)), seq(seq(certId, status, time(at(issued)), tlv(0xa0, time(at(issued) + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(seq(data, ALGORITHM, bits(sign(null, data, signer.privateKey)),
    ...(certs.length ? [tlv(0xa0, seq(...certs))] : []))))));
};
const GOOD = hex('8000'), revoked = minutes => tlv(0xa1, time(at(minutes)), tlv(0xa0, reasonCode(SUPERSEDED)));
const crls = {
  good: crl(0, 1), 'good-20': crl(20, 2), 'good-before-timestamp': crl(-120, 1),
  'revoked-15': crl(20, 2, {entry: [15, SUPERSEDED]}), 'revoked-60': crl(0, 1, {toBeRevoked: 60}), 'hold-15': crl(20, 2, {entry: [15, HOLD]}),
  // onlyContainsUserCerts written as a BOOLEAN FALSE, which DER omits: a form fault of the record, not of the signer.
  'revoked-60-scope-form': crl(0, 1, {toBeRevoked: 60, scope: hex('810100')}),
  'good-scope-form': crl(0, 1, {scope: hex('810100')}),
  // A critical extension this profile does not support.
  'good-critical-extension': signed(seq(integer(1), ALGORITHM, caName, time(at(0)), time(at(0) + WEEK), tlv(0xa0, seq(extension('1.3.6.1.4.1.32473.99', hex('0500'))))), caKey)
};
const ocsps = {'responder-good': ocsp(0, GOOD, responderName, responderKey), 'responder-revoked-60': ocsp(70, revoked(60), responderName, responderKey),
  'other-responder-good': ocsp(20, GOOD, otherName, otherKey, [other])};
// CRLs of the archive TSA's CA, about that TSA.
const tsaCrl = (entry, extensions = []) => signed(seq(integer(1), ALGORITHM, tsas.archive.issuerName, time(at(100)), time(at(100) + WEEK),
  ...(entry ? [seq(seq(integer(tsas.archive.serial), time(at(entry[0])), seq(extension('2.5.29.21', reasonCode(entry[1]), false))))] : []),
  ...(extensions.length ? [tlv(0xa0, seq(...extensions))] : [])), tsas.archive.issuerKey);
Object.assign(crls, {'archive-tsa-revoked-40': tsaCrl([40, SUPERSEDED]), 'archive-tsa-hold-40': tsaCrl([40, HOLD]),
  // orderedList: an unsupported scope form.
  'archive-tsa-scope': tsaCrl(null, [extension('2.5.29.44', seq())])});
// Responses about that TSA by a delegated responder of its CA: with a clean name, an octet above 0x7f in a dNSName, or a dNSName with
// a trailing dot. They are read under the CA certificate whose excluded base is example.com.
const archiveOcsps = {};
for (const [i, [id, dnsName]] of Object.entries({clean: 'www.example.org', sevenBit: 'w\x80w.example.org', newForm: 'www.example.org.'}).entries()) {
  const own = key(), by = name(`Name constraints documents archive OCSP responder ${id}`), {issuerName, issuerKey} = tsas.archive;
  const certificate = certify(3810 + i, issuerName, issuerKey, by, own, [extension('2.5.29.19', seq()), ...responderExtensions,
    extension('2.5.29.17', seq(dns(dnsName)), false)]);
  archiveOcsps[`archive-delegate-${id}-good`] = ocsp(100, GOOD, by, own, [certificate], tsas.archive);
  archiveOcsps[`archive-delegate-${id}-revoked-40`] = ocsp(100, revoked(40), by, own, [certificate], tsas.archive);
}
const T1 = [tsas.signature.tsa, tsas.signature.issuer];

// CMS signature over a detached document; the signature timestamp has a SHA-256 imprint.
const member = response => tlv(0xa1, OID.riOcsp, response);
const cms = ({signer, certs}, content, {records: carried = [], crls: lists = [], extra = [], only = false}, reuse) => {
  const attributes = set(seq(OID.contentType, set(OID.data)), seq(OID.messageDigest, set(octets(sha512(content)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(signer))))))));
  const s = reuse ?? (() => {
    const signature = sign(null, attributes, signerKey.privateKey), value = token('signature', signature, T, 'sha256');
    return {signature, value, stamp: seq(OID.signatureTimeStamp, set(value))};
  })();
  const fields = [integer(1), seq(caName, integer(FIRST)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM, octets(s.signature)];
  const members = [...lists, ...carried.map(member)].sort(Buffer.compare);
  const bytes = seq(OID.signedData, tlv(0xa0, seq(integer(members.some(m => m[0] === 0xa1) ? 5 : 1), set(hash.sha512[1]), seq(OID.data),
    tlv(0xa0, ...(only ? [signer] : [...certs]).sort(Buffer.compare)), ...(members.length ? [tlv(0xa1, ...members)] : []),
    set(seq(...fields, tlv(0xa1, ...[s.stamp, ...extra].sort(Buffer.compare)))))));
  return {...s, bytes, fields};
};

// CAdES: EN 319 122-1 clause 5.5.3, archive-time-stamp-v3 with ats-hash-index-v3. The B-LT document has no crls field.
const cadesDocument = Buffer.from('CertConcord synthetic CAdES document of a signer under name constraints\n', 'utf8');
const cades = (direct, delegated, response) => {
  const lt = cms(delegated, cadesDocument, {records: [response]}), over = value => octets(sha512(value));
  const index = seq(hash.sha512[1], seq(...[...delegated.certs].sort(Buffer.compare).map(over)), seq(over(member(response))),
    seq(octets(sha512(OID.signatureTimeStamp, lt.value))));
  const covered = cat(OID.data, sha512(cadesDocument), ...lt.fields, index);
  const archive = seq(OID.archiveTimeStampV3, set(token('archive', covered, at(ARCHIVED), 'sha512', [seq(OID.hashIndexV3, set(index))])));
  // CAdES-E-ERS: the external-evidence-records attribute over the ContentInfo without it and the document (RFC 4998). own: CRLs in
  // the cryptoInfos of the record.
  const ers = (list, own = []) => {
    const leaves = [sha256(cms(direct, cadesDocument, {crls: list}, lt).bytes), sha256(cadesDocument)].sort(Buffer.compare);
    const stamp = seq(tlv(0xa2, seq(...leaves.map(octets))), token('archive', cat(...leaves), at(ARCHIVED), 'sha256'));
    const record = seq(oid('1.2.840.113549.1.9.16.2.50'), set(seq(integer(1), seq(hash.sha256[1]),
      ...(own.length ? [tlv(0xa0, seq(oid('1.2.840.113549.1.9.16.2.24'), set(seq(tlv(0xa0, seq(...own))))))] : []), seq(seq(stamp)))));
    return cms(direct, cadesDocument, {crls: list, extra: [record]}, lt).bytes;
  };
  return {ers, lt: cms(direct, cadesDocument, {}, lt).bytes, lta: cms(delegated, cadesDocument, {records: [response], extra: [archive]}, lt).bytes};
};

// JAdES: ETSI TS 119 182-1, ML-DSA per RFC 9964.
const jades = (direct, delegated, response, stampCerts = T1) => {
  const encode = object => Buffer.from(JSON.stringify(object)).toString('base64url'), b64 = bytes => bytes.toString('base64');
  const values = list => list.map(c => ({x509Cert: b64(c)}));
  const protectedHeader = encode({alg: 'ML-DSA-44', 'x5t#S256': sha256(direct.signer).toString('base64url'), x5c: [b64(direct.signer)], iat: T - 60});
  const payload = Buffer.from('CertConcord synthetic JAdES document of a signer under name constraints\n', 'utf8').toString('base64url');
  const signature = sign(null, Buffer.from(`${protectedHeader}.${payload}`, 'ascii'), signerKey.privateKey).toString('base64url');
  const stamp = (id, covered, at, imprint) => ({tstTokens: [{val: b64(token(id, Buffer.from(covered, 'ascii'), at, imprint))}]});
  const stamped = [encode({sigTst: stamp('signature', signature, T, 'sha256')}), encode({tstVD: {xVals: values(stampCerts)}})];
  const path = ({signer, certs}) => encode({xVals: values(certs.filter(c => c !== signer && !stampCerts.includes(c)))});
  const jws = etsiU => Buffer.from(JSON.stringify({payload, protected: protectedHeader, header: {etsiU}, signature}), 'utf8');
  const covered = [...stamped, path(delegated), encode({rVals: {ocspVals: [b64(response)]}})];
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
const pades = (direct, delegated, response) => {
  const signature = content => cms(direct, content, {only: true}).bytes;
  const room = reserved(signature(Buffer.alloc(0)).length);
  let out = append(Buffer.from('%PDF-1.7\n%\xe2\xe3\xcf\xd3\n', 'latin1'), [[1, catalog('4 0 R')], [2, '<</Type/Pages/Kids[3 0 R]/Count 1>>'],
    [3, page('4 0 R')], [4, widget('Signature1', 5)],
    [5, `<</Type/Sig/Filter/Adobe.PPKLite/SubFilter/ETSI.CAdES.detached/M(D:${stampText(T - 60)})${RANGE}/Contents<${'0'.repeat(2 * room)}>>>`]], 9);
  const lt = fill(out, room, signature);
  out = append(lt, [[1, catalog('4 0 R', 9)], [9, '<</Type/DSS/Certs[10 0 R 11 0 R 12 0 R 13 0 R 14 0 R]/CRLs[]/OCSPs[15 0 R]>>'],
    ...[...delegated.certs, response].map((bytes, i) => [10 + i, stream(bytes)])], 16);
  const stampRoom = reserved(token('archive', Buffer.alloc(0), at(ARCHIVED), 'sha512').length);
  out = append(out, [[1, catalog('4 0 R 16 0 R', 9)], [3, page('4 0 R 16 0 R')], [16, widget('DocTimeStamp16', 17)],
    [17, `<</Type/DocTimeStamp/Filter/Adobe.PPKLite/SubFilter/ETSI.RFC3161${RANGE}/Contents<${'0'.repeat(2 * stampRoom)}>>>`]], 18);
  return {lt, lta: fill(out, stampRoom, covered => token('archive', covered, at(ARCHIVED), 'sha512'))};
};

const formats = {cades, jades, pades};
const documents = {};
for (const [link, {ca, target}] of Object.entries(links)) {
  const direct = {signer: target, certs: [target, ca, ...T1]}, delegated = {signer: target, certs: [...direct.certs, responder]};
  for (const [format, make] of Object.entries(formats)) {
    const {lt, lta} = make(direct, delegated, ocsps['responder-good']);
    Object.assign(documents, {[`${link}-${format}-lt`]: lt, [`${link}-${format}-lta`]: lta});
  }
  const {ers} = cades(direct, delegated, ocsps['responder-good']);
  Object.assign(documents, {[`${link}-cades-ers`]: ers([crls.good]), [`${link}-cades-ers-revoked`]: ers([crls.good], [crls['archive-tsa-revoked-40']])});
  // The protected response revokes the signer after the upper bound.
  documents[`${link}-cades-lta-revoked-60`] = cades(direct, delegated, ocsps['responder-revoked-60']).lta;
}

// The same documents of the clean signer with another certificate of the signature TSA's CA.
for (const [id, issuer] of Object.entries(tsas.signature.issuers)) {
  const {ca, target} = links.clean, stampCerts = [tsas.signature.tsa, issuer];
  const direct = {signer: target, certs: [target, ca, ...stampCerts]}, delegated = {signer: target, certs: [...direct.certs, responder]};
  for (const [format, make] of Object.entries(formats))
    documents[`clean-${format}-lt-tsa-${id}`] = make(direct, delegated, ocsps['responder-good'], stampCerts).lt;
}

// The rows. records: those of a B-LT document, or those added to a B-LTA one. unknown: records without a receipt. fault: the result for a
// signer whose link has a fault; without it every link gives the result of the clean one.
const HELD = {sevenBit: 'REJECTED DER_MALFORMED', newForm: 'UNSUPPORTED MTC_TARGET_NAME_FORM_UNSUPPORTED', existingForm: 'UNSUPPORTED MTC_TARGET_NAME_FORM_UNSUPPORTED'};
const LT = 'LT_BOUND_CLAIMS', LTA = 'LTA_BOUND_CLAIMS', REVOKED = 'REJECTED CADES_LT_REVOKED';
const row = (id, level, records, clean, more = {}) => ({id, level, records, clean, ...more});
const rows = [
  row('L0', 'lt', ['good'], LT), row('L1', 'lt', ['good', 'revoked-15'], REVOKED), row('L1b', 'lt', ['revoked-15'], REVOKED),
  row('L2', 'lta', ['revoked-15'], REVOKED), row('L3', 'lt', ['good', 'revoked-60'], LT), row('L4', 'lt', ['revoked-60'], LT),
  row('L5', 'lta', ['revoked-60'], LTA), row('L6', 'lta', [], LTA),
  row('L7', 'lta', ['good-20'], 'REJECTED CADES_LT_STATUS_RECEIPT', {unknown: ['good-20']}), row('L8', 'lt', ['revoked-60-scope-form'], LT),
  row('L9', 'lt', ['revoked-15', 'good-20'], 'REJECTED CADES_LT_STATUS_CONFLICT'), row('L10', 'lta', ['revoked-15', 'good-20'], 'REJECTED CADES_LT_STATUS_CONFLICT'),
  row('L11', 'lt', ['hold-15'], 'INDETERMINATE CADES_LT_CERTIFICATE_ON_HOLD'), row('L12', 'lta', ['hold-15'], 'INDETERMINATE CADES_LT_CERTIFICATE_ON_HOLD'),
  row('L13', 'lt', ['good-before-timestamp'], 'REJECTED CADES_LT_STATUS_BEFORE_TIMESTAMP'),
  row('L14', 'lt', ['good-critical-extension'], 'UNSUPPORTED CRL_CRITICAL_EXTENSION_UNSUPPORTED'),
  row('L15', 'lta', ['good-critical-extension'], 'UNSUPPORTED CRL_CRITICAL_EXTENSION_UNSUPPORTED'),
  row('L16', 'lta', ['other-responder-good'], 'REJECTED CADES_LT_RESPONDER_PROOF'),
  row('L17', 'lta', ['revoked-60'], LTA, {document: 'lta-revoked-60', formats: ['cades']}),
  row('L18', 'lt', ['good-scope-form'], 'REJECTED DER_MALFORMED'),
  // The checks after the long-term values: TSA records, evidence records and the evaluation time.
  row('L19', 'lta', ['archive-tsa-revoked-40'], 'REJECTED ARCHIVE_TSA_REVOKED'), row('L20', 'lta', ['archive-tsa-hold-40'], 'INDETERMINATE ARCHIVE_TSA_ON_HOLD'),
  row('L21', 'lta', ['archive-tsa-scope'], 'UNSUPPORTED CRL_SCOPE_UNSUPPORTED'),
  row('L22', 'ers', [], 'ERS_BOUND_CLAIMS', {document: 'ers', formats: ['cades']}),
  row('L23', 'ers', [], 'REJECTED ARCHIVE_TSA_REVOKED', {document: 'ers-revoked', formats: ['cades']}),
  row('L24', 'lta', [], 'REJECTED CADES_LT_EVALUATION_TIME', {evaluatedMinutes: 60})
];
const cases = rows.flatMap(({clean, formats: only = Object.keys(formats), document, ...r}) => Object.keys(links).map(link => ({...r, id: `${r.id}-${link}`, row: r.id, link,
  document: document ?? r.level, formats: only, expected: link !== 'clean' && !clean.startsWith('REJECTED') ? HELD[link] : clean})));
// Rows with a clean signer. tsa: the CA certificate of the signature or archive TSA in use. A fault of the link to a TSA refuses the
// document at that TSA's token; one of a delegate of the archive TSA's CA leaves its response read.
const TSA_FAULT = {plain: null, sevenBit: 'REJECTED DER_MALFORMED', newForm: 'UNSUPPORTED TIMESTAMP_TSA_NAME_FORM_UNSUPPORTED'};
const tsaRow = (id, level, tsa, expected, more = {}) => cases.push({id: `${id}-${Object.values(tsa)[0]}`, row: id, link: 'clean', level, records: [], tsa,
  document: level === 'b' ? 'lt' : level, formats: Object.keys(formats), expected, ...more});
for (const [id, fault] of Object.entries(TSA_FAULT)) {
  // Level b: the document read without long-term values.
  tsaRow('F2', 'b', {signature: id}, fault ?? 'BOUND_CLAIMS');
  tsaRow('F3', 'lt', {signature: id}, fault ?? LT, {records: ['good'], document: `lt-tsa-${id}`});
  tsaRow('F4', 'lta', {archive: id}, fault ?? LTA);
  tsaRow('F7', 'ers', {archive: id}, fault ?? 'ERS_BOUND_CLAIMS', {document: 'ers', formats: ['cades']});
}
for (const id of ['clean', 'sevenBit', 'newForm']) for (const [status, expected] of [['good', LTA], ['revoked-40', 'REJECTED ARCHIVE_TSA_REVOKED']])
  tsaRow(`D-${id}-${status}`, 'lta', {archive: 'plain'}, expected, {records: [`archive-delegate-${id}-${status}`]});
const objects = {'cades-document': cadesDocument, responder, ...Object.fromEntries(Object.entries(links).flatMap(([id, l]) => [[`${id}-ca`, l.ca], [`${id}-target`, l.target]])),
  ...Object.fromEntries(Object.entries(tsas).flatMap(([id, a]) => [[`${id}-tsa`, a.tsa], [`${id}-tsa-ca`, a.issuer], ...Object.entries(a.issuers).map(([of, bytes]) => [`${id}-tsa-ca-${of}`, bytes])])),
  ...Object.fromEntries(Object.entries({...crls, ...ocsps, ...archiveOcsps}).map(([id, bytes]) => [`record-${id}`, bytes])), ...documents};
writeFileSync(OUTPUT, `${JSON.stringify({format: 'name-constraints-documents-v1', sourceId: 'name-constraints-documents-source', policyOid: POLICY,
  crlDistributionPoint: CRL_URI, times: {signatureTimestamp: T, evaluatedMinutes: EVALUATED}, mtcPolicy: policy, ocsp: Object.keys({...ocsps, ...archiveOcsps}), rows: cases,
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, {bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')}]))}, null, 1)}\n`);
