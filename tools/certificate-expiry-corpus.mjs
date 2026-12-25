// Writes vectors/raw-certificate-expiry.json: CAdES, PAdES and JAdES documents whose signing certificate or MTC CA certificate
// ends before the evaluation time, their archive evidence, and the status records that a test adds (profile section P6.2).
// Every signature is ML-DSA. Every key is generated in memory and discarded; only public certificates, documents and records are
// written. The corpus is generated once and frozen.
// Usage: node tools/certificate-expiry-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const OUTPUT = process.argv[2] ?? new URL('../vectors/raw-certificate-expiry.json', import.meta.url);
const TYPE = 'ml-dsa-87';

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
  riOcsp: oid('1.3.6.1.5.5.7.16.2'), ocspBasic: oid('1.3.6.1.5.5.7.48.1.1')};
// RFC 9881 section 2 and RFC 9882: ML-DSA-87 without parameters.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync(TYPE);
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  // An ML-DSA-87 public key has 2592 bytes.
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// Certificates. E is the end of the MTC CA certificate, or of the signing certificate in the target-* documents.
const VERSION = tlv(0xa0, integer(2));
const T = 1796000000, E = T + 5000, LONG = 2082758400;
const utc = s => tlv(0x17, Buffer.from(stampText(s).slice(2)));
const validity = (end = LONG) => seq(tlv(0x17, Buffer.from('260101000000Z')), utc(end));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions, end) => signed(seq(VERSION, integer(serial), ALGORITHM, issuer,
  validity(end), subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);

// One MTC CA with two certificates for its key, one that ends at E and one that ends later, and one log whose entries are each
// cosigned as their own one-entry subtree.
const FIRST = 1n << 48n, LAST = FIRST + 255n, CA_ID = hex('81fd5919'), ARC = 'oid/1.3.6.1.4.1.32473.25';
const CRL_URI = 'https://status.example.test/certificate-expiry.crl';
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), signerKey = key(), responderKey = key();
const superiorName = name('Synthetic certificate expiry superior'), signerName = name('Certificate expiry document signer');
const responderName = name('Certificate expiry OCSP responder');
const range = extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(FIRST), integer(LAST)));
const ca = certify(2, superiorName, superiorKey, caName, caKey, [...CA, range], E);
const caLong = certify(3, superiorName, superiorKey, caName, caKey, [...CA, range], LONG);
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const mtc = (serial, subject, k, extensions, end) => {
  const index = Number(serial & (FIRST - 1n)), fields = tlv(0xa3, seq(...extensions));
  const leaf = sha256(hex('00'), hex('00000001'), VERSION, caName, validity(end), subject, ALGORITHM, octets(sha256(k.spki)), fields);
  const cosigner = Buffer.from(ARC), origin = Buffer.from(`${ARC}.0.1`);
  const signature = sign(null, cat(Buffer.from('subtree/v1\n\0', 'ascii'), Buffer.from([cosigner.length]), cosigner, uint(0, 8),
    Buffer.from([origin.length]), origin, uint(index, 8), uint(index + 1, 8), leaf), caKey.privateKey);
  const row = cat(Buffer.from([CA_ID.length]), CA_ID, uint(signature.length, 2), signature);
  return {serial, der: seq(seq(VERSION, integer(serial), MTC_PROOF, caName, validity(end), subject, k.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(index, 6), uint(index + 1, 6), uint(0, 2), uint(row.length, 3), row)))};
};
const targetExtensions = [keyUsage(0x80, 7),
  extension('2.5.29.31', seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(CRL_URI, 'ascii')))))), false)];
const target = mtc(FIRST, signerName, signerKey, targetExtensions), targetShort = mtc(FIRST + 1n, signerName, signerKey, targetExtensions, E);
const targetEnded = mtc(FIRST + 2n, signerName, signerKey, targetExtensions, T - 100);
const responder = mtc(FIRST + 3n, responderName, responderKey, [keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false),
  extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false)]);
const policy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(FIRST), maxSerial: String(LAST),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};

// Three TSAs, each under its own CA: one for the signature timestamp, two for the archive evidence.
const POLICY = '1.3.6.1.4.1.55555.3161.33';
const authority = (label, serial) => {
  const issuerKey = key(), own = key(), issuerName = name(`Synthetic certificate expiry ${label} TSA CA`);
  return {serial, issuerKey, issuerName, own, issuer: certify(1, issuerName, issuerKey, issuerName, issuerKey, CA),
    tsa: certify(serial, issuerName, issuerKey, name(`Synthetic certificate expiry ${label} TSA`), own, [extension('2.5.29.19', seq()),
      keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))])};
};
const tsas = {signature: authority('signature', 3301), archive: authority('archive', 3302), second: authority('second archive', 3303)};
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

// Status records. entries: [{serial, at, reason}]; extensions: CRL extensions; cutoff: archiveCutoff of a SingleResponse.
const WEEK = 7 * 86400;
const crl = (issued, entries = [], extensions = [], by = {name: caName, key: caKey}) => signed(seq(integer(1), ALGORITHM, by.name, time(issued),
  time(issued + WEEK), ...(entries.length ? [seq(...entries.map(({serial, at, reason}) => seq(integer(serial), time(at),
    ...(reason === undefined ? [] : [seq(extension('2.5.29.21', tlv(0x0a, Buffer.from([reason])), false))]))))] : []),
  ...(extensions.length ? [tlv(0xa0, seq(...extensions))] : [])), by.key);
const GOOD = hex('8000'), revoked = at => tlv(0xa1, time(at));
// A response of the delegated responder about one certificate.
const ocsp = (issued, {serial}, {status = GOOD, cutoff} = {}) => {
  const single = seq(seq(hash.sha256[1], octets(sha256(caName)), octets(sha256(caKey.bits)), integer(serial)), status, time(issued),
    tlv(0xa0, time(issued + WEEK)), ...(cutoff === undefined ? [] : [tlv(0xa1, seq(extension('1.3.6.1.5.5.7.48.1.6', time(cutoff), false)))]));
  const data = seq(tlv(0xa1, responderName), time(issued), seq(single));
  return seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(seq(data, ALGORITHM, bits(sign(null, data, responderKey.privateKey)))))));
};
const O = (issued, about, options) => ({kind: 'OCSP', issued, der: ocsp(issued, about, options)});
const C = (issued, ...rest) => ({kind: 'CRL', issued, der: crl(issued, ...rest)});

// The B-LT part of each document: the signing certificate, the CA certificate and the one status record.
const T1 = [tsas.signature.tsa, tsas.signature.issuer], covers = [extension('2.5.29.60', time(E), false)];
const base = (signer, issuer, record) => ({signer, record, path: [issuer, ...(record.kind === 'OCSP' ? [responder.der] : [])]});
const bases = {
  'ca-first': base(target, ca, O(T - 1, target)),
  'target-first': base(targetShort, caLong, O(T - 1, targetShort)),
  'signed-late': base(targetEnded, ca, O(T - 1, targetEnded)),
  'target-ocsp-before': base(targetShort, caLong, O(E - 1, targetShort)),
  'target-ocsp-after': base(targetShort, caLong, O(E + 1, targetShort)),
  'target-ocsp-covers': base(targetShort, caLong, O(E + 1, targetShort, {cutoff: E})),
  'target-crl-before': base(targetShort, caLong, C(E - 1)),
  'target-crl-after': base(targetShort, caLong, C(E + 1)),
  'target-crl-covers': base(targetShort, caLong, C(E + 1, [], covers)),
  'ca-ocsp-before': base(target, ca, O(E - 1, target)),
  'ca-ocsp-at': base(target, ca, O(E, target)),
  'ca-ocsp-after': base(target, ca, O(E + 1, target))
};
for (const b of Object.values(bases)) b.certs = [b.signer.der, ...b.path, ...T1];
// Records that a test adds. The TSA records are CRLs of the CA of the first archive TSA.
const tsaCrl = entry => C(E + 100, [{serial: tsas.archive.serial, ...entry}], [], {name: tsas.archive.issuerName, key: tsas.archive.issuerKey});
const records = {
  'crl-revoked': C(T + 500, [{serial: target.serial, at: T}, {serial: targetShort.serial, at: T}]),
  'ocsp-good': O(T + 500, target), 'ocsp-good-after': O(E + 1, target), 'ocsp-revoked-after': O(E + 1, target, {status: revoked(T)}),
  'ca-crl-after': C(E + 1), 'tsa-held': tsaCrl({at: T + 150, reason: 6}), 'tsa-compromised': tsaCrl({at: E + 50, reason: 1})
};
// Archive evidence: [TSA, genTime]; the proven upper bound is one second after genTime. Parallel tokens share one arcTst.
const ARCHIVES = {lt: [], 'in-time': [['archive', E - 2]], 'at-end': [['archive', E - 1]], after: [['archive', E]],
  'renewed-late': [['archive', T + 200], ['second', E]], 'renewed-in-time': [['archive', T + 200], ['second', E - 1]],
  'parallel-in-time': [[['archive', E - 2], ['second', E - 1]]], 'parallel-late': [[['archive', E - 2], ['second', E]]]};
const FORMATS = ['cades', 'pades', 'jades'];
const PLAN = [
  ...['lt', 'in-time', 'at-end', 'after', 'renewed-late', 'renewed-in-time'].map(a => ['ca-first', a, FORMATS]),
  ...['parallel-in-time', 'parallel-late'].map(a => ['ca-first', a, ['jades']]),
  ...['target-first', 'target-ocsp-before', 'target-ocsp-after', 'target-crl-before', 'target-crl-after'].map(b => [b, 'lt', FORMATS]),
  ...['ca-ocsp-before', 'ca-ocsp-after'].flatMap(b => [[b, 'in-time', FORMATS], [b, 'lt', ['cades']]]),
  ['ca-ocsp-at', 'in-time', ['cades']], ...['signed-late', 'target-ocsp-covers', 'target-crl-covers'].map(b => [b, 'lt', ['cades']])
];

// CMS signature over a detached document; the signature timestamp has a SHA-256 imprint.
const member = r => (r.kind === 'CRL' ? r.der : tlv(0xa1, OID.riOcsp, r.der));
const cms = ({signer, certs, record}, content, {extra = [], only = false} = {}, reuse) => {
  const attributes = set(seq(OID.contentType, set(OID.data)), seq(OID.messageDigest, set(octets(sha512(content)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(signer.der))))))));
  const s = reuse ?? (() => {
    const signature = sign(null, attributes, signerKey.privateKey), value = token('signature', signature, T, 'sha256');
    return {signature, value, stamp: seq(OID.signatureTimeStamp, set(value))};
  })();
  const fields = [integer(1), seq(caName, integer(signer.serial)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM, octets(s.signature)];
  const bytes = seq(OID.signedData, tlv(0xa0, seq(integer(!only && record.kind === 'OCSP' ? 5 : 1), set(hash.sha512[1]), seq(OID.data),
    tlv(0xa0, ...(only ? [signer.der] : [...certs]).sort(Buffer.compare)), ...(only ? [] : [tlv(0xa1, member(record))]),
    set(seq(...fields, tlv(0xa1, ...[s.stamp, ...extra.map(x => x.attribute)].sort(Buffer.compare)))))));
  return {...s, bytes, fields};
};

// CAdES: EN 319 122-1 clause 5.5.3, archive-time-stamp-v3 with ats-hash-index-v3 over every unsigned value before it.
const cadesDocument = Buffer.from('CertConcord synthetic CAdES document for certificate expiry checks\n', 'utf8');
const cades = (b, stamps) => {
  const lt = cms(b, cadesDocument), over = value => octets(sha512(value)), extra = [];
  for (const [tsa, at] of stamps) {
    // In the order of the attributes in the SET.
    const unsigned = [{attribute: lt.stamp, hashed: cat(OID.signatureTimeStamp, lt.value)}, ...extra]
      .sort((x, y) => Buffer.compare(x.attribute, y.attribute)).map(x => x.hashed);
    const index = seq(hash.sha512[1], seq(...[...b.certs].sort(Buffer.compare).map(over)), seq(over(member(b.record))),
      seq(...unsigned.map(over)));
    const value = token(tsa, cat(OID.data, sha512(cadesDocument), ...lt.fields, index), at, 'sha512', [seq(OID.hashIndexV3, set(index))]);
    extra.push({hashed: cat(OID.archiveTimeStampV3, value), attribute: seq(OID.archiveTimeStampV3, set(value))});
  }
  return cms(b, cadesDocument, {extra}, lt).bytes;
};
// CAdES-E-ERS: one external-evidence-records attribute over the ContentInfo without it and the document (RFC 4998). Each value
// is a list of times; a later time in it is a timestamp renewal, which covers the timestamp before it.
const evidence = (contentInfo, values) => {
  const leaves = [sha256(contentInfo), sha256(cadesDocument)].sort(Buffer.compare);
  return seq(OID.externalEvidence, set(...values.map(times => {
    let last = null;
    const chain = times.map(at => {
      const first = last === null;
      last = token('archive', first ? cat(...leaves) : last, at, 'sha256');
      return first ? seq(tlv(0xa2, seq(...leaves.map(octets))), last) : seq(last);
    });
    return seq(integer(1), seq(hash.sha256[1]), seq(seq(...chain)));
  })));
};

// JAdES: ETSI TS 119 182-1, ML-DSA per RFC 9964.
const jades = (b, stamps) => {
  const encode = object => Buffer.from(JSON.stringify(object)).toString('base64url'), b64 = bytes => bytes.toString('base64');
  const values = list => list.map(c => ({x509Cert: b64(c)}));
  const protectedHeader = encode({alg: 'ML-DSA-87', 'x5t#S256': sha256(b.signer.der).toString('base64url'), x5c: [b64(b.signer.der)], iat: T - 60});
  const payload = Buffer.from('CertConcord synthetic JAdES document for certificate expiry checks\n', 'utf8').toString('base64url');
  const signature = sign(null, Buffer.from(`${protectedHeader}.${payload}`, 'ascii'), signerKey.privateKey).toString('base64url');
  const stamp = (tokens, covered, imprint) => ({tstTokens: tokens.map(([id, at]) => ({val: b64(token(id, Buffer.from(covered, 'ascii'), at, imprint))}))});
  const etsiU = [encode({sigTst: stamp([['signature', T]], signature, 'sha256')}), encode({tstVD: {xVals: values(T1)}}),
    encode({xVals: values(b.path)}), encode({rVals: {[b.record.kind === 'CRL' ? 'crlVals' : 'ocspVals']: [b64(b.record.der)]}})];
  for (const s of stamps)
    etsiU.push(encode({arcTst: stamp(Array.isArray(s[0]) ? s : [s], `${payload}.${protectedHeader}.${signature}.${etsiU.join('')}`, 'sha512')}));
  return Buffer.from(JSON.stringify({payload, protected: protectedHeader, header: {etsiU}, signature}), 'utf8');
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
const pades = (b, stamps) => {
  const signature = content => cms(b, content, {only: true}).bytes;
  const room = reserved(signature(Buffer.alloc(0)).length);
  let out = append(Buffer.from('%PDF-1.7\n%\xe2\xe3\xcf\xd3\n', 'latin1'), [[1, catalog('4 0 R')], [2, '<</Type/Pages/Kids[3 0 R]/Count 1>>'],
    [3, page('4 0 R')], [4, widget('Signature1', 5)],
    [5, `<</Type/Sig/Filter/Adobe.PPKLite/SubFilter/ETSI.CAdES.detached/M(D:${stampText(T - 60)})${RANGE}/Contents<${'0'.repeat(2 * room)}>>>`]], 9);
  out = fill(out, room, signature);
  const values = [...b.certs, b.record.der], last = 9 + values.length, crls = b.record.kind === 'CRL';
  const store = `<</Type/DSS/Certs[${b.certs.map((_, i) => `${10 + i} 0 R`).join(' ')}]/CRLs[${crls ? `${last} 0 R` : ''}]` +
    `/OCSPs[${crls ? '' : `${last} 0 R`}]>>`;
  out = append(out, [[1, catalog('4 0 R', 9)], [9, store], ...values.map((bytes, i) => [10 + i, stream(bytes)])], last + 1);
  let fields = '4 0 R', next = last + 1, dss = 9;
  for (const [tsa, at] of stamps) {
    // A later document timestamp follows a DSS revision, here one with the same values.
    if (next > last + 1) {
      dss = next++;
      out = append(out, [[1, catalog(fields, dss)], [dss, store]], next);
    }
    const stampRoom = reserved(token(tsa, Buffer.alloc(0), at, 'sha512').length);
    fields += ` ${next} 0 R`;
    out = append(out, [[1, catalog(fields, dss)], [3, page(fields)], [next, widget(`DocTimeStamp${next}`, next + 1)],
      [next + 1, `<</Type/DocTimeStamp/Filter/Adobe.PPKLite/SubFilter/ETSI.RFC3161${RANGE}/Contents<${'0'.repeat(2 * stampRoom)}>>>`]], next + 2);
    out = fill(out, stampRoom, covered => token(tsa, covered, at, 'sha512'));
    next += 2;
  }
  return out;
};

const make = {cades, pades, jades}, documents = {cades: {}, pades: {}, jades: {}};
for (const [b, archive, formats] of PLAN) for (const f of formats) documents[f][`${b}-${archive}`] = make[f](bases[b], ARCHIVES[archive]);
const over = (id, values) => item(evidence(documents.cades[id], values)), late = [[E + 200]];
const EVIDENCE = {'in-time': over('ca-first-lt', [[E - 2]]), 'at-end': over('ca-first-lt', [[E - 1]]), after: over('ca-first-lt', [[E]]),
  'renewed-late': over('ca-first-lt', [[E - 2, E + 200]]), 'parallel-late': over('ca-first-lt', [[E - 2], [E]]),
  'after-archive': over('ca-first-in-time', late), 'target-first': over('target-first-lt', late),
  ...Object.fromEntries(['target-ocsp-before', 'target-ocsp-after', 'target-crl-before', 'target-crl-after'].map(b => [b, over(`${b}-lt`, late)])),
  ...Object.fromEntries(['ca-ocsp-before', 'ca-ocsp-after'].map(b => [b, over(`${b}-lt`, [[E - 2]])]))};
const each = (object, f) => Object.fromEntries(Object.entries(object).map(([id, v]) => [id, f(v, id)]));
const record = r => ({kind: r.kind, issuedAt: r.issued, ...item(r.der)});
const corpus = {format: 'original-certificate-expiry-corpus-v1',
  description: 'ML-DSA-87 CAdES, PAdES and JAdES documents evaluated after the end of the signing certificate or of the MTC CA certificate, with archive evidence from before and after that end, and status records to add.',
  signatureTimestamp: T, end: E, policyOid: POLICY, crlDistributionPoint: CRL_URI, mtcPolicy: policy, document: item(cadesDocument),
  certificates: {ca: item(ca), 'ca-long': item(caLong), target: item(target.der), 'target-short': item(targetShort.der),
    'target-ended': item(targetEnded.der), responder: item(responder.der)},
  tsas: each(tsas, a => ({tsa: item(a.tsa), issuer: item(a.issuer)})),
  bases: each(bases, b => ({target: b.signer === target ? 'target' : b.signer === targetShort ? 'target-short' : 'target-ended',
    issuer: b.path[0] === ca ? 'ca' : 'ca-long', record: record(b.record)})),
  documents: each(documents, d => each(d, item)), records: each(records, record), evidence: EVIDENCE};
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
console.log(Object.entries(documents).map(([f, d]) => `${f} ${Object.keys(d).length}`).join(', '));
