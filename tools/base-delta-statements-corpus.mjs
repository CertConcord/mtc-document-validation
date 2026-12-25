// Writes vectors/raw-base-delta-statements.json: a complete base CRL and its delta CRL (RFC 5280 sections 5.2.4 and 6.3.3) that both list one
// certificate, with different times and reasons. One set is about a document signer, with one CAdES, PAdES and JAdES B-LT document; no signature
// of these covers the CRLs, so the test puts each pair into them (profile sections P1.2.12 and P6.2). The other set is about a TSA whose token lies
// between the times of the two entries (profile section P4.3). Every signature is ML-DSA-87. Every key is generated in memory and discarded; only
// public certificates, records and documents are written. The corpus is generated once and frozen.
// Usage: node tools/base-delta-statements-corpus.mjs
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const root = new URL('../', import.meta.url);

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
const superiorKey = key(), caKey = key(), witnessKey = key(), superiorName = name('Base and delta superior');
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

// The signer and the TSA for retirement name a distribution point and a freshestCRL.
const URI = 'https://status.example.test/base-delta.crl', DELTA_URI = 'https://status.example.test/base-delta-delta.crl';
const POINTS = [extension('2.5.29.31', seq(seq(uri(URI))), false), extension('2.5.29.46', seq(seq(uri(DELTA_URI))), false)];
const signerKey = key(), target = mtcCertificate(1, name('Base and delta document signer'), signerKey, [SIGNS, ...POINTS]);

// The TSA of the signature timestamps has an accuracy of 30 minutes; that of the retirement cases has one second and a token at minute 30.
const POLICY = '1.3.6.1.4.1.55555.3161.37', TST_INFO = oid('1.2.840.113549.1.9.16.1.4'), CONTENT_TYPE = oid('1.2.840.113549.1.9.3'), MESSAGE_DIGEST = oid('1.2.840.113549.1.9.4');
const SIGNING_CERTIFICATE = oid('1.2.840.113549.1.9.16.2.47'), SIGNED_DATA = oid('1.2.840.113549.1.7.2'), DATA = oid('1.2.840.113549.1.7.1'), SIGNATURE_STAMP = oid('1.2.840.113549.1.9.16.2.14');
const authority = (label, serial, accuracy, extensions = []) => {
  const issuerKey = key(), own = key(), issuerName = name(`Base and delta ${label} TSA CA`);
  return {serial, own, accuracy, issuerName, issuerKey, issuer: certify(1, issuerName, issuerKey, issuerName, issuerKey, CA),
    tsa: certify(serial, issuerName, issuerKey, name(`Base and delta ${label} TSA`), own, [LEAF, SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8'))), ...extensions])};
};
const tsas = {signature: authority('signature', 3701, 60 * UPPER), retirement: authority('retirement', 3702, 1, POINTS)};
let tokenSerial = 1;
const token = (id, covered, genTime) => {
  const a = tsas[id], info = seq(integer(1), oid(POLICY), seq(SHA256, octets(sha256(covered))), integer(tokenSerial++), time(genTime), seq(integer(a.accuracy)));
  const attributes = set(seq(CONTENT_TYPE, set(TST_INFO)), seq(MESSAGE_DIGEST, set(octets(sha512(info)))), seq(SIGNING_CERTIFICATE, set(seq(seq(seq(octets(sha256(a.tsa))))))));
  const signerInfo = seq(integer(1), seq(a.issuerName, integer(a.serial)), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM, octets(sign(null, attributes, a.own.privateKey)));
  return seq(SIGNED_DATA, tlv(0xa0, seq(integer(3), set(SHA512), seq(TST_INFO, tlv(0xa0, octets(info))), tlv(0xa0, a.tsa), set(signerInfo))));
};

// The CRLs, each with one entry or none for the certificate. An entry is [reason, minutes, invalidityDate in minutes]; an id names it.
const REASONS = {'no-reason': null, 'key-compromise': 1, superseded: 4, cessation: 5, hold: 6, removed: 8, 'privilege-withdrawn': 9};
const crl = ({issuerName, issuerKey, serial}, {issued, number, base}, [reason, when, invalidity]) => {
  const list = [...((REASONS[reason] ?? null) === null ? [] : [extension('2.5.29.21', enumerated(REASONS[reason]), false)]),
    ...(invalidity === undefined ? [] : [extension('2.5.29.24', time(at(invalidity)), false)])];
  return signed(seq(integer(1), ALGORITHM, issuerName, time(at(issued)), time(at(issued) + WEEK),
    ...(reason === null ? [] : [seq(seq(integer(serial), time(at(when)), ...(list.length ? [seq(...list)] : [])))]),
    tlv(0xa0, seq(extension('2.5.29.20', integer(number), false), ...(base === undefined ? [] : [extension('2.5.29.27', integer(base))])))), issuerKey);
};
const K = 'key-compromise', S = 'superseded', H = 'hold', N = 'no-reason', C = 'cessation', P = 'privilege-withdrawn', REMOVED = ['removed', 60];
const dated = reasons => reasons.flatMap(x => [[x, 10], [x, 40], [x, 40, 10]]);
const sets = {
  signer: {of: {issuerName: caName, issuerKey: caKey, serial: SERIAL}, base: [[null], ...dated([K, N, S, H]), [K, 30], [H, 30], [S, 60], [H, 60]],
    delta: [[null], [K, 10], [S, 10], [H, 10], [S, 40], [K, 60], [S, 60], [H, 60], [S, 60, 10], [S, 60, 40], REMOVED]},
  tsa: {of: tsas.retirement, base: [[null], ...dated([K, N, S, C, H, P])], delta: [[null], ...[K, N, S, C, H, P].map(x => [x, 60]), [S, 10], [S, 60, 10], REMOVED]}
};
const word = ([reason, when, invalidity]) => reason === null ? 'silent' : [reason, when, ...(invalidity === undefined ? [] : ['invalidity', invalidity])].join('-');
const records = Object.fromEntries(Object.entries(sets).flatMap(([id, {of, base, delta}]) => [...base.map(e => [`${id}-base-${word(e)}`, crl(of, {issued: 65, number: 1}, e)]),
  ...delta.map(e => [`${id}-delta-${word(e)}`, crl(of, {issued: 70, number: 2, base: 1}, e)])]));

const certificates = [target, ca, tsas.signature.tsa, tsas.signature.issuer];
// CAdES: the SignedData fields before crls and the signerInfos after it.
const signerFields = document => {
  const attributes = set(seq(CONTENT_TYPE, set(DATA)), seq(MESSAGE_DIGEST, set(octets(sha512(document)))), seq(SIGNING_CERTIFICATE, set(seq(seq(seq(octets(sha256(target))))))));
  const signature = sign(null, attributes, signerKey.privateKey);
  return {signature, fields: [integer(1), seq(caName, integer(SERIAL)), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM, octets(signature)]};
};
const cadesDocument = Buffer.from('CertConcord synthetic CAdES document with a base and a delta CRL about its signer\n', 'utf8');
const cades = signerFields(cadesDocument), cadesStamp = token('signature', cades.signature, T);
const signerInfos = set(seq(...cades.fields, tlv(0xa1, seq(SIGNATURE_STAMP, set(cadesStamp)))));

// JAdES (ETSI TS 119 182-1, ML-DSA per RFC 9964), without rVals.
const encode = object => Buffer.from(JSON.stringify(object)).toString('base64url'), b64 = bytes => bytes.toString('base64');
const protectedHeader = encode({alg: 'ML-DSA-87', 'x5t#S256': sha256(target).toString('base64url'), x5c: [b64(target)], iat: T - 60});
const payload = Buffer.from('CertConcord synthetic JAdES document with a base and a delta CRL about its signer\n', 'utf8').toString('base64url');
const jwsSignature = sign(null, Buffer.from(`${protectedHeader}.${payload}`, 'ascii'), signerKey.privateKey).toString('base64url');
const tokens = (id, covered, genTime) => ({tstTokens: [{val: b64(token(id, Buffer.from(covered, 'ascii'), genTime))}]});
const etsiU = [encode({sigTst: tokens('signature', jwsSignature, T)}), encode({tstVD: {xVals: [tsas.signature.tsa, tsas.signature.issuer].map(c => ({x509Cert: b64(c)}))}}), encode({xVals: [{x509Cert: b64(ca)}]})];
const jws = values => Buffer.from(JSON.stringify({payload, protected: protectedHeader, header: {etsiU: values}, signature: jwsSignature}), 'utf8');

// PAdES: a signed PDF 1.7 file.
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
const catalog = (fields, dss) => `<</Type/Catalog/Pages 2 0 R/AcroForm<</Fields[${fields}]/SigFlags 3>>${dss ? `/DSS ${dss} 0 R` : ''}>>`;
const page = annotations => `<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]/Annots[${annotations}]>>`;
const widget = (label, value) => `<</Type/Annot/Subtype/Widget/FT/Sig/Rect[0 0 0 0]/F 132/P 3 0 R/T(${label})/V ${value} 0 R>>`;
const cms = document => {
  const s = signerFields(document);
  return seq(SIGNED_DATA, tlv(0xa0, seq(integer(1), set(SHA512), seq(DATA), tlv(0xa0, target), set(seq(...s.fields, tlv(0xa1, seq(SIGNATURE_STAMP, set(token('signature', s.signature, T)))))))));
};
const room = reserved(cms(Buffer.alloc(0)).length);
const signedPdf = fill(append(Buffer.from('%PDF-1.7\n%\xe2\xe3\xcf\xd3\n', 'latin1'), [[1, catalog('4 0 R')], [2, '<</Type/Pages/Kids[3 0 R]/Count 1>>'], [3, page('4 0 R')], [4, widget('Signature1', 5)],
  [5, `<</Type/Sig/Filter/Adobe.PPKLite/SubFilter/ETSI.CAdES.detached/M(D:${stampText(T - 60)})${RANGE}/Contents<${'0'.repeat(2 * room)}>>>`]], 9), room, cms);
const covered = Buffer.from('CertConcord synthetic object with a base and a delta CRL about its TSA\n', 'utf8');

const objects = {target, ca, ...Object.fromEntries(Object.entries(tsas).flatMap(([id, a]) => [[`${id}-tsa`, a.tsa], [`${id}-tsa-ca`, a.issuer]])), 'cades-document': cadesDocument,
  'cades-before-crls': cat(integer(1), set(SHA512), seq(DATA), tlv(0xa0, ...[...certificates].sort(Buffer.compare))), 'cades-signer-infos': signerInfos, jades: jws(etsiU), pades: signedPdf,
  covered, response: seq(seq(integer(0)), token('retirement', covered, at(UPPER))), ...records};
writeFileSync(new URL('vectors/raw-base-delta-statements.json', root), `${JSON.stringify({format: 'base-delta-statements-v1', sourceId: 'base-delta-statements-source', policyOid: POLICY,
  crlDistributionPoint: URI, deltaDistributionPoint: DELTA_URI, times: {signatureTimestamp: T, upperBoundMinutes: UPPER, evaluatedMinutes: EVALUATED}, mtcPolicy,
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, {bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')}]))}, null, 1)}\n`);
