// Writes vectors/raw-basic-constraints-form-retirement-listed.json: the retirement-listed group of the basicConstraints and
// version form corpus. OCSP responses about a TSA, read by the TSA retirement entry (profile sections P1.2.7 and P4.3) with
// a responder CRL, that one delegated responder key signs (ResponderID byKey) and that carry only a delegate certificate of
// that key with a version or basicConstraints form fault: the responder CRL lists it with keyCompromise, lists it with
// certificateHold, or lists another certificate of the key. One row carries the right delegate beside a listed one.
// Most objects are copied byte for byte from vectors/raw-basic-constraints-form-delegate-choice.json (its CA, TSA, token,
// delegate certificates and responder CRLs, and one OCSP response). Two responses are put together from a response of that
// file: its ResponseData, signatureAlgorithm and signature unchanged, with other copied certificates in its certs field
// (the signature covers only the ResponseData). Rows that need a responder CRL the copied CA never issued (a certificate
// with basicConstraints 3003010101 listed, a certificate with basicConstraints 3003010100 held) use a second CA built here
// in the same form as that file's: the same times and token policy, another CA, TSA and delegate key. Every signature is
// ML-DSA-87. Every key is generated in memory and discarded; only public certificates, policies and records are written.
// The corpus is generated once and frozen.
// Usage: node tools/basic-constraints-form-retirement-listed-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-retirement-listed.json', root);
const SOURCE = 'vectors/raw-basic-constraints-form-delegate-choice.json';
const source = JSON.parse(readFileSync(new URL(SOURCE, root), 'utf8'));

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
const digest = (algorithm, ...parts) => createHash(algorithm).update(cat(...parts)).digest();
const sha256 = (...parts) => digest('sha256', ...parts), sha512 = (...parts) => digest('sha512', ...parts);
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1')), SHA512 = seq(oid('2.16.840.1.101.3.4.2.3'));
const stampText = seconds => `${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const time = seconds => tlv(0x18, Buffer.from(stampText(seconds)));
// The elements of a DER value: [tag, whole element] for each element of the content of the element at the start of bytes.
const elements = bytes => {
  const header = at => {
    const first = bytes[at + 1];
    if (first < 128) return {start: at + 2, end: at + 2 + first};
    let size = 0;
    for (let i = 0; i < (first & 127); i++) size = size * 256 + bytes[at + 2 + i];
    return {start: at + 2 + (first & 127), end: at + 2 + (first & 127) + size};
  };
  const outer = header(0), out = [];
  for (let at = outer.start; at < outer.end;) {
    const {end} = header(at);
    out.push([bytes[at], bytes.subarray(at, end)]);
    at = end;
  }
  if (outer.end !== bytes.length) throw new Error('trailing bytes');
  return out;
};

// RFC 9881 section 2: ML-DSA-87 without parameters; its public key has 2592 bytes.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// The copied objects, checked against their record in the source file.
const copied = ['issuer', 'covered', 'tsa-v3', 'response-tsa-v3', 'delegate-c-good', 'delegate-c-ca00-listed', 'delegate-c-w0-listed',
  'responder-crl-listed-listed', 'responder-crl-listed-ca00-listed', 'responder-crl-listed-w0-listed', 'ocsp-tsa-c-good+ca00-listed'];
const fromSource = id => {
  const item = source.objects[id], bytes = Buffer.from(item.derBase64, 'base64');
  if (bytes.length !== item.bytes || sha256(bytes).toString('hex') !== item.sha256) throw new Error(`copied ${id} does not match its record`);
  return bytes;
};
const copiedBytes = Object.fromEntries(copied.map(id => [id, fromSource(id)]));

// An OCSP response of the source with the given certificates in the certs field of its BasicOCSPResponse; its ResponseData,
// signatureAlgorithm and signature are kept as they are.
const BASIC = oid('1.3.6.1.5.5.7.48.1.1');
const ocspResponse = (data, algorithm, signature, certificates) => seq(hex('0a0100'), tlv(0xa0, seq(BASIC,
  octets(seq(data, algorithm, signature, ...(certificates.length ? [tlv(0xa0, seq(...certificates))] : []))))));
const basicOf = der => {
  const [[, status], [, wrapped]] = elements(der);
  const [[, type], [, body]] = elements(elements(wrapped)[0][1]);
  if (!status.equals(hex('0a0100')) || !type.equals(BASIC)) throw new Error('not a successful basic OCSP response');
  return elements(elements(body)[0][1]).map(([, element]) => element);
};
const withCertificates = (from, certificates) => {
  const [data, algorithm, signature, carried] = basicOf(fromSource(from));
  // The source's own certificates give its bytes back, so the response is put together the way the source wrote it.
  if (!ocspResponse(data, algorithm, signature, elements(elements(carried)[0][1]).map(([, c]) => c)).equals(fromSource(from)))
    throw new Error(`${from} is not written in the expected form`);
  return ocspResponse(data, algorithm, signature, certificates.map(id => copiedBytes[id]));
};
const reassembled = {'ocsp-tsa-c-ca00-listed': {object: 'ocsp-tsa-c-ca00-listed+unsigned', carried: ['delegate-c-ca00-listed']},
  'ocsp-tsa-c-w0-listed': {object: 'ocsp-tsa-c-good+w0-listed', carried: ['delegate-c-w0-listed']}};
const reassembledBytes = Object.fromEntries(Object.entries(reassembled).map(([id, {object, carried}]) => [id, withCertificates(object, carried)]));

// The built CA, in the form of the source's: certificates with the version v3 and extensions; times and the token policy of
// the source.
const {times, policyOid: POLICY} = source;
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions) =>
  signed(seq(hex('a003020102'), integer(serial), ALGORITHM, issuer, VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const SIGNS = keyUsage(0x80, 7), TIME_STAMPING = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')));
const OCSP_SIGNING = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false);
const uri = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'ascii'))));
const RESPONDER_URI = 'https://status.example.test/basic-constraints-form-retirement-listed-responder.crl';
const RESPONDER_CDP = extension('2.5.29.31', seq(seq(uri(RESPONDER_URI))), false);
// basicConstraints values, written as the extnValue's content: a cA BOOLEAN of value 01, and of value 00 (DEFAULT FALSE
// written); neither is DER.
const BC = {ca01: '3003010101', ca00: '3003010100'};
const bc = form => extension('2.5.29.19', hex(BC[form]));

const cName = name('Basic constraints form retirement-listed CA'), cKey = key();
const issuer = certify(1, cName, cKey, cName, cKey, CA);
const covered = copiedBytes.covered;
const tsaOwn = key(), TSA_SERIAL = 4302;
const tsaCert = certify(TSA_SERIAL, cName, cKey, name(`Basic constraints form retirement-listed TSA ${TSA_SERIAL}`), tsaOwn,
  [extension('2.5.29.19', hex('3000')), SIGNS, TIME_STAMPING]);
const TST_INFO = oid('1.2.840.113549.1.9.16.1.4');
const token = () => {
  const info = seq(integer(1), oid(POLICY), seq(SHA256, octets(sha256(covered))), integer(TSA_SERIAL), time(times.token), seq(integer(1)));
  const attributes = set(seq(oid('1.2.840.113549.1.9.3'), set(TST_INFO)), seq(oid('1.2.840.113549.1.9.4'), set(octets(sha512(info)))),
    seq(oid('1.2.840.113549.1.9.16.2.47'), set(seq(seq(seq(octets(sha256(tsaCert))))))));
  const signerInfo = seq(integer(1), seq(cName, integer(TSA_SERIAL)), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, tsaOwn.privateKey)));
  return seq(oid('1.2.840.113549.1.7.2'), tlv(0xa0, seq(integer(3), set(SHA512), seq(TST_INFO, tlv(0xa0, octets(info))),
    tlv(0xa0, tsaCert), set(signerInfo))));
};

// Two certificates of one delegated responder key (RFC 6960 section 4.2.2.2), without id-pkix-ocsp-nocheck and with a CRL
// distribution point; one name.
const own = key(), subject = name('Basic constraints form retirement-listed responder c');
const serials = {ca01: 500, ca00: 501};
const delegateOf = form => certify(serials[form], cName, cKey, subject, own, [bc(form), SIGNS, OCSP_SIGNING, RESPONDER_CDP]);
const built = {'delegate-c-ca01': delegateOf('ca01'), 'delegate-c-ca00': delegateOf('ca00')};

// The OCSP response about the TSA (revoked with reason unspecified after the token), produced at the source's status time,
// signed by the delegate key and carrying one certificate.
const WEEK = 7 * 86400;
const ocsp = carried => {
  const certId = seq(SHA256, octets(sha256(cName)), octets(sha256(cKey.bits)), integer(TSA_SERIAL));
  const status = tlv(0xa1, time(times.tsaRevoked), tlv(0xa0, enumerated(0)));
  const data = seq(tlv(0xa2, octets(digest('sha1', own.bits))), time(times.status),
    seq(seq(certId, status, time(times.status), tlv(0xa0, time(times.status + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(BASIC, octets(seq(data, ALGORITHM, bits(sign(null, data, own.privateKey)),
    tlv(0xa0, seq(built[carried])))))));
};
// Responder CRLs of the built CA, issued at the source's responder CRL time: one certificate listed at the source's listed
// time with the given reason (1 keyCompromise, 6 certificateHold).
const responderCrl = (serial, reason) => signed(seq(integer(1), ALGORITHM, cName, time(times.responderCrl), time(times.responderCrl + WEEK),
  seq(seq(integer(serial), time(times.listed), seq(extension('2.5.29.21', enumerated(reason), false)))),
  tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), cKey);
const builtObjects = {'built-issuer': issuer, 'built-tsa-v3': tsaCert, 'built-response-tsa-v3': seq(seq(integer(0)), token()),
  'built-delegate-c-ca01': built['delegate-c-ca01'], 'built-delegate-c-ca00': built['delegate-c-ca00'],
  'built-ocsp-tsa-c-ca01': ocsp('delegate-c-ca01'), 'built-ocsp-tsa-c-ca00': ocsp('delegate-c-ca00'),
  'built-responder-crl-listed-ca01': responderCrl(serials.ca01, 1), 'built-responder-crl-held-ca00': responderCrl(serials.ca00, 6)};

// The CAs a row is read under.
const cas = {copied: {issuer: 'issuer', tsa: 'tsa-v3', response: 'response-tsa-v3', covered: 'covered',
  responderCrlDistributionPoint: source.responderCrlDistributionPoint},
built: {issuer: 'built-issuer', tsa: 'built-tsa-v3', response: 'built-response-tsa-v3', covered: 'covered',
  responderCrlDistributionPoint: RESPONDER_URI}};

// The rows. Results: `DECISION REASON`, or the decision alone.
const RR = 'REJECTED RESPONDER_REVOKED', M = 'REJECTED DER_MALFORMED';
const WHERE = 'TSA retirement, OCSP source: a response about the TSA (revoked after the token) that the delegate key signs';
const rows = [
  {id: 'rl-ca00-listed-alone', inputs: {ca: 'copied', carried: ['delegate-c-ca00-listed'], record: 'ocsp-tsa-c-ca00-listed',
    responderCrl: 'responder-crl-listed-ca00-listed'}, expected: RR,
  note: `${WHERE}; carried: basicConstraints 3003010100 (a cA BOOLEAN 00, the DEFAULT written); the responder CRL lists it with keyCompromise`},
  {id: 'rl-ca01-listed-alone', inputs: {ca: 'built', carried: ['built-delegate-c-ca01'], record: 'built-ocsp-tsa-c-ca01',
    responderCrl: 'built-responder-crl-listed-ca01'}, expected: RR,
  note: `${WHERE}; carried: basicConstraints 3003010101 (a cA BOOLEAN 01); the responder CRL lists it with keyCompromise`},
  {id: 'rl-w0-listed-alone', inputs: {ca: 'copied', carried: ['delegate-c-w0-listed'], record: 'ocsp-tsa-c-w0-listed',
    responderCrl: 'responder-crl-listed-w0-listed'}, expected: RR,
  note: `${WHERE}; carried: the version written as 0, with extensions; the responder CRL lists it with keyCompromise`},
  {id: 'rl-ca00-held-alone', inputs: {ca: 'built', carried: ['built-delegate-c-ca00'], record: 'built-ocsp-tsa-c-ca00',
    responderCrl: 'built-responder-crl-held-ca00'}, expected: M,
  note: `${WHERE}; carried: basicConstraints 3003010100 (a cA BOOLEAN 00, the DEFAULT written); the responder CRL lists it with certificateHold`},
  {id: 'rl-ca00-unlisted-alone', inputs: {ca: 'copied', carried: ['delegate-c-ca00-listed'], record: 'ocsp-tsa-c-ca00-listed',
    responderCrl: 'responder-crl-listed-listed'}, expected: M,
  note: `${WHERE}; carried: basicConstraints 3003010100 (a cA BOOLEAN 00, the DEFAULT written); the responder CRL lists another certificate of the key (the right form, not carried), not this one`},
  {id: 'rl-good-ca00-listed', inputs: {ca: 'copied', carried: ['delegate-c-good', 'delegate-c-ca00-listed'], record: 'ocsp-tsa-c-good+ca00-listed',
    responderCrl: 'responder-crl-listed-ca00-listed'}, expected: RR,
  note: `${WHERE}; carried: the right delegate; then basicConstraints 3003010100 (a cA BOOLEAN 00, the DEFAULT written); the responder CRL lists the second with keyCompromise`}
].map(({id, inputs, expected, note}) => ({id, inputs: {path: 'ret', set: 'c', ...inputs}, expected, note}));
const ids = new Set(rows.map(c => c.id));
if (ids.size !== rows.length) throw new Error('row ids are not distinct');

const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
const objects = {...copiedBytes, ...reassembledBytes, ...builtObjects};
for (const row of rows) for (const id of [...row.inputs.carried, row.inputs.record, row.inputs.responderCrl, ...Object.values(cas[row.inputs.ca]).slice(0, 4)])
  if (!objects[id]) throw new Error(`${row.id} names ${id}, which is not written`);
writeFileSync(OUTPUT, `${JSON.stringify({format: 'basic-constraints-form-retirement-listed-v1',
  sourceId: 'basic-constraints-form-retirement-listed-source', policyOid: POLICY, maxAccuracyMicros: source.maxAccuracyMicros, times, cas,
  copied: Object.fromEntries(copied.map(id => [id, {vector: SOURCE, object: id}])),
  reassembled: Object.fromEntries(Object.entries(reassembled).map(([id, {object, carried}]) => [id, {vector: SOURCE, object, carried}])),
  rows: rows.length, objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, item(bytes)])), cases: rows}, null, 2)}\n`);
