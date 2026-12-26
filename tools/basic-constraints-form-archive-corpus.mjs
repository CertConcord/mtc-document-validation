// Writes vectors/raw-basic-constraints-form-archive.json: the archive group of the basicConstraints and version form corpus. One
// TSA under its CA, and delegated OCSP responders of that CA (RFC 6960 section 4.2.2.2) of one key and one name: a right
// delegate, and the same delegate with a form fault (the version written as v1 [0] 00 with extensions, or a basicConstraints value 3003010101 or 3003010100),
// a CA delegate (basicConstraints 30030101ff) and a faulty delegate that another key signed under the CA's name. Each OCSP response
// about the TSA carries some of them, and states the TSA revoked before the token, revoked after it, or good. Delegates of the c rows
// have no id-pkix-ocsp-nocheck and come with a complete CRL of the CA; those of the n rows have nocheck and come with no CRL. The
// records are read by the archive TSA status step (profile sections 6.3 and P6.3) on one stamp of the TSA, by an evidence record of
// one token of the TSA, and by a CAdES B-LTA signature whose signature timestamp is the TSA's (an archive timestamp of another TSA
// follows; the records are added after it). Every TBSCertificate is built in its form and signed by its issuer. Every signature is
// ML-DSA-87. Every key is generated in memory and discarded; only public certificates, records and documents are written. The
// corpus is generated once and frozen.
// Usage: node tools/basic-constraints-form-archive-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-archive.json', root);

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
  archiveTimeStampV3: oid('0.4.0.1733.2.4'), hashIndexV3: oid('0.4.0.19122.1.5'), riOcsp: oid('1.3.6.1.5.5.7.16.2'),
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
const CRL_URI = 'https://status.example.test/basic-constraints-form-archive.crl';
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), witnessKey = key(), signerKey = key();
const superiorName = name('Basic constraints form archive superior'), signerName = name('Basic constraints form archive document signer');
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

// The TSAs, each under its own CA: tsa, whose records the rows read, and archive, the TSA of the CAdES archive timestamp.
const POLICY = '1.3.6.1.4.1.55555.3161.37';
const authority = (label, serial) => {
  const issuerKey = key(), issuerName = name(`Basic constraints form archive ${label} TSA CA`), own = key();
  return {issuerKey, issuerName, issuer: certify(1, issuerName, issuerKey, issuerName, issuerKey, CA), serial, own,
    tsa: certify(serial, issuerName, issuerKey, name(`Basic constraints form archive ${label} TSA`), own,
      [extension('2.5.29.19', seq()), keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))])};
};
const tsas = {tsa: authority('status', 3501), archive: authority('archive', 3502)};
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

// Times in seconds. Every accuracy is one second. The token of tsa (the stamp of the archive rows, the token of the evidence record
// and the signature timestamp) is at T; the CAdES archive timestamp at T + 200; the OCSP responses are produced at T + 500 and the
// CRL of the c rows is issued at T + 600.
const T = 1796000000, DAY = 86400, WEEK = 7 * DAY;
const times = {token: T, archiveTimestamp: T + 200, record: T + 500, crl: T + 600, evaluatedAt: T + 1000,
  revokedBefore: T - DAY, revokedAfter: T + 100, listedDelegate: T - DAY};
const STATEMENTS = {before: {at: times.revokedBefore, reason: 0}, after: {at: times.revokedAfter, reason: 4}, good: 'good'};

// Delegated responders of the CA of tsa, all of one key and one name. Each names a CRL distribution point; the n delegates also have
// id-pkix-ocsp-nocheck. The faults: v1, the version [0] 00 with extensions; ca01 and ca00, the basicConstraints values 3003010101
// and 3003010100; refused, the CA value 30030101ff (a CA delegate); unsigned, a v1 or ca01 delegate that another key signed under the
// name of the CA.
const S = tsas.tsa;
const RESPONDER_URI = 'https://status.example.test/basic-constraints-form-archive-responder.crl';
const POINT = extension('2.5.29.31', seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(RESPONDER_URI, 'ascii')))))), false);
const NO_CHECK = extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false);
const SIGNS = keyUsage(0x80, 7), OCSP_SIGNING = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false);
const BC = {right: '3000', v1: '3000', ca01: '3003010101', ca00: '3003010100', refused: '30030101ff'};
const responderKey = key(), responderName = name('Basic constraints form archive responder'), otherCaKey = key();
let nextSerial = 3601;
const delegates = {};
for (const mode of ['c', 'n']) for (const [form, signer] of [['right'], ['v1'], ['ca01'], ['ca00'], ['refused'], ['v1-unsigned', otherCaKey],
  ['ca01-unsigned', otherCaKey]]) {
  const fault = form.replace(/-unsigned$/, ''), serial = nextSerial++;
  delegates[`${mode}-${form}`] = {serial, fault, mode, signedBy: signer ? 'other' : 'ca', basicConstraints: BC[fault],
    version: fault === 'v1' ? 'v1' : 'v3', certificate: certify(serial, S.issuerName, signer ?? S.issuerKey, responderName, responderKey,
      [extension('2.5.29.19', hex(BC[fault])), SIGNS, OCSP_SIGNING, POINT, ...(mode === 'n' ? [NO_CHECK] : [])], fault === 'v1' ? 'v1' : 'v3')};
}

// CRLs of the CA of tsa (c rows): complete, issued at times.crl. clean lists only a serial number no certificate of the corpus has;
// the listed CRLs list the faulty delegate of the c rows with keyCompromise.
const ANOTHER = 9999;
const entryOf = ([serial, at, reason]) => seq(integer(serial), time(at), seq(extension('2.5.29.21', enumerated(reason), false)));
const crl = entries => signed(seq(integer(1), ALGORITHM, S.issuerName, time(times.crl), time(times.crl + WEEK), seq(...entries.map(entryOf)),
  tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), S.issuerKey);
const crls = {'crl-clean': crl([[ANOTHER, T - 2 * DAY, 4]]),
  'crl-listed-c-v1': crl([[ANOTHER, T - 2 * DAY, 4], [delegates['c-v1'].serial, times.listedDelegate, 1]]),
  'crl-listed-c-ca01': crl([[ANOTHER, T - 2 * DAY, 4], [delegates['c-ca01'].serial, times.listedDelegate, 1]])};

// OCSP responses about tsa, signed by the responder key, produced at times.record, carrying the named delegates in order. The CertID
// names the CA key.
const ocsp = (status, carried) => {
  const certId = seq(hash.sha256[1], octets(sha256(S.issuerName)), octets(sha256(S.issuerKey.bits)), integer(S.serial));
  const certStatus = status === 'good' ? hex('8000') : tlv(0xa1, time(status.at), tlv(0xa0, enumerated(status.reason)));
  const single = seq(certId, certStatus, time(times.record), tlv(0xa0, time(times.record + WEEK)));
  const data = seq(tlv(0xa1, responderName), time(times.record), seq(single));
  const basic = seq(data, ALGORITHM, bits(sign(null, data, responderKey.privateKey)),
    ...(carried.length ? [tlv(0xa0, seq(...carried.map(id => delegates[id].certificate)))] : []));
  return Object.assign(seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(basic)))), {basic});
};

// The carried sets: a name, and the delegates (with the mode prefix added) in order.
const SETS = {right: ['right'], none: [], refused: ['refused'], 'v1-good-bad': ['right', 'v1'], 'v1-bad-good': ['v1', 'right'],
  'v1-bad-unsigned': ['right', 'v1-unsigned'], v1: ['v1'], 'ca01-good-bad': ['right', 'ca01'], 'ca01-bad-good': ['ca01', 'right'],
  'ca01-bad-unsigned': ['right', 'ca01-unsigned'], ca01: ['ca01'], ca00: ['ca00']};

// The rows. Fields: id | path | mode | carried set | statement | CRL ids | expected. A value is a result string, or '=id' for
// "as id". A record carrying the right delegate is read: in the archive TSA status step it gives REVOKED ARCHIVE_TSA_REVOKED
// when it states the TSA revoked before the stamp, REVOKED_AFTER supported when after it, and NOT_REVOKED_IN_EVIDENCE
// supported when good; on the CAdES and evidence record paths a record before the stamp refuses the entry with the stamp's
// TSA revocation. A record carrying no certificate, or only the CA delegate, has no effect. A record carrying a delegate
// with a form fault (v1, ca01 or ca00), beside the right delegate or alone, and whether or not the CRL lists the faulty one
// or another key signed it, gives the result of the same record with the right delegate.
const READ = 'REVOKED ARCHIVE_TSA_REVOKED', NONE = 'NOT_REVOKED_IN_EVIDENCE supported';
const ARCH_RIGHT = {before: READ, after: 'REVOKED_AFTER supported', good: NONE};
const rows = [];
const add = (id, path, mode, carried, statement, expected, extra = {}) => rows.push({id, path, mode, carried, statement,
  crls: extra.crls ?? (mode === 'c' && path !== 'cades' ? ['crl-clean'] : []), expected, ...extra});
// Archive TSA status; the record revokes the TSA before the stamp (statement before), so that a record read is seen.
for (const X of ['c', 'n']) {
  const a = id => `arch-${X}-${id}`, arch = (id, set, expected, extra) => add(a(id), 'archive', X, set, 'before', expected, extra);
  arch('good', 'right', READ);
  arch('none', 'none', NONE);
  arch('refused', 'refused', `=${a('none')}`);
  arch('v1-good-bad', 'v1-good-bad', `=${a('good')}`);
  arch('v1-bad-good', 'v1-bad-good', `=${a('good')}`);
  if (X === 'c') {
    arch('v1-bad-listed', 'v1-good-bad', `=${a('good')}`, {crls: ['crl-listed-c-v1']});
    arch('v1-bad-unsigned', 'v1-bad-unsigned', `=${a('good')}`);
  }
  arch('v1-bad-alone', 'v1', `=${a('good')}`);
  arch('ca01-good-bad', 'ca01-good-bad', `=${a('good')}`);
  arch('ca01-bad-good', 'ca01-bad-good', `=${a('good')}`);
  if (X === 'c') {
    arch('ca01-bad-listed', 'ca01-good-bad', `=${a('good')}`, {crls: ['crl-listed-c-ca01']});
    arch('ca01-bad-unsigned', 'ca01-bad-unsigned', `=${a('good')}`);
  }
  arch('ca01-bad-alone', 'ca01', `=${a('good')}`);
}
// Archive TSA status: the right delegate, no certificate, and each faulty delegate alone, per statement.
for (const X of ['c', 'n']) for (const st of ['before', 'after', 'good']) {
  const right = `arch-${X}-right-${st}`, none = `arch-${X}-none-${st}`;
  add(right, 'archive', X, 'right', st, ARCH_RIGHT[st]);
  add(none, 'archive', X, 'none', st, NONE);
  add(`arch-${X}-v1-alone-${st}`, 'archive', X, 'v1', st, `=${right}`);
  add(`arch-${X}-ca01-alone-${st}`, 'archive', X, 'ca01', st, `=${right}`);
  add(`arch-${X}-ca00-alone-${st}`, 'archive', X, 'ca00', st, `=${right}`);
}
// The signature timestamp of a CAdES signature and the evidence record, statement before.
const PATH_RIGHT = {cades: 'REJECTED SIGNATURE_TSA_REVOKED', ers: 'REJECTED ARCHIVE_TSA_REVOKED'};
const PATH_NONE = {cades: 'CADES_LTA_BOUND_CLAIMS', ers: 'BOUND_CLAIMS'};
for (const [prefix, path] of [['sig', 'cades'], ['ers', 'ers']]) for (const X of ['c', 'n']) {
  const right = `${prefix}-${X}-right-before`, none = `${prefix}-${X}-none-before`;
  add(right, path, X, 'right', 'before', PATH_RIGHT[path]);
  add(none, path, X, 'none', 'before', PATH_NONE[path]);
  add(`${prefix}-${X}-v1-alone-before`, path, X, 'v1', 'before', `=${right}`);
  add(`${prefix}-${X}-ca01-alone-before`, path, X, 'ca01', 'before', `=${right}`);
  add(`${prefix}-${X}-ca00-alone-before`, path, X, 'ca00', 'before', `=${right}`);
}

// One response per mode, carried set and statement that a row reads.
const ocsps = {};
const ocspId = r => `ocsp-${r.mode}-${r.carried}-${r.statement}`;
for (const r of rows) ocsps[ocspId(r)] ??= ocsp(STATEMENTS[r.statement], SETS[r.carried].map(f => `${r.mode}-${f}`));

// RFC 4998: an evidence record of one SHA-256 chain with one token of tsa at T over the covered object.
const covered = Buffer.from('CertConcord synthetic object for basicConstraints forms of OCSP delegates of a TSA CA\n', 'utf8');
const evidenceRecord = seq(integer(1), seq(hash.sha256[1]), seq(seq(seq(token('tsa', covered, T, 'sha256')))));

// CMS signature over a detached document; the signature timestamp, by tsa at T, has a SHA-256 imprint.
const statusCrl = signed(seq(integer(1), ALGORITHM, caName, time(T + 61), time(T + 61 + WEEK)), caKey);
const statusOcsp = (() => {
  const certId = seq(hash.sha256[1], octets(sha256(caName)), octets(sha256(caKey.bits)), integer(SERIAL));
  const data = seq(tlv(0xa1, caName), time(T + 61), seq(seq(certId, hex('8000'), time(T + 61), tlv(0xa0, time(T + 61 + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(signed(data, caKey)))));
})();
const certificates = [target, ca, tsas.tsa.tsa, tsas.tsa.issuer];
const cms = (content, {certs, records = [], extra = []}, reuse) => {
  const attributes = set(seq(OID.contentType, set(OID.data)), seq(OID.messageDigest, set(octets(sha512(content)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(target))))))));
  const s = reuse ?? (() => {
    const signature = sign(null, attributes, signerKey.privateKey);
    const value = token('tsa', signature, T, 'sha256');
    return {signature, value, stamp: seq(OID.signatureTimeStamp, set(value))};
  })();
  const fields = [integer(1), seq(caName, integer(SERIAL)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM, octets(s.signature)];
  const sorted = [...records].sort(Buffer.compare);
  const bytes = seq(OID.signedData, tlv(0xa0, seq(integer(sorted.some(m => m[0] === 0xa1) ? 5 : 1), set(hash.sha512[1]), seq(OID.data),
    tlv(0xa0, ...[...certs].sort(Buffer.compare)), ...(sorted.length ? [tlv(0xa1, ...sorted)] : []),
    set(seq(...fields, tlv(0xa1, ...[s.stamp, ...extra].sort(Buffer.compare)))))));
  return {...s, bytes, fields};
};
// CAdES: EN 319 122-1 clause 5.5.3, archive-time-stamp-v3 with ats-hash-index-v3; the later records follow it.
const cadesDocument = Buffer.from('CertConcord synthetic CAdES document for basicConstraints forms of OCSP delegates\n', 'utf8');
const baseRecords = [statusCrl, tlv(0xa1, OID.riOcsp, statusOcsp)];
const lt = cms(cadesDocument, {certs: certificates, records: baseRecords});
const archiveExtra = (() => {
  const over = value => octets(sha512(value)), values = [over(cat(OID.signatureTimeStamp, lt.value))];
  const index = seq(hash.sha512[1], seq(...[...certificates].sort(Buffer.compare).map(over)), seq(...[...baseRecords].sort(Buffer.compare).map(over)), seq(...values));
  const value = token('archive', cat(OID.data, sha512(cadesDocument), ...lt.fields, index), times.archiveTimestamp, 'sha512', [seq(OID.hashIndexV3, set(index))]);
  return seq(OID.archiveTimeStampV3, set(value));
})();
const cadesWith = (ocspDer, crlDers) => cms(cadesDocument, {certs: certificates,
  records: [...baseRecords, ...crlDers, tlv(0xa1, OID.riOcsp, ocspDer)], extra: [archiveExtra]}, lt).bytes;
const documents = {};
const documentId = r => `cades-${r.mode}-${r.carried}-${r.statement}`;
for (const r of rows) if (r.path === 'cades') {
  r.crls = r.mode === 'c' ? ['crl-clean'] : [];
  documents[documentId(r)] ??= cadesWith(ocsps[ocspId(r)], r.crls.map(id => crls[id]));
}

const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
const value = text => text.startsWith('=') ? {sameAs: text.slice(1)} : text;
const cases = rows.map(r => ({id: r.id, path: r.path, mode: r.mode, carried: SETS[r.carried].map(f => `${r.mode}-${f}`), set: r.carried,
  statement: r.statement, ocsp: ocspId(r), crls: r.crls, ...(r.path === 'cades' ? {document: documentId(r)} : {}),
  ...(r.path === 'ers' ? {record: 'evidence-record'} : {}),
  expected: value(r.expected)}));
const objects = {superior, ca, target, 'tsa-issuer': tsas.tsa.issuer, tsa: tsas.tsa.tsa, 'archive-issuer': tsas.archive.issuer,
  'archive-tsa': tsas.archive.tsa, covered, document: cadesDocument, 'evidence-record': evidenceRecord,
  ...Object.fromEntries(Object.entries(delegates).map(([id, x]) => [`delegate-${id}`, x.certificate])), ...crls, ...ocsps, ...documents};
writeFileSync(OUTPUT, `${JSON.stringify({format: 'basic-constraints-form-archive-v1',
  description: 'OCSP responses about one TSA from delegated responders of its CA, all of one key and one name, carrying a right delegate, ' +
    'delegates with a form fault, a CA delegate or a faulty delegate another key signed; read by the archive TSA status step on one stamp ' +
    'of the TSA (path archive), by an evidence record of one token of the TSA (path ers) and by a CAdES B-LTA signature whose signature ' +
    'timestamp is by the TSA (path cades). c rows: delegates without id-pkix-ocsp-nocheck and a complete CRL of the CA; n rows: delegates ' +
    'with nocheck and no CRL of the CA. Every signature is ML-DSA-87; every key was generated in memory and discarded.',
  sourceId: 'basic-constraints-form-archive-source', policyOid: POLICY, maxAccuracyMicros: 2000000, crlDistributionPoint: CRL_URI,
  compromiseMode: 'use-invalidity-date', times, mtcPolicy, rows: cases.length,
  delegates: Object.fromEntries(Object.entries(delegates).map(([id, x]) => [`delegate-${id}`, {serial: x.serial, mode: x.mode, fault: x.fault,
    version: x.version, basicConstraints: x.basicConstraints, signedBy: x.signedBy, noCheck: x.mode === 'n'}])),
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, item(bytes)])), cases}, null, 2)}\n`);
console.log(cases.length, 'rows;', Object.keys(ocsps).length, 'OCSP;', Object.keys(documents).length, 'documents');
