import {certsForm, ecdsaForm, recordEnvelope, responseForm, stringForm} from './record-exits-form.mjs';
import {fixtureParts, fixtureSignatures} from './record-fixture-parts.mjs';
// Writes vectors/raw-later-record-receipts.json: one CAdES, PAdES and JAdES B-LTA document, some variants, and the status records and
// evidence records that a test adds after the archive timestamp (profile section P6.2, records added later). Every signature
// is ML-DSA. Every key is generated in memory and discarded; only public certificates, documents and records are written. The
// corpus is generated once and frozen.
// Usage: node tools/later-record-receipts-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {children, content, one, raw} from '../reference/der.mjs';

const OUTPUT = process.argv[2] ?? new URL('../vectors/raw-later-record-receipts.json', import.meta.url);
const TYPE = 'ml-dsa-87';
const recordExitFixtures = process.argv[3] === '--record-exits';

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
  revocationValues: oid('1.2.840.113549.1.9.16.2.24'), riOcsp: oid('1.3.6.1.5.5.7.16.2'), ocspBasic: oid('1.3.6.1.5.5.7.48.1.1')};
// RFC 9881 section 2 and RFC 9882: ML-DSA-87 without parameters.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync(TYPE);
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  // An ML-DSA-87 public key has 2592 bytes.
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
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

// One MTC CA with two logs: log 1 holds the standalone certificates, each cosigned as its own one-entry subtree, and log 2 the
// relative ones. caNoSign is a second representation of the CA with the same key and name, without digitalSignature.
const FIRST = 1n << 48n, SECOND = 2n << 48n, LAST = SECOND + 255n, CA_ID = hex('81fd5918'), ARC = 'oid/1.3.6.1.4.1.32473.24';
const CRL_URI = 'https://status.example.test/later-record.crl';
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), signerKey = key(), responderKey = key(), otherKey = key(), strangerKey = key();
const superiorName = name('Synthetic later record superior'), signerName = name('Later record document signer');
const responderName = name('Later record OCSP responder'), otherName = name('Later record second OCSP responder');
const range = extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(FIRST), integer(LAST)));
const superior = certify(1, superiorName, superiorKey, superiorName, superiorKey, CA);
const ca = certify(2, superiorName, superiorKey, caName, caKey, [...CA, range]);
const caNoSign = certify(3, superiorName, superiorKey, caName, caKey, [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x06, 1), range]);
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const cosigner = Buffer.from(ARC), LABEL = Buffer.from('subtree/v1\n\0', 'ascii');
const witnesses = recordExitFixtures ? [
  {id: hex('81fd5919'), origin: Buffer.from('oid/1.3.6.1.4.1.32473.25'), key: key()},
  {id: hex('81fd591a'), origin: Buffer.from('oid/1.3.6.1.4.1.32473.26'), key: key()}
] : [];
const statement = (log, start, end, root, at = 0, member = cosigner) => {
  const origin = Buffer.from(`${ARC}.0.${log}`);
  return cat(LABEL, Buffer.from([member.length]), member, uint(at, 8), Buffer.from([origin.length]), origin, uint(start, 8), uint(end, 8), root);
};
const mtc = (serial, subject, k, extensions, {version = VERSION, witness = witnesses[0]} = {}) => {
  const log = Number(serial >> 48n), index = Number(serial & (FIRST - 1n)), relative = log === 2, fields = tlv(0xa3, seq(...extensions));
  const keyAlgorithm = raw(children(one(k.spki, 0x30))[0]);
  const leaf = sha256(hex('00'), hex('00000001'), version, caName, VALIDITY, subject, keyAlgorithm, octets(sha256(k.spki)), fields);
  const row = ({id, origin, key}) => {
    const signature = sign(null, statement(log, index, index + 1, leaf, 0, origin), key.privateKey);
    return cat(Buffer.from([id.length]), id, uint(signature.length, 2), signature);
  };
  const rows = relative ? Buffer.alloc(0) : cat(row({id: CA_ID, origin: cosigner, key: caKey}), ...(witness ? [row(witness)] : []));
  return {leaf, serial, key: k, der: seq(seq(version, integer(serial), MTC_PROOF, caName, VALIDITY, subject, k.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(index, 6), uint(index + 1, 6), uint(0, 2), uint(rows.length, 3), rows)))};
};
const targetExtensions = [keyUsage(0x80, 7),
  extension('2.5.29.31', seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(CRL_URI, 'ascii')))))), false)];
const responderExtensions = [keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false),
  extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false)];
const target = mtc(FIRST, signerName, signerKey, targetExtensions), relativeTarget = mtc(SECOND, signerName, signerKey, targetExtensions);
const responder = mtc(FIRST + 1n, responderName, responderKey, responderExtensions);
// The second responder, which no caller names: a standalone and a relative certificate, one without the OCSP signing use, and a
// self-issued X.509 certificate in the name of the CA.
const others = {standalone: mtc(FIRST + 2n, otherName, otherKey, responderExtensions).der, relative: mtc(SECOND + 1n, otherName, otherKey, responderExtensions).der,
  noUse: mtc(FIRST + 3n, otherName, otherKey, [keyUsage(0x80, 7)]).der, x509: certify(9, caName, otherKey, otherName, otherKey, responderExtensions)};
const policy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(FIRST), maxSerial: String(LAST),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};
if (recordExitFixtures) {
  policy.cosigners.push(...witnesses.map((witness, index) => ({idHex: witness.id.toString('hex'), role: 'witness',
    ...(index === 0 ? {publicKeySpkiBase64: witness.key.spki.toString('base64')} : {})})));
  policy.requiredRoles.push('witness');
}

// Two TSAs, each under its own CA: one for the signature timestamp, one for the archive evidence.
const POLICY = '1.3.6.1.4.1.55555.3161.32';
const authority = (label, serial) => {
  const issuerKey = key(), own = key(), issuerName = name(`Synthetic later record ${label} TSA CA`);
  return {serial, issuerKey, issuerName, own, issuer: certify(1, issuerName, issuerKey, issuerName, issuerKey, CA),
    tsa: certify(serial, issuerName, issuerKey, name(`Synthetic later record ${label} TSA`), own, [extension('2.5.29.19', seq()),
      keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))])};
};
const tsas = {signature: authority('signature', 3201), archive: authority('archive', 3202)};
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

// Times in seconds. Every accuracy is one second.
const T = 1796000000;
const times = {signatureTimestamp: T, baseRecord: T - 1, archiveTimestamp: T + 200, laterRecord: T + 500, evidenceRecord: T + 800,
  evaluation: T + 1000, lateRecord: T + 2000};
const WEEK = 7 * 86400, OTHER = FIRST + 200n;
const landmark = Buffer.from(`1\n1 2100000000\n0 0\n`, 'ascii');
const checkpoint = statement(2, 0, 1, relativeTarget.leaf, T);
const relative = {policy: {...policy, representation: 'relative', landmarkPublicationFormat: 'mtc-08-section-6.4.3-lf',
  landmarkPublicationSha256: sha256(landmark).toString('hex'), landmarkAdmittedAt: String(T), minimumTrustedTreeSize: '1',
  landmarkLogOrigin: `${ARC.slice(16)}.0.2`}, landmarkPublication: item(landmark), referenceCheckpoint: {treeSize: 1,
  rootHashHex: relativeTarget.leaf.toString('hex')}, checkpointSignatures: [{idHex: CA_ID.toString('hex'), message: item(checkpoint),
  signature: item(sign(null, checkpoint, caKey.privateKey))}]};

const signFixture = fixtureSignatures(), componentsByRecord = new WeakMap();
const statusSignature = (digest, data, signer) => {
  const make = () => sign(digest, data, signer.privateKey);
  return recordExitFixtures ? signFixture(signer.privateKey, String(digest), data, make) : make();
};

// Status records of the CA. entries: [{serial, at, reason}]; extensions: CRL extensions.
const crl = (issued, entries = [], extensions = [], signer = caKey, {algorithm = ALGORITHM, shape, missing} = {}) => {
  let data = missing === 'empty' ? seq() : seq(integer(1), algorithm, ...(missing === 'issuer' ? [] : [caName]),
    ...(missing === 'thisUpdate' ? [] : [time(issued), time(issued + WEEK)]),
    ...(entries.length ? [seq(...entries.map(({serial = FIRST, at, reason}) => seq(integer(serial), time(at),
      ...(reason === undefined ? [] : [seq(extension('2.5.29.21', tlv(0x0a, Buffer.from([reason])), false))]))))] : []),
    ...(extensions.length ? [tlv(0xa0, seq(...extensions))] : []));
  if (shape === 'signed-indefinite') data = recordEnvelope(data, 'indefinite');
  const signature = statusSignature(null, data, signer);
  const fields = [data, algorithm, signatureBits(signature, shape)];
  if (['fourth-field', 'extra-field'].includes(shape)) fields.push(hex('0500'));
  if (shape === 'extra-field') fields.push(hex('0500'));
  if (shape === 'extra-bytes') fields.push(hex('00'));
  const record = withEnvelope(seq(...fields), shape);
  if (recordExitFixtures) componentsByRecord.set(record, [signature]);
  return record;
};
const single = (issued, status, {serial = FIRST, issuerName = caName} = {}) => seq(seq(hash.sha256[1], octets(sha256(issuerName)),
  octets(sha256(caKey.bits)), integer(serial)), status, time(issued), tlv(0xa0, time(issued + WEEK)));
const GOOD = hex('8000'), UNKNOWN = hex('8200');
const revoked = (at, reason) => tlv(0xa1, time(at), ...(reason === undefined ? [] : [tlv(0xa0, tlv(0x0a, Buffer.from([reason])))]));
const signatureBits = (signature, shape) => stringForm(0x03, shape === 'empty-signature' ? Buffer.alloc(0) : signature,
  shape, tlv, shape === 'unused-bits' ? 1 : shape === 'unused-high' ? 8 : 0);
const withEnvelope = (bytes, shape) => {
  if (shape !== 'nonminimal-length') return recordEnvelope(bytes, shape?.startsWith('basic-') ? undefined : shape);
  const lengthOctets = bytes[1] & 127;
  return cat(Buffer.from([bytes[0], 0x81 + lengthOctets, 0]), bytes.subarray(2));
};
const ocsp = (issued, singles, {by = caName, signer = caKey, certs = [], algorithm = ALGORITHM, digest = null, shape, extensions = [], missing} = {}) => {
  let data = seq(tlv(0xa1, by), ...(missing === 'producedAt' ? [] : [time(issued)]),
    ...(missing === 'responses' ? [] : [seq(...singles)]), ...(extensions.length ? [tlv(0xa1, seq(...extensions))] : []));
  if (shape === 'signed-indefinite') data = recordEnvelope(data, 'indefinite');
  let signedBytes = statusSignature(digest, data, signer);
  if (shape === 'redundant-ecdsa-integer') {
    const [r, s] = children(one(signedBytes, 0x30));
    signedBytes = seq(tlv(2, hex('00'), content(r)), raw(s));
  }
  const value = ecdsaForm(signedBytes, shape, tlv);
  const signature = signatureBits(value, shape);
  const carried = certsForm(certs, shape, tlv);
  const fields = [data, algorithm, signature, ...(carried ? [carried] : [])];
  if (shape === 'extra-field') fields.push(hex('0500'));
  if (shape === 'extra-bytes') fields.push(hex('00'));
  const basic = recordEnvelope(seq(...fields), shape === 'basic-trailing' ? 'trailing' : undefined);
  const response = withEnvelope(responseForm(shape, tlv, OID.ocspBasic, basic), shape);
  if (recordExitFixtures) componentsByRecord.set(response, [value, ...certs]);
  return response;
};
const byResponder = {by: responderName, signer: responderKey}, byOther = certs => ({by: otherName, signer: otherKey, certs});
const L = times.laterRecord, distribution = fields => extension('2.5.29.28', seq(...fields));
const point = uri => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(uri, 'ascii'))));
const groupRange = tlv(0xa3, seq(tlv(0x80, integer(FIRST).subarray(2)), tlv(0x81, integer(FIRST + 1n).subarray(2))));
const records = {
  'crl-revoked': {crl: crl(L, [{at: T}])}, 'crl-hold': {crl: crl(L, [{at: T, reason: 6}])}, 'crl-good': {crl: crl(L)},
  'ocsp-revoked': {ocsp: ocsp(L, [single(L, revoked(T))])}, 'ocsp-hold': {ocsp: ocsp(L, [single(L, revoked(T, 6))])}, 'ocsp-good': {ocsp: ocsp(L, [single(L, GOOD)])},
  'crl-good-late': {crl: crl(times.lateRecord)},
  'responder-revoked': {ocsp: ocsp(L, [single(L, revoked(T))], byResponder)}, 'responder-good': {ocsp: ocsp(L, [single(L, GOOD)], byResponder)},
  'crl-other-key': {crl: crl(L, [{at: T}], [], strangerKey)}, 'ocsp-other-key': {ocsp: ocsp(L, [single(L, revoked(T))], {signer: strangerKey})},
  'unknown-no-certificate': {ocsp: ocsp(L, [single(L, revoked(T))], byOther([]))},
  'unknown-x509': {ocsp: ocsp(L, [single(L, revoked(T))], byOther([others.x509]))},
  'unknown-relative': {ocsp: ocsp(L, [single(L, revoked(T))], byOther([others.relative]))},
  'unknown-no-use': {ocsp: ocsp(L, [single(L, revoked(T))], byOther([others.noUse]))},
  'carried-revoked': {ocsp: ocsp(L, [single(L, revoked(T))], byOther([others.standalone]))},
  'carried-good': {ocsp: ocsp(L, [single(L, GOOD)], byOther([others.standalone]))},
  'carried-other-serial': {ocsp: ocsp(L, [single(L, revoked(T), {serial: OTHER})], byOther([others.standalone]))},
  'carried-relative-target': {ocsp: ocsp(L, [single(L, revoked(T), {serial: SECOND})], byOther([others.standalone]))},
  'ocsp-unknown': {ocsp: ocsp(L, [single(L, UNKNOWN)])}, 'ocsp-other-serial': {ocsp: ocsp(L, [single(L, revoked(T), {serial: OTHER})])},
  'ocsp-other-issuer-first': {ocsp: ocsp(L, [single(L, GOOD, {serial: OTHER, issuerName: superiorName}), single(L, revoked(T))])},
  'crl-other-revoked-after-issue': {crl: crl(L, [{serial: OTHER, at: L + 60}])},
  'crl-revoked-other-after-issue': {crl: crl(L, [{at: T}, {serial: OTHER, at: L + 60}])},
  'crl-referral': {crl: crl(L, [{at: T}], [extension('2.5.29.45', seq(), false)])},
  'crl-ca-certificates': {crl: crl(L, [], [distribution([point(CRL_URI), hex('8201ff')])])},
  'crl-other-partition': {crl: crl(L, [{serial: OTHER, at: T}], [distribution([point('https://status.example.test/other.crl')])])},
  'crl-other-point-revoked': {crl: crl(L, [{at: T}], [distribution([point('https://status.example.test/other.crl')])])},
  'crl-attribute-certificates': {crl: crl(L, [{at: T}], [distribution([point(CRL_URI), hex('8501ff')])])},
  'crl-indirect': {crl: crl(L, [{at: T}], [distribution([point(CRL_URI), hex('8401ff')])])},
  'delta-other-released': {crl: crl(L, [{serial: OTHER, at: T, reason: 8}], [extension('2.5.29.20', integer(9), false), extension('2.5.29.27', integer(8))])},
  'delta-revoked-other-released': {crl: crl(L, [{at: T}, {serial: OTHER, at: T, reason: 8}], [extension('2.5.29.20', integer(9), false), extension('2.5.29.27', integer(8))])},
  'delta-released': {crl: crl(L, [{at: T, reason: 8}], [extension('2.5.29.20', integer(9), false), extension('2.5.29.27', integer(8))])},
  'crl-critical-extension': {crl: crl(L, [{at: T}], [extension('1.3.6.1.4.1.32473.99', hex('0500'))])},
  'crl-group-time': {crl: crl(L, [], [extension('2.5.29.59', seq(seq(groupRange)))])},
  'crl-group-unsupported': {crl: crl(L, [], [extension('2.5.29.59', seq(seq(tlv(0xa3, tlv(0x81, signerName)))))])},
  'crl-announced-unsupported': {crl: crl(L, [], [extension('2.5.29.58', seq(seq(time(L + 60), tlv(0xa2, signerName))))])},
  'crl-scope': {crl: crl(L, [], [extension('2.5.29.44', seq())])}
};
const responderGood = {ocsp: ocsp(times.baseRecord, [single(times.baseRecord, GOOD)], byResponder)}, crlGood = {crl: crl(times.baseRecord)};
const T1 = [tsas.signature.tsa, tsas.signature.issuer];
// The B-LT part of each document. delegated: a record of the responder that the caller names; direct: a CRL of the CA, no responder.
const bases = {
  delegated: {signer: target, certs: [target.der, ca, ...T1, responder.der], record: responderGood},
  'delegated-no-signing-use': {signer: target, certs: [target.der, caNoSign, ...T1, responder.der], record: responderGood},
  direct: {signer: target, certs: [target.der, ca, ...T1], record: crlGood},
  'relative-direct': {signer: relativeTarget, certs: [relativeTarget.der, ca, ...T1], record: crlGood},
  'relative-delegated': {signer: relativeTarget, certs: [relativeTarget.der, ca, ...T1, responder.der],
    record: {ocsp: ocsp(times.baseRecord, [single(times.baseRecord, GOOD, {serial: SECOND})], byResponder)}}
};

// CMS signature over a detached document; the signature timestamp has a SHA-256 imprint.
const member = r => (r.crl ? r.crl : tlv(0xa1, OID.riOcsp, r.ocsp));
const cms = ({signer, certs}, content, {records: carried = [], extra = [], only = false}, reuse) => {
  const attributes = set(seq(OID.contentType, set(OID.data)), seq(OID.messageDigest, set(octets(sha512(content)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(signer.der))))))));
  const s = reuse ?? (() => {
    const signature = sign(null, attributes, signerKey.privateKey), value = token('signature', signature, T, 'sha256');
    return {signature, value, stamp: seq(OID.signatureTimeStamp, set(value))};
  })();
  const fields = [integer(1), seq(caName, integer(signer.serial)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM, octets(s.signature)];
  const members = carried.map(member).sort(Buffer.compare);
  const bytes = seq(OID.signedData, tlv(0xa0, seq(integer(members.some(m => m[0] === 0xa1) ? 5 : 1), set(hash.sha512[1]), seq(OID.data),
    tlv(0xa0, ...(only ? [signer.der] : [...certs]).sort(Buffer.compare)), ...(members.length ? [tlv(0xa1, ...members)] : []),
    set(seq(...fields, tlv(0xa1, ...[s.stamp, ...extra].sort(Buffer.compare)))))));
  return {...s, bytes, fields};
};

// CAdES: EN 319 122-1 clause 5.5.3, archive-time-stamp-v3 with ats-hash-index-v3.
const cadesDocument = Buffer.from('CertConcord synthetic CAdES document for later record checks\n', 'utf8');
const cades = base => {
  const lt = cms(base, cadesDocument, {records: [base.record]}), over = value => octets(sha512(value));
  const index = seq(hash.sha512[1], seq(...[...base.certs].sort(Buffer.compare).map(over)), seq(over(member(base.record))),
    seq(octets(sha512(OID.signatureTimeStamp, lt.value))));
  const covered = cat(OID.data, sha512(cadesDocument), ...lt.fields, index);
  const archive = seq(OID.archiveTimeStampV3, set(token('archive', covered, times.archiveTimestamp, 'sha512', [seq(OID.hashIndexV3, set(index))])));
  return more => cms(base, cadesDocument, {records: [base.record, ...more], extra: [archive]}, lt).bytes;
};
// CAdES-E-ERS: the external-evidence-records attribute over the ContentInfo without it and the document (RFC 4998).
const evidence = contentInfo => {
  const leaves = [sha256(contentInfo), sha256(cadesDocument)].sort(Buffer.compare);
  const stamp = seq(tlv(0xa2, seq(...leaves.map(octets))), token('archive', cat(...leaves), times.evidenceRecord, 'sha256'));
  return seq(OID.externalEvidence, set(seq(integer(1), seq(hash.sha256[1]), seq(seq(stamp)))));
};

// JAdES: ETSI TS 119 182-1, ML-DSA per RFC 9964.
const jades = base => {
  const encode = object => Buffer.from(JSON.stringify(object)).toString('base64url'), b64 = bytes => bytes.toString('base64');
  const values = list => list.map(c => ({x509Cert: b64(c)}));
  const protectedHeader = encode({alg: 'ML-DSA-87', 'x5t#S256': sha256(base.signer.der).toString('base64url'), x5c: [b64(base.signer.der)], iat: T - 60});
  const payload = Buffer.from('CertConcord synthetic JAdES document for later record checks\n', 'utf8').toString('base64url');
  const signature = sign(null, Buffer.from(`${protectedHeader}.${payload}`, 'ascii'), signerKey.privateKey).toString('base64url');
  const stamp = (id, covered, at, imprint) => ({tstTokens: [{val: b64(token(id, Buffer.from(covered, 'ascii'), at, imprint))}]});
  const etsiU = [encode({sigTst: stamp('signature', signature, T, 'sha256')}), encode({tstVD: {xVals: values(T1)}}),
    encode({xVals: values(base.certs.filter(c => c !== base.signer.der && !T1.includes(c)))}), encode({rVals: {ocspVals: [b64(base.record.ocsp)]}})];
  etsiU.push(encode({arcTst: stamp('archive', `${payload}.${protectedHeader}.${signature}.${etsiU.join('')}`, times.archiveTimestamp, 'sha512')}));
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
const pades = base => {
  const signature = content => cms(base, content, {only: true}).bytes;
  const room = reserved(signature(Buffer.alloc(0)).length);
  let out = append(Buffer.from('%PDF-1.7\n%\xe2\xe3\xcf\xd3\n', 'latin1'), [[1, catalog('4 0 R')], [2, '<</Type/Pages/Kids[3 0 R]/Count 1>>'],
    [3, page('4 0 R')], [4, widget('Signature1', 5)],
    [5, `<</Type/Sig/Filter/Adobe.PPKLite/SubFilter/ETSI.CAdES.detached/M(D:${stampText(T - 60)})${RANGE}/Contents<${'0'.repeat(2 * room)}>>>`]], 9);
  out = fill(out, room, signature);
  out = append(out, [[1, catalog('4 0 R', 9)], [9, '<</Type/DSS/Certs[10 0 R 11 0 R 12 0 R 13 0 R 14 0 R]/CRLs[]/OCSPs[15 0 R]>>'],
    ...[...base.certs, base.record.ocsp].map((bytes, i) => [10 + i, stream(bytes)])], 16);
  const stampRoom = reserved(token('archive', Buffer.alloc(0), times.archiveTimestamp, 'sha512').length);
  out = append(out, [[1, catalog('4 0 R 16 0 R', 9)], [3, page('4 0 R 16 0 R')], [16, widget('DocTimeStamp16', 17)],
    [17, `<</Type/DocTimeStamp/Filter/Adobe.PPKLite/SubFilter/ETSI.RFC3161${RANGE}/Contents<${'0'.repeat(2 * stampRoom)}>>>`]], 18);
  return fill(out, stampRoom, covered => token('archive', covered, times.archiveTimestamp, 'sha512'));
};

// The combinations of later records that an evidence record covers.
// The record-exit corpus shares one set of long-term documents across all later records.
function recordExitData() {
  const rows = [], fixtures = {};
  const {blobs, describe} = fixtureParts();
  const add = (id, kind, data, expected, number = 'later') => {
    fixtures[id] = {kind, ...describe(data, componentsByRecord.get(data) ?? [])};
    rows.push({id, number, vector: 'later-signed', later: [id], expected});
  };
  const bound = 'LTA_BOUND_CLAIMS';
  const supported = '2.16.840.1.101.3.4.3.19';
  const schemes = {
    'proven-outside': seq(oid(supported), hex('0500')),
    'wrong-key': seq(oid(supported), hex('0500')),
    'unknown-algorithm': seq(oid('1.3.6.1.4.1.32473.24.30')),
    'other-key-kind': seq(oid('1.2.840.113549.1.1.11'), hex('0500'))
  };
  const statements = {
    'in-time': {entries: [{at: T, reason: 1}], status: revoked(T, 1)},
    'after': {entries: [{at: T + 5, reason: 1}], status: revoked(T + 5, 1)},
    'other-target': {entries: [{serial: OTHER, at: T}], status: revoked(T), serial: OTHER},
    'content-fault': {entries: [{at: T, reason: 1}], status: revoked(T, 1),
      extensions: [extension('1.3.6.1.4.1.32473.24.31', hex('0500'))]}
  };
  const signers = {ca: {signer: caKey}, given: byResponder, carried: byOther([others.standalone])};
  for (const [kind, authors] of [['CRL', ['ca']], ['OCSP', Object.keys(signers)]]) {
    const make = (author, statement, options) => kind === 'CRL' ?
      crl(L, statement.entries, statement.extensions, options.signer ?? caKey, options) :
      ocsp(L, [single(L, statement.status, {serial: statement.serial})], {...signers[author], ...options, extensions: statement.extensions});
    for (const author of authors) {
      for (const [scheme, algorithm] of Object.entries(schemes)) for (const [statement, content] of Object.entries(statements)) {
        const unread = ['proven-outside', 'unknown-algorithm'].includes(scheme) && statement !== 'other-target';
        add(['later', kind.toLowerCase(), author, scheme, statement].join('-'), kind,
          make(author, content, {algorithm, ...(scheme === 'wrong-key' ? {signer: strangerKey} : {})}),
          unread ? 'UNSUPPORTED/' + kind + '_SIGNATURE_ALGORITHM_UNSUPPORTED' : bound);
      }
      for (const shape of ['unused-bits', 'nonminimal-length', ...(kind === 'CRL' ? ['fourth-field'] : [])])
        add(['later', kind.toLowerCase(), author, shape].join('-'), kind, make(author, statements['in-time'], {shape}),
          'REJECTED/DER_MALFORMED', shape === 'nonminimal-length' ? 10 : 9);
    }
  }
  const ec = generateKeyPairSync('ec', {namedCurve: 'P-256'});
  const ecResponder = {privateKey: ec.privateKey, spki: ec.publicKey.export({type: 'spki', format: 'der'})};
  const ecResponderDer = mtc(FIRST + 13n, otherName, ecResponder, responderExtensions).der;
  add('later-ocsp-carried-redundant-ecdsa-integer', 'OCSP', ocsp(L, [single(L, revoked(T))], {
    by: otherName, signer: ecResponder, certs: [ecResponderDer], digest: 'sha256',
    algorithm: seq(oid('1.2.840.10045.4.3.2')), shape: 'redundant-ecdsa-integer'
  }), 'REJECTED/DER_MALFORMED', 9);
  const scopes = {
    delta: [[extension('2.5.29.20', integer(9), false), extension('2.5.29.27', integer(8))], 'REJECTED/CADES_LT_REVOKED'],
    ca: [[distribution([point(CRL_URI), hex('8201ff')])], 'UNSUPPORTED/CRL_PARTITION_UNSUPPORTED'],
    reasons: [[distribution([point(CRL_URI), hex('83020640')])], 'REJECTED/CADES_LT_REVOKED'],
    distribution: [[distribution([point('https://status.example.test/other.crl')])], 'REJECTED/CADES_LT_REVOKED'],
    referrals: [[extension('2.5.29.45', seq(), false)], 'UNSUPPORTED/CRL_STATUS_REFERRAL_UNSUPPORTED']
  };
  for (const [scope, [extensions, expected]] of Object.entries(scopes)) for (const listed of [true, false])
    add('later-crl-' + scope + '-' + (listed ? 'listed' : 'unlisted'), 'CRL', crl(L, listed ? [{at: T, reason: 1}] : [], extensions),
      listed ? expected : bound, scope === 'referrals' ? 13 : 'later');
  const variants = {
    open: [mtc(FIRST + 10n, otherName, otherKey, responderExtensions, {witness: witnesses[1]}).der, 'INDETERMINATE/MTC_COSIGNER_KEY_UNAVAILABLE'],
    version: [mtc(FIRST + 11n, otherName, otherKey, responderExtensions, {version: tlv(0xa0, integer(0))}).der, 'REJECTED/CADES_LT_RESPONDER_PROOF'],
    ca: [mtc(FIRST + 12n, otherName, otherKey, [extension('2.5.29.19', seq(hex('010101')), false), ...responderExtensions]).der, 'REJECTED/CADES_LT_RESPONDER_PROOF'],
    relative: [others.relative, bound]
  };
  for (const [variant, [der, expected]] of Object.entries(variants)) {
    for (const [statement, status, serial] of [['revoked', revoked(T), FIRST], ['unknown', UNKNOWN, FIRST], ['other-target', revoked(T), OTHER]])
      add('later-carried-' + variant + '-' + statement, 'OCSP', ocsp(L, [single(L, status, {serial})], byOther([der])),
        statement === 'revoked' ? expected : bound);
    if (variant === 'relative') continue;
    for (const [order, certs] of [['good-first', [others.standalone, der]], ['fault-first', [der, others.standalone]]])
      add('later-carried-' + variant + '-' + order, 'OCSP', ocsp(L, [single(L, GOOD)], byOther(certs)), 'REJECTED/CADES_LT_RESPONDER_PROOF');
  }
  add('later-crl-scope-content-fault', 'CRL', crl(L, [],
    [...scopes.ca[0], extension('1.3.6.1.4.1.32473.24.31', hex('0500'))]), 'UNSUPPORTED/CRL_PARTITION_UNSUPPORTED');
  add('later-crl-revocation-precedence', 'CRL', crl(L, [{at: T, reason: 1}]), 'REJECTED/CADES_LT_REVOKED');
  for (const [id, later] of [
    ['held-before-revocation', ['later-carried-open-revoked', 'later-crl-revocation-precedence']],
    ['held-after-revocation', ['later-crl-revocation-precedence', 'later-carried-open-revoked']]
  ]) rows.push({id: 'later-' + id, number: 'later', vector: 'later-signed', later, expected: 'REJECTED/CADES_LT_REVOKED'});
  const review = (letter, id, kind, der, expected, details = {}) => {
    add('review-later-' + letter + '-' + id, kind, der, expected, 'review-' + letter);
    Object.assign(rows.at(-1), details);
  };
  const derError = 'REJECTED/DER_MALFORMED';
  for (const [author, options] of Object.entries(signers)) {
    for (const [label, algorithm] of [['profile', ALGORITHM], ['outside', schemes['proven-outside']]]) {
      for (const shape of ['certs-empty', 'certs-unreadable', 'certs-wrong-tag', ...(author === 'carried' ?
        ['certs-wrong-list', 'certs-prefix', 'certs-two-lists'] : [])]) {
        const lost = author === 'carried' && ['certs-empty', 'certs-unreadable'].includes(shape);
        review('m', 'ocsp-' + author + '-' + shape + '-' + label, 'OCSP',
          ocsp(L, [single(L, revoked(T, 1))], {...options, algorithm, shape}), lost ? bound : derError);
      }
    }
    for (const shape of ['bit-definite', 'bit-indefinite', 'bit-wrong-tag', 'bit-early-unused', 'bit-last-unused',
      'octet-definite', 'octet-indefinite', 'octet-wrong-tag']) {
      const unread = !shape.endsWith('wrong-tag') && shape !== 'bit-early-unused';
      review('n', 'ocsp-' + author + '-' + shape, 'OCSP',
        ocsp(L, [single(L, revoked(T, 1))], {...options, shape}), unread ? derError : bound);
    }
    review('o', 'ocsp-' + author + '-signed-indefinite', 'OCSP',
      ocsp(L, [single(L, revoked(T, 1))], {...options, shape: 'signed-indefinite'}), derError);
  }
  for (const shape of ['bit-definite', 'bit-indefinite', 'bit-wrong-tag', 'bit-early-unused', 'bit-last-unused', 'bit-part-overrun'])
    review('n', 'crl-ca-' + shape, 'CRL', crl(L, [{at: T, reason: 1}], [], caKey, {shape}),
      ['bit-wrong-tag', 'bit-early-unused', 'bit-part-overrun'].includes(shape) ? bound : derError);
  review('o', 'crl-ca-signed-indefinite', 'CRL', crl(L, [{at: T, reason: 1}], [], caKey, {shape: 'signed-indefinite'}), derError);
  review('n', 'ocsp-ca-response-bytes-overrun', 'OCSP',
    ocsp(L, [single(L, revoked(T, 1))], {shape: 'response-bytes-overrun'}), bound);
  const unknownAlgorithm = schemes['unknown-algorithm'];
  const tail = seq(oid(supported + '.0'));
  const offCurve = {spki: seq(seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7')), bits(cat(hex('04'), Buffer.alloc(64, 1))))};
  const offCurveDer = mtc(FIRST + 14n, otherName, offCurve, responderExtensions).der;
  for (const shape of [undefined, 'unused-bits', 'nonminimal-length'])
    review('a', 'off-curve-' + (shape ?? 'strict'), 'OCSP',
      ocsp(L, [single(L, revoked(T))], {...byOther([offCurveDer]), shape}), 'UNSUPPORTED/OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED',
      {noncanonical: shape === 'nonminimal-length'});
  for (const [id, algorithm] of [
    ['rsa-tail', seq(oid('1.2.840.113549.1.1.14.0'))],
    ['pss-hash-tail', seq(oid('1.2.840.113549.1.1.10'), seq(tlv(0xa0, seq(oid('2.16.840.1.101.3.4.2.1.0')))))]
  ]) for (const kind of ['CRL', 'OCSP'])
    review('b', kind.toLowerCase() + '-' + id, kind, kind === 'CRL' ? crl(L, [{at: T}], [], caKey, {algorithm}) :
      ocsp(L, [single(L, revoked(T))], {algorithm}), id === 'pss-hash-tail' ? bound : 'UNSUPPORTED/' + kind + '_SIGNATURE_ALGORITHM_UNSUPPORTED');
  const rsaKeys = generateKeyPairSync('rsa', {modulusLength: 2048});
  const rsaResponder = {privateKey: rsaKeys.privateKey, spki: rsaKeys.publicKey.export({type: 'spki', format: 'der'})};
  const rsaDer = mtc(FIRST + 15n, otherName, rsaResponder, responderExtensions).der;
  review('b', 'rsa-responder-pss-hash-tail', 'OCSP', ocsp(L, [single(L, revoked(T))], {
    by: otherName, signer: rsaResponder, certs: [rsaDer], digest: 'sha256',
    algorithm: seq(oid('1.2.840.113549.1.1.10'), seq(tlv(0xa0, seq(oid('2.16.840.1.101.3.4.2.1.0')))))
  }), 'UNSUPPORTED/OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  for (const kind of ['CRL', 'OCSP']) {
    const make = ({statement = 'in-time', signer, issued = L, extensions, ...options} = {}) => {
      const content = statements[statement];
      return kind === 'CRL' ? crl(issued, content.entries, extensions ?? [], signer, options) :
        ocsp(issued, [single(issued, content.status, {serial: content.serial})], {signer, ...options});
    };
    const label = kind.toLowerCase();
    review('b', label + '-oid-tail', kind, make({algorithm: tail, signer: strangerKey}), 'UNSUPPORTED/' + kind + '_SIGNATURE_ALGORITHM_UNSUPPORTED');
    for (const count of [5, 6, 7, 8, 126])
      review('c', label + '-length-' + count, kind, make({shape: 'length-' + count}), derError);
    review('c', label + '-oversize', kind, make({shape: 'oversize'}), bound, {noncanonical: true});
    for (const [name, algorithm] of [['known', ALGORITHM], ['unknown', unknownAlgorithm]])
      review('d', label + '-empty-' + name, kind, make({shape: 'empty-signature', algorithm}), bound);
    review('d', label + '-unused-high', kind, make({shape: 'unused-high'}), derError);
    for (const shape of ['extra-field', 'extra-bytes', 'trailing', ...(kind === 'OCSP' ? ['basic-trailing'] : [])]) {
      review('e', label + '-' + shape, kind, make({shape, ...(kind === 'OCSP' ? byOther([others.standalone]) : {})}),
        kind === 'OCSP' && shape === 'extra-field' ? 'REJECTED/CADES_LT_RESPONDER_PROOF' : derError);
      review('e', label + '-' + shape + '-wrong-key', kind,
        make({shape, signer: strangerKey, ...(kind === 'OCSP' ? {by: otherName, certs: [others.standalone]} : {})}), bound,
        {noncanonical: shape === 'trailing'});
    }
    review('f', label + '-other-target', kind, make({shape: 'unused-bits', statement: 'other-target'}), derError);
    review('f', label + '-other-target-after-evaluation', kind,
      make({shape: 'unused-bits', statement: 'other-target', issued: times.lateRecord}), 'REJECTED/CADES_LT_EVALUATION_TIME');
    if (kind === 'OCSP') for (const missing of ['producedAt', 'responses'])
      review('l', label + '-carried-' + missing, kind, make({shape: 'unused-bits', missing, ...byOther([others.standalone])}), 'CODED');
    for (const missing of kind === 'CRL' ? ['empty', 'issuer', 'thisUpdate'] : ['producedAt', 'responses'])
      review('g', label + '-' + missing, kind, make({shape: 'unused-bits', missing}), 'CODED');
    review('k', label + '-unknown-silent', kind, make({shape: 'length-6', statement: 'other-target', algorithm: unknownAlgorithm}),
      bound, {noncanonical: true});
  }
  for (const shape of ['ecdsa-length', 'ecdsa-trailing', 'ecdsa-third']) {
    for (const [suffix, signer] of [['verified', ecResponder], ['wrong-key', {privateKey: generateKeyPairSync('ec', {namedCurve: 'P-256'}).privateKey}]])
      review('e', shape + '-' + suffix, 'OCSP', ocsp(L, [single(L, revoked(T))], {
        by: otherName, signer, certs: [ecResponderDer], digest: 'sha256', algorithm: seq(oid('1.2.840.10045.4.3.2')), shape
      }), suffix === 'verified' ? derError : bound);
  }
  review('g', 'unsigned-empty-crl', 'CRL', crl(L, [], [], strangerKey, {missing: 'empty', shape: 'empty-signature'}),
    bound, {unauthenticated: 1});
  for (const [label, extensions] of Object.entries({referrals: scopes.referrals[0],
    attributes: [distribution([point(CRL_URI), hex('8501ff')])], ca: scopes.ca[0], unlimited: []}))
    review('h', label, 'CRL', crl(times.lateRecord, [], extensions, caKey, {shape: 'unused-bits'}),
      extensions.length ? derError : 'REJECTED/CADES_LT_EVALUATION_TIME');
  for (const [label, algorithm] of [['outside', schemes['proven-outside']], ['unknown', unknownAlgorithm]])
    review('i', label, 'OCSP', ocsp(L, [single(L, UNKNOWN)], {algorithm}), bound);
  review('assert', 'carried-attribution-time', 'OCSP',
    ocsp(times.lateRecord, [single(times.lateRecord, revoked(T))], {...byOther([others.standalone]), shape: 'unused-bits'}),
    'REJECTED/CADES_LT_EVALUATION_TIME');
  review('assert', 'given-attribution-time', 'OCSP',
    ocsp(times.lateRecord, [single(times.lateRecord, revoked(T))], {...byResponder, shape: 'unused-bits'}),
    'REJECTED/CADES_LT_EVALUATION_TIME');
  return {rows, fixtures, blobs, describe};
}

const evidenceCombinations = [[], ['crl-revoked'], ['crl-hold'], ['crl-good'], ['ocsp-revoked'], ['ocsp-hold'], ['ocsp-good'], ['responder-good'],
  ['crl-other-key'], ['unknown-no-certificate'], ['crl-other-key', 'unknown-no-certificate'], ['carried-revoked'], ['ocsp-other-serial'],
  ['crl-other-partition'], ['crl-revoked', 'ocsp-good'], ['crl-good', 'ocsp-revoked'], ['crl-hold', 'ocsp-revoked'], ['crl-revoked', 'ocsp-hold']];
if (recordExitFixtures) {
  const {rows, fixtures, blobs, describe} = recordExitData();
  const base = bases.delegated;
  const shared = bytes => describe(bytes, [bytes]);
  const documentParts = [...base.certs, ...Object.values(tsas).flatMap(a => [a.tsa, a.issuer]), responderGood.ocsp];
  writeFileSync(OUTPUT, JSON.stringify({rows, data: {
    policyOid: POLICY, crlDistributionPoint: CRL_URI, times, mtcPolicy: policy, document: item(cadesDocument),
    certificates: {ca: shared(ca), target: shared(target.der), responder: shared(responder.der)},
    tsas: Object.fromEntries(Object.entries(tsas).map(([id, a]) => [id, {tsa: shared(a.tsa), issuer: shared(a.issuer)}])),
    documents: {cades: {delegated: describe(cades(base)([]), documentParts)},
      pades: {delegated: describe(pades(base), documentParts)}, jades: {delegated: item(jades(base))}},
    baseRecords: {delegated: shared(responderGood.ocsp)}, records: fixtures, blobs
  }}));
  process.exit();
}
const cadesParts = Object.fromEntries(Object.entries(bases).map(([id, base]) => [id, cades(base)]));
const documents = {cades: Object.fromEntries(Object.entries(cadesParts).map(([id, make]) => [id, item(make([]))])),
  pades: Object.fromEntries(['delegated', 'delegated-no-signing-use'].map(id => [id, item(pades(bases[id]))])),
  jades: Object.fromEntries(['delegated', 'delegated-no-signing-use'].map(id => [id, item(jades(bases[id]))]))};
const corpus = {
  format: 'original-later-record-receipts-corpus-v1',
  description: 'B-LTA documents and status records that a test adds after the archive timestamp. One MTC CA (superior, a CA representation ' +
    'and one without digitalSignature), a standalone and a relative target, the OCSP responder that the caller names and a second one ' +
    'that it does not name; two TSAs under their own CAs. delegated and relative-delegated carry a GOOD response of the first responder ' +
    'issued at baseRecord, direct and relative-direct a CRL of the CA that lists nothing. Each entry of records is issued at laterRecord, ' +
    'crl-good-late at lateRecord; a revocation or hold is effective at signatureTimestamp. evidence holds for a combination of records, ' +
    'joined by +, an evidence record attribute over the delegated CAdES document with those records and the detached document. times is in ' +
    'seconds and every timestamp has one-second accuracy. Every signature is ML-DSA-87 and every key was generated in memory and discarded.',
  policyOid: POLICY, crlDistributionPoint: CRL_URI, times, mtcPolicy: policy, relative, document: item(cadesDocument),
  certificates: {superior: item(superior), ca: item(ca), 'ca-no-signing-use': item(caNoSign), target: item(target.der),
    'relative-target': item(relativeTarget.der), responder: item(responder.der),
    ...Object.fromEntries(Object.entries(others).map(([id, c]) => [`second-responder-${id}`, item(c)]))},
  tsas: Object.fromEntries(Object.entries(tsas).map(([id, a]) => [id, {tsa: item(a.tsa), issuer: item(a.issuer)}])), documents,
  baseRecords: {delegated: item(responderGood.ocsp), direct: item(crlGood.crl), 'relative-delegated': item(bases['relative-delegated'].record.ocsp)},
  records: Object.fromEntries(Object.entries(records).map(([id, r]) => [id, {kind: r.crl ? 'CRL' : 'OCSP', ...item(r.crl ?? r.ocsp)}])),
  evidence: Object.fromEntries(evidenceCombinations.map(ids => [ids.join('+') || 'none', item(evidence(cadesParts.delegated(ids.map(id => records[id]))))]))
};
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
console.log(Object.entries(documents).map(([f, d]) => `${f} ${Object.values(d).map(x => x.bytes).join(' ')}`).join('\n'));
