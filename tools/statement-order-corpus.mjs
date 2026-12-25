// Writes vectors/raw-statement-order.json: CRLs that state the revocation or the hold of one document signer more than once, by a listed
// entry, by revokedGroups and toBeRevoked groups (ITU-T X.509 (10/2019) sections 9.5.2.6 and 9.5.2.7), or by two
// reason-partitioned CRLs, with publication heads for the history and one CAdES, PAdES and JAdES document each at B-LT and B-LTA. No signature
// of a B-LT document covers its CRLs, so the test puts each CRL into them; it adds later records to the B-LTA documents (profile sections P1.2.9,
// P2.3 and P6.2). Every signature is ML-DSA-87. Every key is generated in memory and discarded; only public certificates, records and
// documents are written. The corpus is generated once and frozen.
// Usage: node tools/statement-order-corpus.mjs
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
  groups: list => extension('2.5.29.59', seq(...list.map(([reason, when, {serial = SERIAL} = {}]) => seq(...code(reason),
    ...(when === null ? [] : [tlv(0x82, Buffer.from(stampText(at(when))))]), tlv(0xa3, seq(tlv(0x80, content(serial)), tlv(0x81, content(serial + 1n))))))))
};
const FLAGS = {compromise: hex('0560'), rest: hex('071f80')};
const crl = ({issued = 0, entries = [], extensions = [], number = 1, reasons}) => {
  const [issuerName, issuerKey, own] = reasons ? [cName, cKey, ORDINARY] : [caName, caKey, SERIAL];
  return signed(seq(integer(1), ALGORITHM, issuerName, time(at(issued)), time(at(issued) + WEEK),
    ...(entries.length ? [seq(...entries.map(entry(own)))] : []), tlv(0xa0, seq(extension('2.5.29.20', integer(number), false),
      ...(reasons ? [extension('2.5.29.28', seq(uri(URI), tlv(0x83, FLAGS[reasons])))] : []), ...extensions.map(([kind, list]) => kinds[kind](list))))), issuerKey);
};

// The CRLs. An id names the statements in their order.
const word = ([reason, when, {invalidity, serial, issuer} = {}]) => [reason, when ?? 'undated', ...(invalidity === undefined ? [] : ['invalidity', invalidity]),
  ...(serial === undefined ? [] : ['other-serial']), ...(issuer === undefined ? [] : [issuer === DNS_ISSUER ? 'dns-issuer' : 'incomparable-issuer'])].join('-');
const NAMES = {toBe: 'to-be', groups: 'groups'};
const spec = (issued, entries, ...extensions) => [[...(entries.length ? ['entry', ...entries.map(word)] : []),
  ...extensions.flatMap(([kind, list]) => [NAMES[kind], ...list.map(word)])].join('-') || 'silent', {issued, entries, extensions}];
const orders = list => [list, [...list].reverse()];
const K = 'key-compromise', S = 'superseded', H = 'hold', N = 'no-reason', C = 'cessation', P = 'privilege-withdrawn';
const specs = Object.fromEntries([
  ['good', {issued: 0}],
  // toBeRevoked groups: every two reasons, the first by the upper bound and the second after it, in both orders.
  ...[K, S, H, N].flatMap(x => [[[x, 10]], [[x, 60]]].map(list => spec(0, [], ['toBe', list]))),
  ...[K, S, H, N].flatMap(x => [K, S, H, N].flatMap(y => orders([[x, 10], [y, 60]]).map(list => spec(0, [], ['toBe', list])))),
  ...[[S, K], [N, K], [H, K], [H, S], [H, P]].flatMap(([x, y]) => orders([[x, 10], [y, 10]]).map(list => spec(0, [], ['toBe', list]))),
  ...[[S, C], [H, K], [K, H]].flatMap(([x, y]) => orders([[x, 60], [y, 90]]).map(list => spec(0, [], ['toBe', list]))),
  ...[0, 1, 2].map(i => spec(0, [], ['toBe', [60, 90, 120].map((when, j) => j === i ? [K, 10] : [j ? H : S, when])])),
  ...[0, 1, 2].map(i => spec(0, [], ['toBe', [60, 90, 120].map((when, j) => j === i ? [H, 10] : [j ? K : S, when])])),
  // Two holds before one revocation.
  ...orders([[H, 20], [H, 10], [K, 60]]).map(list => spec(0, [], ['toBe', list])),
  // A hold and a revocation by the upper bound with a revocation after it.
  ...orders([[H, 20], [K, 10], [S, 60]]).map(list => spec(0, [], ['toBe', list])),
  spec(0, [], ['toBe', [[S, 60], [K, 10, {serial: ANOTHER}]]]), spec(0, [], ['toBe', [[S, 60], [K, 2880]]]), spec(0, [], ['toBe', [[H, 10], [K, 2880]]]),
  // A listed entry beside a group, and groups that cannot be read.
  ...[H, S].flatMap(x => [[K, 25], [K, 60], [H, 25], [K, UNREADABLE]].map(y => spec(20, [[x, 15]], ['toBe', [y]]))),
  ...[H, S].map(x => spec(20, [[x, 15]])), spec(20, [[S, 15]], ['toBe', [[K, 25, {issuer: INCOMPARABLE}]]]), spec(20, [[H, 15]], ['toBe', [[K, 25, {serial: ANOTHER}]]]),
  spec(20, [[S, 15, {invalidity: 10}]], ['toBe', [[H, 25]]]),
  ...orders([[K, UNREADABLE], [K, 25]]).map(list => spec(20, [[H, 15]], ['toBe', list])), ...orders([[H, 25], [K, UNREADABLE]]).map(list => spec(20, [], ['toBe', list])),
  spec(0, [], ['toBe', [[K, 10, {issuer: DNS_ISSUER}]]]), ...[H, S].map(x => spec(20, [[x, 15]], ['toBe', [[K, 25, {issuer: DNS_ISSUER}]]])),
  ...orders([[K, 10], [S, 60, {issuer: DNS_ISSUER}]]).map(list => spec(0, [], ['toBe', list])), ...orders([[K, 25, {issuer: DNS_ISSUER}], [K, 25]]).map(list => spec(20, [[H, 15]], ['toBe', list])),
  ...[25, 40].map(when => spec(50, [[H, when]], ['toBe', [[K, 60]]])), spec(50, [[H, 40]], ['toBe', [[K, UNREADABLE]]]),
  ...[K, H].flatMap(x => [10, 60].flatMap(when => orders([[x, when], [S, 60, {issuer: INCOMPARABLE}]]).map(list => spec(0, [], ['toBe', list])))),
  // revokedGroups, alone and with toBeRevoked in both orders of the two extensions.
  ...[[H, 5, K, 10], [K, 5, H, 10], [S, 5, K, 10], [H, 5, S, 10], [H, null, K, 10], [K, null, H, 10]].flatMap(([x, t, y, u]) => orders([[x, t], [y, u]]).map(list => spec(20, [], ['groups', list]))),
  ...[S, H].map(x => spec(50, [], ['groups', [[x, null]]])), ...orders([[H, 40], [S, null]]).map(list => spec(50, [], ['groups', list])), ...orders([[S, 10], [H, null]]).map(list => spec(50, [], ['groups', list])),
  spec(50, [], ['groups', [[S, null]]], ['toBe', [[K, 60]]]), spec(20, [], ['groups', [[H, 5], [K, 10]]], ['toBe', [[S, 25, {issuer: INCOMPARABLE}]]]),
  ...[[K, 10], [H, 10], [H, null]].flatMap(x => [[K, 25], [S, 25], [H, 25]].flatMap(y => orders([['groups', [x]], ['toBe', [y]]]).map(list => spec(20, [], ...list)))),
  // An entry beside a revokedGroups group, and two entries for one serial: read as negative evidence only.
  ...[[S, 40, K, 10], [K, 40, H, 10], [H, 10, K, 20]].map(([x, t, y, u]) => spec(50, [[x, t]], ['groups', [[y, u]]])),
  spec(50, [[S, 40], [S, 45]], ['toBe', [[K, 60]]]), spec(50, [[S, 40], [S, 45]], ['toBe', [[K, UNREADABLE]]]),
  ...[[[S, 40], [S, 45, {invalidity: 10}]], [[H, 10], [K, 20]], [[S, 40], [H, 10]], [[S, 40], [C, 45]]].flatMap(list => orders(list).map(x => spec(50, x)))]);
const pair = (kind, more) => ([reason, when, options]) => [`${kind}-${reason === null ? 'silent' : word([reason, when, options])}`, {...more, entries: reason === null ? [] : [[reason, when, options]]}];
// Two CRLs of the ordinary CA: compromise, with CRL number 1, covers keyCompromise and cACompromise, and rest, with number 2, every other reason.
for (const [reasons, list] of [['compromise', [[null], [K, 5], [K, 10], [N, 15, {invalidity: 5}], [N, 10, {invalidity: 7}]]], ['rest', [[null], [S, 5], [S, 10], [H, 5], [H, 10], [N, 10, {invalidity: 5}], [N, 10]]]])
  Object.assign(specs, Object.fromEntries(list.map(pair(`part-${reasons}`, {issued: 20, reasons, number: reasons === 'rest' ? 2 : 1}))));
const records = Object.fromEntries(Object.entries(specs).map(([id, s]) => [`crl-${id}`, crl(s)]));

// Publication heads of a log with one or two entries: the consistency proof from one entry to two is the second leaf.
const logKey = key(), monitorKey = key(), logId = 'statement-order-log', monitorId = 'statement-order-monitor';
const head = (entryIds, issuedAt, anchorSize = 0) => {
  const leaves = entryIds.map(id => sha256(hex('00'), records[id])), top = leaves.length === 1 ? leaves[0] : sha256(hex('01'), ...leaves);
  const record = (domain, value, k) => {
    const raw = Buffer.from(JSON.stringify(value), 'utf8');
    return {raw, item: {rawBase64: raw.toString('base64'), signatureBase64: sign(null, cat(Buffer.from(domain, 'ascii'), raw), k.privateKey).toString('base64')}};
  };
  const published = record('MTC-DV-PUBLICATION-HEAD-v1\0', {version: 1, logId, treeSize: leaves.length, rootSha256: top.toString('hex'), issuedAt}, logKey);
  const monitor = record('MTC-DV-PUBLICATION-MONITOR-v1\0', {version: 1, monitorId, logId, headSha256: sha256(published.raw).toString('hex'), observedAt: issuedAt}, monitorKey);
  return {entryIds, anchor: {treeSize: anchorSize, rootSha256: (anchorSize ? leaves[0] : sha256()).toString('hex')},
    proofHex: anchorSize ? leaves[1].toString('hex') : '', head: published.item, monitor: monitor.item};
};
const HISTORY = ['to-be-hold-20-hold-10-key-compromise-60', 'to-be-key-compromise-60-hold-10-hold-20', 'to-be-key-compromise-10-superseded-60', 'to-be-superseded-60-key-compromise-10', 'to-be-key-compromise-10-hold-60', 'to-be-hold-60-key-compromise-10', 'to-be-hold-10-key-compromise-60',
  'to-be-key-compromise-60-hold-10', 'to-be-superseded-10-superseded-60', 'to-be-superseded-60-superseded-10', 'to-be-hold-60-hold-10', 'to-be-hold-10-superseded-10', 'to-be-superseded-10-hold-10', 'to-be-hold-10',
  'to-be-key-compromise-10', 'entry-hold-15-to-be-key-compromise-25', 'entry-hold-15-to-be-key-compromise-60', 'entry-hold-15-to-be-key-compromise-subtree', 'entry-hold-15-to-be-key-compromise-25-key-compromise-subtree',
  'entry-superseded-15-to-be-hold-25', 'groups-hold-5-key-compromise-10', 'groups-key-compromise-10-hold-5', 'groups-key-compromise-5-hold-10', 'groups-hold-undated-to-be-key-compromise-25', 'to-be-key-compromise-25-groups-hold-undated',
  'to-be-key-compromise-60-superseded-60-incomparable-issuer', 'to-be-superseded-60-incomparable-issuer-key-compromise-60',
  'to-be-hold-60-superseded-60-incomparable-issuer'];
const heads = {...Object.fromEntries(HISTORY.map(id => [id, head([`crl-${id}`], at(EVALUATED))])), good: head(['crl-good'], at(UPPER)),
  ...Object.fromEntries(['entry-hold-40-to-be-key-compromise-60', 'entry-hold-25-to-be-key-compromise-60'].map(id => [`good-then-${id}`, head(['crl-good', `crl-${id}`], at(EVALUATED), 1)]))};

// One TSA for the signature timestamps, with an accuracy of 30 minutes, and one for the archive timestamps, with one second.
const POLICY = '1.3.6.1.4.1.55555.3161.36', TST_INFO = oid('1.2.840.113549.1.9.16.1.4'), CONTENT_TYPE = oid('1.2.840.113549.1.9.3'), MESSAGE_DIGEST = oid('1.2.840.113549.1.9.4');
const SIGNING_CERTIFICATE = oid('1.2.840.113549.1.9.16.2.47'), SIGNED_DATA = oid('1.2.840.113549.1.7.2'), DATA = oid('1.2.840.113549.1.7.1');
const SIGNATURE_STAMP = oid('1.2.840.113549.1.9.16.2.14'), ARCHIVE_STAMP = oid('0.4.0.1733.2.4'), HASH_INDEX = oid('0.4.0.19122.1.5');
const authority = (label, serial, accuracy) => {
  const issuerKey = key(), own = key(), issuerName = name(`Statement order ${label} TSA CA`);
  return {serial, own, accuracy, issuerName, issuer: certify(1, issuerName, issuerKey, issuerName, issuerKey, CA),
    tsa: certify(serial, issuerName, issuerKey, name(`Statement order ${label} TSA`), own, [LEAF, SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))])};
};
const tsas = {signature: authority('signature', 3601, 60 * UPPER), archive: authority('archive', 3602, 1)};
let tokenSerial = 1;
const token = (id, covered, genTime, unsigned = []) => {
  const a = tsas[id], [imprintOf, imprintAlgorithm] = id === 'archive' ? [sha512, SHA512] : [sha256, SHA256];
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

const objects = {target, ca, ordinary, 'ordinary-ca': ordinaryCa, ...Object.fromEntries(Object.entries(tsas).flatMap(([id, a]) => [[`${id}-tsa`, a.tsa], [`${id}-tsa-ca`, a.issuer]])),
  'cades-document': cadesDocument, 'cades-before-crls': cat(integer(1), set(SHA512), seq(DATA), tlv(0xa0, ...[...certificates].sort(Buffer.compare))), 'cades-signer-infos-lt': signerInfos([]),
  'cades-signer-infos-lta': signerInfos([archive]), 'jades-lt': jws(etsiU), 'jades-lta': jws([...withGood, jadesArchive]), 'pades-signed': signedPdf, 'pades-lta': archivedPdf, ...records};
writeFileSync(new URL('vectors/raw-statement-order.json', root), `${JSON.stringify({format: 'statement-order-v1', sourceId: 'statement-order-source', policyOid: POLICY,
  crlDistributionPoint: URI, times: {signatureTimestamp: T, upperBoundMinutes: UPPER, evaluatedMinutes: EVALUATED}, mtcPolicy,
  history: {publicationPolicy: {logId, monitorId, logPublicKeySpkiBase64: logKey.spki.toString('base64'), monitorPublicKeySpkiBase64: monitorKey.spki.toString('base64')}, heads},
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, {bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')}]))}, null, 1)}\n`);
