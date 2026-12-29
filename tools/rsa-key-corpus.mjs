// Writes vectors/raw-rsa-key.json: delegated OCSP responders and rollover signers of a TSA CA M whose RSA keys break or keep
// the RSA public key rules of cert-der.mjs (the exponent and RSAPublicKey form under any parameters and each RSA key
// identifier), with status records they sign, and controls whose keys keep the rules. Every CA, TSA and log signature is
// ML-DSA-87. Every key is generated in memory and discarded; only public certificates and records are written.
// The corpus is generated once and frozen. The list of cases is named rows: reference/classical-deadline.test.mjs digests
// every top-level list named cases.
// Usage: node tools/rsa-key-corpus.mjs
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const root = new URL('../', import.meta.url);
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
const digest = (name, ...parts) => createHash(name).update(cat(...parts)).digest();
const sha256 = (...parts) => digest('sha256', ...parts), sha512 = (...parts) => digest('sha512', ...parts);
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1')), SHA512 = seq(oid('2.16.840.1.101.3.4.2.3'));
const stampText = seconds => `${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const time = seconds => tlv(0x18, Buffer.from(stampText(seconds)));

// Keys. RFC 9881 section 2: ML-DSA-87 without parameters; its public key has 2592 bytes and its signature 4627.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19')), SIGNATURE_BYTES = 4627;
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, algorithm: ALGORITHM, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));


// Certificates
const VERSION = tlv(0xa0, integer(2));
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const tbsOf = (serial, issuer, subject, spki, extensions) => seq(VERSION, integer(serial), ALGORITHM, issuer, VALIDITY, subject,
  spki, tlv(0xa3, seq(...extensions)));
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions) =>
  signed(tbsOf(serial, issuer, subject, subjectKey.spki, extensions), issuerKey);
const uri = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'ascii'))));
const point = text => extension('2.5.29.31', seq(seq(uri(text))), false);
const LEAF = extension('2.5.29.19', seq()), SIGNS = keyUsage(0x80, 7);
const RESPONDER_URI = 'https://status.example.test/rsa-key-responder.crl', STATUS_URI = 'https://status.example.test/rsa-key-target.crl';
const RESPONDER = [LEAF, SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false), point(RESPONDER_URI)];

// Times in seconds. Every accuracy is one second. The responses are produced at status.
const T = 1796000000, DAY = 86400, WEEK = 7 * DAY, S = T + 25 * DAY;
const times = {token: T, before: T + 5 * DAY, after: T + 24 * DAY, status: S, receipt: S + 60, crl: S + 3600, known: S + DAY};

// The TSA CA M and its TSA m.
const POLICY = '1.3.6.1.4.1.55555.3161.38', TSA_SERIAL = 3412;
const mName = name('RSA key TSA CA'), mKey = key(), tsaKey = key();
const issuer = certify(1, mName, mKey, mName, mKey, CA);
const tsa = certify(TSA_SERIAL, mName, mKey, name('RSA key TSA'), tsaKey,
  [LEAF, SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))]);

// RFC 3161 section 2.4.2: one granted TimeStampResp of m over the covered object.
const covered = Buffer.from('CertConcord synthetic object of the RSA key corpus\n', 'utf8');
const info = seq(integer(1), oid(POLICY), seq(SHA256, octets(sha256(covered))), integer(1), time(T), seq(integer(1)));
const attributes = set(seq(oid('1.2.840.113549.1.9.3'), set(oid('1.2.840.113549.1.9.16.1.4'))),
  seq(oid('1.2.840.113549.1.9.4'), set(octets(sha512(info)))),
  seq(oid('1.2.840.113549.1.9.16.2.47'), set(seq(seq(seq(octets(sha256(tsa))))))));
const token = seq(oid('1.2.840.113549.1.7.2'), tlv(0xa0, seq(integer(3), set(SHA512),
  seq(oid('1.2.840.113549.1.9.16.1.4'), tlv(0xa0, octets(info))), tlv(0xa0, tsa),
  set(seq(integer(1), seq(mName, integer(TSA_SERIAL)), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, tsaKey.privateKey)))))));
const response = seq(seq(integer(0)), token);

// Delegated responders of M.
const responder = (serial, k, extensions = RESPONDER, by = {name: mName, key: mKey}) => {
  const subject = name(`RSA key responder ${serial}`), own = certify(serial, by.name, by.key, subject, k, extensions);
  return {serial, key: k, name: subject, own, certificates: [own]};
};

// CRLs of M. An entry: [serial, time, reason].
const ANOTHER = 9999, SUPERSEDED = 4, HOLD = 6;
const crl = (issued, entries) => signed(seq(integer(1), ALGORITHM, mName, time(issued), time(issued + WEEK),
  ...(entries.length ? [seq(...entries.map(([serial, at, reason]) =>
    seq(integer(serial), time(at), seq(extension('2.5.29.21', enumerated(reason), false)))))] : []),
  tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), mKey);
const listed = (serial, reason = SUPERSEDED) => [serial, times.before, reason];

// OCSP responses about serial, by M or by a responder (from). status: 'good' or {at, reason}. The CertID names the CA key.
const ocsp = (serial, status, from) => {
  const k = from?.key ?? mKey;
  const certId = seq(SHA256, octets(sha256(mName)), octets(sha256(mKey.bits)), integer(serial));
  const certStatus = status === 'good' ? hex('8000') : tlv(0xa1, time(status.at), tlv(0xa0, enumerated(status.reason)));
  const data = seq(tlv(0xa1, from?.name ?? mName), time(S), seq(seq(certId, certStatus, time(S), tlv(0xa0, time(S + WEEK)))));
  const value = signatureOf(k, data);
  const basic = seq(data, k.algorithm, bits(value), ...(from?.certificates.length ? [tlv(0xa0, seq(...from.certificates))] : []));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(basic))));
};
const STATEMENTS = {cessation: {at: times.after, reason: 5}, revoked: {at: times.before, reason: SUPERSEDED}};

// RSA keys. The responders share one modulus n of a 2048-bit key with the exponent 65537; rsa-3 has its own key with the
// exponent 3.
const RSA_SHA256 = seq(oid('1.2.840.113549.1.1.11'), hex('0500'));
const jwkOf = pair => pair.publicKey.export({format: 'jwk'});
const rsaPair = generateKeyPairSync('rsa', {modulusLength: 2048}), rsa3Pair = generateKeyPairSync('rsa', {modulusLength: 2048, publicExponent: 3});
const modulusOf = pair => BigInt(`0x${Buffer.from(jwkOf(pair).n, 'base64url').toString('hex')}`);
const n = modulusOf(rsaPair);
const RSA_ENCRYPTION = '1.2.840.113549.1.1.1', RSASSA_PSS = '1.2.840.113549.1.1.10', ALIAS = '2.5.8.1.1';
const rsaSpki = (algorithmOid, exponent, {modulus = n, parameters = hex('0500')} = {}) =>
  seq(seq(oid(algorithmOid), ...(parameters ? [parameters] : [])), bits(seq(integer(modulus), integer(exponent))));
const valueFor = data => {
  const info = cat(hex('3031300d060960864801650304020105000420'), sha256(data));
  return cat(Buffer.from([0, 1]), Buffer.alloc(256 - 3 - info.length, 0xff), Buffer.from([0]), info);
};
const KEYS = {
  'rsa-65537': {spki: rsaSpki(RSA_ENCRYPTION, 65537), privateKey: rsaPair.privateKey},
  'rsa-3': {spki: rsaSpki(RSA_ENCRYPTION, 3, {modulus: modulusOf(rsa3Pair)}), privateKey: rsa3Pair.privateKey},
  'rsa-1': {spki: rsaSpki(RSA_ENCRYPTION, 1), alt: true},
  'rsa-absent-1': {spki: rsaSpki(RSA_ENCRYPTION, 1, {parameters: null}), alt: true},
  'rsa-integer-1': {spki: rsaSpki(RSA_ENCRYPTION, 1, {parameters: integer(0)}), alt: true},
  'pss-1': {spki: rsaSpki(RSASSA_PSS, 1, {parameters: null}), alt: true},
  'alias-1': {spki: rsaSpki(ALIAS, 1), alt: true},
  'alias-65537': {spki: rsaSpki(ALIAS, 65537), privateKey: rsaPair.privateKey},
  'rsa-1-changed': {spki: rsaSpki(RSA_ENCRYPTION, 1), alt: true, changed: true},
  'rsa-absent-65537': {spki: rsaSpki(RSA_ENCRYPTION, 65537, {parameters: null}), privateKey: rsaPair.privateKey},
  'rsa-integer-65537': {spki: rsaSpki(RSA_ENCRYPTION, 65537, {parameters: integer(0)}), privateKey: rsaPair.privateKey}};
for (const k of Object.values(KEYS)) k.algorithm = RSA_SHA256;
if (!KEYS['rsa-65537'].spki.equals(rsaPair.publicKey.export({format: 'der', type: 'spki'})) ||
    !KEYS['rsa-3'].spki.equals(rsa3Pair.publicKey.export({format: 'der', type: 'spki'}))) throw new Error('control SPKI');
function signatureOf(k, data) {
  if (k.algorithm === ALGORITHM) return sign(null, data, k.privateKey);
  const value = k.alt ? valueFor(data) : sign('sha256', data, k.privateKey);
  if (k.changed) value[value.length - 1] ^= 1;
  return value;
}

const objects = new Map();
const put = (id, bytes) => { if (objects.has(id)) throw new Error(id); objects.set(id, bytes); return id; };
put('issuer', issuer);
put('tsa', tsa);
put('covered', covered);
put('response', response);
const crlGood = put('crl-good', crl(times.crl, [[ANOTHER, T - DAY, SUPERSEDED]]));
const targetSerial = 53;
put('target', certify(targetSerial, mName, mKey, name(`RSA key target ${targetSerial}`), key(), [LEAF, SIGNS, point(STATUS_URI)]));
const NOCHECK = extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false);

// Publication heads of the status history: one log entry, the record.
const logKey = key(), monitorKey = key(), logId = 'rsa-key-log', monitorId = 'rsa-key-monitor';
const publicationPolicy = {logId, monitorId, logPublicKeySpkiBase64: logKey.spki.toString('base64'),
  monitorPublicKeySpkiBase64: monitorKey.spki.toString('base64')};
const signedJson = (domain, value, k) => {
  const raw = Buffer.from(JSON.stringify(value), 'ascii');
  return {rawBase64: raw.toString('base64'), signatureBase64: sign(null, cat(Buffer.from(domain, 'ascii'), raw), k.privateKey).toString('base64')};
};
const heads = {};
const headOf = record => {
  const head = signedJson('MTC-DV-PUBLICATION-HEAD-v1\0', {version: 1, logId, treeSize: 1,
    rootSha256: sha256(hex('00'), objects.get(record)).toString('hex'), issuedAt: times.receipt}, logKey);
  const monitor = signedJson('MTC-DV-PUBLICATION-MONITOR-v1\0', {version: 1, monitorId, logId,
    headSha256: sha256(Buffer.from(head.rawBase64, 'base64')).toString('hex'), observedAt: times.receipt}, monitorKey);
  heads[record] = {head, monitor, anchor: {treeSize: 0, rootSha256: sha256().toString('hex')}};
};

// Results per entry and kind of key. kept: the key keeps the rules (rsa-65537, rsa-3, the identifier 2.5.8.1.1 and the parameters
// that are not read); malformed: an RSAPublicKey that breaks a rule, under any parameters and each of the three identifiers.
// before is the result of main 0e2d1087 (no RSA key rule), after the expected result.
const outcome = (decision, reason = null) => ({decision, reason});
const KEPT = {retirement: outcome('BOUNDED_PRE_REVOCATION_CLAIM'), archive: outcome('REVOKED_AFTER'), 'status-good': outcome('GOOD'),
  'history-good': outcome('ALLOW'), 'status-revoked': outcome('REVOKED'), 'history-revoked': outcome('DENY'),
  'crl-signer': outcome('REVOKED'), 'ocsp-signer': outcome('GOOD')};
const MALFORMED = outcome('REJECTED', 'CERT_MALFORMED'), HISTORY_REFUSED = outcome('THROWN', 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
const AFTER = {
  kept: KEPT,
  malformed: {retirement: MALFORMED, archive: outcome('UNREAD_RECORD', 'CERT_MALFORMED'), 'status-good': MALFORMED,
    'history-good': HISTORY_REFUSED, 'status-revoked': MALFORMED, 'history-revoked': HISTORY_REFUSED, 'crl-signer': MALFORMED,
    'ocsp-signer': MALFORMED}};
// On main a key with the exponent 1 verified its records as the controls do; a PSS key signs under no admitted profile; a changed
// signature value does not verify.
const UNVERIFIED = {retirement: outcome('REJECTED', 'TSA_OCSP_RESPONDER'), archive: outcome('NOT_REVOKED_IN_EVIDENCE'),
  'history-good': HISTORY_REFUSED, 'history-revoked': HISTORY_REFUSED};
const BEFORE = {
  'pss-1': {...UNVERIFIED, 'status-good': outcome('UNSUPPORTED', 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED'),
    'status-revoked': outcome('UNSUPPORTED', 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED'),
    'crl-signer': outcome('UNSUPPORTED', 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED'), 'ocsp-signer': outcome('UNSUPPORTED', 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED')},
  'rsa-1-changed': {...UNVERIFIED, 'status-good': outcome('REJECTED', 'OCSP_SIGNATURE_INVALID'),
    'status-revoked': outcome('REJECTED', 'OCSP_SIGNATURE_INVALID'), 'crl-signer': outcome('REJECTED', 'CRL_SIGNATURE_INVALID'),
    'ocsp-signer': outcome('REJECTED', 'OCSP_SIGNATURE_INVALID')}};
const RULE = {'rsa-65537': 'kept', 'rsa-3': 'kept', 'rsa-absent-65537': 'kept', 'rsa-integer-65537': 'kept', 'alias-65537': 'kept'};
const rows = [];
const row = (id, {use, ...fields}) => {
  const rule = RULE[fields.key] ?? 'malformed';
  rows.push({id, ...fields, rule, before: (BEFORE[fields.key] ?? KEPT)[use], expected: AFTER[rule][use]});
};
let serial = 100;
for (const [label, k] of Object.entries(KEYS)) {
  // A delegate of M for TSA retirement and the archive step; a delegate with nocheck for the status path and the history;
  // a rollover signer of M (CRL and OCSP), certified by M under M's name.
  const tsaResponder = responder(++serial, k), statusResponder = responder(++serial, k, [...RESPONDER, NOCHECK]);
  const roll = certify(++serial, mName, mKey, mName, k, CA);
  put(`tsa-responder-${label}`, tsaResponder.own);
  put(`status-responder-${label}`, statusResponder.own);
  put(`roll-${label}`, roll);
  const tsaRevoked = put(`ocsp-tsa-revoked-${label}`, ocsp(TSA_SERIAL, STATEMENTS.revoked, tsaResponder));
  row(`retirement-revoked-${label}`, {use: 'retirement', entry: 'retirement', key: label, ocsp: tsaRevoked, crl: crlGood});
  row(`archive-revoked-${label}`, {use: 'archive', entry: 'archive', key: label, ocsp: tsaRevoked, crl: crlGood});
  for (const state of ['good', 'revoked']) {
    const record = put(`ocsp-status-${state}-${label}`, ocsp(targetSerial, state === 'good' ? 'good' : STATEMENTS.revoked, statusResponder));
    headOf(record);
    row(`status-${state}-${label}`, {use: `status-${state}`, entry: 'status', kind: 'OCSP', key: label, record, responder: `status-responder-${label}`});
    row(`history-${state}-${label}`, {use: `history-${state}`, entry: 'history', key: label, record});
  }
  const rollTbs = seq(integer(1), RSA_SHA256, mName, time(times.status), time(times.status + WEEK),
    seq(seq(integer(targetSerial), time(times.before), seq(extension('2.5.29.21', enumerated(SUPERSEDED), false)))),
    tlv(0xa0, seq(extension('2.5.29.20', integer(1), false))));
  const rollCrl = put(`crl-roll-revoked-${label}`, seq(rollTbs, RSA_SHA256, bits(signatureOf(k, rollTbs))));
  row(`status-crl-signer-revoked-${label}`, {use: 'crl-signer', entry: 'status', kind: 'CRL', key: label, record: rollCrl, crlSigner: `roll-${label}`});
  const rollOcsp = put(`ocsp-roll-good-${label}`, ocsp(targetSerial, 'good', {name: mName, key: k, certificates: []}));
  row(`status-ocsp-signer-good-${label}`, {use: 'ocsp-signer', entry: 'status', kind: 'OCSP', key: label, record: rollOcsp, ocspSigner: `roll-${label}`});
}

const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
writeFileSync(new URL('vectors/raw-rsa-key.json', root), `${JSON.stringify({format: 'rsa-key-v1',
  description: 'Delegated OCSP responders and rollover CRL and OCSP signers of a TSA CA whose RSA keys keep or break the RSA ' +
    'public key rules (the exponent under any parameters and RSA key identifier), with the status records they sign. ' +
    'Every key was generated in memory and discarded.',
  sourceId: 'rsa-key-source', policyOid: POLICY, responderCrlDistributionPoint: RESPONDER_URI, statusCrlDistributionPoint: STATUS_URI,
  times, deadlines: {rsa: times.known + 1}, publicationPolicy, heads, rows,
  objects: Object.fromEntries([...objects].map(([id, bytes]) => [id, item(bytes)]))}, null, 1)}\n`);
console.log(objects.size, 'objects;', rows.length, 'rows');
