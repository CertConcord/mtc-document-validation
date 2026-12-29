// Writes vectors/raw-responder-key-read-cost.json: OCSP responses that carry many certificates of the responder's key beside
// the responder, with responder CRLs that list their serials, on the four paths that read the responder CRL for such
// certificates (profile section P1.2.7): the direct status entry, the status history, TSA retirement and the MTC status
// entry. Most carried certificates have a signature value of random bytes, as anyone can add them to a response; the
// tests count how often each CRL and each certificate is verified. Every signature is ML-DSA-87. Every key is generated in
// memory and discarded; only public certificates and records are written. The corpus is generated once and frozen.
// Usage: node tools/responder-key-read-cost-corpus.mjs
import {createHash, generateKeyPairSync, randomBytes, sign} from 'node:crypto';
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
const enumerated = value => tlv(0x0a, Buffer.from([value]));
const digest = (name, ...parts) => createHash(name).update(cat(...parts)).digest();
const sha256 = (...parts) => digest('sha256', ...parts), sha1 = bytes => digest('sha1', bytes), sha512 = (...parts) => digest('sha512', ...parts);
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1')), SHA512 = seq(oid('2.16.840.1.101.3.4.2.3'));
const stampText = seconds => `${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const time = seconds => tlv(0x18, Buffer.from(stampText(seconds)));

// RFC 9881 section 2: ML-DSA-87 without parameters; its public key has 2592 bytes and its signature 4627.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19')), SIGNATURE_BYTES = 4627;
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// Certificates. A carried certificate of a responder key is the responder's certificate with another serial; junk has a
// signature value of random bytes, and form writes version 0 (v1) beside extensions, a version form fault.
const VERSION = tlv(0xa0, integer(2)), VERSION_V1 = tlv(0xa0, integer(0));
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const tbsOf = (serial, issuer, subject, subjectKey, extensions, version = VERSION) => seq(version, integer(serial), ALGORITHM, issuer,
  VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions)));
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions, version) =>
  signed(tbsOf(serial, issuer, subject, subjectKey, extensions, version), issuerKey);
const junk = (serial, issuer, subject, subjectKey, extensions, version) =>
  seq(tbsOf(serial, issuer, subject, subjectKey, extensions, version), ALGORITHM, bits(randomBytes(SIGNATURE_BYTES)));
const uri = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'ascii'))));
const LEAF = extension('2.5.29.19', seq()), SIGNS = keyUsage(0x80, 7);
const responderExtensions = point => [LEAF, SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false),
  extension('2.5.29.31', seq(seq(uri(point))), false)];
const DAY = 86400, WEEK = 7 * DAY;
const range = (first, count) => Array.from({length: count}, (_, i) => first + i);

// CRLs: entries [serial, time, reason, invalidityDate]; a null reason and an undefined invalidityDate are absent. idp: the URI
// of an issuingDistributionPoint (critical), when given.
const crlOf = (issuerName, k, thisUpdate, entries, idp) => signed(seq(integer(1), ALGORITHM, issuerName, time(thisUpdate),
  time(thisUpdate + WEEK), ...(entries.length ? [seq(...entries.map(([serial, at, reason = null, invalidity]) => {
    const list = [...(reason === null ? [] : [extension('2.5.29.21', enumerated(reason), false)]),
      ...(invalidity === undefined ? [] : [extension('2.5.29.24', time(invalidity), false)])];
    return seq(integer(serial), time(at), ...(list.length ? [seq(...list)] : []));
  }))] : []), tlv(0xa0, seq(extension('2.5.29.20', integer(1), false),
    ...(idp ? [extension('2.5.29.28', seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(idp, 'ascii'))))))] : [])))), k);

const objects = new Map();
const put = (id, bytes) => { if (objects.has(id)) throw new Error(id); objects.set(id, bytes); return bytes; };
// sets maps set ids to ordered certificate object ids; a set is carried before or after the responder certificate,
// or instead of it.
const sets = {};

// Serials of the sets (the same on every path): listed25 25 distinct serials, copies25 25 certificates of one serial, m2
// 100 junk certificates and one signed certificate (the 101st), last one signed certificate whose serial is the last entry of
// its CRL, dup one junk certificate whose serial its CRL lists twice.
const KEY_COMPROMISE = 1, SUPERSEDED = 4;
const LISTED = range(100000, 25), COPY = 200000, M2 = range(300000, 100), M2_SIGNED = 300100, LAST = range(400000, 50), DUP = 500000;

// Direct status and status history: as tools/responder-key-corpus.mjs. Responses produced at S; CRLs an hour later.
const S = 1798000000, URI = 'https://status.example.test/read-cost-responder.crl', RESPONDER = responderExtensions(URI);
const cName = name('Read cost CA'), cKey = key();
put('ca', certify(1, cName, cKey, cName, cKey, CA));
put('target', certify(7001, cName, cKey, name('Read cost document signer'), key(), [LEAF, SIGNS]));
const rKey = key(), rName = name('Read cost responder');
put('responder', certify(24, cName, cKey, rName, rKey, RESPONDER));
const extras = (prefix, list) => list.map(([id, bytes]) => put(`${prefix}-${id}`, bytes) && `${prefix}-${id}`);
const certSets = (prefix, {issuerName, issuerKey, subject, subjectKey, extensions}) => ({
  listed25: extras(prefix, LISTED.map(s => [`junk-${s}`, junk(s, issuerName, subject, subjectKey, extensions)])),
  copies25: extras(prefix, range(1, 25).map(i => [`copy-${i}`, junk(COPY, issuerName, subject, subjectKey, extensions)])),
  m2: extras(prefix, [...M2.map(s => [`junk-${s}`, junk(s, issuerName, subject, subjectKey, extensions)]),
    [`signed-${M2_SIGNED}`, certify(M2_SIGNED, issuerName, issuerKey, subject, subjectKey, extensions)]]),
  last: extras(prefix, [[`signed-${LAST.at(-1)}`, certify(LAST.at(-1), issuerName, issuerKey, subject, subjectKey, extensions)]]),
  dup: extras(prefix, [[`junk-${DUP}`, junk(DUP, issuerName, subject, subjectKey, extensions)]])});
sets.direct = {...certSets('direct', {issuerName: cName, issuerKey: cKey, subject: rName, subjectKey: rKey, extensions: RESPONDER}),
  // m5: two signed certificates of the key, listed by m5-early and m5-later.
  m5: extras('direct', [['signed-600001', certify(600001, cName, cKey, rName, rKey, RESPONDER)],
    ['signed-600002', certify(600002, cName, cKey, rName, rKey, RESPONDER)]])};
const ocsp = (carried, by = 'key') => {
  const certId = seq(SHA256, octets(sha256(cName)), octets(sha256(cKey.bits)), integer(7001));
  const data = seq(by === 'key' ? tlv(0xa2, octets(sha1(rKey.bits))) : tlv(0xa1, cName), time(S),
    seq(seq(certId, hex('8000'), time(S), tlv(0xa0, time(S + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(seq(data, ALGORITHM,
    bits(sign(null, data, (by === 'key' ? rKey : cKey).privateKey)), ...(carried.length ? [tlv(0xa0, seq(...carried.map(id => objects.get(id))))] : []))))));
};
put('ocsp-responder', ocsp(['responder']));
for (const [id, list] of Object.entries(sets.direct)) {
  put(`ocsp-direct-${id}`, ocsp(['responder', ...list]));
  // A response of the CA itself carrying the set and then the responder, the second record of a head.
  put(`ocsp-history-${id}`, ocsp([...list, 'responder'], 'ca'));
}
const EARLY = S - DAY, LATE = S + 1800;
const crl = (id, entries, idp) => put(`crl-direct-${id}`, crlOf(cName, cKey, S + 3600, entries, idp));
const keyCompromised = list => list.map(s => [s, EARLY, KEY_COMPROMISE]);
crl('main', keyCompromised([...LISTED, COPY, ...M2, M2_SIGNED]));
crl('other', [[9999, EARLY, SUPERSEDED]]);
crl('last', keyCompromised(LAST));
crl('dup', keyCompromised([DUP, DUP]));
crl('m5-early', [[600001, EARLY, SUPERSEDED], [600002, EARLY, KEY_COMPROMISE]]);
crl('m5-later', [[600001, LATE, KEY_COMPROMISE, S + 1200], [600002, LATE + 600, KEY_COMPROMISE]]);

// Monitored heads (profile section P2.1) with ML-DSA-87 log and monitor keys: the responder's own response, then the CA's
// response that carries the set.
const logKey = key(), monitorKey = key(), logId = 'read-cost-log', monitorId = 'read-cost-monitor', HEAD = S + DAY;
const head = entryIds => {
  const leaves = entryIds.map(id => sha256(hex('00'), objects.get(id)));
  const top = sha256(hex('01'), leaves[0], leaves[1]);
  const record = (domain, value, k) => {
    const raw = Buffer.from(JSON.stringify(value), 'utf8');
    return {raw, item: {rawBase64: raw.toString('base64'), signatureBase64: sign(null, cat(Buffer.from(domain, 'ascii'), raw), k.privateKey).toString('base64')}};
  };
  const published = record('MTC-DV-PUBLICATION-HEAD-v1\0', {version: 1, logId, treeSize: 2, rootSha256: top.toString('hex'), issuedAt: HEAD}, logKey);
  const monitor = record('MTC-DV-PUBLICATION-MONITOR-v1\0', {version: 1, monitorId, logId, headSha256: sha256(published.raw).toString('hex'), observedAt: HEAD}, monitorKey);
  return {entryIds, anchor: {treeSize: 0, rootSha256: sha256().toString('hex')}, proofHex: '', head: published.item, monitor: monitor.item};
};
const heads = Object.fromEntries(Object.keys(sets.direct).map(id => [id, head(['ocsp-responder', `ocsp-history-${id}`])]));

// TSA retirement: as tools/tsa-responder-key-corpus.mjs. A TSA token at T; OCSP responses about the TSA, revoked for
// cessationOfOperation after the token, that the delegate key tKey signs, produced at TS and carrying the delegate and a set.
const T = 1796000000, TS = T + 25 * DAY;
const tsaTimes = {token: T, before: T + 5 * DAY, after: T + 24 * DAY, receipt: TS + 60, crl: TS + 3600, known: TS + DAY};
const TSA_URI = 'https://status.example.test/read-cost-tsa-responder.crl', POLICY = '1.3.6.1.4.1.55555.3161.36';
const TSA_RESPONDER = responderExtensions(TSA_URI);
const tName = name('Read cost TSA CA'), tCaKey = key(), TSA_SERIAL = 3421;
put('tsa-ca', certify(1, tName, tCaKey, tName, tCaKey, CA));
const tsaKey = key();
put('tsa', certify(TSA_SERIAL, tName, tCaKey, name('Read cost TSA'), tsaKey, [LEAF, SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))]));
const covered = put('tsa-covered', Buffer.from('CertConcord synthetic object of the responder key read cost corpus\n', 'utf8'));
const info = seq(integer(1), oid(POLICY), seq(SHA256, octets(sha256(covered))), integer(1), time(T), seq(integer(1)));
const attributes = set(seq(oid('1.2.840.113549.1.9.3'), set(oid('1.2.840.113549.1.9.16.1.4'))),
  seq(oid('1.2.840.113549.1.9.4'), set(octets(sha512(info)))), seq(oid('1.2.840.113549.1.9.16.2.47'), set(seq(seq(seq(octets(sha256(objects.get('tsa')))))))));
const token = seq(oid('1.2.840.113549.1.7.2'), tlv(0xa0, seq(integer(3), set(SHA512),
  seq(oid('1.2.840.113549.1.9.16.1.4'), tlv(0xa0, octets(info))), tlv(0xa0, objects.get('tsa')),
  set(seq(integer(1), seq(tName, integer(TSA_SERIAL)), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, tsaKey.privateKey)))))));
put('tsa-response', seq(seq(integer(0)), token));
const tKey = key(), tdName = name('Read cost TSA responder');
put('tsa-delegate', certify(21, tName, tCaKey, tdName, tKey, TSA_RESPONDER));
// After a key rollover of the TSA CA: the admitted new key's certificate (signer) and a second delegate of tKey that the
// new key issued (delegate-new); delegate-second is a second delegate of tKey that the old key issued.
const nKey = key();
put('tsa-signer', certify(2, tName, nKey, tName, nKey, CA));
put('tsa-delegate-new', certify(22, tName, nKey, tdName, tKey, TSA_RESPONDER));
put('tsa-delegate-second', certify(23, tName, tCaKey, tdName, tKey, TSA_RESPONDER));
// delegate-otherdp: a delegate of tKey whose distribution point is not the admitted one.
const OTHER_TSA_URI = 'https://status.example.test/read-cost-tsa-other.crl';
put('tsa-delegate-otherdp', certify(25, tName, tCaKey, tdName, tKey, responderExtensions(OTHER_TSA_URI)));
const tsaSet = {issuerName: tName, issuerKey: tCaKey, subject: tdName, subjectKey: tKey, extensions: TSA_RESPONDER};
sets.tsa = {...certSets('tsa', tsaSet),
  // m10: a junk certificate of the delegate key under another issuer name, with a version form fault, whose serial m10 lists
  // twice, then a delegate of the key without a fault, which m10 lists for keyCompromise.
  m10: extras('tsa', [['form-other-name-700001', junk(700001, name('Read cost other CA'), tdName, tKey, TSA_RESPONDER, VERSION_V1)],
    ['signed-700002', certify(700002, tName, tCaKey, tdName, tKey, TSA_RESPONDER)]]),
  // m11: twenty-five certificates of the delegate key with a form fault, junk but the last, which the CA signed and m11 lists
  // for keyCompromise.
  m11: extras('tsa', [...range(710000, 24).map(s => [`form-${s}`, junk(s, tName, tdName, tKey, TSA_RESPONDER, VERSION_V1)]),
    ['form-signed-710024', certify(710024, tName, tCaKey, tdName, tKey, TSA_RESPONDER, VERSION_V1)]]),
  rollover: ['tsa-delegate-new'], two: ['tsa-delegate-second'],
  // formfirst: a junk certificate of the delegate key with a form fault, then a delegate without one.
  formfirst: [...extras('tsa', [['form-720001', junk(720001, tName, tdName, tKey, TSA_RESPONDER, VERSION_V1)]]), 'tsa-delegate-second'],
  // Two delegates of the key, one of them with a distribution point that is not the admitted one, in both orders.
  'otherdp-first': ['tsa-delegate-otherdp', 'tsa-delegate-second'], 'otherdp-last': ['tsa-delegate-second', 'tsa-delegate-otherdp']};
const ALONE = ['m10', 'm11', 'formfirst', 'otherdp-first', 'otherdp-last'];
const tsaOcsp = carried => {
  const certId = seq(SHA256, octets(sha256(tName)), octets(sha256(tCaKey.bits)), integer(TSA_SERIAL));
  const single = seq(certId, tlv(0xa1, time(tsaTimes.after), tlv(0xa0, enumerated(5))), time(TS), tlv(0xa0, time(TS + WEEK)));
  const data = seq(tlv(0xa2, octets(sha1(tKey.bits))), time(TS), seq(single));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(seq(data, ALGORITHM, bits(sign(null, data, tKey.privateKey)),
    tlv(0xa0, seq(...carried.map(id => objects.get(id)))))))));
};
// The responses of the sets in ALONE carry the set alone, without tsa-delegate.
for (const [id, list] of Object.entries(sets.tsa)) put(`ocsp-tsa-${id}`, tsaOcsp([...(ALONE.includes(id) ? [] : ['tsa-delegate']), ...list]));
const TSA_EARLY = T - DAY;
const tsaCrl = (id, entries, k = tCaKey, idp) => put(`crl-tsa-${id}`, crlOf(tName, k, tsaTimes.crl, entries, idp));
const tsaCompromised = list => list.map(s => [s, TSA_EARLY, KEY_COMPROMISE]);
tsaCrl('main', tsaCompromised([...LISTED, COPY, ...M2, M2_SIGNED]));
tsaCrl('other', [[9999, TSA_EARLY, SUPERSEDED]]);
tsaCrl('last', tsaCompromised(LAST));
tsaCrl('dup', tsaCompromised([DUP, DUP]));
tsaCrl('m10', tsaCompromised([700001, 700001, 700002]));
tsaCrl('m11', [[9999, TSA_EARLY, SUPERSEDED], [710024, TSA_EARLY, KEY_COMPROMISE]]);
// Signed by the CA's name with another key: it verifies under no certificate of the corpus.
tsaCrl('unverified', [[9999, TSA_EARLY, SUPERSEDED]], key());
// A partition (issuingDistributionPoint) of the delegates' distribution point.
tsaCrl('partition', [[9999, TSA_EARLY, SUPERSEDED]], tCaKey, TSA_URI);

// MTC status: as tools/lt-responder-key-corpus.mjs. An MTC CA under a superior, the MTC delegate of key K with
// id-pkix-ocsp-nocheck, and MTC certificates of K; junk has a proof whose cosignature is random bytes.
const uint = (value, width) => hex(BigInt(value).toString(16).padStart(2 * width, '0'));
const FIRST = 1n << 48n, SECOND = 2n << 48n, MTC_LAST = SECOND + 255n, ARC = 'oid/1.3.6.1.4.1.32473.25';
const CA_ID = hex('81fd5919'), MTC_URI = 'https://status.example.test/read-cost-mtc.crl';
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), mtcCaKey = key(), signerKey = key(), K = key();
const superiorName = name('Read cost MTC superior'), mName = name('Read cost MTC responder');
const serialRange = extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(FIRST), integer(MTC_LAST)));
put('mtc-ca', certify(2, superiorName, superiorKey, caName, mtcCaKey, [...CA, serialRange]));
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67')), LABEL = Buffer.from('subtree/v1\n\0', 'ascii');
const statement = (log, start, end, top) => {
  const cosigner = Buffer.from(ARC), origin = Buffer.from(`${ARC}.0.${log}`);
  return cat(LABEL, Buffer.from([cosigner.length]), cosigner, uint(0, 8), Buffer.from([origin.length]), origin, uint(start, 8), uint(end, 8), top);
};
const row = (id, signature) => cat(Buffer.from([id.length]), id, uint(signature.length, 2), signature);
const mtc = (serial, subject, k, extensions, random = false) => {
  const log = Number(serial >> 48n), index = Number(serial & (FIRST - 1n)), fields = tlv(0xa3, seq(...extensions));
  const leaf = sha256(hex('00'), hex('00000001'), VERSION, caName, VALIDITY, subject, ALGORITHM, octets(sha256(k.spki)), fields);
  const signature = random ? randomBytes(SIGNATURE_BYTES) : sign(null, statement(log, index, index + 1, leaf), mtcCaKey.privateKey);
  const rows = row(CA_ID, signature);
  return seq(seq(VERSION, integer(serial), MTC_PROOF, caName, VALIDITY, subject, k.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(index, 6), uint(index + 1, 6), uint(0, 2), uint(rows.length, 3), rows)));
};
const point = tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(MTC_URI, 'ascii'))));
const MTC_RESPONDER = [keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false),
  extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false), extension('2.5.29.31', seq(seq(point)), false)];
put('mtc-target', mtc(FIRST, name('Read cost MTC signer'), signerKey, [keyUsage(0x80, 7), extension('2.5.29.31', seq(seq(point)), false)]));
put('mtc-responder', mtc(FIRST + 1n, mName, K, MTC_RESPONDER));
const at = base => FIRST + BigInt(base);
const mtcJunk = s => mtc(at(s), mName, K, MTC_RESPONDER, true), mtcSigned = s => mtc(at(s), mName, K, MTC_RESPONDER);
sets.mtc = {listed25: extras('mtc', LISTED.map(s => [`junk-${s}`, mtcJunk(s)])),
  copies25: extras('mtc', range(1, 25).map(i => [`copy-${i}`, mtcJunk(COPY)])),
  m2: extras('mtc', [...M2.map(s => [`junk-${s}`, mtcJunk(s)]), [`signed-${M2_SIGNED}`, mtcSigned(M2_SIGNED)]]),
  last: extras('mtc', [[`signed-${LAST.at(-1)}`, mtcSigned(LAST.at(-1))]]),
  dup: extras('mtc', [[`junk-${DUP}`, mtcJunk(DUP)]])};
const mtcTimes = {signatureTimestamp: T, baseRecord: T - 1, revokedAt: T - 10, laterRecord: T + 500, evaluation: T + 1000, receipt: T + 100};
const mtcOcsp = carried => {
  const certId = seq(SHA256, octets(sha256(caName)), octets(sha256(mtcCaKey.bits)), integer(FIRST));
  const B0 = mtcTimes.baseRecord;
  const data = seq(tlv(0xa1, mName), time(B0), seq(seq(certId, hex('8000'), time(B0), tlv(0xa0, time(B0 + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(seq(data, ALGORITHM, bits(sign(null, data, K.privateKey)),
    tlv(0xa0, seq(...carried.map(id => objects.get(id)))))))));
};
for (const [id, list] of Object.entries(sets.mtc)) put(`ocsp-mtc-${id}`, mtcOcsp(['mtc-responder', ...list]));
const mtcCrl = (id, entries) => put(`crl-mtc-${id}`, crlOf(caName, mtcCaKey, mtcTimes.laterRecord, entries));
const mtcCompromised = list => list.map(s => [at(s), mtcTimes.revokedAt, KEY_COMPROMISE]);
mtcCrl('main', mtcCompromised([...LISTED, COPY, ...M2, M2_SIGNED]));
mtcCrl('other', [[at(9999), mtcTimes.revokedAt, SUPERSEDED]]);
mtcCrl('last', mtcCompromised(LAST));
mtcCrl('dup', mtcCompromised([DUP, DUP]));
const mtcPolicy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(FIRST), maxSerial: String(MTC_LAST),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: mtcCaKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};

// Cases. entry: the path; set: the certificates carried after the responder (the response of a set in ALONE carries the set
// alone); crl: the responder CRL; expected: the result of the entry, as {decision, reason}, {throws} or the facts of a
// status history. Each case of the direct, TSA and MTC paths reads one response; a history case reads a head of two records.
const EXPECTED = {
  'read-cost-direct-listed25': {decision: 'GOOD', reason: null},
  'read-cost-direct-copies25': {decision: 'GOOD', reason: null},
  'read-cost-direct-m2-last-of-101-signed': {decision: 'REJECTED', reason: 'RESPONDER_REVOKED'},
  'read-cost-direct-last-entry-signed': {decision: 'REJECTED', reason: 'RESPONDER_REVOKED'},
  'read-cost-direct-duplicate-listing': {decision: 'REJECTED', reason: 'CRL_DUPLICATE_TARGET'},
  'read-cost-direct-listed25-not-listed': {decision: 'GOOD', reason: null},
  'read-cost-history-listed25': {decision: 'HISTORY_FACTS_RESOLVED', facts: ['ALLOW']},
  'read-cost-history-copies25': {decision: 'HISTORY_FACTS_RESOLVED', facts: ['ALLOW']},
  'read-cost-history-m2-last-of-101-signed': {throws: 'RESPONDER_REVOKED'},
  'read-cost-history-last-entry-signed': {throws: 'RESPONDER_REVOKED'},
  'read-cost-history-duplicate-listing': {throws: 'CRL_DUPLICATE_TARGET'},
  'read-cost-history-listed25-not-listed': {decision: 'HISTORY_FACTS_RESOLVED', facts: ['ALLOW']},
  'read-cost-tsa-listed25': {decision: 'BOUNDED_PRE_REVOCATION_CLAIM', reason: null},
  'read-cost-tsa-copies25': {decision: 'BOUNDED_PRE_REVOCATION_CLAIM', reason: null},
  'read-cost-tsa-m2-last-of-101-signed': {decision: 'REJECTED', reason: 'RESPONDER_REVOKED'},
  'read-cost-tsa-last-entry-signed': {decision: 'REJECTED', reason: 'RESPONDER_REVOKED'},
  'read-cost-tsa-duplicate-listing': {decision: 'REJECTED', reason: 'CRL_DUPLICATE_TARGET'},
  'read-cost-tsa-listed25-not-listed': {decision: 'BOUNDED_PRE_REVOCATION_CLAIM', reason: null},
  'read-cost-mtc-listed25': {decision: 'GOOD', reason: null},
  'read-cost-mtc-copies25': {decision: 'GOOD', reason: null},
  'read-cost-mtc-m2-last-of-101-signed': {decision: 'REJECTED', reason: 'RESPONDER_REVOKED'},
  'read-cost-mtc-last-entry-signed': {decision: 'REJECTED', reason: 'RESPONDER_REVOKED'},
  'read-cost-mtc-duplicate-listing': {decision: 'REJECTED', reason: 'CRL_DUPLICATE_TARGET'},
  'read-cost-mtc-listed25-not-listed': {decision: 'GOOD', reason: null},
  'read-cost-direct-m5-superseded-then-key-compromise': {decision: 'REJECTED', reason: 'RESPONDER_REVOKED'},
  'read-cost-direct-m5-later-dated-then-undated': {decision: 'INDETERMINATE', reason: 'RESPONDER_REVOKED_AFTER_RESPONSE'},
  'read-cost-tsa-m10-form-duplicate-then-key-compromise': {decision: 'REJECTED', reason: 'RESPONDER_REVOKED'},
  'read-cost-tsa-m11-form25-last-key-compromise': {decision: 'REJECTED', reason: 'RESPONDER_REVOKED'},
  'read-cost-tsa-rollover-crl-of-old-key': {decision: 'REJECTED', reason: 'CRL_SIGNATURE_INVALID'},
  'read-cost-tsa-two-delegates-crl-unverified': {decision: 'REJECTED', reason: 'TSA_OCSP_RESPONDER'},
  'read-cost-tsa-two-delegates-crl-partition': {decision: 'REJECTED', reason: 'TSA_OCSP_RESPONDER'},
  'read-cost-tsa-formfirst-crl-unverified': {decision: 'REJECTED', reason: 'CRL_SIGNATURE_INVALID'},
  'read-cost-tsa-otherdp-first': {decision: 'REJECTED', reason: 'RESPONDER_CRL_SCOPE'},
  'read-cost-tsa-otherdp-last': {decision: 'REJECTED', reason: 'RESPONDER_CRL_SCOPE'}};
const cases = [];
const add = (entry, id, fields) => cases.push({id: `read-cost-${entry}-${id}`, entry, ...fields, expected: EXPECTED[`read-cost-${entry}-${id}`]});
for (const entry of ['direct', 'history', 'tsa', 'mtc']) {
  add(entry, 'listed25', {set: 'listed25', crl: 'main'});
  add(entry, 'copies25', {set: 'copies25', crl: 'main'});
  add(entry, 'm2-last-of-101-signed', {set: 'm2', crl: 'main'});
  add(entry, 'last-entry-signed', {set: 'last', crl: 'last'});
  add(entry, 'duplicate-listing', {set: 'dup', crl: 'dup'});
  add(entry, 'listed25-not-listed', {set: 'listed25', crl: 'other'});
}
add('direct', 'm5-superseded-then-key-compromise', {set: 'm5', crl: 'm5-early'});
add('direct', 'm5-later-dated-then-undated', {set: 'm5', crl: 'm5-later'});
add('tsa', 'm10-form-duplicate-then-key-compromise', {set: 'm10', crl: 'm10'});
add('tsa', 'm11-form25-last-key-compromise', {set: 'm11', crl: 'm11'});
add('tsa', 'rollover-crl-of-old-key', {set: 'rollover', crl: 'other'});
add('tsa', 'two-delegates-crl-unverified', {set: 'two', crl: 'unverified'});
add('tsa', 'two-delegates-crl-partition', {set: 'two', crl: 'partition'});
add('tsa', 'formfirst-crl-unverified', {set: 'formfirst', crl: 'unverified'});
add('tsa', 'otherdp-first', {set: 'otherdp-first', crl: 'main'});
add('tsa', 'otherdp-last', {set: 'otherdp-last', crl: 'main'});

const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
writeFileSync(new URL('vectors/raw-responder-key-read-cost.json', root), `${JSON.stringify({format: 'responder-key-read-cost-v1',
  description: 'Responses that carry many certificates of the responder key, most with a signature value of random bytes, and ' +
    'responder CRLs that list their serials, on the direct status, status history, TSA retirement and MTC status paths. ' +
    'sets maps set ids to ordered certificate object ids; a set is carried before or after the responder certificate, or instead of it. ' +
    'Every key was generated in memory and discarded.',
  sourceId: 'read-cost-source', compromiseMode: 'use-invalidity-date',
  direct: {producedAt: S, distributionPoint: URI, knownAt: S + 2 * DAY, headObservedAt: HEAD,
    publicationPolicy: {logId, monitorId, logPublicKeySpkiBase64: logKey.spki.toString('base64'), monitorPublicKeySpkiBase64: monitorKey.spki.toString('base64')},
    heads},
  tsa: {policyOid: POLICY, distributionPoint: TSA_URI, times: tsaTimes},
  mtc: {distributionPoint: MTC_URI, times: mtcTimes, policy: mtcPolicy},
  sets, cases, objects: Object.fromEntries([...objects].map(([id, bytes]) => [id, item(bytes)]))}, null, 1)}\n`);
