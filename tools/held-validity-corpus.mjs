// Writes vectors/raw-held-validity.json: status histories of targets whose validity time has an octet above 7f (profile
// section P1.2.20), beside fault-free targets with the same issuer and serial, on the same OCSP records and publication heads:
// a notAfter with such an octet that ends after the evaluation or before it, and a notBefore with such an octet, each with
// revocations, holds, good records and a good record produced after the early notAfter. Ordinary, standalone MTC and
// landmark-relative MTC targets. The history takes such a time as its held time and gives no ALLOW for the target; a proven
// revocation decides. Every signature is ML-DSA-87. Every key is generated in memory and discarded; only public
// certificates, records and heads are written. The corpus is generated once and frozen.
// Usage: node tools/held-validity-corpus.mjs
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {assessRawMtcRelativeIssuanceBeforeFormCheck} from '../reference/raw-mtc-relative.mjs';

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
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1'));
const stampText = seconds => `${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const time = seconds => tlv(0x18, Buffer.from(stampText(seconds)));
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// Certificates. A validity time with an octet above 7f: bit 7 set on the second digit of the year, whose held reading
// (bit 7 cleared) is the time written. EARLY is a notAfter before the evaluation and after the first records.
const S = 1798000000, DAY = 86400, WEEK = 7 * DAY, HEAD = S + DAY, EVALUATED = S + 2 * DAY, EARLY = S + 6000;
const utc = seconds => stampText(seconds).slice(2);
const V3 = tlv(0xa0, integer(2));
const validity = (c = {}) => {
  const from = Buffer.from('260101000000Z'), until = Buffer.from(c.early ? utc(EARLY) : '360101000000Z');
  if (c.notBefore) from[1] |= 0x80;
  if (c.notAfter) until[1] |= 0x80;
  return seq(tlv(0x17, from), tlv(0x17, until));
};
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const SIGNS = keyUsage(0x80, 7);
const CLASSES = {clean: {}, 'clean-early': {early: true}, 'not-after': {notAfter: true}, 'not-after-early': {notAfter: true, early: true},
  'not-before': {notBefore: true}, 'not-before-early': {notBefore: true, early: true}};
const CONTROL = {'not-after': 'clean', 'not-after-early': 'clean-early', 'not-before': 'clean', 'not-before-early': 'clean-early'};
const targetExtensions = (extra = []) => [extension('2.5.29.19', hex('3000')), SIGNS, ...extra];
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions, c) =>
  signed(seq(V3, integer(serial), ALGORITHM, issuer, validity(c), subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);

// Ordinary: one CA; every target has the serial 9201 and its own key.
const ORDINARY_SERIAL = 9201;
const ordinaryCaKey = key(), ordinaryCaName = name('Held validity ordinary CA');
const ordinaryCa = certify(1, ordinaryCaName, ordinaryCaKey, ordinaryCaName, ordinaryCaKey, CA);
const ordinaryTarget = c => certify(ORDINARY_SERIAL, ordinaryCaName, ordinaryCaKey, name('Held validity target'), key(), targetExtensions(), c);

// MTC: one CA representation under a superior, one CA key and one witness; every target is the one entry of log 1.
const SERIAL = 1n << 48n, MAX = 64n * SERIAL, LOG = 1;
const CA_ID = hex('81fd5917'), ARC = 'oid/1.3.6.1.4.1.32473.23';
const WITNESS_ID = hex('81fd5918'), WITNESS_ARC = 'oid/1.3.6.1.4.1.32473.24';
const mtcCaName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), mtcCaKey = key(), witnessKey = key(), superiorName = name('Held validity superior');
const mtcCa = certify(2, superiorName, superiorKey, mtcCaName, mtcCaKey,
  [...CA, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(SERIAL), integer(MAX)))]);
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const mtcTarget = c => {
  const k = key(), version = V3, valid = validity(c), subject = name('Held validity MTC target');
  const extensions = tlv(0xa3, seq(...targetExtensions())), origin = Buffer.from(`${ARC}.0.${LOG}`);
  const entry = sha256(hex('00'), hex('00000001'), version, mtcCaName, valid, subject, ALGORITHM, octets(sha256(k.spki)), extensions);
  const row = (id, arc, cosignerKey) => {
    const cosigner = Buffer.from(arc), subtree = cat(Buffer.from('subtree/v1\n\0', 'ascii'), Buffer.from([cosigner.length]), cosigner,
      Buffer.alloc(8), Buffer.from([origin.length]), origin, Buffer.alloc(8), uint(1, 8), entry);
    const value = sign(null, subtree, cosignerKey.privateKey);
    return cat(Buffer.from([id.length]), id, uint(value.length, 2), value);
  };
  const rows = cat(row(CA_ID, ARC, mtcCaKey), row(WITNESS_ID, WITNESS_ARC, witnessKey));
  return seq(seq(version, integer(BigInt(LOG) << 48n), MTC_PROOF, mtcCaName, valid, subject, k.spki, extensions), MTC_PROOF,
    bits(cat(uint(0, 2), uint(0, 6), uint(1, 6), uint(0, 2), uint(rows.length, 3), rows)));
};
const mtcPolicy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(SERIAL), maxSerial: String(MAX),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: mtcCaKey.spki.toString('base64')},
    {idHex: WITNESS_ID.toString('hex'), role: 'witness', publicKeySpkiBase64: witnessKey.spki.toString('base64')}],
  requiredRoles: ['ca', 'witness'], revokedRanges: []};


// OCSP responses the CA key signs directly, valid for a week from their production.
const ocsp = (caName, caKey, serial, status) => {
  const certId = seq(SHA256, octets(sha256(caName)), octets(sha256(caKey.bits)), integer(serial));
  const s = status.kind === 'good' ? hex('8000')
    : tlv(0xa1, time(status.at), ...(status.kind === 'hold' ? [tlv(0xa0, enumerated(6))] : []));
  const single = status.invalidity === undefined ? [] : [tlv(0xa1, seq(extension('2.5.29.24', time(status.invalidity), false)))];
  const data = seq(tlv(0xa1, caName), time(status.produced), seq(seq(certId, s, time(status.produced),
    ...(status.noNextUpdate ? [] : [tlv(0xa0, time(status.produced + WEEK))]), ...single)));
  const signature = sign(null, data, caKey.privateKey);
  if (status.badSignature) signature[signature.length - 1] ^= 1;
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'),
    octets(seq(data, ALGORITHM, bits(signature))))));
};
const RECORDS = {
  good: {kind: 'good', produced: S},
  revoked: {kind: 'revoked', at: S + 1800, produced: S + 3600},
  'later-good': {kind: 'good', produced: S + 7200},
  hold: {kind: 'hold', at: S + 1800, produced: S + 3600},
  'late-revoked': {kind: 'revoked', at: S + 5400, produced: S + 7200},
  'next-revoked': {kind: 'revoked', at: HEAD + 50, invalidity: S + 1800, produced: HEAD + 100}};
// First heads, observed at HEAD; a later head, at HEAD + 300, adds one record to a first head of one record.
const FIRST = {good: ['good'], revoked: ['revoked'], 'hold-revoked': ['hold', 'late-revoked'], 'good-later': ['later-good']};
const LATER = {'good-then-revoked': ['good', 'next-revoked'], 'hold-then-revoked': ['hold', 'next-revoked']};

// Publication heads (RFC 6962 trees). The consistency proof from a tree of one entry to two is the leaf of the second.
const logKey = key(), monitorKey = key(), logId = 'held-validity-log', monitorId = 'held-validity-monitor';
const rootOf = leaves => {
  if (leaves.length < 2) return leaves[0] ?? sha256();
  let split = 1;
  while (split * 2 < leaves.length) split *= 2;
  return sha256(hex('01'), rootOf(leaves.slice(0, split)), rootOf(leaves.slice(split)));
};
const objects = {'ordinary-issuer': ordinaryCa, 'mtc-issuer': mtcCa};
const head = (entryIds, issuedAt, anchorSize = 0) => {
  const leaves = entryIds.map(id => sha256(hex('00'), objects[id]));
  const record = (domain, value, k) => {
    const raw = Buffer.from(JSON.stringify(value), 'utf8');
    return {raw, item: {rawBase64: raw.toString('base64'),
      signatureBase64: sign(null, cat(Buffer.from(domain, 'ascii'), raw), k.privateKey).toString('base64')}};
  };
  const published = record('MTC-DV-PUBLICATION-HEAD-v1\0',
    {version: 1, logId, treeSize: leaves.length, rootSha256: rootOf(leaves).toString('hex'), issuedAt}, logKey);
  const monitor = record('MTC-DV-PUBLICATION-MONITOR-v1\0',
    {version: 1, monitorId, logId, headSha256: sha256(published.raw).toString('hex'), observedAt: issuedAt}, monitorKey);
  return {entryIds, issuedAt, anchor: {treeSize: anchorSize, rootSha256: rootOf(leaves.slice(0, anchorSize)).toString('hex')},
    proofHex: anchorSize ? leaves[anchorSize].toString('hex') : '', head: published.item, monitor: monitor.item};
};

const PATHS = {
  ordinary: {caName: ordinaryCaName, caKey: ordinaryCaKey, serial: ORDINARY_SERIAL, target: ordinaryTarget},
  mtc: {caName: mtcCaName, caKey: mtcCaKey, serial: BigInt(LOG) << 48n, target: mtcTarget}};
const heads = {};
for (const [path, p] of Object.entries(PATHS)) {
  for (const [id, c] of Object.entries(CLASSES)) objects[`${path}-${id}`] = p.target(c);
  for (const [id, status] of Object.entries(RECORDS)) objects[`${path}-${id}`] = ocsp(p.caName, p.caKey, p.serial, status);
  for (const [id, ids] of Object.entries(FIRST)) heads[`${path}-${id}`] = head(ids.map(x => `${path}-${x}`), HEAD);
  for (const [id, ids] of Object.entries(LATER)) heads[`${path}-${id}`] = head(ids.map(x => `${path}-${x}`), HEAD + 300, 1);
  // The first head of hold-then-revoked, which has no column of its own.
  heads[`${path}-hold`] = head([`${path}-hold`], HEAD);
}

// A CRL stream for two ordinary targets that name its distribution point: a CRL
// without the target at S, then one at S + 3600 that lists it revoked at S + 1800.
const URI = 'https://status.example.test/held-validity.crl';
const distributionPoint = tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(URI, 'ascii'))));
const crl = ({thisUpdate, revokedAt}) => signed(seq(integer(1), ALGORITHM, ordinaryCaName, time(thisUpdate), time(thisUpdate + WEEK),
  ...(revokedAt === undefined ? [] : [seq(seq(integer(ORDINARY_SERIAL), time(revokedAt)))]),
  tlv(0xa0, seq(extension('2.5.29.20', integer(thisUpdate - S + 1), false)))), ordinaryCaKey);
for (const id of ['clean-early', 'not-after-early']) objects[`crl-${id}`] = certify(ORDINARY_SERIAL, ordinaryCaName, ordinaryCaKey,
  name('Held validity target'), key(), targetExtensions([extension('2.5.29.31', seq(seq(distributionPoint)), false)]), CLASSES[id]);
objects['crl-good'] = crl({thisUpdate: S});
objects['crl-revoked'] = crl({thisUpdate: S + 3600, revokedAt: S + 1800});
heads['crl-good-revoked'] = head(['crl-good', 'crl-revoked'], HEAD);

// Landmark-relative MTC targets: each the only entry of log 2, a tree of size 1 whose checkpoint the CA signs directly;
// landmark 1 has tree size 1 and expires after the certificates.
const RELATIVE_SERIAL = 2n << 48n, CHECKPOINT_AT = S - 3600;
const landmark = Buffer.from('1\n1 2100000000\n0 0\n', 'ascii');
objects.landmark = landmark;
const relativePolicy = {...mtcPolicy, representation: 'relative', cosigners: [mtcPolicy.cosigners[0]], requiredRoles: ['ca'],
  landmarkPublicationFormat: 'mtc-08-section-6.4.3-lf', landmarkPublicationSha256: sha256(landmark).toString('hex'),
  landmarkAdmittedAt: String(CHECKPOINT_AT), minimumTrustedTreeSize: '1', landmarkLogOrigin: `${ARC.slice(16)}.0.2`};
const relativeTarget = c => {
  const k = key(), version = c.version ?? V3, subject = name('Held validity relative MTC target');
  const extensions = tlv(0xa3, seq(...targetExtensions()));
  const leaf = sha256(hex('00'), hex('00000001'), version, mtcCaName, validity(c), subject, ALGORITHM, octets(sha256(k.spki)), extensions);
  const cosigner = Buffer.from(ARC), origin = Buffer.from(`${ARC}.0.2`);
  const checkpoint = cat(Buffer.from('subtree/v1\n\0', 'ascii'), Buffer.from([cosigner.length]), cosigner, uint(CHECKPOINT_AT, 8),
    Buffer.from([origin.length]), origin, uint(0, 8), uint(1, 8), leaf);
  const der = seq(seq(version, integer(RELATIVE_SERIAL), MTC_PROOF, mtcCaName, validity(c), subject, k.spki, extensions), MTC_PROOF,
    bits(cat(uint(0, 2), uint(0, 6), uint(1, 6), uint(0, 2), uint(0, 3))));
  return {der, checkpoint, signature: sign(null, checkpoint, mtcCaKey.privateKey), leaf};
};
for (const id of ['clean', 'not-after', 'not-before']) {
  const t = relativeTarget(CLASSES[id]);
  objects[`relative-${id}`] = t.der;
  objects[`relative-${id}-checkpoint`] = t.checkpoint;
  objects[`relative-${id}-checkpoint-signature`] = t.signature;
  const proven = assessRawMtcRelativeIssuanceBeforeFormCheck({certificateDer: t.der, policy: structuredClone(relativePolicy),
    landmarkPublication: landmark, referenceCheckpoint: {treeSize: 1, rootHash: t.leaf},
    checkpointSignatures: [{idHex: CA_ID.toString('hex'), message: t.checkpoint, signature: t.signature}], subtreeConsistencyProof: Buffer.alloc(0)});
  if (proven.decision !== 'RELATIVE_ISSUANCE_BOUND')
    throw new Error(`relative-${id}: ${proven.decision} ${proven.reason} ${proven.formFault}`);
}
for (const id of ['good', 'revoked', 'next-revoked'])
  objects[`relative-${id}`] = ocsp(mtcCaName, mtcCaKey, RELATIVE_SERIAL, RECORDS[id]);
for (const id of ['good', 'revoked']) heads[`relative-${id}`] = head(FIRST[id].map(x => `relative-${x}`), HEAD);
heads['relative-good-then-revoked'] = head(['relative-good', 'relative-next-revoked'], HEAD + 300, 1);

// Expected results, predicted before the code. Facts are [decision, stateFrom, stateUntil] in seconds from S, stateUntil
// null without end. A held target has the DENY facts of its control, only facts its control has, and never ALLOW.
const DENY = ['DENY', 1800, null], LATE_DENY = ['DENY', 5400, null], HOLD_UNTIL_LATE = ['UNKNOWN', 1800, 5400];
const HELD = {good: {throws: 'DER_MALFORMED'}, revoked: {facts: [DENY]}, 'hold-revoked': {facts: [LATE_DENY, HOLD_UNTIL_LATE]},
  'good-later': {throws: 'DER_MALFORMED'}, 'good-then-revoked': {facts: [DENY]}, 'hold-then-revoked': {facts: [DENY]}};
const EXPECTED = {
  clean: {good: {facts: [['ALLOW', 0, WEEK]]}, revoked: {facts: [DENY]}, 'hold-revoked': {facts: [LATE_DENY, HOLD_UNTIL_LATE]},
    'good-later': {facts: [['ALLOW', 7200, 7200 + WEEK]]}, 'good-then-revoked': {facts: [['ALLOW', 0, WEEK], DENY]},
    'hold-then-revoked': {facts: [['UNKNOWN', 1800, 3600 + WEEK], DENY]}},
  // Not as predicted: the facts of a target that expires before the evaluation are not
  // cut at its notAfter, and a good record produced after the notAfter is BOUNDED.
  'clean-early': {good: {facts: [['ALLOW', 0, WEEK]]}, revoked: {facts: [DENY]}, 'hold-revoked': {facts: [LATE_DENY, HOLD_UNTIL_LATE]},
    'good-later': {bounded: 'OCSP_TARGET_EXPIRED_BEFORE_RESPONSE'}, 'good-then-revoked': {facts: [['ALLOW', 0, WEEK], DENY]},
    'hold-then-revoked': {facts: [['UNKNOWN', 1800, 3600 + WEEK], DENY]}},
  'not-after': HELD, 'not-after-early': HELD, 'not-before': HELD, 'not-before-early': HELD};
const cases = [];
const add = (path, id, h) => {
  const later = LATER[h] !== undefined;
  cases.push({id: `${path}-${id}-${h}`, path, target: `${path}-${id}`, ...(CONTROL[id] ? {control: `${path}-${CONTROL[id]}-${h}`} : {}),
    head: later ? `${path}-${LATER[h][0]}` : `${path}-${h}`, ...(later ? {laterHead: `${path}-${h}`} : {}), ...EXPECTED[id][h]});
};
for (const path of Object.keys(PATHS)) for (const id of Object.keys(CLASSES)) for (const h of [...Object.keys(FIRST), ...Object.keys(LATER)])
  add(path, id, h);
for (const id of ['clean', 'not-after', 'not-before']) for (const h of ['good', 'revoked', 'good-then-revoked']) add('relative', id, h);
for (const id of ['clean-early', 'not-after-early']) cases.push({id: `ordinary-crl-${id}-good-revoked`, path: 'ordinary', kind: 'CRL',
  target: `crl-${id}`, ...(id === 'clean-early' ? {} : {control: 'ordinary-crl-clean-early-good-revoked'}), head: 'crl-good-revoked',
  facts: [DENY]});

writeFileSync(new URL('vectors/raw-held-validity.json', root), `${JSON.stringify({format: 'held-validity-v1',
  sourceId: 'held-validity-source', crlDistributionPoint: URI, times: {start: S, head: HEAD, evaluatedAt: EVALUATED, earlyNotAfter: EARLY}, mtcPolicy, relativePolicy,
  publicationPolicy: {logId, monitorId, logPublicKeySpkiBase64: logKey.spki.toString('base64'),
    monitorPublicKeySpkiBase64: monitorKey.spki.toString('base64')}, heads, cases,
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id,
    {bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')}]))}, null, 1)}\n`);
