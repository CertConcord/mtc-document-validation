// Writes vectors/raw-held-history.json: status histories of a target with a held form fault (a version fault, a
// basicConstraints value whose cA cannot be read, or a privateKeyUsagePeriod time with an octet above 7f), each beside a
// fault-free target with the same issuer and serial, so that one set of OCSP responses (and, for two ordinary targets, CRLs)
// and publication heads is about both (profile sections P1.2.19 and P2.3). Ordinary, standalone MTC and landmark-relative MTC
// targets; for the first two also a target whose validity time has an octet above 7f and a noRevAvail target, heads whose
// history is BOUNDED or whose record does not verify, and for the ordinary path a delegated responder whose other certificate
// cannot be decided. Every signature is ML-DSA-87. Every key is generated in memory and discarded; only public certificates,
// records and heads are written. The corpus is generated once and frozen.
// Usage: node tools/held-history-corpus.mjs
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

// Certificates. The faults: a written v1 with extensions, a cA BOOLEAN written 01, a privateKeyUsagePeriod notBefore with an
// octet above 7f, and a validity notAfter with an octet above 7f.
const V3 = tlv(0xa0, integer(2)), V1 = tlv(0xa0, integer(0));
const validity = (fault = false) => {
  const until = Buffer.from('360101000000Z');
  if (fault) until[1] |= 0x80;
  return seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, until));
};
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const SIGNS = keyUsage(0x80, 7);
const PRIVATE_KEY_USAGE = (() => {
  const notBefore = Buffer.from('20260101000000Z');
  notBefore[3] |= 0x80;
  return extension('2.5.29.16', seq(tlv(0x80, notBefore)), false);
})();
// A noRevAvail beside an unreadable cA is a mark this corpus shows is not carried.
const CLASSES = {clean: {}, version: {version: V1}, ca: {basicConstraints: '3003010101'},
  'private-key-usage-time': {privateKeyUsage: true}, 'validity-time': {validityFault: true},
  'no-revocation': {noRevocation: true}, 'no-revocation-ca': {noRevocation: true, basicConstraints: '3003010101'}};
const targetExtensions = c => [extension('2.5.29.19', hex(c.basicConstraints ?? '3000')), SIGNS,
  ...(c.privateKeyUsage ? [PRIVATE_KEY_USAGE] : []), ...(c.noRevocation ? [extension('2.5.29.56', hex('0500'), false)] : [])];
const certify = (version, serial, issuer, issuerKey, subject, subjectKey, extensions, validityFault = false) =>
  signed(seq(version, integer(serial), ALGORITHM, issuer, validity(validityFault), subject, subjectKey.spki,
    tlv(0xa3, seq(...extensions))), issuerKey);

// Ordinary: one CA; every target has the serial 9101 and its own key.
const ORDINARY_SERIAL = 9101;
const ordinaryCaKey = key(), ordinaryCaName = name('Held history ordinary CA');
const ordinaryCa = certify(V3, 1, ordinaryCaName, ordinaryCaKey, ordinaryCaName, ordinaryCaKey, CA);
const ordinaryTarget = c => certify(c.version ?? V3, ORDINARY_SERIAL, ordinaryCaName, ordinaryCaKey, name('Held history target'),
  key(), targetExtensions(c), c.validityFault);

// MTC: one CA representation under a superior, one CA key and one witness; every target is the one entry of log 1.
const SERIAL = 1n << 48n, MAX = 64n * SERIAL, LOG = 1;
const CA_ID = hex('81fd5917'), ARC = 'oid/1.3.6.1.4.1.32473.23';
const WITNESS_ID = hex('81fd5918'), WITNESS_ARC = 'oid/1.3.6.1.4.1.32473.24';
const mtcCaName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), mtcCaKey = key(), witnessKey = key(), superiorName = name('Held history superior');
const mtcCa = certify(V3, 2, superiorName, superiorKey, mtcCaName, mtcCaKey,
  [...CA, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(SERIAL), integer(MAX)))]);
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const mtcTarget = c => {
  const k = key(), version = c.version ?? V3, valid = validity(c.validityFault), subject = name('Held history MTC target');
  const extensions = tlv(0xa3, seq(...targetExtensions(c))), origin = Buffer.from(`${ARC}.0.${LOG}`);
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

// OCSP responses the CA key signs directly, valid for a week from their production. S is the first record, HEAD the
// observation of the first head.
const S = 1798000000, DAY = 86400, WEEK = 7 * DAY, HEAD = S + DAY, EVALUATED = S + 2 * DAY;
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
  'next-revoked': {kind: 'revoked', at: HEAD + 50, invalidity: S + 1800, produced: HEAD + 100},
  'next-good': {kind: 'good', produced: HEAD + 100},
  // Records of bounded histories (no nextUpdate; produced after the head is published through HEAD - 60) and of a record
  // fault (its signature does not verify).
  'good-no-next-update': {kind: 'good', produced: S, noNextUpdate: true},
  'good-after-cutoff': {kind: 'good', produced: HEAD - 30},
  'revoked-after-cutoff': {kind: 'revoked', at: S + 1800, produced: HEAD - 30},
  'good-bad-signature': {kind: 'good', produced: S, badSignature: true}};
// First heads, observed at HEAD; a later head, at HEAD + 300, adds one record to a first head of one record.
const FIRST = {good: ['good'], revoked: ['revoked'], 'good-revoked': ['good', 'revoked'], 'revoked-good': ['revoked', 'later-good'],
  hold: ['hold'], 'hold-revoked': ['hold', 'late-revoked'], 'no-next-update': ['good-no-next-update'],
  'cutoff-good': ['good-after-cutoff'], 'cutoff-revoked': ['revoked-after-cutoff'], 'bad-signature': ['good-bad-signature']};
const LATER = {'good-then-revoked': ['good', 'next-revoked'], 'good-then-good': ['good', 'next-good'],
  'hold-then-revoked': ['hold', 'next-revoked']};

// Publication heads (RFC 6962 trees). The consistency proof from a tree of one entry to two is the leaf of the second.
const logKey = key(), monitorKey = key(), logId = 'held-history-log', monitorId = 'held-history-monitor';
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
// A CRL stream for ordinary targets that name its distribution point: a record's own mark (an issuingDistributionPoint
// onlyContainsUserCerts written 01 01 00) is not carried as the target's.
const URI = 'https://status.example.test/held-history.crl';
const distributionPoint = tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(URI, 'ascii'))));
const crl = ({thisUpdate, revokedAt, userFlag}) => signed(seq(integer(1), ALGORITHM, ordinaryCaName, time(thisUpdate), time(thisUpdate + WEEK),
  ...(revokedAt === undefined ? [] : [seq(seq(integer(ORDINARY_SERIAL), time(revokedAt)))]),
  tlv(0xa0, seq(extension('2.5.29.20', integer(thisUpdate - S + 1), false),
    ...(userFlag === undefined ? [] : [extension('2.5.29.28', seq(distributionPoint, tlv(0x81, hex(userFlag))))])))), ordinaryCaKey);
for (const id of ['clean', 'version']) objects[`crl-${id}`] = certify(CLASSES[id].version ?? V3, ORDINARY_SERIAL, ordinaryCaName, ordinaryCaKey,
  name('Held history target'), key(), [...targetExtensions(CLASSES[id]), extension('2.5.29.31', seq(seq(distributionPoint)), false)]);
objects['crl-good'] = crl({thisUpdate: S});
objects['crl-good-user-flag-00'] = crl({thisUpdate: S, userFlag: '00'});
objects['crl-revoked'] = crl({thisUpdate: S + 3600, revokedAt: S + 1800});
const heads = {'crl-good-revoked': head(['crl-good', 'crl-revoked'], HEAD), 'crl-flag-revoked': head(['crl-good-user-flag-00', 'crl-revoked'], HEAD)};
for (const [path, p] of Object.entries(PATHS)) {
  for (const [id, c] of Object.entries(CLASSES)) objects[`${path}-${id}`] = p.target(c);
  for (const [id, status] of Object.entries(RECORDS)) objects[`${path}-${id}`] = ocsp(p.caName, p.caKey, p.serial, status);
  for (const [id, ids] of Object.entries(FIRST)) heads[`${path}-${id}`] = head(ids.map(x => `${path}-${x}`), HEAD);
  for (const [id, ids] of Object.entries(LATER)) heads[`${path}-${id}`] = head(ids.map(x => `${path}-${x}`), HEAD + 300, 1);
}

// Landmark-relative MTC targets: each the only entry of log 2, a tree of size 1 whose checkpoint the CA signs directly;
// landmark 1 has tree size 1 and expires after the certificates.
const RELATIVE_SERIAL = 2n << 48n, CHECKPOINT_AT = S - 3600;
const landmark = Buffer.from('1\n1 2100000000\n0 0\n', 'ascii');
objects.landmark = landmark;
const relativePolicy = {...mtcPolicy, representation: 'relative', cosigners: [mtcPolicy.cosigners[0]], requiredRoles: ['ca'],
  landmarkPublicationFormat: 'mtc-08-section-6.4.3-lf', landmarkPublicationSha256: sha256(landmark).toString('hex'),
  landmarkAdmittedAt: String(CHECKPOINT_AT), minimumTrustedTreeSize: '1', landmarkLogOrigin: `${ARC.slice(16)}.0.2`};
const relativeTarget = c => {
  const k = key(), version = c.version ?? V3, subject = name('Held history relative MTC target');
  const extensions = tlv(0xa3, seq(...targetExtensions(c)));
  const leaf = sha256(hex('00'), hex('00000001'), version, mtcCaName, validity(), subject, ALGORITHM, octets(sha256(k.spki)), extensions);
  const cosigner = Buffer.from(ARC), origin = Buffer.from(`${ARC}.0.2`);
  const checkpoint = cat(Buffer.from('subtree/v1\n\0', 'ascii'), Buffer.from([cosigner.length]), cosigner, uint(CHECKPOINT_AT, 8),
    Buffer.from([origin.length]), origin, uint(0, 8), uint(1, 8), leaf);
  const der = seq(seq(version, integer(RELATIVE_SERIAL), MTC_PROOF, mtcCaName, validity(), subject, k.spki, extensions), MTC_PROOF,
    bits(cat(uint(0, 2), uint(0, 6), uint(1, 6), uint(0, 2), uint(0, 3))));
  return {der, checkpoint, signature: sign(null, checkpoint, mtcCaKey.privateKey), leaf};
};
for (const id of ['clean', 'version', 'ca']) {
  const t = relativeTarget(CLASSES[id]);
  objects[`relative-${id}`] = t.der;
  objects[`relative-${id}-checkpoint`] = t.checkpoint;
  objects[`relative-${id}-checkpoint-signature`] = t.signature;
  const proven = assessRawMtcRelativeIssuanceBeforeFormCheck({certificateDer: t.der, policy: structuredClone(relativePolicy),
    landmarkPublication: landmark, referenceCheckpoint: {treeSize: 1, rootHash: t.leaf},
    checkpointSignatures: [{idHex: CA_ID.toString('hex'), message: t.checkpoint, signature: t.signature}], subtreeConsistencyProof: Buffer.alloc(0)});
  if (proven.decision !== 'RELATIVE_ISSUANCE_BOUND' || (id === 'clean') !== (proven.formFault === null))
    throw new Error(`relative-${id}: ${proven.decision} ${proven.reason} ${proven.formFault}`);
}
for (const id of ['good', 'revoked', 'later-good', 'next-revoked'])
  objects[`relative-${id}`] = ocsp(mtcCaName, mtcCaKey, RELATIVE_SERIAL, RECORDS[id]);
for (const id of ['good', 'good-revoked', 'revoked-good']) heads[`relative-${id}`] = head(FIRST[id].map(x => `relative-${x}`), HEAD);
heads['relative-good-then-revoked'] = head(['relative-good', 'relative-next-revoked'], HEAD + 300, 1);

// A delegated responder D of the ordinary CA without id-pkix-ocsp-nocheck, and D2, a certificate of D's key that the CA's key
// signs under an issuer name that cannot be compared with the CA's (a TeletexString commonName outside ASCII). The responder
// CRL lists D2 for keyCompromise. One response, signed by D's key, carries D; a later one, signed by the CA, carries D2, so
// D2 comes from another record of the stream and its revocation cannot be decided: the history of the fault-free target is
// BOUNDED, and that of the held target is the held code.
const RESPONDER_URI = 'https://status.example.test/held-history-responder.crl';
const responderKey = key(), responderName = name('Held history responder');
const RESPONDER = [extension('2.5.29.19', seq()), SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false),
  extension('2.5.29.31', seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(RESPONDER_URI, 'ascii')))))), false)];
const INCOMPARABLE = seq(set(seq(oid('2.5.4.3'), tlv(0x14, hex('e9')))));
objects['responder'] = certify(V3, 31, ordinaryCaName, ordinaryCaKey, responderName, responderKey, RESPONDER);
objects['responder-incomparable-issuer'] = certify(V3, 32, INCOMPARABLE, ordinaryCaKey, responderName, responderKey, RESPONDER);
objects['responder-crl'] = signed(seq(integer(1), ALGORITHM, ordinaryCaName, time(S), time(S + WEEK),
  seq(seq(integer(32), time(S - 600), seq(extension('2.5.29.21', enumerated(1), false)))),
  tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), ordinaryCaKey);
const goodBy = (signer, responderId, carried, produced) => {
  const certId = seq(SHA256, octets(sha256(ordinaryCaName)), octets(sha256(ordinaryCaKey.bits)), integer(ORDINARY_SERIAL));
  const data = seq(responderId, time(produced), seq(seq(certId, hex('8000'), time(produced), tlv(0xa0, time(produced + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(seq(data, ALGORITHM, bits(sign(null, data, signer.privateKey)),
    tlv(0xa0, seq(carried)))))));
};
objects['good-by-responder'] = goodBy(responderKey, tlv(0xa1, responderName), objects.responder, S);
objects['good-by-ca-carrying-incomparable'] = goodBy(ordinaryCaKey, tlv(0xa1, ordinaryCaName), objects['responder-incomparable-issuer'], S + 60);
heads['responder-key-undecided'] = head(['good-by-responder', 'good-by-ca-carrying-incomparable'], HEAD);

// Expected results. Facts are [decision, stateFrom, stateUntil] in seconds from S, stateUntil null without end.
const ALLOW = ['ALLOW', 0, WEEK], DENY = ['DENY', 1800, null], UNKNOWN = ['UNKNOWN', 1800, 3600 + WEEK];
const LATE_DENY = ['DENY', 5400, null], HOLD_UNTIL_LATE = ['UNKNOWN', 1800, 5400], BAD_SIGNATURE = 'OCSP_SIGNATURE_INVALID';
const CLEAN = {good: {facts: [ALLOW]}, revoked: {facts: [DENY]}, 'good-revoked': {facts: [DENY]},
  'revoked-good': {throws: 'HISTORY_STATUS_CONFLICT'}, hold: {facts: [UNKNOWN]},
  'good-then-revoked': {facts: [ALLOW, DENY]}, 'good-then-good': {facts: [ALLOW]}, 'hold-revoked': {facts: [LATE_DENY, HOLD_UNTIL_LATE]},
  'hold-then-revoked': {facts: [UNKNOWN, DENY]}, 'no-next-update': {bounded: 'HISTORY_STATUS_NO_NEXT_UPDATE'},
  'cutoff-good': {bounded: 'HISTORY_CUTOFF_BEFORE_RECORD'}, 'cutoff-revoked': {bounded: 'HISTORY_CUTOFF_BEFORE_RECORD'},
  'bad-signature': {throws: BAD_SIGNATURE}};
const HELD ={good: {throws: 'DER_MALFORMED'}, revoked: {facts: [DENY]}, 'good-revoked': {facts: [DENY]},
  'revoked-good': {throws: 'HISTORY_STATUS_CONFLICT'}, hold: {throws: 'DER_MALFORMED'},
  'good-then-revoked': {facts: [DENY]}, 'good-then-good': {throws: 'DER_MALFORMED'}, 'hold-revoked': {facts: [LATE_DENY, HOLD_UNTIL_LATE]},
  'hold-then-revoked': {facts: [DENY]}, 'no-next-update': {throws: 'DER_MALFORMED'}, 'cutoff-good': {throws: 'DER_MALFORMED'},
  'cutoff-revoked': {bounded: 'HISTORY_CUTOFF_BEFORE_RECORD'}, 'bad-signature': {throws: BAD_SIGNATURE}};
const cases = [];
for (const path of Object.keys(PATHS)) {
  for (const id of ['clean', 'version', 'ca', 'private-key-usage-time']) for (const h of [...Object.keys(FIRST), ...Object.keys(LATER)]) {
    const later = LATER[h] !== undefined;
    cases.push({id: `${path}-${id}-${h}`, path, target: `${path}-${id}`, ...(id === 'clean' ? {} : {control: `${path}-clean-${h}`}),
      head: later ? `${path}-${LATER[h][0]}` : `${path}-${h}`, ...(later ? {laterHead: `${path}-${h}`} : {}),
      ...(id === 'clean' ? CLEAN : HELD)[h]});
  }
  cases.push({id: `${path}-validity-time-good`, path, target: `${path}-validity-time`, control: `${path}-clean-good`,
    head: `${path}-good`, throws: 'RAW_STATUS_INPUT'});
  cases.push({id: `${path}-no-revocation-good`, path, target: `${path}-no-revocation`, head: `${path}-good`,
    bounded: 'TARGET_NO_REVOCATION_AVAILABLE'});
  cases.push({id: `${path}-no-revocation-ca-good`, path, target: `${path}-no-revocation-ca`, control: `${path}-no-revocation-good`,
    head: `${path}-good`, throws: 'DER_MALFORMED'});
  // A noRevAvail beside a cA that cannot be read is not the target's own mark: a selected revocation gives DENY as before, and a
  // good record before a revocation still ends the history with the held code.
  for (const [h, clean, held] of [['revoked', {facts: [DENY]}, {facts: [DENY]}], ['good-revoked', {facts: [DENY]}, {throws: 'DER_MALFORMED'}],
    ['good-then-revoked', {bounded: 'TARGET_NO_REVOCATION_AVAILABLE'}, {throws: 'DER_MALFORMED'}]]) {
    const later = LATER[h] !== undefined;
    for (const id of ['no-revocation', 'no-revocation-ca']) cases.push({id: `${path}-${id}-${h}`, path, target: `${path}-${id}`,
      ...(id === 'no-revocation' ? {} : {control: `${path}-no-revocation-${h}`}),
      head: later ? `${path}-${LATER[h][0]}` : `${path}-${h}`, ...(later ? {laterHead: `${path}-${h}`} : {}),
      ...(id === 'no-revocation' ? clean : held)});
  }
}
for (const id of ['clean', 'version']) for (const [h, expected] of [['crl-good-revoked', {facts: [DENY]}], ['crl-flag-revoked', {throws: 'DER_MALFORMED'}]])
  cases.push({id: `ordinary-${id}-${h}`, path: 'ordinary', kind: 'CRL', target: `crl-${id}`, ...(id === 'clean' ? {} : {control: `ordinary-clean-${h}`}),
    head: h, ...expected});
// An MTC policy that lists the witness without its key leaves the issuance open: that bounded result comes before the held code.
for (const id of ['clean', 'version']) cases.push({id: `mtc-${id}-good-witness-key-unavailable`, path: 'mtc', target: `mtc-${id}`,
  ...(id === 'clean' ? {} : {control: 'mtc-clean-good-witness-key-unavailable'}), head: 'mtc-good', witnessKeyUnavailable: true,
  ...(id === 'clean' ? {bounded: 'MTC_COSIGNER_KEY_UNAVAILABLE'} : {throws: 'DER_MALFORMED'})});
for (const id of ['clean', 'version', 'ca']) for (const [h, clean, held] of [['good-revoked', {facts: [DENY]}, {facts: [DENY]}],
  ['revoked-good', {throws: 'HISTORY_STATUS_CONFLICT'}, {throws: 'HISTORY_STATUS_CONFLICT'}],
  ['good-then-revoked', {facts: [ALLOW, DENY]}, {facts: [DENY]}]]) {
  const later = h === 'good-then-revoked';
  cases.push({id: `relative-${id}-${h}`, path: 'relative', target: `relative-${id}`, ...(id === 'clean' ? {} : {control: `relative-clean-${h}`}),
    head: later ? 'relative-good' : `relative-${h}`, ...(later ? {laterHead: `relative-${h}`} : {}), ...(id === 'clean' ? clean : held)});
}
for (const id of ['clean', 'version']) cases.push({id: `ordinary-${id}-responder-key-undecided`, path: 'ordinary', responder: true,
  target: `ordinary-${id}`, ...(id === 'clean' ? {} : {control: 'ordinary-clean-responder-key-undecided'}),
  head: 'responder-key-undecided', ...(id === 'clean' ? {bounded: 'RESPONDER_KEY_CERTIFICATE_UNDECIDED'} : {throws: 'DER_MALFORMED'})});

writeFileSync(new URL('vectors/raw-held-history.json', root), `${JSON.stringify({format: 'held-history-v1',
  sourceId: 'held-history-source', crlDistributionPoint: URI, responderCrlDistributionPoint: RESPONDER_URI,
  times: {start: S, head: HEAD, evaluatedAt: EVALUATED}, mtcPolicy, relativePolicy,
  publicationPolicy: {logId, monitorId, logPublicKeySpkiBase64: logKey.spki.toString('base64'),
    monitorPublicKeySpkiBase64: monitorKey.spki.toString('base64')}, heads, cases,
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id,
    {bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')}]))}, null, 1)}\n`);
