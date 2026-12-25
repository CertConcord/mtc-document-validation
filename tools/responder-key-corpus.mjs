// Writes vectors/raw-responder-key.json: one delegated OCSP responder key with several certificates of one CA, good responses that
// key signs, CRLs of the CA that list one certificate of the key, and monitored heads that hold such responses (profile section
// P1.2.7, same-key certificates of a responder). Every signature is ML-DSA-87. Every key is generated in memory and discarded; only
// public certificates and records are written. The corpus is generated once and frozen.
// Usage: node tools/responder-key-corpus.mjs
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
const enumerated = value => tlv(0x0a, Buffer.from([value]));
const sha256 = (...parts) => createHash('sha256').update(cat(...parts)).digest();
const sha1 = bytes => createHash('sha1').update(bytes).digest();
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1'));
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
const RESPONDER_URI = 'https://status.example.test/responder-key.crl';
// A delegated responder (RFC 6960 section 4.2.2.2) that names a CRL distribution point; NOCHECK adds id-pkix-ocsp-nocheck.
const LEAF = extension('2.5.29.19', seq()), SIGNS = keyUsage(0x80, 7);
const RESPONDER = [LEAF, SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false), extension('2.5.29.31', seq(seq(uri(RESPONDER_URI))), false)];
const NOCHECK = [...RESPONDER, extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false)];

// Times in seconds. The responses are produced at S; every other time is an offset from S.
const S = 1798000000, DAY = 86400, WEEK = 7 * DAY;

// The CA, another CA, the target, and one responder key rKey with certificates: a (24) and b (25) without nocheck, c (29) a
// third one, a-nocheck (26), b-expired (27, ended before S), b-other-ca (25 of another CA), b-not-verified (25, the CA's name and
// another CA's signature), b-other-name (25, another CA's name and the CA's signature), other-key (28, another key), and sixteen certificates j1 to j16 of rKey that do not verify.
const cName = name('Responder key CA'), cKey = key(), oName = name('Responder key other CA'), oKey = key();
const issuer = certify(1, cName, cKey, cName, cKey, CA), otherCa = certify(2, oName, oKey, oName, oKey, CA);
const target = certify(7001, cName, cKey, name('Responder key document signer'), key(), [LEAF, SIGNS]);
const rKey = key(), rName = name('Responder key responder'), xKey = key();
const certificates = {a: certify(24, cName, cKey, rName, rKey, RESPONDER), b: certify(25, cName, cKey, rName, rKey, RESPONDER),
  c: certify(29, cName, cKey, rName, rKey, RESPONDER), 'a-nocheck': certify(26, cName, cKey, rName, rKey, NOCHECK),
  'b-expired': certify(27, cName, cKey, rName, rKey, RESPONDER, until(stampText(S - DAY).slice(2))),
  'b-other-ca': certify(25, oName, oKey, rName, rKey, RESPONDER), 'b-not-verified': certify(25, cName, oKey, rName, rKey, RESPONDER),
  'b-other-name': certify(25, oName, cKey, rName, rKey, RESPONDER),
  'other-key': certify(28, cName, cKey, name('Responder key other responder'), xKey, RESPONDER),
  ...Object.fromEntries(Array.from({length: 16}, (_, i) => [`j${i + 1}`, certify(101 + i, cName, oKey, rName, rKey, RESPONDER)]))};

// Good responses about the target. by: 'key' (ResponderID byKey, signed by rKey) or 'ca'; carried: certificate ids.
const J15 = ['j1', 'j2', 'j3', 'j4', 'j5', 'j6', 'j7', 'j8', 'j9', 'j10', 'j11', 'j12', 'j13', 'j14', 'j15'];
const ocsp = (carried, by = 'key') => {
  const certId = seq(SHA256, octets(sha256(cName)), octets(sha256(cKey.bits)), integer(7001));
  const data = seq(by === 'key' ? tlv(0xa2, octets(sha1(rKey.bits))) : tlv(0xa1, cName), time(S),
    seq(seq(certId, hex('8000'), time(S), tlv(0xa0, time(S + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(seq(data, ALGORITHM,
    bits(sign(null, data, (by === 'key' ? rKey : cKey).privateKey)), ...(carried.length ? [tlv(0xa0, seq(...carried.map(id => certificates[id])))] : []))))));
};
const responses = {a: ocsp(['a']), b: ocsp(['b']), 'a-b': ocsp(['a', 'b']), 'b-a': ocsp(['b', 'a']), none: ocsp([]),
  'a-nocheck': ocsp(['a-nocheck']), 'b-expired': ocsp(['b-expired']), 'by-ca-carrying-a': ocsp(['a'], 'ca'), 'by-ca': ocsp([], 'ca'),
  // Responses of the CA that carry fifteen or sixteen certificates j, a repeated one, or one of another key, before a.
  'by-ca-carrying-j15-a': ocsp([...J15, 'a'], 'ca'), 'by-ca-carrying-j16-a': ocsp([...J15, 'j16', 'a'], 'ca'),
  'by-ca-carrying-j15-j1-a': ocsp([...J15, 'j1', 'a'], 'ca'), 'by-ca-carrying-other-key-j15-a': ocsp(['other-key', ...J15, 'a'], 'ca')};

// CRLs of the CA issued an hour after S. An entry: [serial, time, reason, invalidityDate]; a null reason is absent.
const crl = entries => signed(seq(integer(1), ALGORITHM, cName, time(S + 3600), time(S + 3600 + WEEK),
  seq(...entries.map(([serial, at, reason = null, invalidity]) => {
    const list = [...(reason === null ? [] : [extension('2.5.29.21', enumerated(reason), false)]),
      ...(invalidity === undefined ? [] : [extension('2.5.29.24', time(invalidity), false)])];
    return seq(integer(serial), time(at), ...(list.length ? [seq(...list)] : []));
  })), tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), cKey);
const REASONS = {'no-reason': null, unspecified: 0, 'key-compromise': 1, 'ca-compromise': 2, 'affiliation-changed': 3, superseded: 4,
  cessation: 5, hold: 6, 'privilege-withdrawn': 9, 'aa-compromise': 10};
const EARLY = S - 600, LATE = S + 1800, OTHER = [9999, S - DAY, 4];
const lists = {clean: crl([OTHER]),
  ...Object.fromEntries(Object.entries(REASONS).flatMap(([id, reason]) => [[`b-early-${id}`, crl([[25, EARLY, reason]])],
    [`b-late-${id}`, crl([[25, LATE, reason]])], [`a-early-${id}`, crl([[24, EARLY, reason]])], [`a-late-${id}`, crl([[24, LATE, reason]])]])),
  'b-late-key-compromise-dated': crl([[25, LATE, 1, S + 1200]]),
  'a-hold-b-key-compromise': crl([[24, EARLY, 6], [25, EARLY, 1]]), 'b-key-compromise-a-hold': crl([[25, EARLY, 1], [24, EARLY, 6]]),
  'a-superseded-b-late-key-compromise': crl([[24, EARLY, 4], [25, LATE, 1]]), 'b-hold-c-late-key-compromise': crl([[25, EARLY, 6], [29, LATE, 1]]),
  'b-late-dated-c-late-undated': crl([[25, LATE, 1, S + 1200], [29, LATE + 600, null]]),
  'b-dated-c-dated': crl([[25, LATE, 1, S + 1200], [29, LATE, 1, S + 2400]]), 'c-dated-b-dated': crl([[29, LATE, 1, S + 2400], [25, LATE, 1, S + 1200]]),
  'c-early-key-compromise': crl([[29, EARLY, 1]]), 'other-key-early-key-compromise': crl([[28, EARLY, 1]])};
const prefixed = (prefix, group) => Object.entries(group).map(([id, bytes]) => [`${prefix}-${id}`, bytes]);
const objects = new Map([['target', target], ['issuer', issuer], ['other-ca', otherCa], ...prefixed('cert', certificates),
  ...prefixed('ocsp', responses), ...prefixed('crl', lists)]);

// Monitored heads (profile section P2.1) with ML-DSA-87 log and monitor keys.
const logKey = key(), monitorKey = key(), logId = 'responder-key-log', monitorId = 'responder-key-monitor';
const branch = (left, right) => sha256(hex('01'), left, right);
const head = (entryIds, issuedAt) => {
  const leaves = entryIds.map(id => sha256(hex('00'), objects.get(id)));
  const top = leaves.length === 1 ? leaves[0] : branch(...leaves);
  const record = (domain, value, k) => {
    const raw = Buffer.from(JSON.stringify(value), 'utf8');
    return {raw, item: {rawBase64: raw.toString('base64'), signatureBase64: sign(null, cat(Buffer.from(domain, 'ascii'), raw), k.privateKey).toString('base64')}};
  };
  const published = record('MTC-DV-PUBLICATION-HEAD-v1\0', {version: 1, logId, treeSize: leaves.length, rootSha256: top.toString('hex'), issuedAt}, logKey);
  const monitor = record('MTC-DV-PUBLICATION-MONITOR-v1\0', {version: 1, monitorId, logId, headSha256: sha256(published.raw).toString('hex'), observedAt: issuedAt}, monitorKey);
  return {entryIds, anchor: {treeSize: 0, rootSha256: sha256().toString('hex')}, proofHex: '', head: published.item, monitor: monitor.item};
};
const HEAD = S + DAY;
const heads = Object.fromEntries([['b', ['ocsp-b']], ['a', ['ocsp-a']], ['b-then-ca-carrying-a', ['ocsp-b', 'ocsp-by-ca-carrying-a']],
  ['ca-carrying-a-then-b', ['ocsp-by-ca-carrying-a', 'ocsp-b']], ['a-b', ['ocsp-a-b']], ['b-a', ['ocsp-b-a']], ['b-then-ca', ['ocsp-b', 'ocsp-by-ca']],
  ['nocheck-then-ca-carrying-a', ['ocsp-a-nocheck', 'ocsp-by-ca-carrying-a']],
  ...['j15-a', 'j16-a', 'j15-j1-a', 'other-key-j15-a'].map(id => [`b-then-ca-carrying-${id}`, ['ocsp-b', `ocsp-by-ca-carrying-${id}`]])]
  .map(([id, entries]) => [id, head(entries, HEAD)]));

writeFileSync(new URL('vectors/raw-responder-key.json', root), `${JSON.stringify({format: 'responder-key-v1', sourceId: 'responder-key-source',
  distributionPoint: RESPONDER_URI, producedAt: S,
  history: {headObservedAt: HEAD, publicationPolicy: {logId, monitorId, logPublicKeySpkiBase64: logKey.spki.toString('base64'),
    monitorPublicKeySpkiBase64: monitorKey.spki.toString('base64')}, heads},
  objects: Object.fromEntries([...objects].map(([id, bytes]) => [id, {bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')}]))}, null, 2)}\n`);
