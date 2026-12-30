// Writes signed status records whose issuer names have two normal forms.
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const TYPE = 'ml-dsa-44';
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
const digest = (name, ...parts) => createHash(name).update(cat(...parts)).digest();
const sha256 = (...parts) => digest('sha256', ...parts);
const stampText = seconds => `${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const time = seconds => tlv(0x18, Buffer.from(stampText(seconds)));

const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.17'));
const key = (type = TYPE) => {
  const keys = generateKeyPairSync(type);
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  // An ML-DSA-44 public key has 1312 bytes.
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-1312)};
};
const signed = (tbs, k, algorithm = ALGORITHM) => seq(tbs, algorithm, bits(sign(k.digest ?? null, tbs, k.privateKey)));

// Times
const T = 1796000000, WEEK = 7 * 86400;

// Certificates
const VERSION = tlv(0xa0, integer(2));
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions) => signed(seq(VERSION, integer(serial), ALGORITHM, issuer,
  VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);

const sourceId = 'name-spelling-source', uri = 'https://status.example.test/name-spelling.crl', policyOid = '1.3.6.1.4.1.32473.3161';
const issued = T, observed = T + 120, evaluatedAt = T + 300, stamp = T - 120, revokedAt = stamp - 120;
const caKey = key(), foreignKey = key(), rolloverKey = key(), targetKey = key(), tsaKey = key(), logKey = key('ed25519'), monitorKey = key('ed25519');
const ec = generateKeyPairSync('ec', {namedCurve: 'prime256v1'});
const ecSpki = ec.publicKey.export({format: 'der', type: 'spki'});
ecSpki[ecSpki.length - 65] = 6 | (ecSpki[ecSpki.length - 1] & 1);
const unreadableKey = {spki: ecSpki, privateKey: ec.privateKey, digest: 'sha256'};
const EC_ALGORITHM = seq(oid('1.2.840.10045.4.3.2')), UNKNOWN_ALGORITHM = seq(oid('1.3.6.1.4.1.32473.1'));
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1')), SHA512 = seq(oid('2.16.840.1.101.3.4.2.3'));
const cdp = extension('2.5.29.31', seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(uri)))))), false);
const basic = extension('2.5.29.19', seq()), compromise = hex('0a0101');
const logId = 'name-spelling-log', monitorId = 'name-spelling-monitor';
const objects = {}, rows = [], heads = {};
const keep = (id, value) => {
  objects[id] = {bytes: value.length, sha256: sha256(value).toString('hex'), derBase64: value.toString('base64')};
  return id;
};
const covered = Buffer.from('Synthetic timestamp for issuer name spelling\n');
keep('covered', covered);
const timestamp = (tsa, issuer, serial) => {
  const content = oid('1.2.840.113549.1.9.16.1.4');
  const info = seq(integer(1), oid(policyOid), seq(SHA256, octets(sha256(covered))), integer(1), time(stamp), seq(integer(1)));
  const attrs = set(seq(oid('1.2.840.113549.1.9.3'), set(content)),
    seq(oid('1.2.840.113549.1.9.4'), set(octets(digest('sha512', info)))),
    seq(oid('1.2.840.113549.1.9.16.2.47'), set(seq(seq(seq(octets(sha256(tsa))))))));
  const signer = seq(integer(1), seq(issuer, integer(serial)), SHA512, cat(hex('a0'), attrs.subarray(1)), ALGORITHM,
    octets(sign(null, attrs, tsaKey.privateKey)));
  return seq(seq(integer(0)), seq(oid('1.2.840.113549.1.7.2'),
    tlv(0xa0, seq(integer(3), set(SHA512), seq(content, tlv(0xa0, octets(info))), tlv(0xa0, tsa), set(signer)))));
};
const crl = (issuer, serial, {own, algorithm, listed, update, number}) => signed(seq(integer(1), algorithm, issuer, time(update), time(update + WEEK),
  ...(listed ? [seq(seq(integer(serial), time(revokedAt), seq(extension('2.5.29.21', compromise, false))))] : []),
  tlv(0xa0, seq(extension('2.5.29.20', integer(number), false)))), own, algorithm);
const ocsp = (responder, issuer, serial, {own, algorithm, listed, update}) => {
  const certId = seq(SHA256, octets(sha256(issuer)), octets(sha256(caKey.bits)), integer(serial));
  const status = listed ? tlv(0xa1, time(revokedAt), tlv(0xa0, compromise)) : hex('8000');
  const data = seq(tlv(0xa1, responder), time(update), seq(seq(certId, status, time(update), tlv(0xa0, time(update + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(signed(data, own, algorithm)))));
};

const signedJson = (domain, value, own) => {
  const raw = Buffer.from(JSON.stringify(value));
  return {rawBase64: raw.toString('base64'), signatureBase64: sign(null, cat(Buffer.from(domain), raw), own.privateKey).toString('base64')};
};
function makeHead(records) {
  const id = records.join('/');
  if (Object.hasOwn(heads, id)) return id;
  const leaves = records.map(record => sha256(hex('00'), Buffer.from(objects[record].derBase64, 'base64')));
  const root = leaves.length === 1 ? leaves[0] : sha256(hex('01'), ...leaves);
  const head = signedJson('MTC-DV-PUBLICATION-HEAD-v1\0',
    {version: 1, logId, treeSize: leaves.length, rootSha256: root.toString('hex'), issuedAt: observed}, logKey);
  const monitor = signedJson('MTC-DV-PUBLICATION-MONITOR-v1\0', {version: 1, monitorId, logId,
    headSha256: sha256(Buffer.from(head.rawBase64, 'base64')).toString('hex'), observedAt: observed}, monitorKey);
  heads[id] = {head, monitor};
  return id;
}

const variants = [
  ['foreign-key', foreignKey, ALGORITHM, false, 'rollover'],
  ['ca-good', caKey, ALGORITHM, false],
  ['ca-revoked', caKey, ALGORITHM, true],
  ['rollover', rolloverKey, ALGORITHM, true, 'rollover'],
  ['unsupported', caKey, UNKNOWN_ALGORITHM, true],
  ['unreadable', unreadableKey, EC_ALGORITHM, true, 'unreadable'],
];
const bindings = {CRL: ['same', 'issuer'], OCSP: ['same', 'responder', 'certid', 'both']};
const orders = {history: ['forward', 'reverse', 'alone'], status: ['alone'], archive: ['forward', 'reverse', 'alone'], retirement: ['alone']};

// Exact CRL names take the normal status rules. OCSP uses the octets of the responder name and the hash of the octets of the
// issuer name, so its rows do not depend on whether two spellings can be compared: another CertID is about another target.
// A CRL with a decided foreign signature under an incomparable issuer is excluded. One that an issuer key signed leaves no
// positive claim, nor does an undecided signature in a history or a status. The archive TSA step passes over a record that no
// key of the CA proves, whatever its issuer name (profile section P6.3).
function expectation({nameClass, kind, binding, variant, entry, order}) {
  const paired = order === 'forward' || order === 'reverse';
  if (variant === 'good') return entry === 'retirement' ? 'nonpositive' : 'positive';
  // Archive TSA status admits the pinned rollover signer before examining the records.
  if (entry === 'archive' && variant === 'unreadable') return 'nonpositive';
  if (kind === 'CRL' && !nameClass.startsWith('30') && binding !== 'same') {
    if (entry === 'archive' && variant === 'unsupported') return 'positive';
    if (variant !== 'foreign-key') return 'nonpositive';
    if (entry === 'history') return paired ? 'ALLOW' : 'BOUNDED HISTORY_STATUS_NOT_LOGGED';
    return entry === 'archive' ? 'positive' : 'nonpositive';
  }
  if (kind === 'CRL' || binding === 'same') {
    if (variant === 'ca-good') return entry === 'retirement' ? 'nonpositive' : 'positive';
    if (entry === 'archive' && ['foreign-key', 'unsupported'].includes(variant)) return 'positive';
    return 'nonpositive';
  }
  if (entry === 'archive')
    return binding !== 'responder' || ['foreign-key', 'unsupported'].includes(variant) ? 'positive' : 'nonpositive';
  if (entry === 'history' && binding === 'certid' && ['ca-good', 'ca-revoked', 'rollover'].includes(variant))
    return paired ? 'ALLOW' : 'BOUNDED HISTORY_STATUS_NOT_LOGGED';
  return 'nonpositive';
}

for (const [nameClass, label] of [['30', `Name spelling A${'\u0301'.repeat(30)}`], ['31', `Name spelling A${'\u0301'.repeat(31)}`],
  ['private', 'Name spelling \u00c1\ue000'], ['30-nfd', `Name spelling A${'\u0301'.repeat(30)}`], ['31-nfd', `Name spelling A${'\u0301'.repeat(31)}`]]) {
  const decomposed = nameClass.endsWith('-nfd');
  const issuerName = name(label.normalize(decomposed ? 'NFD' : 'NFC')), alternate = name(label.normalize(decomposed ? 'NFC' : 'NFD'));
  const issuer = keep(`${nameClass}-issuer`, certify(1, issuerName, caKey, issuerName, caKey, CA));
  const rollover = keep(`${nameClass}-rollover`, certify(4, issuerName, caKey, issuerName, rolloverKey, CA));
  const unreadable = keep(`${nameClass}-unreadable`, certify(5, issuerName, caKey, issuerName, unreadableKey, CA));
  const pins = {rollover, unreadable};
  for (const [role, serial, own, extensions, entries] of [
    ['signer', 2, targetKey, [cdp], ['history', 'status']],
    ['tsa', 3, tsaKey, [extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))], ['archive', 'retirement']],
  ]) {
    if (decomposed && role !== 'signer') continue;
    const targetDer = certify(serial, issuerName, caKey, name(`Name spelling ${role}`), own, [basic, keyUsage(0x80, 7), ...extensions]);
    const target = keep(`${nameClass}-${role}`, targetDer);
    const response = role === 'tsa' ? keep(`${nameClass}-timestamp`, timestamp(targetDer, issuerName, serial)) : undefined;
    for (const [kind, fields] of Object.entries(bindings)) {
      if (decomposed && kind !== 'CRL') continue;
      const stem = `${nameClass}-${role}-${kind.toLowerCase()}`;
      const normal = {own: caKey, algorithm: ALGORITHM, listed: false, update: issued, number: 1};
      const good = keep(`${stem}-good`, kind === 'CRL' ? crl(issuerName, serial, normal) : ocsp(issuerName, issuerName, serial, normal));
      const add = (entry, variant, binding, order, records, signerPin) => {
        const row = {id: `${stem}-${entry}-${variant}-${binding}-${order}`, nameClass, kind, binding, variant, entry, order,
          issuer, target, response, signerPin, records, head: entry === 'history' ? makeHead(records) : undefined};
        rows.push({...row, expected: expectation(row)});
      };
      if (decomposed) {
        const foreign = keep(`${stem}-foreign-key-issuer`, crl(alternate, serial, {own: foreignKey, algorithm: ALGORITHM, listed: false, update: issued + 60, number: 2}));
        add('history', 'good', 'same', 'alone', [good]);
        for (const [order, records] of [['forward', [good, foreign]], ['reverse', [foreign, good]], ['alone', [foreign]]])
          add('history', 'foreign-key', 'issuer', order, records);
        continue;
      }
      for (const entry of entries) add(entry, 'good', 'same', 'alone', [good]);
      for (const binding of fields) for (const [variant, own, algorithm, listed, pin] of variants) {
        const fields = {own, algorithm, listed, update: issued + 60, number: 2};
        const second = keep(`${stem}-${variant}-${binding}`, kind === 'CRL'
          ? crl(binding === 'issuer' ? alternate : issuerName, serial, fields)
          : ocsp(['responder', 'both'].includes(binding) ? alternate : issuerName, ['certid', 'both'].includes(binding) ? alternate : issuerName, serial, fields));
        const byOrder = {forward: [good, second], reverse: [second, good], alone: [second]};
        for (const entry of entries) for (const order of orders[entry]) add(entry, variant, binding, order, byOrder[order], pins[pin]);
      }
    }
  }
}
writeFileSync(process.argv[2] ?? new URL('../vectors/raw-name-spelling.json', import.meta.url), `${JSON.stringify({
  format: 'original-name-spelling-status-v1', sourceId, uri, policyOid, times: {issued, observed, evaluatedAt, stamp},
  publicationPolicy: {logId, monitorId, logPublicKeySpkiBase64: logKey.spki.toString('base64'),
    monitorPublicKeySpkiBase64: monitorKey.spki.toString('base64')}, rows, objects, heads}, null, 1)}\n`);
