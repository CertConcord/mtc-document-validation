// Writes vectors/raw-name-constraints-empty-subtrees.json: a TSA CA whose nameConstraints have an empty permittedSubtrees or
// excludedSubtrees, alone and beside a right list. GeneralSubtrees has at least one member (RFC 5280 section 4.2.1.10). The runner is
// that of the tags corpus, whose timestamp rows these rows follow. Every signature is ML-DSA-87; every key is a fresh in-memory key
// and is discarded, and only public objects are written. The corpus is generated once and frozen.
// Usage: node tools/name-constraints-empty-subtrees-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const OUTPUT = process.argv[2] ?? new URL('../vectors/raw-name-constraints-empty-subtrees.json', import.meta.url);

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
const sha256 = (...parts) => createHash('sha256').update(cat(...parts)).digest(), sha512 = (...parts) => createHash('sha512').update(cat(...parts)).digest();
const shaHex = bytes => sha256(bytes).toString('hex');
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1')), SHA512 = seq(oid('2.16.840.1.101.3.4.2.3'));
const stampText = seconds => `${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const time = seconds => tlv(0x18, Buffer.from(stampText(seconds)));
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));
const V3 = tlv(0xa0, integer(2));
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions) =>
  signed(seq(V3, integer(serial), ALGORITHM, issuer, VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const SIGNS = keyUsage(0x80, 7), RIGHT = extension('2.5.29.19', hex('3000'));
const TIME_STAMPING = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')));

const T = 1796000000, POLICY = '1.3.6.1.4.1.55555.3161.44', TST_INFO = oid('1.2.840.113549.1.9.16.1.4'), obj = {};
const put = (id, bytes) => { if (obj[id]) throw new Error(`object ${id} twice`); obj[id] = bytes; return id; };
const covered = put('covered', Buffer.from('CertConcord synthetic object for the empty subtrees corpus\n', 'utf8'));
const sanExt = names => extension('2.5.29.17', seq(...names), false);
const caKey = key(), caName = name('Empty subtrees CA');
let serial = 7401;
// A TSA with these names and its timestamp response.
const authority = (id, own, names, subject = name(`Empty subtrees TSA ${id}`)) => {
  const s = serial++, der = certify(s, caName, caKey, subject, own, [RIGHT, SIGNS, TIME_STAMPING, ...(names.length ? [sanExt(names)] : [])]);
  const info = seq(integer(1), oid(POLICY), seq(SHA256, octets(sha256(obj[covered]))), integer(s), time(T), seq(integer(1)));
  const attributes = set(seq(oid('1.2.840.113549.1.9.3'), set(TST_INFO)), seq(oid('1.2.840.113549.1.9.4'), set(octets(sha512(info)))),
    seq(oid('1.2.840.113549.1.9.16.2.47'), set(seq(seq(seq(octets(sha256(der))))))));
  const signerInfo = seq(integer(1), seq(caName, integer(s)), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, own.privateKey)));
  const token = seq(oid('1.2.840.113549.1.7.2'), tlv(0xa0, seq(integer(3), set(SHA512), seq(TST_INFO, tlv(0xa0, octets(info))),
    tlv(0xa0, der), set(signerInfo))));
  return {serial: s, tsa: put(`tsa-${id}`, der), token: put(`tsa-${id}-token`, seq(seq(integer(0)), token))};
};

const dns = text => tlv(0x82, Buffer.from(text)), NAME = dns('www.example.com');
const named = authority('named', key(), [NAME]), bare = authority('bare', key(), []);
const DER = 'REJECTED DER_MALFORMED', cases = [], issuers = new Map();
const row = (id, lists, tsa, expected) => {
  const label = cat(...lists).toString('hex');
  if (!issuers.has(label)) issuers.set(label, put(`ca-${issuers.size + 1}`, certify(serial++, caName, caKey, caName, caKey, [...CA, extension('2.5.29.30', seq(...lists))])));
  cases.push({id, entry: 'timestamp', issuer: issuers.get(label), tsa: tsa.tsa, token: tsa.token, expected});
};
const permitted = (...bases) => tlv(0xa0, ...bases.map(b => seq(b))), excluded = (...bases) => tlv(0xa1, ...bases.map(b => seq(b)));
const covers = dns('example.com'), other = dns('example.org');
for (const [who, tsa] of [['name', named], ['no name', bare]]) {
  row(`permitted empty, ${who}`, [permitted()], tsa, DER);
  row(`excluded empty, ${who}`, [excluded()], tsa, DER);
  row(`both empty, ${who}`, [permitted(), excluded()], tsa, DER);
  row(`permitted empty beside excluded, ${who}`, [permitted(), excluded(other)], tsa, DER);
  row(`excluded empty beside permitted, ${who}`, [permitted(covers), excluded()], tsa, DER);
  row(`permitted empty before permitted, ${who}`, [permitted(), permitted(covers)], tsa, DER);
  row(`excluded empty before excluded, ${who}`, [excluded(), excluded(other)], tsa, DER);
  // The controls: right lists, and a nameConstraints without a list.
  row(`permitted and excluded, ${who}`, [permitted(covers), excluded(other)], tsa, 'SIGNED_CLAIM');
  row(`no list, ${who}`, [], tsa, DER);
}

const objects = Object.fromEntries(Object.entries(obj).map(([id, bytes]) => [id, {bytes: bytes.length, sha256: shaHex(bytes), derBase64: bytes.toString('base64')}]));
writeFileSync(OUTPUT, `${JSON.stringify({format: 'name-constraints-empty-subtrees-v1', covered, policyOid: POLICY, maxAccuracyMicros: 2000000, objects, rows: cases.length, cases}, null, 1)}\n`);
console.log(`${cases.length} rows`);
