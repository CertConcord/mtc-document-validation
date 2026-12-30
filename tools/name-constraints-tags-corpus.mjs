// Writes vectors/raw-name-constraints-tags.json: the tags of a GeneralName (RFC 5280 section 4.2.1.6) under name constraints (section
// 4.2.1.10). GeneralName is a CHOICE of nine tags: a0, 81, 82, a3, a4, a5, 86, 87 and 88. The rows of the entry timestamp have a TSA CA
// with its subtrees and a TSA with its subjectAltName names: another tag in a name, a permitted base or an excluded base, alone and
// beside right ones, and a directoryName whose content is not one Name. In the other rows, read by the runner of the delegates
// corpus, the dNSName of a delegated responder or of the TSA has the tag a2 or 9f1f, and the response may state a revocation.
// Every signature is ML-DSA-87; every key is a fresh in-memory key and is discarded, and only public objects are written.
// Each row carries `expected`, its result. The generator runs every row on the reference it is run with and writes the corpus only
// when every one gives its result, unless --check is given: then it writes the corpus in any case and prints the differences.
// The corpus is generated once and frozen.
// Usage: node tools/name-constraints-tags-corpus.mjs [output file] [--check]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {results} from '../reference/name-constraints-tags-run.mjs';

const OUTPUT = process.argv[2] ?? new URL('../vectors/raw-name-constraints-tags.json', import.meta.url);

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
const digest = (algorithm, ...parts) => createHash(algorithm).update(cat(...parts)).digest();
const sha256 = (...parts) => digest('sha256', ...parts), sha512 = (...parts) => digest('sha512', ...parts);
const shaHex = bytes => sha256(bytes).toString('hex');
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1')), SHA512 = seq(oid('2.16.840.1.101.3.4.2.3'));
const stampText = seconds => `${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const time = seconds => tlv(0x18, Buffer.from(stampText(seconds)));
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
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
const OCSP_SIGNING = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false);
const NOCHECK = extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false);

// The token at T; the responses produced at S; a revocation after the token at T + 24 days.
const T = 1796000000, DAY = 86400, WEEK = 7 * DAY, S = T + 25 * DAY, REVOKED = T + 24 * DAY;
const POLICY = '1.3.6.1.4.1.55555.3161.44', TST_INFO = oid('1.2.840.113549.1.9.16.1.4');
const obj = {};
const put = (id, bytes) => { if (obj[id]) throw new Error(`object ${id} twice`); obj[id] = bytes; return id; };
const covered = put('covered', Buffer.from('CertConcord synthetic object for the name constraints tags corpus\n', 'utf8'));
const sanExt = names => extension('2.5.29.17', seq(...names), false);
const ncExt = ({permitted = [], excluded = []}) => extension('2.5.29.30', seq(
  ...(permitted.length ? [tlv(0xa0, ...permitted.map(b => seq(b)))] : []), ...(excluded.length ? [tlv(0xa1, ...excluded.map(b => seq(b)))] : [])));
// One CA key and name; one issuer certificate for each set of subtrees. Every TSA of the timestamp rows has one key.
const caKey = key(), caName = name('Name constraints tags CA'), tsaKey = key(), issuers = new Map();
let serial = 7101;
const issuerFor = subtrees => {
  const ext = subtrees ? [ncExt(subtrees)] : [], label = cat(...ext).toString('hex');
  if (!issuers.has(label)) issuers.set(label, put(`ca-${issuers.size + 1}`, certify(serial++, caName, caKey, caName, caKey, [...CA, ...ext])));
  return issuers.get(label);
};
// A TSA with these names and its timestamp response.
const authority = (id, own, names, subject = name(`Name constraints tags TSA ${id}`)) => {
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

const text = value => Buffer.from(value, 'latin1');
const DN = name('Name constraints tags directory'), OTHER_DN = name('Another directory');
const ACCEPT = 'SIGNED_CLAIM', NC = 'REJECTED TIMESTAMP_TSA_NAME_CONSTRAINTS', NF = 'UNSUPPORTED TIMESTAMP_TSA_NAME_FORM_UNSUPPORTED';
const DER = 'REJECTED DER_MALFORMED';
const cases = [];
let stamps = 0;
const stamp = (id, subtrees, names, expected) => {
  // The subject is a directoryName too: it starts with the permitted one, when there is one.
  const base = subtrees?.permitted?.find(b => [DN, OTHER_DN].some(n => b.equals(tlv(0xa4, n)))), label = `t${++stamps}`;
  const own = set(seq(oid('2.5.4.3'), tlv(0x0c, text(`Name constraints tags TSA ${label}`))));
  const {tsa, token} = authority(label, tsaKey, names, base ? seq(base.equals(tlv(0xa4, DN)) ? DN.subarray(2) : OTHER_DN.subarray(2), own) : seq(own));
  cases.push({id: `timestamp: ${id}`, entry: 'timestamp', issuer: issuerFor(subtrees), tsa, token, expected});
};
// The five compared forms and registeredID: the tag, the same tag number in the other form, a name, a base that covers it and one that does not.
const FORMS = [
  [0x81, 0xa1, text('root@example.com'), text('example.com'), text('example.org')],
  [0x82, 0xa2, text('www.example.com'), text('example.com'), text('example.org')],
  [0xa4, 0x84, DN, DN, OTHER_DN],
  [0x86, 0xa6, text('https://www.example.com/'), text('.example.com'), text('.example.org')],
  [0x87, 0xa7, hex('c0000201'), hex('c0000200ffffff00'), hex('c6336400ffffff00')],
  [0x88, 0xa8, hex('2a03'), hex('2a03'), hex('2a04')]
];
const h = tag => tag.toString(16).padStart(2, '0');
const OTHER_BASE = tlv(0x82, text('other.example')), DIRECTORY = tlv(0xa4, OTHER_DN);
for (const [right, wrong, value, covers, other] of FORMS) {
  const beside = right === 0x82 ? DIRECTORY : OTHER_BASE, compared = right !== 0x88, r = h(right), w = h(wrong);
  stamp(`excluded ${r}, name ${r} within`, {excluded: [tlv(right, covers)]}, [tlv(right, value)], compared ? NC : NF);
  stamp(`excluded ${r}, name ${r} outside`, {excluded: [tlv(right, other)]}, [tlv(right, value)], compared ? ACCEPT : NF);
  stamp(`permitted ${r}, name ${r} within`, {permitted: [tlv(right, covers)]}, [tlv(right, value)], compared ? ACCEPT : NF);
  stamp(`permitted ${r}, name ${r} outside`, {permitted: [tlv(right, other)]}, [tlv(right, value)], compared ? NC : NF);
  stamp(`excluded ${r}, name ${w}`, {excluded: [tlv(right, covers)]}, [tlv(wrong, value)], DER);
  stamp(`permitted ${r}, name ${w}`, {permitted: [tlv(right, other)]}, [tlv(wrong, value)], DER);
  stamp(`excluded ${w}, name ${r}`, {excluded: [tlv(wrong, covers)]}, [tlv(right, value)], DER);
  stamp(`permitted ${w}, name ${r}`, {permitted: [tlv(wrong, other)]}, [tlv(right, value)], DER);
  stamp(`excluded ${w}, name ${w}`, {excluded: [tlv(wrong, covers)]}, [tlv(wrong, value)], DER);
  // No subtree constrains the form of the name, and no name has the form of the base.
  stamp(`excluded ${h(beside[0])}, name ${w}`, {excluded: [beside]}, [tlv(wrong, value)], DER);
  stamp(`excluded ${w}, no name`, {excluded: [tlv(wrong, covers)]}, [], DER);
  stamp(`permitted ${w}, no name`, {permitted: [tlv(wrong, covers)]}, [], DER);
  // Beside a right name or base, in both orders.
  const names = [tlv(right, value), tlv(wrong, value)], bases = [tlv(right, other), tlv(wrong, covers)];
  stamp(`permitted ${r}, names ${r} ${w}`, {permitted: [tlv(right, covers)]}, names, DER);
  stamp(`permitted ${r}, names ${w} ${r}`, {permitted: [tlv(right, covers)]}, [...names].reverse(), DER);
  stamp(`excluded ${r} ${w}, name ${r}`, {excluded: bases}, [tlv(right, value)], DER);
  stamp(`excluded ${w} ${r}, name ${r}`, {excluded: [...bases].reverse()}, [tlv(right, value)], DER);
  // Without nameConstraints no name is read here.
  stamp(`no nameConstraints, name ${w}`, null, [tlv(wrong, value)], ACCEPT);
}
// The other three forms, which are not compared, and tags of no form.
for (const [right, wrong, value] of [[0xa0, 0x80, cat(oid('1.3.6.1.4.1.55555.3161.45'), tlv(0xa0, hex('0500')))], [0xa3, 0x83, seq()],
  [0xa5, 0x85, tlv(0xa1, tlv(0x0c, text('party')))]]) {
  stamp(`excluded 82, name ${h(right)}`, {excluded: [OTHER_BASE]}, [tlv(right, value)], ACCEPT);
  stamp(`excluded ${h(right)}, no name`, {excluded: [tlv(right, value)]}, [], ACCEPT);
  stamp(`excluded ${h(right)}, name ${h(right)}`, {excluded: [tlv(right, value)]}, [tlv(right, value)], NF);
  stamp(`excluded 82, name ${h(wrong)}`, {excluded: [OTHER_BASE]}, [tlv(wrong, value)], DER);
  stamp(`excluded ${h(wrong)}, no name`, {excluded: [tlv(wrong, value)]}, [], DER);
}
for (const [tag, value] of [[0x89, text('www.example.com')], [0xa9, seq()], [0x16, text('www.example.com')], [0x42, text('www.example.com')], [0xc2, text('www.example.com')], [0x30, DN.subarray(2)]]) {
  stamp(`excluded 82, name ${h(tag)}`, {excluded: [OTHER_BASE]}, [tlv(tag, value)], DER);
  stamp(`excluded ${h(tag)}, no name`, {excluded: [tlv(tag, value)]}, [], DER);
  stamp(`permitted ${h(tag)}, no name`, {permitted: [tlv(tag, value)]}, [], DER);
}
// Tag numbers of 31 and above, written in several octets (X.690 section 8.1.2.4).
const longTag = (id, value) => cat(hex(id), Buffer.from([value.length]), value);
for (const id of ['1f1f', '3f1f', '5f1f', '7f1f', '9f1f', 'bf1f', 'df1f', 'ff1f', '9f8102', 'bf8102', '9f02']) {
  const odd = longTag(id, text('www.example.com'));
  stamp(`excluded 82, name ${id}`, {excluded: [OTHER_BASE]}, [odd], DER);
  stamp(`excluded ${id}, no name`, {excluded: [odd]}, [], DER);
  stamp(`permitted ${id}, no name`, {permitted: [odd]}, [], DER);
}
stamp('excluded 82, names 9f1f, 82 outside', {excluded: [OTHER_BASE]}, [longTag('9f1f', text('a')), tlv(0x82, text('www.example.com'))], DER);
stamp('excluded 82, names 82 outside, 9f1f', {excluded: [OTHER_BASE]}, [tlv(0x82, text('www.example.com')), longTag('9f1f', text('a'))], DER);
stamp('no nameConstraints, name 9f1f', null, [longTag('9f1f', text('a'))], ACCEPT);
// The tag comes before a violation that another name proves.
stamp('excluded 82, names 82 within, a6', {excluded: [tlv(0x82, text('example.com'))]}, [tlv(0x82, text('www.example.com')), tlv(0xa6, text('https://www.example.com/'))], DER);
stamp('excluded 82, names a6, 82 within', {excluded: [tlv(0x82, text('example.com'))]}, [tlv(0xa6, text('https://www.example.com/')), tlv(0x82, text('www.example.com'))], DER);
// A directoryName whose content is not one Name.
for (const [label, content] of [['two Names', cat(DN, DN)], ['empty', Buffer.alloc(0)], ['a SET', tlv(0x31, DN.subarray(2))]]) {
  stamp(`excluded a4, name a4 ${label}`, {excluded: [tlv(0xa4, DN)]}, [tlv(0xa4, content)], DER);
  stamp(`permitted a4, name a4 ${label}`, {permitted: [tlv(0xa4, DN)]}, [tlv(0xa4, content)], DER);
  stamp(`excluded 82, name a4 ${label}`, {excluded: [OTHER_BASE]}, [tlv(0xa4, content)], DER);
  stamp(`excluded a4 ${label}, name a4`, {excluded: [tlv(0xa4, content)]}, [tlv(0xa4, DN)], DER);
  stamp(`permitted a4 ${label}, name a4`, {permitted: [tlv(0xa4, content)]}, [tlv(0xa4, DN)], DER);
}

// The CA of the other rows excludes one dNSName. The delegates of one key, and of a second key without id-pkix-ocsp-nocheck:
// clean, with a dNSName that the CA does not exclude, and tag and long, with the same name under the tags a2 and 9f1f.
const ca = issuerFor({excluded: [tlv(0x82, text('example.com'))]});
const RESPONDER_URI = 'https://status.example.test/nc-tags-responder.crl';
const RESPONDER_CDP = extension('2.5.29.31', seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(RESPONDER_URI, 'ascii')))))), false);
const NAMES = {clean: [tlv(0x82, text('www.other.org'))], tag: [tlv(0xa2, text('www.other.org'))],
  long: [longTag('9f1f', text('www.other.org'))]};
const KEYS = {K: key(), Kc: key()}, serials = {};
for (const of of ['K', 'Kc']) for (const form of ['clean', 'tag', 'long']) {
  serials[`${of}-${form}`] = serial;
  put(`${of}-${form}`, certify(serial++, caName, caKey, name('Name constraints tags responder'), KEYS[of],
    [RIGHT, SIGNS, OCSP_SIGNING, of === 'K' ? NOCHECK : RESPONDER_CDP, sanExt(NAMES[form])]));
}
const TSAS = {clean: authority('clean', key(), NAMES.clean), tag: authority('tag', key(), NAMES.tag),
  long: authority('long', key(), NAMES.long)};
// The statements about the TSA, each with the result of retirement and of the archive status step for a clean delegate.
const STATEMENTS = {
  good: {retire: 'INDETERMINATE TSA_CRL_NO_TARGET_REVOCATION', archive: 'NOT_REVOKED_IN_EVIDENCE supported'},
  compromise: {at: REVOKED, reason: 1, retire: 'REJECTED TSA_KEY_COMPROMISE', archive: 'COMPROMISED INDETERMINATE ARCHIVE_TSA_COMPROMISED'},
  before: {at: T - DAY, reason: 0, retire: 'REJECTED TSA_TOKEN_NOT_BEFORE_REVOCATION', archive: 'REVOKED REJECTED ARCHIVE_TSA_REVOKED'},
  after: {at: REVOKED, reason: 0, retire: 'BOUNDED_PRE_REVOCATION_CLAIM', archive: 'REVOKED_AFTER supported'}};
const responseId = (tsa, statement, of) => {
  const id = `ocsp-${tsa}-${statement}-${of}`;
  if (obj[id]) return id;
  const s = STATEMENTS[statement], k = KEYS[of], certId = seq(SHA256, octets(sha256(caName)), octets(sha256(caKey.bits)), integer(TSAS[tsa].serial));
  const status = s.at === undefined ? hex('8000') : tlv(0xa1, time(s.at), tlv(0xa0, enumerated(s.reason)));
  const data = seq(tlv(0xa2, octets(digest('sha1', k.bits))), time(S), seq(seq(certId, status, time(S), tlv(0xa0, time(S + WEEK)))));
  return put(id, seq(data, ALGORITHM, bits(sign(null, data, k.privateKey))));
};
// CRLs of the CA for the delegates of the second key: listing another certificate, or one of them.
const crlId = (listed, reason) => {
  const id = listed ? `crl-${listed}-${reason === 6 ? 'hold' : 'compromise'}` : 'crl-other';
  return obj[id] ? id : put(id, signed(seq(integer(1), ALGORITHM, caName, time(S + 3600), time(S + 3600 + WEEK),
    seq(seq(integer(listed ? serials[listed] : 99999), time(T + 5 * DAY), seq(extension('2.5.29.21', enumerated(reason ?? 1), false)))),
    tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), caKey));
};
const row = (entry, tsa, of, forms, statement, crl, expected) => cases.push({
  id: `${entry}: TSA ${tsa}, ${of} ${forms.join(' + ')}, ${statement}${crl ? `, ${crl}` : ''}`, entry, tsa: TSAS[tsa].tsa, token: TSAS[tsa].token,
  record: responseId(tsa, statement, of), carried: forms.map(f => `${of}-${f}`), ...(crl ? {responderCrl: crl} : {}), expected});
const RESPONDER = 'REJECTED TSA_OCSP_RESPONDER';
for (const s of Object.keys(STATEMENTS)) {
  const {retire, archive} = STATEMENTS[s];
  row('retire', 'clean', 'K', ['clean'], s, null, retire);
  row('archive', 'clean', 'K', ['clean'], s, null, archive);
  for (const form of ['tag', 'long']) {
    const pairs = [[form, 'clean'], ['clean', form]];
    // Retirement. The tag of the delegate is DER_MALFORMED whatever the response states, and beside a clean one it leaves no single delegate.
    row('retire', 'clean', 'K', [form], s, null, DER);
    for (const forms of pairs) row('retire', 'clean', 'K', forms, s, null, RESPONDER);
    // Only the delegate's proven revocation comes before it.
    row('retire', 'clean', 'Kc', [form], s, crlId(null), DER);
    row('retire', 'clean', 'Kc', [form], s, crlId(`Kc-${form}`, 1), 'REJECTED RESPONDER_REVOKED');
    row('retire', 'clean', 'Kc', [form], s, crlId(`Kc-${form}`, 6), DER);
    // The tag of the TSA: a refusal that the response proves stands.
    row('retire', form, 'K', ['clean'], s, null, ['compromise', 'before'].includes(s) ? retire : DER);
    // The archive status step reads the response of such a delegate, and beside a clean one the clean one is used.
    row('archive', 'clean', 'K', [form], s, null, archive);
    for (const forms of pairs) row('archive', 'clean', 'K', forms, s, null, archive);
  }
}
// The direct status of the certificate of the TSA.
for (const [s, status] of [['good', 'GOOD'], ['after', 'REVOKED']]) {
  row('status', 'clean', 'K', ['clean'], s, null, status);
  for (const form of ['tag', 'long']) {
    row('status', 'clean', 'K', [form], s, null, DER);
    row('status', form, 'K', ['clean'], s, null, s === 'good' ? DER : status);
  }
}

const corpus = {format: 'name-constraints-tags-v1',
  description: 'The tags of a GeneralName under name constraints (RFC 5280 sections 4.2.1.6 and 4.2.1.10), in names and in permitted and ' +
    'excluded bases, read by the timestamp entry; and in the name of a delegated responder or of a TSA, read by TSA retirement over ' +
    'OCSP, the archive TSA status step and the direct status entry; ML-DSA-87 objects only.',
  sourceId: 'nc-tags-source', issuers: {}, issuer: ca, covered, policyOid: POLICY, maxAccuracyMicros: 2000000, tokenAt: T, receiptAt: S + 60,
  knownAt: S + DAY, responderCrlDistributionPoint: RESPONDER_URI, rows: cases.length,
  objects: Object.fromEntries(Object.entries(obj).map(([id, bytes]) => [id, {bytes: bytes.length, sha256: shaHex(bytes),
    derBase64: bytes.toString('base64')}])), cases};
const wrong = results(corpus).map((r, i) => [r.id, cases[i].expected, r.actual]).filter(([, want, got]) => want !== got);
for (const [id, want, got] of wrong) console.log(`${id}: stated ${want}, measured ${got}`);
if (wrong.length && !process.argv.includes('--check')) throw new Error(`${wrong.length} rows differ`);
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
console.log(`${cases.length} rows, ${Object.keys(obj).length} objects, ${wrong.length} differ`);
