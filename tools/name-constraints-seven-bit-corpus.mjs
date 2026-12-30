// Writes vectors/raw-name-constraints-seven-bit.json: the name constraints corpus for the seven-bit, name syntax and
// mailbox checks of a pinned link (profile section P1.2.20 and the anchor nameConstraints rules). Each row is one TSA CA
// whose nameConstraints hold the row's subtrees and one TSA it issued with the row's names, read by the timestamp entry
// (the link without a status record). Values are written with their octets as given: an octet above 0x7f, a control octet,
// an empty label, a trailing dot, an IPv4 host or base, a mailbox base, a subject emailAddress of either string type.
// Every signature is ML-DSA-87; every key is a fresh in-memory key and is discarded, and only public objects are written.
// Each row carries `expected`, its result. The generator runs every row on the reference it is run with and writes the corpus
// only when every row gives it; the corpus is generated once and frozen.
// Usage: node tools/name-constraints-seven-bit-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {DerError} from '../reference/der.mjs';
import {assessRawTimestamp} from '../reference/raw-timestamp.mjs';

const OUTPUT = process.argv[2] ?? new URL('../vectors/raw-name-constraints-seven-bit.json', import.meta.url);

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
const oidContent = dotted => {
  const [a, b, ...rest] = dotted.split('.').map(Number);
  const out = [a * 40 + b];
  for (const arc of rest) {
    const group = [arc % 128];
    for (let v = Math.floor(arc / 128); v > 0; v = Math.floor(v / 128)) group.unshift(128 | v % 128);
    out.push(...group);
  }
  return Buffer.from(out);
};
const oid = dotted => tlv(0x06, oidContent(dotted));
const digest = (algorithm, ...parts) => createHash(algorithm).update(cat(...parts)).digest();
const sha256 = (...parts) => digest('sha256', ...parts), sha512 = (...parts) => digest('sha512', ...parts);
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1')), SHA512 = seq(oid('2.16.840.1.101.3.4.2.3'));

// RFC 9881: ML-DSA-87 without parameters.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  return {privateKey: keys.privateKey, spki: keys.publicKey.export({format: 'der', type: 'spki'})};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// GeneralName forms by name: rfc822Name [1], dNSName [2], uniformResourceIdentifier [6], registeredID [8] (dotted OID).
const FORM = {email: 0x81, dns: 0x82, uri: 0x86, rid: 0x88};
const generalName = ([form, value]) => tlv(FORM[form], form === 'rid' ? oidContent(value) : Buffer.from(value, 'latin1'));
const extension = (id, value, critical = false) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused), true);
const BC_EE = extension('2.5.29.19', hex('3000'), true);
const CA_EXT = [extension('2.5.29.19', seq(hex('0101ff')), true), keyUsage(0x86, 1)];
const SIGNS = keyUsage(0x80, 7);
const TIME_STAMPING = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')), true);
// nameConstraints (RFC 5280 section 4.2.1.10): subtrees as [side, form, value], side P (permitted) or E (excluded).
const nameConstraints = subtrees => {
  const side = s => subtrees.filter(([x]) => x === s).map(([, form, value]) => seq(generalName([form, value])));
  const permitted = side('P'), excluded = side('E');
  return extension('2.5.29.30', seq(...(permitted.length ? [tlv(0xa0, ...permitted)] : []),
    ...(excluded.length ? [tlv(0xa1, ...excluded)] : [])), true);
};
const STRING = {ia5: 0x16, utf8: 0x0c};
// A subject with a commonName and, when given, an emailAddress [value, string type].
const subjectName = (label, email) => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'ascii')))),
  ...(email ? [set(seq(oid('1.2.840.113549.1.9.1'), tlv(STRING[email[1] ?? 'ia5'], Buffer.from(email[0], 'latin1'))))] : []));

const DAY = 86400;
const NB0 = Date.UTC(2026, 0, 1) / 1000, NA0 = Date.UTC(2036, 0, 1) / 1000;
const gText = s => `${new Date(s * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const ut = s => tlv(0x17, Buffer.from(gText(s).slice(2), 'ascii'));
const VERSION = tlv(0xa0, integer(2));
const certify = ({serial, issuerName, issuerKey, subject, subjectKey, ext}) =>
  signed(seq(VERSION, integer(serial), ALGORITHM, issuerName, seq(ut(NB0), ut(NA0)), subject, subjectKey.spki, tlv(0xa3, seq(...ext))), issuerKey);

// Results as the timestamp entry gives them.
const ACCEPT = 'SIGNED_CLAIM', NC = 'REJECTED TIMESTAMP_TSA_NAME_CONSTRAINTS', NF = 'UNSUPPORTED TIMESTAMP_TSA_NAME_FORM_UNSUPPORTED';
const DM = 'REJECTED DER_MALFORMED', CM = 'REJECTED CERT_MALFORMED';

// Rows: [row, subtrees, names, expected]. names: {san: [[form, value]...], email: [value, type]}.
const P = (form, value) => ['P', form, value], E = (form, value) => ['E', form, value];
const san = (...list) => ({san: list}), subject = (value, type) => ({email: [value, type]}), none = {};
const dns = v => ['dns', v], mail = v => ['email', v], uri = v => ['uri', v];
const ROWS = [
  // An octet above 0x7f.
  ['D1', [P('dns', 'example.com')], san(dns('\x80ww.example.com')), DM],
  ['D2', [P('dns', 'example.com')], san(dns('w\x80w.example.com')), DM],
  ['D3', [P('dns', 'example.com')], san(dns('www.example.co\x80')), DM],
  ['D4', [P('dns', 'example.com')], san(dns('w\x7fw.example.com')), NF],
  ['D5', [P('dns', 'example.com')], san(dns('www.example.com')), ACCEPT],
  ['D6', [E('dns', 'example.com')], san(dns('w\x80w.other.org')), DM],
  ['D7', [E('dns', 'example.com')], san(dns('w\x80w.example.com')), DM],
  ['D8', [E('dns', 'example.com')], san(dns('w\x7fw.other.org')), NF],
  ['D9', [E('dns', 'example.com')], san(dns('www.other.org')), ACCEPT],
  ['D10', [P('dns', '\x80xample.com')], san(dns('www.example.com')), DM],
  ['D11', [E('dns', 'exa\x80mple.com')], san(dns('www.example.com')), DM],
  ['D12', [E('dns', 'example.co\x80')], san(dns('www.example.com')), DM],
  ['D13', [E('dns', 'exa\x80mple.com')], none, DM],
  ['D14', [E('dns', 'exa\x7fmple.com')], none, NF],
  ['D15', [E('dns', 'exa\x7fmple.com')], san(dns('www.other.org')), NF],
  ['D16', [E('dns', 'example.com')], san(dns('www.other.org')), ACCEPT],
  ['E1', [P('email', 'example.com')], san(mail('\x80oot@example.com')), DM],
  ['E2', [P('email', 'example.com')], san(mail('root@exa\x80mple.com')), DM],
  ['E3', [P('email', 'example.com')], san(mail('root@example.co\x80')), DM],
  ['E4', [P('email', 'example.com')], san(mail('r\x7fot@example.com')), ACCEPT],
  ['E5', [P('email', 'example.com')], san(mail('r\x80ot@example.com')), DM],
  ['E6', [P('email', 'example.com')], san(mail('root@example.com')), ACCEPT],
  ['E7', [E('email', 'example.com')], san(mail('r\x80ot@other.org')), DM],
  ['E8', [E('email', 'example.com')], san(mail('root@other.org')), ACCEPT],
  ['E9', [E('email', 'exa\x80mple.com')], san(mail('root@example.com')), DM],
  ['E10', [P('email', 'r\x80ot@example.com')], san(mail('root@example.com')), DM],
  ['E11', [E('email', 'exa\x80mple.com')], none, DM],
  ['S1', [P('email', 'example.com')], subject('r\x80ot@example.com'), DM],
  ['S2', [P('email', 'example.com')], subject('root@example.co\x80'), DM],
  ['S3', [P('email', 'example.com')], subject('r\x7fot@example.com'), ACCEPT],
  ['S4', [P('email', 'example.com')], subject('root@example.com'), ACCEPT],
  ['S5', [E('email', 'example.com')], subject('r\x80ot@other.org'), DM],
  ['S7', [P('email', 'example.com')], {...subject('r\x80ot@example.com'), ...san(mail('root@example.com'))}, DM],
  ['S8', [P('dns', 'example.com')], {...subject('r\x80ot@other.org'), ...san(dns('www.example.com'))}, ACCEPT],
  // A subject emailAddress written as a UTF8String. A lone 0x80 is not UTF-8, and the certificate is refused when it is
  // read, before the link; two octets above 0x7f that are UTF-8 reach the link.
  ['S6', [E('email', 'example.com')], subject('r\x80ot@other.org', 'utf8'), CM],
  ['S6b', [E('email', 'example.com')], subject('r\xc3\xa9ot@other.org', 'utf8'), DM],
  ['U1', [P('uri', '.example.com')], san(uri('\x80ttps://www.example.com/')), DM],
  ['U2', [P('uri', '.example.com')], san(uri('https://w\x80w.example.com/')), DM],
  ['U3', [P('uri', '.example.com')], san(uri('https://www.example.com/a\x80')), DM],
  ['U4', [P('uri', '.example.com')], san(uri('https://www.example.com/a\x7f')), ACCEPT],
  ['U5', [P('uri', '.example.com')], san(uri('https://www.example.com/a')), ACCEPT],
  ['U6', [E('uri', '.example.com')], san(uri('https://www.other.org/\x80')), DM],
  ['U7', [E('uri', '.exa\x80mple.com')], san(uri('https://www.example.com/')), DM],
  ['U8', [P('uri', '.exa\x80mple.com')], none, DM],
  ['U9', [P('dns', 'example.com')], san(dns('www.example.com'), uri('https://w\x80w.other.org/')), ACCEPT],
  // Name syntax of a dNSName, an rfc822Name domain and a URI host.
  ['N1', [E('dns', 'example.com')], san(dns('w\x01w.other.org')), NF],
  ['N13', [E('dns', 'example.com')], san(dns('w\x1fw.other.org')), NF],
  ['N14', [E('dns', 'example.com')], san(dns('w\x00w.other.org')), NF],
  ['N12', [E('dns', 'example.com')], san(dns('w w.other.org')), ACCEPT],
  ['N2', [E('dns', 'example.com')], san(dns('www..other.org')), NF],
  ['N3', [E('dns', 'example.com')], san(dns('.www.other.org')), NF],
  ['N4', [E('dns', 'example.com')], san(dns('www.example.com.')), NF],
  ['N5', [E('dns', 'example.com')], san(dns('www.example.com')), NC],
  ['N6', [P('dns', 'example.com')], san(dns('www.example.com.')), NC],
  ['N7', [E('dns', 'example.com.')], san(dns('www.example.com')), NF],
  ['N8', [E('dns', '.example.com')], san(dns('www.example.com')), NC],
  ['N9', [E('dns', 'example..com')], san(dns('www.other.org')), NF],
  ['N10', [E('dns', 'exa\x01mple.com')], san(dns('www.other.org')), NF],
  ['N11', [E('dns', 'example.com.')], none, NF],
  ['M1', [E('email', 'example.com')], san(mail('root@example.com.')), NF],
  ['M2', [E('email', 'example.com')], san(mail('root@example.com')), NC],
  ['M3', [E('email', 'example.com')], san(mail('root@www..other.org')), NF],
  ['M4', [E('email', 'example.com')], san(mail('root@oth\x01er.org')), NF],
  ['M5', [E('email', 'example.com')], subject('root@example.com.'), NF],
  ['M6', [E('email', 'example.com.')], san(mail('root@example.com')), NF],
  ['M10', [E('email', 'example.com.')], none, NF],
  ['M7', [E('email', '.example.com')], san(mail('root@www.example.com')), NC],
  ['M8', [P('email', 'example.com')], san(mail('r\x01ot@example.com')), ACCEPT],
  ['M9', [E('dns', 'example.com')], san(dns('www.other.org'), mail('root@example.com.')), ACCEPT],
  ['H6', [E('uri', '.example.com')], san(uri('https://www.example.com./')), NF],
  ['H7', [E('uri', '.example.com')], san(uri('https://www.example.com/')), NC],
  ['H8', [E('uri', '.example.com')], san(uri('https://www..other.org/')), NF],
  ['H9', [E('uri', '.example.com')], san(uri('https://w\x01w.other.org/')), NF],
  ['H13', [E('uri', '.example.com.')], san(uri('https://www.example.com/')), NF],
  ['H20', [E('uri', '.example.com.')], none, NF],
  // The URI host form.
  ['H1', [E('uri', '.example.com')], san(uri('https://192.0.2.1/')), NF],
  ['H2', [P('uri', '.example.com')], san(uri('https://192.0.2.1/')), NC],
  ['H18', [E('uri', '.example.com')], san(uri('https://192.0.2.1:8443/')), NF],
  ['H14', [E('uri', '.example.com')], san(uri('https://1.2.3.4.5/')), ACCEPT],
  ['H17', [E('uri', '.example.com')], san(uri('https://192.0.2.256/')), ACCEPT],
  ['H3', [E('uri', '.example.com')], san(uri('https://[2001:db8::1]/')), NF],
  ['H4', [E('uri', '.example.com')], san(uri('urn:example:a')), NF],
  ['H5', [E('uri', '.example.com')], san(uri('https:///a')), NF],
  ['H15', [E('uri', '.example.com')], san(uri('https://u@www.other.org:8443/')), ACCEPT],
  ['H16', [E('dns', 'example.com')], san(dns('www.other.org'), uri('https://192.0.2.1/')), ACCEPT],
  ['H10', [E('uri', '192.0.2.1')], san(uri('https://www.other.org/')), NF],
  ['H11', [P('uri', '192.0.2.1')], san(uri('https://192.0.2.1/')), NF],
  ['H19', [E('uri', '192.0.2.1')], none, NF],
  ['H12', [E('uri', 'other.example')], san(uri('https://www.other.org/')), ACCEPT],
  // A base with a syntax fault beside other bases.
  ['O5', [P('dns', 'exa..mple.com'), P('dns', 'example.com')], san(dns('www.example.com')), NF],
  ['F1', [E('dns', 'example.com.'), E('dns', 'example.com')], san(dns('www.example.com')), NC],
  ['F2', [P('dns', 'example.com.'), P('dns', 'other.org')], san(dns('www.third.net')), NC],
  ['F3', [E('dns', 'example.com.')], san(dns('www.example.com.')), NC],
  ['F4', [P('dns', 'example.com.'), P('dns', 'other.org')], san(dns('www.other.org')), NF],
  ['F5', [E('dns', 'example.com.'), P('dns', 'example.com')], san(dns('www.other.org')), NC],
  // A name that cannot be compared beside a later violation, on this entry (which does not hold the link's faults).
  ['K1', [E('uri', '.example.com'), E('dns', 'example.com')], san(uri('urn:example:a'), dns('www.example.com')), NF],
  ['K2', [E('rid', '1.2.3'), E('dns', 'example.com')], san(['rid', '1.2.3'], dns('www.example.com')), NF],
  ['K3', [E('uri', '.example.com'), E('dns', 'example.com')], san(dns('www.example.com'), uri('urn:example:a')), NC],
  ['K4', [E('uri', '.example.com'), E('dns', 'example.com')], san(uri('urn:example:a'), dns('www.other.org')), NF],
  ['K5', [E('rid', '1.2.3'), E('dns', 'example.com')], san(['rid', '1.2.3'], dns('www.other.org')), NF],
  ['K6', [E('uri', '.example.com'), P('dns', 'example.com')], san(uri('urn:example:a'), dns('www.other.org')), NF],
  // A mailbox subtree.
  ['C1', [P('email', 'Root@example.com')], san(mail('root@example.com')), NC],
  ['C7', [P('email', 'Root@example.com')], san(mail('Root@example.com')), ACCEPT],
  ['C2', [P('email', 'Root@example.com')], san(mail('Root@EXAMPLE.com')), ACCEPT],
  ['C5', [E('email', 'Root@example.com')], san(mail('root@example.com')), NC],
  ['C3', [P('email', 'Root@example.com')], subject('root@example.com'), ACCEPT],
  ['C4', [P('email', 'Root@example.com')], subject('Root@example.com'), ACCEPT],
  ['C6', [E('email', 'Root@example.com')], subject('root@example.com'), NC],
  // Order of the names.
  ['O1', [E('dns', 'example.com')], san(dns('www.example.com'), dns('w\x80w.other.org')), DM],
  ['O2', [E('dns', 'example.com')], san(dns('w\x80w.other.org'), dns('www.example.com')), DM],
  ['O3', [E('dns', 'example.com')], san(dns('www.example.com'), dns('www.other.org.')), NC],
  ['O4', [E('dns', 'example.com')], san(dns('www.other.org.'), dns('www.example.com')), NC],
  // The octet e5 is the letter e with its top bit set.
  ['D17', [E('dns', 'example.com')], san(dns('www.\xe5xample.com')), DM],
  ['D18', [P('dns', 'example.com')], san(dns('www.\xe5xample.com')), DM],
  ['E12', [P('email', '.example.com')], san(mail('root@w\x80w.example.com')), DM],
  ['E13', [E('email', 'example.com')], san(mail('root@\xe5xample.com')), DM],
  ['U10', [E('uri', '.example.com')], san(uri('https://www.\xe5xample.com/')), DM],
  // A base of an unsupported form while the certificate has no name of that form.
  ['R1', [E('rid', '1.2.3')], san(dns('www.example.com')), ACCEPT]
];

// One TSA CA key and name; one issuer certificate for each set of subtrees. One TSA key; one TSA certificate per row.
const T = 1796000000, POLICY = '1.3.6.1.4.1.55555.3161.39', TST_INFO = oid('1.2.840.113549.1.9.16.1.4');
const covered = Buffer.from('CertConcord synthetic object for the name constraints seven-bit corpus\n', 'utf8');
const caName = subjectName('Name constraints probe TSA CA'), caKey = key(), tsaKey = key();
const obj = {covered};
const issuers = new Map();
const issuerFor = subtrees => {
  const label = JSON.stringify(subtrees);
  if (!issuers.has(label)) {
    const id = `issuer-${issuers.size + 1}`;
    obj[id] = certify({serial: issuers.size + 1, issuerName: caName, issuerKey: caKey, subject: caName, subjectKey: caKey,
      ext: [...CA_EXT, nameConstraints(subtrees)]});
    issuers.set(label, id);
  }
  return issuers.get(label);
};
const token = (tsaDer, serial) => {
  const info = seq(integer(1), oid(POLICY), seq(SHA256, octets(sha256(covered))), integer(serial), tlv(0x18, Buffer.from(gText(T), 'ascii')),
    seq(integer(1)));
  const attributes = set(seq(oid('1.2.840.113549.1.9.3'), set(TST_INFO)), seq(oid('1.2.840.113549.1.9.4'), set(octets(sha512(info)))),
    seq(oid('1.2.840.113549.1.9.16.2.47'), set(seq(seq(seq(octets(sha256(tsaDer))))))));
  const signerInfo = seq(integer(1), seq(caName, integer(serial)), SHA512, cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, tsaKey.privateKey)));
  return seq(seq(integer(0)), seq(oid('1.2.840.113549.1.7.2'), tlv(0xa0, seq(integer(3), set(SHA512), seq(TST_INFO, tlv(0xa0, octets(info))),
    tlv(0xa0, tsaDer), set(signerInfo)))));
};
const cases = ROWS.map(([row, subtrees, names, expected], i) => {
  const serial = 5001 + i, id = `nc7-${row.toLowerCase()}`;
  const ext = [BC_EE, SIGNS, TIME_STAMPING, ...(names.san ? [extension('2.5.29.17', seq(...names.san.map(generalName)))] : [])];
  obj[`tsa-${row}`] = certify({serial, issuerName: caName, issuerKey: caKey, subject: subjectName(`Name constraints probe TSA ${serial}`, names.email),
    subjectKey: tsaKey, ext});
  obj[`response-${row}`] = token(obj[`tsa-${row}`], serial);
  return {id, row, issuer: issuerFor(subtrees), tsa: `tsa-${row}`, response: `response-${row}`, expected};
});

const corpus = {format: 'name-constraints-seven-bit-v1',
  description: 'Name constraints of a pinned link: the seven-bit check of rfc822Name, dNSName and URI bases and names (the subject ' +
    'emailAddress included), the name syntax of a dNSName, an rfc822Name domain and a URI host, the URI host form, bases with ' +
    'a syntax fault beside other bases, a name that cannot be compared beside a later violation, mailbox subtrees and the ' +
    'order of the names. Each row is a TSA CA with its subtrees and a TSA with its names, read by the timestamp entry. Every ' +
    'signature is ML-DSA-87 and every key was generated in memory and discarded.',
  timestamp: {policyOid: POLICY, maxAccuracyMicros: 2000000}, rows: cases.length,
  objects: Object.fromEntries(Object.entries(obj).map(([id, bytes]) => [id, {bytes: bytes.length, sha256: sha256(bytes).toString('hex'),
    derBase64: bytes.toString('base64')}])), cases};

// The result of every row on this reference, in the form of `expected`.
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const actual = cases.map(c => {
  const tsaDer = obj[c.tsa], issuerDer = obj[c.issuer];
  try {
    const r = assessRawTimestamp({responseDer: obj[c.response], coveredDer: covered, tsaDer, issuerDer,
      policy: {tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), policyOid: POLICY, maxAccuracyMicros: 2000000}});
    return r.reasons?.length ? `${r.decision} ${r.reasons[0]}` : r.decision;
  } catch (error) {
    if (error instanceof DerError) return `throws ${error.code}`;
    throw error;
  }
});
const wrong = cases.map((c, i) => [c.row, c.expected, actual[i]]).filter(([, want, got]) => want !== got);
if (wrong.length) {
  for (const [row, want, got] of wrong) console.log(`${row}: stated ${want}, measured ${got}`);
  throw new Error(`${wrong.length} rows differ`);
}
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
console.log(`${cases.length} rows, ${Object.keys(obj).length} objects`);
