// Writes vectors/raw-basic-constraints-form-form-gaps.json: certificates in three status roles of the ordinary X.509 raw status
// entry whose basicConstraints value is written in one of several forms: the CA's new key after a key rollover signing an OCSP
// response itself, with no delegated responder; the target's issuer signing an OCSP response itself; and the CA's new key
// signing a complete CRL. The forms are cA TRUE; cA written 01, cA written 00 (its DEFAULT FALSE written out) and a BOOLEAN of
// two bytes, none of them DER; and cA TRUE with pathLenConstraint zero written 02 01 00 (minimal) or 02 02 00 00 (not minimal,
// so not DER: X.690 (02/2021) section 8.3.2). Every certificate and record is signed by its issuer over its final bytes; every
// signature is ML-DSA-87; every key is generated in memory and discarded, and only public certificates and records are written.
// The generator checks that every control row is GOOD before it writes. The corpus is generated once and frozen.
// Usage: node tools/basic-constraints-form-form-gaps-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {results} from '../reference/basic-constraints-form-run-form-gaps.mjs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-form-gaps.json', root);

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
const time = seconds => tlv(0x18, Buffer.from(`${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`));

// RFC 9881 section 2: ML-DSA-87 without parameters; its public key has 2592 bytes.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// The basicConstraints values of the rows: the whole extension value, as hex.
const BASIC_CONSTRAINTS = {v3: '30030101ff', ca01: '3003010101', ca00: '3003010100', len2: '30040102ff00',
  'pl-min': '30060101ff020100', 'pl-nonmin': '30070101ff02020000'};

// Certificates
const VERSION = tlv(0xa0, integer(2));
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const basic = value => extension('2.5.29.19', hex(value));
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions) => signed(seq(VERSION, integer(serial), ALGORITHM,
  issuer, VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);
const uri = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'ascii'))));
const CRL_URI = 'https://status.example.test/basic-constraints-form-gaps.crl';
// A CA: basicConstraints and keyUsage digitalSignature, keyCertSign, cRLSign, both critical.
const CA = value => [basic(value), keyUsage(0x86, 1)];

// Times in seconds. The responses are produced at S; the CRLs are issued an hour later; the state time, the receipts and the
// knowledge cutoff are two days after S.
const S = 1798000000, DAY = 86400, WEEK = 7 * DAY, STATE = S + 2 * DAY, OTHER = [9999, S - DAY, 4];

// The CA, its target (an end-entity certificate with a CRL distribution point) and the CA's two new keys.
const cName = name('Basic constraints form gaps CA'), cKey = key(), oKey = key(), lKey = key();
const target = certify(7101, cName, cKey, name('Basic constraints form gaps document signer'), key(),
  [basic('3000'), keyUsage(0x80, 7), extension('2.5.29.31', seq(seq(uri(CRL_URI))), false)]);

// A response about the target, ResponderID byKey, signed by k itself; nothing carried.
const ocsp = k => {
  const certId = seq(SHA256, octets(sha256(cName)), octets(sha256(cKey.bits)), integer(7101));
  const data = seq(tlv(0xa2, octets(sha1(k.bits))), time(S), seq(seq(certId, hex('8000'), time(S), tlv(0xa0, time(S + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(seq(data, ALGORITHM, bits(sign(null, data, k.privateKey)))))));
};
// A complete CRL of the CA issued an hour after S, signed by k, listing only a serial no certificate of the corpus has.
const crl = k => signed(seq(integer(1), ALGORITHM, cName, time(S + 3600), time(S + 3600 + WEEK),
  seq(seq(integer(OTHER[0]), time(OTHER[1]), seq(extension('2.5.29.21', enumerated(OTHER[2]), false)))),
  tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), k);

const objects = new Map([['target', target], ['ca', certify(1, cName, cKey, cName, cKey, CA(BASIC_CONSTRAINTS.v3))],
  ['ocsp-by-ca', ocsp(cKey)], ['ocsp-by-signer', ocsp(oKey)], ['crl-by-signer', crl(lKey)]]);
// The target's issuer, the new-key OCSP signer and the new-key CRL signer in each form they take; the same name and keys.
const ROLES = {issuer: ['pl-min', 'pl-nonmin'], 'ocsp-signer': ['v3', 'ca01', 'ca00', 'len2', 'pl-min', 'pl-nonmin'],
  'crl-signer': ['pl-min', 'pl-nonmin']};
const makers = {issuer: value => certify(1, cName, cKey, cName, cKey, CA(value)),
  'ocsp-signer': value => certify(11, cName, cKey, cName, oKey, CA(value)),
  'crl-signer': value => certify(12, cName, cKey, cName, lKey, CA(value))};
for (const [prefix, forms] of Object.entries(ROLES))
  for (const form of forms) objects.set(`${prefix}-${form}`, makers[prefix](BASIC_CONSTRAINTS[form]));

// The rows. expected null: the result of the row as this generator computes it (written as expected). No record lists the
// target, so a row whose roles are all accepted gives GOOD.
const inputsOf = {
  'ocsp-signer-direct': form => ({kind: 'OCSP', record: 'ocsp-by-signer', target: 'target', issuer: 'ca', ocspSigner: `ocsp-signer-${form}`}),
  issuer: form => ({kind: 'OCSP', record: 'ocsp-by-ca', target: 'target', issuer: `issuer-${form}`}),
  'crl-signer': form => ({kind: 'CRL', record: 'crl-by-signer', target: 'target', issuer: 'ca', crlSigner: `crl-signer-${form}`})
};
const FORM_NOTES = {v3: 'cA TRUE', ca01: 'cA written 01', ca00: 'cA written 00, its DEFAULT FALSE written out',
  len2: 'cA a BOOLEAN of two bytes', 'pl-min': 'cA TRUE, pathLenConstraint zero written 02 01 00',
  'pl-nonmin': 'cA TRUE, pathLenConstraint zero written 02 02 00 00, not minimal'};
const ROLE_NOTES = {'ocsp-signer-direct': 'the CA new-key OCSP signer signs the response itself, no delegated responder',
  issuer: 'the target issuer signs the response itself', 'crl-signer': 'the CA new-key CRL signer signs a complete CRL'};
const CONTROLS = ['fg-ocsp-signer-direct-v3', 'fg-issuer-pl-min', 'fg-ocsp-signer-direct-pl-min', 'fg-crl-signer-pl-min'];
const cases = [];
for (const [role, forms] of [['ocsp-signer-direct', ['v3', 'ca01', 'ca00', 'len2']], ['issuer', ['pl-min', 'pl-nonmin']],
  ['ocsp-signer-direct', ['pl-min', 'pl-nonmin']], ['crl-signer', ['pl-min', 'pl-nonmin']]])
  for (const form of forms) {
    const id = `fg-${role}-${form}`;
    cases.push({id, inputs: inputsOf[role](form), expected: null,
      note: `${ROLE_NOTES[role]}; ${FORM_NOTES[form]}${CONTROLS.includes(id) ? ' (control)' : ''}`});
  }

const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
const corpus = {format: 'basic-constraints-form-form-gaps-v1', sourceId: 'basic-constraints-form-gaps-source',
  crlDistributionPoint: CRL_URI, compromiseMode: 'use-invalidity-date', producedAt: S, stateAt: STATE, knownAt: STATE,
  receiptAt: STATE, rows: cases.length,
  objects: Object.fromEntries([...objects].map(([id, bytes]) => [id, item(bytes)])), cases};
const actual = new Map(results(corpus).map(r => [r.id, r.actual]));
for (const id of CONTROLS) if (actual.get(id) !== 'GOOD') throw new Error(`control row ${id} gives ${actual.get(id)}, not GOOD`);
for (const c of corpus.cases) if (c.expected === null) c.expected = actual.get(c.id);
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
console.log(`${objects.size} objects, ${cases.length} rows`);
for (const c of corpus.cases) console.log(`${c.id}: ${actual.get(c.id)}`);
