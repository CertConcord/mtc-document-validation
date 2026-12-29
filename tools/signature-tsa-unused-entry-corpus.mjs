// Writes vectors/raw-signature-tsa-unused-entry.json: merged CAdES, PAdES and JAdES B-LT documents, carried over byte for byte,
// with an archive timestamp under an ML-DSA-87 TSA CA and then one record about the signature TSA (RSA, raw-timestamp-der.json):
// a CRL or an OCSP response of the key of its CA, carried over from raw-signature-tsa-status.json, or of a new ML-DSA-87 key
// with the name of that CA. Beside them the CA certificates an archive entry of the signature TSA may name (profile section
// P6.3). Every added key is generated in memory and discarded; no classical signature is made. The corpus is generated once
// and frozen.
// Usage: node tools/signature-tsa-unused-entry-corpus.mjs
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {children, content, one, raw} from '../reference/der.mjs';

const root = new URL('../', import.meta.url);

// DER
const cat = (...parts) => Buffer.concat(parts.map(p => (Buffer.isBuffer(p) ? p : Buffer.from(p))));
const length = n => {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  for (let v = n; v > 0; v = Math.floor(v / 256)) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
};
const tlv = (tag, ...parts) => { const value = cat(...parts); return cat([tag], length(value.length), value); };
const seq = (...parts) => tlv(0x30, ...parts);
const setOf = items => tlv(0x31, ...[...items].sort(Buffer.compare));
const octets = bytes => tlv(0x04, bytes);
const NULL = Buffer.from('0500', 'hex');
const bool = Buffer.from('0101ff', 'hex');
const integer = value => {
  let v = BigInt(value);
  const bytes = [];
  do { bytes.unshift(Number(v & 0xffn)); v >>= 8n; } while (v > 0n);
  if (bytes[0] & 0x80) bytes.unshift(0);
  return tlv(0x02, Buffer.from(bytes));
};
const oid = dotted => {
  const arcs = dotted.split('.').map(BigInt);
  const out = [Number(arcs[0] * 40n + arcs[1])];
  for (const arc of arcs.slice(2)) {
    const group = [];
    let v = arc;
    do { group.unshift(Number(v & 0x7fn)); v >>= 7n; } while (v > 0n);
    for (let i = 0; i < group.length - 1; i++) group[i] |= 0x80;
    out.push(...group);
  }
  return tlv(0x06, Buffer.from(out));
};
const algorithm = (id, parameters) => (parameters ? seq(oid(id), parameters) : seq(oid(id)));
const bits = (bytes, unused = 0) => tlv(0x03, [unused], bytes);
const name = cn => seq(setOf([seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(cn, 'utf8')))]));
const utc = iso => tlv(0x17, Buffer.from(iso.replace(/[-:T]/g, '').slice(2, 14) + 'Z', 'ascii'));
const generalized = iso => tlv(0x18, Buffer.from(iso.replace(/[-:T]/g, '').slice(0, 14) + 'Z', 'ascii'));
const extension = (id, value, critical = true) => (critical ? seq(oid(id), bool, octets(value)) : seq(oid(id), octets(value)));
const read = (bytes, at = 0) => {
  let len = bytes[at + 1], start = at + 2;
  if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = len * 256 + bytes[start + i]; start += n; }
  return {start, end: start + len};
};
// The subjectPublicKey bits of an SPKI (its BIT STRING content after the unused-bits byte).
const keyBits = spki => {
  const outer = read(spki);
  const alg = read(spki, outer.start);
  const key = read(spki, alg.end);
  return spki.subarray(key.start + 1, key.end);
};

const OID = {
  sha256: '2.16.840.1.101.3.4.2.1', sha512: '2.16.840.1.101.3.4.2.3',
  signedData: '1.2.840.113549.1.7.2', tstInfo: '1.2.840.113549.1.9.16.1.4', contentType: '1.2.840.113549.1.9.3',
  messageDigest: '1.2.840.113549.1.9.4', signingCertificateV2: '1.2.840.113549.1.9.16.2.47', basicConstraints: '2.5.29.19',
  keyUsage: '2.5.29.15', extendedKeyUsage: '2.5.29.37', timeStamping: '1.3.6.1.5.5.7.3.8', ocspSigning: '1.3.6.1.5.5.7.3.9',
  ocspNoCheck: '1.3.6.1.5.5.7.48.1.5', ocspBasic: '1.3.6.1.5.5.7.48.1.1', crlNumber: '2.5.29.20', reasonCode: '2.5.29.21'
};
// RFC 9909 section 3 identifiers (ML-DSA-87: RFC 9881).
const ALGORITHMS = {
  'ml-dsa-87': '2.16.840.1.101.3.4.3.19', 'slh-dsa-sha2-192s': '2.16.840.1.101.3.4.3.22',
  'slh-dsa-sha2-256f': '2.16.840.1.101.3.4.3.25'
};
const sha256 = bytes => createHash('sha256').update(bytes).digest();
const sha256hex = bytes => sha256(bytes).toString('hex');
const item = bytes => ({bytes: bytes.length, sha256: sha256hex(bytes), base64: bytes.toString('base64')});
const spkiOf = key => key.export({format: 'der', type: 'spki'});
const VALIDITY = seq(utc('2026-01-01T00:00:00Z'), utc('2036-01-01T00:00:00Z'));

const certify = (ca, serial, subject, spki, extensions) => {
  const tbs = seq(tlv(0xa0, integer(2)), integer(serial), ca.identifier, ca.name, VALIDITY, subject, spki,
    tlv(0xa3, seq(...extensions)));
  return seq(tbs, ca.identifier, bits(sign(null, tbs, ca.keys.privateKey)));
};
const OID2 = {subjectKeyIdentifier: '2.5.29.14'};
// digitalSignature, keyCertSign and cRLSign.
const CA_USAGE = bits(Buffer.from([0x86]), 1);
const M = 'ml-dsa-87', S = 'slh-dsa-sha2-192s', L = 'slh-dsa-sha2-256f';
const keyId = spki => sha256(keyBits(spki)).subarray(0, 20);
const makeKey = type => {
  const keys = generateKeyPairSync(type);
  return {type, keys, spki: spkiOf(keys.publicKey), identifier: algorithm(ALGORITHMS[type])};
};

// SHA-512 of the archive timestamps; policy OID of the archive TSAs.
const sha512 = bytes => createHash('sha512').update(bytes).digest();
const POLICY = '1.3.6.1.4.1.55555.3161.31';
const iso = seconds => new Date(seconds * 1000).toISOString();
const gt = seconds => generalized(iso(seconds)), ut = seconds => utc(iso(seconds));

// The archive TSA CA A and its TSA tA.
const cas = {}, tsas = {};
const caExtensions = spki => [extension(OID.basicConstraints, seq(bool)), extension(OID.keyUsage, CA_USAGE),
  ...(spki ? [extension(OID2.subjectKeyIdentifier, octets(keyId(spki)), false)] : [])];
const addCa = (id, type, cn) => {
  const ca = {id, ...makeKey(type), name: name(cn)};
  ca.der = certify(ca, 1, ca.name, ca.spki, caExtensions());
  cas[id] = ca;
};
const addTsa = (id, ca, serial) => {
  const t = {id, ca, serial, ...makeKey(M)};
  t.der = certify(cas[ca], serial, name(`Synthetic unused entry archive TSA ${id}`), t.spki, [extension(OID.basicConstraints, seq()),
    extension(OID.keyUsage, bits(Buffer.from([0x80]), 7)), extension(OID.extendedKeyUsage, seq(oid(OID.timeStamping)))]);
  tsas[id] = t;
};

addCa('A', M, 'Synthetic unused entry archive TSA CA');
addTsa('tA', 'A', 2800);
const load = file => JSON.parse(readFileSync(new URL(`vectors/${file}`, root)));
const b64 = value => Buffer.from(value, 'base64');
const der = bytes => children(one(bytes, 0x30));
const rsaCorpus = load('raw-timestamp-der.json');
const rsaTsa = b64(rsaCorpus.objects.tsa.base64), rsaCa = b64(rsaCorpus.objects['tsa-ca'].base64);
const rsaTsaTbs = children(der(rsaTsa)[0]), rsaCaTbs = children(der(rsaCa)[0]);
const RSA_NAME = Buffer.from(raw(rsaCaTbs[5]));
const RSA_SERIAL = BigInt(`0x${Buffer.from(content(rsaTsaTbs[1])).toString('hex')}`);
// new: a certificate of a new ML-DSA-87 key with the name of the RSA CA, issued by that key itself.
const fresh = {id: 'new', ...makeKey(M), name: RSA_NAME};
fresh.der = certify(fresh, 2, fresh.name, fresh.spki, caExtensions());

// The CA certificates an archive entry of the signature TSA may name: the RSA CA itself (own), the new key (new), the RSA CA
// with a byte after it (unreadable), the CA whose RSA key has the exponent 1 (marked, ca-key-rsa-1 of raw-rsa-archive.json),
// and two certificates of the RSA CA's key with its signature kept: keyUsage without cRLSign (no-crl-sign) and another
// validity (other-validity). The last two are compared only with their key; nothing verifies their signature.
const tbsWith = (index, replace) => {
  const [tbs, algorithmId, value] = der(rsaCa);
  const fields = children(tbs).map(node => Buffer.from(raw(node)));
  fields[index] = replace(fields[index]);
  return seq(seq(...fields), Buffer.from(raw(algorithmId)), Buffer.from(raw(value)));
};
const rsaFields = children(der(rsaCa)[0]);
const extensionsAt = rsaFields.findIndex(node => node.tag === 0xa3), validityAt = rsaFields.findIndex(node => node.tag === 0x30 &&
  children(node).length === 2 && [0x17, 0x18].includes(children(node)[0].tag));
const withoutCrlSign = tbsWith(extensionsAt, field => {
  const list = children(children(one(field, 0xa3))[0]).map(node => Buffer.from(raw(node)));
  const at = list.findIndex(e => children(one(e, 0x30))[0] && Buffer.from(raw(children(one(e, 0x30))[0])).equals(oid(OID.keyUsage)));
  if (at < 0) throw new Error('RSA CA without keyUsage');
  list[at] = extension(OID.keyUsage, bits(Buffer.from([0x04]), 2));
  return tlv(0xa3, seq(...list));
});
const otherValidity = tbsWith(validityAt, () => seq(utc('2026-01-01T00:00:00Z'), utc('2036-06-01T00:00:00Z')));
const marked = Buffer.from(load('raw-rsa-archive.json').rows.find(row => row.id === 'ca-key-rsa-1').input.issuer, 'hex');
const issuers = {own: rsaCa, new: fresh.der, unreadable: Buffer.concat([rsaCa, Buffer.from([0])]), marked,
  'no-crl-sign': withoutCrlSign, 'other-validity': otherValidity};

// The records of the RSA CA's key, carried over from the CAdES documents of raw-signature-tsa-status.json: the CRL that
// revokes the signature TSA before the signature timestamp, and the response of a delegated responder of that CA.
const status = load('raw-signature-tsa-status.json'), cadesLt = load('raw-cades-lt.json');
const revocationInfo = bytes => children(children(children(one(bytes, 0x30))[1])[0]).find(node => node.tag === 0xa1);
const baseRecords = new Set(children(revocationInfo(b64(cadesLt.signedData['lt-ocsp-and-crl-good'].base64)))
  .map(node => Buffer.from(raw(node)).toString('hex')));
const addedRecords = id => children(revocationInfo(b64(status.cades.signedData[id].base64)))
  .filter(node => !baseRecords.has(Buffer.from(raw(node)).toString('hex')));
const [oldCrl] = addedRecords('lta-signature-timestamp-after-tsa-revocation').filter(node => node.tag === 0x30)
  .map(node => Buffer.from(raw(node)));
const [oldOcsp] = addedRecords('lta-signature-tsa-revoked-by-delegated-responder').filter(node => node.tag === 0xa1)
  .map(node => Buffer.from(raw(children(node)[1])));
if (!oldCrl || !oldOcsp) throw new Error('carried records');

// A complete CRL and an OCSP response that revoke one serial, reason cessationOfOperation.
const crl = (signer, serial, revoked, thisUpdate) => {
  const tbs = seq(integer(1), signer.identifier, signer.name, ut(thisUpdate), ut(thisUpdate + 31 * 86400),
    seq(seq(integer(serial), ut(revoked), seq(extension(OID.reasonCode, tlv(0x0a, [5]), false)))),
    tlv(0xa0, seq(extension(OID.crlNumber, integer(1), false))));
  return seq(tbs, signer.identifier, bits(sign(null, tbs, signer.keys.privateKey)));
};
const ocsp = (ca, serial, revoked, producedAt, signer, certs = []) => {
  const single = seq(seq(algorithm(OID.sha256, NULL), octets(sha256(ca.name)), octets(sha256(keyBits(ca.spki))), integer(serial)),
    tlv(0xa1, gt(revoked), tlv(0xa0, tlv(0x0a, [5]))), gt(producedAt), tlv(0xa0, gt(producedAt + 31 * 86400)));
  const data = seq(tlv(0xa1, signer.name), gt(producedAt), seq(single));
  const basic = seq(data, signer.identifier, bits(sign(null, data, signer.keys.privateKey)),
    ...(certs.length ? [tlv(0xa0, seq(...certs))] : []));
  return seq(tlv(0x0a, [0]), tlv(0xa0, seq(oid(OID.ocspBasic), octets(basic))));
};

// An RFC 3161 token with a SHA-512 imprint and an ML-DSA-87 signature; unsigned holds DER unsigned attributes.
let tokenSerial = 1;
const token = (id, covered, genTime, unsigned = []) => {
  const tsa = tsas[id], ca = cas[tsa.ca];
  const info = seq(integer(1), oid(POLICY), seq(algorithm(OID.sha512), octets(sha512(covered))), integer(tokenSerial++), gt(genTime),
    seq(integer(1)));
  const attribute = (type, value) => seq(oid(type), setOf([value]));
  const attributes = [attribute(OID.contentType, oid(OID.tstInfo)), attribute(OID.messageDigest, octets(sha512(info))),
    attribute(OID.signingCertificateV2, seq(seq(seq(octets(sha256(tsa.der))))))];
  const signature = sign(null, setOf(attributes), tsa.keys.privateKey);
  const signerInfo = seq(integer(1), seq(ca.name, integer(tsa.serial)), algorithm(OID.sha512),
    tlv(0xa0, ...[...attributes].sort(Buffer.compare)), tsa.identifier, octets(signature),
    ...(unsigned.length ? [tlv(0xa1, ...[...unsigned].sort(Buffer.compare))] : []));
  return seq(oid(OID.signedData), tlv(0xa0, seq(integer(3), tlv(0x31, algorithm(OID.sha512)),
    seq(oid(OID.tstInfo), tlv(0xa0, octets(info))), tlv(0xa0, tsa.der), tlv(0x31, signerInfo))));
};

// CAdES: EN 319 122-1 clause 5.5.3, archive-time-stamp-v3 with ats-hash-index-v3; a record then joins
// SignedData.crls, a SET OF in DER order.
const cadesCorpus = load('raw-cades-lt.json'), cadesId = 'lt-ocsp-and-crl-good';
const cadesBase = b64(cadesCorpus.signedData[cadesId].base64);
const all = nodes => nodes.map(node => Buffer.from(raw(node)));
const cadesParts = bytes => {
  const signedData = children(children(der(bytes)[1])[0]), signerInfo = children(children(signedData[5])[0]);
  return {head: all(signedData.slice(0, 3)), certificates: all(children(signedData[3])), crls: all(children(signedData[4])),
    signer: all(signerInfo.slice(0, 6)), unsigned: all(children(signerInfo[6]))};
};
const cadesBuild = p => seq(oid(OID.signedData), tlv(0xa0, seq(...p.head, tlv(0xa0, ...p.certificates), tlv(0xa1, ...[...p.crls].sort(Buffer.compare)),
  tlv(0x31, seq(...p.signer, tlv(0xa1, ...[...p.unsigned].sort(Buffer.compare)))))));
const cades = ({tsa, record}) => {
  const p = cadesParts(cadesBase), T = cadesCorpus.timestampBounds.genTime;
  if (!cadesBuild(p).equals(cadesBase)) throw new Error('CAdES reassembly');
  const values = [...p.unsigned].sort(Buffer.compare).flatMap(attribute => {
    const [type, set] = der(attribute);
    return children(set).map(value => sha512(cat(raw(type), raw(value))));
  });
  const index = seq(algorithm(OID.sha512), seq(...p.certificates.map(c => octets(sha512(c)))),
    seq(...p.crls.map(c => octets(sha512(c)))), seq(...values.map(octets)));
  const covered = cat(oid('1.2.840.113549.1.7.1'), sha512(b64(cadesCorpus.document.base64)), ...p.signer, index);
  const stamp = token(tsa, covered, T + 200, [seq(oid('0.4.0.19122.1.5'), setOf([index]))]);
  // RFC 5940: an OCSP response is an other revocation info entry.
  const entry = !record ? [] : record.crl ? [record.crl] : [tlv(0xa1, oid('1.3.6.1.5.5.7.16.2'), record.ocsp)];
  return cadesBuild({...p, crls: [...p.crls, ...entry], unsigned: [...p.unsigned, seq(oid('0.4.0.1733.2.4'), setOf([stamp]))]});
};

// JAdES: ETSI TS 119 182-1 clause 5.3.6.2.3, an arcTst over every element before it; a record follows in anyValData.
const jadesCorpus = load('raw-jades.json'), jadesId = 'jades-b-lt', jadesBase = jadesCorpus.jws[jadesId].json;
const jades = ({tsa, record}) => {
  const jws = JSON.parse(jadesBase), T = jadesCorpus.timestampBounds.genTime;
  if (JSON.stringify(jws) !== jadesBase) throw new Error('JAdES reassembly');
  const element = object => Buffer.from(JSON.stringify(object)).toString('base64url');
  const covered = Buffer.from(`${jws.payload}.${jws.protected}.${jws.signature}.${jws.header.etsiU.join('')}`, 'ascii');
  jws.header.etsiU.push(element({arcTst: {tstTokens: [{val: token(tsa, covered, T + 200).toString('base64')}]}}));
  if (record) jws.header.etsiU.push(element({anyValData: {rVals: record.crl ? {crlVals: [record.crl.toString('base64')]}
    : {ocspVals: [record.ocsp.toString('base64')]}}}));
  return Buffer.from(JSON.stringify(jws), 'utf8');
};

// PAdES: a document timestamp in an incremental update, then a DSS update with the record. contentsBytes is what /Contents
// reserves for the token: twice as many hexadecimal digits.
const padesCorpus = load('raw-pades.json'), padesId = 'pades-b-lt', padesBase = b64(padesCorpus.pdf[padesId].base64);
const contentsBytes = {};
const append = (bytes, objects, size) => {
  const prefix = bytes.toString('latin1'), previous = Number(/startxref\n(\d+)\n%%EOF\n$/.exec(prefix)[1]);
  let body = '';
  const offsets = [];
  for (const [number, object] of objects) {
    offsets.push([number, prefix.length + body.length]);
    body += `${number} 0 obj\n${object}\nendobj\n`;
  }
  const at = prefix.length + body.length;
  body += 'xref\n' + offsets.sort((a, b) => a[0] - b[0]).map(([n, o]) => `${n} 1\n${String(o).padStart(10, '0')} 00000 n \n`).join('') +
    `trailer\n<</Size ${size}/Root 1 0 R/Prev ${previous}>>\nstartxref\n${at}\n%%EOF\n`;
  return Buffer.concat([bytes, Buffer.from(body, 'latin1')]);
};
const catalog = dss => '<</Type/Catalog/Pages 2 0 R/AcroForm<</Fields[4 0 R 16 0 R]/SigFlags 3>>' + `/DSS ${dss} 0 R>>`;
const pades = ({tsa, record}, id) => {
  const T = padesCorpus.timestampBounds.genTime;
  // Rounded up to 1024 bytes above a token over an empty input, whose length differs only in its serial number.
  const reserve = Math.ceil((token(tsa, Buffer.alloc(0), T + 200).length + 8) / 1024) * 1024;
  const range = '/ByteRange [0 0000000000 0000000000 0000000000]', empty = `/Contents<${'0'.repeat(2 * reserve)}>`;
  const out = append(padesBase, [[1, catalog(9)],
    [3, '<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]/Annots[4 0 R 16 0 R]>>'],
    [16, '<</Type/Annot/Subtype/Widget/FT/Sig/Rect[0 0 0 0]/F 132/P 3 0 R/T(DocTimeStamp16)/V 17 0 R>>'],
    [17, `<</Type/DocTimeStamp/Filter/Adobe.PPKLite/SubFilter/ETSI.RFC3161${range}${empty}>>`]], 18);
  const text = out.toString('latin1'), a = text.lastIndexOf(empty) + 9, b = a + 2 * reserve + 2;
  const digits = v => String(v).padStart(10, '0');
  out.write(`/ByteRange [0 ${digits(a)} ${digits(b)} ${digits(out.length - b)}]`, text.lastIndexOf(range), 'latin1');
  const stamp = token(tsa, Buffer.concat([out.subarray(0, a), out.subarray(b)]), T + 200);
  if (stamp.length > reserve) throw new Error('token exceeds /Contents');
  out.write(stamp.toString('hex'), a + 1, 'latin1');
  contentsBytes[id] = {reserved: reserve, token: stamp.length};
  if (!record) return out;
  const value = record.crl ?? record.ocsp;
  return append(out, [[1, catalog(18)],
    [18, `<</Type/DSS/Certs[10 0 R 11 0 R 12 0 R 13 0 R]/CRLs[14 0 R${record.crl ? ' 19 0 R' : ''}]/OCSPs[15 0 R${record.ocsp ? ' 19 0 R' : ''}]>>`],
    [19, `<</Length ${value.length}>>\nstream\n${value.toString('latin1')}\nendstream`]], 20);
};


const formats = {cades: [cades, cadesCorpus], pades: [pades, padesCorpus], jades: [jades, jadesCorpus]};
const documents = {}, newRecords = {};
for (const [format, [build, corpus]] of Object.entries(formats)) {
  const T = corpus.timestampBounds.genTime;
  // The new key's records revoke the signature TSA 100 seconds before the signature timestamp, issued 300 seconds after it;
  // its response names the new key in its CertID.
  const records = {
    'old-crl': {crl: oldCrl},
    'old-ocsp': {ocsp: oldOcsp},
    'new-crl': {crl: crl(fresh, RSA_SERIAL, T - 100, T + 300)},
    'new-ocsp': {ocsp: ocsp(fresh, RSA_SERIAL, T - 100, T + 300, fresh)},
    // The same response with the name of the archive TSA CA as responder ID: the new key signs it, and it cannot be read.
    'new-ocsp-other-responder': {ocsp: ocsp(fresh, RSA_SERIAL, T - 100, T + 300, {...fresh, name: cas.A.name})}
  };
  if (format === 'cades') Object.assign(newRecords, {'new-crl': records['new-crl'].crl, 'new-ocsp': records['new-ocsp'].ocsp});
  documents[format] = {};
  for (const [id, record] of Object.entries(records)) documents[format][id] = item(build({tsa: 'tA', record}, `${format}/${id}`));
}
const carriedItem = (corpus, id, bytes) => ({corpus: `vectors/${corpus}`, id, bytes: bytes.length, sha256: sha256hex(bytes)});
const corpus = {
  format: 'original-signature-tsa-unused-entry-corpus-v1',
  description: 'Archive timestamped CAdES, PAdES and JAdES documents whose signature timestamp comes from the RSA TSA of ' +
    'raw-timestamp-der.json, each followed by one record that revokes that TSA before the signature timestamp: old-crl and ' +
    'old-ocsp are the CRL of its CA and the response of a delegated responder of that CA, carried over from the CAdES documents ' +
    'of raw-signature-tsa-status.json; new-crl and new-ocsp are signed by a new ML-DSA-87 key with the name of that CA (issuers.new), ' +
    'issued 300 seconds after the signature timestamp; new-ocsp-other-responder is new-ocsp with the name of the archive TSA CA as ' +
    'its responder ID. Each document is built from a merged B-LT document (carried), whose parts it keeps byte for byte, with one ' +
    'archive timestamp with a SHA-512 imprint by the ML-DSA-87 TSA tA 200 seconds after the signature timestamp and the record after it. ' +
    'issuers holds the CA certificates an archive entry of the signature TSA may name: own (the RSA CA), new, unreadable (own with a ' +
    'byte after it), marked (an RSA key with the exponent 1) and two certificates of the RSA CA key with the signature of own kept, ' +
    'without cRLSign (no-crl-sign) and with another validity (other-validity); records holds the two carried records and the new-crl and new-ocsp records of the CAdES documents. All added keys were generated in memory and discarded.',
  policyOid: POLICY,
  carried: {cades: carriedItem('raw-cades-lt.json', cadesId, cadesBase), pades: carriedItem('raw-pades.json', padesId, padesBase),
    jades: carriedItem('raw-jades.json', jadesId, Buffer.from(jadesBase, 'utf8')),
    records: {corpus: 'vectors/raw-signature-tsa-status.json', 'old-crl': 'lta-signature-timestamp-after-tsa-revocation',
      'old-ocsp': 'lta-signature-tsa-revoked-by-delegated-responder'}},
  cas: {A: item(cas.A.der)}, tsas: {tA: {ca: 'A', ...item(tsas.tA.der)}},
  issuers: Object.fromEntries(Object.entries(issuers).map(([id, bytes]) => [id, item(bytes)])),
  records: {'old-crl': item(oldCrl), 'old-ocsp': item(oldOcsp), 'new-crl': item(newRecords['new-crl']), 'new-ocsp': item(newRecords['new-ocsp'])},
  contentsBytes, documents
};
writeFileSync(new URL('vectors/raw-signature-tsa-unused-entry.json', root), JSON.stringify(corpus, null, 1) + '\n');
console.log(JSON.stringify({sizes: Object.fromEntries(Object.entries(documents).map(([f, d]) => [f, Object.fromEntries(Object.entries(d).map(([k, v]) => [k, v.bytes]))]))}));
