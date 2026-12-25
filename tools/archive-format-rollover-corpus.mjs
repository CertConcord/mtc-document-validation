// Writes vectors/raw-archive-format-rollover.json: merged CAdES, PAdES and JAdES B-LT documents, carried over byte for byte,
// with an archive timestamp under an ML-DSA-87 or SLH-DSA TSA CA and a revocation that the CA or its key-rollover signer
// signs (profile section P6.3). Every key is generated in memory and discarded; only public certificates and documents are
// written, and no classical signature is made. The corpus is generated once and frozen.
// Usage: node tools/archive-format-rollover-corpus.mjs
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
const POLICY = '1.3.6.1.4.1.55555.3161.30';
const iso = seconds => new Date(seconds * 1000).toISOString();
const gt = seconds => generalized(iso(seconds)), ut = seconds => utc(iso(seconds));

// TSA CAs, one ML-DSA-87 TSA under each (two under A), and the key-rollover signers. RSA/new carries the name of the RSA
// CA of the signature TSA (raw-timestamp-der.json), whose new key is ML-DSA-87.
const cas = {}, tsas = {}, signers = {}, delegates = {};
const caExtensions = spki => [extension(OID.basicConstraints, seq(bool)), extension(OID.keyUsage, CA_USAGE),
  ...(spki ? [extension(OID2.subjectKeyIdentifier, octets(keyId(spki)), false)] : [])];
const addCa = (id, type, cn) => {
  const ca = {id, ...makeKey(type), name: name(cn)};
  ca.der = certify(ca, 1, ca.name, ca.spki, caExtensions());
  cas[id] = ca;
};
const addTsa = (id, ca, serial) => {
  const t = {id, ca, serial, ...makeKey(M)};
  t.der = certify(cas[ca], serial, name(`Synthetic archive format TSA ${id}`), t.spki, [extension(OID.basicConstraints, seq()),
    extension(OID.keyUsage, bits(Buffer.from([0x80]), 7)), extension(OID.extendedKeyUsage, seq(oid(OID.timeStamping)))]);
  tsas[id] = t;
};
const addSigner = (id, type, subject) => {
  const s = {id, ...makeKey(type), name: subject};
  s.der = certify(s, 2, s.name, s.spki, caExtensions(s.spki));
  signers[id] = s;
};
addCa('A', M, 'Synthetic archive format TSA CA');
addCa('S', S, 'Synthetic archive format SLH-DSA TSA CA');
addCa('L', L, 'Synthetic archive format largest SLH-DSA TSA CA');
addTsa('tA', 'A', 1800); addTsa('tA2', 'A', 1801); addTsa('tS', 'S', 1802); addTsa('tL', 'L', 1803);
const load = file => JSON.parse(readFileSync(new URL(`vectors/${file}`, root)));
const b64 = value => Buffer.from(value, 'base64');
const der = bytes => children(one(bytes, 0x30));
const rsaCorpus = load('raw-timestamp-der.json');
const rsaTsa = b64(rsaCorpus.objects.tsa.base64), rsaCa = b64(rsaCorpus.objects['tsa-ca'].base64);
const rsaTsaTbs = children(der(rsaTsa)[0]), rsaCaTbs = children(der(rsaCa)[0]);
const RSA_CA = {name: Buffer.from(raw(rsaCaTbs[5])), spki: Buffer.from(raw(rsaCaTbs[6]))};
const RSA_SERIAL = BigInt(`0x${Buffer.from(content(rsaTsaTbs[1])).toString('hex')}`);
addSigner('A/new', M, cas.A.name);
addSigner('A/other', M, cas.A.name);
addSigner('S/new', S, cas.S.name);
addSigner('RSA/new', M, RSA_CA.name);
const delegate = {...makeKey(M), name: name('Synthetic archive format responder D/A-new')};
delegate.der = certify(signers['A/new'], 1900, delegate.name, delegate.spki, [extension(OID.basicConstraints, seq()),
  extension(OID.keyUsage, bits(Buffer.from([0x80]), 7)), extension(OID.extendedKeyUsage, seq(oid(OID.ocspSigning)), false),
  extension(OID.ocspNoCheck, NULL, false)]);
delegates['D/A-new'] = {...delegate, issuer: 'A/new'};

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
const documents = {};
for (const [format, [build, corpus]] of Object.entries(formats)) {
  const T = corpus.timestampBounds.genTime, revoked = T + 50, seen = T + 300;
  const records = {
    'slh-dsa-ca': ['tS', null],
    'slh-dsa-ca-revoked': ['tS', {crl: crl(cas.S, 1802, revoked, seen)}],
    'signer-crl': ['tA', {crl: crl(signers['A/new'], 1800, revoked, seen)}],
    'slh-dsa-signer-crl': ['tS', {crl: crl(signers['S/new'], 1802, revoked, seen)}],
    'signer-ocsp': ['tA', {ocsp: ocsp(cas.A, 1800, revoked, seen, signers['A/new'])}],
    'signer-delegate': ['tA', {ocsp: ocsp(cas.A, 1800, revoked, seen, delegate, [delegate.der])}],
    'signature-signer': ['tA', {crl: crl(signers['RSA/new'], RSA_SERIAL, T - 100, seen)}],
    ...(format === 'pades' ? {'largest-slh-dsa-ca': ['tL', null]} : {})
  };
  documents[format] = {};
  for (const [id, [tsa, record]] of Object.entries(records))
    documents[format][id] = {tsa, ...item(build({tsa, record}, id))};
}
const carriedItem = (corpus, id, bytes) => ({corpus: `vectors/${corpus}`, id, bytes: bytes.length, sha256: sha256hex(bytes)});
const pub = (map, more = () => ({})) => Object.fromEntries(Object.entries(map).map(([id, x]) => [id, {...more(x), ...item(x.der)}]));
const corpus = {
  format: 'original-archive-format-rollover-corpus-v1',
  description: 'Archive timestamped CAdES, PAdES and JAdES documents under ML-DSA-87 and SLH-DSA (RFC 9909) TSA CAs, with revocations that ' +
    'the CA or its key-rollover signer signs. Each document is a merged B-LT document (carried), byte for byte, with parts added after ' +
    'it. Carried over: the document signature, the MTC certificates and the status records of the target certificate (Ed25519), and the ' +
    'signature timestamp with its TSA certificates (RSA, sha256WithRSAEncryption). Added: one archive timestamp with a SHA-512 imprint ' +
    'by an ML-DSA-87 TSA 200 seconds after the signature timestamp, and after it at most one CRL or OCSP response with thisUpdate 100 ' +
    'seconds later, which revokes the archive TSA 150 seconds before the archive timestamp or, in signature-signer, the RSA TSA 100 ' +
    'seconds before the signature timestamp. Every added token, certificate, CRL and OCSP response has an ML-DSA-87 or SLH-DSA ' +
    'signature. RSA/new is a signer with the name of the RSA CA of the signature TSA and an ML-DSA-87 key. contentsBytes gives, for ' +
    'each PAdES document, the bytes that /Contents reserves and the bytes of the token; the largest is largest-slh-dsa-ca. All ' +
    'added keys were generated in memory and discarded.',
  policyOid: POLICY, algorithms: {A: M, S, L},
  carried: {cades: carriedItem('raw-cades-lt.json', cadesId, cadesBase), pades: carriedItem('raw-pades.json', padesId, padesBase),
    jades: carriedItem('raw-jades.json', jadesId, Buffer.from(jadesBase, 'utf8'))},
  cas: pub(cas), tsas: pub(tsas, t => ({ca: t.ca})), signers: pub(signers), delegates: pub(delegates, d => ({issuer: d.issuer})),
  contentsBytes, documents
};
writeFileSync(new URL('vectors/raw-archive-format-rollover.json', root), JSON.stringify(corpus, null, 1) + '\n');
console.log(JSON.stringify({sizes: Object.fromEntries(Object.entries(documents).map(([f, d]) => [f, Object.fromEntries(Object.entries(d).map(([k, v]) => [k, v.bytes]))])), contentsBytes}, null, 1));
