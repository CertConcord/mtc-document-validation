// Writes vectors/raw-timestamp-slh-dsa.json: RFC 3161 tokens signed with SLH-DSA (FIPS 205, RFC 9814 pure mode,
// empty context) by TSAs that a fresh ML-DSA-87 TSA CA certifies, an ML-DSA-87 TSA for the first timestamp of a
// renewal chain, ERS records and JAdES archive timestamps over those tokens. Every key is generated in memory and
// discarded; only public certificates and signed objects are written. The corpus is generated once and frozen.
// Usage: node tools/timestamp-slh-dsa-corpus.mjs
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';

const root = new URL('../', import.meta.url);
const load = name => JSON.parse(readFileSync(new URL(`vectors/${name}`, root)));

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
const extension = (id, value) => seq(oid(id), bool, octets(value));

const OID = {
  mlDsa87: '2.16.840.1.101.3.4.3.19', sha256: '2.16.840.1.101.3.4.2.1', sha384: '2.16.840.1.101.3.4.2.2',
  sha512: '2.16.840.1.101.3.4.2.3', shake256: '2.16.840.1.101.3.4.2.12', signedData: '1.2.840.113549.1.7.2',
  tstInfo: '1.2.840.113549.1.9.16.1.4', contentType: '1.2.840.113549.1.9.3', messageDigest: '1.2.840.113549.1.9.4',
  signingCertificateV2: '1.2.840.113549.1.9.16.2.47', basicConstraints: '2.5.29.19', keyUsage: '2.5.29.15',
  extendedKeyUsage: '2.5.29.37', timeStamping: '1.3.6.1.5.5.7.3.8', policy: '1.3.6.1.4.1.55555.3161.20',
  hashSlhDsaSha2192sWithSha512: '2.16.840.1.101.3.4.3.37'
};
// RFC 9814 sections 3 and 4: each parameter set, its signature OID and the digest paired with it.
const SETS = {
  'slh-dsa-sha2-128s': {oid: '2.16.840.1.101.3.4.3.20', digest: 'sha256'},
  'slh-dsa-sha2-192s': {oid: '2.16.840.1.101.3.4.3.22', digest: 'sha512'},
  'slh-dsa-sha2-192f': {oid: '2.16.840.1.101.3.4.3.23', digest: 'sha512'},
  'slh-dsa-sha2-256s': {oid: '2.16.840.1.101.3.4.3.24', digest: 'sha512'},
  'slh-dsa-sha2-256f': {oid: '2.16.840.1.101.3.4.3.25', digest: 'sha512'},
  'slh-dsa-shake-192s': {oid: '2.16.840.1.101.3.4.3.28', digest: 'shake256'},
  'slh-dsa-shake-192f': {oid: '2.16.840.1.101.3.4.3.29', digest: 'shake256'},
  'slh-dsa-shake-256s': {oid: '2.16.840.1.101.3.4.3.30', digest: 'shake256'},
  'slh-dsa-shake-256f': {oid: '2.16.840.1.101.3.4.3.31', digest: 'shake256'}
};
const hash = (name, bytes) =>
  (name === 'shake256' ? createHash('shake256', {outputLength: 64}) : createHash(name)).update(bytes).digest();
const sha256hex = bytes => createHash('sha256').update(bytes).digest('hex');
const item = bytes => ({bytes: bytes.length, sha256: sha256hex(bytes), base64: bytes.toString('base64')});

// Certificates: a self-signed ML-DSA-87 TSA CA and TSAs below it, with the extension set of the ML-DSA TSA corpus.
const ca = generateKeyPairSync('ml-dsa-87');
const caName = name('Synthetic SLH-DSA TSA CA');
const ML_DSA_87 = algorithm(OID.mlDsa87);
const certify = (serial, subject, spki, extensions) => {
  const tbs = seq(tlv(0xa0, integer(2)), integer(serial), ML_DSA_87, caName,
    seq(utc('2026-01-01T00:00:00Z'), utc('2036-01-01T00:00:00Z')), subject, spki, tlv(0xa3, seq(...extensions)));
  return seq(tbs, ML_DSA_87, bits(sign(null, tbs, ca.privateKey)));
};
const spkiOf = key => key.export({format: 'der', type: 'spki'});
const caDer = certify(1, caName, spkiOf(ca.publicKey), [extension(OID.basicConstraints, seq(bool)),
  extension(OID.keyUsage, bits(Buffer.from([0x06]), 1))]);
const tsaExtensions = (usage = bits(Buffer.from([0x80]), 7)) => [extension(OID.basicConstraints, seq()),
  extension(OID.keyUsage, usage), extension(OID.extendedKeyUsage, seq(oid(OID.timeStamping)))];

const tsas = {};
let serial = 200;
const addTsa = (id, type, {usage, spki} = {}) => {
  const keys = generateKeyPairSync(type);
  const der = certify(serial++, name(`Synthetic ${id} TSA`), spki ? spki(spkiOf(keys.publicKey)) : spkiOf(keys.publicKey),
    tsaExtensions(usage));
  tsas[id] = {id, type, keys, der, serial: serial - 1};
  return tsas[id];
};
// --decipher-only writes the supplementary corpus instead: one TSA under its own fresh CA whose keyUsage adds
// decipherOnly (second byte), which RFC 9909 section 6 does not allow for an SLH-DSA key.
const supplement = process.argv.includes('--decipher-only');
if (supplement) addTsa('slh-dsa-sha2-192s-decipher-only', 'slh-dsa-sha2-192s', {usage: bits(Buffer.from([0x80, 0x80]), 7)});
else {
  for (const type of Object.keys(SETS)) addTsa(type, type);
  addTsa('ml-dsa-87', 'ml-dsa-87');
  // keyUsage digitalSignature and keyEncipherment: RFC 9909 section 6 allows neither encipherment use.
  addTsa('slh-dsa-sha2-192s-key-encipherment', 'slh-dsa-sha2-192s', {usage: bits(Buffer.from([0xa0]), 5)});
  // An SLH-DSA SubjectPublicKeyInfo whose AlgorithmIdentifier carries NULL parameters (RFC 9909 section 5: absent).
  addTsa('slh-dsa-sha2-192s-key-null-parameters', 'slh-dsa-sha2-192s', {spki: der => {
    const keyBits = der.subarray(2 + 13);
    return seq(algorithm(SETS['slh-dsa-sha2-192s'].oid, NULL), keyBits);
  }});
}

// Tokens.
const covered = Buffer.from('original SLH-DSA timestamp object, 2026-12-23\n', 'utf8');
const essV2 = der => seq(seq(seq(octets(createHash('sha256').update(der).digest()))));
const attribute = (id, value) => seq(oid(id), setOf([value]));
function token(tsa, {at = '2026-12-01T00:00:00Z', number, subject = covered, imprint = 'sha256', digest, digestOid,
  digestParameters, signatureOid, signatureParameters, signer, context, trim = 0}) {
  const set = SETS[tsa.type];
  const digestName = digest ?? (set ? set.digest : 'sha512');
  const digestId = digestOid ?? OID[digestName];
  const info = seq(integer(1), oid(OID.policy), seq(algorithm(OID[imprint]), octets(hash(imprint, subject))),
    integer(number), generalized(at), seq(integer(1)));
  const attributes = [attribute(OID.contentType, oid(OID.tstInfo)), attribute(OID.messageDigest, octets(hash(digestName, info))),
    attribute(OID.signingCertificateV2, essV2(tsa.der))];
  const signed = setOf(attributes);
  const key = (signer ?? tsa.keys).privateKey;
  let signature = sign(null, signed, context ? {key, context} : key);
  if (trim) signature = signature.subarray(0, signature.length - trim);
  const digestAlgorithm = algorithm(digestId, digestParameters);
  const signerInfo = seq(integer(1), seq(caName, integer(tsa.serial)), digestAlgorithm,
    tlv(0xa0, ...[...attributes].sort(Buffer.compare)),
    algorithm(signatureOid ?? (set ? set.oid : OID.mlDsa87), signatureParameters), octets(signature));
  const signedData = seq(integer(3), setOf([digestAlgorithm]), seq(oid(OID.tstInfo), tlv(0xa0, octets(info))),
    setOf([signerInfo]));
  return seq(oid(OID.signedData), tlv(0xa0, signedData));
}
const response = der => seq(seq(integer(0)), der);

if (supplement) {
  const id = 'slh-dsa-sha2-192s-decipher-only', tsa = tsas[id];
  const der = token(tsa, {number: 1});
  writeFileSync(new URL('vectors/raw-timestamp-slh-dsa-decipher-only.json', root), JSON.stringify({
    format: 'original-timestamp-slh-dsa-decipher-only-corpus-v1',
    description: 'One RFC 3161 token from an SLH-DSA TSA whose keyUsage holds digitalSignature and decipherOnly, under its own ' +
      'ML-DSA-87 TSA CA, as tools/timestamp-slh-dsa-corpus.mjs --decipher-only wrote it. The test keys were generated in ' +
      'memory and discarded.',
    covered: item(covered), issuer: item(caDer),
    tsa: {...item(tsa.der), type: tsa.type, publicKeySha256: sha256hex(spkiOf(tsa.keys.publicKey))},
    policy: {issuerSha256: sha256hex(caDer), tsaSha256: sha256hex(tsa.der), policyOid: OID.policy, maxAccuracyMicros: 2000000},
    token: item(der)}, null, 1) + '\n');
  console.log('supplement', der.length);
  process.exit(0);
}

let number = 1;
const tokens = {};
const add = (id, tsa, options = {}) => { tokens[id] = {tsa, der: token(tsas[tsa], {number: number++, ...options})}; };
for (const type of Object.keys(SETS)) add(type, type);
add('slh-dsa-sha2-192s-hash-slh-dsa-identifier', 'slh-dsa-sha2-192s', {signatureOid: OID.hashSlhDsaSha2192sWithSha512});
add('slh-dsa-sha2-192s-digest-sha384', 'slh-dsa-sha2-192s', {digest: 'sha384'});
add('slh-dsa-shake-256s-digest-sha512', 'slh-dsa-shake-256s', {digest: 'sha512'});
add('slh-dsa-sha2-192s-digest-shake256', 'slh-dsa-sha2-192s', {digest: 'shake256'});
add('slh-dsa-sha2-192s-digest-null-parameters', 'slh-dsa-sha2-192s', {digestParameters: NULL});
add('slh-dsa-sha2-192s-digest-octet-parameters', 'slh-dsa-sha2-192s', {digestParameters: octets(Buffer.alloc(0))});
add('slh-dsa-sha2-192s-signature-null-parameters', 'slh-dsa-sha2-192s', {signatureParameters: NULL});
add('slh-dsa-sha2-192s-algorithm-sha2-192f', 'slh-dsa-sha2-192s', {signatureOid: SETS['slh-dsa-sha2-192f'].oid});
add('slh-dsa-sha2-192s-signature-short', 'slh-dsa-sha2-192s', {trim: 1});
add('slh-dsa-sha2-192s-context', 'slh-dsa-sha2-192s', {context: Buffer.from('timestamp', 'ascii')});
add('slh-dsa-sha2-192s-other-key', 'slh-dsa-sha2-192s', {signer: generateKeyPairSync('slh-dsa-sha2-192s')});
add('slh-dsa-sha2-192s-key-encipherment', 'slh-dsa-sha2-192s-key-encipherment');
add('slh-dsa-sha2-192s-key-null-parameters', 'slh-dsa-sha2-192s-key-null-parameters');

// ERS (RFC 4998): one SHA-256 chain whose first timestamp is ML-DSA-87 and whose renewal is SLH-DSA, and a chain
// of one SLH-DSA timestamp.
const record = chain => seq(integer(1), seq(algorithm(OID.sha256)), seq(seq(...chain.map(der => seq(der)))));
const first = token(tsas['ml-dsa-87'], {number: number++});
const renewal = token(tsas['slh-dsa-shake-256s'], {number: number++, at: '2026-12-10T00:00:00Z', subject: first});
const single = token(tsas['slh-dsa-sha2-192s'], {number: number++});
const ers = {'ml-dsa-then-slh-dsa': record([first, renewal]), 'slh-dsa-only': record([single])};

// JAdES archive timestamps: the SHA-512 archive corpus item with one ML-DSA-87 arcTst, its arcTst replaced by an
// SLH-DSA one, and the same item with an SLH-DSA arcTst after its ML-DSA one.
const archive = load('raw-archive-sha512.json');
const base = JSON.parse(archive.jades.jws['jades-arctst-sha512-first'].json);
const iso = seconds => new Date(seconds * 1000).toISOString();
const arcTst = (jws, tsa, seconds) => {
  const items = jws.header.etsiU;
  const coveredBytes = Buffer.from(`${jws.payload}.${jws.protected}.${jws.signature}.` + items.join(''), 'ascii');
  const der = token(tsas[tsa], {number: number++, at: iso(seconds), subject: coveredBytes, imprint: 'sha512'});
  const element = Buffer.from(JSON.stringify({arcTst: {tstTokens: [{val: der.toString('base64')}]}}), 'utf8').toString('base64url');
  return {...jws, header: {etsiU: [...items, element]}};
};
const withoutArchive = {...base, header: {etsiU: base.header.etsiU.slice(0, -1)}};
const jades = {
  'slh-dsa-arctst-first': arcTst(withoutArchive, 'slh-dsa-sha2-192s', archive.jades.archiveTimes.first),
  'slh-dsa-arctst-after-ml-dsa': arcTst(base, 'slh-dsa-shake-256s', archive.jades.archiveTimes.second)
};

const policy = tsa => ({issuerSha256: sha256hex(caDer), tsaSha256: sha256hex(tsas[tsa].der), policyOid: OID.policy,
  maxAccuracyMicros: 2000000});
const corpus = {
  format: 'original-timestamp-slh-dsa-corpus-v1',
  description: 'RFC 3161 tokens signed with SLH-DSA (FIPS 205; RFC 9814 pure mode with the empty context and signed ' +
    'attributes) by TSAs that an ML-DSA-87 TSA CA certifies (RFC 9909 public keys), with an ML-DSA-87 TSA for the first ' +
    'timestamp of a renewal chain, ERS records (RFC 4998) and JAdES archive timestamps over them. The test keys were ' +
    'generated in memory and discarded; the SHA-256 of each public key is recorded here. Policies omit the SLH-DSA ' +
    'selection; the cases add it.',
  covered: item(covered),
  issuer: item(caDer),
  tsas: Object.fromEntries(Object.values(tsas).map(t => [t.id, {...item(t.der), type: t.type,
    publicKeySha256: sha256hex(spkiOf(t.keys.publicKey))}])),
  policies: Object.fromEntries(Object.keys(tsas).map(id => [id, policy(id)])),
  tokens: Object.fromEntries(Object.entries(tokens).map(([id, t]) => [id, {tsa: t.tsa, ...item(t.der)}])),
  responses: Object.fromEntries(['slh-dsa-sha2-192s', 'slh-dsa-shake-256s'].map(id =>
    [id, {tsa: id, ...item(response(tokens[id].der))}])),
  ers: {records: Object.fromEntries(Object.entries(ers).map(([id, der]) => [id, item(der)])),
    tsas: {'ml-dsa-then-slh-dsa': ['ml-dsa-87', 'slh-dsa-shake-256s'], 'slh-dsa-only': ['slh-dsa-sha2-192s']}},
  jades: {base: 'raw-archive-sha512.json#jades-arctst-sha512-first', archiveTsa: archive.archiveTsa,
    jws: Object.fromEntries(Object.entries(jades).map(([id, jws]) => {
      const json = JSON.stringify(jws);
      return [id, {bytes: Buffer.byteLength(json), sha256: sha256hex(Buffer.from(json, 'utf8')), json}];
    })),
    tsas: {'slh-dsa-arctst-first': 'slh-dsa-sha2-192s', 'slh-dsa-arctst-after-ml-dsa': 'slh-dsa-shake-256s'}}
};
writeFileSync(new URL('vectors/raw-timestamp-slh-dsa.json', root), JSON.stringify(corpus, null, 1) + '\n');
const sizes = Object.entries(tokens).filter(([id]) => Object.hasOwn(SETS, id)).map(([id, t]) => `${id} ${t.der.length}`);
console.log(Object.keys(tokens).length, 'tokens;', sizes.join('; '));
