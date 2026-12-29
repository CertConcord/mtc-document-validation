import {createHash, createPublicKey, verify, constants} from 'node:crypto';
import {DerError, bitString, children, content, expect, one, oid, raw} from './der.mjs';

const bad = code => { throw new DerError(code); };

// Composite ML-DSA (RFC 10073) for signatures on certificates and CRLs. A composite key is the ML-DSA public key
// followed by the traditional public key, and a composite signature the ML-DSA signature followed by the
// traditional signature (RFC 10073 section 4). Both components sign M' = Prefix || Label || len(ctx) || ctx || PH(M),
// with the empty ctx in X.509; the ML-DSA component uses the Label as its context (section 3). The signature is
// valid only when both components verify (section 3.3). A component key or signature is never used alone.
export const COMPOSITE_ARC = '1.3.6.1.5.5.7.6';
const PREFIX = Buffer.from('CompositeAlgorithmSignatures2025', 'ascii');
const ML_DSA = {
  44: {oid: '2.16.840.1.101.3.4.3.17', keyLength: 1312, signatureLength: 2420},
  65: {oid: '2.16.840.1.101.3.4.3.18', keyLength: 1952, signatureLength: 3309},
  87: {oid: '2.16.840.1.101.3.4.3.19', keyLength: 2592, signatureLength: 4627},
};
const pss = bits => bits === 4096 ? {digest: 'sha384', saltLength: 48} : {digest: 'sha256', saltLength: 32};
// RFC 10073 section 6. The traditional component of a supported combination is one the reference already verifies;
// its name is the classical algorithm of the deadline table, recorded for the result only. Ed448 and the brainpool
// curves are listed so that they are recognised and refused as unsupported.
const TABLE = [
  [37, 44, 'RSA2048-PSS-SHA256', 'sha256', {kind: 'rsa', bits: 2048, ...pss(2048)}],
  [38, 44, 'RSA2048-PKCS15-SHA256', 'sha256', {kind: 'rsa', bits: 2048, digest: 'sha256'}],
  [39, 44, 'Ed25519-SHA512', 'sha512', {kind: 'ed25519'}],
  [40, 44, 'ECDSA-P256-SHA256', 'sha256', {kind: 'ec', curve: 'P-256', digest: 'sha256'}],
  [41, 65, 'RSA3072-PSS-SHA512', 'sha512', {kind: 'rsa', bits: 3072, ...pss(3072)}],
  [42, 65, 'RSA3072-PKCS15-SHA512', 'sha512', {kind: 'rsa', bits: 3072, digest: 'sha256'}],
  [43, 65, 'RSA4096-PSS-SHA512', 'sha512', {kind: 'rsa', bits: 4096, ...pss(4096)}],
  [44, 65, 'RSA4096-PKCS15-SHA512', 'sha512', {kind: 'rsa', bits: 4096, digest: 'sha384'}],
  [45, 65, 'ECDSA-P256-SHA512', 'sha512', {kind: 'ec', curve: 'P-256', digest: 'sha256'}],
  [46, 65, 'ECDSA-P384-SHA512', 'sha512', {kind: 'ec', curve: 'P-384', digest: 'sha384'}],
  [47, 65, 'ECDSA-brainpoolP256r1-SHA512', 'sha512', null],
  [48, 65, 'Ed25519-SHA512', 'sha512', {kind: 'ed25519'}],
  [49, 87, 'ECDSA-P384-SHA512', 'sha512', {kind: 'ec', curve: 'P-384', digest: 'sha384'}],
  [50, 87, 'ECDSA-brainpoolP384r1-SHA512', 'sha512', null],
  [51, 87, 'Ed448-SHAKE256', 'shake256', null],
  [52, 87, 'RSA3072-PSS-SHA512', 'sha512', {kind: 'rsa', bits: 3072, ...pss(3072)}],
  [53, 87, 'RSA4096-PSS-SHA512', 'sha512', {kind: 'rsa', bits: 4096, ...pss(4096)}],
  [54, 87, 'ECDSA-P521-SHA512', 'sha512', {kind: 'ec', curve: 'P-521', digest: 'sha512'}],
];
// The Label of a composite algorithm is its name without id-, except for the brainpool combinations (section 6).
const LABELS = {47: 'COMPSIG-MLDSA65-ECDSA-BP256-SHA512', 50: 'COMPSIG-MLDSA87-ECDSA-BP384-SHA512'};
const CLASSICAL = {ed25519: 'ed25519', rsa: 'rsa', 'P-256': 'ecdsa-p256', 'P-384': 'ecdsa-p384', 'P-521': 'ecdsa-p521'};
const POINT = {'P-256': 32, 'P-384': 48, 'P-521': 66};
// The AlgorithmIdentifier SEQUENCE { OID 1.3.6.1.5.5.7.6.<arc> } without parameters.
const identifier = arc => Buffer.from(`300a06082b060105050706${arc.toString(16).padStart(2, '0')}`, 'hex');
export const COMPOSITE_ALGORITHMS = Object.freeze(Object.fromEntries(TABLE.map(([arc, level, rest, preHash, traditional]) => {
  const name = `MLDSA${level}-${rest}`;
  return [`${COMPOSITE_ARC}.${arc}`, Object.freeze({name: `id-${name}`, oid: `${COMPOSITE_ARC}.${arc}`,
    label: LABELS[arc] ?? `COMPSIG-${name}`, mlDsa: `ml-dsa-${level}`, preHash, supported: traditional !== null,
    classicalComponent: traditional ? CLASSICAL[traditional.kind === 'ec' ? traditional.curve : traditional.kind] : null,
    identifierHex: identifier(arc).toString('hex'), traditional: traditional && Object.freeze(traditional)})];
})));

const algorithmOid = node => {
  try { const [first] = children(node); return first?.tag === 0x06 ? oid(first) : null; } catch { return null; }
};
// The composite algorithm an AlgorithmIdentifier names, or null when it names none. An identifier in the composite
// arc that RFC 10073 does not define is unsupported, as is a prototype OID outside the arc (it is not recognised).
export function compositeAlgorithm(node) {
  const id = algorithmOid(node);
  if (id === null || !id.startsWith(`${COMPOSITE_ARC}.`)) return null;
  return COMPOSITE_ALGORITHMS[id] ?? {name: id, oid: id, supported: false};
}
// RFC 10073 section 6: the identifiers have no parameters. Any other encoding of one is malformed.
export const exactCompositeIdentifier = (node, algorithm) =>
  algorithm.identifierHex !== undefined && raw(node).equals(Buffer.from(algorithm.identifierHex, 'hex'));

const strictInteger = value => {
  const v = content(expect(value, 0x02));
  if (!v.length || v[0] & 0x80 || (v.length > 1 && v[0] === 0 && !(v[1] & 0x80))) bad('CERT_MALFORMED');
  return v;
};
const spki = (algorithmHex, key) => {
  const der = (tag, body) => {
    const n = body.length;
    const length = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff];
    return Buffer.concat([Buffer.from([tag, ...length]), body]);
  };
  return der(0x30, Buffer.concat([Buffer.from(algorithmHex, 'hex'), der(0x03, Buffer.concat([Buffer.from([0]), key]))]));
};
const ML_IDENTIFIER = {
  'ml-dsa-44': '300b0609608648016503040311', 'ml-dsa-65': '300b0609608648016503040312', 'ml-dsa-87': '300b0609608648016503040313'};
const b64url = bytes => Buffer.from(bytes).toString('base64url');

// Decodes the composite key of a SubjectPublicKeyInfo (RFC 10073 sections 4.1 and 5.1). Returns null when the key is
// not in the composite arc. A combination that is not supported is thrown as the caller's unsupported code; a key of
// a supported combination that does not decode exactly is CERT_MALFORMED, or the DER code of its traditional part when that
// part cannot be read as DER.
export function compositePublicKey(spkiDer, unsupported) {
  const fields = children(one(spkiDer, 0x30));
  if (fields.length !== 2) bad('CERT_MALFORMED');
  const algorithm = compositeAlgorithm(fields[0]);
  if (algorithm === null) return null;
  if (!algorithm.supported) bad(unsupported);
  if (!exactCompositeIdentifier(fields[0], algorithm)) bad('CERT_MALFORMED');
  const bits = bitString(fields[1]);
  if (bits.unused !== 0) bad('CERT_MALFORMED');
  const key = Buffer.from(bits.bytes);
  const ml = ML_DSA[algorithm.mlDsa.slice(-2)];
  if (key.length <= ml.keyLength) bad('CERT_MALFORMED');
  const mlKeyBytes = key.subarray(0, ml.keyLength), tradBytes = key.subarray(ml.keyLength);
  const t = algorithm.traditional;
  let mlKey, tradKey, modulusLength;
  try {
    mlKey = createPublicKey({key: spki(ML_IDENTIFIER[algorithm.mlDsa], mlKeyBytes), format: 'der', type: 'spki'});
    if (t.kind === 'ed25519') {
      if (tradBytes.length !== 32) bad('CERT_MALFORMED');
      tradKey = createPublicKey({key: {kty: 'OKP', crv: 'Ed25519', x: b64url(tradBytes)}, format: 'jwk'});
    } else if (t.kind === 'ec') {
      const n = POINT[t.curve];
      if (tradBytes.length !== 1 + 2 * n || tradBytes[0] !== 0x04) bad('CERT_MALFORMED');
      tradKey = createPublicKey({key: {kty: 'EC', crv: t.curve, x: b64url(tradBytes.subarray(1, 1 + n)),
        y: b64url(tradBytes.subarray(1 + n))}, format: 'jwk'});
    } else {
      // RSAPublicKey (RFC 8017 appendix A.1.1), DER, consuming the rest exactly, with the modulus size of the combination.
      const rsa = children(one(tradBytes, 0x30));
      if (rsa.length !== 2) bad('CERT_MALFORMED');
      const modulus = strictInteger(rsa[0]), exponent = strictInteger(rsa[1]);
      // RFC 8017 section 3.1: the public exponent is odd, at least 3 and less than the modulus.
      const big = bytes => BigInt(`0x${Buffer.from(bytes).toString('hex') || '0'}`), e = big(exponent);
      if (e % 2n !== 1n || e < 3n || e >= big(modulus)) bad('CERT_MALFORMED');
      const significant = modulus[0] === 0 ? modulus.subarray(1) : modulus;
      if (significant.length * 8 - Math.clz32(significant[0]) + 24 !== t.bits) bad('CERT_MALFORMED');
      modulusLength = t.bits / 8;
      tradKey = createPublicKey({key: tradBytes, format: 'der', type: 'pkcs1'});
    }
  } catch (error) {
    if (error instanceof DerError) throw error;
    bad('CERT_MALFORMED');
  }
  if (mlKey.asymmetricKeyType !== algorithm.mlDsa) bad('CERT_MALFORMED');
  return Object.freeze({algorithm, mlKey, tradKey, modulusLength});
}

const strictEcdsa = signature => {
  const fields = children(one(signature, 0x30));
  if (fields.length !== 2) return false;
  for (const field of fields) {
    if (field.tag !== 0x02) return false;
    const v = content(field);
    if (!v.length || v[0] & 0x80 || (v.length > 1 && v[0] === 0 && !(v[1] & 0x80))) return false;
  }
  return true;
};
// The message representative M' with the empty ctx (RFC 10073 section 2.2).
export function compositeMessage(algorithm, data) {
  const ph = createHash(algorithm.preHash).update(data).digest();
  return Buffer.concat([PREFIX, Buffer.from(algorithm.label, 'ascii'), Buffer.from([0]), ph]);
}
// Composite-ML-DSA.Verify with the empty ctx. Component lengths are checked exactly: the ML-DSA signature has its
// fixed length and the traditional signature is exactly the rest. Returns false unless both components verify.
export function compositeVerify(key, data, signature) {
  const {algorithm, mlKey, tradKey, modulusLength} = key;
  const ml = ML_DSA[algorithm.mlDsa.slice(-2)];
  const value = Buffer.from(signature);
  if (value.length <= ml.signatureLength) return false;
  const mlSignature = value.subarray(0, ml.signatureLength), tradSignature = value.subarray(ml.signatureLength);
  const t = algorithm.traditional;
  try {
    if (t.kind === 'ed25519' && tradSignature.length !== 64) return false;
    if (t.kind === 'ec' && !strictEcdsa(tradSignature)) return false;
    if (t.kind === 'rsa' && tradSignature.length !== modulusLength) return false;
  } catch (error) {
    if (error instanceof DerError) return false;
    throw error;
  }
  const message = compositeMessage(algorithm, data);
  if (!verify(null, message, {key: mlKey, context: Buffer.from(algorithm.label, 'ascii')}, mlSignature)) return false;
  if (t.kind === 'ed25519') return verify(null, message, tradKey, tradSignature);
  if (t.kind === 'ec') return verify(t.digest, message, tradKey, tradSignature);
  return verify(t.digest, message, t.saltLength === undefined ? tradKey :
    {key: tradKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: t.saltLength}, tradSignature);
}

// RFC 10073 section 5.2: when keyUsage is present in a certificate with a composite key, it sets at least one of
// digitalSignature, nonRepudiation, keyCertSign and cRLSign, and none of keyEncipherment, dataEncipherment,
// keyAgreement, encipherOnly and decipherOnly.
export function compositeKeyUsageAllowed(bits) {
  const at = i => !!((bits[i >> 3] ?? 0) & (0x80 >> (i & 7)));
  return [0, 1, 5, 6].some(at) && ![2, 3, 4, 7, 8].some(at);
}
