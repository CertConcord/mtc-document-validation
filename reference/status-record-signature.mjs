import {constants, verify} from 'node:crypto';
import {certificatePublicKey, compositeCertificateKey, slhDsaKeySet, strictEcdsaSignature} from './cert-der.mjs';
import {compositeVerify} from './composite-mldsa.mjs';
import {DerError, children, content, expect, oid, positiveInteger, smallInteger} from './der.mjs';

const rsa = '1.2.840.113549.1.1.';
const ec = '1.2.840.10045.4.';
const nist = '2.16.840.1.101.3.4.';
const pkcs1 = new Map([[4, 'md5'], [5, 'sha1'], [11, 'sha256'], [12, 'sha384'], [13, 'sha512'],
  [14, 'sha224'], [15, 'sha512-224'], [16, 'sha512-256']]);
const ecdsa = new Map([['1', 'sha1'], ['3.1', 'sha224'], ['3.2', 'sha256'], ['3.3', 'sha384'], ['3.4', 'sha512']]);
const sha = new Map([[1, 'sha256'], [2, 'sha384'], [3, 'sha512'], [4, 'sha224'], [5, 'sha512-224'],
  [6, 'sha512-256'], [7, 'sha3-224'], [8, 'sha3-256'], [9, 'sha3-384'], [10, 'sha3-512']]);
const OPEN = {answer: 'OPEN'};
const OTHER = {answer: 'OTHER'};
const bad = () => { throw new DerError('DER_MALFORMED'); };

function identifier(value) {
  const parts = children(expect(value, 0x30));
  if (parts.length < 1 || parts.length > 2) bad();
  return {id: oid(parts[0]), params: parts[1]};
}

// The last arc of an identifier below prefix, or NaN when more than one arc follows.
const lastArc = (id, prefix) => /^[0-9]+$/.test(id.slice(prefix.length)) ? Number(id.slice(prefix.length)) : NaN;

function algorithm(id) {
  if (id.startsWith(rsa)) {
    const suffix = lastArc(id, rsa);
    if (suffix === 10) return {kind: 'rsa', pss: true};
    if (pkcs1.has(suffix)) return {kind: 'rsa', digest: pkcs1.get(suffix)};
    if ([1, 2, 3].includes(suffix)) return {kind: 'rsa'};
  }
  if (id.startsWith(ec)) {
    const suffix = id.slice(ec.length);
    if (ecdsa.has(suffix)) return {kind: 'ec', digest: ecdsa.get(suffix)};
    if (suffix === '3') return {kind: 'ec'};
  }
  if (id.startsWith(nist + '3.')) {
    const suffix = lastArc(id, nist + '3.');
    if (suffix >= 1 && suffix <= 8) return {kind: 'dsa'};
    if (suffix >= 9 && suffix <= 16) return {kind: suffix <= 12 ? 'ec' : 'rsa', digest: sha.get(7 + ((suffix - 9) % 4))};
    if (suffix >= 17 && suffix <= 19) return {kind: ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'][suffix - 17], digest: null};
    if (suffix >= 32 && suffix <= 34) return {kind: ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'][suffix - 32]};
    if ((suffix >= 20 && suffix <= 31) || (suffix >= 35 && suffix <= 46)) return {kind: 'slh-dsa', parameter: suffix >= 35 ? suffix - 15 : suffix, prehash: suffix >= 35};
  }
  if (id === '1.3.101.112') return {kind: 'ed25519', digest: null};
  if (id === '1.3.101.113') return {kind: 'ed448', digest: null};
  if (id === '1.2.840.10040.4.3') return {kind: 'dsa'};
  return null;
}

const nullOrAbsent = params => params === undefined || (params.tag === 0x05 && content(params).length === 0);
function hashIdentifier(node) {
  const {id, params} = identifier(node);
  if (!nullOrAbsent(params)) return undefined;
  return id === '1.3.14.3.2.26' ? 'sha1' : id.startsWith(nist + '2.') ? sha.get(lastArc(id, nist + '2.')) : undefined;
}

function pssParameters(params) {
  if (!params) return null;
  let digest = 'sha1', mgf = 'sha1', saltLength = 20, previous = 0x9f;
  for (const field of children(expect(params, 0x30))) {
    if (field.tag <= previous || field.tag > 0xa3) return null;
    previous = field.tag;
    const inner = children(field);
    if (inner.length !== 1) return null;
    if (field.tag === 0xa0) digest = hashIdentifier(inner[0]);
    if (field.tag === 0xa1) {
      const mgfId = identifier(inner[0]);
      if (mgfId.id !== rsa + '8' || mgfId.params === undefined) return null;
      mgf = hashIdentifier(mgfId.params);
    }
    if (field.tag === 0xa2) {
      const n = content(expect(inner[0], 0x02)).equals(Buffer.from([0])) ? 0n : BigInt('0x' + positiveInteger(inner[0]));
      // The platform takes a salt length as a signed 32-bit integer.
      if (n > 0x7fffffffn) return null;
      saltLength = Number(n);
    }
    if (field.tag === 0xa3 && smallInteger(inner[0]) !== 1) return null;
  }
  return digest === undefined || digest !== mgf ? null : {digest, saltLength};
}

// Write the two integers again without redundant octets. Never change the value or sign of either.
function ecdsaOctets(signature) {
  try {
    strictEcdsaSignature(signature);
    return {signature, malformed: false};
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
  }
  const sequence = expect(envelope(signature), 0x30);
  const integers = envelopeFields(sequence, 2).fields.slice(0, 2);
  if (integers.length !== 2) bad();
  const fields = integers.map(integer => {
    const bytes = content(expect(integer, 0x02));
    if (!bytes.length || bytes[0] & 0x80) bad();
    let at = 0;
    while (at + 1 < bytes.length && bytes[at] === 0 && !(bytes[at + 1] & 0x80)) at++;
    const value = bytes.subarray(at);
    if (value.length > 127) bad();
    return Buffer.concat([Buffer.from([0x02, value.length]), value]);
  });
  const body = Buffer.concat(fields);
  const header = body.length < 128 ? [0x30, body.length] : [0x30, 0x81, body.length];
  const normalized = Buffer.concat([Buffer.from(header), body]);
  strictEcdsaSignature(normalized);
  return {signature: normalized, malformed: true};
}

// A signature check for attribution only. No signature checked here is reported as evidence.
export function statusRecordSigner(parts, cert) {
  let id, params, described;
  try {
    ({id, params} = identifier(parts.algorithm));
    described = algorithm(id);
  } catch (error) {
    if (error instanceof DerError) return OPEN;
    throw error;
  }
  const bits = content(parts.signature);
  // An empty signature is no signature, whatever the algorithm says.
  if (bits.length < 2) return OTHER;
  let signature = bits.subarray(1), malformed = parts.malformed || bits[0] !== 0;
  const {bytes, start, next} = parts.signed;
  const signed = bytes.subarray(start, next);
  try {
    const composite = compositeCertificateKey(cert, 'CERT_MALFORMED');
    if (composite) {
      if (composite.algorithm.oid !== id) return described ? OTHER : OPEN;
      if (params !== undefined) return OPEN;
      return compositeVerify(composite, signed, signature) ? {answer: 'SIGNED', malformed} : OTHER;
    }
    if (!described) return OPEN;
    const slh = slhDsaKeySet(cert);
    if (described.kind === 'slh-dsa' && !slh && cert.keyFault) return OPEN;
    if (slh && described.kind !== 'slh-dsa') return OTHER;
    if (slh) {
      const own = algorithm(identifier(expect(envelope(slh.identifier), 0x30)).id);
      if (described.parameter !== own?.parameter) return OTHER;
      if (described.prehash || params !== undefined) return OPEN;
    }
    const key = certificatePublicKey(cert);
    const type = key.asymmetricKeyType;
    const kind = type === 'rsa-pss' ? 'rsa' : type.startsWith('slh-dsa') ? 'slh-dsa' : type;
    if (kind !== described.kind || (type === 'rsa-pss' && !described.pss)) return OTHER;
    let digest = described.digest, verifier = key;
    if (kind === 'slh-dsa') {
      if (!slh) return OPEN;
      digest = null;
    } else if (described.pss) {
      const parsed = pssParameters(params);
      if (!parsed) return OPEN;
      digest = parsed.digest;
      verifier = {key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: parsed.saltLength};
    } else if (!nullOrAbsent(params)) return OPEN;
    if (digest === undefined) return OPEN;
    if (kind === 'ec') {
      const normalized = ecdsaOctets(signature);
      signature = normalized.signature;
      malformed ||= normalized.malformed;
    }
    return verify(digest, signed, verifier, signature) ? {answer: 'SIGNED', malformed} : OTHER;
  } catch (error) {
    if (error instanceof DerError && described?.kind === 'ec' && error.code === 'DER_MALFORMED') return OTHER;
    // Unsupported keys, parameter sets or digests do not establish who signed.
    return OPEN;
  }
}

// The octets from start to the end of an indefinite length: values are skipped, and only headers are read.
function indefiniteEnd(bytes, start, limit) {
  let at = start;
  for (let depth = 1; ;) {
    if (at + 2 > limit) bad();
    if (bytes[at] === 0 && bytes[at + 1] === 0) {
      if (--depth === 0) return at;
      at += 2;
    } else {
      const field = envelopeHeader(bytes, at, limit);
      if (field.end === null) depth++;
      at = field.end ?? field.valueStart;
    }
  }
}

// Read one header without walking the value. An indefinite value ends at its matching end-of-contents.
function envelopeHeader(bytes, start, limit) {
  if (start + 2 > limit || (bytes[start] & 0x1f) === 0x1f) bad();
  let valueStart = start + 2, length = bytes[start + 1], nonminimal = false;
  if (length === 0x80 && bytes[start] & 0x20) {
    return {bytes, tag: bytes[start], start, valueStart, end: null, nonminimal: true};
  }
  if (length & 0x80) {
    const count = length & 0x7f;
    if (!count || valueStart + count > limit) bad();
    const first = bytes[valueStart];
    length = 0;
    for (const octet of bytes.subarray(valueStart, valueStart + count)) {
      length = length * 256 + octet;
      if (length > limit) bad();
    }
    nonminimal = first === 0 || length < 128;
    valueStart += count;
  }
  if (length > limit - valueStart) bad();
  return {bytes, tag: bytes[start], start, valueStart, end: valueStart + length, nonminimal};
}

// end excludes the end-of-contents for content(); next includes it for signature verification.
function envelope(bytes, start = 0, limit = bytes.length) {
  const field = envelopeHeader(bytes, start, limit);
  if (field.end !== null) return {...field, next: field.end};
  const end = indefiniteEnd(bytes, field.valueStart, limit);
  return {...field, end, next: end + 2};
}

// Walk each string component once. A frame holds the closest definite boundary and whether an EOC is due.
function stringOctets(node, tag) {
  if (node.tag === tag) return content(node);
  if (node.tag !== (tag | 0x20)) bad();
  const {bytes} = node, chunks = [];
  const frames = [{limit: node.end, indefinite: false}];
  let at = node.valueStart, unused = 0;
  while (frames.length) {
    const {limit, indefinite} = frames.at(-1);
    if (!indefinite && at === limit) {
      frames.pop();
    } else if (indefinite && at + 2 <= limit && bytes[at] === 0 && bytes[at + 1] === 0) {
      frames.pop();
      at += 2;
    } else {
      if (unused !== 0) bad();
      const part = envelopeHeader(bytes, at, limit);
      if (part.tag === (tag | 0x20)) {
        frames.push({limit: part.end ?? limit, indefinite: part.end === null});
        at = part.valueStart;
      } else {
        const value = content(expect(part, tag));
        if (tag === 0x03) {
          if (!value.length) bad();
          unused = value[0];
          chunks.push(value.subarray(1));
        } else chunks.push(value);
        at = part.end;
      }
    }
  }
  if (tag === 0x03) chunks.unshift(Buffer.from([unused]));
  return Buffer.concat(chunks);
}

// The fields of node, of which needed must be readable. malformed: a length is not minimal, or what follows them cannot be read.
function envelopeFields(node, needed) {
  const fields = [];
  let malformed = false;
  for (let start = node.valueStart; start < node.end;) {
    try {
      fields.push(envelope(node.bytes, start, node.end));
    } catch (error) {
      if (!(error instanceof DerError) || fields.length < needed) throw error;
      malformed = true;
      break;
    }
    start = fields.at(-1).next;
  }
  if (fields.length < needed) bad();
  return {fields, malformed: malformed || fields.some(field => field.nonminimal)};
}

const tlv = (tag, ...parts) => {
  const value = Buffer.concat(parts), size = [];
  for (let n = value.length; n > 0; n = Math.floor(n / 256)) size.unshift(n & 255);
  return Buffer.concat([Buffer.from(value.length < 128 ? [tag, value.length] : [tag, 128 | size.length, ...size]), value]);
};

// The parts of a record whose outer form may have a fault (malformed), or null when it has no signed content and signature that can
// be read. content: a record with the same signed content in minimal form, for the questions about what it says; it has no signature.
export function statusRecordParts(kind, der) {
  try {
    const bytes = Buffer.from(der);
    let record = expect(envelope(bytes), 0x30), malformed = record.nonminimal || record.next !== bytes.length;
    const inside = (node, needed, most) => {
      const read = envelopeFields(node, needed);
      malformed ||= read.malformed || read.fields.length > most;
      return read.fields;
    };
    if (kind === 'OCSP') {
      const [status, wrapper] = inside(record, 2, 2);
      const value = content(expect(status, 0x0a));
      if (!value.length || value.some(octet => octet !== 0)) return null;
      malformed ||= value.length !== 1;
      const [type, octets] = inside(expect(inside(expect(wrapper, 0xa0), 1, 1)[0], 0x30), 2, 2);
      if (oid(type) !== '1.3.6.1.5.5.7.48.1.1') return null;
      const body = stringOctets(octets, 0x04);
      malformed ||= octets.tag !== 0x04;
      record = expect(envelope(body), 0x30);
      malformed ||= record.nonminimal || record.next !== body.length;
    }
    const fields = inside(record, 3, kind === 'CRL' ? 3 : 4);
    const [signed, signatureAlgorithm, encodedSignature] = fields;
    if (signed.tag !== 0x30) return null;
    const signature = encodedSignature.tag === 0x03 ? encodedSignature :
      envelope(tlv(0x03, stringOctets(encodedSignature, 0x03)));
    malformed ||= encodedSignature.tag !== 0x03;
    // The certificates that a response carries: what is no certificate in the list is passed over, and the form has a fault.
    const certificates = [];
    if (kind === 'OCSP') for (const field of fields.slice(3)) {
      if (field.tag !== 0xa0) continue;
      const lists = inside(field, 0, 1);
      malformed ||= lists.length === 0;
      for (const list of lists) {
        malformed ||= list.tag !== 0x30;
        if (!(list.tag & 0x20)) continue;
        for (const item of inside(list, 0, Infinity)) {
          if (item.tag === 0x30) certificates.push(item.bytes.subarray(item.start, item.next));
          else malformed = true;
        }
      }
    }
    const plain = tlv(0x30, tlv(0x30, content(signed)));
    return {signed, algorithm: signatureAlgorithm, signature, fields, certificates, malformed, content: kind === 'CRL' ? plain
      : tlv(0x30, tlv(0x0a, Buffer.from([0])), tlv(0xa0, tlv(0x30, tlv(0x05), tlv(0x04, plain))))};
  } catch (error) {
    if (error instanceof DerError) return null;
    throw error;
  }
}
