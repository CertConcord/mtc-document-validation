// DER envelope variants used by the synthetic record corpora.
import {children, content, one, raw} from '../reference/der.mjs';

export function recordEnvelope(bytes, shape) {
  if (shape === 'indefinite') return Buffer.concat([Buffer.from([0x30, 0x80]), content(one(bytes, 0x30)), Buffer.from([0, 0])]);
  if (shape === 'trailing') return Buffer.concat([bytes, Buffer.from([0])]);
  const match = /^(?:length|basic-length)-(\d+)$/.exec(shape ?? '');
  if (!match && shape !== 'oversize') return bytes;
  const value = content(one(bytes, 0x30));
  const count = match ? Number(match[1]) : 7;
  const length = Buffer.alloc(count);
  const n = value.length + (shape === 'oversize' ? 1 : 0);
  length.writeUIntBE(n, count - 4, 4);
  return Buffer.concat([Buffer.from([0x30, 128 + count]), length, value]);
}

// The outer fields of an OCSPResponse with one of them changed.
export function responseForm(shape, tlv, type, basic) {
  const status = shape === 'status-octets' ? Buffer.from('0a020000', 'hex') : Buffer.from('0a0100', 'hex');
  const none = Buffer.from('0500', 'hex'), more = at => shape === at ? [none] : [];
  const octets = stringForm(0x04, basic, shape, tlv);
  if (shape === 'response-bytes-overrun')
    return tlv(0x30, status, tlv(0xa0, tlv(0x30, type, octets.subarray(0, -1)), octets.subarray(-1)));
  return tlv(0x30, status, tlv(0xa0, tlv(0x30, type, octets, ...more('bytes-field')), ...more('explicit-field')), ...more('response-field'));
}

export function stringForm(tag, bytes, shape, tlv, unused = 0) {
  const primitive = (part, count = 0) => tag === 0x03 ? tlv(tag, Buffer.from([count]), part) : tlv(tag, part);
  const prefix = tag === 0x03 ? 'bit-' : 'octet-';
  if (!shape?.startsWith(prefix)) return primitive(bytes, unused);
  const mode = shape.slice(prefix.length), middle = bytes.length >> 1;
  const wrongPart = () => tag === 0x03 ? tlv(0x04, Buffer.from([0]), bytes.subarray(0, middle)) : tlv(0x40, bytes.subarray(0, middle));
  const first = mode === 'wrong-tag' ? wrongPart() :
    primitive(mode === 'empty-part' ? bytes : bytes.subarray(0, middle), mode === 'early-unused' ? 1 : 0);
  const last = mode === 'empty-part' ? tlv(tag) : primitive(bytes.subarray(middle), mode === 'last-unused' ? 1 : 0);
  const constructed = tag | 0x20;
  const indefinite = (...parts) => Buffer.concat([Buffer.from([constructed, 0x80]), ...parts, Buffer.alloc(2)]);
  if (mode === 'indefinite') return indefinite(tlv(constructed, first), indefinite(last));
  if (mode === 'part-overrun') return tlv(constructed, tlv(constructed, first.subarray(0, -1)), first.subarray(-1), last);
  return tlv(constructed, tlv(constructed, first), last);
}

export function certsForm(certs, shape, tlv) {
  const list = (...items) => tlv(0x30, ...items);
  const field = (...items) => tlv(0xa0, ...items);
  if (shape === 'certs-empty') return field();
  if (shape === 'certs-unreadable') return field(Buffer.from('3010', 'hex'));
  if (shape === 'certs-wrong-tag') return field(list(tlv(0x05), ...certs));
  if (shape === 'certs-wrong-list') return field(tlv(0x31, ...certs));
  if (shape === 'certs-prefix') return field(list(...certs, Buffer.from([0x30])));
  if (shape === 'certs-two-lists') return field(list(), list(...certs));
  if (certs.length) return field(list(...certs,
    ...(shape === 'certs-trailing' ? [Buffer.from([0])] : shape === 'certs-field' ? [tlv(0x05)] : [])));
}

export function ecdsaForm(signature, shape, tlv) {
  if (shape === 'ecdsa-length') return recordEnvelope(signature, 'length-5');
  if (shape === 'ecdsa-trailing') return recordEnvelope(signature, 'trailing');
  if (shape === 'ecdsa-padded') {
    const [r, s] = children(one(signature, 0x30));
    return tlv(0x30, tlv(2, Buffer.alloc(130), content(r)), raw(s));
  }
  if (shape === 'ecdsa-third') {
    const [r, s] = children(one(signature, 0x30));
    return tlv(0x30, raw(r), raw(s), tlv(2, Buffer.from([1])));
  }
  return signature;
}
