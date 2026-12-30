// Strict, bounded DER primitives for the raw-status reference subset.
// Every signed object is checked against its original bytes; this is not a
// general ASN.1 or PKIX implementation.
import {createHash} from 'node:crypto';

export class DerError extends Error {
  constructor(code) { super(code); this.code = code; }
}

const bad = code => { throw new DerError(code); };

// The length octets at a position: where the content starts and ends.
function extent(bytes, at, limit) {
  if (at >= limit) bad('DER_MALFORMED');
  let length = bytes[at++];
  if (length & 0x80) {
    const count = length & 0x7f;
    if (!count || count > 4 || at + count > limit || bytes[at] === 0)
      bad('DER_MALFORMED');
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + bytes[at++];
    if (length < 128) bad('DER_MALFORMED');
  }
  const end = at + length;
  if (!Number.isSafeInteger(end) || end > limit) bad('DER_MALFORMED');
  return {valueStart: at, end};
}

export function node(bytes, start = 0, limit = bytes.length) {
  if (!Buffer.isBuffer(bytes) || start < 0 || start >= limit || limit > bytes.length)
    bad('DER_MALFORMED');
  const tag = bytes[start];
  if ((tag & 0x1f) === 0x1f) bad('DER_UNSUPPORTED');
  return {bytes, tag, start, ...extent(bytes, start + 1, limit)};
}

export function one(bytes, tag) {
  const value = node(bytes);
  if (value.end !== bytes.length) bad('DER_MALFORMED');
  return expect(value, tag);
}

export function expect(value, tag) {
  if (!value || value.tag !== tag) bad('DER_MALFORMED');
  return value;
}

export const raw = value => value.bytes.subarray(value.start, value.end);
export const content = value => value.bytes.subarray(value.valueStart, value.end);

export function children(value) {
  if (!(value.tag & 0x20)) bad('DER_MALFORMED');
  const result = [];
  for (let at = value.valueStart; at < value.end;) {
    const child = node(value.bytes, at, value.end);
    result.push(child);
    at = child.end;
  }
  return result;
}

// As children, but a tag written in several octets (X.690 section 8.1.2.4, for a number of 31 or above), whatever number it has, is
// returned with its first octet as its tag, for a caller that has a closed list of tags.
export function childrenOfAnyTag(value) {
  if (!(value.tag & 0x20)) bad('DER_MALFORMED');
  const {bytes} = value, result = [];
  for (let start = value.valueStart; start < value.end;) {
    let at = start;
    if ((bytes[start] & 0x1f) === 0x1f) do at++; while (at < value.end && bytes[at] & 0x80);
    const child = {bytes, tag: bytes[start], start, ...extent(bytes, at + 1, value.end)};
    result.push(child);
    start = child.end;
  }
  return result;
}

export function exactChildren(value, count) {
  const list = children(value);
  if (list.length !== count) bad('DER_MALFORMED');
  return list;
}

export function positiveInteger(value) {
  expect(value, 0x02);
  const bits = content(value);
  if (!bits.length || (bits.length === 1 && bits[0] === 0) || bits[0] & 0x80 ||
      (bits.length > 1 && bits[0] === 0 && !(bits[1] & 0x80))) bad('DER_MALFORMED');
  return bits[0] === 0 ? bits.subarray(1).toString('hex') : bits.toString('hex');
}

export function smallInteger(value, tag = 0x02) {
  expect(value, tag);
  const bits = content(value);
  if (bits.length !== 1 || bits[0] > 127) bad('DER_UNSUPPORTED');
  return bits[0];
}

// The number in the seven low bits of each octet, the first the highest: the bits are gathered into octets and converted once.
function base128(octets) {
  if (octets.length <= 7) return BigInt(octets.reduce((n, octet) => n * 128 + (octet & 0x7f), 0));
  const packed = Buffer.alloc(Math.ceil(octets.length * 7 / 8));
  let at = packed.length, bits = 0, count = 0;
  for (let i = octets.length - 1; i >= 0; i--) {
    bits |= (octets[i] & 0x7f) << count;
    count += 7;
    if (count >= 8) { packed[--at] = bits & 0xff; bits >>= 8; count -= 8; }
  }
  if (count) packed[--at] = bits;
  return BigInt(`0x${packed.toString('hex')}`);
}

// An arc of more than 256 bits is written in hexadecimal: RFC 5280 appendix B sets no maximum size, no algorithm or extension that is read
// here has such an arc, and an arc of a trust anchor identifier of 32 octets has at most 224 bits.
const arcText = arc => arc >> 256n ? `0x${arc.toString(16)}` : String(arc);

export function oid(value) {
  expect(value, 0x06);
  const bits = content(value);
  if (!bits.length) bad('DER_MALFORMED');
  const arcs = [];
  let start = 0;
  for (let i = 0; i < bits.length; i++) {
    if (i === start && bits[i] === 0x80) bad('DER_MALFORMED');
    if (!(bits[i] & 0x80)) { arcs.push(base128(bits.subarray(start, i + 1))); start = i + 1; }
  }
  if (start !== bits.length) bad('DER_MALFORMED');
  const first = arcs.shift();
  const firstArc = first < 40n ? 0n : first < 80n ? 1n : 2n;
  return [firstArc, first - firstArc * 40n, ...arcs].map(arcText).join('.');
}

// The least and the greatest number of a list of any length, Infinity and -Infinity for an empty one.
export const least = list => list.reduce((a, b) => Math.min(a, b), Infinity);
export const greatest = list => list.reduce((a, b) => Math.max(a, b), -Infinity);

// A key that equal strings share and no others: a short string itself, a long one by its SHA-256 hash. A list may name one long string
// many times, and the platform's own hash of a long string is that of its length.
export const textKey = text => text.length < 1024 ? `short ${text}` : `long ${createHash('sha256').update(text, 'utf16le').digest('hex')}`;
// The same for byte strings, made once for each object.
export function byteKeys() {
  const keys = new Map();
  return bytes => {
    if (!keys.has(bytes)) keys.set(bytes, bytes.length < 1024 ? `short ${bytes.toString('latin1')}` : `long ${createHash('sha256').update(bytes).digest('hex')}`);
    return keys.get(bytes);
  };
}
// Whether two of these byte strings are equal.
export function hasRepeat(list) {
  const key = byteKeys(), seen = new Set();
  return list.some(bytes => seen.size === seen.add(key(bytes)).size);
}

export function bitString(value) {
  expect(value, 0x03);
  const bits = content(value);
  if (!bits.length || bits[0] > 7 ||
      (bits.length === 1 && bits[0] !== 0) ||
      (bits.length > 1 && (bits.at(-1) & ((1 << bits[0]) - 1)))) bad('DER_MALFORMED');
  return {unused: bits[0], bytes: bits.subarray(1)};
}

// The content octets of a DER time or IA5String read as text. Every octet of these types is at most 0x7f (X.680 (02/2021)
// sections 41 and 46 to 47, X.690 (02/2021) sections 11.7 and 11.8), so a content octet above 0x7f is refused (code, default
// DER_MALFORMED) before the text is read or matched; a decoding that clears bit 7 would read it as another character. A
// legal octet in a form a caller does not support keeps that caller's own code. A name constraints comparison that holds a fault marks such an octet itself
// (pinned-constraints.mjs checkSevenBit).
export const SEVEN_BIT = 'seven-bit';
export function sevenBit(bytes, code = 'DER_MALFORMED') {
  for (const byte of bytes) if (byte > 0x7f) { const error = new DerError(code); error.form = SEVEN_BIT; throw error; }
  return bytes.toString('latin1');
}
// Whether a DerError comes from sevenBit.
export const sevenBitFault = error => error instanceof DerError && error.form === SEVEN_BIT;

export function encodedTime(value) {
  if (![0x17, 0x18].includes(value.tag)) bad('DER_MALFORMED');
  return timeText(value.tag, sevenBit(content(value)));
}

// A time whose seven-bit fault the caller holds back (profile section P1.2.20): {time, fault}. A time of seven-bit octets
// is read by encodedTime and has no fault. One with an octet above 0x7f is read as it was read before the check, with bit 7
// of each octet cleared, and its fault is 'DER_MALFORMED'; when even that reading fails it cannot be read and is
// DER_MALFORMED at once. A tag other than UTCTime or GeneralizedTime is DER_MALFORMED as in encodedTime.
export function heldTime(value) {
  if (![0x17, 0x18].includes(value.tag)) bad('DER_MALFORMED');
  try { return {time: encodedTime(value), fault: null}; }
  catch (error) { if (!sevenBitFault(error)) throw error; }
  try { return {time: timeText(value.tag, content(value).toString('ascii')), fault: 'DER_MALFORMED'}; }
  catch (error) { if (error instanceof DerError) bad('DER_MALFORMED'); throw error; }
}

function timeText(tag, text) {
  let year, month, day, hour, minute, second;
  const value = {tag};
  if (value.tag === 0x18) {
    if (!/^\d{14}Z$/.test(text)) bad('DER_UNSUPPORTED');
    year = Number(text.slice(0, 4));
    [month, day, hour, minute, second] = [4, 6, 8, 10, 12].map(i => Number(text.slice(i, i + 2)));
  } else {
    if (!/^\d{12}Z$/.test(text)) bad('DER_UNSUPPORTED');
    const yy = Number(text.slice(0, 2));
    year = yy >= 50 ? 1900 + yy : 2000 + yy;
    [month, day, hour, minute, second] = [2, 4, 6, 8, 10].map(i => Number(text.slice(i, i + 2)));
  }
  const ms = Date.UTC(year, month - 1, day, hour, minute, second);
  const date = new Date(ms);
  if (date.getUTCFullYear() !== year || date.getUTCMonth() + 1 !== month ||
      date.getUTCDate() !== day || date.getUTCHours() !== hour ||
      date.getUTCMinutes() !== minute || date.getUTCSeconds() !== second)
    bad('DER_MALFORMED');
  return Math.floor(ms / 1000);
}

export function extensions(value) {
  expect(value, 0x30);
  const result = new Map();
  const entries = children(value);
  if (!entries.length) bad('DER_MALFORMED');
  for (const entry of entries) {
    const fields = children(expect(entry, 0x30));
    if (fields.length < 2 || fields.length > 3) bad('DER_MALFORMED');
    const id = oid(fields[0]);
    let index = 1, critical = false;
    if (fields[index].tag === 0x01) {
      const boolean = content(fields[index++]);
      if (boolean.length !== 1 || boolean[0] !== 0xff) bad('DER_MALFORMED');
      critical = true;
    }
    if (index !== fields.length - 1 || result.has(id)) bad('DER_MALFORMED');
    result.set(id, {critical, value: content(expect(fields[index], 0x04))});
  }
  return result;
}
