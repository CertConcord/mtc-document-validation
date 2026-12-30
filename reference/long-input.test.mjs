import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {certificate} from './cert-der.mjs';
import {parseCrl} from './crl-der.mjs';
import {byteKeys, greatest, hasRepeat, least, oid, one, textKey} from './der.mjs';
import {ocspAbout, parseOcsp} from './ocsp-der.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {compareDirectoryNames, prepareString} from './pinned-constraints.mjs';
import {relativeOid} from './raw-mtc-issuance.mjs';
import {assessRawTimestamp, assessRawTimestampToken} from './raw-timestamp.mjs';

// Long identifiers, names, numbers and object lists are read in time that grows with their length, with the results of short ones.
const LIMIT = 10_000, LONG = 400_000;
const cat = (...parts) => Buffer.concat(parts);
const length = n => n < 128 ? Buffer.from([n]) : (h => Buffer.from([0x80 | h.length / 2, ...Buffer.from(h, 'hex')]))((s => s.length % 2 ? `0${s}` : s)(n.toString(16)));
const tlv = (tag, ...parts) => { const value = cat(...parts); return cat(Buffer.from([tag]), length(value.length), value); };
const code = run => { try { run(); return null; } catch (error) { return error.code ?? `no code: ${error.name}`; } };
const timed = (run, expected) => { const start = performance.now(), result = run(); assert.ok(performance.now() - start < LIMIT, 'time'); assert.deepEqual(result, expected); };

// The definition of X.690 section 8.19 taken octet by octet, as an independent reading of the same content.
const slow = bits => {
  const arcs = [];
  let number = 0n, active = false;
  for (const octet of bits) {
    if (!active && octet === 0x80) return 'DER_MALFORMED';
    number = number * 128n + BigInt(octet & 0x7f);
    active = !!(octet & 0x80);
    if (!active) { arcs.push(number); number = 0n; }
  }
  if (active || !arcs.length) return 'DER_MALFORMED';
  const first = arcs[0] < 40n ? 0n : arcs[0] < 80n ? 1n : 2n;
  return [first, arcs[0] - first * 40n, ...arcs.slice(1)].map(n => n < 2n ** 256n ? n : `0x${n.toString(16)}`).join('.');
};
const read = bits => { try { return oid(one(tlv(6, bits), 6)); } catch (error) { return error.code; } };
const arc = value => { const out = [Number(value & 0x7fn)]; for (let v = value >> 7n; v; v >>= 7n) out.unshift(Number(v & 0x7fn) | 0x80); return Buffer.from(out); };

test('an identifier has the text its octets define', () => {
  const inputs = ['', '80', '8001', '2a80', '2a8001', 'ff', '2aff', '2a7f', '00', '27', '28', '4f', '50', '77', '7f', '8100', '8837'].map(h => Buffer.from(h, 'hex'));
  // First arcs on both sides of 40 and 80, and arcs of one to ten octets at the ends of each length.
  for (const n of [0n, 39n, 40n, 41n, 79n, 80n, 81n, 127n, 128n]) inputs.push(arc(n), cat(arc(n), arc(1n)));
  for (let octets = 1n; octets <= 10n; octets++) for (const n of [2n ** (7n * (octets - 1n)), 2n ** (7n * octets) - 1n]) inputs.push(arc(n), cat(Buffer.from([0x2a]), arc(n), arc(n)));
  // An arc of more than 256 bits is written in hexadecimal, also the second one, which stands 80 above its value.
  const top = 2n ** 256n;
  assert.equal(read(cat(Buffer.from([0x2a]), arc(top - 1n), arc(top), arc(top + 1n))), `1.2.${top - 1n}.0x1${'0'.repeat(64)}.0x1${'0'.repeat(63)}1`);
  assert.equal(read(arc(top + 79n)), `2.${top - 1n}`);
  assert.equal(read(arc(top + 80n)), `2.0x1${'0'.repeat(64)}`);
  for (let bits = 100n; bits <= 340n; bits += 4n) inputs.push(arc(2n ** bits - 1n), arc(2n ** bits), cat(Buffer.from([0x2a]), arc(2n ** bits - 1n), arc(2n ** bits)));
  let seed = 1;
  const next = n => { seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff; return (seed >>> 8) % n; };
  for (let i = 0; i < 20000; i++) inputs.push(Buffer.from(Array.from({length: next(24)}, () => next(3) ? 0x80 | next(128) : next(128))));
  let refused = 0;
  for (const bits of inputs) { const expected = slow(bits); if (expected === 'DER_MALFORMED') refused++; assert.equal(read(bits), expected, bits.toString('hex')); }
  assert.ok(refused > 1000 && refused < inputs.length - 1000);
});

// The records of the CRL content corpus with one identifier replaced.
const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-crl-content.json', import.meta.url)));
const der = id => Buffer.from(corpus.objects[id].derBase64, 'base64');
const nodes = bytes => {
  const out = [];
  for (let at = 0; at < bytes.length;) {
    const count = bytes[at + 1] & 0x80 ? bytes[at + 1] & 0x7f : 0, size = count ? bytes.readUIntBE(at + 2, count) : bytes[at + 1], start = at + 2 + count;
    out.push([bytes[at], bytes.subarray(start, start + size)]);
    at = start + size;
  }
  return out;
};
const replaced = (bytes, [at, ...path], identifier) => cat(...nodes(bytes).map(([tag, value], i, all) =>
  i !== (at < 0 ? all.length + at : at) ? tlv(tag, value) : path.length ? tlv(tag, replaced(value, path, identifier)) : (assert.equal(tag, 6), tlv(6, identifier))));
const target = certificate(der('clean-signer')), issuer = certificate(der('ca'));
const readers = {
  crl: bytes => parseCrl({recordDer: bytes, target, issuer, directMtcCa: true}),
  ocsp: bytes => parseOcsp({recordDer: bytes, target, issuer, responderDer: der('responder'), directMtcCa: true, mtcResponder: true}),
  statement: bytes => ocspAbout(bytes, target, issuer),
  certificate: bytes => certificate(bytes),
};
const places = [
  ['crl', 'record-content-plain', 'outside the signed part', [0, 1, 0]], ['crl', 'record-content-plain', 'inside the signed part', [0, 0, 1, 0]],
  ['ocsp', 'record-responder-good', 'outside the signed part', [0, 1, 0, 1, 0, 1, 0]], ['statement', 'record-responder-good', 'inside the signed part', [0, 1, 0, 1, 0, 0, 2, 0, 0, 0, 0]],
  ['certificate', 'tsa-ca-open', 'outside the signed part', [0, 1, 0]], ['certificate', 'tsa-ca-open', 'inside the signed part', [0, 0, -1, 0, 0, 0]],
];
const identifier = octets => cat(Buffer.from([0x2a]), Buffer.alloc(octets - 1, 0x81), Buffer.from([0x01]));
for (const [reader, id, where, path] of places) test(`a long identifier ${where} of a ${reader} gives the code of a short one`, () => {
  const short = code(() => readers[reader](replaced(der(id), path, identifier(3))));
  assert.doesNotMatch(short ?? '', /^no code/);
  timed(() => code(() => readers[reader](replaced(der(id), path, identifier(LONG)))), short);
});

// String is the only way to decimal text in oid; a count of the numbers above 256 bits that it is given takes the place of a clock.
test('no decimal text is made of an arc above 256 bits', () => {
  const original = globalThis.String; let large = 0;
  globalThis.String = new Proxy(original, {apply: (f, self, args) => { if (typeof args[0] === 'bigint' && args[0] >> 256n) large++; return Reflect.apply(f, self, args); }});
  try {
    const [reader, id, , path] = places[0];
    assert.equal(code(() => readers[reader](replaced(der(id), path, identifier(1000)))), 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED');
    assert.equal(large, 0);
  } finally { globalThis.String = original; }
});

// The policy identifier of a timestamp is an identifier text that a caller gives. It is written in decimal arcs; the hexadecimal form is
// no such text, and a request or a token with a long arc names another policy.
test('a timestamp policy identifier with a long arc is refused with a code', () => {
  const ess = JSON.parse(readFileSync(new URL('../vectors/raw-ess-sha384.json', import.meta.url)));
  const b64 = item => Buffer.from(item.base64, 'base64'), token = b64(Object.values(ess.tokens)[0]), policy = ess.timestampPolicy;
  const input = {coveredDer: b64(ess.covered), tsaDer: b64(ess.tsa), issuerDer: b64(ess.tsaIssuer)};
  const assess = more => { const r = assessRawTimestampToken({...input, tokenDer: token, policy, ...more}); return r.decision === 'SIGNED_CLAIM' ? r.decision : r.reasons[0]; };
  assert.equal(assess({}), 'SIGNED_CLAIM');
  const long = {...policy, policyOid: read(identifier(100))};
  assert.match(long.policyOid, /^1\.2\.0x[0-9a-f]+$/);
  assert.equal(code(() => assess({policy: long})), 'TIMESTAMP_INPUT');
  assert.equal(code(() => assessRawTimestamp({...input, responseDer: token, policy: long})), 'TIMESTAMP_INPUT');
  const sha256 = tlv(0x30, Buffer.from('0609608648016503040201', 'hex')), imprint = tlv(0x30, sha256, tlv(0x04, createHash('sha256').update(input.coveredDer).digest()));
  const request = octets => tlv(0x30, Buffer.from('020101', 'hex'), imprint, tlv(6, identifier(octets)));
  for (const octets of [3, 100]) assert.equal(assess({requestDer: request(octets)}), 'TIMESTAMP_REQUEST_POLICY_MISMATCH');
});

const name = (tag, value) => tlv(0x30, tlv(0x31, tlv(0x30, Buffer.from('0603550403', 'hex'), tlv(tag, value))));
test('a long name with many spaces is prepared and compared as a short one', () => {
  assert.equal(prepareString(' a  b   '), ' a  b ');
  timed(() => prepareString(`${' '.repeat(LONG)}a${' '.repeat(LONG)}b${' '.repeat(LONG)}`), ' a  b ');
  for (const [tag, unit] of [[0x0c, 1], [0x1e, 2], [0x1c, 4]]) {
    const text = spaces => { const value = Buffer.alloc((spaces + 1) * unit); for (let i = 0; i <= spaces; i++) value[i * unit + unit - 1] = i ? 0x20 : 0x61; return name(tag, value); };
    timed(() => compareDirectoryNames(text(LONG), text(1)), compareDirectoryNames(text(2), text(1)));
  }
});

// Lists that are longer than the arguments of one call can be.
test('a long name of letters and long lists of names and statements give the results of short ones', () => {
  const letters = n => name(0x0c, Buffer.from('a'.repeat(n)));
  timed(() => [compareDirectoryNames(letters(LONG), letters(LONG)), compareDirectoryNames(letters(LONG), letters(1))], ['EQUAL', 'UNEQUAL']);
  assert.deepEqual([least([]), greatest([]), least([3, 1, 2]), greatest([3, 5, 2])], [Infinity, -Infinity, 1, 5]);
  timed(() => [least(Array(LONG).fill(7)), greatest(Array(LONG).fill(7))], [7, 7]);
  // The same SingleResponse many times.
  const response = der('record-responder-good'), basic = nodes(nodes(nodes(nodes(nodes(response)[0][1])[1][1])[0][1])[1][1])[0][1], [data, ...rest] = nodes(basic);
  const many = n => { const fields = nodes(data[1]).map(([tag, value], i) => i === 2 ? tlv(tag, Buffer.concat(Array(n).fill(value))) : tlv(tag, value));
    return tlv(0x30, tlv(0x0a, Buffer.from([0])), tlv(0xa0, tlv(0x30, Buffer.from('06092b0601050507300101', 'hex'), tlv(0x04, tlv(0x30, tlv(0x30, ...fields), ...rest.map(([tag, value]) => tlv(tag, value))))))); };
  assert.deepEqual(many(1), response);
  timed(() => ocspAbout(many(200_000), target, issuer), ocspAbout(response, target, issuer));
});

// U+0301 and U+0323 have different combining classes; a letter, a removed character and U+FF9E stand between them in some rows. U+0344 is
// two marks when it is decomposed.
test('a value with more than thirty successive marks cannot be prepared', () => {
  const run = n => '\u0301\u0323'.repeat(n).slice(0, n);
  // A mark of combining class 0 counts too.
  assert.notEqual(prepareString(`a${'\u0903'.repeat(30)}`), 'PROHIBITED');
  const normalize = String.prototype.normalize; let calls = 0;
  String.prototype.normalize = function (...args) { if (args[0] === 'NFKC') calls++; return normalize.apply(this, args); };
  try {
    for (const text of [`a${run(30)}`, run(30), `a${run(30)}b`, `a${run(30)}b${run(30)}`, `a${run(29)}\uff9e`, `a${'\u0344'.repeat(15)}`]) assert.notEqual(prepareString(text), 'PROHIBITED');
    assert.equal(calls, 6);
    for (const text of [`a${'\u0344'.repeat(16)}`, `a${'\u0308\u0301'.repeat(16)}`, `\u1ea5${run(30)}`, `a\u0302\u0301${run(30)}`, `a${run(31)}`, run(31), `a${run(31)}b`, `ab${run(15)}\u00ad${run(16)}`, `a${run(30)}\uff9e`, `a\uff9f${run(30)}`,
      `a${'\u0903'.repeat(31)}`]) assert.equal(prepareString(text), 'PROHIBITED');
    timed(() => prepareString(`a${run(LONG)}`), 'PROHIBITED');
    timed(() => prepareString('\u0390'.repeat(LONG)).length, LONG + 2);
    timed(() => prepareString(`a${'\u0344'.repeat(LONG)}`), 'PROHIBITED');
    assert.equal(calls, 7);
    const long = name(0x0c, Buffer.from(`a${run(LONG)}`)), other = name(0x0c, Buffer.from('a'));
    timed(() => [compareDirectoryNames(long, long), compareDirectoryNames(long, other)], ['EQUAL', 'INCOMPARABLE']);
    // The issuer name of a CRL is compared before its signature is read.
    const crl = der('record-content-plain'), fields = nodes(nodes(nodes(crl)[0][1])[0][1]);
    const named = value => { const parts = nodes(nodes(crl)[0][1]); return tlv(0x30, tlv(0x30, ...fields.map(([tag, v], i) => i === 2 ? value : tlv(tag, v))), ...parts.slice(1).map(([tag, v]) => tlv(tag, v))); };
    const before = calls;
    assert.equal(code(() => readers.crl(named(name(0x0c, Buffer.from(`a${run(LONG)}`))))), code(() => readers.crl(named(name(0x0c, Buffer.from('a\ue000'))))));
    assert.ok(calls - before < 20);
  } finally { String.prototype.normalize = normalize; }
});

// The normal forms of one text: all of them can be prepared or none, and then they are equal. U+0345 is left out: the mapping step makes a
// letter of it, so its place among the marks counts, and RFC 4518 does not normalize before that step.
test('the spelling of a name does not change whether it can be prepared', () => {
  const pool = ['a', 'b', ' ', '\u00e9', '\u1ea5', '\uac01', '\u1fc1', '\u0344', '\u0301', '\u0308', '\u0323', '\uff9e', '\u3099', '\u0f73'];
  let seed = 3, open = 0;
  const next = n => { seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff; return (seed >>> 8) % n; };
  for (let i = 0; i < 4000; i++) {
    const text = Array.from({length: 1 + next(3)}, () => `${pool[next(7)]}${Array.from({length: 8 + next(24)}, () => pool[7 + next(pool.length - 7)]).join('')}`).join('');
    const forms = ['NFC', 'NFD', 'NFKC', 'NFKD'].map(form => prepareString(text.normalize(form)));
    if (forms[0] === 'PROHIBITED') open++;
    assert.deepEqual(forms, Array(4).fill(prepareString(text)), JSON.stringify(text));
  }
  assert.ok(open > 400 && open < 3600, `${open}`);
});

// The attributes of one type in two RDNs. The definition: equal when some order of one side makes every pair equal, unequal when every
// order has an unequal pair. The pairs are compared as names of one value.
test('the values of one type are paired as their definition says', () => {
  const value = {legacy: tlv(0x14, Buffer.from([0xe9])), 'legacy-too': tlv(0x14, Buffer.from([0xea])), bits: tlv(0x03, Buffer.from([0, 1])), 'other-bits': tlv(0x03, Buffer.from([0, 2])),
    prohibited: tlv(0x0c, Buffer.from('\ue000')), 'prohibited-too': tlv(0x1e, Buffer.from([0xd8, 0])), a: tlv(0x0c, Buffer.from('a')), 'a-too': tlv(0x13, Buffer.from('A')), b: tlv(0x0c, Buffer.from('b'))};
  const ids = Object.keys(value), later = {legacyUnequal: true}, rdn = list => tlv(0x30, tlv(0x31, ...list.map(id => tlv(0x30, Buffer.from('0603550403', 'hex'), value[id])))), pair = new Map();
  for (const x of ids) for (const y of ids) pair.set(`${x} ${y}`, compareDirectoryNames(rdn([x]), rdn([y]), later));
  // The pairs by their definition: a value that cannot be converted is open against every value, a prohibited one against every value with a text.
  const open = (x, y) => /^legacy/.test(x) || /^legacy/.test(y) || (/^prohibited/.test(x) && !/bits/.test(y)) || (/^prohibited/.test(y) && !/bits/.test(x));
  const same = (x, y) => x.replace('-too', '') === y.replace('-too', '') && !/bits/.test(x);
  for (const x of ids) for (const y of ids) assert.equal(pair.get(`${x} ${y}`), x === y && !/^legacy/.test(x) ? 'EQUAL' : open(x, y) ? 'INCOMPARABLE' : same(x, y) ? 'EQUAL' : 'UNEQUAL', `${x} ${y}`);
  assert.equal(compareDirectoryNames(rdn(['bits']), rdn(['prohibited']), later), 'UNEQUAL');
  assert.equal(compareDirectoryNames(rdn(['prohibited']), rdn(['bits']), later), 'UNEQUAL');
  const orders = list => list.length < 2 ? [list] : list.flatMap((x, i) => orders(list.toSpliced(i, 1)).map(rest => [x, ...rest]));
  const defined = (xs, ys) => { const all = orders(ys).map(order => order.map((y, i) => pair.get(`${xs[i]} ${y}`)));
    return all.some(o => o.every(p => p === 'EQUAL')) ? 'EQUAL' : all.every(o => o.includes('UNEQUAL')) ? 'UNEQUAL' : 'INCOMPARABLE'; };
  const groups = (n, from = 0) => n ? ids.slice(from).flatMap((id, i) => groups(n - 1, from + i).map(rest => [id, ...rest])) : [[]], seen = {};
  for (const n of [1, 2, 3]) for (const xs of groups(n)) for (const ys of groups(n)) {
    const expected = defined(xs, ys);
    seen[expected] = (seen[expected] ?? 0) + 1;
    assert.equal(compareDirectoryNames(rdn(xs), rdn(ys), later), expected, `${xs} | ${ys}`);
  }
  assert.ok(Object.values(seen).length === 3);
  const many = (n, last) => tlv(0x30, tlv(0x31, ...Array.from({length: n}, (_, i) => tlv(0x30, Buffer.from('0603550403', 'hex'), tlv(0x0c, Buffer.from(i === last ? 'x' : `value ${i}`))))));
  timed(() => [compareDirectoryNames(many(20_000), many(20_000)), compareDirectoryNames(many(20_000), many(20_000, 19_999))], ['EQUAL', 'UNEQUAL']);
});

// A trust anchor identifier has at most 32 octets. Its text is decimal in every case, since it stands in the octets that a cosigner signs.
test('the text of a trust anchor identifier is decimal', () => {
  const value = 2n ** 223n + 12345n, id = arc(value);
  assert.equal(id.length, 32);
  assert.equal(relativeOid(id), String(value));
  assert.equal(relativeOid(cat(Buffer.from([1]), arc(2n ** 216n))), `1.${2n ** 216n}`);
  assert.equal(code(() => relativeOid(cat(Buffer.from([1]), id))), 'MTC_POLICY');
});

test('equal byte strings in a list are found', () => {
  const list = [Buffer.from('00', 'hex'), Buffer.from('0000', 'hex'), Buffer.from('80', 'hex'), Buffer.from('81', 'hex'), Buffer.from('c280', 'hex'), Buffer.alloc(0)];
  assert.equal(hasRepeat(list), false);
  for (const bytes of list) assert.equal(hasRepeat([...list, Buffer.from(bytes)]), true);
  // Below and above the length from which a hash is the key; the text of a key is not equal to the key of another string.
  for (const n of [1023, 1024, 1025]) {
    const long = Buffer.alloc(n, 0x61), other = Buffer.from(long);
    other[n - 1]++;
    assert.equal(hasRepeat([long, other]), false);
    assert.equal(hasRepeat([long, other, Buffer.from(long)]), true);
    const key = byteKeys(), texts = [long, other].map(bytes => bytes.toString('latin1'));
    assert.equal(key(long), key(Buffer.from(long)));
    if (n > 1023) assert.equal(new Set([key(long), key(other), key(Buffer.from(key(long))), key(Buffer.from(key(long).split(' ')[1]))]).size, 4);
    assert.equal(textKey(texts[0]), textKey(`${texts[0]}`));
    if (n > 1023) assert.equal(new Set([textKey(texts[0]), textKey(texts[1]), textKey(textKey(texts[0])), textKey(textKey(texts[0]).split(' ')[1])]).size, 4);
  }
  assert.notEqual(textKey('\u0161'.repeat(2000)), textKey('a'.repeat(2000)));
  // One string named many times, and many different strings of one length.
  timed(() => hasRepeat(Array(100_000).fill(Buffer.alloc(1_000_000))), true);
  timed(() => hasRepeat(Array.from({length: 8000}, (_, i) => { const bytes = Buffer.alloc(20_000); bytes.writeUInt32BE(i); return bytes; })), false);
});

// A PDF whose one object holds value, named by as many cross-reference entries.
const pdf = (value, entries = 1) => {
  const head = `%PDF-1.7\n`, object = `1 0 obj\n${value}\nendobj\n`, xref = head.length + object.length;
  return Buffer.from(`${head}${object}xref\n${'1 1\n0000000009 00000 n\r\n'.repeat(entries)}trailer\n<< /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`, 'latin1');
};
const pades = bytes => (result => result.reason ?? result.decision)(assessPadesMtcSignature({pdfBytes: bytes, certificateDer: der('clean-signer'), mtcPolicy: corpus.mtcPolicy}));
test('a long number and an object named many times in a PDF give the code of short ones', () => {
  assert.equal(pades(pdf('1x')), 'PADES_SYNTAX');
  timed(() => pades(pdf(`${'1'.repeat(LONG)}x`)), 'PADES_SYNTAX');
  const list = `[${'1 '.repeat(20_000)}]`;
  timed(() => pades(pdf(list, 10_000)), 'PADES_SYNTAX');
});

// Files of one or two revisions; objects: [number, text, length that the entry's object really has in the file]. open: the first text runs on into what follows.
test('an object of a PDF ends before the next one and before the cross-reference section', () => {
  const file = (...versions) => {
    let text = '%PDF-1.7\n', prev = null;
    for (const [parts, order = parts.map((_, i) => i)] of versions) {
      const at = parts.map(([, body]) => { const start = text.length; text += body; return start; }), xref = text.length;
      text += `\nxref\n${order.map(i => `${parts[i][0]} 1\n${String(at[i]).padStart(10, '0')} 00000 n\r\n`).join('')}trailer\n<< /Root 1 0 R${prev === null ? '' : ` /Prev ${prev}`} >>\nstartxref\n${xref}\n%%EOF\n`;
      prev = xref;
    }
    return Buffer.from(text, 'latin1');
  };
  const plain = n => [n, `${n} 0 obj\n<< >>\nendobj\n`], good = pades(file([[plain(1), plain(2)]]));
  assert.equal(good, 'PADES_SIGNATURE_FIELDS');
  // An object that ends exactly at the next offset, and at the section; entries out of order; octets between the objects of the first revision.
  assert.equal(pades(file([[[1, '1 0 obj << >> endobj'], [2, '\n2 0 obj << >> endobj']]])), good);
  assert.equal(pades(file([[[1, '1 0 obj << >> endobj text between\n'], plain(2)]])), good);
  assert.equal(pades(file([[plain(1), plain(2), plain(3)], [2, 0, 1]])), good);
  assert.equal(pades(file([[plain(2), plain(1)]])), good);
  assert.equal(pades(file([[plain(1), [2, '2 0 obj 1x endobj\n']]])), 'PADES_SYNTAX');
  assert.equal(pades(file([[plain(1), plain(2)]], [[plain(3), plain(4)], [1, 0]])), good);
  // An entry that names the offset of an object with another number.
  const swapped = file([[plain(1), plain(2), plain(3)]]).toString('latin1'), at = swapped.indexOf('\n3 1\n') + 5;
  assert.equal(pades(Buffer.from(`${swapped.slice(0, at)}${String(swapped.indexOf('2 0 obj')).padStart(10, '0')}${swapped.slice(at + 10)}`, 'latin1')), 'PADES_XREF');
  // The first object runs over the second one, whose text closes it.
  const over = {stream: ['1 0 obj\n<< /Length 36 >>\nstream\n', '2 0 obj\n<< >>\nendobj\n                endstream endobj\n'], hex: ['1 0 obj\n<', '2 0 obj\n< >\nendobj\n'],
    literal: ['1 0 obj\n(', '2 0 obj\n( )\nendobj\n) endobj\n'], dictionary: ['1 0 obj\n<< /A [ (', '2 0 obj\n( )\nendobj\n) ] >> endobj\n']};
  for (const [kind, [first, second]] of Object.entries(over)) {
    const parts = [[1, first], [2, second]], later = parts.map(([n, body]) => [n + 2, body.replace(/^\d/, d => `${Number(d) + 2}`)]);
    assert.equal(pades(file([parts])), 'PADES_XREF', kind);
    assert.equal(pades(file([[plain(1), plain(2)]], [later])), 'PADES_XREF', kind);
  }
  // A stream that reaches into the section, over it, and into the next revision.
  const reach = (length, versions) => file([[plain(2), [1, `1 0 obj\n<< /Length ${length} >>\nstream\n\nendstream endobj\n`]]], ...versions);
  const next = [[[[3, '3 0 obj\n( endstream endobj )\nendobj\n']]]];
  assert.equal(pades(reach('0', next)), good);
  const bytes = reach('000', next), body = bytes.indexOf('stream\n') + 7, target = bytes.lastIndexOf(' endstream endobj )') - body;
  assert.equal(pades(reach(String(target).padStart(3, '0'), next)), 'PADES_XREF');
});
