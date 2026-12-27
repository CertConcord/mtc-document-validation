// RFC 4518 section 2 at the ends of every run of its tables, and just outside them. The runs come from the generated tables
// (name-preparation-tables.mjs, made from the RFC texts by tools/name-preparation-tables.mjs); each assertion compares two
// directory names through compareDirectoryNames, so the mapping, folding, normalization, prohibition and space steps are
// each checked where a table starts or ends.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as T from './name-preparation-tables.mjs';
import {compareDirectoryNames, prepareString} from './pinned-constraints.mjs';

const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts), size = [];
  for (let n = body.length; n > 0; n = Math.floor(n / 256)) size.unshift(n & 255);
  return Buffer.concat([Buffer.from(body.length < 128 ? [tag, body.length] : [tag, 128 | size.length, ...size]), body]);
};
const CN = Buffer.from('0603550403', 'hex'), O = Buffer.from('060355040a', 'hex');
const rdn = (type, tag, bytes) => tlv(0x31, tlv(0x30, type, tlv(tag, bytes)));
const name = (...rdns) => tlv(0x30, ...rdns);
const utf8 = text => name(rdn(CN, 0x0c, Buffer.from(text, 'utf8')));
const bmp = units => { const b = Buffer.alloc(units.length * 2); units.forEach((u, i) => b.writeUInt16BE(u, i * 2)); return name(rdn(CN, 0x1e, b)); };
const universal = points => { const b = Buffer.alloc(points.length * 4); points.forEach((p, i) => b.writeUInt32BE(p, i * 4)); return name(rdn(CN, 0x1c, b)); };
const units = text => [...text].flatMap(ch => { const c = ch.codePointAt(0); return c > 0xffff ? [0xd800 + ((c - 0x10000) >> 10), 0xdc00 + ((c - 0x10000) & 0x3ff)] : [c]; });
const points = text => [...text].map(ch => ch.codePointAt(0));

const inRuns = runs => { const s = new Set(); for (const [a, b] of runs) for (let c = a; c <= b; c++) s.add(c); return s; };
const NOTHING = inRuns(T.NOTHING), SPACE = inRuns(T.SPACE), COMBINING = inRuns(T.COMBINING), A1 = inRuns(T.A1);
// RFC 4518 section 2.4: A.1, C.3, C.4, C.5 and U+FFFD are prohibited.
const PROHIBITED = inRuns([...T.A1, ...T.C3, ...T.C4, ...T.C5, [0xfffd, 0xfffd]]);
const surrogate = c => c >= 0xd800 && c <= 0xdfff;
const ch = c => String.fromCodePoint(c), hx = c => `U+${c.toString(16).toUpperCase().padStart(4, '0')}`;
const BASE = 'Fixture DN CA';
// The code points of each run's two ends and the two just outside, without surrogates (UTF8String cannot hold them).
const ends = runs => runs.flatMap(([a, b]) => [[a, 'first'], [b, 'last']]).filter(([c]) => !surrogate(c));
const outside = (runs, set) => runs.flatMap(([a, b]) => [a - 1, b + 1]).filter(c => c >= 0 && c <= 0x10ffff && !surrogate(c) && !set.has(c));

test('a code point of each run mapped to nothing (section 2.2) vanishes, at both ends of the run', () => {
  for (const [c, end] of ends(T.NOTHING))
    assert.equal(compareDirectoryNames(utf8(BASE), utf8(`Fix${ch(c)}ture DN CA`)), 'EQUAL', `${hx(c)} ${end}`);
  // FE00-FE0F is the range RFC 4518 erratum 860 gives for the variation selectors (printed FF00-FE0F).
  assert.ok(NOTHING.has(0xfe00) && NOTHING.has(0xfe0f) && !NOTHING.has(0xff00));
});

test('a code point just outside each run mapped to nothing stays, or is prohibited', () => {
  for (const c of outside(T.NOTHING, NOTHING))
    assert.equal(compareDirectoryNames(utf8(BASE), utf8(`Fix${ch(c)}ture DN CA`)), PROHIBITED.has(c) ? 'INCOMPARABLE' : 'UNEQUAL', hx(c));
});

test('a code point of each run mapped to SPACE (section 2.2) is a space, at both ends of the run', () => {
  for (const [c, end] of ends(T.SPACE))
    assert.equal(compareDirectoryNames(utf8(BASE), utf8(`Fixture${ch(c)}DN CA`)), 'EQUAL', `${hx(c)} ${end}`);
});

test('a code point just outside each run mapped to SPACE is not a space', () => {
  for (const c of outside(T.SPACE, SPACE))
    assert.equal(compareDirectoryNames(utf8(BASE), utf8(`Fixture${ch(c)}DN CA`)), PROHIBITED.has(c) ? 'INCOMPARABLE' : 'UNEQUAL', hx(c));
});

test('each case-folding mapping of RFC 3454 table B.2 is applied', () => {
  for (const [c, mapped] of T.B2) {
    if (PROHIBITED.has(c)) continue;
    assert.equal(compareDirectoryNames(utf8(`Fix${ch(c)}ture`), utf8(`Fix${String.fromCodePoint(...mapped)}ture`)), 'EQUAL', hx(c));
  }
});

test('NFKC (section 2.3) is applied after mapping and folding', () => {
  // Compatibility characters that no table maps: CIRCLED DIGIT ONE, FULLWIDTH LATIN SMALL LETTER A, SUPERSCRIPT TWO.
  for (const [c, text] of [[0x2460, '1'], [0xff41, 'a'], [0x00b2, '2']]) {
    assert.ok(!NOTHING.has(c) && !SPACE.has(c) && !T.B2.some(([x]) => x === c), hx(c));
    assert.equal(compareDirectoryNames(utf8(`Fix${ch(c)}ture`), utf8(`Fix${text}ture`)), 'EQUAL', hx(c));
  }
});

// Two names that differ only in ASCII case, both with the code point: equal unless the code point is prohibited.
const cased = c => compareDirectoryNames(utf8(`Fix${ch(c)}ture DN CA`), utf8(`FIX${ch(c)}TURE DN CA`));

test('the code points at both ends of each prohibited run (A.1, C.3, C.4) cannot be compared', () => {
  for (const [table, runs] of [['A.1', T.A1], ['C.3', T.C3], ['C.4', T.C4]])
    for (const [c, end] of ends(runs)) assert.equal(cased(c), 'INCOMPARABLE', `${table} ${hx(c)} ${end}`);
  assert.equal(cased(0xfffd), 'INCOMPARABLE', 'U+FFFD');
});

test('the code points just outside each prohibited run are compared', () => {
  for (const [table, runs] of [['A.1', T.A1], ['C.3', T.C3], ['C.4', T.C4], ['U+FFFD', [[0xfffd, 0xfffd]]]])
    for (const c of outside(runs, PROHIBITED)) assert.equal(cased(c), 'EQUAL', `${table} ${hx(c)}`);
});

test('a code point unassigned in Unicode 3.2 is prohibited on the original characters, even where this platform normalizes it', () => {
  const changed = [...A1].filter(c => !surrogate(c) && ch(c).normalize('NFKC') !== ch(c));
  assert.ok(changed.length > 0);
  for (const c of changed) assert.equal(prepareString(`a${ch(c)}b`), 'PROHIBITED', hx(c));
});

test('a space before a combining mark of Appendix A is kept, at both ends of each run', () => {
  // Two spaces against one before the mark: unequal, since the space before the mark is not removed (section 2.6.1).
  for (const [c, end] of ends(T.COMBINING)) {
    if (NOTHING.has(c) || PROHIBITED.has(c)) continue;
    assert.equal(compareDirectoryNames(utf8(`Fixture  ${ch(c)}DN CA`), utf8(`Fixture ${ch(c)}DN CA`)), 'UNEQUAL', `${hx(c)} ${end}`);
  }
});

test('a space before a mark that is not in Appendix A is an ordinary space', () => {
  const marks = [];
  for (let c = 0; c <= 0x10ffff; c++)
    if (!surrogate(c) && /\p{M}/u.test(ch(c)) && !COMBINING.has(c) && !A1.has(c) && !NOTHING.has(c) && !PROHIBITED.has(c)) marks.push(c);
  assert.ok(marks.length > 0);
  for (const c of marks) {
    const nfkc = points(ch(c).normalize('NFKC'));
    if (nfkc.some(x => COMBINING.has(x) || PROHIBITED.has(x))) continue;
    assert.equal(compareDirectoryNames(utf8(`Fixture  ${ch(c)}DN CA`), utf8(`Fixture ${ch(c)}DN CA`)), 'EQUAL', hx(c));
  }
});

test('a surrogate code in a BMPString or UniversalString (C.5) cannot be compared, alone or paired', () => {
  const [[first, last]] = T.C5;
  const base = utf8(BASE), with_ = c => [...units('Fix'), ...c, ...units('ture DN CA')];
  for (const c of [[first], [last], [0xd835, 0xdc00]]) assert.equal(compareDirectoryNames(base, bmp(with_(c))), 'INCOMPARABLE', c.map(hx).join(' '));
  for (const c of [first, last]) assert.equal(compareDirectoryNames(base, universal([...points('Fix'), c, ...points('ture DN CA')])), 'INCOMPARABLE', hx(c));
  // Without a surrogate, both forms compare as text.
  assert.equal(compareDirectoryNames(base, bmp(units(BASE))), 'EQUAL');
  assert.equal(compareDirectoryNames(base, universal(points(BASE))), 'EQUAL');
});

test('a value that cannot be converted stops the comparison even beside another attribute type', () => {
  // A TeletexString commonName outside ASCII against an organizationName: the RDN cannot be compared, so the names cannot.
  assert.equal(compareDirectoryNames(name(rdn(CN, 0x14, Buffer.from([0xe9]))), name(rdn(O, 0x0c, Buffer.from('Org')))), 'INCOMPARABLE');
});
