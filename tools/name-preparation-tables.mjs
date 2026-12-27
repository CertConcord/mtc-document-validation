// Generates reference/name-preparation-tables.mjs, the tables of the RFC 4518 string preparation, from the RFC texts.
// Usage: node tools/name-preparation-tables.mjs <rfc4518.txt> <rfc3454.txt>
// The texts are not kept in this repository; each must have the SHA-256 below (the RFC Editor's plain-text files).
// Read: RFC 4518 section 2.2 (map to nothing, map to space) and Appendix A (combining marks); RFC 3454 tables A.1
// (unassigned in Unicode 3.2), B.2 (case folding for use with NFKC), C.3, C.4 and C.5 (prohibited). Table C.8 is
// read only for the test that shows it has no effect after mapping and NFKC.
import {createHash} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';

const SOURCES = {
  rfc4518: {sha256: 'a12b9a04e49cf778f7a26e59d32a2bda02d6d4ab4d4151b6a8cc9db21070a068', bytes: 28166},
  rfc3454: {sha256: 'eb722fa698fb7e8823b835d9fd263e4cdb8f1c7b0d234edf7f0e3bd2ccbb2c79', bytes: 138684}
};
const [path4518, path3454] = process.argv.slice(2);
if (!path4518 || !path3454) throw new Error('usage: node tools/name-preparation-tables.mjs <rfc4518.txt> <rfc3454.txt>');
const load = (path, id) => {
  const bytes = readFileSync(path), sha = createHash('sha256').update(bytes).digest('hex');
  if (sha !== SOURCES[id].sha256 || bytes.length !== SOURCES[id].bytes) throw new Error(`${id}: sha256 ${sha}, ${bytes.length} bytes`);
  return bytes.toString('latin1');
};
const t4518 = load(path4518, 'rfc4518'), t3454 = load(path3454, 'rfc3454');

const between = (text, a, b) => {
  const i = text.indexOf(a), j = text.indexOf(b, i + a.length);
  if (i < 0 || j < 0) throw new Error(`section not found: ${a}`);
  return text.slice(i + a.length, j);
};
const ranges = text => [...text.matchAll(/(?:U\+)?\b([0-9A-F]{4,5})(?:-([0-9A-F]{4,5}))?\b/g)]
  .map(m => [parseInt(m[1], 16), parseInt(m[2] ?? m[1], 16)]);
const expand = (list, set = new Set()) => { for (const [a, b] of list) for (let c = a; c <= b; c++) set.add(c); return set; };

// RFC 4518 section 2.2, by paragraph, with the page breaks removed and a range split after its hyphen rejoined.
const map = between(t4518, '2.2.  Map', '2.3.  Normalize').replace(/\n\n\n+Zeilenga[\s\S]*?June 2006\n/g, '\n');
const paragraphs = map.split(/\n\s*\n/).map(p => p.trim().replace(/-\s*\n\s*/g, '-').replace(/\s+/g, ' ')).filter(Boolean);
const paragraph = start => {
  const found = paragraphs.find(p => p.startsWith(start));
  if (!found) throw new Error(`paragraph not found: ${start}`);
  return found;
};
// In the first two paragraphs the code points are those in parentheses.
const inParentheses = p => (p.match(/\(([^)]*)\)/g) ?? []).join(' ');
const listed = p => p.slice(p.indexOf('complete list'));
// RFC 4518 erratum 860 (verified): the range printed FF00-FE0F is FE00-FE0F, the VARIATION SELECTORs.
const first = ranges(inParentheses(paragraph('SOFT HYPHEN'))).map(([a, b]) => a === 0xff00 && b === 0xfe0f ? [0xfe00, 0xfe0f] : [a, b]);
if (first.some(([a, b]) => a > b)) throw new Error('empty range in section 2.2');
const NOTHING = expand(first);
expand(ranges(listed(paragraph('All other control'))), NOTHING);
// ZERO WIDTH SPACE (U+200B) is mapped to nothing by the paragraph that names it.
if (!paragraph('ZERO WIDTH SPACE').includes('200B')) throw new Error('U+200B paragraph');
NOTHING.add(0x200b);
const SPACE = expand(ranges(inParentheses(paragraph('CHARACTER TABULATION'))));
expand(ranges(listed(paragraph('ZERO WIDTH SPACE'))), SPACE);
// Appendix A: the combining marks of the insignificant space handling (section 2.6.1).
const appendix = between(t4518, 'be considered definitive for the purposes of implementation of this\n   specification.', 'Appendix B.');
const COMBINING = expand(ranges(appendix.replace(/Zeilenga[\s\S]*?June 2006/g, '')));

// RFC 3454 tables.
const table = id => between(t3454, `----- Start Table ${id} -----`, `----- End Table ${id} -----`)
  .split('\n').filter(l => /^   [0-9A-F]{4,6}/.test(l)).map(l => l.trim());
const rangeTable = id => expand(table(id).map(l => {
  const m = /^([0-9A-F]+)(?:-([0-9A-F]+))?/.exec(l);
  return [parseInt(m[1], 16), parseInt(m[2] ?? m[1], 16)];
}));
const B2 = table('B.2').map(l => { const [source, target] = l.split(';'); return [parseInt(source, 16), target.trim().split(/\s+/).map(x => parseInt(x, 16))]; });

// Sorted code points as [first, last] runs.
const runs = set => {
  const out = [];
  for (const c of [...set].sort((x, y) => x - y)) {
    const last = out[out.length - 1];
    if (last && last[1] === c - 1) last[1] = c; else out.push([c, c]);
  }
  return out;
};
const hex = c => `0x${c.toString(16)}`;
const wrap = items => items.reduce((lines, item) => {
  const last = lines[lines.length - 1];
  if (last.length + item.length + 1 > 116) lines.push(`  ${item}`); else lines[lines.length - 1] = `${last}${last.endsWith('[') ? '' : ' '}${item}`;
  return lines;
}, ['[']).join('\n');
const runList = set => `${wrap(runs(set).map(([a, b]) => `[${hex(a)}, ${hex(b)}],`))}]`;
const out = [
  '// Generated by tools/name-preparation-tables.mjs from RFC 4518 and RFC 3454; do not edit.',
  `// RFC 4518 sha256 ${SOURCES.rfc4518.sha256}`,
  `// RFC 3454 sha256 ${SOURCES.rfc3454.sha256}`,
  '// Each table is a list of [first, last] code point runs, except B2: [code point, [mapping]].',
  '// RFC 4518 section 2.2, mapped to nothing (FE00-FE0F as RFC 4518 erratum 860 corrects the printed range).',
  `export const NOTHING = ${runList(NOTHING)};`,
  '// RFC 4518 section 2.2, mapped to SPACE (U+0020).',
  `export const SPACE = ${runList(SPACE)};`,
  '// RFC 4518 Appendix A, the combining marks.',
  `export const COMBINING = ${runList(COMBINING)};`,
  '// RFC 3454 table A.1, code points unassigned in Unicode 3.2.',
  `export const A1 = ${runList(rangeTable('A.1'))};`,
  '// RFC 3454 table B.2, case folding for use with NFKC.',
  `export const B2 = ${wrap(B2.map(([c, m]) => `[${hex(c)}, [${m.map(hex).join(', ')}]],`))}];`,
  '// RFC 3454 tables C.3 (private use), C.4 (non-character code points) and C.5 (surrogate codes).',
  `export const C3 = ${runList(rangeTable('C.3'))};`,
  `export const C4 = ${runList(rangeTable('C.4'))};`,
  `export const C5 = ${runList(rangeTable('C.5'))};`,
  '// RFC 3454 table C.8 (change display properties or deprecated), read by the test only: see pinned-constraints.mjs.',
  `export const C8 = ${runList(rangeTable('C.8'))};`].join('\n') + '\n';
writeFileSync(new URL('../reference/name-preparation-tables.mjs', import.meta.url), out);
console.log(JSON.stringify({nothing: NOTHING.size, space: SPACE.size, combining: COMBINING.size, b2: B2.length}));
