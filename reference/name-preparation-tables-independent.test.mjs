// The committed name preparation tables against an independent source. The counts and sha256 values below are the
// output of tools/name-preparation-tables-check.py (Python 3.14.5, stringprep and unicodedata.ucd_3_2_0, with the
// exceptions of RFC 4518 section 2.2 and Appendix A listed there), which compares the tables code point by code point;
// they are copied from that output, not computed from the committed tables. This test needs no Python: it expands the
// committed tables and recomputes the same digests.
// Digest input: the code points in ascending order, one lower-case hexadecimal number per line, each line ended by LF;
// for B2 each line is the source code point, then each code point of its mapping, separated by one space.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import * as T from './name-preparation-tables.mjs';

const EXPECTED = {
  NOTHING: [214, '2e3c213a3b8d624498d74d843720a32142b8c88b29016624643dba1152b38e99'],
  SPACE: [25, 'a89899c10b58ccc51877a13b92829a8830ab650969d374befb90af6d216af998'],
  COMBINING: [654, '450db6289d75bbb398ffd1033a2999cc186ba4302999a7083e4f6d7197cb7eb4'],
  A1: [879309, '17ae10891fdd06c3fcce40b06cba1d10bd52bbf710668893df7063065bb218d0'],
  B2: [1371, 'b8a42f9e36f7864734c677cfe564cef89265bd65c15c841d4a1d832361fd9c37'],
  C3: [137468, 'aed15e57bf8930fe3aeac4e28d6027a0489ffba896c871172445403906630868'],
  C4: [66, 'db2d4388d21ae6c2a1c6b8f421f3eaee1e8db6a0cade3c1c0ec20852212ad72c'],
  C5: [2048, '28884beb826e6bfc0813a737f5e72a38471c5623ee539e9881469ab509b1d264'],
  C8: [15, '01d49f089f6b59752e52e5b56589fb84cf29bcb4c053edce02368bce8fc2bb50']
};

const expand = runs => {
  const points = new Set();
  for (const [first, last] of runs) for (let c = first; c <= last; c++) points.add(c);
  return [...points].sort((a, b) => a - b);
};
const lines = name => name === 'B2'
  ? [...new Map(T.B2.map(([c, mapping]) => [c, mapping]))].sort(([a], [b]) => a - b).map(([c, mapping]) => [c, ...mapping].map(x => x.toString(16)).join(' '))
  : expand(T[name]).map(c => c.toString(16));

test('the committed tables are exactly the nine tables of the independent check', () => {
  assert.deepEqual(Object.keys(T).sort(), Object.keys(EXPECTED).sort());
});
for (const [name, [count, sha256]] of Object.entries(EXPECTED)) {
  test(`table ${name} has the count and digest of the independent check`, () => {
    const list = lines(name);
    assert.equal(list.length, count);
    assert.equal(createHash('sha256').update(list.map(line => `${line}\n`).join('')).digest('hex'), sha256);
  });
}
