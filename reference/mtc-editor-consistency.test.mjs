import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {verifyMtcSubtreeConsistencyProof as verify} from './raw-mtc-consistency.mjs';

// Subtree consistency vectors of the MTC editors' demo, kept where every value fits the profile's 48-bit
// limit, and the empty-tree root rule of the editor's copy after MTC 09.
const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-mtc-editor-consistency-cases.json',
  import.meta.url)));
const b64 = value => Buffer.from(value, 'base64');
const flip = (bytes, at = 0) => { const copy = Buffer.from(bytes); copy[at] ^= 1; return copy; };
const empty = createHash('sha256').update(Buffer.alloc(0)).digest();
const input = v => ({start: Number(v.Start), end: Number(v.End), treeSize: Number(v.TreeSize),
  subtreeHash: b64(v.SubtreeHash), rootHash: b64(v.TreeHash), proof: b64(v.Proof)});
const refused = value => assert.throws(() => verify(value), {code: 'MTC_CONSISTENCY'});

test('the corpus keeps exactly the editor vectors inside the 48-bit limit', () => {
  assert.equal(corpus.format, 'editor-mtc-consistency-cases-v1');
  assert.deepEqual(corpus.kept.indexes, [0, 1, 2, 3, 4, 5, 6]);
  assert.deepEqual(corpus.excluded.indexes, Array.from({length: 14}, (_, i) => i + 7));
  assert.deepEqual(corpus.vectors.map(v => v.index), corpus.kept.indexes);
  for (const v of corpus.vectors)
    for (const key of ['Start', 'End', 'TreeSize']) {
      assert.match(v[key], /^(?:0|[1-9][0-9]*)$/);
      assert.ok(BigInt(v[key]) < 1n << 48n);
    }
});

for (const v of corpus.vectors) test(`editor consistency vector ${v.index}`, () => {
  const item = input(v);
  assert.equal(verify(item), true);
  if (item.start === item.end) {
    refused({...item, subtreeHash: flip(item.subtreeHash)});
    refused({...item, proof: Buffer.alloc(32)});
    return;
  }
  refused({...item, rootHash: flip(item.rootHash)});
  refused({...item, subtreeHash: flip(item.subtreeHash)});
  if (item.proof.length) {
    refused({...item, proof: flip(item.proof, item.proof.length - 1)});
    refused({...item, proof: item.proof.subarray(32)});
  }
});

for (const c of corpus.editorEmptyTree.cases) test(c.id, () => {
  const item = {start: 0, end: 0, treeSize: c.treeSize, subtreeHash: empty,
    rootHash: c.rootHash === 'empty' ? empty : flip(empty), proof: Buffer.alloc(0)};
  if (c.expected === 'CONSISTENT') assert.equal(verify(item), true);
  else refused(item);
});
