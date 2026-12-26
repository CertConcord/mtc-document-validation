import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {results} from './basic-constraints-form-run-direct-entries.mjs';

const root = new URL('../', import.meta.url);
const vectors = JSON.parse(readFileSync(new URL('vectors/raw-basic-constraints-form-direct-entries.json', root)));

test('the direct-entries corpus records exact bytes', () => {
  assert.equal(vectors.format, 'basic-constraints-form-direct-entries-v1');
  assert.equal(vectors.rows, 23);
  assert.equal(vectors.cases.length, vectors.rows);
  for (const [id, item] of Object.entries(vectors.objects)) {
    const bytes = Buffer.from(item.derBase64, 'base64');
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
});

test('each copied object has the bytes of the merged object it names', () => {
  const merged = new Map(Object.values(vectors.sources).map(path => [path, JSON.parse(readFileSync(new URL(path, root)))]));
  const copies = Object.entries(vectors.objects).filter(([, item]) => item.from);
  assert.equal(copies.length, 17);
  for (const [id, item] of copies) {
    const original = merged.get(item.from.vector)?.objects[item.from.id];
    assert.ok(original, id);
    assert.equal(item.derBase64, original.derBase64, id);
  }
});

const actual = new Map(results(vectors).map(({id, actual: value}) => [id, value]));
for (const c of vectors.cases) test(c.id, () => assert.equal(actual.get(c.id), c.expected));
