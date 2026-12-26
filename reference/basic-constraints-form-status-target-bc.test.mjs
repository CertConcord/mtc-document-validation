import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {results} from './basic-constraints-form-run-status-target-bc.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/raw-basic-constraints-form-status-target-bc.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

test('basic constraints form status-target-bc corpus records exact bytes', () => {
  assert.equal(vectors.format, 'basic-constraints-form-status-target-bc-v1');
  assert.equal(vectors.rows, vectors.cases.length);
  assert.equal(vectors.cases.length, 80);
  for (const [id, item] of Object.entries(vectors.objects)) {
    const bytes = Buffer.from(item.derBase64, 'base64');
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(sha(bytes), item.sha256, id);
  }
  for (const vector of vectors.cases) assert.deepEqual(Object.keys(vector), ['id', 'inputs', 'expected', 'note'], vector.id);
});

// Each row against its expected result.
const actual = new Map(results(vectors).map(({id, actual: value}) => [id, value]));
for (const vector of vectors.cases) test(vector.id, () => {
  assert.equal(actual.get(vector.id), vector.expected);
});
