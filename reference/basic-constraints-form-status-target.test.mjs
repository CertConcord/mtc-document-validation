import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {results} from './basic-constraints-form-run-status-target.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/raw-basic-constraints-form-status-target.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

test('basic constraints form status-target corpus records exact bytes', () => {
  assert.equal(vectors.format, 'basic-constraints-form-status-target-v1');
  assert.equal(vectors.rows, vectors.cases.length);
  for (const [id, item] of Object.entries(vectors.objects)) {
    const bytes = Buffer.from(item.derBase64, 'base64');
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(sha(bytes), item.sha256, id);
  }
});

// Each row against its expected result; {sameAs: X} is the actual result of row X in the same run.
const actual = new Map(results(vectors).map(({id, actual: value}) => [id, value]));
const expected = value => typeof value === 'string' ? value : actual.get(value.sameAs);
for (const vector of vectors.cases) test(vector.id, () => {
  assert.equal(actual.get(vector.id), expected(vector.expected));
});
