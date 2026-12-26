import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {results} from './basic-constraints-form-run-form-gaps.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/raw-basic-constraints-form-form-gaps.json', import.meta.url)));

test('basic constraints form gaps corpus records exact bytes', () => {
  assert.equal(vectors.format, 'basic-constraints-form-form-gaps-v1');
  assert.equal(vectors.cases.length, vectors.rows);
  for (const [id, item] of Object.entries(vectors.objects)) {
    const bytes = Buffer.from(item.derBase64, 'base64');
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
});

// Each row against its expected result.
const actual = new Map(results(vectors).map(r => [r.id, r.actual]));
for (const c of vectors.cases) test(c.id, () => assert.equal(actual.get(c.id), c.expected));
