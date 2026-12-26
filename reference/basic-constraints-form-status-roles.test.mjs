import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {results} from './basic-constraints-form-run-status-roles.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/raw-basic-constraints-form-status-roles.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

test('basic constraints form status roles corpus records exact bytes', () => {
  assert.equal(vectors.format, 'basic-constraints-form-status-roles-v1');
  for (const [id, item] of Object.entries(vectors.objects)) {
    const bytes = Buffer.from(item.derBase64, 'base64');
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(sha(bytes), item.sha256, id);
  }
});

// Each case against the changed code; {sameAs: id} is the result of that case in the same run.
const actual = new Map(results(vectors).map(r => [r.id, r.actual]));
for (const c of vectors.cases) test(c.id, () => {
  const expected = typeof c.expected === 'string' ? c.expected : actual.get(c.expected.sameAs);
  assert.ok(expected !== undefined, c.id);
  assert.equal(actual.get(c.id), expected);
});
