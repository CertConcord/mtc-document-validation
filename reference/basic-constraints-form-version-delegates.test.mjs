import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {results} from './basic-constraints-form-run-version-delegates.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/raw-basic-constraints-form-version-delegates.json', import.meta.url)));

test('the version-delegates corpus records exact bytes', () => {
  assert.equal(vectors.format, 'basic-constraints-form-version-delegates-v1');
  assert.equal(vectors.rows, 13);
  assert.equal(vectors.cases.length, vectors.rows);
  for (const [id, item] of Object.entries(vectors.objects)) {
    const bytes = Buffer.from(item.derBase64, 'base64');
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
});

// Each row against its expected result; {sameAs: X} is the actual result of row X in the same run.
const actual = new Map(results(vectors).map(({id, actual: value}) => [id, value]));
const resolve = value => typeof value === 'string' ? value : actual.get(value.sameAs);
for (const c of vectors.cases) test(c.id, () => assert.equal(actual.get(c.id), resolve(c.expected)));
