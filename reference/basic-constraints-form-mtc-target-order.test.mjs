import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {results} from './basic-constraints-form-run-mtc-target-order.mjs';

const read = path => JSON.parse(readFileSync(new URL(`../${path}`, import.meta.url)));
const vectors = read('vectors/raw-basic-constraints-form-mtc-target-order.json');
const bytesOf = item => Buffer.from(item.derBase64, 'base64');

test('the mtc-target-order basicConstraints form corpus records exact bytes', () => {
  assert.equal(vectors.format, 'basic-constraints-form-mtc-target-order-v1');
  assert.equal(vectors.rows, vectors.cases.length);
  assert.equal(vectors.cases.length, 2);
  for (const [id, item] of Object.entries(vectors.objects)) {
    const bytes = bytesOf(item);
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
  for (const vector of vectors.cases) assert.deepEqual(Object.keys(vector), ['id', 'inputs', 'expected', 'note'], vector.id);
});

test('the copied objects equal their source bytes, and the policy is the source policy with a keyStateTime', () => {
  assert.deepEqual(Object.keys(vectors.copied).sort(), Object.keys(vectors.objects).sort());
  const sources = new Set();
  for (const [id, {vector, object}] of Object.entries(vectors.copied)) {
    assert.ok(bytesOf(vectors.objects[id]).equals(bytesOf(read(vector).objects[object])), id);
    sources.add(vector);
  }
  assert.equal(sources.size, 1);
  const source = read([...sources][0]);
  const {keyStateTime, ...rest} = vectors.mtcPolicy;
  assert.deepEqual(rest, source.mtcPolicy);
  assert.deepEqual(vectors.times, source.times);
  assert.notEqual(keyStateTime, String(vectors.times.stateAt));
});

// Each row against its expected result.
const actual = new Map(results(vectors).map(({id, actual: value}) => [id, value]));
for (const vector of vectors.cases) test(vector.id, () => assert.equal(actual.get(vector.id), vector.expected));
