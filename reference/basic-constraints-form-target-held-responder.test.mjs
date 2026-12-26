import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {results} from './basic-constraints-form-run-target-held-responder.mjs';

const read = path => JSON.parse(readFileSync(new URL(`../${path}`, import.meta.url)));
const vectors = read('vectors/raw-basic-constraints-form-target-held-responder.json');
const bytesOf = item => Buffer.from(item.derBase64, 'base64');

test('the target-held-responder basicConstraints form corpus records exact bytes', () => {
  assert.equal(vectors.format, 'basic-constraints-form-target-held-responder-v1');
  assert.equal(vectors.rows, vectors.cases.length);
  assert.equal(vectors.cases.length, 13);
  assert.equal(vectors.copied, undefined);
  for (const [id, item] of Object.entries(vectors.objects)) {
    const bytes = bytesOf(item);
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
  for (const vector of vectors.cases) {
    assert.deepEqual(Object.keys(vector), ['id', 'inputs', 'expected', 'note'], vector.id);
    for (const id of Object.values(vector.inputs).filter(v => !['ordinary', 'mtc', 'OCSP'].includes(v)))
      assert.ok(vectors.objects[id], `${vector.id} ${id}`);
  }
});

test('a listed and an unlisted row of one target differ only in the responder CRL', () => {
  const byId = new Map(vectors.cases.map(c => [c.id, c.inputs]));
  for (const target of ['w0', 'ca01', 'mtc-ca01']) {
    const {responderCrl: listed, ...a} = byId.get(`thr-${target}-listed`);
    const {responderCrl: unlisted, ...b} = byId.get(`thr-${target}-unlisted`);
    assert.deepEqual(a, b, target);
    assert.match(listed, /-responder-crl-listed$/);
    assert.match(unlisted, /-responder-crl-unlisted$/);
  }
});

// Each row against its expected result.
const actual = new Map(results(vectors).map(({id, actual: value}) => [id, value]));
for (const vector of vectors.cases) test(vector.id, () => assert.equal(actual.get(vector.id), vector.expected));
