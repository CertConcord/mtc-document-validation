import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {children, encodedTime, one} from './der.mjs';
import {results} from './basic-constraints-form-run-responder-crl-order.mjs';

const read = path => JSON.parse(readFileSync(new URL(`../${path}`, import.meta.url)));
const vectors = read('vectors/raw-basic-constraints-form-responder-crl-order.json');
const SOURCE = 'vectors/raw-basic-constraints-form-status-roles.json';
const source = read(SOURCE);
const bytesOf = item => Buffer.from(item.derBase64, 'base64');
const FIELDS = ['record', 'target', 'issuer', 'responder', 'responderCrl'];

test('the responder-crl-order basicConstraints form corpus records exact bytes', () => {
  assert.equal(vectors.format, 'basic-constraints-form-responder-crl-order-v1');
  assert.equal(vectors.rows, vectors.cases.length);
  assert.deepEqual(vectors.cases.map(c => c.id), ['rco-v1-written', 'rco-v2-extensions', 'rco-omitted-extensions', 'rco-v3']);
  for (const [id, item] of Object.entries(vectors.objects)) {
    const bytes = bytesOf(item);
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
  for (const vector of vectors.cases) assert.deepEqual(Object.keys(vector), ['id', 'inputs', 'expected', 'note'], vector.id);
});

test('every copied object equals its source bytes, and every row follows its source case', () => {
  assert.deepEqual(Object.keys(vectors.copied).sort(), Object.keys(vectors.objects).sort());
  for (const [id, {vector, object}] of Object.entries(vectors.copied)) {
    assert.equal(vector, SOURCE, id);
    assert.equal(object, id, id);
    assert.deepEqual(vectors.objects[id], source.objects[object], id);
    assert.ok(bytesOf(vectors.objects[id]).equals(bytesOf(source.objects[object])), id);
  }
  const used = new Set();
  for (const {id, inputs} of vectors.cases) {
    const from = source.cases.find(c => c.id === `v-responder-${id.slice('rco-'.length)}-unlisted`);
    assert.ok(from, id);
    assert.deepEqual(inputs, {kind: from.kind, ...Object.fromEntries(FIELDS.map(field => [field, from[field]]))}, id);
    assert.equal(inputs.kind, 'OCSP', id);
    assert.equal(inputs.responderCrl, 'crl-clean', id);
    for (const field of FIELDS) used.add(inputs[field]);
  }
  assert.deepEqual([...used].sort(), Object.keys(vectors.objects).sort());
  assert.equal(vectors.sourceId, source.sourceId);
  assert.equal(vectors.compromiseMode, source.compromiseMode);
  assert.equal(vectors.responderCrlDistributionPoint, source.responderCrlDistributionPoint);
});

test('the known time is one second before the responder CRL thisUpdate', () => {
  const tbs = children(children(one(bytesOf(vectors.objects['crl-clean']), 0x30))[0]);
  const thisUpdate = encodedTime(tbs[(tbs[0].tag === 0x02 ? 1 : 0) + 2]);
  assert.equal(thisUpdate, 1798003600);
  assert.deepEqual(vectors.times, {stateAt: thisUpdate - 1, knownAt: thisUpdate - 1, receiptAt: thisUpdate - 1});
  assert.ok(vectors.times.knownAt < source.knownAt);
});

// Each row against its expected result.
const actual = new Map(results(vectors).map(({id, actual: value}) => [id, value]));
for (const vector of vectors.cases) test(vector.id, () => assert.equal(actual.get(vector.id), vector.expected));
