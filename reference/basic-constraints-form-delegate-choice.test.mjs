import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcIssuance} from './raw-mtc-issuance.mjs';
import {results} from './basic-constraints-form-run-delegate-choice.mjs';

const read = path => JSON.parse(readFileSync(new URL(`../${path}`, import.meta.url)));
const vectors = read('vectors/raw-basic-constraints-form-delegate-choice.json');
const bytesOf = item => Buffer.from(item.derBase64, 'base64');

test('the delegate-choice basicConstraints form corpus records exact bytes', () => {
  assert.equal(vectors.format, 'basic-constraints-form-delegate-choice-v1');
  assert.equal(vectors.cases.length, vectors.rows);
  for (const [id, item] of Object.entries(vectors.objects)) {
    const bytes = bytesOf(item);
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
});

test('the copied chain objects equal their source bytes', () => {
  assert.ok(Object.keys(vectors.copied).length > 0);
  for (const [id, {vector, object}] of Object.entries(vectors.copied))
    assert.ok(bytesOf(vectors.objects[id]).equals(bytesOf(read(vector).objects[object])), id);
});

test('the policy proves neither carried MTC certificate', () => {
  for (const id of ['mtc-delegate-right', 'mtc-delegate-ca01']) {
    let decision;
    try { decision = assessRawMtcIssuance({certificateDer: bytesOf(vectors.objects[id]), policy: structuredClone(vectors.mtcPolicy)}).decision; }
    catch (error) { decision = `throws ${error.code}`; }
    assert.notEqual(decision, 'ISSUANCE_PROVEN', id);
  }
});

// Each row against its expected result.
const actual = new Map(results(vectors).map(({id, actual: value}) => [id, value]));
for (const c of vectors.cases) test(c.id, () => assert.equal(actual.get(c.id), c.expected));
