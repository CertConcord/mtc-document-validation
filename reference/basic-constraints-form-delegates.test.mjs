import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {resolve, results} from './basic-constraints-form-run-delegates.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/raw-basic-constraints-form-delegates.json', import.meta.url)));

test('the delegates basicConstraints form corpus records exact bytes', () => {
  assert.equal(vectors.format, 'basic-constraints-form-delegates-v1');
  assert.equal(vectors.cases.length, vectors.rows);
  for (const [id, item] of Object.entries(vectors.objects)) {
    const bytes = Buffer.from(item.derBase64, 'base64');
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
});

const run = results(vectors);
const actual = new Map(run.map(({id, actual: value}) => [id, value]));
const rows = new Map(run.map(row => [row.id, row]));
for (const c of vectors.cases) test(c.id, () => {
  assert.equal(actual.get(c.id), resolve(c.expected, actual));
  // The later record is counted in unauthenticatedLaterRecords.
  if (c.assert?.unauthenticatedLaterRecords !== undefined)
    assert.equal(rows.get(c.id).unauthenticatedLaterRecords, c.assert.unauthenticatedLaterRecords);
});
