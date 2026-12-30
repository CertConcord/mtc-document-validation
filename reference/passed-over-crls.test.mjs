import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {passedOverResults} from './passed-over-crls-run.mjs';

// Every place that may pass a CRL over or go on with another record after it, with a clean CRL, one with an unknown critical extension and one
// with an entry about another certificate that has such an extension or cannot be read.
const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-passed-over-crls.json', import.meta.url)));

test('the passed-over CRL corpus records exact bytes', () => {
  assert.equal(corpus.format, 'passed-over-crls-v1');
  assert.equal(corpus.rows.length, 1627);
  for (const [id, item] of Object.entries(corpus.objects)) {
    const bytes = Buffer.from(item.derBase64, 'base64');
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
});

for (const row of corpus.rows) test(row.id, () => {
  const results = Object.entries(passedOverResults(corpus, row));
  assert.equal(results.length, row.formats?.length ?? 1);
  for (const [name, result] of results) assert.equal(result, row.expected, name);
});
