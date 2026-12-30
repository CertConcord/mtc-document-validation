import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {documentRuleResults} from './status-rules-documents-run.mjs';

const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-status-rules-documents.json', import.meta.url)));

test('the status rules documents corpus records exact bytes', () => {
  assert.equal(corpus.format, 'status-rules-documents-v1');
  assert.equal(corpus.rows.length, 288);
  for (const [id, item] of Object.entries(corpus.objects)) {
    const bytes = Buffer.from(item.derBase64, 'base64');
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
});

for (const row of corpus.rows) test(row.id, () => {
  const results = Object.entries(documentRuleResults(corpus, row));
  assert.equal(results.length, row.formats?.length ?? 1);
  for (const [name, result] of results) assert.equal(result, row.expected, name);
});
