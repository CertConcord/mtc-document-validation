import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {documentRuleResults} from './status-rules-documents-run.mjs';

// Status records that a B-LTA document carries after its archive timestamp, about the signing certificate or its TSA: one makes no statement
// only when its own content has no fault; otherwise it gives its own code, after a conflict or a revocation. Also direct calls of the archive TSA step.
const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-later-crl-content.json', import.meta.url)));

test('the later CRL content corpus records exact bytes', () => {
  assert.equal(corpus.format, 'later-crl-content-v1');
  assert.equal(corpus.rows.length, 1727);
  for (const [id, item] of Object.entries(corpus.objects)) {
    const bytes = Buffer.from(item.derBase64, 'base64');
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
});

for (const row of corpus.rows) test(row.id, () => {
  const formats = row.entry ? ['direct'] : ['cades', 'jades', 'pades'];
  assert.deepEqual(documentRuleResults(corpus, row), Object.fromEntries(formats.map(format => [format, row.expected])));
});
