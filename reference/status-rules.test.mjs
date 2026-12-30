import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {statusRuleResult} from './status-rules-run.mjs';

const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-status-rules.json', import.meta.url)));

test('the status rules corpus records exact bytes', () => {
  assert.equal(corpus.format, 'status-rules-v1');
  assert.equal(corpus.cases.length, 503);
  for (const [id, item] of Object.entries(corpus.objects)) {
    const bytes = Buffer.from(item.derBase64, 'base64');
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
});

for (const c of corpus.cases) test(c.id, () => assert.equal(statusRuleResult(corpus, c), c.expected));
