import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {landmarkExpiredRowResult} from './mtc-landmark-expired-rows-run.mjs';

const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-mtc-landmark-expired-rows.json', import.meta.url)));

test('the corpus of expired landmark rows records exact bytes', () => {
  assert.equal(corpus.format, 'mtc-landmark-expired-rows-v1');
  assert.equal(corpus.cases.length, 340);
  const {message, signature, note} = corpus.checkpoint;
  for (const item of [message, signature, note, ...Object.values(corpus.publications), ...corpus.certificates, ...corpus.responses]) {
    const bytes = Buffer.from(item.base64, 'base64');
    assert.equal(bytes.length, item.bytes);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256);
  }
});

for (const c of corpus.cases) test(c.id, () => assert.equal(landmarkExpiredRowResult(corpus, c), c.expected));
