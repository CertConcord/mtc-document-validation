import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawAuthorityHistory, parseAuthorityEntry, verifyAuthorityEntry} from './raw-authority-history.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-authority-mldsa.json');
const vectors = load('raw-authority-mldsa-cases.json');
const b64 = v => Buffer.from(v, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const document = b64(corpus.document.base64);
const sourceKey = {issuer: corpus.policy.requirements[0].publicKeySpkiBase64,
  action: corpus.policy.requirements[1].publicKeySpkiBase64};

test('ML-DSA authority corpus records exact bytes and keys', () => {
  assert.equal(corpus.format, 'original-authority-mldsa-corpus-v1');
  assert.equal(vectors.format, 'original-authority-mldsa-cases-v1');
  assert.equal(sha(document), corpus.document.sha256);
  for (const item of Object.values(corpus.objects)) {
    assert.equal(sha(b64(item.rawBase64)), item.rawSha256);
    assert.equal(sha(b64(item.signatureBase64)), item.signatureSha256);
  }
  for (const item of Object.values(corpus.entries)) assert.equal(sha(b64(item.base64)), item.sha256);
  assert.equal(sha(b64(sourceKey.issuer)), corpus.publicKeySha256['authority-issuer-mldsa87']);
  // The issuer record holds a closing brace inside a JSON string, before its real end.
  const raw = b64(corpus.objects['issuer-1'].rawBase64);
  assert.ok(raw.indexOf(0x7d) < raw.length - 1);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const run = () => assessRawAuthorityHistory({stateAt: vectors.stateAt, knownAt: vectors.knownAt, policy: corpus.policy,
    records: vector.records.map(id => ({rawBase64: corpus.objects[id].rawBase64,
      signatureBase64: corpus.objects[id].signatureBase64})), document});
  if (vector.expected === 'BOUND_CLAIMS') assert.equal(run().decision, 'BOUND_CLAIMS');
  else assert.throws(run, {code: vector.expected});
});

for (const vector of vectors.entryCases) test(vector.id, () => {
  const run = () => verifyAuthorityEntry(parseAuthorityEntry(b64(corpus.entries[vector.entry].base64)), sourceKey[vector.source]);
  if (vector.expected === 'VERIFIED') {
    run();
    const parsed = parseAuthorityEntry(b64(corpus.entries[vector.entry].base64));
    assert.deepEqual(parsed.raw, b64(corpus.objects[vector.entry].rawBase64));
  } else assert.throws(run, {code: vector.expected});
});
