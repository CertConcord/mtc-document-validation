import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawRetirementClosure} from './raw-retirement-closure.mjs';

const json = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = json('raw-retirement-relative.json');
const vectors = json('raw-retirement-relative-cases.json');
const base = json(corpus.baseCorpus);
const mldsa = json(corpus.mldsaCorpus);
const publicationCorpus = json('raw-publication-witness.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const decode = item => Buffer.from(item.base64, 'base64');
const envelope = item => ({raw: Buffer.from(item.rawBase64, 'base64'), signature: Buffer.from(item.signatureBase64, 'base64')});
const publication = () => ({entries: publicationCorpus.entries.slice(0, 5).map(decode),
  head: envelope(publicationCorpus.heads.five), monitor: envelope(publicationCorpus.observations.five),
  anchor: structuredClone(publicationCorpus.anchor), proof: Buffer.from(publicationCorpus.proofs.five, 'hex')});
function originals(p) {
  const objects = Object.fromEntries(Object.entries(base.objects).map(([id, item]) => [id, decode(item)]));
  for (const [id, item] of Object.entries(corpus.addedObjects)) objects[id] = decode(item);
  objects['publication-head'] = Buffer.concat([p.head.raw, p.head.signature]);
  objects['monitor-observation'] = Buffer.concat([p.monitor.raw, p.monitor.signature]);
  objects['consistency-proof'] = p.proof;
  for (const [index, entry] of p.entries.entries()) objects[`log-entry:${index}`] = entry;
  return objects;
}

test('relative retirement corpus records exact bytes and keeps the earlier receipts', () => {
  assert.equal(corpus.format, 'original-retirement-relative-v1');
  assert.equal(vectors.format, 'original-retirement-relative-cases-v1');
  for (const item of Object.values(corpus.addedObjects)) {
    assert.equal(decode(item).length, item.bytes);
    assert.equal(sha(decode(item)), item.sha256);
  }
  const bundle = corpus.bundles.relative;
  for (const item of [bundle.manifest, ...Object.values(bundle.receipts)]) {
    assert.equal(sha(Buffer.from(item.rawBase64, 'base64')), item.rawSha256);
    assert.equal(sha(Buffer.from(item.signatureBase64, 'base64')), item.signatureSha256);
  }
  for (const [id, item] of Object.entries(mldsa.bundles.valid.receipts)) assert.deepEqual(bundle.receipts[id], item);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const p = publication(), original = originals(p);
  const bundle = vector.bundle === 'standaloneFive' ? mldsa.bundles.valid : corpus.bundles[vector.bundle];
  const retrieved = Object.entries(bundle.receipts).map(([id, item]) => ({id, bytes: Buffer.from(original[id]), receipt: envelope(item)}));
  let code;
  try {
    const r = assessRawRetirementClosure({policy: structuredClone(corpus.policies[vector.policy]), publication: p,
      manifest: envelope(bundle.manifest), retrieved, checkAt: base.checkAt});
    code = r.decision === 'BOUND_RETIREMENT_RETRIEVAL_CLAIMS' ? r.decision : (r.reasons?.[0]?.code ?? r.decision);
  } catch (e) { code = e.code; }
  assert.equal(code, vector.expected);
});
