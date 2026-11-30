import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawRetirementClosure, assessRetirementChain} from './raw-retirement-closure.mjs';

const json = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = json('raw-retirement-chain.json');
const vectors = json('raw-retirement-chain-cases.json');
const base = json(json(corpus.baseCorpus).baseCorpus);
const pub = json('raw-publication-witness.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const decode = item => Buffer.from(item.base64, 'base64');
const envelope = item => ({raw: Buffer.from(item.rawBase64, 'base64'), signature: Buffer.from(item.signatureBase64, 'base64')});
const publication = () => ({entries: pub.entries.slice(0, 5).map(decode), head: envelope(pub.heads.five),
  monitor: envelope(pub.observations.five), anchor: structuredClone(pub.anchor), proof: Buffer.from(pub.proofs.five, 'hex')});
function originals(p) {
  const objects = Object.fromEntries(Object.entries(base.objects).map(([id, item]) => [id, decode(item)]));
  objects['publication-head'] = Buffer.concat([p.head.raw, p.head.signature]);
  objects['monitor-observation'] = Buffer.concat([p.monitor.raw, p.monitor.signature]);
  objects['consistency-proof'] = p.proof;
  for (const [index, entry] of p.entries.entries()) objects[`log-entry:${index}`] = entry;
  for (const [id, item] of Object.entries(corpus.renewals)) objects[id] = decode(item);
  return objects;
}

test('retirement chain corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-retirement-chain-corpus-v1');
  assert.equal(vectors.format, 'original-retirement-chain-cases-v1');
  for (const item of [corpus.v1Manifest, ...Object.values(corpus.receipts), ...Object.values(corpus.chains).flat()]) {
    assert.equal(sha(Buffer.from(item.rawBase64, 'base64')), item.rawSha256);
    assert.equal(sha(Buffer.from(item.signatureBase64, 'base64')), item.signatureSha256);
  }
  for (const item of Object.values(corpus.renewals)) assert.equal(sha(decode(item)), item.sha256);
  assert.equal(Buffer.from(corpus.policy.inventoryPublicKeySpkiBase64, 'base64').length,
    Buffer.from(corpus.policy.archivePublicKeySpkiBase64, 'base64').length);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const p = publication(), original = originals(p);
  const policy = structuredClone(corpus.policy);
  for (const id of vector.extraRequired ?? [])
    policy.required.push({id, role: id.startsWith('preservation-evidence') ? 'preservation-evidence'
      : id.startsWith('historical-status') ? 'historical-status' : 'original-document'});
  const retrieved = Object.entries(corpus.receipts).filter(([id]) =>
    [...corpus.policy.required.map(x => x.id), ...(vector.extraRequired ?? [])].includes(id) || !Object.hasOwn(corpus.renewals, id))
    .map(([id, item]) => ({id, bytes: Buffer.from(original[id]), receipt: envelope(item)}));
  const run = () => vector.v1
    ? assessRawRetirementClosure({policy, publication: p, manifest: envelope(corpus.v1Manifest), retrieved, checkAt: corpus.checkAt})
    : assessRetirementChain({policy, publication: p, retrieved, checkAt: corpus.checkAt,
      chain: vector.v1AsChain ? [envelope(corpus.v1Manifest)] : corpus.chains[vector.chain].map(envelope)});
  let outcome;
  try {
    const r = run();
    outcome = r.decision === 'BOUND_RETIREMENT_RETRIEVAL_CLAIMS' ? r.decision : (r.reasons?.[0]?.code ?? r.decision);
    if (vector.chain && r.decision === 'BOUND_RETIREMENT_RETRIEVAL_CLAIMS') {
      assert.equal(r.chainLength, corpus.chains[vector.chain].length);
      assert.deepEqual(r.manifestSha256s, corpus.chains[vector.chain].map(x => x.rawSha256));
    }
  } catch (error) {
    if (!error.code) throw error;
    outcome = error.code;
  }
  assert.equal(outcome, vector.expected);
});
