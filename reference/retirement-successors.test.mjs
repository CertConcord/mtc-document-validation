import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawRetirementClosure} from './raw-retirement-closure.mjs';

const json = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const fixture = json('raw-retirement-successors.json');
const vectors = json('raw-retirement-successors-cases.json');
const corpus = json(fixture.baseCorpus);
const base = json(corpus.baseCorpus);
const publicationCorpus = json('raw-publication-witness.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const decode = item => Buffer.from(item.base64, 'base64');
const envelope = item => ({raw: Buffer.from(item.rawBase64, 'base64'), signature: Buffer.from(item.signatureBase64, 'base64')});

// The closure head of the base corpus with the bundle's monitor observation or head signature.
const publication = bundle => ({entries: publicationCorpus.entries.slice(0, 5).map(decode),
  head: envelope(bundle.head ?? publicationCorpus.heads.five), monitor: envelope(bundle.monitor ?? publicationCorpus.observations.five),
  anchor: structuredClone(publicationCorpus.anchor), proof: Buffer.from(publicationCorpus.proofs.five, 'hex')});
function originals(p) {
  const objects = Object.fromEntries(Object.entries(base.objects).map(([id, item]) => [id, decode(item)]));
  objects['publication-head'] = Buffer.concat([p.head.raw, p.head.signature]);
  objects['monitor-observation'] = Buffer.concat([p.monitor.raw, p.monitor.signature]);
  objects['consistency-proof'] = p.proof;
  for (const [index, entry] of p.entries.entries()) objects[`log-entry:${index}`] = entry;
  return objects;
}

test('retirement successors corpus records its monitor and log keys and bundle digests', () => {
  assert.equal(fixture.format, 'original-retirement-successors-corpus-v1');
  assert.equal(vectors.format, 'original-retirement-successors-cases-v1');
  assert.equal(sha(Buffer.from(fixture.secondLogKey.logPublicKeySpkiBase64, 'base64')), fixture.secondLogKey.publicKeySha256);
  for (const row of Object.values(fixture.monitors))
    assert.equal(sha(Buffer.from(row.monitorPublicKeySpkiBase64, 'base64')), row.publicKeySha256, row.monitorId);
  for (const [name, bundle] of Object.entries(fixture.bundles))
    for (const item of [bundle.monitor ?? bundle.head, bundle.manifest, ...Object.values(bundle.receipts)]) {
      assert.equal(sha(Buffer.from(item.rawBase64, 'base64')), item.rawSha256, name);
      assert.equal(sha(Buffer.from(item.signatureBase64, 'base64')), item.signatureSha256, name);
    }
});

// The base closure policy with monitorSuccession [policy monitor, second, third] unless the case has none;
// until bounds the second monitor. logKeys lists [policy log key, second] ('listed'), or gives the second entry
// the inventory or archive key; logUntil bounds the first log key.
function policy(vector) {
  const p = structuredClone(corpus.policy);
  const pub = p.publicationPolicy;
  if (vector.succession === false) return p;
  const row = m => ({monitorId: m.monitorId, monitorPublicKeySpkiBase64: m.monitorPublicKeySpkiBase64});
  pub.monitorSuccession = [{monitorId: pub.monitorId, monitorPublicKeySpkiBase64: pub.monitorPublicKeySpkiBase64},
    {...row(fixture.monitors.second), ...(vector.until === undefined ? {} : {until: vector.until})}, row(fixture.monitors.third)];
  if (vector.logKeys) {
    const second = {listed: fixture.secondLogKey.logPublicKeySpkiBase64, inventory: p.inventoryPublicKeySpkiBase64,
      archive: p.archivePublicKeySpkiBase64}[vector.logKeys];
    pub.logKeySuccession = [{logPublicKeySpkiBase64: pub.logPublicKeySpkiBase64,
      ...(vector.logUntil === undefined ? {} : {until: vector.logUntil})}, {logPublicKeySpkiBase64: second}];
  }
  return p;
}

for (const vector of vectors.cases) test(vector.id, () => {
  // 'original' is the base corpus closure, signed by the policy log key and observed by the policy monitor.
  const bundle = vector.bundle === 'original' ? corpus.bundles.valid : fixture.bundles[vector.bundle];
  const p = publication(bundle), original = originals(p);
  const retrieved = Object.entries(bundle.receipts).map(([id, item]) => ({id, bytes: Buffer.from(original[id]), receipt: envelope(item)}));
  let code;
  try {
    const r = assessRawRetirementClosure({policy: policy(vector), publication: p, manifest: envelope(bundle.manifest), retrieved,
      checkAt: base.checkAt});
    code = r.decision === 'BOUND_RETIREMENT_RETRIEVAL_CLAIMS' ? r.decision : (r.reasons?.[0]?.code ?? r.decision);
  } catch (e) { code = e.code; }
  assert.equal(code, vector.expected);
});
