import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawRetirementClosure} from './raw-retirement-closure.mjs';

const json = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const monitors = json('raw-retirement-monitors.json');
const vectors = json('raw-retirement-monitors-cases.json');
const corpus = json(monitors.baseCorpus);
const base = json(corpus.baseCorpus);
const publicationCorpus = json('raw-publication-witness.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const decode = item => Buffer.from(item.base64, 'base64');
const envelope = item => ({raw: Buffer.from(item.rawBase64, 'base64'), signature: Buffer.from(item.signatureBase64, 'base64')});
const publication = () => ({entries: publicationCorpus.entries.slice(0, 5).map(decode),
  head: envelope(publicationCorpus.heads.five), monitor: envelope(publicationCorpus.observations.five),
  anchor: structuredClone(publicationCorpus.anchor), proof: Buffer.from(publicationCorpus.proofs.five, 'hex')});
function originals(p) {
  const objects = Object.fromEntries(Object.entries(base.objects).map(([id, item]) => [id, decode(item)]));
  objects['publication-head'] = Buffer.concat([p.head.raw, p.head.signature]);
  objects['monitor-observation'] = Buffer.concat([p.monitor.raw, p.monitor.signature]);
  objects['consistency-proof'] = p.proof;
  for (const [index, entry] of p.entries.entries()) objects[`log-entry:${index}`] = entry;
  return objects;
}

test('retirement monitor corpus records its second monitor key', () => {
  assert.equal(monitors.format, 'original-retirement-monitors-corpus-v1');
  assert.equal(vectors.format, 'original-retirement-monitors-cases-v1');
  assert.equal(sha(Buffer.from(monitors.secondMonitor.monitorPublicKeySpkiBase64, 'base64')), monitors.secondMonitor.publicKeySha256);
});

// The closure policy with a monitorSuccession of its own monitor and a second one; secondKey gives the second
// monitor the inventory, archive or log key, until bounds the first monitor.
function policy(vector) {
  const p = structuredClone(corpus.policy);
  const pub = p.publicationPolicy;
  const other = {inventory: p.inventoryPublicKeySpkiBase64, archive: p.archivePublicKeySpkiBase64, log: pub.logPublicKeySpkiBase64};
  pub.monitorSuccession = [
    {monitorId: pub.monitorId, monitorPublicKeySpkiBase64: pub.monitorPublicKeySpkiBase64,
      ...(vector.until === undefined ? {} : {until: vector.until})},
    {monitorId: monitors.secondMonitor.monitorId,
      monitorPublicKeySpkiBase64: vector.secondKey ? other[vector.secondKey] : monitors.secondMonitor.monitorPublicKeySpkiBase64}];
  return p;
}

for (const vector of vectors.cases) test(vector.id, () => {
  const p = publication(), original = originals(p), bundle = corpus.bundles.valid;
  const retrieved = Object.entries(bundle.receipts).map(([id, item]) => ({id, bytes: Buffer.from(original[id]), receipt: envelope(item)}));
  let code;
  try {
    const r = assessRawRetirementClosure({policy: policy(vector), publication: p, manifest: envelope(bundle.manifest), retrieved,
      checkAt: base.checkAt});
    code = r.decision === 'BOUND_RETIREMENT_RETRIEVAL_CLAIMS' ? r.decision : (r.reasons?.[0]?.code ?? r.decision);
  } catch (e) { code = e.code; }
  assert.equal(code, vector.expected);
});
