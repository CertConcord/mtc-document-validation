import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRetirementChain} from './raw-retirement-closure.mjs';
import {compareEvidenceRecords} from './raw-ers.mjs';

const json = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = json('raw-preservation-continuity.json');
const vectors = json('raw-preservation-continuity-cases.json');
const base = json(json(corpus.baseCorpus).baseCorpus);
const pub = json('raw-publication-witness.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = v => Buffer.from(v, 'base64');
const decode = item => b64(item.base64);
const envelope = item => ({raw: b64(item.rawBase64), signature: b64(item.signatureBase64)});
const publication = () => ({entries: pub.entries.slice(0, 5).map(decode), head: envelope(pub.heads.five),
  monitor: envelope(pub.observations.five), anchor: structuredClone(pub.anchor), proof: Buffer.from(pub.proofs.five, 'hex')});
const rsaCorpus = json(corpus.timestampCorpora.rsa), mlCorpus = json(corpus.timestampCorpora.ml);
const rsaTsa = b64(rsaCorpus.objects.tsa.base64), rsaIssuer = b64(rsaCorpus.objects['tsa-ca'].base64);
const tsas = {rsa: {tsaDer: rsaTsa, issuerDer: rsaIssuer, policy: {issuerSha256: sha(rsaIssuer), tsaSha256: sha(rsaTsa),
  policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}},
  ml: {tsaDer: b64(mlCorpus.tsas['ml-dsa-87'].base64), issuerDer: b64(mlCorpus.issuer.base64), policy: mlCorpus.policies['ml-dsa-87']}};
const slot = n => n ? `preservation-evidence:${n}` : 'preservation-evidence';

function originals(p) {
  const objects = Object.fromEntries(Object.entries(base.objects).map(([id, item]) => [id, decode(item)]));
  objects['publication-head'] = Buffer.concat([p.head.raw, p.head.signature]);
  objects['monitor-observation'] = Buffer.concat([p.monitor.raw, p.monitor.signature]);
  objects['consistency-proof'] = p.proof;
  for (const [index, entry] of p.entries.entries()) objects[`log-entry:${index}`] = entry;
  return objects;
}

test('preservation continuity corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-preservation-continuity-corpus-v1');
  assert.equal(vectors.format, 'original-preservation-continuity-cases-v1');
  for (const item of Object.values(corpus.records)) assert.equal(sha(decode(item)), item.sha256);
  for (const item of [...Object.values(corpus.chains).flat(), ...Object.values(corpus.commonReceipts), ...Object.values(corpus.recordReceipts)]) {
    assert.equal(sha(b64(item.rawBase64)), item.rawSha256);
    assert.equal(sha(b64(item.signatureBase64)), item.signatureSha256);
  }
});

test('evidence record growth is structural', () => {
  const r = id => decode(corpus.records[id]);
  assert.deepEqual(compareEvidenceRecords(r('initial'), r('timestamp-renewed')), {growth: true, timestampRenewal: true, hashTreeRenewal: false});
  assert.deepEqual(compareEvidenceRecords(r('timestamp-renewed'), r('tree-renewed')), {growth: true, timestampRenewal: false, hashTreeRenewal: true});
  assert.deepEqual(compareEvidenceRecords(r('initial'), r('tree-renewed')), {growth: true, timestampRenewal: true, hashTreeRenewal: true});
  assert.equal(compareEvidenceRecords(r('tree-renewed'), r('initial')).reason, 'ERS_CONTINUITY_ALGORITHMS');
  assert.equal(compareEvidenceRecords(r('initial'), r('fresh-initial')).reason, 'ERS_CONTINUITY_CHAINS');
  assert.equal(compareEvidenceRecords(r('initial'), r('initial')).reason, 'ERS_CONTINUITY_NO_GROWTH');
  assert.equal(compareEvidenceRecords(r('tree-renewed'), r('first-chain-changed-last-extended')).reason, 'ERS_CONTINUITY_CHAINS');
});

for (const vector of vectors.cases) test(vector.id, () => {
  const p = publication(), original = originals(p);
  const layout = corpus.layouts[vector.layout];
  const recordsBySlot = layout.flat().map((name, n) => [slot(n), name]);
  const policy = structuredClone(corpus.policy);
  for (const [id] of recordsBySlot.slice(1)) policy.required.push({id, role: 'preservation-evidence'});
  policy.preservationEvidence = {objectId: 'document', continuity: vector.continuity,
    timestampEvidence: Object.fromEntries(recordsBySlot.map(([id, name]) => [id, corpus.chainsFor[name].map(row => row.map(t => tsas[t]))]))};
  const retrieved = Object.entries(corpus.commonReceipts).map(([id, item]) => ({id, bytes: Buffer.from(original[id]), receipt: envelope(item)}));
  for (const [id, name] of recordsBySlot.filter(([id]) => id !== vector.omit))
    retrieved.push({id, bytes: decode(corpus.records[name]), receipt: envelope(corpus.recordReceipts[`${name}@${id}`])});
  const r = assessRetirementChain({policy, publication: p, retrieved, checkAt: corpus.checkAt, chain: corpus.chains[vector.layout].map(envelope)});
  const outcome = r.decision === 'BOUND_RETIREMENT_RETRIEVAL_CLAIMS' ? r.decision : r.reasons[0].code;
  assert.equal(outcome, vector.expected);
  if (vector.expected === 'RETIREMENT_PRESERVATION_CONTINUITY') {
    assert.equal(r.decision, 'REJECTED');
    assert.equal(r.continuity.continuous, false);
  }
  if (vector.growth) {
    assert.equal(r.continuity.steps.filter(x => x.growth).length, vector.growth);
    assert.equal(r.continuity.continuous, true);
    assert.ok(BigInt(r.continuity.firstLowerBoundMicros) < BigInt(r.continuity.existenceAtMicros));
  }
  // A missing record leaves its steps unjudged: its own reason stands and the chain is not continuous.
  if (vector.omit) {
    assert.equal(r.decision, 'INDETERMINATE');
    assert.equal(r.continuity.steps.length, 0);
    assert.equal(r.continuity.continuous, false);
  }
});
