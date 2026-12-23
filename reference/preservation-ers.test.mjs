import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawRetirementClosure} from './raw-retirement-closure.mjs';

const json = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = json('raw-preservation-ers.json');
const vectors = json('raw-preservation-ers-cases.json');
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
const ids = {primary: 'preservation-evidence', second: 'preservation-evidence:ers-2'};

function originals(p) {
  const objects = Object.fromEntries(Object.entries(base.objects).map(([id, item]) => [id, decode(item)]));
  objects['publication-head'] = Buffer.concat([p.head.raw, p.head.signature]);
  objects['monitor-observation'] = Buffer.concat([p.monitor.raw, p.monitor.signature]);
  objects['consistency-proof'] = p.proof;
  for (const [index, entry] of p.entries.entries()) objects[`log-entry:${index}`] = entry;
  return objects;
}

test('preservation evidence corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-preservation-ers-corpus-v1');
  assert.equal(vectors.format, 'original-preservation-ers-cases-v1');
  for (const item of Object.values(corpus.records)) assert.equal(sha(decode(item)), item.sha256);
  for (const item of [...Object.values(corpus.manifests), ...Object.values(corpus.commonReceipts),
    ...Object.values(corpus.receipts).flatMap(Object.values)]) {
    assert.equal(sha(b64(item.rawBase64)), item.rawSha256);
    assert.equal(sha(b64(item.signatureBase64)), item.signatureSha256);
  }
});

for (const vector of vectors.cases) test(vector.id, () => {
  const p = publication(), original = originals(p);
  const policy = structuredClone(corpus.policy);
  if (vector.evidence.second) policy.required.push({id: ids.second, role: 'preservation-evidence'});
  if (!vector.noPolicy) policy.preservationEvidence = {objectId: vector.objectId ?? 'document', timestampEvidence:
    Object.fromEntries(Object.entries(vector.evidence).filter(([, [, t]]) => t).map(([slot, [, t]]) => [ids[slot], t.map(row => row.map(n => tsas[n]))]))};
  const retrieved = Object.entries(corpus.commonReceipts).map(([id, item]) => ({id, bytes: Buffer.from(original[id]), receipt: envelope(item)}));
  for (const [slot, [record]] of Object.entries(vector.evidence))
    retrieved.push({id: ids[slot], bytes: decode(corpus.records[record]), receipt: envelope(corpus.receipts[record][slot])});
  let outcome, result;
  try {
    result = assessRawRetirementClosure({policy, publication: p, manifest: envelope(corpus.manifests[vector.manifest]), retrieved, checkAt: corpus.checkAt});
    outcome = result.decision === 'BOUND_RETIREMENT_RETRIEVAL_CLAIMS' ? result.decision : result.reasons[0].code;
    if (vector.id.endsWith('unsupported-and-rejected')) assert.equal(result.decision, 'REJECTED');
  } catch (error) {
    if (!error.code) throw error;
    outcome = error.code;
  }
  assert.equal(outcome, vector.expected);
  if (outcome === 'RETIREMENT_PRESERVATION_INVALID') assert.equal(result.decision, 'REJECTED');
  if (outcome === 'RETIREMENT_PRESERVATION_INDETERMINATE') assert.equal(result.decision, 'INDETERMINATE');
  if (vector.id.endsWith('-not-an-evidence-record')) assert.equal(result.decision, 'UNSUPPORTED');
  if (outcome === 'BOUND_RETIREMENT_RETRIEVAL_CLAIMS' && !vector.noPolicy) {
    assert.equal(result.preservation.length, Object.keys(vector.evidence).length);
    for (const row of result.preservation) assert.ok(BigInt(row.existenceAtMicros) > 0n);
    assert.equal(result.latestExistenceAtMicros, result.preservation.map(r => BigInt(r.existenceAtMicros))
      .reduce((a, b) => (a > b ? a : b)).toString());
  }
});
