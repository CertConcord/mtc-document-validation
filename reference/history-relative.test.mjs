import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {resolveStatusHistory} from './status-resolution.mjs';
import {assessHistory} from './history.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-history-relative.json');
const vectors = load('raw-history-relative-cases.json');
const status = load(corpus.statusCorpus);
const rel = load(status.relative.corpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const relative = name => ({policy: structuredClone(status.policies.base), landmarkPublication: b64(rel.publication.base64),
  checkpointSignatures: status.certificates[name].checkpoints.map(c => ({idHex: c.idHex, message: b64(c.message),
    signature: b64(c.signature)})), subtreeConsistencyProof: Buffer.alloc(0)});
const head = name => {
  const item = corpus.heads[name];
  return {entries: item.entryIds.map(id => b64(status.records[id].base64)), anchor: item.anchor,
    proof: Buffer.from(item.proofHex, 'hex'),
    head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
    monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}};
};

test('relative history corpus is pinned to the relative status records', () => {
  assert.equal(corpus.format, 'original-history-relative-corpus-v1');
  assert.equal(vectors.format, 'original-history-relative-cases-v1');
  for (const item of Object.values(corpus.heads)) for (const id of item.entryIds)
    assert.equal(sha(b64(status.records[id].base64)), status.records[id].sha256);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const issuerDer = b64(status.issuers.ca.base64);
  const certificate = vector.certificate ?? 'ed25519';
  const input = {targetDer: b64(status.certificates[certificate].certificate.base64), issuerDer,
    relative: relative(certificate), evaluatedAt: vectors.defaults.evaluatedAt,
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:01000000000000',
      scope: 'issuer:relative-ca', sourceId: status.status.sourceId, kind: vector.kind,
      crlDistributionPoint: status.status.crlDistributionPoint, compromiseMode: status.status.compromiseMode,
      issuerSha256: sha(issuerDer)},
    publicationPolicy: corpus.publicationPolicy, premises: {...vectors.defaults.premises},
    resolutionHead: head(vector.head), laterHeads: []};
  switch (vector.mutation) {
    case 'also-mtc-policy': input.mtcPolicy = {...input.relative.policy, representation: 'standalone'}; break;
    case 'other-checkpoints': input.relative = relative('ml-dsa-87'); break;
    case 'standalone-policy': input.mtcPolicy = {...input.relative.policy, representation: 'standalone'}; delete input.relative; break;
  }
  const run = () => resolveStatusHistory(input);
  if (vector.expected !== 'HISTORY_FACTS_RESOLVED') {
    assert.throws(run, {code: vector.expected});
    return;
  }
  const result = run();
  assert.equal(result.decision, vector.expected);
  assert.equal(result.facts.length, vector.facts);
  assert.ok(!Object.hasOwn(result, 'VALID'));
  const policy = {profileId: result.stream.profileId, requirements: [{role: result.stream.role,
    subjectId: result.stream.subjectId, scope: result.stream.scope, sourceId: result.stream.sourceId}]};
  assert.equal(assessHistory({stateAt: vector.history.stateAt, knownAt: vector.history.knownAt, policy,
    facts: result.facts}).decision, vector.history.expected);
});
