import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {resolveStatusHistory} from './status-resolution.mjs';

// A target with a held form fault in a status history (profile sections P1.2.19 and P2.3), beside the fault-free target
// with the same issuer and serial, on the same records and heads.
const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-held-history.json', import.meta.url)));
const {sourceId, times, heads, publicationPolicy} = corpus, b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64), sha = id => corpus.objects[id].sha256;
const FOREVER = Number.MAX_SAFE_INTEGER;

test('the held history corpus records exact bytes', () => {
  assert.equal(corpus.format, 'held-history-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(createHash('sha256').update(d(id)).digest('hex'), item.sha256, id);
  }
  for (const item of Object.values(heads)) assert(item.entryIds.every(id => corpus.objects[id]));
  assert(corpus.cases.every(c => [c.head, c.laterHead ?? c.head].every(id => heads[id]) && corpus.objects[c.target]));
});

const head = id => {
  const item = heads[id], signed = ({rawBase64, signatureBase64}) => ({raw: b64(rawBase64), signature: b64(signatureBase64)});
  return {entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'), head: signed(item.head),
    monitor: signed(item.monitor)};
};
const caOf = c => c.path === 'ordinary' ? 'ordinary-issuer' : 'mtc-issuer';
// witnessKeyUnavailable: the policy lists the witness without its key.
const policyOf = c => {
  const policy = structuredClone(corpus.mtcPolicy);
  if (c.witnessKeyUnavailable) delete policy.cosigners.find(x => x.role === 'witness').publicKeySpkiBase64;
  return policy;
};
const resolve = c => resolveStatusHistory({targetDer: d(c.target), issuerDer: d(caOf(c)), evaluatedAt: times.evaluatedAt,
  ...(c.path === 'mtc' ? {mtcPolicy: policyOf(c)} : {}),
  // A landmark-relative target: the landmark publication and the CA's direct checkpoint of its tree of size 1.
  ...(c.path === 'relative' ? {relative: {policy: structuredClone(corpus.relativePolicy), landmarkPublication: d('landmark'),
    checkpointSignatures: [{idHex: corpus.relativePolicy.caIdHex, message: d(`${c.target}-checkpoint`),
      signature: d(`${c.target}-checkpoint-signature`)}], subtreeConsistencyProof: Buffer.alloc(0)}} : {}),
  // The responder rows: the CA's CRL that shows the delegated responder's status.
  ...(c.responder ? {responderCrlDer: d('responder-crl')} : {}),
  statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'target', scope: 'issuer', sourceId, kind: c.kind ?? 'OCSP',
    compromiseMode: 'use-invalidity-date', crlDistributionPoint: c.kind === 'CRL' ? corpus.crlDistributionPoint : null, issuerSha256: sha(caOf(c)),
    ...(c.responder ? {responderCrlSha256: sha('responder-crl'), responderCrlDistributionPoint: corpus.responderCrlDistributionPoint} : {})},
  publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true, publicationDeadlineSeconds: 60,
    headObservedAt: times.head},
  resolutionHead: head(c.head), ...(c.laterHead ? {laterHeads: [head(c.laterHead)]} : {})});
// The facts of a call, or none for a throw or a bounded result; the target hash of each fact is the call's own.
const factsOf = c => {
  try {
    const r = resolve(c);
    if (r.decision === 'BOUNDED') return [];
    assert.equal(r.decision, 'HISTORY_FACTS_RESOLVED');
    assert(r.facts.every(f => f.targetSha256 === sha(c.target)));
    return r.facts.map(({targetSha256, ...f}) => f);
  } catch (error) {
    if (error.code === c.throws) return [];
    throw error;
  }
};
const byId = Object.fromEntries(corpus.cases.map(c => [c.id, c]));

for (const c of corpus.cases) test(c.id, () => {
  if (c.throws) return assert.throws(() => resolve(c), {code: c.throws});
  const r = resolve(c);
  assert.deepEqual([r.decision, r.reason], c.bounded ? ['BOUNDED', c.bounded] : ['HISTORY_FACTS_RESOLVED', null]);
  if (c.bounded) return;
  assert.deepEqual(r.facts.map(f => [f.decision, f.stateFrom - times.start, f.stateUntil === FOREVER ? null : f.stateUntil - times.start]),
    c.facts);
  // A held target has the DENY facts of the fault-free target on the same records, and only facts that target has.
  if (!c.control) return;
  const facts = factsOf(c), control = factsOf(byId[c.control]), deny = list => list.filter(f => f.decision === 'DENY');
  assert.deepEqual(deny(facts), deny(control));
  for (const f of facts) assert(control.some(x => JSON.stringify(x) === JSON.stringify(f)));
});

test('a held target gains no ALLOW fact and no UNKNOWN fact the fault-free target lacks', () => {
  const held = corpus.cases.filter(c => c.control);
  assert.equal(held.length, 98);
  for (const c of held) {
    const facts = factsOf(c), control = factsOf(byId[c.control]);
    assert(!facts.some(f => f.decision === 'ALLOW'), c.id);
    for (const f of facts.filter(x => x.decision === 'UNKNOWN')) assert(control.some(x => JSON.stringify(x) === JSON.stringify(f)), c.id);
  }
});
