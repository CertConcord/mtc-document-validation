import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {resolveStatusHistory} from './status-resolution.mjs';

// A target whose validity time has an octet above 0x7f in a status history (profile section P1.2.20), beside the fault-free
// target with the same issuer and serial, on the same records and heads: the time is its held time, a proven revocation
// decides, and the target gets no ALLOW.
const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-held-validity.json', import.meta.url)));
const {sourceId, times, heads, publicationPolicy} = corpus, b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64), sha = id => corpus.objects[id].sha256;
const FOREVER = Number.MAX_SAFE_INTEGER;

test('the held validity corpus records exact bytes', () => {
  assert.equal(corpus.format, 'held-validity-v1');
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
const inputOf = c => ({targetDer: d(c.target), issuerDer: d(caOf(c)), evaluatedAt: times.evaluatedAt,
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
const resolve = c => resolveStatusHistory(inputOf(c));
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
  assert.equal(held.length, 55);
  for (const c of held) {
    const facts = factsOf(c), control = factsOf(byId[c.control]);
    assert(!facts.some(f => f.decision === 'ALLOW'), c.id);
    for (const f of facts.filter(x => x.decision === 'UNKNOWN')) assert(control.some(x => JSON.stringify(x) === JSON.stringify(f)), c.id);
  }
});

test('the history reads its target from the input once', () => {
  for (const id of ['ordinary-not-after-revoked', 'ordinary-not-before-revoked', 'ordinary-clean-good']) {
    const c = corpus.cases.find(x => x.id === id), input = inputOf(c), der = input.targetDer;
    let reads = 0;
    Object.defineProperty(input, 'targetDer', {get() { reads++; return der; }});
    const expected = (() => { try { return resolveStatusHistory(inputOf(c)).decision; } catch (error) { return error.code; } })();
    const got = (() => { try { return resolveStatusHistory(input).decision; } catch (error) { return error.code; } })();
    assert.equal(got, expected, id);
    assert.equal(reads, 1, id);
  }
});
