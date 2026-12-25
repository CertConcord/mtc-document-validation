import test from 'node:test';
import assert from 'node:assert/strict';
import {X509Certificate, createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessHistory} from './history.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../${name}`, import.meta.url)));
const vectors = load('vectors/raw-history-earlier-records-cases.json'), corpus = load(vectors.corpus);
const {sourceId, times, heads, publicationPolicy} = corpus, b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64), sha = id => corpus.objects[id].sha256;
const at = minutes => times.start + 60 * minutes, minutes = seconds => (seconds - times.start) / 60, EVALUATED = at(times.evaluatedMinutes);

test('the history earlier records corpus records exact bytes', () => {
  assert.equal(corpus.format, 'history-earlier-records-v1');
  assert.equal(vectors.format, 'history-earlier-records-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(createHash('sha256').update(d(id)).digest('hex'), item.sha256, id);
  }
});

const head = id => {
  const item = heads[id], signed = ({rawBase64, signatureBase64}) => ({raw: b64(rawBase64), signature: b64(signatureBase64)});
  return {entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'), head: signed(item.head), monitor: signed(item.monitor)};
};
const resolve = c => resolveStatusHistory({targetDer: d(c.target ?? 'target'), issuerDer: d('ca'), mtcPolicy: structuredClone(corpus.mtcPolicy), evaluatedAt: EVALUATED,
  statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'target', scope: 'issuer', kind: c.kind, issuerSha256: sha('ca'), sourceId,
    crlDistributionPoint: c.kind === 'CRL' ? corpus.crlDistributionPoint : null, compromiseMode: c.compromiseMode ?? 'use-invalidity-date'}, publicationPolicy,
  premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true, publicationDeadlineSeconds: 60, headObservedAt: at(heads[c.head].minute)},
  resolutionHead: head(c.head), ...(c.laterHead ? {laterHeads: [head(c.laterHead)]} : {})});
const stateMinutes = (c, value) => value === 'notBefore' ? minutes(new X509Certificate(d(c.target)).validFromDate.getTime() / 1000) : value;

for (const c of vectors.cases) test(c.id, () => {
  if (c.throws) return assert.throws(() => resolve(c), {code: c.throws});
  const r = resolve(c);
  assert.deepEqual([r.decision, r.reason], c.bounded ? ['BOUNDED', c.bounded] : ['HISTORY_FACTS_RESOLVED', null]);
  if (c.bounded) return;
  assert.deepEqual(r.facts.map(f => [f.decision, minutes(f.stateFrom), f.stateUntil === Number.MAX_SAFE_INTEGER ? null : minutes(f.stateUntil)]),
    c.facts.map(([decision, from, until]) => [decision, stateMinutes(c, from), until]));
  assert.deepEqual([r.stream.recordSha256, minutes(r.stream.nextUpdate), minutes(r.facts[0].knowledgeFrom)], [sha(c.record), c.nextUpdate, c.knowledgeFrom]);
  assert.equal(r.stream.knowledgeThrough, Math.min(at(c.nextUpdate), at(heads[c.head].minute) - 60));
  // A state from which any record of the head says that the signer is revoked is never satisfied.
  const denied = c.facts.find(([decision]) => decision === 'DENY');
  if (denied) for (const state of [denied[1], denied[1] + 1, 200]) for (const known of [state, 600, 1200]) if (known >= state)
    assert.notEqual(assessHistory({stateAt: at(state), knownAt: at(known), facts: r.facts, policy: {profileId: 'documents:v1',
      requirements: [{role: 'certificate-status', subjectId: 'target', scope: 'issuer', sourceId}]}}).decision, 'SATISFIED');
});
