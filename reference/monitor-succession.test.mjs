import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {resolveAuthorityHistory} from './history-resolution.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-monitor-succession.json');
const vectors = load('raw-monitor-succession-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

const signedHead = (item, entries) => ({entries, anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
  head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
  monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}});
const head = name => signedHead(corpus.heads[name], corpus.heads[name].entryIds.map(id => b64(corpus.records[id].base64)));
const statusHead = name => signedHead(corpus.status.heads[name],
  corpus.status.heads[name].entryIds.map(id => b64(corpus.status.records[id].derBase64)));

test('monitor succession corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-monitor-succession-corpus-v1');
  assert.equal(vectors.format, 'original-monitor-succession-cases-v1');
  for (const [id, item] of Object.entries(corpus.records)) {
    assert.equal(b64(item.base64).length, item.bytes, id);
    assert.equal(sha(b64(item.base64)), item.sha256, id);
  }
});

// The section 3.3.1 policy of one log: monitor A, and the listed monitorSuccession unless the case has none.
// reuseKey gives an entry another monitor's key or the log key, reuseId another monitor's ID, until its until.
function publicationPolicy(log, vector) {
  const policy = {...log, monitorId: corpus.monitors.A.monitorId,
    monitorPublicKeySpkiBase64: corpus.monitors.A.monitorPublicKeySpkiBase64};
  const names = vector.succession === undefined ? vectors.defaults.succession : vector.succession;
  if (names === null) return policy;
  policy.monitorSuccession = names.map(name => {
    const row = {...corpus.monitors[name]};
    if (vector.reuseKey?.[0] === name) row.monitorPublicKeySpkiBase64 = vector.reuseKey[1] === 'log' ?
      log.logPublicKeySpkiBase64 : corpus.monitors[vector.reuseKey[1]].monitorPublicKeySpkiBase64;
    if (vector.reuseId?.[0] === name) row.monitorId = corpus.monitors[vector.reuseId[1]].monitorId;
    if (vector.until?.[name] !== undefined) row.until = vector.until[name];
    return row;
  });
  return policy;
}

for (const vector of vectors.cases) test(vector.id, () => {
  if (vector.format === 'status') return statusCase(vector);
  const d = vectors.defaults;
  const run = () => resolveAuthorityHistory({document: b64(corpus.document.base64), stateAt: d.stateAt, knownAt: d.knownAt,
    evaluatedAt: d.evaluatedAt, authorityPolicy: structuredClone(corpus.authorityPolicy), premises: structuredClone(d.premises),
    publicationPolicy: publicationPolicy(corpus.logs.authority, vector), resolutionHead: head(vector.head),
    laterHeads: vector.laterHeads.map(head)});
  if (vector.expected !== 'HISTORY_FACTS_RESOLVED') return assert.throws(run, {code: vector.expected});
  const result = run();
  assert.equal(result.decision, 'HISTORY_FACTS_RESOLVED');
  assert.ok(result.facts.some(f => f.sourceId === 'issuer-registry-rotating' && f.decision === 'ALLOW'));
});

function statusCase(vector) {
  const st = corpus.status, source = load('raw-status-der.json');
  const run = () => resolveStatusHistory({targetDer: b64(source.objects.leaf.derBase64), issuerDer: b64(source.objects.ca.derBase64),
    evaluatedAt: st.Tc + 3600, statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:1000',
      scope: 'issuer:fixture-ca', sourceId: 'fixture-crl', kind: 'CRL', crlDistributionPoint: 'http://status.example.test/fixture.crl',
      compromiseMode: 'use-invalidity-date', issuerSha256: source.objects.ca.sha256},
    publicationPolicy: publicationPolicy(corpus.logs.status, vector), premises: {sourceRoster: ['fixture-crl'], rosterComplete: true,
      noBypass: true, publicationDeadlineSeconds: 100, headObservedAt: st.Ta + 122},
    resolutionHead: statusHead(vector.head), laterHeads: vector.laterHeads.map(statusHead)});
  if (vector.expected !== 'HISTORY_FACTS_RESOLVED') return assert.throws(run, {code: vector.expected});
  assert.equal(run().decision, 'HISTORY_FACTS_RESOLVED');
}
