import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {resolveAuthorityHistory} from './history-resolution.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-log-key-succession.json');
const vectors = load('raw-log-key-succession-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

function signedHead(item, entries) {
  const head = {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)};
  if (item.head.transitionSignatureBase64) head.transitionSignature = b64(item.head.transitionSignatureBase64);
  return {entries, anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'), head,
    monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}};
}
const head = name => signedHead(corpus.heads[name], corpus.heads[name].entryIds.map(id => b64(corpus.records[id].base64)));
const statusHead = name => signedHead(corpus.status.heads[name],
  corpus.status.heads[name].entryIds.map(id => b64(corpus.status.records[id].derBase64)));

test('log key succession corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-log-key-succession-corpus-v1');
  assert.equal(vectors.format, 'original-log-key-succession-cases-v1');
  for (const [id, item] of Object.entries(corpus.records)) {
    assert.equal(b64(item.base64).length, item.bytes, id);
    assert.equal(sha(b64(item.base64)), item.sha256, id);
  }
});

// The section 3.3.1 policy of one log: its policy key, monitor A, and the listed logKeySuccession unless the case
// has none. A listed name may be a monitor (A, B) to give a log key a monitor's key; until bounds listed keys;
// monitors lists a monitorSuccession.
function publicationPolicy(log, defaults, vector) {
  const keyOf = name => corpus.logKeys[name] ?? corpus.monitors[name].monitorPublicKeySpkiBase64;
  const policy = {logId: log.logId, logPublicKeySpkiBase64: corpus.logKeys[log.policyKey],
    monitorId: corpus.monitors.A.monitorId, monitorPublicKeySpkiBase64: corpus.monitors.A.monitorPublicKeySpkiBase64};
  if (vector.monitors) policy.monitorSuccession = vector.monitors.map(name => ({...corpus.monitors[name]}));
  const names = vector.keys === undefined ? defaults : vector.keys;
  if (names !== null) policy.logKeySuccession = names.map(name => ({logPublicKeySpkiBase64: keyOf(name),
    ...(vector.until?.[name] === undefined ? {} : {until: vector.until[name]})}));
  return policy;
}

for (const vector of vectors.cases) test(vector.id, () => {
  if (vector.format === 'status') return statusCase(vector);
  const d = vectors.defaults;
  const run = () => resolveAuthorityHistory({document: b64(corpus.document.base64), stateAt: d.stateAt, knownAt: d.knownAt,
    evaluatedAt: d.evaluatedAt, authorityPolicy: structuredClone(corpus.authorityPolicy), premises: structuredClone(d.premises),
    publicationPolicy: publicationPolicy(corpus.logs.authority, d.keys, vector), resolutionHead: head(vector.head),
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
    publicationPolicy: publicationPolicy(corpus.logs.status, vectors.defaults.statusKeys, vector), premises: {sourceRoster: ['fixture-crl'],
      rosterComplete: true, noBypass: true, publicationDeadlineSeconds: 100, headObservedAt: st.Ta + 122},
    resolutionHead: statusHead(vector.head), laterHeads: vector.laterHeads.map(statusHead)});
  if (vector.expected !== 'HISTORY_FACTS_RESOLVED') return assert.throws(run, {code: vector.expected});
  assert.equal(run().decision, 'HISTORY_FACTS_RESOLVED');
}
