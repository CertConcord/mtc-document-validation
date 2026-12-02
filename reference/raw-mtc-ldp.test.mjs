import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcLdpResponse} from './raw-mtc-ldp.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-mtc-ldp.json');
const vectors = load('raw-mtc-ldp-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const bytes = item => Buffer.from(item.base64, 'base64');

test('LDP response corpus records original byte extents and source', () => {
  assert.equal(corpus.format, 'original-mtc-ldp00-response-corpus-v1');
  assert.equal(vectors.format, 'original-mtc-ldp00-response-cases-v1');
  assert.equal(vectors.corpus, 'raw-mtc-ldp.json');
  assert.equal(sha(readFileSync(new URL(`../vectors/${corpus.sourceCorpus}`, import.meta.url))),
    corpus.sourceCorpusSha256);
  for (const item of [corpus.certificate, ...Object.values(corpus.responses)]) {
    assert.equal(bytes(item).length, item.bytes);
    assert.equal(sha(bytes(item)), item.sha256);
  }
});

for (const vector of vectors.cases) test(vector.id, () => {
  const policy = {...structuredClone(corpus.policy), ...vector.policyOverride};
  const result = assessRawMtcLdpResponse({certificateDer: bytes(corpus.certificate),
    responseBytes: bytes(corpus.responses[vector.response]), policy});
  assert.equal(result.decision, vector.expected);
  assert.equal(result.reason ?? null, vector.reason ?? null);
  if (vector.expected === 'LDP_RELATIVE_ISSUANCE_BOUND') {
    assert.equal(result.certificateSha256, corpus.certificate.sha256);
    assert.equal(result.landmarkPublicationSha256, policy.landmarkPublicationSha256);
    assert.deepEqual(result.admittedRoles, ['ca']);
    assert.equal(result.mtcRevision, '08');
    assert.equal(result.proofCount, vector.response === 'direct' ? 1 : 2);
    assert.equal(result.checkpointTreeSize, vector.response === 'direct' ? 5 : 6);
  }
});
