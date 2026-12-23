import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawErs} from './raw-ers.mjs';
import {assessRawTimestampToken} from './raw-timestamp.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-ers-sha512.json');
const vectors = load('raw-ers-sha512-cases.json');
const decode = item => Buffer.from(item.base64, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const rsa = load(corpus.timestampCorpora.rsa), ml = load(corpus.timestampCorpora.ml);
const rsaTsa = decode(rsa.objects.tsa), rsaIssuer = decode(rsa.objects['tsa-ca']);
const evidence = {
  rsa: {tsaDer: rsaTsa, issuerDer: rsaIssuer, policy: {issuerSha256: sha(rsaIssuer), tsaSha256: sha(rsaTsa),
    policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}},
  ml: {tsaDer: decode(ml.tsas['ml-dsa-87']), issuerDer: decode(ml.issuer), policy: ml.policies['ml-dsa-87']}};

test('SHA-512 renewal corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-ers-sha512-renewal-corpus-v1');
  assert.equal(vectors.format, 'original-ers-sha512-renewal-cases-v1');
  for (const item of [corpus.object, corpus.standaloneToken, ...Object.values(corpus.records)]) {
    assert.equal(decode(item).length, item.bytes);
    assert.equal(sha(decode(item)), item.sha256);
  }
});

for (const vector of vectors.cases) test(vector.id, () => {
  const result = assessRawErs({evidenceDer: decode(corpus.records[vector.record]), objectDer: decode(corpus.object),
    timestampEvidence: vector.tsas.map(row => row.map(name => evidence[name]))});
  assert.equal(result.decision, vector.expected);
  assert.deepEqual(result.reasons, vector.reason ? [vector.reason] : []);
  if (vector.expected === 'BOUND_CLAIMS') {
    assert.equal(result.observations.length, 2);
    assert.ok(BigInt(result.observations[1].genTimeMicros) > BigInt(result.observations[0].genTimeMicros));
  }
});

for (const vector of vectors.timestampCases) test(vector.id, () => {
  const result = assessRawTimestampToken({tokenDer: decode(corpus.standaloneToken), coveredDer: decode(corpus.object), ...evidence.ml});
  assert.equal(result.decision, vector.expected);
  assert.deepEqual(result.reasons, [vector.reason]);
});
