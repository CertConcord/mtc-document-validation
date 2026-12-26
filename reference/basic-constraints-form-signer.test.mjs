import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {results} from './basic-constraints-form-run-signer.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/raw-basic-constraints-form-signer.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

test('the signer basicConstraints form corpus records exact bytes', () => {
  assert.equal(vectors.format, 'basic-constraints-form-signer-v1');
  assert.equal(vectors.cases.length, vectors.rows);
  for (const [id, item] of Object.entries(vectors.objects)) {
    const bytes = Buffer.from(item.derBase64, 'base64');
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(sha(bytes), item.sha256, id);
  }
  for (const [id, item] of Object.entries(vectors.jws)) {
    assert.equal(Buffer.byteLength(item.json), item.bytes, id);
    assert.equal(sha(Buffer.from(item.json, 'utf8')), item.sha256, id);
  }
});

// The B-LT construction of the row v-signer-lt-v1-written-revoked, with the v3 signer, reaches the revocation.
test('the long-term construction check revokes the v3 signer', () => {
  const check = {id: 'lt-check-v3', entry: 'cades-lt', certificate: 'signer-version-v3',
    signedData: 'cades-lt-signer-version-v3'};
  const [{actual}] = results({...vectors, cases: [check]});
  assert.equal(actual, 'REJECTED CADES_LT_REVOKED');
});

const actual = new Map(results(vectors).map(({id, actual: value}) => [id, value]));
const resolve = value => typeof value === 'string' ? value : actual.get(value.sameAs);
for (const c of vectors.cases) test(c.id, () => assert.equal(actual.get(c.id), resolve(c.expected)));
