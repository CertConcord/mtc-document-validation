import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {results} from './basic-constraints-form-run-archive-held.mjs';
import {ARCHIVE_HELD_STANDS, heldArchiveOutcome} from './archive-tsa-status.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/raw-basic-constraints-form-archive-held.json', import.meta.url)));

test('the archive-held corpus records exact bytes', () => {
  assert.equal(vectors.format, 'basic-constraints-form-archive-held-v1');
  assert.equal(vectors.cases.length, vectors.rows);
  for (const [id, item] of Object.entries(vectors.objects)) {
    const bytes = Buffer.from(item.derBase64, 'base64');
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
});

test('the archive TSA certificate forms differ only in the version field or the basicConstraints value', () => {
  const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');
  const v3 = d('a-tsa-v3').toString('hex'), v1 = d('a-tsa-v1').toString('hex'), ca01 = d('a-tsa-ca01').toString('hex');
  assert.ok(v3.includes('a003020102') && v1.includes('a003020100') && !v1.includes('a003020102'));
  assert.ok(v3.includes('0603551d130101ff04023000') && v1.includes('0603551d130101ff04023000'));
  assert.ok(ca01.includes('0603551d130101ff04053003010101'));
});

test('every fault row is REJECTED, and no fault row expects a positive result', () => {
  for (const c of vectors.cases.filter(x => x.form !== 'v3')) assert.match(c.expected, /^REJECTED /, c.id);
});

// The wrapper reads the first reason only: U1 stands, U2 and U3 take the held code.
test('heldArchiveOutcome keeps a standing first reason and rejects every other result', () => {
  assert.deepEqual(ARCHIVE_HELD_STANDS, ['ARCHIVE_TSA_REVOKED', 'ARCHIVE_TSA_KEY_COMPROMISE', 'SIGNATURE_TSA_KEY_COMPROMISE']);
  const u1 = {decision: 'REJECTED', reasons: ['ARCHIVE_TSA_REVOKED', 'CADES_LTA_UNPROTECTED'], evidenceSha256: 'aa'};
  assert.deepEqual(heldArchiveOutcome(u1, 'DER_MALFORMED'), u1);
  assert.deepEqual(heldArchiveOutcome({decision: 'REJECTED', reasons: ['CADES_LTA_UNPROTECTED', 'ARCHIVE_TSA_REVOKED'],
    evidenceSha256: 'aa'}, 'DER_MALFORMED'), {decision: 'REJECTED', reasons: ['DER_MALFORMED'], evidenceSha256: 'aa'});
  assert.deepEqual(heldArchiveOutcome({decision: 'INDETERMINATE', reasons: ['ARCHIVE_TSA_COMPROMISED', 'ARCHIVE_TSA_KEY_COMPROMISE'],
    evidenceSha256: 'aa'}, 'DER_MALFORMED'), {decision: 'REJECTED', reasons: ['DER_MALFORMED'], evidenceSha256: 'aa'});
  assert.deepEqual(heldArchiveOutcome({decision: 'CADES_LTA_BOUND_CLAIMS', reason: null, signedDataSha256: 'bb', archiveTimestamps: []},
    'DER_MALFORMED'), {decision: 'REJECTED', reason: 'DER_MALFORMED', signedDataSha256: 'bb'});
  for (const code of ARCHIVE_HELD_STANDS) {
    const result = {decision: 'REJECTED', reason: code, jwsSha256: 'cc'};
    assert.deepEqual(heldArchiveOutcome(result, 'DER_MALFORMED'), result, code);
  }
  const positive = {decision: 'JADES_LTA_BOUND_CLAIMS', reason: null, jwsSha256: 'cc'};
  assert.equal(heldArchiveOutcome(positive, null), positive);
});

// Each row against its expected result.
const actual = new Map(results(vectors).map(({id, actual: value}) => [id, value]));
for (const c of vectors.cases) test(c.id, () => assert.equal(actual.get(c.id), c.expected));
