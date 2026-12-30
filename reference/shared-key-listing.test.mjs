import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {Session} from 'node:inspector/promises';
import test from 'node:test';
import {sharedKeyListingResult} from './shared-key-listing-run.mjs';

const bytes = readFileSync(new URL('../vectors/raw-shared-key-listing.json', import.meta.url));
const corpus = JSON.parse(bytes);
test('shared-key listing corpus records exact public objects', () => {
  assert.equal(corpus.format, 'shared-key-listing-v1');
  assert.ok(bytes.length < 3000000);
  assert.equal(corpus.rows.length, new Set(corpus.rows.map(row => row.id)).size);
  const exitRows = corpus.rows.filter(row => row.id.startsWith('exit-'));
  const exitIds = new Set(exitRows.map(row => row.id.replace(/-(?:keyCompromise|superseded|absent)$/, '')));
  assert.equal(exitIds.size, 42);
  assert.equal(exitRows.length, 42 * 3);
  const ids = new Set(exitRows.map(row => row.id));
  for (const id of exitIds) for (const twin of ['keyCompromise', 'superseded', 'absent']) {
    assert.ok(ids.has(id + '-' + twin), id + '-' + twin);
  }
  assert.deepEqual([...new Set(corpus.rows.map(row => row.format).filter(format => format !== 'archive'))].sort(),
    ['cades', 'ers', 'jades', 'pades']);
  for (const [alias, id] of Object.entries(corpus.objectAliases ?? {})) {
    assert.ok(Object.hasOwn(corpus.objects, id), alias);
    assert.ok(!Object.hasOwn(corpus.objects, alias), alias);
  }
  for (const [id, item] of Object.entries(corpus.objects)) {
    const der = Buffer.from(item.derBase64, 'base64');
    assert.equal(der.length, item.bytes, id);
    assert.equal(createHash('sha256').update(der).digest('hex'), item.sha256, id);
  }
});
async function withListingCounts(run, expected) {
  const session = new Session();
  session.connect();
  try {
    await session.post('Profiler.enable');
    await session.post('Profiler.startPreciseCoverage', {callCount: true, detailed: false});
    const result = run();
    const coverage = await session.post('Profiler.takePreciseCoverage');
    const listing = coverage.result.find(script => script.url === new URL('status-record-listing.mjs', import.meta.url).href);
    assert.ok(listing);
    for (const [name, count] of Object.entries(expected)) {
      const fn = listing.functions.find(fn => fn.functionName === name);
      assert.equal(fn?.ranges[0].count ?? 0, count, name);
    }
    return result;
  } finally {
    await session.post('Profiler.stopPreciseCoverage');
    session.disconnect();
  }
}

for (const row of corpus.rows) test(row.id, async () => {
  const run = () => sharedKeyListingResult(corpus, row);
  const {actual, result, observed} = row.probe?.counts ? await withListingCounts(run, row.probe.counts) : run();
  if (row.donorExpected) {
    const donor = {...row, format: 'archive', stamps: ['a'], probe: {...row.probe, admitted: ['a']}};
    assert.equal(sharedKeyListingResult(corpus, donor).actual, row.donorExpected, 'listed certificate');
  }
  assert.equal(actual, row.expected);
  if (row.probe?.peer) assert.equal(observed.statuses[0].tsaStatus, row.probe.peer);
  if (row.peerExpected) {
    const peer = row.stamps.indexOf('a3');
    assert.deepEqual(observed.statuses[peer], {tsaStatus: row.peerExpected});
    assert.equal(observed.supported[peer], false);
    assert.equal(observed.newestSupported, -1);
  }
  if (row.probe?.statuses) assert.deepEqual(observed.statuses.map(x => x.tsaStatus), row.probe.statuses);
  if (row.statuses) assert.deepEqual(result.observations?.map(x => x.tsaStatus), row.statuses);
});
