import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {results} from './name-constraints-hold-run.mjs';

// Name constraints faults of the link that ordinary status, MTC status, TSA retirement and the status history judge (RFC 5280
// section 4.2.1.10) are held: the record is read as for the same certificate without the fault, a revocation it proves decides,
// and every other result is the fault's code. An octet above 0x7f is DER_MALFORMED and comes before a name form code; a name the
// comparison cannot read is skipped, so a violation of another name still refuses. The status history carries the fault of the
// target, and the name form fault of a delegated responder, to its end.
const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-name-constraints-hold.json', import.meta.url)));
const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const scored = corpus.cases.filter(c => !c.interim);

test('the name constraints hold corpus records exact bytes', () => {
  assert.equal(corpus.format, 'name-constraints-hold-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
  assert.equal(corpus.cases.length, 163);
  assert.equal(corpus.rows, 162);
  assert.equal(scored.length, corpus.rows);
  assert.equal(new Set(corpus.cases.map(c => c.id)).size, corpus.cases.length);
  const heads = c => [c.resolution, ...(c.later ?? [])].filter(Boolean)
    .flatMap(x => [...x.entries, x.head, `${x.head}-signature`, x.monitor, `${x.monitor}-signature`]);
  const refs = c => [c.issuer, c.tsa, c.response, c.token, c.record, c.target, c.responder, c.responderCrl, ...heads(c)].filter(Boolean);
  for (const c of corpus.cases) for (const id of refs(c)) assert(corpus.objects[id], `${c.id} ${id}`);
});

const actual = new Map(results(corpus).map(r => [r.id, r.actual]));
for (const c of scored) test(`name constraints hold: ${c.id}`, () => assert.equal(actual.get(c.id), c.expected));

// An entry this corpus does not change: the archive timestamp token refuses the fault at the link.
test('the entry outside the hold refuses the fault at the link', () => {
  const interim = corpus.cases.filter(c => c.interim);
  assert.equal(interim.length, 1);
  for (const c of interim) assert.equal(actual.get(c.id), c.unchanged, c.id);
});
