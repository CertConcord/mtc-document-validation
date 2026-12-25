// Profile section P5.5: when the protection of a record's timestamp ends. The records cover the frozen items of the main holder of
// raw-holder-evidence.json, whose log facts holder-evidence.test.mjs derives from the bytes.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {certificate} from './cert-der.mjs';
import {assessHolderEvidence} from './holder-evidence.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const holder = load('raw-holder-evidence.json');
const corpus = load('raw-holder-protection-end.json');
const vectors = load('raw-holder-protection-end-cases.json');
const decode = item => Buffer.from(item.base64, 'base64');
const {end} = corpus;

test('the corpus records exact bytes and the certificate ends', () => {
  assert.equal(corpus.format, 'original-holder-protection-end-corpus-v1');
  assert.equal(vectors.format, 'original-holder-protection-end-cases-v1');
  for (const item of [...Object.values(corpus.tsas).flatMap(t => [t.issuer, t.tsa]), ...Object.values(corpus.records)]) {
    assert.equal(decode(item).length, item.bytes);
    assert.equal(createHash('sha256').update(decode(item)).digest('hex'), item.sha256);
  }
  const ends = Object.fromEntries(Object.entries(corpus.tsas).map(([label, t]) =>
    [label, [t.tsa, t.issuer].map(item => certificate(decode(item)).validUntil)]));
  const long = Date.UTC(2046, 0, 1) / 1000;
  assert.deepEqual(ends, {tsa: [end, long], ca: [long, end], long: [long, long]});
});

function input(vector) {
  const main = holder.holders.main, {hashValidUntil, at, retainThrough} = vector.policy ?? {};
  const policy = {at: at ?? vector.at, retainThrough: retainThrough ?? vectors.retainThrough,
    hashValidUntil: hashValidUntil ?? vectors.hashValidUntil, commitment: holder.commitment};
  const records = vector.records.map(id => {
    let position = 0;
    return {evidenceDer: decode(corpus.records[id]), timestampEvidence: corpus.records[id].timestamps.map(chain => chain.map(label => {
      const t = corpus.tsas[label];
      return {tsaDer: decode(t.tsa), issuerDer: decode(t.issuer), policy: t.policy,
        protectedUntil: vector.protectedUntil?.[position++] ?? vectors.protectedUntil};
    }))};
  });
  return {policy, ...Object.fromEntries(['entry', 'proof', 'checkpoint', 'document', 'blinding'].map(k => [k, decode(main[k])])),
    entryFacts: structuredClone(holder.facts.main), records};
}
const outcome = result => result.decision === 'INDETERMINATE' ? result.reasons[0] : result.decision;

for (const vector of vectors.cases) test(vector.id, () => {
  const result = assessHolderEvidence(input(vector));
  assert.equal(outcome(result.entry), vector.expected.entry, 'entry');
  assert.equal(outcome(result.document), vector.expected.document, 'document');
  for (const record of result.records) {
    assert.equal(record.decision, 'BOUND_CLAIMS');
    const uses = [record.entry, record.document].filter(Boolean);
    assert(uses.length);
    for (const use of uses) assert.equal(use.supports ? 'SUPPORTS' : use.reasons[0], vector.expectedRecord);
  }
});
