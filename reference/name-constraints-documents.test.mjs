import test from 'node:test';
import expectations from './record-exits-expectations.json' with {type: 'json'};
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {heldSignerOutcome} from './archive-tsa-status.mjs';
import {assessLongTermValues} from './cades-mtc.mjs';
import {mtcStatusForDocument} from './raw-status.mjs';
import {results} from './name-constraints-documents-run.mjs';

// A name constraints fault of the link between the MTC CA and the signer of a CAdES, PAdES or JAdES document (RFC 5280 section
// 4.2.1.10) is held to the end of the document entry: the document is read as for the same signer without the fault, a REJECTED code
// is the result, and in every other case the fault's code is. A fault of the link between a TSA and its CA refuses the document at
// that TSA's token; a delegated responder of the archive TSA's CA whose link has a fault is read.
const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-name-constraints-documents.json', import.meta.url)));
const replacements = expectations['raw-name-constraints-documents.json'];
const expectedOf = row => replacements[row.id] ?? row.expected;
const HELD = {sevenBit: 'REJECTED DER_MALFORMED', newForm: 'UNSUPPORTED MTC_TARGET_NAME_FORM_UNSUPPORTED',
  existingForm: 'UNSUPPORTED MTC_TARGET_NAME_FORM_UNSUPPORTED'};

test('the name constraints documents corpus records exact bytes', () => {
  assert.equal(corpus.format, 'name-constraints-documents-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    const bytes = Buffer.from(item.derBase64, 'base64');
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
  assert.equal(corpus.rows.length, 122);
  assert.equal(new Set(corpus.rows.map(r => r.id)).size, 122);
});

test('registered name constraints expectations differ from their vector rows', () => {
  for (const [id, expected] of Object.entries(replacements)) {
    const row = corpus.rows.find(row => row.id === id);
    assert.ok(row, id);
    assert.notEqual(row.expected, expected, id);
  }
});

const actual = new Map(results(corpus).map(r => [r.id, r.actual]));
for (const r of corpus.rows) test(`name constraints documents: ${r.id}`, () =>
  assert.deepEqual(actual.get(r.id), Object.fromEntries(r.formats.map(f => [f, expectedOf(r)]))));

test('a held fault gives the rejection of the clean signer or its own code', () => {
  const clean = new Map(corpus.rows.filter(r => r.link === 'clean' && !r.tsa).map(r => [r.row, expectedOf(r)]));
  assert.equal(clean.size, 26);
  for (const r of corpus.rows.filter(r => r.link !== 'clean'))
    assert.equal(expectedOf(r), clean.get(r.row).startsWith('REJECTED') ? clean.get(r.row) : HELD[r.link], r.id);
});

test('the outcome of a held signer keeps the hash of the document and nothing else of the result', () => {
  const form = 'MTC_TARGET_NAME_FORM_UNSUPPORTED';
  for (const name of ['signedDataSha256', 'jwsSha256', 'pdfSha256'])
    assert.deepEqual(heldSignerOutcome({decision: 'CADES_LT_BOUND_CLAIMS', reason: null, [name]: 'ab', statusRecords: []}, form),
      {decision: 'UNSUPPORTED', reason: form, [name]: 'ab'});
  const rejected = {decision: 'REJECTED', reason: 'CADES_LT_REVOKED', signedDataSha256: 'ab'};
  assert.equal(heldSignerOutcome(rejected, form), rejected);
});

// The exports that the entries use, called without an object that receives the held code.
test('a direct call without a receiver gives no result for a signer with a held fault', () => {
  const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64'), T = corpus.times.signatureTimestamp, evaluatedAt = T + 60 * corpus.times.evaluatedMinutes;
  const micros = seconds => String(BigInt(seconds) * 1000000n), {mtcPolicy, sourceId} = corpus;
  for (const link of ['clean', ...Object.keys(HELD)]) {
    const issuerDer = d(`${link}-ca`), certificateDer = d(`${link}-target`), bytes = d('record-good');
    const policy = {issuerSha256: corpus.objects[`${link}-ca`].sha256, sourceId, crlDistributionPoint: corpus.crlDistributionPoint, compromiseMode: 'use-invalidity-date'};
    const timestamp = {tsaDer: d('signature-tsa'), issuerDer: d('signature-tsa-ca')};
    const values = held => assessLongTermValues({carried: [certificateDer, issuerDer, timestamp.tsaDer, timestamp.issuerDer], records: [{kind: 'CRL', bytes}],
      lt: {issuerDer, evaluatedAt, mtcPolicy, statusPolicy: policy}, timestamp, certificateDer,
      stamp: {genTimeMicros: micros(T), accuracyMicros: micros(1800), claimedUpperBoundMicros: micros(T + 1800)}}, held);
    const status = hold => mtcStatusForDocument({kind: 'CRL', recordDer: bytes, targetDer: certificateDer, issuerDer, stateAt: evaluatedAt, knownAt: evaluatedAt,
      mtcPolicy, policy, admittedReceipt: {recordSha256: corpus.objects['record-good'].sha256, observedAt: evaluatedAt, sourceId}}, hold);
    const code = HELD[link]?.split(' ')[1] ?? null, held = {}, hold = {form: null};
    assert.equal(values(held).statusRecords.length, 1, link);
    assert.equal(held.signer ?? null, code, link);
    assert.deepEqual([status(hold).status, hold.form], ['GOOD', code], link);
    // A receiver without the member gets the code too.
    const empty = {};
    assert.deepEqual([status(empty).status, empty.form], ['GOOD', code], link);
    if (code === null) {
      assert.equal(values().statusRecords.length, 1);
      assert.equal(status().status, 'GOOD');
    } else {
      assert.throws(() => values(), {code}, link);
      assert.equal([status().decision, ...status().reasons].join(' '), HELD[link], link);
    }
  }
});
