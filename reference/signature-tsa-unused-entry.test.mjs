// The CA certificates read for the TSA of the signature timestamp when the archive list also holds entries of that TSA
// (profile section P6.3): the rows of reference/signature-tsa-unused-entry-run.mjs.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {CHAIN, DELEGATE_ROWS, ENTRIES, EVALUATION, ROLLOVER_MARK_ROWS, ROLLOVER_ROWS, TIME_DOCUMENTS, chainRow, corpus, delegateRow,
  delegates, documentRow, evaluationRow, rolloverMarkRow, rolloverRow} from './signature-tsa-unused-entry-run.mjs';

const cases = JSON.parse(readFileSync(new URL('../vectors/raw-signature-tsa-unused-entry-cases.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const documents = Object.entries(corpus.documents).flatMap(([format, list]) =>
  Object.keys(list).flatMap(record => ENTRIES.map(entry => ({id: `${format}-${record}-${entry}`, format, record, entry}))));
const expected = Object.fromEntries(cases.rows.map(row => [row.id, row.expected]));

test('unused entry corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-signature-tsa-unused-entry-corpus-v1');
  assert.equal(cases.format, 'original-signature-tsa-unused-entry-cases-v2');
  const items = [...Object.values(corpus.issuers), ...Object.values(corpus.records), corpus.cas.A, corpus.tsas.tA,
    ...Object.values(corpus.documents).flatMap(Object.values)];
  for (const item of items) {
    const bytes = Buffer.from(item.base64, 'base64');
    assert.equal(bytes.length, item.bytes);
    assert.equal(sha(bytes), item.sha256);
  }
});

test('every row has one case', () => {
  assert.deepEqual(cases.rows.map(row => row.id), [...documents, ...CHAIN, ...TIME_DOCUMENTS, ...EVALUATION, ...ROLLOVER_ROWS,
    ...ROLLOVER_MARK_ROWS].map(row => row.id));
  assert.equal(cases.rows.length, 195);
});

for (const row of TIME_DOCUMENTS) test(row.id, () => assert.equal(documentRow(row.format, row.record, row.entry), expected[row.id]));
for (const row of EVALUATION) test(row.id, () => assert.equal(evaluationRow(row), expected[row.id]));
for (const row of ROLLOVER_ROWS) test(row.id, () => assert.equal(rolloverRow(row), expected[row.id]));
for (const row of ROLLOVER_MARK_ROWS) test(row.id, () => assert.equal(rolloverMarkRow(row), expected[row.id]));

test('a used entry CA that cannot be read leaves the first reading to the next certificate that can be read', () => {
  for (const other of ['unreadable', 'marked'])
    assert.match(expected[`chain-unreadable-used-${other}-signature-new-crl`], /^REVOKED\/REVOKED REJECTED\/ARCHIVE_TSA_REVOKED /, other);
  assert.match(expected['chain-unreadable-used-marked-signature-none'], /INDETERMINATE\/CERT_MALFORMED/);
  for (const record of ['none', 'new-crl'])
    assert.equal(expected[`chain-unreadable-used-with-signer-${record}`], 'THROWN DER_MALFORMED', record);
});

test('two used entries of the TSA are read under the CA certificate of each other', () => {
  assert.match(expected['chain-two-used-new-crl'], /^REVOKED\/REVOKED,REVOKED REJECTED\/ARCHIVE_TSA_REVOKED /);
});

test('a signature entry CA whose key is marked adds no reading beside a used entry that can be read', () => {
  for (const record of ['none', 'old-crl', 'new-crl'])
    assert.equal(chainRow({record, used: 'own', signature: 'marked'}), chainRow({record, used: 'own'}), record);
});

test('a CRL stays unread when no CA certificate of the TSA has cRLSign', () => {
  for (const early of [true, false])
    assert.match(chainRow({record: 'old-crl', used: 'no-crl-sign', signature: 'no-crl-sign', early}),
      /^UNREAD_RECORD\/UNREAD_RECORD INDETERMINATE\/CRL_SIGNING_KEY_USAGE /);
});

test('another certificate of the signature entry CA with the same name and key bits takes no assessed response away', () => {
  assert.equal(expected['chain-unused-own-short-retirement-rsa-good'], expected['chain-retirement-rsa-good']);
  assert.match(expected['chain-retirement-rsa-good'], /^NOT_REVOKED_IN_EVIDENCE\/- none /);
});

test('an unused entry of the signature CA beside its pinned signer is read under the CA itself', () => {
  for (const record of ['old-crl', 'old-ocsp'])
    assert.match(expected[`chain-signer-used-new-unused-own-${record}`], /^REVOKED\/REVOKED REJECTED\/ARCHIVE_TSA_REVOKED /, record);
});

test('the time fault of an SLH-DSA signature entry CA counts beside a used entry of that CA', () => {
  for (const row of ROLLOVER_MARK_ROWS) assert.match(expected[row.id], /INDETERMINATE\/DER_MALFORMED/, row.id);
});

test('an unused entry CA read only through a rollover signer of the signature entry is still read', () => {
  for (const record of ['old-crl', 'old-ocsp'])
    assert.match(expected[`rollover-signer-signature-unused-own-${record}`], /^REVOKED\/REVOKED REJECTED\/ARCHIVE_TSA_REVOKED /, record);
});

test('a used entry CA that cannot be read is not the first reading, in either order', () => {
  for (const row of CHAIN.filter(r => /^chain-unreadable-used-(used|unused)-first-/.test(r.id)))
    assert.match(expected[row.id], /^REVOKED\/REVOKED REJECTED\/ARCHIVE_TSA_REVOKED /, row.id);
});

test('the time fault of the signature entry CA counts beside a used entry of another certificate of that CA', () => {
  for (const row of CHAIN.filter(r => r.id.startsWith('chain-time-signature-used-own-')))
    assert.match(expected[row.id], row.record === 'none' ? /INDETERMINATE\/DER_MALFORMED/ : /REJECTED\/ARCHIVE_TSA_REVOKED/, row.id);
});

test('an unused entry CA with a time fault leaves the status unread unless a record proves a revocation', () => {
  for (const row of TIME_DOCUMENTS) {
    const proven = row.record.startsWith('old-') || (row.entry === 'new-time' && ['new-crl', 'new-ocsp'].includes(row.record));
    assert.equal(expected[row.id], proven ? 'REJECTED/SIGNATURE_TSA_REVOKED' : 'INDETERMINATE/DER_MALFORMED', row.id);
  }
  for (const row of CHAIN.filter(r => r.id.startsWith('chain-time-') && r.record === 'none'))
    assert.match(expected[row.id], /INDETERMINATE\/DER_MALFORMED/, row.id);
});

test('the record time of an unused entry CA counts for the evaluation time', () => {
  for (const row of EVALUATION)
    assert.equal(expected[row.id], row.when === 'at' ? 'INDETERMINATE/OCSP_RESPONDER_ID_MISMATCH' : 'REJECTED/CADES_LT_EVALUATION_TIME', row.id);
});

for (const row of documents) test(row.id, () => assert.equal(documentRow(row.format, row.record, row.entry), expected[row.id]));
for (const row of CHAIN) test(row.id, () => assert.equal(chainRow(row), expected[row.id]));

test('an unused entry whose certificate is the signature CA, cannot be read or has a marked key adds nothing', () => {
  for (const row of documents.filter(r => ['own', 'unreadable', 'marked'].includes(r.entry)))
    assert.equal(expected[row.id], expected[`${row.format}-${row.record}-none`], row.id);
});

test('the records of both CA keys are read under an unused entry of the new key', () => {
  for (const row of documents.filter(r => r.entry === 'new' && r.record !== 'new-ocsp-other-responder'))
    assert.equal(expected[row.id], 'REJECTED/SIGNATURE_TSA_REVOKED', row.id);
  for (const format of Object.keys(corpus.documents))
    assert.equal(expected[`${format}-new-ocsp-other-responder-new`], 'INDETERMINATE/OCSP_RESPONDER_ID_MISMATCH');
});

test('a signature entry CA that cannot be read leaves the unused entry CA first', () => {
  assert.equal(expected['chain-unreadable-signature-new-crl'], 'REVOKED/- REJECTED/SIGNATURE_TSA_REVOKED latest 1795985127');
});

test('admitSlhDsa on the signature entry does not keep an unused entry CA from being read', () => {
  for (const record of ['old-crl', 'old-ocsp'])
    assert.equal(expected[`chain-used-new-unused-own-slh-option-${record}`], expected[`chain-used-new-unused-own-${record}`], record);
});

test('the order of two archive entries of the signature TSA does not change the result', () => {
  for (const row of CHAIN.filter(r => r.order === 'used-first'))
    assert.equal(expected[row.id], expected[row.id.replace('used-first', 'unused-first')], row.id);
});

const delegateCases = JSON.parse(readFileSync(new URL('../vectors/raw-signature-tsa-two-delegates-cases.json', import.meta.url)));
const delegateExpected = Object.fromEntries(delegateCases.rows.map(row => [row.id, row.expected]));

test('two delegates corpus records exact bytes and one case per row', () => {
  assert.equal(delegates.format, 'original-signature-tsa-two-delegates-corpus-v1');
  assert.equal(delegateCases.format, 'original-signature-tsa-two-delegates-cases-v1');
  for (const item of [...Object.values(delegates.cas), delegates.tsa, ...Object.values(delegates.certificates),
    ...Object.values(delegates.responses), ...Object.values(delegates.crls)]) {
    const bytes = Buffer.from(item.base64, 'base64');
    assert.equal(bytes.length, item.bytes);
    assert.equal(sha(bytes), item.sha256);
  }
  assert.deepEqual(delegateCases.rows.map(row => row.id), DELEGATE_ROWS.map(row => row.id));
  assert.equal(delegateCases.rows.length, 32);
});

for (const row of DELEGATE_ROWS) test(row.id, () => assert.equal(delegateRow(row), delegateExpected[row.id]));

test('a refusal under a CA the response does not name hides no refusal under the CA it names', () => {
  for (const response of ['about-b-delegate-of-a-first', 'about-b-delegate-of-a-last', 'about-b-marked-delegate-of-b',
    'about-b2-name-form']) {
    assert.equal(delegateExpected[`delegates-${response}-none`], 'NOT_REVOKED_IN_EVIDENCE none latest null', response);
    assert.match(delegateExpected[`delegates-${response}-unused`], /^UNREAD_RECORD INDETERMINATE\//, response);
  }
  assert.equal(delegateExpected['delegates-about-other-ca-unused'], delegateExpected['delegates-about-other-ca-none']);
});

test('the statements under each CA certificate of one response all count', () => {
  const unused = id => delegateExpected[`delegates-${id}-unused`];
  for (const id of ['a-good-b-revoked', 'b-revoked-a-good', 'a-revoked-b-good', 'a-revoked-earlier-b-later', 'a-revoked-later-b-earlier'])
    assert.match(unused(id), /^REVOKED REJECTED\/SIGNATURE_TSA_REVOKED /, id);
  for (const id of ['a-good-b-two-delegates', 'a-two-delegates-b-good'])
    assert.match(unused(id), /^UNREAD_RECORD INDETERMINATE\/TSA_OCSP_RESPONDER /, id);
  assert.match(delegateExpected['delegates-a-revoked-later-b-earlier-none'], /^REVOKED_AFTER /);
});

test('a hold, a compromise and an unsupported reason that only the unused entry CA proves count', () => {
  for (const crl of Object.keys(delegates.crls))
    assert.equal(delegateExpected[`delegates-crl-${crl}-none`], 'NOT_REVOKED_IN_EVIDENCE none latest null', crl);
  assert.match(delegateExpected['delegates-crl-b-hold-unused'], /^HELD INDETERMINATE\/SIGNATURE_TSA_ON_HOLD /);
  assert.match(delegateExpected['delegates-crl-b-key-compromise-unused'], /^REVOKED REJECTED\/SIGNATURE_TSA_REVOKED /);
  assert.match(delegateExpected['delegates-crl-b-key-compromise-later-unused'], /^COMPROMISED INDETERMINATE\/SIGNATURE_TSA_COMPROMISED /);
  assert.match(delegateExpected['delegates-crl-b-ca-compromise-unused'], /^UNSUPPORTED_RECORD UNSUPPORTED\/ARCHIVE_TSA_REASON_UNSUPPORTED /);
});
