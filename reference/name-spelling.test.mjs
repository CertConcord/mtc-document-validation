import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {certificate} from './cert-der.mjs';
import {children, one, raw} from './der.mjs';
import {compareDirectoryNames} from './pinned-constraints.mjs';
import {crlSignedBy} from './crl-der.mjs';
import {nameSpellingResult} from './name-spelling-run.mjs';
import expectations from './record-exits-expectations.json' with {type: 'json'};

const accepted = expectations['raw-name-spelling.json'];

const vectors = JSON.parse(readFileSync(new URL('../vectors/raw-name-spelling.json', import.meta.url)));
const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');

test('name spelling records retain their exact signed bytes', () => {
  assert.equal(vectors.format, 'original-name-spelling-status-v1');
  assert.equal(vectors.rows.length, 896);
  assert.equal(new Set(vectors.rows.map(row => row.id)).size, vectors.rows.length);
  for (const [id, item] of Object.entries(vectors.objects)) {
    const bytes = d(id);
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
});

for (const row of vectors.rows.filter(row => row.entry === 'history' && row.kind === 'CRL' && row.variant === 'good')) {
  test(`identical issuer octets admit a signed CRL: ${row.id}`, () => {
    const issuer = certificate(d(row.issuer));
    assert.equal(crlSignedBy(d(row.records[0]), issuer, {mlDsaIssuer: true}), true);
    assert.equal(nameSpellingResult(vectors, row), 'ALLOW');
  });
}

for (const row of vectors.rows.filter(row => row.entry === 'history' && row.binding === 'issuer' && row.variant === 'foreign-key' && row.order === 'alone')) {
  test(`alternate spelling retains an independent signature: ${row.id}`, () => {
    const issuer = certificate(d(row.issuer)), record = d(row.records[0]);
    const fields = children(children(one(record, 0x30))[0]);
    const alternate = raw(fields[2]);
    assert.equal(alternate.equals(issuer.subject), false);
    assert.equal(compareDirectoryNames(issuer.subject, alternate), row.nameClass.startsWith('30') ? 'EQUAL' : 'INCOMPARABLE');
    assert.equal(compareDirectoryNames(issuer.subject, issuer.subject), 'EQUAL');
    assert.equal(crlSignedBy(record, issuer, {mlDsaIssuer: true}), false);
  });
}

const positives = /^(?:GOOD(?: |$)|ALLOW(?:\/|$)|BOUNDED_PRE_REVOCATION_CLAIM$|NOT_REVOKED_IN_EVIDENCE$|REVOKED_AFTER$|COMPROMISED_COVERED$|HELD_AFTER$)/;
const byId = new Map(vectors.rows.map(row => [row.id, row]));
for (const row of vectors.rows) {
  test(`issuer spelling: ${row.id}`, () => {
    const actual = nameSpellingResult(vectors, row);
    const result = positives.test(actual) ? 'positive' : 'nonpositive';
    if (row.nameClass === 'private') assert.equal(actual, nameSpellingResult(vectors, byId.get(row.id.replace(/^private-/, '31-'))));
    const expected = accepted[row.id] ?? row.expected;
    if (Object.hasOwn(accepted, row.id))
      assert.equal(actual, 'UNREAD_RECORD INDETERMINATE ' + row.kind + '_SIGNATURE_ALGORITHM_UNSUPPORTED');
    assert.equal(['positive', 'nonpositive'].includes(expected) ? result : actual, expected, actual);
  });
}
