import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {results} from './basic-constraints-form-run-archive-version.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/raw-basic-constraints-form-archive-version.json', import.meta.url)));

test('the archive-version corpus records exact bytes', () => {
  assert.equal(vectors.format, 'basic-constraints-form-archive-version-v1');
  assert.equal(vectors.cases.length, vectors.rows);
  for (const [id, item] of Object.entries(vectors.objects)) {
    const bytes = Buffer.from(item.derBase64, 'base64');
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
});

test('the TSA certificate forms differ only in the version field and the CA signature', () => {
  const FORMS = {v3: 'a003020102', w0: 'a003020100', w1: 'a003020101', w3: 'a003020103', noint: 'a003040102'};
  const tbs = form => {
    const bytes = Buffer.from(vectors.objects[`tsa-${form}`].derBase64, 'base64');
    // Certificate SEQUENCE with a two-byte length, then the TBSCertificate SEQUENCE with a two-byte length.
    assert.equal(bytes[0], 0x30);
    assert.equal(bytes[4], 0x30);
    return bytes.subarray(4, 8 + bytes.readUInt16BE(6));
  };
  const rest = tbs('v3').subarray(4 + 5);
  for (const [form, field] of Object.entries(FORMS)) {
    const own = tbs(form);
    assert.equal(own.subarray(4, 9).toString('hex'), field, form);
    assert.ok(own.subarray(9).equals(rest), form);
  }
});

// Each row against its expected result.
const actual = new Map(results(vectors).map(({id, actual: value}) => [id, value]));
for (const c of vectors.cases) test(c.id, () => assert.equal(actual.get(c.id), c.expected));
