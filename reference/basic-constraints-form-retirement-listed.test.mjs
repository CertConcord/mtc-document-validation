import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {results} from './basic-constraints-form-run-retirement-listed.mjs';

const read = path => JSON.parse(readFileSync(new URL(`../${path}`, import.meta.url)));
const vectors = read('vectors/raw-basic-constraints-form-retirement-listed.json');
const bytesOf = item => Buffer.from(item.derBase64, 'base64');

// The elements of the content of the DER value at the start of bytes.
const elements = bytes => {
  const header = at => {
    const first = bytes[at + 1], n = first & 127;
    if (first < 128) return {start: at + 2, end: at + 2 + first};
    let size = 0;
    for (let i = 0; i < n; i++) size = size * 256 + bytes[at + 2 + i];
    return {start: at + 2 + n, end: at + 2 + n + size};
  };
  const outer = header(0), out = [];
  for (let at = outer.start; at < outer.end; at = header(at).end) out.push(bytes.subarray(at, header(at).end));
  assert.equal(outer.end, bytes.length);
  return out;
};
// The ResponseData, signatureAlgorithm, signature and carried certificates of a basic OCSP response.
const basic = der => {
  const [status, wrapped] = elements(der);
  assert.ok(status.equals(Buffer.from('0a0100', 'hex')));
  const [, body] = elements(elements(wrapped)[0]);
  const [data, algorithm, signature, certs] = elements(elements(body)[0]);
  return {signed: [data, algorithm, signature], carried: certs ? elements(elements(certs)[0]) : []};
};

test('the retirement-listed basicConstraints form corpus records exact bytes', () => {
  assert.equal(vectors.format, 'basic-constraints-form-retirement-listed-v1');
  assert.equal(vectors.cases.length, vectors.rows);
  for (const [id, item] of Object.entries(vectors.objects)) {
    const bytes = bytesOf(item);
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
});

test('the copied objects equal their source bytes', () => {
  assert.ok(Object.keys(vectors.copied).length > 0);
  for (const [id, {vector, object}] of Object.entries(vectors.copied))
    assert.ok(bytesOf(vectors.objects[id]).equals(bytesOf(read(vector).objects[object])), id);
});

test('the put-together responses keep the signed part of their source and carry the named certificates', () => {
  assert.ok(Object.keys(vectors.reassembled).length > 0);
  for (const [id, {vector, object, carried}] of Object.entries(vectors.reassembled)) {
    const made = basic(bytesOf(vectors.objects[id])), from = basic(bytesOf(read(vector).objects[object]));
    made.signed.forEach((part, i) => assert.ok(part.equals(from.signed[i]), `${id} part ${i}`));
    assert.equal(made.carried.length, carried.length, id);
    made.carried.forEach((der, i) => assert.ok(der.equals(bytesOf(vectors.objects[carried[i]])), `${id} certificate ${i}`));
    assert.ok(carried.every(c => vectors.copied[c]), id);
  }
});

// Each row against its expected result.
const actual = new Map(results(vectors).map(({id, actual: value}) => [id, value]));
for (const c of vectors.cases) test(c.id, () => assert.equal(actual.get(c.id), c.expected));
