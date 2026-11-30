import test from 'node:test';
import assert from 'node:assert/strict';
import {jsonObjectEnd} from './record-entry.mjs';

const end = text => jsonObjectEnd(Buffer.from(text, 'utf8'));
const signature = Buffer.from([0x7d, 0x22, 0x5c, 0x7b, 0x00, 0xff]);

test('the end follows the closing brace of the first top-level object', () => {
  assert.equal(end('{"a":1}'), 7);
  assert.equal(jsonObjectEnd(Buffer.concat([Buffer.from('{"a":[1,{"b":2}]}'), signature])), 17);
});

test('an escaped quote does not end a string, so a brace after it stays inside', () => {
  const record = '{"a":"x\\"}"}';
  assert.equal(jsonObjectEnd(Buffer.concat([Buffer.from(record), signature])), Buffer.byteLength(record));
});

test('braces inside a string do not count', () => {
  assert.equal(end('{"a":"}{"}'), 10);
  assert.equal(end('{"a":"\\\\"}'), 10);
});

test('an unterminated string, an unclosed object or a non-object gives -1', () => {
  assert.equal(end('{"a":"}'), -1);
  assert.equal(end('{"a":{"b":1}'), -1);
  assert.equal(end('["a"]'), -1);
  assert.equal(jsonObjectEnd(Buffer.alloc(0)), -1);
});
