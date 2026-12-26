import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {results} from './seven-bit-decode-run.mjs';
import {DerError, encodedTime, heldTime, node, sevenBit, sevenBitFault} from './der.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/raw-seven-bit-decode.json', import.meta.url)));

test('the seven-bit decode corpus records exact bytes', () => {
  assert.equal(vectors.format, 'seven-bit-decode-v1');
  assert.equal(vectors.cases.length, vectors.rows);
  for (const [id, item] of Object.entries(vectors.objects)) {
    const bytes = Buffer.from(item.derBase64, 'base64');
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
});

test('sevenBit takes 0x7f and refuses 0x80 at every position', () => {
  assert.equal(sevenBit(Buffer.from([0x30, 0x7f, 0x5a])), '0\x7fZ');
  for (const at of [0, 1, 2]) {
    const bytes = Buffer.from('30Z', 'latin1');
    bytes[at] = 0x80;
    assert.throws(() => sevenBit(bytes), error => error instanceof DerError && error.code === 'DER_MALFORMED' && sevenBitFault(error));
  }
  assert.equal(sevenBitFault(new DerError('DER_MALFORMED')), false);
});

test('encodedTime refuses a high octet; heldTime reads it as before and returns its fault', () => {
  const time = (text, at) => {
    const bytes = Buffer.concat([Buffer.from([0x18, text.length]), Buffer.from(text, 'latin1')]);
    if (at !== undefined) bytes[2 + at] |= 0x80;
    return node(bytes);
  };
  const legal = heldTime(time('20260101000000Z')), high = heldTime(time('20260101000000Z', 7));
  assert.deepEqual(legal, {time: encodedTime(time('20260101000000Z')), fault: null});
  assert.equal(high.fault, 'DER_MALFORMED');
  assert.equal(high.time, legal.time);
  assert.throws(() => encodedTime(time('20260101000000Z', 7)), error => error.code === 'DER_MALFORMED' && sevenBitFault(error));
  // 0x80 read with bit 7 cleared is NUL, which no time admits: there is nothing to hold.
  const nul = Buffer.concat([Buffer.from([0x18, 15]), Buffer.from('20260101000000Z', 'latin1')]);
  nul[2 + 7] = 0x80;
  assert.throws(() => heldTime(node(nul)), error => error instanceof DerError && error.code === 'DER_MALFORMED' && !sevenBitFault(error));
});

const actual = new Map(results(vectors).map(({id, actual: value}) => [id, value]));
for (const c of vectors.cases) test(c.id, () => assert.equal(actual.get(c.id), c.expected));
