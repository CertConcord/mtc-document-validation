import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {OID, pinnedLink} from './pinned-constraints.mjs';
import {results} from './name-constraints-tags-run.mjs';

const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-name-constraints-empty-subtrees.json', import.meta.url)));

test('the empty subtrees corpus records exact bytes', () => {
  assert.equal(corpus.format, 'name-constraints-empty-subtrees-v1');
  assert.equal(corpus.cases.length, 18);
  for (const [id, item] of Object.entries(corpus.objects)) {
    const bytes = Buffer.from(item.derBase64, 'base64');
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
});

const actual = results(corpus);
corpus.cases.forEach((c, i) => test(`empty subtrees: ${c.id}`, () => assert.equal(actual[i].actual, c.expected)));

// The entries read a link in three modes. An empty list is a fault of the structure in each: refused at once and never held.
test('an empty list of subtrees refuses the link in every mode', () => {
  const seq = value => Buffer.concat([Buffer.from([0x30, value.length]), value]);
  for (const lists of ['a000', 'a100', 'a000a100', '']) for (const role of ['TARGET', 'RESPONDER', 'TIMESTAMP_TSA']) {
    const issuer = {extensions: new Map([[OID.nameConstraints, {value: seq(Buffer.from(lists, 'hex'))}]])}, held = [];
    const cert = {subject: seq(Buffer.alloc(0)), extensions: new Map()};
    for (const options of [{}, {deferNameForm: true}, {holdForm: code => held.push(code)}])
      assert.throws(() => pinnedLink(issuer, cert, role, options), {code: 'DER_MALFORMED'});
    assert.deepEqual(held, []);
  }
});
