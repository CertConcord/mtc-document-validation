import test from 'node:test';
import assert from 'node:assert/strict';
import {ECDH, createHash, generateKeyPairSync} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {certificate, publicKeyIdentity} from './cert-der.mjs';
import {results} from './tsa-key-compromise-run.mjs';

// Revoked TSA certificates in the archive TSA status step (profile section P6.3): a revocation without a reason is a compromise
// (RFC 3161 section 4 point 1), and a compromise is one of the key, so it counts for every certificate of it. Every row is a complete CAdES, JAdES or PAdES B-LTA document or an evidence record.
const CORPORA = [['raw-tsa-revocation-reason', 108], ['raw-tsa-same-key', 163]];
for (const [name, count] of CORPORA) {
  const corpus = JSON.parse(readFileSync(new URL(`../vectors/${name}.json`, import.meta.url)));
  test(`${name}: the corpus records exact bytes`, () => {
    assert.equal(corpus.format, `${name.slice(4)}-v1`);
    for (const [id, item] of Object.entries(corpus.objects)) {
      const bytes = Buffer.from(item.derBase64, 'base64');
      assert.equal(bytes.length, item.bytes, id);
      assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
    }
    assert.equal(corpus.rows.length, count);
    assert.equal(new Set(corpus.rows.map(r => r.id)).size, count);
  });
  const actual = new Map(results(corpus).map(r => [r.id, r.actual]));
  for (const r of corpus.rows) test(`${name}: ${r.id}`, () => assert.equal(actual.get(r.id), r.expected));
}

// A2 stands too, but only B, made with another key, is named as the cover of A and of A2.
test('the reported cover is a timestamp made with another key', () => {
  const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-tsa-same-key.json', import.meta.url)));
  const rows = corpus.rows.filter(r => r.id.endsWith(': a a2 b, crl-a-500-1'));
  assert.equal(rows.length, 4);
  for (const {id, result} of results({...corpus, rows}, true)) {
    const stamps = result.archiveTimestamps?.flatMap(s => s.tokens ?? s) ?? result.documentTimestamps ?? result.observations;
    const shown = [...(result.timestamp ? [result.timestamp] : []), ...stamps].map(s => [s.tsaStatus, s.coveredBy ?? null]);
    const b = result.timestamp ? 1 : 2;
    assert.deepEqual(shown, [['COMPROMISED_COVERED', b], ['COMPROMISED_COVERED', b], ['NOT_REVOKED_IN_EVIDENCE', null]], id);
  }
});

test('publicKeyIdentity compares EC points by their coordinates and other keys by their bits', () => {
  const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-tsa-same-key.json', import.meta.url)));
  const of = id => publicKeyIdentity(certificate(Buffer.from(corpus.objects[`tsa-${id}`].derBase64, 'base64')));
  for (const [x, y] of [['a', 'a2'], ['a', 'a3'], ['e', 'e2'], ['e', 'eh'], ['r', 'rx'], ['r', 'rp']]) assert.equal(of(x), of(y), `${x} ${y}`);
  assert.equal(new Set(['a', 'b', 's', 'e', 'r'].map(of)).size, 5);
  const ec = (curve, name, form) => {
    const spki = generateKeyPairSync('ec', {namedCurve: curve}).publicKey.export({format: 'der', type: 'spki'});
    const size = {'P-256': 65, 'P-384': 97, 'P-521': 133}[curve], head = spki.subarray(0, spki.length - size), point = spki.subarray(-size);
    const bits = ECDH.convertKey(point, name, undefined, undefined, form), fields = head.subarray(head.indexOf(0x30, 1), head.lastIndexOf(0x03));
    const string = Buffer.concat([Buffer.from([0x03, ...(bits.length + 1 > 127 ? [0x81] : []), bits.length + 1, 0]), bits]);
    const body = Buffer.concat([fields, string]);
    return {point, name, cert: {keyFault: null, publicKeyBits: bits, spkiDer: Buffer.concat([Buffer.from([0x30, ...(body.length > 127 ? [0x81] : []), body.length]), body])}};
  };
  for (const [curve, name] of [['P-256', 'prime256v1'], ['P-384', 'secp384r1'], ['P-521', 'secp521r1']]) {
    const {cert} = ec(curve, name, 'uncompressed'), {publicKeyBits: bits} = cert;
    const identity = publicKeyIdentity(cert);
    // The hybrid forms are marked and compared; another length has no coordinates.
    for (const first of [6, 7]) {
      const hybrid = Buffer.concat([Buffer.from([first]), bits.subarray(1)]);
      assert.equal(publicKeyIdentity({...cert, keyFault: 'ec-point', publicKeyBits: hybrid}), identity, `${curve} ${first}`);
      assert.equal(publicKeyIdentity({...cert, keyFault: 'ec-point', publicKeyBits: hybrid.subarray(0, -1)}), null, `${curve} ${first}`);
    }
  }
  // A marked key has no identity, and a point the platform does not read is compared by its bits.
  const off = ec('P-256', 'prime256v1', 'compressed').cert;
  assert.equal(publicKeyIdentity({...off, keyFault: 'ec-point'}), null);
  assert.equal(publicKeyIdentity({...off, x509: {get publicKey() { throw new Error('unreadable'); }}}), off.publicKeyBits.toString('hex'));
});
