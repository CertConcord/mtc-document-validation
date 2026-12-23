import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify, X509Certificate} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcStatus} from './raw-status.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-mtc-status-mldsa.json');
const vectors = load('raw-mtc-status-mldsa-cases.json');
const bytes = id => Buffer.from(corpus.objects[id].derBase64, 'base64');
const sha = value => createHash('sha256').update(value).digest('hex');

test('ML-DSA CA status corpus pins original DER and admitted keys', () => {
  assert.equal(corpus.format, 'original-mtc08-status-mldsa-der-v1');
  assert.equal(vectors.format, 'original-mtc08-status-mldsa-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(bytes(id).length, item.bytes, id);
    assert.equal(sha(bytes(id)), item.sha256, id);
  }
  const superior = new X509Certificate(bytes('superior'));
  for (const [type, id] of [['ml-dsa-87', 'ca-mldsa87'], ['ml-dsa-44', 'ca-mldsa44']]) {
    const ca = new X509Certificate(bytes(id));
    assert.ok(ca.verify(superior.publicKey), id);
    assert.equal(ca.publicKey.asymmetricKeyType, type);
    assert.equal(ca.publicKey.export({format: 'der', type: 'spki'}).toString('base64'),
      corpus.mtcPolicies[type].cosigners[0].publicKeySpkiBase64);
  }
  // The context CRL is a genuine ML-DSA-87 signature that verifies only with its context.
  const crl = bytes('crl87-context');
  const key = createPublicKey({key: Buffer.from(corpus.mtcPolicies['ml-dsa-87'].cosigners[0].publicKeySpkiBase64,
    'base64'), format: 'der', type: 'spki'});
  const header = crl[5] < 0x80 ? 2 : 2 + (crl[5] & 0x7f);
  const tbsLength = crl[5] < 0x80 ? crl[5] : crl.readUIntBE(6, crl[5] & 0x7f);
  const tbs = crl.subarray(4, 4 + header + tbsLength);
  const signature = crl.subarray(-4627);
  assert.equal(verify(null, tbs, key, signature), false);
  assert.equal(verify(null, tbs, {key, context: Buffer.from('crl')}, signature), true);
});

for (const item of vectors.cases) test(item.id, () => {
  const d = vectors.defaults;
  const issuer = item.issuer ?? d.issuer;
  const actual = assessRawMtcStatus({kind: item.kind, recordDer: bytes(item.record),
    targetDer: bytes(item.target ?? d.target), issuerDer: bytes(issuer), stateAt: d.stateAt, knownAt: d.knownAt,
    policy: {issuerSha256: corpus.objects[issuer].sha256, sourceId: d.sourceId,
      crlDistributionPoint: d.crlDistributionPoint, compromiseMode: d.compromiseMode},
    mtcPolicy: corpus.mtcPolicies[item.ca ?? d.ca],
    admittedReceipt: {recordSha256: corpus.objects[item.record].sha256, observedAt: d.receiptAt, sourceId: d.sourceId}});
  assert.equal(actual.decision, item.expected);
  assert.deepEqual(actual.reasons, item.reason ? [item.reason] : []);
  if (['GOOD', 'REVOKED'].includes(item.expected)) assert.equal(actual.mtcRevision, '08');
});
