import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawStatus} from './raw-status.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-cdp-mirrors.json');
const vectors = load('raw-cdp-mirrors-cases.json');
const frozen = load(corpus.classicCorpus), defaults = load('raw-status-cases.json').defaults;
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const obj = id => b64(frozen.objects[id].derBase64);
const uris = {default: defaults.crlDistributionPoint, mirror: corpus.mirror,
  unlisted: 'http://other.status.example.test/fixture.crl', ldap: 'ldap://ldap.status.example.test/cn=fixture'};

test('CDP mirror corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-cdp-mirrors-corpus-v1');
  assert.equal(vectors.format, 'original-cdp-mirrors-cases-v1');
  for (const item of [...Object.values(corpus.leaves), corpus.container.certificate, corpus.container.signedData]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
});

function cades(vector) {
  // Section 6.2 with the relative chain of raw-relative-status.json and the policy URI a mirror or unlisted.
  const status = load(corpus.container.statusCorpus), rel = load(status.relative.corpus), t = load('raw-timestamp-der.json');
  const x = corpus.container, issuerDer = b64(status.issuers.ca.base64), o = id => b64(t.objects[id].base64);
  return assessCadesMtcSignature({signedDataDer: b64(x.signedData.base64), documentDer: b64(status.document.base64),
    certificateDer: b64(x.certificate.base64),
    relative: {policy: structuredClone(status.policies.base), landmarkPublication: b64(rel.publication.base64),
      checkpointSignatures: x.checkpoints.map(c => ({idHex: c.idHex, message: b64(c.message), signature: b64(c.signature)})),
      subtreeConsistencyProof: Buffer.alloc(0)},
    timestamp: {tsaDer: o('tsa'), issuerDer: o('tsa-ca'), policy: {tsaSha256: t.objects.tsa.sha256, issuerSha256: t.objects['tsa-ca'].sha256,
      policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}},
    lt: {issuerDer, evaluatedAt: status.status.evaluatedAt, statusPolicy: {issuerSha256: sha(issuerDer), sourceId: status.status.sourceId,
      crlDistributionPoint: vector.uri === 'mirror' ? x.mirror : 'https://other.status.example.test/relative.crl',
      compromiseMode: status.status.compromiseMode}}});
}

for (const vector of vectors.cases) test(vector.id, () => {
  if (vector.format === 'cades') {
    const r = cades(vector);
    assert.equal(r.reason ?? r.decision, vector.expected);
    return;
  }
  const issuerDer = obj('ca'), recordDer = obj('crl-good');
  const r = assessRawStatus({kind: 'CRL', recordDer, targetDer: b64(corpus.leaves[vector.leaf].base64), issuerDer,
    stateAt: defaults.stateAt, knownAt: defaults.knownAt,
    policy: {issuerSha256: sha(issuerDer), sourceId: defaults.sourceId, crlDistributionPoint: uris[vector.uri],
      compromiseMode: defaults.compromiseMode},
    admittedReceipt: {recordSha256: sha(recordDer), observedAt: defaults.receiptAt, sourceId: defaults.sourceId}});
  assert.equal(r.reasons[0] ?? r.decision, vector.expected);
  // The admitted mirror is the one reported.
  if (r.decision === 'GOOD') assert.equal(r.distributionPoint, uris[vector.uri]);
});
