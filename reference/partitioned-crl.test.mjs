import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawStatus} from './raw-status.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {parseCrl} from './crl-der.mjs';
import {certificate} from './cert-der.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-partitioned-crl.json');
const vectors = load('raw-partitioned-crl-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

test('partitioned CRL corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-partitioned-crl-corpus-v1');
  assert.equal(vectors.format, 'original-partitioned-crl-cases-v1');
  for (const item of [...Object.values(corpus.classic), corpus.tsaCrl, ...Object.values(corpus.cades)]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
});

function classic(vector) {
  const frozen = load(corpus.classicCorpus), defaults = load('raw-status-cases.json').defaults;
  const obj = id => b64(frozen.objects[id].derBase64);
  const issuerDer = obj('ca');
  const recordDer = vector.crl.startsWith('frozen:') ? obj(vector.crl.slice(7)) : b64(corpus.classic[vector.crl].base64);
  const targetDer = !vector.target ? obj('leaf') : vector.target.startsWith('mirror:')
    ? b64(load(corpus.mirrorCorpus).leaves[vector.target.slice(7)].base64) : b64(corpus.classic[vector.target].base64);
  // The CRLs were issued after the frozen records; state and knowledge follow their thisUpdate.
  const {thisUpdate} = parseCrl({recordDer: b64(corpus.classic['crl-idp-match'].base64), target: certificate(obj('leaf')),
    issuer: certificate(issuerDer)});
  const r = assessRawStatus({kind: 'CRL', recordDer, targetDer, issuerDer, stateAt: thisUpdate + 60, knownAt: thisUpdate + 60,
    policy: {issuerSha256: sha(issuerDer), sourceId: defaults.sourceId, crlDistributionPoint: vector.uri ?? defaults.crlDistributionPoint,
      compromiseMode: defaults.compromiseMode},
    admittedReceipt: {recordSha256: sha(recordDer), observedAt: thisUpdate + 30, sourceId: defaults.sourceId}});
  return r.reasons[0] ?? r.decision;
}

function retirement() {
  const cdp = load(corpus.retirementCorpus), t = load('raw-timestamp-der.json'), one = cdp.tsas.one;
  const issuerDer = b64(t.objects['tsa-ca'].base64), crlDer = b64(corpus.tsaCrl.base64);
  const r = assessRawTsaRetirement({responseDer: b64(one.response.base64), requestDer: b64(cdp.request.base64),
    coveredDer: b64(cdp.covered.base64), tsaDer: b64(one.certificate.base64), issuerDer, timestampPolicy: one.policy, crlDer,
    sourcePolicy: {issuerSha256: sha(issuerDer), sourceId: cdp.sourceId, scope: 'DIRECT_ISSUER_COMPLETE_CDP', crlDistributionPoint: cdp.distributionPoint},
    admittedReceipt: {recordSha256: sha(crlDer), sourceId: cdp.sourceId, observedAt: cdp.observedAt}, knownAt: cdp.knownAt});
  return r.reasons[0] ?? r.decision;
}

function cades(vector) {
  const status = load(corpus.statusCorpus), rel = load(status.relative.corpus), t = load('raw-timestamp-der.json');
  const cert = status.certificates.ed25519, issuerDer = b64(status.issuers.ca.base64), o = id => b64(t.objects[id].base64);
  const r = assessCadesMtcSignature({signedDataDer: b64(corpus.cades[vector.item].base64), documentDer: b64(status.document.base64),
    certificateDer: b64(cert.certificate.base64),
    relative: {policy: structuredClone(status.policies.base), landmarkPublication: b64(rel.publication.base64),
      checkpointSignatures: cert.checkpoints.map(c => ({idHex: c.idHex, message: b64(c.message), signature: b64(c.signature)})),
      subtreeConsistencyProof: Buffer.alloc(0)},
    timestamp: {tsaDer: o('tsa'), issuerDer: o('tsa-ca'), policy: {tsaSha256: t.objects.tsa.sha256, issuerSha256: t.objects['tsa-ca'].sha256,
      policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}},
    lt: {issuerDer, evaluatedAt: status.status.evaluatedAt, statusPolicy: {issuerSha256: sha(issuerDer), sourceId: status.status.sourceId,
      crlDistributionPoint: status.status.crlDistributionPoint, compromiseMode: status.status.compromiseMode}}});
  return r.reason ?? r.decision;
}

for (const vector of vectors.cases) test(vector.id, () => {
  const run = {classic, retirement, cades}[vector.format];
  assert.equal(run(vector), vector.expected);
});
