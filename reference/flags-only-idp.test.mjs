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
const corpus = load('raw-flags-only-idp.json');
const vectors = load('raw-flags-only-idp-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const t = load('raw-timestamp-der.json'), o = id => b64(t.objects[id].base64);

test('flags-only IDP corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-flags-only-idp-corpus-v1');
  assert.equal(vectors.format, 'original-flags-only-idp-cases-v1');
  for (const item of [...Object.values(corpus.classic), corpus.tsaNoCdpCrl, corpus.tsaNoCdpEmptyIdpCrl, corpus.tsaNoCdpPointIdpCrl,
    corpus.tsaCdpCrl, corpus.cades]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
});

function pick(ref) {
  if (ref.startsWith('partitioned:')) return b64(load(corpus.partitionedCorpus).classic[ref.slice(12)].base64);
  if (ref.startsWith('mirror:')) return b64(load(corpus.mirrorCorpus).leaves[ref.slice(7)].base64);
  return b64(corpus.classic[ref].base64);
}

function classic(vector) {
  const frozen = load(corpus.classicCorpus), defaults = load('raw-status-cases.json').defaults;
  const obj = id => b64(frozen.objects[id].derBase64);
  const issuerDer = obj('ca'), recordDer = pick(vector.crl), targetDer = vector.target ? pick(vector.target) : obj('leaf');
  // The CRLs were issued after the frozen records; the onlySomeReasons CRL is the newest of them, and
  // the negative-evidence parse reads it.
  const {thisUpdate} = parseCrl({recordDer: b64(corpus.classic['crl-idp-user-reasons'].base64), target: certificate(obj('leaf')),
    issuer: certificate(issuerDer),
    negativeEvidence: true, allowNoDistributionPoint: true, ignoreTargetDistributionPoint: true});
  const r = assessRawStatus({kind: 'CRL', recordDer, targetDer, issuerDer, stateAt: thisUpdate + 60, knownAt: thisUpdate + 60,
    policy: {issuerSha256: sha(issuerDer), sourceId: defaults.sourceId, crlDistributionPoint: vector.uri ?? defaults.crlDistributionPoint,
      compromiseMode: defaults.compromiseMode},
    admittedReceipt: {recordSha256: sha(recordDer), observedAt: thisUpdate + 30, sourceId: defaults.sourceId}});
  return r.reasons[0] ?? r.decision;
}

function retirementNoCdp(crlDer) {
  const retirement = load('raw-tsa-retirement.json');
  const r = assessRawTsaRetirement({responseDer: o('response'), requestDer: o('request'), coveredDer: o('document'),
    tsaDer: o('tsa'), issuerDer: o('tsa-ca'), crlDer,
    timestampPolicy: {tsaSha256: t.objects.tsa.sha256, issuerSha256: t.objects['tsa-ca'].sha256, policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000},
    sourcePolicy: {issuerSha256: t.objects['tsa-ca'].sha256, sourceId: retirement.sourceId, scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
    admittedReceipt: {recordSha256: sha(crlDer), sourceId: retirement.sourceId, observedAt: retirement.observedAt}, knownAt: retirement.knownAt});
  return r.reasons[0] ?? r.decision;
}

function retirementCdp() {
  const cdp = load('raw-tsa-cdp-retirement.json'), one = cdp.tsas.one, crlDer = b64(corpus.tsaCdpCrl.base64);
  const r = assessRawTsaRetirement({responseDer: b64(one.response.base64), requestDer: b64(cdp.request.base64),
    coveredDer: b64(cdp.covered.base64), tsaDer: b64(one.certificate.base64), issuerDer: o('tsa-ca'), timestampPolicy: one.policy, crlDer,
    sourcePolicy: {issuerSha256: t.objects['tsa-ca'].sha256, sourceId: cdp.sourceId, scope: 'DIRECT_ISSUER_COMPLETE_CDP', crlDistributionPoint: cdp.distributionPoint},
    admittedReceipt: {recordSha256: sha(crlDer), sourceId: cdp.sourceId, observedAt: cdp.observedAt}, knownAt: cdp.knownAt});
  return r.reasons[0] ?? r.decision;
}

function cades() {
  const status = load('raw-relative-status.json'), rel = load(status.relative.corpus);
  const cert = status.certificates.ed25519, issuerDer = b64(status.issuers.ca.base64);
  const r = assessCadesMtcSignature({signedDataDer: b64(corpus.cades.base64), documentDer: b64(status.document.base64),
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
  const code = vector.format === 'classic' ? classic(vector) : vector.format === 'retirement-no-cdp' ? retirementNoCdp(b64(corpus[vector.crl].base64))
    : vector.format === 'retirement-cdp' ? retirementCdp() : cades();
  assert.equal(code, vector.expected);
  // The flags-only partition of all end-entity certificates proves what the complete CRL proves.
  if (vector.id === 'flags-only-idp-tsa-without-cdp')
    assert.equal(retirementNoCdp(Buffer.from(load('raw-tsa-retirement.json').crls.cessation.derBase64, 'base64')), vector.expected);
});
