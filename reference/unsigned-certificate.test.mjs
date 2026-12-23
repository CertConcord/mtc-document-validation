import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {certificate} from './cert-der.mjs';
import {assessRawStatus, assessRawMtcStatus} from './raw-status.mjs';
import {assessRawTimestamp} from './raw-timestamp.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';

// RFC 9925 unsigned certificates in every certificate role: one case per role, each against the frozen inputs of
// an existing case with one certificate replaced and its admitted hash, if any, following it.
const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-mtc-unsigned-ca.json');
const vectors = load('raw-mtc-unsigned-ca-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = value => Buffer.from(value, 'base64');
const der = item => b64(item.derBase64 ?? item.base64);
const from = id => {
  const [file, key] = corpus.objects[id].from.replace('vectors/', '').split('#');
  return der(load(file).objects[key]);
};
const unsigned = id => der(corpus.objects[id]);
const outcome = r => [r.decision, r.reasons?.[0] ?? r.reason ?? null];

test('unsigned certificate corpus records exact bytes and its sources', () => {
  assert.equal(corpus.format, 'original-mtc-unsigned-ca-corpus-v1');
  assert.equal(vectors.format, 'original-mtc-unsigned-ca-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(unsigned(id).length, item.bytes, id);
    assert.equal(sha(unsigned(id)), item.sha256, id);
    assert.ok(from(id).length > 0, id);
  }
});

// Each scenario takes the replaced role and its certificate, and returns [decision, first reason].
const status = load('raw-status-der.json'), statusDefaults = load('raw-status-cases.json').defaults;
const so = id => der(status.objects[id]);
const ordinary = ({kind, record, request, roles, extra = {}}) => swap => {
  const r = {target: so('leaf'), issuer: so('ca'), ...roles, ...(swap ? {[swap.role]: swap.der} : {})};
  const recordDer = so(record);
  return outcome(assessRawStatus({kind, recordDer, targetDer: r.target, issuerDer: r.issuer,
    ...(r.responder ? {responderDer: r.responder} : {}), requestDer: request ? so(request) : undefined,
    stateAt: statusDefaults.stateAt, knownAt: statusDefaults.knownAt,
    policy: {issuerSha256: sha(r.issuer), sourceId: statusDefaults.sourceId,
      crlDistributionPoint: statusDefaults.crlDistributionPoint, compromiseMode: statusDefaults.compromiseMode, ...extra},
    admittedReceipt: {recordSha256: sha(recordDer), observedAt: statusDefaults.receiptAt, sourceId: statusDefaults.sourceId}}));
};
// The single-corpus CRL paths of a delegate whose hash the policy admits.
const delegated = (file, sourceId, {record, target, role, key, policyField, kind = 'CRL', crlIssuer}) => swap => {
  const c = load(file), d = id => der(c.objects[id]);
  const r = {target: d(target), issuer: d('ca'), [role]: d(key), ...(crlIssuer ? {crlIssuer: d(crlIssuer)} : {}),
    ...(swap ? {[swap.role]: swap.der} : {})};
  const recordDer = d(record);
  return outcome(assessRawStatus({kind, recordDer, targetDer: r.target, issuerDer: r.issuer,
    [`${role}Der`]: r[role], ...(crlIssuer ? {crlIssuerDer: r.crlIssuer} : {}),
    stateAt: c.stateAt, knownAt: c.knownAt,
    policy: {issuerSha256: sha(r.issuer), sourceId, compromiseMode: 'revocation-time-only',
      ...(kind === 'CRL' ? {crlDistributionPoint: c.distributionPoint} : {}),
      ...(crlIssuer ? {crlIssuerSha256: sha(r.crlIssuer)} : {}), [policyField]: sha(r[role])},
    admittedReceipt: {recordSha256: sha(recordDer), observedAt: c.stateAt, sourceId}}));
};
const t = load('raw-timestamp-der.json'), to = id => der(t.objects[id]);
const timestampInputs = swap => {
  const r = {tsa: to('tsa'), issuer: to('tsa-ca'), ...(swap ? {[swap.role]: swap.der} : {})};
  return {responseDer: to('response'), requestDer: to('request'), coveredDer: to('document'), tsaDer: r.tsa,
    issuerDer: r.issuer, policy: {tsaSha256: sha(r.tsa), issuerSha256: sha(r.issuer),
      policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};
};
const mtc = load('raw-mtc-status-mldsa.json'), md = id => der(mtc.objects[id]);
const mtcDefaults = load('raw-mtc-status-mldsa-cases.json').defaults;
const mtcStatus = ({kind, record, ca = 'ml-dsa-87', target = 'target-mldsa87', issuer = 'ca-mldsa87'}) => swap => {
  const r = {target: md(target), issuer: md(issuer), ...(swap ? {[swap.role]: swap.der} : {})};
  const recordDer = md(record);
  return outcome(assessRawMtcStatus({kind, recordDer, targetDer: r.target, issuerDer: r.issuer,
    stateAt: mtcDefaults.stateAt, knownAt: mtcDefaults.knownAt,
    policy: {issuerSha256: sha(r.issuer), sourceId: mtcDefaults.sourceId,
      crlDistributionPoint: mtcDefaults.crlDistributionPoint, compromiseMode: mtcDefaults.compromiseMode},
    mtcPolicy: structuredClone(mtc.mtcPolicies[ca]),
    admittedReceipt: {recordSha256: sha(recordDer), observedAt: mtcDefaults.receiptAt, sourceId: mtcDefaults.sourceId}}));
};
const scenarios = {
  'status-ocsp-ca': ordinary({kind: 'OCSP', record: 'good-ca', request: 'request-nonce'}),
  'status-ocsp-delegated': ordinary({kind: 'OCSP', record: 'good-delegated', request: 'request-no-nonce',
    roles: {responder: so('responder')}}),
  'indirect-crl': delegated('raw-indirect-crl.json', 'indirect-crl-source', {record: 'crl-good', target: 'target',
    role: 'crlIssuer', key: 'crl-issuer', policyField: 'crlIssuerSha256'}),
  'rollover-crl': delegated('raw-rollover-crl.json', 'rollover-crl-source', {record: 'crl-new-key-good', target: 'target',
    role: 'crlSigner', key: 'signer-new-key', policyField: 'crlSignerSha256'}),
  'indirect-rollover': delegated('raw-indirect-rollover.json', 'indirect-rollover-source', {record: 'crl-new-key-good',
    target: 'target', role: 'crlIssuerSigner', key: 'signer-new-key', policyField: 'crlIssuerSignerSha256',
    crlIssuer: 'crl-issuer'}),
  'rollover-ocsp': delegated('raw-rollover-ocsp.json', 'rollover-ocsp-source', {kind: 'OCSP', record: 'ocsp-new-key-good',
    target: 'target', role: 'ocspSigner', key: 'signer-new-key', policyField: 'ocspSignerSha256'}),
  'timestamp': swap => outcome(assessRawTimestamp(timestampInputs(swap))),
  'tsa-retirement': swap => {
    const retirement = load('raw-tsa-retirement.json'), crlDer = b64(retirement.crls.cessation.derBase64);
    const inputs = timestampInputs(swap);
    return outcome(assessRawTsaRetirement({...inputs, crlDer, timestampPolicy: inputs.policy, policy: undefined,
      sourcePolicy: {issuerSha256: inputs.policy.issuerSha256, sourceId: retirement.sourceId,
        scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
      admittedReceipt: {recordSha256: sha(crlDer), sourceId: retirement.sourceId, observedAt: retirement.observedAt},
      knownAt: retirement.knownAt}));
  },
  'mtc-ocsp': mtcStatus({kind: 'OCSP', record: 'ocsp87-good'}),
  'mtc-crl-revoked': mtcStatus({kind: 'CRL', record: 'crl87-revoked'}),
  'mtc-crl-mldsa44': mtcStatus({kind: 'CRL', record: 'crl44-good', ca: 'ml-dsa-44', target: 'target-mldsa44',
    issuer: 'ca-mldsa44'}),
  'mtc-indirect-crl': swap => {
    const c = load('raw-mtc-indirect-crl.json'), d = id => der(c.objects[id]), sourceId = 'mtc-indirect-crl-source';
    const crlIssuer = swap?.der ?? d('crl-issuer-standalone'), recordDer = d('crl-standalone-issuer-good');
    return outcome(assessRawMtcStatus({kind: 'CRL', recordDer, targetDer: d('target-standalone'), issuerDer: d('ca'),
      crlIssuerDer: crlIssuer, stateAt: c.stateAt, knownAt: c.knownAt,
      policy: {issuerSha256: c.objects.ca.sha256, sourceId, crlDistributionPoint: c.distributionPoint,
        compromiseMode: 'revocation-time-only', crlIssuerSha256: sha(crlIssuer)},
      admittedReceipt: {recordSha256: sha(recordDer), observedAt: c.receiptAt, sourceId},
      mtcPolicy: structuredClone(c.inputs.standalonePolicy)}));
  },
  'mtc-responder': swap => {
    const c = load('raw-responder-crl.json'), d = id => der(c.objects[id]), sourceId = 'responder-crl-source';
    const responder = swap?.der ?? d('mtc-responder');
    return outcome(assessRawMtcStatus({kind: 'OCSP', recordDer: d('mtc-ocsp'), targetDer: d('mtc-target'),
      issuerDer: d('mtc-ca'), responderDer: responder, responderCrlDer: d('mtc-crl-good'),
      stateAt: c.mtcStateAt, knownAt: c.mtcKnownAt, mtcPolicy: structuredClone(c.mtcPolicy),
      policy: {issuerSha256: c.objects['mtc-ca'].sha256, sourceId, compromiseMode: 'use-invalidity-date',
        responderCrlSha256: c.objects['mtc-crl-good'].sha256, responderCrlDistributionPoint: c.distributionPoint},
      admittedReceipt: {recordSha256: c.objects['mtc-ocsp'].sha256, observedAt: c.mtcStateAt, sourceId}}));
  }
};

// The certificate parser on its own: the exact unsigned form parses, every other one is CERT_MALFORMED.
for (const vector of vectors.formCases) test(vector.id, () => {
  if (vector.expected === 'PARSED') {
    const cert = certificate(unsigned(vector.certificate));
    assert.equal(cert.sha256, corpus.objects[vector.certificate].sha256);
  } else assert.throws(() => certificate(unsigned(vector.certificate)), {code: vector.expected});
});

// One case per certificate role: the signed original keeps its existing result, and the unsigned form gives the
// expected one.
for (const vector of vectors.roleCases) test(vector.id, () => {
  const run = scenarios[vector.scenario];
  assert.deepEqual(run(null), vector.signed, 'signed original');
  assert.deepEqual(run({role: vector.role, der: unsigned(vector.certificate)}), vector.expected);
});
