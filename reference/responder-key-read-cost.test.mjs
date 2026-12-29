import test from 'node:test';
import assert from 'node:assert/strict';
import crypto, {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {certificate} from './cert-der.mjs';
import {parseCrl} from './crl-der.mjs';
import {DerError} from './der.mjs';
import {responderStatusByCrl} from './ocsp-der.mjs';
import {assessRawMtcStatus, assessRawStatus} from './raw-status.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

// How often the responder CRL and the carried certificates of the responder key are verified (profile section P1.2.7),
// counted without wall time: crypto.verify, which every CRL and MTC proof check here calls, and X509Certificate verify,
// which every X.509 certificate check here calls, are replaced for this file, and syncBuiltinESMExports updates the
// named imports of the reference modules. A CRL verification is one whose signature value is the CRL's: the CRL read
// whole once. A certificate verification is one of a carried certificate of the case's set, by the CA key, as a
// same-key candidate or, on TSA retirement, also as a delegate the response may name. An MTC proof is a check of the
// cosignature of an MTC certificate of the set.
const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-responder-key-read-cost.json', import.meta.url)));
const {sourceId, compromiseMode, sets} = corpus;
const b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64), sha = id => corpus.objects[id].sha256;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
// The contents of the DER items in bytes, and the signature value of a signed record (the BIT STRING after the unused
// bits octet).
const items = bytes => {
  const out = [];
  for (let at = 0; at < bytes.length;) {
    let length = bytes[at + 1], header = 2;
    if (length & 0x80) {
      const count = length & 0x7f;
      length = 0;
      for (let i = 0; i < count; i++) length = length * 256 + bytes[at + 2 + i];
      header += count;
    }
    out.push(bytes.subarray(at + header, at + header + length));
    at += header + length;
  }
  return out;
};
const signatureValue = der => items(items(der)[0])[2].subarray(1);
const MTC_SIGNATURE_BYTES = 4627;

let watched = null, counts = null;
const view = value => ArrayBuffer.isView(value) ? Buffer.from(value.buffer, value.byteOffset, value.byteLength) : Buffer.from(value);
const original = {verify: crypto.verify, x509: crypto.X509Certificate.prototype.verify, X509Certificate: crypto.X509Certificate};
crypto.verify = function (...args) {
  const label = watched && args[3] !== undefined ? watched.get(hash(view(args[3]))) : undefined;
  if (label) counts[label]++;
  return original.verify.apply(this, args);
};
crypto.X509Certificate.prototype.verify = function (...args) {
  const label = watched?.get(hash(this.raw));
  if (label === 'certificate') counts.certificate++;
  return original.x509.apply(this, args);
};
// Parses of a certificate: X509Certificate objects made of its bytes, by sha256, for the certificates in parsing.
let parsing = null;
crypto.X509Certificate = class extends original.X509Certificate {
  constructor(...args) {
    super(...args);
    const key = parsing && hash(this.raw);
    if (parsing?.has(key)) parsing.set(key, parsing.get(key) + 1);
  }
};
syncBuiltinESMExports();

const crlOf = c => `crl-${c.entry === 'history' ? 'direct' : c.entry}-${c.crl}`;
const setOf = c => sets[c.entry === 'history' ? 'direct' : c.entry][c.set];
const labelsOf = (crls, certificates, entry) => new Map([...crls.map(der => [hash(signatureValue(der)), 'crl']),
  ...certificates.map(der => entry === 'mtc' ? [hash(signatureValue(der).subarray(-MTC_SIGNATURE_BYTES)), 'mtc'] : [hash(der), 'certificate'])]);
const measured = (labels, run) => {
  watched = labels;
  counts = {crl: 0, certificate: 0, mtc: 0};
  try {
    let outcome;
    try {
      const r = run();
      outcome = r.facts ? {decision: r.decision, facts: r.facts.map(f => f.decision)} : {decision: r.decision, reason: r.reasons[0] ?? null};
    } catch (error) {
      if (!error?.code) throw error;
      outcome = {throws: error.code};
    }
    return {outcome, counts};
  } finally { watched = null; }
};

const direct = corpus.direct, tsa = corpus.tsa, mtc = corpus.mtc;
const RUN = {
  direct: c => assessRawStatus({kind: 'OCSP', recordDer: d(`ocsp-direct-${c.set}`), targetDer: d('target'), issuerDer: d('ca'),
    responderDer: d('responder'), responderCrlDer: d(crlOf(c)), stateAt: direct.knownAt, knownAt: direct.knownAt,
    policy: {issuerSha256: sha('ca'), sourceId, compromiseMode, responderCrlSha256: sha(crlOf(c)), responderCrlDistributionPoint: direct.distributionPoint},
    admittedReceipt: {recordSha256: sha(`ocsp-direct-${c.set}`), observedAt: direct.knownAt, sourceId}}),
  history: c => {
    const item = direct.heads[c.set], signed = ({rawBase64, signatureBase64}) => ({raw: b64(rawBase64), signature: b64(signatureBase64)});
    return resolveStatusHistory({targetDer: d('target'), issuerDer: d('ca'), responderCrlDer: d(crlOf(c)), evaluatedAt: direct.knownAt,
      statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'target:read-cost', scope: 'issuer:read-cost', kind: 'OCSP',
        issuerSha256: sha('ca'), sourceId, compromiseMode, responderCrlSha256: sha(crlOf(c)), responderCrlDistributionPoint: direct.distributionPoint},
      publicationPolicy: direct.publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true,
        publicationDeadlineSeconds: 60, headObservedAt: direct.headObservedAt},
      resolutionHead: {entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'), head: signed(item.head),
        monitor: signed(item.monitor)}});
  },
  tsa: c => {
    const rollover = c.set === 'rollover', record = `ocsp-tsa-${c.set}`;
    return assessRawTsaRetirement({tsaDer: d('tsa'), issuerDer: d('tsa-ca'), responseDer: d('tsa-response'), coveredDer: d('tsa-covered'),
      ocspDer: d(record), responderCrlDer: d(crlOf(c)), responderKeyCertificates: [], ...(rollover ? {ocspSignerDer: d('tsa-signer')} : {}),
      timestampPolicy: {tsaSha256: sha('tsa'), issuerSha256: sha('tsa-ca'), policyOid: tsa.policyOid, maxAccuracyMicros: 2000000},
      sourcePolicy: {issuerSha256: sha('tsa-ca'), sourceId, scope: 'DIRECT_ISSUER_OCSP', responderCrlSha256: sha(crlOf(c)),
        responderCrlDistributionPoint: tsa.distributionPoint, ...(rollover ? {ocspSignerSha256: sha('tsa-signer')} : {})},
      admittedReceipt: {recordSha256: sha(record), sourceId, observedAt: tsa.times.receipt}, knownAt: tsa.times.known});
  },
  mtc: c => assessRawMtcStatus({kind: 'OCSP', recordDer: d(`ocsp-mtc-${c.set}`), targetDer: d('mtc-target'), issuerDer: d('mtc-ca'),
    mtcPolicy: structuredClone(mtc.policy), responderDer: d('mtc-responder'), responderMtcPolicy: structuredClone(mtc.policy),
    stateAt: mtc.times.signatureTimestamp, knownAt: mtc.times.evaluation,
    policy: {issuerSha256: sha('mtc-ca'), sourceId, crlDistributionPoint: mtc.distributionPoint, compromiseMode,
      responderCrlSha256: sha(crlOf(c)), responderCrlDistributionPoint: mtc.distributionPoint},
    admittedReceipt: {recordSha256: sha(`ocsp-mtc-${c.set}`), observedAt: mtc.times.receipt, sourceId}, responderCrlDer: d(crlOf(c))})
};
const measure = c => measured(labelsOf([d(crlOf(c))], setOf(c).map(d), c.entry), () => RUN[c.entry](c));

test('the read cost corpus records exact bytes', () => {
  assert.equal(corpus.format, 'responder-key-read-cost-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(hash(d(id)), item.sha256, id);
  }
  for (const c of corpus.cases) assert.ok(corpus.objects[crlOf(c)] && setOf(c)?.every(id => corpus.objects[id]), c.id);
});

// The verifications of each case: crl, certificate, mtc (above). The CRL is read whole once per entry call whatever the
// number of carried certificates, except where a call reads it under two issuers (rollover-crl-of-old-key) or where the
// CRL is a partition, read whole for each delegate (two-delegates-crl-partition). A certificate is verified only when its
// serial matters, once per call. On TSA retirement every carried certificate is also tried once as the delegate that
// signed the response (a certificate with a form fault is refused before its signature is read).
const COUNTS = {
  'read-cost-direct-listed25': [1, 25, 0], 'read-cost-direct-copies25': [1, 25, 0], 'read-cost-direct-m2-last-of-101-signed': [1, 101, 0],
  'read-cost-direct-last-entry-signed': [1, 1, 0], 'read-cost-direct-duplicate-listing': [1, 0, 0], 'read-cost-direct-listed25-not-listed': [1, 0, 0],
  'read-cost-direct-m5-superseded-then-key-compromise': [1, 1, 0], 'read-cost-direct-m5-later-dated-then-undated': [1, 2, 0],
  'read-cost-history-listed25': [1, 25, 0], 'read-cost-history-copies25': [1, 25, 0], 'read-cost-history-m2-last-of-101-signed': [1, 101, 0],
  'read-cost-history-last-entry-signed': [1, 1, 0], 'read-cost-history-duplicate-listing': [1, 0, 0], 'read-cost-history-listed25-not-listed': [1, 0, 0],
  'read-cost-tsa-listed25': [1, 50, 0], 'read-cost-tsa-copies25': [1, 50, 0], 'read-cost-tsa-m2-last-of-101-signed': [1, 202, 0],
  'read-cost-tsa-last-entry-signed': [1, 2, 0], 'read-cost-tsa-duplicate-listing': [1, 1, 0], 'read-cost-tsa-listed25-not-listed': [1, 25, 0],
  'read-cost-tsa-m10-form-duplicate-then-key-compromise': [1, 1, 0], 'read-cost-tsa-m11-form25-last-key-compromise': [1, 1, 0],
  'read-cost-tsa-rollover-crl-of-old-key': [2, 3, 0], 'read-cost-tsa-two-delegates-crl-unverified': [1, 1, 0],
  'read-cost-tsa-two-delegates-crl-partition': [2, 1, 0], 'read-cost-tsa-formfirst-crl-unverified': [1, 1, 0],
  'read-cost-tsa-otherdp-first': [1, 2, 0], 'read-cost-tsa-otherdp-last': [1, 2, 0],
  'read-cost-mtc-listed25': [1, 0, 25], 'read-cost-mtc-copies25': [1, 0, 25], 'read-cost-mtc-m2-last-of-101-signed': [1, 0, 101],
  'read-cost-mtc-last-entry-signed': [1, 0, 1], 'read-cost-mtc-duplicate-listing': [1, 0, 0], 'read-cost-mtc-listed25-not-listed': [1, 0, 0]};
test('every case has its counts', () => assert.deepEqual(Object.keys(COUNTS).sort(), corpus.cases.map(c => c.id).sort()));
for (const c of corpus.cases) test(c.id, () => {
  const {outcome, counts: got} = measure(c);
  assert.deepEqual(outcome, c.expected);
  assert.deepEqual([got.crl, got.certificate, got.mtc], COUNTS[c.id]);
});

// One call keeps its CRL reading and its judgements for itself only: the same call twice reads and verifies the same.
test('two equal TSA retirement calls verify alike', () => {
  const c = corpus.cases.find(x => x.id === 'read-cost-tsa-listed25');
  const first = measure(c), second = measure(c);
  assert.deepEqual(second, first);
  assert.deepEqual([first.counts.crl, first.counts.certificate], [1, 50]);
});

// A later revocation of another certificate of the key is shown with that certificate's own entry: the undated one stands
// before the dated one (profile section P1.2.7), with its time and serial (600002, forty minutes after producedAt;
// the reference writes a serial as hex of whole octets). A superseded entry does not count for the key.
test('the entry shown for another certificate of the key is its own', () => {
  const read = crl => () => responderStatusByCrl({crl: {der: d(`crl-direct-${crl}`), distributionPoint: direct.distributionPoint, compromiseMode},
    responder: certificate(d('responder')), issuer: certificate(d('ca')), producedAt: direct.producedAt, carriedCertificates: sets.direct.m5.map(d)});
  const shown = read('m5-later')();
  assert.deepEqual([shown.status, shown.reason, shown.revocationTime, shown.invalidityDate, shown.sameKeySerial],
    ['REVOKED', 1, direct.producedAt + 2400, null, '0927c2']);
  assert.throws(read('m5-early'), {code: 'RESPONDER_REVOKED'});
});

// Merged cases of raw-tsa-responder-crl-cases.json whose two delegates each read the responder CRL: once per call.
test('two delegates of one TSA response read the responder CRL once', () => {
  const load = name => JSON.parse(readFileSync(new URL(`../${name}`, import.meta.url)));
  const vectors = load('vectors/raw-tsa-responder-crl-cases.json'), other = load(vectors.corpus), item = x => Buffer.from(x.base64, 'base64');
  for (const id of ['tsa-responder-crl-retirement-two-first-revoked', 'tsa-responder-crl-retirement-two-last-revoked']) {
    const c = vectors.cases.find(x => x.id === id), {tsa: t, issuer: ca} = other.tsas[c.tsa], record = other.ocsps[c.ocsp], crl = other.crls[c.responderCrl];
    const {outcome, counts: got} = measured(labelsOf([item(crl)], [], 'tsa'), () => assessRawTsaRetirement({tsaDer: item(t), issuerDer: item(ca),
      responseDer: item(other.responses[c.tsa]), coveredDer: item(other.covered), ocspDer: item(record), responderCrlDer: item(crl),
      timestampPolicy: {tsaSha256: t.sha256, issuerSha256: ca.sha256, policyOid: other.policyOid, maxAccuracyMicros: 2000000},
      sourcePolicy: {issuerSha256: ca.sha256, sourceId: vectors.sourceId, scope: 'DIRECT_ISSUER_OCSP', responderCrlSha256: crl.sha256,
        responderCrlDistributionPoint: other.responderCrlDistributionPoint},
      admittedReceipt: {recordSha256: record.sha256, sourceId: vectors.sourceId, observedAt: other.times.receipt}, knownAt: other.times.known}));
    assert.deepEqual(outcome, c.expected, id);
    assert.equal(got.crl, 1, id);
  }
});

// The reading map of parseCrl keeps a record's target-independent part by everything that part depends on: the same
// record, issuer and options read once, and a change of any one of them read whole again. A negative or indirect reading,
// and one with held times, is read whole each time.
test('a reading map keeps one part per record, issuer and options', () => {
  const recordDer = d('crl-tsa-main'), otherDer = d('crl-tsa-other'), ca = certificate(d('tsa-ca')), signer = certificate(d('tsa-signer'));
  const base = {recordDer, issuer: ca, mlDsaIssuer: true, slhDsaCa: null};
  const twice = (first, second = first) => measured(labelsOf([recordDer, otherDer], [], 'tsa'), () => {
    const reading = new Map();
    for (const [n, options] of [first, second].entries()) {
      try { parseCrl({...base, target: certificate(d(n ? 'tsa-delegate-second' : 'tsa-delegate')), ...options, reading}); }
      catch (error) { if (!error?.code) throw error; }
    }
    return {decision: null, reasons: []};
  }).counts.crl;
  assert.equal(twice({}), 1);
  for (const [name, options] of Object.entries({record: {recordDer: otherDer}, issuer: {issuer: signer}, directMtcCa: {directMtcCa: true},
    mlDsaIssuer: {mlDsaIssuer: false}, slhDsaCa: {slhDsaCa: ca}, allowDelta: {allowDelta: true}})) {
    assert.equal(twice({}, options), 2, name);
    assert.equal(twice(options, options), 1, name);
  }
  for (const options of [{negativeEvidence: true}, {crlIssuer: ca}, {holdTimes: true}])
    assert.equal(twice(options), 2, Object.keys(options)[0]);
});

// What a kept part or error gives a target is what a whole reading gives it: a kept error has the code of the whole reading
// (a CRL whose signature does not verify); a record with an issuingDistributionPoint, read whole for each target, refuses
// one target (a CA certificate) without refusing the next one; and each target gets its own distribution point.
test('a reading map gives each target the result of a whole reading', () => {
  const ca = certificate(d('tsa-ca')), base = {issuer: ca, mlDsaIssuer: true, slhDsaCa: null};
  const read = (recordDer, target, reading) => {
    try { const r = parseCrl({...base, recordDer, target: certificate(d(target)), reading}); return {status: r.status, distributionPoint: r.distributionPoint}; }
    catch (error) { if (!error?.code) throw error; return {throws: error.code}; }
  };
  for (const [record, targets] of [['crl-tsa-unverified', ['tsa-delegate', 'tsa-delegate-second']],
    ['crl-tsa-partition', ['tsa-signer', 'tsa-delegate']], ['crl-tsa-main', ['tsa-delegate-otherdp', 'tsa-delegate']]]) {
    const reading = new Map(), kept = targets.map(target => read(d(record), target, reading));
    assert.deepEqual(kept, targets.map(target => read(d(record), target, null)), record);
  }
  assert.deepEqual(read(d('crl-tsa-unverified'), 'tsa-delegate', null), {throws: 'CRL_SIGNATURE_INVALID'});
  assert.deepEqual(read(d('crl-tsa-partition'), 'tsa-signer', null), {throws: 'CRL_TARGET_SCOPE_UNPROVEN'});
  assert.equal(read(d('crl-tsa-partition'), 'tsa-delegate', null).status, 'GOOD');
  assert.notDeepEqual(read(d('crl-tsa-main'), 'tsa-delegate-otherdp', null), read(d('crl-tsa-main'), 'tsa-delegate', null));
});

// onlyContainsUserCerts rejects the CA inside positivePartition, before the target-independent reading can return.
// That error must not replace the next end-entity target's result when both calls share a reading map.
test('a reading map does not keep a partition error from another target', () => {
  const fixture = JSON.parse(readFileSync(new URL('../vectors/raw-basic-constraints-form-archive-idp.json', import.meta.url)));
  const der = id => b64(fixture.objects[id].derBase64);
  const ca = certificate(der('tsa-issuer')), target = certificate(der('tsa'));
  const base = {recordDer: der('crl-ff-unlisted'), issuer: ca, mlDsaIssuer: true, slhDsaCa: null, allowNoDistributionPoint: true};
  const read = (target, reading) => {
    const result = parseCrl({...base, target, reading});
    return {status: result.status, distributionPoint: result.distributionPoint};
  };
  const reading = new Map();
  assert.throws(() => read(ca, reading), error => error instanceof DerError && error.code === 'CRL_TARGET_SCOPE_UNPROVEN');
  const whole = read(target, null);
  assert.deepEqual(whole, {status: 'GOOD', distributionPoint: null});
  assert.deepEqual(read(target, reading), whole);
});

// On TSA retirement every delegate tried reads the same carried certificates of the key, whose parses one call keeps: each
// of the 25 certificates with a form fault of m11 is parsed six times, and not once more for each delegate tried.
test('each carried certificate is parsed alike on TSA retirement', () => {
  const c = corpus.cases.find(x => x.id === 'read-cost-tsa-m11-form25-last-key-compromise');
  parsing = new Map(setOf(c).map(id => [sha(id), 0]));
  try { assert.deepEqual(measure(c).outcome, c.expected); assert.deepEqual([...new Set(parsing.values())], [6]); }
  finally { parsing = null; }
});

test.after(() => {
  crypto.verify = original.verify;
  original.X509Certificate.prototype.verify = original.x509;
  crypto.X509Certificate = original.X509Certificate;
  syncBuiltinESMExports();
});
