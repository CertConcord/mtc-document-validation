import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature, decisionOf} from './cades-mtc.mjs';
import {padesDecisionOf} from './pades-mtc.mjs';
import {jadesDecisionOf} from './jades-mtc.mjs';
import {RESPONDER_KEY_CERTIFICATE_UNDECIDED, assessRawMtcStatus, assessRawStatus, mtcMemoKey} from './raw-status.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {sameKeyCertificates, serialInteger} from './ocsp-der.mjs';
import {node, positiveInteger} from './der.mjs';
import {certificate} from './cert-der.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const vectors = load('raw-lt-responder-key-cases.json');
const corpus = load(vectors.corpus);
const keyCorpus = load(vectors.responderKeyCorpus), keyCases = load('raw-responder-key-cases.json');
const tsaCases = load('raw-tsa-responder-key-cases.json'), tsaCorpus = JSON.parse(readFileSync(new URL(`../${tsaCases.corpus}`, import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = value => Buffer.from(value, 'base64');
const cert = id => b64(corpus.certificates[id].base64);
const record = id => b64(corpus.records[id].base64);
const policy = id => structuredClone(corpus.policies[id]);
const {times} = corpus;
const SOURCE = 'lt-responder-key-source', MODE = 'use-invalidity-date';

test('lt responder key corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-lt-responder-key-corpus-v1');
  assert.equal(vectors.format, 'original-lt-responder-key-cases-v1');
  for (const group of [corpus.certificates, corpus.records, corpus.documents])
    for (const [id, x] of Object.entries(group)) {
      assert.equal(b64(x.base64).length, x.bytes, id);
      assert.equal(sha(b64(x.base64)), x.sha256, id);
    }
  assert.equal(sha(b64(corpus.ldp.other.base64)), corpus.ldp.other.sha256);
});

// The relative inputs of br or cr; alter changes one byte of the checkpoint signature.
const relativeOf = (id, alter = false) => {
  const r = corpus.relative[id];
  const signatures = r.checkpointSignatures.map(s => ({idHex: s.idHex, message: b64(s.message.base64), signature: b64(s.signature.base64)}));
  if (alter) signatures[0].signature[100] ^= 1;
  return {policy: structuredClone(r.policy), landmarkPublication: b64(r.landmarkPublication.base64),
    referenceCheckpoint: {treeSize: r.referenceCheckpoint.treeSize, rootHash: Buffer.from(r.referenceCheckpoint.rootHashHex, 'hex')},
    checkpointSignatures: signatures, subtreeConsistencyProof: Buffer.from(r.subtreeConsistencyProofHex, 'hex')};
};
// A copy of a certificate with byte i from its end changed: in its signature value, so a copy of an X.509 certificate does not
// verify and a copy of an MTC certificate is not proven; serial, key and issuer stay (supplement 9, 38ab18ca).
const changed = (der, i) => { const copy = Buffer.from(der); copy[copy.length - 1 - i] ^= 0x01; return copy; };
// A copy with its one-byte serial set to another one-byte value (so it does not verify), the version and serial found as
// [0] { INTEGER 2 } INTEGER at the start of the TBSCertificate.
const reserial = (der, hex) => {
  const at = der.indexOf(Buffer.from('a003020102020100', 'hex').subarray(0, 7)), copy = Buffer.from(der);
  assert.ok(at > 0 && copy[at + 6] === 1, 'one-byte serial');
  copy[at + 7] = Number.parseInt(hex, 16);
  return copy;
};
// A member of responderKeyCertificates: a certificate id, JUNK (a Buffer that is no certificate), {changed: id, at} or an entry.
const member = spec => {
  if (spec === 'JUNK') return Buffer.from('3000', 'hex');
  if (spec.changed !== undefined) return changed(cert(spec.changed), spec.at);
  if (typeof spec === 'string') return cert(spec);
  if (spec.string !== undefined) return spec.string;
  const entry = {certificateDer: spec.junk ? Buffer.from('3000', 'hex') : spec.derString ?? cert(spec.der)};
  if (spec.mtcPolicy !== undefined) entry.mtcPolicy = {...policy(spec.mtcPolicy), ...(spec.revokedRanges ? {revokedRanges: spec.revokedRanges} : {})};
  if (spec.mtcPolicyValue !== undefined) entry.mtcPolicy = structuredClone(spec.mtcPolicyValue);
  if (spec.relative !== undefined) {
    entry.relative = relativeOf(spec.relative, spec.alterCheckpointSignature === true);
    if (spec.subtreeConsistencyProof !== undefined) entry.relative.subtreeConsistencyProof = spec.subtreeConsistencyProof;
    // A contradiction about the same CA: the mirror row of PBm added; or the policy named for the other CA.
    if (spec.relativeMirror) entry.relative.policy.cosigners.push(structuredClone(policy('PBm').cosigners.at(-1)));
    if (spec.relativeCaOf !== undefined) entry.relative.policy.caIdHex = policy(spec.relativeCaOf).caIdHex;
    if (spec.relativePolicyOf !== undefined) Object.assign(entry.relative.policy,
      {caIdHex: policy(spec.relativePolicyOf).caIdHex, cosigners: structuredClone(policy(spec.relativePolicyOf).cosigners)});
  }
  if (spec.relativeValue !== undefined) entry.relative = structuredClone(spec.relativeValue);
  if (spec.other !== undefined) entry.other = spec.other;
  return entry;
};
const statusPolicy = crl => ({issuerSha256: corpus.certificates.ca.sha256, sourceId: SOURCE, crlDistributionPoint: corpus.crlDistributionPoint,
  compromiseMode: MODE, ...(crl ? {responderCrlSha256: corpus.records[crl].sha256, responderCrlDistributionPoint: corpus.crlDistributionPoint} : {})});
const keysOf = vector => vector.keys ? {responderKeyCertificates: vector.keys.map(member)} : {};

const direct = vector => assessRawMtcStatus({kind: 'OCSP', recordDer: record(vector.record), targetDer: cert('target'),
  issuerDer: cert('ca'), mtcPolicy: policy(vector.policy), responderDer: cert('a'),
  responderMtcPolicy: policy(vector.responderPolicy ?? vector.policy), stateAt: times.signatureTimestamp, knownAt: times.evaluation,
  policy: statusPolicy(vector.crl), admittedReceipt: {recordSha256: corpus.records[vector.record].sha256, observedAt: times.signatureTimestamp + 100,
    sourceId: SOURCE}, ...(vector.crl ? {responderCrlDer: record(vector.crl)} : {}), ...keysOf(vector)});

// The relative responder of the LDP status corpus and, as an entry of its key, its copy with another serial whose own policy
// lists that serial.
const ldp = () => {
  const cases = load(corpus.ldp.casesCorpus), source = load(cases.statusCorpus), ldpCorpus = load(cases.ldpCorpus);
  const der = id => b64(source.objects[id].derBase64), {inputs} = source;
  const proof = () => ({policy: structuredClone(inputs.relativePolicy), landmarkPublication: b64(inputs.publication),
    referenceCheckpoint: {treeSize: source.reference.treeSize, rootHash: Buffer.from(source.reference.rootHashHex, 'hex')},
    checkpointSignatures: inputs.responderCheckpoints.map(x => ({idHex: x.idHex, message: b64(x.message), signature: b64(x.signature)})),
    subtreeConsistencyProof: Buffer.from(inputs.responderConsistencyHex, 'hex')});
  assert.equal(sha(der('responder-relative')), corpus.ldp.responderSha256);
  const entry = {certificateDer: b64(corpus.ldp.other.base64), relative: proof()};
  entry.relative.policy.revokedRanges = [{start: corpus.ldp.otherSerial, end: String(BigInt(corpus.ldp.otherSerial) + 1n)}];
  const sourceId = 'independent-status-archive';
  return assessRawMtcStatus({kind: 'OCSP', recordDer: der('ocsp-relative-target-by-relative-responder'),
    targetDer: der('target-relative'), issuerDer: der('ca'), responderDer: der('responder-relative'), responderRelative: proof(),
    stateAt: 1780360200, knownAt: 1780444800, policy: {issuerSha256: source.objects.ca.sha256, sourceId, compromiseMode: MODE},
    admittedReceipt: {recordSha256: source.objects['ocsp-relative-target-by-relative-responder'].sha256, observedAt: 1780362000, sourceId},
    relative: {policy: structuredClone(ldpCorpus.policy), ldpResponseBytes: b64(ldpCorpus.responses.valid.base64)},
    responderKeyCertificates: [entry]});
};

// The X.509 side, on the responder key corpus.
const x509 = vector => {
  const d = id => b64(keyCorpus.objects[id].derBase64), r = `ocsp-${vector.record}`;
  // times merged: the state, known and receipt times of raw-responder-key-cases.json, later than the thisUpdate of its CRLs.
  const at = keyCorpus.producedAt + (vector.times === 'merged' ? keyCases.stateAt : 0);
  const key = id => id.changed !== undefined ? changed(d(`cert-${id.changed}`), id.at)
    : id.reserial !== undefined ? reserial(d(`cert-${id.reserial}`), id.serial) : d(`cert-${id}`);
  return assessRawStatus({kind: 'OCSP', recordDer: d(r), targetDer: d('target'), issuerDer: d('issuer'),
    responderDer: d(`cert-${vector.responder}`), ...(vector.crl ? {responderCrlDer: d(`crl-${vector.crl}`)} : {}),
    responderKeyCertificates: vector.keys.map(key),
    stateAt: at, knownAt: at,
    policy: {issuerSha256: keyCorpus.objects.issuer.sha256, sourceId: keyCorpus.sourceId, compromiseMode: MODE,
      ...(vector.crl ? {responderCrlSha256: keyCorpus.objects[`crl-${vector.crl}`].sha256,
        responderCrlDistributionPoint: keyCorpus.distributionPoint} : {})},
    admittedReceipt: {recordSha256: keyCorpus.objects[r].sha256, observedAt: at, sourceId: keyCorpus.sourceId}});
};

// The status history of the responder key corpus, as its own test runs it.
const keyHistory = vector => {
  const d = id => b64(keyCorpus.objects[id].derBase64), item = keyCorpus.history.heads[vector.head], h = keyCorpus.history;
  const at = keyCorpus.producedAt + keyCases.stateAt;
  const policy = {issuerSha256: keyCorpus.objects.issuer.sha256, sourceId: keyCorpus.sourceId, compromiseMode: MODE,
    responderCrlSha256: keyCorpus.objects[`crl-${vector.crl}`].sha256, responderCrlDistributionPoint: keyCorpus.distributionPoint};
  return resolveStatusHistory({targetDer: d('target'), issuerDer: d('issuer'), responderCrlDer: d(`crl-${vector.crl}`), evaluatedAt: at,
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'target:responder-key', scope: 'issuer:responder-key',
      kind: 'OCSP', ...policy},
    publicationPolicy: h.publicationPolicy, premises: {sourceRoster: [keyCorpus.sourceId], rosterComplete: true, noBypass: true,
      publicationDeadlineSeconds: 60, headObservedAt: h.headObservedAt},
    resolutionHead: {entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
      head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
      monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}}});
};

// TSA retirement of the TSA responder key corpus, as its own test runs it; keys {changed: id, at} are altered copies.
const tsaRetirement = vector => {
  const record = tsaCorpus.ocsps[vector.ocsp], crl = tsaCorpus.crls[vector.responderCrl], raw = item => Buffer.from(item.base64, 'base64');
  const keys = vector.keys.map(k => changed(raw(tsaCorpus.certificates[k.changed]), k.at));
  return assessRawTsaRetirement({tsaDer: raw(tsaCorpus.tsa), issuerDer: raw(tsaCorpus.issuer), responseDer: raw(tsaCorpus.response),
    coveredDer: raw(tsaCorpus.covered), ocspDer: raw(record), responderCrlDer: raw(crl), responderKeyCertificates: keys,
    timestampPolicy: {tsaSha256: tsaCorpus.tsa.sha256, issuerSha256: tsaCorpus.issuer.sha256, policyOid: tsaCorpus.policyOid, maxAccuracyMicros: 2000000},
    sourcePolicy: {issuerSha256: tsaCorpus.issuer.sha256, sourceId: tsaCases.sourceId, scope: 'DIRECT_ISSUER_OCSP',
      responderCrlSha256: crl.sha256, responderCrlDistributionPoint: tsaCorpus.responderCrlDistributionPoint},
    admittedReceipt: {recordSha256: record.sha256, sourceId: tsaCases.sourceId, observedAt: tsaCorpus.times.receipt}, knownAt: tsaCorpus.times.known});
};

const tsa = id => {
  const {tsa: t, issuer} = corpus.tsas[id];
  return {tsaDer: b64(t.base64), issuerDer: b64(issuer.base64), policy: {tsaSha256: t.sha256, issuerSha256: issuer.sha256,
    policyOid: corpus.policyOid, maxAccuracyMicros: 2000000}};
};
const receipts = Object.fromEntries(Object.values(corpus.records).map(r => [r.sha256,
  {recordSha256: r.sha256, observedAt: times.signatureTimestamp + 100, sourceId: SOURCE}]));
const longTerm = vector => {
  const p = policy(vector.policy), crlPolicy = vector.crl && !vector.crlNotAdmitted ? vector.crl : undefined;
  return assessCadesMtcSignature({certificateDer: cert('target'), mtcPolicy: p, timestamp: tsa('signature'), archive: tsa('archive'),
    documentDer: b64(corpus.document.base64), signedDataDer: b64(corpus.documents[vector.document].base64),
    lt: {issuerDer: cert('ca'), evaluatedAt: times.evaluation, mtcPolicy: p, statusPolicy: statusPolicy(crlPolicy),
      ...(vector.responder ? {responderDer: cert(vector.responder), responderMtcPolicy: policy(vector.policy), statusReceipts: receipts} : {}),
      ...(vector.crl ? {responderCrlDer: record(vector.crl)} : {}), ...keysOf(vector)}});
};

const history = vector => {
  const item = corpus.history.heads[vector.head], p = policy(vector.policy), delegates = vector.delegates ?? ['a'];
  return resolveStatusHistory({targetDer: cert('target'), issuerDer: cert('ca'), mtcPolicy: p,
    // delegatePolicies: the policy of each delegate's proof, by certificate id (else the target's); noResponderCertificates: the
    // records carry their signers (a and e share key and name, so given both every record would have two).
    responderProofs: (vector.delegatePolicies ? Object.keys(vector.delegatePolicies) : delegates).map(id => ({
      certificateSha256: corpus.certificates[id].sha256, mtcPolicy: policy(vector.delegatePolicies?.[id] ?? vector.policy)})),
    responderCertificates: vector.noResponderCertificates ? [] : delegates.map(cert), evaluatedAt: times.evaluation,
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'target:lt-responder-key',
      scope: 'issuer:lt-responder-key', kind: 'OCSP', ...statusPolicy()},
    publicationPolicy: corpus.history.publicationPolicy, premises: {sourceRoster: [SOURCE], rosterComplete: true, noBypass: true,
      publicationDeadlineSeconds: 60, headObservedAt: times.head},
    resolutionHead: {entries: item.entryIds.map(record), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
      head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
      monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}}});
};

// The outcome compared with the sealed prediction: the decision and first reason, the undecided certificate's issuance and the
// count of undecided carried certificates when present; for the history the decisions of the facts.
const outcome = vector => {
  let result;
  try {
    result = {D: direct, LDP: ldp, X: x509, L: longTerm, H: history, HX: keyHistory, T: tsaRetirement}[vector.path](vector);
  } catch (error) {
    if (!error?.code) throw error;
    return {throws: error.code};
  }
  if (vector.path === 'H' || vector.path === 'HX') return {decision: result.decision, facts: result.facts.map(f => f.decision),
    ...(result.undecidedCarriedKeyCertificates ? {carried: result.undecidedCarriedKeyCertificates} : {})};
  const reason = vector.path === 'L' ? result.reason ?? null : result.reasons[0] ?? null;
  return {decision: result.decision, reason,
    ...(result.undecidedKeyCertificate ? {undecided: {decision: result.undecidedKeyCertificate.issuanceDecision,
      reason: result.undecidedKeyCertificate.issuanceReason}} : {}),
    ...(result.undecidedCarriedKeyCertificates ? {carried: result.undecidedCarriedKeyCertificates} : {})};
};

for (const vector of vectors.cases) test(vector.id, () => assert.deepEqual(outcome(vector), vector.expected));

// The three document formats map a code that ends the call alike (profile section P1.2.7): the long-term values are shared.
const tables = {CAdES: decisionOf, PAdES: padesDecisionOf, JAdES: jadesDecisionOf};
test('tables-undecided', () => {
  for (const [name, of] of Object.entries(tables)) assert.equal(of(RESPONDER_KEY_CERTIFICATE_UNDECIDED), 'INDETERMINATE', name);
});
test('tables-agree', () => {
  for (const [code, decision] of [['MTC_POLICY', 'REJECTED'], ['RESPONDER_REVOKED', 'REJECTED'], ['RAW_STATUS_INPUT', 'REJECTED'],
    ['MTC_COSIGNER_KEY_UNAVAILABLE', 'INDETERMINATE'], ['OCSP_RESPONDER_CERT_UNSUPPORTED', 'UNSUPPORTED']])
    for (const [name, of] of Object.entries(tables)) assert.equal(of(code), decision, `${name} ${code}`);
});

// Two hundred certificates of the key that are not proven, carried before b by one record of the head: each matters, since its
// serial is b's, so each is judged, once per head. The bound of ten seconds is the sealed one (38ab18ca); the time is reported.
test('h-junk-then-b-time', t => {
  const vector = vectors.cases.find(v => v.id === 'h-junk-then-b'), start = process.hrtime.bigint();
  assert.throws(() => history(vector), {code: 'RESPONDER_REVOKED'});
  const ms = Number(process.hrtime.bigint() - start) / 1e6;
  t.diagnostic(`h-junk-then-b ${ms.toFixed(0)} ms`);
  assert.ok(ms < 10000, String(ms));
});

// The byte search of responderStatusByCrl looks for the one TLV der.mjs reads for a serial, at every length form.
test('serial INTEGER bytes are the shortest DER form', () => {
  for (const hex of ['01', '7f', '80', 'ff'.repeat(20), '7f' + '00'.repeat(127), '7f' + '00'.repeat(200), '7f' + '00'.repeat(300)]) {
    const tlv = serialInteger(hex), read = node(tlv);
    assert.equal(read.end, tlv.length, hex.length);
    assert.equal(positiveInteger(read), hex.replace(/^(00)+(?=.)/, ''), hex.length);
  }
});
// x-serial-bytes-elsewhere: the serial 01 of its key certificate is not listed by the CRL, but its TLV is there, as the CRL
// version; x-same-serial-known: the serial of b is listed.
test('serial bytes found where the CRL does not list them', () => {
  const crl = b64(keyCorpus.objects['crl-b-early-key-compromise'].derBase64);
  assert.ok(crl.includes(serialInteger('01')));
  assert.equal(certificate(reserial(b64(keyCorpus.objects['cert-j1'].derBase64), '01')).serial, '01');
  assert.ok(crl.includes(serialInteger(certificate(b64(keyCorpus.objects['cert-b'].derBase64)).serial)));
});

// The memo of a head keeps an MTC judgement under the policies of the record that made it (memoKey): another record, under
// other policies, judges the same certificate again; one under the same policies does not.
test('head memo keys MTC judgements by policy', () => {
  const memo = new Map(), b = cert('b'), calls = [];
  const prover = (key, judged) => Object.assign((item, c) => { calls.push(key); return judged; }, {memoKey: key});
  const run = p => sameKeyCertificates(certificate(cert('a')), certificate(cert('ca')), [], [b], false, p, () => true, memo);
  assert.equal(run(prover('policy-1', 'proven')).found.length, 1);
  assert.equal(run(prover('policy-2', 'failed')).found.length, 0);
  assert.equal(run(prover('policy-1', 'failed')).found.length, 1);
  assert.deepEqual(calls, ['policy-1', 'policy-2']);
  // Without a key nothing is kept.
  assert.equal(run(Object.assign(() => 'failed', {memoKey: undefined})).found.length, 0);
});

// The memo key names each input the judgement depends on; a policy that is not plain values gets none.
test('MTC memo key', () => {
  const [d, p] = [policy('PB'), policy('PBm')], key = mtcMemoKey(d, p, 'standalone', false);
  assert.equal(mtcMemoKey(policy('PB'), policy('PBm'), 'standalone', false), key);
  for (const other of [mtcMemoKey(policy('PBm'), p, 'standalone', false), mtcMemoKey(undefined, p, 'standalone', false),
    mtcMemoKey(d, policy('PB'), 'standalone', false), mtcMemoKey(d, p, 'relative', false), mtcMemoKey(d, p, 'standalone', true)])
    assert.notEqual(other, key);
  assert.equal(mtcMemoKey({...d, cosigners: new Map()}, p, 'standalone', false), undefined);
  assert.equal(mtcMemoKey({...d, minSerial: 1n}, p, 'standalone', false), undefined);
});

// The memo keeps the judgement only; whether the certificate was given or carried is set at each call (ruling 5007214f), so
// one certificate judged once reads as given in one call and as carried in the other, in either order.
const keyProver = (key, judged, calls) => Object.assign(() => { calls.push(key); return judged; }, {memoKey: key});
const open = {decision: 'INDETERMINATE', reason: 'MTC_COSIGNER_KEY_UNAVAILABLE'};
for (const order of [['given', 'carried'], ['carried', 'given']])
  test(`memo source ${order.join(' then ')}`, () => {
    const memo = new Map(), b = cert('b'), calls = [], prover = keyProver('k', open, calls);
    const run = source => sameKeyCertificates(certificate(cert('a')), certificate(cert('ca')),
      source === 'given' ? [b] : [], source === 'given' ? [] : [b], false, prover, () => true, memo).undecided;
    for (const source of order) {
      const undecided = run(source);
      assert.equal(undecided.length, 1);
      assert.equal(undecided[0].given, source === 'given');
      assert.equal(undecided[0].decision, 'INDETERMINATE');
    }
    assert.deepEqual(calls, ['k']);
  });

// A failure and an undecided judgement are kept as they are, not taken as nothing kept: a second prover under the same key,
// which would say proven, is not asked.
for (const [name, first] of [['failed', 'failed'], ['undecided', open]])
  test(`memo keeps ${name}`, () => {
    const memo = new Map(), b = cert('b'), calls = [];
    const run = p => sameKeyCertificates(certificate(cert('a')), certificate(cert('ca')), [], [b], false, p, () => true, memo);
    run(keyProver('k', first, calls));
    const second = run(keyProver('k', 'proven', calls));
    assert.equal(second.found.length, 0);
    assert.deepEqual(second.undecided.map(x => x.decision), name === 'failed' ? [] : ['INDETERMINATE']);
    assert.deepEqual(calls, ['k']);
  });

// Each part of the key, one pair of calls that differ in that part alone, in both orders: each call gets its own judgement.
// Only the delegate policy can differ within one history call (h-memo-two-policies); the others are fixed for a call, so
// they are tested here by direct calls.
{
  const [d, p] = [policy('PB'), policy('PBm')], base = ['standalone', false];
  const mtcParts = {
    'delegate policy': [mtcMemoKey(d, p, ...base), mtcMemoKey(policy('PBm'), p, ...base)],
    'target policy': [mtcMemoKey(d, p, ...base), mtcMemoKey(d, policy('PB'), ...base)],
    form: [mtcMemoKey(d, p, 'standalone', false), mtcMemoKey(d, p, 'relative', false)],
    ldp: [mtcMemoKey(d, p, 'standalone', false), mtcMemoKey(d, p, 'standalone', true)]};
  for (const [part, keys] of Object.entries(mtcParts))
    for (const reverse of [false, true])
      test(`memo part ${part}${reverse ? ' reversed' : ''}`, () => {
        assert.notEqual(keys[0], keys[1]);
        const memo = new Map(), b = cert('b'), calls = [];
        const run = (key, judged) => sameKeyCertificates(certificate(cert('a')), certificate(cert('ca')), [], [b], false,
          keyProver(key, judged, calls), () => true, memo).found.length;
        const pairs = [[keys[0], 'proven', 1], [keys[1], 'failed', 0]];
        for (const [key, judged, found] of reverse ? pairs.reverse() : pairs) assert.equal(run(key, judged), found);
        assert.equal(calls.length, 2);
        assert.equal([...memo.keys()].filter(k => k.startsWith('mtc:')).length, 2);
      });
  for (const reverse of [false, true])
    test(`memo part certificate${reverse ? ' reversed' : ''}`, () => {
      const memo = new Map(), calls = [], key = mtcMemoKey(d, p, ...base);
      const run = (id, judged) => sameKeyCertificates(certificate(cert('a')), certificate(cert('ca')), [], [cert(id)], false,
        keyProver(key, judged, calls), () => true, memo).found.length;
      const pairs = [['b', 'proven', 1], ['c', 'failed', 0]];
      for (const [id, judged, found] of reverse ? pairs.reverse() : pairs) assert.equal(run(id, judged), found);
      assert.equal(calls.length, 2);
    });
  // X.509: the same cert-b under its issuer (proven) and under other-ca with the issuer's name copied in, so the name check
  // passes and the signature does not (failed); and with admitSlhDsa false and true, both proven under an ML-DSA issuer, so the
  // evidence is two memo entries.
  const kd = id => b64(keyCorpus.objects[id].derBase64), responder = certificate(kd('cert-a')), issuer = certificate(kd('issuer'));
  const other = certificate(kd('other-ca')), renamed = Object.assign(Object.create(Object.getPrototypeOf(other)), other, {subject: issuer.subject});
  const x509 = (memo, iss, admit) => sameKeyCertificates(responder, iss, [kd('cert-b')], [], admit, undefined, () => true, memo).found.length;
  for (const reverse of [false, true]) {
    test(`memo part issuer${reverse ? ' reversed' : ''}`, () => {
      const memo = new Map(), pairs = [[issuer, 1], [renamed, 0]];
      for (const [iss, found] of reverse ? pairs.reverse() : pairs) assert.equal(x509(memo, iss, false), found);
    });
    test(`memo part admitSlhDsa${reverse ? ' reversed' : ''}`, () => {
      const memo = new Map(), pairs = reverse ? [true, false] : [false, true];
      for (const admit of pairs) assert.equal(x509(memo, issuer, admit), 1);
      assert.equal([...memo.keys()].filter(k => k.startsWith('x509:')).length, 2);
    });
  }
}

// The X.509 memo key names the certificate: one that verifies and one of the same key and name that does not, in one call's
// memo, each keep their own judgement (b1b1b790).
{
  const kd = id => b64(keyCorpus.objects[id].derBase64), responder = certificate(kd('cert-a')), issuer = certificate(kd('issuer'));
  for (const reverse of [false, true])
    test(`memo part X.509 certificate${reverse ? ' reversed' : ''}`, () => {
      const memo = new Map(), pairs = [['cert-b', 1], ['cert-b-not-verified', 0]];
      for (const [id, found] of reverse ? pairs.reverse() : pairs)
        assert.equal(sameKeyCertificates(responder, issuer, [kd(id)], [], false, undefined, () => true, memo).found.length, found);
      assert.equal([...memo.keys()].filter(k => k.startsWith('x509:')).length, 2);
    });
}

// An entry object is never kept in the memo, so the same certificate as bytes and in an entry are judged apart. No call
// passes both today (only the status history passes a memo, and it gives no entries); the test holds the rule anyway.
for (const reverse of [false, true])
  test(`memo entry object apart from bytes${reverse ? ' reversed' : ''}`, () => {
    const memo = new Map(), b = cert('b'), calls = [];
    const runs = [[[], [b], keyProver('k', 'proven', calls), 1],
      [[{certificateDer: b, mtcPolicy: policy('PB')}], [], keyProver('k', 'failed', calls), 0]];
    for (const [given, carried, prover, found] of reverse ? runs.reverse() : runs)
      assert.equal(sameKeyCertificates(certificate(cert('a')), certificate(cert('ca')), given, carried, false, prover, () => true,
        memo).found.length, found);
    assert.equal(calls.length, 2);
  });

// Without a memo a certificate given twice and carried once is judged once, and the responder itself never.
test('repeated certificate judged once', () => {
  const b = cert('b'), calls = [];
  const result = sameKeyCertificates(certificate(cert('a')), certificate(cert('ca')), [b, b], [b, cert('a')], false,
    keyProver('k', 'proven', calls), () => true);
  assert.equal(calls.length, 1);
  assert.equal(result.found.length, 1);
});
