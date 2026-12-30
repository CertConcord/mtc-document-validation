import test from 'node:test';
import assert from 'node:assert/strict';
import {X509Certificate, createHash, generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync, readdirSync} from 'node:fs';
import {CLASSICAL_DEADLINES, CLASSICAL_TIERS, CLASSICAL_TIER_DEADLINES, classicalAdmitted, classicalAlgorithm,
  classicalDefaultDeadline, classicalEntry, verifyNoted} from './cert-der.mjs';
import {assessRawStatus} from './raw-status.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessRawMtcStatus} from './raw-status.mjs';
import {assessRawMtcIssuance} from './raw-mtc-issuance.mjs';
import {classicalBoundaries, derContent, derItems, expectationDigest, observed,
  receivedHashes, signedBitString} from './classical-boundary.mjs';
import recordExitExpectations from './record-exits-expectations.json' with {type: 'json'};

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const DEADLINE = 1805068800; // 2027-03-15T00:00:00Z, tier B
const TIER_A = 1796169600; // 2026-12-02T00:00:00Z

// G7 tiers: tier A (Ed25519, ECDSA P-256) defaults to 2026-12-02, tier B (ECDSA P-384 and P-521, RSA of any
// length) to 2027-03-15. The table is frozen and has no other algorithm.
test('every classical algorithm in the table defaults to its tier deadline', () => {
  assert.deepEqual(CLASSICAL_TIER_DEADLINES, {A: TIER_A, B: DEADLINE});
  assert.deepEqual({...CLASSICAL_TIERS},
    {'ed25519': 'A', 'ecdsa-p256': 'A', 'ecdsa-p384': 'B', 'ecdsa-p521': 'B', 'rsa': 'B'});
  assert.deepEqual(Object.keys(CLASSICAL_DEADLINES).sort(), Object.keys(CLASSICAL_TIERS).sort());
  for (const [algorithm, tier] of Object.entries(CLASSICAL_TIERS)) {
    assert.equal(CLASSICAL_DEADLINES[algorithm], CLASSICAL_TIER_DEADLINES[tier], algorithm);
    assert.equal(classicalDefaultDeadline(algorithm), CLASSICAL_TIER_DEADLINES[tier], algorithm);
  }
  for (const algorithm of ['ecdsa-other', 'ed448', 'dsa']) assert.equal(classicalDefaultDeadline(algorithm), undefined);
  for (const table of [CLASSICAL_DEADLINES, CLASSICAL_TIERS, CLASSICAL_TIER_DEADLINES]) assert.ok(Object.isFrozen(table));
  // Each algorithm at its own tier boundary, with no configuration.
  for (const [algorithm, tier] of Object.entries(CLASSICAL_TIERS)) {
    const deadline = CLASSICAL_TIER_DEADLINES[tier];
    const at = stateTime => classicalAdmitted({algorithm, role: 'certificate', signatureHash: 'ab'.repeat(32),
      stateTime}).admitted;
    assert.equal(at(deadline - 1), true, algorithm);
    assert.equal(at(deadline), false, algorithm);
  }
  // Between the two tier deadlines only tier B still counts without coverage.
  const between = algorithm => classicalAdmitted({algorithm, role: 'certificate', signatureHash: 'ab'.repeat(32),
    stateTime: TIER_A}).admitted;
  assert.deepEqual(Object.keys(CLASSICAL_TIERS).filter(between).sort(), ['ecdsa-p384', 'ecdsa-p521', 'rsa']);
});

test('classicalAdmitted applies the default deadline at its boundaries', () => {
  const hash = 'ab'.repeat(32);
  const at = (stateTime, policy) => classicalAdmitted({algorithm: 'ed25519', role: 'document-signer',
    signatureHash: hash, stateTime, policy}).admitted;
  const cover = upper => ({classicalCoverage: () => ({coverUpperBound: upper})});
  assert.equal(at(TIER_A - 1), true);
  assert.equal(at(TIER_A), false);
  assert.equal(at(TIER_A, cover(TIER_A)), false);
  assert.equal(at(TIER_A, cover(TIER_A - 1)), true);
  assert.equal(at(TIER_A, {classicalCoverage: () => { throw new Error('x'); }}), false);
  assert.equal(at(TIER_A, {classicalCoverage: () => undefined}), false);
  assert.equal(at(TIER_A, {classicalCoverage: () => ({coverUpperBound: TIER_A - 0.5})}), true);
  assert.equal(at(TIER_A, {classicalCoverage: () => ({coverUpperBound: 0})}), true);
  let seen;
  at(TIER_A, {classicalCoverage: input => { seen = input; return {coverUpperBound: TIER_A - 1}; }});
  assert.deepEqual(seen, {algorithm: 'ed25519', role: 'document-signer', signatureHash: hash, deadline: TIER_A});
  assert.ok(Object.isFrozen(seen));
  assert.equal(at(TIER_A - 1, {classicalDeadlines: {ed25519: TIER_A - 1}}), false);
  assert.equal(at(TIER_A, {classicalDeadlines: {ed25519: TIER_A + 1}}), true);
});

// A classical algorithm outside the table is UNSUPPORTED MTC_CLASSICAL_ALGORITHM_UNSUPPORTED at every state time,
// with or without coverage, and in an entry without a state time; it is never <prefix>_CLASSICAL_DEADLINE_NO_POE.
test('a classical algorithm outside the table is MTC_CLASSICAL_ALGORITHM_UNSUPPORTED', () => {
  const UNSUPPORTED = {code: 'MTC_CLASSICAL_ALGORITHM_UNSUPPORTED'};
  const keys = {p224: generateKeyPairSync('ec', {namedCurve: 'secp224r1'}),
    secp256k1: generateKeyPairSync('ec', {namedCurve: 'secp256k1'}), ed448: generateKeyPairSync('ed448')};
  assert.equal(classicalAlgorithm(keys.p224.publicKey), 'ecdsa-other');
  assert.equal(classicalAlgorithm(keys.secp256k1.publicKey), 'ecdsa-other');
  assert.equal(classicalAlgorithm(keys.ed448.publicKey), 'ed448');
  for (const algorithm of ['ecdsa-other', 'ed448', 'dsa'])
    for (const stateTime of [0, DEADLINE - 1, DEADLINE])
      assert.throws(() => classicalAdmitted({algorithm, role: 'timestamp', signatureHash: 'ab'.repeat(32), stateTime,
        policy: {classicalCoverage: () => ({coverUpperBound: 0})}}), UNSUPPORTED, `${algorithm} ${stateTime}`);
  // Through the gate, with and without a state time: the key is refused before its signature is verified.
  const data = Buffer.from('signed');
  for (const {privateKey, publicKey} of Object.values(keys)) {
    const type = publicKey.asymmetricKeyType === 'ec' ? 'sha256' : null;
    const signature = sign(type, data, privateKey);
    for (const stateTime of [DEADLINE - 1, DEADLINE, undefined])
      assert.throws(() => classicalEntry('STATUS', stateTime, {}, () =>
        ({decision: 'GOOD', ok: verifyNoted('timestamp', type, data, publicKey, signature)})), UNSUPPORTED);
  }
});

// S2 rsa is RSA of any length: an RSA-PSS key is 'rsa', admitted before the deadline and at it only with coverage.
test('an RSA-PSS key has the rsa deadline', () => {
  const {publicKey} = generateKeyPairSync('rsa-pss', {modulusLength: 2048});
  assert.equal(publicKey.asymmetricKeyType, 'rsa-pss');
  assert.equal(classicalAlgorithm(publicKey), 'rsa');
  const at = (stateTime, policy) => classicalAdmitted({algorithm: classicalAlgorithm(publicKey), role: 'certificate',
    signatureHash: 'ab'.repeat(32), stateTime, policy});
  assert.equal(at(DEADLINE - 1).basis, 'before-deadline');
  assert.equal(at(DEADLINE).admitted, false);
  assert.equal(at(DEADLINE, {classicalCoverage: () => ({coverUpperBound: DEADLINE})}).admitted, false);
  assert.equal(at(DEADLINE, {classicalCoverage: () => ({coverUpperBound: DEADLINE - 1})}).basis, 'covered');
  assert.equal(at(DEADLINE - 1, {classicalDeadlines: {rsa: DEADLINE - 1}}).admitted, false);
});

// The raw status entry with an admitted issuer whose key is P-224 and a target that key validly signs: the
// target's signature is refused as UNSUPPORTED before it is verified.
test('a P-224 issuer key makes raw status UNSUPPORTED MTC_CLASSICAL_ALGORITHM_UNSUPPORTED', () => {
  const corpus = load('raw-status-der.json');
  const object = id => b64(corpus.objects[id].derBase64);
  const length = n => Buffer.from(n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff]);
  const tlv = (tag, content) => Buffer.concat([Buffer.from([tag]), length(content.length), content]);
  const rebuild = (der, replace) => {
    const [tbs, ...rest] = derItems(derContent(der));
    const fields = derItems(tbs.content).map((item, index) => replace(index) ?? tlv(item.tag, item.content));
    const signed = tlv(0x30, Buffer.concat(fields));
    return {signed, rest};
  };
  const {privateKey, publicKey} = generateKeyPairSync('ec', {namedCurve: 'secp224r1'});
  // Field 6 of a v3 TBSCertificate is subjectPublicKeyInfo; field 2 is the signature AlgorithmIdentifier.
  const ca = rebuild(object('ca'), index => index === 6 ? publicKey.export({type: 'spki', format: 'der'}) : undefined);
  const issuerDer = tlv(0x30, Buffer.concat([ca.signed, ...ca.rest.map(item => tlv(item.tag, item.content))]));
  const ecdsaSha256 = Buffer.from('300a06082a8648ce3d040302', 'hex');
  const leaf = rebuild(object('leaf'), index => index === 2 ? ecdsaSha256 : undefined);
  const targetDer = tlv(0x30, Buffer.concat([leaf.signed, ecdsaSha256,
    tlv(0x03, Buffer.concat([Buffer.from([0]), sign('sha256', leaf.signed, privateKey)]))]));
  assert.ok(new X509Certificate(targetDer).verify(new X509Certificate(issuerDer).publicKey));
  assert.equal(classicalAlgorithm(new X509Certificate(issuerDer).publicKey), 'ecdsa-other');
  const input = stateAt => ({kind: 'OCSP', recordDer: object('good-ca'), targetDer, issuerDer,
    requestDer: object('request-nonce'), stateAt, knownAt: stateAt,
    policy: {issuerSha256: sha(issuerDer), sourceId: 'admitted-archive', compromiseMode: 'use-invalidity-date'},
    admittedReceipt: {recordSha256: corpus.objects['good-ca'].sha256, observedAt: 1795729180,
      sourceId: 'admitted-archive'}});
  for (const stateAt of [1795815600, DEADLINE]) {
    const result = assessRawStatus(input(stateAt));
    assert.equal(result.decision, 'UNSUPPORTED', String(stateAt));
    assert.deepEqual(result.reasons, ['MTC_CLASSICAL_ALGORITHM_UNSUPPORTED'], String(stateAt));
  }
});

// A callback that throws or returns undefined gives no coverage. Any other answer must be a plain object whose
// one own key is coverUpperBound, a finite non-negative number; otherwise the thrown
// MTC_CLASSICAL_COVERAGE_DECISION, the INVALID form.
test('a malformed coverage answer is MTC_CLASSICAL_COVERAGE_DECISION', () => {
  const at = answer => () => classicalAdmitted({algorithm: 'rsa', role: 'timestamp', signatureHash: 'ab'.repeat(32),
    stateTime: DEADLINE, policy: {classicalCoverage: () => answer}});
  class Cover { constructor() { this.coverUpperBound = DEADLINE - 1; } }
  for (const [name, answer] of [['null', null], ['number', DEADLINE - 1], ['string', 'covered'], ['true', true],
    ['empty object', {}], ['string bound', {coverUpperBound: String(DEADLINE - 1)}], ['bigint bound', {coverUpperBound: 1n}],
    ['NaN bound', {coverUpperBound: NaN}], ['infinite bound', {coverUpperBound: -Infinity}],
    ['negative bound', {coverUpperBound: -1}], ['extra key', {coverUpperBound: DEADLINE - 1, evidence: 'x'}],
    ['other key', {upperBound: DEADLINE - 1}], ['array', [DEADLINE - 1]], ['Map', new Map([['coverUpperBound', 1]])],
    ['class instance', new Cover()], ['proxy', new Proxy({coverUpperBound: DEADLINE - 1}, {})],
    ['symbol key', {coverUpperBound: DEADLINE - 1, [Symbol('x')]: 2}],
    ['non-enumerable bound', Object.defineProperty({}, 'coverUpperBound', {value: DEADLINE - 1})]])
    assert.throws(at(answer), {code: 'MTC_CLASSICAL_COVERAGE_DECISION'}, name);
  // A getter answer is refused without calling the getter.
  let calls = 0;
  assert.throws(at({get coverUpperBound() { calls++; return DEADLINE - 1; }}),
    {code: 'MTC_CLASSICAL_COVERAGE_DECISION'});
  assert.equal(calls, 0);
  // A well-formed answer at or after the deadline does not cover, and is not an error.
  assert.equal(at({coverUpperBound: DEADLINE})().admitted, false);
  assert.equal(at({coverUpperBound: Number.MAX_VALUE})().basis, 'not-covered');
  assert.equal(at(Object.assign(Object.create(null), {coverUpperBound: DEADLINE - 1}))().basis, 'covered');
  assert.equal(at(undefined)().basis, 'no-coverage');
  // Before the deadline the callback is not asked, so its answer cannot matter.
  assert.equal(classicalAdmitted({algorithm: 'rsa', role: 'timestamp', signatureHash: 'ab'.repeat(32),
    stateTime: DEADLINE - 1, policy: {classicalCoverage: () => null}}).basis, 'before-deadline');
  const thrown = classicalAdmitted({algorithm: 'rsa', role: 'timestamp', signatureHash: 'ab'.repeat(32),
    stateTime: DEADLINE, policy: {classicalCoverage: () => { throw new TypeError('down'); }}});
  assert.deepEqual([thrown.admitted, thrown.basis], [false, 'coverage-error']);
});

// Document containers: one long-term vector each, whose state time is lt.evaluatedAt.
function documentCorpus(name, casesName) {
  const corpus = load(name), vectors = load(casesName);
  const tsaCorpus = load(corpus.timestampPolicy.corpus);
  const der = id => b64(tsaCorpus.objects[id].base64);
  const tsa = der(corpus.timestampPolicy.tsa), tsaIssuer = der(corpus.timestampPolicy.issuer);
  const timestamp = {tsaDer: tsa, issuerDer: tsaIssuer, policy: {issuerSha256: sha(tsaIssuer), tsaSha256: sha(tsa),
    policyOid: corpus.timestampPolicy.policyOid, maxAccuracyMicros: corpus.timestampPolicy.maxAccuracyMicros}};
  const certificate = id => b64(corpus.certificates[id].base64);
  const ca = certificate('ca');
  const d = vectors.defaults;
  const lt = {issuerDer: ca, evaluatedAt: d.evaluatedAt, mtcPolicy: corpus.mtcPolicy,
    statusPolicy: {issuerSha256: sha(ca), sourceId: d.sourceId, crlDistributionPoint: corpus.crlDistributionPoint,
      compromiseMode: d.compromiseMode}};
  return {corpus, timestamp, certificate, lt};
}

{
  const {corpus, timestamp, certificate, lt} = documentCorpus('raw-cades-lt.json', 'raw-cades-lt-cases.json');
  const run = extra => assessCadesMtcSignature({signedDataDer: b64(corpus.signedData['lt-ocsp-and-crl-good'].base64),
    documentDer: b64(corpus.document.base64), certificateDer: certificate('target'), mtcPolicy: corpus.mtcPolicy,
    timestamp, lt, ...extra});
  const entry = {run, stateTime: lt.evaluatedAt, prefix: 'CADES', roles: ['document-signer', 'cosigner-'],
    positive: r => r.decision === 'CADES_LT_BOUND_CLAIMS'};
  test('CAdES LT vector is positive at its own state time', () => assert.equal(run({}).decision, 'CADES_LT_BOUND_CLAIMS'));
  classicalBoundaries('CAdES document signer and MTC cosigners', entry);
}

{
  const {corpus, timestamp, certificate, lt} = documentCorpus('raw-jades.json', 'raw-jades-cases.json');
  const run = extra => assessJadesMtcSignature({jwsJson: corpus.jws['jades-b-lt'].json,
    certificateDer: certificate('target'), mtcPolicy: corpus.mtcPolicy, timestamp, lt, ...extra});
  classicalBoundaries('JAdES document signer', {run, stateTime: lt.evaluatedAt, prefix: 'JADES',
    roles: ['document-signer', 'cosigner-'], positive: r => r.decision === 'JADES_LT_BOUND_CLAIMS'});
}

{
  const {corpus, timestamp, certificate, lt} = documentCorpus('raw-pades.json', 'raw-pades-cases.json');
  const run = extra => assessPadesMtcSignature({pdfBytes: b64(corpus.pdf['pades-b-lt'].base64),
    certificateDer: certificate('target'), mtcPolicy: corpus.mtcPolicy, timestamp, lt, ...extra});
  classicalBoundaries('PAdES document signer', {run, stateTime: lt.evaluatedAt, prefix: 'PADES',
    roles: ['document-signer', 'cosigner-'], positive: r => r.decision === 'PADES_LT_BOUND_CLAIMS'});
}

// Direct MTC CA status records: the state time is stateAt.
{
  const corpus = load('raw-mtc-status-der.json'), vectors = load('raw-mtc-status-cases.json');
  const bytes = id => b64(corpus.objects[id].derBase64);
  const d = vectors.defaults;
  const input = (kind, record) => ({kind, recordDer: bytes(record), targetDer: bytes(d.target),
    issuerDer: bytes(d.issuer), stateAt: d.stateAt, knownAt: d.knownAt,
    policy: {issuerSha256: corpus.objects[d.issuer].sha256, sourceId: d.sourceId,
      crlDistributionPoint: d.crlDistributionPoint, compromiseMode: d.compromiseMode},
    mtcPolicy: corpus.mtcPolicy,
    admittedReceipt: {recordSha256: corpus.objects[record].sha256, observedAt: d.receiptAt, sourceId: d.sourceId}});
  const positive = r => r.decision === 'GOOD';
  classicalBoundaries('MTC cosigners of a status target', {run: extra => assessRawMtcStatus({...input('OCSP', 'ocsp-good'),
    ...extra}), stateTime: d.stateAt, prefix: 'STATUS', roles: ['cosigner-ca'], positive});
  classicalBoundaries('direct MTC CA OCSP', {run: extra => assessRawMtcStatus({...input('OCSP', 'ocsp-good'), ...extra}),
    stateTime: d.stateAt, prefix: 'STATUS', roles: ['ocsp'], positive});
  classicalBoundaries('direct MTC CA CRL', {run: extra => assessRawMtcStatus({...input('CRL', 'crl-good'), ...extra}),
    stateTime: d.stateAt, prefix: 'STATUS', roles: ['crl'], positive});
}

// A raw issuance result lists every classical cosignature it counted, so a caller can gate each one.
test('raw MTC issuance lists each counted Ed25519 cosignature', () => {
  for (const [file, certificateId] of [['raw-cades-lt.json', 'target'], ['raw-jades.json', 'target'],
    ['raw-pades.json', 'target']]) {
    const corpus = load(file);
    const certificateDer = b64(corpus.certificates[certificateId].base64);
    const {result, events} = observed(() => assessRawMtcIssuance({certificateDer, policy: corpus.mtcPolicy}));
    assert.equal(result.decision, 'ISSUANCE_PROVEN', file);
    const counted = result.cosignatures.filter(c => c.algorithm === 'ed25519');
    assert.ok(counted.length > 0, file);
    // The roles come from result.cosignatures, which the issuance check builds without the classical record.
    assert.equal(result.classicalSignatures.length, counted.length, file);
    assert.equal(new Set(result.classicalSignatures.map(s => s.signatureHash)).size, counted.length, file);
    assert.deepEqual(result.classicalSignatures.map(s => s.role).sort(),
      counted.map(c => `cosigner-${c.role}`).sort(), file);
    assert.equal(events.filter(e => e.event === 'decide').length, 0, 'a raw result decides nothing');
  }
});

// The deadline changes exactly three committed expectations: active subtree sets evaluated after 1805068800
// whose Ed25519 checkpoint cosignatures have no post-quantum coverage. Every other expectation is the one on
// main 817dff45, whose digest is below; the added coverage controls are new cases.
// The key identifier rule of draft section 10 changes one more, note-wrong-key-id, and adds eight note cases.
// The note path of the document entries adds its own cases and one null-policy note case.
// The operator threshold, unavailable cosigner keys and later compromise add their own cases, and so do ML-DSA and
// composite status signers on the ordinary path, the mtc-tlog landmark format name and the editor consistency vectors.
// The cases of the responder key corpora are new as well.
test('only the declared expectations differ from main', () => {
  const from = 'ACTIVE_SUBTREE_SET_BOUND', to = 'MTC_ACTIVE_CLASSICAL_DEADLINE_NO_POE';
  const changed = Object.fromEntries(['active-five-equal-expiration-still-active',
    'active-nonzero-expired-predecessor', 'active-same-latest-expiry-refresh'].map(id => [id, {from, to}]));
  const added = [...Object.keys(changed).map(id => `${id}-pq-covered`),
    ...load('raw-announced-revocations.json').cases.map(x => x.id),
    ...load('raw-hold-beside-group.json').cases.map(x => x.id),
    'active-five-equal-expiration-still-active-pq-cover-at-deadline'];
  const note = {from: 'MTC_CHECKPOINT_QUORUM', to: 'MTC_CHECKPOINT_KEY_UNAVAILABLE'};
  const noteAdded = ['note-wrong-mirror-key-id', 'note-wrong-key-id-mirror-missing',
    'note-wrong-key-id-invalid-mirror-signature', 'note-wrong-key-id-below-watermark',
    'note-wrong-key-id-bad-subtree-proof', 'note-extra-wrong-key-id', 'note-other-type-shared-name-only',
    'note-mirror-key-of-other-type',
    'note-null-policy-retains-source-classification', ...load('raw-mtc-tlog-note-signer-cases.json').cases.map(x => x.id),
    ...load('raw-mtc-operator-quorum-cases.json').cases.map(x => x.id),
    ...load('raw-ldp-relative-document-status-cases.json').cases.filter(x => x.keys || x.target || x.compromise).map(x => x.id),
    ...['raw-ess-sha512-cases.json', 'raw-ess-sha384-cases.json'].flatMap(name =>
      ['cases', 'padesCases', 'timestampCases'].flatMap(k => load(name)[k].map(x => x.id))),
    ...load('raw-jades-x5to-cases.json').cases.map(x => x.id),
    ...load('raw-mtc-key-usage-cases.json').cases.map(x => x.id),
    ...load('raw-mtc-cert-algorithm-cases.json').cases.map(x => x.id),
    ...load('raw-mtc-spki-parameters-cases.json').cases.map(x => x.id),
    ...load('raw-mtc-optional-cosigner-cases.json').cases.map(x => x.id),
    ...load('raw-mtc-composite-mldsa-cases.json').cases.map(x => x.id),
    ...load('raw-mldsa-status-ordinary-cases.json').cases.map(x => x.id),
    ...load('raw-mtc09-landmark-format-cases.json').cases.map(x => x.id),
    ...load('raw-mtc-editor-consistency-cases.json').vectors.map(x => `editor-consistency-vector-${x.index}`),
    ...load('raw-mtc-editor-consistency-cases.json').editorEmptyTree.cases.map(x => x.id),
    ...load('raw-holder-evidence-cases.json').cases.map(x => x.id),
    ...['raw-responder-key-cases.json', 'raw-tsa-responder-key-cases.json', 'raw-lt-responder-key-cases.json', 'raw-seven-bit-decode.json', 'raw-name-preparation.json', 'raw-held-history.json', 'raw-held-validity.json', 'raw-responder-key-read-cost.json',
      'raw-name-constraints-seven-bit.json', 'raw-name-constraints-empty-base.json', 'raw-name-constraints-hold.json', 'raw-name-constraints-delegates.json', 'raw-name-constraints-tags.json', 'raw-status-rules.json', 'raw-mtc-landmark-expired-rows.json', 'raw-name-constraints-empty-subtrees.json',
      ...['status-roles', 'tsa', 'status-target', 'mtc', 'signer', 'delegates', 'archive', 'negative', 'jades-pades',
        'archive-idp', 'version-entries', 'version-delegates', 'form-gaps', 'archive-version', 'direct-entries', 'status-target-bc', 'issuance-bc', 'delegate-choice', 'retirement-listed', 'mtc-target-order', 'target-held-responder', 'responder-crl-order',
        'archive-held']
        .map(g => `raw-basic-constraints-form-${g}.json`)]
      .flatMap(name => load(name).cases.map(x => x.id)),
    ...JSON.parse(readFileSync(new URL('../cases.json', import.meta.url), 'utf8')).cases
      .filter(x => ['unsigned-certificate', 'slh-dsa-timestamp', 'slh-dsa-tsa-ca', 'slh-dsa-tsa-crl',
        'slh-dsa-tsa-ocsp', 'slh-dsa-tsa-archive', 'slh-dsa-tsa-delegate', 'slh-dsa-tsa-rollover',
        'archive-tsa-rollover', 'archive-format-rollover', 'evaluation-time', 'later-record-receipts',
        'certificate-expiry', 'evidence-certificate-end', 'holder-protection-end', 'tsa-unread-records',
        'ca-signing-use', 'tsa-responder-crl', 'later-responder-revocation', 'tsa-several-revocations', 'base-delta-statements', 'statement-order', 'history-earlier-records'].includes(x.component)).map(x => x.id)];
  // An explicit id-sha512 in a CAdES ESSCertIDv2 is now accepted.
  const ess = {from: 'CADES_ALGORITHM', to: 'CADES_BOUND_CLAIMS'};
  const root = new URL('../', import.meta.url);
  const names = ['cases.json', ...readdirSync(new URL('vectors/', root)).filter(n => n.endsWith('.json'))
    .map(n => `vectors/${n}`)];
  const files = names.map(n => [n, readFileSync(new URL(n, root), 'utf8')]);
  for (const id of Object.keys(changed)) for (const [n, text] of files.filter(([n]) =>
    ['cases.json', 'vectors/raw-mtc-active-subtree-cases.json'].includes(n)))
    assert.equal(JSON.parse(text).cases.find(x => x.id === id).expected, to, `${n} ${id}`);
  // Composite ML-DSA support decodes the key of MLDSA87-ECDSA-P384-SHA512. Its traditional component in this case
  // is not a valid uncompressed point, so a CRL issuer with it is malformed, no longer unsupported. The SPKI case
  // ids are added after main 817dff45, so the digest leaves them out; the change is asserted here.
  const revised = {'spki-composite-mldsa87-p384-crl-issuer': {from: 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED', to: 'CERT_MALFORMED'}};
  for (const [id, {to}] of Object.entries(revised)) for (const [n, text] of files.filter(([n]) =>
    ['cases.json', 'vectors/raw-mtc-spki-parameters-cases.json'].includes(n)))
    assert.equal(JSON.parse(text).cases.find(x => x.id === id).expected, to, `${n} ${id}`);
  // Evidence later than the evaluation time now rejects (profile section P6.2). The two renewed documents had another
  // word for their old result in the cases file of their corpus.
  const late = {to: 'CADES_LT_EVALUATION_TIME'}, renewed = 'vectors/coherent-relative-cross-format-new-timestamp-cases.json';
  const evaluationTime = {'cades-lt-record-issued-after-evaluation': {...late, from: 'RECEIPT_BEFORE_RECORD'},
    ...Object.fromEntries(['pades', 'jades'].map(f => [`new-timestamp-${f}-format-good`,
      {...late, from: {'cases.json': `${f.toUpperCase()}_LTA_BOUND_CLAIMS`, [renewed]: 'FORMAT_BOUND_CLAIMS'}}]))};
  // The end of the signing certificate is compared with the signature timestamp only (profile section P6.2).
  const expiry = Object.fromEntries(['cades', 'jades', 'pades'].flatMap(f => [`signer-validity-${f}-b-lt-expired`,
    `timestamp-delay-${f}-lt-status-rejected-first`]).map(id => [id, [{from: 'REJECTED', to: 'INDETERMINATE'},
    {from: 'TARGET_TIME_OUTSIDE_CERTIFICATE', to: 'SIGNER_CERT_OUT_OF_BOUNDS'}]]));
  // A TSA status record that cannot be assessed leaves the result open (profile section P6.3).
  const unread = {...Object.fromEntries(Object.entries({
    TSA_OCSP_REVOCATION_AFTER_THIS_UPDATE: ['archive-tsa-duplicate-ocsp-revocation-after-own-this-update', 'tsa-ocsp-time-lta-ocsp-revocation-after-this-update', 'tsa-ocsp-time-lta-ocsp-compromise-after-this-update', 'tsa-ocsp-time-lta-ocsp-delegated-revocation-after-this-update'],
    CRL_TIME_UNSUPPORTED: ['archive-tsa-freshness-crl-next-update-before-this-update'],
    CRL_PARTITION_UNSUPPORTED: ['archive-tsa-idp-indirect-ignored', 'archive-tsa-idp-ca-certs-ignored'],
    CRL_REMOVE_FROM_COMPLETE_UNSUPPORTED: ['archive-tsa-delta-remove-from-crl-ignored'],
    TSA_OCSP_THIS_UPDATE_AFTER_PRODUCED: ['tsa-ocsp-time-lta-ocsp-this-update-after-produced'],
    TSA_CRL_REVOCATION_AFTER_ISSUE: ['tsa-status-lta-rsa-revocation-after-crl-issue'],
    CRL_SIGNATURE_ALGORITHM_UNSUPPORTED: ['mldsa-tsa-crl-cades-lta-mldsa-crl-inner-parameters'],
    TSA_OCSP_RESPONDER: ['tsa-ocsp-lta-delegated-two-valid-certificates']
  }).flatMap(([to, ids]) => ids.map(id => [id, {from: 'CADES_LTA_BOUND_CLAIMS', to}]))),
  'ca-key-usage-archive-negative-evidence-after-period-unused': [{from: 'NOT_REVOKED_IN_EVIDENCE', to: 'INDETERMINATE'},
    {from: {'cases.json': 'NOT_REVOKED_IN_EVIDENCE'}, to: 'CRL_SIGNER_PRIVATE_KEY_USAGE'}]};
  // One TSA status check for a document with evidence records (profile section P6.3): its archive timestamp is no last one.
  const oneCheck = {'tsa-ocsp-ers-compromised-tsa-by-ocsp-in-cms-crls': {from: 'ARCHIVE_TSA_COMPROMISED', to: 'ARCHIVE_TSA_KEY_COMPROMISE'}};
  // A TSA CA that signs an OCSP response itself needs digitalSignature on TSA retirement (profile section P4.3).
  const signing = {...Object.fromEntries(Object.entries({
    TSA_OCSP_DUPLICATE_TARGET: ['retirement-duplicate-ocsp-responses'],
    OCSP_NONCE_REQUEST_MISSING: ['retirement-freshness-ocsp-nonce-without-request'],
    TSA_CRL_CERTIFICATE_ON_HOLD: ['archive-tsa-hold-retirement-ocsp'],
    BOUNDED_PRE_REVOCATION_CLAIM: ['retirement-ocsp-rsa-cessation', 'retirement-ocsp-ml-cessation', 'tsa-algorithms-retirement-ecdsa-ocsp', 'tsa-cdp-ocsp-ignores-cdp', 'tsa-rollover-ecdsa-ocsp-old-key-with-signer'],
    TSA_KEY_COMPROMISE: ['retirement-ocsp-rsa-key-compromise', 'retirement-ocsp-ml-key-compromise'],
    TSA_CRL_NO_TARGET_REVOCATION: ['retirement-ocsp-good'],
    TSA_OCSP_STATUS_UNKNOWN: ['retirement-ocsp-unknown'],
    TSA_CRL_REASON_MISSING: ['retirement-ocsp-no-reason'],
    TSA_TOKEN_NOT_BEFORE_REVOCATION: ['retirement-ocsp-token-after-revocation'],
    TSA_OCSP_THIS_UPDATE_AFTER_PRODUCED: ['retirement-ocsp-this-update-after-produced'],
    TSA_OCSP_REVOCATION_AFTER_THIS_UPDATE: ['retirement-ocsp-revocation-after-this-update'],
    TSA_OCSP_TARGET_NOT_FOUND: ['retirement-ocsp-other-certificate'],
    TSA_CRL_RECEIPT_RECORD_MISMATCH: ['retirement-ocsp-receipt-record-mismatch'],
    TSA_CRL_RECEIPT_BEFORE_RECORD: ['retirement-ocsp-receipt-before-produced']
  }).flatMap(([from, ids]) => ids.map(id => [id, {from, to: 'OCSP_SIGNING_KEY_USAGE'}]))),
  'no-rev-avail-tsa-ocsp-good': [{from: 'INDETERMINATE', to: 'REJECTED'}, {from: 'TSA_NO_REVOCATION_AVAILABLE', to: 'OCSP_SIGNING_KEY_USAGE'}]};
  // A responder CRL that dates a revocation after the response, or that is issued after knownAt (profile section P1.2.7).
  const laterEntry = Object.fromEntries(Object.entries({
    RESPONDER_REVOKED_AFTER_RESPONSE: ['responder-crl-revoked-after-produced-at', 'responder-crl-key-compromise-invalidity-before-revocation-time-only'],
    RESPONDER_CRL_NOT_YET_KNOWN: ['responder-crl-crl-after-not-after-with-expired-certs', 'expired-certs-responder-t-equal-not-after', 'rollover-delegate-new-key-delegate-with-new-key-crl']
  }).flatMap(([to, ids]) => ids.map(id => [id, [{from: 'GOOD', to: 'INDETERMINATE'}, {from: {'cases.json': 'GOOD'}, to}]])));
  // The records of a TSA are read under the CA certificate of every entry that accepted one of its tokens (profile section P6.3).
  const everyEntry = {'pinned-link-lta-delegated-responder-outside-permitted-ignored': {from: 'CADES_LTA_BOUND_CLAIMS', to: 'ARCHIVE_TSA_REVOKED'}};
  // A landmark publication may list more than one expired row (profile section P3.2).
  const expiredRows = {'publication-expired-before-final': {from: 'MTC_LANDMARK_FORMAT', to: 'PARSED'}};
  assert.equal(expectationDigest(files, {changed: {...changed, ...evaluationTime, ...expiry, ...unread, ...oneCheck, ...signing, ...laterEntry, ...everyEntry, ...expiredRows, 'note-wrong-key-id': note, 'cades-mtc-ess-explicit-hash-algorithm': ess},
    added: [...added, ...noteAdded]}),
    '240bfcac123cbd9d2a865c3a0278ddbbcf4d79df8db4d4cd76c9102a5a2eedd3');
  // Two expectations of a corpus that the digest leaves out follow the rule for the content of a response (profile section P6.3).
  const following = ['tsa-unread-records-ocsp-critical-extension-another', 'tsa-unread-records-delegated-critical-extension-another'];
  const rowsOf = parsed => parsed.cases.filter(x => following.includes(x.id)).map(x => x.expected);
  assert.deepEqual(rowsOf(JSON.parse(readFileSync(new URL('../cases.json', import.meta.url), 'utf8'))), following.map(() => 'INDETERMINATE/OCSP_CRITICAL_EXTENSION_UNSUPPORTED'));
  assert.deepEqual(rowsOf(load('raw-tsa-unread-records-cases.json')), following.map(() => ({decision: 'INDETERMINATE', reason: 'OCSP_CRITICAL_EXTENSION_UNSUPPORTED'})));
  // One of the archive step: a CRL with a form fault that lists the TSA after the timestamp.
  assert.equal(load('raw-basic-constraints-form-archive-idp.json').cases.find(x => x.id === 'ai-00-listed-after').expected, 'UNREAD_RECORD DER_MALFORMED');
});

// Every classical signature an entry verified is decided, not only those a quorum needs. In the ML-DSA corpus
// the ML-DSA-44 CA alone meets the caOnly quorum, and the certificate also carries a valid cosignature of the
// admitted Ed25519 mirror. A caller gating at the deadline gets INDETERMINATE while the mirror is admitted, and
// the proven result once its policy admits no classical cosigner.
test('an admitted Ed25519 cosigner beyond the quorum is still decided', () => {
  const corpus = load('raw-mtc-mldsa.json');
  const certificateDer = b64(corpus.objects['mldsa-ca-ed25519-mirror'].base64);
  const caOnly = corpus.policies.caOnly;
  const pqOnly = {...caOnly, cosigners: caOnly.cosigners.filter(c => c.role !== 'mirror')};
  const run = (policy, stateTime = TIER_A) => classicalEntry('ISSUANCE', stateTime, {},
    () => assessRawMtcIssuance({certificateDer, policy}));
  const mixed = run(caOnly);
  assert.equal(mixed.decision, 'INDETERMINATE');
  assert.equal(mixed.reason, 'ISSUANCE_CLASSICAL_DEADLINE_NO_POE');
  assert.deepEqual(mixed.cosignatures.map(c => c.algorithm), ['ml-dsa-44', 'ed25519']);
  const postQuantum = run(pqOnly);
  assert.equal(postQuantum.decision, 'ISSUANCE_PROVEN');
  assert.deepEqual(postQuantum.cosignatures.map(c => c.algorithm), ['ml-dsa-44']);
  assert.equal(run(caOnly, TIER_A - 1).decision, 'ISSUANCE_PROVEN');
  // Without a state time the entry lists the Ed25519 mirror's signature with its tier.
  const listed = classicalEntry('ISSUANCE', undefined, {}, () => assessRawMtcIssuance({certificateDer, policy: caOnly}));
  assert.deepEqual(listed.classicalSignatures.map(s => [s.algorithm, s.classicalTier]), [['ed25519', 'A']]);
});

// A classicalDeadlines configuration with an unknown key or a value that is not a non-negative safe integer, or
// a classicalCoverage that is not a function, is INVALID: the thrown MTC_CLASSICAL_DEADLINE_CONFIG, before any
// signature is decided. It is never a missing-coverage result, and MTC_POLICY never carries it.
test('a malformed S2 configuration is MTC_CLASSICAL_DEADLINE_CONFIG', () => {
  const CONFIG = {code: 'MTC_CLASSICAL_DEADLINE_CONFIG'};
  const at = classicalDeadlines => () => classicalAdmitted({algorithm: 'ed25519', role: 'document-signer',
    signatureHash: 'ab'.repeat(32), stateTime: 0, policy: {classicalDeadlines}});
  for (const value of [{'ecdsa-p224': DEADLINE}, {ED25519: DEADLINE}, {ed25519: 'later'}, {ed25519: -1},
    {ed25519: -0.5}, {rsa: 1.5}, {rsa: 2 ** 53}, {rsa: Number.MAX_SAFE_INTEGER + 2}, {rsa: NaN}, {rsa: Infinity},
    {rsa: 10n}, {rsa: null}, [], null, 'ed25519', 0])
    assert.throws(at(value), CONFIG, String(JSON.stringify(value, (k, v) => typeof v === 'bigint' ? `${v}n` : v)));
  assert.equal(at({rsa: Number.MAX_SAFE_INTEGER})().admitted, true);
  assert.equal(at({ed25519: 0, 'ecdsa-p521': DEADLINE})().admitted, false);
  // Only plain objects with enumerable own data properties under table keys are read.
  class Deadlines { get rsa() { return DEADLINE; } }
  const hidden = {};
  Object.defineProperty(hidden, 'rsa', {value: -5, enumerable: false});
  const accessor = {};
  Object.defineProperty(accessor, 'ed25519', {get: () => DEADLINE, enumerable: true});
  for (const [name, value] of [['Map', new Map([['rsa', 5]])], ['array', [DEADLINE]], ['class instance', new Deadlines()],
    ['non-enumerable key', hidden], ['symbol key', {[Symbol('rsa')]: DEADLINE}], ['getter', accessor],
    ['proxy', new Proxy({rsa: DEADLINE}, {})], ['setter only', Object.defineProperty({}, 'rsa', {set() {}, enumerable: true})]])
    assert.throws(at(value), CONFIG, name);
  // classicalCoverage, when given, must be a function, whatever the state time.
  const coverage = classicalCoverage => () => classicalAdmitted({algorithm: 'ed25519', role: 'document-signer',
    signatureHash: 'ab'.repeat(32), stateTime: 0, policy: {classicalCoverage}});
  for (const value of [null, 'covered', DEADLINE - 1, {coverUpperBound: DEADLINE - 1}, [() => undefined], true])
    assert.throws(coverage(value), CONFIG, String(value));
  assert.equal(coverage(undefined)().admitted, true);
  assert.equal(at(Object.assign(Object.create(null), {ed25519: DEADLINE + 1}))().admitted, true);
  const {corpus, timestamp, certificate, lt} = documentCorpus('raw-cades-lt.json', 'raw-cades-lt-cases.json');
  const run = extra => () => assessCadesMtcSignature({signedDataDer: b64(corpus.signedData['lt-ocsp-and-crl-good'].base64),
    documentDer: b64(corpus.document.base64), certificateDer: certificate('target'), mtcPolicy: corpus.mtcPolicy,
    timestamp, lt, ...extra});
  assert.throws(run({classicalDeadlines: {'ecdsa-p999': DEADLINE}}), CONFIG);
  assert.throws(run({classicalDeadlines: {ed25519: '1805068800'}}), CONFIG);
  assert.equal(run({classicalDeadlines: {ed25519: DEADLINE}})().decision, 'CADES_LT_BOUND_CLAIMS');
  assert.throws(run({classicalDeadlines: hidden}), CONFIG);
  assert.throws(run({classicalDeadlines: accessor}), CONFIG);
  assert.throws(run({classicalCoverage: 'covered'}), CONFIG);
  // An entry without a state time checks the configuration too.
  const mldsaCorpus = load('raw-mtc-mldsa.json');
  assert.throws(() => classicalEntry('ISSUANCE', undefined, {classicalCoverage: {}}, () => assessRawMtcIssuance({
    certificateDer: b64(mldsaCorpus.objects['mldsa-ca-ed25519-mirror'].base64), policy: mldsaCorpus.policies.caOnly})),
  CONFIG);
  // The entry decides with the snapshot it took before running: a value changed while it runs is not seen.
  // The certificate carries an admitted Ed25519 mirror cosignature (raw-mtc-mldsa.json, policy caOnly).
  const mldsa = load('raw-mtc-mldsa.json');
  const certificateDer = b64(mldsa.objects['mldsa-ca-ed25519-mirror'].base64);
  const moving = {ed25519: DEADLINE + 1};
  const gated = classicalEntry('ISSUANCE', DEADLINE, {classicalDeadlines: moving}, () => {
    moving.ed25519 = 0;
    return assessRawMtcIssuance({certificateDer, policy: mldsa.policies.caOnly});
  });
  assert.equal(gated.decision, 'ISSUANCE_PROVEN');
  assert.equal(moving.ed25519, 0);
});

// A signature verified with a key taken from a certificate gives the callback certificateHash, the lower-case hex
// SHA-256 of that certificate's DER: the signing certificate for a document signer, the TSA certificate for a
// timestamp, the certificate whose key signed a CRL or OCSP response (issuer or delegated responder), and the
// issuer certificate for a certificate's own signature. A bare key (an MTC cosigner) gives no such field.
function queries(run, stateTime) {
  const seen = [];
  const all = Object.fromEntries(['ed25519', 'ecdsa-p256', 'ecdsa-p384', 'ecdsa-p521', 'rsa'].map(a => [a, stateTime]));
  const result = run({classicalDeadlines: all, classicalCoverage: query => {
    seen.push(query);
    return {coverUpperBound: stateTime - 1};
  }});
  const byRole = role => seen.filter(q => q.role === role);
  return {result, seen, byRole};
}
const certificateHashes = list => list.map(q => Object.hasOwn(q, 'certificateHash') ? q.certificateHash : null);

test('the coverage callback receives certificateHash for a certificate key and none for a bare key', () => {
  for (const [name, casesName, format, run] of [
    ['raw-cades-lt.json', 'raw-cades-lt-cases.json', 'CADES_LT_BOUND_CLAIMS', ({corpus, certificate, ...rest}) => extra =>
      assessCadesMtcSignature({signedDataDer: b64(corpus.signedData['lt-ocsp-and-crl-good'].base64),
        documentDer: b64(corpus.document.base64), certificateDer: certificate('target'), mtcPolicy: corpus.mtcPolicy,
        ...rest, ...extra})],
    ['raw-jades.json', 'raw-jades-cases.json', 'JADES_LT_BOUND_CLAIMS', ({corpus, certificate, ...rest}) => extra =>
      assessJadesMtcSignature({jwsJson: corpus.jws['jades-b-lt'].json, certificateDer: certificate('target'),
        mtcPolicy: corpus.mtcPolicy, ...rest, ...extra})],
    ['raw-pades.json', 'raw-pades-cases.json', 'PADES_LT_BOUND_CLAIMS', ({corpus, certificate, ...rest}) => extra =>
      assessPadesMtcSignature({pdfBytes: b64(corpus.pdf['pades-b-lt'].base64), certificateDer: certificate('target'),
        mtcPolicy: corpus.mtcPolicy, ...rest, ...extra})]]) {
    const {corpus, timestamp, certificate, lt} = documentCorpus(name, casesName);
    const {result, seen, byRole} = queries(run({corpus, certificate, timestamp, lt}), lt.evaluatedAt);
    assert.equal(result.decision, format, name);
    assert.deepEqual(certificateHashes(byRole('document-signer')), [sha(certificate('target'))], name);
    assert.deepEqual(certificateHashes(byRole('crl')), [sha(certificate('ca'))], name);
    assert.deepEqual(certificateHashes(byRole('ocsp')), [sha(certificate('ca'))], name);
    const cosigners = seen.filter(q => q.role.startsWith('cosigner-'));
    assert.ok(cosigners.length > 0, name);
    for (const query of cosigners) assert.ok(!Object.hasOwn(query, 'certificateHash'), `${name} ${query.role}`);
    if (name === 'raw-cades-lt.json') {
      assert.deepEqual(certificateHashes(byRole('timestamp')), [sha(timestamp.tsaDer)]);
      // The TSA certificate's own signature: the key is its issuer's.
      assert.deepEqual(certificateHashes(byRole('certificate')), [sha(timestamp.issuerDer)]);
    }
    assert.ok(Object.isFrozen(seen[0]));
  }
  // Ordinary raw status: the target's certificate signature under the CA, the CA's own OCSP response and CRL, and an
  // OCSP response signed by a delegated responder whose certificate the CA signed.
  const corpus = load('raw-status-der.json');
  const object = id => b64(corpus.objects[id].derBase64);
  const input = (record, extra) => ({recordDer: object(record), targetDer: object('leaf'), issuerDer: object('ca'),
    stateAt: 1795815600, knownAt: 1795815600, policy: {issuerSha256: corpus.objects.ca.sha256,
      sourceId: 'admitted-archive', crlDistributionPoint: 'http://status.example.test/fixture.crl',
      compromiseMode: 'use-invalidity-date'},
    admittedReceipt: {recordSha256: corpus.objects[record].sha256, observedAt: 1795729180, sourceId: 'admitted-archive'},
    ...extra});
  const status = (record, extra) => queries(more => assessRawStatus({...input(record, extra), ...more}), 1795815600);
  const ca = sha(object('ca')), responder = sha(object('responder'));
  const delegated = status('good-delegated', {kind: 'OCSP', requestDer: object('request-no-nonce'),
    responderDer: object('responder')});
  assert.equal(delegated.result.decision, 'GOOD');
  assert.deepEqual(certificateHashes(delegated.byRole('ocsp')), [responder]);
  assert.deepEqual(certificateHashes(delegated.byRole('responder-certificate')), [ca]);
  assert.deepEqual(certificateHashes(delegated.byRole('certificate')), [ca]);
  const direct = status('good-ca', {kind: 'OCSP', requestDer: object('request-nonce')});
  assert.equal(direct.result.decision, 'GOOD');
  assert.deepEqual(certificateHashes(direct.byRole('ocsp')), [ca]);
  const crl = status('crl-good', {kind: 'CRL'});
  assert.equal(crl.result.decision, 'GOOD');
  assert.deepEqual(certificateHashes(crl.byRole('crl')), [ca]);
  // A bare-key entry: raw MTC issuance cosignatures carry no certificateHash.
  const mldsa = load('raw-mtc-mldsa.json');
  const issuance = queries(more => classicalEntry('ISSUANCE', DEADLINE, more, () => assessRawMtcIssuance({
    certificateDer: b64(mldsa.objects['mldsa-ca-ed25519-mirror'].base64), policy: mldsa.policies.caOnly})), DEADLINE);
  assert.equal(issuance.result.decision, 'ISSUANCE_PROVEN');
  assert.ok(issuance.seen.length > 0);
  for (const query of issuance.seen) assert.ok(!Object.hasOwn(query, 'certificateHash'), query.role);
});

// Key selection also verifies, and records what it verifies: crlSignedBy when crlReadKey tries the old key of a
// rolled-over CRL issuer, ocspSignedBy when a status stream tries the CA's new key or a carried delegate. Those
// records name the same certificate as the later reading of the record, so each signature is asked once per
// gate, with the selected certificate's hash. The history entry is a gate of its own around the raw status
// readings it makes, so there each signature is asked twice: at the reading's stateAt and at evaluatedAt.
test('key selection records the selected certificate, so each status signature is asked once per gate', () => {
  const askedOnce = (seen, role, certificateHash, name, gates = 1) => {
    const asked = seen.filter(q => q.role === role);
    assert.ok(asked.length > 0, name);
    assert.deepEqual(asked.map(q => q.certificateHash), asked.map(() => certificateHash), name);
    const counts = new Map();
    for (const q of asked) counts.set(q.signatureHash, (counts.get(q.signatureHash) ?? 0) + 1);
    assert.deepEqual([...counts.values()], [...counts.values()].map(() => gates), name);
  };
  {
    // The indirect CRL issuer's old key signed the CRL while its new key is configured: crlSignedBy selects it.
    const corpus = load('raw-indirect-rollover.json');
    const d = id => b64(corpus.objects[id].derBase64);
    const sourceId = 'indirect-rollover-source';
    const {result, seen} = queries(more => assessRawStatus({kind: 'CRL', recordDer: d('crl-old-key-revoked'),
      targetDer: d('target'), issuerDer: d('ca'), crlIssuerDer: d('crl-issuer'), crlIssuerSignerDer: d('signer-new-key'),
      stateAt: corpus.stateAt, knownAt: corpus.knownAt,
      policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, crlDistributionPoint: corpus.distributionPoint,
        compromiseMode: 'revocation-time-only', crlIssuerSha256: corpus.objects['crl-issuer'].sha256,
        crlIssuerSignerSha256: corpus.objects['signer-new-key'].sha256},
      admittedReceipt: {recordSha256: corpus.objects['crl-old-key-revoked'].sha256, observedAt: corpus.stateAt, sourceId},
      ...more}), corpus.stateAt);
    assert.equal(result.status, 'REVOKED');
    askedOnce(seen, 'crl', corpus.objects['crl-issuer'].sha256, 'crl old key');
  }
  // An OCSP stream naming the CA's new key: ocspSignedBy selects the new key, or a carried delegate.
  const corpus = load('raw-rollover-ocsp.json'), vectors = load('raw-rollover-ocsp-cases.json');
  const d = id => b64(corpus.objects[id].derBase64);
  const sourceId = 'rollover-ocsp-source', h = corpus.history;
  for (const [id, selected] of [['rollover-ocsp-history-new-key', 'signer-new-key'],
    ['rollover-ocsp-history-delegate-on-rollover-stream', 'delegate']]) {
    const vector = vectors.historyCases.find(v => v.id === id), item = h.heads[vector.head];
    const {result, seen} = queries(more => resolveStatusHistory({
      targetDer: d('target'), issuerDer: d('ca'), evaluatedAt: h.evaluatedAt, ocspSignerDer: d(vector.signer),
      statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:8401',
        scope: 'issuer:fixture-ca', sourceId, kind: 'OCSP', compromiseMode: 'revocation-time-only',
        issuerSha256: corpus.objects.ca.sha256, ocspSignerSha256: corpus.objects[vector.signer].sha256},
      publicationPolicy: h.publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true,
        publicationDeadlineSeconds: 60, headObservedAt: h.headObservedAt},
      resolutionHead: {entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
        head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
        monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}}, ...more}), h.evaluatedAt);
    assert.equal(result.decision, 'HISTORY_FACTS_RESOLVED', id);
    askedOnce(seen, 'ocsp', corpus.objects[selected].sha256, id, 2);
  }
});

// The status history entry is gated at evaluatedAt (HISTORY). The rollover OCSP stream is evaluated after the tier
// A deadline, and its publication records are Ed25519: with the default tiers a direct call is INDETERMINATE, never
// a silent positive conclusion. Those signatures were made after the tier A deadline: the head at its issuedAt
// 1796868000 and the monitor at its observedAt 1796868001. No coverage can predate them, so the coverage boundary
// is tested at an ed25519 deadline D = 1796900000 set by classicalDeadlines between their creation and evaluatedAt
// 1796947200: an upper bound at D is refused, and D - 1, after both signatures were made, admits them.
test('a direct status history call after the tier A deadline needs post-quantum coverage', () => {
  const corpus = load('raw-rollover-ocsp.json'), vectors = load('raw-rollover-ocsp-cases.json');
  const d = id => b64(corpus.objects[id].derBase64);
  const sourceId = 'rollover-ocsp-source', h = corpus.history;
  const vector = vectors.historyCases.find(v => v.id === 'rollover-ocsp-history-new-key'), item = h.heads[vector.head];
  assert.ok(h.evaluatedAt >= TIER_A);
  const run = (s2 = {}) => resolveStatusHistory({targetDer: d('target'), issuerDer: d('ca'),
    evaluatedAt: h.evaluatedAt, ocspSignerDer: d(vector.signer),
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:8401',
      scope: 'issuer:fixture-ca', sourceId, kind: 'OCSP', compromiseMode: 'revocation-time-only',
      issuerSha256: corpus.objects.ca.sha256, ocspSignerSha256: corpus.objects[vector.signer].sha256},
    publicationPolicy: h.publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true,
      publicationDeadlineSeconds: 60, headObservedAt: h.headObservedAt},
    resolutionHead: {entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
      head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
      monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}}, ...s2});
  const denied = run();
  assert.equal(denied.decision, 'INDETERMINATE');
  assert.equal(denied.reason, 'HISTORY_CLASSICAL_DEADLINE_NO_POE');
  const issuedAt = JSON.parse(b64(item.head.rawBase64)).issuedAt;
  const observedAt = JSON.parse(b64(item.monitor.rawBase64)).observedAt;
  const D = 1796900000;
  assert.deepEqual([issuedAt, observedAt], [1796868000, 1796868001]);
  assert.ok(TIER_A < issuedAt && observedAt < D - 1 && D < h.evaluatedAt);
  const asked = [];
  const cover = upper => ({classicalDeadlines: {ed25519: D},
    classicalCoverage: query => { asked.push(query); return {coverUpperBound: upper}; }});
  assert.equal(run(cover(D)).reason, 'HISTORY_CLASSICAL_DEADLINE_NO_POE');
  assert.ok(asked.some(q => q.algorithm === 'ed25519' && q.deadline === D && q.role === 'publication-record'));
  assert.ok(asked.every(q => q.algorithm === 'ed25519'));
  assert.equal(run(cover(D - 1)).decision, 'HISTORY_FACTS_RESOLVED');
  assert.throws(() => run({classicalDeadlines: {ed448: TIER_A}}), {code: 'MTC_CLASSICAL_DEADLINE_CONFIG'});
});

// ECDSA P-521 maps to its own deadline. The P-521 key is the existing test TSA key of raw-tsa-algorithms.json;
// that corpus has no positive P-521 verification, so the mapping is checked on the key alone.
test('a P-521 key has the ecdsa-p521 deadline', () => {
  const corpus = load('raw-tsa-algorithms.json');
  const key = new X509Certificate(b64(corpus.tsas.ecp521.certificate.base64)).publicKey;
  assert.equal(key.asymmetricKeyDetails.namedCurve, 'secp521r1');
  assert.equal(classicalAlgorithm(key), 'ecdsa-p521');
  assert.equal(classicalAdmitted({algorithm: classicalAlgorithm(key), role: 'timestamp',
    signatureHash: 'ab'.repeat(32), stateTime: DEADLINE - 1}).admitted, true);
  assert.equal(classicalAdmitted({algorithm: classicalAlgorithm(key), role: 'timestamp',
    signatureHash: 'ab'.repeat(32), stateTime: DEADLINE}).admitted, false);
});

// The callback receives SHA-256 hex over the signature value bytes: for CMS the content of SignerInfo.signature,
// for X.509 the signatureValue BIT STRING content without the unused-bits byte. Both are computed here with an
// independent DER reader.
test('the coverage callback receives the hash of the signature value bytes', () => {
  const {corpus, timestamp, certificate, lt} = documentCorpus('raw-cades-lt.json', 'raw-cades-lt-cases.json');
  const signedDataDer = b64(corpus.signedData['lt-ocsp-and-crl-good'].base64);
  const run = extra => assessCadesMtcSignature({signedDataDer, documentDer: b64(corpus.document.base64),
    certificateDer: certificate('target'), mtcPolicy: corpus.mtcPolicy, timestamp, lt, ...extra});
  const {result, received} = receivedHashes(run, lt.evaluatedAt);
  assert.equal(result.decision, 'CADES_LT_BOUND_CLAIMS');
  // ContentInfo -> [0] -> SignedData -> signerInfos (last) -> SignerInfo -> signature OCTET STRING.
  const signedData = derContent(derItems(derContent(signedDataDer))[1].content);
  const signerInfo = derItems(derItems(signedData).at(-1).content)[0].content;
  const cms = derItems(signerInfo).filter(x => x.tag === 0x04);
  assert.equal(cms.length, 1);
  assert.deepEqual(received.get('document-signer'), [sha(cms[0].content)]);
  // The TSA certificate verified under its issuer.
  assert.deepEqual(received.get('certificate'), [sha(signedBitString(timestamp.tsaDer))]);
});


test('accepted status record expectations differ from their merged rows', () => {
  for (const [file, changes] of Object.entries(recordExitExpectations)) {
    const vector = load(file);
    const rows = vector.cases ?? vector.rows ?? Object.values(vector).filter(Array.isArray).flat();
    for (const [id, expected] of Object.entries(changes)) {
      const row = rows.find(row => row.id === id);
      assert.ok(row, id);
      // A file with a list of cases for each entry replaces whole fields of its rows.
      if (!vector.cases && !vector.rows) {
        assert.notDeepEqual({...row, ...expected}, row, id);
        continue;
      }
      assert.notDeepEqual(row.expected, expected, id);
      if (typeof expected !== 'string') {
        assert.notEqual(row.reason ?? row.expected?.reason, expected.reason, id);
        assert.notEqual(row.expected?.decision ?? row.expected, expected.decision, id);
      }
    }
  }
});
