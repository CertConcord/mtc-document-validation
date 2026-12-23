import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawTimestamp, assessRawTimestampToken} from './raw-timestamp.mjs';
import {assessRawErs} from './raw-ers.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {certificate, admittedIssuer, admittedResponder, x509Verified, classicalAlgorithm, assertClassicalSupported,
  SLH_DSA_SETS, slhDsaForbiddenUsage} from './cert-der.mjs';
import {crlSignedBy} from './crl-der.mjs';
import {children, content, one, raw} from './der.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-timestamp-slh-dsa-ca.json');
const vectors = load('raw-timestamp-slh-dsa-ca-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const coveredDer = b64(corpus.covered.base64);
const evidence = (tsa, admit) => ({tsaDer: b64(corpus.tsas[tsa].base64), issuerDer: b64(corpus.cas[corpus.tsas[tsa].ca].base64),
  policy: {...structuredClone(corpus.policies[tsa]), ...(admit ? {admitSlhDsa: true} : {})}});
const outcome = r => (['SIGNED_CLAIM', 'BOUND_CLAIMS'].includes(r.decision) ? r.decision : r.reasons[0]);
const thrown = fn => { try { fn(); return 'ACCEPTED'; } catch (error) { return error.code ?? error.message; } };
const KNOWN_AT = 1796169600;

test('SLH-DSA TSA CA corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-timestamp-slh-dsa-ca-corpus-v1');
  assert.equal(vectors.format, 'original-timestamp-slh-dsa-ca-cases-v1');
  const items = [corpus.covered, ...Object.values(corpus.cas), ...Object.values(corpus.tsas), ...Object.values(corpus.tokens),
    ...Object.values(corpus.responses), corpus.ers.record, corpus.others.target, corpus.others['ocsp-responder'],
    corpus.others['crl-issuer'], corpus.others.crl];
  for (const item of items) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
  for (const [id, policy] of Object.entries(corpus.policies)) {
    assert.equal(policy.issuerSha256, corpus.cas[corpus.tsas[id].ca].sha256);
    assert.equal(policy.tsaSha256, corpus.tsas[id].sha256);
    assert.equal(Object.hasOwn(policy, 'admitSlhDsa'), false);
  }
  for (const [id, ca] of Object.entries(corpus.cas)) {
    const cert = certificate(b64(ca.base64));
    if (id.endsWith('-key-null-parameters')) assert.throws(() => cert.x509.publicKey);
    else assert.equal(cert.x509.publicKey.asymmetricKeyType, ca.type, id);
  }
});

// SLH-DSA is not classical, and the refusal of an SLH-DSA key does not rest on classicalAlgorithm: every path that
// checks a key with assertClassicalSupported refuses it with the code it had before.
test('SLH-DSA keys are refused unless a caller admits them', () => {
  for (const id of ['slh-dsa-sha2-192s', 'slh-dsa-shake-256s', 'slh-dsa-sha2-128s']) {
    const key = certificate(b64(corpus.cas[id].base64)).x509.publicKey;
    assert.equal(classicalAlgorithm(key), null, id);
    assert.throws(() => assertClassicalSupported(key), {code: 'MTC_CLASSICAL_ALGORITHM_UNSUPPORTED'});
  }
  const ca = certificate(b64(corpus.cas['slh-dsa-sha2-192s'].base64));
  const tsa = certificate(b64(corpus.tsas['slh-dsa-sha2-192s/ml-dsa-87'].base64));
  for (const role of ['certificate', 'tsa-certificate', 'responder-certificate', 'crl-issuer-certificate'])
    assert.equal(thrown(() => x509Verified(role, tsa, ca)), 'MTC_CLASSICAL_ALGORITHM_UNSUPPORTED', role);
  assert.equal(x509Verified('tsa-certificate', tsa, ca, {admitSlhDsa: true}), true);
  assert.deepEqual(Object.keys(SLH_DSA_SETS).filter(type => type.includes('128')), []);
});

// RFC 9909 section 6, one keyUsage bit at a time: keyEncipherment (2), dataEncipherment (3), keyAgreement (4),
// encipherOnly (7) and decipherOnly (8) are forbidden; digitalSignature (0), nonRepudiation (1), keyCertSign (5) and
// cRLSign (6) are allowed.
test('slhDsaForbiddenUsage reads each keyUsage bit', () => {
  for (let bit = 0; bit <= 8; bit++) {
    const bytes = bit < 8 ? [0x80 >> bit] : [0x00, 0x80];
    assert.equal(slhDsaForbiddenUsage(bytes), [2, 3, 4, 7, 8].includes(bit), `bit ${bit}`);
  }
});

const caCert = id => certificate(b64(corpus.cas[id].base64));
const tsaBytes = id => Buffer.from(b64(corpus.tsas[id].base64));

// RFC 9909 section 3: every id-hash-slh-dsa-* identifier (sigAlgs 35 to 46) is unsupported in the TSA certificate. The
// corpus certificate names sigAlgs 37 in both fields; these copies name the first and the last of the range.
test('HashSLH-DSA identifiers 35 and 46 are TARGET_SIGNATURE_UNSUPPORTED', () => {
  const ca = caCert('slh-dsa-sha2-192s');
  const source = tsaBytes('slh-dsa-sha2-192s/hash-slh-dsa');
  const from = Buffer.from('300b0609608648016503040325', 'hex');
  for (const last of [0x23, 0x2e]) {
    const to = Buffer.from(from); to[to.length - 1] = last;
    const parts = [];
    let at = 0, next;
    while ((next = source.indexOf(from, at)) >= 0) { parts.push(source.subarray(at, next), to); at = next + from.length; }
    parts.push(source.subarray(at));
    assert.equal(parts.length, 5, 'both signature fields');
    const cert = certificate(Buffer.concat(parts));
    assert.equal(thrown(() => x509Verified('tsa-certificate', cert, ca, {admitSlhDsa: true})), 'TARGET_SIGNATURE_UNSUPPORTED',
      `sigAlgs ${last}`);
  }
});

// A TSA certificate signature BIT STRING whose unused-bits count is not zero does not verify. The copy sets the count to 1
// on a certificate whose last signature bit is already 0, so DER still holds and only the unused-bits rule decides.
test('an SLH-DSA certificate signature with unused bits does not verify', () => {
  const pairs = [['slh-dsa-sha2-192s', 'slh-dsa-sha2-192s/ml-dsa-87'], ['slh-dsa-shake-256s', 'slh-dsa-shake-256s/ml-dsa-87'],
    ['slh-dsa-sha2-192s', 'slh-dsa-sha2-192s/slh-dsa-sha2-192s'], ['slh-dsa-shake-256s', 'slh-dsa-shake-256s/slh-dsa-shake-256s']];
  const found = pairs.find(([, tsa]) => (tsaBytes(tsa).at(-1) & 1) === 0);
  assert.ok(found, 'a certificate whose signature ends in a zero bit');
  const [caId, tsaId] = found;
  const ca = caCert(caId);
  const bytes = tsaBytes(tsaId);
  assert.equal(x509Verified('tsa-certificate', certificate(bytes), ca, {admitSlhDsa: true}), true);
  const signature = children(one(bytes, 0x30))[2];
  const unusedAt = bytes.length - raw(signature).length + (raw(signature).length - content(signature).length);
  assert.equal(bytes[unusedAt], 0);
  bytes[unusedAt] = 1;
  assert.equal(x509Verified('tsa-certificate', certificate(bytes), ca, {admitSlhDsa: true}), false);
});

// Profile section P4.1: a signatureDigest outside sha256, sha384 and sha512 is TIMESTAMP_INPUT for every TSA.
test('signatureDigest shake256 is TIMESTAMP_INPUT', () => {
  for (const id of ['slh-dsa-shake-256s/slh-dsa-shake-256s', 'ml-dsa-87/ml-dsa-87']) {
    const input = evidence(id, true);
    input.policy.signatureDigest = 'shake256';
    assert.throws(() => assessRawTimestampToken({tokenDer: b64(corpus.tokens[id].base64), coveredDer, ...input}),
      {code: 'TIMESTAMP_INPUT'}, id);
  }
});

for (const vector of vectors.tokenCases) test(vector.id, () => {
  const t = corpus.tokens[vector.token];
  assert.equal(outcome(assessRawTimestampToken({tokenDer: b64(t.base64), coveredDer, ...evidence(t.tsa, vector.admit)})),
    vector.expected);
});

for (const vector of vectors.responseCases) test(vector.id, () => {
  const r = corpus.responses[vector.response];
  assert.equal(outcome(assessRawTimestamp({responseDer: b64(r.base64), coveredDer, ...evidence(r.tsa, vector.admit)})),
    vector.expected);
});

for (const vector of vectors.ersCases) test(vector.id, () => {
  const result = assessRawErs({evidenceDer: b64(corpus.ers.record.base64), objectDer: coveredDer,
    timestampEvidence: [corpus.ers.tsas.map(tsa => evidence(tsa, vector.admit))]});
  assert.equal(outcome(result), vector.expected);
  if (vector.expected === 'BOUND_CLAIMS')
    assert.deepEqual(result.observations.map(o => o.tsaSha256), corpus.ers.tsas.map(t => corpus.tsas[t].sha256));
});

// The other links under the SLH-DSA CA, at the call sites those paths use; none of them takes the option.
const otherCa = certificate(b64(corpus.cas[corpus.others.ca].base64));
const other = link => certificate(b64(corpus.others[link].base64));
const LINKS = {
  target: () => thrown(() => admittedIssuer(other('target'), otherCa, otherCa.sha256, KNOWN_AT)),
  'ocsp-responder': () => thrown(() => admittedResponder(other('ocsp-responder'), otherCa, KNOWN_AT)),
  'crl-issuer': () => thrown(() => x509Verified('crl-issuer-certificate', other('crl-issuer'), otherCa)),
  crl: () => (crlSignedBy(b64(corpus.others.crl.base64), otherCa) ? 'VERIFIED' : 'NOT_VERIFIED')
};
for (const vector of vectors.otherCases) test(vector.id, () => assert.equal(LINKS[vector.link](), vector.expected));

// Section 4.3 reads the TSA certificate and the CRL of its issuer on its own path. With the option it reads the CRL of
// the SLH-DSA CA (timestamp-slh-dsa-crl.test.mjs), and the case without a receipt stops there; without it the token is
// refused first.
for (const vector of vectors.retirementCases) test(vector.id, () => {
  const r = corpus.responses[vector.response];
  const input = evidence(r.tsa, vector.admit);
  const result = assessRawTsaRetirement({responseDer: b64(r.base64), coveredDer, tsaDer: input.tsaDer,
    issuerDer: input.issuerDer, crlDer: b64(corpus.others.crl.base64), timestampPolicy: input.policy, knownAt: KNOWN_AT,
    sourcePolicy: {issuerSha256: otherCa.sha256, sourceId: 'slh-dsa-ca-retirement', scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'}});
  assert.equal(`${result.decision}/${result.reasons[0]}`, vector.expected);
});
