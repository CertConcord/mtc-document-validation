import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {archiveTsaStatus} from './archive-tsa-status.mjs';
import {certificate, collectClassical} from './cert-der.mjs';
import {ocspSignedBy, parseOcsp} from './ocsp-der.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-timestamp-slh-dsa-ocsp.json');
const vectors = load('raw-timestamp-slh-dsa-ocsp-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const ocspOf = id => b64(corpus.ocsp[id].base64);
const caOf = id => certificate(b64(corpus.cas[id].base64));
const tsaOf = id => certificate(b64(corpus.tsas[id].base64));
const outcome = r => (r.reasons.length ? `${r.decision}/${r.reasons[0]}` : r.decision);
const code = fn => { try { return String(fn()); } catch (error) { return error.code ?? error.message; } };
const GEN_TIME = 1796083200n * 1000000n;
const S = 'slh-dsa-sha2-192s', F = 'slh-dsa-sha2-256f';

test('SLH-DSA TSA CA OCSP corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-timestamp-slh-dsa-ocsp-corpus-v1');
  assert.equal(vectors.format, 'original-timestamp-slh-dsa-ocsp-cases-v1');
  const groups = ['cas', 'tsas', 'responses', 'delegates', 'signers', 'ocsp'];
  for (const item of [corpus.covered, ...groups.flatMap(k => Object.values(corpus[k]))]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
  for (const [id, ca] of Object.entries(corpus.cas)) assert.equal(caOf(id).x509.publicKey.asymmetricKeyType, ca.type, id);
  for (const [id, policy] of Object.entries(corpus.policies)) {
    assert.equal(policy.issuerSha256, corpus.cas[corpus.tsas[id].ca].sha256);
    assert.equal(Object.hasOwn(policy, 'admitSlhDsa'), false);
  }
  // The largest SLH-DSA signature (sha2-256f, 49856 bytes) in a response that also carries a certificate with one.
  assert.ok(corpus.ocsp['slh-dsa-sha2-256f/revoked-after-carrying-delegate'].bytes > 2 * 49856);
});

// Profile section P4.3, OCSP source: with the SLH-DSA option the TSA retirement path reads a response its SLH-DSA TSA CA
// signs, or one a delegated responder signs whose certificate that CA issued and the response carries.
function retirement(vector) {
  const tsaDer = b64(corpus.tsas[vector.tsa].base64), issuerDer = b64(corpus.cas[corpus.tsas[vector.tsa].ca].base64);
  const ocspDer = ocspOf(vector.ocsp);
  const signer = vector.signer ? b64(corpus.signers[vector.signer].base64) : undefined;
  return assessRawTsaRetirement({responseDer: b64(corpus.responses[vector.tsa].base64), coveredDer: b64(corpus.covered.base64),
    tsaDer, issuerDer, ocspDer, timestampPolicy: {...corpus.policies[vector.tsa], ...(vector.admit ? {admitSlhDsa: true} : {})},
    sourcePolicy: {issuerSha256: sha(issuerDer), sourceId: vectors.sourceId, scope: 'DIRECT_ISSUER_OCSP',
      ...(signer ? {ocspSignerSha256: sha(signer)} : {})},
    admittedReceipt: {recordSha256: sha(ocspDer), sourceId: vectors.sourceId, observedAt: vectors.observedAt},
    ...(signer ? {ocspSignerDer: signer} : {}), knownAt: vectors.knownAt});
}
for (const vector of vectors.cases) test(vector.id, () => {
  if (vector.format === 'archive') {
    // Section 6.3: without the policy option archive TSA status reads no SLH-DSA-signed OCSP response and no delegate an
    // SLH-DSA CA issued (timestamp-slh-dsa-archive.test.mjs covers the option).
    const r = archiveTsaStatus({admitted: [{tsaDer: b64(corpus.tsas[vector.tsa].base64),
      issuerDer: b64(corpus.cas[corpus.tsas[vector.tsa].ca].base64)}], crls: [], ocsps: [ocspOf(vector.ocsp)],
    stamps: [{tsa: 0, lowerMicros: GEN_TIME, upperMicros: GEN_TIME + 1000000n}]});
    assert.equal(r.statuses[0].tsaStatus, vector.expected);
    return;
  }
  const {result, records} = collectClassical(() => retirement(vector));
  assert.equal(outcome(result), vector.expected);
  // ML-DSA-87 and SLH-DSA signatures only: no classical record.
  assert.deepEqual(records, []);
});

// parseOcsp reads an SLH-DSA response or delegate only under the admitted CA certificate object itself.
test('parseOcsp admits an SLH-DSA CA only as the certificate object it is given', () => {
  const ca = caOf(S), target = tsaOf(S);
  const read = (recordDer, more) => code(() => parseOcsp({recordDer, target, issuer: ca, mlDsaIssuer: true, ...more}).status);
  assert.equal(read(ocspOf(`${S}/revoked-after`), {slhDsaCa: ca}), 'REVOKED');
  assert.equal(read(ocspOf(`${S}/good`), {slhDsaCa: ca}), 'GOOD');
  // Without it (the ordinary status path and archive TSA status never pass it), or for another object of the same
  // certificate, or on the direct MTC CA path, the response is not read.
  assert.equal(read(ocspOf(`${S}/revoked-after`), {}), 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  assert.equal(read(ocspOf(`${S}/revoked-after`), {slhDsaCa: caOf(S)}), 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  assert.equal(read(ocspOf(`${S}/revoked-after`), {slhDsaCa: ca, directMtcCa: true, mlDsaIssuer: false}),
    'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  assert.equal(read(ocspOf(`${S}/bad-signature`), {slhDsaCa: ca}), 'OCSP_SIGNATURE_INVALID');
  for (const id of ['sha2-192f', 'null-parameters', 'hash-slh-dsa'])
    assert.equal(read(ocspOf(`${S}/${id}`), {slhDsaCa: ca}), 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED', id);
  assert.equal(read(ocspOf(`${S}/unused-bits`), {slhDsaCa: ca}), 'DER_MALFORMED');
  // A delegate the caller supplies (responderDer) rather than the response carrying it.
  const delegate = b64(corpus.delegates[`${S}/ml-dsa-87`].base64);
  const notCarried = ocspOf(`delegate:${S}/ml-dsa-87/revoked-after-not-carried`);
  assert.equal(read(notCarried, {slhDsaCa: ca, responderDer: delegate}), 'REVOKED');
  assert.equal(read(notCarried, {responderDer: delegate}), 'MTC_CLASSICAL_ALGORITHM_UNSUPPORTED');
  assert.equal(read(notCarried, {slhDsaCa: caOf(S), responderDer: delegate}), 'MTC_CLASSICAL_ALGORITHM_UNSUPPORTED');
});

// ocspSignedBy reads an SLH-DSA key only for the rollover signer that slhDsaSigner names and for a delegate that slhDsaDelegate
// admits: TSA retirement and archive TSA
// status call it for that signer, and the MTC status paths for their own issuers and delegates. Called with the SLH-DSA CA
// itself and without either it finds no signer, on every path.
test('ocspSignedBy reads no SLH-DSA CA response', () => {
  const caDer = b64(corpus.cas[S].base64);
  for (const id of [`${S}/revoked-after`, `${S}/good`, `${F}/revoked-after`])
    for (const path of [{}, {mlDsaIssuer: true}, {directMtcCa: true}, {mlDsaIssuer: true, slhDsaCa: caOf(S)}])
      assert.equal(ocspSignedBy(ocspOf(id), id.startsWith(F) ? b64(corpus.cas[F].base64) : caDer, path), false, id);
  // An ML-DSA-87 delegate's response under the SLH-DSA CA is still selected by its own certificate.
  assert.equal(ocspSignedBy(ocspOf(`delegate:${S}/ml-dsa-87/revoked-after`), b64(corpus.delegates[`${S}/ml-dsa-87`].base64),
    {mlDsaIssuer: true}), true);
});

// slhDsaCa alone never admits the key-rollover signer's SLH-DSA key: without slhDsaSigner that signer's response is not
// read, even when the caller names the signer as slhDsaCa.
test('parseOcsp does not pass the SLH-DSA CA admission to a rollover signer', () => {
  const ca = caOf(S), target = tsaOf(S);
  const slhSigner = certificate(b64(corpus.signers[`${S}/${S}`].base64));
  const read = (recordDer, more) => code(() => parseOcsp({recordDer, target, issuer: ca, mlDsaIssuer: true, ...more}).status);
  assert.equal(read(ocspOf(`signer:${S}/${S}/revoked-after`), {slhDsaCa: ca, ocspSigner: slhSigner}),
    'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  assert.equal(read(ocspOf(`signer:${S}/${S}/revoked-after`), {slhDsaCa: slhSigner, ocspSigner: slhSigner}),
    'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  const mlSigner = certificate(b64(corpus.signers[`${S}/ml-dsa-87`].base64));
  const caDelegate = b64(corpus.delegates[`${S}/ml-dsa-87`].base64);
  // A delegate the CA issued, read with the ML-DSA-87 rollover signer present: the CA is tried first.
  assert.equal(read(ocspOf(`delegate:${S}/ml-dsa-87/revoked-after`), {slhDsaCa: ca, ocspSigner: mlSigner,
    responderDer: caDelegate}), 'REVOKED');
  assert.equal(read(ocspOf(`delegate:${S}/ml-dsa-87/revoked-after`), {ocspSigner: mlSigner, responderDer: caDelegate}),
    'MTC_CLASSICAL_ALGORITHM_UNSUPPORTED');
});

// The option changes nothing when the TSA CA key is ML-DSA or classical: every OCSP and CRL retirement result and every
// classical record of the merged corpora is the same with it and without it.
test('the SLH-DSA option leaves ML-DSA and classical TSA CA OCSP retirement unchanged', () => {
  const run = (input, admit) => collectClassical(() => assessRawTsaRetirement({...input,
    timestampPolicy: {...input.timestampPolicy, ...(admit ? {admitSlhDsa: true} : {})}}));
  const inputs = [];
  // ECDSA, RSA and EdDSA TSAs and CAs (vectors/raw-tsa-algorithms.json).
  const alg = load('raw-tsa-algorithms.json'), algCases = load('raw-tsa-algorithms-cases.json');
  for (const vector of algCases.cases.filter(v => v.format === 'retirement')) {
    const record = b64(alg.records[vector.record].base64), ocsp = vector.kind === 'ocsp', name = vector.tsa ?? 'ecp256';
    const tsaDer = b64(alg.tsas[name].certificate.base64), issuerDer = b64(alg.tsas[name].issuer.base64);
    const token = name === 'rsa384' ? alg.retirementTokenRsa : alg.retirementToken;
    inputs.push({responseDer: b64(token.base64), coveredDer: b64(alg.covered.base64), tsaDer, issuerDer,
      ...(ocsp ? {ocspDer: record} : {crlDer: record}),
      timestampPolicy: {tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), policyOid: alg.policyOid, maxAccuracyMicros: 2000000,
        ...(vector.signatureDigest === undefined ? {} : {signatureDigest: vector.signatureDigest})},
      sourcePolicy: {issuerSha256: sha(issuerDer), sourceId: 'p256-ca', scope: ocsp ? 'DIRECT_ISSUER_OCSP' : 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
      admittedReceipt: {recordSha256: sha(record), sourceId: 'p256-ca', observedAt: alg.genTime + 900}, knownAt: alg.genTime + 1200});
  }
  // OCSP responses of the P-256 and RSA CAs and of their key-rollover signers and delegates (vectors/raw-tsa-rollover.json).
  const roll = load('raw-tsa-rollover.json'), rollCases = load('raw-tsa-rollover-cases.json');
  for (const vector of rollCases.cases.filter(v => v.kind === 'ocsp' && v.set !== 'delta')) {
    const record = vector.corpusRecord ? b64(alg.records[vector.record].base64) : b64(roll.objects[vector.record].derBase64);
    const tsaDer = b64(alg.tsas[vector.set].certificate.base64), issuerDer = b64(alg.tsas[vector.set].issuer.base64);
    const signer = vector.signer ? b64(roll.objects[vector.signer].derBase64) : undefined;
    const token = vector.set === 'rsa384' ? alg.retirementTokenRsa : alg.retirementToken;
    inputs.push({responseDer: b64(token.base64), coveredDer: b64(alg.covered.base64), tsaDer, issuerDer, ocspDer: record,
      timestampPolicy: {tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), policyOid: alg.policyOid, maxAccuracyMicros: 2000000,
        ...(vector.set === 'rsa384' ? {signatureDigest: 'sha384'} : {})},
      ...(signer ? {ocspSignerDer: signer} : {}),
      sourcePolicy: {issuerSha256: sha(issuerDer), sourceId: 'tsa-rollover-source', scope: 'DIRECT_ISSUER_OCSP',
        ...(signer ? {ocspSignerSha256: roll.objects[vector.admitted ?? vector.signer].sha256} : {})},
      admittedReceipt: {recordSha256: sha(record), sourceId: 'tsa-rollover-source', observedAt: alg.genTime + 900},
      knownAt: alg.genTime + 1200});
  }
  // The ML-DSA-87 TSA CA of this corpus.
  const mlIssuer = b64(corpus.cas['ml-dsa-87'].base64);
  for (const id of ['ml-dsa-87/good', 'ml-dsa-87/revoked-after']) {
    const ocspDer = ocspOf(id);
    inputs.push({responseDer: b64(corpus.responses['ml-dsa-87'].base64), coveredDer: b64(corpus.covered.base64),
      tsaDer: b64(corpus.tsas['ml-dsa-87'].base64), issuerDer: mlIssuer, ocspDer, timestampPolicy: corpus.policies['ml-dsa-87'],
      sourcePolicy: {issuerSha256: sha(mlIssuer), sourceId: vectors.sourceId, scope: 'DIRECT_ISSUER_OCSP'},
      admittedReceipt: {recordSha256: sha(ocspDer), sourceId: vectors.sourceId, observedAt: vectors.observedAt},
      knownAt: vectors.knownAt});
  }
  const decisions = new Set();
  let classical = 0, ocsp = 0;
  for (const input of inputs) {
    const without = run(input, false), withOption = run(input, true);
    assert.deepEqual(withOption, without);
    decisions.add(without.result.decision);
    classical += without.records.length;
    if (input.ocspDer) ocsp++;
  }
  assert.ok(ocsp >= 4 && decisions.size >= 2 && classical > 0, 'the corpora reach OCSP, several decisions and classical records');
});
