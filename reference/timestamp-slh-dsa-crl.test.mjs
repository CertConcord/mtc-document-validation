import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {archiveTsaStatus} from './archive-tsa-status.mjs';
import {certificate, collectClassical} from './cert-der.mjs';
import {crlSignedBy, parseCrl} from './crl-der.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-timestamp-slh-dsa-crl.json');
const vectors = load('raw-timestamp-slh-dsa-crl-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const crlOf = id => b64(corpus.crls[id].base64);
const caOf = id => certificate(b64(corpus.cas[id].base64));
const tsaOf = id => certificate(b64(corpus.tsas[id].base64));
const outcome = r => (r.reasons.length ? `${r.decision}/${r.reasons[0]}` : r.decision);
const code = fn => { try { return String(fn()); } catch (error) { return error.code ?? error.message; } };
const GEN_TIME = 1796083200n * 1000000n;

test('SLH-DSA TSA CA CRL corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-timestamp-slh-dsa-crl-corpus-v1');
  assert.equal(vectors.format, 'original-timestamp-slh-dsa-crl-cases-v1');
  for (const item of [corpus.covered, ...['cas', 'tsas', 'responses', 'signers', 'crls'].flatMap(k => Object.values(corpus[k]))]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
  for (const [id, ca] of Object.entries(corpus.cas)) assert.equal(caOf(id).x509.publicKey.asymmetricKeyType, ca.type, id);
  for (const [id, policy] of Object.entries(corpus.policies)) {
    assert.equal(policy.issuerSha256, corpus.cas[corpus.tsas[id].ca].sha256);
    assert.equal(Object.hasOwn(policy, 'admitSlhDsa'), false);
  }
});

// Profile section P4.3: with the SLH-DSA option the TSA retirement path reads a CRL its SLH-DSA TSA CA signs, and no
// other signer of an SLH-DSA CRL. A CRL that does not list the TSA does not show that it was not revoked.
function retirement(vector, admit = vector.admit) {
  const tsaDer = b64(corpus.tsas[vector.tsa].base64), issuerDer = b64(corpus.cas[corpus.tsas[vector.tsa].ca].base64);
  const crlDer = crlOf(vector.crl), deltaCrlDer = vector.delta ? crlOf(vector.delta) : undefined;
  const signer = vector.signer ? b64(corpus.signers[vector.signer].base64) : undefined;
  const receipt = der => ({recordSha256: sha(der), sourceId: vectors.sourceId, observedAt: vectors.observedAt});
  return assessRawTsaRetirement({responseDer: b64(corpus.responses[vector.tsa].base64), coveredDer: b64(corpus.covered.base64),
    tsaDer, issuerDer, crlDer, timestampPolicy: {...corpus.policies[vector.tsa], ...(admit ? {admitSlhDsa: true} : {})},
    sourcePolicy: {issuerSha256: sha(issuerDer), sourceId: vectors.sourceId,
      ...(vector.delta ? {scope: 'DIRECT_ISSUER_COMPLETE_CDP', crlDistributionPoint: corpus.distributionPoint,
        deltaDistributionPoint: corpus.deltaDistributionPoint} : {scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'}),
      ...(signer ? {crlSignerSha256: sha(signer)} : {})},
    admittedReceipt: receipt(crlDer), ...(deltaCrlDer ? {deltaCrlDer, admittedDeltaReceipt: receipt(deltaCrlDer)} : {}),
    ...(signer ? {crlSignerDer: signer} : {}), knownAt: vectors.knownAt});
}
for (const vector of vectors.cases) test(vector.id, () => {
  if (vector.format === 'archive') {
    // Section 6.3: without the policy option archive TSA status reads no SLH-DSA CRL, so the revocation it lists is not
    // in evidence (timestamp-slh-dsa-archive.test.mjs covers the option).
    const r = archiveTsaStatus({admitted: [{tsaDer: b64(corpus.tsas[vector.tsa].base64),
      issuerDer: b64(corpus.cas[corpus.tsas[vector.tsa].ca].base64)}], crls: [crlOf(vector.crl)],
    stamps: [{tsa: 0, lowerMicros: GEN_TIME, upperMicros: GEN_TIME + 1000000n}]});
    assert.equal(r.statuses[0].tsaStatus, vector.expected);
    return;
  }
  const {result, records} = collectClassical(() => retirement(vector));
  assert.equal(outcome(result), vector.expected);
  // ML-DSA-87 and SLH-DSA signatures only: no classical record.
  assert.deepEqual(records, []);
});

// One SLH-DSA CRL check serves crlSignedBy and parseCrl, bound to the admitted CA certificate itself.
test('crlSignedBy reads an SLH-DSA CRL only under the admitted CA certificate', () => {
  const ca = caOf('slh-dsa-sha2-192s');
  const path = {mlDsaIssuer: true, slhDsaCa: ca};
  assert.equal(crlSignedBy(crlOf('slh-dsa-sha2-192s/revoked-after'), ca, path), true);
  assert.equal(crlSignedBy(crlOf('slh-dsa-sha2-192s/revoked-after'), ca, {mlDsaIssuer: true}), false);
  assert.equal(crlSignedBy(crlOf('slh-dsa-sha2-192s/revoked-after'), caOf('slh-dsa-sha2-192s'), path), false);
  assert.equal(crlSignedBy(crlOf('slh-dsa-sha2-192s/revoked-after'), ca, {...path, directMtcCa: true}), false);
  for (const id of ['bad-signature', 'inner-sha2-192f', 'both-sha2-192f', 'null-parameters', 'hash-slh-dsa', 'unused-bits'])
    assert.equal(crlSignedBy(crlOf(`slh-dsa-sha2-192s/${id}`), ca, path), false, id);
  // The outer signatureAlgorithm alone names sha2-192f (a copy with one byte changed; the signature, over the inner
  // field, still verifies): RFC 9909 section 4 and RFC 5280 section 5.1.1.2.
  const outerOnly = crlOf('slh-dsa-sha2-192s/revoked-after');
  const field = Buffer.from('300b0609608648016503040316', 'hex');
  const at = outerOnly.lastIndexOf(field);
  assert.ok(at > outerOnly.indexOf(field));
  outerOnly[at + field.length - 1] = 0x17;
  assert.equal(crlSignedBy(outerOnly, ca, path), false);
  assert.equal(code(() => parseCrl({recordDer: outerOnly, target: tsaOf('slh-dsa-sha2-192s'), issuer: ca,
    allowNoDistributionPoint: true, mlDsaIssuer: true, slhDsaCa: ca})), 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED');
  const signer = certificate(b64(corpus.signers['slh-dsa-sha2-192s/slh-dsa-sha2-192s'].base64));
  const signed = crlOf('signer:slh-dsa-sha2-192s/slh-dsa-sha2-192s/revoked-after');
  assert.equal(crlSignedBy(signed, signer, path), false);
  assert.equal(crlSignedBy(signed, signer, {mlDsaIssuer: true, slhDsaCa: signer}), true);
});

test('parseCrl reads an SLH-DSA CRL only under the admitted CA certificate', () => {
  const ca = caOf('slh-dsa-sha2-192s'), target = tsaOf('slh-dsa-sha2-192s');
  const read = (recordDer, more) => code(() => parseCrl({recordDer, target, issuer: ca, allowNoDistributionPoint: true,
    mlDsaIssuer: true, ...more}).status);
  assert.equal(read(crlOf('slh-dsa-sha2-192s/revoked-after'), {slhDsaCa: ca}), 'REVOKED');
  assert.equal(read(crlOf('slh-dsa-sha2-192s/empty'), {slhDsaCa: ca}), 'GOOD');
  assert.equal(read(crlOf('slh-dsa-sha2-192s/revoked-after'), {}), 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED');
  assert.equal(read(crlOf('slh-dsa-sha2-192s/revoked-after'), {slhDsaCa: caOf('slh-dsa-sha2-192s')}),
    'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED');
  assert.equal(read(crlOf('slh-dsa-sha2-192s/bad-signature'), {slhDsaCa: ca}), 'CRL_SIGNATURE_INVALID');
  assert.equal(read(crlOf('slh-dsa-sha2-192s/inner-sha2-192f'), {slhDsaCa: ca}), 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED');
  // The direct MTC CA path admits only the MTC CA's own algorithm, whatever the caller passes.
  assert.equal(read(crlOf('slh-dsa-sha2-192s/revoked-after'), {slhDsaCa: ca, directMtcCa: true, mlDsaIssuer: false}),
    'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED');
});

// The option changes nothing when the TSA CA key is ML-DSA-87 or classical: every result and every classical record of
// the merged TSA retirement corpora is the same with it and without it.
test('the SLH-DSA option leaves ML-DSA-87 and classical TSA CAs unchanged', () => {
  const run = (input, admit) => collectClassical(() => assessRawTsaRetirement({...input,
    timestampPolicy: {...input.timestampPolicy, ...(admit ? {admitSlhDsa: true} : {})}}));
  const inputs = [];
  // RSA TSA and CA (vectors/raw-tsa-retirement.json over the coherent corpus).
  const coherent = load('coherent-document-evidence.json'), rsa = load('raw-tsa-retirement.json');
  const {objects, policy} = coherent.timestamp;
  const issuerRsa = b64(objects.issuer.derBase64);
  for (const item of Object.values(rsa.crls)) {
    const crlDer = b64(item.derBase64);
    inputs.push({responseDer: b64(objects.response.derBase64), requestDer: b64(objects.request.derBase64),
      coveredDer: b64(coherent.original_core.objects.signature.base64), tsaDer: b64(objects.tsa.derBase64), issuerDer: issuerRsa,
      crlDer, timestampPolicy: policy, sourcePolicy: {issuerSha256: policy.issuerSha256, sourceId: rsa.sourceId,
        scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
      admittedReceipt: {recordSha256: sha(crlDer), sourceId: rsa.sourceId, observedAt: rsa.observedAt}, knownAt: rsa.knownAt});
  }
  // ML-DSA TSA and CA (vectors/raw-mldsa-tsa-crl.json).
  const ml = load('raw-mldsa-tsa-crl.json'), mlCorpus = load(ml.tsas.ml.corpus), r = ml.retirement;
  const mlIssuer = b64(mlCorpus.issuer.base64);
  for (const item of Object.values(r.crls)) {
    const crlDer = b64(item.base64);
    inputs.push({responseDer: b64(r.response.base64), coveredDer: b64(mlCorpus.covered.base64),
      tsaDer: b64(mlCorpus.tsas[ml.tsas.ml.tsa].base64), issuerDer: mlIssuer, crlDer,
      timestampPolicy: mlCorpus.policies[ml.tsas.ml.tsa], sourcePolicy: {issuerSha256: sha(mlIssuer), sourceId: r.sourceId,
        scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
      admittedReceipt: {recordSha256: sha(crlDer), sourceId: r.sourceId, observedAt: r.observedAt}, knownAt: r.knownAt});
  }
  const decisions = new Set();
  let classical = 0;
  for (const input of inputs) {
    const without = run(input, false), withOption = run(input, true);
    assert.deepEqual(withOption, without);
    decisions.add(without.result.decision);
    classical += without.records.length;
  }
  assert.equal(inputs.length, Object.keys(rsa.crls).length + Object.keys(r.crls).length);
  assert.ok(decisions.size >= 3 && classical > 0, 'the corpora reach several decisions and classical records');
});
