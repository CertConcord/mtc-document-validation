import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {archiveTsaStatus} from './archive-tsa-status.mjs';
import {certificate, collectClassical} from './cert-der.mjs';
import {ocspSignedBy, parseOcsp} from './ocsp-der.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-timestamp-slh-dsa-rollover.json');
const vectors = load('raw-timestamp-slh-dsa-rollover-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const outcome = r => (r.reasons.length ? `${r.decision}/${r.reasons[0]}` : r.decision);
const code = fn => { try { return String(fn()); } catch (error) { return error.code ?? error.message; } };
const GEN_TIME = 1796083200n * 1000000n;
const S = 'slh-dsa-sha2-192s', F = 'slh-dsa-sha2-256f';

test('SLH-DSA rollover corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-timestamp-slh-dsa-rollover-corpus-v1');
  assert.equal(vectors.format, 'original-timestamp-slh-dsa-rollover-cases-v1');
  for (const item of [corpus.covered, ...['cas', 'tsas', 'responses', 'signers', 'delegates', 'crls', 'ocsp']
    .flatMap(k => Object.values(corpus[k]))]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
  for (const policy of Object.values(corpus.policies)) assert.equal(Object.hasOwn(policy, 'admitSlhDsa'), false);
  // All slh-dsa-sha2-256f: a CRL with one 49856-byte signature is 50036 bytes; a response with two (its own and its
  // carried delegate certificate's) is 100441 bytes.
  assert.equal(corpus.crls[`signer:${F}/${F}/revoked-after`].bytes, 50036);
  assert.equal(corpus.ocsp[`delegate:signer:${F}/${F}/${F}/revoked-after`].bytes, 100441);
});

// The cases of a corpus and its case file: the rollover corpus and its supplement.
function cases(corpus, vectors) {
  const entry = (tsa, admit) => ({tsaDer: b64(corpus.tsas[tsa].base64), issuerDer: b64(corpus.cas[corpus.tsas[tsa].ca].base64),
    policy: {...corpus.policies[tsa], ...(admit ? {admitSlhDsa: true} : {})}});

  // Profile section P4.3 with P4.1: under an SLH-DSA TSA CA key, the pinned rollover signer may hold an SLH-DSA key of
  // the eight sets, for a CRL and for an OCSP response, and a delegate it certifies may too.
  function retirement(vector) {
    const {tsaDer, issuerDer, policy} = entry(vector.tsa, vector.admit);
    const signer = vector.signer ? b64(corpus.signers[vector.signer].base64) : undefined;
    const pinned = vector.pin ? sha(b64(corpus.signers[vector.pin].base64)) : signer && sha(signer);
    const receipt = der => ({recordSha256: sha(der), sourceId: vectors.sourceId, observedAt: vectors.observedAt});
    const common = {responseDer: b64(corpus.responses[vector.tsa].base64), coveredDer: b64(corpus.covered.base64),
      tsaDer, issuerDer, timestampPolicy: policy, knownAt: vectors.knownAt};
    const source = {issuerSha256: sha(issuerDer), sourceId: vectors.sourceId};
    if (vector.ocsp) {
      const ocspDer = b64(corpus.ocsp[vector.ocsp].base64);
      return assessRawTsaRetirement({...common, ocspDer, admittedReceipt: receipt(ocspDer),
        sourcePolicy: {...source, scope: 'DIRECT_ISSUER_OCSP', ...(signer ? {ocspSignerSha256: pinned} : {})},
        ...(signer ? {ocspSignerDer: signer} : {})});
    }
    const crlDer = b64(corpus.crls[vector.crl].base64), deltaCrlDer = vector.delta ? b64(corpus.crls[vector.delta].base64) : undefined;
    return assessRawTsaRetirement({...common, crlDer, admittedReceipt: receipt(crlDer),
      ...(deltaCrlDer ? {deltaCrlDer, admittedDeltaReceipt: receipt(deltaCrlDer)} : {}),
      sourcePolicy: {...source, ...(deltaCrlDer ? {scope: 'DIRECT_ISSUER_COMPLETE_CDP', crlDistributionPoint: corpus.distributionPoint,
        deltaDistributionPoint: corpus.deltaDistributionPoint} : {scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'}),
      ...(signer ? {crlSignerSha256: pinned} : {})},
      ...(signer ? {crlSignerDer: signer} : {})});
  }
  for (const vector of vectors.cases) test(vector.id, () => {
    if (vector.format === 'archive') {
      // The entry carries no signer member, so section 6.3 has no reading under the signer's key and its response does not count.
      const r = archiveTsaStatus({admitted: [entry(vector.tsa, vector.admit)], crls: [],
        ocsps: [b64(corpus.ocsp[vector.ocsp].base64)], stamps: [{tsa: 0, lowerMicros: GEN_TIME, upperMicros: GEN_TIME + 1000000n}]});
      assert.equal(r.statuses[0].tsaStatus, vector.expected);
      return;
    }
    const {result, records} = collectClassical(() => retirement(vector));
    assert.equal(outcome(result), vector.expected);
    // ML-DSA-87 and SLH-DSA signatures only: no classical record.
    assert.deepEqual(records, []);
  });
}
cases(corpus, vectors);

const extra = load('raw-timestamp-slh-dsa-rollover-extra.json');
const extraVectors = load('raw-timestamp-slh-dsa-rollover-extra-cases.json');
test('SLH-DSA rollover supplement corpus records exact bytes', () => {
  assert.equal(extra.format, 'original-timestamp-slh-dsa-rollover-extra-corpus-v1');
  assert.equal(extraVectors.format, 'original-timestamp-slh-dsa-rollover-extra-cases-v1');
  for (const item of [extra.covered, ...['cas', 'tsas', 'responses', 'signers', 'delegates', 'crls', 'ocsp']
    .flatMap(k => Object.values(extra[k]))]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
  for (const policy of Object.values(extra.policies)) assert.equal(Object.hasOwn(policy, 'admitSlhDsa'), false);
});
cases(extra, extraVectors);

// parseOcsp and ocspSignedBy read the rollover signer's SLH-DSA key only when it is the signer passed with the admitted
// SLH-DSA CA object.
test('parseOcsp reads an SLH-DSA rollover signer only with the admitted SLH-DSA CA object', () => {
  const ca = certificate(b64(corpus.cas[S].base64)), target = certificate(b64(corpus.tsas[S].base64));
  const signerDer = b64(corpus.signers[`${S}/${S}`].base64), signer = certificate(signerDer);
  const recordDer = b64(corpus.ocsp[`signer:${S}/${S}/revoked-after`].base64);
  const read = more => code(() => parseOcsp({recordDer, target, issuer: ca, mlDsaIssuer: true, ocspSigner: signer, ...more}).status);
  assert.equal(read({slhDsaCa: ca, slhDsaSigner: signer}), 'REVOKED');
  // Without the admitted CA object (the option absent), with another object, or with another signer object: refused.
  assert.equal(read({slhDsaSigner: signer}), 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  assert.equal(read({slhDsaCa: certificate(b64(corpus.cas[S].base64)), slhDsaSigner: signer}), 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  assert.equal(read({slhDsaCa: ca, slhDsaSigner: certificate(signerDer)}), 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  assert.equal(read({slhDsaCa: ca, slhDsaSigner: signer, directMtcCa: true, mlDsaIssuer: false}), 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  // A delegate with an SLH-DSA key: read when the admitted signer issued it, not when an unrelated SLH-DSA CA did or when
  // the signer is not passed as admitted.
  const delegate = (id, more) => code(() => parseOcsp({recordDer: b64(corpus.ocsp[`delegate:${id}/revoked-after`].base64),
    target, issuer: ca, mlDsaIssuer: true, ocspSigner: signer, slhDsaCa: ca, responderDer: b64(corpus.delegates[id].base64),
    ...more}).status);
  assert.equal(delegate(`signer:${S}/${S}/${S}`, {slhDsaSigner: signer}), 'REVOKED');
  assert.equal(delegate(`signer:${S}/${S}/${S}`, {}), 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  assert.equal(delegate(`unrelated/${S}`, {slhDsaSigner: signer}), 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  assert.equal(ocspSignedBy(recordDer, signerDer, {mlDsaIssuer: true, slhDsaSigner: sha(signerDer)}), true);
  assert.equal(ocspSignedBy(recordDer, signerDer, {mlDsaIssuer: true}), false);
  // An SLH-DSA certificate whose hash is not the admitted one is not read under its key.
  assert.equal(ocspSignedBy(recordDer, signerDer,
    {mlDsaIssuer: true, slhDsaSigner: sha(b64(corpus.signers[`${S}/slh-dsa-shake-256s`].base64))}), false);
  assert.equal(ocspSignedBy(recordDer, signerDer, {mlDsaIssuer: true, slhDsaSigner: sha(signerDer), directMtcCa: true}), false);
  for (const id of ['sha2-192f-identifier', 'unused-bits'])
    assert.equal(ocspSignedBy(b64(corpus.ocsp[`signer:${S}/${S}/${id}`].base64), signerDer,
      {mlDsaIssuer: true, slhDsaSigner: sha(signerDer)}), false, id);
});
