import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {archiveTsaStatus, chainTsaStatus} from './archive-tsa-status.mjs';
import {certificate, collectClassical} from './cert-der.mjs';
import {parseOcsp} from './ocsp-der.mjs';
import expectations from './record-exits-expectations.json' with {type: 'json'};
const accepted = expectations['raw-timestamp-slh-dsa-delegate-cases.json'];

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-timestamp-slh-dsa-delegate.json');
const vectors = load('raw-timestamp-slh-dsa-delegate-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const ocspOf = id => b64(corpus.ocsp[id].base64);
const outcome = r => (r.reasons.length ? `${r.decision}/${r.reasons[0]}` : r.decision);
const code = fn => { try { return String(fn()); } catch (error) { return error.code ?? error.message; } };
const GEN_TIME = 1796083200n * 1000000n;
const S = 'slh-dsa-sha2-192s', F = 'slh-dsa-sha2-256f';

test('SLH-DSA delegate corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-timestamp-slh-dsa-delegate-corpus-v1');
  assert.equal(vectors.format, 'original-timestamp-slh-dsa-delegate-cases-v1');
  for (const item of [corpus.covered, ...['cas', 'tsas', 'responses', 'signers', 'delegates', 'ocsp']
    .flatMap(k => Object.values(corpus[k]))]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
  for (const policy of Object.values(corpus.policies)) assert.equal(Object.hasOwn(policy, 'admitSlhDsa'), false);
  // CA, delegate and response all slh-dsa-sha2-256f: the response and its carried certificate each hold a 49856-byte
  // signature, 100390 bytes in all.
  assert.equal(corpus.ocsp[`${F}/${F}/revoked-after`].bytes, 100390);
});

const bounds = {lowerMicros: GEN_TIME, upperMicros: GEN_TIME + 1000000n};
// The cases of a corpus and its case file: the delegate corpus and its supplement.
function cases(corpus, vectors) {
  const ocspOf = id => b64(corpus.ocsp[id].base64);
  const entry = (tsa, admit) => ({tsaDer: b64(corpus.tsas[tsa].base64), issuerDer: b64(corpus.cas[corpus.tsas[tsa].ca].base64),
    policy: {...corpus.policies[tsa], ...(admit ? {admitSlhDsa: true} : {})}});

  // Profile section P4.3, OCSP source, with P4.1: a delegate the admitted SLH-DSA TSA CA certificate itself issued may sign
  // with an SLH-DSA key of the eight sets.
  function retirement(vector) {
    const {tsaDer, issuerDer, policy} = entry(vector.tsa, vector.admit);
    const ocspDer = ocspOf(vector.ocsp);
    const signer = vector.signer ? b64(corpus.signers[vector.signer].base64) : undefined;
    return assessRawTsaRetirement({responseDer: b64(corpus.responses[vector.tsa].base64), coveredDer: b64(corpus.covered.base64),
      tsaDer, issuerDer, ocspDer, timestampPolicy: policy,
      sourcePolicy: {issuerSha256: sha(issuerDer), sourceId: vectors.sourceId, scope: 'DIRECT_ISSUER_OCSP',
        ...(signer ? {ocspSignerSha256: sha(signer)} : {})},
      admittedReceipt: {recordSha256: sha(ocspDer), sourceId: vectors.sourceId, observedAt: vectors.observedAt},
      ...(signer ? {ocspSignerDer: signer} : {}), knownAt: vectors.knownAt});
  }
  for (const vector of vectors.cases) test(vector.id, () => {
    if (vector.format === 'archive') {
      // Section 6.3: the TSA's one accepted entry carries the option or not.
      const r = archiveTsaStatus({admitted: [entry(vector.tsa, vector.admit)], crls: [], ocsps: [ocspOf(vector.ocsp)],
        stamps: [{tsa: 0, ...bounds}]});
      assert.equal(r.failure ? `${r.statuses[0].tsaStatus}/${r.failure.code}` : r.statuses[0].tsaStatus, accepted[vector.id] ?? vector.expected);
      return;
    }
    if (vector.format === 'chain') {
      // Sections 6.2 and 6.3: the signature timestamp's entry omits the option; the archive entry of the same TSA has it
      // and counts only when an archive timestamp used it.
      const archive = Array.from({length: vector.archiveStamps}, () => ({tsa: 0, ...bounds}));
      const r = chainTsaStatus({admitted: [entry(vector.tsa, vector.archiveAdmit)], stamps: archive,
        signature: {...entry(vector.tsa, vector.signatureAdmit), ...bounds}, crls: [], ocsps: [ocspOf(vector.ocsp)]});
      assert.equal([r.signatureStatus.tsaStatus, r.statuses.map(x => x.tsaStatus).join(','), r.failure?.code ?? '-'].join(';'),
        vector.expected);
      return;
    }
    const {result, records} = collectClassical(() => retirement(vector));
    assert.equal(outcome(result), vector.expected);
    // ML-DSA-87 and SLH-DSA signatures only: no classical record.
    assert.deepEqual(records, []);
  });
}
cases(corpus, vectors);

const extra = load('raw-timestamp-slh-dsa-delegate-extra.json');
const extraVectors = load('raw-timestamp-slh-dsa-delegate-extra-cases.json');
test('SLH-DSA delegate supplement corpus records exact bytes', () => {
  assert.equal(extra.format, 'original-timestamp-slh-dsa-delegate-extra-corpus-v1');
  assert.equal(extraVectors.format, 'original-timestamp-slh-dsa-delegate-extra-cases-v1');
  for (const item of [extra.covered, ...['cas', 'tsas', 'responses', 'delegates', 'ocsp'].flatMap(k => Object.values(extra[k]))]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
  for (const policy of Object.values(extra.policies)) assert.equal(Object.hasOwn(policy, 'admitSlhDsa'), false);
});
cases(extra, extraVectors);

// parseOcsp gives an SLH-DSA delegate key only under the admitted SLH-DSA CA object that issued it.
test('parseOcsp reads an SLH-DSA delegate only under the admitted SLH-DSA CA object', () => {
  const ca = certificate(b64(corpus.cas[S].base64)), target = certificate(b64(corpus.tsas[S].base64));
  const delegate = b64(corpus.delegates[`${S}/${S}`].base64);
  const notCarried = ocspOf(`${S}/${S}/not-carried`);
  const read = more => code(() => parseOcsp({recordDer: notCarried, target, issuer: ca, mlDsaIssuer: true,
    responderDer: delegate, ...more}).status);
  assert.equal(read({slhDsaCa: ca}), 'REVOKED');
  // Without it, for another object of the same certificate, or on the direct MTC CA path, the delegate key is not read.
  assert.equal(read({}), 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  assert.equal(read({slhDsaCa: certificate(b64(corpus.cas[S].base64))}), 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  assert.equal(read({slhDsaCa: ca, directMtcCa: true, mlDsaIssuer: false}), 'OCSP_RESPONDER_CERT_UNSUPPORTED');
  // An ML-DSA-87 CA passed as the admitted object gives no SLH-DSA delegate key.
  const ml = certificate(b64(corpus.cas['ml-dsa-87'].base64)), mlTarget = certificate(b64(corpus.tsas['ml-dsa-87'].base64));
  assert.equal(code(() => parseOcsp({recordDer: ocspOf(`ml-dsa-87/${S}/revoked-after`), target: mlTarget, issuer: ml,
    mlDsaIssuer: true, responderDer: b64(corpus.delegates[`ml-dsa-87/${S}`].base64), slhDsaCa: ml}).status),
  'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
});
