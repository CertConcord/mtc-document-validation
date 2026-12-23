import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawTimestamp, assessRawTimestampToken} from './raw-timestamp.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-ess-issuer-serial.json');
const vectors = load('raw-ess-issuer-serial-cases.json');
const t = load(corpus.timestampCorpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const o = id => b64(t.objects[id].base64);
const policy = legacy => ({tsaSha256: t.objects.tsa.sha256, issuerSha256: t.objects['tsa-ca'].sha256,
  policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000,
  ...(legacy ? {legacyEssCertId: true} : {})});

test('ESS issuerSerial corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-ess-issuer-serial-corpus-v1');
  assert.equal(vectors.format, 'original-ess-issuer-serial-cases-v1');
  for (const item of [...Object.values(corpus.tokens), ...Object.values(corpus.responses), ...Object.values(corpus.signedData)]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
});

function run(vector) {
  if (vector.format === 'token') {
    const r = assessRawTimestampToken({tokenDer: b64(corpus.tokens[vector.item].base64), coveredDer: o('document'),
      tsaDer: o('tsa'), issuerDer: o('tsa-ca'), policy: policy(vector.legacy)});
    return r.reasons?.[0] ?? r.decision;
  }
  if (vector.format === 'response') {
    const r = assessRawTimestamp({responseDer: b64(corpus.responses[vector.response].base64), requestDer: o('request'),
      coveredDer: o('document'), tsaDer: o('tsa'), issuerDer: o('tsa-ca'), policy: policy()});
    return r.reasons[0] ?? r.decision;
  }
  if (vector.format === 'retirement') {
    // Section 4.3 over the cessation CRL used by the legacy ESS observation.
    const retirement = load('raw-tsa-retirement.json');
    const crlDer = b64(retirement.crls.cessation.derBase64);
    const r = assessRawTsaRetirement({responseDer: b64(corpus.responses[vector.response].base64), requestDer: o('request'),
      coveredDer: o('document'), tsaDer: o('tsa'), issuerDer: o('tsa-ca'), crlDer, timestampPolicy: policy(),
      sourcePolicy: {issuerSha256: t.objects['tsa-ca'].sha256, sourceId: retirement.sourceId, scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
      admittedReceipt: {recordSha256: sha(crlDer), sourceId: retirement.sourceId, observedAt: retirement.observedAt},
      knownAt: retirement.knownAt});
    return r.reasons[0] ?? r.decision;
  }
  const status = load(corpus.statusCorpus), rel = load(status.relative.corpus), cert = status.certificates.ed25519;
  const r = assessCadesMtcSignature({signedDataDer: b64(corpus.signedData[vector.item].base64),
    documentDer: b64(status.document.base64), certificateDer: b64(cert.certificate.base64),
    relative: {policy: structuredClone(status.policies.base), landmarkPublication: b64(rel.publication.base64),
      checkpointSignatures: cert.checkpoints.map(c => ({idHex: c.idHex, message: b64(c.message), signature: b64(c.signature)})),
      subtreeConsistencyProof: Buffer.alloc(0)},
    timestamp: {tsaDer: o('tsa'), issuerDer: o('tsa-ca'), policy: policy()}});
  return r.reason ?? r.decision;
}

for (const vector of vectors.cases) test(vector.id, () => {
  let code;
  try { code = run(vector); } catch (error) { if (!error.code) throw error; code = error.code; }
  assert.equal(code, vector.expected);
});
