import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawStatus, assessRawMtcStatus} from './raw-status.mjs';
import {assessRawTimestampToken} from './raw-timestamp.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-private-key-usage.json');
const vectors = load('raw-private-key-usage-cases.json');
const signerVectors = load('raw-signer-key-usage-cases.json');
const tsa = load(corpus.corpora.tsa), mtc = load(corpus.corpora.mtc);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64);
const sourceId = 'private-key-usage-source';

test('privateKeyUsagePeriod corpora record exact bytes', () => {
  assert.equal(corpus.format, 'original-private-key-usage-der-v1');
  assert.equal(vectors.format, 'original-private-key-usage-cases-v1');
  assert.equal(signerVectors.format, 'original-signer-key-usage-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
  for (const [format, name] of Object.entries(signerVectors.corpora)) {
    const c = load(name);
    assert.equal(c.format, format === 'jades-archive' ? 'original-archive-key-usage-jades-corpus-v1' : `original-signer-key-usage-${format}-corpus-v1`);
    for (const s of Object.values(c.scenarios)) {
      for (const item of Object.values({...s.certificates, ...(s.signedData ?? {}), ...(s.pdf ?? {}), ...(s.records ?? {})}))
        if (item.sha256) assert.equal(sha(b64(item.base64)), item.sha256);
      for (const item of Object.values(s.jws ?? {})) assert.equal(sha(Buffer.from(item.json, 'utf8')), item.sha256);
    }
  }
});

// privateKeyUsagePeriod (X.509 (10/2019) section 9.2.2.5): a TSA signs at genTime and a delegated responder at producedAt,
// each inside its period; a critical copy keeps the critical-extension refusal.
function run(item) {
  if (item.form === 'tsa') {
    const tsaDer = d(item.tsa), issuerDer = d('tsa-issuer');
    return assessRawTimestampToken({tokenDer: d(`token-${item.tsa}`), coveredDer: b64(tsa.covered.base64), tsaDer, issuerDer,
      policy: {tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), policyOid: tsa.policyOid, maxAccuracyMicros: 2000000}});
  }
  if (item.form === 'mtc-responder') {
    const m = id => b64(mtc.objects[id].derBase64), record = d(`ocsp-by-${item.responder}`);
    return assessRawMtcStatus({kind: 'OCSP', recordDer: record, targetDer: m('target-long'), issuerDer: m('ca'), responderDer: d(item.responder),
      stateAt: Date.parse('2026-06-05T12:00:00Z') / 1000, knownAt: Date.parse('2026-06-06T00:00:00Z') / 1000, mtcPolicy: structuredClone(mtc.mtcPolicy),
      policy: {issuerSha256: mtc.objects.ca.sha256, sourceId, compromiseMode: 'revocation-time-only'},
      admittedReceipt: {recordSha256: sha(record), observedAt: Date.parse('2026-06-06T00:00:00Z') / 1000, sourceId}});
  }
  const record = item.form === 'unknown' ? d('ocsp-unknown-critical-freshest') : d(`ocsp-by-${item.responder}`);
  return assessRawStatus({kind: 'OCSP', recordDer: record, targetDer: d(item.form === 'unknown' ? 'target-critical-freshest' : 'target-plain'),
    issuerDer: d('ca'), ...(item.responder ? {responderDer: d(item.responder)} : {}), stateAt: corpus.stateAt, knownAt: corpus.knownAt,
    policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, compromiseMode: 'revocation-time-only'},
    admittedReceipt: {recordSha256: sha(record), observedAt: corpus.knownAt, sourceId}});
}
for (const vector of vectors.cases) test(vector.id, () => {
  const result = run(vector);
  if (vector.reason === undefined) {
    assert.equal(result.status ?? result.decision, vector.expected);
    assert.deepEqual(result.reasons, []);
  } else {
    assert.equal(result.decision, vector.expected);
    assert.equal(result.reasons[0], vector.reason);
  }
});

// The signer's period is reported in each container's result and decides nothing; the caller compares notAfter with the
// signing time's proven upper bound, as for the certificate's validity. An arcTst outside its TSA's period is rejected.
function signature(vector) {
  const c = load(signerVectors.corpora[vector.format]), s = c.scenarios[vector.scenario];
  const tsaCorpus = load(c.timestampPolicy.corpus);
  const tsaDer = b64(tsaCorpus.objects[c.timestampPolicy.tsa].base64), tsaCa = b64(tsaCorpus.objects[c.timestampPolicy.issuer].base64);
  const ca = b64(s.certificates.ca.base64), target = b64(s.certificates.target.base64);
  const policyOf = der => ({issuerSha256: sha(tsaCa), tsaSha256: sha(der), policyOid: c.timestampPolicy.policyOid,
    maxAccuracyMicros: c.timestampPolicy.maxAccuracyMicros});
  const timestamp = {tsaDer, issuerDer: tsaCa, policy: policyOf(tsaDer)};
  const lt = {issuerDer: ca, evaluatedAt: s.timestampBounds.upper + 3600, mtcPolicy: s.mtcPolicy,
    statusPolicy: {issuerSha256: sha(ca), sourceId: 'wrapper-source', crlDistributionPoint: s.crlDistributionPoint, compromiseMode: 'revocation-time-only'}};
  const common = {certificateDer: target, mtcPolicy: s.mtcPolicy, timestamp, lt};
  if (vector.format === 'cades')
    return assessCadesMtcSignature({...common, signedDataDer: b64(s.signedData[vector.item].base64), documentDer: b64(s.document.base64)});
  if (vector.format === 'pades') return assessPadesMtcSignature({...common, pdfBytes: b64(s.pdf[vector.item].base64)});
  const archiveDer = s.certificates.archiveTsa && b64(s.certificates.archiveTsa.base64);
  return assessJadesMtcSignature({...common, jwsJson: s.jws[vector.item].json,
    ...(archiveDer ? {archive: {tsaDer: archiveDer, issuerDer: tsaCa, policy: policyOf(archiveDer)}} : {})});
}
for (const vector of signerVectors.cases) test(vector.id, () => {
  const result = signature(vector);
  assert.equal(result.decision, vector.expected);
  assert.equal(result.reason ?? null, vector.reason ?? null);
  if (vector.period) assert.deepEqual(result.signerPrivateKeyUsagePeriod, vector.period);
});
