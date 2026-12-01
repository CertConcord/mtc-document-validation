import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawStatus, assessRawMtcStatus} from './raw-status.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {archiveTsaStatus} from './archive-tsa-status.mjs';
import {DerError} from './der.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-ca-key-usage.json');
const vectors = load('raw-ca-key-usage-cases.json');
const mtc = load(corpus.corpora.mtc), tsa = load(corpus.corpora.tsa);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64);
const sourceId = 'ca-key-usage-source';
const unix = s => Math.floor(Date.parse(s) / 1000);

test('CA key usage corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-ca-key-usage-der-v1');
  assert.equal(vectors.format, 'original-ca-key-usage-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
});

// A CA key signs a CRL at thisUpdate and an OCSP response at producedAt, inside its certificate's privateKeyUsagePeriod
// (X.509 (10/2019) section 9.2.2.5); a CA certificate of any role never carries noRevAvail (RFC 9608 section 3).
function run(item) {
  if (item.form === 'mtc') {
    const m = id => b64(mtc.objects[id].derBase64);
    return assessRawMtcStatus({kind: 'CRL', recordDer: d('mtc-crl'), targetDer: m('target'), issuerDer: d(item.issuer), stateAt: unix('2026-06-05T12:00:00Z'),
      knownAt: unix('2026-06-06T00:00:00Z'), mtcPolicy: structuredClone(mtc.mtcPolicy),
      policy: {issuerSha256: corpus.objects[item.issuer].sha256, sourceId, compromiseMode: 'revocation-time-only', crlDistributionPoint: mtc.distributionPoint},
      admittedReceipt: {recordSha256: corpus.objects['mtc-crl'].sha256, observedAt: unix('2026-06-06T00:00:00Z'), sourceId}});
  }
  if (item.form === 'tsa') {
    const tsaDer = d('tsa'), issuerDer = d(item.issuer), record = d(item.record);
    return assessRawTsaRetirement({responseDer: d('tsa-token'), coveredDer: b64(tsa.covered.base64), tsaDer, issuerDer,
      ...(item.ocsp ? {ocspDer: record} : {crlDer: record}),
      timestampPolicy: {tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), policyOid: tsa.policyOid, maxAccuracyMicros: 2000000},
      sourcePolicy: {issuerSha256: sha(issuerDer), sourceId, scope: item.ocsp ? 'DIRECT_ISSUER_OCSP' : 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
      admittedReceipt: {recordSha256: sha(record), sourceId, observedAt: tsa.genTime + 900}, knownAt: tsa.genTime + 1200});
  }
  if (item.form === 'archive') {
    const micros = s => BigInt(s) * 1000000n, at = tsa.genTime + 1000;
    try {
      const status = archiveTsaStatus({admitted: [{tsaDer: d('tsa'), issuerDer: d(item.issuer)}], crls: [d(item.record)],
        stamps: [{tsa: 0, lowerMicros: micros(at), upperMicros: micros(at + 1)}]});
      return status.failure ? {decision: status.failure.decision, reasons: [status.failure.code]} : {decision: status.statuses[0].tsaStatus, reasons: []};
    } catch (error) {
      if (!(error instanceof DerError)) throw error;
      return {decision: 'UNSUPPORTED', reasons: [error.code]};
    }
  }
  const record = d(item.record);
  return assessRawStatus({kind: item.kind, recordDer: record, targetDer: d(item.target ?? 'target'), issuerDer: d(item.issuer), stateAt: item.stateAt ?? corpus.stateAt,
    knownAt: corpus.knownAt, ...(item.crlSigner ? {crlSignerDer: d(item.crlSigner)} : {}), ...(item.ocspSigner ? {ocspSignerDer: d(item.ocspSigner)} : {}),
    ...(item.crlIssuer ? {crlIssuerDer: d(item.crlIssuer)} : {}),
    policy: {issuerSha256: corpus.objects[item.issuer].sha256, sourceId, compromiseMode: 'revocation-time-only',
      ...(item.kind === 'CRL' ? {crlDistributionPoint: item.distributionPoint ?? corpus.distributionPoint} : {}),
      ...(item.crlSigner ? {crlSignerSha256: corpus.objects[item.crlSigner].sha256} : {}),
      ...(item.ocspSigner ? {ocspSignerSha256: corpus.objects[item.ocspSigner].sha256} : {}),
      ...(item.crlIssuer ? {crlIssuerSha256: corpus.objects[item.crlIssuer].sha256} : {})},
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
