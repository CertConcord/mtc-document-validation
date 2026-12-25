import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawErs} from './raw-ers.mjs';
import {assessRawTimestamp, assessRawTimestampToken} from './raw-timestamp.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../${name}`, import.meta.url)));
const vectors = load('vectors/raw-tsa-responder-key-cases.json'), corpus = load(vectors.corpus);
const b64 = item => Buffer.from(item.base64, 'base64');

test('the TSA responder key corpus records exact bytes', () => {
  assert.equal(corpus.format, 'tsa-responder-key-corpus-v1');
  assert.equal(vectors.format, 'tsa-responder-key-cases-v1');
  for (const item of [corpus.covered, corpus.tsa, corpus.issuer, corpus.response, corpus.record, corpus.slh.tsa, corpus.slh.issuer,
    corpus.slh.response, ...Object.values(corpus.slh.certificates), corpus['tsa-b'], ...Object.values(corpus.tokens).flatMap(Object.values),
    ...['certificates', 'ocsps', 'crls'].flatMap(k => Object.values(corpus[k]))]) {
    assert.equal(b64(item).length, item.bytes);
    assert.equal(createHash('sha256').update(b64(item)).digest('hex'), item.sha256);
  }
});

// TSA retirement with an OCSP source whose responder key has several certificates (profile sections P1.2.7 and P4.3).
for (const c of vectors.cases) test(c.id, () => {
  const record = corpus.ocsps[c.ocsp], crl = c.responderCrl ? corpus.crls[c.responderCrl] : null, part = c.slh ? corpus.slh : corpus;
  const keys = c.keysValue ?? c.responderKeyCertificates?.map(id => b64(part.certificates[id]));
  const run = () => assessRawTsaRetirement({tsaDer: b64(part.tsa), issuerDer: b64(part.issuer), responseDer: b64(part.response),
    coveredDer: b64(corpus.covered), ocspDer: b64(record), ...(crl ? {responderCrlDer: b64(crl)} : {}),
    ...(keys !== undefined ? {responderKeyCertificates: keys} : {}),
    timestampPolicy: {tsaSha256: part.tsa.sha256, issuerSha256: part.issuer.sha256, policyOid: corpus.policyOid, maxAccuracyMicros: 2000000,
      ...(c.slh ? {admitSlhDsa: true} : {})},
    sourcePolicy: {issuerSha256: part.issuer.sha256, sourceId: vectors.sourceId, scope: 'DIRECT_ISSUER_OCSP',
      ...(crl ? {responderCrlSha256: crl.sha256, responderCrlDistributionPoint: c.uri === 'other' ? 'https://status.example.test/other.crl'
        : corpus.responderCrlDistributionPoint} : {})},
    admittedReceipt: {recordSha256: record.sha256, sourceId: vectors.sourceId, observedAt: corpus.times.receipt}, knownAt: corpus.times.known});
  if (c.throws) return assert.throws(run, {code: c.throws});
  const r = run();
  assert.deepEqual([r.decision, r.reasons[0] ?? null], [c.expected.decision, c.expected.reason]);
});

// Archive TSA status of an evidence record: it goes by the certificate in use, and a listing of another certificate of the key changes
// nothing (profile section P1.2.7). A rule by the key here would drop the statement that the TSA is revoked.
const timestampPolicy = {tsaSha256: corpus.tsa.sha256, issuerSha256: corpus.issuer.sha256, policyOid: corpus.policyOid, maxAccuracyMicros: 2000000};
for (const c of vectors.archiveCases) test(c.id, () => {
  const r = assessRawErs({evidenceDer: b64(corpus.record), objectDer: b64(corpus.covered),
    timestampEvidence: [[{tsaDer: b64(corpus.tsa), issuerDer: b64(corpus.issuer), policy: timestampPolicy}]],
    crls: c.crls.map(id => b64(corpus.crls[id])), ocsps: c.ocsps.map(id => b64(corpus.ocsps[id]))});
  assert.deepEqual([r.decision, r.reasons[0] ?? null], [c.expected.decision, c.expected.reason]);
});
// The certificate a token carries and its SignerInfo are not under the TSA signature; the signed certificate identifier is, and the
// relying party fixes the TSA certificate. A token moved to the other certificate of the TSA key, with that certificate admitted, and
// a token without an identifier are refused at every entry that reads a token.
for (const [id, tsaId, code] of [['swapped', 'tsa-b', 'TIMESTAMP_ESS_CERT_MISMATCH'], ['no-ess', 'tsa', 'TIMESTAMP_ESS_MISSING']]) {
  const {token: tokenItem, response: responseItem, record: recordItem} = corpus.tokens[id];
  const token = b64(tokenItem), response = b64(responseItem), tsaDer = b64(corpus[tsaId]), issuerDer = b64(corpus.issuer), covered = b64(corpus.covered);
  const policy = {...timestampPolicy, tsaSha256: corpus[tsaId].sha256}, record = corpus.ocsps.a, crl = corpus.crls.clean;
  const entries = {
    token: () => assessRawTimestampToken({tokenDer: token, coveredDer: covered, tsaDer, issuerDer, policy}),
    response: () => assessRawTimestamp({responseDer: response, coveredDer: covered, tsaDer, issuerDer, policy}),
    ers: () => assessRawErs({evidenceDer: b64(recordItem), objectDer: covered,
      timestampEvidence: [[{tsaDer, issuerDer, policy}]]}),
    retirement: () => assessRawTsaRetirement({tsaDer, issuerDer, responseDer: response, coveredDer: covered, ocspDer: b64(record), responderCrlDer: b64(crl),
      timestampPolicy: policy, sourcePolicy: {issuerSha256: corpus.issuer.sha256, sourceId: vectors.sourceId, scope: 'DIRECT_ISSUER_OCSP',
        responderCrlSha256: crl.sha256, responderCrlDistributionPoint: corpus.responderCrlDistributionPoint},
      admittedReceipt: {recordSha256: record.sha256, sourceId: vectors.sourceId, observedAt: corpus.times.receipt}, knownAt: corpus.times.known})};
  for (const [entry, run] of Object.entries(entries)) test(`tsa-responder-key-token-${id}-${entry}`, () => {
    const r = run();
    assert.deepEqual([r.decision, r.reasons[0]], ['REJECTED', code]);
  });
}