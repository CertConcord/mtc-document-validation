import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {archiveTsaStatus, chainTsaStatus} from './archive-tsa-status.mjs';
import {assessRawErs} from './raw-ers.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {collectClassical} from './cert-der.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-timestamp-slh-dsa-archive.json');
const vectors = load('raw-timestamp-slh-dsa-archive-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const ISSUERS = {reissued: 'slh-dsa-sha2-192s-no-crl-sign'};
// [tsa, admit, issuer]: the TSA's evidence under its CA certificate, or the second certificate for the same key.
const evidence = ([tsa, admit, issuer]) => {
  const ca = ISSUERS[issuer] ?? corpus.tsas[tsa].ca;
  return {tsaDer: b64(corpus.tsas[tsa].base64), issuerDer: b64(corpus.cas[ca].base64),
    policy: {...structuredClone(issuer ? corpus.reissuedPolicy : corpus.policies[tsa]), ...(admit ? {admitSlhDsa: true} : {})}};
};
// Each timestamp's bounds: genTime with its one-second accuracy.
const bounds = k => {
  const at = BigInt(Date.parse(corpus.times[k]) / 1000) * 1000000n;
  return {lowerMicros: at - 1000000n, upperMicros: at + 1000000n};
};
const stampsOf = rows => rows.map(([tsa, k, position]) => ({tsa, ...bounds(k), ...(position === undefined ? {} : {position})}));
const label = s => s.tsaStatus + (s.coveredBy === undefined ? '' : '>' + s.coveredBy);
const crlsOf = v => (v.crls ?? []).map(id => b64(corpus.crls[id].base64));
const ocspsOf = v => (v.ocsps ?? []).map(id => b64(corpus.ocsp[id].base64));
const failure = r => (r.failure ? `${r.failure.code}/${r.failure.decision}` : null);

function run(vector) {
  if (vector.format === 'archive') {
    try {
      return archiveTsaStatus({admitted: vector.entries.map(evidence), stamps: stampsOf(vector.stamps),
        crls: crlsOf(vector), ocsps: ocspsOf(vector)});
    } catch (error) {
      if (!error.code) throw error;
      return {thrown: error.code};
    }
  }
  if (vector.format === 'ers') {
    return assessRawErs({evidenceDer: b64(corpus.records[vector.record].base64), objectDer: b64(corpus.covered.base64),
      timestampEvidence: [vector.entries.map(evidence)], crls: crlsOf(vector), ocsps: ocspsOf(vector)});
  }
  const [tsa, admit, k] = vector.signature;
  try {
    return chainTsaStatus({admitted: vector.archive.map(evidence), stamps: stampsOf(vector.stamps),
      signature: {...evidence([tsa, admit]), ...bounds(k)}, crls: crlsOf(vector), ocsps: ocspsOf(vector)});
  } catch (error) {
    if (!error.code) throw error;
    return {thrown: error.code};
  }
}

test('SLH-DSA archive TSA status corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-timestamp-slh-dsa-archive-corpus-v1');
  assert.equal(vectors.format, 'original-timestamp-slh-dsa-archive-cases-v1');
  for (const item of [corpus.covered, ...Object.values(corpus.cas), ...Object.values(corpus.tsas),
    ...Object.values(corpus.records), ...Object.values(corpus.delegates), ...Object.values(corpus.crls),
    ...Object.values(corpus.ocsp)]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
  // The second CA certificate carries the same key and name.
  assert.equal(corpus.cas['slh-dsa-sha2-192s-no-crl-sign'].publicKeySha256, corpus.cas['slh-dsa-sha2-192s'].publicKeySha256);
});

// The option on every policy of a merged case whose RSA TSA is admitted under a pinned issuer variant for the archive
// timestamps and under its carried issuer for the signature timestamp: an RSA issuer adds no reading, so every result
// stays (raw-pinned-links.json; pinned-links.test.mjs runs the same cases without the option).
test('merged pinned-link archive cases keep their results with the option on every policy', () => {
  const pinned = load('raw-pinned-links.json'), t = load(pinned.timestampCorpus), d = load(pinned.delegatedCorpus);
  const o = id => b64(t.objects[id].base64);
  const mlCorpus = load(d.tsas.ml.corpus);
  const lt = load('raw-cades-lt.json'), defaults = load('raw-cades-lt-cases.json').defaults, ca = b64(lt.certificates.ca.base64);
  const admit = policy => ({...structuredClone(policy), admitSlhDsa: true});
  const lta = load('raw-pinned-links-cases.json').cases.filter(v => v.format === 'lta');
  assert.ok(lta.length > 0);
  for (const vector of lta) {
    const rsaTsa = o('tsa');
    const rsaIssuer = vector.issuer === 'tsa-ca' ? o('tsa-ca') : b64(pinned.issuers[vector.issuer].base64);
    const rsa = {tsaDer: rsaTsa, issuerDer: rsaIssuer, policy: admit({issuerSha256: sha(rsaIssuer), tsaSha256: sha(rsaTsa),
      policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000})};
    const ml = {tsaDer: b64(mlCorpus.tsas[d.tsas.ml.tsa].base64), issuerDer: b64(mlCorpus.issuer.base64),
      policy: admit(mlCorpus.policies[d.tsas.ml.tsa])};
    const r = assessCadesMtcSignature({signedDataDer: b64(pinned.lta.signedData[vector.item].base64),
      documentDer: b64(lt.document.base64), certificateDer: b64(lt.certificates.target.base64), mtcPolicy: lt.mtcPolicy,
      timestamp: {tsaDer: rsaTsa, issuerDer: o('tsa-ca'), policy: admit({...rsa.policy, issuerSha256: t.objects['tsa-ca'].sha256})},
      archive: [rsa, ml], lt: {issuerDer: ca, evaluatedAt: defaults.evaluatedAt, mtcPolicy: lt.mtcPolicy,
        statusPolicy: {issuerSha256: sha(ca), sourceId: defaults.sourceId, crlDistributionPoint: lt.crlDistributionPoint,
          compromiseMode: defaults.compromiseMode}}});
    assert.equal(r.reason ?? r.decision, vector.expected, vector.id);
    if (vector.tsaStatus) assert.deepEqual(r.archiveTimestamps.map(x => x.tsaStatus), vector.tsaStatus, vector.id);
  }
});

for (const vector of vectors.cases) test(vector.id, () => {
  const {result, records} = collectClassical(() => run(vector));
  // ML-DSA-87 and SLH-DSA signatures only: no classical record.
  assert.deepEqual(records, []);
  if (vector.format === 'ers') {
    assert.equal(result.decision, vector.expected);
    assert.deepEqual(result.reasons, vector.reason ? [vector.reason] : []);
    if (vector.tsaStatus) assert.deepEqual(result.observations.map(label), vector.tsaStatus);
    return;
  }
  assert.equal(vector.expected, vector.thrown ?? vector.failure?.split('/')[0] ?? 'SUPPORTED');
  if (vector.thrown) { assert.equal(result.thrown, vector.thrown); return; }
  assert.equal(result.thrown, undefined);
  if (vector.signatureStatus) assert.equal(label(result.signatureStatus), vector.signatureStatus);
  assert.deepEqual(result.statuses.map(label), vector.statuses);
  assert.equal(failure(result), vector.failure);
});
