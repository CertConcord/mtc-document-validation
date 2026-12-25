import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {archiveTsaStatus} from './archive-tsa-status.mjs';
import {certificate} from './cert-der.mjs';
import {parseCrl} from './crl-der.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const vectors = load('raw-evaluation-time-cases.json');
const corpora = Object.fromEntries([vectors.corpus, 'vectors/raw-evaluation-time-tsa-ocsp.json']
  .map(file => [file, load(file.replace('vectors/', ''))]));
const b64 = item => Buffer.from(item.base64 ?? item, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const label = r => (r.reason ? `${r.decision}/${r.reason}` : r.decision);

const authority = (corpus, id) => {
  const {tsa, issuer} = corpus.tsas[id];
  return {tsaDer: b64(tsa), issuerDer: b64(issuer),
    policy: {tsaSha256: tsa.sha256, issuerSha256: issuer.sha256, policyOid: corpus.policyOid, maxAccuracyMicros: 2000000}};
};
const assess = (corpus, format, id, after) => {
  const bytes = b64(corpus.documents[format][id]), {ca, target} = corpus.certificates, evaluatedAt = corpus.times.signatureTimestamp + after;
  const input = {certificateDer: b64(target), mtcPolicy: corpus.mtcPolicy, timestamp: authority(corpus, 'signature'),
    lt: {issuerDer: b64(ca), evaluatedAt, mtcPolicy: corpus.mtcPolicy, statusPolicy: {issuerSha256: ca.sha256, sourceId: vectors.sourceId,
      crlDistributionPoint: corpus.crlDistributionPoint, compromiseMode: vectors.compromiseMode}}};
  const archive = authority(corpus, 'archive');
  if (format === 'pades') return assessPadesMtcSignature({...input, archive, pdfBytes: bytes});
  if (format === 'jades') return assessJadesMtcSignature({...input, archive, jwsJson: bytes.toString('utf8')});
  // An evidence record over a B-LT signature has no archive timestamp to admit.
  const onLt = id === 'none' || id.startsWith('crypto-infos-');
  return assessCadesMtcSignature({...input, signedDataDer: bytes, documentDer: b64(corpus.document),
    ...(format === 'cades' ? {archive} : onLt ? {evidence: archive} : {archive, evidence: archive})});
};

// The renewed PAdES and JAdES documents of a merged corpus, with a second archive timestamp made after the evaluation time of
// their merged cases. The inputs are those of the merged cases except the evaluation time.
const assessRenewed = (file, format, evaluatedAt) => {
  const fixture = load(file.replace('vectors/', '')), source = load('coherent-relative-cross-format-retirement.json');
  const base = load(source.baseCorpus), tsa = load(base.timestampCorpus).objects;
  const originals = {...source.sharedOriginals, ...source.formats[format].originals}, of = id => b64(originals[id]);
  const timestamp = {tsaDer: of('timestamp-tsa'), issuerDer: of('timestamp-issuer'),
    policy: {tsaSha256: tsa.tsa.sha256, issuerSha256: tsa['tsa-ca'].sha256, ...base.timestampPolicy}};
  const {sourceId, observedAt} = base.status, issuerDer = of('mtc-superior');
  const document = b64(fixture.formats[format].newOriginals['renewed-document']);
  const input = {certificateDer: of('mtc-certificate'), relative: {policy: base.ldpPolicy, ldpResponseBytes: of('ldp-response')},
    timestamp, archive: timestamp,
    lt: {issuerDer, evaluatedAt, statusPolicy: {issuerSha256: sha(issuerDer), sourceId, compromiseMode: 'use-invalidity-date'},
      statusReceipts: Object.fromEntries(['good', 'direct', 'directRevoked'].map(id => base.records[id].sha256)
        .map(recordSha256 => [recordSha256, {recordSha256, observedAt, sourceId}])),
      responderDer: of('ocsp-responder-certificate'),
      responderRelative: {policy: base.source.responderPolicy, landmarkPublication: of('landmark-publication'),
        referenceCheckpoint: {treeSize: base.source.reference.treeSize, rootHash: Buffer.from(base.source.reference.rootHashHex, 'hex')},
        checkpointSignatures: base.source.responderSignatures.map(r => ({idHex: r.idHex, message: b64(r.message), signature: b64(r.signature)})),
        subtreeConsistencyProof: of('responder-subtree-consistency-proof')}}};
  const result = format === 'pades' ? assessPadesMtcSignature({...input, pdfBytes: document})
    : assessJadesMtcSignature({...input, jwsJson: document.toString('utf8')});
  const stamps = result.documentTimestamps ?? result.archiveTimestamps;
  assert.equal(stamps?.length, 2, label(result));
  assert.ok(stamps[0].genTime < fixture.claimedTimes.firstAcceptance);
  assert.equal(stamps[1].genTime, fixture.claimedTimes.newTimestamp);
  return result;
};

// Two documents of the archive TSA OCSP time corpus, with the inputs of its cases except the evaluation time.
const assessIgnored = (file, item, evaluatedAt) => {
  const merged = load(file.replace('vectors/', '')), rsa = load(merged.tsas.rsa.corpus), ml = load(merged.tsas.ml.corpus);
  const base = load(merged.cades.baseSignedData.corpus), {defaults} = load('raw-cades-lt-cases.json');
  const tsaDer = b64(rsa.objects[merged.tsas.rsa.tsa]), issuerDer = b64(rsa.objects[merged.tsas.rsa.issuer]), ca = b64(base.certificates.ca);
  const timestamp = {tsaDer, issuerDer, policy: {issuerSha256: sha(issuerDer), tsaSha256: sha(tsaDer),
    policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};
  return assessCadesMtcSignature({signedDataDer: b64(merged.cades.signedData[item]), documentDer: b64(base.document),
    certificateDer: b64(base.certificates.target), mtcPolicy: base.mtcPolicy, timestamp,
    archive: [timestamp, {tsaDer: b64(ml.tsas[merged.tsas.ml.tsa]), issuerDer: b64(ml.issuer), policy: ml.policies[merged.tsas.ml.tsa]}],
    lt: {issuerDer: ca, evaluatedAt, mtcPolicy: base.mtcPolicy, statusPolicy: {issuerSha256: sha(ca), sourceId: defaults.sourceId,
      crlDistributionPoint: base.crlDistributionPoint, compromiseMode: defaults.compromiseMode}}});
};

// A JAdES document of the LDP status corpus, with the inputs of its cases except the evaluation time. With open, both policies
// list a second mirror without a key and only the responder's checkpoint carries its cosignature.
const assessDelegate = (file, item, open, evaluatedAt) => {
  const merged = load(file.replace('vectors/', '')), tsa = load(merged.timestampCorpus).objects, {source, status} = merged;
  const issuerDer = b64(merged.certificates.issuer);
  const relative = {policy: structuredClone(merged.ldpPolicy), ldpResponseBytes: b64(merged.responses.valid)};
  const responderRelative = {policy: structuredClone(source.responderPolicy), landmarkPublication: b64(source.landmarkPublication),
    referenceCheckpoint: {treeSize: source.reference.treeSize, rootHash: Buffer.from(source.reference.rootHashHex, 'hex')},
    checkpointSignatures: source.responderSignatures.map(r => ({idHex: r.idHex, message: b64(r.message), signature: b64(r.signature)})),
    subtreeConsistencyProof: Buffer.from(source.responderConsistencyHex, 'hex')};
  if (open) {
    for (const policy of [relative.policy, responderRelative.policy]) policy.cosigners.push({idHex: '0105', role: 'mirror'});
    const row = responderRelative.checkpointSignatures[1], name = Buffer.from('oid/1.3.6.1.4.1.1.3');
    assert.equal(row.idHex, '0103');
    row.idHex = '0105';
    row.message[row.message.indexOf(name) + name.length - 1] = 0x35;
  }
  return assessJadesMtcSignature({certificateDer: b64(merged.certificates.target), relative, jwsJson: merged.jws[item].json,
    timestamp: {tsaDer: b64(tsa.tsa), issuerDer: b64(tsa['tsa-ca']), policy: {tsaSha256: tsa.tsa.sha256,
      issuerSha256: tsa['tsa-ca'].sha256, ...merged.timestampPolicy}},
    lt: {issuerDer, evaluatedAt, statusPolicy: {issuerSha256: sha(issuerDer), sourceId: status.sourceId, compromiseMode: 'use-invalidity-date'},
      statusReceipts: {[status.recordSha256]: {recordSha256: status.recordSha256, observedAt: status.observedAt, sourceId: status.sourceId}},
      responderDer: b64(merged.certificates.responder), responderRelative}});
};

// A CRL that lists a revocation after its own issue is ignored, its time included. Its bytes are in a merged document.
test('a CRL about an archive TSA that cannot be assessed has its issue time', () => {
  const merged = load('raw-archive-tsa-status.json'), {objects} = load(merged.tsas.rsa.corpus);
  const admitted = [{tsaDer: b64(objects[merged.tsas.rsa.tsa]), issuerDer: b64(objects[merged.tsas.rsa.issuer])}];
  const crlOf = id => {
    const document = b64(merged.cades.signedData[id]);
    const found = [...document.keys()].filter(at => document[at] === 0x30 && document[at + 1] === 0x82)
      .map(at => document.subarray(at, at + 4 + document.readUInt16BE(at + 2))).filter(der => {
        try { return parseCrl({recordDer: der, target: certificate(admitted[0].tsaDer), issuer: certificate(admitted[0].issuerDer),
          allowNoDistributionPoint: true, ignoreTargetDistributionPoint: true, negativeEvidence: true}); } catch { return false; }
      });
    assert.equal(found.length, 1, id);
    return Buffer.from(found[0]);
  };
  const latest = id => archiveTsaStatus({stamps: [], admitted, crls: [crlOf(id)]}).latestRecordAt;
  assert.equal(latest('lta-rsa-revocation-after-crl-issue'), 1795984827);
  assert.ok(Number.isSafeInteger(latest('lta-rsa-revoked-after-every-timestamp')));
});

test('evaluation time corpora record exact bytes', () => {
  assert.equal(vectors.format, 'original-evaluation-time-cases-v1');
  for (const corpus of Object.values(corpora)) {
    assert.equal(corpus.format, 'original-evaluation-time-corpus-v1');
    for (const item of [corpus.document, ...Object.values(corpus.certificates), ...Object.values(corpus.tsas).flatMap(Object.values),
      ...Object.values(corpus.documents).flatMap(Object.values)]) {
      assert.equal(b64(item).length, item.bytes);
      assert.equal(sha(b64(item)), item.sha256);
    }
  }
});

for (const vector of vectors.cases) test(vector.id, () => {
  const result = vector.renewed ? assessRenewed(vector.renewed, vector.format, vector.evaluatedAt)
    : vector.format === 'cades' && vector.merged ? assessIgnored(vector.merged, vector.item, vector.evaluatedAt)
    : vector.merged ? assessDelegate(vector.merged, vector.item, vector.openDelegate, vector.evaluatedAt)
    : assess(corpora[vector.corpus ?? vectors.corpus], vector.format, vector.document, vector.after);
  assert.equal(label(result), vector.expected);
});
