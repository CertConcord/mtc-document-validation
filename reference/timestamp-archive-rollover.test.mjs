import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {archiveTsaStatus, chainTsaStatus, readings} from './archive-tsa-status.mjs';
import {certificate} from './cert-der.mjs';
import {DerError} from './der.mjs';
import {assessRawErs} from './raw-ers.mjs';
import {archiveAuthorities} from './raw-timestamp.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import expectations from './record-exits-expectations.json' with {type: 'json'};
const accepted = expectations['raw-timestamp-archive-rollover-cases.json'];

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-timestamp-archive-rollover.json');
const vectors = load('raw-timestamp-archive-rollover-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const der = (kind, id) => b64(corpus[kind][id].base64);

test('archive rollover corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-timestamp-archive-rollover-corpus-v1');
  assert.equal(vectors.format, 'original-timestamp-archive-rollover-cases-v1');
  for (const item of ['cas', 'tsas', 'signers', 'delegates', 'crls', 'ocsp'].flatMap(k => Object.values(corpus[k]))) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
});

// An entry as the formats pass it: the TSA, its issuer and policy, and the signer certificate it carries, pinned by the
// hash of the certificate pin names.
const entry = e => {
  const tsaDer = der('tsas', e.tsa), issuerDer = der('cas', corpus.tsas[e.tsa].ca);
  const field = e.crlSigner ? 'crl' : e.ocspSigner ? 'ocsp' : null;
  return {tsaDer, issuerDer, policy: {issuerSha256: sha(issuerDer), tsaSha256: sha(tsaDer),
    policyOid: '1.3.6.1.4.1.55555.3161.29', maxAccuracyMicros: 2000000, ...(e.admit ? {admitSlhDsa: true} : {}),
    ...(field && e.pin ? {[`${field}SignerSha256`]: corpus.signers[e.pin].sha256} : {})},
    ...(field ? {[`${field}SignerDer`]: der('signers', e[`${field}Signer`])} : {})};
};
// Every stamp lies after the revocation of 2026-12-05.
const at = BigInt(Date.UTC(2026, 11, 10)) * 1000n;
const stamp = tsa => ({tsa, lowerMicros: at, upperMicros: at + 1000000n});
const failure = r => (r.failure ? `/${r.failure.code}` : '');
const ers = load('raw-ers-tsa-status.json'), mlCorpus = load(ers.timestampCorpora.ml), rsaCorpus = load(ers.timestampCorpora.rsa);
const rsaTsa = b64(rsaCorpus.objects.tsa.base64), rsaIssuer = b64(rsaCorpus.objects['tsa-ca'].base64);
const rsaEntry = {tsaDer: rsaTsa, issuerDer: rsaIssuer, policy: {issuerSha256: sha(rsaIssuer), tsaSha256: sha(rsaTsa),
  policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};

// Merged CAdES, PAdES and JAdES documents of the TSA rotation corpus, signature timestamp RSA, archive timestamp ML-DSA,
// evaluated as reference/archive-tsa-rotation.test.mjs evaluates them; the ML-DSA archive entry may carry a signer.
const rotation = load('raw-archive-tsa-rotation.json'), rotationCases = load('raw-archive-tsa-rotation-cases.json');
const rotationRsa = load(rotation.tsas.rsa.corpus);
const rotationTsa = b64(rotationRsa.objects[rotation.tsas.rsa.tsa].base64);
const rotationIssuer = b64(rotationRsa.objects[rotation.tsas.rsa.issuer].base64);
const rsaTimestamp = {tsaDer: rotationTsa, issuerDer: rotationIssuer, policy: {issuerSha256: sha(rotationIssuer),
  tsaSha256: sha(rotationTsa), policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};
const mlArchive = {tsaDer: b64(mlCorpus.tsas['ml-dsa-87'].base64), issuerDer: b64(mlCorpus.issuer.base64),
  policy: mlCorpus.policies['ml-dsa-87']};
const ltInput = (base, defaults) => {
  const ca = b64(base.certificates.ca.base64);
  return {issuerDer: ca, evaluatedAt: defaults.evaluatedAt, mtcPolicy: base.mtcPolicy,
    statusPolicy: {issuerSha256: sha(ca), sourceId: defaults.sourceId, crlDistributionPoint: base.crlDistributionPoint,
      compromiseMode: defaults.compromiseMode}};
};
const cadesLt = load(rotation.cades.baseSignedData.corpus), pades = load(rotation.pades.basePdf.corpus);
const jadesItems = load(rotationCases.jadesCorpus).jades, jades = load(jadesItems.baseJws.corpus);
const merged = {
  cades: archive => assessCadesMtcSignature({signedDataDer: b64(rotation.cades.signedData['lta-rsa-then-mldsa'].base64),
    documentDer: b64(cadesLt.document.base64), certificateDer: b64(cadesLt.certificates.target.base64), mtcPolicy: cadesLt.mtcPolicy,
    timestamp: rsaTimestamp, lt: ltInput(cadesLt, load('raw-cades-lt-cases.json').defaults), archive}),
  pades: archive => assessPadesMtcSignature({pdfBytes: b64(rotation.pades.pdf['pades-rsa-then-mldsa'].base64),
    certificateDer: b64(pades.certificates.target.base64), mtcPolicy: pades.mtcPolicy, timestamp: rsaTimestamp,
    lt: ltInput(pades, load('raw-pades-cases.json').defaults), archive}),
  jades: archive => assessJadesMtcSignature({jwsJson: jadesItems.jws['jades-arctst-sha512-after-sha256'].json,
    certificateDer: b64(jades.certificates.target.base64), mtcPolicy: jades.mtcPolicy, timestamp: rsaTimestamp,
    lt: ltInput(jades, load('raw-jades-cases.json').defaults), archive})
};

function run(vector) {
  const crls = vector.crls.map(id => der('crls', id)), ocsps = vector.ocsps.map(id => der('ocsp', id));
  if (vector.mode === 'merged') {
    const signerDer = der('signers', vector.signer), evaluate = merged[vector.format];
    const plain = evaluate([rsaTimestamp, mlArchive]);
    const result = evaluate([rsaTimestamp, {...mlArchive, crlSignerDer: signerDer, unreadMember: 'kept',
      policy: {...mlArchive.policy, crlSignerSha256: corpus.signers[vector.pin].sha256}}]);
    if (vector.expected === 'UNCHANGED') { assert.deepEqual(result, plain); return 'UNCHANGED'; }
    return `${result.decision}/${result.reason}`;
  }
  if (vector.mode === 'ers') {
    const signerDer = der('signers', vector.signer);
    const ml = {tsaDer: b64(mlCorpus.tsas['ml-dsa-87'].base64), issuerDer: b64(mlCorpus.issuer.base64),
      policy: {...mlCorpus.policies['ml-dsa-87'], ...(vector.pin ? {crlSignerSha256: sha(signerDer)} : {})}, crlSignerDer: signerDer};
    const r = assessRawErs({evidenceDer: b64(ers.records[vector.record].base64), objectDer: b64(ers.object.base64),
      timestampEvidence: [[rsaEntry], [ml]], crls, ocsps});
    return `${r.decision}/${r.reasons[0] ?? r.observations.map(o => o.tsaStatus).join(',')}`;
  }
  try {
    // CAdES, JAdES and PAdES pass their archive entries through archiveAuthorities and the signature timestamp entry as
    // {...timestamp} with its bounds; their records come only from the document.
    const admitted = vector.mode === 'format' ? archiveAuthorities(vector.entries.map(entry)) : vector.entries.map(entry);
    if (vector.mode === 'chain' || vector.mode === 'format') {
      const r = chainTsaStatus({admitted, crls, ocsps, stamps: vector.stamps.map(stamp),
        signature: {...entry(vector.signature), lowerMicros: at, upperMicros: at + 1000000n}});
      return `sig:${r.signatureStatus.tsaStatus};${r.statuses.map(s => s.tsaStatus).join(',')}${failure(r)}`;
    }
    const r = archiveTsaStatus({admitted, crls, ocsps, stamps: admitted.map((_, k) => stamp(k))});
    return r.statuses.map(s => s.tsaStatus).join(',') + failure(r);
  } catch (error) {
    if (error instanceof DerError) return `THROWS/${error.code}`;
    throw error;
  }
}
for (const vector of vectors.cases) test(vector.id, () => assert.equal(run(vector), accepted[vector.id] ?? vector.expected));

// Section 6.3: the signer readings follow every present reading of the entry.
test('a signer reading follows the present readings', () => {
  const kinds = list => list.map(v => (v.signer ? 'signer' : v.slhDsaCa ? 'slh-dsa-ca' : 'ca'));
  const view = e => { const a = entry(e); return readings(a, certificate(a.issuerDer)); };
  assert.deepEqual(kinds(view({tsa: 'tA', crlSigner: 'A/new', pin: 'A/new'})), ['ca', 'signer']);
  assert.deepEqual(kinds(view({tsa: 'tS', crlSigner: 'S/slh-dsa', pin: 'S/slh-dsa', admit: true})), ['ca', 'slh-dsa-ca', 'signer']);
  assert.deepEqual(kinds(view({tsa: 'tA'})), ['ca']);
  // A signer member without its pin is refused, not skipped.
  assert.throws(() => view({tsa: 'tA', crlSigner: 'A/new', pin: null}), {code: 'CRL_SIGNER_NOT_ADMITTED'});
});
