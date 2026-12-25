import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawErs} from './raw-ers.mjs';
import {assessRawMtcStatus, assessRawStatus} from './raw-status.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../${name}`, import.meta.url)));
const vectors = load('vectors/raw-tsa-several-revocations-cases.json'), corpus = load(vectors.corpus);
const {sourceId, times} = corpus, DAY = 86400;
const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64'), sha = id => corpus.objects[id].sha256;
const receipt = (id, observedAt) => ({recordSha256: sha(id), sourceId, observedAt});
const timestampPolicy = id => ({tsaSha256: sha(`tsa-${id}`), issuerSha256: sha('issuer'), policyOid: corpus.policyOid, maxAccuracyMicros: 2000000});

test('the corpus of several revocations records exact bytes', () => {
  assert.equal(corpus.format, 'tsa-several-revocations-v1');
  assert.equal(vectors.format, 'tsa-several-revocations-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(createHash('sha256').update(d(id)).digest('hex'), item.sha256, id);
  }
});

const forms = {
  retirement({crl, delta, tsa: id = delta ? 'd' : 'm'}) {
    return assessRawTsaRetirement({responseDer: d(`response-${id}`), coveredDer: d('covered'), tsaDer: d(`tsa-${id}`), issuerDer: d('issuer'), crlDer: d(`crl-${crl}`),
      timestampPolicy: timestampPolicy(id), admittedReceipt: receipt(`crl-${crl}`, times.crl + 120), knownAt: times.crl + 9 * DAY,
      sourcePolicy: {issuerSha256: sha('issuer'), sourceId, scope: id === 'd' ? 'DIRECT_ISSUER_COMPLETE_CDP' : 'DIRECT_ISSUER_COMPLETE_NO_CDP',
        ...(id === 'd' ? {crlDistributionPoint: corpus.crlDistributionPoint} : {}), ...(delta ? {deltaDistributionPoint: corpus.deltaDistributionPoint} : {})},
      ...(delta ? {deltaCrlDer: d(`crl-${delta}`), admittedDeltaReceipt: receipt(`crl-${delta}`, times.crl + 120)} : {})});
  },
  archive({crl}) {
    return assessRawErs({evidenceDer: d('evidence-record'), objectDer: d('covered'), crls: [crl].flat().map(id => d(`crl-${id}`)),
      timestampEvidence: [[{tsaDer: d('tsa-m'), issuerDer: d('issuer'), policy: timestampPolicy('m')}]]});
  },
  'no-rev-avail'({path, responderCrl}) {
    const mtc = path === 'mtc', record = `${path}-ocsp`, crl = `${path}-responder-crl-${responderCrl}`;
    return (mtc ? assessRawMtcStatus : assessRawStatus)({kind: 'OCSP', recordDer: d(record), targetDer: d(`${path}-target`), issuerDer: d(`${path}-issuer`),
      responderDer: d(`${path}-responder`), responderCrlDer: d(crl), ...(mtc ? {mtcPolicy: structuredClone(corpus.mtcPolicy)} : {}),
      stateAt: times.crl + 60, knownAt: times.crl + DAY, admittedReceipt: receipt(record, times.crl + 7200),
      policy: {issuerSha256: sha(`${path}-issuer`), sourceId, compromiseMode: 'use-invalidity-date', responderCrlSha256: sha(crl),
        responderCrlDistributionPoint: corpus.responderCrlDistributionPoint}});
  }
};

// revocationTime and reasonCode are those of the statement that decides.
for (const c of vectors.cases) test(c.id, () => {
  const r = forms[c.form](c), {decision, reason, ...statement} = c.expected;
  assert.deepEqual([r.decision, r.reasons], [decision, reason === null ? [] : [reason]]);
  for (const [field, value] of Object.entries(statement)) assert.equal(r[field], value, field);
});

// Two complete CRLs about one TSA are two calls.
test('TSA retirement takes one complete CRL', () => {
  const crls = ['crl-complete-earlier-key-compromise', 'crl-complete-later-superseded'].map(d);
  for (const crlDer of [crls, crls.toReversed()]) assert.throws(() => assessRawTsaRetirement({responseDer: d('response-m'), coveredDer: d('covered'), tsaDer: d('tsa-m'),
    issuerDer: d('issuer'), crlDer, timestampPolicy: timestampPolicy('m'), knownAt: times.crl + 9 * DAY,
    sourcePolicy: {issuerSha256: sha('issuer'), sourceId, scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'}}), {code: 'TSA_RETIREMENT_INPUT'});
});
