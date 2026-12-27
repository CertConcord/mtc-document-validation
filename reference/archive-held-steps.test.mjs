// The steps behind the held archive TSA form fault (profile section P1.2.19), checked on their own values, since the entries
// report every result but a standing revocation as DER_MALFORMED: a held timestamp is an open cover and never a supported one
// (archiveTsaStatus), it is not the first supported archive timestamp (chainTsaStatus), and a held evidence record's time does
// not bound the signer's status (the CAdES entry before its held outcome). Inputs are objects of the archive-held corpus.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {archiveTsaStatus, chainTsaStatus} from './archive-tsa-status.mjs';
import {assessCadesMtcSignatureHeld} from './cades-mtc.mjs';
import {assessJadesMtcSignatureHeld} from './jades-mtc.mjs';
import {assessPadesMtcSignatureHeld} from './pades-mtc.mjs';
import {assessRawErsHeld} from './raw-ers.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/raw-basic-constraints-form-archive-held.json', import.meta.url)));
const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const T = vectors.times.T;
const bounds = seconds => ({lowerMicros: BigInt(seconds - 1) * 1000000n, upperMicros: BigInt(seconds + 1) * 1000000n});
const B = {tsaDer: d('b-tsa'), issuerDer: d('b-tsa-issuer')}, A = {tsaDer: d('a-tsa-v3'), issuerDer: d('a-tsa-issuer')};

// B at T, compromised at T + 250 (crl-b-250); A at T + 200, whose upper bound alone would cover that compromise.
const coverCase = held => archiveTsaStatus({admitted: [B, A], crls: [d('crl-b-250')], ocsps: [],
  stamps: [{tsa: 0, ...bounds(T)}, {tsa: 1, ...bounds(T + 200), ...(held ? {held: true} : {})}]});

test('archiveTsaStatus: without the hold, A covers the compromise of B', () => {
  const status = coverCase(false);
  assert.deepEqual(status.statuses.map(s => s.tsaStatus), ['COMPROMISED_COVERED', 'NOT_REVOKED_IN_EVIDENCE']);
  assert.deepEqual(status.supported, [true, true]);
  assert.equal(status.failure, null);
});

test('archiveTsaStatus: a held A is an open cover, so B copies its open status and nothing is supported', () => {
  const status = coverCase(true);
  assert.deepEqual(status.statuses.map(s => s.tsaStatus), ['FORM_HELD', 'FORM_HELD']);
  assert.deepEqual(status.supported, [false, false]);
  assert.deepEqual(status.failure, {code: 'DER_MALFORMED', decision: 'INDETERMINATE', unread: true});
  assert.equal(status.newestSupported, -1);
});

test('archiveTsaStatus: a held A revoked before its timestamp is still REVOKED by its own record', () => {
  const status = archiveTsaStatus({admitted: [A], crls: [d('crl-a-before')], ocsps: [], stamps: [{tsa: 0, ...bounds(T + 200), held: true}]});
  assert.equal(status.statuses[0].tsaStatus, 'REVOKED');
  assert.deepEqual(status.failure, {code: 'ARCHIVE_TSA_REVOKED', decision: 'REJECTED'});
});

const chainCase = held => chainTsaStatus({admitted: [A], crls: [], ocsps: [],
  signature: {tsaDer: d('signature-tsa'), issuerDer: d('signature-tsa-issuer'), ...bounds(T)},
  stamps: [{tsa: 0, ...bounds(T + 200), ...(held ? {held: true} : {})}]});

test('chainTsaStatus: a held archive timestamp is not the first supported one', () => {
  const control = chainCase(false);
  assert.equal(control.firstSupportedUpperMicros, BigInt(T + 201) * 1000000n);
  assert.equal(control.newestSupported, 0);
  const status = chainCase(true);
  assert.equal(status.firstSupportedUpperMicros, null);
  assert.equal(status.newestSupported, -1);
  assert.equal(status.statuses[0].tsaStatus, 'FORM_HELD');
});

// The MTC CA certificate ends at T + 500, before the evaluation time: the signer's status needs a proven time by then, which
// only A's timestamp at T + 200 could give.
const cadesHeld = id => {
  const c = vectors.cases.find(x => x.id === id), issuerDer = d(c.inputs.ca);
  const authority = ({tsa, issuer}) => ({tsaDer: d(tsa), issuerDer: d(issuer), policy: {tsaSha256: sha256(d(tsa)),
    issuerSha256: sha256(d(issuer)), policyOid: vectors.policyOid, maxAccuracyMicros: vectors.maxAccuracyMicros}});
  const input = {certificateDer: d('target'), mtcPolicy: structuredClone(vectors.mtcPolicy), signedDataDer: d(c.inputs.document),
    documentDer: d('cades-document'), timestamp: authority({tsa: 'signature-tsa', issuer: 'signature-tsa-issuer'}),
    lt: {issuerDer, evaluatedAt: vectors.times.evaluatedAt, mtcPolicy: structuredClone(vectors.mtcPolicy),
      statusPolicy: {issuerSha256: sha256(issuerDer), sourceId: vectors.sourceId, crlDistributionPoint: vectors.crlDistributionPoint,
        compromiseMode: vectors.compromiseMode}}};
  if (c.inputs.evidence) input.evidence = authority(c.inputs.evidence);
  else input.archive = authority(c.inputs.archive[0]);
  const held = {form: null};
  return {result: assessCadesMtcSignatureHeld(input, held), held};
};

test('CAdES evidence record: a held record gives no upper bound for the signer status', () => {
  const {result, held} = cadesHeld('ah-cades-ers-v1-ca-end-500');
  assert.equal(held.form, 'DER_MALFORMED');
  assert.equal(result.decision, 'INDETERMINATE');
  assert.equal(result.reason, 'REVOCATION_ISSUER_OUT_OF_BOUNDS');
});

test('CAdES archive timestamp: a held stamp gives no upper bound for the signer status', () => {
  const {result, held} = cadesHeld('ah-cades-v1-ca-end-500');
  assert.equal(held.form, 'DER_MALFORMED');
  assert.equal(result.decision, 'INDETERMINATE');
  assert.equal(result.reason, 'REVOCATION_ISSUER_OUT_OF_BOUNDS');
  assert.throws(() => assessCadesMtcSignatureHeld({}), TypeError);
});

// Each entry marks a held stamp before its archive TSA status step. In these rows A's timestamp at T + 200 alone would cover a
// compromise at T + 250 of the signature TSA (CAdES, JAdES, PAdES) or of B (ERS). Marked, A is an open cover, so the result before
// the held outcome is open with the held code and A's status is FORM_HELD; unmarked, A would cover the compromise and the result
// would be positive. The rows use A in form ca01: with a version fault the status step's own reading of the TSA certificate already
// leaves the stamp unread (profile section P1.2.19), so only a cA that cannot be read depends on the entry's mark alone.
const authorityOf = ({tsa, issuer}) => ({tsaDer: d(tsa), issuerDer: d(issuer), policy: {tsaSha256: sha256(d(tsa)),
  issuerSha256: sha256(d(issuer)), policyOid: vectors.policyOid, maxAccuracyMicros: vectors.maxAccuracyMicros}});
const entryHeld = id => {
  const c = vectors.cases.find(x => x.id === id), held = {form: null};
  if (c.inputs.entry === 'ERS') return {held, result: assessRawErsHeld({evidenceDer: d(c.inputs.document), objectDer: d('ers-object'),
    timestampEvidence: [c.inputs.archive.map(authorityOf)], crls: c.inputs.crls.map(d)}, held)};
  const issuerDer = d('ca');
  const input = {certificateDer: d('target'), mtcPolicy: structuredClone(vectors.mtcPolicy),
    timestamp: authorityOf({tsa: 'signature-tsa', issuer: 'signature-tsa-issuer'}), archive: authorityOf(c.inputs.archive[0]),
    lt: {issuerDer, evaluatedAt: vectors.times.evaluatedAt, mtcPolicy: structuredClone(vectors.mtcPolicy),
      statusPolicy: {issuerSha256: sha256(issuerDer), sourceId: vectors.sourceId, crlDistributionPoint: vectors.crlDistributionPoint,
        compromiseMode: vectors.compromiseMode}}};
  const run = {CADES: () => assessCadesMtcSignatureHeld({...input, signedDataDer: d(c.inputs.document), documentDer: d('cades-document')}, held),
    JADES: () => assessJadesMtcSignatureHeld({...input, jwsJson: d(c.inputs.document).toString('utf8')}, held),
    PADES: () => assessPadesMtcSignatureHeld({...input, pdfBytes: d(c.inputs.document)}, held)}[c.inputs.entry];
  return {held, result: run()};
};
const MARKED = {
  'ah-cades-ca01-signature-tsa-250': r => r.archiveTimestamps[0].tsaStatus,
  'ah-jades-ca01-signature-tsa-250': r => r.archiveTimestamps[0].tokens[0].tsaStatus,
  'ah-pades-ca01-signature-tsa-250': r => r.documentTimestamps[0].tsaStatus,
  'ah-ers-ca01-b-250': r => r.observations[1].tsaStatus};
for (const [id, statusOf] of Object.entries(MARKED)) test(`${id}: the entry marks the held stamp before its status step`, () => {
  const {result, held} = entryHeld(id);
  assert.equal(held.form, 'DER_MALFORMED');
  assert.equal(result.decision, 'INDETERMINATE');
  assert.equal(result.reason ?? result.reasons[0], 'DER_MALFORMED');
  assert.equal(statusOf(result), 'FORM_HELD');
});

test('the held entry readers need a held object', () => {
  assert.throws(() => assessJadesMtcSignatureHeld({}), TypeError);
  assert.throws(() => assessPadesMtcSignatureHeld({}), TypeError);
});
