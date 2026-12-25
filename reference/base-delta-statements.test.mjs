import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessRawMtcStatus} from './raw-status.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../${name}`, import.meta.url)));
const vectors = load('vectors/raw-base-delta-statements-cases.json'), corpus = load(vectors.corpus);
const {sourceId, times, crlDistributionPoint, deltaDistributionPoint} = corpus;
const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64'), sha = id => corpus.objects[id].sha256;
const at = minutes => times.signatureTimestamp + 60 * minutes, minutes = seconds => (seconds ?? null) === null ? null : (seconds - times.signatureTimestamp) / 60;
const EVALUATED = at(times.evaluatedMinutes), receipt = id => ({recordSha256: sha(id), sourceId, observedAt: EVALUATED});
const statusPolicy = c => ({issuerSha256: sha('ca'), sourceId, crlDistributionPoint, deltaDistributionPoint, compromiseMode: c.compromiseMode ?? 'use-invalidity-date'});

test('the base and delta corpus records exact bytes', () => {
  assert.equal(corpus.format, 'base-delta-statements-v1');
  assert.equal(vectors.format, 'base-delta-statements-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(createHash('sha256').update(d(id)).digest('hex'), item.sha256, id);
  }
});

const FIELDS = ['revocationTime', 'invalidityDate', 'holdTime', 'effectiveRevocationAt'];
for (const c of vectors.statusCases) test(c.id, () => {
  const {decision, reason, ...fields} = c.expected;
  const r = assessRawMtcStatus({kind: 'CRL', recordDer: d(c.base), deltaDer: d(c.delta), targetDer: d('target'), issuerDer: d('ca'), stateAt: EVALUATED, knownAt: EVALUATED,
    admittedReceipt: receipt(c.base), admittedDeltaReceipt: receipt(c.delta), policy: statusPolicy(c), mtcPolicy: structuredClone(corpus.mtcPolicy)});
  assert.deepEqual([r.decision, r.reasons], [decision, reason ? [reason] : []]);
  for (const field of FIELDS) assert.equal(minutes(r[field]), fields[field] ?? null, field);
  assert.equal(r.reason, fields.reasonCode ?? null);
  // Only a pair in which both list the certificate has baseStatements.
  assert.deepEqual(r.baseStatements?.map(s => [s.reason, minutes(s.revocationTime), minutes(s.invalidityDate)]), fields.baseStatements);
  assert.equal(minutes(r.releasedHold?.holdTime), fields.releasedHold ?? null);
});

// DER, and the CRLs in the documents, whose signatures do not cover them.
const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts), n = body.length, size = n < 128 ? [n] : n < 256 ? [0x81, n] : n < 65536 ? [0x82, n >> 8, n & 255] : [0x83, n >> 16, n >> 8 & 255, n & 255];
  return Buffer.concat([Buffer.from([tag, ...size]), body]);
};
const cades = crls => tlv(0x30, Buffer.from('06092a864886f70d010702', 'hex'), tlv(0xa0, tlv(0x30, d('cades-before-crls'),
  tlv(0xa1, ...crls.map(d).sort(Buffer.compare)), d('cades-signer-infos'))));
const jades = crls => {
  const jws = JSON.parse(d('jades'));
  jws.header.etsiU.push(Buffer.from(JSON.stringify({rVals: {crlVals: crls.map(id => d(id).toString('base64'))}})).toString('base64url'));
  return JSON.stringify(jws);
};
// An incremental update with a new catalog and a DSS.
const pades = crls => {
  const prefix = d('pades').toString('latin1'), previous = /startxref\n(\d+)\n%%EOF\n$/.exec(prefix)[1];
  const streams = ['target', 'ca', 'signature-tsa', 'signature-tsa-ca', ...crls].map((id, i) => [10 + i, `<</Length ${d(id).length}>>\nstream\n${d(id).toString('latin1')}\nendstream`]);
  let body = '', table = '';
  for (const [n, object] of [[1, '<</Type/Catalog/Pages 2 0 R/AcroForm<</Fields[4 0 R]/SigFlags 3>>/DSS 9 0 R>>'], [9, '<</Type/DSS/Certs[10 0 R 11 0 R 12 0 R 13 0 R]/CRLs[14 0 R 15 0 R]>>'], ...streams]) {
    table += `${n} 1\n${String(prefix.length + body.length).padStart(10, '0')} 00000 n \n`;
    body += `${n} 0 obj\n${object}\nendobj\n`;
  }
  return Buffer.from(`${prefix}${body}xref\n${table}trailer\n<</Size 16/Root 1 0 R/Prev ${previous}>>\nstartxref\n${prefix.length + body.length}\n%%EOF\n`, 'latin1');
};
const formats = {
  CADES: (input, crls) => assessCadesMtcSignature({...input, signedDataDer: cades(crls), documentDer: d('cades-document')}),
  PADES: (input, crls) => assessPadesMtcSignature({...input, pdfBytes: pades(crls)}),
  JADES: (input, crls) => assessJadesMtcSignature({...input, jwsJson: jades(crls)})
};
const DECISIONS = {CADES_LT_REVOKED: 'REJECTED', CADES_LT_CERTIFICATE_ON_HOLD: 'INDETERMINATE'};
for (const c of vectors.documentCases) test(c.id, () => {
  const {reason, status, effectiveRevocationAt} = c.expected;
  for (const [format, assess] of Object.entries(formats)) {
    const r = assess({certificateDer: d('target'), mtcPolicy: structuredClone(corpus.mtcPolicy), timestamp: {tsaDer: d('signature-tsa'), issuerDer: d('signature-tsa-ca'),
      policy: {tsaSha256: sha('signature-tsa'), issuerSha256: sha('signature-tsa-ca'), policyOid: corpus.policyOid, maxAccuracyMicros: 3600e6}},
    lt: {issuerDer: d('ca'), evaluatedAt: EVALUATED, mtcPolicy: structuredClone(corpus.mtcPolicy), statusPolicy: statusPolicy(c)}}, [c.base, c.delta]);
    assert.deepEqual([r.decision, r.reason], reason ? [DECISIONS[reason], reason] : [`${format}_LT_BOUND_CLAIMS`, null], format);
    if (!reason) assert.deepEqual(r.longTerm.statusRecords.map(s => [s.status, minutes(s.effectiveRevocationAt)]), [[status, effectiveRevocationAt]], format);
  }
});

// revocationTime, reasonCode and invalidityDate are those of the entry that decides.
for (const c of vectors.retirementCases) test(c.id, () => {
  const r = assessRawTsaRetirement({responseDer: d('response'), coveredDer: d('covered'), tsaDer: d('retirement-tsa'), issuerDer: d('retirement-tsa-ca'), crlDer: d(c.base), deltaCrlDer: d(c.delta),
    timestampPolicy: {tsaSha256: sha('retirement-tsa'), issuerSha256: sha('retirement-tsa-ca'), policyOid: corpus.policyOid, maxAccuracyMicros: 2000000}, admittedReceipt: receipt(c.base),
    admittedDeltaReceipt: receipt(c.delta), knownAt: EVALUATED, sourcePolicy: {issuerSha256: sha('retirement-tsa-ca'), sourceId, scope: 'DIRECT_ISSUER_COMPLETE_CDP', crlDistributionPoint, deltaDistributionPoint}});
  const {decision, reason, ...entry} = c.expected;
  assert.deepEqual([r.decision, r.reasons], [decision, reason === null ? [] : [reason]]);
  assert.deepEqual([minutes(r.revocationTime), r.reasonCode, minutes(r.invalidityDate)], [entry.revocationTime ?? null, entry.reasonCode ?? null, entry.invalidityDate ?? null]);
});
