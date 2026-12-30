import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, X509Certificate} from 'node:crypto';
import {readFileSync} from 'node:fs';
import expectations from './record-exits-expectations.json' with {type: 'json'};
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessRawMtcStatus, assessRawStatus} from './raw-status.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../${name}`, import.meta.url)));
const vectors = load('vectors/raw-statement-order-cases.json'), corpus = load(vectors.corpus);
const {sourceId, times} = corpus, b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64), sha = id => corpus.objects[id].sha256;
const at = minutes => times.signatureTimestamp + 60 * minutes, minutes = seconds => (seconds ?? null) === null ? null : (seconds - times.signatureTimestamp) / 60;
const EVALUATED = at(times.evaluatedMinutes), modeOf = c => c.compromiseMode ?? 'use-invalidity-date';
const crlPolicy = (c, issuer = 'ca') => ({issuerSha256: sha(issuer), sourceId, crlDistributionPoint: corpus.crlDistributionPoint, compromiseMode: modeOf(c)});

test('the statement order corpus records exact bytes', () => {
  assert.equal(corpus.format, 'statement-order-v1');
  assert.equal(vectors.format, 'statement-order-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(createHash('sha256').update(d(id)).digest('hex'), item.sha256, id);
  }
});

const receipt = id => ({recordSha256: sha(id), sourceId, observedAt: EVALUATED});

// A revocation the CRL proves for the target decides beside a toBeRevoked group whose issuer cannot be compared under RFC 4518
// (profile sections P1.2.9 and P1.2.21): these cases, which the merged vectors expect to be refused by name, are read as
// revocations. The group beside the hit stays on the result (nameFormNeighbour); a document with no revocation at or before
// the signature's upper bound is still refused by name, so the cases with the hit at 60 keep their merged expectation.
const REVOKED_AT = (minute, extra = {}) => ({expected: {decision: 'REVOKED', effectiveRevocationAt: minute, revocationTime: minute, reasonCode: 1,
  invalidityDate: null, nameFormNeighbour: true, ...extra}});
const SUPERSEDED = {
  'statement-order-status-to-be-key-compromise-10-superseded-60-incomparable-issuer': REVOKED_AT(10),
  'statement-order-status-to-be-superseded-60-incomparable-issuer-key-compromise-10': REVOKED_AT(10),
  'statement-order-status-to-be-key-compromise-60-superseded-60-incomparable-issuer': REVOKED_AT(60),
  'statement-order-status-to-be-superseded-60-incomparable-issuer-key-compromise-60': REVOKED_AT(60),
  'statement-order-document-to-be-key-compromise-10-superseded-60-incomparable-issuer': {expected: {reason: 'CADES_LT_REVOKED'}},
  'statement-order-document-to-be-superseded-60-incomparable-issuer-key-compromise-10': {expected: {reason: 'CADES_LT_REVOKED'}},
  'statement-order-later-to-be-key-compromise-10-superseded-60-incomparable-issuer': {expected: {reason: 'CADES_LT_REVOKED'}},
  'statement-order-later-to-be-superseded-60-incomparable-issuer-key-compromise-10': {expected: {reason: 'CADES_LT_REVOKED'}},
  'statement-order-history-to-be-key-compromise-60-superseded-60-incomparable-issuer': {throws: undefined, facts: [['DENY', 60, null]]},
  'statement-order-history-to-be-superseded-60-incomparable-issuer-key-compromise-60': {throws: undefined, facts: [['DENY', 60, null]]}};
// A hold is no revocation that decides beside a group that cannot be read, and a hold without a date leaves the state unknown from
// the certificate's notBefore when no earlier good record is there (profile sections P1.2.9 and P2.3).
const REPLACED = expectations['raw-statement-order-cases.json'];
test('superseded expectations name cases of this file', () => {
  const ids = new Set([...vectors.statusCases, ...vectors.documentCases, ...vectors.laterCases, ...vectors.historyCases].map(v => v.id));
  for (const id of Object.keys({...SUPERSEDED, ...REPLACED})) assert.ok(ids.has(id), id);
  assert.equal(Object.keys(SUPERSEDED).length, 10);
  assert.equal(Object.keys(REPLACED).length, 23);
  assert.equal(Object.keys({...SUPERSEDED, ...REPLACED}).length, 33);
});
const current = vector => ({...vector, ...SUPERSEDED[vector.id], ...REPLACED[vector.id]});
const rows = list => list?.map(s => [s.reason, minutes(s.revocationTime), minutes(s.invalidityDate)]);
const FIELDS = ['revocationTime', 'invalidityDate', 'holdTime', 'effectiveRevocationAt'];
for (const c of vectors.statusCases.map(current)) test(c.id, () => {
  const [first, second] = c.crls, ordinary = c.target === 'ordinary', {decision, reason, ...fields} = c.expected;
  const r = (ordinary ? assessRawStatus : assessRawMtcStatus)({kind: 'CRL', recordDer: d(first), stateAt: at(c.stateAt ?? times.evaluatedMinutes), knownAt: EVALUATED,
    targetDer: d(ordinary ? 'ordinary' : 'target'), issuerDer: d(ordinary ? 'ordinary-ca' : 'ca'), admittedReceipt: receipt(first),
    policy: crlPolicy(c, ordinary ? 'ordinary-ca' : 'ca'),
    ...(ordinary ? {reasonCrlDers: [d(second)], admittedReasonReceipts: [receipt(second)]} : {mtcPolicy: structuredClone(corpus.mtcPolicy)})});
  assert.deepEqual([r.decision, r.reasons], [decision, reason ? [reason] : []]);
  if (decision === 'UNSUPPORTED') return;
  for (const field of FIELDS) assert.equal(minutes(r[field]), fields[field] ?? null, field);
  assert.equal(r.reason, fields.reasonCode ?? null);
  // A record with one statement has no list of them.
  assert.deepEqual(rows(r.statements), fields.statements);
  if (fields.crlNumber) assert.equal(Number(r.crlNumber), fields.crlNumber);
  if (fields.nameFormNeighbour !== undefined) assert.equal(r.nameFormNeighbour === true, fields.nameFormNeighbour);
});

// DER, and the CRLs in the documents: no signature of the B-LT ones covers them, and the later ones follow the archive timestamp.
const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts), n = body.length, size = n < 128 ? [n] : n < 256 ? [0x81, n] : n < 65536 ? [0x82, n >> 8, n & 255] : [0x83, n >> 16, n >> 8 & 255, n & 255];
  return Buffer.concat([Buffer.from([tag, ...size]), body]);
};
const cades = (level, crls) => tlv(0x30, Buffer.from('06092a864886f70d010702', 'hex'), tlv(0xa0, tlv(0x30, d('cades-before-crls'),
  tlv(0xa1, ...[...(level === 'lta' ? ['crl-good'] : []), ...crls].map(d).sort(Buffer.compare)), d(`cades-signer-infos-${level}`))));
const jades = (level, crls) => {
  const jws = JSON.parse(d(`jades-${level}`)), rVals = {crlVals: crls.map(id => d(id).toString('base64'))};
  if (crls.length) jws.header.etsiU.push(Buffer.from(JSON.stringify(level === 'lt' ? {rVals} : {anyValData: {rVals}})).toString('base64url'));
  return JSON.stringify(jws);
};
// An incremental update with a new catalog and DSS.
const pades = (level, crls) => {
  const lt = level === 'lt', dss = lt ? 9 : 18, prefix = d(lt ? 'pades-signed' : 'pades-lta').toString('latin1'), previous = /startxref\n(\d+)\n%%EOF\n$/.exec(prefix)[1];
  if (!crls.length) return Buffer.from(prefix, 'latin1');
  const streams = [...(lt ? ['target', 'ca', 'signature-tsa', 'signature-tsa-ca'].map((id, i) => [10 + i, id]) : []), ...crls.map((id, i) => [19 + i, id])];
  const objects = [[1, `<</Type/Catalog/Pages 2 0 R/AcroForm<</Fields[4 0 R${lt ? '' : ' 16 0 R'}]/SigFlags 3>>/DSS ${dss} 0 R>>`],
    [dss, `<</Type/DSS/Certs[10 0 R 11 0 R 12 0 R 13 0 R]/CRLs[${lt ? '' : '14 0 R '}${crls.map((id, i) => `${19 + i} 0 R`).join(' ')}]>>`],
    ...streams.map(([n, id]) => [n, `<</Length ${d(id).length}>>\nstream\n${d(id).toString('latin1')}\nendstream`])];
  let body = '', table = '';
  for (const [n, object] of objects) {
    table += `${n} 1\n${String(prefix.length + body.length).padStart(10, '0')} 00000 n \n`;
    body += `${n} 0 obj\n${object}\nendobj\n`;
  }
  return Buffer.from(`${prefix}${body}xref\n${table}trailer\n<</Size ${19 + crls.length}/Root 1 0 R/Prev ${previous}>>\nstartxref\n${prefix.length + body.length}\n%%EOF\n`, 'latin1');
};
const authority = id => ({tsaDer: d(`${id}-tsa`), issuerDer: d(`${id}-tsa-ca`),
  policy: {tsaSha256: sha(`${id}-tsa`), issuerSha256: sha(`${id}-tsa-ca`), policyOid: corpus.policyOid, maxAccuracyMicros: 3600e6}});
const formats = {
  CADES: (input, level, crls) => assessCadesMtcSignature({...input, signedDataDer: cades(level, crls), documentDer: d('cades-document')}),
  PADES: (input, level, crls) => assessPadesMtcSignature({...input, pdfBytes: pades(level, crls)}),
  JADES: (input, level, crls) => assessJadesMtcSignature({...input, jwsJson: jades(level, crls)})
};
const DECISIONS = {CADES_LT_REVOKED: 'REJECTED', CADES_LT_CERTIFICATE_ON_HOLD: 'INDETERMINATE', CRL_REVOKED_GROUP_TIME_UNKNOWN: 'INDETERMINATE', CRL_TO_BE_REVOKED_UNSUPPORTED: 'UNSUPPORTED', CRL_ISSUER_NAME_FORM_UNSUPPORTED: 'UNSUPPORTED'};
const documents = (c, level, crls) => {
  const {positive, reason, ...fields} = c.expected;
  for (const [format, assess] of Object.entries(formats)) {
    const r = assess({certificateDer: d('target'), mtcPolicy: structuredClone(corpus.mtcPolicy), timestamp: authority('signature'), ...(level === 'lta' ? {archive: authority('archive')} : {}),
      lt: {issuerDer: d('ca'), evaluatedAt: EVALUATED, mtcPolicy: structuredClone(corpus.mtcPolicy), statusPolicy: crlPolicy(c)}}, level, crls);
    assert.deepEqual([r.decision, r.reason], positive ? [`${format}_${level.toUpperCase()}_BOUND_CLAIMS`, null] :
      [DECISIONS[reason], reason], format);
    if (!positive) continue;
    const revoked = r.longTerm.statusRecords.filter(s => s.status === 'REVOKED').map(s => minutes(s.effectiveRevocationAt));
    assert.deepEqual(revoked, fields.status === 'REVOKED' ? [fields.effectiveRevocationAt] : [], format);
    // A later record is counted and not listed.
    assert.equal(r.longTerm.conflictCheckedRecords, level === 'lta' && crls.length ? 1 : undefined, format);
  }
};
for (const c of vectors.documentCases.map(current)) test(c.id, () => documents(c, 'lt', c.crls));
for (const c of vectors.laterCases.map(current)) test(c.id, () => documents(c, 'lta', c.later === 'crl-good' ? [] : [c.later]));

const {publicationPolicy, heads} = corpus.history;
const head = id => {
  const item = heads[id], signed = ({rawBase64, signatureBase64}) => ({raw: b64(rawBase64), signature: b64(signatureBase64)});
  return {entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'), head: signed(item.head), monitor: signed(item.monitor)};
};
for (const c of vectors.historyCases.map(current)) test(c.id, () => {
  const run = () => resolveStatusHistory({targetDer: d('target'), issuerDer: d('ca'), mtcPolicy: structuredClone(corpus.mtcPolicy), evaluatedAt: EVALUATED,
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'target', scope: 'issuer', kind: 'CRL', ...crlPolicy(c)}, publicationPolicy,
    premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true, publicationDeadlineSeconds: 60, headObservedAt: c.laterHead ? at(times.upperBoundMinutes) : EVALUATED},
    resolutionHead: head(c.head), ...(c.laterHead ? {laterHeads: [head(c.laterHead)]} : {})});
  if (c.throws) return assert.throws(run, {code: c.throws});
  const r = run();
  assert.equal(r.decision, 'HISTORY_FACTS_RESOLVED');
  const notBefore = Date.parse(new X509Certificate(d('target')).validFrom) / 1000;
  assert.deepEqual(r.facts.map(f => [f.decision, f.stateFrom === notBefore ? 'notBefore' : minutes(f.stateFrom), f.stateUntil === Number.MAX_SAFE_INTEGER ? null : minutes(f.stateUntil)]), c.facts);
});
