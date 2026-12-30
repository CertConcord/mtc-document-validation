import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {certificate} from './cert-der.mjs';
import {children, one, raw} from './der.mjs';
import {documentRuleResults} from './status-rules-documents-run.mjs';
import {assessRawMtcStatus} from './raw-status.mjs';
import {statusRuleResult} from './status-rules-run.mjs';
import {results as keyResults} from './tsa-key-compromise-run.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}.json`, import.meta.url)));
const documents = load('raw-status-rules-documents');
const tlv = (tag, ...parts) => {
  const value = Buffer.concat(parts), n = value.length;
  return Buffer.concat([Buffer.from(n < 128 ? [tag, n] : n < 256 ? [tag, 0x81, n] : [tag, 0x82, n >> 8, n & 255]), value]);
};

// A noRevAvail signer names no distribution point, so no CRL is in scope for it. A protected CRL does not end the reading of the
// records: a revocation or a conflict that an OCSP response shows decides first. The format fixes the order of the
// records in some of these documents, so the two orders of a row can give the same bytes.
const signer = (...records) => documentRuleResults(documents, {signer: 'noRevocation', level: 'lt', records,
  tsa: {signature: 'open', archive: 'open'}, document: 'lt', formats: ['cades', 'jades', 'pades']});
const same = value => ({cades: value, jades: value, pades: value}), OPEN = 'INDETERMINATE TARGET_NO_REVOCATION_AVAILABLE';
const ROWS = [[['good'], OPEN], [['good', 'ca-good'], OPEN], [['good', 'ca-revoked-60-short'], OPEN], [['good', 'ca-revoked-15-short'], 'REJECTED CADES_LT_REVOKED'],
  [['good', 'ca-good', 'ca-revoked-15-short'], 'REJECTED CADES_LT_STATUS_CONFLICT'], [['revoked-15-short', 'ca-good'], OPEN], [['revoked-15-short'], OPEN]];
for (const [records, expected] of ROWS) for (const order of records.length > 1 ? [records, [...records].reverse()] : [records])
  test(`noRevAvail signer: ${order.join(' + ')}`, () => assert.deepEqual(signer(...order), same(expected)));

// A CRL that a document carries only after its archive timestamp is not held back: a revocation that it lists counts, alone and
// against a good response.
const LATER = [[['good'], OPEN], [['revoked-15-short'], 'REJECTED CADES_LT_REVOKED'], [['good', 'revoked-15-short'], 'REJECTED CADES_LT_REVOKED'],
  [['ca-good', 'revoked-15-short'], 'REJECTED CADES_LT_STATUS_CONFLICT'], [['ca-revoked-15-short'], 'REJECTED CADES_LT_REVOKED']];
for (const [records, expected] of LATER) test(`noRevAvail signer, later ${records.join(' + ')}`, () => {
  const r = documentRuleResults(documents, {signer: 'noRevocation', level: 'lta', records, tsa: {signature: 'open', archive: 'open'}, document: 'lta', formats: ['cades', 'jades', 'pades']});
  assert.deepEqual(r, same(expected));
});

// Two used archive entries of one TSA, the second with a CA certificate that cannot be read: its timestamp is judged by the records
// read under the other CA certificates of that TSA, as the signature timestamp's is.
const chain = row => documentRuleResults(documents, {entry: 'chain', signature: 'open', records: ['tsa-ocsp-revoked-40'], ...row}).direct;
for (const [row, expected] of [
  [{archive: ['open', 'unreadable']}, 'REVOKED_AFTER/REVOKED/REVOKED REJECTED ARCHIVE_TSA_REVOKED stands latest 100'],
  [{archive: ['unreadable', 'open']}, 'REVOKED_AFTER/REVOKED/REVOKED REJECTED ARCHIVE_TSA_REVOKED stands latest 100'],
  [{archive: ['unreadable', 'unreadable']}, 'REVOKED_AFTER/REVOKED/REVOKED REJECTED ARCHIVE_TSA_REVOKED stands latest 100'],
  [{archive: ['open'], record: 'unreadable'}, 'REVOKED_AFTER/REVOKED REJECTED ARCHIVE_TSA_REVOKED falls latest 100'],
  [{record: 'unreadable'}, 'REVOKED_AFTER REJECTED ARCHIVE_TSA_REVOKED falls latest 100'],
  [{record: 'unreadable', records: ['tsa-ocsp-revoked-95']}, 'REVOKED_AFTER none stands latest 100'],
  [{signature: 'unreadable', record: 'unreadable'}, 'NOT_REVOKED_IN_EVIDENCE none stands latest none'],
  [{signature: 'unreadable', archive: ['unreadable'], unused: ['open']}, 'REVOKED_AFTER/REVOKED REJECTED ARCHIVE_TSA_REVOKED stands latest 100'],
  [{signature: 'unreadable', record: 'unreadable', unused: ['open']}, 'REVOKED_AFTER REJECTED ARCHIVE_TSA_REVOKED falls latest 100'],
  [{archive: ['open', 'unreadable'], records: ['tsa-ocsp-good']}, 'NOT_REVOKED_IN_EVIDENCE/NOT_REVOKED_IN_EVIDENCE/NOT_REVOKED_IN_EVIDENCE none stands latest 100']])
  test(`one TSA, a CA certificate that cannot be read: ${JSON.stringify(row)}`, () => assert.equal(chain(row), expected));

// After the end of the MTC CA certificate only a timestamp that stands shows that the status records existed before it. The first
// timestamp of an evidence record does so only while the status of its TSA is not open.
test('an evidence record whose TSA status is open bounds nothing after the end of the CA certificate', () => {
  const corpus = load('raw-tsa-compromise-evidence-record'), {validUntil} = certificate(Buffer.from(corpus.objects.ca.derBase64, 'base64'));
  const run = (id, evaluatedAt) => keyResults({...corpus, rows: corpus.rows.filter(r => r.id === id).map(r => ({...r, evaluatedAt}))})[0].actual;
  for (const [id, before, after] of [['a, record b @200', 'BOUND_CLAIMS', 'INDETERMINATE TSA_CERT_OUT_OF_BOUNDS'],
    ['a, record b @200 {crl-b-unread + crl-a-500-1}', 'INDETERMINATE CRL_CRITICAL_EXTENSION_UNSUPPORTED', 'INDETERMINATE REVOCATION_ISSUER_OUT_OF_BOUNDS']])
    assert.deepEqual([validUntil, validUntil + 10].map(at => run(id, at)), [before, after], id);
});

// A CA certificate of an archive entry of the TSA that no timestamp used: one whose notAfter has an octet above 0x7f is read and leaves
// the status open, one whose key breaks the key rules is not read, and with both faults it is not read either.
test('a CA certificate with a key fault and a time fault is not read', () => {
  const keys = load('raw-tsa-same-key'), der = (corpus, id) => Buffer.from(corpus.objects[id].derBase64, 'base64');
  const marked = Buffer.from(raw(children(children(one(der(keys, 'tsa-r'), 0x30))[0])[6])), e = marked.indexOf(Buffer.from('0203010001', 'hex'));
  marked[e + 4] = 2;
  const withKey = id => {
    const [tbs, ...rest] = children(one(der(documents, id), 0x30)), fields = children(tbs);
    return tlv(0x30, Buffer.concat([tlv(0x30, Buffer.concat(fields.map((f, i) => i === 6 ? marked : raw(f)))), ...rest.map(raw)]));
  };
  const both = withKey('tsa-ca-lateTime'), key = withKey('tsa-ca-open');
  assert.deepEqual([both, key].map(c => certificate(c)).map(c => [c.keyFault, c.timeFault ?? null]), [['rsa-key', 'DER_MALFORMED'], ['rsa-key', null]]);
  const objects = {...documents.objects, 'tsa-ca-both': {derBase64: both.toString('base64')}, 'tsa-ca-key': {derBase64: key.toString('base64')}};
  const run = unused => documentRuleResults({...documents, objects}, {entry: 'chain', signature: 'excluding', archive: ['excluding'], unused, records: ['tsa-direct-good']}).direct;
  const none = run([]);
  assert.equal(none, 'NOT_REVOKED_IN_EVIDENCE/NOT_REVOKED_IN_EVIDENCE none stands latest 100');
  for (const id of ['key', 'both', 'unreadable']) assert.equal(run([id]), none, id);
  assert.equal(run(['lateTime']), 'UNREAD_RECORD/UNREAD_RECORD INDETERMINATE DER_MALFORMED stands latest 100');
});

// The status history of a target that needs its freshest CRL: a hold is no revocation, so beside a refused good record it does not take
// the place of the missing one, also when the hold has no nextUpdate. The certificates, records and heads are made here.
test('a hold without nextUpdate beside a refused good record leaves the freshest CRL required', () => {
  const v = load('raw-status-rules'), {start: S, head: HEAD} = v.times, hex = value => Buffer.from(value, 'hex'), sha = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest();
  const key = () => { const k = generateKeyPairSync('ml-dsa-87'); return {...k, spki: k.publicKey.export({format: 'der', type: 'spki'})}; };
  const caKey = key(), logKey = key(), monitorKey = key(), signed = (tbs, k) => {
    const algorithm = tlv(0x30, hex('0609608648016503040313'));
    return [tbs, algorithm, tlv(0x03, hex('00'), sign(null, tbs, k.privateKey))];
  };
  // The issuer and the target of the corpus with another CA key, signed again.
  const again = (id, own) => {
    const fields = children(children(one(Buffer.from(v.objects[id].derBase64, 'base64'), 0x30))[0]).map(raw);
    if (own) fields[6] = caKey.spki;
    return tlv(0x30, ...signed(tlv(0x30, ...fields), caKey));
  };
  const objects = {'ordinary-issuer': again('ordinary-issuer', true), 'ordinary-freshest': again('ordinary-freshest', false)};
  const target = certificate(objects['ordinary-freshest']), caName = children(children(one(objects['ordinary-issuer'], 0x30))[0]).map(raw)[5];
  const time = seconds => tlv(0x18, Buffer.from(`${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`));
  const serial = Buffer.from(target.serial.padStart(target.serial.length + target.serial.length % 2, '0'), 'hex');
  const ocsp = (state, until) => {
    const certId = tlv(0x30, tlv(0x30, hex('0609608648016503040201')), tlv(0x04, sha(caName)), tlv(0x04, sha(caKey.spki.subarray(-2592))), tlv(0x02, serial));
    const data = tlv(0x30, tlv(0xa1, caName), time(S), tlv(0x30, tlv(0x30, certId, state, time(S), ...(until ? [tlv(0xa0, time(until))] : []))));
    return tlv(0x30, hex('0a0100'), tlv(0xa0, tlv(0x30, hex('06092b0601050507300101'), tlv(0x04, tlv(0x30, ...signed(data, caKey))))));
  };
  const HOLD = tlv(0xa1, time(S - 1800), tlv(0xa0, hex('0a0106')));
  Object.assign(objects, {hold: ocsp(HOLD), 'hold-current': ocsp(HOLD, S + 604800), good: ocsp(hex('8000'), S + 604800)});
  const record = (domain, value, k) => {
    const bytes = Buffer.from(JSON.stringify(value));
    return {rawBase64: bytes.toString('base64'), signatureBase64: sign(null, Buffer.concat([Buffer.from(domain), bytes]), k.privateKey).toString('base64')};
  };
  const {logId, monitorId} = v.publicationPolicy, spki = k => k.spki.toString('base64');
  const publicationPolicy = {...v.publicationPolicy, logPublicKeySpkiBase64: spki(logKey), monitorPublicKeySpkiBase64: spki(monitorKey)};
  const run = (...entryIds) => {
    const leaves = entryIds.map(id => sha(hex('00'), objects[id])), rootSha256 = (leaves.length === 1 ? leaves[0] : sha(hex('01'), ...leaves)).toString('hex');
    const published = record('MTC-DV-PUBLICATION-HEAD-v1\0', {version: 1, logId, treeSize: leaves.length, rootSha256, issuedAt: HEAD}, logKey);
    const monitor = record('MTC-DV-PUBLICATION-MONITOR-v1\0', {version: 1, monitorId, logId, headSha256: sha(Buffer.from(published.rawBase64, 'base64')).toString('hex'), observedAt: HEAD}, monitorKey);
    const h = {entryIds, anchor: {treeSize: 0, rootSha256: sha().toString('hex')}, proofHex: '', head: published, monitor};
    return statusRuleResult({...v, publicationPolicy, heads: {h}, objects: Object.fromEntries(Object.entries(objects).map(([id, der]) => [id, {derBase64: der.toString('base64')}]))},
      {entry: 'history', path: 'ordinary', kind: 'OCSP', target: 'ordinary-freshest', head: 'h'});
  };
  assert.equal(run('hold-current'), 'UNKNOWN[-1800,604800)');
  assert.equal(run('hold'), 'BOUNDED HISTORY_STATUS_NO_NEXT_UPDATE');
  for (const hold of ['hold', 'hold-current']) for (const order of [[hold, 'good'], ['good', hold]]) assert.equal(run(...order), 'CRL_FRESHEST_REQUIRED', order.join());
});

// The whole list of reasons of an MTC status whose target, delegated responder, both or neither lack a cosigner key, for a response with
// one revocation reason and for one with two different reasons (profile section P1.2.8).
test('the reasons of a response beside an open issuance of the target, of the delegate or of both', () => {
  const corpus = load('raw-ocsp-reason-conflict'), d = id => Buffer.from(corpus.objects[id].derBase64, 'base64'), sha = id => corpus.objects[id].sha256, at = corpus.times.evaluatedAt;
  // The policies state no key for the witness; the policy of a certificate whose issuance is open requires it.
  const policyOf = (own, open) => {
    const policy = structuredClone(corpus.mtcPolicy);
    if (open.length) delete policy.cosigners.find(c => c.role === 'witness').publicKeySpkiBase64;
    if (open.length && !open.includes(own)) policy.requiredRoles = policy.requiredRoles.filter(role => role !== 'witness');
    return policy;
  };
  const run = (record, open) => {
    const r = assessRawMtcStatus({kind: 'OCSP', recordDer: d(record), targetDer: d('target'), issuerDer: d('ca'), responderDer: d('responder'), stateAt: at, knownAt: at,
      mtcPolicy: policyOf('target', open), responderMtcPolicy: policyOf('responder', open), policy: {issuerSha256: sha('ca'), sourceId: corpus.sourceId, crlDistributionPoint: null, compromiseMode: 'use-invalidity-date'},
      admittedReceipt: {recordSha256: sha(record), observedAt: at, sourceId: corpus.sourceId}});
    return `${[r.decision, ...r.reasons].join(' ')} | ${r.issuanceOpenFor}`;
  };
  const OPEN = 'INDETERMINATE MTC_COSIGNER_KEY_UNAVAILABLE', CONFLICT = 'OCSP_REASON_CONFLICT';
  for (const [open, same, different] of [
    [[], 'REVOKED | undefined', `REJECTED ${CONFLICT} | undefined`],
    [['target'], `${OPEN} | TARGET`, `REJECTED ${CONFLICT} | undefined`],
    [['responder'], `${OPEN} | DELEGATE`, `${OPEN} ${CONFLICT} | DELEGATE`],
    [['target', 'responder'], `${OPEN} | DELEGATE`, `${OPEN} ${CONFLICT} | DELEGATE`]])
    assert.deepEqual(['4-4', '4-0'].map(reasons => run(`ocsp-delegate-signer-250-${reasons}`, open)), [same, different], open.join());
});

test('the time of a compromise that is only an upper bound stays one, whatever the order of the certificates of the key', () => {
  const corpus = load('raw-tsa-same-key'), row = corpus.rows.find(r => r.id === 'cades: s a2 b [a2 b a], crl-a-group-1 + crl-a2-500-1');
  for (const archive of [['a2', 'b', 'a'], ['a', 'b', 'a2']])
    assert.equal(keyResults({...corpus, rows: [{...row, archive}]})[0].actual, 'INDETERMINATE CRL_REVOKED_GROUP_TIME_UNKNOWN', archive.join());
});
