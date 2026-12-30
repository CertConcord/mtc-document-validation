import test from 'node:test';
import assert from 'node:assert/strict';
import {ECDH, createHash, createPublicKey, generateKeyPairSync} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {archiveTsaStatus, chainTsaStatus} from './archive-tsa-status.mjs';
import {assessCadesMtcSignatureHeld} from './cades-mtc.mjs';
import {certificate, publicKeyIdentity} from './cert-der.mjs';
import {children, one, raw} from './der.mjs';
import {assessRawErs} from './raw-ers.mjs';
import {assessRawTimestampToken} from './raw-timestamp.mjs';
import {entryResults, results} from './tsa-key-compromise-run.mjs';
import recordExitExpectations from './record-exits-expectations.json' with {type: 'json'};

const tlv = (tag, ...parts) => {
  const value = Buffer.concat(parts), n = value.length;
  return Buffer.concat([Buffer.from(n < 128 ? [tag, n] : [tag, 0x82, n >> 8, n & 255]), value]);
};

// Revoked TSA certificates in the archive TSA status step (profile section P6.3): a revocation without a reason is a compromise
// (RFC 3161 section 4 point 1), and a compromise is one of the key, so it counts for every certificate of it. Every row is a complete CAdES, JAdES or PAdES B-LTA document or an evidence record.
const CORPORA = [['raw-tsa-revocation-reason', 108], ['raw-tsa-same-key', 163], ['raw-ocsp-reason-conflict', 416],
  ['raw-tsa-compromise-evidence-record', 81], ['raw-tsa-one-key-certificates', 47]];
for (const [name, count] of CORPORA) {
  const corpus = JSON.parse(readFileSync(new URL(`../vectors/${name}.json`, import.meta.url)));
  test(`${name}: the corpus records exact bytes`, () => {
    assert.equal(corpus.format, `${name.slice(4)}-v1`);
    for (const [id, item] of Object.entries(corpus.objects)) {
      const bytes = Buffer.from(item.derBase64, 'base64');
      assert.equal(bytes.length, item.bytes, id);
      assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
    }
    assert.equal(corpus.rows.length, count);
    assert.equal(new Set(corpus.rows.map(r => r.id)).size, count);
  });
  const actual = new Map(results(corpus).map(r => [r.id, r.actual]));
  for (const r of corpus.rows) test(`${name}: ${r.id}`, () => assert.equal(actual.get(r.id), recordExitExpectations[name + '.json']?.[r.id] ?? r.expected));
}

// The other entries that read an OCSP response (profile sections P1.2 and P4.3), on the same responses.
{
  const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-ocsp-reason-conflict.json', import.meta.url)));
  assert.equal(corpus.entries.length, 213);
  const actual = new Map(entryResults(corpus).map(r => [r.id, r.actual]));
  assert.equal(actual.size, 213);
  for (const r of corpus.entries) test(`raw-ocsp-reason-conflict: ${r.id}`, () => assert.equal(actual.get(r.id), r.expected));
}

// A2 stands too, but only B, made with another key, is named as the cover of A and of A2.
test('the reported cover is a timestamp made with another key', () => {
  const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-tsa-same-key.json', import.meta.url)));
  const rows = corpus.rows.filter(r => r.id.endsWith(': a a2 b, crl-a-500-1'));
  assert.equal(rows.length, 4);
  for (const {id, result} of results({...corpus, rows}, true)) {
    const stamps = result.archiveTimestamps?.flatMap(s => s.tokens ?? s) ?? result.documentTimestamps ?? result.observations;
    const shown = [...(result.timestamp ? [result.timestamp] : []), ...stamps].map(s => [s.tsaStatus, s.coveredBy ?? null]);
    const b = result.timestamp ? 1 : 2;
    assert.deepEqual(shown, [['COMPROMISED_COVERED', b], ['COMPROMISED_COVERED', b], ['NOT_REVOKED_IN_EVIDENCE', null]], id);
  }
});

// The archive timestamp of A2 at T + 300 is compromised through A at T + 250: the existence time falls back to that of B at T + 200.
test('the statuses and the existence time of a document are those of the check of all timestamps', () => {
  const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-tsa-same-key.json', import.meta.url)));
  const rows = corpus.rows.filter(r => / s b a2 \[b a2 a\], crl-a-250-none$/.test(r.id)), {T} = corpus.times;
  assert.deepEqual(rows.map(r => r.format), ['cades', 'jades', 'pades']);
  for (const {id, result} of results({...corpus, rows}, true)) {
    const stamps = result.archiveTimestamps?.flatMap(s => s.tokens ?? s) ?? result.documentTimestamps;
    assert.deepEqual([result.timestamp, ...stamps].map(s => s.tsaStatus), ['NOT_REVOKED_IN_EVIDENCE', 'NOT_REVOKED_IN_EVIDENCE', 'COMPROMISED'], id);
    assert.equal(result.existenceAtMicros, String(BigInt(T + 201) * 1000000n), id);
  }
});

// RevocationValues of cryptoInfos (RFC 4998 section 4.1): crlVals [0] and ocspVals [1], each at most once and with one SEQUENCE.
test('an evidence record with a further member, none, or a repeated field in its revocation values is refused', () => {
  const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-tsa-same-key.json', import.meta.url)));
  const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64'), sha = id => corpus.objects[id].sha256;
  const authority = id => ({tsaDer: d(`tsa-${id}`), issuerDer: d(`tsa-ca-${id}`), policy: {tsaSha256: sha(`tsa-${id}`), issuerSha256: sha(`tsa-ca-${id}`),
    policyOid: corpus.policyOid, maxAccuracyMicros: corpus.maxAccuracyMicros}});
  const [version, algorithms, sequence] = children(one(d('ers-s_a_a2'), 0x30)).map(n => Buffer.from(raw(n)));
  const TYPE = Buffer.from('060b2a864886f70d0109100218', 'hex');
  const run = (...fields) => {
    const infos = tlv(0xa0, tlv(0x30, TYPE, tlv(0x31, tlv(0x30, ...fields))));
    const r = assessRawErs({evidenceDer: tlv(0x30, version, algorithms, infos, sequence), objectDer: d('ers-object'),
      timestampEvidence: [[authority('a'), authority('a2')]], crls: [], ocsps: []});
    return `${r.decision} ${r.reasons?.[0] ?? r.reason}`;
  };
  const list = tlv(0x30, d('crl-a-500-1')), empty = tlv(0x30), REFUSED = 'REJECTED ERS_RECORD_STRUCTURE';
  assert.equal(run(tlv(0xa0, list)), 'REJECTED ARCHIVE_TSA_KEY_COMPROMISE');
  assert.equal(run(tlv(0xa0, empty), tlv(0xa1, empty)), 'BOUND_CLAIMS undefined');
  for (const tag of [0xa0, 0xa1]) {
    assert.equal(run(tlv(tag, empty, list)), REFUSED);
    assert.equal(run(tlv(tag, empty, empty)), REFUSED);
    assert.equal(run(tlv(tag)), REFUSED);
    assert.equal(run(tlv(tag, empty), tlv(tag, empty)), REFUSED);
  }
  assert.equal(run(tlv(0xa0, empty), tlv(0xa1, empty), tlv(0xa0, list)), REFUSED);
  // ocspVals before crlVals: the members of a SEQUENCE have their order.
  assert.equal(run(tlv(0xa1, empty), tlv(0xa0, list)), REFUSED);
  assert.equal(run(tlv(0xa1, empty), tlv(0xa0, empty)), REFUSED);
  // One member that is no SEQUENCE is a fault of the DER, and another field is not supported.
  for (const tag of [0xa0, 0xa1]) for (const member of [tlv(0x05), tlv(0x02, Buffer.from([1])), tlv(0x31)])
    assert.equal(run(tlv(tag, member)), 'REJECTED DER_MALFORMED');
  assert.equal(run(tlv(0xa2, empty)), 'UNSUPPORTED ERS_CRYPTO_INFOS_UNSUPPORTED');
});

// A token whose SignedData holds crls is refused for its form, so no record can be carried there.
test('a token with crls in its SignedData is refused', () => {
  const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-tsa-same-key.json', import.meta.url)));
  const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64'), sha = id => corpus.objects[id].sha256;
  // An evidence record of one TSA: version, digest algorithms, and one chain of ArchiveTimeStamps; the first token covers the object.
  const chain = children(children(one(d('ers-s_a_a2'), 0x30))[2])[0], token = Buffer.from(raw(children(children(chain)[0]).at(-1)));
  const run = tokenDer => assessRawTimestampToken({tokenDer, coveredDer: d('ers-object'), tsaDer: d('tsa-a'), issuerDer: d('tsa-ca-a'),
    policy: {tsaSha256: sha('tsa-a'), issuerSha256: sha('tsa-ca-a'), policyOid: corpus.policyOid, maxAccuracyMicros: corpus.maxAccuracyMicros}});
  assert.equal(run(token).decision, 'SIGNED_CLAIM');
  const [type, wrapped] = children(one(token, 0x30)), fields = children(children(wrapped)[0]).map(n => Buffer.from(raw(n)));
  fields.splice(3, 0, tlv(0xa1, d('crl-a-500-1')));
  const refused = run(tlv(0x30, Buffer.from(raw(type)), tlv(0xa0, tlv(0x30, ...fields))));
  assert.deepEqual([refused.decision, refused.reasons], ['UNSUPPORTED', ['TIMESTAMP_CMS_CRL_UNSUPPORTED']]);
});

// What covers what in the check, with two keys: A is compromised at T + 500. The CAdES entry admits one TSA for all evidence records,
// so two TSAs in the parallel values or attributes of a document are shown here only.
test('a cover is a later position or a later stamp of the same value, and never a parallel value', () => {
  const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-tsa-same-key.json', import.meta.url)));
  const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64'), {T} = corpus.times, micros = s => BigInt(T + s) * 1000000n;
  const admitted = ['a', 'b'].map(id => ({tsaDer: d(`tsa-${id}`), issuerDer: d(`tsa-ca-${id}`)}));
  const stamp = (tsa, at, position, value) => ({tsa, lowerMicros: micros(at - 1), upperMicros: micros(at + 1), position, ...(value === undefined ? {} : {value})});
  const run = stamps => {
    const r = archiveTsaStatus({admitted, crls: [d('crl-a-500-1')], ocsps: [], stamps});
    return [r.failure && `${r.failure.decision} ${r.failure.code}`, r.statuses.map(s => s.tsaStatus)];
  };
  const STANDS = 'NOT_REVOKED_IN_EVIDENCE', LAST = 'INDETERMINATE ARCHIVE_TSA_COMPROMISED', KEY = 'REJECTED ARCHIVE_TSA_KEY_COMPROMISE';
  // Parallel values of one attribute, the other key first or second.
  assert.deepEqual(run([stamp(0, 200, 1, 0), stamp(1, 210, 1, 1)]), [LAST, ['COMPROMISED', STANDS]]);
  assert.deepEqual(run([stamp(1, 190, 1, 0), stamp(0, 200, 1, 1)]), [LAST, [STANDS, 'COMPROMISED']]);
  // A later stamp of the same value, and not an earlier one.
  assert.deepEqual(run([stamp(0, 200, 1, 0), stamp(1, 210, 1, 0)]), [null, ['COMPROMISED_COVERED', STANDS]]);
  assert.deepEqual(run([stamp(1, 190, 1, 0), stamp(0, 200, 1, 0)]), [LAST, [STANDS, 'COMPROMISED']]);
  assert.deepEqual(run([stamp(0, 200, 1, 0), stamp(1, 600, 1, 0)]), [KEY, ['COMPROMISED', STANDS]]);
  // A later attribute, by either of its values, also over a parallel value with the other key.
  assert.deepEqual(run([stamp(0, 200, 1, 0), stamp(1, 210, 2, 0)]), [null, ['COMPROMISED_COVERED', STANDS]]);
  assert.deepEqual(run([stamp(0, 200, 1, 0), stamp(1, 205, 1, 1), stamp(1, 600, 2, 0), stamp(1, 210, 2, 1)]),
    [null, ['COMPROMISED_COVERED', STANDS, STANDS, STANDS]]);
  assert.deepEqual(run([stamp(0, 200, 1, 0), stamp(1, 205, 1, 1), stamp(1, 600, 2, 0)]), [KEY, ['COMPROMISED', STANDS, STANDS]]);
  // Parallel tokens of one JAdES arcTst carry no value and never cover each other.
  assert.deepEqual(run([stamp(0, 200, 1), stamp(1, 210, 1)]), [LAST, ['COMPROMISED', STANDS]]);
});

test('an open evidence record gives no existence time, and one with a held form fault is an open cover', () => {
  const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-tsa-compromise-evidence-record.json', import.meta.url)));
  const run = (id, entry) => results({...corpus, rows: corpus.rows.filter(r => r.id === id)}, true, {recordEntry: entry})[0].result;
  const open = run('s a, record b @350, crls crl-b-500-1');
  assert.deepEqual([open.decision, open.reason], ['INDETERMINATE', 'ARCHIVE_TSA_COMPROMISED']);
  assert.deepEqual(Object.keys(open).sort(), ['decision', 'reason', 'signedDataSha256']);
  // The record of B covers the archive timestamp: position 1, after the one archive timestamp.
  assert.deepEqual(run('s a, record b @350, crls crl-a-500-1').archiveTimestamps.map(s => [s.tsaStatus, s.coveredBy]), [['COMPROMISED_COVERED', 1]]);
  // So does a record that is open and would be the cover of a compromise.
  const cover = run('s a, record b @350 {crl-b-unread}, crls crl-a-500-1');
  assert.deepEqual([cover.decision, cover.reason], ['INDETERMINATE', 'CRL_CRITICAL_EXTENSION_UNSUPPORTED']);
  assert.deepEqual(Object.keys(cover).sort(), ['decision', 'reason', 'signedDataSha256']);
  // Without an archive timestamp the first attribute is position 0.
  assert.deepEqual([run('a, record b @200 {crl-a-500-1}').timestamp].map(s => [s.tsaStatus, s.coveredBy]), [['COMPROMISED_COVERED', 0]]);
  // The compromise of A at T + 500 is open under the record of f at T + 350, where a standing one would cover it.
  const held = {form: null}, form = run('s a, record f @350, crls crl-a-500-1', input => assessCadesMtcSignatureHeld(input, held));
  assert.equal(held.form, 'DER_MALFORMED');
  assert.deepEqual([form.decision, form.reason], ['INDETERMINATE', 'DER_MALFORMED']);
  assert.equal(Object.hasOwn(form, 'existenceAtMicros'), false);
});

test('the result beside an open timestamp is whole only when every timestamp of the evidence records stands', () => {
  const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-tsa-one-key-certificates.json', import.meta.url))), {T} = corpus.times;
  const rows = corpus.rows.filter(r => /^s a, record b .*, crls crl-(a-100-6|b-500-4)$/.test(r.id)), [hold, ...open] = results({...corpus, rows}, true);
  assert.equal(open.length, 4);
  for (const {id, result} of open) assert.deepEqual(Object.keys(result).sort(), ['decision', 'reason', 'signedDataSha256'], id);
  assert.deepEqual(hold.result.archiveTimestamps.map(s => s.tsaStatus), ['HELD']);
  assert.equal(hold.result.evidenceRecords.length, 1);
  assert.equal(hold.result.existenceAtMicros, String(BigInt(T + 351) * 1000000n));
});

test('chainTsaStatus: the first and the newest standing position are those of archive timestamps', () => {
  const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-tsa-same-key.json', import.meta.url)));
  const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64'), {T} = corpus.times, micros = s => BigInt(T + s) * 1000000n;
  const entry = id => ({tsaDer: d(`tsa-${id}`), issuerDer: d(`tsa-ca-${id}`)}), at = s => ({lowerMicros: micros(s - 1), upperMicros: micros(s + 1)});
  const run = (...times) => chainTsaStatus({admitted: [entry('b'), entry('a')], stamps: times.map(([tsa, s]) => ({tsa, ...at(s)})), crls: [d('crl-a-100-6')],
    signature: {...entry('s'), ...at(0)}, record: {entry: entry('b'), stamps: [{...at(400), attribute: 0, value: 0}]}});
  // A is on hold; the evidence record of B stands.
  for (const [times, newest, first] of [[[[1, 200]], -1, null], [[[0, 200], [1, 300]], 0, micros(201)], [[[0, 200], [0, 300]], 1, micros(201)],
    [[[1, 200], [0, 300]], 1, micros(301)]]) {
    const r = run(...times);
    assert.deepEqual([r.newestSupported, r.firstSupportedUpperMicros, r.recordStands], [newest, first, true]);
  }
});

test('chainTsaStatus: a later attribute covers an earlier one, and one TSA certificate under two CA certificates is one key', () => {
  const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-tsa-same-key.json', import.meta.url)));
  const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64'), {T} = corpus.times, micros = s => BigInt(T + s) * 1000000n;
  const entry = id => ({tsaDer: d(`tsa-${id}`), issuerDer: d(`tsa-ca-${id}`)}), at = s => ({lowerMicros: micros(s - 1), upperMicros: micros(s + 1)});
  const run = (...stamps) => chainTsaStatus({admitted: [], stamps: [], crls: [d('crl-a-500-1')], signature: {...entry('b'), ...at(0)},
    record: {entry: entry('a'), stamps: stamps.map(([s, attribute, value]) => ({...at(s), attribute, value}))}}).failure;
  assert.deepEqual(run([200, 0, 0], [210, 0, 1]), {code: 'ARCHIVE_TSA_COMPROMISED', decision: 'INDETERMINATE'});
  assert.deepEqual(run([200, 0, 0], [210, 1, 1]), {code: 'ARCHIVE_TSA_KEY_COMPROMISE', decision: 'REJECTED'});
  // The certificate of the RSA key with an even exponent, which is not compared as a key; the second CA certificate reads no record.
  const marked = Buffer.from(d('tsa-r')), e = marked.indexOf(Buffer.from('0203010001', 'hex'));
  marked[e + 4] = 2;
  assert.equal(certificate(marked).keyFault, 'rsa-key');
  const pair = tsaDer => archiveTsaStatus({admitted: [{tsaDer: marked, issuerDer: d('tsa-ca-r')}, {tsaDer, issuerDer: d('tsa-ca-b')}],
    crls: [d('crl-r-500-1')], ocsps: [], stamps: [{tsa: 0, ...at(200)}, {tsa: 1, ...at(210)}]}).failure;
  assert.equal(pair(marked)?.code, 'ARCHIVE_TSA_KEY_COMPROMISE');
  assert.equal(pair(d('tsa-b')), null);
  // Two different certificates that are not compared as keys are not one key.
  const other = Buffer.from(marked);
  other[e + 4] = 4;
  assert.equal(certificate(other).keyFault, 'rsa-key');
  assert.equal(pair(other), null);
  // The same modulus with another right exponent is the same key, in a certificate that is read.
  const exponent = Buffer.from(d('tsa-r'));
  exponent[e + 4] = 3;
  assert.equal(certificate(exponent).keyFault, null);
  const apart = tsaDer => archiveTsaStatus({admitted: [{tsaDer: d('tsa-r'), issuerDer: d('tsa-ca-r')}, {tsaDer, issuerDer: d('tsa-ca-b')}],
    crls: [d('crl-r-500-1')], ocsps: [], stamps: [{tsa: 0, ...at(200)}, {tsa: 1, ...at(210)}]}).failure;
  assert.equal(apart(exponent)?.code, 'ARCHIVE_TSA_KEY_COMPROMISE');
  assert.equal(apart(d('tsa-b')), null);
});

// A hold of A from T + 100 and its compromise at T + 500, or a compromise whose time is only an upper bound, the issue of its CRL:
// an uncovered compromise rejects first; a last stamp, a covered one and one that only an open stamp could cover keep the open result.
test('an uncovered compromise comes before a hold, an overlap and an unknown time', () => {
  const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-tsa-same-key.json', import.meta.url)));
  const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64'), {T} = corpus.times, micros = s => BigInt(T + s) * 1000000n;
  const admitted = ['a', 'b'].map(id => ({tsaDer: d(`tsa-${id}`), issuerDer: d(`tsa-ca-${id}`)}));
  const stamp = (tsa, at, held = false) => ({tsa, lowerMicros: micros(at - 1), upperMicros: micros(at + 1), held});
  const run = (crls, ...stamps) => {
    const {failure} = archiveTsaStatus({admitted, crls: crls.map(d), ocsps: [], stamps});
    return `${failure.decision} ${failure.code}`;
  };
  const HOLD = ['crl-a-100-6', 'crl-a-500-1'], KEY = 'REJECTED ARCHIVE_TSA_KEY_COMPROMISE';
  for (const [crls, at, open] of [[HOLD, 200, 'ARCHIVE_TSA_ON_HOLD'], [HOLD, 100, 'ARCHIVE_TSA_HOLD_OVERLAP'],
    [['crl-a-500-1'], 500, 'ARCHIVE_TSA_REVOCATION_OVERLAP'], [['crl-a-group-1'], 200, 'CRL_REVOKED_GROUP_TIME_UNKNOWN']]) {
    const a = stamp(0, at), before = Math.max(at + 1, 101) - 3;
    assert.equal(run(crls, a, stamp(1, 650)), KEY, open);
    assert.equal(run(crls, a), `INDETERMINATE ${open}`, open);
    assert.equal(run(crls, a, stamp(1, before)), `INDETERMINATE ${open}`, open);
    assert.equal(run(crls, a, stamp(1, before, true)), `INDETERMINATE ${open}`, open);
  }
});

test('publicKeyIdentity compares RSA keys by their modulus', () => {
  const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-tsa-same-key.json', import.meta.url)));
  const r = certificate(Buffer.from(corpus.objects['tsa-r'].derBase64, 'base64')), identity = publicKeyIdentity(r);
  // RSAPublicKey: the exponent 65537 are the last five octets; another exponent, and another modulus of the same length.
  const bits = r.publicKeyBits, at = bits.length - 5;
  assert.equal(bits.subarray(at).toString('hex'), '0203010001');
  const changed = (offset, octet) => { const copy = Buffer.from(bits); copy[offset] ^= octet; return publicKeyIdentity({...r, publicKeyBits: copy}); };
  assert.equal(changed(at + 4, 2), identity);
  assert.notEqual(changed(at - 1, 2), identity);
  assert.equal(publicKeyIdentity({...r, keyFault: 'rsa-key'}), null);
});

test('publicKeyIdentity compares EC points by their coordinates and other keys by their bits', () => {
  const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-tsa-same-key.json', import.meta.url)));
  const of = id => publicKeyIdentity(certificate(Buffer.from(corpus.objects[`tsa-${id}`].derBase64, 'base64')));
  for (const [x, y] of [['a', 'a2'], ['a', 'a3'], ['e', 'e2'], ['e', 'eh'], ['r', 'rx'], ['r', 'rp']]) assert.equal(of(x), of(y), `${x} ${y}`);
  assert.equal(new Set(['a', 'b', 's', 'e', 'r'].map(of)).size, 5);
  const ec = (curve, name, form) => {
    const spki = generateKeyPairSync('ec', {namedCurve: curve}).publicKey.export({format: 'der', type: 'spki'});
    const size = {'P-256': 65, 'P-384': 97, 'P-521': 133}[curve], head = spki.subarray(0, spki.length - size), point = spki.subarray(-size);
    const bits = ECDH.convertKey(point, name, undefined, undefined, form), fields = head.subarray(head.indexOf(0x30, 1), head.lastIndexOf(0x03));
    const string = Buffer.concat([Buffer.from([0x03, ...(bits.length + 1 > 127 ? [0x81] : []), bits.length + 1, 0]), bits]);
    const body = Buffer.concat([fields, string]);
    return {point, name, cert: {keyFault: null, publicKeyBits: bits, spkiDer: Buffer.concat([Buffer.from([0x30, ...(body.length > 127 ? [0x81] : []), body.length]), body])}};
  };
  for (const [curve, name] of [['P-256', 'prime256v1'], ['P-384', 'secp384r1'], ['P-521', 'secp521r1']]) {
    const {cert} = ec(curve, name, 'uncompressed'), {publicKeyBits: bits} = cert;
    const identity = publicKeyIdentity(cert);
    // The hybrid forms are marked and compared; another length has no coordinates.
    for (const first of [6, 7]) {
      const hybrid = Buffer.concat([Buffer.from([first]), bits.subarray(1)]);
      assert.equal(publicKeyIdentity({...cert, keyFault: 'ec-point', publicKeyBits: hybrid}), identity, `${curve} ${first}`);
      assert.equal(publicKeyIdentity({...cert, keyFault: 'ec-point', publicKeyBits: hybrid.subarray(0, -1)}), null, `${curve} ${first}`);
    }
  }
  // The compressed form of a point that the platform reads.
  for (const [curve, name] of [['P-256', 'prime256v1'], ['P-384', 'secp384r1'], ['P-521', 'secp521r1']]) {
    const {point, cert} = ec(curve, name, 'compressed'), publicKey = createPublicKey({key: cert.spkiDer, format: 'der', type: 'spki'});
    assert.equal(cert.publicKeyBits.length, (point.length + 1) / 2, curve);
    assert.equal(publicKeyIdentity({...cert, x509: {publicKey}}), publicKeyIdentity({...cert, publicKeyBits: point}), curve);
  }
  // A marked key has no identity, and a point the platform does not read is compared by its bits.
  const off = ec('P-256', 'prime256v1', 'compressed').cert;
  assert.equal(publicKeyIdentity({...off, keyFault: 'ec-point'}), null);
  assert.equal(publicKeyIdentity({...off, x509: {get publicKey() { throw new Error('unreadable'); }}}), off.publicKeyBits.toString('hex'));
});
