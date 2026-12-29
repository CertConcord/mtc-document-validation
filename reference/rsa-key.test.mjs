// RSA public key rules (cert-der.mjs): the exponent is odd, at least 3 and less than the modulus, the RSAPublicKey is two
// positive INTEGERs in their shortest form and nothing more, whatever the AlgorithmIdentifier's parameters, under
// rsaEncryption, id-RSASSA-PSS and 2.5.8.1.1. The corpus vectors/raw-rsa-key.json (tools/
// rsa-key-corpus.mjs) runs each key as a delegated responder and a rollover signer on the ordinary status path, the status
// history, TSA retirement and the archive TSA status step; before names the result of main 0e2d1087 for the same row.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync} from 'node:crypto';
import {readFileSync, readdirSync} from 'node:fs';
import {certificate, certificateKey, certificatePublicKey, spkiKeyFault, subjectPublicKey} from './cert-der.mjs';
import {compositePublicKey} from './composite-mldsa.mjs';
import {corpus, object, runRow, summary} from './rsa-key-run.mjs';
import * as pinned from './rsa-pinned-run.mjs';
import * as archive from './rsa-archive-run.mjs';

const hex = value => Buffer.from(value, 'hex');
const tlv = (tag, ...parts) => {
  const value = Buffer.concat(parts), n = value.length, size = [];
  for (let x = n; x > 0; x = Math.floor(x / 256)) size.unshift(x & 255);
  return Buffer.concat([Buffer.from(n < 128 ? [tag, n] : [tag, 0x80 | size.length, ...size]), value]);
};
const seq = (...parts) => tlv(0x30, ...parts);
const integerBytes = bytes => tlv(0x02, bytes);
const integer = value => {
  let digits = BigInt(value).toString(16);
  if (digits.length % 2) digits = `0${digits}`;
  const bytes = hex(digits);
  return integerBytes(bytes[0] & 0x80 ? Buffer.concat([hex('00'), bytes]) : bytes);
};
const bits = bytes => tlv(0x03, hex('00'), bytes);
const RSA_ENCRYPTION = '06092a864886f70d010101', RSASSA_PSS = '06092a864886f70d01010a', ALIAS = '060455080101';
const pair = generateKeyPairSync('rsa', {modulusLength: 2048});
const n = BigInt(`0x${Buffer.from(pair.publicKey.export({format: 'jwk'}).n, 'base64url').toString('hex')}`);
const PARAMETERS = {null: hex('0500'), absent: null, integer: hex('020100')};
const spki = (algorithm, rsaPublicKey, parameters = PARAMETERS.null) =>
  seq(seq(hex(algorithm), ...(parameters ? [parameters] : [])), bits(rsaPublicKey));
const rsaKey = exponent => seq(integer(n), integer(exponent));

// A certificate of corpus object id with another SubjectPublicKeyInfo; its signature is no longer checked here.
const withSpki = (der, key) => {
  const parts = [];
  const read = (buffer, at) => {
    const tag = buffer[at];
    let length = buffer[at + 1], head = 2;
    if (length & 0x80) { const k = length & 0x7f; length = buffer.subarray(at + 2, at + 2 + k).reduce((a, b) => a * 256 + b, 0); head = 2 + k; }
    return {tag, start: at, body: at + head, end: at + head + length};
  };
  const outer = read(der, 0), tbs = read(der, outer.body);
  for (let at = tbs.body; at < tbs.end;) { const node = read(der, at); parts.push(der.subarray(node.start, node.end)); at = node.end; }
  parts[parts[0][0] === 0xa0 ? 6 : 5] = key;
  return seq(seq(...parts), der.subarray(tbs.end, outer.end));
};
const base = object('status-responder-rsa-65537');
const marked = key => certificate(withSpki(base, key)).keyFault;

test('the corpus objects match their hashes and every row gives its expected result', () => {
  for (const [id, item] of Object.entries(corpus.objects)) {
    const bytes = object(id);
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
  assert.equal(corpus.rows.length, 88);
  for (const c of corpus.rows) assert.deepEqual(runRow(c.id), c.expected, c.id);
});

test('no key that breaks a rule gives a positive result, and the controls keep the results of main', () => {
  const POSITIVE = new Set(['GOOD', 'ALLOW', 'REVOKED', 'DENY', 'REVOKED_AFTER', 'BOUNDED_PRE_REVOCATION_CLAIM']);
  for (const c of corpus.rows) {
    if (c.rule === 'kept') assert.deepEqual(c.expected, c.before, c.id);
    else assert.ok(!POSITIVE.has(c.expected.decision), c.id);
  }
  // Every revocation that counted before and does not now is a refusal or a thrown code, never silence.
  const lost = corpus.rows.filter(c => ['REVOKED', 'DENY', 'REVOKED_AFTER', 'BOUNDED_PRE_REVOCATION_CLAIM'].includes(c.before.decision) &&
    c.expected.decision !== c.before.decision);
  assert.equal(lost.length, 20);
  for (const c of lost) assert.ok(c.expected.reason !== null, c.id);
});

// Keys the caller pins by hash (vectors/raw-rsa-pinned.json): the TSA key and the TSA CA key of a timestamp token, and the
// key of a CRL signed by the CA or an indirect CRL issuer. The exponent 1 gives no positive result; 65537 keeps main's. A
// target's own key verifies nothing, so its status is read as before, GOOD or REVOKED, whatever the key.
test('pinned RSA keys of timestamps and CRLs keep the rules', () => {
  assert.equal(pinned.corpus.rows.length, 22);
  for (const row of pinned.corpus.rows) assert.deepEqual(pinned.runRow(row), row.expected, row.id);
  for (const row of pinned.corpus.rows.filter(r => r.rule === 'kept')) assert.deepEqual(row.expected, row.before, row.id);
  const malformed = pinned.corpus.rows.filter(r => r.rule === 'malformed');
  assert.equal(malformed.length, 12);
  for (const row of malformed) assert.deepEqual(row.expected, {decision: 'REJECTED', reason: 'CERT_MALFORMED'}, row.id);
  const lost = pinned.corpus.rows.filter(r => r.before.decision === 'REVOKED' && r.expected.decision !== 'REVOKED');
  assert.deepEqual(lost.map(r => r.id), ['crl-ca-key-revoked-rsa-1', 'crl-issuer-key-revoked-rsa-1']);
  const targets = pinned.corpus.rows.filter(r => r.role.startsWith('crl-target-'));
  assert.equal(targets.length, 4);
  for (const row of targets) assert.deepEqual(pinned.runRow(row), {decision: row.role.endsWith('good') ? 'GOOD' : 'REVOKED', reason: null}, row.id);
});

// The archive TSA status step (vectors/raw-rsa-archive.json). A delegate whose name form cannot be compared has no effect when
// its key is marked; a TSA CA whose own key is marked (RSA or EC) leaves the status unread, where its CRL counted for RSA.
test('the archive step reads no record of a marked key and drops none unseen', () => {
  assert.equal(archive.corpus.rows.length, 6);
  for (const row of archive.corpus.rows) assert.deepEqual(archive.runRow(row), row.expected, row.id);
  for (const row of archive.corpus.rows.filter(r => r.rule === 'kept')) assert.deepEqual(row.expected, row.before, row.id);
  assert.deepEqual(archive.corpus.rows.filter(r => r.rule === 'malformed').map(r => [r.id, r.expected.decision]),
    [['name-form-delegate-rsa-1', 'NOT_REVOKED_IN_EVIDENCE'], ['ca-key-rsa-1', 'UNREAD_RECORD'], ['ca-key-p256-infinity', 'UNREAD_RECORD']]);
});

test('the runner keeps the reason of a history without facts, singular or listed', () => {
  assert.deepEqual(summary('history', {decision: 'BOUNDED', reason: 'HISTORY_PREMISES_NOT_ADMITTED'}),
    {decision: 'BOUNDED', reason: 'HISTORY_PREMISES_NOT_ADMITTED'});
  assert.deepEqual(summary('history', {decision: 'REJECTED', reasons: ['X']}), {decision: 'REJECTED', reason: 'X'});
});

test('a SubjectPublicKeyInfo read as RSA whose DER cannot be walked keeps its DER error', () => {
  const good = spki(RSA_ENCRYPTION, rsaKey(65537));
  assert.equal(good[1], 0x82);
  // The same length in three octets instead of two, and one octet after the SubjectPublicKeyInfo.
  const longer = Buffer.concat([hex('308300'), good.subarray(2)]), after = Buffer.concat([good, hex('00')]);
  for (const [label, value] of [['a longer length form', longer], ['bytes after it', after]])
    assert.throws(() => subjectPublicKey(value), {code: 'DER_MALFORMED'}, label);
});

test('the exponent and the RSAPublicKey form are read under any parameters and each RSA identifier', () => {
  const faults = {
    'exponent 1': rsaKey(1), 'exponent 2': rsaKey(2), 'exponent 4': rsaKey(4), 'exponent 65536': rsaKey(65536), 'exponent n': rsaKey(n), 'exponent n + 2': rsaKey(n + 2n),
    'exponent zero': seq(integer(n), integerBytes(hex('00'))), 'exponent negative': seq(integer(n), integerBytes(hex('ff'))),
    'exponent not shortest': seq(integer(n), integerBytes(hex('0003'))), 'modulus not shortest': seq(integerBytes(Buffer.concat([hex('0000'), hex(n.toString(16))])), integer(3)),
    'three integers': seq(integer(n), integer(3), integer(3)), 'one integer': seq(integer(n)),
    'bytes after the sequence': Buffer.concat([rsaKey(65537), hex('00')]), 'not a sequence': integer(n)};
  for (const [algorithm, parameters] of [[RSA_ENCRYPTION, PARAMETERS.null], [RSA_ENCRYPTION, PARAMETERS.absent],
    [RSA_ENCRYPTION, PARAMETERS.integer], [RSASSA_PSS, null], [ALIAS, PARAMETERS.null], [ALIAS, PARAMETERS.absent]]) {
    const where = `${algorithm} ${parameters?.toString('hex') ?? 'absent'}`;
    for (const [label, key] of Object.entries(faults)) {
      const value = spki(algorithm, key, parameters);
      assert.equal(marked(value), 'rsa-key', `${where} ${label}`);
      assert.equal(spkiKeyFault(withSpki(base, value)), 'rsa-key', `${where} ${label}`);
      assert.throws(() => subjectPublicKey(value), {code: 'CERT_MALFORMED'}, `${where} ${label}`);
    }
    for (const exponent of [3, 5, 65537]) {
      const value = spki(algorithm, rsaKey(exponent), parameters);
      assert.equal(marked(value), null, `${where} ${exponent}`);
      assert.equal(spkiKeyFault(withSpki(base, value)), null, `${where} ${exponent}`);
    }
    // A key bit string with an unused bit. With an odd exponent its last bit is set, so the padding breaks DER: a certificate
    // is DER_MALFORMED before its key is read, as before, and outside a certificate it is no RSAPublicKey. With correct
    // padding the exponent is even and the key breaks the exponent rule, so the unused-bit check never decides alone.
    const unused = seq(seq(hex(algorithm), ...(parameters ? [parameters] : [])), tlv(0x03, hex('01'), rsaKey(65537)));
    assert.throws(() => marked(unused), {code: 'DER_MALFORMED'}, `${where} unused bits`);
    assert.throws(() => subjectPublicKey(unused), {code: 'CERT_MALFORMED'}, `${where} unused bits`);
  }
});

test('a marked RSA key is CERT_MALFORMED where it is read, and spkiKeyFault marks it as certificate() does', () => {
  const der = withSpki(base, spki(RSA_ENCRYPTION, rsaKey(1)));
  const cert = certificate(der);
  assert.throws(() => certificateKey(cert, 'UNSUPPORTED_CODE'), {code: 'CERT_MALFORMED'});
  assert.throws(() => certificatePublicKey(cert), {code: 'CERT_MALFORMED'});
  assert.equal(spkiKeyFault(der), 'rsa-key');
  assert.equal(spkiKeyFault(withSpki(base, spki(RSA_ENCRYPTION, rsaKey(65537)))), null);
  assert.throws(() => subjectPublicKey(spki(RSA_ENCRYPTION, rsaKey(1))), {code: 'CERT_MALFORMED'});
  assert.throws(() => subjectPublicKey(spki(RSASSA_PSS, rsaKey(1), null)), {code: 'CERT_MALFORMED'});
  assert.equal(subjectPublicKey(spki(RSA_ENCRYPTION, rsaKey(65537))).asymmetricKeyType, 'rsa');
});

test('a key under 2.5.8.1.1 is read as RSA: marked as rsaEncryption is, used as it is', () => {
  for (const [exponent, mark] of [[1, 'rsa-key'], [65537, null]]) {
    const key = spki(ALIAS, rsaKey(exponent)), der = withSpki(base, key);
    assert.equal(certificate(der).keyFault, mark, String(exponent));
    assert.equal(spkiKeyFault(der), mark, String(exponent));
  }
  const cert = certificate(withSpki(base, spki(ALIAS, rsaKey(65537))));
  assert.equal(certificateKey(cert, 'UNSUPPORTED_CODE').asymmetricKeyType, 'rsa');
  assert.equal(certificatePublicKey(cert).asymmetricKeyType, 'rsa');
  assert.equal(subjectPublicKey(spki(ALIAS, rsaKey(65537))).asymmetricKeyType, 'rsa');
  assert.throws(() => subjectPublicKey(spki(ALIAS, rsaKey(1))), {code: 'CERT_MALFORMED'});
});

test('the RSA part of a composite key keeps the exponent rule', () => {
  const ml = generateKeyPairSync('ml-dsa-44').publicKey.export({format: 'der', type: 'spki'}).subarray(-1312);
  const composite = rsaPublicKey => seq(seq(hex('06082b06010505070625')), bits(Buffer.concat([ml, rsaPublicKey])));
  assert.notEqual(compositePublicKey(composite(rsaKey(65537)), 'UNSUPPORTED_CODE'), null);
  assert.notEqual(compositePublicKey(composite(rsaKey(3)), 'UNSUPPORTED_CODE'), null);
  for (const exponent of [1, 2, 4, 65536, n, n + 2n]) assert.throws(() => compositePublicKey(composite(rsaKey(exponent)), 'UNSUPPORTED_CODE'), {code: 'CERT_MALFORMED'}, String(exponent));
  assert.throws(() => compositePublicKey(composite(seq(integer(n), integerBytes(hex('00')))), 'UNSUPPORTED_CODE'), {code: 'CERT_MALFORMED'}, 'zero');
});

// Every import of a SubjectPublicKeyInfo outside cert-der.mjs goes through subjectPublicKey; composite-mldsa.mjs imports the
// parts of a composite key (ML-DSA, Ed25519, EC by JWK, RSA as PKCS #1 after the exponent rule).
test('each module imports keys through subjectPublicKey', () => {
  const dir = new URL('./', import.meta.url), found = {};
  for (const file of readdirSync(dir).filter(f => f.endsWith('.mjs') && !f.endsWith('.test.mjs')).sort()) {
    const text = readFileSync(new URL(file, dir), 'utf8'), count = (text.match(/\bsubjectPublicKey\(/g) ?? []).length;
    if (count) found[file] = count;
  }
  assert.deepEqual(found, {'cades-mtc.mjs': 1, 'cert-der.mjs': 1, 'history-resolution.mjs': 1, 'jades-mtc.mjs': 1,
    'raw-authority-history.mjs': 1, 'raw-mtc-issuance.mjs': 1, 'raw-publication-witness.mjs': 1, 'raw-retirement-closure.mjs': 1,
    'raw-transfer-claims.mjs': 1});
});
