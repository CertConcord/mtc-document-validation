// Certificate keys that are not points, through the entries (vectors/raw-ec-point.json, tools/ec-point-corpus.mjs): TSA
// retirement, the archive TSA status step, the status entry, and CAdES-MTC and JAdES-MTC. Each case runs in a child process of
// its own (ec-point-run.mjs).
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {certificate} from './cert-der.mjs';
import {compositePublicKey} from './composite-mldsa.mjs';
import {children, node, raw} from './der.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url), 'utf8'));
const corpus = load('raw-ec-point.json');
const b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64);
const runner = fileURLToPath(new URL('./ec-point-run.mjs', import.meta.url));

const child = (job, label) => {
  const run = spawnSync(process.execPath, [runner], {input: JSON.stringify(job), encoding: 'utf8'});
  if (run.error) throw run.error;
  assert.equal(run.status, 0, `${label}: the child ended with status ${run.status}\n${run.stderr}`);
  return JSON.parse(run.stdout);
};
const results = new Map();
const resultOf = id => {
  if (!results.has(id)) results.set(id, child({row: id}, id));
  return results.get(id);
};
const summary = (entry, result) => result.thrown ? {decision: 'THROWN', reason: result.thrown} : entry === 'archive'
  ? {decision: result.statuses[0].tsaStatus, reason: result.failure?.code ?? null}
  : {decision: result.decision, reason: result.reasons[0] ?? null};
// The record hash names the response, which differs with the certificates it carries.
const withoutRecord = ({ocspSha256, ...rest}) => rest;

test('the EC point corpus records exact bytes', () => {
  assert.equal(corpus.format, 'ec-point-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(createHash('sha256').update(d(id)).digest('hex'), item.sha256, id);
  }
  assert.equal(corpus.rows.length, 232);
  assert.equal(new Set(corpus.rows.map(c => c.id)).size, corpus.rows.length);
  for (const c of corpus.rows) {
    for (const id of [c.ocsp, c.crl, c.target, c.record, c.responder, c.crlSigner, c.ocspSigner, ...(c.crls ?? []), ...(c.keyCertificates ?? [])]
      .filter(Boolean)) assert.ok(corpus.objects[id], `${c.id} ${id}`);
    if (c.sameAs) assert.ok(corpus.rows.some(x => x.id === c.sameAs), `${c.id} ${c.sameAs}`);
  }
});

// The keys are what the rows take them for.
test('each certificate of the corpus has the key mark its name says', () => {
  for (const id of ['p256-infinity', 'p384-infinity', 'secp256k1-infinity', 'p256-short', 'p256-form05', 'p256-hybrid'])
    assert.equal(certificate(d(`carried-${id}`)).keyFault, 'ec-point', id);
  assert.throws(() => certificate(d('carried-p256-explicit')), {code: 'CERT_MALFORMED'});
  assert.equal(certificate(d('carried-p256-compressed')).keyFault, null);
  assert.equal(certificate(d('carried-p256-offcurve')).keyFault, null);
  assert.throws(() => compositePublicKey(certificate(d('carried-composite-broken')).spkiDer, 'UNSUPPORTED'), {code: 'DER_UNSUPPORTED'});
  for (const [id, fault] of [['responder-r', null], ['responder-p256', null], ['responder-inf', 'ec-point'],
    ['target-inf', 'ec-point'], ['target-p256', null], ['target-mldsa', null], ['target-p384-inf', 'ec-point'], ['target-secp256k1-inf', 'ec-point']])
    assert.equal(certificate(d(id)).keyFault, fault, id);
});

for (const c of corpus.rows) test(c.id, () => {
  const result = resultOf(c.id);
  assert.deepEqual(summary(c.entry, result), c.expected, c.id);
  if ('latestRecordAt' in c) assert.equal(result.latestRecordAt, c.latestRecordAt, `${c.id} latestRecordAt`);
  if (c.sameAs) assert.deepEqual(withoutRecord(result), withoutRecord(resultOf(c.sameAs)), `${c.id} equals ${c.sameAs}`);
});

// The signing certificate of a corpus document with its SubjectPublicKeyInfo replaced by the P-256 point at infinity, the
// enclosing lengths re-encoded.
const encode = (tag, value) => {
  const n = value.length, size = [];
  for (let x = n; x > 0; x = Math.floor(x / 256)) size.unshift(x & 255);
  return Buffer.concat([Buffer.from(n < 128 ? [tag, n] : [tag, 0x80 | size.length, ...size]), value]);
};
const INFINITY_SPKI = Buffer.from('3019301306072a8648ce3d020106082a8648ce3d03010703020000', 'hex');
const atInfinity = der => {
  const [tbs, algorithm, signature] = children(node(der)).map(raw);
  const fields = children(node(tbs)).map(raw);
  fields[fields[0][0] === 0xa0 ? 6 : 5] = INFINITY_SPKI;
  return encode(0x30, Buffer.concat([encode(0x30, Buffer.concat(fields)), algorithm, signature]));
};
// The new key changes the MTC log entry, so no cosignature verifies it. A policy whose cosigner keys are outside their validity
// at keyStateTime leaves the issuance open, and the entry goes on to the signer's key; a definite failure there comes first.
const unavailable = policy => ({...policy, keyStateTime: '2',
  cosigners: policy.cosigners.map(x => ({...x, keyNotBefore: '0', keyNotAfter: '1'}))});

for (const [document, vectors, id, code] of [['cades', 'raw-cades-mtc.json', 'signer', 'CADES_ALGORITHM'],
  ['jades', 'raw-jades.json', 'target', 'JADES_ALGORITHM']]) {
  test(`${document}-mtc: a signing certificate with the P-256 key at infinity is ${code}`, () => {
    const source = load(vectors), original = b64(source.certificates[id].base64), changed = atInfinity(original);
    assert.equal(certificate(changed).keyFault, 'ec-point');
    const run = (bytes, label) => {
      const {decision, reason} = child({document, certificateBase64: bytes.toString('base64'), mtcPolicy: unavailable(source.mtcPolicy)}, label);
      return {decision, reason};
    };
    // Control: the unchanged certificate under the same policy passes every check of the signature.
    assert.deepEqual(run(original, `${document} control`), {decision: 'INDETERMINATE', reason: 'MTC_COSIGNER_KEY_UNAVAILABLE'});
    assert.deepEqual(run(changed, `${document} infinity`), {decision: 'REJECTED', reason: code});
  });
}
