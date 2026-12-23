import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {certificate} from './cert-der.mjs';
import {children, one, raw} from './der.mjs';
import {parseCrl, crlSignedBy} from './crl-der.mjs';
import {ocspSignedBy} from './ocsp-der.mjs';
import {assessRawStatus} from './raw-status.mjs';
import {assessRawTimestampToken} from './raw-timestamp.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url), 'utf8'));
const corpus = load('raw-mtc-spki-parameters.json');
const {cases} = load('raw-mtc-spki-parameters-cases.json');
const bytes = item => Buffer.from(item.base64, 'base64');
const sha = b => createHash('sha256').update(b).digest('hex');
const records = Object.fromEntries(Object.entries(corpus.records).map(([k, v]) => [k, bytes(v)]));
const at = corpus.at;
const empty = Buffer.from('3000', 'hex');

const code = f => { try { const r = f(); return r?.decision ? `${r.decision} ${r.reasons[0]}` : r === true ? 'SIGNED_BY' : r === false ? 'NOT_SIGNED_BY' : r; }
  catch (e) { if (!e.code || e.code.startsWith('ERR_')) throw e; return `THROWS ${e.code}`; } };
const status = (kind, ca, slots) => assessRawStatus({kind, stateAt: at, knownAt: at, recordDer: empty, issuerDer: ca, ...slots,
  policy: {issuerSha256: sha(ca), sourceId: 's', crlDistributionPoint: 'http://crl.example/ca.crl', compromiseMode: 'revocation-time-only'}});
// Each use reads the subject key of one certificate: s = {ca, responder, tsa, target}.
const USES = {
  'certificate': s => code(() => { certificate(s.responder); return 'PARSED'; }),
  'timestamp-tsa': s => code(() => assessRawTimestampToken({tokenDer: records.timestampToken, coveredDer: empty, tsaDer: s.tsa, issuerDer: s.ca,
    policy: {issuerSha256: sha(s.ca), tsaSha256: sha(s.tsa), policyOid: '1.2.3', maxAccuracyMicros: 1000000}})),
  'ocsp-responder': s => code(() => status('OCSP', s.ca, {recordDer: records.ocspResponse, targetDer: s.target, responderDer: s.responder})),
  'ocsp-signed-by': s => code(() => ocspSignedBy(records.ocspResponse, s.responder, {mlDsaIssuer: true})),
  'crl-issuer': s => code(() => parseCrl({recordDer: records.crl, target: certificate(s.ca), issuer: certificate(s.responder),
    mlDsaIssuer: true, allowNoDistributionPoint: true})),
  'crl-signed-by': s => code(() => crlSignedBy(records.crl, certificate(s.responder), {mlDsaIssuer: true})),
  'status-target-unused': s => code(() => status('CRL', s.ca, {targetDer: s.responder})),
};

test('spki-parameters corpus bytes match their hashes', () => {
  for (const item of [...Object.values(corpus.certificates), ...Object.values(corpus.records)]) {
    const b = bytes(item);
    assert.equal(b.length, item.bytes);
    assert.equal(sha(b), item.sha256);
  }
});
const ca = bytes(corpus.certificates.ca), target = bytes(corpus.certificates['mldsa87-responder']);
for (const c of cases) test(c.id, () => {
  const s = {ca, target, responder: bytes(corpus.certificates[`${c.key}-responder`]), tsa: bytes(corpus.certificates[`${c.key}-tsa`])};
  assert.equal(USES[c.use](s), c.result);
});

// Controls with real classical subject keys, made in memory here and never stored. Their certificates are signed by
// a fresh ML-DSA-87 CA of the same name as the corpus CA, so the corpus records apply unchanged.
const tlv = (tag, value) => { const n = value.length; return Buffer.concat([Buffer.from([tag]),
  n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : n < 65536 ? Buffer.from([0x82, n >> 8, n & 255])
    : Buffer.from([0x83, n >> 16, (n >> 8) & 255, n & 255]), value]); };
const seq = (...v) => tlv(0x30, Buffer.concat(v));
const bit = b => tlv(0x03, Buffer.concat([Buffer.from([0]), b]));
const hex = h => Buffer.from(h, 'hex');
const name = label => seq(tlv(0x31, seq(hex('0603550403'), tlv(0x0c, Buffer.from(label)))));
const validity = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const ext = (o, v, c = false) => seq(hex(o), ...(c ? [hex('0101ff')] : []), tlv(0x04, v));
const MLDSA87 = seq(hex('0609608648016503040313'));
const caKey = generateKeyPairSync('ml-dsa-87');
const caName = name('SPKI parameters ML-DSA-87 CA');
const caTbs = seq(hex('a003020102'), hex('020101'), MLDSA87, caName, validity, caName, caKey.publicKey.export({type: 'spki', format: 'der'}),
  tlv(0xa3, seq(ext('0603551d13', seq(hex('0101ff')), true), ext('0603551d0f', hex('03020186'), true))));
const memoryCa = seq(caTbs, MLDSA87, bit(sign(null, caTbs, caKey.privateKey)));
const RESPONDER = [ext('0603551d13', seq(), true), ext('0603551d0f', hex('03020182'), true),
  ext('0603551d25', seq(hex('06082b06010505070309'))), ext('06092b0601050507300105', hex('0500'))];
const TSA = [ext('0603551d13', seq(), true), ext('0603551d0f', hex('03020780'), true), ext('0603551d25', seq(hex('06082b06010505070308')), true)];
let serial = 2;
const issue = (spki, extensions) => {
  const tbs = seq(hex('a003020102'), tlv(0x02, Buffer.from([serial++])), MLDSA87, caName, validity, name('SPKI parameters subject'),
    spki, tlv(0xa3, seq(...extensions)));
  return seq(tbs, MLDSA87, bit(sign(null, tbs, caKey.privateKey)));
};
const exported = key => key.publicKey.export({type: 'spki', format: 'der'});
const keyBits = key => raw(children(one(exported(key), 0x30))[1]);
const rsa = generateKeyPairSync('rsa', {modulusLength: 2048});
const CONTROLS = {
  'ed25519': exported(generateKeyPairSync('ed25519')),
  'p256': exported(generateKeyPairSync('ec', {namedCurve: 'P-256'})),
  'rsa-null': exported(rsa),
  'rsa-absent': seq(seq(hex('06092a864886f70d010101')), keyBits(rsa)),
  'rsa-integer': seq(seq(hex('06092a864886f70d010101'), hex('020100')), keyBits(rsa)),
};
const CLASSICAL = ['PARSED', 'UNSUPPORTED TIMESTAMP_CMS_DIGEST_UNSUPPORTED', 'UNSUPPORTED OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED',
  'NOT_SIGNED_BY', 'THROWS CRL_SIGNATURE_ALGORITHM_UNSUPPORTED', 'NOT_SIGNED_BY', 'REJECTED DER_MALFORMED'];
const CONTROL_EXPECTED = {
  'ed25519': ['PARSED', 'UNSUPPORTED TIMESTAMP_SIGNATURE_ALGORITHM_UNSUPPORTED', ...CLASSICAL.slice(2)],
  'p256': CLASSICAL, 'rsa-null': CLASSICAL, 'rsa-absent': CLASSICAL, 'rsa-integer': CLASSICAL,
};
const memoryTarget = issue(exported(generateKeyPairSync('ml-dsa-87')), RESPONDER);
for (const [label, spki] of Object.entries(CONTROLS)) test(`spki-parameters control ${label}`, () => {
  const s = {ca: memoryCa, target: memoryTarget, responder: issue(spki, RESPONDER), tsa: issue(spki, TSA)};
  assert.deepEqual(Object.values(USES).map(use => use(s)), CONTROL_EXPECTED[label]);
});
