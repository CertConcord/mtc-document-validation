import test from 'node:test';
import assert from 'node:assert/strict';
import {X509Certificate} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {certificate, validityTimes} from './cert-der.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

// The status history takes a target's validity from this component, not from a platform date: for a time the platform
// cannot read, one Node.js version gave NaN and another an unrelated number. A time with an octet above 0x7f (profile
// section P1.2.20) is its held time; a time in a form that only the platform reads keeps the platform's date, so that its
// result stays the one it was; a time with no reading at all is NaN everywhere.
const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-held-history.json', import.meta.url)));
const {sourceId, times, heads, publicationPolicy} = corpus, b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64), sha = id => corpus.objects[id].sha256;
const platformTimes = der => {
  const x = new X509Certificate(der);
  return {notBefore: x.validFromDate.getTime() / 1000, notAfter: x.validToDate.getTime() / 1000};
};
const head = id => {
  const item = heads[id], signed = ({rawBase64, signatureBase64}) => ({raw: b64(rawBase64), signature: b64(signatureBase64)});
  return {entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'), head: signed(item.head),
    monitor: signed(item.monitor)};
};
const caOf = c => c.path === 'ordinary' ? 'ordinary-issuer' : 'mtc-issuer';
// witnessKeyUnavailable: the policy lists the witness without its key.
const policyOf = c => {
  const policy = structuredClone(corpus.mtcPolicy);
  if (c.witnessKeyUnavailable) delete policy.cosigners.find(x => x.role === 'witness').publicKeySpkiBase64;
  return policy;
};
const resolve = c => resolveStatusHistory({targetDer: d(c.target), issuerDer: d(caOf(c)), evaluatedAt: times.evaluatedAt,
  ...(c.path === 'mtc' ? {mtcPolicy: policyOf(c)} : {}),
  // A landmark-relative target: the landmark publication and the CA's direct checkpoint of its tree of size 1.
  ...(c.path === 'relative' ? {relative: {policy: structuredClone(corpus.relativePolicy), landmarkPublication: d('landmark'),
    checkpointSignatures: [{idHex: corpus.relativePolicy.caIdHex, message: d(`${c.target}-checkpoint`),
      signature: d(`${c.target}-checkpoint-signature`)}], subtreeConsistencyProof: Buffer.alloc(0)}} : {}),
  // The responder rows: the CA's CRL that shows the delegated responder's status.
  ...(c.responder ? {responderCrlDer: d('responder-crl')} : {}),
  statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'target', scope: 'issuer', sourceId, kind: c.kind ?? 'OCSP',
    compromiseMode: 'use-invalidity-date', crlDistributionPoint: c.kind === 'CRL' ? corpus.crlDistributionPoint : null, issuerSha256: sha(caOf(c)),
    ...(c.responder ? {responderCrlSha256: sha('responder-crl'), responderCrlDistributionPoint: corpus.responderCrlDistributionPoint} : {})},
  publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true, publicationDeadlineSeconds: 60,
    headObservedAt: times.head},
  resolutionHead: head(c.head), ...(c.laterHead ? {laterHeads: [head(c.laterHead)]} : {})});
const code = c => { try { return resolve(c).decision; } catch (error) { return error.code; } };

// A target with another validity: the notBefore or notAfter replaced, the enclosing lengths written again. Its signature is
// no longer that of the CA; the history reads the target's times before any signature that covers them.
const lengthAt = (b, p) => b[p] < 0x80 ? [b[p], 1] : [b.readUIntBE(p + 1, b[p] & 0x7f), 1 + (b[p] & 0x7f)];
const encode = (tag, body) => Buffer.concat([Buffer.from([tag]), body.length < 0x80 ? Buffer.from([body.length])
  : body.length < 256 ? Buffer.from([0x81, body.length]) : Buffer.from([0x82, body.length >> 8, body.length & 255]), body]);
const kids = b => { const out = []; for (let p = 0; p < b.length;) { const [l, n] = lengthAt(b, p + 1); out.push(b.subarray(p, p + 1 + n + l)); p += 1 + n + l; } return out; };
const inner = b => b.subarray(1 + lengthAt(b, 1)[1]);
const withValidity = (der, f) => {
  const c = kids(inner(der)), t = kids(inner(c[0])), i = t[0][0] === 0xa0 ? 4 : 3, v = kids(inner(t[i]));
  t[i] = encode(0x30, Buffer.concat(f(v)));
  return encode(0x30, Buffer.concat([encode(0x30, Buffer.concat(t)), c[1], c[2]]));
};
const T = (tag, text) => encode(tag, Buffer.from(text, 'latin1'));
const text = node => inner(node).toString('latin1');
const FORMS = {
  'notAfter with an offset': v => [v[0], T(0x17, text(v[1]).slice(0, 12) + '+0000')],
  'notAfter with a fraction': v => [v[0], T(0x18, '20' + text(v[1]).slice(0, 12) + '.5Z')],
  'notBefore with an offset': v => [T(0x17, text(v[0]).slice(0, 12) + '+0000'), v[1]],
  'notBefore with a fraction': v => [T(0x18, '20' + text(v[0]).slice(0, 12) + '.5Z'), v[1]],
  'notAfter on a day that does not exist': v => [v[0], T(0x17, text(v[1]).slice(0, 2) + '0230' + text(v[1]).slice(6))],
};
// The results on Node.js 24.22.3, which the held times leave as they were: a form only the platform reads goes on to the
// reading that refuses it (DER_UNSUPPORTED); a date that does not exist has no time, so the call input is unreadable.
const EXPECTED = {'notAfter with an offset': 'DER_UNSUPPORTED', 'notAfter with a fraction': 'DER_UNSUPPORTED',
  'notBefore with an offset': 'DER_UNSUPPORTED', 'notBefore with a fraction': 'DER_UNSUPPORTED',
  'notAfter on a day that does not exist': 'RAW_STATUS_INPUT'};

test('a validity time with an octet above 0x7f is its held time, as certificate() reads it', () => {
  for (const id of ['ordinary-validity-time', 'mtc-validity-time']) {
    const der = d(id), {notBefore, notAfter} = validityTimes(der, new X509Certificate(der));
    assert.equal(notBefore, Date.UTC(2026, 0, 1) / 1000, id);
    assert.equal(notAfter, Date.UTC(2036, 0, 1) / 1000, id);
    assert.equal(notAfter, certificate(der).validUntil, id);
    assert.notEqual(certificate(der).timeFault, null, id);
  }
});

test('a wrong privateKeyUsagePeriod time leaves a good validity as it is', () => {
  for (const id of ['ordinary-private-key-usage-time', 'mtc-private-key-usage-time']) {
    assert.notEqual(certificate(d(id)).timeFault, null, id);
    assert.deepEqual(validityTimes(d(id), new X509Certificate(d(id))), platformTimes(d(id)), id);
  }
});

test('a certificate that certificate() refuses and the platform reads keeps the platform times', () => {
  const other = JSON.parse(readFileSync(new URL('../vectors/raw-mtc-cert-algorithm.json', import.meta.url)));
  const der = b64(other.certificates['ca-both-null'].base64);
  assert.throws(() => certificate(der), {code: 'CERT_MALFORMED'});
  assert.deepEqual(validityTimes(der, new X509Certificate(der)), platformTimes(der));
});

test('a readable validity is the platform reading in seconds', () => {
  let n = 0;
  for (const [id, item] of Object.entries(corpus.objects)) {
    let x;
    try { x = new X509Certificate(b64(item.derBase64)); } catch { continue; }
    if (id.includes('validity-time')) continue;
    assert.deepEqual(validityTimes(d(id), x), platformTimes(d(id)), id);
    n++;
  }
  assert(n > 0);
});

test('a time in a form only the platform reads keeps its date and its result; a date that does not exist has none', () => {
  const target = corpus.cases.find(c => c.id === 'ordinary-clean-good');
  for (const [form, f] of Object.entries(FORMS)) {
    const der = withValidity(d(target.target), f), times = validityTimes(der, new X509Certificate(der));
    if (EXPECTED[form] === 'RAW_STATUS_INPUT') assert(Number.isNaN(times.notAfter), form);
    else assert.deepEqual(times, platformTimes(der), form);
    for (const id of ['ordinary-clean-good', 'ordinary-clean-revoked']) {
      const c = corpus.cases.find(x => x.id === id);
      const saved = corpus.objects.zz; corpus.objects.zz = {derBase64: der.toString('base64')};
      try { assert.equal(code({...c, target: 'zz'}), EXPECTED[form], `${id} ${form}`); } finally { if (saved) corpus.objects.zz = saved; else delete corpus.objects.zz; }
    }
  }
});

test('bytes that are no certificate give NaN for both bounds', () => {
  for (const bytes of [Buffer.alloc(0), Buffer.from('3000', 'hex'), Buffer.from('3003300100ff', 'hex'), Buffer.from('3003300100', 'hex')])
    assert.deepEqual(validityTimes(bytes), {notBefore: NaN, notAfter: NaN});
});

test('the status history reads no platform date of a target itself', () => {
  const source = readFileSync(new URL('./status-resolution.mjs', import.meta.url), 'utf8');
  assert.equal(/validFromDate|validToDate|\.validFrom\b|\.validTo\b/.test(source), false);
});

test('a notBefore with an octet above 0x7f is its held time', () => {
  const other = JSON.parse(readFileSync(new URL('../vectors/raw-held-validity.json', import.meta.url)));
  for (const id of ['ordinary-not-before', 'mtc-not-before', 'relative-not-before', 'ordinary-not-before-early']) {
    const der = b64(other.objects[id].derBase64), x = new X509Certificate(der), times = validityTimes(der, x);
    assert(Number.isNaN(Date.parse(x.validFrom)), id);
    assert.equal(times.notBefore, Date.UTC(2026, 0, 1) / 1000, id);
    assert.equal(times.notBefore, certificate(der).validFrom, id);
    assert.equal(times.notAfter, certificate(der).validUntil, id);
  }
});

// A stand-in for the platform reading: its text and its date as given; a getter that is read counts.
const standIn = (from, to, fromDate, toDate) => {
  const read = [];
  const object = {get validFrom() { read.push('validFrom'); return from; }, get validTo() { read.push('validTo'); return to; },
    get validFromDate() { read.push('validFromDate'); return fromDate; }, get validToDate() { read.push('validToDate'); return toDate; }};
  return {object, read};
};

test('the platform is asked only for a time this component does not read, and judged by its text', () => {
  const der = d('ordinary-clean');
  // Strict times: the platform is not asked at all.
  const quiet = standIn('x', 'x', new Date(0), new Date(0));
  assert.deepEqual(validityTimes(der, quiet.object), platformTimes(der));
  assert.deepEqual(quiet.read, []);
  // A held time: the platform is not asked either.
  const held = standIn('x', 'x', new Date(0), new Date(0));
  assert.equal(validityTimes(d('ordinary-validity-time'), held.object).notAfter, Date.UTC(2036, 0, 1) / 1000);
  assert.deepEqual(held.read, []);
  // A structure that cannot be walked: the platform's date when its text is a date, NaN when its text is not, whatever its
  // date is (one Node.js version gives an unrelated finite date for a time it cannot read).
  const bytes = Buffer.from('3003300100', 'hex');
  assert.deepEqual(validityTimes(bytes, standIn('Jan  1 00:00:00 2026 GMT', 'Jan  1 00:00:00.5 2036 GMT',
    new Date(Date.UTC(2026, 0, 1)), new Date(Date.UTC(2036, 0, 1) + 500)).object),
    {notBefore: Date.UTC(2026, 0, 1) / 1000, notAfter: Date.UTC(2036, 0, 1) / 1000});
  const unrelated = new Date(-5115007991995);
  assert.deepEqual(validityTimes(bytes, standIn('Bad time value', 'Bad time value', unrelated, unrelated).object),
    {notBefore: NaN, notAfter: NaN});
});
