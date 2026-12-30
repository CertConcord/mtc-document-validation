import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcStatus, statusForHistory} from './raw-status.mjs';
import {certificate} from './cert-der.mjs';
import {children, one, raw} from './der.mjs';
import {pinnedLink} from './pinned-constraints.mjs';
import {ocspSignedBy} from './ocsp-der.mjs';
import {results} from './name-constraints-delegates-run.mjs';

// Delegated responders whose link to their CA has a name constraints fault (RFC 5280 section 4.2.1.10). TSA retirement holds a name
// form fault: a result that refuses for the revocation stands, and every other one is TSA_OCSP_RESPONDER; an octet above 0x7f is
// DER_MALFORMED. On retirement and on the archive step a certificate with such a fault takes no part beside a clean one, except one with an octet above
// 0x7f on retirement, which leaves the response without a single delegate.
const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-name-constraints-delegates.json', import.meta.url)));

test('the name constraints delegates corpus records exact bytes', () => {
  assert.equal(corpus.format, 'name-constraints-delegates-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    const der = Buffer.from(item.derBase64, 'base64');
    assert.equal(der.length, item.bytes, id);
    assert.equal(createHash('sha256').update(der).digest('hex'), item.sha256, id);
  }
  assert.equal(corpus.cases.length, 731);
  assert.equal(corpus.rows, corpus.cases.length);
  assert.equal(new Set(corpus.cases.map(c => c.id)).size, corpus.cases.length);
  for (const c of corpus.cases) for (const id of [c.tsa, c.token, c.record, ...c.carried, ...(c.responderCrl ? [c.responderCrl] : [])])
    assert(corpus.objects[id], `${c.id} ${id}`);
});

const actual = new Map(results(corpus).map(r => [r.id, r.actual]));
for (const c of corpus.cases) test(`name constraints delegates: ${c.id}`, () => assert.equal(actual.get(c.id), c.expected));

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const tlv = (tag, ...parts) => {
  const value = Buffer.concat(parts), size = [];
  for (let n = value.length; n > 0; n = Math.floor(n / 256)) size.unshift(n & 255);
  return Buffer.concat([Buffer.from(value.length < 128 ? [tag, value.length] : [tag, 128 | size.length, ...size]), value]);
};

// The history carries on a fault of the target only: an octet above 0x7f in the link of the delegate is a fault of the record.
test('an octet above 0x7f in the link of a delegate is not carried as a fault of the target', () => {
  const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64');
  const run = form => {
    const basic = d('ocsp-existing-good-K'), issuerDer = d('ca');
    const recordDer = tlv(0x30, Buffer.from('0a0100', 'hex'), tlv(0xa0, tlv(0x30, Buffer.from('06092b0601050507300101', 'hex'), tlv(0x04, basic))));
    const {decision, reasons, heldForm} = statusForHistory({kind: 'OCSP', recordDer, targetDer: d('tsa-existing'), issuerDer, responderDer: d(`K-${form}`),
      stateAt: corpus.receiptAt, knownAt: corpus.knownAt, policy: {issuerSha256: sha(issuerDer), sourceId: corpus.sourceId, compromiseMode: 'use-invalidity-date'},
      admittedReceipt: {recordSha256: sha(recordDer), sourceId: corpus.sourceId, observedAt: corpus.receiptAt}}, [], new Map(), {carryHeld: true});
    return [decision, reasons?.[0], heldForm];
  };
  assert.deepEqual(run('clean'), ['GOOD', undefined, 'ISSUER_NAME_FORM_UNSUPPORTED']);
  for (const form of ['seven', 'both']) assert.deepEqual(run(form), ['REJECTED', 'DER_MALFORMED', undefined], form);
});

// The certificate of an MTC CA is admitted by its hash, so the one of another corpus is given name constraints here: a directoryName
// that cannot be compared with the name of the target.
test('two reasons in the response of a delegate whose issuance is open have no effect beside a name form fault of an MTC target', () => {
  const mtc = JSON.parse(readFileSync(new URL('../vectors/raw-ocsp-reason-conflict.json', import.meta.url)));
  const d = id => Buffer.from(mtc.objects[id].derBase64, 'base64'), at = mtc.times.evaluatedAt;
  const parts = node => children(node).map(n => Buffer.from(raw(n)));
  const [tbs, ...rest] = parts(one(d('ca'), 0x30)), fields = parts(one(tbs, 0x30));
  const base = tlv(0xa4, tlv(0x30, tlv(0x31, tlv(0x30, Buffer.from('0603550403', 'hex'), tlv(0x14, Buffer.from('48e97374', 'hex'))))));
  const constraints = tlv(0x30, Buffer.from('0603551d1e0101ff', 'hex'), tlv(0x04, tlv(0x30, tlv(0xa1, tlv(0x30, base)))));
  fields[fields.length - 1] = tlv(0xa3, tlv(0x30, ...parts(children(one(fields.at(-1), 0xa3))[0]), constraints));
  const constrained = tlv(0x30, tlv(0x30, ...fields), ...rest);
  const mirror = whose => ({...structuredClone(mtc.mtcPolicy), cosigners: [...structuredClone(mtc.mtcPolicy.cosigners), {idHex: mtc.mirrorIdHex, role: 'mirror'}],
    ...(whose === 'responder' ? {requiredRoles: [...mtc.mtcPolicy.requiredRoles, 'mirror']} : {})});
  const run = (issuerDer, record, responderMtcPolicy, mtcPolicy = mirror('target')) => {
    const recordDer = d(record);
    const r = assessRawMtcStatus({kind: 'OCSP', recordDer, targetDer: d('target'), issuerDer, stateAt: at, knownAt: at, mtcPolicy,
      responderDer: d('responder'), responderMtcPolicy, policy: {issuerSha256: sha(issuerDer), sourceId: mtc.sourceId, crlDistributionPoint: null,
        compromiseMode: 'use-invalidity-date'}, admittedReceipt: {recordSha256: sha(recordDer), observedAt: at, sourceId: mtc.sourceId}});
    return `${r.decision} ${r.reasons[0]}`;
  };
  const CONFLICT = 'ocsp-delegate-signer-250-4-0', FORM = 'UNSUPPORTED MTC_TARGET_NAME_FORM_UNSUPPORTED';
  assert.equal(run(d('ca'), CONFLICT, mirror('responder')), 'INDETERMINATE MTC_COSIGNER_KEY_UNAVAILABLE');
  assert.equal(run(constrained, CONFLICT, mirror('responder')), FORM);
  assert.equal(run(constrained, CONFLICT, mirror('target')), 'REJECTED OCSP_REASON_CONFLICT');
  assert.equal(run(constrained, 'ocsp-delegate-signer-good', mirror('target')), FORM);
  // The key of the witness is missing: the issuance of the target alone is open, or both are.
  const unkeyed = roles => ({...structuredClone(mtc.mtcPolicy), requiredRoles: roles, cosigners: mtc.mtcPolicy.cosigners.map(({publicKeySpkiBase64, ...c}) =>
    c.role === 'witness' ? c : {...c, publicKeySpkiBase64})});
  const all = mtc.mtcPolicy.requiredRoles, few = all.filter(role => role !== 'witness');
  assert.equal(run(d('ca'), 'ocsp-delegate-signer-good', unkeyed(few), unkeyed(all)), 'INDETERMINATE MTC_COSIGNER_KEY_UNAVAILABLE');
  assert.equal(run(constrained, CONFLICT, unkeyed(few), unkeyed(all)), 'REJECTED OCSP_REASON_CONFLICT');
  assert.equal(run(constrained, CONFLICT, unkeyed(all), unkeyed(all)), FORM);
});

// A violation beside an octet above 0x7f refuses the link at once; only for a delegate does the entry learn of the octet first.
test('a violation beside an octet above 0x7f is passed on for a delegate only', () => {
  const of = id => certificate(Buffer.from(corpus.objects[id].derBase64, 'base64'));
  for (const [role, marks] of [['RESPONDER', ['DER_MALFORMED']], ['ISSUER', []]]) {
    const seen = [];
    assert.throws(() => pinnedLink(of('ca'), of('K-both'), role, {holdForm: form => seen.push(form)}), {code: 'DER_MALFORMED'});
    assert.deepEqual(seen, marks, role);
  }
});

test('an SLH-DSA key that cannot be read signs nothing as a carried delegate, and is not passed over as the admitted signer', () => {
  const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64'), issuer = certificate(d('ca-slh')), short = d('other-slh-short-clean');
  const record = tlv(0x30, Buffer.from('0a0100', 'hex'), tlv(0xa0, tlv(0x30, Buffer.from('06092b0601050507300101', 'hex'), tlv(0x04, d('ocsp-slh-good-L')))));
  const delegate = {slhDsaDelegate: {issuer, slhDsaCa: issuer}};
  assert.equal(ocspSignedBy(record, d('L-clean'), delegate), true);
  assert.equal(ocspSignedBy(record, short, delegate), false);
  assert.throws(() => ocspSignedBy(record, short, {slhDsaSigner: sha(short)}));
});
