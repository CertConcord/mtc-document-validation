import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {archiveTsaStatus} from './archive-tsa-status.mjs';
import {certificate} from './cert-der.mjs';
import {crlSignedBy} from './crl-der.mjs';
import {children, content, one, raw} from './der.mjs';
import {ocspSignedBy} from './ocsp-der.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';

// The admitted key-rollover signer of a TSA CA whose SLH-DSA key the platform cannot read (one octet too short). A record that this
// signer may have signed is never passed over: the archive status step leaves the status open and TSA retirement refuses the
// record, both with the code of the record's signature algorithm. A record that another admitted key reads counts as it does without
// the signer. The signer is pinned by its hash, so the changed certificate needs no signature of its own.
const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-timestamp-slh-dsa-rollover.json', import.meta.url)));
const b64 = item => Buffer.from(item.base64, 'base64'), sha = bytes => createHash('sha256').update(bytes).digest('hex');
const S = 'slh-dsa-sha2-192s', GEN_TIME = 1796083200n * 1000000n;
const tlv = (tag, value) => {
  const size = [];
  for (let n = value.length; n > 0; n = Math.floor(n / 256)) size.unshift(n & 255);
  return Buffer.concat([Buffer.from(value.length < 128 ? [tag, value.length] : [tag, 128 | size.length, ...size]), value]);
};
// The certificate with the last octet of its public key removed.
const shortened = der => {
  const [tbs, ...rest] = children(one(der, 0x30)), fields = children(tbs), [algorithm, key] = children(fields[6]);
  const spki = tlv(0x30, Buffer.concat([raw(algorithm), tlv(0x03, content(key).subarray(0, -1))]));
  return tlv(0x30, Buffer.concat([tlv(0x30, Buffer.concat(fields.map((f, i) => i === 6 ? spki : raw(f)))), ...rest.map(raw)]));
};
const signerDer = b64(corpus.signers[`${S}/${S}`]), tsaDer = b64(corpus.tsas[S]), issuerDer = b64(corpus.cas[S]);
const short = shortened(signerDer);
const caught = fn => { try { return fn(); } catch (error) { return `throws ${error.code}`; } };

// The records: signed by the signer, by the CA itself, and by another signer of the CA, which nothing admits here.
const RECORDS = {signer: `signer:${S}/${S}/revoked-after`, CA: `${S}/revoked-after`, other: `signer:${S}/slh-dsa-shake-256s/revoked-after`};
const step = (kind, der, signer) => {
  const field = kind === 'crls' ? 'crlSigner' : 'ocspSigner';
  const entry = {tsaDer, issuerDer, policy: {...corpus.policies[S], admitSlhDsa: true, ...(signer ? {[`${field}Sha256`]: sha(signer)} : {})},
    ...(signer ? {[`${field}Der`]: signer} : {})};
  return archiveTsaStatus({admitted: [{...entry, accepted: [entry]}], crls: [], ocsps: [], [kind === 'crls' ? kind : 'ocsps']: [der],
    stamps: [{tsa: 0, lowerMicros: GEN_TIME, upperMicros: GEN_TIME + 1000000n}]});
};
const archive = (kind, record, signer) => caught(() => {
  const r = step(kind, b64(corpus[kind][RECORDS[record]]), signer);
  return `${r.statuses[0].tsaStatus} ${r.failure ? `${r.failure.decision} ${r.failure.code}` : 'supported'}`;
});
const retirement = (kind, signer) => caught(() => {
  const der = b64(corpus[kind][RECORDS.signer]), field = kind === 'crls' ? 'crlSigner' : 'ocspSigner', vectors = JSON.parse(readFileSync(new URL('../vectors/raw-timestamp-slh-dsa-rollover-cases.json', import.meta.url)));
  const r = assessRawTsaRetirement({responseDer: b64(corpus.responses[S]), coveredDer: b64(corpus.covered), tsaDer, issuerDer,
    timestampPolicy: {...corpus.policies[S], admitSlhDsa: true}, knownAt: vectors.knownAt, [kind === 'crls' ? 'crlDer' : 'ocspDer']: der, [`${field}Der`]: signer,
    admittedReceipt: {recordSha256: sha(der), sourceId: vectors.sourceId, observedAt: vectors.observedAt},
    sourcePolicy: {issuerSha256: sha(issuerDer), sourceId: vectors.sourceId, scope: kind === 'crls' ? 'DIRECT_ISSUER_COMPLETE_NO_CDP' : 'DIRECT_ISSUER_OCSP', [`${field}Sha256`]: sha(signer)}});
  return r.reasons.length ? `${r.decision} ${r.reasons[0]}` : r.decision;
});
const CODE = {crls: 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED', ocsp: 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED'};
const NONE = 'NOT_REVOKED_IN_EVIDENCE supported', AFTER = 'REVOKED_AFTER supported';
for (const kind of ['crls', 'ocsp']) {
  const rows = {'no signer': [undefined, NONE, AFTER, NONE], 'a right signer': [signerDer, AFTER, AFTER, NONE],
    'a signer whose key is not read': [short, `UNREAD_RECORD INDETERMINATE ${CODE[kind]}`, AFTER, NONE]};
  for (const [who, [signer, ...expected]] of Object.entries(rows)) test(`archive step, ${kind}, ${who}`, () =>
    assert.deepEqual(Object.keys(RECORDS).map(record => archive(kind, record, signer)), expected));
  // Nothing shows who signed a record of the unread signer, so it gives no issue time, whether its signature is whole or broken.
  test(`archive step, ${kind}, the issue time of a record`, () => {
    const whole = b64(corpus[kind][RECORDS.signer]), broken = Buffer.from(whole), byCa = b64(corpus[kind][RECORDS.CA]);
    broken[broken.length - 1] ^= 1;
    const at = (der, signer) => { const r = step(kind, der, signer); return [r.statuses[0].tsaStatus, r.latestRecordAt !== null]; };
    assert.deepEqual([whole, broken].map(der => at(der, short)), [['UNREAD_RECORD', false], ['UNREAD_RECORD', false]]);
    assert.equal(step(kind, whole, short).latestRecordAt, null);
    assert.equal(step(kind, broken, short).latestRecordAt, null);
    assert.deepEqual([[whole, signerDer], [broken, signerDer], [byCa, short]].map(x => at(...x)),
      [['REVOKED_AFTER', true], ['NOT_REVOKED_IN_EVIDENCE', false], ['REVOKED_AFTER', true]]);
  });
  test(`TSA retirement, ${kind}, a signer whose key is not read`, () => {
    assert.equal(retirement(kind, signerDer), 'BOUNDED_PRE_REVOCATION_CLAIM');
    assert.equal(retirement(kind, short), `UNSUPPORTED ${CODE[kind]}`);
  });
}

// A CRL that may be of the unread signer and does not list the TSA: its content decides whether it says nothing, and it gives no time.
test('archive step, crls, a CRL of the unread signer that does not list the TSA', () => {
  const [tbs, ...rest] = children(one(b64(corpus.crls[RECORDS.signer]), 0x30)), fields = children(tbs);
  const crlOf = extension => tlv(0x30, Buffer.concat([tlv(0x30, Buffer.concat(fields.flatMap((f, i) => f.tag === 0x30 && i === 5 ? [] :
    f.tag === 0xa0 ? [tlv(0xa0, tlv(0x30, Buffer.concat([...children(children(f)[0]).map(raw), extension])))] : [raw(f)]))), ...rest.map(raw)]));
  const unknown = critical => tlv(0x30, Buffer.concat([Buffer.from('06092b0601040181fd5901', 'hex'), Buffer.from(critical ? '0101ff' : '', 'hex'), tlv(0x04, Buffer.from('0500', 'hex'))]));
  assert.deepEqual([false, true].map(critical => { const r = step('crls', crlOf(unknown(critical)), short); return [r.statuses[0].tsaStatus, r.latestRecordAt]; }),
    [['NOT_REVOKED_IN_EVIDENCE', null], ['UNREAD_RECORD', null]]);
});

test('the signature check of a record names an unread key by the code of the record', () => {
  const crl = b64(corpus.crls[RECORDS.signer]), ocsp = b64(corpus.ocsp[RECORDS.signer]), ca = certificate(issuerDer), signer = certificate(short);
  assert.throws(() => crlSignedBy(crl, signer, {mlDsaIssuer: true, slhDsaCa: signer}), {code: CODE.crls});
  assert.throws(() => ocspSignedBy(ocsp, short, {mlDsaIssuer: true, slhDsaSigner: sha(short)}), {code: CODE.ocsp});
  // As a carried delegate it signs nothing; a record under another algorithm identifier is not its own.
  assert.equal(ocspSignedBy(ocsp, short, {mlDsaIssuer: true, slhDsaDelegate: {issuer: ca, slhDsaCa: ca}}), false);
  assert.equal(ocspSignedBy(b64(corpus.ocsp[RECORDS.other]), short, {mlDsaIssuer: true, slhDsaSigner: sha(short)}), false);
});
