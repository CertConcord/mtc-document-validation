import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {certificate, OID} from './cert-der.mjs';
import {parseCrl} from './crl-der.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';

const coherent = JSON.parse(readFileSync(new URL(
  '../vectors/coherent-document-evidence.json', import.meta.url)));
const renewal = JSON.parse(readFileSync(new URL(
  '../vectors/coherent-ers-renewal.json', import.meta.url)));
const vectors = JSON.parse(readFileSync(new URL(
  '../vectors/raw-tsa-retirement.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const frozen = (item, field = 'base64') => {
  const bytes = Buffer.from(item[field], 'base64');
  if (item.bytes !== undefined) assert.equal(bytes.length, item.bytes);
  assert.equal(sha(bytes), item.sha256);
  return bytes;
};
const {objects, policy: timestampPolicy} = coherent.timestamp;
const tsaDer = frozen(objects.tsa, 'derBase64');
const issuerDer = frozen(objects.issuer, 'derBase64');
const originalSignature = frozen(coherent.original_core.objects.signature);
const originalDocument = frozen(coherent.original_core.objects.document);
const priorToken = frozen(coherent.ers.objects.document.token);
const sourcePolicy = {issuerSha256: timestampPolicy.issuerSha256,
  sourceId: vectors.sourceId, scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'};
const signed = {
  initial: {responseDer: frozen(objects.response, 'derBase64'),
    requestDer: frozen(objects.request, 'derBase64'),
    coveredDer: originalSignature},
  renewal: {responseDer: frozen(renewal.renewal.response),
    requestDer: frozen(renewal.renewal.request), coveredDer: priorToken},
};

test('frozen CRLs are original signed controls for the same no-CDP TSA', () => {
  assert.equal(vectors.format, 'original-rfc3161-tsa-retirement-crl-v1');
  assert.equal(vectors.sourceCorpus, 'vectors/coherent-document-evidence.json');
  assert.equal(vectors.renewalCorpus, 'vectors/coherent-ers-renewal.json');
  assert.equal(Object.keys(vectors.crls).length, 16);
  assert.equal(vectors.cases.length, 27);
  const tsa = certificate(tsaDer);
  const issuer = certificate(issuerDer);
  assert(!tsa.extensions.has(OID.crlDistributionPoints));
  assert.equal(tsa.issuer.equals(issuer.subject), true);
  assert.equal(tsa.x509.verify(issuer.x509.publicKey), true);
  for (const [name, item] of Object.entries(vectors.crls)) {
    const bytes = frozen(item, 'derBase64');
    if (['v1-entry-extension', 'v1-crl-extension'].includes(name)) {
      assert.throws(() => parseCrl({recordDer: bytes, target: tsa, issuer,
        allowNoDistributionPoint: true}), {code: 'CRL_VERSION_REQUIRED'}, name);
      continue;
    }
    assert.throws(() => parseCrl({recordDer: bytes, target: tsa, issuer}),
      {code: 'CRL_TARGET_SCOPE_UNPROVEN'}, name);
    const parsed = parseCrl({recordDer: bytes, target: tsa, issuer,
      allowNoDistributionPoint: true});
    assert.equal(parsed.distributionPoint, null, name);
    assert.equal(parsed.targetSerial, tsa.serial, name);
    assert.equal(parsed.recordSha256, item.sha256, name);
    if (name === 'invalidity-between-tokens')
      assert.equal(parsed.invalidityDate, Date.parse('2026-11-27T20:00:00Z') / 1000);
    if (name === 'unrelated-future-revocation') {
      assert.equal(parsed.status, 'GOOD');
      assert.equal(parsed.hasFutureRevocation, true);
    }
  }
});

test('signed timestamp and CRL reasons remain bounded observations', async t => {
  for (const vector of vectors.cases) {
    await t.test(vector.id, () => {
      const crlDer = frozen(vectors.crls[vector.crl], 'derBase64');
      const received = Buffer.from(crlDer);
      const source = {...sourcePolicy};
      const receipt = {recordSha256: sha(received), sourceId: vectors.sourceId,
        observedAt: vectors.observedAt};
      let knownAt = vectors.knownAt;
      const token = {...signed[vector.timestamp]};
      switch (vector.id) {
        case 'receipt-missing': break;
        case 'receipt-wrong-source': receipt.sourceId = 'unadmitted'; break;
        case 'receipt-wrong-record':
          receipt.recordSha256 = vectors.crls.compromise.sha256; break;
        case 'receipt-before-crl': receipt.observedAt = 0; break;
        case 'crl-not-yet-known': knownAt = 1795814520; break;
        case 'crl-signature-tampered': received[received.length - 1] ^= 1; break;
        case 'timestamp-covered-bytes-wrong': token.coveredDer = originalDocument; break;
        case 'source-issuer-unadmitted': source.issuerSha256 = '0'.repeat(64); break;
        case 'request-omitted': delete token.requestDer; break;
      }
      const actual = assessRawTsaRetirement({...token,
        tsaDer, issuerDer, crlDer: received, timestampPolicy,
        sourcePolicy: source,
        admittedReceipt: vector.id === 'receipt-missing' ? null : receipt,
        knownAt});
      assert.equal(actual.decision, vector.expected);
      assert.deepEqual(actual.reasons, vector.reason ? [vector.reason] : []);
      assert.equal(actual.crlSha256, sha(received));
      if (vector.crl === 'invalidity-between-tokens')
        assert.equal(actual.invalidityDate, Date.parse('2026-11-27T20:00:00Z') / 1000);
      for (const forbidden of ['VALID', 'knowledgeThrough', 'documentValidity',
        'poeUpperBoundMicros'])
        assert(!Object.hasOwn(actual, forbidden));
      if (actual.decision === 'BOUNDED_PRE_REVOCATION_CLAIM')
        assert(BigInt(actual.claimedUpperBoundMicros) <
          BigInt(actual.revocationTime) * 1_000_000n);
    });
  }
});

test('the retained request is read once and a missing cutoff is input failure', () => {
  const crlDer = frozen(vectors.crls.cessation, 'derBase64');
  const base = {...signed.initial, tsaDer, issuerDer, crlDer,
    timestampPolicy, sourcePolicy,
    admittedReceipt: {recordSha256: sha(crlDer), sourceId: vectors.sourceId,
      observedAt: vectors.observedAt}, knownAt: vectors.knownAt};
  let reads = 0;
  Object.defineProperty(base, 'requestDer', {enumerable: true, get() {
    reads++;
    return signed.initial.requestDer;
  }});
  assert.equal(assessRawTsaRetirement(base).decision, 'BOUNDED_PRE_REVOCATION_CLAIM');
  assert.equal(reads, 1);
  assert.throws(() => assessRawTsaRetirement({...base, knownAt: undefined}),
    {code: 'TSA_RETIREMENT_INPUT'});
});

test('a caller cannot silently activate no-CDP scope or replace signed bytes', () => {
  const crlDer = frozen(vectors.crls.cessation, 'derBase64');
  const base = {...signed.initial, tsaDer, issuerDer, crlDer,
    timestampPolicy, sourcePolicy,
    admittedReceipt: {recordSha256: sha(crlDer), sourceId: vectors.sourceId,
      observedAt: vectors.observedAt}, knownAt: vectors.knownAt};
  assert.throws(() => assessRawTsaRetirement({...base,
    sourcePolicy: {...sourcePolicy, scope: 'DIRECT_ISSUER'}}),
    {code: 'TSA_RETIREMENT_INPUT'});
  assert.throws(() => assessRawTsaRetirement({...base, crlDer: new Uint16Array(2)}),
    {code: 'TSA_RETIREMENT_INPUT'});
});

// The TSA retirement entry is gated at knownAt (TSA_RETIREMENT). Its signatures are RSA (tier B), so with the
// default tiers at knownAt 1795824000 the claim stands. With the rsa deadline set to knownAt, a direct call without
// post-quantum coverage is INDETERMINATE, never a silent positive conclusion. The signatures were made by then: the
// two certificates from their notBefore 1795732436, the CRL at its thisUpdate 1795814580 and the token at its
// genTime, before knownAt. An upper bound at knownAt is refused; knownAt - 1, after all of them, admits them.
test('a direct TSA retirement call at the classical deadline needs post-quantum coverage', () => {
  const crlDer = frozen(vectors.crls.cessation, 'derBase64');
  const knownAt = vectors.knownAt;
  const base = {...signed.initial, tsaDer, issuerDer, crlDer, timestampPolicy, sourcePolicy,
    admittedReceipt: {recordSha256: sha(crlDer), sourceId: vectors.sourceId, observedAt: vectors.observedAt}, knownAt};
  const classicalDeadlines = {rsa: knownAt};
  const claim = assessRawTsaRetirement(base);
  assert.equal(claim.decision, 'BOUNDED_PRE_REVOCATION_CLAIM');
  assert.ok(BigInt(claim.claimedUpperBoundMicros) <= BigInt(knownAt - 1) * 1_000_000n);
  for (const der of [tsaDer, issuerDer]) assert.equal(certificate(der).x509.publicKey.asymmetricKeyType, 'rsa');
  assert.ok(parseCrl({recordDer: crlDer, target: certificate(tsaDer), issuer: certificate(issuerDer),
    allowNoDistributionPoint: true}).thisUpdate <= knownAt - 1);
  const denied = assessRawTsaRetirement({...base, classicalDeadlines});
  assert.equal(denied.decision, 'INDETERMINATE');
  assert.deepEqual(denied.reasons, ['TSA_RETIREMENT_CLASSICAL_DEADLINE_NO_POE']);
  const cover = upper => assessRawTsaRetirement({...base, classicalDeadlines,
    classicalCoverage: () => ({coverUpperBound: upper})});
  assert.deepEqual(cover(knownAt).reasons, ['TSA_RETIREMENT_CLASSICAL_DEADLINE_NO_POE']);
  assert.equal(cover(knownAt - 1).decision, 'BOUNDED_PRE_REVOCATION_CLAIM');
  assert.throws(() => assessRawTsaRetirement({...base, classicalCoverage: 'later'}),
    {code: 'MTC_CLASSICAL_DEADLINE_CONFIG'});
});
