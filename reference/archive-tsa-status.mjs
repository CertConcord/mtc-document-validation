import {certificate, slhDsaForbiddenUsage, slhDsaKeySet} from './cert-der.mjs';
import {admitCrlSigner, assertCrlSignerAki, crlSignedBy, parseCrl} from './crl-der.mjs';
import {admitOcspSigner, assertOcspSigningUsage, carriedDelegates, ocspSignedBy, parseOcsp} from './ocsp-der.mjs';
import {DerError, bitString, one} from './der.mjs';

// Sections 6.3, 6.5 and 6.6 with section 4.3. A CRL carried in the signature that
// verifies under an admitted archive TSA's issuer is evidence about that TSA,
// protected or not, and is used only negatively; trust still comes from admission.
// A CRL that does not verify, or that lists a revocation after its own issue,
// is ignored.
// An OCSP response the TSA's issuer signs directly counts the same way; one whose
// revocation time follows its producedAt is ignored.
// Section 4.3 with 6.3: an SLH-DSA TSA CA key is read only for an admitted TSA one of whose accepted
// entries (a.accepted, default the entry itself) has a policy with admitSlhDsa, and only under that
// entry's issuer certificate when its key is one of the SLH-DSA sets. Each CRL or response is read under
// the first entry's issuer as before, then under each such issuer in entry order, and counts under the
// first reading it verifies under. An ML-DSA or classical issuer adds no reading, so the option leaves
// its results unchanged.
// Section 6.3 with sections P1.2.6 and P4.3: an accepted entry may carry the certificate of its issuer's key-rollover signer,
// crlSignerDer for CRLs and ocspSignerDer for OCSP responses, admitted by the hash its policy names (crlSignerSha256,
// ocspSignerSha256) under the same rules as on TSA retirement (admitCrlSigner, admitOcspSigner) against that entry's issuer
// certificate. The signer is the relying party's own input: where retirement refuses because of its signer, this step
// refuses with the same code (a member without its pin is not admitted), and where retirement selects no record, no
// record counts. An SLH-DSA signer needs an SLH-DSA key of that issuer (otherwise a CRL signer is
// CRL_SIGNATURE_ALGORITHM_UNSUPPORTED and an OCSP signer adds no reading), admitSlhDsa (MTC_CLASSICAL_ALGORITHM_UNSUPPORTED)
// and a keyUsage without the bits of RFC 9909 section 6 (ISSUER_USAGE_UNPROVEN). Each admitted signer adds a reading after
// all the readings above, in entry order, so a record that verifies today counts as it does today. Signers come only from
// the accepted entries, so an archive entry no archive timestamp used gives none and is not checked, and a TSA never reads
// another entry's signer. Its records are negative evidence as the others are.
export function readings(a, issuer) {
  const list = [{issuer, slhDsaCa: null, crl: true, ocsp: true}];
  const seen = [];
  for (const e of a.accepted ?? [a]) {
    if (e?.policy?.admitSlhDsa !== true || !Buffer.isBuffer(e.issuerDer) || seen.some(d => d.equals(e.issuerDer))) continue;
    seen.push(e.issuerDer);
    try {
      const own = e.issuerDer.equals(a.issuerDer) ? issuer : certificate(e.issuerDer);
      if (slhDsaKeySet(own)) list.push({issuer: own, slhDsaCa: own, crl: true, ocsp: true});
    } catch (error) {
      if (!(error instanceof DerError)) throw error;
    }
  }
  for (const e of a.accepted ?? [a]) {
    for (const [field, pin, admit, kind] of [['crlSignerDer', 'crlSignerSha256', admitCrlSigner, 'crl'],
      ['ocspSignerDer', 'ocspSignerSha256', admitOcspSigner, 'ocsp']]) {
      if (e?.[field] === undefined) continue;
      if (!Buffer.isBuffer(e[field]) || !Buffer.isBuffer(e.issuerDer))
        throw new DerError(kind === 'crl' ? 'CRL_SIGNER_NOT_ADMITTED' : 'OCSP_SIGNER_NOT_ADMITTED');
      const own = e.issuerDer.equals(a.issuerDer) ? issuer : certificate(e.issuerDer);
      const signer = admit(certificate(e[field]), own, e.policy?.[pin]);
      let slhDsaCa = null, slhDsaSigner = null;
      if (slhDsaKeySet(signer) !== null) {
        if (slhDsaKeySet(own) === null) {
          if (kind === 'crl') throw new DerError('CRL_SIGNATURE_ALGORITHM_UNSUPPORTED');
          continue;
        }
        if (e.policy?.admitSlhDsa !== true) throw new DerError('MTC_CLASSICAL_ALGORITHM_UNSUPPORTED');
        const usage = signer.extensions.get('2.5.29.15');
        if (usage && slhDsaForbiddenUsage(bitString(one(usage.value, 0x03)).bytes)) throw new DerError('ISSUER_USAGE_UNPROVEN');
        slhDsaCa = own;
        slhDsaSigner = signer;
      }
      list.push({issuer: own, signer, signerDer: e[field], slhDsaCa, slhDsaSigner, crl: kind === 'crl', ocsp: kind === 'ocsp'});
    }
  }
  return list;
}

// The signer's own faults for a record its key verifies (sections P1.2.6 and P4.3): refused, never dropped.
const CRL_SIGNER_FAULTS = ['CRL_SIGNER_AKI', 'CRL_SIGNING_KEY_USAGE'];
const OCSP_SIGNER_FAULTS = ['OCSP_SIGNER_KEY_USAGE', 'OCSP_SIGNER_CA_CONSTRAINT'];

function revocations(admitted, crls, ocsps) {
  return admitted.map(a => {
    let target, issuer;
    try {
      target = certificate(a.tsaDer);
      issuer = certificate(a.issuerDer);
    } catch (error) {
      if (error instanceof DerError) return null;
      throw error;
    }
    const views = readings(a, issuer);
    let found = crls.flatMap(der => {
      for (const view of views) {
        if (!view.crl) continue;
        try {
          // A signer's reading counts only a CRL its key verifies, which then meets the CRL_SIGNER_AKI rule and cRLSign.
          if (view.signer) {
            if (!crlSignedBy(der, view.signer, {mlDsaIssuer: true, slhDsaCa: view.slhDsaSigner})) continue;
            assertCrlSignerAki(der, view.signer);
          }
          const crl = parseCrl({recordDer: der, target, issuer: view.signer ?? view.issuer, allowNoDistributionPoint: true,
            ignoreTargetDistributionPoint: true, negativeEvidence: true, mlDsaIssuer: true,
            slhDsaCa: view.signer ? view.slhDsaSigner : view.slhDsaCa});
          // Every entry the CRL lists for the serial counts (targetEntries).
          return crl.hasFutureRevocation ? [] : crl.targetEntries;
        } catch (error) {
          // A revocation group the reference cannot evaluate or a crlScope is refused, never dropped
          // with its CRL.
          if (error instanceof DerError &&
              !['CRL_TO_BE_REVOKED_UNSUPPORTED', 'CRL_REVOKED_GROUPS_UNSUPPORTED', 'CRL_SCOPE_UNSUPPORTED'].includes(error.code) &&
              !(view.signer && CRL_SIGNER_FAULTS.includes(error.code)))
            continue;
          throw error;
        }
      }
      return [];
    });
    // Signed by the issuer itself, or by a delegated responder whose certificate the
    // response carries and the issuer authorized (RFC 6960 section 4.2.2.2).
    // Exactly one carried certificate must serve as the delegate; more is ambiguous and ignored.
    // A signer's reading: a response it signs itself needs digitalSignature; a carried delegate may be one it issued,
    // and neither CA key is a delegate.
    const attempt = (der, responderDer, view) => {
      // A response the signer's key verifies needs its digitalSignature (OCSP_SIGNING_KEY_USAGE).
      if (view.signer && responderDer === undefined) {
        if (!ocspSignedBy(der, view.signerDer, {mlDsaIssuer: true, slhDsaSigner: view.slhDsaSigner?.sha256})) return null;
        assertOcspSigningUsage(view.signer);
      }
      try {
        if (view.signer && responderDer !== undefined &&
            [view.issuer.spkiDer, view.signer.spkiDer].some(k => certificate(responderDer).spkiDer.equals(k))) return null;
        return parseOcsp({recordDer: der, target, issuer: view.issuer, responderDer, mlDsaIssuer: true, negativeEvidence: true,
          slhDsaCa: view.slhDsaCa, ...(view.signer ? {ocspSigner: view.signer, slhDsaSigner: view.slhDsaSigner} : {})});
      } catch (error) {
        if (!(error instanceof DerError) || (view.signer && OCSP_SIGNER_FAULTS.includes(error.code))) throw error;
        return null;
      }
    };
    for (const der of ocsps) {
      let r = null;
      for (const view of views) {
        if (!view.ocsp) continue;
        r = attempt(der, undefined, view) ?? carriedDelegates(der, c => attempt(der, c, view), Boolean).selected;
        if (r) break;
      }
      // The SingleResponse thisUpdate is when the status is known correct (section 4.3): it
      // may not follow producedAt, and a revocation listed after it is ignored.
      // Every SingleResponse for the target counts; good and unknown contribute nothing.
      for (const single of r ? r.targetResponses : [])
        if (single.status === 'REVOKED' && single.thisUpdate <= r.producedAt &&
            single.revocationTime <= single.thisUpdate) found.push(single);
    }
    if (!found.length) return null;
    const timeBound = found.some(r => r.timeBound === true);
    // CertificateHold suspends the TSA from its date (RFC 5280 section 5.3.1);
    // it is not a revocation, and its release cannot be shown here.
    const holds = found.filter(r => r.reason === 6).map(r => r.revocationTime);
    const holdMicros = holds.length ? BigInt(Math.min(...holds)) * 1000000n : null;
    found = found.filter(r => r.reason !== 6);
    if (found.some(r => r.reason !== null && ![0, 1, 3, 4, 5].includes(r.reason)))
      throw new DerError('ARCHIVE_TSA_REASON_UNSUPPORTED');
    if (!found.length) return {revokedMicros: null, compromise: false, compromiseMicros: null, holdMicros, timeBound};
    // Verified CRLs may disagree; a later CRL may change the reason to keyCompromise
    // (RFC 5280 section 5.3.1). The revocation time is the earliest any of them
    // reports; any of them showing compromise (keyCompromise or an invalidityDate)
    // makes it a compromise, at the earliest such time.
    const revoked = found.reduce((t, r) => Math.min(t, r.revocationTime), Infinity);
    const compromised = found.filter(r => r.reason === 1 || r.invalidityDate !== null)
      .map(r => Math.min(r.revocationTime, r.invalidityDate ?? Infinity));
    const compromise = compromised.length > 0;
    return {revokedMicros: BigInt(revoked) * 1000000n, compromise,
      compromiseMicros: compromise ? BigInt(Math.min(...compromised)) * 1000000n : null, holdMicros, timeBound};
  });
}

// stamps, in chain order: {tsa (admitted index), lowerMicros, upperMicros, position, signature}.
// signature marks the signature timestamp at the head of the chain (section 6.2): its
// failures use the SIGNATURE_TSA_ codes instead of ARCHIVE_TSA_.
// position (default: the index) is shared by the parallel tokens of one JAdES arcTst;
// a cover must come from a later position.
// Returns per-stamp tsaStatus, the failure (code and decision) if any, and the
// newest position whose existence claims stay supported.
export function archiveTsaStatus({stamps, admitted, crls, ocsps = []}) {
  const status = revocations(admitted, crls, ocsps);
  const n = stamps.length;
  const pos = k => stamps[k].position ?? k;
  const lastPosition = n ? pos(n - 1) : -1;
  const result = new Array(n);
  // Newest first: a stamp whose TSA reports compromise at C needs a later stamp
  // from a different TSA, itself supported, whose upper bound precedes C.
  for (let k = n - 1; k >= 0; k--) {
    const {tsa, lowerMicros, upperMicros} = stamps[k];
    const r = status[tsa];
    if (!r) { result[k] = {tsaStatus: 'NOT_REVOKED_IN_EVIDENCE', supported: true}; continue; }
    if (r.revokedMicros !== null && lowerMicros >= r.revokedMicros) { result[k] = {tsaStatus: 'REVOKED', supported: false, fail: 'ARCHIVE_TSA_REVOKED'}; continue; }
    if (r.revokedMicros !== null && upperMicros >= r.revokedMicros) {
      result[k] = {tsaStatus: 'REVOCATION_OVERLAP', supported: false, fail: 'ARCHIVE_TSA_REVOCATION_OVERLAP', indeterminate: true};
      continue;
    }
    // A hold at or before the upper bound may cover the timestamp, released or not.
    if (r.holdMicros !== null && lowerMicros >= r.holdMicros) {
      result[k] = {tsaStatus: 'HELD', supported: false, fail: 'ARCHIVE_TSA_ON_HOLD', indeterminate: true};
      continue;
    }
    if (r.holdMicros !== null && upperMicros >= r.holdMicros) {
      result[k] = {tsaStatus: 'HOLD_OVERLAP', supported: false, fail: 'ARCHIVE_TSA_HOLD_OVERLAP', indeterminate: true};
      continue;
    }
    // An upper-bound revokedGroups time cannot show the stamp preceded the revocation or hold.
    if (r.timeBound) {
      result[k] = {tsaStatus: 'REVOCATION_TIME_UNKNOWN', supported: false, fail: 'CRL_REVOKED_GROUP_TIME_UNKNOWN', indeterminate: true};
      continue;
    }
    if (!r.compromise) { result[k] = {tsaStatus: r.revokedMicros === null ? 'HELD_AFTER' : 'REVOKED_AFTER', supported: true}; continue; }
    const cover = stamps.findIndex((s, j) => pos(j) > pos(k) && s.tsa !== tsa && result[j].supported &&
      s.upperMicros < r.compromiseMicros);
    if (cover >= 0) { result[k] = {tsaStatus: 'COMPROMISED_COVERED', coveredBy: pos(cover), supported: true}; continue; }
    result[k] = pos(k) === lastPosition
      ? {tsaStatus: 'COMPROMISED', supported: false, fail: 'ARCHIVE_TSA_COMPROMISED', indeterminate: true}
      : {tsaStatus: 'COMPROMISED', supported: false, fail: 'ARCHIVE_TSA_KEY_COMPROMISE'};
  }
  // A definite failure rejects; otherwise the first indeterminate one decides.
  // An archive timestamp's failure is reported before the signature timestamp's.
  const failed = result.filter((x, k) => x.fail && !stamps[k].signature).concat(result.filter((x, k) => x.fail && stamps[k].signature));
  const failure = failed.find(x => !x.indeterminate) ?? failed[0] ?? null;
  // The newest position whose stamps are all supported.
  let newest = -1;
  for (let p = lastPosition; p >= 0 && newest < 0; p--) {
    const at = stamps.map((_, k) => k).filter(k => pos(k) === p);
    if (at.length && at.every(k => result[k].supported)) newest = p;
  }
  if (failure && stamps[result.indexOf(failure)].signature) failure.fail = failure.fail.replace(/^ARCHIVE_TSA_/, 'SIGNATURE_TSA_');
  return {statuses: result.map(({tsaStatus, coveredBy}) => ({tsaStatus, ...(coveredBy === undefined ? {} : {coveredBy})})),
    failure: failure && {code: failure.fail, decision: failure.indeterminate ? 'INDETERMINATE' : 'REJECTED'},
    newestSupported: newest};
}

// Section 6.2 with 6.3, 6.5 and 6.6: the signature timestamp heads the chain at position 0
// and the archive timestamps follow; its TSA joins the admitted list once. Statuses, coveredBy
// and newestSupported are reported for the archive timestamps alone, with the signature
// timestamp's own status apart.
export function chainTsaStatus({signature, stamps, admitted, crls, ocsps = []}) {
  // Every TSA carries its accepted entries: the archive entry if an archive timestamp used it, none
  // otherwise, and for the signature timestamp's TSA also its entry. One TSA stays one entry.
  const used = new Set(stamps.map(s => s.tsa));
  const authorities = admitted.map((a, i) => ({...a, accepted: used.has(i) ? [a] : []}));
  let tsa = authorities.findIndex(a => a.tsaDer.equals(signature.tsaDer));
  if (tsa < 0) tsa = authorities.push({...signature, accepted: [signature]}) - 1;
  else authorities[tsa] = {...authorities[tsa], accepted: [...authorities[tsa].accepted, signature]};
  const result = archiveTsaStatus({admitted: authorities, crls, ocsps,
    stamps: [{tsa, signature: true, lowerMicros: signature.lowerMicros, upperMicros: signature.upperMicros, position: 0},
      ...stamps.map((s, k) => ({...s, position: (s.position ?? k) + 1}))]});
  const shifted = ({tsaStatus, coveredBy}) => ({tsaStatus, ...(coveredBy === undefined ? {} : {coveredBy: coveredBy - 1})});
  return {signatureStatus: shifted(result.statuses[0]), statuses: result.statuses.slice(1).map(shifted),
    failure: result.failure, newestSupported: result.newestSupported - 1};
}
