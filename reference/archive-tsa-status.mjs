import {certificate} from './cert-der.mjs';
import {parseCrl} from './crl-der.mjs';
import {ocspCertificates, parseOcsp} from './ocsp-der.mjs';
import {DerError} from './der.mjs';

// Sections 6.3, 6.5 and 6.6 with section 4.3. A CRL carried in the signature that
// verifies under an admitted archive TSA's issuer is evidence about that TSA,
// protected or not, and is used only negatively; trust still comes from admission.
// A CRL that does not verify, or that lists a revocation after its own issue,
// is ignored.
// An OCSP response the TSA's issuer signs directly counts the same way; one whose
// revocation time follows its producedAt is ignored.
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
    const found = crls.flatMap(der => {
      try {
        const crl = parseCrl({recordDer: der, target, issuer, allowNoDistributionPoint: true, mlDsaIssuer: true});
        return crl.status === 'REVOKED' && !crl.hasFutureRevocation ? [crl] : [];
      } catch (error) {
        if (error instanceof DerError) return [];
        throw error;
      }
    });
    // Signed by the issuer itself, or by a delegated responder whose certificate the
    // response carries and the issuer authorized (RFC 6960 section 4.2.2.2).
    // Exactly one carried certificate must serve as the delegate; more is ambiguous and ignored.
    const attempt = (der, responderDer) => {
      try {
        return parseOcsp({recordDer: der, target, issuer, responderDer, mlDsaIssuer: true});
      } catch (error) {
        if (!(error instanceof DerError)) throw error;
        return null;
      }
    };
    for (const der of ocsps) {
      let r = attempt(der, undefined);
      if (!r) {
        const delegated = ocspCertificates(der).map(c => attempt(der, c)).filter(Boolean);
        r = delegated.length === 1 ? delegated[0] : null;
      }
      if (r && r.status === 'REVOKED' && r.revocationTime <= r.producedAt) found.push(r);
    }
    if (!found.length) return null;
    if (found.some(r => r.reason !== null && ![0, 1, 3, 4, 5].includes(r.reason)))
      throw new DerError('ARCHIVE_TSA_REASON_UNSUPPORTED');
    // Verified CRLs may disagree; a later CRL may change the reason to keyCompromise
    // (RFC 5280 section 5.3.1). The revocation time is the earliest any of them
    // reports; any of them showing compromise (keyCompromise or an invalidityDate)
    // makes it a compromise, at the earliest such time.
    const revoked = found.reduce((t, r) => Math.min(t, r.revocationTime), Infinity);
    const compromised = found.filter(r => r.reason === 1 || r.invalidityDate !== null)
      .map(r => Math.min(r.revocationTime, r.invalidityDate ?? Infinity));
    const compromise = compromised.length > 0;
    return {revokedMicros: BigInt(revoked) * 1000000n, compromise,
      compromiseMicros: compromise ? BigInt(Math.min(...compromised)) * 1000000n : null};
  });
}

// stamps, in chain order: {tsa (admitted index), lowerMicros, upperMicros, position}.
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
    if (lowerMicros >= r.revokedMicros) { result[k] = {tsaStatus: 'REVOKED', supported: false, fail: 'ARCHIVE_TSA_REVOKED'}; continue; }
    if (upperMicros >= r.revokedMicros) {
      result[k] = {tsaStatus: 'REVOCATION_OVERLAP', supported: false, fail: 'ARCHIVE_TSA_REVOCATION_OVERLAP', indeterminate: true};
      continue;
    }
    if (!r.compromise) { result[k] = {tsaStatus: 'REVOKED_AFTER', supported: true}; continue; }
    const cover = stamps.findIndex((s, j) => pos(j) > pos(k) && s.tsa !== tsa && result[j].supported &&
      s.upperMicros < r.compromiseMicros);
    if (cover >= 0) { result[k] = {tsaStatus: 'COMPROMISED_COVERED', coveredBy: pos(cover), supported: true}; continue; }
    result[k] = pos(k) === lastPosition
      ? {tsaStatus: 'COMPROMISED', supported: false, fail: 'ARCHIVE_TSA_COMPROMISED', indeterminate: true}
      : {tsaStatus: 'COMPROMISED', supported: false, fail: 'ARCHIVE_TSA_KEY_COMPROMISE'};
  }
  // A definite failure rejects; otherwise the first indeterminate one decides.
  const failed = result.filter(x => x.fail);
  const failure = failed.find(x => !x.indeterminate) ?? failed[0] ?? null;
  // The newest position whose stamps are all supported.
  let newest = -1;
  for (let p = lastPosition; p >= 0 && newest < 0; p--) {
    const at = stamps.map((_, k) => k).filter(k => pos(k) === p);
    if (at.length && at.every(k => result[k].supported)) newest = p;
  }
  return {statuses: result.map(({tsaStatus, coveredBy}) => ({tsaStatus, ...(coveredBy === undefined ? {} : {coveredBy})})),
    failure: failure && {code: failure.fail, decision: failure.indeterminate ? 'INDETERMINATE' : 'REJECTED'},
    newestSupported: newest};
}
