import {certificate, formFault, hasOcspNoCheck, publicKeyIdentity, slhDsaForbiddenUsage, slhDsaKeySet} from './cert-der.mjs';
import {admitCrlSigner, assertCrlSignerAki, crlContentFault, crlIssueTime, crlMayNameTarget, crlSignedBy, parseCrl, unreadCrl} from './crl-der.mjs';
import {admitOcspSigner, assertOcspSigningUsage, carriedDelegates, ocspAbout, ocspSignedBy, parseOcsp, responderStatusByCrl, unreadOcsp} from './ocsp-der.mjs';
import {DerError, bitString, greatest, least, one} from './der.mjs';
import {crlListsCompromise, ocspListsCompromise} from './status-record-listing.mjs';

// Sections 6.3, 6.5 and 6.6 with section 4.3. A CRL carried in the signature that
// verifies under an admitted archive TSA's issuer is evidence about that TSA,
// protected or not, and is used only negatively and for its issue time; trust still comes from admission.
// A signature outside the profile is checked only for attribution. A relevant record is unread if an admitted key signed
// it or the signer remains unresolved. It provides no time. The same holds when an admitted signer's key cannot be read.
// A record that a key of the TSA's CA verifies, but that cannot be assessed under any reading, leaves the timestamps of
// that TSA open with the record's own code, unless it says nothing about the TSA certificate (crlSilent). A response the CA
// signs itself counts whatever the digitalSignature bit of the CA certificate: RFC 5280 section 4.2.1.3 forbids verifying a
// CRL without cRLSign and states nothing like it for an OCSP response, and no positive result rests on the response.
// A verified CRL with a revocation group the reference cannot evaluate, a crlScope or a reason it does not support leaves the
// result UNSUPPORTED: after every REJECTED check, before an INDETERMINATE result.
// Section 4.3 with 6.3: an SLH-DSA TSA CA key is read only for an admitted TSA one of whose accepted
// entries (a.accepted, default the entry itself) has a policy with admitSlhDsa, and only under that
// entry's issuer certificate when its key is one of the SLH-DSA sets. Each CRL or response is read under
// the TSA's issuer (a.issuerDer, which chainTsaStatus sets for the signature timestamp's TSA), then under each such issuer
// in entry order; a CRL counts under the first reading it verifies under, and an OCSP response as stated below. An ML-DSA
// or classical issuer adds no SLH-DSA reading, so the option alone leaves its results unchanged.
// Section 6.3 with sections P1.2.6 and P4.3: an accepted entry may carry the certificate of its issuer's key-rollover signer,
// crlSignerDer for CRLs and ocspSignerDer for OCSP responses, admitted by the hash its policy names (crlSignerSha256,
// ocspSignerSha256) under the same rules as on TSA retirement (admitCrlSigner, admitOcspSigner) against that entry's issuer
// certificate. The signer is the relying party's own input: where retirement refuses because of its signer, this step
// refuses with the same code (a member without its pin is not admitted), and where retirement selects no record, no
// record counts. An SLH-DSA signer needs an SLH-DSA key of that issuer (otherwise a CRL signer is
// CRL_SIGNATURE_ALGORITHM_UNSUPPORTED and an OCSP signer is read only for attribution), admitSlhDsa (MTC_CLASSICAL_ALGORITHM_UNSUPPORTED)
// and a keyUsage without the bits of RFC 9909 section 6 (ISSUER_USAGE_UNPROVEN). Each admitted signer adds a reading after
// all the readings above, in entry order, so a record that verifies today counts as it does today. Signers come only from
// the accepted entries, so an archive entry no archive timestamp used gives none and its signer members are not checked,
// and a TSA never reads another entry's signer. Its records are negative evidence as the others are.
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
      // A signer pinned on an entry whose issuer certificate() cannot read is refused with that fault, as the signer cannot
      // be admitted.
      const own = e.issuerDer.equals(a.issuerDer) ? issuer : certificate(e.issuerDer);
      const signer = admit(certificate(e[field]), own, e.policy?.[pin]);
      let slhDsaCa = null, slhDsaSigner = null;
      if (slhDsaKeySet(signer) !== null) {
        if (slhDsaKeySet(own) === null) {
          if (kind === 'crl') throw new DerError('CRL_SIGNATURE_ALGORITHM_UNSUPPORTED');
          list.push({issuer: own, signer, crl: false, ocsp: true, attributeOnly: true});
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
  // Section 6.3: the records of a TSA are read under the CA certificate of every entry that accepted one of its tokens. After all the
  // readings above come the other accepted entries of this authority, those of the same TSA in other authorities
  // (a.acceptedIssuers) and the archive entries of the TSA that no archive timestamp used (a.otherIssuers), both set by
  // chainTsaStatus, so a record that verifies above counts there. One that cannot be read or whose key certificate() marked adds
  // no reading and no code; one already read above adds none.
  // A certificate counts as read when a reading above reads under it itself (not only through a rollover signer); an
  // accepted entry's issuer that gave no SLH-DSA reading is still read here. The time fault of an accepted entry's issuer is
  // held by the caller, whether it adds a reading or not.
  const done = [];
  for (const der of [...(a.accepted ?? []).map(e => e?.issuerDer), ...(a.acceptedIssuers ?? []), ...(a.otherIssuers ?? [])]) {
    if (!Buffer.isBuffer(der) || der.equals(a.issuerDer) || done.some(d => d.equals(der))) continue;
    done.push(der);
    if (list.some(v => !v.signer && v.issuer.x509.raw.equals(der))) continue;
    let other;
    try {
      other = certificate(der);
    } catch (error) {
      if (error instanceof DerError) continue;
      throw error;
    }
    if (!other.keyFault) list.push({issuer: other, slhDsaCa: null, crl: true, ocsp: true, other: true});
  }
  return list;
}

// The signer's own faults for a record its key verifies (sections P1.2.6 and P4.3): refused, never dropped.
const CRL_SIGNER_FAULTS = ['CRL_SIGNER_AKI', 'CRL_SIGNING_KEY_USAGE'];
const OCSP_SIGNER_FAULTS = ['OCSP_SIGNER_KEY_USAGE', 'OCSP_SIGNER_CA_CONSTRAINT'];

// Whether a verified CRL that cannot be assessed says nothing about the TSA certificate. A positive result never rests on a
// CRL without the TSA, so one whose entries and extensions can be read and do not name it has no effect. Any other fault,
// an unknown critical extension among them, may hide a statement. A reading ends at its first refusal, which may be one of the
// certificate it reads under or of the scope, so the content of the CRL is asked for its own faults as well (crlContentFault).
const UNLISTED = ['CRL_PARTITION_UNSUPPORTED', 'CRL_INDIRECT_UNSUPPORTED', 'CRL_REMOVE_FROM_COMPLETE_UNSUPPORTED', 'TSA_CRL_REVOCATION_AFTER_ISSUE', 'CRL_TIME_UNSUPPORTED',
  'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED', 'CRL_ISSUER_MISMATCH', 'CRL_SIGNING_KEY_USAGE', 'CRL_SIGNER_PRIVATE_KEY_USAGE', 'CRL_SIGNER_CERT_TIME'];
const crlSilent = (code, der, target, evaluatedAt) => (code === 'CRL_STATUS_REFERRAL_UNSUPPORTED' || UNLISTED.includes(code)) &&
  !crlMayNameTarget(der, target, {groupsAt: code === 'CRL_STATUS_REFERRAL_UNSUPPORTED' ? evaluatedAt : undefined});
// The scope of these excludes the TSA certificate, so their time does not count either (section 6.2).
const CRL_OUT_OF_SCOPE = ['CRL_STATUS_REFERRAL_UNSUPPORTED', 'CRL_PARTITION_UNSUPPORTED', 'CRL_INDIRECT_UNSUPPORTED'];

const faultyForm = der => { try { return formFault(certificate(der)) !== null; } catch (error) { if (error instanceof DerError) return false; throw error; } };

const UNSUPPORTED_RECORDS = ['CRL_TO_BE_REVOKED_UNSUPPORTED', 'CRL_REVOKED_GROUPS_UNSUPPORTED', 'CRL_SCOPE_UNSUPPORTED'];

// The answer of ask, which is asked once.
const once = ask => { let answer; return () => answer ??= ask(); };

// The result's latestRecordAt is the latest issue time (thisUpdate or producedAt, seconds) of a verified record about one of
// the TSAs, whatever its status and whether or not it can be assessed, or null. An ignored record has no time. unread: for
// each TSA the code of its first record that cannot be assessed, or null. unsupported: for each TSA the code of its first CRL
// among UNSUPPORTED_RECORDS, or else of a reason that is not supported, or null. listing: for each TSA the kind and the code of its
// first unread or unsupported record that lists its certificate for a possible compromise of the key, or null.
function revocations(admitted, crls, ocsps, evaluatedAt) {
  let latestRecordAt = null;
  const seen = at => { if (at !== null) latestRecordAt = Math.max(latestRecordAt ?? at, at); };
  const unread = admitted.map(() => null), unsupported = admitted.map(() => null), listing = admitted.map(() => null);
  const reasonUnsupported = r => r.reason !== null && ![0, 1, 3, 4, 5, 6].includes(r.reason);
  const found = admitted.map((a, index) => {
    let target, issuer;
    // A TSA certificate that cannot be read shows no absence of revocation: its status is unread with the code of its
    // refusal. Its version fault is held back as on the other negative readings: a revocation the records list counts, and
    // without one the status is unread with DER_MALFORMED (profile section P1.2.19).
    try {
      target = certificate(a.tsaDer);
    } catch (error) {
      if (!(error instanceof DerError)) throw error;
      unread[index] ??= error.code;
      return null;
    }
    if (target.versionFault) unread[index] ??= 'DER_MALFORMED';
    try {
      issuer = certificate(a.issuerDer);
    } catch (error) {
      if (error instanceof DerError) return null;
      throw error;
    }
    // The TSA's CA is pinned by the caller. A CA key that certificate() marked (keyFault: an EC key that is no point, an RSA key
    // that breaks the rules of profile section P6.1) verifies nothing, so a record of that key shows nothing and is not dropped
    // unseen: the status is unread (CERT_MALFORMED), as for a time fault of the CA below. The other readings of readings() (an
    // admitted key-rollover signer, an SLH-DSA CA of an accepted entry with admitSlhDsa) are still admitted and read, and a
    // revocation they prove counts.
    if (issuer.keyFault) unread[index] ??= 'CERT_MALFORMED';
    // A validity or privateKeyUsagePeriod time of the TSA's CA with an octet above 0x7f (timeFault) is held as the TSA's own
    // mark is: its records are read, a listed revocation counts, and otherwise the status is unread (profile section P1.2.20).
    if (issuer.timeFault) unread[index] ??= issuer.timeFault;
    // Every record that leaves the status of this TSA unread or unsupported passes here, a second one too: the first code of each kind
    // is kept. record: {lists, first}: lists() says whether the record lists the certificate for a possible compromise, and first is
    // the first code that the record gave, which stands for it, also when another reading finds the listing.
    const recordOf = lists => ({first: null, lists: once(lists)});
    const leave = (kind, code, record) => {
      if (code === null) return;
      record.first ??= {unsupported: kind === unsupported, code};
      // The reason of an entry that was read gives its code after those of the records (below).
      if (kind === unread || code !== 'ARCHIVE_TSA_REASON_UNSUPPORTED') kind[index] ??= code;
      if (listing[index] === null && record.lists()) listing[index] = record.first;
    };
    const views = readings(a, issuer);
    // The certificate of another entry of the same TSA with a time fault is held as the TSA's CA is (profile section
    // P1.2.20): a revocation it proves counts, and otherwise the status is unread.
    for (const view of views) if (view.other && view.issuer.timeFault) unread[index] ??= view.issuer.timeFault;
    // The same holds for the CA certificate of every accepted entry, also when it adds no reading.
    for (const e of a.accepted ?? []) {
      if (Buffer.isBuffer(e.issuerDer) && readable(e.issuerDer)) unread[index] ??= certificate(e.issuerDer).timeFault;
    }
    let found = crls.flatMap(der => {
      const record = recordOf(() => crlListsCompromise(der, target));
      // proven: a reading that verified the CRL refused it, so its issue time counts.
      // issuers: the CA certificate or signer of each reading that refused it.
      let refused = null, proven = false, attributed = null;
      const issuers = [];
      for (const view of views) {
        if (!view.crl) continue;
        const signer = view.signer ?? view.issuer;
        const path = {mlDsaIssuer: true, slhDsaCa: view.signer ? view.slhDsaSigner : view.slhDsaCa};
        try {
          // A signer's reading counts only a CRL its key verifies, which then meets the CRL_SIGNER_AKI rule and cRLSign.
          if (view.signer) {
            let signed;
            try { signed = crlSignedBy(der, signer, path); }
            catch (error) {
              // The signer's key cannot be read, so the CRL may be its own: the status is unread, and as nothing shows who signed it,
              // it gives no time.
              if (!(error instanceof DerError)) throw error;
              refused ??= error.code;
              issuers.push(view.signer);
              continue;
            }
            if (!signed) {
              attributed ??= unreadCrl(der, target, signer, path);
              continue;
            }
            assertCrlSignerAki(der, view.signer);
          }
          const crl = parseCrl({recordDer: der, target, issuer: view.signer ?? view.issuer, allowNoDistributionPoint: true,
            ignoreTargetDistributionPoint: true, negativeEvidence: true, mlDsaIssuer: true, holdTimes: true,
            slhDsaCa: view.signer ? view.slhDsaSigner : view.slhDsaCa});
          if (crl.hasFutureRevocation) { refused = 'TSA_CRL_REVOCATION_AFTER_ISSUE'; proven = true; issuers.push(view.signer ?? view.issuer); break; }
          seen(crl.thisUpdate);
          // A scope flag written 00 (scopeForm) is held back as on the other negative readings: a revocation the CRL lists
          // still counts, and without one that refuses the timestamp the CRL cannot be assessed (DER_MALFORMED, crlContentFault below).
          if (crl.scopeForm && !crl.targetEntries.length) leave(unread, crl.scopeForm, record);
          // A time with an octet above 0x7f outside what lists the TSA (timeForm) is held the same way, and the CRL is also
          // unread when it lists the TSA, so a listed revocation that does not refuse the timestamp leaves it open.
          if (crl.timeForm) leave(unread, crl.timeForm, record);
          // A statement beside the TSA's listing whose issuer cannot be compared (nameFormNeighbour), whatever its time, is held the
          // same way: the listed entries count, and the CRL is unread, so a listing that does not refuse the timestamp leaves it open.
          if (crl.nameFormNeighbour) leave(unread, 'CRL_ISSUER_NAME_FORM_UNSUPPORTED', record);
          // So is every other fault of the CRL's own content (crlContentFault).
          leave(unread, crlContentFault(der, (view.signer ?? view.issuer).subject), record);
          if (crl.targetEntries.some(reasonUnsupported)) leave(unsupported, 'ARCHIVE_TSA_REASON_UNSUPPORTED', record);
          // Every entry the CRL lists for the serial counts (targetEntries).
          return crl.targetEntries;
        } catch (error) {
          // A revocation group the reference cannot evaluate or a crlScope is refused, never dropped
          // with its CRL, and the other records are still read.
          if (error instanceof DerError && UNSUPPORTED_RECORDS.includes(error.code)) {
            leave(unsupported, error.code, record);
            seen(crlIssueTime(der));
            return [];
          }
          if (error instanceof DerError &&
              !(view.signer && CRL_SIGNER_FAULTS.includes(error.code))) {
            if (view.signer || crlSignedBy(der, signer, path)) {
              refused ??= error.code;
              proven = true;
              issuers.push(signer);
            } else attributed ??= unreadCrl(der, target, signer, path);
            continue;
          }
          throw error;
        }
      }
      if (refused === null) {
        if (attributed) {
          leave(unread, attributed.code, record);
          seen(attributed.at);
        }
        return [];
      }
      const clean = issuers.every(issuer => crlContentFault(der, issuer.subject) === null);
      const silent = clean && crlSilent(refused, der, target, evaluatedAt);
      if (!silent) leave(unread, refused, record);
      // A CRL with statusReferrals is no source of status, so it gives no time when it lists the TSA either.
      const timeless = CRL_OUT_OF_SCOPE.includes(refused) && (silent || (clean && refused === 'CRL_STATUS_REFERRAL_UNSUPPORTED'));
      if (proven && !timeless) seen(crlIssueTime(der));
      return [];
    });
    // Signed by the issuer itself, or by a delegated responder whose certificate the
    // response carries and the issuer authorized (RFC 6960 section 4.2.2.2).
    // Exactly one carried certificate must serve as the delegate; with more the response cannot be assessed.
    // A signer's reading: a response it signs itself needs digitalSignature; a carried delegate may be one it issued,
    // and neither CA key is a delegate.
    // Every refusal of a response, in reading order, with the CA of its reading, whose target identifier the response's
    // statements use, and whether a reading verified the response (proven); marks: the CAs of the readings that found a delegate whose key certificate() marked.
    let refusals = [], marks = [];
    const refuse = (code, view, proven = true) => { refusals.push({code, issuer: view.issuer, proven}); };
    const attribute = (der, view) => {
      const fault = unreadOcsp(der, target, view.issuer, view.signer ?? view.issuer, {mlDsaIssuer: true,
        slhDsaSigner: view.slhDsaSigner ?? view.slhDsaCa, crossAlgorithm: view.attributeOnly});
      if (fault) refusals.push({...fault, issuer: view.issuer});
    };
    // A delegate without id-pkix-ocsp-nocheck serves only when a CRL read here shows its own status (RFC 6960 section
    // 4.2.2.2.1, profile section P1.2.7): a complete CRL that the delegate's issuer signs, not before producedAt. One such
    // CRL that shows it revoked or on hold at or before producedAt is enough for its response to have no effect. A delegate
    // with nocheck is not checked: its response can only take a positive result away. The CRLs are read only when no carried
    // certificate serves without them (byCrl), so a CRL never makes a usable response ambiguous. Returns the time of the latest CRL used.
    let unresolved = false;
    const statusOfDelegate = (view, byCrl, responder, delegateIssuer, producedAt, slhDsaCa) => {
      if (hasOcspNoCheck(responder)) return null;
      if (!byCrl) unresolved = true;
      let shownAt = null;
      for (const der of byCrl ? crls : []) {
        try {
          if (delegateIssuer === view.signer) assertCrlSignerAki(der, delegateIssuer);
          const crl = responderStatusByCrl({crl: {der, compromiseMode: 'use-invalidity-date'}, responder, issuer: delegateIssuer,
            producedAt, tsaPath: {slhDsaCa}, formAdmitted: true});
          shownAt = Math.max(shownAt ?? crl.thisUpdate, crl.thisUpdate);
        } catch (error) {
          if (!(error instanceof DerError) || ['RESPONDER_REVOKED', 'RESPONDER_HELD'].includes(error.code)) throw error;
        }
      }
      if (shownAt === null) throw new DerError('RESPONDER_REVOCATION_UNRESOLVED');
      return shownAt;
    };
    const attempt = (der, responderDer, view, byCrl = false) => {
      let verified = false, shownAt = null;
      // A response the signer's key verifies needs its digitalSignature (OCSP_SIGNING_KEY_USAGE).
      if (view.attributeOnly) {
        if (responderDer === undefined) attribute(der, view);
        return null;
      }
      if (view.signer && responderDer === undefined) {
        let signed;
        try { signed = ocspSignedBy(der, view.signerDer, {mlDsaIssuer: true, slhDsaSigner: view.slhDsaSigner?.sha256}); }
        catch (error) {
          // The signer's key cannot be read, so the response may be its own: it is refused as one that cannot be assessed, without a
          // time, as nothing shows who signed it.
          if (!(error instanceof DerError)) throw error;
          refuse(error.code, view, false);
          return null;
        }
        if (!signed) {
          attribute(der, view);
          return null;
        }
        assertOcspSigningUsage(view.signer);
      }
      const read = attributeOnly => parseOcsp({recordDer: der, target, issuer: view.issuer, responderDer, mlDsaIssuer: true,
        negativeEvidence: true, formAdmitted: true, holdTimes: true, deferResponderNameForm: true, markedDelegate: true, holdData: true,
        slhDsaCa: view.slhDsaCa, attributeOnly, onVerified: () => { verified = true; seen(shownAt); },
        responderStatus: (...delegate) => { shownAt = statusOfDelegate(view, byCrl, ...delegate); },
        ...(view.signer ? {ocspSigner: view.signer, slhDsaSigner: view.slhDsaSigner} : {})});
      try {
        if (view.signer && responderDer !== undefined &&
            [view.issuer.spkiDer, view.signer.spkiDer].some(k => certificate(responderDer).spkiDer.equals(k))) return null;
        return read(false);
      } catch (error) {
        if (!(error instanceof DerError) || (view.signer && OCSP_SIGNER_FAULTS.includes(error.code))) throw error;
        // A delegate of the TSA's CA whose role and status hold but whose key certificate() marked: nothing shows who signed
        // the response, so it leaves the status unread (CERT_MALFORMED), gives no time and no revocation (profile section
        // P6.3). It is the one response that does not verify and is not ignored: such a delegate's answer may be a
        // revocation that counted before the key was refused. A verified failure of another delegate of the same response
        // comes first, with its time. One whose name form cannot be compared (markedNoEffect) has no effect.
        if (error.markedNoEffect) return null;
        if (error.markedDelegate) { marks.push(view.issuer); return null; }
        // Proven are a response that a key of the TSA's CA signs itself, and one of a delegate whose role and signature hold.
        // Any other delegate's role or identity is not proven, so its response has no effect, whatever it says; profile
        // section P6.3 gives the reason for each kind.
        // A delegate refused only because its directoryName cannot be compared is reported after its role and signature hold.
        // One with a fault of its ResponseData is refused after the same checks (heldData); it gives no time, and none of the CRL
        // that shows the status of the delegate, when that fault is in the version, producedAt or the number of fields.
        if (error.heldData && !error.heldData.timeless) seen(shownAt);
        if (verified || error.heldData || error.code === 'RESPONDER_NAME_FORM_UNSUPPORTED' || (responderDer === undefined && (view.signer ||
            ocspSignedBy(der, view.issuer.x509.raw, {mlDsaIssuer: true, slhDsaSigner: view.slhDsaCa?.sha256})))) refuse(error.code, view, !error.heldData?.timeless);
        else if (responderDer === undefined) attribute(der, view);
        else if (error.code !== 'OCSP_SIGNATURE_INVALID') {
          try {
            read(true);
          } catch (fault) {
            if (!(fault instanceof DerError) || (view.signer && OCSP_SIGNER_FAULTS.includes(fault.code))) throw fault;
            if (fault.markedDelegate) marks.push(view.issuer);
            if (fault.recordAttribution) {
              const {at} = fault.recordAttribution;
              refusals.push({...fault.recordAttribution, at: at === null ? null : Math.max(at, shownAt ?? at), issuer: view.issuer});
            }
          }
        }
        return null;
      }
    };
    // A CertID names a CA by its name and the bits of its public key, so the OCSP readings are taken in groups of one CA name and key, in the order of
    // each group's first reading. Within a group the first reading that assesses a response counts; without one, the
    // group's first refusal whose CA the response speaks about, with its time; without one, a marked delegate under such a
    // CA leaves the status unread with no time. A refusal under a CA the response does not speak about (silent) neither
    // counts nor hides a later one. The results of all groups count, in group order (the first unread code stands), and
    // one group's assessment does not hide another's refusal or statements. With one group this is the first reading.
    const groups = [];
    for (const view of views) {
      if (!view.ocsp) continue;
      const group = groups.find(g => g[0].issuer.subject.equals(view.issuer.subject) &&
        g[0].issuer.publicKeyBits.equals(view.issuer.publicKeyBits));
      if (group) group.push(view); else groups.push([view]);
    }
    for (const {der, record} of Array.from(ocsps, der => ({der, record: {first: null, lists: null}}))) for (const group of groups) {
      // The CAs of a group have one name and key, so each refusal and each marked delegate of the group has this answer.
      record.lists = once(() => ocspListsCompromise(der, target, group[0].issuer));
      let r = null;
      refusals = [];
      marks = [];
      for (const view of group) {
        r = attempt(der, undefined, view);
        if (r) break;
        unresolved = false;
        // On the archive path a carried delegate with a version or cA form fault serves as a right one, and
        // when a right certificate is accepted beside it, the right one is the delegate. Then, as a second and separate step, a
        // held delegate, whose link has a name constraints fault (heldLink), takes no part when one without such a fault is left.
        const choose = byCrl => {
          const rows = carriedDelegates(der, c => { const r = attempt(der, c, view, byCrl); return r && {r, c}; }, Boolean, true).signers;
          const right = rows.filter(x => !faultyForm(x.c));
          const first = right.length && right.length < rows.length ? right : rows;
          const clean = first.filter(x => !x.r.heldLink);
          const pick = clean.length && clean.length < first.length ? clean : first;
          return {signers: pick.map(x => x.r), selected: pick.length === 1 ? pick[0].r : null};
        };
        let delegates = choose(false);
        if (!delegates.signers.length && unresolved && crls.length) delegates = choose(true);
        r = delegates.selected;
        if (r) break;
        if (delegates.signers.length > 1) refuse('TSA_OCSP_RESPONDER', view);
      }
      if (!r) {
        const heard = refusals.map(x => ({...x, about: ocspAbout(der, target, x.issuer)})).filter(x => x.malformed || !x.about.silent);
        if (heard.length) {
          leave(unread, heard[0].code, record);
          const verified = heard.find(x => x.proven);
          if (verified) seen(verified.about.at);
          for (const refusal of heard) seen(refusal.at ?? null);
        } else if (marks.some(m => !ocspAbout(der, target, m).silent)) leave(unread, 'CERT_MALFORMED', record);
      }
      // The SingleResponse thisUpdate is when the status is known correct (section 4.3): it may not follow producedAt, and
      // no revocation may follow it. Such times contradict each other, so the statement cannot be assessed; an unknown
      // status states nothing.
      // A held time with an octet above 0x7f (timeForm, as for a CRL): the stated revocation counts and the response is unread.
      if (r?.timeForm) leave(unread, r.timeForm, record);
      // Every SingleResponse for the target counts; good and unknown contribute only the time.
      for (const single of r ? r.targetResponses : []) {
        const revoked = single.status === 'REVOKED';
        const early = single.thisUpdate > r.producedAt;
        if (early || (revoked && single.revocationTime > single.thisUpdate)) {
          if (single.status !== 'UNKNOWN') leave(unread, early ? 'TSA_OCSP_THIS_UPDATE_AFTER_PRODUCED' : 'TSA_OCSP_REVOCATION_AFTER_THIS_UPDATE', record);
          seen(Math.max(r.producedAt, single.thisUpdate));
          continue;
        }
        seen(r.producedAt);
        // Two different reasons (OCSP_REASON_CONFLICT) each count as a statement, and the response cannot be assessed.
        if (revoked) for (const reason of single.conflictingReasons ?? [single.reason]) found.push({...single, reason});
        if (revoked && single.conflictingReasons) leave(unread, 'OCSP_REASON_CONFLICT', record);
        if (revoked && (single.conflictingReasons ?? [single.reason]).some(reason => reasonUnsupported({reason}))) leave(unsupported, 'ARCHIVE_TSA_REASON_UNSUPPORTED', record);
      }
    }
    if (!found.length) return null;
    const timeBound = found.some(r => r.timeBound === true);
    // CertificateHold suspends the TSA from its date (RFC 5280 section 5.3.1);
    // it is not a revocation, and its release cannot be shown here.
    const holds = found.filter(r => r.reason === 6).map(r => r.revocationTime);
    const holdMicros = holds.length ? BigInt(least(holds)) * 1000000n : null;
    found = found.filter(r => r.reason !== 6);
    const known = found.filter(r => !reasonUnsupported(r));
    if (known.length < found.length) unsupported[index] ??= 'ARCHIVE_TSA_REASON_UNSUPPORTED';
    found = known;
    if (!found.length) return {revokedMicros: null, compromise: false, compromiseMicros: null, compromiseTimeBound: false, holdMicros, timeBound};
    // Verified CRLs may disagree; a later CRL may change the reason to keyCompromise
    // (RFC 5280 section 5.2.4). The revocation time is the earliest any of them
    // reports; any of them showing compromise (keyCompromise, no reason, or an invalidityDate)
    // makes it a compromise, at the earliest such time. RFC 3161 section 4 point 1: without the reasonCode extension the
    // tokens signed with the key are not relied on, here also for an OCSP response; the stated reason unspecified (0) is an ordinary revocation.
    const revoked = found.reduce((t, r) => Math.min(t, r.revocationTime), Infinity);
    const compromising = found.filter(r => r.reason === 1 || r.reason === null || r.invalidityDate !== null);
    const compromised = compromising.map(r => Math.min(r.revocationTime, r.invalidityDate ?? Infinity));
    const compromise = compromised.length > 0;
    return {revokedMicros: BigInt(revoked) * 1000000n, compromise,
      compromiseMicros: compromise ? BigInt(least(compromised)) * 1000000n : null,
      compromiseTimeBound: compromising.some(r => r.timeBound === true), holdMicros, timeBound};
  });
  return Object.assign(found, {latestRecordAt, unread, unsupported, listing});
}

// The codes that stand when an archive TSA certificate's form fault is held (profile section P1.2.19).
export const ARCHIVE_HELD_STANDS = ['ARCHIVE_TSA_REVOKED', 'ARCHIVE_TSA_KEY_COMPROMISE', 'SIGNATURE_TSA_KEY_COMPROMISE'];

// The result of a document archive entry with a held form fault: the result stands when its first reason is one of
// ARCHIVE_HELD_STANDS, each of which rejects, and is otherwise REJECTED with the held code. Only the identifying hash of the
// document is kept. form null leaves the result as it is. result carries reason (the signature entries) or reasons (ERS).
const IDENTIFIERS = ['signedDataSha256', 'jwsSha256', 'pdfSha256', 'evidenceSha256'];
export function heldArchiveOutcome(result, form) {
  if (form === null || form === undefined) return result;
  const many = Array.isArray(result.reasons);
  const first = many ? result.reasons[0] : result.reason;
  if (ARCHIVE_HELD_STANDS.includes(first)) return result;
  const kept = Object.fromEntries(IDENTIFIERS.filter(name => result[name] !== undefined).map(name => [name, result[name]]));
  return {decision: 'REJECTED', ...(many ? {reasons: [form]} : {reason: form}), ...kept};
}
// The outcome of a document entry whose signer has a held name constraints fault (profile section P1.2.19): a REJECTED result stands,
// and in place of any other one, an unsupported TSA record or a positive result included, the fault's code is reported.
export function heldSignerOutcome(result, form) {
  if (form === null || form === undefined || result.decision === 'REJECTED') return result;
  const kept = Object.fromEntries(IDENTIFIERS.filter(name => result[name] !== undefined).map(name => [name, result[name]]));
  return {decision: form.endsWith('_UNSUPPORTED') ? 'UNSUPPORTED' : 'REJECTED', reason: form, ...kept};
}

// The identity of the key of a TSA certificate, or null for a certificate that cannot be read or whose key is marked, but for
// an EC point of the right width, the hybrid form included, which publicKeyIdentity compares first.
const keyOf = der => {
  try { return publicKeyIdentity(certificate(der)); } catch (error) { if (error instanceof DerError) return null; throw error; }
};

// stamps, in chain order: {tsa (admitted index), lowerMicros, upperMicros, position, signature, held}.
// held marks an archive timestamp whose TSA certificate form fault is held.
// signature marks the signature timestamp at the head of the chain (section 6.2): its
// failures use the SIGNATURE_TSA_ codes instead of ARCHIVE_TSA_.
// position (default: the index) is shared by the parallel tokens of one JAdES arcTst;
// a cover must come from a later position, or be a later stamp of the same value (an evidence record) at one position.
// A stamp that no other one covers in this sense is a last one; parallel values can give several.
// A compromise is one of the key: that of a TSA certificate in admitted counts for every one in admitted with the same
// public key (publicKeyIdentity), from the earliest such time, and only a stamp made with another key covers it. A revocation
// that is no compromise, a hold and a record that is unread or unsupported stay with their own certificate, but for a record that
// lists the certificate for a possible compromise: it leaves every certificate in admitted with the same key open.
// Returns per-stamp tsaStatus, the failure (code, decision REJECTED, UNSUPPORTED or INDETERMINATE, and unread for a record that
// cannot be assessed) if any, and the newest position whose existence claims stay supported.
export function archiveTsaStatus({stamps, admitted, crls, ocsps = [], evaluatedAt = Infinity}) {
  if (evaluatedAt !== Infinity && !Number.isSafeInteger(evaluatedAt)) throw new TypeError('evaluatedAt must be an integer number of seconds');
  const status = revocations(admitted, crls, ocsps, evaluatedAt);
  // One text for each key; a certificate without a key identity is compared as a whole.
  const keys = admitted.map(a => keyOf(a.tsaDer) ?? `certificate ${a.tsaDer.toString('hex')}`), sameKey = (a, b) => keys[a] === keys[b];
  // The compromise of each key: the earliest time stated for one of its certificates.
  const compromises = new Map();
  status.forEach((r, i) => {
    if (!r?.compromise) return;
    const other = compromises.get(keys[i]);
    compromises.set(keys[i], {compromise: true, compromiseTimeBound: other?.compromiseTimeBound || r.compromiseTimeBound,
      compromiseMicros: other && other.compromiseMicros <= r.compromiseMicros ? other.compromiseMicros : r.compromiseMicros});
  });
  const known = status.map((r, i) => compromises.has(keys[i]) ? {revokedMicros: r?.revokedMicros ?? null, holdMicros: r?.holdMicros ?? null,
    timeBound: r?.timeBound === true, ...compromises.get(keys[i])} : r);
  // The first such record of each key, in the order of admitted. It proves no compromise.
  const listings = new Map();
  status.listing.forEach((entry, i) => { if (entry && !listings.has(keys[i])) listings.set(keys[i], entry); });
  const n = stamps.length;
  const pos = k => stamps[k].position ?? k;
  const lastPosition = n ? pos(n - 1) : -1;
  const follows = (j, k) => pos(j) > pos(k) || (j > k && pos(j) === pos(k) && stamps[k].value !== undefined && stamps[j].value === stamps[k].value);
  const isLast = k => !stamps.some((_, j) => follows(j, k));
  const result = new Array(n);
  // Newest first: a stamp whose TSA key is compromised at C needs a later stamp
  // made with another key, itself supported, whose upper bound precedes C.
  for (let k = n - 1; k >= 0; k--) {
    const {tsa, lowerMicros, upperMicros} = stamps[k];
    const r = known[tsa];
    let unread = status.unread[tsa], unsupported = status.unsupported[tsa];
    // The codes of the certificate itself come first.
    if (unread === null && unsupported === null && listings.has(keys[tsa])) {
      const {unsupported: kind, code} = listings.get(keys[tsa]);
      if (kind) unsupported = code; else unread = code;
    }
    // A timestamp that the readable records leave standing is open while a record about its TSA cannot be assessed. Such a
    // record may show an earlier revocation or a compromise, so, as after a hold, no later timestamp covers it. The same holds
    // for an unsupported record.
    const open = (tsaStatus, code) => ({tsaStatus, supported: false, fail: code, indeterminate: true, unread: true});
    // A timestamp whose TSA certificate form fault is held (profile section P1.2.19) is open in the same way: its records about
    // its own TSA still decide, but its time covers no compromise of another TSA and claims no existence.
    const stands = value => {
      result[k] = unsupported !== null ? open('UNSUPPORTED_RECORD', unsupported)
        : unread !== null ? open('UNREAD_RECORD', unread) : stamps[k].held ? open('FORM_HELD', 'DER_MALFORMED')
        : {...value, supported: true};
    };
    if (!r) { stands({tsaStatus: 'NOT_REVOKED_IN_EVIDENCE'}); continue; }
    if (r.revokedMicros !== null && lowerMicros >= r.revokedMicros) { result[k] = {tsaStatus: 'REVOKED', supported: false, fail: 'ARCHIVE_TSA_REVOKED'}; continue; }
    const covers = state => !r.compromise ? -1 : stamps.findIndex((s, j) => follows(j, k) && !sameKey(s.tsa, tsa) && result[j][state] &&
      s.upperMicros < r.compromiseMicros);
    const cover = covers('supported'), openCover = covers('unread');
    // An uncovered compromise of a stamp that is no last one rejects, whatever else leaves the stamp open.
    if (r.compromise && cover < 0 && openCover < 0 && !isLast(k)) {
      result[k] = {tsaStatus: 'COMPROMISED', supported: false, fail: 'ARCHIVE_TSA_KEY_COMPROMISE'};
      continue;
    }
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
    if (!r.compromise) { stands({tsaStatus: r.revokedMicros === null ? 'HELD_AFTER' : 'REVOKED_AFTER'}); continue; }
    // The unknown time of a compromise stated for another certificate of the key is only an upper bound, so the cover may be
    // too late; without a cover before that bound there is none.
    if (cover >= 0 && r.compromiseTimeBound) {
      result[k] = {tsaStatus: 'REVOCATION_TIME_UNKNOWN', supported: false, fail: 'CRL_REVOKED_GROUP_TIME_UNKNOWN', indeterminate: true};
      continue;
    }
    if (cover >= 0) { stands({tsaStatus: 'COMPROMISED_COVERED', coveredBy: pos(cover)}); continue; }
    // A cover that is itself open neither covers the compromise nor shows that nothing does.
    if (openCover >= 0) { result[k] = {...result[openCover]}; continue; }
    result[k] = {tsaStatus: 'COMPROMISED', supported: false, fail: 'ARCHIVE_TSA_COMPROMISED', indeterminate: true};
  }
  // A definite failure rejects; otherwise an unsupported record of any admitted TSA, in their order, and then the first
  // indeterminate failure decides.
  // An archive timestamp's failure is reported before the signature timestamp's.
  const failed = result.filter((x, k) => x.fail && !stamps[k].signature).concat(result.filter((x, k) => x.fail && stamps[k].signature));
  const unsupported = status.unsupported.find(code => code !== null);
  const failure = failed.find(x => !x.indeterminate) ?? (unsupported === undefined ? failed[0] : null) ?? null;
  // The newest position whose stamps are all supported.
  let newest = -1;
  for (let p = lastPosition; p >= 0 && newest < 0; p--) {
    const at = stamps.map((_, k) => k).filter(k => pos(k) === p);
    if (at.length && at.every(k => result[k].supported)) newest = p;
  }
  if (failure && stamps[result.indexOf(failure)].signature) failure.fail = failure.fail.replace(/^ARCHIVE_TSA_/, 'SIGNATURE_TSA_');
  return {statuses: result.map(({tsaStatus, coveredBy}) => ({tsaStatus, ...(coveredBy === undefined ? {} : {coveredBy})})),
    failure: failure ? {code: failure.fail, decision: failure.indeterminate ? 'INDETERMINATE' : 'REJECTED',
      ...(failure.unread ? {unread: true} : {})} : unsupported === undefined ? null : {code: unsupported, decision: 'UNSUPPORTED'},
    newestSupported: newest, supported: result.map(x => x.supported), latestRecordAt: status.latestRecordAt};
}

// Whether certificate() reads der (a DER fault gives false).
const readable = der => {
  try {
    certificate(der);
    return true;
  } catch (error) {
    if (error instanceof DerError) return false;
    throw error;
  }
};

// Section 6.2 with 6.3, 6.5 and 6.6: the signature timestamp heads the chain at position 0
// and the archive timestamps follow; its TSA joins the admitted list once. Statuses, coveredBy
// and newestSupported are reported for the archive timestamps alone, with the signature
// timestamp's own status apart.
// record: {entry, stamps}, the evidence records over all of these with the one TSA entry that admits them. Each of their stamps
// has its attribute (from 0, in the order in which the attributes cover each other) and its value within the attribute; they take
// the positions after the archive timestamps, one for each attribute. recordStands says that all of theirs stand, and a coveredBy
// past the archive timestamps is the position of an attribute.
export function chainTsaStatus({signature, stamps, admitted, crls, ocsps = [], record = null, evaluatedAt}) {
  // Every TSA carries its accepted entries: the archive entry if an archive timestamp used it, none
  // otherwise, and for the signature timestamp's TSA also its entry.
  const used = new Set(stamps.map(s => s.tsa));
  const authorities = admitted.map((a, i) => ({...a, accepted: used.has(i) ? [a] : []}));
  // The signature timestamp joins the TSA's first used archive entry, or else its first entry, whatever their order.
  const same = authorities.map((a, i) => i).filter(i => authorities[i].tsaDer.equals(signature.tsaDer));
  let tsa = same.find(i => used.has(i)) ?? same[0] ?? -1;
  // The CA certificate of every other archive entry of the signature timestamp's TSA that no archive timestamp used is read
  // after the others (readings), so such an entry takes nothing away. The signature entry's CA is the first reading when the
  // TSA has no used archive entry, and the used entry's otherwise, each only when it can be read (below). Both accepted a token,
  // so readings() reads the other one too.
  const others = authorities.filter((a, i) => i !== tsa && !used.has(i) && a.tsaDer.equals(signature.tsaDer));
  if (tsa < 0) tsa = authorities.push({...signature, accepted: [signature]}) - 1;
  else {
    // A CA that cannot be read gives no first reading, whether an archive timestamp used its entry or not: the first readable
    // one, in this order, is read first, and the others after it.
    const entry = authorities[tsa], open = entry.accepted.length === 0;
    const candidates = open ? [signature, entry, ...others] : [entry, signature, ...others];
    const first = candidates.find(c => readable(c.issuerDer)) ?? candidates[0];
    authorities[tsa] = {...first, accepted: [...entry.accepted, signature],
      otherIssuers: candidates.filter(c => c !== first).map(c => c.issuerDer)};
  }
  // The record's entry stays apart from an archive entry of the same TSA, so each is read under its own CA certificate first.
  const recordTsa = record ? authorities.push({...record.entry, accepted: [record.entry]}) - 1 : -1;
  // Entries of one TSA that stay apart (a second used archive entry, the record's entry) are read under each other's CA too.
  const issuersOf = a => authorities.filter(b => b.tsaDer.equals(a.tsaDer)).flatMap(b => b.accepted.map(e => e.issuerDer));
  // After them every group reads the CA certificates of the archive entries of its TSA that no archive timestamp used.
  const unusedOf = a => admitted.filter((b, i) => !used.has(i) && b.tsaDer.equals(a.tsaDer)).map(b => b.issuerDer);
  for (const [i, a] of authorities.entries()) if (a.accepted.length) {
    const acceptedIssuers = issuersOf(a), otherIssuers = [...(a.otherIssuers ?? []), ...unusedOf(a)];
    // As for the signature timestamp, a CA that cannot be read gives no first reading: the first readable one takes its place.
    const issuerDer = readable(a.issuerDer) ? a.issuerDer : [...acceptedIssuers, ...otherIssuers].find(readable) ?? a.issuerDer;
    authorities[i] = {...a, issuerDer, acceptedIssuers, otherIssuers};
  }
  const after = Math.max(-1, greatest(stamps.map((s, k) => s.position ?? k))) + 2;
  const result = archiveTsaStatus({admitted: authorities, crls, ocsps, evaluatedAt,
    stamps: [{tsa, signature: true, lowerMicros: signature.lowerMicros, upperMicros: signature.upperMicros, position: 0},
      ...stamps.map((s, k) => ({...s, position: (s.position ?? k) + 1})),
      ...(record?.stamps ?? []).map(({attribute, ...s}) => ({...s, tsa: recordTsa, position: after + attribute}))]});
  // The proven upper bound of the first archive timestamp whose tokens are all supported, the latest of them; null for none.
  let firstSupportedUpperMicros = null, newestSupported = -1;
  const place = (s, k) => s.position ?? k, supported = result.supported.slice(1, 1 + stamps.length);
  for (const p of [...new Set(stamps.map(place))].sort((a, b) => a - b)) {
    const at = stamps.map((_, k) => k).filter(k => place(stamps[k], k) === p);
    if (!at.every(k => supported[k])) continue;
    firstSupportedUpperMicros ??= at.map(k => stamps[k].upperMicros).reduce((a, b) => (b > a ? b : a));
    newestSupported = p;
  }
  const shifted = ({tsaStatus, coveredBy}) => ({tsaStatus, ...(coveredBy === undefined ? {} : {coveredBy: coveredBy - 1})});
  return {signatureStatus: shifted(result.statuses[0]), statuses: result.statuses.slice(1, 1 + stamps.length).map(shifted), recordStands: result.supported.slice(1 + stamps.length).every(Boolean),
    failure: result.failure, newestSupported, firstSupportedUpperMicros, latestRecordAt: result.latestRecordAt};
}

// Sections 6.2 to 6.6, after every other check: a TSA certificate, or the certificate of its CA, that ended before the evaluation
// time supports its timestamp only when a later one proves that the timestamp existed by that end. steps, in the order of the
// evidence: {authorities: the admitted TSA entries of the step, upperMicros: its proven upper bound}. The parallel tokens of a step
// must all hold and do not cover each other; their latest upper bound counts.
export function assertTsaCertificatesCovered(evaluatedAt, steps) {
  let coveredBy = null;
  for (const {authorities, upperMicros} of [...steps].reverse()) {
    for (const {tsaDer, issuerDer} of authorities) {
      const end = Math.min(certificate(tsaDer).validUntil, certificate(issuerDer).validUntil);
      if (evaluatedAt > end && (coveredBy === null || coveredBy > BigInt(end) * 1000000n)) throw new DerError('TSA_CERT_OUT_OF_BOUNDS');
    }
    if (coveredBy === null || upperMicros < coveredBy) coveredBy = upperMicros;
  }
}
