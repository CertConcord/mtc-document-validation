import {certificate, admittedIssuer, admittedMtcIssuer, digest, outerSignatureAlgorithm} from './cert-der.mjs';
import {DerError} from './der.mjs';
import {parseOcsp} from './ocsp-der.mjs';
import {parseCrl, combineBaseAndDelta, freshestUris} from './crl-der.mjs';
import {admittedPolicy, assessRawMtcIssuance, mtcCaName, mtcProofForm} from './raw-mtc-issuance.mjs';
import {assessMtcSignerIssuance, assessRawMtcRelativeIssuance} from './raw-mtc-relative.mjs';
import {snapshotMtcBuffer} from './raw-mtc-native-bytes.mjs';

const time = value => Number.isSafeInteger(value) && value >= 0;
const hash = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const name = value => typeof value === 'string' && value.length > 0;
const fail = code => { const error = new Error(code); error.code = code; throw error; };
const decision = (status, reason, observation = {}) => ({decision: status,
  reasons: reason ? [reason] : [], ...observation});

// Admitted policy, issuer and receipt are caller-supplied trust inputs. This
// function verifies their binding to original DER, never their provenance or
// the completeness of all status changes through knownAt.
// negativeEvidence (section 6.2 conflict records only): the parsers read the record as a
// revocation statement, without the rules that protect only a positive conclusion
// (distribution-point scope, partitions, duplicates, nextUpdate, an unmatched nonce).
// deltaDer (draft-66): a delta CRL for the base recordDer, from the target's freshestCRL URI that
// policy.deltaDistributionPoint admits, with its own admittedDeltaReceipt.
function assessStatus({kind, recordDer, targetDer, issuerDer, responderDer,
  requestDer, stateAt, knownAt, policy, admittedReceipt, deltaDer, admittedDeltaReceipt, crlIssuerDer}, admitTarget, directMtcCa, negativeEvidence = false) {
  if (!['OCSP', 'CRL'].includes(kind) || ![recordDer, targetDer, issuerDer].every(Buffer.isBuffer) ||
      (responderDer !== undefined && !Buffer.isBuffer(responderDer)) ||
      (requestDer !== undefined && !Buffer.isBuffer(requestDer)) ||
      (crlIssuerDer !== undefined && (!Buffer.isBuffer(crlIssuerDer) || kind !== 'CRL' || !hash(policy?.crlIssuerSha256))) ||
      (deltaDer !== undefined && (!Buffer.isBuffer(deltaDer) || kind !== 'CRL' || negativeEvidence ||
        (policy?.deltaDistributionPoint !== undefined && !name(policy.deltaDistributionPoint)))) ||
      !time(stateAt) || !time(knownAt) || knownAt < stateAt ||
      !policy || !hash(policy.issuerSha256) || !name(policy.sourceId) ||
      (kind === 'CRL' && !name(policy.crlDistributionPoint)) ||
      !['use-invalidity-date', 'revocation-time-only'].includes(policy.compromiseMode))
    fail('RAW_STATUS_INPUT');

  const recordSha256 = digest(recordDer);
  let observation, baseThisUpdate = null;
  try {
    const target = certificate(targetDer);
    const issuer = certificate(issuerDer);
    const admission = admitTarget(target, issuer, policy, stateAt, kind);
    // An indirect CRL issuer for an ordinary target (RFC 5280 sections 5.2.5 and 6.3.3).
    // Its certificate is admitted by crlIssuerSha256 and is issued one level below the target's issuer;
    // its own status is not checked, as that admission is the premise that covers it.
    let crlIssuer = null;
    if (crlIssuerDer !== undefined) {
      if (directMtcCa || deltaDer !== undefined || negativeEvidence) throw new DerError('CRL_INDIRECT_UNSUPPORTED');
      crlIssuer = certificate(crlIssuerDer);
      if (crlIssuer.sha256 !== policy.crlIssuerSha256) throw new DerError('CRL_ISSUER_NOT_ADMITTED');
      let signed = false;
      try { signed = crlIssuer.x509.verify(issuer.x509.publicKey); } catch { signed = false; }
      if (!crlIssuer.issuer.equals(issuer.subject) || !signed) throw new DerError('CRL_ISSUER_NOT_AUTHORIZED');
    }
    observation = kind === 'OCSP'
      ? parseOcsp({recordDer, target, issuer, responderDer, requestDer, directMtcCa, negativeEvidence,
        mtcResponder: admission?.mtcResponder === true})
      : parseCrl({recordDer, target, issuer, directMtcCa, ...(crlIssuer ? {crlIssuer} : {}), ...(negativeEvidence
        ? {negativeEvidence, allowNoDistributionPoint: true, ignoreTargetDistributionPoint: true} : {})});
    if (negativeEvidence) observation = earliestRevocation(observation, policy.compromiseMode);
    // The admitted URI must be one the certificate lists (draft-63: mirrors); it is the one reported.
    if (kind === 'CRL' && !negativeEvidence) {
      if (!observation.distributionPoints.includes(policy.crlDistributionPoint) ||
          (observation.partitionDistributionPoints && !observation.partitionDistributionPoints.includes(policy.crlDistributionPoint)))
        throw new DerError('CRL_DISTRIBUTION_NOT_ADMITTED');
      observation = {...observation, distributionPoint: policy.crlDistributionPoint};
      if (deltaDer !== undefined) {
        const delta = parseCrl({recordDer: deltaDer, target, issuer, directMtcCa, allowDelta: true});
        baseThisUpdate = observation.thisUpdate;
        const combined = combineBaseAndDelta(observation, delta);
        // The pair is checked first; the delta then needs an admitted freshestCRL URI of the target.
        if (!freshestUris(target).includes(policy.deltaDistributionPoint)) throw new DerError('CRL_DISTRIBUTION_NOT_ADMITTED');
        observation = {...combined, distributionPoint: policy.crlDistributionPoint,
          deltaDistributionPoint: policy.deltaDistributionPoint};
      }
    }
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    const unresolved = ['OCSP_TARGET_NOT_FOUND', 'OCSP_NONCE_REQUEST_MISSING',
      'OCSP_RESPONSE_UNAVAILABLE',
      'RESPONDER_REVOCATION_UNRESOLVED', 'CRL_TARGET_SCOPE_UNPROVEN',
      'CRL_DISTRIBUTION_NOT_ADMITTED'].includes(error.code);
    const unsupported = error.code.endsWith('_UNSUPPORTED') || error.code === 'DER_UNSUPPORTED';
    return {kind, recordSha256, stateAt, knownAt,
      ...decision(unresolved ? 'INDETERMINATE' : unsupported ? 'UNSUPPORTED' : 'REJECTED', error.code)};
  }
  const observed = {kind, stateAt, knownAt, ...observation};
  // A signed CRL cannot list any revocation processed after its issue date,
  // including an entry for a certificate other than the selected target.
  if (kind === 'CRL' && observation.hasFutureRevocation)
    return decision('REJECTED', 'CRL_REVOCATION_AFTER_ISSUE', observed);
  if (admittedReceipt === undefined || admittedReceipt === null)
    return decision('INDETERMINATE', 'RECEIPT_MISSING', observed);
  if (!hash(admittedReceipt.recordSha256) || !time(admittedReceipt.observedAt) ||
      !name(admittedReceipt.sourceId)) fail('RAW_STATUS_RECEIPT');
  if (admittedReceipt.recordSha256 !== recordSha256)
    return decision('REJECTED', 'RECEIPT_RECORD_MISMATCH', observed);
  if (admittedReceipt.sourceId !== policy.sourceId)
    return decision('INDETERMINATE', 'SOURCE_NOT_ADMITTED', observed);
  const recordIssuedAt = kind === 'OCSP' ? observation.producedAt : baseThisUpdate ?? observation.thisUpdate;
  if (admittedReceipt.observedAt < recordIssuedAt)
    return decision('REJECTED', 'RECEIPT_BEFORE_RECORD', observed);
  if (admittedReceipt.observedAt > knownAt)
    return decision('INDETERMINATE', 'RECORD_NOT_YET_KNOWN', observed);
  if (kind === 'OCSP' && observation.producedAt > knownAt)
    return decision('INDETERMINATE', 'RESPONSE_AFTER_KNOWLEDGE_CUTOFF', observed);
  // The delta's own receipt, under the same rules as the base's.
  if (deltaDer !== undefined) {
    if (admittedDeltaReceipt === undefined || admittedDeltaReceipt === null)
      return decision('INDETERMINATE', 'RECEIPT_MISSING', observed);
    if (!hash(admittedDeltaReceipt.recordSha256) || !time(admittedDeltaReceipt.observedAt) ||
        !name(admittedDeltaReceipt.sourceId)) fail('RAW_STATUS_RECEIPT');
    if (admittedDeltaReceipt.recordSha256 !== observation.deltaSha256)
      return decision('REJECTED', 'RECEIPT_RECORD_MISMATCH', observed);
    if (admittedDeltaReceipt.sourceId !== policy.sourceId)
      return decision('INDETERMINATE', 'SOURCE_NOT_ADMITTED', observed);
    if (admittedDeltaReceipt.observedAt < observation.thisUpdate)
      return decision('REJECTED', 'RECEIPT_BEFORE_RECORD', observed);
    if (admittedDeltaReceipt.observedAt > knownAt)
      return decision('INDETERMINATE', 'RECORD_NOT_YET_KNOWN', observed);
  }

  if (observation.status === 'REVOKED') {
    const effective = policy.compromiseMode === 'use-invalidity-date' &&
      observation.invalidityDate !== null
      ? Math.min(observation.revocationTime, observation.invalidityDate)
      : observation.revocationTime;
    // certificateHold (RFC 5280 section 5.3.1) suspends the certificate and may be released.
    if (observation.reason === 6 && stateAt >= effective)
      return decision('INDETERMINATE', kind === 'OCSP' ? 'OCSP_CERTIFICATE_ON_HOLD' : 'CRL_CERTIFICATE_ON_HOLD',
        {...observed, holdTime: effective});
    return stateAt >= effective
      ? decision('REVOKED', null, {...observed, effectiveRevocationAt: effective})
      : decision('INDETERMINATE', 'REVOCATION_AFTER_STATE_TIME', observed);
  }
  if (observation.nextUpdate === null || stateAt < observation.thisUpdate ||
      stateAt > observation.nextUpdate)
    return decision('INDETERMINATE', 'STATUS_INTERVAL_NOT_COVERED', observed);
  if (observation.status === 'UNKNOWN') return decision('UNKNOWN', null, observed);
  return decision('GOOD', null, observed);
}

// Under negative evidence a record may name the target more than once; the entry with the
// earliest effective revocation under the policy's compromiseMode (revocation time, or the
// earlier invalidityDate) stands for it, so a later entry's compromise is never lost. An OCSP
// SingleResponse counts only if its revocation is not after its own thisUpdate.
function earliestRevocation(observation, mode) {
  const effective = x => mode === 'use-invalidity-date' && x.invalidityDate !== null
    ? Math.min(x.revocationTime, x.invalidityDate) : x.revocationTime;
  const revoked = (observation.targetEntries ?? observation.targetResponses ?? [])
    .filter(x => (x.status ?? 'REVOKED') === 'REVOKED' && (x.thisUpdate === undefined || x.revocationTime <= x.thisUpdate))
    .sort((a, b) => effective(a) - effective(b));
  return revoked.length ? {...observation, status: 'REVOKED', revocationTime: revoked[0].revocationTime,
    reason: revoked[0].reason, invalidityDate: revoked[0].invalidityDate} : observation;
}

export function assessRawStatus(input) {
  return assessStatus(input, (target, issuer, policy, stateAt) =>
    admittedIssuer(target, issuer, policy.issuerSha256, stateAt), false);
}

function captureMtcPolicy(value) {
  if (!value || !Array.isArray(value.cosigners) ||
      !Array.isArray(value.requiredRoles) || !Array.isArray(value.revokedRanges))
    fail('MTC_POLICY');
  const cosigners = [];
  for (let i = 0, n = value.cosigners.length; i < n; i++) {
    const x = value.cosigners[i];
    cosigners.push(x && {idHex: x.idHex, role: x.role,
      publicKeySpkiBase64: x.publicKeySpkiBase64});
  }
  const requiredRoles = [];
  for (let i = 0, n = value.requiredRoles.length; i < n; i++)
    requiredRoles.push(value.requiredRoles[i]);
  const revokedRanges = [];
  for (let i = 0, n = value.revokedRanges.length; i < n; i++) {
    const x = value.revokedRanges[i];
    revokedRanges.push(x && {start: x.start, end: x.end});
  }
  return {mtcRevision: value.mtcRevision, logHash: value.logHash,
    representation: value.representation, minSerial: value.minSerial,
    maxSerial: value.maxSerial, caIdHex: value.caIdHex,
    cosigners, requiredRoles, revokedRanges};
}

// The direct MTC status path checks the original certificate's MTCProof before
// consulting OCSP/CRL. Trust in the CA representation and receipt is supplied
// independently; no certificate path or complete history is inferred here.
// A landmark-relative target (relative: the section 3.5 inputs) has its issuance proven under
// section 3.5; the CA name, representation key and serial space then come from that
// relative policy, and the status record is still signed by the CA's X.509 representation.
const MTC_PROOF_ALGORITHM = Buffer.from('300a06082b06010505070643', 'hex');

// Section 3.2 delegated responder certificate: an MTC certificate of the same CA in either form, independent
// of the target's form since a CA may issue both, proven by the input for its form (a standalone policy, or
// section 3.5 relative inputs), with a key distinct from every admitted cosigner key (MTC -08 section 5.4).
// A form without a supplied input is unsupported; an input that does not prove the certificate fails with
// the issuance reason. A conventionally signed certificate whose signature verifies under an admitted
// cosigner key is evidence that the CA broke section 5.4 (MTC_STATUS_DELEGATION_DIRECT_SIGNATURE); any other
// is unsupported.
function admitMtcResponder(responderDer, proofs, admitted) {
  const responder = certificate(responderDer);
  const cosignerKeys = [...admitted.cosigners.values()].map(x => x.key);
  if (!outerSignatureAlgorithm(responderDer).equals(MTC_PROOF_ALGORITHM)) {
    const direct = cosignerKeys.some(k => { try { return responder.x509.verify(k); } catch { return false; } });
    throw new DerError(direct ? 'MTC_STATUS_DELEGATION_DIRECT_SIGNATURE' : 'OCSP_RESPONDER_CERT_UNSUPPORTED');
  }
  const form = mtcProofForm(responderDer);
  const proof = form === 'standalone' ? proofs.mtcPolicy : form === 'relative' ? proofs.relative : undefined;
  if (proof === undefined) throw new DerError('OCSP_RESPONDER_CERT_UNSUPPORTED');
  const issuance = assessMtcSignerIssuance({certificateDer: responderDer,
    ...(form === 'standalone' ? {mtcPolicy: proof} : {relative: proof})});
  if (!issuance?.proven) throw new DerError(issuance?.result.reason ?? 'OCSP_RESPONDER_CERT_UNSUPPORTED');
  if (cosignerKeys.some(k => k.export({format: 'der', type: 'spki'}).equals(responder.spkiDer)))
    throw new DerError('MTC_STATUS_RESPONDER_COSIGNER_KEY');
}

// Two MTC policies name the same CA: the same CA ID and the same cosigner IDs, roles and keys.
function sameCa(a, b) {
  const rows = p => JSON.stringify((Array.isArray(p?.cosigners) ? p.cosigners : [])
    .map(c => [c?.idHex, c?.role, c?.publicKeySpkiBase64]).sort());
  return a?.caIdHex === b?.caIdHex && rows(a) === rows(b);
}

export function assessRawMtcStatus(input) {
  if (!input || typeof input !== 'object') fail('RAW_STATUS_INPUT');
  if ((input.mtcPolicy === undefined) === (input.relative === undefined)) fail('RAW_STATUS_INPUT');
  const copy = (value, code = 'RAW_STATUS_INPUT') =>
    value === undefined ? undefined : snapshotMtcBuffer(value, code);
  const rel = input.relative;
  if (rel !== undefined && (!rel || typeof rel !== 'object' || !Array.isArray(rel.checkpointSignatures)))
    fail('RAW_STATUS_INPUT');
  const mtcPolicy = captureMtcPolicy(rel === undefined ? input.mtcPolicy : rel.policy);
  const relative = rel && {policy: {...mtcPolicy,
      landmarkPublicationSha256: rel.policy.landmarkPublicationSha256,
      landmarkAdmittedAt: rel.policy.landmarkAdmittedAt,
      minimumTrustedTreeSize: rel.policy.minimumTrustedTreeSize,
      landmarkLogOrigin: rel.policy.landmarkLogOrigin},
    landmarkPublication: copy(rel.landmarkPublication), referenceCheckpoint: rel.referenceCheckpoint,
    checkpointSignatures: rel.checkpointSignatures.map(x => x && {idHex: x.idHex,
      message: copy(x.message), signature: copy(x.signature)}),
    subtreeConsistencyProof: copy(rel.subtreeConsistencyProof)};
  // Section 3.2 delegated responder proof inputs (see admitMtcResponder).
  const responderMtcPolicy = input.responderMtcPolicy === undefined ? undefined : captureMtcPolicy(input.responderMtcPolicy);
  const rr = input.responderRelative;
  if (rr !== undefined && (!rr || typeof rr !== 'object' || !Array.isArray(rr.checkpointSignatures))) fail('RAW_STATUS_INPUT');
  const responderRelative = rr && {
    ...(rr.policy === undefined ? {} : {policy: {...captureMtcPolicy(rr.policy),
      landmarkPublicationSha256: rr.policy.landmarkPublicationSha256, landmarkAdmittedAt: rr.policy.landmarkAdmittedAt,
      minimumTrustedTreeSize: rr.policy.minimumTrustedTreeSize, landmarkLogOrigin: rr.policy.landmarkLogOrigin}}),
    ...(rr.landmarkPublication === undefined ? {} : {landmarkPublication: copy(rr.landmarkPublication)}),
    referenceCheckpoint: rr.referenceCheckpoint,
    checkpointSignatures: rr.checkpointSignatures.map(x => x && {idHex: x.idHex, message: copy(x.message), signature: copy(x.signature)}),
    subtreeConsistencyProof: copy(rr.subtreeConsistencyProof)};
  const statusPolicy = input.policy;
  const receipt = input.admittedReceipt;
  const captured = {
    kind: input.kind,
    recordDer: copy(input.recordDer), targetDer: copy(input.targetDer),
    issuerDer: copy(input.issuerDer), responderDer: copy(input.responderDer),
    crlIssuerDer: copy(input.crlIssuerDer),
    requestDer: copy(input.requestDer), stateAt: input.stateAt,
    knownAt: input.knownAt,
    policy: statusPolicy && {issuerSha256: statusPolicy.issuerSha256,
      sourceId: statusPolicy.sourceId,
      crlDistributionPoint: statusPolicy.crlDistributionPoint,
      deltaDistributionPoint: statusPolicy.deltaDistributionPoint,
      compromiseMode: statusPolicy.compromiseMode, crlIssuerSha256: statusPolicy.crlIssuerSha256},
    admittedReceipt: receipt && {recordSha256: receipt.recordSha256,
      observedAt: receipt.observedAt, sourceId: receipt.sourceId},
    deltaDer: copy(input.deltaDer),
    admittedDeltaReceipt: input.admittedDeltaReceipt && {recordSha256: input.admittedDeltaReceipt.recordSha256,
      observedAt: input.admittedDeltaReceipt.observedAt, sourceId: input.admittedDeltaReceipt.sourceId}
  };
  let mtcRevision;
  const result = assessStatus(captured, (target, issuer, policy, stateAt, kind) => {
    const issuance = relative
      ? assessRawMtcRelativeIssuance({certificateDer: target.encoded, ...relative})
      : assessRawMtcIssuance({certificateDer: target.encoded, policy: mtcPolicy});
    if (issuance.decision !== (relative ? 'RELATIVE_ISSUANCE_BOUND' : 'ISSUANCE_PROVEN'))
      throw new DerError(issuance.reason);
    mtcRevision = issuance.mtcRevision;
    const admitted = admittedPolicy(mtcPolicy, relative ? 'relative' : 'standalone');
    // The policy admits exactly one ca-role key, the cosigner named by caIdHex (a policy with
    // another ca-role cosigner is MTC_POLICY), for a relative policy as for a standalone one.
    const caKey = admitted.cosigners.get(mtcPolicy.caIdHex).key;
    const usage = admittedMtcIssuer(target, issuer, policy.issuerSha256,
      stateAt, {caName: mtcCaName(admitted.caId),
        caSpki: caKey.export({format: 'der', type: 'spki'}),
        minSerial: admitted.minSerial, maxSerial: admitted.maxSerial});
    // A delegated responder signs the OCSP record instead of the CA. Its standalone proof is the target's
    // policy, or responderMtcPolicy; its relative proof uses responderRelative's checkpoint inputs with the
    // target's relative policy and landmark publication, or for a standalone target its own. Every proof
    // input names the target's CA (MTC_POLICY).
    if (kind === 'OCSP' && captured.responderDer !== undefined) {
      const standalone = responderMtcPolicy ?? (relative ? undefined : mtcPolicy);
      if (standalone !== undefined && !sameCa(standalone, mtcPolicy)) throw new DerError('MTC_POLICY');
      let relativeProof;
      if (responderRelative !== undefined) {
        if (relative && ((responderRelative.policy !== undefined &&
            JSON.stringify(responderRelative.policy) !== JSON.stringify(relative.policy)) ||
            (responderRelative.landmarkPublication !== undefined &&
            !responderRelative.landmarkPublication.equals(relative.landmarkPublication))))
          throw new DerError('MTC_POLICY');
        relativeProof = relative ? {...relative, referenceCheckpoint: responderRelative.referenceCheckpoint,
          checkpointSignatures: responderRelative.checkpointSignatures,
          subtreeConsistencyProof: responderRelative.subtreeConsistencyProof} : responderRelative;
        if (!sameCa(relativeProof.policy, mtcPolicy)) throw new DerError('MTC_POLICY');
      }
      admitMtcResponder(captured.responderDer, {mtcPolicy: standalone, relative: relativeProof}, admitted);
      return {mtcResponder: true};
    }
    // Explicit application restriction for direct OCSP ResponseData signing.
    if (kind === 'OCSP' && !(usage & 0x80)) throw new DerError('OCSP_SIGNING_KEY_USAGE');
  }, true, input.negativeEvidence === true);
  return mtcRevision === undefined ? result : {...result, mtcRevision};
}
