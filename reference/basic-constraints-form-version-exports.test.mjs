import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync, readdirSync} from 'node:fs';
import {DerError, children, one, raw} from './der.mjs';
import {results as versionEntries} from './basic-constraints-form-run-version-entries.mjs';
import {results as versionDelegates} from './basic-constraints-form-run-version-delegates.mjs';
import {results as archiveVersion} from './basic-constraints-form-run-archive-version.mjs';
import {results as directEntries} from './basic-constraints-form-run-direct-entries.mjs';
import {results as delegateChoice} from './basic-constraints-form-run-delegate-choice.mjs';
import {results as mtcGroup} from './basic-constraints-form-run-mtc.mjs';
import {results as signerGroup} from './basic-constraints-form-run-signer.mjs';
import {results as statusRoles} from './basic-constraints-form-run-status-roles.mjs';
import {results as statusTarget} from './basic-constraints-form-run-status-target.mjs';
import {results as tsaGroup} from './basic-constraints-form-run-tsa.mjs';
import {assessRawMtcIssuance, assessRawMtcIssuanceBeforeFormCheck} from './raw-mtc-issuance.mjs';
import {assessMtcSignerIssuance, assessNoteRelativeIssuanceBeforeFormCheck, assessRawMtcRelativeIssuance,
  assessRawMtcRelativeIssuanceBeforeFormCheck} from './raw-mtc-relative.mjs';
import {assessRawMtcLdpResponse, assessRawMtcLdpResponseBeforeFormCheck} from './raw-mtc-ldp.mjs';
import {assessRawMtcTlogNoteRelativeIssuance, assessRawMtcTlogNoteRelativeIssuanceBeforeFormCheck} from './raw-mtc-tlog-note.mjs';
import {mtcStatusForDocument, mtcStatusForHistory, statusForHistory} from './raw-status.mjs';
import {assessRawTimestampHeld, assessRawTimestampToken, assessRawTimestampTokenHeld, tsaAuthority} from './raw-timestamp.mjs';
import {assessRawErsHeld} from './raw-ers.mjs';
import {certificate} from './cert-der.mjs';

// Every export of the non-test modules of reference/ is in exactly one of three tables. CALLED: a judgement of issuance,
// status, signature, timestamp, history or archive evidence that takes a certificate; each is called below with the w0, w1
// and w3 forms of a certificate it judges, or is listed in NO_VERSION_INPUT. EXEMPT_NAME: judgements whose result is not a
// conclusion and carries the version fault for the caller, checked directly below. NOT_A_JUDGEMENT: everything else. The
// forms are those of the TBSCertificate version field [0]: v3 (a003020102), w0 (a003020100), w1 (a003020101) and w3
// (a003020103).
const FORMS = {v3: 'a003020102', w0: 'a003020100', w1: 'a003020101', w3: 'a003020103'};

const CALLED = {
  'archive-tsa-status.mjs': ['archiveTsaStatus', 'chainTsaStatus'],
  'cades-mtc.mjs': ['assessCadesMtcSignature', 'assessCadesForPdf', 'assessLongTermValues'],
  'custody-resolution.mjs': ['resolveCustodyHistory'],
  'history-resolution.mjs': ['resolveAuthorityHistory'],
  'holder-evidence.mjs': ['assessHolderEvidence'],
  'jades-mtc.mjs': ['assessJadesMtcSignature'],
  'pades-mtc.mjs': ['assessPadesMtcSignature'],
  'raw-ers.mjs': ['assessRawErs'],
  'raw-mtc-issuance.mjs': ['assessRawMtcIssuance'],
  'raw-mtc-ldp.mjs': ['assessRawMtcLdpResponse'],
  'raw-mtc-relative.mjs': ['assessRawMtcRelativeIssuance'],
  'raw-mtc-tlog-note.mjs': ['assessRawMtcTlogNoteRelativeIssuance'],
  'raw-retirement-closure.mjs': ['assessRawRetirementClosure', 'assessRetirementChain', 'assessRetirementBridge',
    'assessRotatingRetirementChain', 'assessRotatingRetirementBridge'],
  'raw-status.mjs': ['assessRawStatus', 'assessRawMtcStatus', 'mtcStatusForHistory', 'statusForHistory', 'mtcStatusForDocument'],
  'raw-timestamp.mjs': ['assessRawTimestamp', 'assessRawTimestampToken'],
  'raw-tsa-retirement.mjs': ['assessRawTsaRetirement'],
  'status-resolution.mjs': ['resolveStatusHistory']
};

const EXEMPT_NAME = {
  'cades-mtc.mjs': {
    assessCadesMtcSignatureHeld: 'the CAdES entry before its held outcome; keeps the archive TSA form fault in held.form, for ' +
      'tests of the steps'},
  'raw-mtc-issuance.mjs': {
    assessRawMtcIssuanceBeforeFormCheck: 'the issuance judgement only; its result carries formFault for the caller'},
  'raw-mtc-ldp.mjs': {
    assessRawMtcLdpResponseBeforeFormCheck: 'the issuance judgement only; its result carries formFault for the caller'},
  'raw-mtc-relative.mjs': {
    assessRawMtcRelativeIssuanceBeforeFormCheck: 'the issuance judgement only; its result carries formFault for the caller',
    assessMtcSignerIssuance: 'the signer or delegate issuance judgement; returns formFault, which the signature entries ' +
      'refuse at the signer step and the delegate role checks refuse',
    assessNoteRelativeIssuanceBeforeFormCheck: 'the issuance judgement of a parsed checkpoint note for ' +
      'raw-mtc-tlog-note.mjs; its result carries formFault for the caller'},
  'raw-mtc-tlog-note.mjs': {
    assessRawMtcTlogNoteRelativeIssuanceBeforeFormCheck: 'the issuance judgement only; its result carries formFault for ' +
      'the caller'},
  'raw-timestamp.mjs': {
    assessRawTimestampHeld: 'for TSA retirement only; keeps the TSA form fault in hold.form and in tsaFormFault for the caller',
    assessRawTimestampTokenHeld: 'for the archive timestamps of the document entries; keeps the TSA form fault in hold.form ' +
      'for the entry'},
  'jades-mtc.mjs': {
    assessJadesMtcSignatureHeld: 'the JAdES entry before its held outcome; keeps the arcTst TSA form fault in held.form, for ' +
      'tests of the steps'},
  'pades-mtc.mjs': {
    assessPadesMtcSignatureHeld: 'the PAdES entry before its held outcome; keeps the document timestamp TSA form fault in ' +
      'held.form, for tests of the steps'},
  'raw-ers.mjs': {
    assessRawErsHeld: 'for the evidence record attributes of the CAdES entry; keeps the archive TSA form fault in hold.form ' +
      'for the entry'}
};

const RUNNER = 'basic-constraints-form corpus runner';
const NOT_A_JUDGEMENT = {
  'status-record-listing.mjs': {crlStatements: 'strict record reader', ocspStatements: 'strict record reader', crlListsCompromise: 'status record listing reader', ocspListsCompromise: 'status record listing reader'},
  'shared-key-listing-run.mjs': {sharedKeyListingResult: 'corpus runner'},
  'announced-revocations-run.mjs': {sha: 'test helper', corpusObjects: 'test helper', unpack: 'test helper', readDocument: 'corpus runner', rawStatus: 'corpus runner', run: 'corpus runner'},
  'status-record-signature.mjs': {statusRecordParts: 'record envelope reader', statusRecordSigner: 'signature attribution primitive'},
  'record-exits-run.mjs': {assessLaterRecordFixture: 'later record fixture runner', recordExitResult: 'record exit corpus runner',
    recordFixtureBytes: 'record fixture byte assembly'},
  'archive-availability.mjs': {assessRetainedAvailability: 'retained availability observations; takes no certificate'},
  'archive-tsa-status.mjs': {readings: 'the record readings of one admitted TSA, a step of archiveTsaStatus',
    assertTsaCertificatesCovered: 'assertion on certificate validity ends against proven upper bounds',
    ARCHIVE_HELD_STANDS: 'constant', heldArchiveOutcome: 'result builder for a held archive TSA form fault',
    heldSignerOutcome: 'result builder for a held name constraints fault of a document signer'},
  'basic-constraints-form-run-archive-idp.mjs': {results: RUNNER},
  'basic-constraints-form-run-archive-version.mjs': {results: RUNNER},
  'basic-constraints-form-run-archive-held.mjs': {results: RUNNER},
  'basic-constraints-form-run-direct-entries.mjs': {results: RUNNER},
  'basic-constraints-form-run-status-target-bc.mjs': {results: RUNNER},
  'basic-constraints-form-run-issuance-bc.mjs': {results: RUNNER},
  'basic-constraints-form-run-delegate-choice.mjs': {results: RUNNER},
  'basic-constraints-form-run-retirement-listed.mjs': {results: RUNNER},
  'basic-constraints-form-run-mtc-target-order.mjs': {results: RUNNER},
  'basic-constraints-form-run-target-held-responder.mjs': {results: RUNNER},
  'basic-constraints-form-run-responder-crl-order.mjs': {results: RUNNER},
  'basic-constraints-form-run-form-gaps.mjs': {results: RUNNER},
  'basic-constraints-form-run-archive.mjs': {results: RUNNER},
  'basic-constraints-form-run-delegates.mjs': {results: RUNNER, resolve: 'expected-value resolution of that runner'},
  'basic-constraints-form-run-jades-pades.mjs': {results: RUNNER},
  'basic-constraints-form-run-mtc.mjs': {results: RUNNER},
  'basic-constraints-form-run-negative.mjs': {results: RUNNER},
  'basic-constraints-form-run-signer.mjs': {results: RUNNER},
  'basic-constraints-form-run-status-roles.mjs': {results: RUNNER},
  'basic-constraints-form-run-status-target.mjs': {results: RUNNER},
  'basic-constraints-form-run-tsa.mjs': {results: RUNNER},
  'basic-constraints-form-run-version-delegates.mjs': {results: RUNNER},
  'basic-constraints-form-run-version-entries.mjs': {results: RUNNER},
  'cades-mtc.mjs': {assertEvaluationTime: 'time assertion', assertStatusCovered: 'coverage assertion on long-term values',
    STATUS_AFTER_EXPIRY: 'constant', decisionOf: 'code-to-decision mapping'},
  'cert-der.mjs': {
    checkClassicalDeadlines: 'classical-signature gate', checkClassicalCoverage: 'classical-signature gate',
    classicalAlgorithm: 'classical-signature gate', assertClassicalSupported: 'classical-signature gate',
    observeClassical: 'classical-signature gate', noteClassical: 'classical-signature gate',
    verifyNoted: 'signature verification primitive', noteComposite: 'classical-signature gate',
    x509Verified: 'signature verification primitive', slhDsaKeySet: 'key parameter lookup',
    collectClassical: 'classical-signature gate', classicalAdmitted: 'classical-signature gate',
    reportClassical: 'classical-signature gate', classicalEntry: 'classical-signature gate', gateClassical: 'classical-signature gate',
    noRevocationAvailable: 'extension reader', privateKeyUsagePeriod: 'extension reader',
    basicConstraintsValue: 'extension reader', assertVersionForm: 'role-check step that refuses a version fault',
    formFault: 'form fault reader', assertSignerStarted: 'time assertion', assertSignerCovered: 'time assertion',
    assertTimestampDelay: 'time assertion', certificateKey: 'key reader', certificatePublicKey: 'key reader', spkiKeyFault: 'key reader', samePointMarked: 'key reader', publicKeyIdentity: 'key reader', subjectPublicKey: 'key reader', validityTimes: 'time reader', certificate: 'certificate parser',
    rejectUnprocessedCritical: 'extension check', notCaKeyUsage: 'keyUsage check',
    signerConstraints: 'role-check step of the signature entries', admittedIssuer: 'role-check step of the entries',
    admittedMtcIssuer: 'role-check step of the MTC status entry', admittedResponder: 'role-check step of the OCSP reading',
    hasOcspNoCheck: 'extension reader', outerSignatureAlgorithm: 'certificate field reader',
    admittedMtcResponder: 'role-check step of the OCSP reading; refuses a version fault',
    classicSignatureProfile: 'signature profile', strictEcdsaSignature: 'signature encoding check', digest: 'hash helper',
    MTC_ALGORITHMS: 'constant', SLH_DSA_SETS: 'constant', slhDsaForbiddenUsage: 'keyUsage check',
    CLASSICAL_TIER_DEADLINES: 'constant', CLASSICAL_TIERS: 'constant', classicalDefaultDeadline: 'constant lookup',
    CLASSICAL_DEADLINES: 'constant', CLASSICAL_ALGORITHM_UNSUPPORTED: 'constant', compositeCertificateKey: 'key reader',
    classicalPositive: 'result predicate', classicalDeny: 'result builder', outsideKeyUsage: 'validity check',
    OID: 'constant'},
  'classical-boundary.mjs': {observed: 'classical-signature instrumentation', classicalBoundaries: 'classical-signature instrumentation',
    classicalCallbackFailures: 'classical-signature instrumentation', receivedHashes: 'classical-signature instrumentation',
    derItems: 'DER reader', expectationDigest: 'hash helper', derContent: 'DER reader', signedBitString: 'DER reader'},
  'composite-mldsa.mjs': {compositeAlgorithm: 'composite signature primitive', compositePublicKey: 'composite signature primitive',
    compositeMessage: 'composite signature primitive', compositeVerify: 'composite signature primitive',
    compositeKeyUsageAllowed: 'keyUsage check', COMPOSITE_ARC: 'constant', COMPOSITE_ALGORITHMS: 'constant',
    exactCompositeIdentifier: 'identifier check'},
  'crl-der.mjs': {unreadCrl: 'CRL attribution step', partitionForm: 'extension form reader', attributePartitionForm: 'extension form reader', distributionReasons: 'CRL step', crlSignatureProfile: 'signature profile', parseCrl: 'CRL parser',
    assertCrlSignerAki: 'CRL step', crlSignedBy: 'signature check', admitCrlSigner: 'role-check step; refuses a version fault',
    crlReadKey: 'CRL step', assertRolloverOrder: 'CRL step', assertSameCrlIssuer: 'CRL step', crlAuthorityKeyId: 'CRL reader',
    isDeltaCrl: 'CRL reader', crlMayNameTarget: 'CRL reader', crlContentFault: 'CRL reader', crlIssueTime: 'CRL reader', freshestUris: 'extension reader',
    crlCoversExpired: 'CRL reader', combineBaseAndDelta: 'CRL step', ALL_REASON_FLAGS: 'constant', issuerNaming: 'name comparison',
    crlIssuerField: 'CRL reader', groupNaming: 'CRL reader', unreadableGroup: 'CRL reader'},
  'der.mjs': {byteKeys: 'list helper', textKey: 'list helper', hasRepeat: 'list helper', least: 'list helper', greatest: 'list helper', node: 'DER reader', one: 'DER reader', expect: 'DER reader', children: 'DER reader', childrenOfAnyTag: 'DER reader',
    exactChildren: 'DER reader', positiveInteger: 'DER reader', smallInteger: 'DER reader', oid: 'DER reader', bitString: 'DER reader',
    encodedTime: 'DER reader', extensions: 'DER reader', DerError: 'error class', raw: 'DER reader', content: 'DER reader',
    sevenBit: 'DER reader', heldTime: 'DER reader', sevenBitFault: 'error test', SEVEN_BIT: 'constant'},
  'history-resolution.mjs': {capturePremises: 'input capture', headObservation: 'head observation step; its head timestamp ' +
    'is judged by assessRawTimestamp', capturePublicationPolicy: 'input capture', captureHead: 'input capture',
    witnessHead: 'publication head step', laterHeadEntries: 'publication head step'},
  'history.mjs': {assessHistory: 'resolved facts only; takes no certificate'},
  'holder-evidence.mjs': {rebindingObject: 'byte builder'},
  'jades-mtc.mjs': {jadesDecisionOf: 'code-to-decision mapping'},
  'lifetimes.mjs': {assertPreservationLifetimes: 'lifetime assertion', assertPreservationLifetimesMicros: 'lifetime assertion'},
  'ocsp-der.mjs': {unreadOcsp: 'OCSP attribution step',ocspCoversExpired: 'OCSP reader', ocspCertificates: 'OCSP reader', ocspContentFault: 'OCSP reader', ocspSignatureProfile: 'signature profile',
    ocspSignedBy: 'signature check', admitOcspSigner: 'role-check step', assertOcspSigningUsage: 'keyUsage check',
    sameKeyCertificates: 'step of the delegate status', responderStatusByCrl: 'step of the delegate status',
    ocspAbout: 'OCSP reader', carriedDelegates: 'OCSP reader', parseOcsp: 'OCSP parser',
    RESPONDER_KEY_CERTIFICATES: 'constant', serialInteger: 'DER builder', laterRevocation: 'result predicate',
    mayBeBackdated: 'result predicate'},
  'pades-mtc.mjs': {padesDecisionOf: 'code-to-decision mapping'},
  'name-preparation-tables.mjs': Object.fromEntries(['NOTHING', 'SPACE', 'COMBINING', 'A1', 'B2', 'C3', 'C4', 'C5', 'C8']
    .map(name => [name, 'constant'])),
  'pinned-constraints.mjs': {sameDirectoryName: 'name comparison', subjectPolicies: 'extension reader', pinnedLink: 'pinned link check',
    OID: 'constant', ISSUER_EXTENSIONS: 'constant', SUBJECT_EXTENSIONS: 'constant', prepareString: 'string preparation',
    compareDirectoryNames: 'name comparison'},
  'raw-authority-history.mjs': {parseAuthorityEntry: 'record parser', verifyAuthorityEntry: 'signature check',
    rotationKeyMap: 'policy reader', applyAuthorityRecord: 'record step',
    assessRawAuthorityHistory: 'signed JSON records under admitted keys; takes no certificate'},
  'raw-ers.mjs': {compareEvidenceRecords: 'structure comparison only', evidenceChains: 'structure reader only'},
  'raw-mtc-active-subtrees.mjs': {assessRawMtcActiveSubtreeSet: 'log subtree set; takes no certificate'},
  'raw-mtc-checkpoint.mjs': {verifyMtcReferenceCheckpoint: 'checkpoint signatures; takes no certificate'},
  'raw-mtc-consistency.mjs': {selectMtcCoveringSubtrees: 'tree arithmetic', verifyMtcSubtreeConsistencyProof: 'proof check'},
  'raw-mtc-issuance.mjs': {relativeOid: 'OID reader', deriveMtcLogId: 'identifier builder', mtcCaName: 'name builder',
    checkCosignatureLength: 'length check', operatorReport: 'report builder', countedOperators: 'quorum arithmetic',
    cosignerQuorumMet: 'quorum predicate', admittedPolicy: 'policy capture', evaluateMtcSubtreeProof: 'proof arithmetic',
    mtcProofForm: 'certificate form reader', parseRawMtcCertificateCandidate: 'certificate parser',
    formFaultOf: 'form fault reader', heldForm: 'result builder that adds formFault',
    withFormMark: 'result builder that refuses formFault', MTC_LANDMARK_FORMAT_08: 'constant',
    MTC_LANDMARK_FORMAT_TLOG: 'constant', MTC_SIGNATURE_LENGTHS: 'constant', MTC_ISSUANCE_OPEN: 'constant'},
  'raw-mtc-landmark.mjs': {parseMtcLandmarkPublication: 'publication parser', selectMtcLandmarkSubtree: 'tree arithmetic'},
  'raw-mtc-ldp.mjs': {MAX_MTC_LDP_RESPONSE_BYTES: 'constant'},
  'raw-mtc-log-consistency.mjs': {verifyMtcLogConsistencyProof: 'proof check'},
  'raw-mtc-native-bytes.mjs': {snapshotMtcBuffer: 'input capture'},
  'raw-mtc-relative.mjs': {captureMtcSignerRelative: 'input capture'},
  'raw-mtc-tlog-note.mjs': {MAX_MTC_TLOG_NOTE_BYTES: 'constant'},
  'raw-publication-witness.mjs': {publicationKeys: 'policy reader',
    assessRawPublicationWitness: 'publication witness records under admitted keys; takes no certificate',
    assessPublishedHead: 'published head under admitted keys; takes no certificate'},
  'raw-status.mjs': {statementTime: 'time helper', mtcMemoKey: 'cache key builder', isHold: 'result predicate',
    RESPONDER_KEY_CERTIFICATE_UNDECIDED: 'constant', unionOfReasonParts: 'CRL step'},
  'raw-timestamp.mjs': {tsaAuthority: 'role-check step; refuses a version fault without a hold object',
    tokenImprintAlgorithm: 'token reader', archiveAuthorities: 'input capture', selectTimestampAuthority: 'token reader',
    SLH_DSA_TIMESTAMP: 'constant'},
  'seven-bit-decode-run.mjs': {results: 'seven-bit decode corpus runner'},
  'name-spelling-run.mjs': {nameSpellingResult: 'name spelling corpus runner'},
  'name-preparation-run.mjs': {results: 'name preparation corpus runner'},
  'name-constraints-documents-run.mjs': {results: 'name constraints documents corpus runner', withRecords: 'corpus runner helpers'},
  'name-constraints-hold-run.mjs': {results: 'name constraints hold corpus runner'},
  'name-constraints-delegates-run.mjs': {results: 'name constraints delegates corpus runner'},
  'name-constraints-tags-run.mjs': {results: 'name constraints tags corpus runner'},
  'status-rules-run.mjs': {statusRuleResult: 'status rules corpus runner'},
  'passed-over-crls-run.mjs': {passedOverResults: 'passed-over CRL corpus runner'},
  'status-rules-documents-run.mjs': {documentRuleResults: 'status rules documents corpus runner'},
  'mtc-landmark-expired-rows-run.mjs': {landmarkExpiredRowResult: 'expired landmark rows corpus runner'},
  'rsa-archive-run.mjs': {corpus: 'RSA archive corpus data', runRow: 'RSA archive corpus runner'},
  'tsa-key-compromise-run.mjs': {results: 'corpus runner', entryResults: 'corpus runner', evidenceDocument: 'corpus runner'},
  'rsa-pinned-run.mjs': {corpus: 'pinned RSA key corpus data', inputOf: 'pinned RSA key corpus input decoder',
    runRow: 'pinned RSA key corpus runner'},
  'signature-tsa-unused-entry-run.mjs': {CHAIN: 'unused entry runner chain rows', DELEGATE_ROWS: 'two delegates runner rows',
    ENTRIES: 'unused entry runner document entries', chainRow: 'unused entry chain runner', corpus: 'unused entry corpus data',
    delegateRow: 'two delegates runner', delegates: 'two delegates corpus data', documentRow: 'unused entry document runner',
    EVALUATION: 'unused entry evaluation rows', TIME_DOCUMENTS: 'unused entry time fault rows', TIME_ENTRIES: 'unused entry time fault entries',
    evaluationRow: 'unused entry evaluation runner', ROLLOVER_ROWS: 'unused entry rollover rows', rollover: 'archive rollover corpus data',
    rolloverRow: 'unused entry rollover runner', ROLLOVER_MARK_ROWS: 'unused entry rollover time fault rows',
    rolloverMarkRow: 'unused entry rollover time fault runner'},
  'rsa-key-run.mjs': {corpus: 'RSA key corpus data', object: 'RSA key corpus object decoder', summary: 'RSA key runner result summary',
    runRow: 'RSA key corpus runner'},
  'raw-transfer-claims.mjs': {parseTransferEntry: 'record parser', splitTransferEntry: 'record parser',
    verifyTransferEntry: 'signature check', assertSuccessorSwitch: 'record step', selectedTransferSet: 'record step',
    assessRawTransferClaims: 'signed transfer records under admitted keys; takes no certificate'},
  'record-entry.mjs': {jsonObjectEnd: 'JSON tokenizer'},
  'transfer-continuity.mjs': {assessTransferContinuity: 'resolved transfer facts; takes no certificate'}
};

// CALLED functions with no vector-backed input in which a certificate they judge is in form w0, w1 or w3: the reason, and
// the covered function they reach for that certificate, with the file and line of the call.
const NO_VERSION_INPUT = {
  'custody-resolution.mjs': {
    resolveCustodyHistory: {reason: 'no corpus with a version form of its head timestamp TSA',
      reaches: 'assessRawTimestamp (history-resolution.mjs:47, through headObservation at custody-resolution.mjs:95)'}},
  'history-resolution.mjs': {
    resolveAuthorityHistory: {reason: 'no corpus with a version form of its head timestamp TSA',
      reaches: 'assessRawTimestamp (history-resolution.mjs:47, through headObservation at history-resolution.mjs:176)'}},
  'holder-evidence.mjs': {
    assessHolderEvidence: {reason: 'no corpus with a version form of a TSA of its evidence record',
      reaches: 'assessRawTimestampToken (raw-ers.mjs:183, through assessRawErs at holder-evidence.mjs:84)'}},
  'pades-mtc.mjs': {
    assessPadesMtcSignature: {reason: 'the jades-pades corpus signer is v3; its w0 certificates are TSA delegates',
      reaches: 'assessMtcSignerIssuance (cades-mtc.mjs:717, through assessCadesForPdf at pades-mtc.mjs:420)'}},
  'raw-retirement-closure.mjs': Object.fromEntries(['assessRawRetirementClosure', 'assessRetirementChain', 'assessRetirementBridge',
    'assessRotatingRetirementChain', 'assessRotatingRetirementBridge'].map(name => [name,
    {reason: 'no corpus with a version form of a TSA of its evidence records',
      reaches: 'assessRawTimestampToken (raw-ers.mjs:183, through assessRawErs at raw-retirement-closure.mjs:548)'}]))
};

// The inventory: every export of every non-test module of reference/.
const directory = new URL('./', import.meta.url);
const exported = {};
for (const file of readdirSync(directory).filter(f => f.endsWith('.mjs') && !f.endsWith('.test.mjs')).sort()) {
  const text = readFileSync(new URL(file, directory), 'utf8');
  const names = [
    ...[...text.matchAll(/^export\s+(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)/gm)].map(m => m[1]),
    ...[...text.matchAll(/^export\s+(?:const|let|var|class)\s+([A-Za-z_$][\w$]*)/gm)].map(m => m[1]),
    ...[...text.matchAll(/^export\s*\{([^}]*)\}/gm)].flatMap(m => m[1].split(',').map(s => s.trim().split(/\s+as\s+/).pop())
      .filter(Boolean))];
  if (/^export\s+default\b/m.test(text)) names.push('default');
  if (names.length) exported[file] = names;
}

test('every export of reference/ is in exactly one table', () => {
  const tables = {CALLED: Object.fromEntries(Object.entries(CALLED).map(([f, list]) => [f, Object.fromEntries(list.map(n => [n, 1]))])),
    EXEMPT_NAME, NOT_A_JUDGEMENT};
  const where = (file, name) => Object.entries(tables).filter(([, t]) => Object.hasOwn(t[file] ?? {}, name)).map(([k]) => k);
  for (const [file, names] of Object.entries(exported))
    for (const name of names) assert.equal(where(file, name).length, 1, `${file} ${name}: ${where(file, name).join(', ') || 'no table'}`);
  for (const [label, table] of Object.entries(tables))
    for (const [file, entries] of Object.entries(table))
      for (const name of Object.keys(entries)) assert.ok(exported[file]?.includes(name), `${label} names ${file} ${name}, not exported`);
  for (const [file, entries] of Object.entries(EXEMPT_NAME))
    for (const name of Object.keys(entries))
      assert.ok(/BeforeFormCheck|Held/.test(name) || ['assessMtcSignerIssuance'].includes(name), name);
  for (const [file, entries] of Object.entries(NOT_A_JUDGEMENT))
    for (const name of Object.keys(entries)) assert.ok(!/BeforeFormCheck|Held/.test(name), `${file} ${name}`);
});

// Inputs from the corpora in vectors/, run through their own runners, or decoded here as those runners decode them.
const load = name => JSON.parse(readFileSync(new URL(`../vectors/raw-basic-constraints-form-${name}.json`, import.meta.url)));
const corpora = {'version-entries': load('version-entries'), 'version-delegates': load('version-delegates'),
  'archive-version': load('archive-version'), 'direct-entries': load('direct-entries'), 'delegate-choice': load('delegate-choice'), mtc: load('mtc'),
  signer: load('signer'), 'status-roles': load('status-roles'), 'status-target': load('status-target'), tsa: load('tsa')};
const der = (source, id) => Buffer.from(corpora[source].objects[id].derBase64, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const outcome = result => {
  const reason = result.reason ?? result.reasons?.[0];
  return reason ? `${result.decision} ${reason}` : result.decision;
};
const ve = corpora['version-entries'];
const veInput = c => {
  const d = id => der('version-entries', id), certificateDer = d(c.certificate);
  switch (c.entry) {
    case 'issuance': return {certificateDer, policy: structuredClone(ve.policy)};
    case 'relative': return {certificateDer, policy: structuredClone(ve.relativePolicy), landmarkPublication: d(c.landmark),
      referenceCheckpoint: {treeSize: c.referenceTreeSize, rootHash: Buffer.from(c.referenceRootHex, 'hex')},
      checkpointSignatures: [{idHex: ve.policy.caIdHex, message: d(c.checkpoint), signature: d(c.checkpointSignature)}],
      subtreeConsistencyProof: Buffer.alloc(0)};
    case 'ldp': return {certificateDer, policy: structuredClone(ve.ldpPolicy), responseBytes: d(c.response)};
    case 'tlog-note': return {certificateDer, policy: {...structuredClone(ve.relativePolicy), checkpointNoteSha256: c.checkpointNoteSha256},
      landmarkPublication: d(c.landmark), noteBytes: d(c.checkpointNote), subtreeConsistencyProof: Buffer.alloc(0)};
    case 'status': {
      const recordDer = d(c.record), issuerDer = d(c.issuer);
      return {kind: 'CRL', recordDer, targetDer: certificateDer, issuerDer, mtcPolicy: structuredClone(ve.policy),
        stateAt: ve.times.stateAt, knownAt: ve.times.knownAt,
        policy: {issuerSha256: sha(issuerDer), sourceId: ve.sourceId, crlDistributionPoint: ve.crlDistributionPoint,
          compromiseMode: ve.compromiseMode},
        admittedReceipt: {recordSha256: sha(recordDer), observedAt: ve.times.receipt, sourceId: ve.sourceId}};
    }
  }
  throw new Error(c.entry);
};
const rolesInput = c => {
  const v = corpora['status-roles'], d = id => der('status-roles', id), s = id => v.objects[id].sha256;
  return {kind: c.kind, recordDer: d(c.record), targetDer: d(c.target), issuerDer: d(c.issuer),
    ...(c.responder ? {responderDer: d(c.responder)} : {}), ...(c.responderCrl ? {responderCrlDer: d(c.responderCrl)} : {}),
    stateAt: v.stateAt, knownAt: v.knownAt,
    policy: {issuerSha256: s(c.issuer), sourceId: v.sourceId, compromiseMode: v.compromiseMode,
      ...(c.kind === 'CRL' ? {crlDistributionPoint: v.crlDistributionPoint} : {}),
      ...(c.responderCrl ? {responderCrlSha256: s(c.responderCrl), responderCrlDistributionPoint: v.responderCrlDistributionPoint} : {})},
    admittedReceipt: {recordSha256: s(c.record), observedAt: v.receiptAt, sourceId: v.sourceId}};
};
const targetInput = c => {
  const v = corpora['status-target'], d = id => der('status-target', id);
  return {kind: c.kind, recordDer: d(c.record), targetDer: d(c.target), issuerDer: d('issuer'),
    stateAt: v.times.stateAt, knownAt: v.times.knownAt,
    policy: {issuerSha256: v.objects.issuer.sha256, sourceId: v.sourceId, compromiseMode: v.compromiseMode,
      ...(c.kind === 'CRL' ? {crlDistributionPoint: v.distributionPoint} : {})},
    ...(c.receipt ? {admittedReceipt: {recordSha256: v.objects[c.record].sha256, observedAt: v.times.receiptAt, sourceId: v.sourceId}} : {})};
};
const tsaInput = c => {
  const v = corpora.tsa, tsaDer = der('tsa', c.tsa), issuerDer = der('tsa', 'issuer');
  return {responseDer: der('tsa', `response-${c.tsa}`), coveredDer: der('tsa', 'covered'), tsaDer, issuerDer,
    policy: {tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), policyOid: v.policyOid, maxAccuracyMicros: v.maxAccuracyMicros}};
};
const tokenOf = responseDer => Buffer.from(raw(children(one(responseDer, 0x30))[1]));
const direct = run => (source, cases) => cases.map(c => ({id: c.id, actual: outcome(run(c))}));
const RUNNERS = {
  'version-entries': versionEntries, 'version-delegates': versionDelegates, 'archive-version': archiveVersion, 'direct-entries': directEntries,
  mtc: mtcGroup, signer: signerGroup,
  'status-roles': statusRoles, 'status-target': statusTarget, tsa: tsaGroup,
  mtcStatusForDocument: direct(c => mtcStatusForDocument(veInput(c))),
  mtcStatusForHistory: direct(c => mtcStatusForHistory(veInput(c), [])),
  statusForHistoryRoles: direct(c => statusForHistory(rolesInput(c), [])),
  statusForHistoryTarget: direct(c => statusForHistory(targetInput(c), [])),
  assessRawTimestampToken: direct(c => {
    const {responseDer, ...input} = tsaInput(c);
    return assessRawTimestampToken({...input, tokenDer: tokenOf(responseDer)});
  })
};

// A probe: a CALLED function, the corpus and runner of its rows, the case field that names the certificate in the form,
// the positive result of the v3 row, and the row of each form. v1-written and v2-extensions of the older corpora are the
// w0 and w1 forms (checked below from the bytes).
const four = (prefix, suffix = '') => Object.fromEntries(Object.keys(FORMS).map(f => [f, `${prefix}${f}${suffix}`]));
const older = (v3, w0, w1) => ({v3, w0, w1});
const PROBES = [
  {file: 'raw-mtc-issuance.mjs', name: 'assessRawMtcIssuance', source: 'version-entries', key: 'certificate',
    positive: 'ISSUANCE_PROVEN', rows: four('issuance-')},
  {file: 'raw-mtc-relative.mjs', name: 'assessRawMtcRelativeIssuance', source: 'version-entries', key: 'certificate',
    positive: 'RELATIVE_ISSUANCE_BOUND', rows: four('relative-')},
  {file: 'raw-mtc-ldp.mjs', name: 'assessRawMtcLdpResponse', source: 'version-entries', key: 'certificate',
    positive: 'LDP_RELATIVE_ISSUANCE_BOUND', rows: four('ldp-')},
  {file: 'raw-mtc-tlog-note.mjs', name: 'assessRawMtcTlogNoteRelativeIssuance', source: 'version-entries', key: 'certificate',
    positive: 'RELATIVE_ISSUANCE_BOUND', rows: four('tlog-note-')},
  {file: 'raw-status.mjs', name: 'assessRawMtcStatus', source: 'version-entries', key: 'certificate', positive: 'GOOD',
    rows: four('status-unlisted-')},
  {file: 'raw-status.mjs', name: 'assessRawMtcStatus', source: 'version-delegates', key: 'responder', positive: 'GOOD',
    rows: four('vd-responder-')},
  {file: 'raw-status.mjs', name: 'assessRawMtcStatus', source: 'version-delegates', key: 'crlIssuer', positive: 'GOOD',
    rows: four('vd-crl-issuer-')},
  {file: 'raw-status.mjs', name: 'assessRawMtcStatus', source: 'version-delegates', key: 'crlIssuerSigner', positive: 'GOOD',
    rows: four('vd-crl-issuer-signer-')},
  {file: 'raw-status.mjs', name: 'assessRawMtcStatus', source: 'mtc', key: 'target', positive: 'GOOD',
    rows: older('v-mtc-target-v3-unlisted', 'v-mtc-target-v1-written-unlisted', 'v-mtc-target-v2-extensions-unlisted')},
  {file: 'raw-status.mjs', name: 'assessRawMtcStatus', source: 'mtc', key: 'issuer', positive: 'GOOD',
    rows: older('mtc-ca-ca-ff', 'v-mtc-ca-v1-written', 'v-mtc-ca-v2-extensions')},
  {file: 'raw-status.mjs', name: 'mtcStatusForDocument', source: 'version-entries', runner: 'mtcStatusForDocument',
    key: 'certificate', positive: 'GOOD', rows: four('status-unlisted-')},
  {file: 'raw-status.mjs', name: 'mtcStatusForHistory', source: 'version-entries', runner: 'mtcStatusForHistory',
    key: 'certificate', positive: 'GOOD', rows: four('status-unlisted-')},
  {file: 'cades-mtc.mjs', name: 'assessCadesMtcSignature', source: 'version-entries', key: 'certificate',
    positive: 'CADES_BOUND_CLAIMS', rows: four('signer-')},
  {file: 'cades-mtc.mjs', name: 'assessCadesMtcSignature', source: 'signer', key: 'certificate', positive: 'CADES_BOUND_CLAIMS',
    rows: older('v-signer-cades-v3', 'v-signer-cades-v1-written', 'v-signer-cades-v2-extensions')},
  {file: 'jades-mtc.mjs', name: 'assessJadesMtcSignature', source: 'signer', key: 'certificate', positive: 'JADES_BOUND_CLAIMS',
    rows: older('v-signer-jades-v3', 'v-signer-jades-v1-written', 'v-signer-jades-v2-extensions')},
  {file: 'raw-status.mjs', name: 'assessRawStatus', source: 'status-target', key: 'target', positive: 'GOOD',
    rows: older('v-crl-target-v3-unlisted', 'v-crl-target-v1-written-unlisted', 'v-crl-target-v2-extensions-unlisted')},
  {file: 'raw-status.mjs', name: 'assessRawStatus', source: 'status-target', key: 'target', positive: 'GOOD',
    rows: older('v-ocsp-target-v3-unlisted', 'v-ocsp-target-v1-written-unlisted', 'v-ocsp-target-v2-extensions-unlisted')},
  {file: 'raw-status.mjs', name: 'assessRawStatus', source: 'status-roles', key: 'responder', positive: 'GOOD',
    rows: older('v-responder-v3-unlisted', 'v-responder-v1-written-unlisted', 'v-responder-v2-extensions-unlisted')},
  {file: 'raw-status.mjs', name: 'assessRawStatus', source: 'status-roles', key: 'issuer', positive: 'GOOD',
    rows: older('issuer-ca-ff', 'v-issuer-v1-written', 'v-issuer-v2-extensions')},
  {file: 'raw-status.mjs', name: 'assessRawStatus', source: 'status-roles', key: 'ocspSigner', positive: 'GOOD',
    rows: older('ocsp-signer-ca-ff', 'v-ocsp-signer-v1-written', 'v-ocsp-signer-v2-extensions')},
  {file: 'raw-status.mjs', name: 'assessRawStatus', source: 'status-roles', key: 'crlSigner', positive: 'GOOD',
    rows: older('crl-signer-ca-ff', 'v-crl-signer-v1-written', 'v-crl-signer-v2-extensions')},
  {file: 'raw-status.mjs', name: 'statusForHistory', source: 'status-roles', runner: 'statusForHistoryRoles', key: 'responder',
    positive: 'GOOD', rows: older('v-responder-v3-unlisted', 'v-responder-v1-written-unlisted', 'v-responder-v2-extensions-unlisted')},
  {file: 'raw-status.mjs', name: 'statusForHistory', source: 'status-target', runner: 'statusForHistoryTarget', key: 'target',
    positive: 'GOOD', rows: older('v-crl-target-v3-unlisted', 'v-crl-target-v1-written-unlisted', 'v-crl-target-v2-extensions-unlisted')},
  {file: 'status-resolution.mjs', name: 'resolveStatusHistory', source: 'status-target', key: 'target',
    positive: 'HISTORY_FACTS_RESOLVED, first fact ALLOW',
    rows: older('v-history-v3-unlisted', 'v-history-v1-written-unlisted', 'v-history-v2-extensions-unlisted')},
  {file: 'raw-timestamp.mjs', name: 'assessRawTimestamp', source: 'tsa', key: 'tsa', positive: 'SIGNED_CLAIM',
    rows: older('tsa-seq-empty', 'v-tsa-v1-written', 'v-tsa-v2-extensions')},
  {file: 'raw-timestamp.mjs', name: 'assessRawTimestampToken', source: 'tsa', runner: 'assessRawTimestampToken', key: 'tsa',
    positive: 'SIGNED_CLAIM', rows: older('tsa-seq-empty', 'v-tsa-v1-written', 'v-tsa-v2-extensions')},
  {file: 'archive-tsa-status.mjs', name: 'archiveTsaStatus', source: 'archive-version', key: 'tsa',
    positive: 'NOT_REVOKED_IN_EVIDENCE supported', rows: {v3: 'av-v3-none', w0: 'av-w0-none', w1: 'av-w1-none', w3: 'av-w3-none'}},
  {file: 'archive-tsa-status.mjs', name: 'archiveTsaStatus', source: 'archive-version', key: 'tsa',
    positive: 'REVOKED_AFTER supported',
    rows: {v3: 'av-v3-listed-after', w0: 'av-w0-listed-after', w1: 'av-w1-listed-after', w3: 'av-w3-listed-after'}},
  {file: 'cades-mtc.mjs', name: 'assessLongTermValues', source: 'direct-entries', key: 'certificate',
    positive: 'returns CRL GOOD',
    rows: {v3: 'lt-direct-v3-unlisted', w0: 'lt-direct-w0-unlisted', w1: 'lt-direct-w1-unlisted', w3: 'lt-direct-w3-unlisted'}},
  {file: 'cades-mtc.mjs', name: 'assessLongTermValues', source: 'direct-entries', key: 'certificate',
    positive: 'returns CRL REVOKED revoked at 1795999400', rows: {v3: 'lt-direct-v3-revoked-after',
      w0: 'lt-direct-w0-revoked-after', w1: 'lt-direct-w1-revoked-after', w3: 'lt-direct-w3-revoked-after'}},
  {file: 'cades-mtc.mjs', name: 'assessCadesForPdf', source: 'direct-entries', key: 'certificate',
    positive: 'CADES_BOUND_CLAIMS', rows: {v3: 'pdf-v3', w0: 'pdf-w0', w1: 'pdf-w1', w3: 'pdf-w3'}},
  {file: 'raw-ers.mjs', name: 'assessRawErs', source: 'direct-entries', key: 'tsa',
    positive: 'BOUND_CLAIMS', rows: {v3: 'ers-v3', w0: 'ers-w0', w1: 'ers-w1'}},
  {file: 'archive-tsa-status.mjs', name: 'chainTsaStatus', source: 'archive-version', key: 'tsa',
    positive: 'NOT_REVOKED_IN_EVIDENCE supported', rows: {v3: 'av-chain-v3', w1: 'av-chain-w1'}},
  {file: 'raw-tsa-retirement.mjs', name: 'assessRawTsaRetirement', source: 'tsa', key: 'tsa', positive: 'BOUNDED_PRE_REVOCATION_CLAIM',
    rows: older('v-tsa-target-v3-listed', 'v-tsa-target-v1-written-listed', 'v-tsa-target-v2-extensions-listed')}
];

// A positive result: a proven or bound issuance, GOOD, a bound signature, a signed claim, a bounded claim, a supported
// absence of revocation, or a resolved history whose first fact allows.
const POSITIVE = /^(ISSUANCE_PROVEN|RELATIVE_ISSUANCE_BOUND|LDP_RELATIVE_ISSUANCE_BOUND|GOOD|NOT_REVOKED\w*|SIGNED_CLAIM|BOUNDED_\w+|\w+_BOUND_CLAIMS|\w+_BOUND|HISTORY_FACTS_RESOLVED, first fact ALLOW)(\b|$)/;
const versionField = bytes => raw(children(children(one(bytes, 0x30))[0])[0]).toString('hex');

test('every CALLED function has a probe or is in NO_VERSION_INPUT, never both', () => {
  const probed = new Set(PROBES.map(p => `${p.file} ${p.name}`));
  const listed = new Set(Object.entries(NO_VERSION_INPUT).flatMap(([f, e]) => Object.keys(e).map(n => `${f} ${n}`)));
  const called = Object.entries(CALLED).flatMap(([f, list]) => list.map(n => `${f} ${n}`));
  for (const id of probed) assert.ok(called.includes(id), `probe of ${id}, not CALLED`);
  assert.deepEqual([...listed].sort(), called.filter(id => !probed.has(id)).sort());
  for (const [file, entries] of Object.entries(NO_VERSION_INPUT))
    for (const [name, {reason, reaches}] of Object.entries(entries))
      assert.ok(typeof reason === 'string' && reason && typeof reaches === 'string' && reaches, `${file} ${name}`);
});

for (const probe of PROBES) test(`${probe.name} (${probe.source} ${probe.rows.v3}, ${probe.key}) gives no positive result for w0, w1, w3`, () => {
  const vectors = corpora[probe.source];
  const cases = Object.values(probe.rows).map(id => vectors.cases.find(c => c.id === id));
  assert.ok(cases.every(Boolean), 'every row exists');
  for (const [form, id] of Object.entries(probe.rows)) {
    const c = vectors.cases.find(x => x.id === id);
    assert.equal(versionField(der(probe.source, c[probe.key] ?? c.inputs?.[probe.key])), FORMS[form],
      `${id} ${probe.key} is in form ${form}`);
  }
  // Every probe has a w1 row; all but chainTsaStatus, whose corpus has v3 and w1 only, also a w0 row.
  assert.ok(probe.rows.w1 && (probe.rows.w0 || probe.name === 'chainTsaStatus'), 'w0 and w1 rows');
  const runner = RUNNERS[probe.runner ?? probe.source];
  const actual = new Map(runner(probe.runner ? probe.source : {...vectors, cases}, cases).map(r => [r.id, r.actual]));
  assert.equal(actual.get(probe.rows.v3), probe.positive, `${probe.rows.v3} is positive`);
  for (const form of ['w0', 'w1', 'w3'].filter(f => probe.rows[f])) {
    const value = actual.get(probe.rows[form]);
    assert.ok(!POSITIVE.test(value) && value !== probe.positive, `${probe.rows[form]}: ${value}`);
  }
});

// EXEMPT_NAME: the judgement carries the fault for w0, w1 and w3 and none for v3.
const veCase = id => ve.cases.find(c => c.id === id);
const EXEMPT_CALLS = {
  assessRawMtcIssuanceBeforeFormCheck: form => assessRawMtcIssuanceBeforeFormCheck(veInput(veCase(`issuance-${form}`))),
  assessRawMtcRelativeIssuanceBeforeFormCheck: form =>
    assessRawMtcRelativeIssuanceBeforeFormCheck(veInput(veCase(`relative-${form}`))),
  assessRawMtcLdpResponseBeforeFormCheck: form => assessRawMtcLdpResponseBeforeFormCheck(veInput(veCase(`ldp-${form}`))),
  assessRawMtcTlogNoteRelativeIssuanceBeforeFormCheck: form =>
    assessRawMtcTlogNoteRelativeIssuanceBeforeFormCheck(veInput(veCase(`tlog-note-${form}`))),
  'assessMtcSignerIssuance standalone': form => {
    const {certificateDer, policy} = veInput(veCase(`issuance-${form}`));
    return assessMtcSignerIssuance({certificateDer, mtcPolicy: policy});
  },
  'assessMtcSignerIssuance relative': form => {
    const {certificateDer, ...relative} = veInput(veCase(`relative-${form}`));
    return assessMtcSignerIssuance({certificateDer, relative});
  }
};
for (const [label, call] of Object.entries(EXEMPT_CALLS)) test(`${label} carries formFault for w0, w1, w3 only`, () => {
  const proven = /assessMtcSignerIssuance/.test(label) ? r => r.proven : r => POSITIVE.test(r.decision);
  const control = call('v3');
  assert.ok(proven(control), `v3 ${control.decision ?? control.result?.decision}`);
  assert.ok(control.formFault === null || control.formFault === undefined, `v3 ${control.formFault}`);
  for (const form of ['w0', 'w1', 'w3']) assert.ok(call(form).formFault, `${form} formFault`);
});

test('assessRawTimestampHeld carries tsaFormFault for w0 and w1 only and needs a hold object', () => {
  const run = id => assessRawTimestampHeld(tsaInput(corpora.tsa.cases.find(c => c.id === id)), {form: null});
  const control = run('tsa-seq-empty');
  assert.equal(control.decision, 'SIGNED_CLAIM');
  assert.ok(control.tsaFormFault === null || control.tsaFormFault === undefined);
  for (const id of ['v-tsa-v1-written', 'v-tsa-v2-extensions']) assert.equal(run(id).tsaFormFault, 'DER_MALFORMED', id);
  assert.throws(() => assessRawTimestampHeld(tsaInput(corpora.tsa.cases.find(c => c.id === 'v-tsa-v1-written'))), TypeError);
});

test('assessRawTimestampTokenHeld keeps the form fault in hold.form for v1 and v2 forms only and needs a hold object', () => {
  const run = id => {
    const input = tsaInput(corpora.tsa.cases.find(c => c.id === id)), hold = {form: null};
    const {responseDer, ...rest} = input;
    const result = assessRawTimestampTokenHeld({...rest, tokenDer: tokenOf(responseDer)}, hold);
    return {result, hold};
  };
  const control = run('tsa-seq-empty');
  assert.equal(control.result.decision, 'SIGNED_CLAIM');
  assert.equal(control.hold.form, null);
  for (const id of ['v-tsa-v1-written', 'v-tsa-v2-extensions']) {
    const {result, hold} = run(id);
    assert.equal(result.decision, 'SIGNED_CLAIM', id);
    assert.equal(hold.form, 'DER_MALFORMED', id);
  }
  assert.throws(() => assessRawTimestampTokenHeld({}), TypeError);
  assert.throws(() => assessRawErsHeld({}), TypeError);
});

test('the held archive readers are imported only by the document archive entries', () => {
  // The runner of the name constraints hold corpus belongs to a test.
  const importers = name => readdirSync(directory).filter(f => f.endsWith('.mjs') && !f.endsWith('.test.mjs') && f !== 'name-constraints-hold-run.mjs')
    .filter(f => new RegExp(`import\\s*\\{[^}]*\\b${name}\\b[^}]*\\}`).test(readFileSync(new URL(f, directory), 'utf8'))).sort();
  assert.deepEqual(importers('assessRawTimestampTokenHeld'), ['cades-mtc.mjs', 'jades-mtc.mjs', 'pades-mtc.mjs', 'raw-ers.mjs']);
  assert.deepEqual(importers('assessRawErsHeld'), ['cades-mtc.mjs']);
  assert.deepEqual(importers('assessRawTimestampHeld'), ['raw-tsa-retirement.mjs']);
  for (const name of ['assessCadesMtcSignatureHeld', 'assessJadesMtcSignatureHeld', 'assessPadesMtcSignatureHeld'])
    assert.deepEqual(importers(name), [], name);
});

test('assessNoteRelativeIssuanceBeforeFormCheck is imported only by raw-mtc-tlog-note.mjs and carries formFault', () => {
  const importers = Object.keys(exported).concat(readdirSync(directory).filter(f => f.endsWith('.mjs') && !f.endsWith('.test.mjs')))
    .filter((f, i, all) => all.indexOf(f) === i)
    .filter(f => /import\s*\{[^}]*\bassessNoteRelativeIssuanceBeforeFormCheck\b[^}]*\}/.test(readFileSync(new URL(f, directory), 'utf8')));
  assert.deepEqual(importers, ['raw-mtc-tlog-note.mjs']);
  for (const form of ['v3', 'w0', 'w1', 'w3'])
    assert.equal(assessNoteRelativeIssuanceBeforeFormCheck(veInput(veCase(`relative-${form}`)), []).formFault === null,
      form === 'v3', form);
});

test('the four public issuance entries refuse w0, w1, w3 with REJECTED DER_MALFORMED and no formFault', () => {
  const entries = {issuance: assessRawMtcIssuance, relative: assessRawMtcRelativeIssuance, ldp: assessRawMtcLdpResponse,
    'tlog-note': assessRawMtcTlogNoteRelativeIssuance};
  for (const [entry, assess] of Object.entries(entries)) {
    const control = assess(veInput(veCase(`${entry}-v3`)));
    assert.ok(POSITIVE.test(control.decision) && !('formFault' in control), `${entry}-v3`);
    for (const form of ['w0', 'w1', 'w3']) {
      const result = assess(veInput(veCase(`${entry}-${form}`)));
      assert.equal(result.decision, 'REJECTED', `${entry}-${form}`);
      assert.equal(result.reason, 'DER_MALFORMED', `${entry}-${form}`);
      assert.ok(!('formFault' in result), `${entry}-${form}`);
    }
  }
});

test('tsaAuthority without a hold object refuses a TSA certificate with a version fault (DER_MALFORMED)', () => {
  const v = corpora['archive-version'];
  for (const form of ['w0', 'w1', 'w3']) {
    const tsa = certificate(Buffer.from(v.objects[`tsa-${form}`].derBase64, 'base64'));
    assert.ok(tsa.versionFault, form);
    assert.throws(() => tsaAuthority(tsa, null, {tsaSha256: tsa.sha256}, 0),
      error => error instanceof DerError && error.code === 'DER_MALFORMED', form);
    const hold = {};
    assert.throws(() => tsaAuthority(tsa, null, {tsaSha256: 'other'}, 0, hold),
      error => error instanceof DerError && error.code === 'TIMESTAMP_TSA_NOT_ADMITTED', form);
    assert.equal(hold.form, 'DER_MALFORMED', form);
  }
});

test('chainTsaStatus gives no positive result for a TSA in form w0 or w3 (delegate-choice dc-chain-w0, dc-chain-w3)', () => {
  const vectors = corpora['delegate-choice'];
  const cases = ['dc-chain-w0', 'dc-chain-w3'].map(id => vectors.cases.find(c => c.id === id));
  assert.ok(cases.every(Boolean), 'every row exists');
  assert.equal(versionField(der('delegate-choice', cases[0].inputs.tsa)), FORMS.w0, 'dc-chain-w0 tsa is in form w0');
  assert.equal(versionField(der('delegate-choice', cases[1].inputs.tsa)), FORMS.w3, 'dc-chain-w3 tsa is in form w3');
  const actual = new Map(delegateChoice({...vectors, cases}).map(r => [r.id, r.actual]));
  for (const c of cases) assert.ok(!POSITIVE.test(actual.get(c.id)) && !/supported/.test(actual.get(c.id)), `${c.id}: ${actual.get(c.id)}`);
});
