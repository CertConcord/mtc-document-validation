# Changes

Each section covers one public snapshot, newest first. Profile sections are those of profile.md.

## Draft 01 snapshot: key-rollover signers of TSA CAs

- The edition label stays `draft-01`.
- With `admitSlhDsa`, when the admitted TSA CA key is one of the eight SLH-DSA sets of profile section P4.1, the pinned key-rollover signer of TSA retirement (section P4.3) may hold a key of one of those sets, for the CRL source and the OCSP source, and a delegated responder that signer certificate itself issued may hold one too. The signer's keyUsage holds none of the bits of RFC 9909 section 6, as for the CA. Every other rollover rule is unchanged, the old and new keys may be of different sets, and under an ML-DSA, composite or classical CA such a signer is still refused.
- Three merged cases change: `slh-dsa-crl-rollover-slh-dsa-signer` (it was `UNSUPPORTED/CRL_SIGNATURE_ALGORITHM_UNSUPPORTED`), `slh-dsa-ocsp-rollover-slh-dsa-signer-direct` (it was `REJECTED/TSA_OCSP_RESPONDER`) and `slh-dsa-ocsp-rollover-slh-dsa-signer-delegate` (it was `UNSUPPORTED/MTC_CLASSICAL_ALGORITHM_UNSUPPORTED`) are now `BOUNDED_PRE_REVOCATION_CLAIM`; only their expected values changed, not the corpora.
- Without the option no other merged result changed; with it, no merged result under an ML-DSA or classical CA changed.
- Archive TSA status (section P6.3) reads the CRLs and OCSP responses of a key-rollover signer that an admitted signature or archive TSA entry carries (`crlSignerDer`, `ocspSignerDer`) and pins in its policy (`crlSignerSha256`, `ocspSignerSha256`), and the delegated responders that signer issued, after every present reading. A signer of an entry that accepted a token is admitted as on TSA retirement, and a fault of the signer refuses the result with retirement's code. Signers come only from the accepted entries of the TSA.
- Reading a signer in archive TSA status changed no merged result.

## Draft 01 snapshot: SLH-DSA OCSP delegate keys

- The edition label stays `draft-01`.
- With `admitSlhDsa`, a delegated OCSP responder that the admitted SLH-DSA TSA CA certificate itself issued may sign with an SLH-DSA key of the eight sets of profile section P4.1, in TSA retirement (section P4.3) and archive TSA status (section P6.3). Its keyUsage follows RFC 9909 section 6 and it still needs `id-pkix-ocsp-nocheck`. Under an ML-DSA, composite or classical CA, and under a rollover signer, such a key is still refused.
- One merged case changes: `slh-dsa-ocsp-delegate-slh-dsa-key` is now `BOUNDED_PRE_REVOCATION_CLAIM` (it was `REJECTED/TSA_OCSP_RESPONDER`); only its expected value changed, not the corpus.
- Without the option no other merged result changed; with it, no merged result under an ML-DSA or classical CA changed.

## Draft 01 snapshot: SLH-DSA archive TSA status

- The edition label stays `draft-01`.
- With `admitSlhDsa` in a policy under which a token of a signature or archive TSA was accepted, archive TSA status (profile section P6.3) reads the CRLs and OCSP responses of that TSA's SLH-DSA CA and of the delegated responders it certifies, under the issuer certificate of that policy. A TSA admitted twice stays one TSA, and the option of any entry that accepted one of its tokens applies; an archive entry that accepted no token adds nothing.
- A CRL read this way can refuse the result with `CRL_TO_BE_REVOKED_UNSUPPORTED`, `CRL_REVOKED_GROUPS_UNSUPPORTED`, `CRL_SCOPE_UNSUPPORTED` or `ARCHIVE_TSA_REASON_UNSUPPORTED`, as under an ML-DSA CA.
- Without the option no merged result changed; with it, no merged result under an ML-DSA or classical CA changed.

## Draft 01 snapshot: SLH-DSA TSA CA OCSP

- The edition label stays `draft-01`.
- With `admitSlhDsa`, the OCSP source of TSA retirement (profile section P4.3) verifies the TSA certificate and reads responses that an SLH-DSA TSA CA signs itself, in pure mode under RFC 9909, or that a carried delegated responder it certifies signs. Rollover signers, SLH-DSA delegate keys, archive TSA status and other paths do not read them.
- No merged result changed, without the option or with it.

## Draft 01 snapshot: SLH-DSA TSA CA CRLs

- The edition label stays `draft-01`.
- With `admitSlhDsa`, the CRL source of TSA retirement (profile section P4.3) verifies the TSA certificate and reads base and delta CRLs that an SLH-DSA TSA CA signs itself, in pure mode under RFC 9909. Rollover signers, archive TSA status, OCSP and other paths do not read SLH-DSA CRLs.
- One merged expected result changed: `slh-dsa-ca-retirement` in `vectors/raw-timestamp-slh-dsa-ca-cases.json` and `cases.json` is now `INDETERMINATE/TSA_CRL_RECEIPT_MISSING` (was `UNSUPPORTED/MTC_CLASSICAL_ALGORITHM_UNSUPPORTED`): with the option its TSA certificate verifies and the CRL is read, and that case supplies no receipt. Its corpus bytes, the other expected results and the case without the option are unchanged.
- No other result changed without the option, or with it under an ML-DSA or classical TSA CA.

## Draft 01 snapshot: SLH-DSA TSA CA keys

- The edition label stays `draft-01`.
- With `admitSlhDsa`, the admitted TSA CA key may also be one of the eight 192 and 256 SLH-DSA sets; the TSA certificate is verified under RFC 9909 in pure mode (profile section P4.1). No other link admits SLH-DSA.
- No result changed without the option: an SLH-DSA TSA CA stays `MTC_CLASSICAL_ALGORITHM_UNSUPPORTED`. SLH-DSA writes no classical record.
- Section P4.1 now states that a `signatureDigest` outside `sha256`, `sha384` and `sha512` is `TIMESTAMP_INPUT`, and cites RFC 9909 for SLH-DSA keys in certificates.

## Draft 01 snapshot: SLH-DSA timestamp tokens

- The edition label stays `draft-01`.
- A timestamp policy may set `admitSlhDsa`; a token whose TSA key is one of the eight 192 and 256 SLH-DSA parameter sets then verifies under RFC 9814, in pure mode with the empty context and with the digest RFC 9814 lists for that set (profile section P4.1). ERS, archive timestamps and TSA retirement take the option from their admitted TSA policies.
- A policy whose `admitSlhDsa` is not a boolean is `TIMESTAMP_INPUT`.
- No result changed without the option: an SLH-DSA token stays `TIMESTAMP_SIGNATURE_ALGORITHM_UNSUPPORTED`. With it, the 128 sets, the HashSLH-DSA identifiers and the other digests RFC 9814 permits stay `UNSUPPORTED`.

## Draft 01 snapshot: unsigned certificates

- The edition label is `draft-01`.
- Every parsed certificate that names the RFC 9925 `id-alg-unsigned` algorithm in either signature field must name it without parameters in both and carry an empty signature value, else `CERT_MALFORMED` (profile section P1.2.18).
- An unsigned MTC CA representation, with the subject or the `id-rdna-unsigned` placeholder as issuer, is admitted by `issuerSha256` as a signed one is, and a signed representation stays accepted.
- In every role whose certificate is admitted by its hash the unsigned form keeps the signed form's result, and in every role where a signature on the certificate is verified it fails with that role's existing code.
- Inputs whose result changed: an unsigned form with parameters, with only one of the two fields naming `id-alg-unsigned`, with a signature value that is not empty, or with unused bits, parsed before and is now `CERT_MALFORMED`; as an MTC CA representation such a form gave the signed form's result and is now `REJECTED` with `CERT_MALFORMED`.

## Draft 00 snapshot: holder-kept entries, documents and renewal

- `assessHolderEvidence` (profile section P5.5) is new: for a holder who kept an entry, its inclusion proof and checkpoint, and possibly the document and blinding value the entry commits to, it returns separate `entry`, `document` and `succession` results and, for each supplied record, its decision and, per layer it binds, whether it supports that layer or its lifetime reason.
- Its policy must give `retainThrough`, `hashValidUntil` for SHA-256, SHA-384 and SHA-512, and the commitment `scheme`, `offset` and `length`; each record comes as `evidenceDer` with its own `timestampEvidence` per chain and timestamp, each entry giving the admitted TSA evidence and `protectedUntil`; a missing `retainThrough` or a blinding value whose length differs from the scheme is the input error `HOLDER_INPUT`, and an evaluation after `retainThrough` is `OUT_OF_SCOPE` with `HOLDER_RETENTION_ENDED`.
- The one commitment scheme implemented is `hmac-sha384-sha256`: HMAC-SHA-384 keyed with a 32-byte blinding value over the SHA-256 digest of the document.
- The proof and checkpoint are not parsed: the caller supplies `entryFacts` from the transparency-log component (`proofVerified`, `entrySha256`, `hashes`, `classicalSignatures`).
- The entry layer returns `ORIGINAL_SUFFICIENT` or `RENEWAL_BOUND`, `INDETERMINATE` with `HOLDER_ENTRY_UNAVAILABLE`, `HOLDER_ENTRY_RENEWAL_MISSING` or `HOLDER_ENTRY_RENEWAL_LATE`, or `REJECTED` with `HOLDER_ENTRY_PROOF_INVALID` or `HOLDER_BYTES_MISMATCH`.
- The document layer returns `ORIGINAL_BINDING` or `REBOUND`, `INDETERMINATE` with `HOLDER_ENTRY_UNAVAILABLE`, `HOLDER_DOCUMENT_UNAVAILABLE`, `HOLDER_REBINDING_MISSING` or `HOLDER_REBINDING_LATE`, or `REJECTED` with `HOLDER_COMMITMENT_MISMATCH`, and it ends at the earliest `hashValidUntil` of the hashes between document and entry.
- A record supports a layer only when its timestamps pass the profile section P4 lifetime check at the evaluation time, with each timestamp's `protectedUntil`, and a record that contains a classical signature past its deadline supports nothing even when renewed later.
- A rebinding is an RFC 4998 record under SHA-512 whose first data group holds the blinding value followed by the document bytes as one object, together with the entry.
- Succession returns `BOUND_CLAIMS`, `INDETERMINATE` with `HOLDER_SUCCESSOR_UNPROVED` or `HOLDER_SUCCESSION_CLASSICAL_DEADLINE_NO_POE`, or the profile section P5.3 transfer result; only handoffs accepted by the evaluation time count, and an evaluation after the responsible archive's term is `HOLDER_SUCCESSOR_UNPROVED`.
- `assessRawErs` takes an optional `initialChainAlgorithms` (`sha256`, `sha512`) that admits a SHA-512 initial chain, and compares the further members of a data group under the initial chain's algorithm; without it every result is unchanged.

## Draft 00 snapshot: MTC 09 baseline

- The selected baseline is MTC revision 09 with Trust Anchor IDs revision 08; a policy still names its exact `mtcRevision`.
- A revision 09 relative policy may set `landmarkPublicationFormat` to `c2sp-mtc-tlog-v0.2.0-landmarks` for the same landmark grammar; revisions 07 and 08 refuse it with `MTC_POLICY`.
- Subtree consistency requires the root of an empty tree to be the empty hash, else `MTC_CONSISTENCY`.
- No existing expectation changes.

## Draft 00 snapshot: ML-DSA and composite status signers

- The ordinary CRL and OCSP paths accept pure ML-DSA-44, ML-DSA-65 and ML-DSA-87 and composite ML-DSA signatures from the CA, a new-key CRL signer, a delegated responder and the CRL that shows a responder's own status.
- Classical status signers on those paths stay RSA with SHA-256, and only the TSA option admits the profile section P4.1 profiles; the direct MTC CA path is unchanged.
- An ML-DSA OCSP responder certificate whose responder ID does not match is now `OCSP_RESPONDER_ID_MISMATCH` instead of `OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED`, and a composite ML-DSA-87 with P-384 responder key that does not decode is `CERT_MALFORMED`.
- A composite ML-DSA CRL on the ordinary path that does not verify is `CRL_SIGNATURE_INVALID` instead of `CRL_SIGNATURE_ALGORITHM_UNSUPPORTED`, and one that verifies is signed by its issuer.

## Draft 00 snapshot: composite ML-DSA signatures and optional cosigners

- Composite ML-DSA signatures of RFC 10073 verify on certificates and on CRLs of the paths that admit an ML-DSA CRL issuer, for the combinations whose traditional component the reference already verifies.
- Both components are verified at every state time; after the traditional algorithm's deadline the signature counts on its ML-DSA component, and results list it in `compositeSignatures` with its parameter set.
- A CRL issuer with a composite ML-DSA-87 with P-384 key whose traditional component is not a valid point is `CERT_MALFORMED` instead of `CRL_SIGNATURE_ALGORITHM_UNSUPPORTED`.
- An admitted optional cosignature that does not verify rejects a response; in a standalone certificate it stays uncounted.

## Draft 00 snapshot

- The edition label is `draft-00`, replacing `draft-106`; verification rules, vectors and expected results are unchanged by the label.
- An Ed25519 public key with parameters, and an EC key whose parameters are not a namedCurve OID, are `CERT_MALFORMED` in every role; RSA parameters are still not read.
- A key is decoded only where it is used: a key of an implemented algorithm that cannot be decoded is `CERT_MALFORMED`, and any other key gets that use's unsupported-algorithm code, where the timestamp, OCSP and CRL paths raised a runtime error before.
