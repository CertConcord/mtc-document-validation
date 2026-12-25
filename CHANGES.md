# Changes

Newest first. A public snapshot has one or more sections here. Profile sections are those of profile.md.

## Draft 01 snapshot: revocation of a responder key

- The edition label stays `draft-01`.
- Before, a CRL that showed one certificate of a delegated OCSP responder revoked for a reason about its key took nothing from a response that another certificate of the same key carried, so that response could still give a positive result. The certificate a response carries is not under its signature. Now a revocation or hold of the key counts for every certificate of it that verifies under the same issuer, on the direct status entry, on a status history and in TSA retirement (profile sections P1.2.7 and P4.3).
- An absent reason, `keyCompromise`, `cACompromise`, `certificateHold` and `aACompromise` count for the key. The other reasons, `privilegeWithdrawn` included, count only for the certificate they name.
- The direct status entry and TSA retirement take the optional input `responderKeyCertificates`, at most 16 certificates, given only with `responderCrlDer`. At most 16 other certificates of the key are read on each path.
- In TSA retirement, two carried certificates of one key that both fail for a revocation or hold of the key now give that code, not `TSA_OCSP_RESPONDER`.
- This does not cover the long-term values of a document. Their responder status comes from the MTC policy, by certificate, so a response signed with a revoked key under another certificate that the policy does not list is still accepted there.
- Archive TSA status goes by the certificate in use, as before: there a response can only take a positive result away.
- New cases fix that a timestamp token moved to another certificate of the TSA key is `TIMESTAMP_ESS_CERT_MISMATCH` and one without a certificate identifier `TIMESTAMP_ESS_MISSING`, at the token, response, evidence record and retirement entries.
- No input gets a positive result that it did not have before, and no merged result changes. The new corpora have ML-DSA-87 signatures.

## Draft 01 snapshot: earlier status records in a history

- The edition label stays `draft-01`.
- Before, the status history read only the latest CRL or OCSP response of a head. When an earlier record of the same head stated the revocation of the signer and the latest one did not, the history gave an `ALLOW` fact and `assessHistory` could give `SATISFIED`; now the call ends with `HISTORY_STATUS_CONFLICT` (profile section P2.3). A latest record that states a hold, or an OCSP `unknown`, after such a revocation gives the same error.
- Before, a `DENY` fact started at the revocation time of the latest record; now it starts at the earliest one that any record of the head states. A hold before it that no later good record shows as released gives an `UNKNOWN` fact up to the revocation.
- Before, when several latest records had the same time and status, the first in the log decided; now they are read together and the order has no effect. The state is known only until the earliest `nextUpdate`, or for a revocation until the latest, and a later head is still checked for backdated records up to the latest one.
- Before, a complete good record issued after the certificate expired gave `ALLOW` for the whole validity period, also for the time of a hold that an earlier record of the head states, so `assessHistory` could give `SATISFIED` for it; now that time has an `UNKNOWN` fact, from the hold to the first later good record. This covers `expiredCertsOnCRL` and `archiveCutoff`.
- For a certificate that has not expired, an earlier hold followed by a good record still gives `ALLOW` from that record, since a hold can be released. Documents already rejected or left open these pairs of records and are unchanged.
- The profile now says that a log entry is a complete `OCSPResponse`, which the reference always required, and that a history cannot know of a record outside its heads.
- No input gets a positive result that it did not have before, and no merged result changes. The new corpus has ML-DSA-87 signatures.

## Draft 01 snapshot: several statements about a signer in one CRL

- The edition label stays `draft-01`.
- Before, when a CRL stated the revocation or hold of a signer more than once, only one statement was read: a listed entry before every toBeRevoked group, the first toBeRevoked group in the order of the CRL, or the revokedGroups group with the earliest time. A document could therefore get a positive result although another statement of the same CRL revoked or held the signer before the signature timestamp; now every statement is compared with the upper bound, and one unfavourable statement is enough (profile sections P1.2.9 and P6.2).
- The rule covers CAdES, PAdES and JAdES, and CRLs added after the first archive timestamp.
- Before, a hold could hide a revocation in the same CRL, or in another CRL of a reason-partitioned set; now the status is `REVOKED` and history gives a `DENY` fact. A hold from before the revocation gives an `UNKNOWN` fact up to it, and a later head with such a hold from before `knowledgeThrough` ends with `HISTORY_BACKDATED_RECORD`.
- The result no longer depends on the order of the statements. With several, it reports the time and reason of the one that decides and lists all of them in the new field `statements`. A record with one statement keeps every field.
- Before, a toBeRevoked group whose issuer name cannot be compared was read only when it came before a group that names the signer, and a status call then ended with an exception; now it gives `UNSUPPORTED` with `CRL_ISSUER_NAME_FORM_UNSUPPORTED` in either order, unless an entry or a revokedGroups group lists the signer. Some CRLs that gave `REVOKED` or a `DENY` fact now have that result.
- No input gets a positive result that it did not have before, and no merged result changes. The new corpus has ML-DSA-87 signatures.

## Draft 01 snapshot: entries of a base CRL beside its delta

- The edition label stays `draft-01`.
- Before, when a base CRL and its delta both listed a certificate, only the entry of the delta was read. A signer held or revoked before the signature and listed again in the delta with a later date therefore kept a positive result in a CAdES, PAdES or JAdES document; now documents compare both entries with the upper bound (profile section P6.2).
- TSA retirement had the same fault: a token after a revocation, an `invalidityDate` or a hold of the TSA in the base could get `BOUNDED_PRE_REVOCATION_CLAIM` when the delta gave `superseded` or `cessationOfOperation` with a later date. Now each entry is judged alone and the least favourable result stands (profile section P4.3). When both allow the claim, the earlier revocation time is reported.
- Before, a hold that the delta released counted from its `revocationDate` even when `use-invalidity-date` was set and its `invalidityDate` was earlier, so a document could keep a positive result; now it counts from the earlier of the two, as a hold that was not released does.
- The state that a pair gives is still that of the delta's entry (RFC 5280 section 6.3.3). The new field `baseStatements` has the entry of the base beside it.
- No input gets a positive result that it did not have before. The new corpus has ML-DSA-87 signatures.

## Draft 01 snapshot: several revocations of a TSA certificate

- The edition label stays `draft-01`.
- Before, TSA retirement read only the earliest statement when a CRL stated the revocation of the TSA more than once, by an entry, revokedGroups or toBeRevoked groups. A CRL that gave `superseded` first and `keyCompromise` later therefore gave `BOUNDED_PRE_REVOCATION_CLAIM`, and with equal times the result followed the order of the groups; now every statement counts and the least favourable result stands (profile section P4.3).
- A call reads one complete CRL. The profile now says that a caller with several about the same TSA has to assess each one, since a later one with `superseded` alone still gives `BOUNDED_PRE_REVOCATION_CLAIM`.
- The result reports the time and the reason of the statement that decides. No input gets a positive result that it did not have before.
- Archive TSA status already read every statement and is unchanged. No merged result changes. The new corpus has ML-DSA-87 signatures; it also has good responses about certificates with `noRevAvail` whose responder was compromised later, which give `RESPONDER_REVOKED_AFTER_RESPONSE`.

## Draft 01 snapshot: responder status from a CRL

- The edition label stays `draft-01`.
- Before, TSA retirement rejected every OCSP response of a delegated responder without `id-pkix-ocsp-nocheck` with `TSA_OCSP_RESPONDER`; now the response is read when the new optional input `responderCrlDer` shows that the responder was not revoked when it signed (RFC 6960 section 4.2.2.2.1, profile section P4.3). The source policy admits the CRL by `responderCrlSha256` and `responderCrlDistributionPoint`. Such a response can now give `BOUNDED_PRE_REVOCATION_CLAIM`.
- A responder that this CRL shows as revoked gives `REJECTED` with `RESPONDER_REVOKED`, and one on hold `INDETERMINATE` with `RESPONDER_HELD`. The other codes are those of profile section P1.2.7. A responder with `id-pkix-ocsp-nocheck` is checked too when the caller gives the CRL.
- When the CRL dates the revocation of the responder after the response, for a reason other than `affiliationChanged`, `superseded` or `cessationOfOperation` or for none, retirement gives no positive result: it is `INDETERMINATE` with `RESPONDER_REVOKED_AFTER_RESPONSE`, unless the admitted receipt is earlier than the revocation. After a compromise, or when no reason is given, the receipt has to be earlier than the `invalidityDate` of the entry, and without that date it does not count.
- Before, archive TSA status left out a `revoked` response of a responder without `id-pkix-ocsp-nocheck` even when the document had a CRL that shows the status of the responder, so a document or evidence record could keep a positive result; now the response counts when such a CRL is among the records (profile section P6.3). The rule covers CAdES, PAdES, JAdES, CAdES-E-ERS and evidence records.
- A response has no effect there when one of these CRLs shows its responder as revoked or on hold at that time. Without such a CRL every result is unchanged.
- The CRL has the signature algorithms of the TSA path, SLH-DSA with `admitSlhDsa` included, and may come from the key-rollover signer that issued the responder.
- These rules for TSA records change no merged result. Their cases are in a new corpus with ML-DSA-87 and SLH-DSA signatures.
- Before, a `good` response about an ordinary or MTC certificate stayed `GOOD` when the responder CRL dated a revocation of the responder after the response, whatever the reason. The holder of a stolen responder key could so make a response with an earlier `producedAt` that was accepted. Now the rule above on later revocations applies there too (profile section P1.2.7): the result is `INDETERMINATE` with `RESPONDER_REVOKED_AFTER_RESPONSE` unless the reason or the receipt allows it.
- Before, status history gave an `ALLOW` fact for such a response, also after its `nextUpdate`; now the call ends with that code. A stream that also has a record revoking the target gave `DENY` before and now fails in the same way; the caller takes the failure as no positive result. A history stream has no receipt that could show the response to be older.
- Before, a responder CRL issued after `knownAt`, or with an entry dated after its own `thisUpdate`, was used for these certificates; now the result is `INDETERMINATE` with `RESPONDER_CRL_NOT_YET_KNOWN` or `REJECTED` with `RESPONDER_CRL_TIME`, for a `revoked` response too, as without a responder CRL.
- A response that states `revoked`, a hold or `unknown` keeps its result when the responder was revoked later.
- A revocation of an OCSP responder certificate in the responder CRL, for `keyCompromise` or without a reason too, counts for that certificate, before and after `producedAt`. How a revocation of its key counts for the other certificates of the key is in the section on the revocation of a responder key above.
- Five merged cases change from `GOOD` to `INDETERMINATE`; only their expected values changed, not their inputs. `responder-crl-revoked-after-produced-at` and `responder-crl-key-compromise-invalidity-before-revocation-time-only` have the code `RESPONDER_REVOKED_AFTER_RESPONSE`; `responder-crl-crl-after-not-after-with-expired-certs`, `expired-certs-responder-t-equal-not-after` and `rollover-delegate-new-key-delegate-with-new-key-crl` have `RESPONDER_CRL_NOT_YET_KNOWN`. A new corpus with ML-DSA-87 signatures has the new cases, with a positive case for each of the three rules that the last three cases showed.

## Draft 01 snapshot: evaluation time, certificate expiry, later status records, and archive documents under SLH-DSA TSA CAs

- The edition label stays `draft-01`.
- Before, an evaluation time earlier than a status record in the document could give a positive result although that record showed a revocation or hold of the signer, because the record was left out; now the result is `REJECTED` with `CADES_LT_EVALUATION_TIME` (profile section P6.2). The rule covers every authenticated status record later than the evaluation time, a `good` one and one about an admitted TSA included.
- Before, only a signature timestamp later than the evaluation time gave that result; now an archive timestamp or evidence record later than it does too.
- The rule covers CAdES, PAdES, JAdES and CAdES-E-ERS. The rejection is about the evaluation time the caller gave and does not show that the document is invalid.
- Three merged cases change to `CADES_LT_EVALUATION_TIME`: `new-timestamp-pades-format-good` (it was `PADES_LTA_BOUND_CLAIMS`), `new-timestamp-jades-format-good` (it was `JADES_LTA_BOUND_CLAIMS`) and `cades-lt-record-issued-after-evaluation` (it was `RECEIPT_BEFORE_RECORD`); only their expected values changed, not their inputs. The new cases also evaluate the first two documents after their new archive timestamp, where they stay positive.
- Before, a status record added after the first archive timestamp was left out when the caller gave no receipt for it or a wrong one, so a document could get a positive result although that record showed a revocation or hold of the signer; now the document is `REJECTED` with the receipt code of a protected record (profile section P6.3). This applies when the caller gives an OCSP responder, since only then does it give receipts.
- Before, such a record was also left out when the reference could not assess it, for example a revocation signed by a CA certificate without `digitalSignature`, by a responder that the caller did not give, or in a response whose first entry is about another CA; now a record that is proven to come from the MTC CA or its responder and cannot be assessed leaves no positive result, unless it makes no usable statement about the certificate. The profile lists those records.
- A record that names the MTC CA but is not proven to come from it still has no effect. The result now counts such records in `unauthenticatedLaterRecords`.
- Before, a later record with an `INDETERMINATE` or `UNSUPPORTED` result, such as a hold, could be reported instead of a revocation in another later record; now `REJECTED` results come first, whatever the order of the records.
- The rules for later records cover CAdES, PAdES, JAdES and CAdES-E-ERS. They change no merged result.
- Before, a document evaluated after the end of its signing certificate was `REJECTED` with `TARGET_TIME_OUTSIDE_CERTIFICATE`, even when its signature timestamp showed that it was signed in time; now the end of that certificate is compared with the signature timestamp only (profile section P6.2). A document signed after it is `INDETERMINATE` with `SIGNER_CERT_OUT_OF_BOUNDS`.
- Before, a document evaluated after the end of the MTC CA certificate was `REJECTED` with `ISSUER_CERT_TIME`; now it keeps its positive result when an archive timestamp or evidence record from no later than that end covers the CA certificate and the status records, as long as the rule below on TSA certificates holds too. Without such evidence it is `INDETERMINATE` with `REVOCATION_ISSUER_OUT_OF_BOUNDS`.
- A `good` response that a delegated responder issued after the end of the MTC CA gives that same result and not a positive one. A record issued after the end of the signing certificate that does not cover expired certificates is `INDETERMINATE` with `OCSP_TARGET_EXPIRED_BEFORE_RESPONSE` or `CRL_TARGET_EXPIRED_BEFORE_CRL`.
- Before, a CAdES, PAdES, JAdES or CAdES-E-ERS document with status records kept its positive result after the end of the certificate of a TSA whose timestamp it relies on, or of the CA certificate of that TSA, without any later timestamp; now a later timestamp that itself holds must show, by that end, that the earlier one existed. Otherwise the result is `INDETERMINATE` with `TSA_CERT_OUT_OF_BOUNDS`. Such a document that is not renewed therefore loses its positive result when the certificate of its last TSA ends.
- Before, a document of these formats whose status response comes from a delegated responder kept its positive result after the end of the responder certificate, if the caller gave a receipt for the response; now an archive timestamp or evidence record from no later than that end must cover the response. Otherwise the result is `INDETERMINATE` with `REVOCATION_ISSUER_OUT_OF_BOUNDS`. A document without archive evidence needs it earlier when its responder certificate lasts only a short time.
- Before, a document whose status record has a classical signature was `REJECTED` with `STATUS_CLASSICAL_DEADLINE_NO_POE` from the deadline on, whatever `classicalCoverage` returned; now the document entry decides that signature with the coverage of the caller, and without coverage the result is `INDETERMINATE` with the `_CLASSICAL_DEADLINE_NO_POE` code of the format.
- These rules for ended certificates and for coverage apply in the document entries for CAdES, PAdES, JAdES and CAdES-E-ERS (profile sections P6.2 to P6.6), and only there; holder evidence has the rule of its own that follows. The status check of a single record is unchanged.
- Before, `assessHolderEvidence` (profile section P5.5) took the end of the protection of a timestamp only from the `protectedUntil` of the policy, so a record could support the entry or the document after the certificate of its TSA, or of the CA of that TSA, had ended, when the policy gave a later time; now the protection ends at `protectedUntil` or right after the `notAfter` of the TSA certificate or of its CA certificate, whichever is earliest. A renewal that another TSA made by that end keeps the support.
- A policy can still end the protection earlier. It can no longer extend it.
- A timestamp whose claimed upper bound is after the end of its own TSA certificate, or of the CA certificate of that TSA, now supports nothing, even when a later timestamp was made by that end.
- The rule for holder evidence changes no merged result. Its cases are in a new corpus.
- The profile now says that raw retirement closure does not compare `checkAt` with the timestamps of preservation evidence or with the end of their TSA certificates (section P5.1); its behavior is unchanged.
- Before, a CRL or OCSP response about an admitted TSA that its CA had signed was left out when the reference could not assess it, so a document or evidence record could get a positive result although that record might show a revocation of the TSA; now such a record leaves the timestamps of that TSA `INDETERMINATE` with the record's own code (profile section P6.3), after every `REJECTED` check. Examples are an unknown critical extension, a revocation time after the record's own `thisUpdate`, and a response that two acceptable delegate certificates verify. A record that says nothing about the TSA certificate still has no effect; the profile lists those records.
- The rule covers CAdES, PAdES, JAdES, CAdES-E-ERS and evidence records. As after a hold, a later timestamp of another TSA does not make up for such a record.
- A response of a delegated responder that is not acceptable still has no effect, also when it says `revoked`; the profile gives the reason for each kind.
- Before, the issue time of such a record did not count for the evaluation time; now a document with one later than the evaluation time is `REJECTED` with `CADES_LT_EVALUATION_TIME`.
- Sixteen merged cases change to `INDETERMINATE` with the code named here: from `CADES_LTA_BOUND_CLAIMS` to `TSA_OCSP_REVOCATION_AFTER_THIS_UPDATE`: `archive-tsa-duplicate-ocsp-revocation-after-own-this-update`, `tsa-ocsp-time-lta-ocsp-revocation-after-this-update`, `tsa-ocsp-time-lta-ocsp-compromise-after-this-update`, `tsa-ocsp-time-lta-ocsp-delegated-revocation-after-this-update`; from `CADES_LTA_BOUND_CLAIMS` to `CRL_TIME_UNSUPPORTED`: `archive-tsa-freshness-crl-next-update-before-this-update`; from `CADES_LTA_BOUND_CLAIMS` to `CRL_PARTITION_UNSUPPORTED`: `archive-tsa-idp-indirect-ignored`, `archive-tsa-idp-ca-certs-ignored`; from `CADES_LTA_BOUND_CLAIMS` to `CRL_REMOVE_FROM_COMPLETE_UNSUPPORTED`: `archive-tsa-delta-remove-from-crl-ignored`; from `CADES_LTA_BOUND_CLAIMS` to `TSA_OCSP_THIS_UPDATE_AFTER_PRODUCED`: `tsa-ocsp-time-lta-ocsp-this-update-after-produced`; from `CADES_LTA_BOUND_CLAIMS` to `TSA_CRL_REVOCATION_AFTER_ISSUE`: `tsa-status-lta-rsa-revocation-after-crl-issue`; from `NOT_REVOKED_IN_EVIDENCE` to `CRL_SIGNER_PRIVATE_KEY_USAGE`: `ca-key-usage-archive-negative-evidence-after-period-unused`; from `CADES_LTA_BOUND_CLAIMS` to `CRL_SIGNATURE_ALGORITHM_UNSUPPORTED`: `mldsa-tsa-crl-cades-lta-mldsa-crl-inner-parameters`; from `SUPPORTED` to `CRL_SIGNING_KEY_USAGE`: `slh-dsa-archive-cades-issuer-without-crl-sign-only`; from `BOUND_CLAIMS` to `CRL_SIGNING_KEY_USAGE`: `slh-dsa-archive-ers-same-tsa-issuer-without-crl-sign-only`; from `CADES_LTA_BOUND_CLAIMS` to `TSA_OCSP_RESPONDER`: `tsa-ocsp-lta-delegated-two-valid-certificates`; from `SUPPORTED` to `TSA_OCSP_RESPONDER`: `slh-dsa-archive-ocsp-two-delegates`. Only their expected values changed, not their inputs, and their names stay, also where they say `ignored` or `unused`. The new cases are in a new corpus.
- Before, TSA retirement accepted an OCSP response that an ML-DSA or classical TSA CA signed itself although the CA certificate had a keyUsage without `digitalSignature`; now the result is `REJECTED` with `OCSP_SIGNING_KEY_USAGE` (profile section P4.3), as it already was under an SLH-DSA TSA CA. This is a rule of this component under RFC 5280 section 4.2.1.3. A delegated responder of such a CA still serves.
- Twenty merged cases use such a CA certificate and change to `OCSP_SIGNING_KEY_USAGE`. Five were `BOUNDED_PRE_REVOCATION_CLAIM`: `retirement-ocsp-rsa-cessation`, `retirement-ocsp-ml-cessation`, `tsa-algorithms-retirement-ecdsa-ocsp`, `tsa-cdp-ocsp-ignores-cdp`, `tsa-rollover-ecdsa-ocsp-old-key-with-signer`. Four go from `INDETERMINATE` to `REJECTED`: `retirement-ocsp-good` (it was `TSA_CRL_NO_TARGET_REVOCATION`), `retirement-ocsp-unknown` (`TSA_OCSP_STATUS_UNKNOWN`), `archive-tsa-hold-retirement-ocsp` (`TSA_CRL_CERTIFICATE_ON_HOLD`) and `no-rev-avail-tsa-ocsp-good` (`TSA_NO_REVOCATION_AVAILABLE`). Eleven were `REJECTED` with another code: `retirement-ocsp-rsa-key-compromise` and `retirement-ocsp-ml-key-compromise` (`TSA_KEY_COMPROMISE`), `retirement-ocsp-no-reason` (`TSA_CRL_REASON_MISSING`), `retirement-ocsp-token-after-revocation` (`TSA_TOKEN_NOT_BEFORE_REVOCATION`), `retirement-ocsp-this-update-after-produced` (`TSA_OCSP_THIS_UPDATE_AFTER_PRODUCED`), `retirement-ocsp-revocation-after-this-update` (`TSA_OCSP_REVOCATION_AFTER_THIS_UPDATE`), `retirement-ocsp-other-certificate` (`TSA_OCSP_TARGET_NOT_FOUND`), `retirement-ocsp-receipt-record-mismatch` (`TSA_CRL_RECEIPT_RECORD_MISMATCH`), `retirement-ocsp-receipt-before-produced` (`TSA_CRL_RECEIPT_BEFORE_RECORD`), `retirement-duplicate-ocsp-responses` (`TSA_OCSP_DUPLICATE_TARGET`) and `retirement-freshness-ocsp-nonce-without-request` (`OCSP_NONCE_REQUEST_MISSING`). Only their expected values changed, not their inputs. A new corpus has these situations again under a CA certificate with `digitalSignature`, with ML-DSA-87 signatures, where they keep the earlier results.
- Before, archive TSA status left out a response that an SLH-DSA TSA CA without `digitalSignature` signed itself, also when it said `revoked`; now it counts as under every other TSA CA (profile section P6.3), so `revoked` can reject the document.
- Before, a CRL about an admitted TSA with a revocation group that the reference cannot evaluate, a `crlScope` or an unsupported reason gave `UNSUPPORTED` at once, although another record or a later check might reject the document; now every `REJECTED` result comes first, the evaluation time included, and the `UNSUPPORTED` result, with the same code, comes before every `INDETERMINATE` one.
- `archiveTsaStatus` and `chainTsaStatus` return those four codes as the failure instead of throwing them. The recorded values of `archive-rollover-crl-scope-signer` and `archive-rollover-reason-signer` therefore begin with `UNSUPPORTED_RECORD`, a new `tsaStatus`, and no longer with `THROWS`; their codes stay.
- Six merged cases change from `REJECTED` with `TARGET_TIME_OUTSIDE_CERTIFICATE` to `INDETERMINATE` with `SIGNER_CERT_OUT_OF_BOUNDS`: `signer-validity-cades-b-lt-expired`, `signer-validity-jades-b-lt-expired`, `signer-validity-pades-b-lt-expired`, `timestamp-delay-cades-lt-status-rejected-first`, `timestamp-delay-jades-lt-status-rejected-first` and `timestamp-delay-pades-lt-status-rejected-first`; only their expected values changed, not their inputs.
- A new corpus holds complete CAdES, PAdES and JAdES documents archive timestamped under ML-DSA-87 and SLH-DSA TSA CAs, with revocations that the CA or its key-rollover signer signed (profile section P6.3). Until now the three formats had these cases only at the archive status step. This corpus changes no rule and no merged result.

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
