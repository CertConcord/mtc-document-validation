import {reportClassical} from './cert-der.mjs';
import {createHash} from 'node:crypto';
import {DerError, children, content, expect, hasRepeat, oid, one, raw, smallInteger} from './der.mjs';
import {assessRawTimestampToken, assessRawTimestampTokenHeld} from './raw-timestamp.mjs';
import {archiveTsaStatus, heldArchiveOutcome} from './archive-tsa-status.mjs';

const SHA256 = '2.16.840.1.101.3.4.2.1';
const SHA512 = '2.16.840.1.101.3.4.2.3';
// Chain digest algorithms in increasing strength; a renewal chain may not be weaker.
const ALGORITHMS = {[SHA256]: {name: 'sha256', size: 32, rank: 0}, [SHA512]: {name: 'sha512', size: 64, rank: 1}};
const bad = code => { throw new DerError(code); };
const digestWith = name => bytes => createHash(name).update(bytes).digest();
const hash = digestWith('sha256');
const hex = bytes => hash(bytes).toString('hex');

function sequence(items) {
  const value = Buffer.concat(items);
  if (value.length < 128) return Buffer.concat([Buffer.from([0x30, value.length]), value]);
  let size = value.length, count = 0;
  while (size) { size = Math.floor(size / 256); count++; }
  const length = Buffer.alloc(count);
  length.writeUIntBE(value.length, 0, count);
  return Buffer.concat([Buffer.from([0x30, 0x80 | count]), length, value]);
}

function algorithm(value, tag = 0x30) {
  const fields = children(expect(value, tag));
  if (fields.length < 1 || fields.length > 2 ||
      (fields.length === 2 && !raw(fields[1]).equals(Buffer.from('0500', 'hex'))))
    bad('ERS_ALGORITHM_UNSUPPORTED');
  const id = oid(fields[0]);
  if (!ALGORITHMS[id]) bad('ERS_ALGORITHM_UNSUPPORTED');
  return id;
}

// The hash algorithm of the timestamp's messageImprint (TSTInfo inside the token).
function imprintAlgorithm(token) {
  try {
    const contentInfo = children(expect(one(token, 0x30), 0x30));
    const signedData = children(expect(children(expect(contentInfo[1], 0xa0))[0], 0x30));
    const encapsulated = children(expect(signedData[2], 0x30));
    const tstInfo = children(one(content(expect(children(expect(encapsulated[1], 0xa0))[0], 0x04)), 0x30));
    return oid(children(expect(children(expect(tstInfo[2], 0x30))[0], 0x30))[0]);
  } catch (error) {
    if (error instanceof DerError) bad('ERS_ARCHIVE_STRUCTURE');
    throw error;
  }
}

// RFC 4998: an ArchiveTimeStamp's algorithm is its digestAlgorithm, else the
// timestamp's imprint algorithm; when both are present they are equal.
function archive(value) {
  const fields = children(expect(value, 0x30));
  let at = 0;
  const explicit = fields[at]?.tag === 0xa0 ? algorithm(fields[at++], 0xa0) : null;
  const token = raw(expect(fields.at(-1), 0x30));
  const imprinted = imprintAlgorithm(token);
  if (explicit && explicit !== imprinted) bad('ERS_TIMESTAMP_IMPRINT_ALGORITHM');
  const digestAlgorithm = explicit ?? imprinted;
  if (!ALGORITHMS[digestAlgorithm]) bad('ERS_ALGORITHM_UNSUPPORTED');
  if (fields[at]?.tag === 0xa1) bad('ERS_ATTRIBUTES_UNSUPPORTED');
  let tree = null;
  if (fields[at]?.tag === 0xa2) {
    tree = children(fields[at++]).map(level => {
      const hashes = children(expect(level, 0x30)).map(item => {
        const bytes = content(expect(item, 0x04));
        if (bytes.length !== ALGORITHMS[digestAlgorithm].size) bad('ERS_HASH_LENGTH');
        return bytes;
      });
      if (!hashes.length) bad('ERS_TREE_EMPTY');
      for (let i = 1; i < hashes.length; i++)
        if (Buffer.compare(hashes[i - 1], hashes[i]) > 0) bad('ERS_TREE_ORDER');
      return hashes;
    });
    if (!tree.length) bad('ERS_TREE_EMPTY');
  }
  if (at !== fields.length - 1) bad('ERS_ARCHIVE_STRUCTURE');
  return {token, tree, digestAlgorithm};
}

// RFC 4998 section 4.1 cryptoInfos ([0] IMPLICIT SEQUENCE OF Attribute): only the ETSI
// certificate-values and revocation-values attributes (CRLs and OCSP responses) are taken; they
// carry validation data and never appoint a TSA or a trust anchor.
const CERT_VALUES = '1.2.840.113549.1.9.16.2.23', REVOCATION_VALUES = '1.2.840.113549.1.9.16.2.24';
const der = (tag, value) => {
  const n = value.length;
  const length = n < 128 ? [n] : n < 256 ? [0x81, n] : n < 65536 ? [0x82, n >> 8, n & 255]
    : [0x83, n >> 16, (n >> 8) & 255, n & 255];
  return Buffer.concat([Buffer.from([tag, ...length]), value]);
};
// OCSPResponse {successful, responseBytes {id-pkix-ocsp-basic, OCTET STRING BasicOCSPResponse}}.
const ocspResponse = basic => der(0x30, Buffer.concat([Buffer.from('0a0100', 'hex'),
  der(0xa0, der(0x30, Buffer.concat([Buffer.from('06092b0601050507300101', 'hex'), der(0x04, basic)])))]));
function cryptoInfos(node) {
  const out = {certificates: [], crls: [], ocsps: []};
  const attributes = children(node);
  if (!attributes.length) bad('ERS_RECORD_STRUCTURE');
  const seen = new Set();
  for (const attribute of attributes) {
    const fields = children(expect(attribute, 0x30));
    if (fields.length !== 2) bad('ERS_RECORD_STRUCTURE');
    const type = oid(fields[0]);
    const values = children(expect(fields[1], 0x31));
    if (type !== CERT_VALUES && type !== REVOCATION_VALUES) bad('ERS_CRYPTO_INFOS_UNSUPPORTED');
    // Each attribute type at most once, and no member twice.
    if (seen.has(type)) bad('ERS_CRYPTO_INFOS_DUPLICATE');
    seen.add(type);
    if (values.length !== 1) bad('ERS_RECORD_STRUCTURE');
    if (type === CERT_VALUES) {
      for (const c of children(expect(values[0], 0x30))) out.certificates.push(Buffer.from(raw(expect(c, 0x30))));
      continue;
    }
    // RevocationValues: crlVals [0] EXPLICIT SEQUENCE OF CertificateList, then ocspVals [1] EXPLICIT
    // SEQUENCE OF BasicOCSPResponse (wrapped here as a successful OCSPResponse), each at most once, in this order (RFC 5126
    // section 6.3.4) and with exactly one SEQUENCE; other values unsupported.
    let last = 0;
    for (const field of children(expect(values[0], 0x30))) {
      if (field.tag !== 0xa0 && field.tag !== 0xa1) bad('ERS_CRYPTO_INFOS_UNSUPPORTED');
      const members = children(field);
      if (field.tag <= last || members.length !== 1) bad('ERS_RECORD_STRUCTURE');
      last = field.tag;
      if (field.tag === 0xa0) {
        for (const crl of children(expect(members[0], 0x30))) out.crls.push(Buffer.from(raw(expect(crl, 0x30))));
      } else {
        for (const basic of children(expect(members[0], 0x30))) out.ocsps.push(ocspResponse(Buffer.from(raw(expect(basic, 0x30)))));
      }
    }
  }
  for (const list of [out.certificates, out.crls, out.ocsps])
    if (hasRepeat(list)) bad('ERS_CRYPTO_INFOS_DUPLICATE');
  return out;
}

function record(bytes, initialAlgorithms = [SHA256]) {
  const fields = children(one(bytes, 0x30));
  if (fields.length < 3 || fields.length > 5 || smallInteger(fields[0]) !== 1)
    bad('ERS_VERSION_UNSUPPORTED');
  const algorithms = children(expect(fields[1], 0x30)).map(item => algorithm(item));
  let at = 2;
  const infos = fields[at]?.tag === 0xa0 ? cryptoInfos(fields[at++]) : {certificates: [], crls: [], ocsps: []};
  if (fields[at]?.tag === 0xa1) bad('ERS_ENCRYPTION_UNSUPPORTED');
  if (at !== fields.length - 1) bad('ERS_RECORD_STRUCTURE');
  const chains = children(expect(fields[at], 0x30)).map(chain => {
    const stamps = children(expect(chain, 0x30));
    if (!stamps.length) bad('ERS_CHAIN_EMPTY');
    const parsed = stamps.map(archive);
    // RFC 4998 section 5.3 step 2: one hash algorithm within a chain.
    const digestAlgorithm = parsed[0].digestAlgorithm;
    if (parsed.some(item => item.digestAlgorithm !== digestAlgorithm)) bad('ERS_CHAIN_ALGORITHM_MIXED');
    return {encoded: raw(chain), stamps: parsed, digestAlgorithm};
  });
  if (!chains.length) bad('ERS_SEQUENCE_EMPTY');
  // The initial chain is SHA-256 (section 6.4 binds a SHA-256 ContentInfo hash) unless the caller admits
  // another initial algorithm, as a holder's rebinding record under a stronger hash needs. As a profile
  // rule, a renewal chain is not weaker than the one before.
  if (!initialAlgorithms.includes(chains[0].digestAlgorithm)) bad('ERS_INITIAL_ALGORITHM');
  for (let i = 1; i < chains.length; i++)
    if (ALGORITHMS[chains[i].digestAlgorithm].rank < ALGORITHMS[chains[i - 1].digestAlgorithm].rank)
      bad('ERS_ALGORITHM_DOWNGRADE');
  // digestAlgorithms is exactly the set of algorithms the chains use (RFC 4998).
  const used = new Set(chains.map(chain => chain.digestAlgorithm));
  if (algorithms.length !== used.size || new Set(algorithms).size !== algorithms.length ||
      algorithms.some(id => !used.has(id))) bad('ERS_ALGORITHM_UNSUPPORTED');
  chains.infos = infos;
  return chains;
}

function treePreimage(source, reduced, digest) {
  if (!reduced) return source;
  let current = digest(source), preimage;
  for (let index = 0; index < reduced.length; index++) {
    const level = reduced[index];
    if (index === 0 && !level.some(value => value.equals(current)))
      bad('ERS_TREE_BINDING');
    const nodes = index === 0 ? level : [current, ...level].sort(Buffer.compare);
    preimage = Buffer.concat(nodes);
    current = digest(preimage);
  }
  return preimage;
}

// Whether the renewal binds in the sorted order of Figure 4, with every hash in the algorithm of its chain.
function signedSortedVariant(objectDer, historyHash, source, stamp, supplied) {
  const {name} = ALGORITHMS[stamp.digestAlgorithm], digest = digestWith(name);
  const sorted = Buffer.concat([digest(objectDer), historyHash].sort(Buffer.compare));
  if (sorted.equals(source)) return false;
  try {
    const alternate = treePreimage(sorted, stamp.tree, digest);
    return assessRawTimestampToken({...supplied, tokenDer: stamp.token,
      coveredDer: alternate, imprintAlgorithm: name}).decision === 'SIGNED_CLAIM';
  } catch (error) {
    if (error instanceof DerError) return false;
    throw error;
  }
}

// timestampEvidence[chain][stamp] supplies independently admitted TSA/issuer
// certificates and policy, plus an optional original request for that token.
// alsoBoundDer (section 6.4) names further objects of the first data group: the
// initial ArchiveTimeStamp then needs a reduced hash tree whose first level holds
// each of their hashes, and only timestamp renewal is accepted.
// crls (section 6.4): further CRLs carried beside the record, used like those of cryptoInfos.
// initialChainAlgorithms names the hash algorithms ('sha256', 'sha512') the first chain may use; absent, it is
// SHA-256 only. The members of alsoBoundDer are hashed with the first chain's algorithm.
const INITIAL_NAMES = {sha256: SHA256, sha512: SHA512};
function initialChain(names) {
  if (names === undefined) return [SHA256];
  if (!Array.isArray(names) || !names.length || new Set(names).size !== names.length ||
      !names.every(name => Object.hasOwn(INITIAL_NAMES, name)))
    throw Object.assign(new Error('ERS_INPUT'), {code: 'ERS_INPUT'});
  return names.map(name => INITIAL_NAMES[name]);
}
// hold: a TSA certificate form fault of an archive timestamp is kept in hold.form (profile section P1.2.19) and that timestamp
// is marked held for the archive TSA status step; the caller reports it. judge false: the TSA status is not judged here, and the
// result gives the stamps and the records of cryptoInfos for the one check of the document.
function assessRawErs_unchecked({evidenceDer, objectDer, timestampEvidence, alsoBoundDer = [], crls = [], ocsps = [],
  initialChainAlgorithms}, hold, judge = true) {
  const initialAlgorithms = initialChain(initialChainAlgorithms);
  if (!Buffer.isBuffer(evidenceDer) || !Buffer.isBuffer(objectDer) ||
      !Array.isArray(timestampEvidence) || !Array.isArray(alsoBoundDer) ||
      !alsoBoundDer.every(Buffer.isBuffer) || !Array.isArray(crls) || !crls.every(Buffer.isBuffer) ||
      !Array.isArray(ocsps) || !ocsps.every(Buffer.isBuffer))
    throw Object.assign(new Error('ERS_INPUT'), {code: 'ERS_INPUT'});
  const evidenceSha256 = hex(evidenceDer);
  try {
    const chains = record(evidenceDer, initialAlgorithms);
    if (alsoBoundDer.length) {
      if (chains.length !== 1) bad('ERS_GROUP_HASH_RENEWAL_UNSUPPORTED');
      const first = chains[0].stamps[0].tree;
      if (!first) bad('ERS_TREE_REQUIRED');
      const groupDigest = digestWith(ALGORITHMS[chains[0].digestAlgorithm].name);
      if (!alsoBoundDer.every(der => first[0].some(value => value.equals(groupDigest(der)))))
        bad('ERS_GROUP_BINDING');
    }
    if (timestampEvidence.length !== chains.length)
      bad('ERS_TIMESTAMP_EVIDENCE_MISSING');
    const observations = [];
    const priorChains = [];
    // The TSAs named by the supplied evidence, each once, and every timestamp's bounds.
    const authorities = [], timing = [];
    let previousToken = null;
    let previousTime = null;
    for (let chain = 0; chain < chains.length; chain++) {
      if (!Array.isArray(timestampEvidence[chain]) ||
          timestampEvidence[chain].length !== chains[chain].stamps.length)
        bad('ERS_TIMESTAMP_EVIDENCE_MISSING');
      for (let index = 0; index < chains[chain].stamps.length; index++) {
        const stamp = chains[chain].stamps[index];
        const supplied = timestampEvidence[chain][index];
        if (!supplied || !Buffer.isBuffer(supplied.tsaDer) ||
            !Buffer.isBuffer(supplied.issuerDer) || !supplied.policy)
          bad('ERS_TIMESTAMP_EVIDENCE_MISSING');
        // Every hash of this chain, including the renewal inputs, uses the chain's algorithm.
        const chainDigest = digestWith(ALGORITHMS[chains[chain].digestAlgorithm].name);
        let source, historyHash;
        if (chain === 0 && index === 0) source = objectDer;
        else if (index > 0) source = previousToken;
        else {
          const previousSequence = sequence(priorChains);
          historyHash = chainDigest(previousSequence);
          source = Buffer.concat([chainDigest(objectDer), historyHash]);
        }
        let coveredDer;
        try {
          coveredDer = treePreimage(source, stamp.tree, chainDigest);
        } catch (error) {
          if (error instanceof DerError && error.code === 'ERS_TREE_BINDING' &&
              chain > 0 && index === 0 &&
              signedSortedVariant(objectDer, historyHash, source, stamp, supplied))
            return {decision: 'UNSUPPORTED',
              reasons: ['ERS_HASH_RENEWAL_SORTED_VARIANT_UNSUPPORTED'],
              evidenceSha256};
          throw error;
        }
        // The timestamp imprint uses the chain's algorithm.
        const stampHold = {form: null};
        const claim = assessRawTimestampTokenHeld({...supplied,
          tokenDer: stamp.token, coveredDer, imprintAlgorithm: ALGORITHMS[chains[chain].digestAlgorithm].name}, stampHold);
        hold.form ??= stampHold.form;
        if (claim.decision !== 'SIGNED_CLAIM') {
          if (chain > 0 && index === 0 && !stamp.tree &&
              claim.reasons[0] === 'TIMESTAMP_IMPRINT_MISMATCH' &&
              signedSortedVariant(objectDer, historyHash, source, stamp, supplied))
            return {decision: 'UNSUPPORTED',
              reasons: ['ERS_HASH_RENEWAL_SORTED_VARIANT_UNSUPPORTED'],
              evidenceSha256};
          return {decision: claim.decision, reasons: claim.reasons, evidenceSha256};
        }
        const time = BigInt(claim.genTimeMicros);
        let tsa = authorities.findIndex(a => a.tsaDer.equals(supplied.tsaDer));
        if (tsa < 0) tsa = authorities.push(supplied) - 1;
        // A TSA supplied again stays one TSA; every entry that accepted one of its tokens counts.
        else authorities[tsa] = {...authorities[tsa], accepted: [...(authorities[tsa].accepted ?? [authorities[tsa]]), supplied]};
        timing.push({tsa, lowerMicros: time - BigInt(claim.accuracyMicros), upperMicros: BigInt(claim.claimedUpperBoundMicros),
          held: stampHold.form !== null});
        // Each timestamp covers the previous one's hash, so only an upper bound before the previous lower
        // bound contradicts the order (RFC 4998 sections 5.1, 5.3; RFC 3161 section 2.4.2).
        if (previousTime !== null && BigInt(claim.claimedUpperBoundMicros) < previousTime) bad('ERS_TIME_ORDER');
        previousTime = time - BigInt(claim.accuracyMicros);
        observations.push({chain, index, tokenSha256: hex(stamp.token),
          rootSha256: hex(coveredDer), tsaSha256: claim.tsaSha256,
          genTimeMicros: claim.genTimeMicros,
          claimedUpperBoundMicros: claim.claimedUpperBoundMicros, accuracySource: claim.accuracySource,
          requestBinding: claim.requestBinding});
        previousToken = stamp.token;
      }
      priorChains.push(chains[chain].encoded);
    }
    // Sections 4.2 and 6.4 with the archive TSA revocation rule of section 6.3: every
    // ArchiveTimeStamp, in chain order, against the CRLs of cryptoInfos and those given.
    if (!judge) return {decision: 'BOUND_CLAIMS', reasons: [], evidenceSha256, observations, timing, infos: chains.infos};
    const tsaCheck = archiveTsaStatus({stamps: timing, admitted: authorities, crls: [...chains.infos.crls, ...crls],
      ocsps: [...chains.infos.ocsps, ...ocsps]});
    observations.forEach((o, k) => Object.assign(o, tsaCheck.statuses[k]));
    if (tsaCheck.failure?.decision === 'REJECTED') bad(tsaCheck.failure.code);
    // The result says when an unsupported or unread TSA record gives it.
    const unsupportedTsaRecord = tsaCheck.failure?.decision === 'UNSUPPORTED', unreadTsaRecord = tsaCheck.failure?.unread === true;
    if (tsaCheck.failure) return {decision: tsaCheck.failure.decision, reasons: [tsaCheck.failure.code], evidenceSha256, observations,
      newestSupported: tsaCheck.newestSupported, ...(unsupportedTsaRecord ? {unsupportedTsaRecord} : {}),
      ...(unreadTsaRecord ? {unreadTsaRecord} : {}),
      ...(unsupportedTsaRecord || unreadTsaRecord ? {latestTsaRecordAt: tsaCheck.latestRecordAt} : {})};
    return {decision: 'BOUND_CLAIMS', reasons: [], evidenceSha256, observations, latestTsaRecordAt: tsaCheck.latestRecordAt};
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    const unresolved = error.code === 'ERS_TIMESTAMP_EVIDENCE_MISSING';
    const unsupported = error.code.endsWith('_UNSUPPORTED') || error.code === 'DER_UNSUPPORTED';
    return {decision: unresolved ? 'INDETERMINATE' : unsupported ? 'UNSUPPORTED' : 'REJECTED',
      reasons: [error.code], evidenceSha256};
  }
}

// Whether a later EvidenceRecord grows an earlier one (RFC 4998 sections 5.2 and
// 5.3): the earlier digestAlgorithms are a prefix of the later ones, every earlier chain but the last
// is byte-identical, the earlier last chain is a prefix of the later one, and the later record adds a
// timestamp to that chain, a new chain, or both. Structure only: assessRawErs validates each record.
export function compareEvidenceRecords(earlierDer, laterDer) {
  try {
    const earlier = record(earlierDer), later = record(laterDer);
    const algorithms = der => children(children(one(der, 0x30))[1]).map(item => raw(item).toString('hex'));
    const ea = algorithms(earlierDer), la = algorithms(laterDer);
    if (la.length < ea.length || ea.some((item, i) => item !== la[i])) bad('ERS_CONTINUITY_ALGORITHMS');
    if (later.length < earlier.length) bad('ERS_CONTINUITY_CHAINS');
    for (let i = 0; i < earlier.length - 1; i++)
      if (!earlier[i].encoded.equals(later[i].encoded)) bad('ERS_CONTINUITY_CHAINS');
    const stamps = encoded => children(one(encoded, 0x30)).map(item => Buffer.from(raw(item)));
    const last = earlier.length - 1;
    const es = stamps(earlier[last].encoded), ls = stamps(later[last].encoded);
    if (ls.length < es.length || es.some((item, i) => !item.equals(ls[i]))) bad('ERS_CONTINUITY_CHAINS');
    const timestampRenewal = ls.length > es.length, hashTreeRenewal = later.length > earlier.length;
    if (!timestampRenewal && !hashTreeRenewal) bad('ERS_CONTINUITY_NO_GROWTH');
    return {growth: true, timestampRenewal, hashTreeRenewal};
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    return {growth: false, reason: error.code};
  }
}

// The hash algorithm name and timestamp count of each chain, in order, or null when the record does not parse.
// Structure only: assessRawErs validates the record.
export function evidenceChains(evidenceDer, initialChainAlgorithms) {
  try {
    return record(evidenceDer, initialChain(initialChainAlgorithms)).map(chain =>
      ({algorithm: ALGORITHMS[chain.digestAlgorithm].name, stamps: chain.stamps.length}));
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    return null;
  }
}

// PQ-first S2: classical signatures verified by this entry pass the single deadline gate in cert-der.mjs.
export function assessRawErs(input) {
  return reportClassical(() => {
    const hold = {form: null};
    return heldArchiveOutcome(assessRawErs_unchecked(input, hold), hold.form);
  });
}

// For the evidence record attributes of the CAdES entry: an archive TSA certificate form fault is kept in hold.form (profile
// section P1.2.19), so the result is not a conclusion. That entry passes judge false and judges the TSA status itself.
export function assessRawErsHeld(input, hold, judge = true) {
  if (!hold || typeof hold !== 'object') throw new TypeError('assessRawErsHeld needs a hold object');
  return reportClassical(() => assessRawErs_unchecked(input, hold, judge));
}
