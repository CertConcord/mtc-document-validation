// Writes vectors/raw-basic-constraints-form-status-target.json: the status-target group of the basicConstraints and version
// form corpus. Ordinary X.509 status targets whose basicConstraints value or version field is written in one form each, with
// or without noRevAvail (RFC 9608), complete CRLs of their CA whose issuingDistributionPoint writes one boolean in one form
// each, and OCSP responses the CA signs directly, read by the ordinary raw status entry; and monitored heads holding such
// responses, read by the status history. Only the named field differs from the baseline (basicConstraints 3000, v3, no
// boolean in the issuingDistributionPoint); every TBSCertificate is built in its form and signed by its issuer. Every signature is ML-DSA-87. Every key is generated in memory and discarded; only public certificates and
// records are written. The corpus is generated once and frozen.
// Usage: node tools/basic-constraints-form-status-target-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-status-target.json', root);

// DER
const cat = (...parts) => Buffer.concat(parts);
const hex = value => Buffer.from(value, 'hex');
const tlv = (tag, ...parts) => {
  const value = cat(...parts), size = [];
  for (let n = value.length; n > 0; n = Math.floor(n / 256)) size.unshift(n & 255);
  return cat(Buffer.from(value.length < 128 ? [tag, value.length] : [tag, 128 | size.length, ...size]), value);
};
const seq = (...parts) => tlv(0x30, ...parts);
const set = (...parts) => tlv(0x31, ...[...parts].sort(Buffer.compare));
const octets = bytes => tlv(0x04, bytes);
const bits = (bytes, unused = 0) => tlv(0x03, Buffer.from([unused]), bytes);
const integer = value => {
  let digits = BigInt(value).toString(16);
  if (digits.length % 2) digits = `0${digits}`;
  const bytes = hex(digits);
  return tlv(0x02, bytes[0] & 0x80 ? cat(Buffer.from([0]), bytes) : bytes);
};
const oid = dotted => {
  const [a, b, ...rest] = dotted.split('.').map(Number);
  const out = [a * 40 + b];
  for (const arc of rest) {
    const group = [arc % 128];
    for (let v = Math.floor(arc / 128); v > 0; v = Math.floor(v / 128)) group.unshift(128 | v % 128);
    out.push(...group);
  }
  return tlv(0x06, Buffer.from(out));
};
const enumerated = value => tlv(0x0a, Buffer.from([value]));
const sha256 = (...parts) => createHash('sha256').update(cat(...parts)).digest();
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1'));
const stampText = seconds => `${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const time = seconds => tlv(0x18, Buffer.from(stampText(seconds)));

// RFC 9881 section 2: ML-DSA-87 without parameters; its public key has 2592 bytes.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// Certificates. The version field is written v3 ([0] 02), as v1 ([0] 00), as v2 ([0] 01), as [0] 03, or omitted; a true v1
// omits it and has no extensions, and v2-noext writes [0] 01 without extensions.
const VERSIONS = {v3: [tlv(0xa0, integer(2))], 'v1-written': [tlv(0xa0, integer(0))], 'v2-extensions': [tlv(0xa0, integer(1))],
  'omitted-extensions': [], other: [tlv(0xa0, integer(3))], 'v2-noext': [tlv(0xa0, integer(1))], 'v1-true': []};
const NO_EXTENSIONS = new Set(['v2-noext', 'v1-true']);
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions, version = 'v3') => signed(seq(...VERSIONS[version],
  integer(serial), ALGORITHM, issuer, VALIDITY, subject, subjectKey.spki,
  ...(NO_EXTENSIONS.has(version) ? [] : [tlv(0xa3, seq(...extensions))])), issuerKey);
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const cName = name('Basic constraints form status CA'), cKey = key(), issuer = certify(1, cName, cKey, cName, cKey, CA);

// The basicConstraints values of the rows, written as the extnValue's content. 3000 is the baseline.
const FORMS = {'seq-empty': '3000', 'ca-ff': '30030101ff', 'ca-ff-path': '30060101ff020100', 'path-only': '3003020100',
  ca01: '3003010101', ca00: '3003010100', len2: '30040102ff00', 'bool-empty': '30020100', 'bool-twice': '30060101ff0101ff',
  'int-first': '30060201000101ff', 'extra-field': '30080101ff0201000500'};
const SIGNS = keyUsage(0x80, 7);
const URI = 'https://status.example.test/basic-constraints-form.crl';
const uriName = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'ascii'))));
const CDP = extension('2.5.29.31', seq(seq(uriName(URI))), false);
const NO_REV_AVAIL = extension('2.5.29.56', hex('0500'), false);

// Times in seconds: records issued at S, the state time S + 600, receipts at S + 1800, knowledge through S + 3600.
const S = 1798000000, DAY = 86400, WEEK = 7 * DAY;
const STATE = S + 600, RECEIPT = S + 1800, KNOWN = S + 3600;

// An ordinary target: the basicConstraints value bc (critical, as the baseline's), keyUsage digitalSignature, a CRL
// distribution point naming URI when cdp, and noRevAvail (without a distribution point or OCSP access) when noRev.
let nextSerial = 7101;
const targetOf = ({bc = FORMS['seq-empty'], version = 'v3', cdp = false, noRev = false}) => {
  const serial = nextSerial++;
  return {serial, certificate: certify(serial, cName, cKey, name(`Basic constraints form status target ${serial}`), key(),
    [extension('2.5.29.19', hex(bc)), SIGNS, ...(cdp ? [CDP] : []), ...(noRev ? [NO_REV_AVAIL] : [])], version)};
};
const targets = {
  ...Object.fromEntries(Object.entries(FORMS).map(([form, bc]) => [`crl-bc-${form}`, targetOf({bc, cdp: true})])),
  ...Object.fromEntries(Object.entries(FORMS).map(([form, bc]) => [`norev-bc-${form}`, targetOf({bc, noRev: true})])),
  ...Object.fromEntries(['v1-written', 'v2-extensions', 'omitted-extensions'].map(version => [`crl-version-${version}`,
    targetOf({version, cdp: true})])),
  ...Object.fromEntries(['v3', 'v1-written', 'v2-extensions', 'omitted-extensions', 'other', 'v2-noext', 'v1-true']
    .map(version => [`ocsp-version-${version}`, targetOf({version})]))};

// OCSP responses the CA signs directly (ResponderID byName). The listings: good, listed (revoked a day before S, no reason),
// hold (certificateHold a day before S), after-state (produced at S + 1200, revoked at S + 900, after the state time), unknown.
const OCSP_LISTINGS = {unlisted: {status: hex('8000')}, listed: {status: tlv(0xa1, time(S - DAY))},
  hold: {status: tlv(0xa1, time(S - DAY), tlv(0xa0, enumerated(6)))},
  'after-state': {status: tlv(0xa1, time(S + 900)), at: S + 1200}, unknown: {status: hex('8200')}};
const ocsp = (serial, listing) => {
  const {status, at = S} = OCSP_LISTINGS[listing];
  const certId = seq(SHA256, octets(sha256(cName)), octets(sha256(cKey.bits)), integer(serial));
  const data = seq(tlv(0xa1, cName), time(at), seq(seq(certId, status, time(at), tlv(0xa0, time(at + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(seq(data, ALGORITHM,
    bits(sign(null, data, cKey.privateKey)))))));
};

// Complete CRLs of the CA issued at S. idp: the issuingDistributionPoint (critical) as the URI's fullName with one boolean
// field written as given, or none. listing: unlisted (no entries), listed (no reason), hold (certificateHold).
const IDPS = {none: null, plain: '', user: '8101ff', '81-00': '810100', '81-01': '810101', '82-00': '820100', '82-01': '820101',
  '84-00': '840100', '84-01': '840101', '85-00': '850100', '85-01': '850101'};
const crl = (serial, idp, listing) => {
  const entries = listing === 'unlisted' ? [] : [seq(integer(serial), time(S - DAY),
    ...(listing === 'hold' ? [seq(extension('2.5.29.21', enumerated(6), false))] : []))];
  return signed(seq(integer(1), ALGORITHM, cName, time(S), time(S + WEEK), ...(entries.length ? [seq(...entries)] : []),
    tlv(0xa0, seq(extension('2.5.29.20', integer(1), false),
      ...(IDPS[idp] === null ? [] : [extension('2.5.29.28', seq(uriName(URI), hex(IDPS[idp])))])))), cKey);
};

// The rows. A value is a result string, or '=id' for "as id".
// Fields: id | entry | target | record (kind, listing, idp) | expected.
// A target whose basicConstraints value is not DER (a BOOLEAN written with its DEFAULT FALSE or not as 00/ff, a wrong length,
// an empty BOOLEAN, a field twice, out of order or unknown) or whose version field is not v3 while it carries extensions (or
// is written [0] 01 without extensions, or [0] 03): a record that lists it still gives REVOKED (in the history, a first
// DENY fact), while a record that does not list it, or lists it on hold, after the state time, without a receipt or as
// unknown, gives REJECTED DER_MALFORMED (in the history, a DER_MALFORMED throw). A v1 certificate without extensions is
// read as written. A target with cA TRUE is out of the scope of a CRL with onlyContainsUserCerts
// (INDETERMINATE CRL_TARGET_SCOPE_UNPROVEN) and, with noRevAvail, conflicts with an OCSP response
// (REJECTED TARGET_NO_REVOCATION_CONFLICT).
const R = 'REVOKED', G = 'GOOD', M = 'REJECTED DER_MALFORMED';
const SU = 'INDETERMINATE CRL_TARGET_SCOPE_UNPROVEN', NRA = 'INDETERMINATE TARGET_NO_REVOCATION_AVAILABLE';
const TC = 'REJECTED TARGET_NO_REVOCATION_CONFLICT', OHOLD = 'INDETERMINATE OCSP_CERTIFICATE_ON_HOLD';
const CHOLD = 'INDETERMINATE CRL_CERTIFICATE_ON_HOLD', RAS = 'INDETERMINATE REVOCATION_AFTER_STATE_TIME';
const RM = 'INDETERMINATE RECEIPT_MISSING', UNK = 'UNKNOWN';
const HD = 'HISTORY_FACTS_RESOLVED, first fact DENY', HA = 'HISTORY_FACTS_RESOLVED, first fact ALLOW';
const TM = 'throws DER_MALFORMED';
const status = (kind, listing, idp) => ({kind, listing, ...(kind === 'CRL' ? {idp} : {})});
// Fields: version | listed | unlisted.
const VERSION_ROWS = [['v3', R, G], ['v1-written', R, M], ['v2-extensions', R, M], ['omitted-extensions', R, M]];
const rows = [
  // crl-target: a CRL whose IDP has onlyContainsUserCerts, an ordinary target with the row's basicConstraints.
  ...[['seq-empty', R, G], ['ca-ff', SU, SU], ['ca-ff-path', SU, SU], ['path-only', R, G], ['ca01', R, M], ['ca00', R, M],
    ['len2', R, M], ['bool-empty', R, M], ['bool-twice', R, M], ['int-first', R, M], ['extra-field', R, M]]
    .flatMap(([form, listed, unlisted]) => [
      [`crl-target-${form}-listed`, 'status', `crl-bc-${form}`, status('CRL', 'listed', 'user'), listed],
      [`crl-target-${form}-unlisted`, 'status', `crl-bc-${form}`, status('CRL', 'unlisted', 'user'), unlisted]]),
  // norev-target: a noRevAvail target and an OCSP response.
  ...[['seq-empty', R, NRA], ['ca-ff', TC, TC], ['ca-ff-path', TC, TC], ['path-only', R, NRA], ['ca01', R, M], ['ca00', R, M],
    ['len2', R, M], ['bool-empty', R, M], ['bool-twice', R, M], ['int-first', R, M], ['extra-field', R, M]]
    .flatMap(([form, listed, unlisted]) => [
      [`norev-target-${form}-listed`, 'status', `norev-bc-${form}`, status('OCSP', 'listed'), listed],
      [`norev-target-${form}-unlisted`, 'status', `norev-bc-${form}`, status('OCSP', 'unlisted'), unlisted]]),
  // idp: the baseline target and a CRL whose IDP is a fullName URI with one boolean written as the row says. A boolean
  // written FALSE (its DEFAULT) or as 01 is not DER: a CRL that lists the target with FALSE still gives REVOKED; one that does
  // not list it, or that writes 01, gives REJECTED DER_MALFORMED.
  ['idp-control-listed', 'status', 'crl-bc-seq-empty', status('CRL', 'listed', 'plain'), R],
  ['idp-control-unlisted', 'status', 'crl-bc-seq-empty', status('CRL', 'unlisted', 'plain'), G],
  ...['81', '82', '84', '85'].flatMap(tag => [
    [`idp-${tag}-00-listed`, 'status', 'crl-bc-seq-empty', status('CRL', 'listed', `${tag}-00`), R],
    [`idp-${tag}-00-unlisted`, 'status', 'crl-bc-seq-empty', status('CRL', 'unlisted', `${tag}-00`), M],
    [`idp-${tag}-01-listed`, 'status', 'crl-bc-seq-empty', status('CRL', 'listed', `${tag}-01`), M]]),
  // v-crl-target and v-ocsp-target: a target with the row's version form and a complete CRL without IDP, or an OCSP response.
  ...['listed', 'unlisted'].flatMap(listing => VERSION_ROWS.map(([version, listed, unlisted]) =>
    [`v-crl-target-${version}-${listing}`, 'status', version === 'v3' ? 'crl-bc-seq-empty' : `crl-version-${version}`,
      status('CRL', listing, 'none'), listing === 'listed' ? listed : unlisted])),
  ...['listed', 'unlisted'].flatMap(listing => VERSION_ROWS.map(([version, listed, unlisted]) =>
    [`v-ocsp-target-${version}-${listing}`, 'status', `ocsp-version-${version}`, status('OCSP', listing),
      listing === 'listed' ? listed : unlisted])),
  ['v-ocsp-target-v2-listed', 'status', 'ocsp-version-v2-noext', status('OCSP', 'listed'), R],
  ['v-ocsp-target-v2-unlisted', 'status', 'ocsp-version-v2-noext', status('OCSP', 'unlisted'), M],
  ['v-ocsp-target-v1-unlisted', 'status', 'ocsp-version-v1-true', status('OCSP', 'unlisted'), G],
  ['v-ocsp-target-v1-listed', 'status', 'ocsp-version-v1-true', status('OCSP', 'listed'), R],
  ['v-ocsp-target-other-listed', 'status', 'ocsp-version-other', status('OCSP', 'listed'), R],
  ['v-ocsp-target-other-unlisted', 'status', 'ocsp-version-other', status('OCSP', 'unlisted'), M],
  // v-history: a monitored head holding one OCSP response about the target.
  ...[['v3', HD, HA], ['v1-written', HD, TM], ['v2-extensions', HD, TM], ['omitted-extensions', HD, TM]]
    .flatMap(([version, listed, unlisted]) => [
      [`v-history-${version}-listed`, 'history', `ocsp-version-${version}`, status('OCSP', 'listed'), listed],
      [`v-history-${version}-unlisted`, 'history', `ocsp-version-${version}`, status('OCSP', 'unlisted'), unlisted]]),
  // Other states: on hold, revoked after the state time, a listing without a receipt, and unknown, for the baseline target and
  // for targets whose version field or basicConstraints value is not DER.
  ['s-ocsp-v3-hold', 'status', 'ocsp-version-v3', status('OCSP', 'hold'), OHOLD],
  ['s-ocsp-v1-written-hold', 'status', 'ocsp-version-v1-written', status('OCSP', 'hold'), M],
  ['s-ocsp-v3-after-state', 'status', 'ocsp-version-v3', status('OCSP', 'after-state'), RAS],
  ['s-ocsp-v1-written-after-state', 'status', 'ocsp-version-v1-written', status('OCSP', 'after-state'), M],
  ['s-ocsp-omitted-extensions-after-state', 'status', 'ocsp-version-omitted-extensions', status('OCSP', 'after-state'), M],
  ['s-ocsp-v3-receipt-missing', 'status', 'ocsp-version-v3', {...status('OCSP', 'listed'), receipt: false}, RM],
  ['s-ocsp-v1-written-receipt-missing', 'status', 'ocsp-version-v1-written', {...status('OCSP', 'listed'), receipt: false}, M],
  ['s-ocsp-v3-unknown', 'status', 'ocsp-version-v3', status('OCSP', 'unknown'), UNK],
  ['s-ocsp-omitted-extensions-unknown', 'status', 'ocsp-version-omitted-extensions', status('OCSP', 'unknown'), M],
  ['s-norev-seq-empty-hold', 'status', 'norev-bc-seq-empty', status('OCSP', 'hold'), OHOLD],
  ['s-norev-ca00-hold', 'status', 'norev-bc-ca00', status('OCSP', 'hold'), M],
  ['s-norev-len2-hold', 'status', 'norev-bc-len2', status('OCSP', 'hold'), M],
  ['s-crl-scope-seq-empty-hold', 'status', 'crl-bc-seq-empty', status('CRL', 'hold', 'user'), CHOLD],
  ['s-crl-scope-ca00-hold', 'status', 'crl-bc-ca00', status('CRL', 'hold', 'user'), M],
  ['s-idp-control-hold', 'status', 'crl-bc-seq-empty', status('CRL', 'hold', 'plain'), CHOLD],
  ['s-idp-81-00-hold', 'status', 'crl-bc-seq-empty', status('CRL', 'hold', '81-00'), M]];

// One record per target and listing (and IDP) that a row reads; an unlisted CRL lists no certificate, so one per IDP.
const recordId = (target, {kind, listing, idp}) => kind === 'OCSP' ? `ocsp-${listing}-${target}`
  : listing === 'unlisted' ? `crl-${idp}-unlisted` : `crl-${idp}-${listing}-${target}`;
const records = {};
for (const [, , target, record] of rows) records[recordId(target, record)] ??= record.kind === 'OCSP'
  ? ocsp(targets[target].serial, record.listing) : crl(targets[target].serial, record.idp, record.listing);

// Monitored heads (profile section P2.1) with ML-DSA-87 log and monitor keys, one per history row's response.
const logKey = key(), monitorKey = key(), logId = 'basic-constraints-form-status-log', monitorId = 'basic-constraints-form-status-monitor';
const HEAD = S + DAY;
const head = entryIds => {
  const leaves = entryIds.map(id => sha256(hex('00'), records[id]));
  const record = (domain, value, k) => {
    const raw = Buffer.from(JSON.stringify(value), 'utf8');
    return {raw, item: {rawBase64: raw.toString('base64'), signatureBase64: sign(null, cat(Buffer.from(domain, 'ascii'), raw), k.privateKey).toString('base64')}};
  };
  const published = record('MTC-DV-PUBLICATION-HEAD-v1\0', {version: 1, logId, treeSize: leaves.length, rootSha256: leaves[0].toString('hex'), issuedAt: HEAD}, logKey);
  const monitor = record('MTC-DV-PUBLICATION-MONITOR-v1\0', {version: 1, monitorId, logId, headSha256: sha256(published.raw).toString('hex'), observedAt: HEAD}, monitorKey);
  return {entryIds, anchor: {treeSize: 0, rootSha256: sha256().toString('hex')}, proofHex: '', head: published.item, monitor: monitor.item};
};
const heads = {};
for (const [, entry, target, record] of rows) if (entry === 'history') heads[`head-${recordId(target, record)}`] ??= head([recordId(target, record)]);

const value = text => text.startsWith('=') ? {sameAs: text.slice(1)} : text;
const field = id => {
  const form = id.match(/^(?:crl|norev)-bc-(.+)$/)?.[1];
  return {basicConstraints: form ? FORMS[form] : FORMS['seq-empty'], version: id.match(/^(?:crl|ocsp)-version-(.+)$/)?.[1] ?? 'v3',
    noRevAvail: id.startsWith('norev-'), crlDistributionPoint: id.startsWith('crl-')};
};
const cases = rows.map(([id, entry, target, record, expected]) => ({id, entry, target, ...field(target),
  kind: record.kind, listing: record.listing, ...(record.idp ? {idp: record.idp, idpField: IDPS[record.idp]} : {}),
  record: recordId(target, record), receipt: record.receipt !== false,
  ...(entry === 'history' ? {head: `head-${recordId(target, record)}`} : {}),
  expected: value(expected)}));

const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')});
const objects = {issuer, ...Object.fromEntries(Object.entries(targets).map(([id, t]) => [id, t.certificate])), ...records};
writeFileSync(OUTPUT, `${JSON.stringify({
  format: 'basic-constraints-form-status-target-v1', sourceId: 'basic-constraints-form-status-target-source', distributionPoint: URI,
  compromiseMode: 'revocation-time-only', times: {stateAt: STATE, knownAt: KNOWN, receiptAt: RECEIPT},
  history: {evaluatedAt: S + 2 * DAY, headObservedAt: HEAD, publicationPolicy: {logId, monitorId,
    logPublicKeySpkiBase64: logKey.spki.toString('base64'), monitorPublicKeySpkiBase64: monitorKey.spki.toString('base64')}, heads},
  rows: cases.length, objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, item(bytes)])), cases}, null, 2)}\n`);
