// Generates a public corpus for holds beside revocation groups: which listing decides beside a group that cannot be read, groups in
// a CRL with statusReferrals, a hold without a date in the status history, a revocation behind a hold there, and a hold in a group about an expired certificate.
// Usage: node tools/hold-beside-group-corpus.mjs [output file]
import {writeFileSync} from 'node:fs';
import {
  T, N, r, SOURCE, FOREVER, CRL_URI, mtcIssuer, issuerOf, targetOf, direct, forValidity, mtc, certify, name, key, signerName, signerKey, keyUsage,
  crlPoints, T1, ca, extension, seq, tlv, hex, time, integer, point, falseUser, crlEntry, record, documentWithRecords, cleanProtected,
  statusPolicy, streamOf, publicationPolicy, head, receipt, sha, tsa, archiveIssuer, add, cases, objects,
} from './announced-revocations-corpus.mjs';

cases.length = 0;
objects.clear();

// revokedGroups groups: form serial (a range with the certificate alone), other, subtree, other-name or incomparable; a hold (6) or
// a revocation (4); with or without an invalidityDate.
const retag = (tag, der) => { const out = Buffer.from(der); out[0] = tag; return out; };
const reasonField = code => tlv(0xa1, tlv(0x0a, Buffer.from([code])));
const strangeName = seq(tlv(0x31, seq(hex('0603550403'), tlv(0x14, Buffer.from([233])))));
const otherSerial = issuer => BigInt(issuer.serial) + 50n;
const range = first => seq(retag(0x80, integer(first)), retag(0x81, integer(first + 1n)));
const revokedGroup = (issuer, {form = 'serial', code = 4, date}) => seq(
  ...(form === 'other-name' ? [tlv(0xa0, tlv(0x82, Buffer.from('issuer.example.test')))]
    : form === 'incomparable' ? [tlv(0xa0, tlv(0xa4, strangeName))] : []),
  reasonField(code), ...(date === undefined ? [] : [retag(0x82, time(date))]),
  tlv(0xa3, form === 'subtree' ? tlv(0xa4, issuer.name) : range(form === 'other' ? otherSerial(issuer) : BigInt(issuer.serial))));
const revokedGroups = (issuer, ...list) => extension('2.5.29.59', seq(...list.map(x => revokedGroup(issuer, x))), true);
const announced = (issuer, kind, R, reason = 4) => kind === 'other'
  ? {R, reason, groupKind: 'serial', issuer: {...issuer, serial: String(otherSerial(issuer))}} : {R, reason, groupKind: kind};

const UNREAD = 'UNSUPPORTED CRL_TO_BE_REVOKED_UNSUPPORTED', NAME = 'UNSUPPORTED CRL_ISSUER_NAME_FORM_UNSUPPORTED';
const thrown = result => `throws ${result.split(' ')[1]}`;
const positive = {cades: 'CADES_LTA_BOUND_CLAIMS', 'cades-ers': 'CADES_ERS_BOUND_CLAIMS', jades: 'JADES_LTA_BOUND_CLAIMS', pades: 'PADES_LTA_BOUND_CLAIMS'};
const formats = Object.keys(positive);

// What a CRL issued at issued lists about the certificate, five seconds before it.
const listings = {
  nothing: () => ({}),
  'hold-entry': (issuer, issued) => ({entry: issued - 5, entryReason: 6}),
  'hold-group': (issuer, issued) => ({extras: [revokedGroups(issuer, {code: 6, date: issued - 5})]}),
  'hold-group-undated': issuer => ({extras: [revokedGroups(issuer, {code: 6})]}),
  'revocation-entry': (issuer, issued) => ({entry: issued - 5, entryReason: 4}),
};
// The groups beside it, all with the time R, and the refusal without a listed revocation.
const neighbours = {
  subtree: [['subtree'], UNREAD], 'other-name': [['other-name'], UNREAD], incomparable: [['incomparable'], NAME],
  'subtree-and-revocation': [['subtree', 'serial'], UNREAD], other: [['other'], null],
};
const fields = (issuer, listing, neighbour, issued, R) =>
  ({issued, ...listings[listing](issuer, issued), groups: neighbours[neighbour][0].map(kind => announced(issuer, kind, R))});

// One CRL read alone: the second before R, when the group is a notice, and R.
for (const kind of Object.keys(issuerOf)) for (const listing of Object.keys(listings)) for (const neighbour of Object.keys(neighbours)) {
  const issuer = issuerOf[kind], refusal = neighbours[neighbour][1];
  const alone = {nothing: 'GOOD', 'revocation-entry': 'REVOKED'}[listing] ?? 'INDETERMINATE CRL_CERTIFICATE_ON_HOLD';
  add(`single/${kind}/${listing}/${neighbour}`, kind === 'ordinary' ? 'ordinary' : 'mtc',
    {...targetOf(kind), kind: 'CRL', recordDer: record(issuer, fields(issuer, listing, neighbour, T + 60, r)), issuerDer: issuer.der,
      policy: statusPolicy(issuer)}, [r - 1, r], [alone, listing === 'revocation-entry' || !refusal ? alone : refusal]);
}

// A group that cannot be read refuses the CRL also when the name in another group is malformed.
const malformedName = hex('300431023000');
const announcedGroup = (issuer, R, subtree) => seq(...(subtree ? [] : [tlv(0xa0, tlv(0xa4, malformedName))]), reasonField(4), time(R),
  subtree ? tlv(0xa2, tlv(0xa4, issuer.name)) : tlv(0xa0, integer(issuer.serial)));
for (const kind of Object.keys(issuerOf)) for (const [label, subtrees, result] of [['malformed-and-subtree', [false, true], UNREAD], ['malformed', [false], 'throws DER_MALFORMED']]) {
  const issuer = issuerOf[kind];
  add(`single/${kind}/nothing/${label}`, kind === 'ordinary' ? 'ordinary' : 'mtc', {...targetOf(kind), kind: 'CRL',
    recordDer: record(issuer, {issued: T + 60, extras: [extension('2.5.29.58', seq(...subtrees.map(x => announcedGroup(issuer, r, x))), false)]}), issuerDer: issuer.der,
    policy: statusPolicy(issuer)}, [r - 1, r], ['GOOD', result]);
}

// Between the hold and an undated revocation of the same CRL, the public status entries give the hold.
for (const kind of Object.keys(issuerOf)) {
  const issuer = issuerOf[kind];
  add(`single/${kind}/behind-hold`, kind === 'ordinary' ? 'ordinary' : 'mtc', {...targetOf(kind), kind: 'CRL',
    recordDer: record(issuer, {issued: T + 60, extras: [revokedGroups(issuer, {code: 6, date: T + 50}, {})]}), issuerDer: issuer.der, policy: statusPolicy(issuer),
    knownAt: T + 60}, [T + 55, T + 60], ['INDETERMINATE CRL_CERTIFICATE_ON_HOLD', 'REVOKED']);
}

// The status history. facts: [decision, from, until].
const PAIR = [N, N + 1], START = T - 100000;
const addHistory = (id, kind, entries, expected, {expiry, compromiseMode = 'revocation-time-only'} = {}) => {
  const issuer = issuerOf[kind];
  add(`history/${kind}/${id}`, 'history', {...targetOf(kind, expiry), issuerDer: issuer.der, statusPolicy: {...streamOf(issuer), compromiseMode}, publicationPolicy,
    premises: {sourceRoster: [SOURCE], rosterComplete: true, noBypass: true, publicationDeadlineSeconds: 0, headObservedAt: N},
    resolutionHead: head(entries, N)}, PAIR, PAIR.map(() => expected));
};
const known = facts => ({result: 'HISTORY_FACTS_RESOLVED', facts});
for (const kind of Object.keys(issuerOf)) for (const listing of ['hold-entry', 'hold-group', 'revocation-entry']) for (const neighbour of ['subtree', 'other-name', 'incomparable', 'subtree-and-revocation'])
  for (const [edge, R] of [['at-next', N], ['after-next', N + 1]]) {
    const issuer = issuerOf[kind], good = record(issuer, {issued: T + 1000}), refusal = {result: thrown(neighbours[neighbour][1])};
    const held = R > N ? known([['ALLOW', T + 1000, N]]) : refusal;
    addHistory(`${listing}/${neighbour}/${edge}`, kind, [record(issuer, fields(issuer, listing, neighbour, T + 60, R)), ...(listing === 'revocation-entry' ? [] : [good])],
      listing === 'revocation-entry' ? known([['DENY', T + 55, FOREVER]]) : held);
  }

// A hold in a revokedGroups group without invalidityDate, in a CRL issued at T + 60, and its twin with a date.
for (const kind of ['ordinary', 'standalone']) {
  const issuer = issuerOf[kind], expiry = r + 300, crl = values => record(issuer, values), issuedAt = issued => crl({issued});
  const hold = date => crl({issued: T + 60, extras: [revokedGroups(issuer, {code: 6, ...(date === undefined ? {} : {date})})]});
  const later = {alone: [], released: [issuedAt(T + 1000)], revoked: [crl({issued: T + 1000, entry: T + 900})],
    'expired-retained': [crl({issued: expiry + 1, retained: expiry})]};
  // The time from which the hold leaves the state unknown, or null for the notBefore of the certificate.
  const before = {none: [[], null], 'good-20': [[issuedAt(T + 20)], T + 21], 'good-40-then-20': [[issuedAt(T + 40), issuedAt(T + 20)], T + 41],
    'good-59': [[issuedAt(T + 59)], T + 60], 'good-20-and-60': [[issuedAt(T + 20), issuedAt(T + 60)], T + 21]};
  for (const [first, [good, start]] of Object.entries(before)) for (const [last, more] of Object.entries(later)) for (const date of [undefined, T + 55]) {
    const expired = last === 'expired-retained', validFrom = expired ? START : T - 28774400;
    const from = date ?? start ?? validFrom;
    const facts = {alone: [['UNKNOWN', from, N]], released: [['ALLOW', T + 1000, N]], revoked: [['DENY', T + 900, FOREVER], ['UNKNOWN', from, T + 900]],
      'expired-retained': [...(from > validFrom ? [['ALLOW', validFrom, from]] : []), ['UNKNOWN', from, expiry]]}[last];
    // A good and a held latest record contradict each other.
    addHistory(`hold-${date === undefined ? 'undated' : 'dated'}/${first}/${last}`, kind, [...good, hold(date), ...more],
      first === 'good-20-and-60' && last === 'alone' ? {result: 'throws HISTORY_STATUS_CONFLICT'} : known(facts), expired ? {expiry} : {});
  }
  // Two latest CRLs hold the certificate, one with a date and one without.
  addHistory('hold-undated/two-latest', kind, [issuedAt(T + 20), hold(T + 55), hold()], known([['UNKNOWN', T + 21, N]]));
  // Issued after the end of the certificate, with a hold from before it that decides: an undated hold in the same CRL may have begun
  // after the latest good record, also beside a revocation dated after the end.
  for (const [label, more] of [['two-holds', []], ['two-holds-and-later-revocation', [{date: expiry + 10}]]])
    addHistory(`hold-undated/after-expiry/${label}`, kind, [issuedAt(T + 20),
      crl({issued: expiry + 20, retained: expiry, extras: [revokedGroups(issuer, {code: 6, date: expiry - 50}, {code: 6}, ...more)]}), crl({issued: expiry + 40, retained: expiry})],
    known([['ALLOW', START, T + 21], ['UNKNOWN', T + 21, expiry]]), {expiry});
  // A revocation and, before it, a statement whose issuer cannot be compared, both after the end of the certificate.
  addHistory('later-revocation/earlier-later-neighbour', kind, [crl({issued: expiry + 100, retained: expiry,
    extras: [revokedGroups(issuer, {date: expiry + 50}, {form: 'incomparable', date: expiry + 10})]})], known([['DENY', expiry + 50, FOREVER]]), {expiry});
  // The certificate of these rows begins at START, after the good record. The hold leaves the state unknown from START and not earlier.
  addHistory('hold-undated/good-before-certificate', kind, [issuedAt(START - 50), hold()], known([['UNKNOWN', START, N]]), {expiry: N + 100});
  // The same record also states a revocation that begins earlier than its thisUpdate.
  for (const [label, good, from] of [['none', [], T - 28774400], ['good-20', [issuedAt(T + 20)], T + 21], ['good-57', [issuedAt(T + 57)], null]])
    addHistory(`hold-undated/beside-revocation/${label}`, kind, [...good, crl({issued: T + 60, extras: [revokedGroups(issuer, {code: 6}, {date: T + 55})]})],
      known([['DENY', T + 55, FOREVER], ...(from === null ? [] : [['UNKNOWN', from, T + 55]])]));
  // Issued after the certificate ended, such a hold may have begun before or after that end, so it refuses the history.
  addHistory('hold-undated/after-expiry', kind, [issuedAt(T + 20), crl({issued: expiry + 20, retained: expiry, extras: [revokedGroups(issuer, {code: 6})]}),
    crl({issued: expiry + 40, retained: expiry})], {result: 'throws CRL_REVOKED_GROUP_TIME_UNKNOWN'}, {expiry});
}

// A CRL issued after the certificate ended, with a hold from before that end: a revocation in the same CRL that stays open refuses the
// history as it does without the hold. The revocation has no date or one after the end; beside it stands a group whose issuer cannot
// be compared. A good CRL follows, or none.
for (const kind of Object.keys(issuerOf)) {
  const issuer = issuerOf[kind], end = r + 300, validFrom = START;
  const held = [{code: 6, date: end - 50}], undated = [{}], after = [{date: end + 50}], strange = values => [{form: 'incomparable', ...values}];
  const OPEN = 'CRL_REVOKED_GROUP_TIME_UNKNOWN', NAMED = 'CRL_ISSUER_NAME_FORM_UNSUPPORTED', CONFLICT = 'HISTORY_STATUS_CONFLICT';
  const beside = {undated: strange({}), 'before-hold': strange({date: end - 60}), 'after-hold': strange({date: end - 10}), 'at-end': strange({date: end}),
    'undated-hold': strange({code: 6})};
  for (const [label, groups, followed, alone] of [
    ['hold', held, null, null], ['hold-and-later-revocation', [...held, ...after], null, null],
    ['hold-and-later-revocation/later-neighbour', [...held, ...after, ...strange({date: end + 1})], null, null],
    ['later-revocation', after, CONFLICT, undefined], ['hold-and-undated-revocation', [...held, ...undated], OPEN, OPEN], ['undated-revocation', undated, OPEN, OPEN],
    ['hold-and-both-revocations', [...held, ...after, ...undated], OPEN, OPEN],
    ['hold-and-undated-revocation/later-neighbour', [...held, ...undated, ...strange({date: end + 1})], OPEN, OPEN],
    ['hold-and-undated-revocation/undated-neighbour', [...held, ...undated, ...strange({})], NAMED, NAMED],
    ...Object.entries(beside).flatMap(([name, group]) => [
      [`hold-and-later-revocation/${name}`, [...held, ...after, ...group], NAMED, NAMED], [`later-revocation/${name}`, [...after, ...group], NAMED, NAMED],
      [`hold/${name}`, [...held, ...group], NAMED, NAMED]])])
    for (const [place, result] of [['followed', followed], ['latest', alone]]) {
      if (result === undefined) continue;
      addHistory(`behind-hold/${label}/${place}`, kind, [record(issuer, {issued: end + 100, retained: end, extras: [revokedGroups(issuer, ...groups)]}),
        ...(place === 'followed' ? [record(issuer, {issued: end + 200, retained: end})] : [])], result ? {result: `throws ${result}`}
        : known(place === 'followed' ? [['ALLOW', validFrom, end - 50], ['UNKNOWN', end - 50, end]] : [['UNKNOWN', end - 50, N]]), {expiry: end});
    }
}

// Documents. r is the upper bound of the signature timestamp. A CRL issued after it holds the certificate; the group beside the hold takes
// effect at E, and the document is evaluated in the second before and at E.
const E = N - 100;
const addDocument = (id, format, place, bytes, times, expected, {target = direct, others = [], delta} = {}) =>
  add(`document/${format}/${place}/${id}`, 'document', documentWithRecords(format, {target, protectedLists: place === 'protected' ? [bytes, ...others] : others.length ? others : [cleanProtected],
    additions: place === 'later' ? [{kind: 'CRL', bytes}] : [], ...(delta ? {delta} : {})}), times, expected, {format, placement: place});
for (const format of formats) for (const place of ['protected', 'later']) for (const listing of ['hold-entry', 'hold-group', 'revocation-entry'])
  for (const neighbour of ['subtree', 'incomparable', ...(format === 'cades' ? ['other-name', 'subtree-and-revocation', 'other'] : [])]) {
    if (listing === 'revocation-entry' && format !== 'cades') continue;
    // A listed revocation after the upper bound beside a name that cannot be compared refuses the document (profile section P6.2).
    const refusal = listing !== 'revocation-entry' ? neighbours[neighbour][1] : neighbour === 'incomparable' ? NAME : null;
    addDocument(`${listing}/${neighbour}`, format, place, record(mtcIssuer, fields(mtcIssuer, listing, neighbour, r + 10, E)), [E - 1, E],
      [positive[format], refusal ?? positive[format]]);
  }

// A CRL with statusReferrals added after the archive timestamp, or among the CRLs about the TSA.
const referrals = extension('2.5.29.45', seq(), true), REFERRAL = 'CRL_STATUS_REFERRAL_UNSUPPORTED';
const emptyGroups = {'announced-empty': extension('2.5.29.58', seq(), false), 'grouped-empty': extension('2.5.29.59', seq(), true)};
const serialGroups = (first, last, ...more) => extension('2.5.29.59', seq(seq(reasonField(4),
  tlv(0xa3, seq(retag(0x80, integer(first)), retag(0x81, integer(last)), ...more)))), true);
const groupRows = issuer => [
  ...['serial', 'range', 'subtree', 'other-name', 'incomparable', 'other'].map(kind => [`announced-${kind}`, {groups: [announced(issuer, kind, E)]}, kind === 'other' ? [0, 0] : [0, 1]]),
  ['announced-hold', {groups: [announced(issuer, 'serial', E, 6)]}, [0, 1]],
  ['announced-after-next', {next: E - 1, groups: [announced(issuer, 'serial', E)]}, [0, 0]],
  ['announced-no-next', {next: null, groups: [announced(issuer, 'serial', E)]}, [0, 1]],
  ...['serial', 'subtree', 'other-name', 'incomparable', 'other'].map(form => [`grouped-${form}`, {extras: [revokedGroups(issuer, {form})]}, form === 'other' ? [0, 0] : [1, 1]]),
  ['grouped-hold', {extras: [revokedGroups(issuer, {code: 6})]}, [1, 1]],
  // The end of a range is the serial number itself: exclusive in revokedGroups, where such a group cannot be read, and inclusive in
  // toBeRevoked. A modulus cannot be read either.
  ['grouped-end', {extras: [serialGroups(BigInt(issuer.serial) - 1n, BigInt(issuer.serial))]}, [1, 1]],
  ['grouped-modulus', {extras: [serialGroups(BigInt(issuer.serial), BigInt(issuer.serial) + 1n, tlv(0x02, hex('02')))]}, [1, 1]],
  ['announced-end', {extras: [extension('2.5.29.58', seq(seq(reasonField(4), time(E),
    tlv(0xa1, retag(0x80, integer(BigInt(issuer.serial) - 1n)), retag(0x81, integer(issuer.serial))))), false)]}, [0, 1]],
  ...Object.entries(emptyGroups).map(([label, der]) => [label, {extras: [der]}, [0, 0]]),
  ['attribute-certificates-only', {idp: seq(hex('8501ff')), groups: [announced(issuer, 'serial', E)]}, [0, 0]],
];
const common = ['announced-serial', 'announced-subtree', 'announced-other', 'grouped-serial', 'grouped-other'];
// A later CRL without nextUpdate is refused at any time.
for (const format of formats) for (const [label, values, refused] of groupRows(mtcIssuer)) {
  if (format !== 'cades' && !common.includes(label)) continue;
  addDocument(`referrals/${label}`, format, 'later', record(mtcIssuer, {...values, extras: [...(values.extras ?? []), referrals]}), [E - 1, E],
    refused.map(x => x || values.next === null ? `UNSUPPORTED ${REFERRAL}` : positive[format]));
}
const stamp = {tsa: 0, lowerMicros: (T + 2000) * 1000000, upperMicros: (T + 2001) * 1000000};
for (const [label, values, refused] of groupRows(archiveIssuer))
  add(`archive/referrals/${label}`, 'archive', {admitted: [tsa], crls: [record(archiveIssuer, {...values, extras: [...(values.extras ?? []), referrals]})], stamps: [stamp]},
    [E - 1, E], refused.map(x => x ? `INDETERMINATE ${REFERRAL}` : 'SUPPORTED'), {evaluated: true});
// In a document the archive step reads the CRLs about the TSA at the evaluation time of the document.
for (const format of formats)
  addDocument('referrals/tsa-announced', format, 'later', record(archiveIssuer, {groups: [announced(archiveIssuer, 'serial', E)], extras: [referrals]}), [E - 1, E],
    [positive[format], `INDETERMINATE ${REFERRAL}`]);
// Without an evaluation time every group up to nextUpdate counts.
for (const [label, next, R, refused] of [['at-next', N, N, true], ['after-next', N, N + 1, false], ['no-next', null, N + 100000, true]])
  add(`archive/no-evaluation-time/${label}`, 'archive', {admitted: [tsa], crls: [record(archiveIssuer, {next, groups: [announced(archiveIssuer, 'serial', R)], extras: [referrals]})],
    stamps: [stamp]}, [N], [refused ? `INDETERMINATE ${REFERRAL}` : 'SUPPORTED']);
// The archive step and the retirement of a TSA refuse such a group beside any listing.
for (const [label, listing, neighbour, result] of [['hold', 'hold-entry', 'subtree', UNREAD], ['revocation', 'revocation-entry', 'subtree', UNREAD]]) {
  const bytes = record(archiveIssuer, fields(archiveIssuer, listing, neighbour, T + 60, r));
  add(`archive/subtree/${label}`, 'archive', {admitted: [tsa], crls: [bytes], stamps: [stamp]}, [N], [result]);
}

// A base CRL that lists a revocation beside a name that cannot be compared, with a delta CRL (indirect CRLs).
{
  const caKey = key(), crlKey = key(), caName = name('Example delta CA'), crlName = name('Example delta CRL issuer');
  const DELTA_URI = 'https://status.example.test/delta.crl', uri = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text))));
  const issuerDer = certify(1, caName, caKey, caName, caKey, [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)]);
  const crlIssuerDer = certify(13, caName, caKey, crlName, crlKey, [keyUsage(0x02, 1)]), named = tlv(0xa2, tlv(0xa4, crlName));
  const targetDer = certify(7001, caName, caKey, name('Example delta target'), key(), [keyUsage(0x80, 7),
    extension('2.5.29.31', seq(seq(uri(CRL_URI), named)), false), extension('2.5.29.46', seq(seq(uri(DELTA_URI), named)), false)]);
  const issuer = {name: crlName, key: crlKey, serial: '7001'}, idp = seq(uri(CRL_URI), hex('8401ff'));
  const entries = list => list.map(([code, at, from]) => crlEntry('7001', time(at), code, undefined, [extension('2.5.29.29', seq(tlv(0xa4, from)))]));
  const base = neighbour => record(issuer, {idp, crlNumber: 1, entries: entries([[4, T + 50, caName], ...(neighbour ? [[4, T + 40, strangeName]] : [])])});
  for (const [label, code, neighbour, result] of [['hold-beside-incomparable', 6, true, NAME], ['revocation-beside-incomparable', 1, true, 'REVOKED'],
    ['hold', 6, false, 'INDETERMINATE CRL_CERTIFICATE_ON_HOLD']]) {
    const recordDer = base(neighbour), deltaDer = record(issuer, {idp, crlNumber: 2, issued: T + 1100, extras: [extension('2.5.29.27', integer(1))], entries: entries([[code, T + 900, caName]])});
    add(`delta/${label}`, 'ordinary', {kind: 'CRL', recordDer, deltaDer, targetDer, issuerDer, crlIssuerDer, admittedDeltaReceipt: receipt(deltaDer, T + 1200),
      policy: {issuerSha256: sha(issuerDer), sourceId: SOURCE, crlDistributionPoint: CRL_URI, deltaDistributionPoint: DELTA_URI, crlIssuerSha256: sha(crlIssuerDer),
        compromiseMode: 'revocation-time-only'}}, [T + 5000], [result]);
  }
}

// The certificate ended at r + 5 and the CRL was issued after that: an entry shows that the CRL still keeps the certificate, a group does not.
const expiry = r + 5, shortSigner = forValidity(expiry, () => mtc(mtcIssuer.serial, signerName, signerKey, [keyUsage(0x80, 7), crlPoints]));
const expiredTarget = {signer: shortSigner, certs: [shortSigner, ca, ...T1]}, DROPPED = 'INDETERMINATE CRL_TARGET_EXPIRED_BEFORE_CRL';
for (const format of formats) for (const [label, listing, announcement, retained, result] of [
  ['hold-group', 'hold-group', false, false, DROPPED], ['hold-group/retained', 'hold-group', false, true, null], ['hold-entry', 'hold-entry', false, false, null],
  ['hold-group-and-announced', 'hold-group', true, false, DROPPED], ['hold-entry-and-announced', 'hold-entry', true, false, null]]) {
  if (format !== 'cades' && announcement) continue;
  addDocument(`expired/${label}`, format, 'protected', record(mtcIssuer, {issued: r + 10, ...listings[listing](mtcIssuer, r + 10), groups: announcement ? [{R: r + 20}] : [],
    ...(retained ? {retained: expiry} : {})}), PAIR, PAIR.map(() => result ?? positive[format]), {target: expiredTarget});
}

// Such a CRL leaves the result open whatever stands beside it. It keeps its thisUpdate, and what it announces, for the conflict check, and
// its other refusals. The first CRL beside it shows the status; the second lists a revocation before that thisUpdate.
const covering = record(mtcIssuer, {issued: r + 1}), laterRevocation = record(mtcIssuer, {issued: r + 3, entry: r + 2, entryReason: 4});
for (const format of formats) for (const [label, listing, announcement, others, result] of [
  ['covered', 'hold-group', false, [covering], DROPPED], ['covered-revocation', 'hold-group', false, [covering, laterRevocation], 'REJECTED CADES_LT_STATUS_CONFLICT'],
  ['covered-announced', 'hold-group', true, [covering], DROPPED], ['covered-announced-revocation', 'hold-group', true, [covering, laterRevocation], 'REJECTED CADES_LT_STATUS_CONFLICT'],
  ['covered-undated', 'hold-group-undated', false, [covering], 'INDETERMINATE CRL_REVOKED_GROUP_TIME_UNKNOWN'],
  ['announced-before-good', 'hold-group', true, [record(mtcIssuer, {issued: r + 30, retained: expiry})], 'REJECTED CADES_LT_STATUS_CONFLICT']])
  addDocument(`expired/${label}`, format, 'protected', record(mtcIssuer, {issued: r + 10, ...listings[listing](mtcIssuer, r + 10), groups: announcement ? [{R: r + 20}] : []}),
    PAIR, PAIR.map(() => result ?? positive[format]), {target: expiredTarget, others});

// An announced hold alone does not keep the thisUpdate of such a CRL for the conflict check.
for (const format of formats)
  addDocument('expired/announced-hold-covered-revocation', format, 'protected', record(mtcIssuer, {issued: r + 10, groups: [{R: r + 20, reason: 6}]}),
    PAIR, PAIR.map(() => DROPPED), {target: expiredTarget, others: [covering, laterRevocation]});

// One case for each condition of the rules on announced revocations that decides alone.
const faultyScope = seq(point, falseUser), protectedRevocation = record(mtcIssuer, {issued: r + 2, entry: r + 1});
for (const format of formats) {
  addDocument('guards/announced-in-time-with-form-fault', format, 'protected', record(mtcIssuer, {idp: faultyScope, R: r}), PAIR, PAIR.map(() => 'REJECTED CADES_LT_REVOKED'));
  addDocument('guards/listed-and-announced-with-form-fault', format, 'protected', record(mtcIssuer, {idp: faultyScope, issued: r + 10, entry: r + 5, R: r + 20}), PAIR, PAIR.map(() => positive[format]));
  addDocument('guards/expired-announced-is-no-good-record', format, 'later', record(mtcIssuer, {issued: r + 10, R: r + 20}), PAIR, PAIR.map(() => positive[format]),
    {target: expiredTarget, others: [protectedRevocation]});
}

const corpus = {format: 'hold-beside-group-v1',
  description: 'Holds beside revocation groups in single status, status history, documents and the archive step.',
  nextUpdate: N, objects: Object.fromEntries(objects), cases};
if (import.meta.main) {
  if (process.argv.length > 3) throw new Error('Expected at most one output file');
  writeFileSync(process.argv[2] ?? new URL('../vectors/raw-hold-beside-group.json', import.meta.url), `${JSON.stringify(corpus, null, 1)}\n`);
  console.log(`${cases.length} cases, ${objects.size} public objects`);
}
