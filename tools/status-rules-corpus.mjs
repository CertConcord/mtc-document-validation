// Writes vectors/raw-status-rules.json: OCSP responses and CRLs about one target of an ordinary CA and one of an MTC CA, whose
// SingleResponse thisUpdate is after producedAt or equal to it, also from a responder whose issuance is open; targets with
// noRevAvail or a critical freshestCRL, with a state time inside, at the end of and outside the interval of the record, and in
// histories of one or more heads beside revocations and holds; and streams of authority records whose later records name the link
// digest of the record before them or another one (profile sections P1.2.11, P1.2.16, P2.2 and P2.3). Every signature is
// ML-DSA-87. Every key is generated in memory and discarded. The corpus is generated once and frozen.
// Usage: node tools/status-rules-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const OUTPUT = process.argv[2] ?? new URL('../vectors/raw-status-rules.json', import.meta.url);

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
const uint = (value, width) => hex(BigInt(value).toString(16).padStart(2 * width, '0'));
const enumerated = value => tlv(0x0a, Buffer.from([value]));
const sha256 = (...parts) => createHash('sha256').update(cat(...parts)).digest();
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1'));
const stampText = seconds => `${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const time = seconds => tlv(0x18, Buffer.from(stampText(seconds)));
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

const V3 = tlv(0xa0, integer(2));
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)], SIGNS = keyUsage(0x80, 7);
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions) => signed(seq(V3, integer(serial), ALGORITHM, issuer,
  VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);
const URI = 'https://status.example.test/status-rules.crl', DELTA_URI = 'https://status.example.test/status-rules-delta.crl';
const points = uri => seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(uri, 'ascii'))))));
const TARGETS = {clean: [], 'no-revocation': [extension('2.5.29.56', hex('0500'), false)],
  freshest: [extension('2.5.29.46', points(DELTA_URI))]};
const targetExtensions = id => [extension('2.5.29.19', hex('3000')), SIGNS,
  ...(id === 'no-revocation' ? [] : [extension('2.5.29.31', points(URI), false)]), ...TARGETS[id]];
const RESPONDER = [extension('2.5.29.19', hex('3000')), SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false),
  extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false)];
const objects = {};

// Ordinary: every target has the serial 9201 and its own key.
const ORDINARY_SERIAL = 9201;
const ordinaryCaKey = key(), ordinaryCaName = name('Status rules ordinary CA');
objects['ordinary-issuer'] = certify(1, ordinaryCaName, ordinaryCaKey, ordinaryCaName, ordinaryCaKey, CA);
for (const id of Object.keys(TARGETS)) objects[`ordinary-${id}`] = certify(ORDINARY_SERIAL, ordinaryCaName, ordinaryCaKey,
  name('Status rules target'), key(), targetExtensions(id));
const responderKey = {ordinary: key(), mtc: key()}, responderName = {ordinary: name('Status rules responder'), mtc: name('Status rules MTC responder')};
objects['ordinary-responder'] = certify(31, ordinaryCaName, ordinaryCaKey, responderName.ordinary, responderKey.ordinary, RESPONDER);

// MTC: every certificate is the one entry of its log, log 1 for a target and log 2 for the responder.
const SERIAL = 1n << 48n, MAX = 64n * SERIAL;
const CA_ID = hex('81fd5919'), ARC = 'oid/1.3.6.1.4.1.32473.25', WITNESS_ID = hex('81fd591a'), WITNESS_ARC = 'oid/1.3.6.1.4.1.32473.26';
const mtcCaName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), mtcCaKey = key(), witnessKey = key();
objects['mtc-issuer'] = certify(2, name('Status rules superior'), superiorKey, mtcCaName, mtcCaKey,
  [...CA, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(SERIAL), integer(MAX)))]);
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const mtcCertificate = (log, subject, subjectKey, list) => {
  const extensions = tlv(0xa3, seq(...list)), origin = Buffer.from(`${ARC}.0.${log}`);
  const entry = sha256(hex('00'), hex('00000001'), V3, mtcCaName, VALIDITY, subject, ALGORITHM, octets(sha256(subjectKey.spki)), extensions);
  const row = (id, arc, cosignerKey) => {
    const cosigner = Buffer.from(arc), value = sign(null, cat(Buffer.from('subtree/v1\n\0', 'ascii'), Buffer.from([cosigner.length]), cosigner,
      Buffer.alloc(8), Buffer.from([origin.length]), origin, Buffer.alloc(8), uint(1, 8), entry), cosignerKey.privateKey);
    return cat(Buffer.from([id.length]), id, uint(value.length, 2), value);
  };
  const rows = cat(row(CA_ID, ARC, mtcCaKey), row(WITNESS_ID, WITNESS_ARC, witnessKey));
  return seq(seq(V3, integer(BigInt(log) << 48n), MTC_PROOF, mtcCaName, VALIDITY, subject, subjectKey.spki, extensions), MTC_PROOF,
    bits(cat(uint(0, 2), uint(0, 6), uint(1, 6), uint(0, 2), uint(rows.length, 3), rows)));
};
for (const id of Object.keys(TARGETS)) objects[`mtc-${id}`] = mtcCertificate(1, name('Status rules MTC target'), key(), targetExtensions(id));
objects['mtc-responder'] = mtcCertificate(2, responderName.mtc, responderKey.mtc, RESPONDER);
const mtcPolicy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(SERIAL), maxSerial: String(MAX),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: mtcCaKey.spki.toString('base64')},
    {idHex: WITNESS_ID.toString('hex'), role: 'witness', publicKeySpkiBase64: witnessKey.spki.toString('base64')}],
  requiredRoles: ['ca', 'witness'], revokedRanges: []};
const PATHS = {ordinary: {caName: ordinaryCaName, caKey: ordinaryCaKey, serial: ORDINARY_SERIAL},
  mtc: {caName: mtcCaName, caKey: mtcCaKey, serial: SERIAL}};

// Records. S is the time of the first, HEAD the observation of the first head.
const S = 1798000000, DAY = 86400, WEEK = 7 * DAY, HEAD = S + DAY;
const ocsp = (path, status, {produced = S, update = produced, until = update + WEEK, by = 'ca', revokedAt = S - 1800, invalidity} = {}) => {
  const p = PATHS[path], delegate = by === 'responder';
  const certId = seq(SHA256, octets(sha256(p.caName)), octets(sha256(p.caKey.bits)), integer(p.serial));
  const state = {good: hex('8000'), unknown: hex('8200'), revoked: tlv(0xa1, time(revokedAt)),
    hold: tlv(0xa1, time(revokedAt), tlv(0xa0, enumerated(6)))}[status];
  const data = seq(tlv(0xa1, delegate ? responderName[path] : p.caName), time(produced),
    seq(seq(certId, state, time(update), ...(until === null ? [] : [tlv(0xa0, time(until))]),
      ...(invalidity === undefined ? [] : [tlv(0xa1, seq(extension('2.5.29.24', time(invalidity), false)))]))));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(seq(data, ALGORITHM,
    bits(sign(null, data, (delegate ? responderKey[path] : p.caKey).privateKey)),
    ...(delegate ? [tlv(0xa0, seq(objects[`${path}-responder`]))] : []))))));
};
const crl = (path, status, issued = S, until = issued + WEEK, number = 1) => signed(seq(integer(1), ALGORITHM, PATHS[path].caName, time(issued), time(until),
  ...(status === 'revoked' ? [seq(seq(integer(PATHS[path].serial), time(S - 1800)))] : []),
  tlv(0xa0, seq(extension('2.5.29.20', integer(number), false)))), PATHS[path].caKey);
const STATUSES = ['good', 'unknown', 'revoked'];
for (const path of Object.keys(PATHS)) {
  for (const status of STATUSES) {
    for (const by of ['ca', 'responder']) for (const [id, update] of [['after', S + 1], ['equal', S], ['before', S - 60]])
      objects[`${path}-ocsp-${by}-${status}-${id}`] = ocsp(path, status, {update, by});
    objects[`${path}-ocsp-${status}-open`] = ocsp(path, status, {until: null});
    if (status !== 'unknown') objects[`${path}-crl-${status}`] = crl(path, status);
  }
  objects[`${path}-ocsp-good-earlier`] = ocsp(path, 'good', {produced: S - 3600});
  objects[`${path}-ocsp-hold`] = ocsp(path, 'hold');
  // Good records issued with the revocation, an hour after it, an hour before the first head and ten minutes after that head, each
  // current for a week or for one hour (short); a good CRL likewise.
  for (const [id, produced] of [['same', S], ['next', S + 3600], ['early', HEAD - 3600], ['later', HEAD + 600]]) for (const short of ['', '-short']) {
    const until = produced + (short ? 3600 : WEEK);
    objects[`${path}-ocsp-good-${id}${short}`] = ocsp(path, 'good', {produced, until});
    if (id !== 'same') objects[`${path}-crl-good-${id}${short}`] = crl(path, 'good', produced, until, 2);
  }
  // Revocations of the second or third head, without and with an invalidity date in the time of the first head.
  for (const [id, more] of [['', {}], ['-invalid', {invalidity: S + 100}]])
    objects[`${path}-ocsp-revoked-later${id}`] = ocsp(path, 'revoked', {produced: HEAD + 1200, revokedAt: HEAD + 900, ...more});
}

// Publication heads (RFC 6962 trees). A later head adds entries one by one, so that its proof is that of the longer tree.
const signedRecord = (domain, value, k) => {
  const raw = Buffer.from(JSON.stringify(value), 'utf8');
  return {rawBase64: raw.toString('base64'), signatureBase64: sign(null, cat(Buffer.from(domain, 'ascii'), raw), k.privateKey).toString('base64')};
};
const split = n => { let k = 1; while (k * 2 < n) k *= 2; return k; };
const rootOf = l => l.length < 2 ? l[0] ?? sha256() : sha256(hex('01'), rootOf(l.slice(0, split(l.length))), rootOf(l.slice(split(l.length))));
// RFC 6962 section 2.1.2.
const consistency = (m, l, whole = true) => {
  if (m === l.length) return whole ? [] : [rootOf(l)];
  const k = split(l.length);
  return m <= k ? [...consistency(m, l.slice(0, k), whole), rootOf(l.slice(k))] : [...consistency(m - k, l.slice(k), false), rootOf(l.slice(0, k))];
};
const logKey = key(), monitorKey = key(), logId = 'status-rules-log', monitorId = 'status-rules-monitor';
const head = (entryIds, issuedAt, anchorSize = 0) => {
  const leaves = entryIds.map(id => { if (!objects[id]) throw new Error(id); return sha256(hex('00'), objects[id]); });
  const published = signedRecord('MTC-DV-PUBLICATION-HEAD-v1\0',
    {version: 1, logId, treeSize: leaves.length, rootSha256: rootOf(leaves).toString('hex'), issuedAt}, logKey);
  return {entryIds, issuedAt, anchor: {treeSize: anchorSize, rootSha256: rootOf(leaves.slice(0, anchorSize)).toString('hex')},
    proofHex: anchorSize ? cat(...consistency(anchorSize, leaves)).toString('hex') : '', head: published,
    monitor: signedRecord('MTC-DV-PUBLICATION-MONITOR-v1\0', {version: 1, monitorId, logId,
      headSha256: sha256(Buffer.from(published.rawBase64, 'base64')).toString('hex'), observedAt: issuedAt}, monitorKey)};
};

// Rows. expected is the result of the entry as reference/status-rules-run.mjs writes it.
const heads = {}, cases = [], AFTER = 'REJECTED OCSP_THIS_UPDATE_AFTER_PRODUCED';
const PLAIN = {good: 'GOOD', unknown: 'UNKNOWN', revoked: 'REVOKED'};
const statusRow = (id, path, kind, target, record, stateAt, expected, more = {}) =>
  cases.push({id, entry: 'status', path, kind, target: `${path}-${target}`, record, stateAt, ...more, expected});
const historyRow = (id, path, kind, target, entries, expected, more = {}) => {
  heads[id] = head(entries, HEAD);
  cases.push({id: `history-${id}`, entry: 'history', path, kind, target: `${path}-${target}`, head: id, ...more, expected});
};
const ALLOW = `ALLOW[0,${WEEK})`, DENY = 'DENY[-1800,inf)', UNKNOWN = `UNKNOWN[0,${WEEK})`;
const FACTS = {good: ALLOW, unknown: UNKNOWN, revoked: DENY};
for (const path of Object.keys(PATHS)) for (const by of ['ca', 'responder']) for (const status of STATUSES) {
  const responder = by === 'responder' ? {responder: `${path}-responder`} : {};
  for (const when of ['after', 'equal', 'before']) statusRow(`${path}-${by}-${status}-this-update-${when}`, path, 'OCSP', 'clean',
    `${path}-ocsp-${by}-${status}-${when}`, S + 100, when === 'after' ? AFTER : PLAIN[status], responder);
  for (const when of ['after', 'equal']) historyRow(`${path}-${by}-${status}-this-update-${when}`, path, 'OCSP', 'clean',
    [`${path}-ocsp-${by}-${status}-${when}`], when === 'after' ? 'OCSP_THIS_UPDATE_AFTER_PRODUCED' : FACTS[status]);
  historyRow(`${path}-${by}-${status}-this-update-after-beside-good`, path, 'OCSP', 'clean',
    [`${path}-ocsp-good-earlier`, `${path}-ocsp-${by}-${status}-after`], 'OCSP_THIS_UPDATE_AFTER_PRODUCED');
}
const OPEN = {'no-revocation': 'INDETERMINATE TARGET_NO_REVOCATION_AVAILABLE', freshest: 'INDETERMINATE CRL_FRESHEST_REQUIRED'};
// A noRevAvail target names no distribution point, so a CRL is not tied to it, whatever it lists.
const unread = (target, kind) => target === 'no-revocation' && kind === 'CRL';
const TIMES = {before: S - 60, inside: S + 100, end: S + WEEK, after: S + WEEK + 1, open: S + 100};
for (const path of Object.keys(PATHS)) for (const target of Object.keys(TARGETS)) {
  for (const kind of ['CRL', 'OCSP']) for (const status of kind === 'CRL' ? ['good', 'revoked'] : STATUSES) for (const [when, stateAt] of Object.entries(TIMES)) {
    if (kind === 'CRL' && when === 'open') continue;
    const record = kind === 'CRL' ? `${path}-crl-${status}` : when === 'open' ? `${path}-ocsp-${status}-open` : `${path}-ocsp-ca-${status}-equal`;
    const covered = ['inside', 'end'].includes(when), expected = status === 'revoked' && !unread(target, kind) ? 'REVOKED'
      : (status === 'good' && target !== 'clean') || unread(target, kind) ? OPEN[target] : covered ? PLAIN[status] : 'INDETERMINATE STATUS_INTERVAL_NOT_COVERED';
    statusRow(`${path}-${target}-${kind.toLowerCase()}-${status}-state-${when}`, path, kind, target, record, stateAt, expected);
  }
  for (const kind of ['CRL', 'OCSP']) for (const status of ['good', 'revoked']) for (const late of [false, true]) {
    const record = kind === 'CRL' ? `${path}-crl-${status}` : `${path}-ocsp-ca-${status}-equal`;
    historyRow(`${path}-${target}-${kind.toLowerCase()}-${status}${late ? '-evaluated-late' : ''}`, path, kind, target, [record],
      status === 'revoked' && !unread(target, kind) ? DENY : target === 'clean' ? ALLOW : target === 'freshest' ? 'CRL_FRESHEST_REQUIRED' : 'BOUNDED TARGET_NO_REVOCATION_AVAILABLE',
      late ? {evaluatedAt: S + WEEK + DAY} : {});
  }
}

// Histories of one head: a good record beside a revocation or a hold, in both orders. A good record of a noRevAvail target or of one
// that needs its freshest CRL gives no state and displaces nothing; the second kind needs a revocation.
const CONFLICTS = 'HISTORY_STATUS_CONFLICT', FRESHEST = 'CRL_FRESHEST_REQUIRED', BACKDATED = 'HISTORY_BACKDATED_RECORD';
const orders = (a, b) => [[a, b], [b, a]];
// Histories of several heads: the first one with a revocation or an unknown status, the later ones as given.
const laterRow = (id, path, kind, target, first, groups, expected) => {
  let entries = first, before = first.length;
  heads[id] = head(first, HEAD);
  const later = groups.map((group, i) => {
    entries = [...entries, ...group];
    heads[`${id}-${i + 1}`] = head(entries, HEAD + 630 + 600 * i, before);
    before = entries.length;
    return `${id}-${i + 1}`;
  });
  cases.push({id: `history-${id}`, entry: 'history', path, kind, target: `${path}-${target}`, head: id, later, expected});
};
for (const path of Object.keys(PATHS)) for (const target of Object.keys(TARGETS)) {
  const p = `${path}-ocsp`, revoked = `${p}-ca-revoked-equal`, unknown = `${p}-ca-unknown-equal`, hold = `${p}-hold`, clean = target === 'clean';
  const row = (id, ...rest) => historyRow(`${path}-${target}-${id}`, path, 'OCSP', target, ...rest);
  const later = (id, ...rest) => laterRow(`${path}-${target}-${id}`, path, 'OCSP', target, ...rest);
  row('ocsp-hold', [hold], `UNKNOWN[-1800,${WEEK})`);
  for (const short of ['', '-short']) {
    for (const [i, order] of ['good-last', 'good-first'].entries()) {
      for (const when of ['same', 'next']) row(`ocsp-revoked-good-${when}${short}-${order}`, orders(revoked, `${p}-good-${when}${short}`)[i], clean ? CONFLICTS : DENY);
      row(`ocsp-hold-good-next${short}-${order}`, orders(hold, `${p}-good-next${short}`)[i],
        clean ? `ALLOW[3600,${short ? 7200 : 3600 + WEEK})` : target === 'freshest' ? FRESHEST : `UNKNOWN[-1800,${WEEK})`);
    }
    for (const [first, record, fact] of [['revoked', revoked, DENY], ['unknown', unknown, UNKNOWN]]) {
      later(`${first}-later-good${short}`, [record], [[`${p}-good-later${short}`]], target === 'freshest' && first === 'unknown' ? FRESHEST : fact);
      later(`${first}-later-good-early${short}`, [record], [[`${p}-good-early${short}`]], BACKDATED);
      later(`${first}-later-good-then-early${short}`, [record], [[`${p}-good-later${short}`], [`${p}-good-early${short}`]], BACKDATED);
    }
    later(`unknown-later-good${short}-then-revoked`, [unknown], [[`${p}-good-later${short}`], [`${p}-revoked-later`]], target === 'freshest' ? FRESHEST : UNKNOWN);
    later(`unknown-later-good${short}-then-revoked-invalid`, [unknown], [[`${p}-good-later${short}`], [`${p}-revoked-later-invalid`]], `${UNKNOWN} DENY[100,inf)`);
    if (target === 'no-revocation') continue;
    const c = `${path}-crl`;
    historyRow(`${path}-${target}-crl-revoked-good-next${short}`, path, 'CRL', target, [`${c}-revoked`, `${c}-good-next${short}`], clean ? CONFLICTS : DENY);
    laterRow(`${path}-${target}-crl-revoked-later-good${short}`, path, 'CRL', target, [`${c}-revoked`], [[`${c}-good-later${short}`]], DENY);
    laterRow(`${path}-${target}-crl-revoked-later-good-early${short}`, path, 'CRL', target, [`${c}-revoked`], [[`${c}-good-early${short}`]], BACKDATED);
  }
}

// open names the certificate whose issuance is open: the key of the witness is missing, and only the policy of that certificate
// requires the witness. The thisUpdate of a response is not compared with its producedAt when its delegated responder is open.
const OPEN_ISSUANCE = 'MTC_COSIGNER_KEY_UNAVAILABLE';
for (const status of STATUSES) {
  for (const when of ['after', 'equal']) for (const open of ['responder', 'target']) {
    const record = `mtc-ocsp-responder-${status}-${when}`, refused = when === 'after' && open === 'target';
    statusRow(`mtc-open-${open}-${status}-this-update-${when}`, 'mtc', 'OCSP', 'clean', record, S + 100,
      refused ? AFTER : `INDETERMINATE ${OPEN_ISSUANCE}`, {responder: 'mtc-responder', open});
    historyRow(`mtc-open-${open}-${status}-this-update-${when}`, 'mtc', 'OCSP', 'clean', [record],
      refused ? 'OCSP_THIS_UPDATE_AFTER_PRODUCED' : `BOUNDED ${OPEN_ISSUANCE}`, {responder: 'mtc-responder', open});
  }
  // Negative evidence has its own time rule.
  statusRow(`mtc-negative-${status}-this-update-after`, 'mtc', 'OCSP', 'clean', `mtc-ocsp-ca-${status}-after`, S + 100, PLAIN[status], {negativeEvidence: true});
}

// Authority records. Each stream ends the first head with a seal at 205; later records follow it one second apart.
const documentBytes = Buffer.from('Status rules document\n'), documentScope = `sha256:${sha256(documentBytes).toString('hex')}`;
const PROFILE = 'documents:v1', streamKeys = {issuer: key(), action: key()}, nextKey = key();
const STREAMS = {issuer: {sourceId: 'status-rules-issuer', role: 'issuer-authorization', subjectId: 'mtc-ca:S', scope: PROFILE},
  action: {sourceId: 'status-rules-action', role: 'document-action', subjectId: 'signer:S', scope: documentScope}};
const linkOf = {};
const authority = (id, stream, kind, sequence, previous, announcedAt, k = streamKeys[stream]) => {
  const {sourceId, ...names} = STREAMS[stream];
  const body = {event: {stateFrom: 100, stateUntil: 151, decision: 'ALLOW'}, seal: {through: announcedAt},
    rotate: {nextKeySpkiSha256: sha256(nextKey.spki).toString('hex'), effectiveFrom: announcedAt}}[kind];
  const raw = Buffer.from(JSON.stringify({version: 1, kind, sourceId, sequence, previousSha256: previous === null ? null : linkOf[previous] ?? previous,
    profileId: PROFILE, ...names, announcedAt, ...body}), 'utf8');
  const signature = sign(null, cat(Buffer.from('MTC-DV-AUTHORITY-HISTORY-v1\0', 'ascii'), raw), k.privateKey);
  objects[id] = cat(raw, signature);
  linkOf[id] = sha256(Buffer.from('MTC-DV-AUTHORITY-LINK-v1\0', 'ascii'), raw, signature).toString('hex');
  return id;
};
for (const [i, stream] of Object.keys(STREAMS).entries()) {
  authority(`${stream}-1`, stream, 'event', 1, null, 180 + i);
  authority(`${stream}-2`, stream, 'seal', 2, `${stream}-1`, 205);
}
const BASE = ['issuer-1', 'issuer-2', 'action-1', 'action-2'], OTHER = 'ab'.repeat(32);
authority('issuer-3', 'issuer', 'event', 3, 'issuer-2', 210);
authority('issuer-3-names-1', 'issuer', 'event', 3, 'issuer-1', 210);
authority('issuer-3-names-other', 'issuer', 'event', 3, OTHER, 210);
authority('issuer-3-names-action', 'issuer', 'event', 3, 'action-2', 210);
authority('issuer-3-names-none', 'issuer', 'event', 3, null, 210);
authority('issuer-4', 'issuer', 'event', 4, 'issuer-3', 211);
authority('issuer-4-names-2', 'issuer', 'event', 4, 'issuer-2', 211);
authority('issuer-4-names-other', 'issuer', 'event', 4, OTHER, 211);
authority('issuer-3-rotate', 'issuer', 'rotate', 3, 'issuer-2', 210);
authority('issuer-3-rotate-names-1', 'issuer', 'rotate', 3, 'issuer-1', 210);
authority('issuer-4-next-key', 'issuer', 'event', 4, 'issuer-3-rotate', 211, nextKey);
authority('issuer-4-next-key-names-2', 'issuer', 'event', 4, 'issuer-2', 211, nextKey);
authority('action-3', 'action', 'event', 3, 'action-2', 210);
authority('issuer-4-gap-names-1', 'issuer', 'event', 4, 'issuer-1', 210);
authority('issuer-2-again-names-other', 'issuer', 'seal', 2, OTHER, 207);
authority('issuer-3-backdated', 'issuer', 'event', 3, 'issuer-2', 205);
authority('issuer-3-backdated-names-1', 'issuer', 'event', 3, 'issuer-1', 205);
authority('issuer-3-other-key-names-1', 'issuer', 'event', 3, 'issuer-1', 210, streamKeys.action);
heads.authority = head(BASE, 209, 2);
const linkRow = (id, groups, expected) => {
  let entries = BASE;
  const later = groups.map((group, i) => {
    const before = entries.length;
    entries = [...entries, ...group];
    heads[`link-${id}-${i + 1}`] = head(entries, 214 + i, before);
    return `link-${id}-${i + 1}`;
  });
  cases.push({id: `link-${id}`, entry: 'link', later, expected});
};
const RIGHT = 'HISTORY_FACTS_RESOLVED';
linkRow('first', [['issuer-3']], RIGHT);
linkRow('first-and-second', [['issuer-3', 'issuer-4']], RIGHT);
linkRow('first-and-second-in-two-heads', [['issuer-3'], ['issuer-4']], RIGHT);
for (const other of ['1', 'other', 'action', 'none']) linkRow(`first-names-${other}`, [[`issuer-3-names-${other}`]], 'HISTORY_FORK');
linkRow('second-names-one-earlier', [['issuer-3', 'issuer-4-names-2']], 'HISTORY_FORK');
linkRow('second-names-other', [['issuer-3', 'issuer-4-names-other']], 'HISTORY_FORK');
linkRow('second-in-another-head-names-one-earlier', [['issuer-3'], ['issuer-4-names-2']], 'HISTORY_FORK');
linkRow('rotation', [['issuer-3-rotate', 'issuer-4-next-key']], RIGHT);
linkRow('rotation-names-earlier', [['issuer-3-rotate-names-1']], 'HISTORY_FORK');
linkRow('after-rotation-names-earlier', [['issuer-3-rotate', 'issuer-4-next-key-names-2']], 'HISTORY_FORK');
linkRow('other-stream-between', [['issuer-3', 'action-3', 'issuer-4']], RIGHT);
linkRow('other-stream-between-names-one-earlier', [['issuer-3', 'action-3', 'issuer-4-names-2']], 'HISTORY_FORK');
linkRow('gap-names-earlier', [['issuer-4-gap-names-1']], 'HISTORY_SEQUENCE_GAP');
linkRow('number-again-names-other', [['issuer-2-again-names-other']], 'HISTORY_FORK');
linkRow('backdated', [['issuer-3-backdated']], 'HISTORY_BACKDATED_RECORD');
linkRow('backdated-names-earlier', [['issuer-3-backdated-names-1']], 'HISTORY_FORK');
linkRow('other-key-names-earlier', [['issuer-3-other-key-names-1']], 'AUTHORITY_SIGNATURE');

if (new Set(cases.map(c => c.id)).size !== cases.length) throw new Error('duplicate case');
const b64 = k => k.spki.toString('base64');
writeFileSync(OUTPUT, `${JSON.stringify({format: 'status-rules-v1', sourceId: 'status-rules-source',
  crlDistributionPoint: URI, times: {start: S, head: HEAD, evaluatedAt: S + 2 * DAY, knownAt: S + 2 * WEEK, receiptAt: S + 120}, mtcPolicy,
  authority: {documentBase64: documentBytes.toString('base64'), stateAt: 120, knownAt: 205, evaluatedAt: 230,
    policy: {profileId: PROFILE, requirements: Object.entries(STREAMS).map(([id, s]) => ({...s, publicKeySpkiBase64: b64(streamKeys[id]),
      ...(id === 'issuer' ? {rotationAllowed: true} : {})})), rotationKeys: [b64(nextKey)]},
    premises: {sourceRoster: Object.values(STREAMS).map(s => s.sourceId), rosterComplete: true, noBypass: true,
      publicationDeadlineSeconds: 4, headObservedAt: 209}},
  publicationPolicy: {logId, monitorId, logPublicKeySpkiBase64: b64(logKey), monitorPublicKeySpkiBase64: b64(monitorKey)}, heads, cases,
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id,
    {bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')}]))}, null, 1)}\n`);
console.log(`${cases.length} cases, ${Object.keys(objects).length} objects`);
