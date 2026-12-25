// Writes vectors/raw-history-earlier-records.json: complete CRLs and OCSP responses about document signers, and publication heads that hold two to
// four of them, for the history of profile section P2.3. A later record can leave out a revocation, move it or follow a hold, and records of
// one second can differ. Every signature is ML-DSA-87. Every key is generated in memory and discarded; only public certificates and records are
// written. The corpus is generated once and frozen.
// Usage: node tools/history-earlier-records-corpus.mjs
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const root = new URL('../', import.meta.url);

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

// RFC 9881 section 2: ML-DSA-87 without parameters; its public key has 2592 bytes.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// Certificates
const VERSION = tlv(0xa0, integer(2));
const until = text => seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from(text)));
const VALIDITY = until('360101000000Z');
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions) => signed(seq(VERSION, integer(serial), ALGORITHM, issuer,
  VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);
const uri = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'ascii'))));
const SIGNS = keyUsage(0x80, 7);

// Every time below is in minutes from T.
const T = 1796000000, WEEK = 7 * 1440, EVALUATED = 1440;
const at = minutes => T + 60 * minutes;

const SERIAL = 1n << 48n, CA_ID = hex('81fd5917'), ARC = 'oid/1.3.6.1.4.1.32473.23';
const WITNESS_ID = hex('81fd5918'), WITNESS_ARC = 'oid/1.3.6.1.4.1.32473.24';
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), witnessKey = key(), superiorName = name('History earlier records superior');
const ca = certify(2, superiorName, superiorKey, caName, caKey, [...CA, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(SERIAL), integer(2n * SERIAL)))]);
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const mtcCertificate = (log, subject, k, extensionList, validity = VALIDITY) => {
  const extensions = tlv(0xa3, seq(...extensionList)), origin = Buffer.from(`${ARC}.0.${log}`);
  const entry = sha256(hex('00'), hex('00000001'), VERSION, caName, validity, subject, ALGORITHM, octets(sha256(k.spki)), extensions);
  const row = (id, arc, cosignerKey) => {
    const cosigner = Buffer.from(arc), subtree = cat(Buffer.from('subtree/v1\n\0', 'ascii'), Buffer.from([cosigner.length]), cosigner,
      Buffer.alloc(8), Buffer.from([origin.length]), origin, Buffer.alloc(8), uint(1, 8), entry);
    const value = sign(null, subtree, cosignerKey.privateKey);
    return cat(Buffer.from([id.length]), id, uint(value.length, 2), value);
  };
  const rows = cat(row(CA_ID, ARC, caKey), row(WITNESS_ID, WITNESS_ARC, witnessKey));
  return seq(seq(VERSION, integer(BigInt(log) << 48n), MTC_PROOF, caName, validity, subject, k.spki, extensions), MTC_PROOF,
    bits(cat(uint(0, 2), uint(0, 6), uint(1, 6), uint(0, 2), uint(rows.length, 3), rows)));
};
const mtcPolicy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(SERIAL), maxSerial: String(2n * SERIAL),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')},
    {idHex: WITNESS_ID.toString('hex'), role: 'witness', publicKeySpkiBase64: witnessKey.spki.toString('base64')}],
  requiredRoles: ['ca', 'witness'], revokedRanges: []};

// The signers name a distribution point. The certificate of the short one runs from 100 minutes before T to
// 68 minutes after it.
const URI = 'https://status.example.test/history-earlier-records.crl', SHORT_START = -100, SHORT_END = 68;
const signer = (log, label, validity) => mtcCertificate(log, name(`History earlier records ${label}`), key(), [SIGNS, extension('2.5.29.31', seq(seq(uri(URI))), false)], validity);
const target = signer(1, 'signer'), shortTarget = signer(2, 'short signer', seq(...[SHORT_START, SHORT_END].map(m => tlv(0x17, Buffer.from(stampText(at(m)).slice(2))))));

// A record id gives the kind, the minute of issue and the statements, then its options: until (nextUpdate, or none), from (thisUpdate of a
// response), short (about the short signer), expired (expiredCertsOnCRL or archiveCutoff from before T) and basic (a response without its
// OCSPResponse wrapper). m before a time is a minus sign. silent is no statement in a CRL and good
// in a response. The statements of a CRL are listed entries, or groups of revokedGroups or toBeRevoked (to-be).
const REASONS = {'no-reason': null, 'key-compromise': 1, superseded: 4, hold: 6}, ID = /^(crl|ocsp)-(m?\d+)-(?:(groups|to-be)-)?(.*?)(?:-until-(\d+|none))?(?:-from-(\d+))?(-short)?(-expired)?(-basic)?$/;
const parse = id => {
  const [, kind, issued, form = 'entry', text, next, from, short, expired, basic] = ID.exec(id), statements = [];
  if (!['silent', 'unknown'].includes(text)) for (const m of text.matchAll(/(no-reason|key-compromise|superseded|hold)-(m?\d+)(?:-invalidity-(\d+))?/g))
    statements.push({reason: REASONS[m[1]], when: Number(m[2].replace('m', '-')), invalidity: m[3] === undefined ? null : Number(m[3])});
  const minute = Number(issued.replace('m', '-'));
  return {kind, issued: minute, form, unknown: text === 'unknown', statements, next: next === 'none' ? null : Number(next ?? minute + WEEK),
    from: Number(from ?? minute), serial: short ? 2n * SERIAL : SERIAL, expired: Boolean(expired), basic: Boolean(basic)};
};
const nextUpdate = r => r.next === null ? [] : [time(at(r.next))];
const crl = r => {
  const reason = (s, tag) => s.reason === null ? [] : [tag ? tlv(tag, enumerated(s.reason)) : extension('2.5.29.21', enumerated(s.reason), false)];
  const entry = s => {
    const list = [...reason(s), ...(s.invalidity === null ? [] : [extension('2.5.29.24', time(at(s.invalidity)), false)])];
    return seq(integer(r.serial), time(at(s.when)), ...(list.length ? [seq(...list)] : []));
  };
  const content = value => integer(value).subarray(2);
  // A revokedGroups range holds startingNumber and not endingNumber.
  const groups = {'to-be': s => seq(...reason(s, 0xa1), time(at(s.when)), tlv(0xa0, integer(r.serial))),
    groups: s => seq(...reason(s, 0xa1), tlv(0x82, Buffer.from(stampText(at(s.when)))), tlv(0xa3, seq(tlv(0x80, content(r.serial)), tlv(0x81, content(r.serial + 1n)))))};
  return signed(seq(integer(1), ALGORITHM, caName, time(at(r.issued)), ...nextUpdate(r), ...(r.form === 'entry' && r.statements.length ? [seq(...r.statements.map(entry))] : []),
    tlv(0xa0, seq(extension('2.5.29.20', integer(Math.abs(r.issued) + 1), false), ...(r.expired ? [extension('2.5.29.60', time(at(-WEEK)), false)] : []),
      ...(r.form === 'entry' ? [] : [extension(r.form === 'groups' ? '2.5.29.59' : '2.5.29.58', seq(...r.statements.map(groups[r.form])), r.form === 'groups')])))), caKey);
};
const ocsp = r => {
  const [s] = r.statements, certId = seq(SHA256, octets(sha256(caName)), octets(sha256(caKey.bits)), integer(r.serial));
  const status = s ? tlv(0xa1, time(at(s.when)), ...(s.reason === null ? [] : [tlv(0xa0, enumerated(s.reason))])) : hex(r.unknown ? '8200' : '8000');
  const data = seq(tlv(0xa1, caName), time(at(r.issued)), seq(seq(certId, status, time(at(r.from)), ...nextUpdate(r).map(next => tlv(0xa0, next)),
    ...(s && s.invalidity !== null ? [tlv(0xa1, seq(extension('2.5.29.24', time(at(s.invalidity)), false)))] : []), ...(r.expired ? [tlv(0xa1, seq(extension('1.3.6.1.5.5.7.48.1.6', time(at(-WEEK)), false)))] : []))));
  const basic = seq(data, ALGORITHM, bits(sign(null, data, caKey.privateKey)));
  return r.basic ? basic : seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(basic))));
};

// The records of each head in the order of the log. Those of BOTH exist as CRLs and as responses; every head also exists reversed.
const BOTH = [['65-key-compromise-10'], ['65-hold-10'], ['65-silent'],
  ['65-key-compromise-10', '70-silent'], ['65-superseded-10', '70-silent'], ['65-no-reason-10', '70-silent'], ['65-key-compromise-10', '70-hold-60'], ['65-key-compromise-10', '70-superseded-60'],
  ['65-superseded-60', '70-key-compromise-10'], ['65-superseded-60', '70-superseded-60'], ['65-superseded-60-invalidity-10', '70-superseded-60'], ['65-superseded-60-invalidity-10', '70-silent'],
  ['65-hold-10', '70-superseded-60'], ['65-hold-60', '70-key-compromise-10'], ['65-hold-10', '70-silent'], ['65-hold-10', '70-hold-60'], ['65-silent', '70-key-compromise-10'],
  ['65-key-compromise-10', '65-superseded-60'], ['65-superseded-60', '65-superseded-60-until-2000'], ['65-superseded-60-invalidity-10', '65-superseded-60-until-2000'], ['65-hold-10', '65-hold-60'],
  ['65-hold-10', '65-hold-60-until-2000'], ['65-silent', '65-silent-until-2000'], ['65-silent', '65-silent-until-1000'], ['65-silent', '65-key-compromise-10'], ['65-silent', '65-hold-10'], ['65-key-compromise-10', '65-hold-60'],
  ['60-hold-10', '65-silent', '70-superseded-68'], ['60-key-compromise-10', '65-silent', '70-superseded-60'], ['60-key-compromise-10', '65-silent', '70-silent'], ['60-hold-10', '65-hold-20', '70-key-compromise-68'],
  ['60-silent', '65-hold-10', '70-superseded-60'], ['65-hold-10', '65-silent', '70-superseded-60'], ['60-superseded-20', '65-superseded-10', '70-superseded-60'], ['60-hold-10', '65-silent', '68-hold-20', '70-superseded-69'], ['60-hold-10', '65-key-compromise-40', '70-superseded-60'],
  ['65-key-compromise-10-until-1000', '65-superseded-60'], ['65-key-compromise-10', '65-superseded-60-until-1000'], ['65-hold-60', '70-superseded-60'], ['65-hold-59', '70-superseded-60'], ['64-hold-10', '65-silent', '70-superseded-68'], ['60-key-compromise-10', '65-superseded-20', '70-silent'],
  // The signer of these is expired when the last record is issued.
  ['65-hold-10-short', '75-silent-short-expired'], ['65-hold-10-short', '66-silent-short', '75-silent-short-expired'], ['60-hold-10-short', '62-hold-30-short', '64-silent-short', '75-silent-short-expired'],
  ['60-hold-30-short', '62-hold-10-short', '64-silent-short', '75-silent-short-expired'], ['60-hold-10-short', '63-silent-short', '64-hold-30-short', '75-silent-short-expired'], ['60-hold-30-short', '63-silent-short', '64-hold-10-short', '75-silent-short-expired'],
  // Before the certificate starts.
  ['m300-hold-m310-short', 'm200-silent-short', '75-silent-short-expired'],
  ['40-hold-10-short', '45-silent-short', '60-hold-55-short', '75-silent-short-expired'], ['40-hold-10-short', '45-silent-short', '60-hold-45-short', '75-silent-short-expired'],
  ['40-hold-10-short', '45-silent-short', '60-hold-46-short', '75-silent-short-expired'], ['40-hold-10-short', '45-silent-short', '60-hold-44-short', '75-silent-short-expired'],
  ['40-hold-10-short', '45-silent-short', '46-silent-short', '75-silent-short-expired'], ['40-hold-10-short', '41-silent-short', '75-silent-short-expired'], ['65-hold-m500000-short', '66-silent-short', '75-silent-short-expired'],
  ['69-hold-67-short-expired', '75-silent-short-expired'], ['69-hold-68-short-expired', '75-silent-short-expired'], ['65-hold-10-short', '68-silent-short', '75-silent-short-expired'], ['65-hold-10-short', '69-silent-short', '75-silent-short-expired'],
  ['65-hold-10-short', '68-silent-short'], ['65-hold-10-short', '69-silent-short-expired'], ['65-hold-10-short', '75-silent-short-expired', '75-silent-until-2000-short-expired'],
  ['72-hold-70-short-expired'], ['72-hold-70-short-expired', '75-silent-short-expired'], ['72-superseded-70-short-expired', '75-silent-short-expired'], ['72-hold-70-short-expired', '75-superseded-71-short-expired'],
  ['65-key-compromise-10-short', '75-silent-short-expired'], ['65-hold-10-short', '75-superseded-67-short-expired'], ['65-silent-short', '75-silent-short-expired']];
const CRLS = [['65-groups-key-compromise-60-hold-10'], ['65-groups-key-compromise-60-hold-10', '65-key-compromise-60'], ['65-groups-key-compromise-60-hold-10', '65-key-compromise-10'],
  ['65-groups-key-compromise-60-hold-10', '70-superseded-60'], ['65-groups-key-compromise-60-hold-10', '70-silent'], ['65-to-be-key-compromise-80', '70-silent'], ['65-to-be-key-compromise-80', '70-superseded-60'],
  ['65-key-compromise-10-short', '70-silent-short'], ['65-key-compromise-10-short', '70-silent-short-expired'], ['65-hold-10-short', '70-silent-short-expired'], ['72-groups-superseded-71-hold-70-short-expired', '75-silent-short-expired'], ['65-to-be-key-compromise-70', '70-silent'], ['65-to-be-key-compromise-71', '70-silent']];
const RESPONSES = [['65-key-compromise-10', '70-unknown'], ['65-hold-10', '70-unknown'], ['65-unknown', '65-unknown-until-2000'], ['65-silent-from-60', '65-silent-from-63'], ['65-silent-until-1000-from-60', '65-silent-from-63'], ['65-silent-until-65-from-60', '65-silent'], ['65-silent-until-66-from-60', '65-silent'], ['65-key-compromise-10', '70-silent-until-none'], ['65-silent-basic'], ['65-key-compromise-10', '65-superseded-60-until-none'], ['65-key-compromise-10-until-none', '65-superseded-60'], ['65-key-compromise-10-until-none'], ['65-key-compromise-10-until-none', '65-superseded-60-until-none'], ['65-hold-10', '65-hold-60-until-none'], ['65-hold-10-short', '66-unknown-short', '75-silent-short-expired'], ['65-silent-short', '75-unknown-short'], ['65-hold-10-short', '75-unknown-short'], ['75-unknown-short-expired'], ['65-silent-short', '75-unknown-short-expired'], ['65-hold-10-short', '75-unknown-short-expired'], ['65-silent', '65-silent-until-none'], ['65-silent-until-none']];
const LISTS = [...['crl', 'ocsp'].flatMap(kind => BOTH.map(list => [kind, list])), ...CRLS.map(list => ['crl', list]), ...RESPONSES.map(list => ['ocsp', list])]
  .flatMap(([kind, list]) => { const ids = list.map(id => `${kind}-${id}`); return ids.length > 1 ? [[ids.join('--'), ids], [`${ids.join('--')}--reversed`, [...ids].reverse()]] : [[ids[0], ids]]; });
// A first head, its minute, and the record that a later head at the evaluation time adds.
const LATER = [...['crl', 'ocsp'].flatMap(kind => [[['5-key-compromise-2'], 30, '70-silent'], [['0-silent'], 30, '70-key-compromise-10'], [['0-silent'], 30, '70-key-compromise-60'], [['0-silent-until-100', '0-silent'], 500, '300-key-compromise-290'], [['0-silent', '0-silent-until-100'], 500, '300-key-compromise-290'],
    [['0-silent-until-100', '0-silent'], 500, '300-silent'], [['0-silent-until-100', '0-silent'], 500, '499-silent'], [['0-silent-until-100', '0-silent'], 500, '500-silent'], [['0-silent-until-100', '0-silent'], 500, '600-hold-499'], [['0-silent-until-100', '0-silent'], 500, '600-hold-500'],
    [['0-silent-until-100', '0-silent'], 500, '600-superseded-499'], [['0-silent-until-100', '0-silent'], 500, '600-superseded-500'], [['0-silent-until-100', '0-silent'], 500, '600-superseded-550-invalidity-499'], [['0-silent-until-100', '0-silent'], 500, '600-superseded-550-invalidity-500'],
    [['0-silent-until-100', '0-silent-until-400'], 500, '400-silent'], [['0-silent-until-100', '0-silent-until-400'], 500, '401-silent'], [['0-silent-until-100', '0-silent'], 500, '600-superseded-300'], [['0-silent-until-100', '0-silent'], 500, '600-hold-300'], [['0-silent-until-100', '0-silent'], 500, '600-superseded-550'], [['0-silent-until-100', '0-silent'], 500, '600-superseded-550-invalidity-300']]
  .map(([first, minute, added]) => [first.map(id => `${kind}-${id}`), minute, `${kind}-${added}`]))];
// Heads seen before the last record can be complete: a first head, its minute.
const EARLY = ['crl', 'ocsp'].flatMap(kind => [[['65-silent'], 65], [['65-silent'], 66], [['65-key-compromise-10', '70-silent'], 70]].map(([ids, minute]) => [ids.map(id => `${kind}-${id}`), minute]));
const records = {};
for (const id of [...LISTS.flatMap(([, ids]) => ids), ...EARLY.flatMap(([ids]) => ids), ...LATER.flatMap(([first, , added]) => [...first, added])]) if (!records[id]) { const r = parse(id); records[id] = r.kind === 'crl' ? crl(r) : ocsp(r); }

// Publication heads (RFC 6962 trees). The consistency proof from a tree of one or two entries to the next entry is the leaf of that entry.
const logKey = key(), monitorKey = key(), logId = 'history-earlier-records-log', monitorId = 'history-earlier-records-monitor';
const rootOf = leaves => {
  if (leaves.length < 2) return leaves[0] ?? sha256();
  const split = leaves.length > 2 ? 2 : 1;
  return sha256(hex('01'), rootOf(leaves.slice(0, split)), rootOf(leaves.slice(split)));
};
const head = (entryIds, issuedAt, anchorSize = 0) => {
  const leaves = entryIds.map(id => sha256(hex('00'), records[id]));
  const record = (domain, value, k) => {
    const raw = Buffer.from(JSON.stringify(value), 'utf8');
    return {raw, item: {rawBase64: raw.toString('base64'), signatureBase64: sign(null, cat(Buffer.from(domain, 'ascii'), raw), k.privateKey).toString('base64')}};
  };
  const published = record('MTC-DV-PUBLICATION-HEAD-v1\0', {version: 1, logId, treeSize: leaves.length, rootSha256: rootOf(leaves).toString('hex'), issuedAt}, logKey);
  const monitor = record('MTC-DV-PUBLICATION-MONITOR-v1\0', {version: 1, monitorId, logId, headSha256: sha256(published.raw).toString('hex'), observedAt: issuedAt}, monitorKey);
  return {entryIds, minute: (issuedAt - T) / 60, anchor: {treeSize: anchorSize, rootSha256: rootOf(leaves.slice(0, anchorSize)).toString('hex')},
    proofHex: anchorSize ? leaves[anchorSize].toString('hex') : '', head: published.item, monitor: monitor.item};
};
const heads = Object.fromEntries(LISTS.map(([id, ids]) => [id, head(ids, at(EVALUATED))]));
for (const [ids, minute] of EARLY) heads[`${ids.join('--')}--seen-${minute}`] = head(ids, at(minute));
for (const [first, minute, added] of LATER) {
  const id = `${first.join('--')}--at-${minute}`;
  heads[id] ??= head(first, at(minute));
  heads[`${id}--then--${added}`] = head([...first, added], at(EVALUATED), first.length);
}

const objects = {target, 'short-target': shortTarget, ca, ...records};
writeFileSync(new URL('vectors/raw-history-earlier-records.json', root), `${JSON.stringify({format: 'history-earlier-records-v1', sourceId: 'history-earlier-records-source',
  crlDistributionPoint: URI, times: {start: T, evaluatedMinutes: EVALUATED, shortTargetStartMinutes: SHORT_START, shortTargetEndMinutes: SHORT_END}, mtcPolicy,
  publicationPolicy: {logId, monitorId, logPublicKeySpkiBase64: logKey.spki.toString('base64'), monitorPublicKeySpkiBase64: monitorKey.spki.toString('base64')}, heads,
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, {bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')}]))}, null, 1)}\n`);
