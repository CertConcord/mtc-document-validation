// Writes vectors/raw-mtc-landmark-expired-rows.json: publications of the landmarks of one log, read at times when none, one, several
// or all of their rows have expired; relative certificates of its eight entries on the direct, the checkpoint note and the LDP path;
// and the active set with the replay check (profile sections P3.2, P3.2.1, P3.3 and P3.4). Landmark L has the tree size 2L and expires
// L days after the start, and landmark 0 has the size and the time 0. The certificate of an entry with an even index ends with its
// landmark, that of an odd one a second later. Every signature is ML-DSA-44. Every key is generated in memory and discarded. The
// corpus is generated once and frozen.
// Usage: node tools/mtc-landmark-expired-rows-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {selectMtcCoveringSubtrees} from '../reference/raw-mtc-consistency.mjs';

const OUTPUT = process.argv[2] ?? new URL('../vectors/raw-mtc-landmark-expired-rows.json', import.meta.url);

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
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.17')), V3 = tlv(0xa0, integer(2));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));

// The log
const START = 1798000000, DAY = 86400, SIZE = 8, FIRST = 1n << 48n;
const expires = landmark => landmark === 0 ? 0 : START + landmark * DAY, sizeOf = landmark => 2 * landmark;
const CA_ID = hex('81fd591b'), CA_NAME = 'oid/1.3.6.1.4.1.32473.27', ORIGIN = `${CA_NAME}.0.1`;
const caKey = generateKeyPairSync('ml-dsa-44'), caSpki = caKey.publicKey.export({format: 'der', type: 'spki'});
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID)))), PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const extensions = tlv(0xa3, seq(extension('2.5.29.19', hex('3000')), extension('2.5.29.15', bits(Buffer.from([0x80]), 7))));
const entries = Array.from({length: SIZE}, (_, index) => {
  const landmark = Math.floor(index / 2) + 1, spki = generateKeyPairSync('ml-dsa-44').publicKey.export({format: 'der', type: 'spki'});
  const validity = seq(time(START - DAY), time(expires(landmark) + index % 2));
  const subject = seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(`Landmark entry ${index}`)))));
  return {spki, validity, subject, leaf: sha256(hex('00'), hex('00000001'), V3, caName, validity, subject, ALGORITHM, octets(sha256(spki)), extensions)};
});
const rootOf = (start, end) => {
  if (start === end) return sha256();
  if (end - start === 1) return entries[start].leaf;
  let half = 1;
  while (half * 2 < end - start) half *= 2;
  return sha256(hex('01'), rootOf(start, start + half), rootOf(start + half, end));
};
// Every subtree here has a size of one or a complete power of two, so its consistency proof is its path to the root.
const pathOf = (start, end) => {
  const path = [];
  for (let size = end - start; size > 0 && size < SIZE; size *= 2) {
    const own = Math.floor(start / size) * size, other = own % (2 * size) ? own - size : own + size;
    path.push(rootOf(other, other + size));
  }
  return cat(...path);
};
const subtreeOf = index => selectMtcCoveringSubtrees(index - index % 2, index - index % 2 + 2).find(x => x.start <= index && index < x.end);
const certificates = entries.map(({spki, validity, subject}, index) => {
  const {start, end} = subtreeOf(index);
  if (end - start !== 1) throw new Error('subtree');
  return seq(seq(V3, integer(FIRST + BigInt(index)), PROOF, caName, validity, subject, spki, extensions), PROOF,
    bits(cat(uint(0, 2), uint(start, 6), uint(end, 6), uint(0, 2), uint(0, 3))));
});

// The checkpoint of the whole log, signed by the CA at the start: as a message, as a note and in an LDP response.
const root = rootOf(0, SIZE), short = text => cat(Buffer.from([text.length]), Buffer.from(text));
const message = cat(Buffer.from('subtree/v1\n\0', 'ascii'), short(CA_NAME), uint(START, 8), short(ORIGIN), uint(0, 8), uint(SIZE, 8), root);
const signature = sign(null, message, caKey.privateKey), keyId = sha256(Buffer.from(CA_NAME), hex('0a06'), caSpki.subarray(-1312)).subarray(0, 4);
const note = Buffer.from(`${ORIGIN}\n${SIZE}\n${root.toString('base64')}\n\n\u2014 ${CA_NAME} ${
  cat(keyId, uint(START, 8), signature).toString('base64')}\n`, 'utf8');
const vector = (width, bytes) => cat(uint(bytes.length, width), bytes);
const ldp = (publication, index) => {
  const {start, end} = subtreeOf(index);
  return cat(vector(3, publication), vector(3, cat(uint(SIZE, 6), root, uint(START, 8), vector(3, cat(vector(1, CA_ID), vector(2, signature))))),
    vector(2, cat(uint(start, 6), uint(end, 6), rootOf(start, end), uint(SIZE, 6), root, vector(2, pathOf(start, end)))));
};

// Publications. A name lists the landmarks of the rows.
const publications = {}, line = landmark => `${sizeOf(landmark)} ${expires(landmark)}`;
const publish = (id, latest, lines, end = '\n') => { publications[id] = Buffer.from([String(latest), ...lines].join('\n') + end, 'latin1'); };
for (const rows of [[4, 3, 2, 1, 0], [4, 3, 2, 1], [4, 3, 2], [4, 3]]) publish(`rows-${rows.join('')}`, 4, rows.map(line));
publish('row-0', 0, [line(0)]);
// Rows after the first expired one, which is landmark 2 at two days and a second; in time-later landmark 2 expires before landmark 1.
const wrong = (id, at, text) => publish(`wrong-${id}`, 4, [4, 3, 2, 1, 0].map(l => l === at ? text : line(l)));
wrong('size-equal', 1, `4 ${expires(1)}`); wrong('size-larger', 1, `5 ${expires(1)}`); wrong('size-below-number', 1, `0 ${expires(1)}`);
wrong('time-later', 2, `4 ${expires(1) - 1}`); wrong('time-active-again', 1, `2 ${expires(4)}`); wrong('time-at-evaluation', 1, `2 ${expires(2) + 1}`);
wrong('two-spaces', 1, `2  ${expires(1)}`); wrong('space-at-end', 1, `${line(1)} `); wrong('no-number', 1, `2 ${expires(1)}s`); wrong('empty', 1, '');
wrong('zero-size', 0, '1 0'); wrong('zero-time', 0, '0 1');
publish('wrong-row-too-many', 4, [...[4, 3, 2, 1, 0].map(line), '0 0']); publish('wrong-no-newline', 4, [4, 3, 2, 1, 0].map(line), '');
// Two expired landmarks with one expiration time.
publish('same-time', 4, [line(4), line(3), `4 ${expires(1)}`, line(1), line(0)]);
// An expired row that differs from the row of rows-43210.
publish('changed-expired', 4, [line(4), line(3), `4 ${expires(2) - 1}`, line(1)]);

const TIMES = {start: START, 'day-1': expires(1), 'after-1': expires(1) + 1, 'day-2': expires(2), 'after-2': expires(2) + 1, 'after-3': expires(3) + 1,
  'day-4': expires(4), 'after-4': expires(4) + 1};
const cases = [], FORMAT = 'MTC_LANDMARK_FORMAT', listed = {'rows-43210': [4, 3, 2, 1, 0], 'rows-4321': [4, 3, 2, 1], 'rows-432': [4, 3, 2], 'rows-43': [4, 3], 'row-0': [0]};
const activeAt = (publication, at) => { const active = listed[publication].filter(l => expires(l) >= TIMES[at]); return active.length < listed[publication].length ? active : null; };
// The parser: the active landmarks in the order of the rows, or the refusal when no row has expired.
for (const publication of Object.keys(listed)) for (const at of Object.keys(TIMES)) {
  const active = activeAt(publication, at);
  cases.push({id: `parse-${publication}-${at}`, entry: 'parse', publication, at, expected: active ? `active ${active.join(' ') || 'none'} of ${listed[publication].length}` : FORMAT});
}
for (const publication of Object.keys(publications).filter(x => x.startsWith('wrong-'))) for (const at of ['start', 'after-2'])
  cases.push({id: `parse-${publication}-${at}`, entry: 'parse', publication, at, expected: FORMAT});
cases.push({id: 'parse-same-time-day-1', entry: 'parse', publication: 'same-time', at: 'day-1', expected: 'active 4 3 2 1 of 5'},
  {id: 'parse-same-time-after-1', entry: 'parse', publication: 'same-time', at: 'after-1', expected: 'active 4 3 of 5'});
// The certificate of each entry. The direct path runs for each revision and grammar that the entry has.
const FORMS = {'07': ['07'], '08': ['08'], '09-lf': ['09', 'mtc-08-section-6.4.3-lf'], '09-tlog': ['09', 'c2sp-mtc-tlog-v0.2.0-landmarks']};
for (const at of ['start', 'day-1', 'after-1', 'after-2', 'after-4']) for (let index = 0; index < SIZE; index++) for (const path of ['direct', 'note', 'ldp'])
  for (const form of path === 'direct' ? Object.keys(FORMS) : ['09-tlog']) {
    const landmark = Math.floor(index / 2) + 1, active = activeAt('rows-43210', at).includes(landmark);
    cases.push({id: `${path}-${form}-${at}-entry-${index}`, entry: path, form, publication: 'rows-43210', at, index, expected: !active ? 'REJECTED MTC_LANDMARK_RANGE'
      : index % 2 ? `REJECTED ${path === 'ldp' ? 'MTC_LDP_EXPIRY' : 'MTC_LANDMARK_EXPIRY'}` : `${path === 'ldp' ? 'LDP_' : ''}RELATIVE_ISSUANCE_BOUND landmark ${landmark}`});
  }
// The active set. accepted is the accepted head, proofs the landmarks whose two subtrees are given, cap the limit of the policy.
const set4 = (id, publication, at, accepted, proofs, expected, more = {}) => cases.push({id: `active-${id}`, entry: 'active', publication, at, accepted, proofs, cap: 4, expected, ...more});
const SET = 'ACTIVE_SUBTREE_SET_BOUND', REPLAY = 'REJECTED MTC_ACTIVE_REPLAY', PROOFS = 'REJECTED MTC_ACTIVE_SUBTREES', HEAD = 'REJECTED MTC_ACTIVE_POLICY';
for (const [at, active] of [['start', [4, 3, 2, 1]], ['day-1', [4, 3, 2, 1]], ['after-1', [4, 3, 2]], ['after-2', [4, 3]], ['after-3', [4]]]) {
  set4(`${at}-all`, 'rows-43210', at, 4, active, `${SET} active ${active.join(' ')} accepted ${active.join(' ')}`);
  set4(`${at}-cap`, 'rows-43210', at, 4, active, `${SET} active ${active.join(' ')} accepted ${active.join(' ')}`, {cap: active.length});
  set4(`${at}-none`, 'rows-43210', at, null, [], `NO_ADMITTED_SUBTREES active ${active.join(' ')} accepted none`);
  if (active.length < 4) {
    set4(`${at}-expired-head`, 'rows-43210', at, active.at(-1) - 1, [active.at(-1) - 1], HEAD);
    set4(`${at}-expired-proof`, 'rows-43210', at, 4, [...active, active.at(-1) - 1], PROOFS);
  }
}
set4('after-4-none', 'rows-43210', 'after-4', null, [], 'NO_ADMITTED_SUBTREES active none accepted none');
set4('after-4-head', 'rows-43210', 'after-4', 4, [4], HEAD);
set4('after-2-suffix', 'rows-43210', 'after-2', 3, [3], 'ACTIVE_SUBTREE_SUFFIX_BOUND active 4 3 accepted 3');
// The same latest number with other bytes: previous names the view before, read at its own time.
const later = (id, publication, at, previous, previousAt, expected) => set4(`replay-${id}`, publication, at, 4, activeAt(publication, at) ?? [4, 3], expected, {previous, previousAt});
const TWO = `${SET} active 4 3 accepted 4 3`;
later('expired-rows-kept', 'rows-4321', 'after-2', 'rows-43210', 'start', TWO);
later('one-expired-row-kept', 'rows-432', 'after-2', 'rows-43210', 'start', TWO);
later('previous-with-expired-rows', 'rows-432', 'after-2', 'rows-43210', 'after-1', TWO);
later('row-back', 'rows-4321', 'after-2', 'rows-432', 'after-2', REPLAY);
later('all-rows-back', 'rows-43210', 'after-2', 'rows-432', 'after-2', REPLAY);
cases.push({id: 'active-replay-expired-row-changed', entry: 'active', publication: 'changed-expired', at: 'after-2', accepted: 4, proofs: [4, 3], cap: 4, expected: REPLAY,
  previous: 'rows-43210', previousAt: 'start'});

if (new Set(cases.map(c => c.id)).size !== cases.length) throw new Error('duplicate case');
const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), base64: bytes.toString('base64')}), map = (o, f) => Object.fromEntries(Object.entries(o).map(f));
writeFileSync(OUTPUT, `${JSON.stringify({format: 'mtc-landmark-expired-rows-v1', times: TIMES, forms: FORMS,
  policy: {logHash: 'sha256', representation: 'relative', minSerial: String(FIRST), maxSerial: String(FIRST + BigInt(SIZE - 1)), caIdHex: CA_ID.toString('hex'),
    cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caSpki.toString('base64')}], requiredRoles: ['ca'], revokedRanges: [],
    landmarkLogOrigin: ORIGIN.slice('oid/1.3.6.1.4.1.'.length), minimumTrustedTreeSize: String(SIZE)},
  checkpoint: {treeSize: SIZE, rootHex: root.toString('hex'), message: item(message), signature: item(signature), note: item(note)},
  subtrees: Object.fromEntries([1, 2, 3, 4].map(l => [l, selectMtcCoveringSubtrees(sizeOf(l - 1), sizeOf(l)).map(({start, end}, position) =>
    ({landmarkNumber: l, position, start, end, hashHex: rootOf(start, end).toString('hex'), proofHex: pathOf(start, end).toString('hex')}))])),
  publications: map(publications, ([id, bytes]) => [id, item(bytes)]), certificates: certificates.map(item),
  responses: certificates.map((_, index) => item(ldp(publications['rows-43210'], index))), cases}, null, 1)}\n`);
console.log(`${cases.length} cases`);
