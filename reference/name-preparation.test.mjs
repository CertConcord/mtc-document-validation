import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import expectations from './record-exits-expectations.json' with {type: 'json'};
import {results} from './name-preparation-run.mjs';
import * as T from './name-preparation-tables.mjs';
import {compareDirectoryNames, prepareString} from './pinned-constraints.mjs';
import {unionOfReasonParts} from './raw-status.mjs';
import {combineBaseAndDelta, issuerNaming} from './crl-der.mjs';
import {DerError} from './der.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/raw-name-preparation.json', import.meta.url)));

test('the name preparation corpus records exact bytes', () => {
  assert.equal(vectors.format, 'name-preparation-v1');
  for (const [id, item] of Object.entries(vectors.objects)) {
    const bytes = Buffer.from(item.derBase64, 'base64');
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
  assert.equal(new Set(vectors.cases.map(c => c.id)).size, vectors.cases.length);
});

const actual = new Map(results(vectors).map(({id, actual: value}) => [id, value]));
for (const c of vectors.cases) test(c.id, () => assert.equal(actual.get(c.id), expectations['raw-name-preparation.json'][c.id] ?? c.expected));

// The rules each case group shows, so that removing one fails by name as well as by row.
const formats = value => Object.fromEntries(value.split(/ (?=(?:CADES|PADES|JADES)=)/).map(part => part.split(/=(.*)/s).slice(0, 2)));
test('a document whose listing after the upper bound sits beside an uncomparable statement does not pass', () => {
  for (const id of ['to-be-key-compromise-60-superseded-90-incomparable-issuer', 'groups-key-compromise-60-superseded-undated-incomparable-issuer',
    'entry-superseded-60-to-be-superseded-90-incomparable-issuer', 'groups-key-compromise-60-to-be-superseded-90-incomparable-issuer',
    'entry-hold-60-to-be-superseded-90-incomparable-issuer', 'entry-superseded-60-groups-superseded-65-incomparable-issuer'])
    for (const level of ['document', 'later'])
      for (const value of Object.values(formats(actual.get(`${level}-${id}`))))
        assert.equal(value, 'UNSUPPORTED CRL_ISSUER_NAME_FORM_UNSUPPORTED', `${level}-${id}`);
  // The same listings alone, or beside a statement of another issuer, pass as before.
  for (const id of ['to-be-key-compromise-60', 'groups-key-compromise-60', 'entry-superseded-60', 'entry-hold-60',
    'entry-superseded-60-to-be-superseded-90-other-issuer', 'groups-key-compromise-60-to-be-superseded-90-other-issuer',
    'entry-hold-60-to-be-superseded-90-other-issuer', 'to-be-key-compromise-60-superseded-60-other-issuer'])
    for (const [format, value] of Object.entries(formats(actual.get(`document-${id}`)))) assert.equal(value, `${format}_LT_BOUND_CLAIMS`, id);
  // A revocation at or before the upper bound still decides beside it.
  for (const value of Object.values(formats(actual.get('document-to-be-key-compromise-10-superseded-90-incomparable-issuer'))))
    assert.equal(value, 'REJECTED CADES_LT_REVOKED');
});

test('the status entry keeps the listing and marks the statement beside it', () => {
  assert.equal(actual.get('status-entry-superseded-60-to-be-superseded-90-incomparable-issuer'), 'REVOKED effective=60 beside');
  assert.equal(actual.get('status-entry-superseded-60-to-be-superseded-90-other-issuer'), 'REVOKED effective=60');
  // An earlier or undated statement beside it leaves the time an upper bound.
  assert.equal(actual.get('status-entry-superseded-60-groups-superseded-10-incomparable-issuer'), 'REVOKED effective=60 bound beside');
  assert.equal(actual.get('status-entry-superseded-60-groups-superseded-65-incomparable-issuer'), 'REVOKED effective=60 beside');
  // A hold alone beside it, listed or in a group, is not a proven revocation.
  assert.equal(actual.get('status-entry-hold-60-to-be-superseded-90-incomparable-issuer'), 'UNSUPPORTED CRL_ISSUER_NAME_FORM_UNSUPPORTED status=REVOKED');
  assert.equal(actual.get('status-to-be-hold-60-superseded-90-incomparable-issuer'), 'UNSUPPORTED CRL_ISSUER_NAME_FORM_UNSUPPORTED status=GOOD');
});

test('before the listing, a statement beside it at or before the state time refuses; a later one does not', () => {
  assert.equal(actual.get('status-at-30-entry-superseded-60-groups-superseded-65-incomparable-issuer'),
    'INDETERMINATE REVOCATION_AFTER_STATE_TIME status=REVOKED beside');
  assert.equal(actual.get('status-at-30-entry-superseded-60-groups-superseded-10-incomparable-issuer'),
    'UNSUPPORTED CRL_ISSUER_NAME_FORM_UNSUPPORTED status=REVOKED bound beside');
  assert.equal(actual.get('status-at-30-groups-key-compromise-60-superseded-undated-incomparable-issuer'),
    'UNSUPPORTED CRL_ISSUER_NAME_FORM_UNSUPPORTED status=REVOKED bound beside');
  for (const id of ['entry-superseded-60-groups-superseded-65-incomparable-issuer', 'entry-superseded-60-groups-superseded-10-incomparable-issuer'])
    assert.match(actual.get(`negative-${id}`), / beside$/, id);
});

test('the archive TSA status step and TSA retirement do not pass a listing beside an uncomparable statement', () => {
  assert.equal(actual.get('archive-entry-superseded-60'), 'REVOKED_AFTER');
  assert.equal(actual.get('archive-entry-superseded-60-to-be-superseded-90-other-issuer'), 'REVOKED_AFTER');
  assert.equal(actual.get('archive-entry-superseded-60-to-be-superseded-90-incomparable-issuer'), 'FAILED INDETERMINATE CRL_ISSUER_NAME_FORM_UNSUPPORTED');
  assert.equal(actual.get('archive-entry-key-compromise-30-to-be-superseded-90-incomparable-issuer'), 'FAILED REJECTED ARCHIVE_TSA_REVOKED');
  assert.equal(actual.get('retirement-entry-superseded-60'), 'BOUNDED_PRE_REVOCATION_CLAIM');
  assert.equal(actual.get('retirement-entry-superseded-60-to-be-superseded-90-other-issuer'), 'BOUNDED_PRE_REVOCATION_CLAIM');
  assert.equal(actual.get('retirement-entry-superseded-60-to-be-superseded-90-incomparable-issuer'), 'UNSUPPORTED CRL_ISSUER_NAME_FORM_UNSUPPORTED');
  assert.equal(actual.get('retirement-entry-key-compromise-60-to-be-superseded-90-incomparable-issuer'), 'REJECTED TSA_KEY_COMPROMISE');
});

test('the status history gives no ALLOW over a time an uncomparable group beside the listing may cover', () => {
  for (const form of ['unassigned', 'teletex'])
    for (const when of ['undated', 'dated-after-the-hit']) {
      const value = actual.get(`site-history-groups-hit-beside-${form}-group-${when}`);
      assert.doesNotMatch(value, /ALLOW/, `${form} ${when}`);
      // The DENY starts at the listed invalidityDate, 1435 minutes after the signature timestamp.
      assert.equal(value, 'HISTORY_FACTS_RESOLVED DENY 1435..FOREVER', `${form} ${when}`);
    }
});

// RFC 4518 section 2 on single values.
test('prepareString maps, folds, normalizes and handles spaces as RFC 4518 section 2 says', () => {
  assert.equal(prepareString('Example CA'), ' example  ca ');
  assert.equal(prepareString('  EXAMPLE\u00a0\u3000ca  '), ' example  ca ');
  assert.equal(prepareString('Ex\u00adam\u200bple\u1806\ufe0f'), ' example ');
  // FE00-FE0F, as RFC 4518 erratum 860 corrects the printed range, is mapped to nothing.
  for (const c of [0xfe00, 0xfe07, 0xfe0f]) assert.equal(prepareString(`a${String.fromCodePoint(c)}b`), ' ab ');
  assert.equal(prepareString('\ufb01x'), ' fix ');
  assert.equal(prepareString('Stra\u00dfe'), ' strasse ');
  assert.equal(prepareString('   '), '  ');
  assert.equal(prepareString(''), '  ');
  // A space before a combining mark of Appendix A is not a space of section 2.6.1.
  assert.equal(prepareString('a \u0301'), ' a \u0301 ');
  // Prohibited: A.1 on the original characters, C.3, C.4, U+FFFD.
  for (const text of ['\u0221', 'a\u0221', '\ue000', '\ufdd0', '\ufffd']) assert.equal(prepareString(text), 'PROHIBITED', JSON.stringify(text));
});

test('every code point of RFC 3454 table C.8 leaves nothing of C.8 after mapping and NFKC', () => {
  const inRuns = runs => { const s = new Set(); for (const [a, b] of runs) for (let c = a; c <= b; c++) s.add(c); return s; };
  const nothing = inRuns(T.NOTHING), space = inRuns(T.SPACE), c8 = inRuns(T.C8), fold = new Map(T.B2);
  assert.ok(c8.size > 0);
  for (const c of c8) {
    const mapped = nothing.has(c) ? [] : space.has(c) ? [0x20] : fold.get(c) ?? [c];
    const after = [...String.fromCodePoint(...mapped).normalize('NFKC')].map(ch => ch.codePointAt(0));
    assert.ok(after.every(x => !c8.has(x)), c.toString(16));
    assert.notEqual(prepareString(`a${String.fromCodePoint(c)}b`), 'PROHIBITED', c.toString(16));
  }
});

// Names of one or two RDNs.
const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from(body.length < 128 ? [tag, body.length] : [tag, 0x81, body.length]), body]);
};
const CN = Buffer.from('0603550403', 'hex'), O = Buffer.from('060355040a', 'hex');
const rdn = (type, tag, bytes) => tlv(0x31, tlv(0x30, type, tlv(tag, bytes)));
const utf8 = text => [0x0c, Buffer.from(text, 'utf8')];
const name = (...rdns) => tlv(0x30, ...rdns);

test('compareDirectoryNames: equal, unequal, or cannot compare', () => {
  const caUtf8 = name(rdn(CN, ...utf8('Example CA'))), caPrintable = name(rdn(CN, 0x13, Buffer.from('example  ca')));
  assert.equal(compareDirectoryNames(caUtf8, caPrintable), 'EQUAL');
  assert.equal(compareDirectoryNames(caUtf8, name(rdn(CN, ...utf8('Other CA')))), 'UNEQUAL');
  // Another attribute type, another RDN count.
  assert.equal(compareDirectoryNames(caUtf8, name(rdn(O, ...utf8('Example CA')))), 'UNEQUAL');
  assert.equal(compareDirectoryNames(caUtf8, name(rdn(O, ...utf8('Org')), rdn(CN, ...utf8('Example CA')))), 'UNEQUAL');
  // A value that cannot be converted (a TeletexString outside ASCII) and one with a prohibited code point.
  const teletex = name(rdn(CN, 0x14, Buffer.from([0xe9])));
  assert.equal(compareDirectoryNames(teletex, caUtf8), 'INCOMPARABLE');
  const unassigned = name(rdn(CN, ...utf8('Example \u0221')));
  assert.equal(compareDirectoryNames(unassigned, caUtf8), 'INCOMPARABLE');
  // Identical DER is equal whatever its characters.
  assert.equal(compareDirectoryNames(unassigned, Buffer.from(unassigned)), 'EQUAL');
  // A later RDN proven unequal decides beside a prohibited value; beside a legacy value only with legacyUnequal.
  const twoProhibited = name(rdn(O, ...utf8('\u0221')), rdn(CN, ...utf8('A'))), twoOther = name(rdn(O, ...utf8('x')), rdn(CN, ...utf8('B')));
  assert.equal(compareDirectoryNames(twoProhibited, twoOther), 'UNEQUAL');
  const twoLegacy = name(rdn(O, 0x14, Buffer.from([0xe9])), rdn(CN, ...utf8('A')));
  assert.equal(compareDirectoryNames(twoLegacy, twoOther), 'INCOMPARABLE');
  assert.equal(compareDirectoryNames(twoLegacy, twoOther, {legacyUnequal: true}), 'UNEQUAL');
  assert.equal(compareDirectoryNames(twoLegacy, name(rdn(O, ...utf8('x')), rdn(CN, ...utf8('A'))), {legacyUnequal: true}), 'INCOMPARABLE');
});

// One RDN of several attributes, in DER order, with a length of any size.
const long = (tag, ...parts) => {
  const body = Buffer.concat(parts), size = [];
  for (let n = body.length; n > 0; n = Math.floor(n / 256)) size.unshift(n & 255);
  return Buffer.concat([Buffer.from(body.length < 128 ? [tag, body.length] : [tag, 128 | size.length, ...size]), body]);
};
const values = (...atvs) => long(0x30, long(0x31, ...atvs.map(([type, text]) => long(0x30, type, long(0x0c, Buffer.from(text, 'utf8'))))
  .sort(Buffer.compare)));
test('compareDirectoryNames: the attributes of one RDN match one to one within each type, whatever their order', () => {
  const P = '\ue000';
  const rows = [
    [[[CN, 'A'], [CN, 'b']], [[CN, 'a'], [CN, 'B']], 'EQUAL'],
    [[[CN, 'A'], [CN, 'b']], [[CN, 'a'], [CN, 'C']], 'UNEQUAL'],
    // Only a pairing through a prohibited value is left: the names cannot be compared.
    [[[CN, 'a'], [CN, `X${P}`]], [[CN, 'A'], [CN, `x${P}`]], 'INCOMPARABLE'],
    [[[CN, 'A'], [CN, `X${P}`]], [[CN, 'b'], [CN, 'c']], 'UNEQUAL'],
    [[[CN, 'A'], [CN, 'B'], [CN, 'c']], [[CN, 'a'], [CN, 'b'], [CN, 'C']], 'EQUAL'],
    // Values are matched within their own type only.
    [[[CN, 'a'], [O, 'b']], [[CN, 'b'], [O, 'a']], 'UNEQUAL'],
    [[[CN, 'A'], [CN, 'b'], [O, 'X']], [[CN, 'a'], [CN, 'B'], [O, 'x']], 'EQUAL'],
    // Two identical attributes are read and matched like any others; the group sizes must agree.
    [[[CN, 'a'], [CN, 'a']], [[CN, 'A'], [CN, 'a']], 'EQUAL'],
    [[[CN, 'a'], [CN, 'a']], [[CN, 'a'], [CN, 'b']], 'UNEQUAL'],
    [[[CN, 'a'], [CN, 'a']], [[CN, 'a']], 'UNEQUAL']
  ];
  for (const [x, y, outcome] of rows) {
    assert.equal(compareDirectoryNames(values(...x), values(...y)), outcome, JSON.stringify([x, y].map(r => r.map(([, v]) => v))));
    assert.equal(compareDirectoryNames(values(...y), values(...x)), outcome);
  }
  // An unchecked name with many values of one type against a single value: unequal.
  const many = Array.from({length: 1000}, (_, i) => [CN, `a${i}`]);
  assert.equal(compareDirectoryNames(values(...many), values([CN, 'a1'])), 'UNEQUAL');
  assert.equal(compareDirectoryNames(values([CN, 'a1']), values(...many)), 'UNEQUAL');
});

test('compareDirectoryNames: a BMPString or UniversalString of a wrong length cannot be compared, and identical bytes name the same issuer', () => {
  const ca = name(rdn(CN, ...utf8('Fixture DN CA')));
  for (const odd of [name(rdn(CN, 0x1e, Buffer.from('004100', 'hex'))), name(rdn(CN, 0x1c, Buffer.from('000000410000', 'hex')))]) {
    assert.equal(compareDirectoryNames(odd, ca), 'INCOMPARABLE');
    assert.equal(compareDirectoryNames(ca, odd), 'INCOMPARABLE');
  }
  // A TeletexString outside ASCII: not comparable as a name, but a CRL issuer field with the same bytes is that name.
  const teletex = name(rdn(CN, 0x14, Buffer.from('41e9', 'hex')));
  assert.equal(issuerNaming(teletex, Buffer.from(teletex)), 'EQUAL');
  assert.equal(compareDirectoryNames(teletex, Buffer.from(teletex)), 'INCOMPARABLE');
});

test('compareDirectoryNames: a pairing through a prohibited value is found by an augmenting path', () => {
  const rdnOf = (...atvs) => long(0x30, long(0x31, ...atvs.map(([tag, hex]) => long(0x30, CN, long(tag, Buffer.from(hex, 'hex')))).sort(Buffer.compare)));
  // In DER order P (U+E000, prohibited) comes first and takes A; only moving it to b frees A for "a  ".
  const pa = rdnOf([0x0c, 'ee8080'], [0x13, '612020']), ab = rdnOf([0x13, '41'], [0x13, '62']);
  assert.equal(compareDirectoryNames(pa, ab), 'INCOMPARABLE');
  assert.equal(compareDirectoryNames(ab, pa), 'INCOMPARABLE');
});

// The merge code keeps the statements beside a listing: reason shards and a base with its delta.
const NEIGHBOUR = {revocationTime: 5000, invalidityDate: null, timeBound: false};
const part = (more = {}) => ({recordSha256: 'a'.repeat(64), status: 'GOOD', targetEntries: [], thisUpdate: 100, nextUpdate: 9000,
  hasFutureRevocation: false, ...more});
const listing = {status: 'REVOKED', revocationTime: 50, reason: 1, invalidityDate: null, targetEntries: [{revocationTime: 50, reason: 1, invalidityDate: null, timeBound: false}]};
test('unionOfReasonParts keeps statements beside a listing from any part', () => {
  const policy = {compromiseMode: 'use-invalidity-date', crlDistributionPoint: 'https://status.example.test/x.crl'};
  for (const [first, second] of [[part(listing), part({nameFormNeighbours: [NEIGHBOUR]})], [part({...listing, nameFormNeighbours: [NEIGHBOUR]}), part()],
    [part({nameFormNeighbours: [NEIGHBOUR]}), part(listing)]]) {
    const {observation} = unionOfReasonParts(first, [second], policy, 6000);
    assert.equal(observation.nameFormNeighbour, true);
    assert.deepEqual(observation.nameFormNeighbours, [NEIGHBOUR]);
    assert.equal(observation.status, 'REVOKED');
  }
  const {observation} = unionOfReasonParts(part(listing), [part()], policy, 6000);
  assert.equal(observation.nameFormNeighbour, undefined);
  assert.equal(observation.nameFormNeighbours, undefined);
});

test('combineBaseAndDelta keeps statements beside a listing, and refuses them without one or beside a hold', () => {
  const crl = more => ({signerSha256: 'b'.repeat(64), toBeRevoked: [], revokedGroups: [], crlStream: null, reasonsMask: null, partitionDer: null,
    removedEntries: [], heldEntries: [], released: false, status: 'GOOD', recordSha256: 'c'.repeat(64), thisUpdate: 100, nextUpdate: 9000,
    hasFutureRevocation: false, ...more});
  const base = more => crl({baseCrlNumber: null, crlNumber: '01', ...more});
  const delta = more => crl({baseCrlNumber: '01', crlNumber: '02', thisUpdate: 200, ...more});
  for (const [b, d] of [[base({...listing, nameFormNeighbours: [NEIGHBOUR]}), delta()], [base(listing), delta({nameFormNeighbours: [NEIGHBOUR]})],
    [base({nameFormNeighbours: [NEIGHBOUR]}), delta(listing)]]) {
    const combined = combineBaseAndDelta(b, d);
    assert.equal(combined.status, 'REVOKED');
    assert.equal(combined.nameFormNeighbour, true);
    assert.deepEqual(combined.nameFormNeighbours, [NEIGHBOUR]);
  }
  const hold = {...listing, reason: 6};
  for (const [b, d] of [[base({nameFormNeighbours: [NEIGHBOUR]}), delta()], [base(), delta({nameFormNeighbours: [NEIGHBOUR]})],
    [base({...listing, nameFormNeighbours: [NEIGHBOUR]}), delta(hold)]])
    assert.throws(() => combineBaseAndDelta(b, d), error => error instanceof DerError && error.code === 'CRL_ISSUER_NAME_FORM_UNSUPPORTED');
  assert.equal(combineBaseAndDelta(base(listing), delta()).nameFormNeighbour, undefined);
});

test('the corpus generator refuses to overwrite a file that is not its own corpus', () => {
  const generator = fileURLToPath(new URL('../tools/name-preparation-corpus.mjs', import.meta.url));
  const dir = mkdtempSync(join(tmpdir(), 'name-preparation-'));
  try {
    for (const content of ['{"format":"seven-bit-decode-v1"}\n', 'not json\n']) {
      const file = join(dir, 'existing.json');
      writeFileSync(file, content);
      const run = spawnSync(process.execPath, [generator, file], {encoding: 'utf8'});
      assert.equal(run.status, 2, run.stderr);
      assert.match(run.stderr, /refused/);
      assert.equal(readFileSync(file, 'utf8'), content);
    }
  } finally {
    rmSync(dir, {recursive: true, force: true});
  }
});
