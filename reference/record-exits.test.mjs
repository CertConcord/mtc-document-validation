import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {statusRecordParts} from './status-record-signature.mjs';
import {children, content, one, raw} from './der.mjs';
import {recordFixtureBytes, recordExitResult} from './record-exits-run.mjs';

const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-record-exits.json', import.meta.url)));
const objects = corpus.objects;
const codes = {NONE: null, REVOKED: 'ARCHIVE_TSA_REVOKED'};
test('record exit corpus records exact bytes', () => {
  assert.equal(corpus.format, 'record-exits-v1');
  assert.equal(Object.hasOwn(corpus, 'exits'), false);
  const later = corpus.laterDocuments;
  const laterEntries = [later.records, later.certificates, later.baseRecords, ...Object.values(later.tsas), ...Object.values(later.documents)];
  for (const [source, entries] of [[corpus, Object.entries(objects)], [later, laterEntries.flatMap(group => Object.entries(group))]]) {
    for (const {base64, sha256} of source.blobs)
      assert.equal(createHash('sha256').update(Buffer.from(base64, 'base64')).digest('hex'), sha256);
    for (const [id, item] of entries) {
      const bytes = recordFixtureBytes(source, item);
      assert.equal(bytes.length, item.bytes, id);
      assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
    }
  }
});
for (const row of corpus.rows) {
  if (row.vector) {
    test(`record exit ${row.id}`, () => {
      const result = recordExitResult(corpus, row);
      if (row.vector === 'later' || row.vector === 'later-signed') {
        const expected = Object.fromEntries(['cades', 'jades', 'pades'].map(format => {
          const label = format === 'cades' && row.noncanonical ? 'REJECTED/DER_MALFORMED' : row.expected;
          return [format, row.unauthenticated === undefined ? label : {label, unauthenticated: row.unauthenticated}];
        }));
        if (row.expected === 'CODED') {
          for (const value of Object.values(result)) assert.match(value, /^(REJECTED|UNSUPPORTED|INDETERMINATE)\/[A-Z_]+$/);
        } else assert.deepEqual(result, expected);
      }
      else if (typeof result === 'string') assert.equal(result, row.expected);
      else assert.deepEqual(result, {status: 'UNREAD_RECORD', code: row.expected, decision: 'INDETERMINATE',
        at: null, signatures: [], signatureHashes: [], composites: []});
    });
    continue;
  }
  for (const entry of row.only ?? ['archive', 'signature', 'chain', 'ers']) for (const order of row.orders ?? (row.good ? ['alone', 'before', 'after', 'absent'] : ['alone', 'absent'])) {
    test(`record exit ${row.id} ${entry} ${order}`, () => {
      if (row.throws) {
        assert.throws(() => recordExitResult(corpus, row, entry, order), {code: row.expected});
        return;
      }
      const result = recordExitResult(corpus, row, entry, order);
      const expected = order === 'absent' ? null : Object.hasOwn(codes, row.expected) ? codes[row.expected] : row.expected;
      const code = expected === 'ARCHIVE_TSA_REVOKED' && entry === 'signature' ? 'SIGNATURE_TSA_REVOKED' :
        expected === 'ARCHIVE_TSA_COMPROMISED' && ['signature', 'chain'].includes(entry) ? entry === 'signature' ? 'SIGNATURE_TSA_COMPROMISED' : 'SIGNATURE_TSA_KEY_COMPROMISE' : expected;
      if (row.expected === 'CODED') {
        assert.equal(typeof result.code, 'string');
        assert.ok(['REJECTED', 'INDETERMINATE', 'UNSUPPORTED'].includes(result.decision));
        return;
      }
      assert.equal(result.code, code);
      const rejected = ['ARCHIVE_TSA_REVOKED', 'SIGNATURE_TSA_REVOKED', 'SIGNATURE_TSA_KEY_COMPROMISE'].includes(code);
      const compromised = code?.includes('COMPROMISE');
      const revoked = code?.endsWith('_REVOKED');
      const decision = rejected ? 'REJECTED' : code ? 'INDETERMINATE' : entry === 'ers' ? 'BOUND_CLAIMS' : null;
      const status = entry === 'ers' && rejected ? null : revoked ? 'REVOKED' : compromised ? 'COMPROMISED' :
        code ? 'UNREAD_RECORD' : 'NOT_REVOKED_IN_EVIDENCE';
      assert.equal(result.decision, decision);
      assert.equal(result.status, status);
      const minute = row.time ? (row.minute ?? 10) : null;
      const goodTime = order === 'before' || order === 'after';
      const hasTime = order !== 'absent' && (minute !== null || goodTime);
      // ERS reports the latest record time for bound claims and unread or unsupported records.
      const reportsTime = entry !== 'ers' || (!rejected && !compromised);
      const at = reportsTime && hasTime ? corpus.epoch + 60 * Math.max(minute ?? 0, goodTime ? 10 : 0) : null;
      assert.equal(result.at, at);
      if (row.composites) assert.deepEqual(result.composites, row.composites);
      if (order === 'alone' && row.time && ['rsa', 'p256', 'p384'].includes(row.family) &&
          !row.id.startsWith('review-') && row.expected !== 'DER_MALFORMED')
        {
          assert.ok(result.signatures.includes(row.kind.toLowerCase()), row.id + ' reports its profile signature');
          const der = recordFixtureBytes(corpus, objects[row.record]);
          const signature = content(statusRecordParts(row.kind, der).signature).subarray(1);
          assert.ok(result.signatureHashes.includes(createHash('sha256').update(signature).digest('hex')));
        }
      if (order === 'alone' && !row.time && /SIGNATURE_ALGORITHM_UNSUPPORTED/.test(expected ?? '')) {
        assert.deepEqual(result.signatures, []);
        assert.deepEqual(result.composites, []);
      }
    });
  }
}

test('later results report their signature evidence and document member ordering', () => {
  const rows = corpus.rows.filter(row => row.vector === 'later-signed' &&
    /proven-outside-in-time|unknown-algorithm-in-time|given-attribution-time|carried-attribution-time/.test(row.id));
  for (const row of rows) for (const observed of Object.values(recordExitResult(corpus, row, 'details'))) {
    assert.equal(observed.records.filter(record => ['crl', 'ocsp'].includes(record.role)).length, 0, row.id);
    assert.equal(observed.composites.filter(record => ['crl', 'ocsp'].includes(record.role)).length, 0, row.id);
    assert.equal(observed.result.reason, row.expected.split('/')[1]);
  }
  // CAdES SignedData.crls is a DER SET. Opposite input orders produce one canonical member order.
  const before = corpus.rows.find(row => row.id === 'later-held-before-revocation');
  const after = corpus.rows.find(row => row.id === 'later-held-after-revocation');
  const first = recordExitResult(corpus, before, 'details');
  const second = recordExitResult(corpus, after, 'details');
  assert.equal(first.cades.result.signedDataSha256, second.cades.result.signedDataSha256);
  // JAdES etsiU preserves the two input orders.
  assert.notEqual(first.jades.result.jwsSha256, second.jades.result.jwsSha256);
});

// File, function, exit count, and relevant decision-table rows.
const sourceExits = [
  ['archive-tsa-status.mjs', 'readings', 8, [17, 22, 24, 25]],
  ['archive-tsa-status.mjs', 'revocations', 42, [1, 2, 3, 4, 5, 7, 8, 12, 13, 20, 21, 26, 27]],
  ['archive-tsa-status.mjs', 'crlSilent', 0, [12, 13, 14, 15, 16]],
  ['crl-der.mjs', 'crlSignedBy', 8, [1, 7, 9, 13]],
  ['crl-der.mjs', 'slhDsaCrlVerified', 1, [24]],
  ['crl-der.mjs', 'limitedElsewhere', 2, [12, 13, 14, 15]],
  ['crl-der.mjs', 'unreadCrl', 8, [1, 3, 6, 7, 9, 10, 11, 28]],
  ['crl-der.mjs', 'crlMayNameTarget', 6, [11, 12, 13, 14, 15, 16, 28]],
  ['crl-der.mjs', 'crlContentFault', 3, [1, 3, 11, 12, 16]],
  ['ocsp-der.mjs', 'ocspSignedBy', 10, [2, 5, 8, 9, 17, 22, 23]],
  ['ocsp-der.mjs', 'slhDsaIssued', 2, [22, 23, 24]],
  ['ocsp-der.mjs', 'unreadOcsp', 9, [2, 4, 5, 6, 8, 9, 10, 12, 17, 27]],
  ['ocsp-der.mjs', 'basicOcspResponse', 1, [4, 9, 10]],
  ['ocsp-der.mjs', 'parseOcsp attribution', 0, [4, 5, 9, 10, 20, 23, 27]],
  ['ocsp-der.mjs', 'ocspAbout', 3, [4, 5, 12, 16, 27]],
  ['ocsp-der.mjs', 'ocspContentFault', 3, [2, 4, 12, 16]],
  ['ocsp-der.mjs', 'ocspCertificates', 3, [5, 19, 23, 27]],
  ['ocsp-der.mjs', 'carriedDelegates', 2, [5, 18, 19, 23, 27]],
  ['ocsp-der.mjs', 'responderStatusByCrl', 1, [20, 21]],
  ['cades-mtc.mjs', 'readLongTermValues', 32, [1, 2, 3, 4, 5, 9, 10, 13, 16, 17, 19, 28]],
  ['cades-mtc.mjs', 'namesCa', 3, [3, 4, 11, 17]],
  ['status-record-listing.mjs', 'bad', 0, []],
  ['status-record-listing.mjs', 'fieldsOf', 1, []],
  ['status-record-listing.mjs', 'algorithmOf', 1, []],
  ['status-record-listing.mjs', 'listOf', 1, []],
  ['status-record-listing.mjs', 'inner', 1, []],
  ['status-record-listing.mjs', 'flag', 1, []],
  ['status-record-listing.mjs', 'shortest', 1, []],
  ['status-record-listing.mjs', 'readThrough', 1, []],
  ['status-record-listing.mjs', 'valueOf', 0, []],
  ['status-record-listing.mjs', 'number', 1, []],
  ['status-record-listing.mjs', 'reasonOf', 1, []],
  ['status-record-listing.mjs', 'extensionsOf', 1, []],
  ['status-record-listing.mjs', 'statedIn', 0, []],
  ['status-record-listing.mjs', 'directoryName', 2, []],
  ['status-record-listing.mjs', 'certificateIssuer', 1, []],
  ['status-record-listing.mjs', 'range', 1, []],
  ['status-record-listing.mjs', 'certificatesOf', 4, []],
  ['status-record-listing.mjs', 'groupsOf', 2, []],
  ['status-record-listing.mjs', 'signedContent', 1, []],
  ['status-record-listing.mjs', 'crlStatements', 3, []],
  ['status-record-listing.mjs', 'ocspStatements', 2, []],
  ['status-record-listing.mjs', 'mayBeCompromise', 0, []],
  ['status-record-listing.mjs', 'isRead', 1, []],
  ['status-record-listing.mjs', 'holds', 2, []],
  ['status-record-listing.mjs', 'unequal', 0, []],
  ['status-record-listing.mjs', 'unequalTo', 2, []],
  ['status-record-listing.mjs', 'firstRdns', 1, []],
  ['status-record-listing.mjs', 'excludes', 3, []],
  ['status-record-listing.mjs', 'listed', 3, []],
  ['status-record-listing.mjs', 'crlListsCompromise', 2, []],
  ['status-record-listing.mjs', 'otherCertificate', 3, []],
  ['status-record-listing.mjs', 'ocspListsCompromise', 0, []],
  ['status-record-signature.mjs', 'bad', 0, [9, 10]],
  ['status-record-signature.mjs', 'identifier', 1, [3, 4]],
  ['status-record-signature.mjs', 'lastArc', 0, [1, 2, 3, 4]],
  ['status-record-signature.mjs', 'tlv', 1, [9, 10]],
  ['status-record-signature.mjs', 'algorithm', 14, [1, 2, 3, 4, 6, 22, 23]],
  ['status-record-signature.mjs', 'nullOrAbsent', 0, [1, 2, 3, 4]],
  ['status-record-signature.mjs', 'hashIdentifier', 2, [1, 2, 3, 4]],
  ['status-record-signature.mjs', 'pssParameters', 7, [1, 2, 3, 4]],
  ['status-record-signature.mjs', 'ecdsaOctets', 4, [9]],
  ['status-record-signature.mjs', 'statusRecordSigner', 19, [1, 2, 3, 4, 6, 7, 8, 9, 22, 23]],
  ['status-record-signature.mjs', 'indefiniteEnd', 1, [9, 10]],
  ['status-record-signature.mjs', 'envelopeHeader', 2, [9, 10]],
  ['status-record-signature.mjs', 'envelope', 2, [9, 10]],
  ['status-record-signature.mjs', 'stringOctets', 2, [9, 10]],
  ['status-record-signature.mjs', 'envelopeFields', 2, [9, 10]],
  ['status-record-signature.mjs', 'statusRecordParts', 8, [3, 4, 9, 10]]
];

const signatureFile = new URL('status-record-signature.mjs', import.meta.url);
const signatureSource = readFileSync(signatureFile, 'utf8');
const declarations = /^( *)(?:export )?(?:function (\w+)\(|const (\w+) = (?=[^\n]*=>))/gm;
const sourceText = text => text.replace(
  /"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\x60(?:\\.|[^\x60\\])*\x60|\/\*[\s\S]*?\*\/|\/\/[^\n]*/g,
  match => match.startsWith('/') ? match.replace(/[^\n]/g, ' ') : '""');

function exitCount(body) {
  const statements = [...body.matchAll(/\b(?:continue|return)\b|\.\s*filter\s*\(/g)].length;
  let catches = 0;
  for (const match of body.matchAll(/\bcatch(?:\s*\([^)]*\))?\s*\{/g)) {
    const start = match.index + match[0].length;
    let depth = 1, end = start;
    for (; end < body.length && depth; end++) {
      if (body[end] === '{') depth++;
      if (body[end] === '}') depth--;
    }
    assert.equal(depth, 0, 'catch body has a closing brace');
    if (!/(?:^|[;{}\n])\s*throw\b[^;{}\n]*;?\s*$/.test(body.slice(start, end - 1))) catches++;
  }
  return statements + catches;
}

test('count status record exits and check their decision-table entries', () => {
  const files = new Map([...new Set(sourceExits.map(([file]) => file))].map(file => [
    file, sourceText(file === 'status-record-signature.mjs' ? signatureSource : readFileSync(new URL(file, import.meta.url), 'utf8'))
  ]));
  const archive = files.get('archive-tsa-status.mjs');
  const afterReadings = archive.slice(archive.indexOf('const views = readings(a, issuer)'), archive.indexOf('return Object.assign(found'));
  assert.ok(afterReadings.length);
  const leaveCalls = afterReadings.split('\n').flatMap(line => [...line.matchAll(/\bleave\(/g)].map(match => line.slice(match.index)));
  assert.equal(leaveCalls.length, 14);
  for (const call of leaveCalls) assert.match(call, /^leave\((?:unread|unsupported), .+, record\);$/);

  const writes = afterReadings.match(/\b(?:unread|unsupported)\s*\[[^\]]*\]\s*(?:[?&|+*-]{0,2}=)(?!=)[^\n]*/g);
  assert.deepEqual(writes, [
    'unread[index] ??= view.issuer.timeFault;',
    'unread[index] ??= certificate(e.issuerDer).timeFault;',
    'unsupported[index] ??= "";'
  ]);
  assert.doesNotMatch(files.get('ocsp-der.mjs'), /^function ocspDataAbout\(/m);
  const signature = 'status-record-signature.mjs';
  assert.deepEqual([...files.get(signature).matchAll(declarations)].filter(m => !m[1]).map(m => m[2] ?? m[3]).sort(),
    sourceExits.filter(([file]) => file === signature).map(([, name]) => name).sort());
  const mismatches = [];
  for (const [file, name, number, rows] of sourceExits) {
    const source = files.get(file);
    const attribution = name === 'parseOcsp attribution';
    const start = attribution ? /^  if \(attributeOnly\) \{/m.exec(source) :
      [...source.matchAll(declarations)].find(match => (match[2] ?? match[3]) === name);
    assert.ok(start, file + ' ' + name + ' missing');
    const lines = source.slice(start.index).split('\n');
    // Expression arrows end on the first line containing their terminating semicolon.
    const close = start[3] ? '\\}\\)*;?\\s*$' : '\\}(?:;)?\\s*$';
    const end = start[3] && !lines[0].trimEnd().endsWith('{') ?
      lines.findIndex(line => line.trimEnd().endsWith(';')) :
      lines.findIndex((line, index) => index && new RegExp('^' + (attribution ? '  ' : start[1]) + close).test(line));
    assert.ok(end >= 0, file + ' ' + name + ' has no closing line');
    const actual = exitCount(lines.slice(0, end + 1).join('\n'));
    if (actual !== number) mismatches.push([file, name, actual, number]);
    for (const row of rows) assert.ok(corpus.table.some(entry => entry.number === row), name + ' names unknown row ' + row);
  }
  assert.deepEqual(mismatches, []);
  assert.match(corpus.table.find(row => row.number === 26).unreached, /readable CA/);
  for (const row of corpus.table.filter(row => row.number !== 26))
    assert.ok(corpus.rows.some(input => input.number === row.number), 'table row ' + row.number + ' has no input');
});

function header(tag, length) {
  const octets = [];
  for (let n = length; n > 0; n = Math.floor(n / 256)) octets.unshift(n & 255);
  return Buffer.from(length < 128 ? [tag, length] : [tag, 0x80 | octets.length, ...octets]);
}

function deepString(tag, leaf, depth) {
  const headers = [];
  let size = leaf.length, closings = 0;
  for (let level = 0; level < depth; level++) {
    const indefinite = level % 2 === 0;
    const layer = indefinite ? Buffer.from([tag, 0x80]) : header(tag, size);
    headers.push(layer);
    size += layer.length + (indefinite ? 2 : 0);
    if (indefinite) closings++;
  }
  return Buffer.concat([...headers.reverse(), leaf, Buffer.alloc(2 * closings)], size);
}

test('100000 levels of constructed strings have bounded work and a defined result', async () => {
  let source = signatureSource.replace(/from '(\.\/[^']+)'/g, (_, path) => 'from ' + JSON.stringify(new URL(path, signatureFile).href));
  for (const line of ['function envelopeHeader(bytes, start, limit) {', 'while (frames.length) {', 'for (let depth = 1; ;) {']) {
    assert.ok(source.includes(line));
    source = source.replace(line, line + '\nsteps++;');
  }
  source += '\nexport let steps = 0; export function reset() { steps = 0; }';
  const counted = await import('data:text/javascript;base64,' + Buffer.from(source).toString('base64'));
  const read = id => {
    const row = corpus.rows.find(row => row.id === id);
    return recordFixtureBytes(corpus, objects[row.record]);
  };
  const crl = read('control-p256-crl-ca-profile-listed');
  const ocsp = read('control-p256-ocsp-ca-profile-listed');
  const [signed, algorithm, bits] = children(one(crl, 0x30)).map(raw);
  const [status, wrapper] = children(one(ocsp, 0x30));
  const [type, octets] = children(children(wrapper)[0]).map(raw);
  const tlv = (tag, ...parts) => Buffer.concat([header(tag, parts.reduce((total, part) => total + part.length, 0)), ...parts]);
  for (const [kind, leaf, tag, wrap, original] of [
    ['CRL', bits, 0x23, value => tlv(0x30, signed, algorithm, value), crl],
    ['OCSP', octets, 0x24, value => tlv(0x30, raw(status), tlv(0xa0, tlv(0x30, type, value))), ocsp]
  ]) {
    const clean = statusRecordParts(kind, original);
    for (const depth of [50_000, 100_000]) {
      counted.reset();
      const result = counted.statusRecordParts(kind, wrap(deepString(tag, leaf, depth)));
      assert.ok(result?.malformed, kind);
      assert.deepEqual(content(result.signature), content(clean.signature), kind);
      assert.deepEqual(result.content, clean.content, kind);
      assert.ok(counted.steps >= depth && counted.steps <= 6 * depth + 100, kind + ' header and traversal steps');
    }
    assert.equal(statusRecordParts(kind, wrap(deepString(tag, Buffer.from([0x05, 0]), 100_000))), null);
  }
});

test('indefinite signed content has a minimal inspection envelope', () => {
  for (const row of corpus.rows.filter(row => !row.vector && row.number === 'review-o')) {
    const der = recordFixtureBytes(corpus, objects[row.record]);
    const parts = statusRecordParts(row.kind, der);
    const body = row.kind === 'CRL' ? parts.content :
      content(children(children(children(one(parts.content, 0x30))[1])[0])[1]);
    const [statement] = children(one(body, 0x30));
    const value = content(parts.signed);
    assert.deepEqual(raw(statement), Buffer.concat([header(0x30, value.length), value]), row.id);
  }
});
