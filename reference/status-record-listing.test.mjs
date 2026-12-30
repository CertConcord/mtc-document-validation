import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {Session} from 'node:inspector/promises';
import {archiveTsaStatus} from './archive-tsa-status.mjs';
import {DerError, content, one} from './der.mjs';
import {crlListsCompromise, crlStatements, ocspListsCompromise, ocspStatements} from './status-record-listing.mjs';

const hex = value => Buffer.from(value, 'hex');
const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts), size = [];
  for (let n = body.length; n > 0; n = Math.floor(n / 256)) size.unshift(n & 255);
  const header = body.length < 128 ? [tag, body.length] : [tag, 0x80 | size.length, ...size];
  return Buffer.concat([Buffer.from(header), body]);
};
const seq = (...parts) => tlv(0x30, ...parts);
const octets = (...parts) => tlv(0x04, ...parts);
const oid = value => tlv(0x06, hex(value));
const int = value => tlv(0x02, Buffer.from([value]));
const enumerated = value => tlv(0x0a, Buffer.from([value]));
const bool = value => tlv(0x01, Buffer.from([value]));
const nil = hex('0500');
const extra = hex('8e00');
const broken = hex('04ff');
const time = tlv(0x18, Buffer.from('20261229010000Z'));
const utc = tlv(0x17, Buffer.from('261229010000Z'));
const algorithm = seq(oid('608648016503040201'));
const hashAlgorithm = (hash, parameters = []) => seq(oid({sha1: '2b0e03021a', sha256: '608648016503040201',
  other: '2a03'}[hash]), ...parameters);
const digest = (hash, ...parts) => createHash(hash).update(Buffer.concat(parts)).digest();
const rdn = (value, tag = 0x0c) => {
  const text = tag === 0x1e ? Buffer.from([0, value.charCodeAt(0)]) :
    tag === 0x1c ? Buffer.from([0, 0, 0, value.charCodeAt(0)]) : Buffer.from(value);
  return tlv(0x31, seq(oid('550403'), tlv(tag, text)));
};
const name = (value, tag) => seq(rdn(value, tag));
const dn = value => tlv(0xa4, value);
const generalNames = (...names) => seq(...names);
const A = name('A'), B = name('B'), AB = seq(rdn('A'), rdn('B'));
const issuer = {subject: A, publicKeyBits: Buffer.from('synthetic issuer key')};
const target = {serial: '07', issuer: A, subject: AB, extensions: new Map()};
const extension = (id, value, critical) => seq(oid(id), ...(critical === undefined ? [] : [bool(critical)]), octets(value));
const reasonExt = (reason, critical) => extension('551d15', enumerated(reason), critical);
const invalidityDate = extension('551d18', nil);
const certIssuer = (...names) => extension('551d1d', generalNames(...names));
const scopeExt = (attribute, ...parts) => extension(attribute ? '551d3f' : '551d1c', seq(...parts));
const groupExt = (revoked, ...items) => extension(revoked ? '551d3b' : '551d3a', seq(...items));
const entry = (serial = int(7), extensions = [reasonExt(4)], when = time) =>
  seq(serial, when, ...(extensions.length ? [seq(...extensions)] : []));
const crl = ({entries = [entry()], extensions = [], issuerName = A} = {}) =>
  seq(algorithm, issuerName, time, ...(entries ? [seq(...entries)] : []),
    ...(extensions.length ? [tlv(0xa0, seq(...extensions))] : []));
const bound = (tag, n) => tlv(tag, Buffer.from([n]));
const pending = (choice, fields = []) => seq(...fields, time, choice);
const revokedGroup = (member, fields = []) => seq(...fields, tlv(0xa3, member));
const interval = (...ends) => tlv(0xa1, ...ends);
const info = reason => tlv(0xa1, enumerated(reason));
const certId = ({hash = 'sha256', parameters, serial = int(7), nameHash, keyHash} = {}) =>
  seq(hashAlgorithm(hash, parameters), octets(nameHash ?? digest(hash === 'other' ? 'sha256' : hash, issuer.subject)),
    octets(keyHash ?? digest(hash === 'other' ? 'sha256' : hash, issuer.publicKeyBits)), serial);
const revokedInfo = (reason = 4, when = time) => tlv(0xa1, when, tlv(0xa0, enumerated(reason)));
const single = ({id = certId(), status = revokedInfo(), extensions = [], next, thisUpdate = time} = {}) =>
  seq(id, status, thisUpdate, ...(next ? [tlv(0xa0, next)] : []),
    ...(extensions.length ? [tlv(0xa1, seq(...extensions))] : []));
const response = (singles = [single()]) => seq(tlv(0xa1, A), time, seq(...singles));
// The listing reader uses the signed content only.
const record = (kind, signed) => {
  const body = seq(signed, algorithm, hex('03020000'));
  return kind === 'CRL' ? body : seq(enumerated(0), tlv(0xa0, seq(oid('2b0601050507300101'), octets(body))));
};
const read = (kind, signed) => (kind === 'CRL' ? crlStatements : ocspStatements)(one(signed, 0x30));
const lists = (kind, signed, candidate = target) => kind === 'CRL'
  ? crlListsCompromise(record(kind, signed), candidate)
  : ocspListsCompromise(record(kind, signed), candidate, issuer);
function malformed(kind, signed) {
  assert.throws(() => read(kind, signed), DerError);
  assert.equal(lists(kind, signed), true);
}
function exact(kind, signed, value, candidate = target) {
  assert.doesNotThrow(() => read(kind, signed));
  assert.equal(lists(kind, signed, candidate), value);
}

const ordinaryEntry = entry();
const ordinaryResponse = single();
const TO = certificates => crl({entries: [], extensions: [groupExt(false, pending(certificates))]});
const RG = member => crl({entries: [], extensions: [groupExt(true, revokedGroup(member))]});
const CRLExt = value => crl({extensions: [value]});
const RESP = value => response([value]);
const entryFields = [['serial', int(7)], ['time', time], ['extensions', seq(reasonExt(4)), true]];
const idFields = [['algorithm', algorithm], ['name hash', octets(digest('sha256', A))],
  ['key hash', octets(digest('sha256', issuer.publicKeyBits))], ['serial', int(7)]];
const singleFields = [['CertID', certId()], ['status', revokedInfo()], ['thisUpdate', time],
  ['nextUpdate', tlv(0xa0, time), true], ['extensions', tlv(0xa1, seq(reasonExt(4))), true]];
const extensionFields = [['identifier', oid('551d15')], ['critical', bool(0), true], ['value', octets(enumerated(4))]];
const generalNameFields = [['directoryName', dn(A)]];
const extensionList = (tag, ...fields) => tlv(tag, seq(...fields));
const POINT = tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from('http://example.test'))));
const forms = [
  ['CRL', 'CRL signed content', fields => seq(...fields), [['version', int(1), true], ['algorithm', algorithm], ['issuer', A],
    ['thisUpdate', utc], ['nextUpdate', time, true], ['entries', seq(ordinaryEntry), true],
    ['extensions', extensionList(0xa0, extension('551d14', int(1))), true]]],
  ['CRL', 'entry', fields => crl({entries: [seq(...fields)]}), entryFields],
  ['CRL', 'extension', fields => CRLExt(seq(...fields)), extensionFields],
  ['CRL', 'CRL extensions wrapper', fields => seq(algorithm, A, time, tlv(0xa0, ...fields)), [['list', seq(reasonExt(4))]]],
  ...[['user', 0x81], ['CA', 0x82], ['attribute', 0x85]].map(([kind, tag]) =>
    ['CRL', `issuing distribution point of ${kind} certificates`, fields => CRLExt(scopeExt(false, ...fields)), [['point', POINT, true],
      ['kind', bound(tag, 0xff), true], ['reasons', tlv(0x83, hex('0640')), true], ['indirect', bound(0x84, 0xff), true]].sort((a, b) => (a[1][0] & 31) - (b[1][0] & 31))]),
  ['CRL', 'attribute issuing distribution point', fields => CRLExt(scopeExt(true, ...fields)), [['point', POINT, true],
    ['reasons', tlv(0x81, hex('0640')), true], ['indirect', bound(0x82, 0xff), true], ['user attributes', bound(0x83, 0), true],
    ['attribute authorities', bound(0x84, 0), true], ['authority keys', bound(0x85, 0), true]]],
  ['CRL', 'toBeRevoked group', fields => CRLExt(groupExt(false, seq(...fields))), [
    ['issuer', tlv(0xa0, dn(A)), true], ['reason info', info(4), true], ['time', time], ['members', tlv(0xa0, int(7))]]],
  ['CRL', 'revokedGroups group', fields => CRLExt(groupExt(true, seq(...fields))), [
    ['issuer', tlv(0xa0, dn(A)), true], ['reason info', info(4), true], ['date', tlv(0x82, Buffer.from('20261229010000Z')), true],
    ['members', tlv(0xa3, seq(bound(0x80, 6), bound(0x81, 8)))]]],
  ['CRL', 'group reason info', fields => CRLExt(groupExt(false, pending(tlv(0xa0, int(7)), [tlv(0xa1, ...fields)]))),
    [['reason', enumerated(4)], ['instruction', oid('2a03'), true]]],
  ['CRL', 'toBeRevoked range', fields => TO(interval(...fields)), [['start', bound(0x80, 6)], ['end', bound(0x81, 8)]]],
  ['CRL', 'revokedGroups range', fields => RG(seq(...fields)), [
    ['start', bound(0x80, 6), true], ['end', bound(0x81, 8), true], ['modulus', int(2), true]]],
  ['CRL', 'revokedGroups member', fields => CRLExt(groupExt(true, seq(tlv(0xa3, ...fields)))),
    [['range', seq(bound(0x80, 6), bound(0x81, 8))]]],
  ['CRL', 'directoryName wrapper', fields => crl({entries: [entry(int(7), [certIssuer(tlv(0xa4, ...fields))])]}),
    [['name', A]]],
  ['CRL', 'toBeRevoked subtree wrapper', fields => TO(tlv(0xa2, ...fields)), generalNameFields],
  ['CRL', 'algorithm identifier', fields => seq(seq(...fields), A, time, seq(entry())),
    [['identifier', oid('608648016503040201')], ['parameters', nil, true]]],
  ['OCSP', 'ResponseData', fields => seq(...fields), [
    ['version', tlv(0xa0, int(0)), true], ['responder', tlv(0xa1, A)], ['producedAt', time], ['responses', seq(ordinaryResponse)],
    ['extensions', extensionList(0xa1, extension('2a03', nil)), true]]],
  ['OCSP', 'single response', fields => RESP(seq(...fields)), singleFields],
  ['OCSP', 'CertID', fields => RESP(single({id: seq(...fields)})), idFields],
  ['OCSP', 'CertID algorithm identifier', fields => RESP(single({id: seq(seq(...fields), ...idFields.slice(1).map(x => x[1]))})),
    [['identifier', oid('608648016503040201')], ['parameters', nil, true]]],
  ['OCSP', 'RevokedInfo', fields => RESP(single({status: tlv(0xa1, ...fields)})),
    [['revocationTime', time], ['reason', tlv(0xa0, enumerated(4)), true]]],
  ['OCSP', 'SingleResponse extensions wrapper', fields => RESP(seq(certId(), revokedInfo(), time, tlv(0xa1, ...fields))),
    [['list', seq(reasonExt(4))]]],
  ['OCSP', 'nextUpdate wrapper', fields => RESP(seq(certId(), revokedInfo(), time, tlv(0xa0, ...fields))), [['time', time]]],
  ['OCSP', 'reason wrapper', fields => RESP(single({status: tlv(0xa1, time, tlv(0xa0, ...fields))})),
    [['reason', enumerated(4)]]],
  ['OCSP', 'version wrapper', fields => seq(tlv(0xa0, ...fields), tlv(0xa1, A), time, seq(single())), [['version', int(0)]]],
  ['OCSP', 'responder name wrapper', fields => seq(tlv(0xa1, ...fields), time, seq(single())), [['name', A]]],
  ['OCSP', 'responder key wrapper', fields => seq(tlv(0xa2, ...fields), time, seq(single())), [['key', octets(Buffer.alloc(20))]]]
];
function replace(bytes, tag) {
  return tlv(tag, content(one(bytes, bytes[0])));
}
for (const [kind, form, build, fields] of forms) {
  const values = fields.map(([, value]) => value);
  const label = kind + ' ' + form;
  test(label + ' exact fields', () => assert.doesNotThrow(() => read(kind, build(values))));
  for (const [i, [field, value, optional]] of fields.entries()) {
    const prefix = label + ' ' + field;
    // A lone time after the CRL issuer occupies thisUpdate. Omit both times
    // when testing whether thisUpdate is required.
    const without = values.filter((_, j) => i !== j &&
      !(form === 'CRL signed content' && field === 'thisUpdate' && fields[j][0] === 'nextUpdate'));
    test(prefix + ' omitted', () => optional ? assert.doesNotThrow(() => read(kind, build(without))) : malformed(kind, build(without)));
    // AlgorithmIdentifier parameters may have any tag, so retagging them keeps the form.
    const wrongTag = value[0] & 0x20 ? 0xae : 0x8e;
    const wrong = values.toSpliced(i, 1, replace(value, wrongTag));
    test(prefix + ' wrong tag', () => form.endsWith('algorithm identifier') && field === 'parameters'
      ? assert.doesNotThrow(() => read(kind, build(wrong))) : malformed(kind, build(wrong)));
    const duplicated = values.toSpliced(i, 0, value);
    test(prefix + ' repeated', () => malformed(kind, build(duplicated)));
    // Swapping two fields with the same tag can leave the form unchanged.
    const j = values.findIndex(other => other[0] !== value[0]);
    if (j >= 0) {
      const swapped = values.slice();
      [swapped[i], swapped[j]] = [swapped[j], swapped[i]];
      test(prefix + ' out of order', () => malformed(kind, build(swapped)));
    }
  }
  test(label + ' extra field', () => malformed(kind, build([...values, extra])));
  test(label + ' octets left', () => malformed(kind, build([...values, broken])));
}

const malformedInputs = [
  ['CRL', 'empty extensions', seq(algorithm, A, time, tlv(0xa0, seq()))],
  ['CRL', 'empty certificateIssuer GeneralNames', crl({entries: [entry(int(7), [certIssuer()])]})],
  ['CRL', 'empty announced groups', CRLExt(groupExt(false))],
  ['CRL', 'empty revoked groups', CRLExt(groupExt(true))],
  ['CRL', 'empty announced serials', TO(tlv(0xa0))],
  ['CRL', 'empty revoked group member list', CRLExt(groupExt(true, seq(tlv(0xa3))))],
  ['CRL', 'empty group issuer', CRLExt(groupExt(false, pending(tlv(0xa0, int(7)), [tlv(0xa0)])))],
  ['CRL', 'two group issuer names', CRLExt(groupExt(false, pending(tlv(0xa0, int(7)), [tlv(0xa0, dn(A), dn(B))])))],
  ['CRL', 'entry issuer with an invalid GeneralName tag', crl({entries: [entry(int(7), [certIssuer(nil)])]})],
  ['CRL', 'entry issuer with an unassigned GeneralName tag', crl({entries: [entry(int(7), [certIssuer(extra)])]})],
  ['CRL', 'revoked subtree with an invalid GeneralName tag', RG(nil)],
  ['CRL', 'revoked subtree with an unassigned GeneralName tag', RG(extra)],
  ['CRL', 'announced subtree with an unassigned GeneralName tag', TO(tlv(0xa2, extra))],
  ['CRL', 'unknown announced membership tag', TO(tlv(0x8e, dn(A)))],
  ['CRL', 'unknown constructed announced membership tag', TO(tlv(0xae, dn(A)))],
  ['CRL', 'unknown revoked membership tag', CRLExt(groupExt(true, seq(tlv(0x8e, seq()))))],
  ['CRL', 'announced range in reverse order', TO(interval(bound(0x80, 8), bound(0x81, 6)))],
  ['CRL', 'revoked range in reverse order', RG(seq(bound(0x80, 8), bound(0x81, 6)))],
  ['CRL', 'duplicate extension identifier', crl({entries: [entry(int(7), [reasonExt(4), reasonExt(4)])]})],
  ['CRL', 'reasonCode with another tag', crl({entries: [entry(int(7), [extension('551d15', int(4))])]})],
  ['CRL', 'reasonCode with octets left', crl({entries: [entry(int(7), [extension('551d15', Buffer.concat([enumerated(4), nil]))])]})],
  ['CRL', 'empty extension identifier', CRLExt(seq(oid(''), octets(nil)))],
  ['CRL', 'truncated extension identifier', CRLExt(seq(oid('5581'), octets(nil)))],
  ['CRL', 'redundant extension identifier octet', CRLExt(seq(oid('558001'), octets(nil)))],
  ['CRL', 'invalid critical BOOLEAN', CRLExt(extension('551d14', nil, 1))],
  ['CRL', 'empty critical BOOLEAN', CRLExt(seq(oid('551d14'), tlv(0x01), octets(nil)))],
  ['CRL', 'long critical BOOLEAN', CRLExt(seq(oid('551d14'), tlv(0x01, hex('0000')), octets(nil)))],
  ['CRL', 'invalid issuingDistributionPoint BOOLEAN', CRLExt(scopeExt(false, bound(0x85, 1)))],
  ['CRL', 'invalid aAissuingDistributionPoint BOOLEAN', CRLExt(scopeExt(true, bound(0x85, 1)))],
  ['CRL', 'empty algorithm identifier', seq(seq(), A, time, seq(entry()))],
  ['CRL', 'algorithm parameters repeated', seq(seq(oid('2a03'), nil, nil), A, time, seq(entry()))],
  ['OCSP', 'other responder wrapper around a key', seq(tlv(0xae, octets(Buffer.alloc(20))), time, seq(single()))],
  ['OCSP', 'unknown status tag with empty contents', RESP(single({status: extra}))],
  ['OCSP', 'good with contents', RESP(single({status: tlv(0x80, nil)}))],
  ['OCSP', 'unknown with contents', RESP(single({status: tlv(0x82, nil)}))],
  ['OCSP', 'single extensions repeated', RESP(single({extensions: [reasonExt(4), reasonExt(4)]}))],
  ['OCSP', 'single reasonCode with another tag', RESP(single({extensions: [extension('551d15', int(4))]}))],
  ['OCSP', 'empty response extensions', seq(tlv(0xa1, A), time, seq(single()), tlv(0xa1, seq()))],
  ['OCSP', 'reason with octets left', RESP(single({status: tlv(0xa1, time, tlv(0xa0, enumerated(4), broken))}))]
];
for (const [label, data] of [['empty', ''], ['negative', 'ff'], ['redundant octet', '0007']]) {
  const number = tag => tlv(tag, hex(data));
  malformedInputs.push(
    ['CRL', label + ' entry serial', crl({entries: [entry(number(0x02))]})],
    ['CRL', label + ' announced serial', TO(tlv(0xa0, number(0x02)))],
    ['CRL', label + ' announced range start', TO(interval(number(0x80), bound(0x81, 8)))],
    ['CRL', label + ' announced range end', TO(interval(bound(0x80, 6), number(0x81)))],
    ['CRL', label + ' revoked range start', RG(seq(number(0x80), bound(0x81, 8)))],
    ['CRL', label + ' revoked range end', RG(seq(bound(0x80, 6), number(0x81)))],
    ['CRL', label + ' revoked range modulus', RG(seq(number(0x02)))],
    ['OCSP', label + ' CertID serial', RESP(single({id: certId({serial: number(0x02)})}))]);
}
for (const [kind, label, signed] of malformedInputs) test(kind + ' rejects ' + label, () => malformed(kind, signed));

const normalCases = [];
function both(label, extensions, expected, status = revokedInfo(4)) {
  normalCases.push(['CRL', label, crl({entries: [entry(int(7), extensions)]}), expected],
    ['OCSP', label, RESP(single({status, extensions})), expected]);
}
both('default extension critical false is written out', [reasonExt(4, 0)], false);
both('unknown critical extension value is opaque', [reasonExt(4), extension('2a03', broken, 0xff)], false);
both('unreadable invalidityDate beside superseded', [reasonExt(4), invalidityDate], true);
both('hold with unreadable invalidityDate', [reasonExt(6), invalidityDate], false, revokedInfo(6));
both('unreadable reason', [extension('551d15', tlv(0x0a, hex('ff')))], true, tlv(0xa1, time));
for (const code of [0, 1, 2, 3, 4, 5, 6, 8, 9, 10]) {
  both('reason ' + code, [reasonExt(code)], [1, 2, 10].includes(code), revokedInfo(code));
  both('dated reason ' + code, [reasonExt(code), invalidityDate], code !== 6, revokedInfo(code));
}
normalCases.push(
  ['CRL', 'unreadable time keeps form', crl({entries: [entry(int(7), [reasonExt(4)], tlv(0x17, hex('ff')))]}), false],
  ['OCSP', 'unreadable time keeps form', RESP(single({thisUpdate: tlv(0x18, hex('ff'))})), false],
  ['CRL', 'no reason', crl({entries: [entry(int(7), [])]}), true],
  ['OCSP', 'no reason', RESP(single({status: tlv(0xa1, time)})), true],
  ['CRL', 'different serial', crl({entries: [entry(int(8), [reasonExt(1)])]}), false],
  ['CRL', 'zero serial', crl({entries: [entry(int(0), [reasonExt(1)])]}), false],
  ['OCSP', 'different serial', RESP(single({id: certId({serial: int(8)}), status: revokedInfo(1)})), false],
  ['OCSP', 'good status', RESP(single({status: tlv(0x80)})), false],
  ['OCSP', 'unknown status', RESP(single({status: tlv(0x82)})), false],
  ['OCSP', 'compromise reason first', RESP(single({status: revokedInfo(1), extensions: [reasonExt(4)]})), true],
  ['OCSP', 'compromise reason second', RESP(single({status: revokedInfo(4), extensions: [reasonExt(1)]})), true],
  ['CRL', 'issuer inherited from matching entry', crl({issuerName: B, entries: [
    entry(int(8), [certIssuer(dn(A))]), entry(int(7), [reasonExt(1)])]}), true],
  ['CRL', 'issuer inherited from other entry', crl({entries: [
    entry(int(8), [certIssuer(dn(B))]), entry(int(7), [reasonExt(1)])]}), false],
  ['CRL', 'issuer inherited from an entry with two GeneralNames', crl({issuerName: B, entries: [
    entry(int(8), [certIssuer(dn(B), dn(B))]), entry(int(7), [reasonExt(1)])]}), true],
  ['CRL', 'readable directoryName entry issuer differs', crl({entries: [entry(int(7), [reasonExt(1), certIssuer(dn(B))])]}), false],
  ['CRL', 'two GeneralNames do not identify another issuer', crl({entries: [entry(int(7), [reasonExt(1), certIssuer(dn(B), dn(B))])]}), true],
  ['CRL', 'generalName of another kind does not identify another issuer', crl({entries: [
    entry(int(7), [reasonExt(1), certIssuer(tlv(0x86, Buffer.from('http://example.test')))])]}), true],
  ['CRL', 'subtree shorter than subject', TO(tlv(0xa2, dn(A))), true],
  ['CRL', 'subtree equal to subject', TO(tlv(0xa2, dn(AB))), true],
  ['CRL', 'subtree longer than subject', TO(tlv(0xa2, dn(seq(rdn('A'), rdn('B'), rdn('C'))))), false],
  ['CRL', 'different subtree', TO(tlv(0xa2, dn(B))), false],
  ['CRL', 'empty subtree', TO(tlv(0xa2, dn(seq()))), true],
  ['CRL', 'subtree of another kind', TO(tlv(0xa2, tlv(0x86, Buffer.from('http://example.test')))), true],
  ['CRL', 'subtree not comparable', TO(tlv(0xa2, dn(name('B', 0x12)))), true],
  ['CRL', 'revokedGroups subtree equal', RG(dn(AB)), true],
  ['CRL', 'revokedGroups subtree different', RG(dn(B)), false],
  ['CRL', 'revokedGroups open start holds', RG(seq(bound(0x81, 7))), true],
  ['CRL', 'revokedGroups open end holds', RG(seq(bound(0x80, 7))), true],
  ['CRL', 'revokedGroups number below start', RG(seq(bound(0x80, 8))), false],
  ['CRL', 'revokedGroups number above end', RG(seq(bound(0x81, 6))), false],
  ['CRL', 'revokedGroups modulus leaves a number inside limits', RG(seq(bound(0x80, 6), bound(0x81, 8), int(2))), true],
  ['CRL', 'revokedGroups modulus leaves a number outside limits', RG(seq(bound(0x80, 8), int(2))), false],
  ['CRL', 'announced range start inclusive', TO(interval(bound(0x80, 7), bound(0x81, 8))), true],
  ['CRL', 'announced range end inclusive', TO(interval(bound(0x80, 6), bound(0x81, 7))), true],
  ['CRL', 'announced range excludes above', TO(interval(bound(0x80, 6), bound(0x81, 6))), false],
  ['CRL', 'announced range excludes below', TO(interval(bound(0x80, 8), bound(0x81, 9))), false],
  ['CRL', 'announced serial list contains target', TO(tlv(0xa0, int(8), int(7))), true],
  ['CRL', 'announced serial list excludes target', TO(tlv(0xa0, int(8))), false],
  ['CRL', 'announced group issuer differs', CRLExt(groupExt(false, pending(tlv(0xa0, int(7)), [tlv(0xa0, dn(B))]))), false],
  ['CRL', 'announced group issuer is not a directoryName',
    CRLExt(groupExt(false, pending(tlv(0xa0, int(7)), [tlv(0xa0, tlv(0x86, Buffer.from('http://example.test')))]))), true]
);

for (const [label, tag] of [['UTF8String', 0x0c], ['PrintableString', 0x13], ['TeletexString', 0x14], ['IA5String', 0x16],
  ['UniversalString', 0x1c], ['BMPString', 0x1e], ['unknown string', 0x12], ['empty name', null]]) {
  const other = tag === null ? seq() : name('B', tag);
  const same = tag === null ? seq() : name('A', tag);
  const readName = tag !== null && tag !== 0x12;
  normalCases.push(['CRL', label + ' record issuer differs', crl({issuerName: other, entries: [entry(int(7), [reasonExt(1)])]}), !readName],
    ['CRL', label + ' target issuer differs', crl({entries: [entry(int(7), [reasonExt(1)])]}), !readName, {...target, issuer: other}],
    ['CRL', label + ' record issuer matches', crl({issuerName: same, entries: [entry(int(7), [reasonExt(1)])]}), true],
    ['CRL', label + ' target issuer matches', crl({entries: [entry(int(7), [reasonExt(1)])]}), true, {...target, issuer: same}]);
}
const withCompromise = [entry(int(7), [reasonExt(1)])];
for (const [label, other] of [
  ['mixed attribute types', seq(tlv(0x31, ...[seq(oid('550403'), tlv(0x12, Buffer.from('2'))),
    seq(oid('55040a'), tlv(0x0c, Buffer.from('A')))].sort(Buffer.compare)))],
  ['mixed RDN types', seq(rdn('A'), rdn('2', 0x12))],
  ['empty RDN', seq(tlv(0x31))],
  ['attribute with an extra field', seq(tlv(0x31, seq(oid('550403'), tlv(0x0c, Buffer.from('B')), nil)))]
]) {
  normalCases.push(['CRL', label + ' in record issuer', crl({issuerName: other, entries: withCompromise}), true],
    ['CRL', label + ' in target issuer', crl({entries: withCompromise}), true, {...target, issuer: other}]);
}

const incomparable = seq(tlv(0x31, seq(oid('550403'), tlv(0x14, hex('e9')))));
normalCases.push(['CRL', 'uncomparable TeletexString in record issuer', crl({issuerName: incomparable, entries: withCompromise}), true],
  ['CRL', 'uncomparable TeletexString in target issuer', crl({entries: withCompromise}), true, {...target, issuer: incomparable}]);
for (const hash of ['sha1', 'sha256', 'other']) for (const [parameterName, parameters] of [
  ['absent', undefined], ['NULL', [nil]], ['other empty', [octets()]], ['other', [int(0)]]
]) {
  const digestLength = hash === 'sha1' ? 20 : 32;
  const hashRead = hash !== 'other' && (parameterName === 'absent' || parameterName === 'NULL');
  for (const [match, nameHash, keyHash] of [
    ['both match', undefined, undefined], ['name differs', Buffer.alloc(digestLength), undefined],
    ['key differs', undefined, Buffer.alloc(digestLength)], ['short name', Buffer.alloc(digestLength - 1), undefined],
    ['short key', undefined, Buffer.alloc(digestLength - 1)]
  ]) {
    const expected = !hashRead || !match.endsWith('differs');
    normalCases.push(['OCSP', [hash, parameterName, match].join(' '),
      RESP(single({id: certId({hash, parameters, nameHash, keyHash}), status: revokedInfo(1)})), expected]);
  }
}

for (const useSoa of [false, true]) {
  const candidate = {...target, extensions: new Map(useSoa ? [['2.5.29.50', null]] : [])};
  for (const [label, extensions, expected] of [
    ['no partition', [], true],
    ['IDP attribute only', [scopeExt(false, bound(0x85, 0xff))], false],
    ['IDP flag absent', [scopeExt(false, bound(0x81, 0xff))], true],
    ['attribute IDP without flag', [scopeExt(true)], useSoa],
    ['attribute IDP flag false', [scopeExt(true, bound(0x85, 0))], false],
    ['IDP takes precedence over attribute IDP', [scopeExt(false, bound(0x81, 0xff)), scopeExt(true, bound(0x85, 0))], true]
  ]) normalCases.push(['CRL', label + (useSoa ? ' with sOAIdentifier' : ' without sOAIdentifier'),
    crl({entries: [entry(int(7), [reasonExt(1)])], extensions}), expected, candidate]);
}
for (const kind of ['CRL', 'OCSP']) test(kind + ' lists when signed content is absent', () => {
  const listed = kind === 'CRL' ? crlListsCompromise : ocspListsCompromise;
  assert.equal(listed(seq(), target, issuer), true);
});
for (const [kind, label, signed, expected, candidate] of normalCases)
  test(kind + ' exact form ' + label, () => exact(kind, signed, expected, candidate));

test('listing lets a programming error escape', () => {
  const sentinel = new TypeError('target extension access');
  const candidate = {...target, get extensions() { throw sentinel; }};
  const signed = crl({entries: withCompromise, extensions: [scopeExt(true)]});
  assert.throws(() => crlListsCompromise(record('CRL', signed), candidate), error => error === sentinel);
});

// The lists of entries and of responses have no least number of items.
for (const [kind, signed] of [['CRL', crl({entries: []})], ['OCSP', response([])]])
  test(`${kind} keeps its form with an empty list and lists nothing`, () => exact(kind, signed, false));

// Every value inside the signed content that is not in an OCTET STRING, and every extension that is read, is in its form to the end.
const other = entry(int(9), [reasonExt(4)]);
const URI = tlv(0x86, Buffer.from('http://example.test'));
const named = (id, bytes) => crl({entries: [other], extensions: [extension(id, hex(bytes))]});
for (const [label, bytes] of [['a point that cannot be read', '3004a00204ff'], ['an empty point', '3002a000'], ['a point with a NULL', '3004a0020500'],
  ['an empty list of reasons', '30028300'], ['reasons with unused bits set', '3004830208ff'], ['reasons with a bit of no meaning set', '3004830201ff'], ['no field', '3000']])
  for (const id of ['551d1c', '551d3f']) if (id === '551d1c' || /point/.test(label)) test(`CRL rejects ${label} in ${id}`, () => malformed('CRL', named(id, bytes)));
for (const tag of [0x81, 0x82, 0x84, 0x85]) test(`CRL rejects a scope BOOLEAN 01 with the tag ${tag.toString(16)}`, () =>
  malformed('CRL', crl({entries: [other], extensions: [scopeExt(false, bound(tag, 1))]})));
test('CRL reads a distribution point with a URI', () => exact('CRL', crl({entries: [other], extensions: [scopeExt(false, tlv(0xa0, tlv(0xa0, URI)))]}), false));
test('CRL rejects an otherName that cannot be read', () => malformed('CRL', crl({entries: [entry(int(9), [certIssuer(hex('a00204ff'))])]})));
for (const bytes of ['0a00', '0a020001', '0a02ffff', '0b0101']) {
  const reason = extension('551d15', hex(bytes));
  test(`CRL rejects the reason ${bytes} of another certificate`, () => malformed('CRL', crl({entries: [entry(int(9), [reason])]})));
  test(`OCSP rejects the reason ${bytes} of another certificate`, () => malformed('OCSP', response([single({id: certId({serial: int(9)}), extensions: [reason]})])));
}
for (const [reason, value] of [[0, false], [1, true], [2, true], [3, false], [4, false], [5, false], [6, false], [7, true], [8, false], [9, false], [10, true], [11, true], [127, true]]) {
  test(`CRL reason ${reason}`, () => exact('CRL', crl({entries: [entry(int(7), [reasonExt(reason)])]}), value));
  test(`OCSP reason ${reason}`, () => exact('OCSP', response([single({status: revokedInfo(reason)})]), value));
}
for (const [label, nameHash, keyHash, value] of [['both hashes of another issuer', 32, 32, false], ['a short key hash', 32, 31, true], ['a short name hash', 31, 32, true]])
  test(`CertID with ${label}`, () => exact('OCSP', response([single({id: certId({nameHash: Buffer.alloc(nameHash), keyHash: Buffer.alloc(keyHash)}), status: revokedInfo(1)})]), value));
for (const [label, header] of [['redundant', n => [0x30, 0x83, 0, 0, n]], ['indefinite', () => [0x30, 0x80]]]) for (const kind of ['CRL', 'OCSP'])
  test(`${kind} whose signed content has a length that is ${label} is a listing`, () => {
    const body = content(one(kind === 'CRL' ? crl({entries: [other]}) : response([]), 0x30));
    assert.ok(body.length < 128);
    assert.equal(lists(kind, Buffer.concat([Buffer.from(header(body.length)), body, ...(label === 'indefinite' ? [hex('0000')] : [])])), true);
  });
for (const [label, fields, value] of [['with a date', [info(4), tlv(0x82, Buffer.from('20261229010000Z'))], true], ['without a date', [info(4)], false]])
  test(`revokedGroups superseded ${label}`, () => exact('CRL', crl({entries: [], extensions: [groupExt(true, revokedGroup(seq(), fields))]}), value));
test('a group rejects an instruction that is no OBJECT IDENTIFIER in DER', () =>
  malformed('CRL', CRLExt(groupExt(true, revokedGroup(seq(bound(0x80, 9)), [tlv(0xa1, enumerated(4), hex('06022a80'))])))));
test('a subtree is compared with a subject of more than 127 octets', () => {
  const long = value => tlv(0x31, seq(oid('550403'), tlv(0x0c, Buffer.from(value.repeat(150))))), subject = seq(long('a'), rdn('B'));
  exact('CRL', TO(tlv(0xa2, dn(seq(long('a'))))), true, {...target, subject});
  exact('CRL', TO(tlv(0xa2, dn(seq(long('c'))))), false, {...target, subject});
});
test('CRL reads many groups', () => exact('CRL', crl({entries: [], extensions: [groupExt(true, Buffer.concat(Array(200000).fill(revokedGroup(seq(bound(0x80, 9)), [info(4)]))))]}), false));
for (const [id, flags] of [['551d1c', [[0x81, 0], [0x82, 0], [0x84, 0], [0x85, 0]]], ['551d3f', [[0x82, 0], [0x83, 0xff], [0x84, 0xff], [0x85, 0xff]]]])
  for (const [tag, value] of flags) test(`CRL rejects the default value of ${tag.toString(16)} written out in ${id}`, () =>
    malformed('CRL', crl({entries: [other], extensions: [extension(id, seq(bound(tag, value)))]})));
for (const hash of ['sha1', 'sha256', 'other']) test(`CertID with a NULL that has content, ${hash}`, () =>
  malformed('OCSP', response([single({id: certId({hash, parameters: [tlv(0x05, hex('00'))], serial: int(9)})})])));

// How often each function of a module was called while ask ran.
async function calls(ask, wanted) {
  const session = new Session();
  session.connect();
  try {
    await session.post('Profiler.enable');
    await session.post('Profiler.startPreciseCoverage', {callCount: true, detailed: false});
    ask();
    const {result} = await session.post('Profiler.takePreciseCoverage');
    return wanted.map(([file, name]) => result.find(script => script.url === new URL(file, import.meta.url).href)?.functions
      .find(fn => fn.functionName === name)?.ranges[0].count ?? 0);
  } finally {
    await session.post('Profiler.stopPreciseCoverage');
    session.disconnect();
  }
}
const COMPARED = [['pinned-constraints.mjs', 'compareDirectoryNames'], ['status-record-listing.mjs', 'isRead']];
const mine = (issuerName, reason = 1) => entry(int(7), [reasonExt(reason), ...(issuerName ? [certIssuer(dn(issuerName))] : [])]);
const unknownText = name('A', 0x12);
for (const [label, issuerName, entries, count, value, candidate] of [
  ['inherited issuer', B, Array(50).fill(mine()), [1, 2], false],
  ['one issuer stated in each entry', B, Array(50).fill(mine(B)), [1, 2], false],
  ['three issuers in turn', B, Array(50).fill([mine(B), mine(AB), mine(name('C'))]).flat(), [3, 4], false],
  ['an own issuer that is not read', B, [mine(B), mine(AB), mine(name('C'))], [0, 2], true, {...target, issuer: unknownText}],
  ['no possible compromise', B, Array(50).fill(mine(null, 4)), [0, 0], false]
]) test(`CRL compares each distinct issuer once: ${label}`, async () => {
  const signed = crl({issuerName, entries});
  assert.deepEqual(await calls(() => assert.equal(lists('CRL', signed, candidate), value), COMPARED), count);
});

test('archive listing accepts a reusable iterable of responses', () => {
  const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-shared-key-listing.json', import.meta.url)));
  const row = corpus.rows.find(item => item.id === 'exit-ocsp-ocsp-version-unsupported-keyCompromise');
  assert.ok(row);
  const bytes = id => Buffer.from(corpus.objects[corpus.objectAliases?.[id] ?? id].derBase64, 'base64');
  const admitted = ['a', 'a3'].map(id => ({tsaDer: bytes('tsa-' + id), issuerDer: bytes('tsa-ca-' + id)}));
  const lowerMicros = BigInt(corpus.times.T + 199) * 1000000n;
  const upperMicros = lowerMicros + 2000000n;
  const result = archiveTsaStatus({admitted, stamps: [{tsa: 1, lowerMicros, upperMicros}], crls: [],
    ocsps: new Set(row.records.map(bytes))});
  assert.deepEqual(result.statuses, [{tsaStatus: 'UNREAD_RECORD'}]);
  assert.equal(result.failure.code, 'OCSP_VERSION_UNSUPPORTED');
});

test('a held CRL time supplies the peer code before an incomparable neighbouring issuer', () => {
  const signingAlgorithm = seq(oid('608648016503040312'));
  const signed = (body, key) => seq(body, signingAlgorithm, tlv(0x03, hex('00'), sign(null, body, key)));
  const {publicKey: tsaKey} = generateKeyPairSync('ml-dsa-65');
  const validity = seq(tlv(0x17, Buffer.from('261201000000Z')), tlv(0x17, Buffer.from('270101000000Z')));
  const certificate = (serial, subject, parent, publicKey, key, extensions) =>
    signed(seq(tlv(0xa0, int(2)), int(serial), signingAlgorithm, parent, validity, subject,
      publicKey.export({format: 'der', type: 'spki'}), tlv(0xa3, seq(...extensions))), key);
  const authorities = [A, B].map(subject => ({subject, ...generateKeyPairSync('ml-dsa-65')}));
  const admitted = authorities.map(({subject, publicKey, privateKey}, i) => ({
    issuerDer: certificate(10 + i, subject, subject, publicKey, privateKey, [
      extension('551d13', seq(bool(0xff)), 0xff), extension('551d0f', tlv(0x03, hex('0186')), 0xff)
    ]),
    tsaDer: certificate(7 + i, name('T'), subject, tsaKey, privateKey, [
      extension('551d0f', tlv(0x03, hex('0780')), 0xff),
      extension('551d25', seq(oid('2b06010505070308')), 0xff)
    ])
  }));
  const at = value => tlv(0x18, Buffer.from(value));
  const neighbour = groupExt(false, seq(tlv(0xa0, dn(incomparable)), info(1), at('20261229010010Z'), tlv(0xa0, int(7))));
  const lowerMicros = BigInt(Date.UTC(2026, 11, 29, 0, 59)) * 1000n;
  for (const [held, code] of [[false, 'CRL_ISSUER_NAME_FORM_UNSUPPORTED'], [true, 'DER_MALFORMED']]) {
    const nextUpdate = Buffer.from('20261229010100Z');
    if (held) nextUpdate[0] |= 0x80;
    const body = seq(int(1), signingAlgorithm, A, time, tlv(0x18, nextUpdate),
      seq(entry(int(7), [reasonExt(4)], at('20261229005950Z'))), tlv(0xa0, seq(neighbour)));
    const result = archiveTsaStatus({admitted, stamps: [{tsa: 1, lowerMicros, upperMicros: lowerMicros + 1000000n}],
      crls: [signed(body, authorities[0].privateKey)], ocsps: []});
    assert.deepEqual(result.statuses, [{tsaStatus: 'UNREAD_RECORD'}]);
    assert.equal(result.failure.code, code);
  }
});

for (const [label, parameter] of [
  ['BOOLEAN with another value', bool(1)],
  ['INTEGER with a redundant octet', tlv(0x02, hex('0007'))],
  ['ENUMERATED with a redundant octet', tlv(0x0a, hex('ffff'))],
  ['BIT STRING with nonzero unused bits', tlv(0x03, hex('0101'))],
  ['NULL with contents', tlv(0x05, hex('00'))],
  ['OBJECT IDENTIFIER with a truncated arc', oid('5581')],
  ['constructed value with a broken child', tlv(0xa0, broken)]
]) test(`CRL validates an algorithm parameter: ${label}`, () =>
  malformed('CRL', seq(seq(oid('608648016503040201'), parameter), A, time, seq(entry(int(9), [reasonExt(4)])))));

for (const [label, bits] of [['negative', 'ff'], ['multiple octets', '0080']]) {
  test(`CRL reports a DER ${label} reason as unreadable`, () => {
    const signed = crl({entries: [entry(int(7), [extension('551d15', tlv(0x0a, hex(bits)))])]});
    assert.deepEqual(read('CRL', signed).statements[0].reasons, [undefined]);
    assert.equal(lists('CRL', signed), true);
  });
}

for (const [kind, signed, statements] of [['CRL', crl(), crlStatements], ['OCSP', response(), ocspStatements]]) {
  test(`${kind} requires a SEQUENCE for the signed content`, () => {
    const wrongTag = replace(signed, 0x31);
    assert.throws(() => statements(one(wrongTag, 0x31)), DerError);
    assert.equal(lists(kind, wrongTag), true);
  });
}

test('CRL requires a SEQUENCE inside certificateIssuer', () => {
  const wrongTag = replace(generalNames(dn(B)), 0x31);
  malformed('CRL', crl({entries: [entry(int(7), [reasonExt(1), extension('551d1d', wrongTag)])]}));
});

test('an incomparable TeletexString subtree may list the certificate', () => {
  exact('CRL', TO(tlv(0xa2, dn(incomparable))), true);
});

const countryName = seq(tlv(0x31, seq(oid('550406'), tlv(0x13, Buffer.from('CA')))));
for (const [label, subtree, subject] of [
  ['subtree', unknownText, countryName],
  ['subject', countryName, unknownText]
]) test(`a subtree may list the certificate when its ${label} name has an unknown string tag`, () =>
  exact('CRL', TO(tlv(0xa2, dn(subtree))), true, {...target, subject}));
