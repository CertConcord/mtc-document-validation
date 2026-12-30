import {COMPOSITE_ALGORITHMS, compositeMessage} from '../reference/composite-mldsa.mjs';
import {certsForm, responseForm, ecdsaForm, recordEnvelope, stringForm} from './record-exits-form.mjs';
import {fixtureParts, fixtureSignatures} from './record-fixture-parts.mjs';
import {fileURLToPath} from 'node:url';
// Synthetic status records for the archive and evidence-record admission rules.
import {constants, createHash, generateKeyPairSync, getHashes, sign} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {bitString, children, one, raw} from '../reference/der.mjs';

const hex = value => Buffer.from(value, 'hex');
const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts), length = [];
  for (let n = body.length; n > 0; n >>>= 8) length.unshift(n & 255);
  return Buffer.concat([Buffer.from(body.length < 128 ? [tag, body.length] : [tag, 128 | length.length, ...length]), body]);
};
const seq = (...parts) => tlv(0x30, ...parts);
const set = (...parts) => tlv(0x31, ...parts.sort(Buffer.compare));
const octets = bytes => tlv(4, bytes);
const bits = (bytes, unused = 0) => tlv(3, Buffer.from([unused]), bytes);
const integer = value => {
  const digits = value.toString(16), bytes = hex(digits.padStart(digits.length + digits.length % 2, '0'));
  return tlv(2, ...(bytes[0] & 128 ? [hex('00'), bytes] : [bytes]));
};
const oid = value => {
  const [first, second, ...rest] = value.split('.').map(Number);
  const bytes = [first * 40 + second];
  for (const arc of rest) {
    const digits = [arc & 127];
    for (let n = arc >>> 7; n; n >>>= 7) digits.unshift(128 | n & 127);
    bytes.push(...digits);
  }
  return tlv(6, Buffer.from(bytes));
};
const sha = (algorithm, bytes) => createHash(algorithm).update(bytes).digest();
const encodedOid = label => seq(oid(label));
const rsa = '1.2.840.113549.1.1.', ec = '1.2.840.10045.4.3.', nist = '2.16.840.1.101.3.4.';
const rsaAlgorithm = suffix => seq(oid(rsa + suffix), hex('0500'));
const oid256 = oid(nist + '2.1'), hash256 = seq(oid256), hash512 = seq(oid(nist + '2.3'));
const pss = seq(oid(rsa + '10'), seq(tlv(0xa0, hash256), tlv(0xa1, seq(oid(rsa + '8'), hash256)), tlv(0xa2, integer(32))));
const mldsa = encodedOid(nist + '3.18');
const attribute = (id, value) => seq(oid(id), set(value));
const extension = (id, value, critical = false) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const name = text => seq(set(seq(oid('2.5.4.3'), tlv(12, Buffer.from(text)))));
const validity = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('270101000000Z')));
const epoch = Date.UTC(2026, 5, 10) / 1000;
const time = minute => tlv(0x18, Buffer.from(new Date((epoch + 60 * minute) * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z'));
const caExtensions = [extension('2.5.29.19', seq(hex('0101ff')), true), extension('2.5.29.15', bits(hex('86'), 1), true)];
const endEntity = extension('2.5.29.19', seq());
const tsaExtensions = [endEntity, extension('2.5.29.15', bits(hex('80'), 7), true),
  extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')), true)];
const responderExtensions = [endEntity, extension('2.5.29.15', bits(hex('80'), 7), true),
  extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')))];
const noCheck = extension('1.3.6.1.5.5.7.48.1.5', hex('0500'));
const reason = hex('0a0101'), good = hex('8000'), unknown = hex('8200');
const point = uri => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(uri))));
const idp = (...fields) => extension('2.5.29.28', seq(...fields), true);
const policyOid = '1.3.6.1.4.1.32473.1.7';
const profiles = {
  rsa: {algorithm: rsaAlgorithm(11), digest: 'sha256', key: () => generateKeyPairSync('rsa', {modulusLength: 2048})},
  p256: {algorithm: encodedOid(ec + '2'), digest: 'sha256', key: () => generateKeyPairSync('ec', {namedCurve: 'P-256'})},
  p384: {algorithm: encodedOid(ec + '3'), digest: 'sha384', key: () => generateKeyPairSync('ec', {namedCurve: 'P-384'})},
  ml65: {algorithm: mldsa, digest: null, key: () => generateKeyPairSync('ml-dsa-65')}
};
const spki = key => key.spki ?? key.publicKey.export({type: 'spki', format: 'der'});
const publicBits = key => bitString(children(one(spki(key), 0x30))[1]).bytes;
const signature = (data, profile, key) => sign(profile.digest, data, profile.pss
  ? {key: key.privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32} : key.privateKey);
const signed = (data, profile, key) => seq(data, profile.algorithm, bits(signature(data, profile, key)));
const cert = (serial, issuer, subject, own, by, profile, extensions) =>
  signed(seq(tlv(0xa0, integer(2)), integer(serial), profile.algorithm, issuer, validity, subject, spki(own), tlv(0xa3, seq(...extensions))), profile, by);

// FIPS 204 HashML-DSA with an empty context and SHA-512: the encoded message is signed as it is by the openssl command (3.5 or
// later; OPENSSL_BIN names another one). The key is made for this run and its file is removed with the directory.
function hashMlDsa(data, key) {
  const pem = key.privateKey.export({type: 'pkcs8', format: 'der'});
  const message = Buffer.concat([hex('0100'), oid(nist + '2.3'), sha('sha512', data)]);
  const work = mkdtempSync(join(process.env.CALL_TEMP ?? tmpdir(), 'record-hash-'));
  try {
    const file = join(work, 'message'), own = join(work, 'key');
    writeFileSync(file, message);
    writeFileSync(own, pem, {mode: 0o600});
    const result = spawnSync(process.env.OPENSSL_BIN ?? 'openssl', ['pkeyutl', '-sign', '-rawin', '-keyform', 'DER',
      '-pkeyopt', 'message-encoding:0', '-inkey', own, '-in', file]);
    if (result.status !== 0) throw new Error(result.stderr?.toString() ?? 'openssl did not start');
    return result.stdout;
  } finally {
    pem.fill(0);
    rmSync(work, {recursive: true, force: true});
  }
}

const {blobs, describe} = fixtureParts();
const signFixture = fixtureSignatures(), componentsByRecord = new WeakMap();
const corpus = {format: 'record-exits-v1', epoch, policyOid, objects: {}, blobs, authorities: {}, evidence: {}, rows: []};
const keep = (id, bytes) => {
  corpus.objects[id] = describe(bytes, componentsByRecord.get(bytes) ?? [], 'derBase64');
  return id;
};
const nonminimal = bytes => {
  const field = one(bytes, 0x30);
  const c = bytes[1] < 128 ? Buffer.from([bytes[1]]) : bytes.subarray(2, field.valueStart);
  return Buffer.concat([Buffer.from([bytes[0], 0x81 + c.length, 0]), c, bytes.subarray(field.valueStart)]);
};
const redundant = bytes => {
  const [r, s] = children(one(bytes, 0x30));
  const body = r.bytes.subarray(r.valueStart, r.end);
  return seq(tlv(2, hex('00'), body), raw(s));
};
const algorithms = {
  rsa: {'rsa-sha384': {algorithm: rsaAlgorithm(12), digest: 'sha384', admitted: true},
    'rsa-sha512': {algorithm: rsaAlgorithm(13), digest: 'sha512', admitted: true},
    'rsa-pss': {algorithm: pss, digest: 'sha256', pss: true}, 'rsa-sha224': {algorithm: rsaAlgorithm(14), digest: 'sha224'},
    'rsa-sha1': {algorithm: rsaAlgorithm(5), digest: 'sha1'}},
  p256: {'p256-sha384': {algorithm: encodedOid(ec + '3'), digest: 'sha384'}, 'p256-sha512': {algorithm: encodedOid(ec + '4'), digest: 'sha512'}},
  p384: {'p384-sha256': {algorithm: encodedOid(ec + '2'), digest: 'sha256'}, 'p384-sha512': {algorithm: encodedOid(ec + '4'), digest: 'sha512'}},
  ml65: {'hash-ml65': {algorithm: encodedOid(nist + '3.33'), make: hashMlDsa, unknown: true}}
};

function token(covered, authority, signingKey, signingCert) {
  const tstInfoOid = oid('1.2.840.113549.1.9.16.1.4');
  const info = seq(integer(1), oid(policyOid), seq(hash256, octets(sha('sha256', covered))), integer(98), time(0), seq(integer(1)));
  const attributes = set(attribute('1.2.840.113549.1.9.3', tstInfoOid),
    attribute('1.2.840.113549.1.9.4', octets(sha('sha512', info))),
    attribute('1.2.840.113549.1.9.16.2.47', seq(seq(seq(octets(sha('sha256', signingCert)))))));
  const attr = Buffer.from(attributes);
  attr[0] = 0xa0;
  const signer = seq(integer(1), seq(authority, integer(77)), hash512, attr, mldsa, octets(sign(null, attributes, signingKey.privateKey)));
  return seq(oid('1.2.840.113549.1.7.2'), tlv(0xa0, seq(integer(3), set(hash512), seq(tstInfoOid, tlv(0xa0, octets(info))),
    tlv(0xa0, signingCert), set(signer))));
}

for (const [family, profile] of Object.entries(profiles)) {
  const ca = profile.key(), rollover = profile.key(), other = profile.key(), delegate = profile.key();
  const tsa = profiles.ml65.key(), caName = name('Record matrix ' + family), delegateName = name('Record matrix delegate ' + family);
  const foreignName = name('Record matrix other issuer ' + family);
  const caDer = cert(1, caName, caName, ca, ca, profile, caExtensions);
  const rolloverDer = cert(2, caName, caName, rollover, rollover, profile, caExtensions);
  const directPoint = seq(seq(point('https://example.test/crl')));
  const indirectPoint = seq(seq(point('https://example.test/crl'), tlv(0xa2, tlv(0xa4, foreignName))));
  const tsaDer = cert(77, caName, name('Record matrix TSA ' + family), tsa, ca, profile,
    [...tsaExtensions, extension('2.5.29.31', family === 'rsa' ? indirectPoint : directPoint)]);
  const delegateDer = cert(3, caName, delegateName, delegate, ca, profile, [...responderExtensions, noCheck]);
  const checkedDelegateDer = cert(3, caName, delegateName, delegate, ca, profile,
    [...responderExtensions, extension('2.5.29.31', directPoint)]);
  const wrongRole = cert(3, caName, delegateName, delegate, ca, profile, [endEntity, responderExtensions[1], noCheck]);
  corpus.authorities[family] = {ca: keep(family + '-ca', caDer), tsa: keep(family + '-tsa', tsaDer),
    rollover: keep(family + '-rollover', rolloverDer)};
  const covered = Buffer.from('Record exit evidence object ' + family);
  const stamp = token(covered, caName, tsa, tsaDer);
  corpus.evidence[family] = {covered: keep(family + '-covered', covered),
    record: keep(family + '-evidence', seq(integer(1), seq(hash256), seq(seq(seq(stamp)))))};

  const goodId = {};
  const make = (kind, keyId, sigProfile, statement, options = {}) => {
    const {shape, extensions = [], target = 77, byName = caName, responder = keyId === 'delegate' ? delegateName : caName,
      carried = keyId === 'delegate' ? delegateDer : null} = options;
    const key = options.signingKey ?? {ca, rollover, other, delegate}[keyId];
    const minute = options.revocationMinute ?? (statement === 'after' ? 5 : -5);
    const listed = ['listed', 'after', 'fault'].includes(statement);
    const fault = ['fault', 'unlisted-fault'].includes(statement) ? [extension('1.3.6.1.4.1.32473.2.9', hex('0500'), true)] : [];
    let data;
    if (kind === 'CRL') data = seq(integer(1), options.innerAlgorithm ?? sigProfile.algorithm, ...(options.missing === 'issuer' ? [] : [byName]), ...(options.missing === 'thisUpdate' ? [] : [time(options.issued ?? 10), time(600)]),
      ...(listed ? [seq(seq(integer(target), time(minute), seq(extension('2.5.29.21', reason), ...(options.entryExtensions ?? []))))] : []),
      tlv(0xa0, seq(extension('2.5.29.20', integer(5)), ...extensions, ...fault)));
    else {
      const serial = ['absent', 'unlisted-fault'].includes(statement) ? 78 : target;
      const certId = seq(hash256, octets(sha('sha256', byName)), octets(sha('sha256', publicBits(ca))), integer(serial));
      const status = listed ? tlv(0xa1, time(minute), tlv(0xa0, reason)) : statement === 'unknown' ? unknown : good;
      data = seq(...(options.heldVersion ? [tlv(0xa0, integer(1))] : []), options.responderId ?? tlv(0xa1, responder), ...(options.missing === 'producedAt' ? [] : [time(options.issued ?? 10)]),
        ...(options.missing === 'responses' ? [] : [seq(seq(certId, status, time(options.updated ?? 10)))]),
        ...(fault.length ? [tlv(0xa1, seq(...fault))] : []));
    }
    if (options.missing === 'empty') data = seq();
    if (shape === 'signed-indefinite' || shape === 'signed-indefinite-truncated')
      data = recordEnvelope(data, 'indefinite');
    const signedOctets = shape === 'signed-indefinite-truncated' ? data.subarray(0, -2) : data;
    let value = sigProfile.make?.(signedOctets, key) ??
      signFixture(key.privateKey, sigProfile.digest + ':' + Boolean(sigProfile.pss), signedOctets,
        () => signature(signedOctets, sigProfile, key));
    if (shape === 'redundant') value = redundant(value);
    value = ecdsaForm(value, shape, tlv);
    if (shape === 'empty-signature') value = Buffer.alloc(0);
    const keepComponents = bytes => {
      componentsByRecord.set(bytes, kind === 'OCSP' && carried ? [value, carried] : [value]);
      return bytes;
    };
    const fields = [data, sigProfile.algorithm, stringForm(0x03, value, shape, tlv, shape === 'unused' ? 1 : shape === 'unused-high' ? 8 : 0)];
    if (kind === 'CRL') {
      if (shape === 'fourth' || shape === 'extra-field') fields.push(hex('0500'));
      if (shape === 'extra-field') fields.push(hex('0500'));
      if (shape === 'extra-bytes') fields.push(hex('00'));
      const crl = seq(...fields);
      return keepComponents(shape === 'length' ? nonminimal(crl) : recordEnvelope(crl, shape));
    }
    const certs = certsForm(carried ? [carried] : [], shape, tlv);
    if (certs) fields.push(certs);
    if (shape === 'extra-field') fields.push(hex('0500'));
    if (shape === 'extra-bytes') fields.push(hex('00'));
    const basic = recordEnvelope(seq(...fields), shape === 'basic-trailing' ? 'trailing' : shape === 'basic-indefinite' ? 'indefinite' : shape?.startsWith('basic-length-') ? shape : undefined);
    const response = responseForm(shape, tlv, oid(options.responseType ?? '1.3.6.1.5.5.7.48.1.1'), basic);
    return keepComponents(shape === 'length' ? nonminimal(response) :
      recordEnvelope(response, shape?.startsWith('basic-') ? undefined : shape));
  };
  const add = (number, kind, key, label, alg, statement, expected, more = {}) => {
    const id = [number, family, kind.toLowerCase(), key, label, statement].join('-');
    const {opts, extra, time: contributes, only, ...flags} = more;
    keep(id, make(kind, key, alg, statement, opts));
    corpus.rows.push({id, number, family, kind, signer: key, algorithm: label, statement, record: id, good: goodId[kind], expected,
      ...(contributes === undefined ? {} : {time: contributes}), ...(extra ? {extra} : {}), ...(only ? {only} : {}), ...flags});
    return id;
  };
  for (const kind of ['CRL', 'OCSP']) {
    goodId[kind] = keep(family + '-' + kind + '-good', make(kind, 'ca', profile, 'good'));
    const algorithmCode = kind + '_SIGNATURE_ALGORITHM_UNSUPPORTED';
    for (const statement of ['listed', 'after', 'absent', 'fault']) for (const [label, alg] of Object.entries({
      profile: {...profile, admitted: true}, ...algorithms[family],
      unknown: {...profile, algorithm: encodedOid('1.3.6.1.4.1.32473.3.1'), unknown: true},
      parameters: {...profile, algorithm: seq(children(one(profile.algorithm, 0x30)).map(raw)[0], seq(hex('0500'))), unknown: true},
      'other-kind': {...profile, algorithm: family === 'rsa' ? encodedOid(ec + '2') : rsaAlgorithm(11), incompatible: true}
    })) for (const signer of kind === 'CRL' ? ['ca', 'other', 'rollover'] : ['ca', 'other', 'rollover', 'delegate']) {
      const number = alg.incompatible ? 6 : alg.admitted ? signer === 'other' ? kind === 'CRL' ? 7 : 8 : 'control' :
        signer === 'delegate' ? 5 : (alg.unknown ? kind === 'CRL' ? 3 : 4 : kind === 'CRL' ? 1 : 2);
      const ignored = alg.incompatible || (signer === 'other' && !alg.unknown) || statement === 'absent';
      const expected = ignored ? 'NONE' : alg.admitted ? statement === 'listed' ? 'REVOKED' :
        statement === 'after' ? 'ARCHIVE_TSA_COMPROMISED' : kind + '_CRITICAL_EXTENSION_UNSUPPORTED' : algorithmCode;
      add(number, kind, signer, label, alg, statement, expected, {time: alg.admitted && signer !== 'other' && statement !== 'absent',
        ...(kind === 'CRL' && alg.admitted && signer !== 'other' && statement === 'absent' ? {time: true} : {})});
    }
    if (family !== 'p256') continue;
    for (const shape of kind === 'CRL' ? ['unused', 'redundant', 'fourth', 'length'] : ['unused', 'redundant', 'length']) {
      add(shape === 'length' ? 10 : 9, kind, 'ca', shape, profile, 'listed', 'DER_MALFORMED', {opts: {shape}, time: true});
      if (kind === 'OCSP') add(shape === 'length' ? 10 : 9, kind, 'delegate', shape, profile, 'listed', 'DER_MALFORMED', {opts: {shape}, time: true});
    }
  }
  // Review rows cover each changed envelope and attribution rule independently.
  const review = (letter, kind, signer, label, sigProfile, statement, expected, opts = {}, minute = null, extra = {}) =>
    add('review-' + letter, kind, signer, label, sigProfile, statement, expected, {
      opts, orders: ['alone'], time: minute !== null, minute, ...extra
    });
  const unknownProfile = {...profile, algorithm: encodedOid('1.3.6.1.4.1.32473.3.1')};
  if (family === 'p256') {
    const outside = algorithms.p256['p256-sha384'];
    for (const signer of ['ca', 'rollover', 'delegate']) for (const [label, scheme] of [['profile', profile], ['outside', outside]]) {
      for (const shape of ['certs-empty', 'certs-unreadable', 'certs-wrong-tag', ...(signer === 'delegate' ?
        ['certs-wrong-list', 'certs-prefix', 'certs-two-lists'] : [])]) {
        const lost = signer === 'delegate' && ['certs-empty', 'certs-unreadable'].includes(shape);
        review('m', 'OCSP', signer, shape + '-' + label, scheme, 'listed', lost ? 'NONE' : 'DER_MALFORMED',
          {shape}, !lost && label === 'profile' ? 10 : null);
      }
    }
    for (const kind of ['CRL', 'OCSP']) for (const signer of kind === 'CRL' ? ['ca', 'rollover'] : ['ca', 'rollover', 'delegate']) {
      for (const shape of ['bit-definite', 'bit-indefinite', 'bit-wrong-tag', 'bit-early-unused', 'bit-last-unused', 'bit-empty-part', 'bit-part-overrun',
        ...(kind === 'OCSP' ? ['octet-definite', 'octet-indefinite', 'octet-wrong-tag'] : [])]) {
        const unread = !shape.endsWith('wrong-tag') && !['bit-early-unused', 'bit-empty-part', 'bit-part-overrun'].includes(shape);
        review('n', kind, signer, shape, profile, 'listed', unread ? 'DER_MALFORMED' : 'NONE', {shape}, unread ? 10 : null);
      }
      for (const shape of ['signed-indefinite', 'signed-indefinite-truncated'])
        review('o', kind, signer, shape, profile, 'listed', shape === 'signed-indefinite' ? 'DER_MALFORMED' : 'NONE',
          {shape}, shape === 'signed-indefinite' ? 10 : null);
    }
    review('n', 'OCSP', 'ca', 'response-bytes-overrun', profile, 'listed', 'NONE', {shape: 'response-bytes-overrun'});
  }
  if (family === 'p256') for (const [kind, signer] of [['CRL', 'ca'], ['OCSP', 'ca'], ['OCSP', 'delegate']])
    for (const shape of ['ecdsa-padded', 'indefinite', ...(kind === 'OCSP' ? ['basic-indefinite', 'status-octets', 'bytes-field', 'explicit-field', 'response-field'] : []),
      ...(signer === 'delegate' ? ['certs-trailing', 'certs-field', 'extra-field'] : [])])
      review('l', kind, signer, shape, profile, 'listed',
        signer === 'ca' && shape === 'status-octets' ? 'DER_UNSUPPORTED' : signer === 'ca' && shape === 'bytes-field' ? 'OCSP_RESPONSE_TYPE_UNSUPPORTED' : 'DER_MALFORMED', {shape}, 10);
  if (family === 'p256') {
    const rawPoint = Buffer.concat([hex('04'), Buffer.alloc(64, 1)]);
    const offCurve = {spki: seq(seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7')), bits(rawPoint))};
    const offCurveDer = cert(3, caName, delegateName, offCurve, ca, profile, [...responderExtensions, noCheck]);
    for (const shape of ['strict', 'unused', 'length'])
      review('a', 'OCSP', 'delegate', shape, profile, 'listed', 'CERT_MALFORMED', {shape, carried: offCurveDer});
    for (const kind of ['CRL', 'OCSP']) {
      for (const count of [5, 6, 7, 8, 126])
        review('c', kind, 'ca', 'length-' + count, profile, 'listed', 'DER_MALFORMED', {shape: 'length-' + count}, 10);
      if (kind === 'OCSP') review('c', kind, 'ca', 'basic-length-8', profile, 'listed', 'DER_MALFORMED', {shape: 'basic-length-8'}, 10);
      review('c', kind, 'ca', 'oversize', profile, 'listed', 'NONE', {shape: 'oversize'});
      for (const [label, scheme] of [['known', profile], ['unknown', unknownProfile]])
        review('d', kind, 'ca', 'empty-signature-' + label, scheme, 'listed', 'NONE', {shape: 'empty-signature'});
      review('d', kind, 'ca', 'unused-high', profile, 'listed', 'DER_MALFORMED', {shape: 'unused-high'}, 10);
      const signedBy = kind === 'OCSP' ? 'delegate' : 'ca';
      for (const shape of ['extra-field', 'extra-bytes', 'trailing', ...(kind === 'OCSP' ? ['basic-trailing'] : []),
        'ecdsa-length', 'ecdsa-trailing', 'ecdsa-third']) {
        review('e', kind, signedBy, shape, profile, 'listed', 'DER_MALFORMED', {shape}, 10);
        review('e', kind, signedBy, shape + '-wrong-key', profile, 'listed', 'NONE', {shape, signingKey: other});
      }
      review('f', kind, 'ca', 'other-certificate', profile, 'absent', 'DER_MALFORMED', {shape: 'unused'}, 10);
      for (const missing of kind === 'CRL' ? ['empty', 'thisUpdate', 'issuer'] : ['producedAt', 'responses'])
        review('g', kind, 'ca', missing, profile, 'listed', 'CODED', {shape: 'unused', missing}, missing === 'responses' ? 10 : null);
      review('k', kind, 'ca', 'unknown-malformed-silent', unknownProfile, 'absent', 'NONE', {shape: 'length'});
    }
    for (const [label, ext] of [['referrals', extension('2.5.29.45', seq(tlv(0xa0, caName)))],
      ['attributes', idp(hex('8501ff'))], ['ca-only', idp(hex('8201ff'))], ['unlimited', null]])
      review('h', 'CRL', 'ca', label, profile, 'absent', 'DER_MALFORMED', {shape: 'unused', extensions: ext ? [ext] : []}, ext ? null : 10);
    for (const [label, scheme] of [['outside', algorithms.p256['p256-sha384']], ['unknown', unknownProfile]])
      review('i', 'OCSP', 'ca', label, scheme, 'unknown', 'NONE');
    review('assert', 'OCSP', 'ca', 'later-this-update', profile, 'listed', 'DER_MALFORMED',
      {shape: 'unused', issued: 11, updated: 17}, 17);
    review('assert', 'CRL', 'ca', 'distinct-issue-time', profile, 'listed', 'DER_MALFORMED',
      {shape: 'unused', issued: 23}, 23);
    const marked = {spki: seq(seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7')), bits(hex('00')))};
    const markedDer = cert(3, caName, delegateName, marked, ca, profile, [...responderExtensions, noCheck]);
    review('assert', 'OCSP', 'delegate', 'marked-point-outer-fault', profile, 'listed', 'CERT_MALFORMED', {shape: 'length', carried: markedDer});
    const slhDelegate = generateKeyPairSync('slh-dsa-sha2-192s');
    for (const badUsage of [false, true]) {
      const extensions = [...responderExtensions, noCheck];
      if (badUsage) extensions[1] = extension('2.5.29.15', bits(hex('a0'), 5), true);
      const carried = cert(3, caName, delegateName, slhDelegate, ca, profile, extensions);
      review('j', 'OCSP', 'delegate', badUsage ? 'forbidden-usage' : 'permitted-usage',
        {algorithm: encodedOid(nist + '3.22'), digest: null}, 'listed', badUsage ? 'NONE' : 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED',
        {carried, signingKey: slhDelegate});
    }
  }
  if (family === 'rsa' || family === 'ml65') {
    const oidWithTail = family === 'rsa' ? rsa + '14.0' : nist + '3.18.0';
    for (const kind of ['CRL', 'OCSP']) review('b', kind, 'other', 'oid-tail', {...profile, algorithm: encodedOid(oidWithTail)}, 'listed',
      kind + '_SIGNATURE_ALGORITHM_UNSUPPORTED');
  }
  if (family === 'rsa') {
    const sha256Tail = seq(oid(nist + '2.1.0'));
    const mgf = hash => tlv(0xa1, seq(oid(rsa + '8'), hash));
    const pssId = (...params) => seq(oid(rsa + '10'), seq(...params));
    const variants = [
      ['pss-hash-tail', pssId(tlv(0xa0, sha256Tail), mgf(sha256Tail)), 'sha256', 32, 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED', 'b'],
      ['pss-defaults', pssId(), 'sha1', 20, 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED', 'assert'],
      ['pss-salt-limit', pssId(tlv(0xa0, hash256), mgf(hash256), tlv(0xa2, integer(0x80000000))), 'sha256', 32, 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED', 'assert'],
      ['pss-trailer', pssId(tlv(0xa0, hash256), mgf(hash256), tlv(0xa2, integer(32)), tlv(0xa3, integer(2))), 'sha256', 32, 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED', 'assert']
    ];
    for (const [label, algorithm, digest, saltLength, expected, letter] of variants) {
      const scheme = {algorithm, make: (data, key) => sign(digest, data, {key: key.privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength})};
      for (const signer of ['ca', 'other']) review(letter, 'CRL', signer, label, scheme, 'listed',
        label === 'pss-defaults' && signer === 'other' ? 'NONE' : expected);
    }
    const pssCa = generateKeyPairSync('rsa-pss', {modulusLength: 2048, hashAlgorithm: 'sha256', mgf1HashAlgorithm: 'sha256', saltLength: 32});
    const pssCaDer = cert(1, caName, caName, pssCa, ca, profile, caExtensions);
    corpus.authorities['rsa-pss'] = {...corpus.authorities.rsa, ca: keep('rsa-pss-ca', pssCaDer)};
    review('assert', 'CRL', 'ca', 'rsa-pss-key', algorithms.rsa['rsa-pss'], 'listed', 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED',
      {signingKey: pssCa}, null, {family: 'rsa-pss', only: ['archive']});
    review('assert', 'CRL', 'ca', 'rsa-pss-key-pkcs1', {algorithm: rsaAlgorithm(14), digest: 'sha224'}, 'listed', 'NONE',
      {}, null, {family: 'rsa-pss', only: ['archive']});
    for (const [label, algorithm, digest] of [
      ['md5', rsaAlgorithm(4), 'md5'], ['sha3-256', encodedOid(nist + '3.14'), 'sha3-256']
    ]) if (getHashes().includes(digest)) for (const signer of ['ca', 'other'])
      review('assert', 'CRL', signer, label, {algorithm, digest}, 'listed', signer === 'ca' ? 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED' : 'NONE');
  }
  if (family === 'ml65') {
    review('assert', 'CRL', 'ca', 'parameter-set-mismatch', {...profile, algorithm: encodedOid(nist + '3.17')}, 'listed', 'NONE');
    const id = '1.3.6.1.5.5.7.6.39';
    const composite = COMPOSITE_ALGORITHMS[id], ml = generateKeyPairSync('ml-dsa-44'), ed = generateKeyPairSync('ed25519');
    const key = {spki: seq(encodedOid(id), bits(Buffer.concat([publicBits(ml), publicBits(ed)])))};
    const compositeCa = cert(1, caName, caName, key, ca, profile, caExtensions);
    corpus.authorities.composite = {...corpus.authorities.ml65, ca: keep('composite-review-ca', compositeCa)};
    const scheme = {algorithm: encodedOid(id), make: data => {
      const message = compositeMessage(composite, data);
      return Buffer.concat([sign(null, message, {key: ml.privateKey, context: Buffer.from(composite.label, 'ascii')}),
        sign(null, message, ed.privateKey)]);
    }};
    for (const shape of ['strict', 'unused']) review('assert', 'CRL', 'ca', 'composite-' + shape, scheme, 'listed',
      shape === 'strict' ? 'REVOKED' : 'DER_MALFORMED', {shape}, 10,
      {family: 'composite', only: ['archive'], composites: shape === 'strict' ? ['crl'] : []});
    review('o', 'CRL', 'ca', 'composite-signed-indefinite', scheme, 'listed', 'DER_MALFORMED',
      {shape: 'signed-indefinite'}, 10, {family: 'composite', only: ['archive'], composites: []});
  }
  if (family !== 'p256' && family !== 'rsa') continue;
  if (family === 'rsa') {
    add(28, 'CRL', 'other', 'other-crl-issuer', profile, 'listed', 'NONE', {opts: {byName: foreignName}});
    continue;
  }
  const rolloverNoCertSign = cert(2, caName, caName, rollover, rollover, profile,
    [caExtensions[0], extension('2.5.29.15', bits(hex('82'), 1), true)]);
  const rolloverNoCa = cert(2, caName, caName, rollover, rollover, profile,
    [endEntity, caExtensions[1]]);
  const rolloverDelegate = cert(3, caName, delegateName, delegate, rollover, profile, [...responderExtensions, noCheck]);
  for (const [label, der, code] of [['usage', rolloverNoCertSign, 'OCSP_SIGNER_KEY_USAGE'],
    ['ca', rolloverNoCa, 'OCSP_SIGNER_CA_CONSTRAINT']])
    add('review-assert', 'OCSP', 'delegate', 'rollover-delegate-' + label, algorithms.p256['p256-sha384'],
      'listed', code, {opts: {carried: rolloverDelegate}, rollover: keep('rollover-lacks-' + label, der),
        throws: true, orders: ['alone'], only: ['archive']});
  // The OCSP rollover signer adds no CRL reading of its own. Its delegate's CRL time is supplied by attribution.
  const rolloverCheckedDelegate = cert(3, caName, delegateName, delegate, rollover, profile,
    [...responderExtensions, extension('2.5.29.31', directPoint)]);
  const rolloverStatusCrl = keep('p256-rollover-delegate-crl-at-34',
    make('CRL', 'rollover', profile, 'absent', {target: 3, issued: 34}));
  add('review-assert', 'OCSP', 'delegate', 'rollover-status-later-time', profile, 'listed', 'DER_MALFORMED',
    {opts: {carried: rolloverCheckedDelegate, shape: 'unused', issued: 11, updated: 17},
      rollover: corpus.authorities.p256.rollover, extra: {CRL: [rolloverStatusCrl]},
      time: true, minute: 34, orders: ['alone'], only: ['archive']});
  const constrained = cert(9, caName, caName, ca, ca, profile, [...caExtensions,
    extension('2.5.29.30', seq(tlv(0xa0, seq(tlv(0xa4, delegateName)))), true)]);
  const teletex = seq(set(seq(oid('2.5.4.3'), tlv(0x14, Buffer.concat([Buffer.from('Record matrix delegate ' + family), hex('c1')])))));
  const markedKey = {spki: seq(seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7')), bits(hex('00')))};
  const markedDer = cert(3, caName, teletex, markedKey, ca, profile, [...responderExtensions, noCheck]);
  corpus.authorities.p256marked = {...corpus.authorities.p256, ca: keep('p256-constrained-ca', constrained)};
  add(27, 'OCSP', 'delegate', 'marked-incomparable-name', profile, 'listed', 'NONE',
    {family: 'p256marked', only: ['archive', 'signature', 'chain'], opts: {carried: markedDer, responder: teletex}});
  const outsideProfile = algorithms.p256['p256-sha384'];
  const constrainedDelegate = cert(3, caName, teletex, delegate, ca, profile, [...responderExtensions, noCheck]);
  const comparable = {carried: constrainedDelegateFixture()};
  function constrainedDelegateFixture() {
    return cert(3, caName, teletex, delegate, ca, profile,
      [...responderExtensions, extension('2.5.29.31', directPoint)]);
  }
  const lateDelegateStatus = keep('p256-late-delegate-crl',
    make('CRL', 'ca', profile, 'absent', {target: 3, issued: 34}));
  for (const timeless of [false, true]) {
    add('review-assert', 'OCSP', 'delegate', timeless ? 'held-timeless-name' : 'held-name-malformed',
      profile, 'listed', 'DER_MALFORMED', {family: 'p256marked', only: ['archive'], orders: ['alone'],
        opts: {...comparable, responderId: tlv(0xa2, octets(sha('sha1', publicBits(delegate)))), shape: 'unused',
          issued: 11, updated: 17, heldVersion: timeless,
          ...(timeless ? {carried: constrainedDelegate} : {})},
        ...(timeless ? {} : {extra: {CRL: [lateDelegateStatus]}}), time: !timeless, minute: timeless ? null : 34});
  }
  const constrainedInput = {family: 'p256marked', only: ['archive', 'signature', 'chain'],
    opts: {carried: constrainedDelegate, responderId: tlv(0xa2, octets(sha('sha1', publicBits(delegate))))}};
  add(27, 'OCSP', 'delegate', 'incomparable-name-outside-profile', outsideProfile, 'listed', 'RESPONDER_NAME_FORM_UNSUPPORTED', constrainedInput);
  add(27, 'OCSP', 'delegate', 'incomparable-name-unknown-algorithm', {...profile, algorithm: encodedOid('1.3.6.1.4.1.32473.3.1')},
    'listed', 'NONE', constrainedInput);
  add(4, 'OCSP', 'ca', 'responder-id-other-spelling', {...profile, algorithm: encodedOid('1.3.6.1.4.1.32473.3.1')},
    'listed', 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED', {opts: {responder: name('RECORD MATRIX P256')}});
  add(1, 'CRL', 'ca', 'other-inner-algorithm', profile, 'listed', 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED',
    {time: true, opts: {innerAlgorithm: outsideProfile.algorithm}});
  const delegated = keep('p256-delegate-needs-crl', make('OCSP', 'delegate', profile, 'listed', {carried: checkedDelegateDer}));
  const delegateGoodCrl = keep('p256-signed-delegate-good-crl', make('CRL', 'ca', profile, 'absent', {target: 3}));
  add(20, 'OCSP', 'delegate', 'status-crl-proves-role', profile, 'listed', 'REVOKED',
    {opts: {carried: checkedDelegateDer}, time: true, extra: {CRL: [delegateGoodCrl]}, orders: ['alone']});
  add(21, 'CRL', 'ca', 'delegate-status-crl-lists-tsa', outsideProfile, 'listed', 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED',
    {extra: {OCSP: [delegated]}, orders: ['alone', 'absent']});
  const unknownAlgorithm = {...profile, algorithm: encodedOid('1.3.6.1.4.1.32473.3.1')};
  add(3, 'CRL', 'other', 'unknown-other-issuer', unknownAlgorithm, 'fault', 'NONE', {opts: {byName: foreignName}});
  add(4, 'OCSP', 'other', 'unknown-other-responder', unknownAlgorithm, 'listed', 'NONE', {opts: {responder: foreignName}});
  add(4, 'OCSP', 'other', 'unknown-other-responder-key', unknownAlgorithm, 'listed', 'NONE',
    {opts: {responderId: tlv(0xa2, octets(sha('sha1', publicBits(other))))}});
  add(4, 'OCSP', 'ca', 'non-basic-response-type', unknownAlgorithm, 'listed', 'NONE',
    {opts: {responseType: '1.3.6.1.4.1.32473.3.2'}});
  add(3, 'CRL', 'ca', 'unlisted-content-fault', unknownAlgorithm, 'unlisted-fault', 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED');
  add(4, 'OCSP', 'ca', 'other-certificate-content-fault', unknownAlgorithm, 'unlisted-fault', 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
  add(11, 'CRL', 'ca', 'other-name', profile, 'listed', 'NONE', {opts: {byName: foreignName}, time: true});
  add(12, 'OCSP', 'ca', 'other-certificate', profile, 'absent', 'NONE');
  const referrals = extension('2.5.29.45', seq(tlv(0xa0, caName)));
  add(13, 'CRL', 'ca', 'referrals', profile, 'listed', 'CRL_STATUS_REFERRAL_UNSUPPORTED', {opts: {extensions: [referrals]}, time: false});
  add(13, 'CRL', 'ca', 'referrals', profile, 'absent', 'NONE', {opts: {extensions: [referrals]}});
  add(14, 'CRL', 'ca', 'attributes', profile, 'listed', 'NONE', {opts: {extensions: [idp(hex('8501ff'))]}});
  add(15, 'CRL', 'ca', 'another-certificate-issuer', profile, 'listed', 'NONE', {opts: {extensions: [idp(hex('8401ff'))],
    entryExtensions: [extension('2.5.29.29', seq(tlv(0xa4, foreignName)), true)]}});
  add(16, 'OCSP', 'ca', 'unknown-status', profile, 'unknown', 'NONE', {time: true});
  add(17, 'CRL', 'other', 'unadmitted-rollover', profile, 'listed', 'NONE');
  add(17, 'OCSP', 'other', 'unadmitted-rollover', profile, 'listed', 'NONE');
  add(18, 'OCSP', 'delegate', 'responder-role', profile, 'listed', 'NONE', {opts: {carried: wrongRole}});
  add(19, 'OCSP', 'delegate', 'no-carried-certificate', profile, 'listed', 'NONE', {opts: {carried: null}});
  add(20, 'OCSP', 'delegate', 'no-shown-status', profile, 'listed', 'NONE', {opts: {carried: checkedDelegateDer}});
  const crl = keep('p256-delegate-status-outside-profile', make('CRL', 'ca', algorithms.p256['p256-sha384'], 'absent', {target: 3}));
  add(21, 'OCSP', 'delegate', 'status-crl-outside-profile', profile, 'listed', 'NONE', {opts: {carried: checkedDelegateDer}, extra: {CRL: [crl]}});
  for (const [label, ext, listed] of [
    ['delta', extension('2.5.29.27', integer(4), true), 'REVOKED'],
    ['ca-only', idp(hex('8201ff')), 'CRL_PARTITION_UNSUPPORTED'],
    ['reason-partition', idp(hex('83020640')), 'REVOKED'],
    ['another-point', idp(point('https://elsewhere.example.test/crl')), 'REVOKED']
  ]) {
    add('scope', 'CRL', 'ca', label, profile, 'absent', 'NONE', {opts: {extensions: [ext]}, time: ['delta', 'another-point', 'reason-partition'].includes(label)});
    add('scope', 'CRL', 'ca', label, profile, 'listed', listed, {opts: {extensions: [ext]}, time: true});
  }
  for (const [label, bytes] of [
    ['not-successful', seq(hex('0a0103'))],
    ['other-response-type', seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.4.1.32473.3.2'), octets(seq()))))]
  ]) {
    const id = keep(label, bytes);
    corpus.rows.push({id, number: 'no-statement', family, kind: 'OCSP', record: id, expected: 'NONE'});
  }
}

const load = filename => JSON.parse(readFileSync(new URL('../vectors/' + filename + '.json', import.meta.url)));
const legacy = (number, vector, expected, data = {}) => corpus.rows.push({id: 'row-' + number, number, vector, expected, ...data});
legacy(22, 'slh-rollover', 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
legacy(23, 'slh-delegate', 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED');
legacy(25, 'unreadable-issuer', 'NOT_REVOKED_IN_EVIDENCE/NOT_REVOKED_IN_EVIDENCE none stands latest 100');


// Later signing-certificate records use the complete document fixtures and shared public objects.
const documents = load('raw-status-rules-documents');
for (const [kind, source] of [['CRL', 'revoked-15-short'], ['OCSP', 'ca-revoked-15-short']]) {
  const original = Buffer.from(documents.objects['record-' + source].derBase64, 'base64');
  const unknown = encodedOid('1.3.6.1.4.1.32473.3.1');
  let record;
  if (kind === 'CRL') {
    const fields = children(one(original, 0x30)).map(raw);
    record = seq(fields[0], unknown, fields[2]);
  } else {
    const outer = children(one(original, 0x30)).map(raw);
    const wrapper = children(children(one(outer[1], 0xa0))[0]).map(raw);
    const value = one(wrapper[1], 0x04);
    const fields = children(one(value.bytes.subarray(value.valueStart, value.end), 0x30)).map(raw);
    record = seq(outer[0], tlv(0xa0, seq(wrapper[0], octets(seq(fields[0], unknown, ...fields.slice(2))))));
  }
  const label = 'unread-later-' + kind.toLowerCase();
  keep('record-' + label, record);
  for (const [suffix, records, expected] of [
    ['alone', [label], 'UNSUPPORTED ' + kind + '_SIGNATURE_ALGORITHM_UNSUPPORTED'],
    ['before-good', [label, 'ca-good'], 'UNSUPPORTED ' + kind + '_SIGNATURE_ALGORITHM_UNSUPPORTED'],
    ['after-good', ['ca-good', label], 'UNSUPPORTED ' + kind + '_SIGNATURE_ALGORITHM_UNSUPPORTED'],
    ['conflict', ['ca-good', 'ca-revoked-15-short', label], 'REJECTED CADES_LT_STATUS_CONFLICT'],
    ['revoked', ['ca-revoked-15-short', label], 'REJECTED CADES_LT_REVOKED']
  ]) corpus.rows.push({id: label + '-' + suffix, number: 'later', vector: 'later', corpus: 'raw-status-rules-documents',
    expected, options: {signer: 'clean', level: 'lta', records, tsa: {signature: 'open', archive: 'open'}, document: 'lta',
      formats: ['cades', 'jades', 'pades']}, ocsp: kind === 'OCSP' ? [label] : []});
}

const archive = load('raw-cades-lt');
const base = Buffer.from(archive.signedData['lt-ocsp-and-crl-good'].base64, 'base64');
const [signedType, content] = children(one(base, 0x30));
const fields = children(children(content)[0]);
const signer = children(children(fields.at(-1))[0]).slice(0, 6).map(raw);
const slh = generateKeyPairSync('slh-dsa-sha2-192s'), slhProfile = {algorithm: encodedOid(nist + '3.22'), digest: null};
const slhName = name('Record matrix SLH-DSA CA'), tsa = profiles.ml65.key();
const slhCa = cert(1, slhName, slhName, slh, slh, slhProfile, caExtensions);
const slhTsa = cert(77, slhName, name('Record matrix SLH-DSA TSA'), tsa, slh, slhProfile, tsaExtensions);
const tokenOfSignature = token(one(signer[5], 0x04).bytes.subarray(one(signer[5], 0x04).valueStart), slhName, tsa, slhTsa);
const document = seq(raw(signedType), tlv(0xa0, seq(integer(1), ...fields.slice(1, 4).map(raw),
  set(seq(...signer, tlv(0xa1, attribute('1.2.840.113549.1.9.16.2.14', tokenOfSignature)))))));
corpus.authorities.slh = {ca: keep('slh-ca', slhCa), tsa: keep('slh-tsa', slhTsa)};
legacy(24, 'slh-document', 'MTC_CLASSICAL_ALGORITHM_UNSUPPORTED', {record: keep('slh-document', document)});

corpus.table = [
  {
    "number": 1,
    "reason": "CRL signature outside the profile"
  },
  {
    "number": 2,
    "reason": "OCSP signature outside the profile"
  },
  {
    "number": 3,
    "reason": "CRL unresolved signature algorithm"
  },
  {
    "number": 4,
    "reason": "OCSP unresolved signature algorithm"
  },
  {
    "number": 5,
    "reason": "Delegated responder signature attribution"
  },
  {
    "number": 6,
    "reason": "Algorithm for another key kind"
  },
  {
    "number": 7,
    "reason": "CRL signature under another key"
  },
  {
    "number": 8,
    "reason": "OCSP signature under another key"
  },
  {
    "number": 9,
    "reason": "Signature or envelope form"
  },
  {
    "number": 10,
    "reason": "Nonminimal outer length"
  },
  {
    "number": 11,
    "reason": "CRL naming another issuer"
  },
  {
    "number": 12,
    "reason": "OCSP identifying another certificate"
  },
  {
    "number": 13,
    "reason": "Status referrals"
  },
  {
    "number": 14,
    "reason": "CRL for attribute certificates"
  },
  {
    "number": 15,
    "reason": "Indirect CRL entry issuer"
  },
  {
    "number": 16,
    "reason": "Unknown OCSP status"
  },
  {
    "number": 17,
    "reason": "Unadmitted rollover key"
  },
  {
    "number": 18,
    "reason": "Unacceptable responder role"
  },
  {
    "number": 19,
    "reason": "Missing responder certificate"
  },
  {
    "number": 20,
    "reason": "Unresolved responder status"
  },
  {
    "number": 21,
    "reason": "Responder CRL algorithm"
  },
  {
    "number": 22,
    "reason": "SLH-DSA rollover signer"
  },
  {
    "number": 23,
    "reason": "SLH-DSA delegated responder"
  },
  {
    "number": 24,
    "reason": "Complete document token admission"
  },
  {
    "number": 25,
    "reason": "Additional unreadable issuer certificate"
  },
  {
    "number": 26,
    "reason": "Unreadable primary issuer certificate",
    "unreached": "chainTsaStatus selects a readable CA certificate before calling the status step. Complete document and evidence entries first verify their tokens under a readable admitted CA."
  },
  {
    "number": 27,
    "reason": "Marked responder and incomparable name"
  },
  {
    "number": 28,
    "reason": "Separately named CRL issuer"
  }
];

const laterWork = mkdtempSync(join(process.env.CALL_TEMP ?? tmpdir(), 'record-exits-documents-'));
try {
  const path = join(laterWork, 'documents.json');
  const generator = fileURLToPath(new URL('./later-record-receipts-corpus.mjs', import.meta.url));
  const result = spawnSync(process.execPath, [generator, path, '--record-exits'], {encoding: 'utf8'});
  if (result.status !== 0) throw new Error(result.stderr);
  const {rows, data} = JSON.parse(readFileSync(path, 'utf8'));
  corpus.rows.push(...rows);
  corpus.laterDocuments = data;
} finally {
  rmSync(laterWork, {recursive: true, force: true});
}
const json = JSON.stringify(corpus) + '\n';
writeFileSync(new URL('../vectors/raw-record-exits.json', import.meta.url), json);
