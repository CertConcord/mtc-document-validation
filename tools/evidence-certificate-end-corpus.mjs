// Writes vectors/raw-evidence-certificate-end.json: CAdES, PAdES and JAdES documents whose evidence certificates (a TSA, the CA of a
// TSA, a delegated OCSP responder) end before the evaluation time, with and without later evidence (profile sections P6.2 and P6.3).
// Every signature is ML-DSA. Every key is generated in memory and discarded; only public certificates, documents and records are
// written. The corpus is generated once and frozen.
// Usage: node tools/evidence-certificate-end-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const OUTPUT = process.argv[2] ?? new URL('../vectors/raw-evidence-certificate-end.json', import.meta.url);
const TYPE = 'ml-dsa-87';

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
const digest = (name, ...parts) => createHash(name).update(cat(...parts)).digest();
const sha256 = (...parts) => digest('sha256', ...parts), sha512 = (...parts) => digest('sha512', ...parts);
const hash = {sha256: [sha256, seq(oid('2.16.840.1.101.3.4.2.1'))], sha512: [sha512, seq(oid('2.16.840.1.101.3.4.2.3'))]};
const stampText = seconds => `${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const time = seconds => tlv(0x18, Buffer.from(stampText(seconds)));
const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), base64: bytes.toString('base64')});

const OID = {signedData: oid('1.2.840.113549.1.7.2'), data: oid('1.2.840.113549.1.7.1'), tstInfo: oid('1.2.840.113549.1.9.16.1.4'),
  contentType: oid('1.2.840.113549.1.9.3'), messageDigest: oid('1.2.840.113549.1.9.4'),
  signingCertificateV2: oid('1.2.840.113549.1.9.16.2.47'), signatureTimeStamp: oid('1.2.840.113549.1.9.16.2.14'),
  archiveTimeStampV3: oid('0.4.0.1733.2.4'), hashIndexV3: oid('0.4.0.19122.1.5'), externalEvidence: oid('1.2.840.113549.1.9.16.2.50'),
  riOcsp: oid('1.3.6.1.5.5.7.16.2'), ocspBasic: oid('1.3.6.1.5.5.7.48.1.1')};
// RFC 9881 section 2 and RFC 9882: ML-DSA-87 without parameters.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync(TYPE);
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  // An ML-DSA-87 public key has 2592 bytes.
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// Certificates. Every time below is in seconds after the signature timestamp T; a certificate without its own end lasts to LONG.
const VERSION = tlv(0xa0, integer(2));
const T = 1796000000, LONG = 2082758400;
const END = {short: T + 1000, target: T + 1500, responder: T + 2000, middle: T + 3000};
const utc = s => tlv(0x17, Buffer.from(stampText(s).slice(2)));
const validity = (end = LONG) => seq(tlv(0x17, Buffer.from('260101000000Z')), utc(end));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions, end) => signed(seq(VERSION, integer(serial), ALGORITHM, issuer,
  validity(end), subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);

// One MTC CA and one log whose entries are each cosigned as their own one-entry subtree.
const FIRST = 1n << 48n, LAST = FIRST + 255n, CA_ID = hex('81fd5919'), ARC = 'oid/1.3.6.1.4.1.32473.25';
const CRL_URI = 'https://status.example.test/evidence-certificate-end.crl';
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), signerKey = key(), responderKey = key();
const superiorName = name('Synthetic evidence end superior'), signerName = name('Evidence end document signer');
const responderName = name('Evidence end OCSP responder');
const range = extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(FIRST), integer(LAST)));
const ca = certify(2, superiorName, superiorKey, caName, caKey, [...CA, range]);
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const mtc = (serial, subject, k, extensions, end) => {
  const index = Number(serial & (FIRST - 1n)), fields = tlv(0xa3, seq(...extensions));
  const leaf = sha256(hex('00'), hex('00000001'), VERSION, caName, validity(end), subject, ALGORITHM, octets(sha256(k.spki)), fields);
  const cosigner = Buffer.from(ARC), origin = Buffer.from(`${ARC}.0.1`);
  const signature = sign(null, cat(Buffer.from('subtree/v1\n\0', 'ascii'), Buffer.from([cosigner.length]), cosigner, uint(0, 8),
    Buffer.from([origin.length]), origin, uint(index, 8), uint(index + 1, 8), leaf), caKey.privateKey);
  const row = cat(Buffer.from([CA_ID.length]), CA_ID, uint(signature.length, 2), signature);
  return {serial, der: seq(seq(VERSION, integer(serial), MTC_PROOF, caName, validity(end), subject, k.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(index, 6), uint(index + 1, 6), uint(0, 2), uint(row.length, 3), row)))};
};
const targetExtensions = [keyUsage(0x80, 7),
  extension('2.5.29.31', seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(CRL_URI, 'ascii')))))), false)];
const targets = {target: mtc(FIRST, signerName, signerKey, targetExtensions),
  'target-short': mtc(FIRST + 1n, signerName, signerKey, targetExtensions, END.target)};
const responder = mtc(FIRST + 2n, responderName, responderKey, [keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false),
  extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false)], END.responder);
const policy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(FIRST), maxSerial: String(LAST),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};

// Each TSA is under its own CA. short and middle end early; of short-ca and middle-ca only the CA ends early.
const POLICY = '1.3.6.1.4.1.55555.3161.33';
const authority = (label, serial, end, caEnd) => {
  const issuerKey = key(), own = key(), issuerName = name(`Synthetic evidence end ${label} TSA CA`);
  return {serial, issuerKey, issuerName, own, issuer: certify(1, issuerName, issuerKey, issuerName, issuerKey, CA, caEnd),
    tsa: certify(serial, issuerName, issuerKey, name(`Synthetic evidence end ${label} TSA`), own, [extension('2.5.29.19', seq()),
      keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))], end)};
};
const tsas = {short: authority('short', 3401, END.short), 'short-ca': authority('short CA', 3402, LONG, END.short),
  middle: authority('middle', 3403, END.middle), 'middle-ca': authority('middle CA', 3404, LONG, END.middle), last: authority('last', 3405)};
let tokenSerial = 1;
const token = (id, covered, genTime, imprint, unsigned = []) => {
  const a = tsas[id], [imprintOf, imprintAlgorithm] = hash[imprint];
  const info = seq(integer(1), oid(POLICY), seq(imprintAlgorithm, octets(imprintOf(covered))), integer(tokenSerial++), time(T + genTime), seq(integer(1)));
  const attributes = set(seq(OID.contentType, set(OID.tstInfo)), seq(OID.messageDigest, set(octets(sha512(info)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(a.tsa))))))));
  const signerInfo = seq(integer(1), seq(a.issuerName, integer(a.serial)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, a.own.privateKey)), ...(unsigned.length ? [tlv(0xa1, ...unsigned)] : []));
  return seq(OID.signedData, tlv(0xa0, seq(integer(3), set(hash.sha512[1]), seq(OID.tstInfo, tlv(0xa0, octets(info))), tlv(0xa0, a.tsa), set(signerInfo))));
};

// Status records. entries: [{serial, at, reason}]; extensions: CRL extensions; cutoff: archiveCutoff of a SingleResponse.
const WEEK = 7 * 86400;
const crl = (issued, entries = [], extensions = [], by = {name: caName, key: caKey}) => signed(seq(integer(1), ALGORITHM, by.name, time(issued),
  time(issued + WEEK), ...(entries.length ? [seq(...entries.map(({serial, at, reason}) => seq(integer(serial), time(at),
    ...(reason === undefined ? [] : [seq(extension('2.5.29.21', tlv(0x0a, Buffer.from([reason])), false))]))))] : []),
  ...(extensions.length ? [tlv(0xa0, seq(...extensions))] : [])), by.key);
const GOOD = hex('8000'), revoked = at => tlv(0xa1, time(at));
// A response of the delegated responder about one certificate.
const ocsp = (issued, {serial}, {status = GOOD, cutoff} = {}) => {
  const single = seq(seq(hash.sha256[1], octets(sha256(caName)), octets(sha256(caKey.bits)), integer(serial)), status, time(issued),
    tlv(0xa0, time(issued + WEEK)), ...(cutoff === undefined ? [] : [tlv(0xa1, seq(extension('1.3.6.1.5.5.7.48.1.6', time(cutoff), false)))]));
  const data = seq(tlv(0xa1, responderName), time(issued), seq(single));
  return seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(seq(data, ALGORITHM, bits(sign(null, data, responderKey.privateKey)))))));
};
const O = (issued, about, options) => ({kind: 'OCSP', issued, der: ocsp(issued, about, options)});
const C = (issued, ...rest) => ({kind: 'CRL', issued, der: crl(issued, ...rest)});

// Records. The CRLs are later records: they are added after the archive evidence.
const tsaCrl = (id, entry) => C(T + 2500, [{serial: tsas[id].serial, at: T + 400, ...entry}], [],
  {name: tsas[id].issuerName, key: tsas[id].issuerKey});
const records = {crl: C(T + 10), ocsp: O(T + 10, targets.target), 'ocsp-target-short': O(T + 10, targets['target-short']),
  'signer-revoked': C(T + 1900, [{serial: targets.target.serial, at: T - 100}]), 'tsa-revoked': tsaCrl('middle', {reason: 4}),
  'tsa-ca-revoked': tsaCrl('middle-ca', {reason: 4}), 'tsa-held': tsaCrl('middle', {reason: 6})};

// Documents. The proven upper bound of every timestamp is one second after its genTime. archive: [TSA, genTime], the parallel tokens
// of one arcTst in one list. evidence: the TSA of the evidence records, then one list for each
// record with the times of the timestamps of each parallel value.
const FORMATS = ['cades', 'pades', 'jades'], CADES = ['cades'], JADES = ['jades'];
const DOCUMENTS = {
  'signature-tsa': [FORMATS, {tsa: 'short'}],
  'signature-tsa-covered': [FORMATS, {tsa: 'short', archive: [['last', 999]]}],
  'signature-tsa-late': [FORMATS, {tsa: 'short', archive: [['last', 1000]]}],
  'archive-tsa': [FORMATS, {tsa: 'short', archive: [['middle', 500]]}],
  'archive-tsa-covered': [FORMATS, {tsa: 'short', archive: [['middle', 500], ['last', 2999]]}],
  'archive-tsa-late': [FORMATS, {tsa: 'short', archive: [['middle', 500], ['last', 3000]]}],
  'signature-tsa-ca': [FORMATS, {tsa: 'short-ca'}],
  'signature-tsa-ca-covered': [CADES, {tsa: 'short-ca', archive: [['last', 999]]}],
  'archive-tsa-ca': [FORMATS, {tsa: 'short', archive: [['middle-ca', 500]]}],
  'parallel-in-time': [JADES, {tsa: 'short', archive: [[['middle', 998], ['last', 999]]]}],
  'parallel-late': [JADES, {tsa: 'short', archive: [[['middle', 999], ['last', 1000]]]}],
  // The other order: a check of the first token alone, or of the last one alone, misses one of the two orders.
  'parallel-reversed': [JADES, {tsa: 'short', archive: [[['last', 999], ['middle', 998]]]}],
  'parallel-reversed-ca': [JADES, {tsa: 'short', archive: [[['last', 999], ['middle-ca', 998]]]}],
  'parallel-reversed-covered': [JADES, {tsa: 'short', archive: [[['last', 999], ['middle', 998]], ['last', 2999]]}],
  'parallel-reversed-ca-covered': [JADES, {tsa: 'short', archive: [[['last', 999], ['middle-ca', 998]], ['last', 2999]]}],
  'parallel-reversed-covered-late': [JADES, {tsa: 'short', archive: [[['last', 999], ['middle', 998]], ['last', 3000]]}],
  'parallel-reversed-late': [JADES, {tsa: 'short', archive: [[['last', 1000], ['middle', 999]]]}],
  'evidence-covered': [CADES, {tsa: 'short', evidence: ['last', [[999]]]}],
  'evidence-late': [CADES, {tsa: 'short', evidence: ['last', [[1000]]]}],
  'evidence-tsa': [CADES, {tsa: 'short', evidence: ['middle', [[500]]]}],
  'evidence-renewed-same-tsa': [CADES, {tsa: 'short', evidence: ['middle', [[500, 2999]]]}],
  'evidence-renewed': [CADES, {tsa: 'short', evidence: ['last', [[500, 2000]]]}],
  'evidence-parallel-late': [CADES, {tsa: 'short', evidence: ['last', [[500], [1000]]]}],
  // The renewed value is longer, so DER puts it after the late one.
  'evidence-parallel-late-first': [CADES, {tsa: 'short', evidence: ['last', [[1000], [500, 700]]]}],
  'evidence-two-records': [CADES, {tsa: 'short', evidence: ['last', [[999]], [[1500]]]}],
  'archive-then-evidence': [CADES, {tsa: 'short', archive: [['middle', 500]], evidence: ['last', [[2999]]]}],
  'archive-then-evidence-late': [CADES, {tsa: 'short', archive: [['middle', 500]], evidence: ['last', [[3000]]]}],
  'archive-tsa-revoked': [FORMATS, {tsa: 'short', archive: [['middle', 500]], later: 'tsa-revoked'}],
  'archive-tsa-ca-revoked': [CADES, {tsa: 'short', archive: [['middle-ca', 500]], later: 'tsa-ca-revoked'}],
  'archive-tsa-held': [FORMATS, {tsa: 'short', archive: [['middle', 500]], later: 'tsa-held'}],
  'archive-tsa-signer-revoked': [FORMATS, {tsa: 'short', archive: [['middle', 500]], later: 'signer-revoked'}],
  responder: [FORMATS, {record: 'ocsp'}],
  'responder-covered': [FORMATS, {record: 'ocsp', archive: [['last', 1999]]}],
  'responder-late': [FORMATS, {record: 'ocsp', archive: [['last', 2000]]}],
  'responder-parallel': [JADES, {record: 'ocsp', archive: [[['last', 1999], ['middle', 1998]]]}],
  'responder-parallel-late': [JADES, {record: 'ocsp', archive: [[['last', 2000], ['middle', 1999]]]}],
  'responder-evidence': [CADES, {record: 'ocsp', evidence: ['last', [[1999]]]}],
  'responder-evidence-late': [CADES, {record: 'ocsp', evidence: ['last', [[2000]]]}],
  'responder-signer-revoked': [FORMATS, {record: 'ocsp', archive: [['last', 1950]], later: 'signer-revoked'}],
  'responder-and-target': [FORMATS, {target: 'target-short', record: 'ocsp-target-short'}],
  'responder-and-tsa': [CADES, {tsa: 'short', record: 'ocsp'}]
};
// What the builders use: b.record is protected by the archive evidence, b.later is added after it.
const build = ({target = 'target', tsa = 'last', record = 'crl', archive = [], evidence, later}) => {
  const path = [ca, ...(records[record].kind === 'OCSP' ? [responder.der] : [])], tsaPath = [tsas[tsa].tsa, tsas[tsa].issuer];
  return {signer: targets[target], tsa, record: records[record], path, tsaPath, certs: [targets[target].der, ...path, ...tsaPath],
    archive, evidence, later: later === undefined ? [] : [records[later]]};
};

// CMS signature over a detached document; the signature timestamp has a SHA-256 imprint.
const member = r => (r.kind === 'CRL' ? r.der : tlv(0xa1, OID.riOcsp, r.der));
const cms = ({signer, tsa, certs, record}, content, {extra = [], later = [], only = false} = {}, reuse) => {
  const attributes = set(seq(OID.contentType, set(OID.data)), seq(OID.messageDigest, set(octets(sha512(content)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(signer.der))))))));
  const s = reuse ?? (() => {
    const signature = sign(null, attributes, signerKey.privateKey), value = token(tsa, signature, 0, 'sha256');
    return {signature, value, stamp: seq(OID.signatureTimeStamp, set(value))};
  })();
  const fields = [integer(1), seq(caName, integer(signer.serial)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM, octets(s.signature)];
  const bytes = seq(OID.signedData, tlv(0xa0, seq(integer(!only && record.kind === 'OCSP' ? 5 : 1), set(hash.sha512[1]), seq(OID.data),
    tlv(0xa0, ...(only ? [signer.der] : [...certs]).sort(Buffer.compare)),
    ...(only ? [] : [tlv(0xa1, ...[record, ...later].map(member).sort(Buffer.compare))]),
    set(seq(...fields, tlv(0xa1, ...[s.stamp, ...extra.map(x => x.attribute)].sort(Buffer.compare)))))));
  return {...s, bytes, fields};
};

// CAdES: EN 319 122-1 clause 5.5.3, archive-time-stamp-v3 with ats-hash-index-v3 over every unsigned value before it.
const cadesDocument = Buffer.from('CertConcord synthetic CAdES document for evidence certificate ends\n', 'utf8');
const cades = b => {
  const lt = cms(b, cadesDocument), over = value => octets(sha512(value)), extra = [];
  for (const [tsa, at] of b.archive) {
    // In the order of the attributes in the SET.
    const unsigned = [{attribute: lt.stamp, hashed: cat(OID.signatureTimeStamp, lt.value)}, ...extra]
      .sort((x, y) => Buffer.compare(x.attribute, y.attribute)).map(x => x.hashed);
    const index = seq(hash.sha512[1], seq(...[...b.certs].sort(Buffer.compare).map(over)), seq(over(member(b.record))),
      seq(...unsigned.map(over)));
    const value = token(tsa, cat(OID.data, sha512(cadesDocument), ...lt.fields, index), at, 'sha512', [seq(OID.hashIndexV3, set(index))]);
    extra.push({hashed: cat(OID.archiveTimeStampV3, value), attribute: seq(OID.archiveTimeStampV3, set(value))});
  }
  const encode = () => cms(b, cadesDocument, {extra, later: b.later}, lt).bytes, [tsa, ...records] = b.evidence ?? [];
  // Each record covers the ContentInfo with the records before it.
  for (const values of records) extra.push({attribute: evidence(encode(), tsa, values)});
  return encode();
};
// CAdES-E-ERS: an external-evidence-records attribute over the ContentInfo without it and the document (RFC 4998). Each value
// is a list of times; a later time in it is a timestamp renewal, which covers the timestamp before it.
const evidence = (contentInfo, tsa, values) => {
  const leaves = [sha256(contentInfo), sha256(cadesDocument)].sort(Buffer.compare);
  return seq(OID.externalEvidence, set(...values.map(times => {
    let last = null;
    const chain = times.map(at => {
      const first = last === null;
      last = token(tsa, first ? cat(...leaves) : last, at, 'sha256');
      return first ? seq(tlv(0xa2, seq(...leaves.map(octets))), last) : seq(last);
    });
    return seq(integer(1), seq(hash.sha256[1]), seq(seq(...chain)));
  })));
};

// JAdES: ETSI TS 119 182-1, ML-DSA per RFC 9964.
const jades = b => {
  const encode = object => Buffer.from(JSON.stringify(object)).toString('base64url'), b64 = bytes => bytes.toString('base64');
  const values = list => list.map(c => ({x509Cert: b64(c)}));
  const protectedHeader = encode({alg: 'ML-DSA-87', 'x5t#S256': sha256(b.signer.der).toString('base64url'), x5c: [b64(b.signer.der)], iat: T - 60});
  const payload = Buffer.from('CertConcord synthetic JAdES document for evidence certificate ends\n', 'utf8').toString('base64url');
  const signature = sign(null, Buffer.from(`${protectedHeader}.${payload}`, 'ascii'), signerKey.privateKey).toString('base64url');
  const stamp = (tokens, covered, imprint) => ({tstTokens: tokens.map(([id, at]) => ({val: b64(token(id, Buffer.from(covered, 'ascii'), at, imprint))}))});
  const etsiU = [encode({sigTst: stamp([[b.tsa, 0]], signature, 'sha256')}), encode({tstVD: {xVals: values(b.tsaPath)}}),
    encode({xVals: values(b.path)}), encode({rVals: {[b.record.kind === 'CRL' ? 'crlVals' : 'ocspVals']: [b64(b.record.der)]}})];
  for (const s of b.archive)
    etsiU.push(encode({arcTst: stamp(Array.isArray(s[0]) ? s : [s], `${payload}.${protectedHeader}.${signature}.${etsiU.join('')}`, 'sha512')}));
  for (const r of b.later) etsiU.push(encode({anyValData: {rVals: {crlVals: [b64(r.der)]}}}));
  return Buffer.from(JSON.stringify({payload, protected: protectedHeader, header: {etsiU}, signature}), 'utf8');
};

// PAdES: a signed PDF 1.7 file, then incremental updates with the DSS and the document timestamp.
const append = (bytes, objects, size) => {
  const prefix = bytes.toString('latin1'), previous = /startxref\n(\d+)\n%%EOF\n$/.exec(prefix)?.[1];
  let body = '';
  const offsets = [];
  for (const [number, object] of objects) {
    offsets.push([number, prefix.length + body.length]);
    body += `${number} 0 obj\n${object}\nendobj\n`;
  }
  const at = prefix.length + body.length;
  body += `xref\n${previous === undefined ? '0 1\n0000000000 65535 f \n' : ''}` +
    offsets.sort((a, b) => a[0] - b[0]).map(([n, o]) => `${n} 1\n${String(o).padStart(10, '0')} 00000 n \n`).join('') +
    `trailer\n<</Size ${size}/Root 1 0 R${previous === undefined ? '' : `/Prev ${previous}`}>>\nstartxref\n${at}\n%%EOF\n`;
  return Buffer.from(prefix + body, 'latin1');
};
const RANGE = '/ByteRange [0 0000000000 0000000000 0000000000]';
const reserved = size => Math.ceil((size + 64) / 1024) * 1024;
// Fills the last /ByteRange and /Contents of out with what make returns for the bytes outside /Contents.
const fill = (out, reserve, make) => {
  const text = out.toString('latin1'), empty = `/Contents<${'0'.repeat(2 * reserve)}>`;
  const a = text.lastIndexOf(empty) + 9, b = a + 2 * reserve + 2, digits = v => String(v).padStart(10, '0');
  out.write(`/ByteRange [0 ${digits(a)} ${digits(b)} ${digits(out.length - b)}]`, text.lastIndexOf(RANGE), 'latin1');
  const value = make(cat(out.subarray(0, a), out.subarray(b)));
  if (value.length > reserve) throw new Error('value exceeds /Contents');
  out.write(value.toString('hex'), a + 1, 'latin1');
  return out;
};
const stream = bytes => `<</Length ${bytes.length}>>\nstream\n${bytes.toString('latin1')}\nendstream`;
const catalog = (fields, dss) => `<</Type/Catalog/Pages 2 0 R/AcroForm<</Fields[${fields}]/SigFlags 3>>${dss ? `/DSS ${dss} 0 R` : ''}>>`;
const page = annotations => `<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]/Annots[${annotations}]>>`;
const widget = (label, value) => `<</Type/Annot/Subtype/Widget/FT/Sig/Rect[0 0 0 0]/F 132/P 3 0 R/T(${label})/V ${value} 0 R>>`;
const pades = b => {
  const signature = content => cms(b, content, {only: true}).bytes;
  const room = reserved(signature(Buffer.alloc(0)).length);
  let out = append(Buffer.from('%PDF-1.7\n%\xe2\xe3\xcf\xd3\n', 'latin1'), [[1, catalog('4 0 R')], [2, '<</Type/Pages/Kids[3 0 R]/Count 1>>'],
    [3, page('4 0 R')], [4, widget('Signature1', 5)],
    [5, `<</Type/Sig/Filter/Adobe.PPKLite/SubFilter/ETSI.CAdES.detached/M(D:${stampText(T - 60)})${RANGE}/Contents<${'0'.repeat(2 * room)}>>>`]], 9);
  out = fill(out, room, signature);
  const values = [...b.certs, b.record.der], last = 9 + values.length, crls = b.record.kind === 'CRL';
  const store = (later = []) => `<</Type/DSS/Certs[${b.certs.map((_, i) => `${10 + i} 0 R`).join(' ')}]` +
    `/CRLs[${[...(crls ? [last] : []), ...later].map(n => `${n} 0 R`).join(' ')}]/OCSPs[${crls ? '' : `${last} 0 R`}]>>`;
  out = append(out, [[1, catalog('4 0 R', 9)], [9, store()], ...values.map((bytes, i) => [10 + i, stream(bytes)])], last + 1);
  let fields = '4 0 R', next = last + 1, dss = 9;
  for (const [tsa, at] of b.archive) {
    // A later document timestamp follows a DSS revision, here one with the same values.
    if (next > last + 1) {
      dss = next++;
      out = append(out, [[1, catalog(fields, dss)], [dss, store()]], next);
    }
    const stampRoom = reserved(token(tsa, Buffer.alloc(0), at, 'sha512').length);
    fields += ` ${next} 0 R`;
    out = append(out, [[1, catalog(fields, dss)], [3, page(fields)], [next, widget(`DocTimeStamp${next}`, next + 1)],
      [next + 1, `<</Type/DocTimeStamp/Filter/Adobe.PPKLite/SubFilter/ETSI.RFC3161${RANGE}/Contents<${'0'.repeat(2 * stampRoom)}>>>`]], next + 2);
    out = fill(out, stampRoom, covered => token(tsa, covered, at, 'sha512'));
    next += 2;
  }
  if (b.later.length) out = append(out, [[1, catalog(fields, next)], [next, store(b.later.map((_, i) => next + 1 + i))],
    ...b.later.map((r, i) => [next + 1 + i, stream(r.der)])], next + 1 + b.later.length);
  return out;
};

const make = {cades, pades, jades}, documents = {};
for (const [id, [formats, plan]] of Object.entries(DOCUMENTS)) {
  const b = build(plan);
  documents[id] = {target: plan.target ?? 'target', record: plan.record ?? 'crl', timestamp: b.tsa,
    ...(b.archive.length ? {archive: [...new Set(b.archive.flatMap(s => (Array.isArray(s[0]) ? s : [s])).map(s => s[0]))]} : {}),
    ...(b.evidence ? {evidence: b.evidence[0]} : {}), ...Object.fromEntries(formats.map(f => [f, item(make[f](b))]))};
}
const each = (object, f) => Object.fromEntries(Object.entries(object).map(([id, v]) => [id, f(v)]));
const corpus = {format: 'original-evidence-certificate-end-corpus-v1',
  description: 'ML-DSA-87 CAdES, PAdES and JAdES documents evaluated after the end of a TSA certificate, of the CA certificate of a TSA or of a delegated OCSP responder certificate, with later evidence from before and after that end.',
  signatureTimestamp: T, ends: END, policyOid: POLICY, crlDistributionPoint: CRL_URI, mtcPolicy: policy, document: item(cadesDocument),
  certificates: {ca: item(ca), ...each(targets, x => item(x.der)), responder: item(responder.der)},
  tsas: each(tsas, a => ({tsa: item(a.tsa), issuer: item(a.issuer)})),
  records: each(records, r => ({kind: r.kind, issuedAt: r.issued, ...item(r.der)})), documents};
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
console.log(`${Object.keys(documents).length} documents`);
