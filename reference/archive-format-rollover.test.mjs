import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {children, one, raw} from './der.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-archive-format-rollover.json');
const vectors = load('raw-archive-format-rollover-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const der = (kind, id) => b64(corpus[kind][id].base64);

const rsa = load('raw-timestamp-der.json').objects;
const signature = signer => ({tsaDer: b64(rsa.tsa.base64), issuerDer: b64(rsa['tsa-ca'].base64),
  policy: {issuerSha256: rsa['tsa-ca'].sha256, tsaSha256: rsa.tsa.sha256, policyOid: '1.3.6.1.4.1.55555.3161.1',
    maxAccuracyMicros: 2000000, ...(signer ? {crlSignerSha256: corpus.signers[signer].sha256} : {})},
  ...(signer ? {crlSignerDer: der('signers', signer)} : {})});
const entry = e => {
  const ca = corpus.tsas[e.tsa].ca, field = e.crlSigner ? 'crl' : e.ocspSigner ? 'ocsp' : null;
  return {tsaDer: der('tsas', e.tsa), issuerDer: der('cas', ca),
    policy: {issuerSha256: corpus.cas[ca].sha256, tsaSha256: corpus.tsas[e.tsa].sha256, policyOid: corpus.policyOid,
      maxAccuracyMicros: 2000000, ...(e.admit ? {admitSlhDsa: true} : {}),
      ...(field ? {[`${field}SignerSha256`]: corpus.signers[e.pin].sha256} : {})},
    ...(field ? {[`${field}SignerDer`]: der('signers', e[`${field}Signer`])} : {})};
};

// The carried part of a document: what the generator added is removed.
const all = nodes => nodes.map(node => Buffer.from(raw(node)));
const tlv = (tag, ...parts) => {
  const value = Buffer.concat(parts), size = [];
  for (let n = value.length; n > 0; n = Math.floor(n / 256)) size.unshift(n & 255);
  return Buffer.concat([Buffer.from(value.length < 128 ? [tag, value.length] : [tag, 128 | size.length, ...size]), value]);
};
const cut = {
  // The members of SignedData.crls that the merged document does not have, and the archive-time-stamp-v3 attribute.
  cades: bytes => {
    const outer = children(one(bytes, 0x30)), sd = children(children(outer[1])[0]), si = children(children(sd[5])[0]);
    const archive = Buffer.from('060604008d450204', 'hex');
    const signedData = d => children(children(children(one(d, 0x30))[1])[0]);
    const kept = all(children(signedData(mergedDocument('cades'))[4]));
    const unsigned = all(children(si[6])).filter(a => !Buffer.from(raw(children(one(a, 0x30))[0])).equals(archive));
    return tlv(0x30, raw(outer[0]), tlv(0xa0, tlv(0x30, ...all(sd.slice(0, 4)), tlv(0xa1, ...all(children(sd[4])).filter(c => kept.some(k => k.equals(c)))),
      tlv(0x31, tlv(0x30, ...all(si.slice(0, 6)), tlv(0xa1, ...unsigned))))));
  },
  // The incremental updates.
  pades: bytes => bytes.subarray(0, corpus.carried.pades.bytes),
  // The arcTst and the anyValData.
  jades: bytes => {
    const jws = JSON.parse(bytes);
    jws.header.etsiU = jws.header.etsiU.slice(0, -2);
    return Buffer.from(JSON.stringify(jws));
  }
};
const settings = {
  cades: ['raw-cades-lt.json', 'raw-cades-lt-cases.json', (c, bytes) => assessCadesMtcSignature({signedDataDer: bytes,
    documentDer: b64(c.document.base64), ...c.shared})],
  pades: ['raw-pades.json', 'raw-pades-cases.json', (c, bytes) => assessPadesMtcSignature({pdfBytes: bytes, ...c.shared})],
  jades: ['raw-jades.json', 'raw-jades-cases.json', (c, bytes) => assessJadesMtcSignature({jwsJson: bytes.toString('utf8'), ...c.shared})]
};
const assess = (format, bytes, more, evaluatedAt = vectors.evaluatedAt[format]) => {
  const [file, casesFile, run] = settings[format], base = load(file), {defaults} = load(casesFile);
  assert.equal(defaults.evaluatedAt, vectors.evaluatedAt[format]);
  const issuerDer = b64(base.certificates.ca.base64);
  return run({...base, shared: {certificateDer: b64(base.certificates.target.base64), mtcPolicy: base.mtcPolicy,
    lt: {issuerDer, evaluatedAt, mtcPolicy: base.mtcPolicy,
      statusPolicy: {issuerSha256: sha(issuerDer), sourceId: defaults.sourceId, crlDistributionPoint: base.crlDistributionPoint,
        compromiseMode: defaults.compromiseMode}}, ...more}}, bytes);
};
const mergedDocument = format => {
  const {corpus: file, id} = corpus.carried[format], base = load(file.replace('vectors/', ''));
  return format === 'cades' ? b64(base.signedData[id].base64) : format === 'pades' ? b64(base.pdf[id].base64)
    : Buffer.from(base.jws[id].json, 'utf8');
};

test('archive format corpus records exact bytes and carries the merged documents', () => {
  assert.equal(corpus.format, 'original-archive-format-rollover-corpus-v1');
  assert.equal(vectors.format, 'original-archive-format-rollover-cases-v1');
  for (const item of [...['cas', 'tsas', 'signers', 'delegates'].flatMap(k => Object.values(corpus[k])),
    ...Object.values(corpus.documents).flatMap(d => Object.values(d))]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
  for (const [format, carried] of Object.entries(corpus.carried)) {
    const bytes = mergedDocument(format);
    assert.equal(bytes.length, carried.bytes);
    assert.equal(sha(bytes), carried.sha256);
  }
  // The largest token and the bytes that its /Contents reserves.
  const sizes = Object.entries(corpus.contentsBytes);
  assert.ok(sizes.every(([, x]) => x.token <= x.reserved));
  assert.equal(sizes.sort((a, b) => b[1].token - a[1].token)[0][0], 'largest-slh-dsa-ca');
});

// The claimed upper bounds of the archive timestamps in a result, wherever the format reports them.
const archiveBounds = result => [...new Set(JSON.stringify(result.archiveTimestamps ?? result.documentTimestamps,
  (k, v) => (typeof v === 'bigint' ? String(v) : v)).match(/"claimedUpperBoundMicros":"?\d+/g).map(x => BigInt(x.match(/\d+/)[0])))];
const label = r => (r.reason ? `${r.decision}/${r.reason}` : r.decision);
for (const vector of vectors.cases) test(vector.id, () => {
  const bytes = b64(corpus.documents[vector.format][vector.document].base64);
  if (vector.id.endsWith('-carried-document')) {
    const carried = cut[vector.format](bytes);
    assert.equal(sha(carried), corpus.carried[vector.format].sha256);
    const result = assess(vector.format, carried, {timestamp: signature()});
    assert.match(result.decision, /_LT_BOUND_CLAIMS$/);
    assert.deepEqual(result, assess(vector.format, mergedDocument(vector.format), {timestamp: signature()}));
    return;
  }
  const cover = vector.coverUpperBound;
  const evaluate = archive => assess(vector.format, bytes, {timestamp: signature(vector.signatureSigner), archive: archive.map(entry),
    ...(cover === undefined ? {} : {classicalCoverage: () => ({coverUpperBound: cover})})}, vector.evaluatedAt);
  const result = evaluate(vector.archive);
  // The coverage a case gives is the claimed upper bound of the archive timestamp itself.
  if (cover !== undefined) assert.deepEqual(archiveBounds(result), [BigInt(cover) * 1000000n]);
  if (vector.expected !== 'UNCHANGED') { assert.equal(label(result), vector.expected); return; }
  assert.match(result.decision, /_LTA_BOUND_CLAIMS$/);
  assert.deepEqual(result, evaluate(vector.archive.map(({tsa, admit}) => ({tsa, admit}))));
});
