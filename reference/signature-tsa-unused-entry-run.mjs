// The rows of vectors/raw-signature-tsa-unused-entry.json: each document with an archive entry of the signature TSA that no
// archive timestamp uses, under each CA certificate of the corpus (or none), and chainTsaStatus with the entries of CHAIN. Usage: node reference/signature-tsa-unused-entry-run.mjs
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
import {chainTsaStatus} from './archive-tsa-status.mjs';
import {children, one, raw} from './der.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
export const corpus = load('raw-signature-tsa-unused-entry.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const rsa = load('raw-timestamp-der.json').objects;
const tsaDer = b64(rsa.tsa.base64);
const entry = (tsa, issuerDer, policyOid) => ({tsaDer: tsa, issuerDer, policy: {issuerSha256: sha(issuerDer), tsaSha256: sha(tsa),
  policyOid, maxAccuracyMicros: 2000000}});
const signature = entry(tsaDer, b64(rsa['tsa-ca'].base64), '1.3.6.1.4.1.55555.3161.1');
const archived = entry(b64(corpus.tsas.tA.base64), b64(corpus.cas.A.base64), corpus.policyOid);
const settings = {
  cades: ['raw-cades-lt.json', 'raw-cades-lt-cases.json', (c, bytes, shared) => assessCadesMtcSignature({signedDataDer: bytes,
    documentDer: b64(c.document.base64), ...shared})],
  pades: ['raw-pades.json', 'raw-pades-cases.json', (c, bytes, shared) => assessPadesMtcSignature({pdfBytes: bytes, ...shared})],
  jades: ['raw-jades.json', 'raw-jades-cases.json', (c, bytes, shared) => assessJadesMtcSignature({jwsJson: bytes.toString('utf8'), ...shared})]
};
export const ENTRIES = ['none', 'own', 'new', 'unreadable', 'marked'];
// own-time and new-time: the certificates own and new with the top bit of the fourth octet of their notAfter set (a time
// fault of profile section P1.2.20); the signature over them no longer matters, as the entries pin them by their hash.
export const TIME_ENTRIES = ['own-time', 'new-time'];
const timeMarked = der => {
  const out = Buffer.from(der);
  let at = -1;
  for (let i = 0, n = 0; i < out.length - 15; i++) {
    if ((out[i] === 0x17 && out[i + 1] === 13 && out[i + 14] === 0x5a) || (out[i] === 0x18 && out[i + 1] === 15 && out[i + 16] === 0x5a)) {
      if (++n === 2) { at = i + 2; break; }
    }
  }
  if (at < 0) throw new Error('notAfter not found');
  out[at + 3] |= 0x80;
  return out;
};
// own-short: own with the validity 2026-01-01 to 2026-11-01 and an SPKI without the NULL parameter of rsaEncryption; the
// name and the key bits stay, the signature over it no longer matters.
const tlv = (tag, ...parts) => {
  const value = Buffer.concat(parts), n = value.length;
  const len = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff];
  return Buffer.concat([Buffer.from([tag, ...len]), value]);
};
const shortened = der => {
  const [tbs, alg, sig] = children(one(der, 0x30));
  const fields = children(tbs).map(raw);
  const utc = s => tlv(0x17, Buffer.from(s, 'ascii'));
  fields[4] = tlv(0x30, utc('260101000000Z'), utc('261101000000Z'));
  const [spkiAlg, bits] = children(one(fields[6], 0x30));
  fields[6] = tlv(0x30, tlv(0x30, raw(children(spkiAlg)[0])), raw(bits));
  return tlv(0x30, tlv(0x30, ...fields), raw(alg), raw(sig));
};
const issuerBytes = id => (id.endsWith('-time') ? timeMarked(b64(corpus.issuers[id.slice(0, -5)].base64))
  : id === 'own-short' ? shortened(b64(corpus.issuers.own.base64)) : b64(corpus.issuers[id].base64));
const label = r => (r.reason ? `${r.decision}/${r.reason}` : r.decision);
export function documentRow(format, record, issuer, evaluatedAt = null) {
  const [file, casesFile, run] = settings[format], base = load(file), {defaults} = load(casesFile);
  const issuerDer = b64(base.certificates.ca.base64);
  const unused = issuer === 'none' ? [] : [entry(tsaDer, issuerBytes(issuer), signature.policy.policyOid)];
  try {
    return label(run(base, b64(corpus.documents[format][record].base64), {certificateDer: b64(base.certificates.target.base64),
      mtcPolicy: base.mtcPolicy, timestamp: signature, archive: [archived, ...unused],
      lt: {issuerDer, evaluatedAt: evaluatedAt ?? defaults.evaluatedAt, mtcPolicy: base.mtcPolicy, statusPolicy: {issuerSha256: sha(issuerDer),
        sourceId: defaults.sourceId, crlDistributionPoint: base.crlDistributionPoint, compromiseMode: defaults.compromiseMode}}}));
  } catch (error) {
    return `THROWN ${error.code ?? error.message}`;
  }
}

const T = load('raw-cades-lt.json').timestampBounds.genTime;
const at = BigInt(T) * 1000000n;
// The chainTsaStatus rows: used, an entry of the signature TSA that an archive timestamp 100 seconds after the signature
// timestamp uses; unused, one that no archive timestamp uses; signature, the CA certificate of the signature entry (default
// own); order, whether the used entry comes first in the archive list; record, the record given (none: no record); usedSigner, the
// certificate new pinned as rollover signer on the used entry; early, every timestamp 300 seconds earlier, before the revocation
// time of the records. used may list several entries, each used by an archive timestamp of its own, 100 seconds apart.
export const CHAIN = [
  ...['old-crl', 'old-ocsp'].flatMap(record => ['own', 'no-crl-sign', 'other-validity'].map(used => ({id: `chain-${record}-${used}`,
    record, used}))),
  ...['none', 'old-crl', 'new-crl'].map(record => ({id: `chain-marked-signature-${record}`, record, signature: 'marked', unused: 'new'})),
  ...['old-crl', 'old-ocsp', 'new-crl'].flatMap(record => ['used-first', 'unused-first'].map(order =>
    ({id: `chain-two-entries-${order}-${record}`, record, used: 'own', unused: 'new', order}))),
  // A signature entry CA that cannot be read beside an unused entry of the new key.
  ...['none', 'old-crl', 'new-crl'].map(record => ({id: `chain-unreadable-signature-${record}`, record, signature: 'unreadable',
    unused: 'new'})),
  // A signature entry CA that cannot be read with a rollover signer pinned on its entry, and one beside an unused entry that
  // cannot be read before one of the new key.
  ...['none', 'new-crl'].flatMap(record => [
    {id: `chain-unreadable-signature-with-signer-${record}`, record, signature: 'unreadable', unused: 'new', signer: true},
    {id: `chain-unreadable-signature-unreadable-first-${record}`, record, signature: 'unreadable', unused: ['unreadable', 'new']}]),
  // A used entry whose CA certificate cannot be read beside an unused entry of the new key, in both orders.
  ...['new-crl', 'new-ocsp', 'old-crl'].flatMap(record => ['used-first', 'unused-first'].map(order =>
    ({id: `chain-unreadable-used-${order}-${record}`, record, used: 'unreadable', unused: 'new', order}))),
  // A signature entry CA with a time fault joined to a used entry of another certificate of that CA (own), with and without
  // admitSlhDsa on the signature entry and an unused entry of the new key.
  ...['none', 'old-crl'].flatMap(record => [false, true].flatMap(slh => [null, 'new'].map(unused =>
    ({id: `chain-time-signature-used-own-${slh ? 'slh-option-' : ''}${unused ? 'unused-new-' : ''}${record}`, record,
      signature: 'own-time', used: 'own', unused: unused ?? undefined, slh})))),
  // A used entry of the new key, the certificate new pinned as rollover signer on the signature entry, and an unused entry of
  // the signature entry's own CA: that CA is read under itself, not only through the signer.
  ...['old-crl', 'old-ocsp'].map(record => ({id: `chain-signer-used-new-unused-own-${record}`, record, used: 'new', unused: 'own',
    signer: true})),
  // The response rsa-good of raw-retirement-ocsp.json, which the signature entry's CA signs, beside an unused entry of own-short:
  // one CA name and key bits, so one group, in which the signature entry's reading assesses it.
  {id: 'chain-unused-own-short-retirement-rsa-good', record: 'retirement-rsa-good', unused: 'own-short'},
  {id: 'chain-retirement-rsa-good', record: 'retirement-rsa-good'},
  // A used entry whose CA certificate cannot be read: with a rollover signer pinned on it, beside a signature entry CA that
  // cannot be read either, and beside one whose key is marked.
  ...['none', 'new-crl'].flatMap(record => [
    {id: `chain-unreadable-used-with-signer-${record}`, record, used: 'unreadable', usedSigner: true},
    {id: `chain-unreadable-used-unreadable-signature-${record}`, record, used: 'unreadable', signature: 'unreadable', unused: 'new'},
    {id: `chain-unreadable-used-marked-signature-${record}`, record, used: 'unreadable', signature: 'marked', unused: 'new'}]),
  // Two used entries: the signature timestamp joins the first, and each is read under the CA certificate of the other too.
  {id: 'chain-two-used-new-crl', record: 'new-crl', used: ['own', 'new']},
  // Timestamps before the revocation time of the CRL, beside a certificate of the same key without cRLSign.
  {id: 'chain-early-old-crl', record: 'old-crl', early: true},
  {id: 'chain-early-unused-no-crl-sign-old-crl', record: 'old-crl', unused: 'no-crl-sign', early: true},
  {id: 'chain-early-used-no-crl-sign-old-crl', record: 'old-crl', used: 'no-crl-sign', early: true},
  {id: 'chain-early-used-no-crl-sign-unused-own-old-crl', record: 'old-crl', used: 'no-crl-sign', unused: 'own', early: true},
  // An unused entry of the signature entry's key without cRLSign.
  {id: 'chain-unused-no-crl-sign-old-crl', record: 'old-crl', unused: 'no-crl-sign'},
  // A used entry of the new key and an unused entry of the signature entry's own CA, with and without admitSlhDsa on the
  // signature entry's policy.
  ...['old-crl', 'old-ocsp'].flatMap(record => [false, true].map(slh => ({id: `chain-used-new-unused-own-${slh ? 'slh-option-' : ''}${record}`,
    record, used: 'new', unused: 'own', slh}))),
  // An unused entry whose CA certificate has a time fault, alone and beside a used entry of the signature entry's CA.
  ...['none', 'old-crl', 'new-crl', 'old-ocsp', 'new-ocsp'].flatMap(record => TIME_ENTRIES.flatMap(unused => [
    {id: `chain-time-${unused}-${record}`, record, unused},
    {id: `chain-time-used-own-${unused}-${record}`, record, used: 'own', unused}]))
];
// The document rows with an unused entry whose CA certificate has a time fault.
export const TIME_DOCUMENTS = Object.entries(corpus.documents).flatMap(([format, list]) => Object.keys(list).flatMap(record =>
  TIME_ENTRIES.map(entry => ({id: `${format}-${record}-${entry}`, format, record, entry}))));
export function chainRow({record, used, unused, signature: issuer = 'own', order = 'used-first', slh = false, signer = false,
  usedSigner = false, early = false}) {
  const bytes = record === 'none' ? null : record === 'retirement-rsa-good' ? b64(load('raw-retirement-ocsp.json').ocsps['rsa-good'].base64)
    : b64(corpus.records[record].base64);
  const crls = bytes && record.endsWith('crl') ? [bytes] : [], ocsps = bytes && !crls.length ? [bytes] : [];
  const of = id => entry(tsaDer, issuerBytes(id), signature.policy.policyOid);
  const pinned = id => ({...of(id), crlSignerDer: issuerBytes('new'), policy: {...of(id).policy, crlSignerSha256: sha(issuerBytes('new'))}});
  const usedEntries = [used ?? []].flat().map(id => (usedSigner ? pinned(id) : of(id))), start = early ? at - 300000000n : at;
  const unusedEntries = (Array.isArray(unused) ? unused : unused ? [unused] : []).map(of);
  const admitted = (order === 'used-first' ? [...usedEntries, ...unusedEntries] : [...unusedEntries, ...usedEntries]);
  try {
    const x = chainTsaStatus({admitted, crls, ocsps,
      stamps: usedEntries.map((e, k) => ({tsa: admitted.indexOf(e), lowerMicros: start + BigInt(k * 100 + 99) * 1000000n,
        upperMicros: start + BigInt(k * 100 + 101) * 1000000n})),
      signature: {...of(issuer), ...(slh ? {policy: {...of(issuer).policy, admitSlhDsa: true}} : {}),
        ...(signer ? {crlSignerDer: issuerBytes('new'), policy: {...of(issuer).policy, crlSignerSha256: sha(issuerBytes('new'))}} : {}),
        lowerMicros: start - 1000000n,
        upperMicros: start + 1000000n}});
    return `${x.signatureStatus.tsaStatus}/${x.statuses.map(s => s.tsaStatus).join(',') || '-'} ` +
      `${x.failure ? `${x.failure.decision}/${x.failure.code}` : 'none'} latest ${x.latestRecordAt}`;
  } catch (error) {
    return `THROWN ${error.code ?? error.message}`;
  }
}

// The new-ocsp-other-responder document of each format, whose record only the unused entry of the new key proves and leaves
// open, evaluated at that record's time (at: the latest record time of the document) and one second before it (before).
const RECORD_TIME = {cades: 1795985127, pades: 1796000300, jades: 1796000300};
export const EVALUATION = Object.keys(RECORD_TIME).flatMap(format => ['at', 'before'].map(when =>
  ({id: `evaluation-${format}-new-ocsp-other-responder-new-${when}`, format, when})));
export function evaluationRow({format, when}) {
  return documentRow(format, 'new-ocsp-other-responder', 'new', RECORD_TIME[format] - (when === 'before' ? 1 : 0));
}

// The rows of vectors/raw-signature-tsa-two-delegates.json: each response under a signature entry of CA A, with no archive
// entry (none) or with an archive entry that no archive timestamp uses (unused) of the CA the corpus names in unused for the
// response (B or B2; for a CRL, B).
export const delegates = load('raw-signature-tsa-two-delegates.json');
export const DELEGATE_ROWS = [
  ...Object.keys(delegates.responses).flatMap(response => ['none', 'unused'].map(entry =>
    ({id: `delegates-${response}-${entry}`, response, entry}))),
  // The CRLs of B, which only an unused entry of B proves.
  ...Object.keys(delegates.crls).flatMap(crl => ['none', 'unused'].map(entry => ({id: `delegates-crl-${crl}-${entry}`, crl, entry})))
];
export function delegateRow({response, crl, entry}) {
  const tsa = b64(delegates.tsa.base64), at = BigInt(delegates.signatureTime) * 1000000n;
  const of = ca => ({tsaDer: tsa, issuerDer: b64(delegates.cas[ca].base64), policy: {}});
  try {
    const r = crl ? null : delegates.responses[response];
    const x = chainTsaStatus({admitted: entry === 'unused' ? [of(r?.unused ?? 'B')] : [], crls: crl ? [b64(delegates.crls[crl].base64)] : [],
      ocsps: r ? [b64(r.base64)] : [],
      stamps: [], signature: {...of('A'), lowerMicros: at - 1000000n, upperMicros: at + 1000000n}});
    return `${x.signatureStatus.tsaStatus} ${x.failure ? `${x.failure.decision}/${x.failure.code}` : 'none'} latest ${x.latestRecordAt}`;
  } catch (error) {
    return `THROWN ${error.code ?? error.message}`;
  }
}

// The rows on vectors/raw-timestamp-archive-rollover.json: a used entry of tA under B (one name with A, another key), the
// signature entry of tA under A with the key-rollover signer A/new pinned for CRLs, and an unused entry of tA under A, with a
// record of A's own key: its CRL (old-crl) or its delegate's response (old-ocsp). Every stamp lies after the revocation.
export const rollover = load('raw-timestamp-archive-rollover.json');
export const ROLLOVER_ROWS = ['old-crl', 'old-ocsp'].flatMap(record => [false, true].map(unused =>
  ({id: `rollover-signer-signature-${unused ? 'unused-own-' : ''}${record}`, record, unused})));
export function rolloverRow({record, unused}) {
  const d = (kind, id) => b64(rollover[kind][id].base64);
  const tsa = d('tsas', 'tA'), stampAt = BigInt(Date.UTC(2026, 11, 10)) * 1000n;
  const of = (ca, signer) => ({tsaDer: tsa, issuerDer: d('cas', ca), policy: {issuerSha256: sha(d('cas', ca)), tsaSha256: sha(tsa),
    policyOid: '1.3.6.1.4.1.55555.3161.29', maxAccuracyMicros: 2000000, ...(signer ? {crlSignerSha256: rollover.signers[signer].sha256} : {})},
    ...(signer ? {crlSignerDer: d('signers', signer)} : {})});
  const admitted = [of('B'), ...(unused ? [of('A')] : [])];
  try {
    const x = chainTsaStatus({admitted, crls: record === 'old-crl' ? [d('crls', 'ca:A/tA')] : [],
      ocsps: record === 'old-ocsp' ? [d('ocsp', 'delegate:D/A/tA')] : [],
      stamps: [{tsa: 0, lowerMicros: stampAt + 100000000n, upperMicros: stampAt + 101000000n}],
      signature: {...of('A', 'A/new'), lowerMicros: stampAt, upperMicros: stampAt + 1000000n}});
    return `${x.signatureStatus.tsaStatus}/${x.statuses.map(s => s.tsaStatus).join(',') || '-'} ` +
      `${x.failure ? `${x.failure.decision}/${x.failure.code}` : 'none'} latest ${x.latestRecordAt}`;
  } catch (error) {
    return `THROWN ${error.code ?? error.message}`;
  }
}

// The rows on the SLH-DSA TSA CA S of the same corpus and its TSA tS: a used entry under S itself, the signature entry and an
// unused entry under S with a time fault (timeMarked), with or without admitSlhDsa, and no record.
export const ROLLOVER_MARK_ROWS = [[true, true], [false, true], [true, false], [false, false]].map(([slh, unused]) =>
  ({id: `rollover-time-mark-signature${slh ? '-slh-option' : ''}${unused ? '-unused' : ''}`, slh, unused}));
export function rolloverMarkRow({slh, unused}) {
  const s = b64(rollover.cas[rollover.tsas.tS.ca].base64), marked = timeMarked(s), tsa = b64(rollover.tsas.tS.base64);
  const at = BigInt(Date.UTC(2026, 11, 10)) * 1000n;
  const of = issuerDer => ({tsaDer: tsa, issuerDer, policy: slh ? {admitSlhDsa: true} : {}});
  try {
    const x = chainTsaStatus({admitted: [of(s), ...(unused ? [of(marked)] : [])], crls: [], ocsps: [],
      stamps: [{tsa: 0, lowerMicros: at + 100000000n, upperMicros: at + 101000000n}],
      signature: {...of(marked), lowerMicros: at, upperMicros: at + 1000000n}});
    return `${x.signatureStatus.tsaStatus}/${x.statuses.map(s => s.tsaStatus).join(',') || '-'} ` +
      `${x.failure ? `${x.failure.decision}/${x.failure.code}` : 'none'} latest ${x.latestRecordAt}`;
  } catch (error) {
    return `THROWN ${error.code ?? error.message}`;
  }
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  for (const format of ['cades', 'pades', 'jades']) for (const record of Object.keys(corpus.documents[format]))
    for (const issuer of ENTRIES) console.log(`${format}-${record}-${issuer}`, documentRow(format, record, issuer));
  for (const row of CHAIN) console.log(row.id, chainRow(row));
  for (const row of DELEGATE_ROWS) console.log(row.id, delegateRow(row));
  for (const row of TIME_DOCUMENTS) console.log(row.id, documentRow(row.format, row.record, row.entry));
  for (const row of EVALUATION) console.log(row.id, evaluationRow(row));
  for (const row of ROLLOVER_ROWS) console.log(row.id, rolloverRow(row));
  for (const row of ROLLOVER_MARK_ROWS) console.log(row.id, rolloverMarkRow(row));
}
