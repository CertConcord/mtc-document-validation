// Runs the rows of vectors/raw-tsa-revocation-reason.json, vectors/raw-tsa-same-key.json, vectors/raw-ocsp-reason-conflict.json,
// vectors/raw-tsa-compromise-evidence-record.json and vectors/raw-tsa-one-key-certificates.json: puts the records of a row after the last
// archive timestamp of the CAdES, JAdES or PAdES document it names, or gives them beside the evidence record, and returns the
// decision without the format's name and the first reason. For tests only; no entry imports it.
import {createHash} from 'node:crypto';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {children, one, raw} from './der.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessRawErs} from './raw-ers.mjs';
import {assessRawMtcStatus, assessRawStatus} from './raw-status.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

const tlv = (tag, ...parts) => {
  const value = Buffer.concat(parts), size = [];
  for (let n = value.length; n > 0; n = Math.floor(n / 256)) size.unshift(n & 255);
  return Buffer.concat([Buffer.from(value.length < 128 ? [tag, value.length] : [tag, 128 | size.length, ...size]), value]);
};
const parts = node => children(node).map(n => Buffer.from(raw(n)));
const RI_OCSP = Buffer.from('06082b06010505071002', 'hex');
const EVIDENCE_RECORDS = Buffer.from('060b2a864886f70d0109100232', 'hex');

// A record is {kind, bytes}. An archive timestamp covers each member of SignedData.crls by its hash, so later ones may join them;
// an OCSP response makes the version 5.
const cades = (base, records) => {
  const [type, wrapped] = children(one(base, 0x30)), fields = parts(children(wrapped)[0]), at = fields.findIndex(f => f[0] === 0xa1);
  const members = [...parts(one(fields[at], 0xa1)), ...records.map(r => r.kind === 'CRL' ? r.bytes : tlv(0xa1, RI_OCSP, r.bytes))];
  fields[at] = tlv(0xa1, ...members.sort(Buffer.compare));
  if (records.some(r => r.kind === 'OCSP')) fields[0] = Buffer.from('020105', 'hex');
  return tlv(0x30, Buffer.from(raw(type)), tlv(0xa0, tlv(0x30, ...fields)));
};
// The CAdES document of a row of vectors/raw-tsa-compromise-evidence-record.json: the records join SignedData.crls, then each list of
// parallel values becomes one external-evidence-records attribute. d gives the bytes and kindOf the kind of an object id.
export function evidenceDocument({document, records, attributes}, d, kindOf) {
  const list = records.map(id => ({kind: kindOf(id), bytes: d(id)}));
  const base = list.length ? cades(d(document), list) : d(document);
  if (!attributes.length) return base;
  const [type, wrapped] = children(one(base, 0x30)), fields = parts(children(wrapped)[0]);
  const signer = parts(children(one(fields.at(-1), 0x31))[0]), unsigned = parts(one(signer.at(-1), 0xa1));
  const added = attributes.map(values => tlv(0x30, EVIDENCE_RECORDS, tlv(0x31, ...values.map(d).sort(Buffer.compare))));
  signer[signer.length - 1] = tlv(0xa1, ...[...unsigned, ...added].sort(Buffer.compare));
  fields[fields.length - 1] = tlv(0x31, tlv(0x30, ...signer));
  return tlv(0x30, Buffer.from(raw(type)), tlv(0xa0, tlv(0x30, ...fields)));
}
const jades = (base, records) => {
  const jws = JSON.parse(base.toString('utf8'));
  for (const r of records) jws.header.etsiU.push(Buffer.from(JSON.stringify({anyValData: {rVals:
    {[r.kind === 'CRL' ? 'crlVals' : 'ocspVals']: [r.bytes.toString('base64')]}}})).toString('base64url'));
  return JSON.stringify(jws);
};
// One incremental update: a DSS that adds the records.
const pades = (base, records) => {
  const text = base.toString('latin1'), last = pattern => [...text.matchAll(pattern)].at(-1)[1];
  const dss = Number(last(/\/Size (\d+)\//g)), refs = kind => records.flatMap((r, i) => r.kind === kind ? [` ${dss + 1 + i} 0 R`] : []).join('');
  const objects = [[1, last(/\n1 0 obj\n(<<\/Type\/Catalog.*>>)\nendobj/g).replace(/\/DSS \d+ 0 R/, `/DSS ${dss} 0 R`)],
    [dss, `<</Type/DSS/Certs[${last(/\/Certs\[([^\]]*)\]/g)}]/CRLs[${last(/\/CRLs\[([^\]]*)\]/g)}${refs('CRL')}]/OCSPs[${refs('OCSP').trim()}]>>`],
    ...records.map((r, i) => [dss + 1 + i, `<</Length ${r.bytes.length}>>\nstream\n${r.bytes.toString('latin1')}\nendstream`])];
  let body = '', table = '';
  for (const [number, object] of objects) {
    table += `${number} 1\n${String(text.length + body.length).padStart(10, '0')} 00000 n \n`;
    body += `${number} 0 obj\n${object}\nendobj\n`;
  }
  return Buffer.from(`${text}${body}xref\n${table}trailer\n<</Size ${dss + 1 + records.length}/Root 1 0 R/Prev ${last(/startxref\n(\d+)\n/g)}>>\n` +
    `startxref\n${text.length + body.length}\n%%EOF\n`, 'latin1');
};

// recordEntry: the entry for the rows with evidence record attributes. lt: further long-term inputs of the document entries.
export function results(corpus, full = false, {recordEntry = assessCadesMtcSignature, lt = {}} = {}) {
  const {times, sourceId, mtcPolicy} = corpus, d = id => Buffer.from(corpus.objects[id].derBase64, 'base64'), sha = id => corpus.objects[id].sha256;
  const authority = id => ({tsaDer: d(`tsa-${id}`), issuerDer: d(`tsa-ca-${id}`), policy: {tsaSha256: sha(`tsa-${id}`),
    issuerSha256: sha(`tsa-ca-${id}`), policyOid: corpus.policyOid, maxAccuracyMicros: corpus.maxAccuracyMicros}});
  return corpus.rows.map(({id, format, document, signature, archive, records, evidence, attributes, evaluatedAt = times.evaluatedAt}) => {
    const list = records.map(r => ({kind: corpus.kinds[r], bytes: d(r)})), of = kind => list.filter(r => r.kind === kind).map(r => r.bytes);
    const input = {certificateDer: d('target'), mtcPolicy: structuredClone(mtcPolicy), timestamp: authority(signature), ...(archive.length ? {archive: archive.map(authority)} : {}),
      lt: {issuerDer: d('ca'), evaluatedAt, mtcPolicy: structuredClone(mtcPolicy), statusPolicy: {issuerSha256: sha('ca'), sourceId,
        crlDistributionPoint: corpus.crlDistributionPoint, compromiseMode: 'use-invalidity-date'}, ...lt}};
    const result = {
      cades: () => assessCadesMtcSignature({...input, documentDer: d('cades-document'), signedDataDer: cades(d(document), list)}),
      'cades-ers': () => recordEntry({...input, evidence: authority(evidence),
        documentDer: d('cades-document'), signedDataDer: evidenceDocument({document, records, attributes}, d, r => corpus.kinds[r])}),
      jades: () => assessJadesMtcSignature({...input, jwsJson: jades(d(document), list)}),
      pades: () => assessPadesMtcSignature({...input, pdfBytes: pades(d(document), list)}),
      ers: () => assessRawErs({evidenceDer: d(document), objectDer: d('ers-object'), timestampEvidence: [archive.map(authority)],
        crls: of('CRL'), ocsps: of('OCSP')})
    }[format]();
    // The level of the document is part of the name that goes, so another level stays in the result.
    const level = format === 'cades-ers' ? /^CADES_ERS_(?=BOUND_CLAIMS$)/ : archive.length ? /^[A-Z]+_LTA_(?=BOUND_CLAIMS$)/ : /^[A-Z]+_LT_(?=BOUND_CLAIMS$)/;
    const reason = result.reason ?? result.reasons?.[0], decision = result.decision.replace(level, '');
    return {id, actual: reason ? `${decision} ${reason}` : decision, ...(full ? {result} : {})};
  });
}

// The entry rows of vectors/raw-ocsp-reason-conflict.json: the records of a row through one other entry that reads an OCSP
// response. A document row runs the response beside the first CRL and after the archive timestamps; two different results are both shown.
export function entryResults(corpus) {
  const {times, sourceId, mtcPolicy} = corpus, d = id => Buffer.from(corpus.objects[id].derBase64, 'base64'), sha = id => corpus.objects[id].sha256;
  const signed = ({rawBase64, signatureBase64}) => ({raw: Buffer.from(rawBase64, 'base64'), signature: Buffer.from(signatureBase64, 'base64')});
  const status = (record, issuer) => ({kind: 'OCSP', recordDer: d(record), issuerDer: d(issuer), stateAt: times.evaluatedAt, knownAt: times.evaluatedAt,
    policy: {issuerSha256: sha(issuer), sourceId, crlDistributionPoint: null, compromiseMode: 'use-invalidity-date'},
    admittedReceipt: {recordSha256: sha(record), observedAt: times.evaluatedAt, sourceId}});
  const shown = r => { const reason = r.reasons?.[0] ?? (r.reasons ? null : r.reason); return reason ? `${r.decision} ${reason}` : r.decision; };
  const direct = (record, more = {}) => shown(assessRawStatus({...status(record, 'tsa-ca-a'), targetDer: d('tsa-a'), ...more}));
  const receipts = list => Object.fromEntries(list.map(id => [sha(id), {recordSha256: sha(id), observedAt: times.evaluatedAt, sourceId}]));
  const history = (records, issuer, more) => {
    const {head, monitor} = corpus.heads[records.join(' + ')], {issuedAt} = JSON.parse(Buffer.from(head.rawBase64, 'base64'));
    return shown(resolveStatusHistory({targetDer: d('tsa-a'), issuerDer: d(issuer), evaluatedAt: times.evaluatedAt,
      statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'target', scope: 'issuer', sourceId, kind: 'OCSP',
        compromiseMode: 'use-invalidity-date', crlDistributionPoint: null, issuerSha256: sha(issuer)},
      publicationPolicy: corpus.publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true,
        publicationDeadlineSeconds: 60, headObservedAt: issuedAt},
      resolutionHead: {entries: records.map(d), anchor: {treeSize: 0, rootSha256: createHash('sha256').digest('hex')}, proof: Buffer.alloc(0),
        head: signed(head), monitor: signed(monitor)}, ...more}));
  };
  // The target's policy without the key of the witness, which it requires.
  const withoutWitness = () => ({...structuredClone(mtcPolicy), cosigners: mtcPolicy.cosigners.map(({publicKeySpkiBase64, ...c}) =>
    c.role === 'witness' ? c : {...c, publicKeySpkiBase64})});
  const withMirror = whose => ({...structuredClone(mtcPolicy), cosigners: [...structuredClone(mtcPolicy.cosigners), {idHex: corpus.mirrorIdHex, role: 'mirror'}],
    ...(whose === 'responder' ? {requiredRoles: [...mtcPolicy.requiredRoles, 'mirror']} : {})});
  const run = {
    status: ([record]) => direct(record),
    'status-no-receipt': ([record]) => direct(record, {admittedReceipt: undefined}),
    'mtc-status': ([record]) => shown(assessRawMtcStatus({...status(record, 'ca'), targetDer: d('target'), mtcPolicy: structuredClone(mtcPolicy)})),
    retirement: ([record], more = {}) => shown(assessRawTsaRetirement({responseDer: d('retirement-response'), coveredDer: d('retirement-covered'),
      tsaDer: d('tsa-a'), issuerDer: d('tsa-ca-a'), ocspDer: d(record), timestampPolicy: {tsaSha256: sha('tsa-a'), issuerSha256: sha('tsa-ca-a'),
        policyOid: corpus.policyOid, maxAccuracyMicros: corpus.maxAccuracyMicros},
      sourcePolicy: {issuerSha256: sha('tsa-ca-a'), sourceId, scope: 'DIRECT_ISSUER_OCSP'},
      admittedReceipt: {recordSha256: sha(record), sourceId, observedAt: times.evaluatedAt}, knownAt: times.evaluatedAt, ...more})),
    'retirement-no-receipt': list => run.retirement(list, {admittedReceipt: undefined}),
    history: records => history(records, 'tsa-ca-a'),
    // The response is signed by a delegate of the MTC CA whose issuance lacks the key of the mirror, which its policy requires.
    'open-delegate-status': ([record]) => shown(assessRawMtcStatus({...status(record, 'ca'), targetDer: d('target'), mtcPolicy: withMirror('target'),
      responderDer: d('responder'), responderMtcPolicy: withMirror('responder')})),
    'open-delegate-document': list => run.document(list, times.evaluatedAt, '-responder', {mtcPolicy: withMirror('target'),
      responderDer: d('responder'), responderMtcPolicy: withMirror('responder'), statusReceipts: receipts(['ocsp-delegate-signer-good', ...list])}),
    'open-delegate-history': list => history(list, 'ca', {targetDer: d('target'), mtcPolicy: withMirror('target'),
      responderCertificates: [d('responder')], responderProofs: [{certificateSha256: sha('responder'), mtcPolicy: withMirror('responder')}]}),
    'open-target-status': ([record]) => shown(assessRawMtcStatus({...status(record, 'ca'), targetDer: d('target'), mtcPolicy: withoutWitness()})),
    // The caller's responder is proven and signed the protected response; the later record has no receipt.
    'document-no-receipt': list => run.document(list, times.evaluatedAt, '-responder', {responderDer: d('responder'),
      responderMtcPolicy: structuredClone(mtcPolicy), statusReceipts: receipts(['ocsp-delegate-signer-good'])}),
    'document-before-record': list => run.document(list, times.crl - 1),
    document: (records, evaluatedAt = times.evaluatedAt, suffix = '', more = {}) => {
      const rows = [['a', []], ['s', ['a', 'b']]].map(([signature, archive]) => ({id: signature, format: 'cades',
        document: `cades-${[signature, ...archive].join('_')}${suffix}`, signature, archive, records}));
      return [...new Set(results({...corpus, times: {...times, evaluatedAt}, rows}, false, {lt: more}).map(r => r.actual))].join(' / ');
    }
  };
  return corpus.entries.map(({id, entry, records}) => {
    try { return {id, actual: run[entry](records)}; } catch (error) { if (!error.code) throw error; return {id, actual: `throws ${error.code}`}; }
  });
}
