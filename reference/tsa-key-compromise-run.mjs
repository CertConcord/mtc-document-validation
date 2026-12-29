// Runs the rows of vectors/raw-tsa-revocation-reason.json and vectors/raw-tsa-same-key.json: puts the records of a row after the last
// archive timestamp of the CAdES, JAdES or PAdES document it names, or gives them beside the evidence record, and returns the
// decision without the format's name and the first reason. For tests only; no entry imports it.
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {children, one, raw} from './der.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessRawErs} from './raw-ers.mjs';

const tlv = (tag, ...parts) => {
  const value = Buffer.concat(parts), size = [];
  for (let n = value.length; n > 0; n = Math.floor(n / 256)) size.unshift(n & 255);
  return Buffer.concat([Buffer.from(value.length < 128 ? [tag, value.length] : [tag, 128 | size.length, ...size]), value]);
};
const parts = node => children(node).map(n => Buffer.from(raw(n)));
const RI_OCSP = Buffer.from('06082b06010505071002', 'hex');

// A record is {kind, bytes}. An archive timestamp covers each member of SignedData.crls by its hash, so later ones may join them;
// an OCSP response makes the version 5.
const cades = (base, records) => {
  const [type, wrapped] = children(one(base, 0x30)), fields = parts(children(wrapped)[0]), at = fields.findIndex(f => f[0] === 0xa1);
  const members = [...parts(one(fields[at], 0xa1)), ...records.map(r => r.kind === 'CRL' ? r.bytes : tlv(0xa1, RI_OCSP, r.bytes))];
  fields[at] = tlv(0xa1, ...members.sort(Buffer.compare));
  if (records.some(r => r.kind === 'OCSP')) fields[0] = Buffer.from('020105', 'hex');
  return tlv(0x30, Buffer.from(raw(type)), tlv(0xa0, tlv(0x30, ...fields)));
};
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

export function results(corpus, full = false) {
  const {times, sourceId, mtcPolicy} = corpus, d = id => Buffer.from(corpus.objects[id].derBase64, 'base64'), sha = id => corpus.objects[id].sha256;
  const authority = id => ({tsaDer: d(`tsa-${id}`), issuerDer: d(`tsa-ca-${id}`), policy: {tsaSha256: sha(`tsa-${id}`),
    issuerSha256: sha(`tsa-ca-${id}`), policyOid: corpus.policyOid, maxAccuracyMicros: corpus.maxAccuracyMicros}});
  return corpus.rows.map(({id, format, document, signature, archive, records}) => {
    const list = records.map(r => ({kind: corpus.kinds[r], bytes: d(r)})), of = kind => list.filter(r => r.kind === kind).map(r => r.bytes);
    const input = {certificateDer: d('target'), mtcPolicy: structuredClone(mtcPolicy), timestamp: authority(signature), archive: archive.map(authority),
      lt: {issuerDer: d('ca'), evaluatedAt: times.evaluatedAt, mtcPolicy: structuredClone(mtcPolicy), statusPolicy: {issuerSha256: sha('ca'), sourceId,
        crlDistributionPoint: corpus.crlDistributionPoint, compromiseMode: 'use-invalidity-date'}}};
    const result = {
      cades: () => assessCadesMtcSignature({...input, documentDer: d('cades-document'), signedDataDer: cades(d(document), list)}),
      jades: () => assessJadesMtcSignature({...input, jwsJson: jades(d(document), list)}),
      pades: () => assessPadesMtcSignature({...input, pdfBytes: pades(d(document), list)}),
      ers: () => assessRawErs({evidenceDer: d(document), objectDer: d('ers-object'), timestampEvidence: [archive.map(authority)],
        crls: of('CRL'), ocsps: of('OCSP')})
    }[format]();
    const reason = result.reason ?? result.reasons?.[0], decision = result.decision.replace(/^[A-Z]+_(?:LTA_)?(?=BOUND_CLAIMS$)/, '');
    return {id, actual: reason ? `${decision} ${reason}` : decision, ...(full ? {result} : {})};
  });
}
