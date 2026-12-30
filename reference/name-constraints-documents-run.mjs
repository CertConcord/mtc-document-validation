// Runs the rows of vectors/raw-name-constraints-documents.json: puts the status records of a row into the CAdES, PAdES and JAdES
// document it names and returns the result of each format without the format's name. For tests only; no entry imports it.
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {children, one, raw} from './der.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';

const tlv = (tag, ...parts) => {
  const value = Buffer.concat(parts), size = [];
  for (let n = value.length; n > 0; n = Math.floor(n / 256)) size.unshift(n & 255);
  return Buffer.concat([Buffer.from(value.length < 128 ? [tag, value.length] : [tag, 128 | size.length, ...size]), value]);
};
const parts = node => children(node).map(n => Buffer.from(raw(n)));
const RI_OCSP = Buffer.from('06082b06010505071002', 'hex');

// A record is {kind, bytes}. SignedData.crls follows the certificates and is in DER order; an OCSP response makes the version 5.
const cades = (base, records) => {
  const [type, wrapped] = children(one(base, 0x30)), fields = parts(children(wrapped)[0]);
  const at = fields.findIndex(f => f[0] === 0xa1), present = at < 0 ? [] : parts(one(fields[at], 0xa1));
  const members = [...present, ...records.map(r => r.kind === 'CRL' ? r.bytes : tlv(0xa1, RI_OCSP, r.bytes))].sort(Buffer.compare);
  if (members.length) fields.splice(at < 0 ? fields.length - 1 : at, at < 0 ? 0 : 1, tlv(0xa1, ...members));
  if (members.some(m => m[0] === 0xa1)) fields[0] = Buffer.from('020105', 'hex');
  return tlv(0x30, Buffer.from(raw(type)), tlv(0xa0, tlv(0x30, ...fields)));
};
// A B-T document is the B-LT one with its signature timestamp only. rVals in a B-LT document; each later record in its own anyValData after the arcTst.
const jades = (base, level, records) => {
  const jws = JSON.parse(base.toString('utf8')), encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
  const values = list => Object.fromEntries([['CRL', 'crlVals'], ['OCSP', 'ocspVals']].map(([kind, name]) =>
    [name, list.filter(r => r.kind === kind).map(r => r.bytes.toString('base64'))]).filter(([, v]) => v.length));
  if (level === 'b') jws.header.etsiU.splice(1);
  else if (level === 'lt') jws.header.etsiU.push(encode({rVals: values(records)}));
  else for (const r of records) jws.header.etsiU.push(encode({anyValData: {rVals: values([r])}}));
  return JSON.stringify(jws);
};
// One incremental update: the DSS of a B-LT document, or a DSS of a B-LTA one that adds the records.
const pades = (base, level, records, certificates) => {
  if (!records.length) return base;
  const lt = level === 'lt', dss = lt ? 9 : 18, text = base.toString('latin1'), previous = /startxref\n(\d+)\n%%EOF\n$/.exec(text)[1];
  const refs = kind => records.flatMap((r, i) => r.kind === kind ? [`${19 + i} 0 R`] : []);
  const stream = bytes => `<</Length ${bytes.length}>>\nstream\n${bytes.toString('latin1')}\nendstream`;
  const certs = lt ? certificates : Array(5).fill(null), ocsps = [...(lt ? [] : ['15 0 R']), ...refs('OCSP')];
  const objects = [[1, `<</Type/Catalog/Pages 2 0 R/AcroForm<</Fields[4 0 R${lt ? '' : ' 16 0 R'}]/SigFlags 3>>/DSS ${dss} 0 R>>`],
    [dss, `<</Type/DSS/Certs[${certs.map((_, i) => `${10 + i} 0 R`).join(' ')}]/CRLs[${refs('CRL').join(' ')}]/OCSPs[${ocsps.join(' ')}]>>`],
    ...(lt ? certificates.map((bytes, i) => [10 + i, stream(bytes)]) : []), ...records.map((r, i) => [19 + i, stream(r.bytes)])];
  let body = '', table = '';
  for (const [number, object] of objects) {
    table += `${number} 1\n${String(text.length + body.length).padStart(10, '0')} 00000 n \n`;
    body += `${number} 0 obj\n${object}\nendobj\n`;
  }
  return Buffer.from(`${text}${body}xref\n${table}trailer\n<</Size ${19 + records.length}/Root 1 0 R/Prev ${previous}>>\nstartxref\n` +
    `${text.length + body.length}\n%%EOF\n`, 'latin1');
};

// Puts records into a document of each format, for the runners of document corpora.
export const withRecords = {cades, jades, pades};

export function results(corpus) {
  const {sourceId, times, mtcPolicy} = corpus;
  const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64'), sha = id => corpus.objects[id].sha256;
  // of: another certificate of the TSA's CA (a row's member tsa).
  const caOf = (id, of) => `${id}-tsa-ca${of ? `-${of}` : ''}`;
  const authority = (id, of) => ({tsaDer: d(`${id}-tsa`), issuerDer: d(caOf(id, of)), policy: {tsaSha256: sha(`${id}-tsa`),
    issuerSha256: sha(caOf(id, of)), policyOid: corpus.policyOid, maxAccuracyMicros: 3600e6}});
  return corpus.rows.map(({id, link, level, document, records, unknown = [], formats, tsa = {}, evaluatedMinutes = times.evaluatedMinutes}) => {
    const evaluatedAt = times.signatureTimestamp + 60 * evaluatedMinutes, receipt = id => ({recordSha256: sha(id), sourceId, observedAt: evaluatedAt});
    const ca = `${link}-ca`, target = `${link}-target`, lta = level === 'lta';
    const list = records.map(r => ({kind: corpus.ocsp.includes(r) ? 'OCSP' : 'CRL', bytes: d(`record-${r}`)}));
    // The caller names the responder of the B-LTA documents and admits every record but those in unknown.
    const admitted = Object.keys(corpus.objects).filter(o => o.startsWith('record-') && !unknown.includes(o.slice(7)));
    const input = {certificateDer: d(target), mtcPolicy: structuredClone(mtcPolicy), timestamp: authority('signature', tsa.signature), ...(lta ? {archive: authority('archive', tsa.archive)} : {}), ...(level === 'ers' ? {evidence: authority('archive', tsa.archive)} : {}),
      ...(level === 'b' ? {} : {lt: {issuerDer: d(ca), evaluatedAt, mtcPolicy: structuredClone(mtcPolicy), statusPolicy: {issuerSha256: sha(ca), sourceId,
        crlDistributionPoint: corpus.crlDistributionPoint, compromiseMode: 'use-invalidity-date'},
        ...(lta ? {responderDer: d('responder'), responderMtcPolicy: structuredClone(mtcPolicy), statusReceipts: Object.fromEntries(admitted.map(o => [sha(o), receipt(o)]))} : {})}})};
    const run = {
      cades: base => assessCadesMtcSignature({...input, documentDer: d('cades-document'), signedDataDer: list.length ? cades(base, list) : base}),
      jades: base => assessJadesMtcSignature({...input, jwsJson: jades(base, level, list)}),
      pades: base => assessPadesMtcSignature({...input, pdfBytes: pades(base, level, list, [target, ca, 'signature-tsa', caOf('signature', tsa.signature)].map(d))})
    };
    return {id, actual: Object.fromEntries(formats.map(format => {
      const r = run[format](d(`${link}-${format}-${document}`));
      return [format, r.reason ? `${r.decision} ${r.reason}` : r.decision.replace(`${format.toUpperCase()}_`, '')];
    }))};
  });
}
