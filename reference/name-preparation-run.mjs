// Runs the name-preparation corpus (vectors/raw-name-preparation.json): each case through its entry, with the result in the
// form of the expected results. A document case gives `CADES=X PADES=X JADES=X`, X its decision and reason; a status case
// `DECISION REASON`, then `status=S` when the status differs from the decision, `effective=M` (minutes from the signature
// timestamp), `bound` when the revocation time is only an upper bound and `beside` when a statement beside the listing has
// an issuer that cannot be compared (nameFormNeighbour); `throws CODE` for a thrown DerError or coded Error. An archive
// case gives the TSA status of the archive TSA status step, with the code of an unread record; a retirement case the
// decision and reason of TSA retirement.
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessRawMtcStatus, assessRawStatus, mtcStatusForDocument} from './raw-status.mjs';
import {archiveTsaStatus} from './archive-tsa-status.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';
import {createHash} from 'node:crypto';

const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts), n = body.length, size = n < 128 ? [n] : n < 256 ? [0x81, n] : n < 65536 ? [0x82, n >> 8, n & 255]
    : [0x83, n >> 16, n >> 8 & 255, n & 255];
  return Buffer.concat([Buffer.from([tag, ...size]), body]);
};
const thrown = error => { if (error?.code) return `throws ${error.code}`; throw error; };

export function results(v) {
  const d = id => { const o = v.objects[id]; if (!o) throw new Error(`no object ${id}`); return Buffer.from(o.derBase64, 'base64'); };
  const sha = id => v.objects[id].sha256, {sourceId, times} = v;
  const at = minutes => times.signatureTimestamp + 60 * minutes, EVALUATED = at(times.evaluatedMinutes);
  const crlPolicy = (issuer = 'ca') => ({issuerSha256: sha(issuer), sourceId, crlDistributionPoint: v.crlDistributionPoint,
    compromiseMode: 'use-invalidity-date'});
  const receipt = id => ({recordSha256: sha(id), sourceId, observedAt: EVALUATED});
  // The documents, as reference/statement-order.test.mjs builds them: no signature of the B-LT ones covers their CRLs, and a
  // CRL put into a B-LTA one follows its archive timestamp.
  const cades = (level, crls) => tlv(0x30, Buffer.from('06092a864886f70d010702', 'hex'), tlv(0xa0, tlv(0x30, d('cades-before-crls'),
    tlv(0xa1, ...[...(level === 'lta' ? ['crl-good'] : []), ...crls].map(d).sort(Buffer.compare)), d(`cades-signer-infos-${level}`))));
  const jades = (level, crls) => {
    const jws = JSON.parse(d(`jades-${level}`)), rVals = {crlVals: crls.map(id => d(id).toString('base64'))};
    jws.header.etsiU.push(Buffer.from(JSON.stringify(level === 'lt' ? {rVals} : {anyValData: {rVals}})).toString('base64url'));
    return JSON.stringify(jws);
  };
  // An incremental update with a new catalog and DSS.
  const pades = (level, crls) => {
    const lt = level === 'lt', dss = lt ? 9 : 18, prefix = d(lt ? 'pades-signed' : 'pades-lta').toString('latin1');
    const previous = /startxref\n(\d+)\n%%EOF\n$/.exec(prefix)[1];
    const streams = [...(lt ? ['target', 'ca', 'signature-tsa', 'signature-tsa-ca'].map((id, i) => [10 + i, id]) : []),
      ...crls.map((id, i) => [19 + i, id])];
    const objects = [[1, `<</Type/Catalog/Pages 2 0 R/AcroForm<</Fields[4 0 R${lt ? '' : ' 16 0 R'}]/SigFlags 3>>/DSS ${dss} 0 R>>`],
      [dss, `<</Type/DSS/Certs[10 0 R 11 0 R 12 0 R 13 0 R]/CRLs[${lt ? '' : '14 0 R '}${crls.map((id, i) => `${19 + i} 0 R`).join(' ')}]>>`],
      ...streams.map(([n, id]) => [n, `<</Length ${d(id).length}>>\nstream\n${d(id).toString('latin1')}\nendstream`])];
    let body = '', table = '';
    for (const [n, object] of objects) {
      table += `${n} 1\n${String(prefix.length + body.length).padStart(10, '0')} 00000 n \n`;
      body += `${n} 0 obj\n${object}\nendobj\n`;
    }
    return Buffer.from(`${prefix}${body}xref\n${table}trailer\n<</Size ${19 + crls.length}/Root 1 0 R/Prev ${previous}>>\nstartxref\n` +
      `${prefix.length + body.length}\n%%EOF\n`, 'latin1');
  };
  const authority = id => ({tsaDer: d(`${id}-tsa`), issuerDer: d(`${id}-tsa-ca`),
    policy: {tsaSha256: sha(`${id}-tsa`), issuerSha256: sha(`${id}-tsa-ca`), policyOid: v.policyOid, maxAccuracyMicros: 3600e6}});
  const formats = {
    CADES: (input, level, crls) => assessCadesMtcSignature({...input, signedDataDer: cades(level, crls), documentDer: d('cades-document')}),
    PADES: (input, level, crls) => assessPadesMtcSignature({...input, pdfBytes: pades(level, crls)}),
    JADES: (input, level, crls) => assessJadesMtcSignature({...input, jwsJson: jades(level, crls)})
  };
  const documents = (level, crls) => Object.entries(formats).map(([format, assess]) => {
    let value;
    try {
      const r = assess({certificateDer: d('target'), mtcPolicy: structuredClone(v.mtcPolicy), timestamp: authority('signature'),
        ...(level === 'lta' ? {archive: authority('archive')} : {}), lt: {issuerDer: d('ca'), evaluatedAt: EVALUATED,
          mtcPolicy: structuredClone(v.mtcPolicy), statusPolicy: crlPolicy()}}, level, crls);
      value = r.reason ? `${r.decision} ${r.reason}` : r.decision;
    } catch (error) { value = thrown(error); }
    return `${format}=${value}`;
  }).join(' ');
  const form = r => [r.reasons?.length ? `${r.decision} ${r.reasons[0]}` : r.decision, ...(r.status && r.status !== r.decision ? [`status=${r.status}`] : []),
    ...(r.effectiveRevocationAt ? [`effective=${(r.effectiveRevocationAt - times.signatureTimestamp) / 60}`] : []),
    ...(r.revocationTimeBound ? ['bound'] : []), ...(r.nameFormNeighbour ? ['beside'] : [])].join(' ');
  const status = (id, stateAt) => {
    try {
      return form(assessRawMtcStatus({kind: 'CRL', recordDer: d(id), stateAt, knownAt: EVALUATED, targetDer: d('target'), issuerDer: d('ca'),
        admittedReceipt: receipt(id), policy: crlPolicy(), mtcPolicy: structuredClone(v.mtcPolicy)}));
    } catch (error) { return thrown(error); }
  };
  const negative = id => {
    try {
      return form(mtcStatusForDocument({kind: 'CRL', recordDer: d(id), stateAt: EVALUATED, knownAt: EVALUATED, targetDer: d('target'),
        issuerDer: d('ca'), negativeEvidence: true, admittedReceipt: receipt(id), policy: crlPolicy(), mtcPolicy: structuredClone(v.mtcPolicy)}));
    } catch (error) { return thrown(error); }
  };
  const shards = (first, second) => {
    try {
      return form(assessRawStatus({kind: 'CRL', recordDer: d(first), stateAt: EVALUATED, knownAt: EVALUATED, targetDer: d('ordinary'),
        issuerDer: d('ordinary-ca'), admittedReceipt: receipt(first), policy: crlPolicy('ordinary-ca'), reasonCrlDers: [d(second)],
        admittedReasonReceipts: [receipt(second)]}));
    } catch (error) { return thrown(error); }
  };
  const archive = id => {
    const micros = s => BigInt(s) * 1000000n, stampAt = at(times.archiveStampMinutes);
    try {
      const s = archiveTsaStatus({admitted: [{tsaDer: d('archive-tsa'), issuerDer: d('archive-tsa-ca')}], crls: [d(id)],
        stamps: [{tsa: 0, lowerMicros: micros(stampAt), upperMicros: micros(stampAt + 1)}]});
      if (s.failure) return `FAILED ${s.failure.decision} ${s.failure.code}`;
      const one = s.statuses[0];
      return [one.tsaStatus, ...(one.unreadRecords ?? one.unread ?? []).map(u => u.code ?? u)].join(' ');
    } catch (error) { return thrown(error); }
  };
  const retirement = id => {
    const hash = bytes => createHash('sha256').update(bytes).digest('hex');
    try {
      const r = assessRawTsaRetirement({responseDer: d('retirement-token'), coveredDer: d('retirement-covered'), tsaDer: d('archive-tsa'),
        issuerDer: d('archive-tsa-ca'), crlDer: d(id), timestampPolicy: {tsaSha256: sha('archive-tsa'), issuerSha256: sha('archive-tsa-ca'),
          policyOid: v.policyOid, maxAccuracyMicros: 2000000}, sourcePolicy: {issuerSha256: sha('archive-tsa-ca'), sourceId,
          scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'}, admittedReceipt: {recordSha256: hash(d(id)), sourceId, observedAt: at(80)}, knownAt: at(90)});
      return r.reasons?.length ? `${r.decision} ${r.reasons[0]}` : r.decision;
    } catch (error) { return thrown(error); }
  };
  // A site case gives its entry's input in full: "@id" stands for the bytes of an object, "#id" for their SHA-256 in hex, and
  // the archive step's stamp times are seconds. Its result has the form of the case of the same entry above; a history case
  // gives the decision, its reason and each fact with its state interval in minutes from the signature timestamp.
  const resolve = value => typeof value === 'string' && value.startsWith('@') ? d(value.slice(1))
    : typeof value === 'string' && value.startsWith('#') ? sha(value.slice(1))
    : Array.isArray(value) ? value.map(resolve)
    : value !== null && typeof value === 'object' ? Object.fromEntries(Object.entries(value).map(([k, x]) => [k, resolve(x)])) : value;
  const minutes = s => s === Number.MAX_SAFE_INTEGER ? 'FOREVER' : String((s - times.signatureTimestamp) / 60);
  const sites = {
    'site-status': input => form(assessRawStatus(input)),
    'site-archive': input => {
      const s = archiveTsaStatus({...input, stamps: input.stamps.map(({tsa, lower, upper}) => ({tsa, lowerMicros: BigInt(lower) * 1000000n,
        upperMicros: BigInt(upper) * 1000000n}))});
      return `${s.statuses[0].tsaStatus} ${s.failure ? `${s.failure.decision} ${s.failure.code}` : s.supported[0] ? 'supported' : '-'}`;
    },
    'site-retirement': input => { const r = assessRawTsaRetirement(input); return r.reasons?.length ? `${r.decision} ${r.reasons[0]}` : r.decision; },
    'site-history': input => {
      const r = resolveStatusHistory(input);
      return [r.decision, ...(r.reason ? [r.reason] : []), ...(r.facts ?? []).map(f => `${f.decision} ${minutes(f.stateFrom)}..${minutes(f.stateUntil)}`)].join(' ');
    }
  };
  const site = c => { try { return sites[c.kind](resolve(c.input)); } catch (error) { return thrown(error); } };
  return v.cases.map(c => ({id: c.id, actual: c.kind in sites ? site(c) : c.kind === 'archive' ? archive(`crl-${c.crl}`) : c.kind === 'retirement' ? retirement(`crl-${c.crl}`) : c.kind === 'document' ? documents('lt', [`crl-${c.crl}`])
    : c.kind === 'later' ? documents('lta', [`crl-${c.crl}`])
    : c.kind === 'status' ? status(`crl-${c.crl}`, c.stateMinutes === undefined ? EVALUATED : at(c.stateMinutes))
    : c.kind === 'negative' ? negative(`crl-${c.crl}`)
    : shards(...c.crls.map(id => `crl-part-${id}`))}));
}
