// Runs the name constraints delegates corpus (vectors/raw-name-constraints-delegates.json): each row through TSA retirement over OCSP
// or the direct status entry (`DECISION FIRST_REASON`, or the decision alone) or the archive TSA status step (the TSA's status, then `supported` or the
// decision and code of the failure), and `throws CODE` for a thrown DerError. A record is a BasicOCSPResponse without certs; the
// row's carried certificates are added here; signer is the admitted certificate of the CA's new key.
import {createHash} from 'node:crypto';
import {DerError, one, children, raw} from './der.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {archiveTsaStatus} from './archive-tsa-status.mjs';
import {assessRawStatus} from './raw-status.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const tlv = (tag, ...parts) => {
  const value = Buffer.concat(parts), size = [];
  for (let n = value.length; n > 0; n = Math.floor(n / 256)) size.unshift(n & 255);
  return Buffer.concat([Buffer.from(value.length < 128 ? [tag, value.length] : [tag, 128 | size.length, ...size]), value]);
};
const BASIC = Buffer.from('06092b0601050507300101', 'hex'), SUCCESSFUL = Buffer.from('0a0100', 'hex');
const withCertificates = (basic, certificates) => tlv(0x30, SUCCESSFUL, tlv(0xa0, tlv(0x30, BASIC, tlv(0x04,
  tlv(0x30, ...children(one(basic, 0x30)).map(raw), tlv(0xa0, tlv(0x30, ...certificates)))))));

export function results(v, cases = v.cases) {
  const d = id => { const o = v.objects[id]; if (!o) throw new Error(`no object ${id}`); return Buffer.from(o.derBase64, 'base64'); };
  const {sourceId} = v, shown = r => r.reasons?.length ? `${r.decision} ${r.reasons[0]}` : r.decision;
  const RUN = {
    status: (c, tsaDer, ocspDer, crl, issuerDer) => shown(assessRawStatus({kind: 'OCSP', recordDer: ocspDer, targetDer: tsaDer, issuerDer,
      responderDer: d(c.carried[0]), stateAt: v.receiptAt, knownAt: v.knownAt, policy: {issuerSha256: sha(issuerDer), sourceId, compromiseMode: 'use-invalidity-date'},
      admittedReceipt: {recordSha256: sha(ocspDer), sourceId, observedAt: v.receiptAt}})),
    retire: (c, tsaDer, ocspDer, crl, issuerDer) => {
      const issuerSha256 = sha(issuerDer);
      const r = assessRawTsaRetirement({responseDer: d(c.token), coveredDer: d(v.covered), tsaDer, issuerDer, ocspDer,
        ...(crl ? {responderCrlDer: crl} : {}), ...(c.signer ? {ocspSignerDer: d(c.signer)} : {}),
        timestampPolicy: {tsaSha256: sha(tsaDer), issuerSha256, policyOid: v.policyOid, maxAccuracyMicros: v.maxAccuracyMicros,
          ...(v.issuers[c.tsa] ? {admitSlhDsa: true} : {})},
        sourcePolicy: {issuerSha256, sourceId, scope: 'DIRECT_ISSUER_OCSP', ...(c.signer ? {ocspSignerSha256: sha(d(c.signer))} : {}),
          ...(crl ? {responderCrlSha256: sha(crl), responderCrlDistributionPoint: v.responderCrlDistributionPoint} : {})},
        admittedReceipt: {recordSha256: sha(ocspDer), sourceId, observedAt: v.receiptAt}, knownAt: v.knownAt});
      return shown(r);
    },
    archive: (c, tsaDer, ocspDer, crl, issuerDer) => {
      const s = archiveTsaStatus({admitted: [{tsaDer, issuerDer}], crls: crl ? [crl] : [], ocsps: [ocspDer],
        stamps: [{tsa: 0, lowerMicros: BigInt(v.tokenAt - 1) * 1000000n, upperMicros: BigInt(v.tokenAt + 1) * 1000000n}]});
      return `${s.statuses[0].tsaStatus} ${s.supported[0] ? 'supported' : `${s.failure.decision} ${s.failure.code}`}`;
    }};
  return cases.map(c => {
    try {
      return {id: c.id, actual: RUN[c.entry](c, d(c.tsa), withCertificates(d(c.record), c.carried.map(d)), c.responderCrl ? d(c.responderCrl) : null,
        d(v.issuers[c.tsa] ?? v.issuer))};
    } catch (error) {
      if (error instanceof DerError) return {id: c.id, actual: `throws ${error.code}`};
      throw error;
    }
  });
}
