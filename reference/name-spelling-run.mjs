// Runs the signed issuer name spelling corpus through the status and TSA entries.
import {chainTsaStatus} from './archive-tsa-status.mjs';
import {assessRawStatus} from './raw-status.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

export function nameSpellingResult(vectors, row) {
  const d = id => Buffer.from(vectors.objects[id].derBase64, 'base64');
  const sha = id => vectors.objects[id].sha256;
  const signed = value => ({raw: Buffer.from(value.rawBase64, 'base64'), signature: Buffer.from(value.signatureBase64, 'base64')});
  const {sourceId, times, publicationPolicy, uri, policyOid} = vectors;
  const {entry, kind, records} = row;
  const issuerDer = d(row.issuer), targetDer = d(row.target), issuerSha256 = sha(row.issuer);
  const [signerField, signerHashField] = kind === 'CRL' ? ['crlSignerDer', 'crlSignerSha256'] : ['ocspSignerDer', 'ocspSignerSha256'];
  const signer = row.signerPin === undefined ? {} : {[signerField]: d(row.signerPin)};
  const signerPolicy = row.signerPin === undefined ? {} : {[signerHashField]: sha(row.signerPin)};
  const policy = {issuerSha256, sourceId, crlDistributionPoint: kind === 'CRL' ? uri : null, compromiseMode: 'use-invalidity-date', ...signerPolicy};
  const admittedReceipt = {recordSha256: sha(records[0]), observedAt: times.observed, sourceId};
  const text = result => [result.decision, result.reason ?? result.reasons?.[0]].filter(Boolean).join(' ');
  try {
    if (entry === 'history') {
      const head = vectors.heads[row.head];
      const result = resolveStatusHistory({targetDer, issuerDer, ...signer, evaluatedAt: times.evaluatedAt,
        statusPolicy: {...policy, profileId: 'documents:v1', role: 'certificate-status', subjectId: 'target', scope: 'issuer', kind},
        publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true, publicationDeadlineSeconds: 60,
          headObservedAt: times.observed}, resolutionHead: {entries: records.map(d),
          anchor: {treeSize: 0, rootSha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'},
          proof: Buffer.alloc(0), head: signed(head.head), monitor: signed(head.monitor)}});
      return result.decision === 'BOUNDED' ? text(result) : result.facts.map(fact => fact.decision).join('/');
    }
    if (entry === 'status') return text(assessRawStatus({kind, recordDer: d(records[0]), targetDer, issuerDer, ...signer,
      stateAt: times.evaluatedAt, knownAt: times.evaluatedAt, policy, admittedReceipt}));
    if (entry === 'archive') {
      const micros = seconds => BigInt(seconds) * 1000000n;
      const result = chainTsaStatus({signature: {tsaDer: targetDer, issuerDer, ...signer, policy: signerPolicy,
        lowerMicros: micros(times.stamp - 1), upperMicros: micros(times.stamp + 1)}, admitted: [], stamps: [],
        crls: kind === 'CRL' ? records.map(d) : [], ocsps: kind === 'OCSP' ? records.map(d) : []});
      return [result.signatureStatus.tsaStatus, result.failure?.decision, result.failure?.code].filter(Boolean).join(' ');
    }
    if (entry === 'retirement') return text(assessRawTsaRetirement({responseDer: d(row.response), coveredDer: d('covered'), tsaDer: targetDer,
      issuerDer, ...signer, ...(kind === 'CRL' ? {crlDer: d(records[0])} : {ocspDer: d(records[0])}),
      timestampPolicy: {issuerSha256, tsaSha256: sha(row.target), policyOid, maxAccuracyMicros: 1000000},
      sourcePolicy: {issuerSha256, sourceId, ...signerPolicy, scope: kind === 'CRL' ? 'DIRECT_ISSUER_COMPLETE_NO_CDP' : 'DIRECT_ISSUER_OCSP'},
      knownAt: times.evaluatedAt, admittedReceipt}));
    throw new Error(`unknown status entry ${entry}`);
  } catch (error) {
    if (typeof error.code !== 'string') throw error;
    return `throws ${error.code}`;
  }
}
