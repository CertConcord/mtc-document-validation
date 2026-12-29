// Runs one row of vectors/raw-rsa-key.json for reference/rsa-key.test.mjs, in process. runRow(id) returns the summary of the
// entry's result: {decision, reason}; a DerError or a coded error that the entry throws is {decision: 'THROWN', reason: code}.
import {readFileSync} from 'node:fs';
import {DerError} from './der.mjs';
import {archiveTsaStatus} from './archive-tsa-status.mjs';
import {assessRawStatus} from './raw-status.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

export const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-rsa-key.json', import.meta.url), 'utf8'));
const b64 = value => Buffer.from(value, 'base64');
export const object = id => b64(corpus.objects[id].derBase64);
const sha = id => corpus.objects[id].sha256;

function entryResult(c) {
  const {times, sourceId, deadlines: classicalDeadlines} = corpus;
  const timestampPolicy = {tsaSha256: sha('tsa'), issuerSha256: sha('issuer'), policyOid: corpus.policyOid, maxAccuracyMicros: 2000000};
  if (c.entry === 'retirement')
    return assessRawTsaRetirement({tsaDer: object('tsa'), issuerDer: object('issuer'), responseDer: object('response'),
      coveredDer: object('covered'), timestampPolicy, knownAt: times.known, classicalDeadlines, ocspDer: object(c.ocsp),
      responderCrlDer: object(c.crl),
      sourcePolicy: {issuerSha256: sha('issuer'), sourceId, scope: 'DIRECT_ISSUER_OCSP', responderCrlSha256: sha(c.crl),
        responderCrlDistributionPoint: corpus.responderCrlDistributionPoint},
      admittedReceipt: {recordSha256: sha(c.ocsp), sourceId, observedAt: times.receipt}});
  if (c.entry === 'archive') {
    const micros = seconds => BigInt(seconds) * 1000000n;
    return archiveTsaStatus({stamps: [{tsa: 0, lowerMicros: micros(times.token - 1), upperMicros: micros(times.token + 1)}],
      admitted: [{tsaDer: object('tsa'), issuerDer: object('issuer'), policy: timestampPolicy}],
      crls: [object(c.crl)], ocsps: [object(c.ocsp)]});
  }
  if (c.entry === 'status') {
    const pins = {...(c.crlSigner ? {crlSignerSha256: sha(c.crlSigner)} : {}), ...(c.ocspSigner ? {ocspSignerSha256: sha(c.ocspSigner)} : {})};
    return assessRawStatus({kind: c.kind, recordDer: object(c.record), targetDer: object('target'), issuerDer: object('issuer'),
      ...(c.responder ? {responderDer: object(c.responder)} : {}),
      ...(c.crlSigner ? {crlSignerDer: object(c.crlSigner)} : {}), ...(c.ocspSigner ? {ocspSignerDer: object(c.ocspSigner)} : {}),
      stateAt: times.receipt, knownAt: times.known, classicalDeadlines,
      policy: {issuerSha256: sha('issuer'), sourceId, crlDistributionPoint: corpus.statusCrlDistributionPoint,
        compromiseMode: 'use-invalidity-date', ...pins},
      admittedReceipt: {recordSha256: sha(c.record), observedAt: times.receipt, sourceId}});
  }
  if (c.entry === 'history') {
    const head = corpus.heads[c.record];
    const envelope = x => ({raw: b64(x.rawBase64), signature: b64(x.signatureBase64)});
    return resolveStatusHistory({targetDer: object('target'), issuerDer: object('issuer'), evaluatedAt: times.known, classicalDeadlines,
      statusPolicy: {profileId: 'rsa-key:v1', role: 'certificate-status', subjectId: 'target', scope: 'issuer', sourceId, kind: 'OCSP',
        compromiseMode: 'revocation-time-only', issuerSha256: sha('issuer')},
      publicationPolicy: corpus.publicationPolicy,
      premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true, publicationDeadlineSeconds: 60, headObservedAt: times.receipt},
      resolutionHead: {entries: [object(c.record)], anchor: head.anchor, proof: Buffer.alloc(0), head: envelope(head.head),
        monitor: envelope(head.monitor)}});
  }
  throw new Error(`unknown entry ${c.entry}`);
}

// The archive step reports the tsaStatus of its one timestamp and the code of its failure; the history its one fact's decision,
// or its decision and reason when it gives no fact (a bounded history gives one reason, others a list).
export function summary(entry, result) {
  if (entry === 'archive') return {decision: result.statuses[0].tsaStatus, reason: result.failure?.code ?? null};
  if (entry === 'history') return result.facts?.length === 1 ? {decision: result.facts[0].decision, reason: null}
    : {decision: result.decision, reason: result.reasons?.[0] ?? result.reason ?? null};
  return {decision: result.decision, reason: result.reasons?.[0] ?? null};
}

export function runRow(id) {
  const c = corpus.rows.find(x => x.id === id);
  if (!c) throw new Error(`unknown row ${id}`);
  try { return summary(c.entry, entryResult(c)); }
  catch (error) {
    if (error instanceof DerError || typeof error?.code === 'string') return {decision: 'THROWN', reason: error.code};
    throw error;
  }
}
