// Runner of vectors/raw-rsa-archive.json (tools/rsa-archive-corpus.mjs): each row is one call of archiveTsaStatus with its
// one admitted TSA and its CRLs and OCSP responses; the result is the TSA status of the one timestamp and the failure's code.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {archiveTsaStatus} from './archive-tsa-status.mjs';

export const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-rsa-archive.json', import.meta.url), 'utf8'));
const der = value => Buffer.from(value, 'hex');
const sha = value => createHash('sha256').update(der(value)).digest('hex');

export function runRow(row) {
  const micros = seconds => BigInt(seconds) * 1000000n, {input} = row;
  try {
    const result = archiveTsaStatus({stamps: [{tsa: 0, lowerMicros: micros(corpus.token - 1), upperMicros: micros(corpus.token + 1)}],
      admitted: [{tsaDer: der(input.tsa), issuerDer: der(input.issuer),
        policy: {tsaSha256: sha(input.tsa), issuerSha256: sha(input.issuer), policyOid: corpus.policyOid, maxAccuracyMicros: 2000000}}],
      crls: input.crls.map(der), ocsps: input.ocsps.map(der)});
    return {decision: result.statuses[0].tsaStatus, reason: result.failure?.code ?? null};
  } catch (error) {
    if (typeof error?.code === 'string') return {decision: 'THROWN', reason: error.code};
    throw error;
  }
}
