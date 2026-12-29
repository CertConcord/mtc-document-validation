// Runner of vectors/raw-rsa-pinned.json (tools/rsa-pinned-corpus.mjs): each row's input goes to assessRawTimestampToken or
// assessRawStatus, and the result is its decision and first reason.
import {readFileSync} from 'node:fs';
import {assessRawTimestampToken} from './raw-timestamp.mjs';
import {assessRawStatus} from './raw-status.mjs';

export const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-rsa-pinned.json', import.meta.url), 'utf8'));
const ENTRIES = {timestamp: assessRawTimestampToken, status: assessRawStatus};

export function inputOf(row) {
  return Object.fromEntries(Object.entries(row.input).map(([k, v]) => [k, k.endsWith('Der') ? Buffer.from(v, 'hex') : v]));
}

export function runRow(row) {
  try {
    const result = ENTRIES[row.entry](inputOf(row));
    return {decision: result.decision, reason: result.reasons?.[0] ?? null};
  } catch (error) {
    if (typeof error?.code === 'string') return {decision: 'THROWN', reason: error.code};
    throw error;
  }
}
