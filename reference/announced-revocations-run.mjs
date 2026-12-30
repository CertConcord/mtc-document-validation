// Reads the rows of the corpora on announced revocations and on holds beside revocation groups.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {inflateRawSync} from 'node:zlib';
import {archiveTsaStatus} from './archive-tsa-status.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessHistory} from './history.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessRawStatus, assessRawMtcStatus, mtcStatusForDocument} from './raw-status.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

export const sha = bytes => createHash('sha256').update(bytes).digest('hex');
// The objects of a corpus by their SHA-256; a large one is a list of parts.
export function corpusObjects(corpus) {
  const objects = new Map();
  for (const [id, item] of Object.entries(corpus.objects)) {
    const bytes = item.parts ? Buffer.concat(item.parts.map(part => {
      assert.ok(objects.has(part), part);
      return objects.get(part);
    })) : item.deflateBase64 === undefined ? Buffer.from(item.base64, 'base64')
      : inflateRawSync(Buffer.from(item.deflateBase64, 'base64'), {maxOutputLength: item.bytes});
    objects.set(id, bytes);
  }
  return objects;
}

// The public objects a row names, in place.
export function unpack(value, objects) {
  if (Array.isArray(value)) return value.map(item => unpack(item, objects));
  if (value && typeof value === 'object') {
    if (Object.keys(value).length === 1 && typeof value.der === 'string') {
      assert.ok(objects.has(value.der), value.der);
      return objects.get(value.der);
    }
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, unpack(item, objects)]));
  }
  return value;
}

function outcome(fn) {
  try { return fn(); }
  catch (error) {
    if (typeof error.code !== 'string' || !/^[A-Z][A-Z0-9_]+$/.test(error.code)) throw error;
    return {decision: 'throws', reason: error.code};
  }
}

function summary(result) {
  const first = result.reasons?.[0];
  const reason = typeof result.reason === 'string' ? result.reason : first?.code ?? first;
  return reason ? `${result.decision} ${reason}` : result.decision;
}

function history(row, input, evaluatedAt) {
  const resolved = outcome(() => resolveStatusHistory({...input, evaluatedAt}));
  const {profileId, role, subjectId, scope, sourceId} = input.statusPolicy;
  const policy = {profileId, requirements: [{role, subjectId, scope, sourceId, targetSha256: sha(input.targetDer)}]};
  const facts = resolved.facts ?? [];
  if (row.checkIntervals) {
    const ordered = [...facts].sort((a, b) => a.stateFrom - b.stateFrom);
    for (const [i, fact] of ordered.entries()) {
      assert.ok(fact.stateFrom < fact.stateUntil);
      if (i > 0) assert.ok(ordered[i - 1].stateUntil <= fact.stateFrom);
      assert.doesNotThrow(() => assessHistory({stateAt: fact.stateFrom,
        knownAt: Math.max(fact.stateFrom, fact.knowledgeFrom), policy, facts}));
    }
  }
  const answers = (row.queryAt ?? [row.R - 1, row.R, row.R + 3600]).map(stateAt =>
    summary(assessHistory({stateAt, knownAt: Math.max(stateAt, row.knownThrough), policy, facts})));
  return {result: summary(resolved), facts: facts.map(f =>
    [f.decision, f.stateFrom, f.stateUntil, f.knowledgeFrom, f.knowledgeThrough]), answers};
}

const documentReaders = {
  cades: assessCadesMtcSignature,
  'cades-ers': assessCadesMtcSignature,
  jades: assessJadesMtcSignature,
  pades: assessPadesMtcSignature,
};

export function readDocument(row, input, at) {
  if (row.format === 'jades') input.jwsJson = input.jwsJson.toString('utf8');
  return outcome(() => documentReaders[row.format]({...input, lt: {...input.lt, evaluatedAt: at}}));
}

export function rawStatus(entry, input, at) {
  const reader = entry === 'ordinary' ? assessRawStatus : entry === 'mtc' ? assessRawMtcStatus : mtcStatusForDocument;
  // A state before the issue of the record is asked at the knownAt of the row.
  const knownAt = input.knownAt ?? at;
  const observed = outcome(() => reader({...input, stateAt: at, knownAt,
    admittedReceipt: {recordSha256: sha(input.recordDer), observedAt: knownAt, sourceId: input.policy.sourceId}}, {form: null}));
  if (entry !== 'document-status') assert.ok(!Object.hasOwn(observed, 'goodRecordCode'));
  // Given to the status history alone.
  assert.ok(!Object.hasOwn(observed, 'openBehindHold'));
  const {status, effectiveRevocationAt: revokedAt} = observed;
  return {result: summary(observed), ...(status === undefined ? {} : {status}),
    ...(revokedAt === undefined ? {} : {revokedAt})};
}

export function run(row, at, objects) {
  const input = unpack(row.input, objects);
  switch (row.entry) {
    case 'history': return history(row, input, at);
    case 'document': {
      const result = readDocument(row, input, at);
      const observed = {result: summary(result)};
      if (result.longTerm) {
        observed.protected = result.longTerm.statusRecords.map(r => [r.status, r.effectiveRevocationAt ?? null]);
        observed.later = result.longTerm.conflictCheckedRecords ?? 0;
        observed.unauthenticated = result.longTerm.unauthenticatedLaterRecords ?? 0;
      }
      return observed;
    }
    case 'archive': {
      const result = archiveTsaStatus({...input, ...(row.evaluated ? {evaluatedAt: at} : {}), stamps: input.stamps.map(s =>
        ({...s, lowerMicros: BigInt(s.lowerMicros), upperMicros: BigInt(s.upperMicros)}))});
      return {result: result.failure ? `${result.failure.decision} ${result.failure.code}` : 'SUPPORTED',
        status: result.statuses[0].tsaStatus};
    }
    case 'retirement': return {result: summary(outcome(() => assessRawTsaRetirement({...input, knownAt: at})))};
    default: return rawStatus(row.entry, input, at);
  }
}
