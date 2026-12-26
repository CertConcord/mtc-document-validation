// Writes vectors/raw-basic-constraints-form-mtc-target-order.json: the mtc-target-order group of the basicConstraints and
// version form corpus. Two standalone MTC targets of one MTC CA, read by the MTC raw status entry with a CRL that does not
// list them and an MTC policy whose keyStateTime is not the entry's state time: one target with basicConstraints 3003010101
// (a BOOLEAN written 01, which cannot be read) and one without basicConstraints. The entry reads the target's
// basicConstraints before it compares the key state time, and compares the key state time before it reads the issuance, so
// the rows show which of the two refusals comes first. Every object is copied byte for byte from
// vectors/raw-basic-constraints-form-status-target-bc.json (its MTC CA representation, two MTC targets and the CRL that
// does not list them), and the MTC policy is that file's with a keyStateTime added; nothing is signed here. Every target's
// issuance proof holds under the policy. The corpus is generated once and frozen.
// Usage: node tools/basic-constraints-form-mtc-target-order-corpus.mjs [output file]
import {readFileSync, writeFileSync} from 'node:fs';
import {assessRawMtcIssuanceBeforeFormCheck} from '../reference/raw-mtc-issuance.mjs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-mtc-target-order.json', root);
const SOURCE = 'vectors/raw-basic-constraints-form-status-target-bc.json';
const source = JSON.parse(readFileSync(new URL(SOURCE, root), 'utf8'));

// The copied objects: this file's id and the source object.
const COPIES = {'mtc-issuer': 'mtc-issuer', 'mtc-target-ca01': 'mtc-target-ca01', 'mtc-target-v3': 'mtc-target-none',
  'mtc-crl-good': 'mtc-crl-good'};
const objects = {}, copied = {};
for (const [id, object] of Object.entries(COPIES)) {
  objects[id] = {...source.objects[object]};
  copied[id] = {vector: SOURCE, object};
}
const bytesOf = id => Buffer.from(objects[id].derBase64, 'base64');

// The source's times and MTC policy; the keyStateTime is one second after the state time.
const times = {...source.times};
const KEY_STATE = String(times.stateAt + 1);
const policy = {...structuredClone(source.mtcPolicy), keyStateTime: KEY_STATE};

// Checks of the construction before anything is written: each target's issuance is proven under the source policy and under
// the policy written here, as the status entry reads it (the issuance judgement, which carries the form fault apart: none for
// the target without basicConstraints, DER_MALFORMED for the one whose basicConstraints cannot be read).
const FAULTS = {'mtc-target-ca01': 'DER_MALFORMED', 'mtc-target-v3': null};
for (const [id, fault] of Object.entries(FAULTS))
  for (const p of [source.mtcPolicy, policy]) {
    const result = assessRawMtcIssuanceBeforeFormCheck({certificateDer: bytesOf(id), policy: structuredClone(p)});
    if (result.decision !== 'ISSUANCE_PROVEN' || result.formFault !== fault)
      throw new Error(`${id}: ${result.decision} ${result.reason} ${result.formFault}`);
  }

// The rows: id mto-FORM-key-state, its inputs, its expected result (the decision and its first reason) and a note. The target
// whose basicConstraints cannot be read is held DER_MALFORMED before the key state time is compared, so its result is REJECTED
// DER_MALFORMED; the target without basicConstraints gives REJECTED MTC_POLICY.
const cases = [
  {id: 'mto-ca01-key-state',
    inputs: {entry: 'mtc', kind: 'CRL', target: 'mtc-target-ca01', issuer: 'mtc-issuer', record: 'mtc-crl-good'},
    expected: 'REJECTED DER_MALFORMED',
    note: `standalone MTC target, basicConstraints 3003010101, cannot be read; a CRL not listing the target; keyStateTime ${KEY_STATE}, not the state time`},
  {id: 'mto-v3-key-state',
    inputs: {entry: 'mtc', kind: 'CRL', target: 'mtc-target-v3', issuer: 'mtc-issuer', record: 'mtc-crl-good'},
    expected: 'REJECTED MTC_POLICY',
    note: `standalone MTC target, no basicConstraints; a CRL not listing the target; keyStateTime ${KEY_STATE}, not the state time`}];

writeFileSync(OUTPUT, `${JSON.stringify({
  format: 'basic-constraints-form-mtc-target-order-v1', sourceId: source.sourceId, distributionPoint: source.distributionPoint,
  compromiseMode: source.compromiseMode, times, mtcPolicy: policy, rows: cases.length, copied, objects, cases}, null, 1)}\n`);
console.log(`${Object.keys(objects).length} objects, ${cases.length} rows`);
