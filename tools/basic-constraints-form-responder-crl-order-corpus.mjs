// Writes vectors/raw-basic-constraints-form-responder-crl-order.json: the responder-crl-order group of the basicConstraints and
// version form corpus. An OCSP record about the target of the CA, signed by an authorized responder in each of the four version
// forms (v1 written, v2 with extensions, version omitted with extensions, and v3), with a responder CRL that does not list the
// responder, read by the ordinary raw status entry with the state time and the known time one second before that CRL's
// thisUpdate. A responder CRL issued after the known time cannot be relied on, so the v3 responder is indeterminate; a
// responder whose version form cannot be read is refused DER_MALFORMED before its responder CRL is judged, so the rows show
// which of the two refusals comes first. Every object is copied byte for byte from
// vectors/raw-basic-constraints-form-status-roles.json, and every row's record, target, issuer, responder and responder CRL
// are those of the source case of that responder with the CRL that does not list it; nothing is signed here. The corpus is
// generated once and frozen.
// Usage: node tools/basic-constraints-form-responder-crl-order-corpus.mjs [output file]
import {readFileSync, writeFileSync} from 'node:fs';
import {children, encodedTime, one} from '../reference/der.mjs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-basic-constraints-form-responder-crl-order.json', root);
const SOURCE = 'vectors/raw-basic-constraints-form-status-roles.json';
const source = JSON.parse(readFileSync(new URL(SOURCE, root), 'utf8'));

// The rows: id rco-FORM, the source case it follows, its expected result (the decision and its first reason) and a note.
const ROWS = [
  ['rco-v1-written', 'v-responder-v1-written-unlisted', 'REJECTED DER_MALFORMED',
    'responder with the version written as v1 (0) and extensions'],
  ['rco-v2-extensions', 'v-responder-v2-extensions-unlisted', 'REJECTED DER_MALFORMED',
    'responder with the version v2 (1) and extensions'],
  ['rco-omitted-extensions', 'v-responder-omitted-extensions-unlisted', 'REJECTED DER_MALFORMED',
    'responder with the version omitted and extensions'],
  ['rco-v3', 'v-responder-v3-unlisted', 'INDETERMINATE RESPONDER_CRL_NOT_YET_KNOWN',
    'responder in the v3 form']];

// The copied objects: each row's inputs, under the source ids.
const FIELDS = ['record', 'target', 'issuer', 'responder', 'responderCrl'];
const objects = {}, copied = {}, cases = [];
for (const [id, from, expected, note] of ROWS) {
  const c = source.cases.find(x => x.id === from);
  if (!c || c.kind !== 'OCSP' || c.responderCrl !== 'crl-clean' || c.responderKeyCertificates || c.ocspSigner)
    throw new Error(`${from}: not an OCSP case with the clean responder CRL`);
  for (const field of FIELDS) {
    objects[c[field]] = {...source.objects[c[field]]};
    copied[c[field]] = {vector: SOURCE, object: c[field]};
  }
  cases.push({id, inputs: {kind: c.kind, ...Object.fromEntries(FIELDS.map(field => [field, c[field]]))}, expected,
    note: `${note}; a responder CRL not listing the responder, thisUpdate one second after the known time`});
}

// The times: the state time and the known time are one second before the responder CRL's thisUpdate, and the receipt is
// observed at the known time.
const crlThisUpdate = der => {
  const tbs = children(children(one(der, 0x30))[0]);
  return encodedTime(tbs[(tbs[0].tag === 0x02 ? 1 : 0) + 2]);
};
const thisUpdate = crlThisUpdate(Buffer.from(objects['crl-clean'].derBase64, 'base64'));
if (thisUpdate !== 1798003600) throw new Error(`crl-clean thisUpdate ${thisUpdate}`);
const KNOWN = thisUpdate - 1;
if (!(KNOWN < source.knownAt && KNOWN > source.producedAt)) throw new Error(`known time ${KNOWN}`);
const times = {stateAt: KNOWN, knownAt: KNOWN, receiptAt: KNOWN};

writeFileSync(OUTPUT, `${JSON.stringify({
  format: 'basic-constraints-form-responder-crl-order-v1', sourceId: source.sourceId,
  responderCrlDistributionPoint: source.responderCrlDistributionPoint, compromiseMode: source.compromiseMode, times,
  rows: cases.length, copied, objects, cases}, null, 1)}\n`);
console.log(`${Object.keys(objects).length} objects, ${cases.length} rows`);
