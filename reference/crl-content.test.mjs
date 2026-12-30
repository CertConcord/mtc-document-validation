import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {crlContentFault} from './crl-der.mjs';
import {certificate} from './cert-der.mjs';
import {children, one, raw} from './der.mjs';
import {documentRuleResults} from './status-rules-documents-run.mjs';
import expectations from './record-exits-expectations.json' with {type: 'json'};
const accepted = expectations['raw-crl-content.json'];

// CRLs that the CA of a TSA signed and that do not list the TSA (profile section P6.3): one has no effect only when its own content has
// no fault, whatever certificate of the CA it is read under.
const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-crl-content.json', import.meta.url)));

test('the CRL content corpus records exact bytes', () => {
  assert.equal(corpus.format, 'crl-content-v1');
  assert.equal(corpus.rows.length, 217);
  for (const [id, item] of Object.entries(corpus.objects)) {
    const bytes = Buffer.from(item.derBase64, 'base64');
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256, id);
  }
});

for (const row of corpus.rows) test(row.id, () => {
  const results = Object.entries(documentRuleResults(corpus, row));
  assert.equal(results.length, row.formats?.length ?? 1);
  for (const [name, result] of results) assert.equal(result, accepted[row.id] ?? row.expected, name);
});

test('the content fault of each CRL', () => {
  const der = id => Buffer.from(corpus.objects[id].derBase64, 'base64'), {subject} = certificate(der('tsa-ca-open')), other = certificate(der('ca')).subject;
  const FAULTS = {'unknown-entry': 'CRL_CRITICAL_ENTRY_EXTENSION_UNSUPPORTED', 'malformed-number': 'DER_MALFORMED', 'malformed-scope': 'DER_MALFORMED',
    'malformed-number-time-order': 'DER_MALFORMED', 'scope-form': 'DER_MALFORMED', 'future-scope-form': 'DER_MALFORMED', 'next-form': 'DER_MALFORMED'};
  for (const id of ['unknown', 'unknown-listed', 'unknown-referrals', 'unknown-attributes', 'unknown-authorities', 'unknown-indirect', 'unknown-attribute-authorities', 'unknown-time-order']) FAULTS[id] = 'CRL_CRITICAL_EXTENSION_UNSUPPORTED';
  const records = Object.keys(corpus.objects).filter(id => id.startsWith('record-content-'));
  assert.equal(records.length, 25);
  for (const id of records) for (const name of [subject, other]) assert.equal(crlContentFault(der(id), name), FAULTS[id.slice(15)] ?? null, id);
  assert.equal(crlContentFault(der('record-content-plain').subarray(0, -1), subject), 'DER_MALFORMED');
  // One extension at a time, or an entry with extensions, in a CRL of one entry; without a version none may be there.
  const tlv = (tag, ...parts) => { const value = Buffer.concat(parts), n = value.length; return Buffer.concat([Buffer.from(n < 128 ? [tag, n] : n < 256 ? [tag, 0x81, n] : [tag, 0x82, n >> 8, n & 255]), value]); };
  const hex = s => Buffer.from(s, 'hex'), item = (id, value) => tlv(0x30, hex(`0603551d${id}`), tlv(0x04, hex(value)));
  const fields = children(children(one(der('record-content-plain'), 0x30))[0]).map(raw), bare = tlv(0x30, hex('020103'), hex('170d3236303130313030303030305a'));
  const crl = ({version = true, entry = bare, ext = [], more = []}) => tlv(0x30, tlv(0x30, ...fields.slice(version ? 0 : 1, 5), tlv(0x30, entry), ...(ext.length ? [tlv(0xa0, tlv(0x30, ...ext))] : []), ...more), fields[1], hex('030100'));
  const fault = options => crlContentFault(crl(options), subject), number = item('14', '020101');
  for (const [options, expected] of [[{}, null], [{ext: [number]}, null], [{version: false}, null], [{version: false, ext: [number]}, 'CRL_VERSION_REQUIRED'],
    [{version: false, entry: tlv(0x30, hex('020103'), hex('170d3236303130313030303030305a'), tlv(0x30, item('15', '0a0101')))}, 'CRL_VERSION_REQUIRED'],
    [{ext: [number], more: [hex('0500')]}, 'DER_MALFORMED'], [{ext: [item('1b', '020101')]}, null], [{ext: [item('1b', '0402')]}, 'DER_MALFORMED'],
    [{ext: [item('3c', '180f32303236303130313030303030305a')]}, null], [{ext: [item('3c', '020101')]}, 'DER_MALFORMED'], [{ext: [item('28', '020101')]}, null], [{ext: [item('28', '0402')]}, 'DER_MALFORMED'],
    [{ext: [item('3a', '020101')]}, 'DER_MALFORMED'], [{ext: [item('3b', '020101')]}, 'DER_MALFORMED']]) assert.equal(fault(options), expected, JSON.stringify(options));
  // The version is the first field of the TBSCertList; an issuer name in a TeletexString with an octet above 0x7f cannot be compared.
  const version = Buffer.from(der('record-content-plain')), at = version.indexOf(Buffer.from('020101', 'hex')), form = Buffer.from(subject);
  assert.ok(at > 0 && at < 12);
  version[at + 2] = 2;
  assert.equal(crlContentFault(version, subject), 'CRL_VERSION_UNSUPPORTED');
  const text = form.findIndex((octet, i) => octet === 0x0c && i > 8);
  form[text] = 0x14;
  form[text + 5] = 0xe9;
  assert.equal(crlContentFault(der('record-content-plain'), form), 'CRL_ISSUER_NAME_FORM_UNSUPPORTED');
});
