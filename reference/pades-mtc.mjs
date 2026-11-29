import {createHash} from 'node:crypto';
import {DerError, children, expect, node, one, raw} from './der.mjs';
import {assessCadesMtcSignature, assessLongTermValues} from './cades-mtc.mjs';

const fail = code => { throw new DerError(code); };
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const WHITE = new Set([0x00, 0x09, 0x0a, 0x0c, 0x0d, 0x20]);
const DELIM = new Set([...'()<>[]{}/%'].map(c => c.charCodeAt(0)));

// A bounded reader for the classic-xref PDF 1.7 subset of section 6.5: direct
// objects, literal and hexadecimal strings, arrays, dictionaries, indirect
// references and unfiltered streams. Anything else rejects.
class Reader {
  constructor(bytes, at) { this.b = bytes; this.at = at; }
  skip() {
    for (;;) {
      while (this.at < this.b.length && WHITE.has(this.b[this.at])) this.at++;
      if (this.b[this.at] !== 0x25) return;
      while (this.at < this.b.length && this.b[this.at] !== 0x0a && this.b[this.at] !== 0x0d) this.at++;
    }
  }
  word() {
    this.skip();
    const start = this.at;
    while (this.at < this.b.length && !WHITE.has(this.b[this.at]) && !DELIM.has(this.b[this.at])) this.at++;
    return this.b.subarray(start, this.at).toString('latin1');
  }
  expectWord(text) { if (this.word() !== text) fail('PADES_SYNTAX'); }
  value() {
    this.skip();
    const c = this.b[this.at];
    if (c === 0x2f) { this.at++; return {name: this.word()}; }
    if (c === 0x28) return this.literal();
    if (c === 0x3c && this.b[this.at + 1] === 0x3c) return this.dictionary();
    if (c === 0x3c) return this.hex();
    if (c === 0x5b) {
      this.at++;
      const items = [];
      for (;;) {
        this.skip();
        if (this.b[this.at] === 0x5d) { this.at++; return {array: items}; }
        if (this.at >= this.b.length) fail('PADES_SYNTAX');
        items.push(this.value());
      }
    }
    const token = this.word();
    if (token === 'true' || token === 'false') return {bool: token === 'true'};
    if (token === 'null') return {null: true};
    if (!/^[+-]?(\d+\.?\d*|\.\d+)$/.test(token)) fail('PADES_SYNTAX');
    if (/^\d+$/.test(token)) {
      const save = this.at;
      const gen = this.word();
      if (/^\d+$/.test(gen) && this.word() === 'R') return {ref: Number(token), gen: Number(gen)};
      this.at = save;
    }
    return {number: token};
  }
  literal() {
    const start = this.at++;
    let depth = 1;
    while (depth) {
      if (this.at >= this.b.length) fail('PADES_SYNTAX');
      const c = this.b[this.at++];
      if (c === 0x5c) this.at++;
      else if (c === 0x28) depth++;
      else if (c === 0x29) depth--;
    }
    return {literal: this.b.subarray(start + 1, this.at - 1).toString('latin1'), start, end: this.at};
  }
  hex() {
    const start = this.at++;
    const close = this.b.indexOf(0x3e, this.at);
    if (close < 0) fail('PADES_SYNTAX');
    this.at = close + 1;
    return {hex: this.b.subarray(start + 1, close).toString('latin1'), start, end: this.at};
  }
  dictionary() {
    this.at += 2;
    const entries = new Map();
    for (;;) {
      this.skip();
      if (this.b[this.at] === 0x3e && this.b[this.at + 1] === 0x3e) { this.at += 2; return {dict: entries}; }
      const key = this.value();
      if (!key.name || entries.has(key.name)) fail('PADES_SYNTAX');
      entries.set(key.name, this.value());
    }
  }
}

const canonical = value => JSON.stringify(value, (k, v) =>
  v instanceof Map ? [...v.entries()].sort() : k === 'start' || k === 'end' ? undefined : v);
const integer = value => value && typeof value.number === 'string' && /^\d+$/.test(value.number)
  ? Number(value.number) : null;

function indirect(bytes, offset, number) {
  const r = new Reader(bytes, offset);
  if (r.word() !== String(number) || r.word() !== '0' || r.word() !== 'obj') fail('PADES_XREF');
  const value = r.value();
  r.skip();
  let stream = null;
  const save = r.at;
  if (r.word() === 'stream') {
    if (!value.dict) fail('PADES_SYNTAX');
    if (value.dict.has('Filter') || value.dict.has('DecodeParms')) fail('PADES_STREAM_FILTER_UNSUPPORTED');
    const length = integer(value.dict.get('Length'));
    if (length === null) fail('PADES_SYNTAX');
    let at = r.at;
    if (bytes[at] === 0x0d) at++;
    if (bytes[at++] !== 0x0a) fail('PADES_SYNTAX');
    stream = Buffer.from(bytes.subarray(at, at + length));
    r.at = at + length;
    r.expectWord('endstream');
  } else r.at = save;
  r.expectWord('endobj');
  const type = value.dict?.get('Type')?.name;
  if (type === 'ObjStm') fail('PADES_OBJECT_STREAM_UNSUPPORTED');
  if (type === 'XRef') fail('PADES_XREF_STREAM_UNSUPPORTED');
  return {value, stream, offset};
}

// Splits the file at each %%EOF and checks every revision's xref table and
// trailer against the byte offsets.
function revisions(bytes) {
  const list = [];
  let start = 0;
  for (;;) {
    const eof = bytes.indexOf('%%EOF', start, 'latin1');
    if (eof < 0) break;
    let end = eof + 5;
    if (bytes[end] === 0x0d) end++;
    if (bytes[end] === 0x0a) end++;
    list.push({start, end, eof});
    start = end;
  }
  if (!list.length || list[list.length - 1].end !== bytes.length) fail('PADES_SYNTAX');
  if (!bytes.subarray(0, 9).toString('latin1').startsWith('%PDF-1.7')) fail('PADES_VERSION_UNSUPPORTED');
  let previous = null;
  for (const rev of list) {
    const marker = bytes.lastIndexOf('startxref', rev.eof, 'latin1');
    if (marker < rev.start) fail('PADES_XREF');
    const r = new Reader(bytes, marker + 9);
    const offsetText = r.word();
    if (!/^\d+$/.test(offsetText)) fail('PADES_XREF');
    const offset = Number(offsetText);
    if (offset < rev.start || offset >= marker) fail('PADES_XREF');
    const x = new Reader(bytes, offset);
    const keyword = x.word();
    if (/^\d+$/.test(keyword)) fail('PADES_XREF_STREAM_UNSUPPORTED');
    if (keyword !== 'xref') fail('PADES_XREF');
    rev.objects = new Map();
    for (;;) {
      const first = x.word();
      if (first === 'trailer') break;
      const count = x.word();
      if (!/^\d+$/.test(first) || !/^\d+$/.test(count)) fail('PADES_XREF');
      x.skip();
      for (let i = 0; i < Number(count); i++) {
        const entry = bytes.subarray(x.at, x.at + 20).toString('latin1');
        const m = /^(\d{10}) (\d{5}) ([nf])(?: \r| \n|\r\n)$/.exec(entry);
        if (!m) fail('PADES_XREF');
        x.at += 20;
        if (m[3] === 'n') {
          const at = Number(m[1]);
          if (m[2] !== '00000' || at < rev.start || at >= offset) fail('PADES_XREF');
          rev.objects.set(Number(first) + i, indirect(bytes, at, Number(first) + i));
        }
      }
    }
    const trailer = x.value();
    if (!trailer.dict) fail('PADES_XREF');
    if (trailer.dict.has('Encrypt')) fail('PADES_ENCRYPTED_UNSUPPORTED');
    const prev = trailer.dict.get('Prev');
    if (previous === null ? prev !== undefined : integer(prev) !== previous) fail('PADES_XREF');
    if (x.word() !== 'startxref') fail('PADES_XREF');
    rev.trailer = trailer.dict;
    rev.startxref = offset;
    previous = offset;
  }
  return list;
}

function resolve(revs, upto, value) {
  if (!value?.ref && value?.ref !== 0) return value;
  for (let i = upto; i >= 0; i--) if (revs[i].objects.has(value.ref)) return revs[i].objects.get(value.ref).value;
  fail('PADES_SYNTAX');
}

// The signature dictionary, the gapless ByteRange of EN 319 142-1 V1.3.1 clause
// 4.1 a) and the DER SignedData in Contents followed only by zero bytes.
function signedRevision(bytes, revs) {
  const first = revs[0];
  const root = first.trailer.get('Root');
  const catalog = resolve(revs, 0, root);
  if (!catalog?.dict) fail('PADES_SYNTAX');
  if (catalog.dict.has('DSS')) fail('PADES_DSS_PLACEMENT');
  const form = resolve(revs, 0, catalog.dict.get('AcroForm'));
  const fields = resolve(revs, 0, form?.dict?.get('Fields'))?.array;
  if (!fields) fail('PADES_SIGNATURE_FIELDS');
  const signatures = fields.map(f => resolve(revs, 0, f)).filter(f => f?.dict?.get('FT')?.name === 'Sig');
  if (signatures.length !== 1 || fields.length !== 1) fail('PADES_SIGNATURE_FIELDS');
  const signature = resolve(revs, 0, signatures[0].dict.get('V'));
  if (!signature?.dict) fail('PADES_SYNTAX');
  if (signature.dict.get('SubFilter')?.name !== 'ETSI.CAdES.detached') fail('PADES_SUBFILTER_UNSUPPORTED');
  const range = signature.dict.get('ByteRange')?.array;
  const values = range?.map(integer);
  // A non-integer entry is null and fails the coverage equation below.
  if (!values || values.length !== 4) fail('PADES_BYTE_RANGE');
  const contents = signature.dict.get('Contents');
  if (!contents?.hex) fail('PADES_CONTENTS');
  const [zero, a, b, c] = values;
  if (zero !== 0 || a !== contents.start || b !== contents.end || b + c !== first.end) fail('PADES_BYTE_RANGE');
  if (!/^([0-9A-Fa-f]{2})*$/.test(contents.hex)) fail('PADES_CONTENTS');
  const der = Buffer.from(contents.hex, 'hex');
  const outer = node(der);
  if (der.subarray(outer.end).some(x => x !== 0)) fail('PADES_CONTENTS');
  const m = signature.dict.get('M')?.literal;
  if (m === undefined) fail('PADES_SIGNING_TIME_MISSING');
  if (!/^D:\d{14}(Z|[+-]\d{2}'\d{2}'?)$/.test(m)) fail('PADES_SIGNING_TIME');
  return {signedData: Buffer.from(der.subarray(0, outer.end)),
    signedBytes: Buffer.concat([bytes.subarray(0, a), bytes.subarray(b, b + c)]), catalog, root, signingTime: m};
}

// Later revisions may only add the DSS: the catalog with a DSS entry and
// otherwise unchanged entries, the DSS dictionary and its unfiltered streams.
function documentSecurityStore(revs, signed) {
  if (revs.length === 1) return null;
  const last = revs.length - 1;
  const catalog = resolve(revs, last, revs[last].trailer.get('Root'));
  const dssRef = catalog?.dict?.get('DSS');
  const dss = resolve(revs, last, dssRef);
  if (!dss?.dict) fail('PADES_LATER_REVISION');
  const strip = dict => new Map([...dict].filter(([k]) => k !== 'DSS'));
  if (canonical(strip(catalog.dict)) !== canonical(signed.catalog.dict)) fail('PADES_LATER_REVISION');
  if (dss.dict.has('VRI')) fail('PADES_VRI');
  const allowed = new Set([String(signed.root.ref), String(dssRef.ref)]);
  const lists = {};
  for (const [key, list] of dss.dict) {
    if (key === 'Type' && list.name === 'DSS') continue;
    if (!['Certs', 'CRLs', 'OCSPs'].includes(key) || !list.array) fail('PADES_DSS');
    lists[key] = list.array.map(ref => {
      if (ref.ref === undefined) fail('PADES_DSS');
      allowed.add(String(ref.ref));
      for (let i = last; i >= 1; i--) if (revs[i].objects.has(ref.ref)) {
        const stream = revs[i].objects.get(ref.ref).stream;
        if (!stream) fail('PADES_DSS');
        return stream;
      }
      fail('PADES_DSS');
    });
  }
  for (let i = 1; i < revs.length; i++)
    for (const number of revs[i].objects.keys()) {
      if (!allowed.has(String(number))) fail('PADES_LATER_REVISION');
      // Only the catalog may be redefined; the DSS and its streams are new objects.
      if (number !== signed.root.ref && revs.slice(0, i).some(rev => rev.objects.has(number)))
        fail('PADES_LATER_REVISION');
    }
  return {certificates: lists.Certs ?? [], crls: lists.CRLs ?? [], ocsps: lists.OCSPs ?? []};
}

function signingCertificatePresent(signedData, certificateDer) {
  const sd = children(children(expect(children(one(signedData, 0x30))[1], 0xa0))[0]);
  const certs = sd.find(n => raw(n)[0] === 0xa0);
  if (!certs || !children(certs).some(c => Buffer.from(raw(c)).equals(certificateDer)))
    fail('PADES_SIGNING_CERTIFICATE');
}

// Section 6.5. A PAdES baseline signature (EN 319 142-1 V1.3.1) over a PDF 1.7
// revision with one ETSI.CAdES.detached signature field: the ByteRange bytes are
// the section 6.1 document, and at B-LT the DSS of a later revision carries the
// section 6.2 certificates and status records.
export function assessPadesMtcSignature({pdfBytes, certificateDer, mtcPolicy, timestamp, lt}) {
  if (!Buffer.isBuffer(pdfBytes) || !Buffer.isBuffer(certificateDer)) fail('PADES_INPUT');
  if (lt !== undefined && (timestamp === undefined || !lt || !Buffer.isBuffer(lt.issuerDer) ||
      !Number.isSafeInteger(lt.evaluatedAt) || lt.evaluatedAt < 0 || !lt.statusPolicy ||
      typeof lt.statusPolicy.sourceId !== 'string')) fail('PADES_INPUT');
  const pdfSha256 = digest(pdfBytes);
  try {
    const revs = revisions(pdfBytes);
    const signed = signedRevision(pdfBytes, revs);
    const dss = documentSecurityStore(revs, signed);
    const cades = assessCadesMtcSignature({signedDataDer: signed.signedData, documentDer: signed.signedBytes,
      certificateDer, mtcPolicy, ...(timestamp ? {timestamp} : {})});
    if (cades.decision !== 'CADES_BOUND_CLAIMS') return {decision: cades.decision, reason: cades.reason, pdfSha256};
    signingCertificatePresent(signed.signedData, certificateDer);
    let longTerm = null;
    if (lt !== undefined) {
      if (!dss) fail('PADES_DSS_MISSING');
      longTerm = assessLongTermValues({carried: dss.certificates,
        records: [...dss.crls.map(bytes => ({kind: 'CRL', bytes})), ...dss.ocsps.map(bytes => ({kind: 'OCSP', bytes}))],
        lt, timestamp, certificateDer, stamp: cades.timestamp});
    } else if (dss) fail('PADES_DSS_UNADMITTED');
    return {decision: longTerm ? 'PADES_LT_BOUND_CLAIMS' : 'PADES_BOUND_CLAIMS', reason: null, pdfSha256,
      signedRevisionSha256: digest(pdfBytes.subarray(0, revs[0].end)), signingTime: signed.signingTime,
      mtcRevision: cades.mtcRevision, certificateSha256: cades.certificateSha256, timestamp: cades.timestamp,
      ...(longTerm ? {longTerm} : {})};
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    return {decision: error.code.endsWith('_UNSUPPORTED') ? 'UNSUPPORTED' : 'REJECTED', reason: error.code, pdfSha256};
  }
}
