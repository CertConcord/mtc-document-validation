import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {assessPadesMtcSignature} from './pades-mtc.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/raw-pdf-object-bounds.json', import.meta.url)));
const bytes = item => {
  const value = Buffer.from(item.base64, 'base64');
  assert.equal(value.length, item.bytes);
  assert.equal(createHash('sha256').update(value).digest('hex'), item.sha256);
  return value;
};
const {objects, policyOid, mtcPolicy, sourceId, crlDistributionPoint, evaluatedAt} = vectors;
const authority = {tsaDer: bytes(objects.tsa), issuerDer: bytes(objects.tsaCa),
  policy: {tsaSha256: objects.tsa.sha256, issuerSha256: objects.tsaCa.sha256, policyOid, maxAccuracyMicros: 3600e6}};

const assess = pdfBytes => assessPadesMtcSignature({pdfBytes, certificateDer: bytes(objects.signer), mtcPolicy, timestamp: authority, archive: authority,
  lt: {issuerDer: bytes(objects.ca), evaluatedAt, mtcPolicy, statusPolicy: {issuerSha256: objects.ca.sha256, sourceId, crlDistributionPoint, compromiseMode: 'use-invalidity-date'}}});

for (const row of vectors.rows) {
  test(`signed PDF object bounds: ${row.id}`, () => {
    const result = assess(bytes(row.pdf));
    assert.equal(result.reason ?? result.decision, row.expected);
    if (row.expected === 'PADES_XREF') assert.equal(result.decision, 'REJECTED');
  });
}

// A later DSS that names one long stream many times keeps no copy of it for each reference.
test('a DSS that names one long stream many times is read', () => {
  const pdf = bytes(vectors.rows.find(row => row.id === 'correct-length').pdf), previous = pdf.lastIndexOf('startxref\n') + 10;
  const update = (list, times, length) => {
    const lists = {Certs: '9 0 R 10 0 R 11 0 R 12 0 R', CRLs: '13 0 R', OCSPs: ''};
    lists[list] += ' 17 0 R'.repeat(times);
    const bodies = [[1, '<</Type/Catalog/Pages 2 0 R/AcroForm<</Fields[4 0 R 14 0 R]/SigFlags 3>>/DSS 16 0 R>>'],
      [16, `<</Type/DSS${Object.entries(lists).map(([key, refs]) => `/${key}[${refs}]`).join('')}>>`], [17, `<</Length ${length}>>\nstream\n${'x'.repeat(length)}\nendstream`]];
    let text = '', xref = 'xref\n';
    for (const [number, body] of bodies) { xref += `${number} 1\n${String(pdf.length + text.length).padStart(10, '0')} 00000 n \n`; text += `${number} 0 obj\n${body}\nendobj\n`; }
    return Buffer.concat([pdf, Buffer.from(`${text}${xref}trailer\n<</Size 18/Root 1 0 R/Prev ${parseInt(pdf.subarray(previous).toString('latin1'), 10)}>>\nstartxref\n${pdf.length + text.length}\n%%EOF\n`, 'latin1')]);
  };
  const result = (...args) => { const r = assess(update(...args)); return `${r.decision} ${r.reason ?? ''}`; };
  assert.equal(result('Certs', 1, 20), 'PADES_LTA_BOUND_CLAIMS ');
  assert.equal(result('Certs', 2, 20), 'REJECTED PADES_DSS');
  assert.equal(result('Certs', 5000, 1_000_000), 'REJECTED PADES_DSS');
  assert.equal(result('CRLs', 5000, 1_000_000), result('CRLs', 1, 20));
  assert.equal(assess(update('CRLs', 1, 20)).longTerm.unauthenticatedLaterRecords, 1);
  assert.equal(assess(update('CRLs', 5000, 1_000_000)).longTerm.unauthenticatedLaterRecords, 5000);
});
