import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-archive-tsa-status.json');
const vectors = load('raw-archive-tsa-status-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const rsaCorpus = load(corpus.tsas.rsa.corpus), mlCorpus = load(corpus.tsas.ml.corpus);
const rsaTsa = b64(rsaCorpus.objects[corpus.tsas.rsa.tsa].base64);
const rsaIssuer = b64(rsaCorpus.objects[corpus.tsas.rsa.issuer].base64);
const rsa = {tsaDer: rsaTsa, issuerDer: rsaIssuer, policy: {issuerSha256: sha(rsaIssuer), tsaSha256: sha(rsaTsa),
  policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};
const ml = {tsaDer: b64(mlCorpus.tsas[corpus.tsas.ml.tsa].base64), issuerDer: b64(mlCorpus.issuer.base64),
  policy: mlCorpus.policies[corpus.tsas.ml.tsa]};
const thirdTsa = b64(corpus.tsas.third.tsa.base64), thirdIssuer = b64(corpus.tsas.third.issuer.base64);
const third = {tsaDer: thirdTsa, issuerDer: thirdIssuer, policy: {issuerSha256: sha(thirdIssuer), tsaSha256: sha(thirdTsa),
  policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};
const archive = [rsa, ml, third];
const label = s => s.tsaStatus + (s.coveredBy === undefined ? '' : '>' + s.coveredBy);
const ltInput = (base, defaults) => {
  const ca = b64(base.certificates.ca.base64);
  return {issuerDer: ca, evaluatedAt: defaults.evaluatedAt, mtcPolicy: base.mtcPolicy,
    statusPolicy: {issuerSha256: sha(ca), sourceId: defaults.sourceId, crlDistributionPoint: base.crlDistributionPoint,
      compromiseMode: defaults.compromiseMode}};
};
const cadesLt = load(corpus.cades.baseSignedData.corpus), pades = load(corpus.pades.basePdf.corpus);
const jades = load(corpus.jades.baseJws.corpus);
const formats = {
  cades: {items: corpus.cades.signedData, bytes: item => b64(item.base64), list: r => r.archiveTimestamps,
    statuses: r => r.archiveTimestamps.map(label),
    run: bytes => assessCadesMtcSignature({signedDataDer: bytes, documentDer: b64(cadesLt.document.base64),
      certificateDer: b64(cadesLt.certificates.target.base64), mtcPolicy: cadesLt.mtcPolicy, timestamp: rsa,
      lt: ltInput(cadesLt, load('raw-cades-lt-cases.json').defaults), archive})},
  pades: {items: corpus.pades.pdf, bytes: item => b64(item.base64), list: r => r.documentTimestamps,
    statuses: r => r.documentTimestamps.map(label),
    run: bytes => assessPadesMtcSignature({pdfBytes: bytes, certificateDer: b64(pades.certificates.target.base64),
      mtcPolicy: pades.mtcPolicy, timestamp: rsa, lt: ltInput(pades, load('raw-pades-cases.json').defaults), archive})},
  jades: {items: corpus.jades.jws, bytes: item => Buffer.from(item.json, 'utf8'), list: r => r.archiveTimestamps,
    statuses: r => r.archiveTimestamps.flatMap(a => a.tokens.map(label)),
    run: bytes => assessJadesMtcSignature({jwsJson: bytes.toString('utf8'),
      certificateDer: b64(jades.certificates.target.base64), mtcPolicy: jades.mtcPolicy, timestamp: rsa,
      lt: ltInput(jades, load('raw-jades-cases.json').defaults), archive})}
};

test('archive TSA status corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-archive-tsa-status-corpus-v1');
  assert.equal(vectors.format, 'original-archive-tsa-status-cases-v1');
  for (const format of Object.values(formats))
    for (const [id, item] of Object.entries(format.items)) {
      const bytes = format.bytes(item);
      assert.equal(bytes.length, item.bytes, id);
      assert.equal(sha(bytes), item.sha256, id);
    }
});

for (const vector of vectors.cases) test(vector.id, () => {
  const format = formats[vector.format];
  const result = format.run(format.bytes(format.items[vector.item]));
  assert.equal(result.reason ?? result.decision, vector.expected);
  assert.ok(!Object.hasOwn(result, 'VALID'));
  if (vector.tsaStatus) {
    assert.deepEqual(format.statuses(result), vector.tsaStatus);
    // An indeterminate result falls back to the newest supported archive timestamp.
    assert.equal(result.existenceAtMicros, format.list(result)[vector.existence].claimedUpperBoundMicros);
    if (vector.expected.startsWith('ARCHIVE_TSA_')) assert.equal(result.decision, 'INDETERMINATE');
  }
});
