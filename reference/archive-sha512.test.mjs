import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-archive-sha512.json');
const vectors = load('raw-archive-sha512-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const tsaCorpus = load('raw-timestamp-der.json');
const tsa = b64(tsaCorpus.objects.tsa.base64), tsaIssuer = b64(tsaCorpus.objects['tsa-ca'].base64);
const timestamp = {tsaDer: tsa, issuerDer: tsaIssuer, policy: {issuerSha256: sha(tsaIssuer), tsaSha256: sha(tsa),
  policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};
const mlCorpus = load(corpus.archiveTsa.corpus);
const ml = {tsaDer: b64(mlCorpus.tsas[corpus.archiveTsa.tsa].base64), issuerDer: b64(mlCorpus.issuer.base64),
  policy: mlCorpus.policies[corpus.archiveTsa.tsa]};
const ltInput = (base, defaults) => {
  const ca = b64(base.certificates.ca.base64);
  return {issuerDer: ca, evaluatedAt: defaults.evaluatedAt, mtcPolicy: base.mtcPolicy,
    statusPolicy: {issuerSha256: sha(ca), sourceId: defaults.sourceId, crlDistributionPoint: base.crlDistributionPoint,
      compromiseMode: defaults.compromiseMode}};
};
const cadesLt = load(corpus.cades.baseSignedData.corpus), pades = load(corpus.pades.basePdf.corpus);
const jades = load(corpus.jades.baseJws.corpus);
const formats = {
  cades: {items: corpus.cades.signedData, bytes: item => b64(item.base64),
    times: corpus.cades.archiveTimes, list: result => result.archiveTimestamps,
    run: bytes => assessCadesMtcSignature({signedDataDer: bytes, documentDer: b64(cadesLt.document.base64),
      certificateDer: b64(cadesLt.certificates.target.base64), mtcPolicy: cadesLt.mtcPolicy, timestamp,
      lt: ltInput(cadesLt, load('raw-cades-lt-cases.json').defaults), archive: ml})},
  pades: {items: corpus.pades.pdf, bytes: item => b64(item.base64),
    times: corpus.pades.documentTimestamps, list: result => result.documentTimestamps,
    run: bytes => assessPadesMtcSignature({pdfBytes: bytes, certificateDer: b64(pades.certificates.target.base64),
      mtcPolicy: pades.mtcPolicy, timestamp, lt: ltInput(pades, load('raw-pades-cases.json').defaults),
      archive: ml})},
  jades: {items: corpus.jades.jws, bytes: item => Buffer.from(item.json, 'utf8'),
    times: corpus.jades.archiveTimes, list: result => result.archiveTimestamps,
    run: bytes => assessJadesMtcSignature({jwsJson: bytes.toString('utf8'),
      certificateDer: b64(jades.certificates.target.base64), mtcPolicy: jades.mtcPolicy, timestamp,
      lt: ltInput(jades, load('raw-jades-cases.json').defaults), archive: [ml, timestamp]})}
};

test('SHA-512 archive corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-archive-sha512-corpus-v1');
  assert.equal(vectors.format, 'original-archive-sha512-cases-v1');
  for (const format of Object.values(formats))
    for (const [id, item] of Object.entries(format.items)) {
      const bytes = format.bytes(item);
      assert.equal(bytes.length, item.bytes, id);
      assert.equal(sha(bytes), item.sha256, id);
    }
  assert.deepEqual(vectors.cases.map(v => `${v.format}:${v.item}`).sort(),
    Object.entries(formats).flatMap(([name, f]) => Object.keys(f.items).map(id => `${name}:${id}`)).sort());
});

for (const vector of vectors.cases) test(vector.id, () => {
  const format = formats[vector.format];
  const result = format.run(format.bytes(format.items[vector.item]));
  assert.equal(result.reason ?? result.decision, vector.expected);
  assert.ok(!Object.hasOwn(result, 'VALID'));
  if (vector.expected.endsWith('BOUND_CLAIMS')) {
    const {first, second, third} = format.times;
    assert.deepEqual(format.list(result).map(a => a.genTime), [first, second, third].slice(0, vector.archives));
  }
});
