import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-archive-tsa-rotation.json');
const vectors = load('raw-archive-tsa-rotation-cases.json');
const jadesItems = load(vectors.jadesCorpus).jades;
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const rsaCorpus = load(corpus.tsas.rsa.corpus), mlCorpus = load(corpus.tsas.ml.corpus);
const rsaTsa = b64(rsaCorpus.objects[corpus.tsas.rsa.tsa].base64);
const rsaIssuer = b64(rsaCorpus.objects[corpus.tsas.rsa.issuer].base64);
const ml = name => ({tsaDer: b64(mlCorpus.tsas[name].base64), issuerDer: b64(mlCorpus.issuer.base64),
  policy: mlCorpus.policies[name]});
const jades = load(jadesItems.baseJws.corpus);
const secondTsa = b64(jades.secondTsa.tsa.base64), secondIssuer = b64(jades.secondTsa.issuer.base64);
const rsaPolicy = {policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000};
const tsas = {
  rsa: {tsaDer: rsaTsa, issuerDer: rsaIssuer, policy: {issuerSha256: sha(rsaIssuer), tsaSha256: sha(rsaTsa), ...rsaPolicy}},
  ml: ml('ml-dsa-87'), ml44: ml('ml-dsa-44'), ed25519: ml('ed25519'),
  ...Object.fromEntries(['twin', 'substitute'].map(name => {
    const tsaDer = b64(corpus.tsas[name].tsa.base64), issuerDer = b64(corpus.tsas[name].issuer.base64);
    return [name, {tsaDer, issuerDer, policy: {issuerSha256: sha(issuerDer), tsaSha256: sha(tsaDer), ...rsaPolicy}}];
  })),
  second: {tsaDer: secondTsa, issuerDer: secondIssuer,
    policy: {issuerSha256: sha(secondIssuer), tsaSha256: sha(secondTsa), ...rsaPolicy}}
};
const ltInput = (base, defaults) => {
  const ca = b64(base.certificates.ca.base64);
  return {issuerDer: ca, evaluatedAt: defaults.evaluatedAt, mtcPolicy: base.mtcPolicy,
    statusPolicy: {issuerSha256: sha(ca), sourceId: defaults.sourceId, crlDistributionPoint: base.crlDistributionPoint,
      compromiseMode: defaults.compromiseMode}};
};
const cadesLt = load(corpus.cades.baseSignedData.corpus), pades = load(corpus.pades.basePdf.corpus);
const formats = {
  cades: {items: corpus.cades.signedData, bytes: item => b64(item.base64), list: r => r.archiveTimestamps,
    run: (bytes, archive) => assessCadesMtcSignature({signedDataDer: bytes, documentDer: b64(cadesLt.document.base64),
      certificateDer: b64(cadesLt.certificates.target.base64), mtcPolicy: cadesLt.mtcPolicy, timestamp: tsas.rsa,
      lt: ltInput(cadesLt, load('raw-cades-lt-cases.json').defaults), archive})},
  pades: {items: corpus.pades.pdf, bytes: item => b64(item.base64), list: r => r.documentTimestamps,
    run: (bytes, archive) => assessPadesMtcSignature({pdfBytes: bytes, certificateDer: b64(pades.certificates.target.base64),
      mtcPolicy: pades.mtcPolicy, timestamp: tsas.rsa, lt: ltInput(pades, load('raw-pades-cases.json').defaults), archive})},
  jades: {items: jadesItems.jws, bytes: item => Buffer.from(item.json, 'utf8'),
    run: (bytes, archive) => assessJadesMtcSignature({jwsJson: bytes.toString('utf8'),
      certificateDer: b64(jades.certificates.target.base64), mtcPolicy: jades.mtcPolicy, timestamp: tsas.rsa,
      lt: ltInput(jades, load('raw-jades-cases.json').defaults), archive})}
};

test('TSA rotation corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-archive-tsa-rotation-corpus-v1');
  assert.equal(vectors.format, 'original-archive-tsa-rotation-cases-v1');
  for (const name of ['cades', 'pades'])
    for (const [id, item] of Object.entries(formats[name].items)) {
      const bytes = formats[name].bytes(item);
      assert.equal(bytes.length, item.bytes, id);
      assert.equal(sha(bytes), item.sha256, id);
    }
});

for (const vector of vectors.cases) test(vector.id, () => {
  const format = formats[vector.format];
  const run = () => format.run(format.bytes(format.items[vector.item]), vector.admitted.map(name => tsas[name]));
  if (vector.expected.endsWith('_INPUT')) { assert.throws(run, {code: vector.expected}); return; }
  const result = run();
  assert.equal(result.reason ?? result.decision, vector.expected);
  assert.ok(!Object.hasOwn(result, 'VALID'));
  if (vector.tsas) assert.deepEqual(format.list(result).map(a => a.tsaSha256), vector.tsas.map(n => tsas[n].policy.tsaSha256));
});
