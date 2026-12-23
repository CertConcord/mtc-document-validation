import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, verify, X509Certificate} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {children, content, one, raw} from './der.mjs';
import {assessRawTimestampToken} from './raw-timestamp.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-timestamp-mldsa.json');
const vectors = load('raw-timestamp-mldsa-cases.json');
const decode = item => Buffer.from(item.base64, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const rsa = load(corpus.rsaCorpus);
const tsaDer = type => type === 'rsa' ? decode(rsa.objects.tsa) : decode(corpus.tsas[type]);
const issuerDer = type => type === 'rsa' ? decode(rsa.objects['tsa-ca']) : decode(corpus.issuer);

test('ML-DSA TSA corpus pins certificates, tokens and keys', () => {
  assert.equal(corpus.format, 'original-timestamp-mldsa-corpus-v1');
  assert.equal(vectors.format, 'original-timestamp-mldsa-cases-v1');
  for (const item of [corpus.covered, corpus.issuer, ...Object.values(corpus.tsas), ...Object.values(corpus.tokens)]) {
    assert.equal(decode(item).length, item.bytes);
    assert.equal(sha(decode(item)), item.sha256);
  }
  const ca = new X509Certificate(decode(corpus.issuer));
  assert.equal(ca.publicKey.asymmetricKeyType, 'ml-dsa-87');
  assert.ok(ca.verify(ca.publicKey));
  for (const [type, item] of Object.entries(corpus.tsas)) {
    const tsa = new X509Certificate(decode(item));
    assert.equal(tsa.publicKey.asymmetricKeyType, type);
    assert.ok(tsa.verify(ca.publicKey), type);
  }
});

// The context token's signature is genuine: its signed attributes, with the [0] tag changed to the SET tag 0x31,
// verify under the ML-DSA-87 TSA key with the context "tsa" and do not verify with the empty context.
test('the ML-DSA-87 context token signature verifies only with its context', () => {
  const signedData = children(children(one(decode(corpus.tokens['tsa-mldsa87-context']), 0x30))[1])[0];
  const signerInfo = children(children(signedData).at(-1))[0];
  const fields = children(signerInfo);
  const attributes = Buffer.from(raw(fields.find(field => field.tag === 0xa0)));
  attributes[0] = 0x31;
  const signature = content(fields.at(-1));
  const key = new X509Certificate(tsaDer('ml-dsa-87')).publicKey;
  assert.equal(key.asymmetricKeyType, 'ml-dsa-87');
  assert.equal(verify(null, attributes, key, signature), false);
  assert.equal(verify(null, attributes, {key, context: Buffer.from('tsa')}, signature), true);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const result = assessRawTimestampToken({tokenDer: decode(corpus.tokens[vector.token]), coveredDer: decode(corpus.covered),
    tsaDer: tsaDer(vector.tsa), issuerDer: issuerDer(vector.tsa), policy: corpus.policies[vector.tsa]});
  assert.equal(result.decision === 'SIGNED_CLAIM' ? result.decision : result.reasons[0], vector.expected);
});

test('a CAdES B-T over an ML-DSA-87 document signature with an ML-DSA-87 TSA', () => {
  const cades = load(corpus.cadesCorpus);
  const result = assessCadesMtcSignature({signedDataDer: decode(corpus.cadesSignedData), documentDer: decode(cades.document),
    certificateDer: decode(cades.certificates['ml-dsa-87']), mtcPolicy: cades.mtcPolicy,
    timestamp: {tsaDer: tsaDer('ml-dsa-87'), issuerDer: issuerDer('ml-dsa-87'), policy: corpus.policies['ml-dsa-87']}});
  assert.equal(result.decision, 'CADES_BOUND_CLAIMS');
  assert.ok(result.timestamp);
});
