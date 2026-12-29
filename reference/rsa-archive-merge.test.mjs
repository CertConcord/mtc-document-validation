// A TSA admitted twice, by the signature timestamp and by an archive entry that verifies no timestamp and names another CA
// whose own key certificate() marked (an RSA key with the exponent 1 from vectors/raw-rsa-archive.json). The marked CA
// verifies nothing, and the signature TSA's admitted rollover signer still proves the revocation it proved before.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-archive-format-rollover.json');
const vectors = load('raw-archive-format-rollover-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const der = (kind, id) => b64(corpus[kind][id].base64);

const rsa = load('raw-timestamp-der.json').objects;
const signature = signer => ({tsaDer: b64(rsa.tsa.base64), issuerDer: b64(rsa['tsa-ca'].base64),
  policy: {issuerSha256: rsa['tsa-ca'].sha256, tsaSha256: rsa.tsa.sha256, policyOid: '1.3.6.1.4.1.55555.3161.1',
    maxAccuracyMicros: 2000000, ...(signer ? {crlSignerSha256: corpus.signers[signer].sha256} : {})},
  ...(signer ? {crlSignerDer: der('signers', signer)} : {})});
const settings = {
  cades: ['raw-cades-lt.json', 'raw-cades-lt-cases.json', (c, bytes) => assessCadesMtcSignature({signedDataDer: bytes,
    documentDer: b64(c.document.base64), ...c.shared})],
  pades: ['raw-pades.json', 'raw-pades-cases.json', (c, bytes) => assessPadesMtcSignature({pdfBytes: bytes, ...c.shared})],
  jades: ['raw-jades.json', 'raw-jades-cases.json', (c, bytes) => assessJadesMtcSignature({jwsJson: bytes.toString('utf8'), ...c.shared})]
};
const assess = (format, bytes, more, evaluatedAt = vectors.evaluatedAt[format]) => {
  const [file, casesFile, run] = settings[format], base = load(file), {defaults} = load(casesFile);
  assert.equal(defaults.evaluatedAt, vectors.evaluatedAt[format]);
  const issuerDer = b64(base.certificates.ca.base64);
  return run({...base, shared: {certificateDer: b64(base.certificates.target.base64), mtcPolicy: base.mtcPolicy,
    lt: {issuerDer, evaluatedAt, mtcPolicy: base.mtcPolicy,
      statusPolicy: {issuerSha256: sha(issuerDer), sourceId: defaults.sourceId, crlDistributionPoint: base.crlDistributionPoint,
        compromiseMode: defaults.compromiseMode}}, ...more}}, bytes);
};
const archive = load('raw-rsa-archive.json').rows.find(r => r.id === 'ca-key-rsa-1');
const markedCa = Buffer.from(archive.input.issuer, 'hex');
const unused = {tsaDer: b64(rsa.tsa.base64), issuerDer: markedCa, policy: {issuerSha256: sha(markedCa), tsaSha256: rsa.tsa.sha256,
  policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};
const label = r => (r.reason ? `${r.decision}/${r.reason}` : r.decision);
for (const format of ['cades', 'pades', 'jades']) test(`${format}: an unused archive entry with a marked CA hides no revocation`, () => {
  const vector = vectors.cases.find(c => c.id === `archive-format-${format}-signature-signer`);
  const bytes = b64(corpus.documents[format][vector.document].base64);
  const archived = vector.archive.map(e => ({tsaDer: der('tsas', e.tsa), issuerDer: der('cas', corpus.tsas[e.tsa].ca),
    policy: {issuerSha256: corpus.cas[corpus.tsas[e.tsa].ca].sha256, tsaSha256: corpus.tsas[e.tsa].sha256, policyOid: corpus.policyOid,
      maxAccuracyMicros: 2000000}}));
  const run = more => label(assess(format, bytes, {timestamp: signature(vector.signatureSigner), archive: [...archived, ...more]},
    vector.evaluatedAt));
  assert.equal(run([]), vector.expected);
  assert.equal(run([unused]), vector.expected);
});
