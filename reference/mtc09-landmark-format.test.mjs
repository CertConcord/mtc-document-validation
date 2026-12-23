import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcRelativeIssuance} from './raw-mtc-relative.mjs';

// The C2SP mtc-tlog v0.2.0 landmark format value, which only a revision 09 relative policy may name,
// over the frozen relative corpus with only the policy changed.
const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-mtc-relative.json', import.meta.url)));
const vectors = JSON.parse(readFileSync(new URL('../vectors/raw-mtc09-landmark-format-cases.json',
  import.meta.url)));
const decode = item => Buffer.from(item.base64, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

test('format of the landmark format cases', () => {
  assert.equal(vectors.format, 'original-mtc09-landmark-format-cases-v1');
  assert.equal(vectors.corpus, 'vectors/raw-mtc-relative.json');
});

for (const vector of vectors.cases) test(vector.id, () => {
  const policy = structuredClone(corpus.policy);
  policy.mtcRevision = vector.mtcRevision;
  policy.landmarkPublicationFormat = vector.landmarkPublicationFormat;
  const landmarkPublication = vector.publicationText
    ? Buffer.from(vector.publicationText, 'ascii') : decode(corpus.publication);
  if (vector.admitPublication) policy.landmarkPublicationSha256 = sha(landmarkPublication);
  const checkpointSignatures = ['ca', 'mirror'].map(name => {
    const frozen = corpus.checkpoints[name];
    return {idHex: frozen.idHex, message: decode(frozen.message), signature: decode(frozen.signature)};
  });
  const result = assessRawMtcRelativeIssuance({
    certificateDer: decode(corpus.objects['relative-one']), policy, landmarkPublication,
    checkpointSignatures, subtreeConsistencyProof: Buffer.from(corpus.subtreeProofHex, 'hex')});
  assert.equal(result.reason ?? result.decision, vector.expected);
  if (vector.expected === 'RELATIVE_ISSUANCE_BOUND') {
    assert.equal(result.certificateSha256, corpus.objects['relative-one'].sha256);
    assert.equal(result.mtcRevision, vector.mtcRevision);
    assert.equal(result.landmarkPublicationFormat,
      vector.mtcRevision === '09' ? vector.landmarkPublicationFormat : null);
  }
});
