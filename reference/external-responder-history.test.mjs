import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {children, content, expect, one, raw} from './der.mjs';
import {ocspCertificates, ocspSignedBy} from './ocsp-der.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';
import {assessHistory} from './history.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-external-responder-history.json');
const cases = load('raw-external-responder-history-cases.json');
const mtcSource = load(corpus.mtc.baseCorpus);
const ordinarySource = load(corpus.ordinary.baseCorpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const sourceBytes = (source, id) => b64(source.objects[id].derBase64);
const envelope = row => ({raw: b64(row.rawBase64), signature: b64(row.signatureBase64)});
const signedHead = (profile, record) => ({entries: [record],
  anchor: profile.resolutionHead.anchor, proof: Buffer.alloc(0),
  head: envelope(profile.resolutionHead.head),
  monitor: envelope(profile.resolutionHead.monitor)});
const mtcRecord = b64(mtcSource.records[corpus.mtc.recordId].base64);
const ordinaryRecord = b64(corpus.ordinary.record.base64);
const mtcTarget = b64(mtcSource.certificates.target.base64);
const mtcIssuer = b64(mtcSource.certificates.issuer.base64);
const mtcResponder = b64(mtcSource.certificates.responder.base64);
const ordinaryTarget = sourceBytes(ordinarySource, 'target');
const ordinaryIssuer = sourceBytes(ordinarySource, 'ca');
const ordinaryResponder = sourceBytes(ordinarySource, 'responder-nocheck');

function responseData(record) {
  const outer = children(one(record, 0x30));
  const wrapper = children(expect(outer[1], 0xa0));
  const responseBytes = children(expect(wrapper[0], 0x30));
  const basic = children(one(content(expect(responseBytes[1], 0x04)), 0x30));
  return raw(basic[0]);
}

function verifyEnvelope(row, domain, spki) {
  const message = b64(row.rawBase64);
  const signature = b64(row.signatureBase64);
  assert.equal(sha(message), row.rawSha256);
  assert.equal(sha(signature), row.signatureSha256);
  assert.equal(verify(null, Buffer.concat([Buffer.from(`${domain}\0`, 'ascii'), message]),
    createPublicKey({key: b64(spki), format: 'der', type: 'spki'}), signature), true);
  return JSON.parse(message);
}

test('external responder originals retain their signatures and exact publication roots', () => {
  assert.equal(corpus.format, 'original-external-responder-history-v1');
  assert.equal(cases.format, 'original-external-responder-history-cases-v1');
  assert.equal(sha(mtcRecord), corpus.mtc.recordSha256);
  assert.equal(sha(mtcTarget), corpus.mtc.targetSha256);
  assert.equal(sha(mtcResponder), corpus.mtc.responderSha256);
  assert.equal(ocspCertificates(mtcRecord).length, 0);
  assert.equal(ocspSignedBy(mtcRecord, mtcResponder, {directMtcCa: true}), true);
  assert.equal(ordinaryRecord.length, corpus.ordinary.record.bytes);
  assert.equal(sha(ordinaryRecord), corpus.ordinary.record.sha256);
  assert.equal(sha(ordinaryResponder), corpus.ordinary.responderSha256);
  assert.equal(ocspCertificates(ordinaryRecord).length, 0);
  assert.equal(ocspSignedBy(ordinaryRecord, ordinaryResponder), true);
  const original = sourceBytes(ordinarySource, corpus.ordinary.sourceRecordId);
  assert.equal(sha(original), corpus.ordinary.sourceRecordSha256);
  assert.equal(ocspCertificates(original).length, 1);
  assert.deepEqual(responseData(ordinaryRecord), responseData(original));
  for (const [profile, record] of [[corpus.mtc, mtcRecord], [corpus.ordinary, ordinaryRecord]]) {
    const publication = profile.publicationPolicy;
    const head = verifyEnvelope(profile.resolutionHead.head,
      'MTC-DV-PUBLICATION-HEAD-v1', publication.logPublicKeySpkiBase64);
    const monitor = verifyEnvelope(profile.resolutionHead.monitor,
      'MTC-DV-PUBLICATION-MONITOR-v1', publication.monitorPublicKeySpkiBase64);
    const leaf = sha(Buffer.concat([Buffer.from([0]), record]));
    assert.equal(head.treeSize, 1);
    assert.equal(head.rootSha256, leaf);
    assert.equal(monitor.headSha256, profile.resolutionHead.head.rawSha256);
    assert.equal(profile.resolutionHead.anchor.treeSize, 0);
  }
});

function input(vector) {
  const mtc = vector.profile === 'mtc';
  const profile = mtc ? corpus.mtc : corpus.ordinary;
  const targetDer = Buffer.from(mtc ? mtcTarget : ordinaryTarget);
  const issuerDer = Buffer.from(mtc ? mtcIssuer : ordinaryIssuer);
  const responderDer = Buffer.from(mtc ? mtcResponder : ordinaryResponder);
  const record = Buffer.from(mtc ? mtcRecord : ordinaryRecord);
  const value = {targetDer, issuerDer, evaluatedAt: profile.evaluatedAt,
    statusPolicy: {...profile.statusPolicy},
    publicationPolicy: profile.publicationPolicy,
    premises: {...profile.premises},
    resolutionHead: signedHead(profile, record), laterHeads: [],
    responderCertificates: [responderDer]};
  if (mtc) {
    value.relative = {policy: mtcSource.ldpPolicy,
      ldpResponseBytes: b64(mtcSource.responses.valid.base64)};
    value.responderProofs = [{certificateSha256: sha(responderDer),
      relative: {policy: mtcSource.source.responderPolicy,
        landmarkPublication: b64(mtcSource.source.landmarkPublication.base64),
        referenceCheckpoint: {treeSize: mtcSource.source.reference.treeSize,
          rootHash: Buffer.from(mtcSource.source.reference.rootHashHex, 'hex')},
        checkpointSignatures: mtcSource.source.responderSignatures.map(row => ({idHex: row.idHex,
          message: b64(row.message), signature: b64(row.signature)})),
        subtreeConsistencyProof: Buffer.from(mtcSource.source.responderConsistencyHex, 'hex')}}];
  }
  switch (vector.variation) {
    case 'none': break;
    case 'missing-certificate': delete value.responderCertificates; break;
    case 'wrong-certificate': value.responderCertificates = [targetDer]; break;
    case 'unlisted-certificate':
      if (mtc) value.responderProofs[0].certificateSha256 = sha(targetDer);
      else value.responderProofs = [{certificateSha256: sha(targetDer)}];
      break;
    case 'missing-proof': value.responderProofs = []; break;
    case 'wrong-proof': value.responderProofs[0].relative.policy =
      {...mtcSource.source.responderPolicy, caIdHex: '00'.repeat(32)}; break;
    case 'wrong-checkpoint-signature': value.responderProofs[0].relative.checkpointSignatures[0].signature[0] ^= 1; break;
    case 'without-premises': delete value.premises; break;
    case 'duplicate-certificate': value.responderCertificates.push(Buffer.from(responderDer)); break;
    case 'listed-certificate': value.responderProofs = [{certificateSha256: sha(responderDer)}]; break;
    case 'legacy-standalone-row': value.responderProofs = [{certificateSha256: sha(responderDer),
      mtcPolicy: {untrusted: true}}]; break;
    case 'legacy-relative-row': value.responderProofs = [{certificateSha256: sha(responderDer),
      relative: {untrusted: true}}]; break;
    case 'legacy-unlisted-row': value.responderProofs = [{certificateSha256: sha(targetDer),
      mtcPolicy: {untrusted: true}}]; break;
    case 'legacy-dual-row': value.responderProofs = [{certificateSha256: sha(responderDer),
      mtcPolicy: {}, relative: {}}]; break;
    case 'hash-only-mtc-row': value.responderProofs = [{certificateSha256: sha(responderDer)}]; break;
    case 'negative-list-length':
    case 'fractional-list-length':
    case 'overflow-list-length':
    case 'unreadable-list-length': {
      const badLengths = {'negative-list-length': -1, 'fractional-list-length': 0.5,
        'overflow-list-length': Number.MAX_SAFE_INTEGER + 1};
      let lengthReads = 0;
      let elementReads = 0;
      value.responderCertificates = new Proxy([responderDer], {get(target, property, receiver) {
        if (property === 'length') {
          lengthReads++;
          if (vector.variation === 'unreadable-list-length') throw Error('unreadable length');
          return badLengths[vector.variation];
        }
        if (property === '0') { elementReads++; throw Error('element read before length validation'); }
        return Reflect.get(target, property, receiver);
      }});
      value.listProbe = () => ({lengthReads, elementReads});
      break;
    }
    case 'unrelated-ca-certificate': value.responderCertificates.push(issuerDer); break;
    case 'carried-identical': {
      const original = sourceBytes(ordinarySource, profile.sourceRecordId);
      const old = ordinarySource.history.heads[profile.sourceRecordId];
      value.publicationPolicy = ordinarySource.history.publicationPolicy;
      value.resolutionHead = {entries: [original], anchor: old.anchor,
        proof: Buffer.from(old.proofHex, 'hex'), head: envelope(old.head),
        monitor: envelope(old.monitor)};
      break;
    }
    case 'legacy-carried-standalone': {
      const original = sourceBytes(ordinarySource, profile.sourceRecordId);
      const old = ordinarySource.history.heads[profile.sourceRecordId];
      value.publicationPolicy = ordinarySource.history.publicationPolicy;
      value.resolutionHead = {entries: [original], anchor: old.anchor,
        proof: Buffer.from(old.proofHex, 'hex'), head: envelope(old.head),
        monitor: envelope(old.monitor)};
      value.responderProofs = [{certificateSha256: sha(responderDer),
        mtcPolicy: {untrusted: true}}];
      break;
    }
    case 'legacy-unauthorized-responder': {
      const original = sourceBytes(ordinarySource, 'ocsp-delegate-without-eku');
      const old = ordinarySource.history.heads['ocsp-delegate-without-eku'];
      const unauthorized = sourceBytes(ordinarySource, 'responder-without-eku');
      value.publicationPolicy = ordinarySource.history.publicationPolicy;
      value.resolutionHead = {entries: [original], anchor: old.anchor,
        proof: Buffer.from(old.proofHex, 'hex'), head: envelope(old.head),
        monitor: envelope(old.monitor)};
      value.responderCertificates = [unauthorized];
      value.responderProofs = [{certificateSha256: sha(unauthorized),
        mtcPolicy: {untrusted: true}}];
      break;
    }
    case 'second-signing-certificate': {
      const second = Buffer.from(responderDer);
      second[second.length - 1] ^= 1;
      value.responderCertificates.push(second);
      break;
    }
    case 'crl-certificate-list': value.statusPolicy.kind = 'CRL'; break;
    default: throw Error(`Unknown variation ${vector.variation}`);
  }
  // This corpus is evaluated after the tier A deadline (2026-12-02T00:00:00Z), and its publication, mirror and
  // responder signatures are Ed25519, made after that deadline. These tests check status semantics, so the relying
  // party accepts those Ed25519 signatures for each evaluation: classicalDeadlines sets ed25519 to
  // 2027-01-01T00:00:00Z, after the corpus's evaluatedAt. Tier B algorithms keep their defaults.
  value.classicalDeadlines = {ed25519: 1798761600};
  return value;
}

for (const vector of cases.cases) test(vector.id, () => {
  const value = input(vector);
  const run = () => resolveStatusHistory(value);
  if (!['HISTORY_FACTS_RESOLVED', 'BOUNDED'].includes(vector.expected)) {
    assert.throws(run, {code: vector.expected});
    if (vector.variation.endsWith('list-length'))
      assert.deepEqual(value.listProbe(), {lengthReads: 1, elementReads: 0});
    return;
  }
  const result = run();
  const profile = corpus[vector.profile];
  assert.equal(result.decision, vector.expected);
  if (vector.expected === 'BOUNDED') {
    assert.equal(result.reason, 'HISTORY_PREMISES_NOT_ADMITTED');
    assert.equal(Object.hasOwn(result, 'facts'), false);
    return;
  }
  assert.equal(result.stream.knowledgeThrough, profile.expectedKnowledgeThrough);
  assert.equal(result.facts.length, 1);
  assert.equal(result.facts[0].decision, 'ALLOW');
  if (vector.profile === 'mtc') {
    const policy = {profileId: result.stream.profileId, requirements: [{role: result.stream.role,
      subjectId: result.stream.subjectId, scope: result.stream.scope,
      sourceId: result.stream.sourceId, targetSha256: sha(mtcTarget)}]};
    assert.equal(assessHistory({stateAt: profile.stateAt, knownAt: profile.knownAt,
      policy, facts: result.facts}).decision, 'SATISFIED');
  }
});

test('retained responder bytes are captured once before publication evaluation', () => {
  const value = input(cases.cases[0]);
  const supplied = value.responderCertificates;
  const publicationPolicy = value.publicationPolicy;
  let reads = 0;
  Object.defineProperty(value, 'responderCertificates', {get() {
    reads++;
    if (reads > 1) throw Error('second responder list read');
    return supplied;
  }});
  Object.defineProperty(value, 'publicationPolicy', {get() {
    supplied[0].fill(0);
    return publicationPolicy;
  }});
  assert.equal(resolveStatusHistory(value).decision, 'HISTORY_FACTS_RESOLVED');
  assert.equal(reads, 1);
});

test('top-level issuance form is captured once for both mode and status verification', () => {
  for (const profile of ['ordinary', 'mtc']) {
    const value = input(cases.cases.find(row => row.id === `external-${profile}-good`));
    const standalone = value.mtcPolicy;
    const relative = value.relative;
    let standaloneReads = 0;
    let relativeReads = 0;
    Object.defineProperty(value, 'mtcPolicy', {get() {
      standaloneReads++;
      if (standaloneReads > 1) throw Error('second mtcPolicy read');
      return standalone;
    }});
    Object.defineProperty(value, 'relative', {get() {
      relativeReads++;
      if (relativeReads > 1) throw Error('second relative read');
      return relative;
    }});
    assert.equal(resolveStatusHistory(value).decision, 'HISTORY_FACTS_RESOLVED');
    assert.equal(standaloneReads, 1);
    assert.equal(relativeReads, 1);
  }
});

test('a valid retained responder list length is read once', () => {
  const value = input(cases.cases[0]);
  const supplied = value.responderCertificates;
  let lengthReads = 0;
  let elementReads = 0;
  value.responderCertificates = new Proxy(supplied, {get(target, property, receiver) {
    if (property === 'length') lengthReads++;
    if (property === '0') elementReads++;
    return Reflect.get(target, property, receiver);
  }});
  assert.equal(resolveStatusHistory(value).decision, 'HISTORY_FACTS_RESOLVED');
  assert.deepEqual({lengthReads, elementReads}, {lengthReads: 1, elementReads: 1});
});

test('retained responder certificate must expose a native Buffer byte extent', () => {
  const value = input(cases.cases[0]);
  value.responderCertificates = [Object.create(Buffer.prototype)];
  assert.throws(() => resolveStatusHistory(value), {code: 'HISTORY_INPUT'});
});
