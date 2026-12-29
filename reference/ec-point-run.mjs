// Runs one case of reference/ec-point.test.mjs in a child process of its own.
// The job is JSON on stdin: {row}, the id of a row of vectors/raw-ec-point.json, or {document: 'cades' | 'jades',
// certificateBase64, mtcPolicy}, a document of the CAdES or JAdES corpus with that signing certificate and policy. The result
// of the entry is written as JSON to stdout.
import {readFileSync} from 'node:fs';
import {DerError} from './der.mjs';
import {archiveTsaStatus} from './archive-tsa-status.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessRawStatus} from './raw-status.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url), 'utf8'));
const b64 = value => Buffer.from(value, 'base64');

const corpusRow = id => {
  const corpus = load('raw-ec-point.json');
  const {times, sourceId} = corpus;
  const c = corpus.rows.find(x => x.id === id);
  const d = key => b64(corpus.objects[key].derBase64), sha = key => corpus.objects[key].sha256;
  const timestampPolicy = {tsaSha256: sha('tsa'), issuerSha256: sha('issuer'), policyOid: corpus.policyOid, maxAccuracyMicros: 2000000};
  // Rollover signers pinned by hash, and certificates given beside the responder CRL.
  const signers = {...(c.crlSigner ? {crlSignerDer: d(c.crlSigner)} : {}), ...(c.ocspSigner ? {ocspSignerDer: d(c.ocspSigner)} : {})};
  const pins = {...(c.crlSigner ? {crlSignerSha256: sha(c.crlSigner)} : {}), ...(c.ocspSigner ? {ocspSignerSha256: sha(c.ocspSigner)} : {})};
  const common = {tsaDer: d('tsa'), issuerDer: d('issuer'), responseDer: d('response'), coveredDer: d('covered'), timestampPolicy,
    knownAt: times.known, ...signers, ...(c.classicalDeadlines ? {classicalDeadlines: c.classicalDeadlines} : {})};
  if (c.entry === 'retirement' && c.source === 'crl')
    return assessRawTsaRetirement({...common, crlDer: d(c.record),
      sourcePolicy: {issuerSha256: sha('issuer'), sourceId, scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP', ...pins},
      admittedReceipt: {recordSha256: sha(c.record), sourceId, observedAt: times.receipt}});
  if (c.entry === 'retirement')
    return assessRawTsaRetirement({...common, ocspDer: d(c.ocsp), responderCrlDer: d(c.crl),
      ...(c.keyCertificates ? {responderKeyCertificates: c.keyCertificates.map(d)} : {}),
      sourcePolicy: {issuerSha256: sha('issuer'), sourceId, scope: 'DIRECT_ISSUER_OCSP', responderCrlSha256: sha(c.crl),
        responderCrlDistributionPoint: corpus.responderCrlDistributionPoint, ...pins},
      admittedReceipt: {recordSha256: sha(c.ocsp), sourceId, observedAt: times.receipt}});
  if (c.entry === 'archive') {
    const micros = seconds => BigInt(seconds) * 1000000n;
    return archiveTsaStatus({stamps: [{tsa: 0, lowerMicros: micros(times.token - 1), upperMicros: micros(times.token + 1)}],
      admitted: [{tsaDer: d('tsa'), issuerDer: d('issuer'), policy: {...timestampPolicy, ...pins}, ...signers}],
      crls: (c.crls ?? [c.crl]).map(d), ocsps: [d(c.ocsp)]});
  }
  if (c.entry === 'status')
    return assessRawStatus({kind: c.kind, recordDer: d(c.record), targetDer: d(c.target), issuerDer: d('issuer'),
      ...(c.responder ? {responderDer: d(c.responder)} : {}), ...signers,
      stateAt: times.receipt, knownAt: times.known,
      policy: {issuerSha256: sha('issuer'), sourceId, crlDistributionPoint: corpus.statusCrlDistributionPoint,
        compromiseMode: 'use-invalidity-date', ...pins},
      admittedReceipt: {recordSha256: sha(c.record), observedAt: times.receipt, sourceId}});
  throw new Error(`unknown row ${id}`);
};

const signedDocument = ({document, certificateBase64, mtcPolicy}) => {
  const certificateDer = b64(certificateBase64);
  if (document === 'cades') {
    const corpus = load('raw-cades-mtc.json');
    return assessCadesMtcSignature({signedDataDer: b64(corpus.signedData['cades-basic'].base64),
      documentDer: b64(corpus.document.base64), certificateDer, mtcPolicy});
  }
  return assessJadesMtcSignature({jwsJson: load('raw-jades.json').jws['jades-b-b'].json, certificateDer, mtcPolicy});
};

const job = JSON.parse(readFileSync(0, 'utf8'));
// A refusal that the entry throws, such as a pinned signer refused at admission, is written as {thrown: code}.
let result;
try { result = job.row === undefined ? signedDocument(job) : corpusRow(job.row); }
catch (error) { if (!(error instanceof DerError)) throw error; result = {thrown: error.code}; }
process.stdout.write(JSON.stringify(result));
