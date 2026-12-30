import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {inflateRawSync} from 'node:zlib';
import {existsSync,readFileSync,readdirSync} from 'node:fs';
import {resolve,dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
const root=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const json=p=>JSON.parse(readFileSync(join(root,p),'utf8'));
const meta=json('draft.json');
assert.equal(meta.stable,false);
assert.match(meta.edition,/^draft-\d{2,3}$/);
const editionNumber=meta.edition.slice(6);
assert.equal(json('package.json').version,`0.1.0-draft.${Number(editionNumber)}`);
assert(readFileSync(join(root,'draft.md'),'utf8').startsWith(`# MTC Document Validation — draft ${editionNumber}\n`));
assert(readFileSync(join(root,'README.md'),'utf8').split('\n')[4].startsWith(`**Draft ${editionNumber}.** `));
assert.equal(meta.upstreamSubmitted,false);
assert.equal(json('package.json').private,true);
assert.equal(new Set(json('cases.json').cases.map(x=>x.id)).size,json('cases.json').cases.length);
const history = json('vectors/history.json');
const historyCases = json('cases.json').cases.filter(x=>x.component==='history');
assert.equal(history.format,'original-synthetic-authenticated-facts-v1');
assert.deepEqual(historyCases.map(x=>[x.id,x.expected]),
  history.cases.map(x=>[x.id,x.expected.decision]));
for(const v of history.cases){for(const id of v.factIds)assert(Object.hasOwn(history.facts,id),id);}
const rawStatus = json('vectors/raw-status-cases.json');
const rawStatusCases = json('cases.json').cases.filter(x=>x.component==='raw-status');
assert.equal(rawStatus.format,'original-der-status-observation-cases-v1');
assert.deepEqual(rawStatusCases.map(x=>[x.id,x.expected]),
  rawStatus.cases.map(x=>[x.id,x.expected]));
const rawDer = json('vectors/raw-status-der.json');
assert.equal(rawDer.format,'frozen-der-status-corpus-v1');
for(const [id,item] of Object.entries(rawDer.objects)){
  const bytes=Buffer.from(item.derBase64,'base64');
  assert.equal(bytes.length,item.bytes,id);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256,id);
}
for(const v of rawStatus.cases){
  for(const id of [v.record,v.target,v.issuer,v.responder,v.request,v.policyIssuer,v.receiptRecord])
    if(id!==undefined)assert(Object.hasOwn(rawDer.objects,id),`${v.id}: ${id}`);
}
const mtcStatus=json('vectors/raw-mtc-status-cases.json');
const mtcStatusDer=json('vectors/raw-mtc-status-der.json');
assert.equal(mtcStatus.format,'original-mtc07-status-cases-v1');
assert.equal(mtcStatusDer.format,'original-mtc07-status-der-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-status')
  .map(x=>[x.id,x.expected]),mtcStatus.cases.map(x=>[x.id,x.expected]));
for(const [id,item] of Object.entries(mtcStatusDer.objects)){
  const bytes=Buffer.from(item.derBase64,'base64');
  assert.equal(bytes.length,item.bytes,id);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256,id);
}
for(const v of mtcStatus.cases){
  for(const id of [v.record,v.target??mtcStatus.defaults.target,
      v.issuer??mtcStatus.defaults.issuer,v.responder,v.receiptRecord])
    if(id!==undefined)assert(Object.hasOwn(mtcStatusDer.objects,id),`${v.id}: ${id}`);
}
const timestampVectors=json('vectors/raw-timestamp-cases.json');
const timestampCases=json('cases.json').cases.filter(x=>x.component==='raw-timestamp');
assert.equal(timestampVectors.format,'original-der-timestamp-observation-cases-v1');
assert.deepEqual(timestampCases.map(x=>[x.id,x.expected]),
  timestampVectors.cases.map(x=>[x.id,x.expected]));
const timestampDer=json('vectors/raw-timestamp-der.json');
assert.equal(timestampDer.format,'frozen-rfc3161-der-corpus-v1');
for(const [id,item] of Object.entries(timestampDer.objects)){
  const bytes=Buffer.from(item.base64,'base64');
  assert.equal(bytes.length,item.bytes,id);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256,id);
}
for(const v of timestampVectors.cases){
  for(const id of [v.response,v.covered,v.tsa,v.issuer,v.policyTsa,v.policyIssuer])
    if(id!==undefined)assert(Object.hasOwn(timestampDer.objects,id),`${v.id}: ${id}`);
  if(v.request!==undefined&&v.request!==null)
    assert(Object.hasOwn(timestampDer.objects,v.request),`${v.id}: ${v.request}`);
}
const ersVectors=json('vectors/raw-ers-cases.json');
const ersCases=json('cases.json').cases.filter(x=>x.component==='raw-ers');
assert.equal(ersVectors.format,'original-rfc4998-one-object-cases-v1');
assert.deepEqual(ersCases.map(x=>[x.id,x.expected]),
  ersVectors.cases.map(x=>[x.id,x.expected]));
const ersDer=json('vectors/raw-ers-der.json');
assert.equal(ersDer.format,'frozen-rfc4998-original-der-corpus-v1');
for(const [id,item] of Object.entries(ersDer.objects)){
  const bytes=Buffer.from(item.base64,'base64');
  assert.equal(bytes.length,item.bytes,id);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256,id);
}
for(const v of ersVectors.cases){
  for(const id of [v.record,v.object??ersVectors.defaults.object,
      v.policyTsa??ersVectors.defaults.tsa,v.policyIssuer??ersVectors.defaults.issuer])
    assert(Object.hasOwn(ersDer.objects,id),`${v.id}: ${id}`);
  assert(Object.hasOwn(ersVectors.requestSets,v.requestSet),`${v.id}: requestSet`);
  for(const row of ersVectors.requestSets[v.requestSet])for(const id of row)
    if(id!==null)assert(Object.hasOwn(ersDer.objects,id),`${v.id}: ${id}`);
  if(v.signedControl)assert(Object.hasOwn(ersDer.objects,v.signedControl.preimage),
    `${v.id}: signed control`);
}
const exactTime=json('vectors/lifetime-microseconds.json');
assert.equal(exactTime.format,'original-rfc3161-ers-preservation-microseconds-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='lifetime-microseconds')
  .map(x=>[x.id,x.expected]),exactTime.cases.map(x=>[x.id,x.expected]));
for(const [id,source] of Object.entries(exactTime.sources)){
  const original=ersVectors.cases.find(x=>x.id===source.rawCase);
  assert(original&&original.expected==='BOUND_CLAIMS',id);
  assert.equal(ersDer.objects[original.record].sha256,source.recordSha256,id);
  assert.equal(source.records.length,original.observationCount,id);
}
for(const vector of exactTime.cases)
  assert(Object.hasOwn(exactTime.sources,vector.source)||
    vector.source==='fractionalTimestamp',vector.id);
const fractional=timestampVectors.cases.find(x=>
  x.id===exactTime.fractionalTimestamp.rawCase);
assert(fractional&&fractional.expected==='SIGNED_CLAIM');
assert.equal(timestampDer.objects[fractional.response].sha256,
  exactTime.fractionalTimestamp.responseSha256);
const rawAuthority=json('vectors/raw-authority-cases.json');
const authorityBytes=json('vectors/raw-authority-bytes.json');
assert.equal(rawAuthority.format,'original-signed-authority-history-cases-v1');
assert.equal(authorityBytes.format,'frozen-original-ed25519-authority-claims-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-authority-history')
  .map(x=>[x.id,x.expected]),rawAuthority.cases.map(x=>[x.id,x.error??x.expected]));
for(const [id,item] of Object.entries(authorityBytes.objects)){
  const raw=Buffer.from(item.rawBase64,'base64');
  const sig=Buffer.from(item.signatureBase64,'base64');
  assert.equal(raw.length,item.rawBytes,id);
  assert.equal(createHash('sha256').update(raw).digest('hex'),item.rawSha256,id);
  assert.equal(createHash('sha256').update(sig).digest('hex'),item.signatureSha256,id);
}
for(const v of rawAuthority.cases)for(const id of v.records)
  assert(Object.hasOwn(authorityBytes.objects,id),`${v.id}: ${id}`);
const witness=json('vectors/raw-publication-witness.json');
const witnessCases=json('vectors/raw-publication-witness-cases.json');
assert.equal(witness.format,'frozen-original-publication-witness-v1');
assert.equal(witnessCases.format,'original-publication-witness-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-publication-witness')
  .map(x=>[x.id,x.expected]),witnessCases.cases.map(x=>[x.id,x.expected]));
for(const entry of witness.entries){
  const original=authorityBytes.objects[entry.id];
  assert(original,entry.id);
  const bytes=Buffer.from(entry.base64,'base64');
  assert.equal(bytes.toString('base64'),entry.base64,entry.id);
  assert.equal(bytes.length,entry.bytes,entry.id);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),entry.sha256,entry.id);
  assert(bytes.equals(Buffer.concat([Buffer.from(original.rawBase64,'base64'),
    Buffer.from(original.signatureBase64,'base64')])),entry.id);
}
for(const [kind,records] of [['heads',witness.heads],
    ['observations',witness.observations]])
  for(const [name,item] of Object.entries(records)){
    const raw=Buffer.from(item.rawBase64,'base64');
    const signature=Buffer.from(item.signatureBase64,'base64');
    assert.equal(raw.length,item.rawBytes,`${kind}: ${name}`);
    assert.equal(createHash('sha256').update(raw).digest('hex'),item.rawSha256,
      `${kind}: ${name}`);
    assert.equal(createHash('sha256').update(signature).digest('hex'),
      item.signatureSha256,`${kind}: ${name}`);
  }
const retirement=json('vectors/raw-retirement-closure.json');
const retirementCases=json('vectors/raw-retirement-closure-cases.json');
assert.equal(retirement.format,'frozen-original-retirement-closure-v1');
assert.equal(retirementCases.format,'original-retirement-closure-cases-v1');
assert.deepEqual(retirement.policy.publicationAnchor,witness.anchor);
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-retirement-closure')
  .map(x=>[x.id,x.expected]),retirementCases.cases.map(x=>[x.id,x.expected]));
const retirementObjectSources={
  document:ersDer.objects.document.sha256,
  'mtc-certificate':json('vectors/raw-mtc-der.json').objects['standalone-one'].sha256,
  'historical-status':rawDer.objects['good-ca'].sha256,
  'preservation-evidence':ersDer.objects['ers-initial'].sha256
};
for(const [id,item] of Object.entries(retirement.objects)){
  const raw=Buffer.from(item.base64,'base64');
  assert.equal(raw.toString('base64'),item.base64,id);
  assert.equal(raw.length,item.bytes,id);
  assert.equal(createHash('sha256').update(raw).digest('hex'),item.sha256,id);
  if(retirementObjectSources[id])assert.equal(item.sha256,retirementObjectSources[id],id);
}
const authorityPair=Buffer.concat(['samecut-1','samecut-2'].flatMap(id=>[
  Buffer.from(authorityBytes.objects[id].rawBase64,'base64'),
  Buffer.from(authorityBytes.objects[id].signatureBase64,'base64')]));
assert.equal(createHash('sha256').update(authorityPair).digest('hex'),
  retirement.objects['authority-history'].sha256);
const checkSigned=(item,id)=>{
  const raw=Buffer.from(item.rawBase64,'base64');
  const signature=Buffer.from(item.signatureBase64,'base64');
  assert.equal(raw.length,item.rawBytes,id);
  assert.equal(createHash('sha256').update(raw).digest('hex'),item.rawSha256,id);
  assert.equal(createHash('sha256').update(signature).digest('hex'),
    item.signatureSha256,id);
};
for(const [name,bundle] of Object.entries(retirement.bundles)){
  checkSigned(bundle.manifest,`${name}: manifest`);
  for(const [id,item] of Object.entries(bundle.receipts))
    checkSigned(item,`${name}: ${id}`);
}
for(const [id,item] of Object.entries(retirement.controls))
  checkSigned(item,`control: ${id}`);
const coherent=json('vectors/coherent-document-evidence.json');
assert.equal(coherent.format,'original-coherent-document-evidence-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='coherent-document-evidence')
  .map(x=>[x.id,x.expected]),coherent.cases.map(x=>[x.id,x.expected]));
const coherentRenewal=json('vectors/coherent-ers-renewal.json');
assert.equal(coherentRenewal.format,'original-coherent-document-ers-renewal-v1');
assert.equal(coherentRenewal.sourceCorpus,'vectors/coherent-document-evidence.json');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='coherent-ers-renewal')
  .map(x=>[x.id,x.expected]),coherentRenewal.cases.map(x=>[x.id,x.expected]));
assert.equal(coherentRenewal.source.documentSha256,
  coherent.original_core.objects.document.sha256);
assert.equal(coherentRenewal.source.initialEvidenceSha256,
  coherent.ers.objects.document.evidence.sha256);
assert.equal(coherentRenewal.source.initialTokenSha256,
  coherent.ers.objects.document.token.sha256);
const tsaRetirement=json('vectors/raw-tsa-retirement.json');
assert.equal(tsaRetirement.format,'original-rfc3161-tsa-retirement-crl-v1');
assert.equal(tsaRetirement.sourceCorpus,'vectors/coherent-document-evidence.json');
assert.equal(tsaRetirement.renewalCorpus,'vectors/coherent-ers-renewal.json');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-tsa-retirement')
  .map(x=>[x.id,x.expected]),tsaRetirement.cases.map(x=>[x.id,x.expected]));
for(const [id,item] of Object.entries(tsaRetirement.crls)){
  const bytes=Buffer.from(item.derBase64,'base64');
  assert.equal(bytes.length,item.bytes,id);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256,id);
}
for(const vector of tsaRetirement.cases)
  assert(Object.hasOwn(tsaRetirement.crls,vector.crl),vector.id);
const coherentCore=coherent.original_core;
const coherentRetirement=coherent.retirement;
assert.equal(coherentCore.objects.document.sha256,
  coherent.authority.documentSha256);
assert.equal(coherentCore.objects.document.sha256,
  coherentRetirement.originals.document.sha256);
assert.equal(coherentCore.objects.signature.sha256,
  coherent.timestamp.coveredSignatureSha256);
assert.equal(coherentCore.objects.signature.sha256,
  coherentRetirement.originals['document-signature'].sha256);
assert.equal(coherent.ers.objects.document.evidence.sha256,
  coherentRetirement.originals['preservation-document'].sha256);
assert.equal(coherent.ers.objects.signature.evidence.sha256,
  coherentRetirement.originals['preservation-signature'].sha256);
const coherentAuthorityBytes=Buffer.concat(['issuer-allow','issuer-seal',
  'action-allow','action-seal'].flatMap(id=>[
    Buffer.from(coherent.authority.objects[id].rawBase64,'base64'),
    Buffer.from(coherent.authority.objects[id].signatureBase64,'base64')]));
assert.equal(createHash('sha256').update(coherentAuthorityBytes).digest('hex'),
  coherentRetirement.originals['authority-history'].sha256);
assert.equal(coherentRetirement.result.itemCount,23);
assert.equal(coherentRetirement.publication.entryIds.length,4);
assert(!coherentRetirement.publication.entryIds.includes('action-deny'));
const transfer=json('vectors/raw-transfer-claims.json');
assert.equal(transfer.format,'original-signed-transfer-claims-v1');
assert.equal(transfer.sourceCorpus,'vectors/coherent-document-evidence.json');
const transferExpected=vector=>{
  if(vector.expectedError)return vector.expectedError;
  const axes=[vector.expectedResponsibility,vector.expectedBytes];
  return axes.includes('REJECTED')?'REJECTED':
    axes.includes('INDETERMINATE')?'INDETERMINATE':'BOUND_CLAIMS';
};
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-transfer-claims')
  .map(x=>[x.id,x.expected]),transfer.cases.map(x=>[x.id,transferExpected(x)]));
const selectedSet=Buffer.from(transfer.requiredSetRawBase64,'base64');
assert.equal(selectedSet.length,transfer.requiredSetRawBytes);
assert.equal(createHash('sha256').update(selectedSet).digest('hex'),
  transfer.requiredSetSha256);
assert.deepEqual(JSON.parse(selectedSet.toString('utf8')),transfer.requiredSet);
assert.equal(transfer.requiredSet.items.length,23);
assert.deepEqual(transfer.requiredSet.items,JSON.parse(Buffer.from(
  coherentRetirement.manifest.rawBase64,'base64').toString('utf8')).items);
assert(transfer.requiredSet.selectedAt<coherentRetirement.policy.retiredAt);
assert(coherentRetirement.policy.retiredAt<JSON.parse(Buffer.from(
  coherentRetirement.manifest.rawBase64,'base64').toString('utf8')).declaredAt);
const transferEvolution=json('vectors/raw-transfer-set-evolution.json');
assert.equal(transferEvolution.format,'original-signed-transfer-set-evolution-v1');
assert.equal(transferEvolution.sourceCorpus,
  'vectors/coherent-document-evidence.json');
assert.deepEqual(json('cases.json').cases.filter(x=>
  x.component==='raw-transfer-set-evolution').map(x=>[x.id,x.expected]),
  [...transferEvolution.cases.map(x=>[x.id,transferExpected(x)]),
    ...transferEvolution.setControls.map(x=>[x.id,x.expected]),
    ...transferEvolution.inputControls.map(x=>[x.id,x.expected]),
    ...transferEvolution.fixedSetDigestControls.cases.map(x=>
      [x.id,x.expectedError??x.expected])]);
for(const item of [transferEvolution.oldSet,transferEvolution.newSet,
    transferEvolution.manifestOriginal]){
  const raw=Buffer.from(item.base64,'base64');
  assert.equal(raw.length,item.bytes);
  assert.equal(createHash('sha256').update(raw).digest('hex'),item.sha256);
}
assert.equal(transferEvolution.oldSet.base64,transfer.requiredSetRawBase64);
const successor=JSON.parse(Buffer.from(transferEvolution.newSet.base64,
  'base64').toString('utf8'));
assert.equal(successor.items.length,24);
assert.equal(successor.previousSetSha256,transferEvolution.oldSet.sha256);
for(const row of transferEvolution.setControls){
  const raw=Buffer.from(row.rawBase64,'base64');
  assert.equal(raw.length,row.rawBytes,row.id);
  assert.equal(createHash('sha256').update(raw).digest('hex'),
    row.independentlyAdmittedSha256,row.id);
}
for(const row of Object.values(transferEvolution.signedRecords))
  for(const part of ['raw','signature','predecessorSignature',
      'successorSignature'])if(row[part]){
    const raw=Buffer.from(row[part].base64,'base64');
    assert.equal(raw.length,row[part].bytes);
    assert.equal(createHash('sha256').update(raw).digest('hex'),
      row[part].sha256);
  }
const fixedDigest=transferEvolution.fixedSetDigestControls;
assert.equal(fixedDigest.sourceCorpus,transferEvolution.sourceCorpus);
const fixedRaw=Buffer.from(fixedDigest.requiredSetRaw.base64,'base64');
assert.equal(fixedRaw.length,fixedDigest.requiredSetRaw.bytes);
assert.equal(createHash('sha256').update(fixedRaw).digest('hex'),
  fixedDigest.policy.requiredSetSha256);
for(const item of [...Object.values(fixedDigest.originals),
    ...Object.values(fixedDigest.signedRecords).flatMap(row=>
      Object.values(row))]){
  const raw=Buffer.from(item.base64,'base64');
  assert.equal(raw.length,item.bytes);
  assert.equal(createHash('sha256').update(raw).digest('hex'),item.sha256);
}
const resolution=json('vectors/raw-history-resolution.json');
const resolutionCases=json('vectors/raw-history-resolution-cases.json');
assert.equal(resolution.format,'original-history-resolution-corpus-v1');
assert.equal(resolutionCases.format,'original-history-resolution-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-history-resolution')
  .map(x=>[x.id,x.expected]),resolutionCases.cases.map(x=>[x.id,x.expected]));
for(const [id,item] of Object.entries(resolution.records)){
  const bytes=Buffer.from(item.base64,'base64');
  assert.equal(bytes.length,item.bytes,id);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256,id);
}
for(const [name,item] of Object.entries(resolution.heads))
  for(const id of item.entryIds)assert(Object.hasOwn(resolution.records,id),`${name}: ${id}`);
for(const vector of resolutionCases.cases)
  for(const name of [vector.head,...(vector.laterHeads??[])])
    if(name!==undefined)assert(name==='future'||Object.hasOwn(resolution.heads,name),`${vector.id}: ${name}`);
const logClock=json('vectors/raw-log-clock.json');
assert.equal(logClock.format,'original-log-clock-corpus-v1');
assert.deepEqual(logClock.futureHead.entryIds,resolution.heads.base.entryIds);
for(const [id,item] of Object.entries(logClock.timestamps)){
  for(const field of ['response','request'])
    assert.equal(createHash('sha256').update(Buffer.from(item[`${field}Base64`],'base64')).digest('hex'),
      item[`${field}Sha256`],`${id}: ${field}`);
}
for(const vector of resolutionCases.cases)
  if(vector.headTimestamp)assert(Object.hasOwn(logClock.timestamps,vector.headTimestamp),vector.id);
const statusResolution=json('vectors/raw-status-resolution.json');
const statusResolutionCases=json('vectors/raw-status-resolution-cases.json');
assert.equal(statusResolution.format,'original-status-resolution-corpus-v1');
assert.equal(statusResolutionCases.format,'original-status-resolution-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-status-resolution')
  .map(x=>[x.id,x.expected]),statusResolutionCases.cases.map(x=>[x.id,x.expected]));
for(const [id,item] of Object.entries(statusResolution.records)){
  const bytes=item.origin==='created'?Buffer.from(item.derBase64,'base64'):
    Buffer.from(json(`vectors/${item.origin}`).objects[item.object??id].derBase64,'base64');
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256,id);
}
for(const [name,item] of Object.entries(statusResolution.heads))
  for(const id of item.entryIds)assert(Object.hasOwn(statusResolution.records,id),`${name}: ${id}`);
const externalResponder=json('vectors/raw-external-responder-history.json');
const externalResponderCases=json('vectors/raw-external-responder-history-cases.json');
assert.equal(externalResponder.format,'original-external-responder-history-v1');
assert.equal(externalResponderCases.format,'original-external-responder-history-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-external-responder-history')
  .map(x=>[x.id,x.expected]),externalResponderCases.cases.map(x=>[x.id,x.expected]));
const externalMtcSource=json(`vectors/${externalResponder.mtc.baseCorpus}`);
const externalMtcRecord=Buffer.from(externalMtcSource.records[externalResponder.mtc.recordId].base64,'base64');
assert.equal(createHash('sha256').update(externalMtcRecord).digest('hex'),externalResponder.mtc.recordSha256);
const externalOrdinarySource=json(`vectors/${externalResponder.ordinary.baseCorpus}`);
const externalOrdinaryRecord=Buffer.from(externalResponder.ordinary.record.base64,'base64');
assert.equal(externalOrdinaryRecord.length,externalResponder.ordinary.record.bytes);
assert.equal(createHash('sha256').update(externalOrdinaryRecord).digest('hex'),externalResponder.ordinary.record.sha256);
assert.equal(createHash('sha256').update(Buffer.from(externalOrdinarySource.objects[externalResponder.ordinary.sourceRecordId].derBase64,'base64')).digest('hex'),
  externalResponder.ordinary.sourceRecordSha256);
for(const profile of [externalResponder.mtc,externalResponder.ordinary]){
  assert.equal(profile.resolutionHead.anchor.treeSize,0);
  for(const name of ['head','monitor']){
    const item=profile.resolutionHead[name];
    assert.equal(createHash('sha256').update(Buffer.from(item.rawBase64,'base64')).digest('hex'),item.rawSha256);
    assert.equal(createHash('sha256').update(Buffer.from(item.signatureBase64,'base64')).digest('hex'),item.signatureSha256);
  }
}
for(const vector of statusResolutionCases.cases)
  for(const name of [vector.head,...(vector.laterHeads??[])])
    if(name!==undefined)assert(Object.hasOwn(statusResolution.heads,name),`${vector.id}: ${name}`);
const custodyResolution=json('vectors/raw-custody-resolution.json');
const custodyResolutionCases=json('vectors/raw-custody-resolution-cases.json');
assert.equal(custodyResolution.format,'original-custody-resolution-corpus-v1');
assert.equal(custodyResolutionCases.format,'original-custody-resolution-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-custody-resolution')
  .map(x=>[x.id,x.expected]),custodyResolutionCases.cases.map(x=>[x.id,x.expected]));
for(const [id,item] of Object.entries(custodyResolution.records)){
  const o=json(`vectors/${item.origin}`).originals[id];
  const bytes=Buffer.concat([o.rawBase64,o.predecessorSignatureBase64??o.signatureBase64,
    ...(o.successorSignatureBase64?[o.successorSignatureBase64]:[])].map(x=>Buffer.from(x,'base64')));
  assert.equal(bytes.length,item.bytes,id);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256,id);
}
for(const [name,item] of Object.entries(custodyResolution.heads))
  for(const id of item.entryIds)assert(Object.hasOwn(custodyResolution.records,id),`${name}: ${id}`);
for(const vector of custodyResolutionCases.cases)
  for(const name of [vector.head,...(vector.laterHeads??[])])
    if(name!==undefined)assert(Object.hasOwn(custodyResolution.heads,name),`${vector.id}: ${name}`);
const cades=json('vectors/raw-cades-mtc.json');
const cadesCases=json('vectors/raw-cades-mtc-cases.json');
assert.equal(cades.format,'original-cades-mtc-signer-corpus-v1');
assert.equal(cadesCases.format,'original-cades-mtc-signer-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-cades-mtc')
  .map(x=>[x.id,x.expected]),cadesCases.cases.map(x=>[x.id,x.expected]));
for(const group of [cades.signedData,cades.certificates,{document:cades.document}])
  for(const [id,item] of Object.entries(group)){
    const bytes=Buffer.from(item.base64,'base64');
    assert.equal(bytes.length,item.bytes,id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256,id);
  }
for(const vector of cadesCases.cases)assert(Object.hasOwn(cades.signedData,vector.signedData),vector.id);
const cadesLt=json('vectors/raw-cades-lt.json');
const cadesLtCases=json('vectors/raw-cades-lt-cases.json');
assert.equal(cadesLt.format,'original-cades-lt-corpus-v1');
assert.equal(cadesLtCases.format,'original-cades-lt-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-cades-lt')
  .map(x=>[x.id,x.expected]),cadesLtCases.cases.map(x=>[x.id,x.expected]));
for(const group of [cadesLt.signedData,cadesLt.certificates,cadesLt.records,{document:cadesLt.document}])
  for(const [id,item] of Object.entries(group)){
    const bytes=Buffer.from(item.base64,'base64');
    assert.equal(bytes.length,item.bytes,id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256,id);
  }
for(const vector of cadesLtCases.cases){
  assert(Object.hasOwn(cadesLt.signedData,vector.signedData),vector.id);
  if(vector.issuerSha256!==undefined)assert(Object.hasOwn(cadesLt.certificates,vector.issuerSha256),vector.id);
}
const cadesLta=json('vectors/raw-cades-lta.json');
const cadesLtaCases=json('vectors/raw-cades-lta-cases.json');
assert.equal(cadesLta.format,'original-cades-lta-corpus-v1');
assert.equal(cadesLtaCases.format,'original-cades-lta-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-cades-lta')
  .map(x=>[x.id,x.expected]),cadesLtaCases.cases.map(x=>[x.id,x.expected]));
assert(Object.hasOwn(cadesLt.signedData,cadesLta.baseSignedData.id));
for(const [id,item] of Object.entries(cadesLta.signedData)){
  const bytes=Buffer.from(item.base64,'base64');
  assert.equal(bytes.length,item.bytes,id);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256,id);
}
for(const vector of cadesLtaCases.cases)
  assert(vector.ltSignedData?Object.hasOwn(cadesLt.signedData,vector.ltSignedData)
    :Object.hasOwn(cadesLta.signedData,vector.signedData),vector.id);
const cadesErs=json('vectors/raw-cades-ers.json');
const cadesErsCases=json('vectors/raw-cades-ers-cases.json');
assert.equal(cadesErs.format,'original-cades-ers-corpus-v1');
assert.equal(cadesErsCases.format,'original-cades-ers-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-cades-ers')
  .map(x=>[x.id,x.expected]),cadesErsCases.cases.map(x=>[x.id,x.expected]));
assert(Object.hasOwn(cadesLt.signedData,cadesErs.bases.lt.id));
assert(Object.hasOwn(cadesLta.signedData,cadesErs.bases.lta.id));
for(const [id,item] of Object.entries(cadesErs.signedData)){
  const bytes=Buffer.from(item.base64,'base64');
  assert.equal(bytes.length,item.bytes,id);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256,id);
}
for(const vector of cadesErsCases.cases)
  assert(vector.ltSignedData?Object.hasOwn(cadesLt.signedData,vector.ltSignedData)
    :Object.hasOwn(cadesErs.signedData,vector.signedData),vector.id);
const pades=json('vectors/raw-pades.json');
const padesCases=json('vectors/raw-pades-cases.json');
assert.equal(pades.format,'original-pades-corpus-v1');
assert.equal(padesCases.format,'original-pades-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-pades')
  .map(x=>[x.id,x.expected]),padesCases.cases.map(x=>[x.id,x.expected]));
for(const group of [pades.pdf,pades.certificates])
  for(const [id,item] of Object.entries(group)){
    const bytes=Buffer.from(item.base64,'base64');
    assert.equal(bytes.length,item.bytes,id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256,id);
  }
for(const vector of padesCases.cases)assert(Object.hasOwn(pades.pdf,vector.pdf),vector.id);
const jades=json('vectors/raw-jades.json');
const jadesCases=json('vectors/raw-jades-cases.json');
assert.equal(jades.format,'original-jades-corpus-v1');
assert.equal(jadesCases.format,'original-jades-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-jades')
  .map(x=>[x.id,x.expected]),jadesCases.cases.map(x=>[x.id,x.expected]));
for(const [id,item] of Object.entries(jades.jws)){
  assert.equal(Buffer.byteLength(item.json),item.bytes,id);
  assert.equal(createHash('sha256').update(item.json,'utf8').digest('hex'),item.sha256,id);
}
for(const vector of jadesCases.cases)assert(Object.hasOwn(jades.jws,vector.jws),vector.id);
const custodyLater=json('vectors/raw-custody-successor-later.json');
const custodyLaterCases=json('vectors/raw-custody-successor-later-cases.json');
assert.equal(custodyLater.format,'original-custody-successor-later-corpus-v1');
assert.equal(custodyLaterCases.format,'original-custody-successor-later-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-custody-successor-later')
  .map(x=>[x.id,x.expected]),custodyLaterCases.cases.map(x=>[x.id,x.expected]));
for(const [id,item] of Object.entries(custodyLater.signedRecords))
  for(const part of Object.values(item)){
    const bytes=Buffer.from(part.base64,'base64');
    assert.equal(bytes.length,part.bytes,id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'),part.sha256,id);
  }
for(const [id,spki] of Object.entries(custodyLater.policyKeys))
  assert.equal(createHash('sha256').update(Buffer.from(spki,'base64')).digest('hex'),custodyLater.publicKeySha256[id],id);
for(const [name,head] of Object.entries(custodyLater.heads))
  for(const id of head.entryIds)assert(Object.hasOwn(custodyLater.signedRecords,id),name+': '+id);
for(const vector of custodyLaterCases.cases)
  for(const name of [vector.head??custodyLaterCases.defaults.head,...vector.laterHeads??[]])
    assert(Object.hasOwn(custodyLater.heads,name),vector.id);
const custodySuccessor=json('vectors/raw-custody-successor-resolution.json');
const custodySuccessorCases=json('vectors/raw-custody-successor-resolution-cases.json');
assert.equal(custodySuccessor.format,'original-custody-successor-resolution-corpus-v1');
assert.equal(custodySuccessorCases.format,'original-custody-successor-resolution-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-custody-successor-resolution')
  .map(x=>[x.id,x.expected]),custodySuccessorCases.cases.map(x=>[x.id,x.expected]));
for(const [id,item] of Object.entries(custodySuccessor.records)){
  const o=json(`vectors/${item.origin}`).signedRecords[id];
  const bytes=Buffer.concat([o.raw,o.predecessorSignature??o.signature,
    ...(o.successorSignature?[o.successorSignature]:[])].map(x=>Buffer.from(x.base64,'base64')));
  assert.equal(bytes.length,item.bytes,id);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256,id);
}
for(const vector of custodySuccessorCases.cases)
  for(const name of [vector.head,...(vector.laterHeads??[])])
    if(name!==undefined)assert(Object.hasOwn(custodySuccessor.heads,name),`${vector.id}: ${name}`);
const mtcVectors=json('vectors/raw-mtc-cases.json');
const mtcDer=json('vectors/raw-mtc-der.json');
assert.equal(mtcVectors.format,'original-mtc07-issuance-cases-v1');
assert.equal(mtcDer.format,'frozen-original-mtc07-der-corpus-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-issuance')
  .map(x=>[x.id,x.expected]),mtcVectors.cases.map(x=>[x.id,x.expected]));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-log-id')
  .map(x=>[x.id,x.expected]),mtcVectors.logIdCases.map(x=>[x.id,x.expected]));
for(const v of mtcVectors.logIdCases){
  assert(/^(?:[a-f0-9]{2})+$/.test(v.caIdHex),v.id);
  if(v.expected==='ADMITTED')
    assert.equal(Buffer.from(v.expectedBinaryHex,'hex').length,32,v.id);
}
for(const [id,item] of Object.entries(mtcDer.objects)){
  const bytes=Buffer.from(item.base64,'base64');
  assert.equal(bytes.length,item.bytes,id);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256,id);
}
for(const v of mtcVectors.cases){
  assert(Object.hasOwn(mtcDer.objects,v.certificate),`${v.id}: certificate`);
  assert(Object.hasOwn(mtcDer.policies,v.policy),`${v.id}: policy`);
}
const mtcMlDsa=json('vectors/raw-mtc-mldsa.json');
const mtcMlDsaCases=json('vectors/raw-mtc-mldsa-cases.json');
assert.equal(mtcMlDsa.format,'original-mtc08-mldsa44-corpus-v1');
assert.equal(mtcMlDsaCases.format,'original-mtc08-mldsa44-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-mldsa')
  .map(x=>[x.id,x.expected]),mtcMlDsaCases.cases.map(x=>[x.id,x.expected]));
for(const [id,item] of Object.entries(mtcMlDsa.objects)){
  const bytes=Buffer.from(item.base64,'base64');
  assert.equal(bytes.length,item.bytes,id);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256,id);
}
for(const v of mtcMlDsaCases.cases){
  assert(Object.hasOwn(mtcMlDsa.objects,v.certificate),v.id+': certificate');
  assert(Object.hasOwn(mtcMlDsa.policies,v.policy),v.id+': policy');
}
const relativeMlDsa=json('vectors/raw-mtc-relative-mldsa.json');
const relativeMlDsaCases=json('vectors/raw-mtc-relative-mldsa-cases.json');
assert.equal(relativeMlDsa.format,'original-mtc08-relative-mldsa44-corpus-v1');
assert.equal(relativeMlDsaCases.format,'original-mtc08-relative-mldsa44-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-relative-mldsa')
  .map(x=>[x.id,x.expected]),relativeMlDsaCases.cases.map(x=>[x.id,x.expected]));
for(const item of [relativeMlDsa.certificate,relativeMlDsa.publication,...Object.values(relativeMlDsa.checkpoints).flatMap(x=>[x.message,x.signature])]){
  const bytes=Buffer.from(item.base64,'base64');
  assert.equal(bytes.length,item.bytes);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256);
}
for(const v of relativeMlDsaCases.cases){
  assert(Object.hasOwn(relativeMlDsa.policies,v.policy),v.id+': policy');
  for(const name of v.checkpointKeys)assert(Object.hasOwn(relativeMlDsa.checkpoints,name),v.id+': '+name);
}
const mlDsa87=json('vectors/raw-mtc-mldsa87.json');
const mlDsa87Cases=json('vectors/raw-mtc-mldsa87-cases.json');
assert.equal(mlDsa87.format,'original-mtc08-mldsa87-corpus-v1');
assert.equal(mlDsa87Cases.format,'original-mtc08-mldsa87-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-mldsa87')
  .map(x=>[x.id,x.expected]),mlDsa87Cases.cases.map(x=>[x.id,x.expected]));
for(const item of [...Object.values(mlDsa87.objects),mlDsa87.relative.certificate,mlDsa87.relative.publication,...Object.values(mlDsa87.relative.checkpoints).flatMap(x=>[x.message,x.signature])]){
  const bytes=Buffer.from(item.base64,'base64');
  assert.equal(bytes.length,item.bytes);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256);
}
for(const v of mlDsa87Cases.cases){
  if(v.relative)for(const name of v.checkpointKeys)assert(Object.hasOwn(mlDsa87.relative.checkpoints,name),v.id+': '+name);
  else{assert(Object.hasOwn(mlDsa87.objects,v.certificate),v.id+': certificate');assert(Object.hasOwn(mlDsa87.policies,v.policy),v.id+': policy');}
}
const laterMlDsa=json('vectors/raw-mtc-later-checkpoint-mldsa.json');
const laterMlDsaCases=json('vectors/raw-mtc-later-checkpoint-mldsa-cases.json');
assert.equal(laterMlDsa.format,'original-mtc08-later-checkpoint-mldsa-corpus-v1');
assert.equal(laterMlDsaCases.format,'original-mtc08-later-checkpoint-mldsa-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-later-checkpoint-mldsa')
  .map(x=>[x.id,x.expected]),laterMlDsaCases.cases.map(x=>[x.id,x.expected]));
for(const item of [laterMlDsa.certificate,laterMlDsa.publication,laterMlDsa.activeSet.publication,...laterMlDsa.logEntries,...Object.values(laterMlDsa.checkpoints).flatMap(x=>[x.message,x.signature])]){
  const bytes=Buffer.from(item.base64,'base64');
  assert.equal(bytes.length,item.bytes);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256);
}
for(const v of laterMlDsaCases.cases)for(const s of v.signatures)assert(Object.hasOwn(laterMlDsa.checkpoints,s.key),v.id+': '+s.key);
const statusMlDsa=json('vectors/raw-mtc-status-mldsa.json');
const statusMlDsaCases=json('vectors/raw-mtc-status-mldsa-cases.json');
assert.equal(statusMlDsa.format,'original-mtc08-status-mldsa-der-v1');
assert.equal(statusMlDsaCases.format,'original-mtc08-status-mldsa-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-status-mldsa')
  .map(x=>[x.id,x.expected]),statusMlDsaCases.cases.map(x=>[x.id,x.reason??x.expected]));
for(const [id,item] of Object.entries(statusMlDsa.objects)){
  const bytes=Buffer.from(item.derBase64,'base64');
  assert.equal(bytes.length,item.bytes,id);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256,id);
}
for(const v of statusMlDsaCases.cases)for(const name of [v.record,v.issuer??statusMlDsaCases.defaults.issuer,v.target??statusMlDsaCases.defaults.target])
  assert(Object.hasOwn(statusMlDsa.objects,name),v.id+': '+name);
const essSha512=json('vectors/raw-ess-sha512.json');
const essSha512Cases=json('vectors/raw-ess-sha512-cases.json');
assert.equal(essSha512.format,'original-ess-sha512-corpus-v1');
assert.equal(essSha512Cases.format,'original-ess-sha512-cases-v1');
for(const [component,list] of [['raw-ess-sha512',essSha512Cases.cases],['raw-ess-sha512-pades',essSha512Cases.padesCases],
  ['raw-ess-sha512-timestamp',essSha512Cases.timestampCases]])
  assert.deepEqual(json('cases.json').cases.filter(x=>x.component===component).map(x=>[x.id,x.expected]),list.map(x=>[x.id,x.expected]));
for(const item of [essSha512.document,essSha512.covered,essSha512.tsa,essSha512.tsaIssuer,...Object.values(essSha512.certificates),
  ...Object.values(essSha512.signedData),...Object.values(essSha512.pdfs),...Object.values(essSha512.tokens)]){
  const bytes=Buffer.from(item.base64,'base64');
  assert.equal(bytes.length,item.bytes);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256);
}
for(const v of essSha512Cases.cases)assert(Object.hasOwn(essSha512.signedData,v.signedData),v.id);
for(const v of essSha512Cases.padesCases)assert(Object.hasOwn(essSha512.pdfs,v.pdf),v.id);
for(const v of essSha512Cases.timestampCases)assert(Object.hasOwn(essSha512.tokens,v.token),v.id);
for(const name of ['sha384']){
  const c=json(`vectors/raw-ess-${name}.json`),k=json(`vectors/raw-ess-${name}-cases.json`);
  assert.equal(c.format,`original-ess-${name}-corpus-v1`);
  assert.equal(k.format,`original-ess-${name}-cases-v1`);
  for(const [component,list] of [[`raw-ess-${name}`,k.cases],[`raw-ess-${name}-pades`,k.padesCases],[`raw-ess-${name}-timestamp`,k.timestampCases]])
    assert.deepEqual(json('cases.json').cases.filter(x=>x.component===component).map(x=>[x.id,x.expected]),list.map(x=>[x.id,x.expected]));
  for(const item of [c.document,c.covered,c.tsa,c.tsaIssuer,...Object.values(c.certificates),...Object.values(c.signedData),
    ...Object.values(c.pdfs),...Object.values(c.tokens)]){
    const bytes=Buffer.from(item.base64,'base64');
    assert.equal(bytes.length,item.bytes);
    assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256);
  }
  for(const v of k.cases)assert(Object.hasOwn(c.signedData,v.signedData),v.id);
  for(const v of k.padesCases)assert(Object.hasOwn(c.pdfs,v.pdf),v.id);
  for(const v of k.timestampCases)assert(Object.hasOwn(c.tokens,v.token),v.id);
}
const jadesX5to=json('vectors/raw-jades-x5to.json');
const jadesX5toCases=json('vectors/raw-jades-x5to-cases.json');
assert.equal(jadesX5to.format,'original-jades-x5to-corpus-v1');
assert.equal(jadesX5toCases.format,'original-jades-x5to-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-jades-x5to').map(x=>[x.id,x.expected]),
  jadesX5toCases.cases.map(x=>[x.id,x.expected]));
for(const item of [jadesX5to.document,...Object.values(jadesX5to.certificates)]){
  const bytes=Buffer.from(item.base64,'base64');
  assert.equal(bytes.length,item.bytes);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256);
}
for(const item of Object.values(jadesX5to.jws))
  assert.equal(createHash('sha256').update(Buffer.from(item.json,'utf8')).digest('hex'),item.sha256);
for(const v of jadesX5toCases.cases)assert(Object.hasOwn(jadesX5to.jws,v.jws),v.id);
const mtcCertAlgorithm=json('vectors/raw-mtc-cert-algorithm.json');
const mtcCertAlgorithmCases=json('vectors/raw-mtc-cert-algorithm-cases.json');
assert.equal(mtcCertAlgorithm.format,'original-mtc-cert-algorithm-corpus-v1');
assert.equal(mtcCertAlgorithmCases.format,'original-mtc-cert-algorithm-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-cert-algorithm').map(x=>[x.id,x.expected]),
  mtcCertAlgorithmCases.cases.map(x=>[x.id,x.expected]));
for(const item of [...Object.values(mtcCertAlgorithm.certificates),...Object.values(mtcCertAlgorithm.carriedDelegates),...Object.values(mtcCertAlgorithm.ocsp)]){
  const bytes=Buffer.from(item.base64,'base64');
  assert.equal(bytes.length,item.bytes);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256);
}
const mtcComposite=json('vectors/raw-mtc-composite-mldsa.json');
const mtcCompositeCases=json('vectors/raw-mtc-composite-mldsa-cases.json');
assert.equal(mtcComposite.format,'original-mtc-composite-mldsa-corpus-v1');
assert.equal(mtcCompositeCases.format,'original-mtc-composite-mldsa-cases-v1');
assert.equal(mtcComposite.source.textSha256,'f3c1a1e2499eec60c54a6334281b3341307214c41938230a65dbb711dafb43c0');
assert([...mtcComposite.tests,mtcComposite.pureMlDsa87].every(t=>!('sk' in t)&&!('sk_pkcs8' in t)));
assert(mtcCompositeCases.testKeyException.every(x=>mtcCompositeCases.cases.some(c=>c.id===x.id)&&x.reason));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-composite-mldsa').map(x=>[x.id,x.expected]),
  mtcCompositeCases.cases.map(x=>[x.id,x.expected]));
const mlDsaStatusCases=json('vectors/raw-mldsa-status-ordinary-cases.json');
assert.equal(mlDsaStatusCases.format,'original-mldsa-status-ordinary-cases-v1');
assert(mlDsaStatusCases.testKeyException.every(x=>mlDsaStatusCases.cases.some(c=>c.id===x.id)&&x.reason));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mldsa-status-ordinary').map(x=>[x.id,x.expected]),
  mlDsaStatusCases.cases.map(x=>[x.id,x.expected]));
const mtc09FormatCases=json('vectors/raw-mtc09-landmark-format-cases.json');
assert.equal(mtc09FormatCases.format,'original-mtc09-landmark-format-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc09-landmark-format').map(x=>[x.id,x.expected]),
  mtc09FormatCases.cases.map(x=>[x.id,x.expected]));
const editorConsistency=json('vectors/raw-mtc-editor-consistency-cases.json');
assert.equal(editorConsistency.format,'editor-mtc-consistency-cases-v1');
assert.equal(editorConsistency.source.sha256,json('sources.json').sources.find(x=>x.id==='mtcEditorConsistencyVectors').sha256);
assert(editorConsistency.source.license.includes('Revised BSD'));
assert(readFileSync(join(root,'LICENSES/BSD-3-Clause.txt'),'utf8').includes('IETF Trust'));
assert(readFileSync(join(root,'NOTICE'),'utf8').includes(editorConsistency.source.sha256));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-editor-consistency').map(x=>[x.id,x.expected]),
  [...editorConsistency.vectors.map(v=>[`editor-consistency-vector-${v.index}`,'CONSISTENT']),
    ...editorConsistency.editorEmptyTree.cases.map(x=>[x.id,x.expected])]);
const holder=json('vectors/raw-holder-evidence.json');
const holderCases=json('vectors/raw-holder-evidence-cases.json');
assert.equal(holder.format,'original-holder-evidence-corpus-v1');
assert.equal(holderCases.format,'original-holder-evidence-cases-v1');
assert(Object.values(holder.records).every(r=>r.timestamps.length&&r.timestamps.every(chain=>chain.length&&
  chain.every(label=>holder.tsas[label]))));
assert(holderCases.cases.every(x=>(x.expectedError===undefined)!==(x.expected===undefined)&&
  (x.records??[]).every(id=>holder.records[id])&&holder.holders[x.holder]&&holder.facts[x.facts??x.holder]&&
  holderCases.times[x.at]!==undefined));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='holder-evidence').map(x=>[x.id,x.expected]),
  holderCases.cases.map(x=>[x.id,x.expectedError??[x.expected.entry,x.expected.document,
    ...(x.expected.succession?[x.expected.succession]:[])].join('/')]));
const holderEnd=json('vectors/raw-holder-protection-end.json');
const holderEndCases=json('vectors/raw-holder-protection-end-cases.json');
assert.equal(holderEnd.format,'original-holder-protection-end-corpus-v1');
assert.equal(holderEndCases.format,'original-holder-protection-end-cases-v1');
assert.equal(holderEndCases.corpus,'vectors/raw-holder-protection-end.json');
assert([...Object.values(holderEnd.tsas).flatMap(x=>[x.issuer,x.tsa]),...Object.values(holderEnd.records)].every(x=>
  createHash('sha256').update(Buffer.from(x.base64,'base64')).digest('hex')===x.sha256));
assert(Object.values(holderEnd.records).every(r=>r.timestamps.length&&r.timestamps.every(chain=>chain.length&&
  chain.every(label=>holderEnd.tsas[label]))));
assert(holderEndCases.cases.every(x=>x.records.length&&x.records.every(id=>holderEnd.records[id])));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='holder-protection-end').map(x=>[x.id,x.expected]),
  holderEndCases.cases.map(x=>[x.id,[x.expected.entry,x.expected.document].join('/')]));
const unreadTsa=json('vectors/raw-tsa-unread-records.json');
const unreadTsaCases=json('vectors/raw-tsa-unread-records-cases.json');
assert.equal(unreadTsa.format,'original-tsa-unread-records-corpus-v1');
assert.equal(unreadTsaCases.format,'original-tsa-unread-records-cases-v1');
assert.equal(unreadTsaCases.corpus,'vectors/raw-tsa-unread-records.json');
assert([unreadTsa.document,unreadTsa.covered,...Object.values(unreadTsa.certificates),
  ...Object.values(unreadTsa.tsas).flatMap(x=>[x.tsa,x.issuer]),
  ...['issuers','records','crls','ocsps'].flatMap(k=>Object.values(unreadTsa[k])),
  ...Object.values(unreadTsa.documents).flatMap(Object.values)].every(x=>
  createHash('sha256').update(Buffer.from(x.base64,'base64')).digest('hex')===x.sha256));
assert(unreadTsaCases.cases.every(x=>x.form==='ers'?unreadTsa.records[x.record]&&
  x.crls.every(id=>unreadTsa.crls[id])&&x.ocsps.every(id=>unreadTsa.ocsps[id]):unreadTsa.documents[x.form][x.document]));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='tsa-unread-records').map(x=>[x.id,x.expected]),
  unreadTsaCases.cases.map(x=>[x.id,[x.expected.decision,x.expected.reason].filter(Boolean).join('/')]));
const signingUse=json('vectors/raw-ca-signing-use.json');
const signingUseCases=json('vectors/raw-ca-signing-use-cases.json');
assert.equal(signingUse.format,'original-ca-signing-use-corpus-v1');
assert.equal(signingUseCases.format,'original-ca-signing-use-cases-v1');
assert.equal(signingUseCases.corpus,'vectors/raw-ca-signing-use.json');
assert([signingUse.document,signingUse.covered,...Object.values(signingUse.certificates),
  ...Object.values(signingUse.tsas).flatMap(x=>[x.tsa,x.issuer]),
  ...['issuers','responses','records','crls','ocsps'].flatMap(k=>Object.values(signingUse[k])),
  ...Object.values(signingUse.documents).flatMap(Object.values)].every(x=>
  createHash('sha256').update(Buffer.from(x.base64,'base64')).digest('hex')===x.sha256));
assert(signingUseCases.cases.every(x=>x.form==='retirement'?signingUse.responses[x.tsa]&&signingUse.ocsps[x.ocsp]:x.form==='ers'?
  signingUse.records[x.record]&&x.crls.every(id=>signingUse.crls[id])&&x.ocsps.every(id=>signingUse.ocsps[id]):
  signingUse.documents[x.form][x.document]));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='ca-signing-use').map(x=>[x.id,x.expected]),
  signingUseCases.cases.map(x=>[x.id,[x.expected.decision,x.expected.reason].filter(Boolean).join('/')]));
const tsaResponderCrl=json('vectors/raw-tsa-responder-crl.json');
const tsaResponderCrlCases=json('vectors/raw-tsa-responder-crl-cases.json');
assert.equal(tsaResponderCrl.format,'original-tsa-responder-crl-corpus-v1');
assert.equal(tsaResponderCrlCases.format,'original-tsa-responder-crl-cases-v1');
assert.equal(tsaResponderCrlCases.corpus,'vectors/raw-tsa-responder-crl.json');
assert([tsaResponderCrl.document,tsaResponderCrl.covered,...Object.values(tsaResponderCrl.certificates),
  ...Object.values(tsaResponderCrl.tsas).flatMap(x=>[x.tsa,x.issuer]),
  ...['issuers','responses','records','crls','ocsps'].flatMap(k=>Object.values(tsaResponderCrl[k])),
  ...Object.values(tsaResponderCrl.documents).flatMap(Object.values)].every(x=>
  createHash('sha256').update(Buffer.from(x.base64,'base64')).digest('hex')===x.sha256));
assert(tsaResponderCrlCases.cases.every(x=>x.form==='retirement'?tsaResponderCrl.responses[x.tsa]&&tsaResponderCrl.ocsps[x.ocsp]&&
  (!x.responderCrl||tsaResponderCrl.crls[x.responderCrl]):x.form==='ers'?
  tsaResponderCrl.records[x.record]&&x.crls.every(id=>tsaResponderCrl.crls[id])&&x.ocsps.every(id=>tsaResponderCrl.ocsps[id]):
  tsaResponderCrl.documents[x.form][x.document]));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='tsa-responder-crl').map(x=>[x.id,x.expected]),
  tsaResponderCrlCases.cases.map(x=>[x.id,[x.expected.decision,x.expected.reason].filter(Boolean).join('/')]));
const laterRevocation=json('vectors/raw-later-responder-revocation.json');
const laterRevocationCases=json('vectors/raw-later-responder-revocation-cases.json');
assert.equal(laterRevocation.format,'later-responder-revocation-v1');
assert.equal(laterRevocationCases.format,'later-responder-revocation-cases-v1');
assert(Object.values(laterRevocation.objects).every(x=>
  createHash('sha256').update(Buffer.from(x.derBase64,'base64')).digest('hex')===x.sha256));
assert(laterRevocationCases.cases.every(x=>laterRevocation.objects[`${x.path}-ocsp-${x.record}`]&&laterRevocation.objects[`${x.path}-crl-${x.crl}`]));
assert(laterRevocationCases.historyCases.every(x=>[x.head,x.laterHead??x.head].every(h=>laterRevocation.history.heads[`${x.path}-${h}`])&&
  laterRevocation.objects[`${x.path}-crl-${x.crl}`]));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='later-responder-revocation').map(x=>[x.id,x.expected]),
  [...laterRevocationCases.cases.map(x=>[x.id,[x.expected,x.reason].filter(Boolean).join('/')]),
    ...laterRevocationCases.historyCases.map(x=>[x.id,x.throws??`HISTORY_FACTS_RESOLVED/${x.facts.join('+')}`])]);
const severalRevocations=json('vectors/raw-tsa-several-revocations.json');
const severalRevocationsCases=json('vectors/raw-tsa-several-revocations-cases.json');
assert.equal(severalRevocations.format,'tsa-several-revocations-v1');
assert.equal(severalRevocationsCases.format,'tsa-several-revocations-cases-v1');
assert(Object.values(severalRevocations.objects).every(x=>
  createHash('sha256').update(Buffer.from(x.derBase64,'base64')).digest('hex')===x.sha256));
assert(severalRevocationsCases.cases.every(x=>(x.form==='no-rev-avail'?[`${x.path}-ocsp`,`${x.path}-responder-crl-${x.responderCrl}`]:
  [...[x.crl].flat().map(id=>`crl-${id}`),...(x.delta?[`crl-${x.delta}`]:[])]).every(id=>severalRevocations.objects[id])));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='tsa-several-revocations').map(x=>[x.id,x.expected]),
  severalRevocationsCases.cases.map(x=>[x.id,x.expected.reason??x.expected.decision]));
const baseDelta=json('vectors/raw-base-delta-statements.json');
const baseDeltaCases=json('vectors/raw-base-delta-statements-cases.json');
assert.equal(baseDelta.format,'base-delta-statements-v1');
assert.equal(baseDeltaCases.format,'base-delta-statements-cases-v1');
assert(Object.values(baseDelta.objects).every(x=>
  createHash('sha256').update(Buffer.from(x.derBase64,'base64')).digest('hex')===x.sha256));
const baseDeltaDecided=[...baseDeltaCases.statusCases,...baseDeltaCases.retirementCases];
assert([...baseDeltaDecided,...baseDeltaCases.documentCases].every(x=>[x.base,x.delta].every(id=>baseDelta.objects[id])));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='base-delta-statements').map(x=>[x.id,x.expected]),
  [...baseDeltaDecided.map(x=>[x.id,[x.expected.decision,x.expected.reason].filter(Boolean).join('/')]),
    ...baseDeltaCases.documentCases.map(x=>[x.id,x.expected.reason??'BOUND_CLAIMS'])]);
const statementOrder=json('vectors/raw-statement-order.json');
const statementOrderCases=json('vectors/raw-statement-order-cases.json');
assert.equal(statementOrder.format,'statement-order-v1');
assert.equal(statementOrderCases.format,'statement-order-cases-v1');
assert(Object.values(statementOrder.objects).every(x=>
  createHash('sha256').update(Buffer.from(x.derBase64,'base64')).digest('hex')===x.sha256));
assert([...statementOrderCases.statusCases,...statementOrderCases.documentCases,...statementOrderCases.laterCases].every(x=>
  (x.crls??[x.later]).every(id=>statementOrder.objects[id])));
assert(statementOrderCases.historyCases.every(x=>[x.head,x.laterHead??x.head].every(id=>statementOrder.history.heads[id])));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='statement-order').map(x=>[x.id,x.expected]),
  [...statementOrderCases.statusCases.map(x=>[x.id,[x.expected.decision,x.expected.reason].filter(Boolean).join('/')]),
    ...[...statementOrderCases.documentCases,...statementOrderCases.laterCases].map(x=>[x.id,x.expected.reason??'BOUND_CLAIMS']),
    ...statementOrderCases.historyCases.map(x=>[x.id,x.throws??`HISTORY_FACTS_RESOLVED/${x.facts.map(f=>f[0]).join('+')}`])]);
const historyEarlier=json('vectors/raw-history-earlier-records.json');
const historyEarlierCases=json('vectors/raw-history-earlier-records-cases.json');
assert.equal(historyEarlier.format,'history-earlier-records-v1');
assert.equal(historyEarlierCases.format,'history-earlier-records-cases-v1');
assert(Object.values(historyEarlier.objects).every(x=>
  createHash('sha256').update(Buffer.from(x.derBase64,'base64')).digest('hex')===x.sha256));
assert(Object.values(historyEarlier.heads).every(x=>x.entryIds.every(id=>historyEarlier.objects[id])));
assert(historyEarlierCases.cases.every(x=>[x.head,x.laterHead??x.head].every(id=>historyEarlier.heads[id])));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='history-earlier-records').map(x=>[x.id,x.expected]),
  historyEarlierCases.cases.map(x=>[x.id,x.throws??x.bounded??`HISTORY_FACTS_RESOLVED/${x.facts.map(f=>f[0]).join('+')}`]));
const unsignedCorpus=json('vectors/raw-mtc-unsigned-ca.json');
const unsignedCases=json('vectors/raw-mtc-unsigned-ca-cases.json');
assert.equal(unsignedCorpus.format,'original-mtc-unsigned-ca-corpus-v1');
assert.equal(unsignedCases.format,'original-mtc-unsigned-ca-cases-v1');
assert(Object.values(unsignedCorpus.objects).every(x=>/^vectors\/[a-z0-9-]+\.json#[a-z0-9-]+$/.test(x.from)&&
  createHash('sha256').update(Buffer.from(x.derBase64,'base64')).digest('hex')===x.sha256));
assert([...unsignedCases.formCases,...unsignedCases.roleCases].every(x=>unsignedCorpus.objects[x.certificate]));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='unsigned-certificate').map(x=>[x.id,x.expected]),
  [...unsignedCases.formCases.map(x=>[x.id,x.expected]),
    ...unsignedCases.roleCases.map(x=>[x.id,x.expected.filter(Boolean).join('/')])]);
const slhCorpus=json('vectors/raw-timestamp-slh-dsa.json');
const slhCases=json('vectors/raw-timestamp-slh-dsa-cases.json');
assert.equal(slhCorpus.format,'original-timestamp-slh-dsa-corpus-v1');
assert.equal(slhCases.format,'original-timestamp-slh-dsa-cases-v1');
assert([slhCorpus.covered,slhCorpus.issuer,...Object.values(slhCorpus.tsas),...Object.values(slhCorpus.tokens),
  ...Object.values(slhCorpus.responses),...Object.values(slhCorpus.ers.records)].every(x=>
  createHash('sha256').update(Buffer.from(x.base64,'base64')).digest('hex')===x.sha256));
assert(Object.values(slhCorpus.policies).every(x=>!Object.hasOwn(x,'admitSlhDsa')));
const slhAll=['tokenCases','responseCases','ersCases','jadesCases','retirementCases','inputCases','keyUsageCases']
  .flatMap(k=>slhCases[k]);
assert(slhAll.filter(x=>!slhCases.inputCases.includes(x)).every(x=>typeof x.admit==='boolean'));
assert(slhCases.inputCases.every(x=>typeof x.admitSlhDsa!=='boolean'&&['token','response'].includes(x.entry)&&
  (x.entry==='token'?slhCorpus.tokens[x.token]:slhCorpus.responses[x.response])));
assert(slhCases.tokenCases.every(x=>x.signatureDigest===undefined||['sha256','sha384','sha512'].includes(x.signatureDigest)));
for(const name of new Set(slhCases.keyUsageCases.map(x=>x.corpus))){
  const s=json(`vectors/${name}`);
  assert.equal(s.format,'original-timestamp-slh-dsa-decipher-only-corpus-v1');
  assert([s.covered,s.issuer,s.tsa,s.token].every(x=>
    createHash('sha256').update(Buffer.from(x.base64,'base64')).digest('hex')===x.sha256));
  assert(!Object.hasOwn(s.policy,'admitSlhDsa'));
}
assert(slhCases.tokenCases.every(x=>slhCorpus.tokens[x.token])&&slhCases.ersCases.every(x=>slhCorpus.ers.records[x.record])&&
  slhCases.jadesCases.every(x=>slhCorpus.jades.jws[x.jws])&&
  [...slhCases.responseCases,...slhCases.retirementCases].every(x=>slhCorpus.responses[x.response]));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='slh-dsa-timestamp').map(x=>[x.id,x.expected]),
  slhAll.map(x=>[x.id,x.expected]));
const slhCaCorpus=json('vectors/raw-timestamp-slh-dsa-ca.json');
const slhCaCases=json('vectors/raw-timestamp-slh-dsa-ca-cases.json');
assert.equal(slhCaCorpus.format,'original-timestamp-slh-dsa-ca-corpus-v1');
assert.equal(slhCaCases.format,'original-timestamp-slh-dsa-ca-cases-v1');
assert([slhCaCorpus.covered,...Object.values(slhCaCorpus.cas),...Object.values(slhCaCorpus.tsas),
  ...Object.values(slhCaCorpus.tokens),...Object.values(slhCaCorpus.responses),slhCaCorpus.ers.record,
  ...['target','ocsp-responder','crl-issuer','crl'].map(k=>slhCaCorpus.others[k])].every(x=>
  createHash('sha256').update(Buffer.from(x.base64,'base64')).digest('hex')===x.sha256));
assert(Object.values(slhCaCorpus.policies).every(x=>!Object.hasOwn(x,'admitSlhDsa')));
assert(Object.values(slhCaCorpus.tsas).every(x=>slhCaCorpus.cas[x.ca])&&slhCaCorpus.ers.tsas.every(x=>slhCaCorpus.tsas[x]));
const slhCaAll=['tokenCases','responseCases','ersCases','otherCases','retirementCases'].flatMap(k=>slhCaCases[k]);
assert(slhCaAll.filter(x=>!slhCaCases.otherCases.includes(x)).every(x=>typeof x.admit==='boolean'));
assert(slhCaCases.tokenCases.every(x=>slhCaCorpus.tokens[x.token])&&
  [...slhCaCases.responseCases,...slhCaCases.retirementCases].every(x=>slhCaCorpus.responses[x.response])&&
  slhCaCases.otherCases.every(x=>slhCaCorpus.others[x.link]));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='slh-dsa-tsa-ca').map(x=>[x.id,x.expected]),
  slhCaAll.map(x=>[x.id,x.expected]));
const slhCrlCorpus=json('vectors/raw-timestamp-slh-dsa-crl.json');
const slhCrlCases=json('vectors/raw-timestamp-slh-dsa-crl-cases.json');
assert.equal(slhCrlCorpus.format,'original-timestamp-slh-dsa-crl-corpus-v1');
assert.equal(slhCrlCases.format,'original-timestamp-slh-dsa-crl-cases-v1');
assert.equal(slhCrlCases.corpus,'vectors/raw-timestamp-slh-dsa-crl.json');
assert([slhCrlCorpus.covered,...['cas','tsas','responses','signers','crls'].flatMap(k=>Object.values(slhCrlCorpus[k]))]
  .every(x=>createHash('sha256').update(Buffer.from(x.base64,'base64')).digest('hex')===x.sha256));
assert(Object.values(slhCrlCorpus.policies).every(x=>!Object.hasOwn(x,'admitSlhDsa')));
assert(Object.values(slhCrlCorpus.tsas).every(x=>slhCrlCorpus.cas[x.ca])&&Object.values(slhCrlCorpus.signers).every(x=>slhCrlCorpus.cas[x.ca]));
assert(slhCrlCases.cases.every(x=>slhCrlCorpus.tsas[x.tsa]&&slhCrlCorpus.crls[x.crl]&&(x.delta===undefined||slhCrlCorpus.crls[x.delta])&&
  (x.signer===undefined||slhCrlCorpus.signers[x.signer])&&(x.format==='archive'||typeof x.admit==='boolean')));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='slh-dsa-tsa-crl').map(x=>[x.id,x.expected]),
  slhCrlCases.cases.map(x=>[x.id,x.expected]));
const slhOcspCorpus=json('vectors/raw-timestamp-slh-dsa-ocsp.json');
const slhOcspCases=json('vectors/raw-timestamp-slh-dsa-ocsp-cases.json');
assert.equal(slhOcspCorpus.format,'original-timestamp-slh-dsa-ocsp-corpus-v1');
assert.equal(slhOcspCases.format,'original-timestamp-slh-dsa-ocsp-cases-v1');
assert.equal(slhOcspCases.corpus,'vectors/raw-timestamp-slh-dsa-ocsp.json');
assert([slhOcspCorpus.covered,...['cas','tsas','responses','delegates','signers','ocsp'].flatMap(k=>Object.values(slhOcspCorpus[k]))]
  .every(x=>createHash('sha256').update(Buffer.from(x.base64,'base64')).digest('hex')===x.sha256));
assert(Object.values(slhOcspCorpus.policies).every(x=>!Object.hasOwn(x,'admitSlhDsa')));
assert(Object.values(slhOcspCorpus.tsas).every(x=>slhOcspCorpus.cas[x.ca])&&Object.values(slhOcspCorpus.signers).every(x=>slhOcspCorpus.cas[x.ca])&&
  Object.values(slhOcspCorpus.delegates).every(x=>slhOcspCorpus.cas[x.issuer]||slhOcspCorpus.signers[x.issuer]));
assert(slhOcspCases.cases.every(x=>slhOcspCorpus.tsas[x.tsa]&&slhOcspCorpus.ocsp[x.ocsp]&&
  (x.signer===undefined||slhOcspCorpus.signers[x.signer])&&(x.format==='archive'||typeof x.admit==='boolean')));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='slh-dsa-tsa-ocsp').map(x=>[x.id,x.expected]),
  slhOcspCases.cases.map(x=>[x.id,x.expected]));
const slhArchiveCorpus=json('vectors/raw-timestamp-slh-dsa-archive.json');
const slhArchiveCases=json('vectors/raw-timestamp-slh-dsa-archive-cases.json');
assert.equal(slhArchiveCorpus.format,'original-timestamp-slh-dsa-archive-corpus-v1');
assert.equal(slhArchiveCases.format,'original-timestamp-slh-dsa-archive-cases-v1');
assert.equal(slhArchiveCases.corpus,'vectors/raw-timestamp-slh-dsa-archive.json');
assert([slhArchiveCorpus.covered,...['cas','tsas','records','delegates','crls','ocsp'].flatMap(k=>Object.values(slhArchiveCorpus[k]))]
  .every(x=>createHash('sha256').update(Buffer.from(x.base64,'base64')).digest('hex')===x.sha256));
assert([...Object.values(slhArchiveCorpus.policies),slhArchiveCorpus.reissuedPolicy].every(x=>!Object.hasOwn(x,'admitSlhDsa')));
assert(slhArchiveCases.cases.every(x=>['archive','cades','jades','pades','ers'].includes(x.format)&&
  [...(x.entries??[]),...(x.archive??[]),...(x.signature?[x.signature]:[])].every(e=>slhArchiveCorpus.tsas[e[0]]&&typeof e[1]==='boolean')&&
  (x.crls??[]).every(id=>slhArchiveCorpus.crls[id])&&(x.ocsps??[]).every(id=>slhArchiveCorpus.ocsp[id])&&
  (x.record===undefined||slhArchiveCorpus.records[x.record])));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='slh-dsa-tsa-archive').map(x=>[x.id,x.expected]),
  slhArchiveCases.cases.map(x=>[x.id,x.expected]));
const slhDelegateCorpus=json('vectors/raw-timestamp-slh-dsa-delegate.json');
const slhDelegateCases=json('vectors/raw-timestamp-slh-dsa-delegate-cases.json');
assert.equal(slhDelegateCorpus.format,'original-timestamp-slh-dsa-delegate-corpus-v1');
assert.equal(slhDelegateCases.format,'original-timestamp-slh-dsa-delegate-cases-v1');
assert.equal(slhDelegateCases.corpus,'vectors/raw-timestamp-slh-dsa-delegate.json');
assert([slhDelegateCorpus.covered,...['cas','tsas','responses','signers','delegates','ocsp'].flatMap(k=>Object.values(slhDelegateCorpus[k]))]
  .every(x=>createHash('sha256').update(Buffer.from(x.base64,'base64')).digest('hex')===x.sha256));
assert(Object.values(slhDelegateCorpus.policies).every(x=>!Object.hasOwn(x,'admitSlhDsa')));
assert(slhDelegateCases.cases.every(x=>['retirement','archive','chain'].includes(x.format)&&slhDelegateCorpus.tsas[x.tsa]&&
  slhDelegateCorpus.ocsp[x.ocsp]&&(x.signer===undefined||slhDelegateCorpus.signers[x.signer])));
const slhDelegateExtra=json('vectors/raw-timestamp-slh-dsa-delegate-extra.json');
const slhDelegateExtraCases=json('vectors/raw-timestamp-slh-dsa-delegate-extra-cases.json');
assert.equal(slhDelegateExtra.format,'original-timestamp-slh-dsa-delegate-extra-corpus-v1');
assert.equal(slhDelegateExtraCases.format,'original-timestamp-slh-dsa-delegate-extra-cases-v1');
assert.equal(slhDelegateExtraCases.corpus,'vectors/raw-timestamp-slh-dsa-delegate-extra.json');
assert([slhDelegateExtra.covered,...['cas','tsas','responses','delegates','ocsp'].flatMap(k=>Object.values(slhDelegateExtra[k]))]
  .every(x=>createHash('sha256').update(Buffer.from(x.base64,'base64')).digest('hex')===x.sha256));
assert(Object.values(slhDelegateExtra.policies).every(x=>!Object.hasOwn(x,'admitSlhDsa')));
assert(slhDelegateExtraCases.cases.every(x=>['retirement','archive'].includes(x.format)&&slhDelegateExtra.tsas[x.tsa]&&
  slhDelegateExtra.ocsp[x.ocsp]&&x.signer===undefined));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='slh-dsa-tsa-delegate').map(x=>[x.id,x.expected]),
  [...slhDelegateCases.cases,...slhDelegateExtraCases.cases].map(x=>[x.id,x.expected]));
const slhRollover=json('vectors/raw-timestamp-slh-dsa-rollover.json');
const slhRolloverCases=json('vectors/raw-timestamp-slh-dsa-rollover-cases.json');
assert.equal(slhRollover.format,'original-timestamp-slh-dsa-rollover-corpus-v1');
assert.equal(slhRolloverCases.format,'original-timestamp-slh-dsa-rollover-cases-v1');
assert.equal(slhRolloverCases.corpus,'vectors/raw-timestamp-slh-dsa-rollover.json');
assert([slhRollover.covered,...['cas','tsas','responses','signers','delegates','crls','ocsp'].flatMap(k=>Object.values(slhRollover[k]))]
  .every(x=>createHash('sha256').update(Buffer.from(x.base64,'base64')).digest('hex')===x.sha256));
assert(Object.values(slhRollover.policies).every(x=>!Object.hasOwn(x,'admitSlhDsa')));
assert(slhRolloverCases.cases.every(x=>['retirement','archive'].includes(x.format)&&slhRollover.tsas[x.tsa]&&
  ((x.crl!==undefined)!==(x.ocsp!==undefined))&&(x.crl===undefined||slhRollover.crls[x.crl])&&
  (x.ocsp===undefined||slhRollover.ocsp[x.ocsp])&&(x.delta===undefined||slhRollover.crls[x.delta])&&
  (x.signer===undefined||slhRollover.signers[x.signer])&&(x.pin===undefined||slhRollover.signers[x.pin])));
const slhRolloverExtra=json('vectors/raw-timestamp-slh-dsa-rollover-extra.json');
const slhRolloverExtraCases=json('vectors/raw-timestamp-slh-dsa-rollover-extra-cases.json');
assert.equal(slhRolloverExtra.format,'original-timestamp-slh-dsa-rollover-extra-corpus-v1');
assert.equal(slhRolloverExtraCases.format,'original-timestamp-slh-dsa-rollover-extra-cases-v1');
assert.equal(slhRolloverExtraCases.corpus,'vectors/raw-timestamp-slh-dsa-rollover-extra.json');
assert([slhRolloverExtra.covered,...['cas','tsas','responses','signers','delegates','crls','ocsp'].flatMap(k=>Object.values(slhRolloverExtra[k]))]
  .every(x=>createHash('sha256').update(Buffer.from(x.base64,'base64')).digest('hex')===x.sha256));
assert(Object.values(slhRolloverExtra.policies).every(x=>!Object.hasOwn(x,'admitSlhDsa')));
assert(slhRolloverExtraCases.cases.every(x=>x.format==='retirement'&&slhRolloverExtra.tsas[x.tsa]&&
  ((x.crl!==undefined)!==(x.ocsp!==undefined))&&(x.crl===undefined||slhRolloverExtra.crls[x.crl])&&
  (x.ocsp===undefined||slhRolloverExtra.ocsp[x.ocsp])&&slhRolloverExtra.signers[x.signer]));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='slh-dsa-tsa-rollover').map(x=>[x.id,x.expected]),
  [...slhRolloverCases.cases,...slhRolloverExtraCases.cases].map(x=>[x.id,x.expected]));
const archiveRollover=json('vectors/raw-timestamp-archive-rollover.json');
const archiveRolloverCases=json('vectors/raw-timestamp-archive-rollover-cases.json');
assert.equal(archiveRollover.format,'original-timestamp-archive-rollover-corpus-v1');
assert.equal(archiveRolloverCases.format,'original-timestamp-archive-rollover-cases-v1');
assert.equal(archiveRolloverCases.corpus,'vectors/raw-timestamp-archive-rollover.json');
assert(['cas','tsas','signers','delegates','crls','ocsp'].flatMap(k=>Object.values(archiveRollover[k]))
  .every(x=>createHash('sha256').update(Buffer.from(x.base64,'base64')).digest('hex')===x.sha256));
assert(archiveRolloverCases.cases.every(x=>['archive','chain','format','ers','merged'].includes(x.mode)&&
  x.crls.every(id=>archiveRollover.crls[id])&&x.ocsps.every(id=>archiveRollover.ocsp[id])&&
  [...x.entries,...(x.signature?[x.signature]:[])].every(e=>archiveRollover.tsas[e.tsa]&&
    [e.crlSigner,e.ocspSigner,e.pin].every(s=>s==null||archiveRollover.signers[s]))));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='archive-tsa-rollover').map(x=>[x.id,x.expected]),
  archiveRolloverCases.cases.map(x=>[x.id,x.expected]));
const archiveFormat=json('vectors/raw-archive-format-rollover.json');
const archiveFormatCases=json('vectors/raw-archive-format-rollover-cases.json');
assert.equal(archiveFormat.format,'original-archive-format-rollover-corpus-v1');
assert.equal(archiveFormatCases.format,'original-archive-format-rollover-cases-v1');
assert.equal(archiveFormatCases.corpus,'vectors/raw-archive-format-rollover.json');
assert([...['cas','tsas','signers','delegates'].flatMap(k=>Object.values(archiveFormat[k])),
  ...Object.values(archiveFormat.documents).flatMap(d=>Object.values(d))]
  .every(x=>createHash('sha256').update(Buffer.from(x.base64,'base64')).digest('hex')===x.sha256));
assert(archiveFormatCases.cases.every(x=>archiveFormat.documents[x.format]?.[x.document]&&
  (x.signatureSigner==null||archiveFormat.signers[x.signatureSigner])&&
  x.archive.every(e=>archiveFormat.tsas[e.tsa]&&
    [e.crlSigner,e.ocspSigner,e.pin].every(s=>s==null||archiveFormat.signers[s]))));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='archive-format-rollover').map(x=>[x.id,x.expected]),
  archiveFormatCases.cases.map(x=>[x.id,x.expected]));
const evaluationTimeCorpora=Object.fromEntries(['vectors/raw-evaluation-time.json','vectors/raw-evaluation-time-tsa-ocsp.json'].map(x=>[x,json(x)]));
const evaluationTimeCases=json('vectors/raw-evaluation-time-cases.json');
assert.equal(evaluationTimeCases.format,'original-evaluation-time-cases-v1');
assert.equal(evaluationTimeCases.corpus,'vectors/raw-evaluation-time.json');
for(const corpus of Object.values(evaluationTimeCorpora)){
  assert.equal(corpus.format,'original-evaluation-time-corpus-v1');
  assert([corpus.document,...Object.values(corpus.certificates),...Object.values(corpus.tsas).flatMap(Object.values),
    ...Object.values(corpus.documents).flatMap(Object.values)]
    .every(x=>createHash('sha256').update(Buffer.from(x.base64,'base64')).digest('hex')===x.sha256));
}
assert(evaluationTimeCases.cases.every(x=>x.renewed??x.merged?existsSync(join(root,x.renewed??x.merged)):
  evaluationTimeCorpora[x.corpus??evaluationTimeCases.corpus].documents[x.format]?.[x.document]));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='evaluation-time').map(x=>[x.id,x.expected]),
  evaluationTimeCases.cases.map(x=>[x.id,x.expected]));
const recordReceipts=json('vectors/raw-later-record-receipts.json');
const recordReceiptsCases=json('vectors/raw-later-record-receipts-cases.json');
assert.equal(recordReceipts.format,'original-later-record-receipts-corpus-v1');
assert.equal(recordReceiptsCases.format,'original-later-record-receipts-cases-v1');
assert.equal(recordReceiptsCases.corpus,'vectors/raw-later-record-receipts.json');
assert([recordReceipts.document,...['certificates','baseRecords','records','evidence'].flatMap(x=>Object.values(recordReceipts[x])),
  ...Object.values(recordReceipts.tsas).flatMap(Object.values),...Object.values(recordReceipts.documents).flatMap(Object.values)]
  .every(x=>createHash('sha256').update(Buffer.from(x.base64,'base64')).digest('hex')===x.sha256));
assert(recordReceiptsCases.cases.every(x=>
  recordReceipts.documents[x.format==='cades-e-ers'?'cades':x.format]?.[x.base??'delegated']&&
  x.later.every(r=>recordReceipts.records[r]||json(recordReceiptsCases.mergedCorpus).objects[r.replace('merged:','')])&&
  (x.format!=='cades-e-ers'||recordReceipts.evidence[x.later.join('+')||'none'])));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='later-record-receipts').map(x=>[x.id,x.expected]),
  recordReceiptsCases.cases.map(x=>[x.id,x.expected]));
const certificateExpiry=json('vectors/raw-certificate-expiry.json');
const certificateExpiryCases=json('vectors/raw-certificate-expiry-cases.json');
assert.equal(certificateExpiry.format,'original-certificate-expiry-corpus-v1');
assert.equal(certificateExpiryCases.format,'original-certificate-expiry-cases-v1');
assert.equal(certificateExpiryCases.corpus,'vectors/raw-certificate-expiry.json');
assert([certificateExpiry.document,...['certificates','records','evidence'].flatMap(x=>Object.values(certificateExpiry[x])),
  ...Object.values(certificateExpiry.bases).map(x=>x.record),...Object.values(certificateExpiry.tsas).flatMap(Object.values),
  ...Object.values(certificateExpiry.documents).flatMap(Object.values)]
  .every(x=>createHash('sha256').update(Buffer.from(x.base64,'base64')).digest('hex')===x.sha256));
assert(certificateExpiryCases.cases.every(x=>x.source?['later-record-receipts','ldp','classical'].includes(x.source):
  x.format==='status'?certificateExpiry.bases[x.document]:
  certificateExpiry.documents[x.format==='cades-e-ers'?'cades':x.format]?.[x.document]&&
  [...x.later??[],...x.missing??[]].every(r=>certificateExpiry.records[r])&&
  (x.format!=='cades-e-ers'||certificateExpiry.evidence[x.evidence])));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='certificate-expiry').map(x=>[x.id,x.expected]),
  certificateExpiryCases.cases.map(x=>[x.id,x.expected]));
const evidenceEnd=json('vectors/raw-evidence-certificate-end.json');
const evidenceEndCases=json('vectors/raw-evidence-certificate-end-cases.json');
assert.equal(evidenceEnd.format,'original-evidence-certificate-end-corpus-v1');
assert.equal(evidenceEndCases.format,'original-evidence-certificate-end-cases-v1');
assert.equal(evidenceEndCases.corpus,'vectors/raw-evidence-certificate-end.json');
assert([evidenceEnd.document,...['certificates','records'].flatMap(x=>Object.values(evidenceEnd[x])),
  ...Object.values(evidenceEnd.tsas).flatMap(Object.values),
  ...Object.values(evidenceEnd.documents).flatMap(x=>['cades','pades','jades'].filter(f=>x[f]).map(f=>x[f]))]
  .every(x=>createHash('sha256').update(Buffer.from(x.base64,'base64')).digest('hex')===x.sha256));
assert(evidenceEndCases.cases.every(x=>x.format==='lifetimes'||evidenceEnd.documents[x.document]?.[x.format]));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='evidence-certificate-end').map(x=>[x.id,x.expected]),
  evidenceEndCases.cases.map(x=>[x.id,x.expected]));
const mtcOptional=json('vectors/raw-mtc-optional-cosigner.json');
const mtcOptionalCases=json('vectors/raw-mtc-optional-cosigner-cases.json');
assert.equal(mtcOptional.format,'original-mtc-optional-cosigner-corpus-v1');
assert.equal(mtcOptionalCases.format,'original-mtc-optional-cosigner-cases-v1');
assert.equal(createHash('sha256').update(readFileSync(join(root,'vectors',mtcOptional.source.quorumCorpus))).digest('hex'),
  mtcOptional.source.quorumCorpusSha256);
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-optional-cosigner').map(x=>[x.id,x.expected]),
  mtcOptionalCases.cases.map(x=>[x.id,x.expected]));
const mtcSpki=json('vectors/raw-mtc-spki-parameters.json');
const mtcSpkiCases=json('vectors/raw-mtc-spki-parameters-cases.json');
assert.equal(mtcSpki.format,'original-mtc-spki-parameters-corpus-v1');
assert.equal(mtcSpkiCases.format,'original-mtc-spki-parameters-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-spki-parameters').map(x=>[x.id,x.expected]),
  mtcSpkiCases.cases.map(x=>[x.id,x.expected]));
for(const item of [...Object.values(mtcSpki.certificates),...Object.values(mtcSpki.records)]){
  const bytes=Buffer.from(item.base64,'base64');
  assert.equal(bytes.length,item.bytes);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256);
}
for(const v of mtcSpkiCases.cases){
  assert(Object.hasOwn(mtcSpki.certificates,`${v.key}-responder`)&&Object.hasOwn(mtcSpki.certificates,`${v.key}-tsa`),v.id);
  assert.equal(v.result.split(' ').pop(),v.expected,v.id);
}
const mtcKeyUsage=json('vectors/raw-mtc-key-usage.json');
const mtcKeyUsageCases=json('vectors/raw-mtc-key-usage-cases.json');
assert.equal(mtcKeyUsage.format,'original-mtc-key-usage-corpus-v1');
assert.equal(mtcKeyUsageCases.format,'original-mtc-key-usage-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-key-usage').map(x=>[x.id,x.expected]),
  mtcKeyUsageCases.cases.map(x=>[x.id,x.expected]));
for(const item of [mtcKeyUsage.ca,mtcKeyUsage.crlTarget,mtcKeyUsage.crl,...Object.values(mtcKeyUsage.certificates)]){
  const bytes=Buffer.from(item.base64,'base64');
  assert.equal(bytes.length,item.bytes);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256);
}
for(const v of mtcKeyUsageCases.cases)assert(Object.hasOwn(mtcKeyUsage.certificates,v.certificate),v.id);
const cadesMlDsa=json('vectors/raw-cades-mldsa.json');
const cadesMlDsaCases=json('vectors/raw-cades-mldsa-cases.json');
assert.equal(cadesMlDsa.format,'original-cades-mldsa-signer-corpus-v1');
assert.equal(cadesMlDsaCases.format,'original-cades-mldsa-signer-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-cades-mldsa')
  .map(x=>[x.id,x.expected]),cadesMlDsaCases.cases.map(x=>[x.id,x.expected]));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-cades-mldsa-pades')
  .map(x=>[x.id,x.expected]),cadesMlDsaCases.padesCases.map(x=>[x.id,x.expected]));
for(const item of [cadesMlDsa.document,...Object.values(cadesMlDsa.certificates),...Object.values(cadesMlDsa.signedData),...Object.values(cadesMlDsa.pdfs)]){
  const bytes=Buffer.from(item.base64,'base64');
  assert.equal(bytes.length,item.bytes);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256);
}
for(const v of cadesMlDsaCases.cases)assert(Object.hasOwn(cadesMlDsa.signedData,v.signedData)&&Object.hasOwn(cadesMlDsa.certificates,v.certificate),v.id);
for(const v of cadesMlDsaCases.padesCases)assert(Object.hasOwn(cadesMlDsa.pdfs,v.pdf)&&Object.hasOwn(cadesMlDsa.certificates,v.certificate),v.id);
const jadesMlDsa=json('vectors/raw-jades-mldsa.json');
const jadesMlDsaCases=json('vectors/raw-jades-mldsa-cases.json');
assert.equal(jadesMlDsa.format,'original-jades-mldsa-signer-corpus-v1');
assert.equal(jadesMlDsaCases.format,'original-jades-mldsa-signer-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-jades-mldsa')
  .map(x=>[x.id,x.expected]),jadesMlDsaCases.cases.map(x=>[x.id,x.expected]));
for(const [id,item] of Object.entries(jadesMlDsa.jws)){
  assert.equal(Buffer.byteLength(item.json),item.bytes,id);
  assert.equal(createHash('sha256').update(item.json,'utf8').digest('hex'),item.sha256,id);
}
const jadesMlDsaCerts=json('vectors/'+jadesMlDsa.certificateCorpus).certificates;
for(const v of jadesMlDsaCases.cases)assert(Object.hasOwn(jadesMlDsa.jws,v.jws)&&Object.hasOwn(jadesMlDsaCerts,v.certificate),v.id);
const unknownKey=json('vectors/raw-unknown-signer-key.json');
const unknownKeyCases=json('vectors/raw-unknown-signer-key-cases.json');
assert.equal(unknownKey.format,'original-unknown-signer-key-corpus-v1');
assert.equal(unknownKeyCases.format,'original-unknown-signer-key-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-unknown-signer-key')
  .map(x=>[x.id,x.expected]),unknownKeyCases.cases.map(x=>[x.id,x.expected]));
for(const item of [unknownKey.document,unknownKey.certificate,unknownKey.signedData,unknownKey.pdf]){
  const bytes=Buffer.from(item.base64,'base64');
  assert.equal(bytes.length,item.bytes);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256);
}
assert.equal(createHash('sha256').update(unknownKey.jws.json,'utf8').digest('hex'),unknownKey.jws.sha256);
for(const v of unknownKeyCases.cases)assert(['cades','pades','jades'].includes(v.format),v.id);
const custodyMlDsa=json('vectors/raw-custody-mldsa.json');
const custodyMlDsaCases=json('vectors/raw-custody-mldsa-cases.json');
assert.equal(custodyMlDsa.format,'original-custody-mldsa-corpus-v1');
assert.equal(custodyMlDsaCases.format,'original-custody-mldsa-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-custody-mldsa')
  .map(x=>[x.id,x.expected]),custodyMlDsaCases.cases.map(x=>[x.id,x.expected]));
for(const [id,item] of Object.entries(custodyMlDsa.signedRecords))
  for(const part of Object.values(item)){
    const bytes=Buffer.from(part.base64,'base64');
    assert.equal(bytes.length,part.bytes,id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'),part.sha256,id);
  }
for(const v of custodyMlDsaCases.cases)
  for(const name of [v.head??custodyMlDsaCases.defaults.head,...v.laterHeads??[]])assert(Object.hasOwn(custodyMlDsa.heads,name),v.id);
const authorityMlDsa=json('vectors/raw-authority-mldsa.json');
const authorityMlDsaCases=json('vectors/raw-authority-mldsa-cases.json');
assert.equal(authorityMlDsa.format,'original-authority-mldsa-corpus-v1');
assert.equal(authorityMlDsaCases.format,'original-authority-mldsa-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-authority-mldsa')
  .map(x=>[x.id,x.expected]),authorityMlDsaCases.cases.map(x=>[x.id,x.expected]));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-authority-mldsa-entry')
  .map(x=>[x.id,x.expected]),authorityMlDsaCases.entryCases.map(x=>[x.id,x.expected]));
for(const item of Object.values(authorityMlDsa.objects)){
  assert.equal(createHash('sha256').update(Buffer.from(item.rawBase64,'base64')).digest('hex'),item.rawSha256);
  assert.equal(createHash('sha256').update(Buffer.from(item.signatureBase64,'base64')).digest('hex'),item.signatureSha256);
}
for(const v of authorityMlDsaCases.cases)for(const id of v.records)assert(Object.hasOwn(authorityMlDsa.objects,id),v.id);
for(const v of authorityMlDsaCases.entryCases)assert(Object.hasOwn(authorityMlDsa.entries,v.entry),v.id);
const retirementMlDsa=json('vectors/raw-retirement-mldsa.json');
const retirementMlDsaCases=json('vectors/raw-retirement-mldsa-cases.json');
assert.equal(retirementMlDsa.format,'original-retirement-mldsa-v1');
assert.equal(retirementMlDsaCases.format,'original-retirement-mldsa-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-retirement-mldsa')
  .map(x=>[x.id,x.expected]),retirementMlDsaCases.cases.map(x=>[x.id,x.expected]));
for(const v of retirementMlDsaCases.cases)assert(Object.hasOwn(retirementMlDsa.bundles,v.bundle),v.id);
const timestampMlDsa=json('vectors/raw-timestamp-mldsa.json');
const timestampMlDsaCases=json('vectors/raw-timestamp-mldsa-cases.json');
assert.equal(timestampMlDsa.format,'original-timestamp-mldsa-corpus-v1');
assert.equal(timestampMlDsaCases.format,'original-timestamp-mldsa-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-timestamp-mldsa')
  .map(x=>[x.id,x.expected]),timestampMlDsaCases.cases.map(x=>[x.id,x.expected]));
for(const item of [timestampMlDsa.covered,timestampMlDsa.issuer,timestampMlDsa.cadesSignedData,...Object.values(timestampMlDsa.tsas),...Object.values(timestampMlDsa.tokens)]){
  const bytes=Buffer.from(item.base64,'base64');
  assert.equal(bytes.length,item.bytes);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256);
}
for(const v of timestampMlDsaCases.cases)assert(Object.hasOwn(timestampMlDsa.tokens,v.token)&&Object.hasOwn(timestampMlDsa.policies,v.tsa),v.id);
const signatureTsa=json('vectors/raw-signature-tsa-status.json');
const signatureTsaCases=json('vectors/raw-signature-tsa-status-cases.json');
assert.equal(signatureTsa.format,'original-signature-tsa-status-corpus-v1');
assert.equal(signatureTsaCases.format,'original-signature-tsa-status-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-signature-tsa-status')
  .map(x=>[x.id,x.expected]),signatureTsaCases.cases.map(x=>[x.id,x.expected]));
const retirementOcsp=json('vectors/raw-retirement-ocsp.json');
const retirementOcspCases=json('vectors/raw-retirement-ocsp-cases.json');
assert.equal(retirementOcsp.format,'original-retirement-ocsp-corpus-v1');
assert.equal(retirementOcspCases.format,'original-retirement-ocsp-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-retirement-ocsp')
  .map(x=>[x.id,x.expected]),retirementOcspCases.cases.map(x=>[x.id,x.expected]));
const ocspTime=json('vectors/raw-archive-tsa-ocsp-time.json');
const ocspTimeCases=json('vectors/raw-archive-tsa-ocsp-time-cases.json');
assert.equal(ocspTime.format,'original-archive-tsa-ocsp-time-corpus-v1');
assert.equal(ocspTimeCases.format,'original-archive-tsa-ocsp-time-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-archive-tsa-ocsp-time')
  .map(x=>[x.id,x.expected]),ocspTimeCases.cases.map(x=>[x.id,x.expected]));
const tsaCdp=json('vectors/raw-tsa-cdp-retirement.json');
const tsaCdpCases=json('vectors/raw-tsa-cdp-retirement-cases.json');
assert.equal(tsaCdp.format,'original-tsa-cdp-retirement-corpus-v1');
assert.equal(tsaCdpCases.format,'original-tsa-cdp-retirement-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-tsa-cdp-retirement')
  .map(x=>[x.id,x.expected]),tsaCdpCases.cases.map(x=>[x.id,x.expected]));
const archiveCdp=json('vectors/raw-archive-tsa-cdp.json');
const archiveCdpCases=json('vectors/raw-archive-tsa-cdp-cases.json');
assert.equal(archiveCdp.format,'original-archive-tsa-cdp-corpus-v1');
assert.equal(archiveCdpCases.format,'original-archive-tsa-cdp-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-archive-tsa-cdp')
  .map(x=>[x.id,x.expected]),archiveCdpCases.cases.map(x=>[x.id,x.expected]));
const idpDelta=json('vectors/raw-archive-tsa-idp-delta.json');
const idpDeltaCases=json('vectors/raw-archive-tsa-idp-delta-cases.json');
assert.equal(idpDelta.format,'original-archive-tsa-idp-delta-corpus-v1');
assert.equal(idpDeltaCases.format,'original-archive-tsa-idp-delta-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-archive-tsa-idp-delta')
  .map(x=>[x.id,x.expected]),idpDeltaCases.cases.map(x=>[x.id,x.expected]));
const relativeSigner=json('vectors/raw-relative-signer.json');
const relativeSignerCases=json('vectors/raw-relative-signer-cases.json');
assert.equal(relativeSigner.format,'original-relative-signer-corpus-v1');
assert.equal(relativeSignerCases.format,'original-relative-signer-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-relative-signer')
  .map(x=>[x.id,x.expected]),relativeSignerCases.cases.map(x=>[x.id,x.expected]));
const ldpRelativeSigner=json('vectors/raw-ldp-relative-signer.json');
const ldpRelativeSignerCases=json('vectors/raw-ldp-relative-signer-cases.json');
assert.equal(ldpRelativeSigner.format,'original-ldp-relative-signer-corpus-v1');
assert.equal(ldpRelativeSignerCases.format,'original-ldp-relative-signer-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='ldp-relative-signer')
  .map(x=>[x.id,x.expected]),ldpRelativeSignerCases.cases.map(x=>[x.id,x.expected]));
const relativeStatus=json('vectors/raw-relative-status.json');
const relativeStatusCases=json('vectors/raw-relative-status-cases.json');
assert.equal(relativeStatus.format,'original-relative-status-corpus-v1');
assert.equal(relativeStatusCases.format,'original-relative-status-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-relative-status')
  .map(x=>[x.id,x.expected]),relativeStatusCases.cases.map(x=>[x.id,x.expected]));
const ldpRelativeStatus=json('vectors/raw-ldp-relative-status.json');
const ldpRelativeStatusCases=json('vectors/raw-ldp-relative-status-cases.json');
assert.equal(ldpRelativeStatus.format,'original-ldp-relative-status-corpus-v1');
assert.equal(ldpRelativeStatusCases.format,'original-ldp-relative-status-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='ldp-relative-status')
  .map(x=>[x.id,x.expected]),ldpRelativeStatusCases.cases.map(x=>[x.id,x.expected]));
const ldpDelegatedStatus=json('vectors/raw-ldp-delegated-status.json');
const ldpDelegatedStatusCases=json('vectors/raw-ldp-delegated-status-cases.json');
assert.equal(ldpDelegatedStatus.format,'original-ldp-delegated-status-corpus-v1');
assert.equal(ldpDelegatedStatusCases.format,'original-ldp-delegated-status-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='ldp-delegated-status')
  .map(x=>[x.id,x.expected]),ldpDelegatedStatusCases.cases.map(x=>[x.id,x.expected]));
const ldpRelativeResponderCases=json('vectors/raw-ldp-relative-responder-cases.json');
assert.equal(ldpRelativeResponderCases.format,'original-ldp-relative-responder-cases-v1');
assert.equal(ldpRelativeResponderCases.ldpCorpus,'raw-ldp-delegated-status.json');
assert.equal(ldpRelativeResponderCases.statusCorpus,'raw-relative-responder.json');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='ldp-relative-responder')
  .map(x=>[x.id,x.expected]),ldpRelativeResponderCases.cases.map(x=>[x.id,x.expected]));
for(const item of Object.values(ldpDelegatedStatus.responses)){
  const bytes=Buffer.from(item.base64,'base64');
  assert.equal(bytes.length,item.bytes);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256);
}
const retirementRelative=json('vectors/raw-retirement-relative.json');
const retirementRelativeCases=json('vectors/raw-retirement-relative-cases.json');
assert.equal(retirementRelative.format,'original-retirement-relative-v1');
assert.equal(retirementRelativeCases.format,'original-retirement-relative-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-retirement-relative')
  .map(x=>[x.id,x.expected]),retirementRelativeCases.cases.map(x=>[x.id,x.expected]));
const historyRelative=json('vectors/raw-history-relative.json');
const historyRelativeCases=json('vectors/raw-history-relative-cases.json');
assert.equal(historyRelative.format,'original-history-relative-corpus-v1');
assert.equal(historyRelativeCases.format,'original-history-relative-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-history-relative')
  .map(x=>[x.id,x.expected]),historyRelativeCases.cases.map(x=>[x.id,x.expected]));
const duplicate=json('vectors/raw-archive-tsa-duplicate.json');
const duplicateCases=json('vectors/raw-archive-tsa-duplicate-cases.json');
assert.equal(duplicate.format,'original-archive-tsa-duplicate-corpus-v1');
assert.equal(duplicateCases.format,'original-archive-tsa-duplicate-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-archive-tsa-duplicate')
  .map(x=>[x.id,x.expected]),duplicateCases.cases.map(x=>[x.id,x.expected]));
const freshness=json('vectors/raw-archive-tsa-freshness.json');
const freshnessCases=json('vectors/raw-archive-tsa-freshness-cases.json');
assert.equal(freshness.format,'original-archive-tsa-freshness-corpus-v1');
assert.equal(freshnessCases.format,'original-archive-tsa-freshness-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-archive-tsa-freshness')
  .map(x=>[x.id,x.expected]),freshnessCases.cases.map(x=>[x.id,x.expected]));
const laterRecords=json('vectors/raw-later-records.json');
const laterRecordsCases=json('vectors/raw-later-records-cases.json');
assert.equal(laterRecords.format,'original-later-records-corpus-v1');
assert.equal(laterRecordsCases.format,'original-later-records-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-later-records')
  .map(x=>[x.id,x.expected]),laterRecordsCases.cases.map(x=>[x.id,x.expected]));
const tsaAlgorithms=json('vectors/raw-tsa-algorithms.json');
const tsaAlgorithmsCases=json('vectors/raw-tsa-algorithms-cases.json');
assert.equal(tsaAlgorithms.format,'original-tsa-algorithms-corpus-v1');
assert.equal(tsaAlgorithmsCases.format,'original-tsa-algorithms-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-tsa-algorithms')
  .map(x=>[x.id,x.expected]),tsaAlgorithmsCases.cases.map(x=>[x.id,x.expected]));
const legacyEss=json('vectors/raw-legacy-ess.json');
const legacyEssCases=json('vectors/raw-legacy-ess-cases.json');
assert.equal(legacyEss.format,'original-legacy-ess-corpus-v1');
assert.equal(legacyEssCases.format,'original-legacy-ess-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-legacy-ess')
  .map(x=>[x.id,x.expected]),legacyEssCases.cases.map(x=>[x.id,x.expected]));
const declaredAccuracy=json('vectors/raw-declared-accuracy.json');
const declaredAccuracyCases=json('vectors/raw-declared-accuracy-cases.json');
assert.equal(declaredAccuracy.format,'original-declared-accuracy-corpus-v1');
assert.equal(declaredAccuracyCases.format,'original-declared-accuracy-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-declared-accuracy')
  .map(x=>[x.id,x.expected]),declaredAccuracyCases.cases.map(x=>[x.id,x.expected]));
const essIssuerSerial=json('vectors/raw-ess-issuer-serial.json');
const essIssuerSerialCases=json('vectors/raw-ess-issuer-serial-cases.json');
assert.equal(essIssuerSerial.format,'original-ess-issuer-serial-corpus-v1');
assert.equal(essIssuerSerialCases.format,'original-ess-issuer-serial-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-ess-issuer-serial')
  .map(x=>[x.id,x.expected]),essIssuerSerialCases.cases.map(x=>[x.id,x.expected]));
const tsaCritical=json('vectors/raw-tsa-critical.json');
const tsaCriticalCases=json('vectors/raw-tsa-critical-cases.json');
assert.equal(tsaCritical.format,'original-tsa-critical-corpus-v1');
assert.equal(tsaCriticalCases.format,'original-tsa-critical-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-tsa-critical')
  .map(x=>[x.id,x.expected]),tsaCriticalCases.cases.map(x=>[x.id,x.expected]));
const signerExtensions=json('vectors/raw-signer-extensions.json');
const signerExtensionsCases=json('vectors/raw-signer-extensions-cases.json');
assert.equal(signerExtensions.format,'original-signer-extensions-corpus-v1');
assert.equal(signerExtensionsCases.format,'original-signer-extensions-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-signer-extensions')
  .map(x=>[x.id,x.expected]),signerExtensionsCases.cases.map(x=>[x.id,x.expected]));
const pinnedLinks=json('vectors/raw-pinned-links.json');
const pinnedLinksCases=json('vectors/raw-pinned-links-cases.json');
assert.equal(pinnedLinks.format,'original-pinned-links-corpus-v1');
assert.equal(pinnedLinksCases.format,'original-pinned-links-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-pinned-links')
  .map(x=>[x.id,x.expected]),pinnedLinksCases.cases.map(x=>[x.id,x.expected]));
const mtcMldsa65=json('vectors/raw-mtc-mldsa65.json');
const mtcMldsa65Cases=json('vectors/raw-mtc-mldsa65-cases.json');
assert.equal(mtcMldsa65.format,'original-mtc08-mldsa65-corpus-v1');
assert.equal(mtcMldsa65Cases.format,'original-mtc08-mldsa65-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-mldsa65')
  .map(x=>[x.id,x.expected]),mtcMldsa65Cases.cases.map(x=>[x.id,x.expected]));
const mldsa65=json('vectors/raw-mldsa65.json');
const mldsa65Cases=json('vectors/raw-mldsa65-cases.json');
assert.equal(mldsa65.format,'original-mldsa65-corpus-v1');
assert.equal(mldsa65Cases.format,'original-mldsa65-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mldsa65')
  .map(x=>[x.id,x.expected]),mldsa65Cases.cases.map(x=>[x.id,x.expected]));
const timestampMldsa65=json('vectors/raw-timestamp-mldsa65.json');
const timestampMldsa65Cases=json('vectors/raw-timestamp-mldsa65-cases.json');
assert.equal(timestampMldsa65.format,'original-timestamp-mldsa65-corpus-v1');
assert.equal(timestampMldsa65Cases.format,'original-timestamp-mldsa65-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-timestamp-mldsa65')
  .map(x=>[x.id,x.expected]),timestampMldsa65Cases.cases.map(x=>[x.id,x.expected]));
const custodyMldsa65=json('vectors/raw-custody-mldsa65.json');
const custodyMldsa65Cases=json('vectors/raw-custody-mldsa65-cases.json');
assert.equal(custodyMldsa65.format,'original-custody-mldsa65-corpus-v1');
assert.equal(custodyMldsa65Cases.format,'original-custody-mldsa65-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-custody-mldsa65')
  .map(x=>[x.id,x.expected]),custodyMldsa65Cases.cases.map(x=>[x.id,x.expected]));
const mtcLink=json('vectors/raw-mtc-link.json');
const mtcLinkCases=json('vectors/raw-mtc-link-cases.json');
assert.equal(mtcLink.format,'original-mtc-link-corpus-v1');
assert.equal(mtcLinkCases.format,'original-mtc-link-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-link')
  .map(x=>[x.id,x.expected]),mtcLinkCases.cases.map(x=>[x.id,x.expected]));
const policyMappings=json('vectors/raw-policy-mappings.json');
const policyMappingsCases=json('vectors/raw-policy-mappings-cases.json');
assert.equal(policyMappings.format,'original-policy-mappings-corpus-v1');
assert.equal(policyMappingsCases.format,'original-policy-mappings-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-policy-mappings')
  .map(x=>[x.id,x.expected]),policyMappingsCases.cases.map(x=>[x.id,x.expected]));
const cdpMirrors=json('vectors/raw-cdp-mirrors.json');
const cdpMirrorsCases=json('vectors/raw-cdp-mirrors-cases.json');
assert.equal(cdpMirrors.format,'original-cdp-mirrors-corpus-v1');
assert.equal(cdpMirrorsCases.format,'original-cdp-mirrors-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-cdp-mirrors')
  .map(x=>[x.id,x.expected]),cdpMirrorsCases.cases.map(x=>[x.id,x.expected]));
const tsaCdpMirrors=json('vectors/raw-tsa-cdp-mirrors.json');
const tsaCdpMirrorsCases=json('vectors/raw-tsa-cdp-mirrors-cases.json');
assert.equal(tsaCdpMirrors.format,'original-tsa-cdp-mirrors-corpus-v1');
assert.equal(tsaCdpMirrorsCases.format,'original-tsa-cdp-mirrors-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-tsa-cdp-mirrors')
  .map(x=>[x.id,x.expected]),tsaCdpMirrorsCases.cases.map(x=>[x.id,x.expected]));
const partitionedCrl=json('vectors/raw-partitioned-crl.json');
const partitionedCrlCases=json('vectors/raw-partitioned-crl-cases.json');
assert.equal(partitionedCrl.format,'original-partitioned-crl-corpus-v1');
assert.equal(partitionedCrlCases.format,'original-partitioned-crl-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-partitioned-crl')
  .map(x=>[x.id,x.expected]),partitionedCrlCases.cases.map(x=>[x.id,x.expected]));
const flagsOnlyIdp=json('vectors/raw-flags-only-idp.json');
const flagsOnlyIdpCases=json('vectors/raw-flags-only-idp-cases.json');
assert.equal(flagsOnlyIdp.format,'original-flags-only-idp-corpus-v1');
assert.equal(flagsOnlyIdpCases.format,'original-flags-only-idp-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-flags-only-idp')
  .map(x=>[x.id,x.expected]),flagsOnlyIdpCases.cases.map(x=>[x.id,x.expected]));
const deltaCrl=json('vectors/raw-delta-crl.json');
const deltaCrlCases=json('vectors/raw-delta-crl-cases.json');
assert.equal(deltaCrl.format,'original-delta-crl-corpus-v1');
assert.equal(deltaCrlCases.format,'original-delta-crl-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-delta-crl')
  .map(x=>[x.id,x.expected]),deltaCrlCases.cases.map(x=>[x.id,x.expected]));
const cadesDeltaCrl=json('vectors/raw-cades-delta-crl.json');
const cadesDeltaCrlCases=json('vectors/raw-cades-delta-crl-cases.json');
assert.equal(cadesDeltaCrl.format,'original-cades-delta-crl-corpus-v1');
assert.equal(cadesDeltaCrlCases.format,'original-cades-delta-crl-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-cades-delta-crl')
  .map(x=>[x.id,x.expected]),cadesDeltaCrlCases.cases.map(x=>[x.id,x.expected]));
const holdCrl=json('vectors/raw-hold-crl.json');
const holdCrlCases=json('vectors/raw-hold-crl-cases.json');
assert.equal(holdCrl.format,'original-hold-crl-corpus-v1');
assert.equal(holdCrlCases.format,'original-hold-crl-cases-v1');
assert.equal(json('vectors/raw-cades-hold.json').format,'original-cades-hold-corpus-v1');
assert.equal(json('vectors/raw-later-hold.json').format,'original-later-hold-corpus-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-hold-crl')
  .map(x=>[x.id,x.expected]),holdCrlCases.cases.map(x=>[x.id,x.expected]));
const archiveTsaHold=json('vectors/raw-archive-tsa-hold.json');
const archiveTsaHoldCases=json('vectors/raw-archive-tsa-hold-cases.json');
assert.equal(archiveTsaHold.format,'original-archive-tsa-hold-corpus-v1');
assert.equal(archiveTsaHoldCases.format,'original-archive-tsa-hold-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-archive-tsa-hold')
  .map(x=>[x.id,x.expected]),archiveTsaHoldCases.cases.map(x=>[x.id,x.expected]));
const retirementChain=json('vectors/raw-retirement-chain.json');
const retirementChainCases=json('vectors/raw-retirement-chain-cases.json');
assert.equal(retirementChain.format,'original-retirement-chain-corpus-v1');
assert.equal(retirementChainCases.format,'original-retirement-chain-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-retirement-chain')
  .map(x=>[x.id,x.expected]),retirementChainCases.cases.map(x=>[x.id,x.expected]));
const authorityRotation=json('vectors/raw-authority-rotation.json');
const authorityRotationCases=json('vectors/raw-authority-rotation-cases.json');
assert.equal(authorityRotation.format,'original-authority-rotation-corpus-v1');
assert.equal(authorityRotationCases.format,'original-authority-rotation-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-authority-rotation')
  .map(x=>[x.id,x.expected]),authorityRotationCases.cases.map(x=>[x.id,x.expected]));
const historyRotation=json('vectors/raw-history-rotation.json');
const historyRotationCases=json('vectors/raw-history-rotation-cases.json');
assert.equal(historyRotation.format,'original-history-rotation-corpus-v1');
assert.equal(historyRotationCases.format,'original-history-rotation-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-history-rotation')
  .map(x=>[x.id,x.expected]),historyRotationCases.cases.map(x=>[x.id,x.expected]));
const inventoryRotation=json('vectors/raw-inventory-rotation.json');
const inventoryRotationCases=json('vectors/raw-inventory-rotation-cases.json');
assert.equal(inventoryRotation.format,'original-inventory-rotation-corpus-v1');
assert.equal(inventoryRotationCases.format,'original-inventory-rotation-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-inventory-rotation')
  .map(x=>[x.id,x.expected]),inventoryRotationCases.cases.map(x=>[x.id,x.expected]));
const archiveTransfer=json('vectors/raw-archive-transfer.json');
const archiveTransferCases=json('vectors/raw-archive-transfer-cases.json');
assert.equal(archiveTransfer.format,'original-archive-transfer-corpus-v1');
assert.equal(archiveTransferCases.format,'original-archive-transfer-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-archive-transfer')
  .map(x=>[x.id,x.expected]),archiveTransferCases.cases.map(x=>[x.id,x.expected]));
const transferObserver=json('vectors/raw-transfer-observer.json');
const transferObserverCases=json('vectors/raw-transfer-observer-cases.json');
assert.equal(transferObserver.format,'original-transfer-observer-corpus-v1');
assert.equal(transferObserverCases.format,'original-transfer-observer-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-transfer-observer')
  .map(x=>[x.id,x.expected]),transferObserverCases.cases.map(x=>[x.id,x.expected]));
const preservationErs=json('vectors/raw-preservation-ers.json');
const preservationErsCases=json('vectors/raw-preservation-ers-cases.json');
assert.equal(preservationErs.format,'original-preservation-ers-corpus-v1');
assert.equal(preservationErsCases.format,'original-preservation-ers-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-preservation-ers')
  .map(x=>[x.id,x.expected]),preservationErsCases.cases.map(x=>[x.id,x.expected]));
const preservationContinuity=json('vectors/raw-preservation-continuity.json');
const preservationContinuityCases=json('vectors/raw-preservation-continuity-cases.json');
assert.equal(preservationContinuity.format,'original-preservation-continuity-corpus-v1');
assert.equal(preservationContinuityCases.format,'original-preservation-continuity-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-preservation-continuity')
  .map(x=>[x.id,x.expected]),preservationContinuityCases.cases.map(x=>[x.id,x.expected]));
const laterRotation=json('vectors/raw-later-rotation.json');
const laterRotationCases=json('vectors/raw-later-rotation-cases.json');
assert.equal(laterRotation.format,'original-later-rotation-corpus-v1');
assert.equal(laterRotationCases.format,'original-later-rotation-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-later-rotation')
  .map(x=>[x.id,x.expected]),laterRotationCases.cases.map(x=>[x.id,x.expected]));
const laterHeadChain=json('vectors/raw-later-head-chain.json');
const laterHeadChainCases=json('vectors/raw-later-head-chain-cases.json');
assert.equal(laterHeadChain.format,'original-later-head-chain-corpus-v1');
assert.equal(laterHeadChainCases.format,'original-later-head-chain-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-later-head-chain')
  .map(x=>[x.id,x.expected]),laterHeadChainCases.cases.map(x=>[x.id,x.expected]));
const custodyChained=json('vectors/raw-custody-chained.json');
const custodyChainedCases=json('vectors/raw-custody-chained-cases.json');
assert.equal(custodyChained.format,'original-custody-chained-corpus-v1');
assert.equal(custodyChainedCases.format,'original-custody-chained-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-custody-chained')
  .map(x=>[x.id,x.expected]),custodyChainedCases.cases.map(x=>[x.id,x.expected]));
const deadlineWindow=json('vectors/raw-deadline-window.json');
const deadlineWindowCases=json('vectors/raw-deadline-window-cases.json');
assert.equal(deadlineWindow.format,'original-deadline-window-corpus-v1');
assert.equal(deadlineWindowCases.format,'original-deadline-window-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-deadline-window')
  .map(x=>[x.id,x.expected]),deadlineWindowCases.cases.map(x=>[x.id,x.expected]));
const monitorSuccession=json('vectors/raw-monitor-succession.json');
const monitorSuccessionCases=json('vectors/raw-monitor-succession-cases.json');
assert.equal(monitorSuccession.format,'original-monitor-succession-corpus-v1');
assert.equal(monitorSuccessionCases.format,'original-monitor-succession-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-monitor-succession')
  .map(x=>[x.id,x.expected]),monitorSuccessionCases.cases.map(x=>[x.id,x.expected]));
const custodyMonitors=json('vectors/raw-custody-monitors.json');
const custodyMonitorsCases=json('vectors/raw-custody-monitors-cases.json');
assert.equal(custodyMonitors.format,'original-custody-monitors-corpus-v1');
assert.equal(custodyMonitorsCases.format,'original-custody-monitors-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-custody-monitors')
  .map(x=>[x.id,x.expected]),custodyMonitorsCases.cases.map(x=>[x.id,x.expected]));
const retirementMonitors=json('vectors/raw-retirement-monitors.json');
const retirementMonitorsCases=json('vectors/raw-retirement-monitors-cases.json');
assert.equal(retirementMonitors.format,'original-retirement-monitors-corpus-v1');
assert.equal(retirementMonitorsCases.format,'original-retirement-monitors-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-retirement-monitors')
  .map(x=>[x.id,x.expected]),retirementMonitorsCases.cases.map(x=>[x.id,x.expected]));
const logKeySuccession=json('vectors/raw-log-key-succession.json');
const logKeySuccessionCases=json('vectors/raw-log-key-succession-cases.json');
assert.equal(logKeySuccession.format,'original-log-key-succession-corpus-v1');
assert.equal(logKeySuccessionCases.format,'original-log-key-succession-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-log-key-succession')
  .map(x=>[x.id,x.expected]),logKeySuccessionCases.cases.map(x=>[x.id,x.expected]));
const custodyLogKeys=json('vectors/raw-custody-log-keys.json');
const custodyLogKeysCases=json('vectors/raw-custody-log-keys-cases.json');
assert.equal(custodyLogKeys.format,'original-custody-log-keys-corpus-v1');
assert.equal(custodyLogKeysCases.format,'original-custody-log-keys-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-custody-log-keys')
  .map(x=>[x.id,x.expected]),custodyLogKeysCases.cases.map(x=>[x.id,x.expected]));
const retirementSuccessors=json('vectors/raw-retirement-successors.json');
const retirementSuccessorsCases=json('vectors/raw-retirement-successors-cases.json');
assert.equal(retirementSuccessors.format,'original-retirement-successors-corpus-v1');
assert.equal(retirementSuccessorsCases.format,'original-retirement-successors-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-retirement-successors')
  .map(x=>[x.id,x.expected]),retirementSuccessorsCases.cases.map(x=>[x.id,x.expected]));
const delegatedResponder=json('vectors/raw-mtc-delegated-responder.json');
const delegatedResponderCases=json('vectors/raw-mtc-delegated-responder-cases.json');
assert.equal(delegatedResponder.format,'original-mtc08-delegated-responder-der-v1');
assert.equal(delegatedResponderCases.format,'original-mtc08-delegated-responder-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-delegated-responder')
  .map(x=>[x.id,x.expected]),[...delegatedResponderCases.cases,...delegatedResponderCases.historyCases]
  .map(x=>[x.id,x.reason??x.expected]));
const relativeResponder=json('vectors/raw-relative-responder.json');
const relativeResponderCases=json('vectors/raw-relative-responder-cases.json');
assert.equal(relativeResponder.format,'original-mtc08-relative-responder-der-v1');
assert.equal(relativeResponderCases.format,'original-mtc08-relative-responder-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-relative-responder')
  .map(x=>[x.id,x.expected]),[...relativeResponderCases.cases,...relativeResponderCases.historyCases]
  .map(x=>[x.id,x.reason??x.expected]));
const indirectCrl=json('vectors/raw-indirect-crl.json');
const indirectCrlCases=json('vectors/raw-indirect-crl-cases.json');
assert.equal(indirectCrl.format,'original-indirect-crl-der-v1');
assert.equal(indirectCrlCases.format,'original-indirect-crl-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-indirect-crl')
  .map(x=>[x.id,x.expected]),[...indirectCrlCases.cases,...indirectCrlCases.historyCases]
  .map(x=>[x.id,x.reason??x.expected]));
const mtcIndirectCrl=json('vectors/raw-mtc-indirect-crl.json');
const mtcIndirectCrlCases=json('vectors/raw-mtc-indirect-crl-cases.json');
assert.equal(mtcIndirectCrl.format,'original-mtc08-indirect-crl-der-v1');
assert.equal(mtcIndirectCrlCases.format,'original-mtc08-indirect-crl-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-indirect-crl')
  .map(x=>[x.id,x.expected]),[...mtcIndirectCrlCases.cases,...mtcIndirectCrlCases.historyCases]
  .map(x=>[x.id,x.reason??x.expected]));
const responderCrl=json('vectors/raw-responder-crl.json');
const responderCrlCases=json('vectors/raw-responder-crl-cases.json');
assert.equal(responderCrl.format,'original-responder-crl-der-v1');
assert.equal(responderCrlCases.format,'original-responder-crl-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-responder-crl')
  .map(x=>[x.id,x.expected]),[...responderCrlCases.cases,...responderCrlCases.mtcCases,...responderCrlCases.historyCases]
  .map(x=>[x.id,x.reason??x.expected]));
const ordinaryHistoryDelegate=json('vectors/raw-ordinary-history-delegate.json');
const ordinaryHistoryDelegateCases=json('vectors/raw-ordinary-history-delegate-cases.json');
assert.equal(ordinaryHistoryDelegate.format,'original-ordinary-history-delegate-der-v1');
assert.equal(ordinaryHistoryDelegateCases.format,'original-ordinary-history-delegate-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-ordinary-history-delegate')
  .map(x=>[x.id,x.expected]),ordinaryHistoryDelegateCases.historyCases.map(x=>[x.id,x.expected]));
const rolloverCrl=json('vectors/raw-rollover-crl.json');
const rolloverCrlCases=json('vectors/raw-rollover-crl-cases.json');
assert.equal(rolloverCrl.format,'original-rollover-crl-der-v1');
assert.equal(rolloverCrlCases.format,'original-rollover-crl-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-rollover-crl')
  .map(x=>[x.id,x.expected]),[...rolloverCrlCases.cases,...rolloverCrlCases.historyCases]
  .map(x=>[x.id,x.reason??x.expected]));
const rolloverOcsp=json('vectors/raw-rollover-ocsp.json');
const rolloverOcspCases=json('vectors/raw-rollover-ocsp-cases.json');
assert.equal(rolloverOcsp.format,'original-rollover-ocsp-der-v1');
assert.equal(rolloverOcspCases.format,'original-rollover-ocsp-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-rollover-ocsp')
  .map(x=>[x.id,x.expected]),[...rolloverOcspCases.cases,...rolloverOcspCases.historyCases]
  .map(x=>[x.id,x.reason??x.expected]));
const rolloverDelegate=json('vectors/raw-rollover-delegate.json');
const rolloverDelegateCases=json('vectors/raw-rollover-delegate-cases.json');
assert.equal(rolloverDelegate.format,'original-rollover-delegate-der-v1');
assert.equal(rolloverDelegateCases.format,'original-rollover-delegate-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-rollover-delegate')
  .map(x=>[x.id,x.expected]),[...rolloverDelegateCases.cases,...rolloverDelegateCases.historyCases]
  .map(x=>[x.id,x.reason??x.expected]));
const rolloverDelta=json('vectors/raw-rollover-delta.json');
const rolloverDeltaCases=json('vectors/raw-rollover-delta-cases.json');
assert.equal(rolloverDelta.format,'original-rollover-delta-der-v1');
assert.equal(rolloverDeltaCases.format,'original-rollover-delta-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-rollover-delta')
  .map(x=>[x.id,x.expected]),rolloverDeltaCases.cases.map(x=>[x.id,x.reason??x.expected]));
const rolloverPartition=json('vectors/raw-rollover-partition.json');
const rolloverPartitionCases=json('vectors/raw-rollover-partition-cases.json');
assert.equal(rolloverPartition.format,'original-rollover-partition-der-v1');
assert.equal(rolloverPartitionCases.format,'original-rollover-partition-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-rollover-partition')
  .map(x=>[x.id,x.expected]),rolloverPartitionCases.cases.map(x=>[x.id,x.reason??x.expected]));
const tsaRollover=json('vectors/raw-tsa-rollover.json');
const tsaRolloverCases=json('vectors/raw-tsa-rollover-cases.json');
assert.equal(tsaRollover.format,'original-tsa-rollover-der-v1');
assert.equal(tsaRolloverCases.format,'original-tsa-rollover-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-tsa-rollover')
  .map(x=>[x.id,x.expected]),tsaRolloverCases.cases.map(x=>[x.id,x.expected]));
const indirectRollover=json('vectors/raw-indirect-rollover.json');
const indirectRolloverCases=json('vectors/raw-indirect-rollover-cases.json');
assert.equal(indirectRollover.format,'original-indirect-rollover-der-v1');
assert.equal(indirectRolloverCases.format,'original-indirect-rollover-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-indirect-rollover')
  .map(x=>[x.id,x.expected]),indirectRolloverCases.cases.map(x=>[x.id,x.reason??x.expected]));
const mtcIndirectRollover=json('vectors/raw-mtc-indirect-rollover.json');
const mtcIndirectRolloverCases=json('vectors/raw-mtc-indirect-rollover-cases.json');
assert.equal(mtcIndirectRollover.format,'original-mtc-indirect-rollover-der-v1');
assert.equal(mtcIndirectRolloverCases.format,'original-mtc-indirect-rollover-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-indirect-rollover')
  .map(x=>[x.id,x.expected]),[...mtcIndirectRolloverCases.cases,...mtcIndirectRolloverCases.historyCases]
  .map(x=>[x.id,x.reason??x.expected]));
const historyIndirectRollover=json('vectors/raw-history-indirect-rollover.json');
assert.equal(historyIndirectRollover.format,'original-history-indirect-rollover-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-history-indirect-rollover')
  .map(x=>[x.id,x.expected]),historyIndirectRollover.cases.map(x=>[x.id,x.expected]));
const indirectDelta=json('vectors/raw-indirect-delta.json');
const indirectDeltaCases=json('vectors/raw-indirect-delta-cases.json');
assert.equal(indirectDelta.format,'original-indirect-delta-der-v1');
assert.equal(indirectDeltaCases.format,'original-indirect-delta-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-indirect-delta')
  .map(x=>[x.id,x.expected]),indirectDeltaCases.cases.map(x=>[x.id,x.reason??x.expected]));
const mtcIndirectDelta=json('vectors/raw-mtc-indirect-delta.json');
const mtcIndirectDeltaCases=json('vectors/raw-mtc-indirect-delta-cases.json');
assert.equal(mtcIndirectDelta.format,'original-mtc-indirect-delta-der-v1');
assert.equal(mtcIndirectDeltaCases.format,'original-mtc-indirect-delta-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-indirect-delta')
  .map(x=>[x.id,x.expected]),mtcIndirectDeltaCases.cases.map(x=>[x.id,x.reason??x.expected]));
const reasonCrl=json('vectors/raw-reason-crl.json');
const reasonCrlCases=json('vectors/raw-reason-crl-cases.json');
assert.equal(reasonCrl.format,'original-reason-crl-der-v1');
assert.equal(reasonCrlCases.format,'original-reason-crl-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-reason-crl')
  .map(x=>[x.id,x.expected]),reasonCrlCases.cases.map(x=>[x.id,x.reason??x.expected]));
const caPartition=json('vectors/raw-ca-partition.json');
const caPartitionCases=json('vectors/raw-ca-partition-cases.json');
assert.equal(caPartition.format,'original-ca-partition-der-v1');
assert.equal(caPartitionCases.format,'original-ca-partition-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-ca-partition')
  .map(x=>[x.id,x.expected]),caPartitionCases.cases.map(x=>[x.id,x.reason??x.expected]));
const expiredCerts=json('vectors/raw-expired-certs.json');
const expiredCertsCases=json('vectors/raw-expired-certs-cases.json');
assert.equal(expiredCerts.format,'original-expired-certs-der-v1');
assert.equal(expiredCertsCases.format,'original-expired-certs-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-expired-certs')
  .map(x=>[x.id,x.expected]),[...expiredCertsCases.cases,...expiredCertsCases.historyCases].map(x=>[x.id,x.reason??x.expected]));
const archiveCutoff=json('vectors/raw-archive-cutoff.json');
const archiveCutoffCases=json('vectors/raw-archive-cutoff-cases.json');
assert.equal(archiveCutoff.format,'original-archive-cutoff-der-v1');
assert.equal(archiveCutoffCases.format,'original-archive-cutoff-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-archive-cutoff')
  .map(x=>[x.id,x.expected]),[...archiveCutoffCases.cases,...archiveCutoffCases.historyCases].map(x=>[x.id,x.reason??x.expected]));
const mtcExpiry=json('vectors/raw-mtc-expiry.json');
const mtcExpiryCases=json('vectors/raw-mtc-expiry-cases.json');
assert.equal(mtcExpiry.format,'original-mtc-expiry-der-v1');
assert.equal(mtcExpiryCases.format,'original-mtc-expiry-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-expiry')
  .map(x=>[x.id,x.expected]),[...mtcExpiryCases.cases,...mtcExpiryCases.historyCases].map(x=>[x.id,x.reason??x.expected]));
const toBeRevoked=json('vectors/raw-to-be-revoked.json');
const toBeRevokedCases=json('vectors/raw-to-be-revoked-cases.json');
assert.equal(toBeRevoked.format,'original-to-be-revoked-der-v1');
assert.equal(toBeRevokedCases.format,'original-to-be-revoked-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-to-be-revoked')
  .map(x=>[x.id,x.expected]),[...toBeRevokedCases.cases,...toBeRevokedCases.historyCases].map(x=>[x.id,x.reason??x.expected]));
for(const [file,format] of [['raw-announced-revocations','announced-revocations-v1'],['raw-hold-beside-group','hold-beside-group-v1']]){
  const corpus=json(`vectors/${file}.json`);
  assert.equal(corpus.format,format);
  assert.equal(new Set(corpus.cases.map(x=>x.id)).size,corpus.cases.length);
  const objects=new Map();
  for(const [id,item] of Object.entries(corpus.objects)){
    const bytes=item.parts?Buffer.concat(item.parts.map(part=>{
      assert.ok(objects.has(part),part);
      return objects.get(part);
    })):item.deflateBase64===undefined?Buffer.from(item.base64,'base64'):
      inflateRawSync(Buffer.from(item.deflateBase64,'base64'),{maxOutputLength:item.bytes});
    assert.equal(bytes.length,item.bytes,id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'),id);
    objects.set(id,bytes);
  }
}
const revokedGroups=json('vectors/raw-revoked-groups.json');
const revokedGroupsCases=json('vectors/raw-revoked-groups-cases.json');
assert.equal(revokedGroups.format,'original-revoked-groups-der-v1');
assert.equal(revokedGroupsCases.format,'original-revoked-groups-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-revoked-groups')
  .map(x=>[x.id,x.expected]),[...revokedGroupsCases.cases,...revokedGroupsCases.historyCases].map(x=>[x.id,x.reason??x.expected]));
const crlScopeExtensions=json('vectors/raw-crl-scope-extensions.json');
const crlScopeExtensionsCases=json('vectors/raw-crl-scope-extensions-cases.json');
assert.equal(crlScopeExtensions.format,'original-crl-scope-extensions-der-v1');
assert.equal(crlScopeExtensionsCases.format,'original-crl-scope-extensions-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-crl-scope-extensions')
  .map(x=>[x.id,x.expected]),crlScopeExtensionsCases.cases.map(x=>[x.id,x.reason??x.expected]));
const noRevAvail=json('vectors/raw-no-rev-avail.json');
const noRevAvailCases=json('vectors/raw-no-rev-avail-cases.json');
assert.equal(noRevAvail.format,'original-no-rev-avail-der-v1');
assert.equal(noRevAvailCases.format,'original-no-rev-avail-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-no-rev-avail')
  .map(x=>[x.id,x.expected]),[...noRevAvailCases.cases,...noRevAvailCases.historyCases].map(x=>[x.id,x.reason??x.expected]));
const wrapperCases=json('vectors/raw-wrapper-mapping-cases.json');
assert.equal(wrapperCases.format,'original-wrapper-mapping-cases-v1');
for(const f of ['cades','jades','pades'])assert.equal(json(`vectors/raw-wrapper-${f}.json`).format,`original-wrapper-${f}-corpus-v1`);
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-wrapper-mapping')
  .map(x=>[x.id,x.expected]),wrapperCases.cases.map(x=>[x.id,x.reason]));
const criticalFreshest=json('vectors/raw-critical-freshest.json');
const criticalFreshestCases=json('vectors/raw-critical-freshest-cases.json');
assert.equal(criticalFreshest.format,'original-critical-freshest-der-v1');
assert.equal(criticalFreshestCases.format,'original-critical-freshest-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-critical-freshest')
  .map(x=>[x.id,x.expected]),criticalFreshestCases.cases.map(x=>[x.id,x.reason??x.expected]));
const keyUsageCases=json('vectors/raw-private-key-usage-cases.json');
const signerKeyUsageCases=json('vectors/raw-signer-key-usage-cases.json');
assert.equal(json('vectors/raw-private-key-usage.json').format,'original-private-key-usage-der-v1');
assert.equal(keyUsageCases.format,'original-private-key-usage-cases-v1');
assert.equal(signerKeyUsageCases.format,'original-signer-key-usage-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-private-key-usage')
  .map(x=>[x.id,x.expected]),keyUsageCases.cases.map(x=>[x.id,x.reason??x.expected]));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-signer-key-usage')
  .map(x=>[x.id,x.expected]),signerKeyUsageCases.cases.map(x=>[x.id,x.reason??x.expected]));
const caKeyUsageCases=json('vectors/raw-ca-key-usage-cases.json');
assert.equal(json('vectors/raw-ca-key-usage.json').format,'original-ca-key-usage-der-v1');
assert.equal(caKeyUsageCases.format,'original-ca-key-usage-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-ca-key-usage')
  .map(x=>[x.id,x.expected]),caKeyUsageCases.cases.map(x=>[x.id,x.reason??x.expected]));
const signerCriticalCases=json('vectors/raw-signer-critical-cases.json');
assert.equal(json('vectors/raw-signer-critical.json').format,'original-signer-critical-der-v1');
assert.equal(signerCriticalCases.format,'original-signer-critical-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-signer-critical')
  .map(x=>[x.id,x.expected]),[...signerCriticalCases.cases,...signerCriticalCases.historyCases].map(x=>[x.id,x.reason??x.expected]));
const signerValidityCases=json('vectors/raw-signer-validity-cases.json');
assert.equal(json('vectors/raw-signer-validity.json').format,'original-signer-validity-corpus-v1');
assert.equal(signerValidityCases.format,'original-signer-validity-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-signer-validity')
  .map(x=>[x.id,x.expected]),signerValidityCases.cases.map(x=>[x.id,x.reason??x.expected]));
const timestampDelayCases=json('vectors/raw-timestamp-delay-cases.json');
assert.equal(json('vectors/raw-timestamp-delay.json').format,'original-timestamp-delay-corpus-v1');
assert.equal(timestampDelayCases.format,'original-timestamp-delay-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-timestamp-delay')
  .map(x=>[x.id,x.expected]),timestampDelayCases.cases.map(x=>[x.id,x.reason??x.expected]));
const signerEkuCases=json('vectors/raw-signer-eku-cases.json');
assert.equal(json('vectors/raw-signer-eku.json').format,'original-signer-eku-corpus-v1');
assert.equal(signerEkuCases.format,'original-signer-eku-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-signer-eku')
  .map(x=>[x.id,x.expected]),signerEkuCases.cases.map(x=>[x.id,x.reason??x.expected]));
const signerEkuRelativeCases=json('vectors/raw-signer-eku-relative-cases.json');
assert.equal(json('vectors/raw-signer-eku-relative.json').format,'original-signer-eku-relative-corpus-v1');
assert.equal(signerEkuRelativeCases.format,'original-signer-eku-relative-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-signer-eku-relative')
  .map(x=>[x.id,x.expected]),signerEkuRelativeCases.cases.map(x=>[x.id,x.reason??x.expected]));
const tsaOcspDelegated=json('vectors/raw-tsa-ocsp-delegated.json');
const tsaOcspDelegatedCases=json('vectors/raw-tsa-ocsp-delegated-cases.json');
assert.equal(tsaOcspDelegated.format,'original-tsa-ocsp-delegated-corpus-v1');
assert.equal(tsaOcspDelegatedCases.format,'original-tsa-ocsp-delegated-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-tsa-ocsp-delegated')
  .map(x=>[x.id,x.expected]),tsaOcspDelegatedCases.cases.map(x=>[x.id,x.expected]));
const tsaOcsp=json('vectors/raw-archive-tsa-ocsp.json');
const tsaOcspCases=json('vectors/raw-archive-tsa-ocsp-cases.json');
assert.equal(tsaOcsp.format,'original-archive-tsa-ocsp-corpus-v1');
assert.equal(tsaOcspCases.format,'original-archive-tsa-ocsp-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-archive-tsa-ocsp')
  .map(x=>[x.id,x.expected]),tsaOcspCases.cases.map(x=>[x.id,x.expected]));
const ersTsaStatus=json('vectors/raw-ers-tsa-status.json');
const ersTsaStatusCases=json('vectors/raw-ers-tsa-status-cases.json');
assert.equal(ersTsaStatus.format,'original-ers-tsa-status-corpus-v1');
assert.equal(ersTsaStatusCases.format,'original-ers-tsa-status-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-ers-tsa-status')
  .map(x=>[x.id,x.expected]),ersTsaStatusCases.cases.map(x=>[x.id,x.reason??x.expected]));
const mldsaTsaCrl=json('vectors/raw-mldsa-tsa-crl.json');
const mldsaTsaCrlCases=json('vectors/raw-mldsa-tsa-crl-cases.json');
assert.equal(mldsaTsaCrl.format,'original-mldsa-tsa-crl-corpus-v1');
assert.equal(mldsaTsaCrlCases.format,'original-mldsa-tsa-crl-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mldsa-tsa-crl')
  .map(x=>[x.id,x.expected]),mldsaTsaCrlCases.cases.map(x=>[x.id,x.expected]));
const tsaStatus=json('vectors/raw-archive-tsa-status.json');
const tsaStatusCases=json('vectors/raw-archive-tsa-status-cases.json');
assert.equal(tsaStatus.format,'original-archive-tsa-status-corpus-v1');
assert.equal(tsaStatusCases.format,'original-archive-tsa-status-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-archive-tsa-status')
  .map(x=>[x.id,x.expected]),tsaStatusCases.cases.map(x=>[x.id,x.expected]));
const jadesGrowth=json('vectors/raw-jades-validation-data-growth.json');
const jadesGrowthCases=json('vectors/raw-jades-validation-data-growth-cases.json');
assert.equal(jadesGrowth.format,'original-jades-validation-data-growth-corpus-v1');
assert.equal(jadesGrowthCases.format,'original-jades-validation-data-growth-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-jades-validation-data-growth')
  .map(x=>[x.id,x.expected]),jadesGrowthCases.cases.map(x=>[x.id,x.expected]));
const growth=json('vectors/raw-validation-data-growth.json');
const growthCases=json('vectors/raw-validation-data-growth-cases.json');
assert.equal(growth.format,'original-validation-data-growth-corpus-v1');
assert.equal(growthCases.format,'original-validation-data-growth-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-validation-data-growth')
  .map(x=>[x.id,x.expected]),growthCases.cases.map(x=>[x.id,x.expected]));
const tsaRotation=json('vectors/raw-archive-tsa-rotation.json');
const tsaRotationCases=json('vectors/raw-archive-tsa-rotation-cases.json');
assert.equal(tsaRotation.format,'original-archive-tsa-rotation-corpus-v1');
assert.equal(tsaRotationCases.format,'original-archive-tsa-rotation-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-archive-tsa-rotation')
  .map(x=>[x.id,x.expected]),tsaRotationCases.cases.map(x=>[x.id,x.expected]));
const archiveSha512=json('vectors/raw-archive-sha512.json');
const archiveSha512Cases=json('vectors/raw-archive-sha512-cases.json');
assert.equal(archiveSha512.format,'original-archive-sha512-corpus-v1');
assert.equal(archiveSha512Cases.format,'original-archive-sha512-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-archive-sha512')
  .map(x=>[x.id,x.expected]),archiveSha512Cases.cases.map(x=>[x.id,x.expected]));
for(const v of archiveSha512Cases.cases){
  const group={cades:archiveSha512.cades.signedData,pades:archiveSha512.pades.pdf,jades:archiveSha512.jades.jws}[v.format];
  assert(group&&Object.hasOwn(group,v.item),v.id);
}
const ersSha512=json('vectors/raw-ers-sha512.json');
const ersSha512Cases=json('vectors/raw-ers-sha512-cases.json');
assert.equal(ersSha512.format,'original-ers-sha512-renewal-corpus-v1');
assert.equal(ersSha512Cases.format,'original-ers-sha512-renewal-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-ers-sha512')
  .map(x=>[x.id,x.expected]),ersSha512Cases.cases.map(x=>[x.id,x.reason??x.expected]));
for(const item of [ersSha512.object,...Object.values(ersSha512.records)]){
  const bytes=Buffer.from(item.base64,'base64');
  assert.equal(bytes.length,item.bytes);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256);
}
for(const v of ersSha512Cases.cases)assert(Object.hasOwn(ersSha512.records,v.record),v.id);
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-ers-sha512-timestamp')
  .map(x=>[x.id,x.expected]),ersSha512Cases.timestampCases.map(x=>[x.id,x.reason]));
const mtcConsistency=json('vectors/raw-mtc-consistency.json');
assert.equal(mtcConsistency.format,'original-mtc07-subtree-consistency-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-consistency')
  .map(x=>[x.id,x.expected]),mtcConsistency.cases.map(x=>[x.id,x.expected]));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-covering')
  .map(x=>[x.id,x.expected]),mtcConsistency.coveringCases.map(x=>[x.id,x.expected]));
for(const leaf of mtcConsistency.leafInputs){
  const original=Buffer.from(leaf.base64,'base64');
  assert.equal(createHash('sha256').update(Buffer.concat([Buffer.from([0]),original]))
    .digest('hex'),leaf.sha256,leaf.id);
}
for(const v of mtcConsistency.cases){
  for(const field of ['subtreeHashHex','rootHashHex'])
    assert(/^[a-f0-9]{64}$/.test(v[field]),v.id);
  assert(/^(?:[a-f0-9]{2})*$/.test(v.proofHex),v.id);
  if(v.expected==='VERIFIED')
    assert.equal(Buffer.from(v.proofHex,'hex').length%32,0,v.id);
}
const mtcLandmark=json('vectors/raw-mtc-landmark-publication.json');
assert.equal(mtcLandmark.format,'original-mtc07-landmark-publication-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-landmark-publication')
  .map(x=>[x.id,x.expected]),mtcLandmark.cases.map(x=>[x.id,x.expected]));
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-landmark-selection')
  .map(x=>[x.id,x.expected]),mtcLandmark.selectionCases.map(x=>[x.id,x.expected]));
for(const v of mtcLandmark.cases){
  const raw=Buffer.from(v.rawBase64,'base64');
  assert.equal(createHash('sha256').update(raw).digest('hex'),v.sha256,v.id);
}
const mtcRelative=json('vectors/raw-mtc-relative.json');
const mtcNote=json('vectors/raw-mtc-tlog-note.json');
const mtcNoteCases=json('vectors/raw-mtc-tlog-note-cases.json');
assert.equal(mtcNote.format,'original-mtc09-c2sp-v010-checkpoint-note-v1');
assert.equal(mtcNoteCases.format,'original-mtc09-c2sp-v010-checkpoint-note-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-tlog-note')
  .map(x=>[x.id,x.expected]),mtcNoteCases.cases.map(x=>[x.id,x.expected]));
for(const [id,item] of Object.entries(mtcNote.original)){
  const raw=Buffer.from(item.base64,'base64');
  assert.equal(raw.toString('base64'),item.base64,id);
  assert.equal(raw.length,item.bytes,id);
  assert.equal(createHash('sha256').update(raw).digest('hex'),item.sha256,id);
}
assert.equal(mtcNote.source.certificateSha256,mtcNote.certificate.sha256);
assert.equal(mtcNote.source.publicationSha256,mtcNote.publication.sha256);
const mtcNoteSigner=json('vectors/raw-mtc-tlog-note-signer.json');
const mtcNoteSignerCases=json('vectors/raw-mtc-tlog-note-signer-cases.json');
assert.equal(mtcNoteSigner.format,'original-mtc09-c2sp-v010-document-note-v1');
assert.equal(mtcNoteSignerCases.format,'original-mtc09-c2sp-v010-document-note-cases-v1');
assert.equal(mtcNoteSignerCases.corpus,'raw-mtc-tlog-note-signer.json');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-tlog-note-signer')
  .map(x=>[x.id,x.expected]),mtcNoteSignerCases.cases.map(x=>[x.id,x.expected]));
const noteSignerBytes=Buffer.from(mtcNoteSigner.note.base64,'base64');
assert.equal(noteSignerBytes.toString('base64'),mtcNoteSigner.note.base64);
assert.equal(noteSignerBytes.length,mtcNoteSigner.note.bytes);
assert.equal(createHash('sha256').update(noteSignerBytes).digest('hex'),mtcNoteSigner.note.sha256);
const noteSignerIssuance=json(`vectors/${mtcNoteSigner.source.issuanceCorpus}`);
const noteSignerDocuments=json(`vectors/${mtcNoteSigner.source.documentCorpus}`);
const noteSignerSha=item=>createHash('sha256').update(item).digest('hex');
assert.equal(noteSignerSha(Buffer.from(noteSignerIssuance.certificate.base64,'base64')),
  mtcNoteSigner.certificateSha256);
assert.equal(noteSignerSha(Buffer.from(noteSignerIssuance.publication.base64,'base64')),
  mtcNoteSigner.publicationSha256);
for(const [name,source] of [
  ['cades',Buffer.from(noteSignerDocuments.signedData.cades.base64,'base64')],
  ['cadesTimestamp',Buffer.from(noteSignerDocuments.signedData['cades-timestamp'].base64,'base64')],
  ['pades',Buffer.from(noteSignerDocuments.pdfs.pades.base64,'base64')],
  ['jades',Buffer.from(noteSignerDocuments.jws.jades.json)],
  ['jadesTimestamp',Buffer.from(noteSignerDocuments.jws['jades-timestamp'].json)]])
  assert.equal(noteSignerSha(source),mtcNoteSigner.originals[name],name);
for(const [index,row] of mtcNoteSigner.checkpointRows.entries()){
  const original=noteSignerIssuance.checkpoints[['ca','mirrorMl'][index]];
  assert(original,row.idHex);
  assert.equal(original.idHex,row.idHex);
  assert.equal(noteSignerSha(Buffer.from(original.message.base64,'base64')),
    row.messageSha256,row.idHex);
  assert.equal(noteSignerSha(Buffer.from(original.signature.base64,'base64')),
    row.signatureSha256,row.idHex);
}
const mtcOperators=json('vectors/raw-mtc-operator-quorum.json');
const mtcOperatorCases=json('vectors/raw-mtc-operator-quorum-cases.json');
assert.equal(mtcOperators.format,'original-mtc09-operator-quorum-v1');
assert.equal(mtcOperatorCases.format,'original-mtc09-operator-quorum-cases-v1');
assert.equal(mtcOperatorCases.corpus,'raw-mtc-operator-quorum.json');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-operator-quorum')
  .map(x=>[x.id,x.expected]),mtcOperatorCases.cases.map(x=>[x.id,x.expected]));
assert.equal(mtcOperators.source.certificateSha256,mtcNote.certificate.sha256);
assert.equal(mtcOperators.source.publicationSha256,mtcNote.publication.sha256);
assert.equal(mtcOperators.rootHashHex,mtcNote.expected.rootHashHex);
const mtcRelativeCases=json('vectors/raw-mtc-relative-cases.json');
assert.equal(mtcRelative.format,'frozen-original-mtc07-relative-proof-corpus-v1');
assert.equal(mtcRelativeCases.format,'original-mtc07-relative-issuance-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-relative-issuance')
  .map(x=>[x.id,x.expected]),mtcRelativeCases.cases.map(x=>[x.id,x.expected]));
const checkRelativeBytes=(item,id)=>{
  const raw=Buffer.from(item.base64,'base64');
  assert.equal(raw.toString('base64'),item.base64,id);
  assert.equal(raw.length,item.bytes,id);
  assert.equal(createHash('sha256').update(raw).digest('hex'),item.sha256,id);
};
for(const [id,item] of Object.entries(mtcRelative.objects))
  checkRelativeBytes(item,id);
checkRelativeBytes(mtcRelative.publication,'publication');
for(const [id,item] of Object.entries(mtcRelative.checkpoints)){
  checkRelativeBytes(item.message,`${id}: message`);
  checkRelativeBytes(item.signature,`${id}: signature`);
}
assert.equal(mtcRelative.policy.landmarkPublicationSha256,
  mtcRelative.publication.sha256);
for(const v of mtcRelativeCases.cases){
  if(v.certificate)assert(Object.hasOwn(mtcRelative.objects,v.certificate),v.id);
  for(const key of v.checkpointKeys??['ca','mirror'])
    assert(Object.hasOwn(mtcRelative.checkpoints,key),v.id);
}
const mtcMultileaf=json('vectors/raw-mtc-relative-multileaf.json');
const mtcMultileafCases=json('vectors/raw-mtc-relative-multileaf-cases.json');
assert.equal(mtcMultileaf.format,'frozen-original-mtc07-relative-multileaf-direct-v1');
assert.equal(mtcMultileafCases.format,'original-mtc07-relative-multileaf-direct-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-relative-multileaf')
  .map(x=>[x.id,x.expected]),mtcMultileafCases.cases.map(x=>[x.id,x.expected]));
checkRelativeBytes(mtcMultileaf.certificate,'multileaf certificate');
checkRelativeBytes(mtcMultileaf.publication,'multileaf publication');
assert.equal(mtcMultileaf.policy.landmarkPublicationSha256,
  mtcMultileaf.publication.sha256);
for(const entry of mtcMultileaf.logEntries){
  checkRelativeBytes(entry,entry.id);
  assert.equal(createHash('sha256').update(Buffer.concat([Buffer.from([0]),
    Buffer.from(entry.base64,'base64')])).digest('hex'),entry.leafSha256,entry.id);
}
for(const [id,item] of Object.entries(mtcMultileaf.checkpoints)){
  checkRelativeBytes(item.message,`${id}: message`);
  checkRelativeBytes(item.signature,`${id}: signature`);
}
assert.notEqual(mtcMultileaf.selectedSubtree.rootSha256,
  mtcMultileaf.reference.rootSha256);
assert(/^(?:[a-f0-9]{64})+$/.test(mtcMultileaf.selectedSubtree.proofHex));
const mtcLogConsistency=json('vectors/raw-mtc-log-consistency.json');
assert.equal(mtcLogConsistency.format,'frozen-original-rfc9162-mtc-log-consistency-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-log-consistency')
  .map(x=>[x.id,x.expected]),mtcLogConsistency.cases.map(x=>[x.id,x.expected]));
for(const item of mtcLogConsistency.leafInputs){
  const raw=Buffer.from(item.base64,'base64');
  assert.equal(raw.toString('base64'),item.base64,item.id);
  assert.equal(raw.length,item.bytes,item.id);
  assert.equal(createHash('sha256').update(Buffer.concat([Buffer.from([0]),raw]))
    .digest('hex'),item.leafSha256,item.id);
}
for(const item of mtcLogConsistency.cases){
  for(const field of ['firstRootHex','secondRootHex'])
    assert(/^[a-f0-9]{64}$/.test(item[field]),item.id);
  assert(/^(?:[a-f0-9]{2})*$/.test(item.proofHex),item.id);
}
const mtcLater=json('vectors/raw-mtc-later-checkpoint.json');
const mtcLaterCases=json('vectors/raw-mtc-later-checkpoint-cases.json');
assert.equal(mtcLater.format,'frozen-original-mtc07-later-checkpoint-corpus-v1');
assert.equal(mtcLaterCases.format,'original-mtc07-later-checkpoint-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-later-checkpoint')
  .map(x=>[x.id,x.expected]),mtcLaterCases.cases.map(x=>[x.id,x.expected]));
checkRelativeBytes(mtcLater.certificate,'later certificate');
checkRelativeBytes(mtcLater.publication,'later publication');
assert.equal(mtcLater.policy.landmarkPublicationSha256,
  mtcLater.publication.sha256);
for(const entry of mtcLater.logEntries){
  checkRelativeBytes(entry,entry.id);
  assert.equal(createHash('sha256').update(Buffer.concat([Buffer.from([0]),
    Buffer.from(entry.base64,'base64')])).digest('hex'),entry.leafSha256,entry.id);
}
for(const [id,item] of Object.entries(mtcLater.checkpoints)){
  checkRelativeBytes(item.message,`${id}: message`);
  checkRelativeBytes(item.signature,`${id}: signature`);
}
for(const [id,hex] of Object.entries(mtcLater.logConsistency))
  assert(/^(?:[a-f0-9]{64})+$/.test(hex),id);
for(const vector of mtcLaterCases.cases){
  for(const item of vector.signatures){
    assert(Object.hasOwn(mtcLater.checkpoints,item.key),vector.id);
    if(item.proof)assert(Object.hasOwn(mtcLater.logConsistency,item.proof),vector.id);
  }
}
const activeSet=json('vectors/raw-mtc-active-subtree-set.json');
const activeCases=json('vectors/raw-mtc-active-subtree-cases.json');
assert.equal(activeSet.format,'frozen-original-mtc07-active-subtree-set-v1');
assert.equal(activeCases.format,'original-mtc07-active-subtree-admission-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-active-subtrees')
  .map(x=>[x.id,x.expected]),activeCases.cases.map(x=>[x.id,x.expected]));
for(const [id,item] of Object.entries(activeSet.publications)){
  checkRelativeBytes(item,`${id}: publication`);
  assert(activeSet.sourceCorpora.includes(item.sourceCorpus),id);
  assert(/^[a-f0-9]{64}$/.test(item.referenceRootHex),id);
  const source=item.sourceCorpus==='raw-mtc-later-checkpoint.json'?
    mtcLater:mtcMultileaf;
  for(const key of item.checkpointKeys)
    assert(Object.hasOwn(source.checkpoints,key),`${id}: ${key}`);
  for(const row of item.subtrees){
    assert(/^[a-f0-9]{64}$/.test(row.subtreeHashHex),id);
    assert(/^(?:[a-f0-9]{64})*$/.test(row.proofHex),id);
  }
}
for(const vector of activeCases.cases){
  assert(Object.hasOwn(activeSet.publications,vector.publication),vector.id);
  for(const field of ['evidenceSet','previousPublication','previousEvidenceSet'])
    if(vector[field])assert(Object.hasOwn(activeSet.publications,vector[field]),vector.id);
}
const ldpCorpus=json('vectors/raw-mtc-ldp.json');
const ldpCases=json('vectors/raw-mtc-ldp-cases.json');
assert.equal(ldpCorpus.format,'original-mtc-ldp00-response-corpus-v1');
assert.equal(ldpCases.format,'original-mtc-ldp00-response-cases-v1');
assert.equal(ldpCases.corpus,'raw-mtc-ldp.json');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='raw-mtc-ldp')
  .map(x=>[x.id,x.expected]),ldpCases.cases.map(x=>[x.id,x.reason??x.expected]));
assert.equal(createHash('sha256').update(readFileSync(join(root,'vectors',
  ldpCorpus.sourceCorpus))).digest('hex'),ldpCorpus.sourceCorpusSha256);
for(const [name,item] of Object.entries({certificate:ldpCorpus.certificate,
  ...ldpCorpus.responses}))checkRelativeBytes(item,`ldp ${name}`);
assert.equal(ldpCorpus.responseLengthBoundary.atLimitBytes,
  2*(2**24-1)+(2**16-1)+8);
assert.equal(ldpCorpus.responseLengthBoundary.overLimitBytes,
  ldpCorpus.responseLengthBoundary.atLimitBytes+1);
for(const field of ['atLimitSha256','overLimitSha256'])
  assert(/^[a-f0-9]{64}$/.test(ldpCorpus.responseLengthBoundary[field]));
for(const vector of ldpCases.cases)
  assert(Object.hasOwn(ldpCorpus.responses,vector.response),vector.id);
const relativeDocument=json('vectors/raw-ldp-relative-document-status.json');
const relativeDocumentCases=json('vectors/raw-ldp-relative-document-status-cases.json');
assert.equal(relativeDocument.format,'original-ldp-relative-document-status-v1');
assert.equal(relativeDocumentCases.format,'original-ldp-relative-document-status-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='ldp-relative-document-status')
  .map(x=>[x.id,x.expected]),relativeDocumentCases.cases.map(x=>[x.id,x.expected]));
for(const [id,item] of Object.entries({document:relativeDocument.document,
  ...relativeDocument.certificates,...relativeDocument.records,...relativeDocument.responses,
  ...relativeDocument.signedData,...relativeDocument.pdfs,
  landmarkPublication:relativeDocument.source.landmarkPublication}))
  checkRelativeBytes(item,`relative document ${id}`);
for(const [id,item] of Object.entries(relativeDocument.jws)){
  assert.equal(Buffer.byteLength(item.json),item.bytes,id);
  assert.equal(createHash('sha256').update(item.json).digest('hex'),item.sha256,id);
}
assert.equal(relativeDocument.ldpPolicy.landmarkPublicationSha256,
  relativeDocument.source.landmarkPublication.sha256);
assert.equal(relativeDocument.status.recordSha256,relativeDocument.records.good.sha256);
const relativeArchive=json('vectors/raw-ldp-relative-document-archive.json');
const relativeArchiveCases=json('vectors/raw-ldp-relative-document-archive-cases.json');
assert.equal(relativeArchive.format,'original-ldp-relative-document-archive-v1');
assert.equal(relativeArchive.baseCorpus,'raw-ldp-relative-document-status.json');
assert.equal(relativeArchiveCases.format,'original-ldp-relative-document-archive-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='ldp-relative-document-archive')
  .map(x=>[x.id,x.expected]),relativeArchiveCases.cases.map(x=>[x.id,x.expected]));
for(const [format,group] of [['cades',relativeArchive.signedData],['pades',relativeArchive.pdfs]])
  for(const [id,item] of Object.entries(group))
    checkRelativeBytes(item,`relative archive ${format} ${id}`);
for(const [id,item] of Object.entries(relativeArchive.jws)){
  assert.equal(Buffer.byteLength(item.json),item.bytes,id);
  assert.equal(createHash('sha256').update(item.json).digest('hex'),item.sha256,id);
}
const relativeErs=json('vectors/raw-ldp-relative-document-ers.json');
const relativeErsCases=json('vectors/raw-ldp-relative-document-ers-cases.json');
assert.equal(relativeErs.format,'original-ldp-relative-document-ers-v1');
assert.equal(relativeErs.baseCorpus,'raw-ldp-relative-document-status.json');
assert.equal(relativeErs.archiveCorpus,'raw-ldp-relative-document-archive.json');
assert.equal(relativeErsCases.format,'original-ldp-relative-document-ers-cases-v1');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='ldp-relative-document-ers')
  .map(x=>[x.id,x.expected]),relativeErsCases.cases.map(x=>[x.id,x.expected]));
for(const [id,item] of Object.entries(relativeErs.signedData))
  checkRelativeBytes(item,`relative ERS ${id}`);
const relativeRetirement=json('vectors/coherent-relative-retirement.json');
assert.equal(relativeRetirement.format,'original-coherent-relative-retirement-v1');
assert.equal(relativeRetirement.baseCorpus,'raw-ldp-relative-document-status.json');
assert.equal(relativeRetirement.ersCorpus,'raw-ldp-relative-document-ers.json');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='coherent-relative-retirement')
  .map(x=>[x.id,x.expected]),relativeRetirement.cases.map(x=>[x.id,x.expected]));
assert.equal(relativeRetirement.authority.documentSha256,relativeDocument.document.sha256);
assert.equal(relativeRetirement.statusHistory.sourceRecordSha256,
  relativeDocument.records.direct.sha256);
assert.equal(relativeRetirement.retirement.originals.document.sha256,
  relativeDocument.document.sha256);
assert.equal(relativeRetirement.retirement.originals['document-signature'].sha256,
  relativeErs.signedData.good.sha256);
assert.equal(relativeRetirement.retirement.originals['historical-status'].sha256,
  relativeDocument.records.good.sha256);
assert.equal(relativeRetirement.retirement.originals['historical-status-direct'].sha256,
  relativeDocument.records.direct.sha256);
const checkRelativeSigned=(item,id)=>{
  const raw=Buffer.from(item.rawBase64,'base64');
  const signature=Buffer.from(item.signatureBase64,'base64');
  assert.equal(createHash('sha256').update(raw).digest('hex'),item.rawSha256,id);
  assert.equal(signature.length,64,id);
  assert.equal(createHash('sha256').update(signature).digest('hex'),
    item.signatureSha256,id);
};
for(const [id,item] of Object.entries(relativeRetirement.authority.objects))
  checkRelativeSigned(item,`relative retirement authority ${id}`);
assert.equal(relativeRetirement.authority.alternateSigner.certificateSha256,
  relativeDocument.certificates.responder.sha256);
assert.equal(relativeRetirement.authority.alternateSigner.documentSha256,
  relativeDocument.document.sha256);
for(const [id,item] of Object.entries(relativeRetirement.authority.alternateSigner.objects))
  checkRelativeSigned(item,`relative retirement other signer ${id}`);
for(const [id,item] of Object.entries(relativeRetirement.publication.entries))
  checkRelativeBytes(item,`relative retirement entry ${id}`);
checkRelativeBytes(relativeRetirement.publication.proof,'relative retirement proof');
for(const item of [relativeRetirement.publication.head,relativeRetirement.publication.monitor,
  relativeRetirement.statusHistory.resolutionHead.head,
  relativeRetirement.statusHistory.resolutionHead.monitor,
  relativeRetirement.retirement.manifest])checkRelativeSigned(item,'relative retirement signed record');
for(const [id,item] of Object.entries(relativeRetirement.retirement.originals))
  checkRelativeBytes(item,`relative retirement original ${id}`);
for(const [id,item] of Object.entries(relativeRetirement.retirement.receipts))
  checkRelativeSigned(item,`relative retirement receipt ${id}`);
assert.equal(Object.keys(relativeRetirement.retirement.receipts).length,29);
const delegatedRetirement=json('vectors/coherent-relative-delegated-retirement.json');
assert.equal(delegatedRetirement.format,'original-coherent-delegated-retirement-v1');
assert.equal(delegatedRetirement.originalCorpus,'coherent-relative-retirement.json');
assert.equal(delegatedRetirement.delegatedCorpus,'raw-external-responder-history.json');
assert.deepEqual(json('cases.json').cases.filter(x=>x.component==='coherent-relative-delegated-retirement')
  .map(x=>[x.id,x.expected]),delegatedRetirement.cases.map(x=>[x.id,x.expected]));
assert.equal(delegatedRetirement.expected.itemCount,31);
assert.equal(delegatedRetirement.cases.length,19);
assert.equal(delegatedRetirement.cases.find(x=>x.id==='delegated-retirement-joint-direct-only')
  .reasons[0].scope,delegatedRetirement.expected.supplementalStatusScope);
assert.equal(delegatedRetirement.cases.find(x=>x.id==='delegated-retirement-joint-delegated-only')
  .reasons[0].scope,delegatedRetirement.expected.documentStatusScope);
assert.equal(Object.keys(delegatedRetirement.receipts).length,31);
checkRelativeSigned(delegatedRetirement.manifest,'delegated retirement inventory');
for(const [id,item] of Object.entries(delegatedRetirement.receipts))
  checkRelativeSigned(item,`delegated retirement receipt ${id}`);
for(const [id,item] of Object.entries(delegatedRetirement.addedOriginals))
  checkRelativeBytes(item,`delegated retirement original ${id}`);
assert.equal(delegatedRetirement.addedOriginals['delegated-status-publication-head'].sha256,
  createHash('sha256').update(Buffer.concat([
    Buffer.from(externalResponder.mtc.resolutionHead.head.rawBase64,'base64'),
    Buffer.from(externalResponder.mtc.resolutionHead.head.signatureBase64,'base64')])).digest('hex'));
assert.equal(delegatedRetirement.addedOriginals['delegated-status-monitor-observation'].sha256,
  createHash('sha256').update(Buffer.concat([
    Buffer.from(externalResponder.mtc.resolutionHead.monitor.rawBase64,'base64'),
    Buffer.from(externalResponder.mtc.resolutionHead.monitor.signatureBase64,'base64')])).digest('hex'));
const crossFormat=json('vectors/coherent-relative-cross-format-retirement.json');
const crossCases=json('vectors/coherent-relative-cross-format-retirement-cases.json');
assert.equal(crossFormat.format,'original-cross-format-relative-retirement-v1');
assert.equal(crossCases.format,'original-cross-format-relative-retirement-cases-v1');
assert.equal(crossFormat.baseCorpus,'raw-ldp-relative-document-status.json');
assert.equal(crossFormat.archiveCorpus,'raw-ldp-relative-document-archive.json');
assert.equal(crossFormat.priorCorpus,'coherent-relative-retirement.json');
assert.deepEqual(Object.keys(crossFormat.formats),['pades','jades']);
assert.deepEqual(json('cases.json').cases.filter(x=>
  x.component==='coherent-relative-cross-format-retirement').map(x=>[x.id,x.expected]),
crossCases.cases.map(x=>[x.id,x.expected]));
assert.equal(crossCases.cases.length,30);
for(const [id,item] of Object.entries(crossFormat.actions))
  if(!id.endsWith('-requirement'))checkRelativeSigned(item,`cross-format action ${id}`);
for(const item of crossFormat.publication.entries)
  checkRelativeBytes(item,'cross-format source entry');
checkRelativeSigned(crossFormat.publication.head,'cross-format source head');
checkRelativeSigned(crossFormat.publication.monitor,'cross-format source monitor');
checkRelativeBytes(crossFormat.publication.proof,'cross-format source proof');
for(const [id,item] of Object.entries(crossFormat.sharedOriginals))
  checkRelativeBytes(item,`cross-format shared original ${id}`);
for(const [format,selected] of Object.entries(crossFormat.formats)){
  assert.equal(selected.policy.signatureForm,'embedded',format);
  assert.equal(selected.policy.required.some(x=>x.role==='detached-signature'),false,format);
  assert.equal(Object.keys(selected.receipts).length,30,format);
  checkRelativeSigned(selected.manifest,`cross-format ${format} inventory`);
  for(const [id,item] of Object.entries(selected.receipts))
    checkRelativeSigned(item,`cross-format ${format} receipt ${id}`);
  for(const [id,item] of Object.entries(selected.originals))
    checkRelativeBytes(item,`cross-format ${format} original ${id}`);
}
const crossTransfer=json('vectors/coherent-relative-cross-format-transfer.json');
const crossTransferCases=json('vectors/coherent-relative-cross-format-transfer-cases.json');
assert.equal(crossTransfer.format,'original-cross-format-transfer-claims-v1');
assert.equal(crossTransferCases.format,'original-cross-format-transfer-cases-v1');
assert.equal(crossTransfer.sourceCorpus,'vectors/coherent-relative-cross-format-retirement.json');
assert.equal(crossTransferCases.sourceCorpus,'vectors/coherent-relative-cross-format-transfer.json');
assert.deepEqual(Object.keys(crossTransfer.formats),['pades','jades']);
assert.equal(crossTransferCases.cases.length,20);
const crossTransferExpected=row=>row.expectedError??(
  row.expectedObservation==='REJECTED'?'REJECTED':
    row.expectedResponsibility==='INDETERMINATE'||
    row.expectedObservation==='INDETERMINATE'?'INDETERMINATE':'BOUND_CLAIMS');
assert.deepEqual(json('cases.json').cases.filter(x=>
  x.component==='coherent-relative-cross-format-transfer').map(x=>[x.id,x.expected]),
crossTransferCases.cases.map(x=>[x.id,crossTransferExpected(x)]));
for(const [format,selected] of Object.entries(crossTransfer.formats)){
  const setRaw=Buffer.from(selected.requiredSetRawBase64,'base64');
  const set=JSON.parse(setRaw.toString('utf8'));
  assert.equal(setRaw.toString('utf8'),JSON.stringify(set));
  assert.equal(createHash('sha256').update(setRaw).digest('hex'),selected.requiredSetSha256);
  assert.equal(set.items.length,30);
  assert.deepEqual(set.items,JSON.parse(Buffer.from(crossFormat.formats[format]
    .manifest.rawBase64,'base64').toString('utf8')).items);
  assert(set.selectedAt<selected.retiredAt);
  for(const item of [...Object.values(selected.handoffs),
    ...Object.values(selected.observations)]){
    const raw=Buffer.from(item.rawBase64,'base64');
    assert.equal(createHash('sha256').update(raw).digest('hex'),item.rawSha256);
    if(item.signatureBase64)assert.equal(Buffer.from(item.signatureBase64,'base64').length,64);
    else {
      assert.equal(Buffer.from(item.predecessorSignatureBase64,'base64').length,64);
      assert.equal(Buffer.from(item.successorSignatureBase64,'base64').length,64);
    }
  }
}
const crossSuccessor=json('vectors/coherent-relative-cross-format-successor.json');
const crossSuccessorCases=json('vectors/coherent-relative-cross-format-successor-cases.json');
assert.equal(crossSuccessor.format,'original-cross-format-successor-transfer-v1');
assert.equal(crossSuccessorCases.format,'original-cross-format-successor-cases-v1');
assert.equal(crossSuccessor.sourceCorpus,'vectors/coherent-relative-cross-format-transfer.json');
assert.equal(crossSuccessor.retirementCorpus,'vectors/coherent-relative-cross-format-retirement.json');
assert.equal(crossSuccessorCases.sourceCorpus,'vectors/coherent-relative-cross-format-successor.json');
assert.deepEqual(Object.keys(crossSuccessor.formats),['pades','jades']);
assert.equal(crossSuccessorCases.cases.length,20);
const crossSuccessorExpected=row=>row.expectedError??(
  row.expectedObservation==='REJECTED'?'REJECTED':
    row.expectedResponsibility==='INDETERMINATE'||
    row.expectedObservation==='INDETERMINATE'?'INDETERMINATE':'BOUND_CLAIMS');
assert.deepEqual(json('cases.json').cases.filter(x=>
  x.component==='coherent-relative-cross-format-successor').map(x=>[x.id,x.expected]),
crossSuccessorCases.cases.map(x=>[x.id,crossSuccessorExpected(x)]));
for(const [format,selected] of Object.entries(crossSuccessor.formats)){
  const old=crossTransfer.formats[format];
  const oldRaw=Buffer.from(old.requiredSetRawBase64,'base64');
  const newRaw=Buffer.from(selected.successorSet.rawBase64,'base64');
  const next=JSON.parse(newRaw.toString('utf8'));
  const manifest=Buffer.from(selected.manifestOriginal.base64,'base64');
  const sha=value=>createHash('sha256').update(value).digest('hex');
  assert.equal(selected.oldSetSha256,old.requiredSetSha256);
  assert.equal(selected.firstHandoffRawSha256,old.handoffs.first.rawSha256);
  assert.equal(selected.firstObservationRawSha256,old.observations.first.rawSha256);
  assert.equal(newRaw.length,selected.successorSet.bytes);
  assert.equal(sha(newRaw),selected.successorSet.sha256);
  assert.equal(newRaw.toString('utf8'),JSON.stringify(next));
  assert.equal(next.version,2);
  assert.equal(next.previousSetSha256,sha(oldRaw));
  assert.equal(next.selectedAt,crossSuccessor.claimedTimes.successorSelection);
  assert.equal(next.items.length,31);
  assert.deepEqual(next.items.filter(item=>item.id!=='retirement-manifest'),
    JSON.parse(oldRaw.toString('utf8')).items);
  checkRelativeBytes(selected.manifestOriginal,`cross-format ${format} successor manifest`);
  assert.equal(sha(manifest),next.items.find(item=>
    item.id==='retirement-manifest').sha256);
  assert(manifest.equals(Buffer.concat([Buffer.from(crossFormat.formats[format]
    .manifest.rawBase64,'base64'),Buffer.from(crossFormat.formats[format]
    .manifest.signatureBase64,'base64')])));
  for(const [name,item] of Object.entries(selected.signedRecords)){
    const raw=Buffer.from(item.rawBase64,'base64');
    assert.equal(raw.length,item.rawBytes,name);
    assert.equal(sha(raw),item.rawSha256,name);
    if(item.signatureBase64)assert.equal(Buffer.from(item.signatureBase64,'base64').length,64);
    else {
      assert.equal(Buffer.from(item.predecessorSignatureBase64,'base64').length,64);
      assert.equal(Buffer.from(item.successorSignatureBase64,'base64').length,64);
    }
  }
}
const newTimestamp=json('vectors/coherent-relative-cross-format-new-timestamp.json');
const newTimestampCases=json('vectors/coherent-relative-cross-format-new-timestamp-cases.json');
assert.equal(newTimestamp.format,'original-cross-format-new-timestamp-custody-v1');
assert.equal(newTimestampCases.format,'original-cross-format-new-timestamp-cases-v1');
assert.equal(newTimestamp.transferCorpus,'vectors/coherent-relative-cross-format-transfer.json');
assert.equal(newTimestamp.retirementCorpus,'vectors/coherent-relative-cross-format-retirement.json');
assert.equal(newTimestamp.archiveCorpus,'vectors/raw-ldp-relative-document-archive.json');
assert.equal(newTimestampCases.sourceCorpus,'vectors/coherent-relative-cross-format-new-timestamp.json');
assert.deepEqual(Object.keys(newTimestamp.formats),['pades','jades']);
assert.equal(newTimestampCases.cases.length,52);
const newTimestampExpected=row=>row.expectedError??
  row.expected??
  (row.expectedObservation==='REJECTED'?'REJECTED':
    row.expectedResponsibility==='INDETERMINATE'||
    row.expectedObservation==='INDETERMINATE'?'INDETERMINATE':'BOUND_CLAIMS');
assert.deepEqual(json('cases.json').cases.filter(x=>
  x.component==='coherent-relative-cross-format-new-timestamp').map(x=>[x.id,x.expected]),
newTimestampCases.cases.map(x=>[x.id,newTimestampExpected(x)]));
assert.equal(newTimestamp.claimedTimes.firstAcceptance,1796083209);
assert.equal(newTimestamp.claimedTimes.newTimestamp,1796083220);
assert.equal(newTimestamp.claimedTimes.manifestDeclaration,1796083221);
assert.equal(newTimestamp.claimedTimes.successorSelection,1796083222);
assert.equal(newTimestamp.claimedTimes.secondAcceptance,1796083270);
for(const [format,selected] of Object.entries(newTimestamp.formats)){
  const old=crossTransfer.formats[format];
  const oldRaw=Buffer.from(old.requiredSetRawBase64,'base64');
  const successorRaw=Buffer.from(selected.successorSet.rawBase64,'base64');
  const next=JSON.parse(successorRaw.toString('utf8'));
  const manifestRaw=Buffer.from(selected.manifest.rawBase64,'base64');
  const manifest=JSON.parse(manifestRaw.toString('utf8'));
  const signature=Buffer.from(selected.manifest.signatureBase64,'base64');
  const hash=value=>createHash('sha256').update(value).digest('hex');
  assert.equal(selected.oldSetSha256,old.requiredSetSha256);
  assert.equal(selected.firstHandoffRawSha256,old.handoffs.first.rawSha256);
  assert.equal(selected.firstObservationRawSha256,old.observations.first.rawSha256);
  assert.equal(successorRaw.length,selected.successorSet.bytes);
  assert.equal(hash(successorRaw),selected.successorSet.sha256);
  assert.equal(successorRaw.toString('utf8'),JSON.stringify(next));
  assert.equal(next.previousSetSha256,hash(oldRaw));
  assert.equal(next.selectedAt,newTimestamp.claimedTimes.successorSelection);
  assert.equal(next.items.length,35);
  assert.equal(manifest.items.length,34);
  assert.deepEqual(next.items.filter(item=>JSON.parse(oldRaw.toString('utf8')).items
    .some(oldItem=>oldItem.id===item.id)),JSON.parse(oldRaw.toString('utf8')).items);
  assert.equal(hash(manifestRaw),selected.manifest.rawSha256);
  assert.equal(hash(signature),selected.manifest.signatureSha256);
  assert.equal(signature.length,64);
  assert.equal(manifest.declaredAt,newTimestamp.claimedTimes.manifestDeclaration);
  for(const [id,item] of Object.entries(selected.newOriginals))
    checkRelativeBytes(item,`new timestamp ${format} ${id}`);
  for(const [id,item] of Object.entries(selected.negativeOriginals))
    checkRelativeBytes(item,`new timestamp ${format} negative ${id}`);
  const manifestOriginal=Buffer.concat([manifestRaw,signature]);
  assert.equal(hash(manifestOriginal),selected.newOriginals['retirement-manifest'].sha256);
  assert.equal(hash(manifestOriginal),next.items.find(item=>
    item.id==='retirement-manifest').sha256);
  assert.equal(Object.keys(selected.receipts).length,34);
  for(const [id,receipt] of Object.entries(selected.receipts)){
    const raw=Buffer.from(receipt.rawBase64,'base64');
    const signed=Buffer.from(receipt.signatureBase64,'base64');
    assert.equal(hash(raw),receipt.rawSha256,id);
    assert.equal(hash(signed),receipt.signatureSha256,id);
    assert.equal(signed.length,64,id);
  }
  for(const [name,item] of Object.entries(selected.signedRecords)){
    const raw=Buffer.from(item.rawBase64,'base64');
    assert.equal(raw.length,item.rawBytes,name);
    assert.equal(hash(raw),item.rawSha256,name);
    if(item.signatureBase64)assert.equal(Buffer.from(item.signatureBase64,'base64').length,64);
    else {
      assert.equal(Buffer.from(item.predecessorSignatureBase64,'base64').length,64);
      assert.equal(Buffer.from(item.successorSignatureBase64,'base64').length,64);
    }
  }
}
const repeated=json('vectors/coherent-relative-cross-format-repeated-successor.json');
const repeatedCases=json('vectors/coherent-relative-cross-format-repeated-successor-cases.json');
assert.equal(repeated.format,'original-cross-format-repeated-successor-custody-v1');
assert.equal(repeatedCases.format,'original-cross-format-repeated-successor-cases-v1');
assert.equal(repeated.sourceCorpus,'vectors/coherent-relative-cross-format-new-timestamp.json');
assert.equal(repeatedCases.sourceCorpus,'vectors/coherent-relative-cross-format-repeated-successor.json');
assert.deepEqual(Object.keys(repeated.formats),['pades','jades']);
assert.deepEqual(json('cases.json').cases.filter(x=>
  x.component==='coherent-relative-cross-format-repeated-successor').map(x=>[x.id,x.expected]),
repeatedCases.cases.map(x=>[x.id,x.expected]));
for(const [format,selected] of Object.entries(repeated.formats)){
  const hash=value=>createHash('sha256').update(value).digest('hex');
  const raw=Buffer.from(selected.thirdSet.base64,'base64');
  assert.equal(raw.length,selected.thirdSet.bytes);
  assert.equal(hash(raw),selected.thirdSet.sha256);
  const set=JSON.parse(raw.toString('utf8'));
  const previous=newTimestamp.formats[format].successorSet;
  const old=JSON.parse(Buffer.from(previous.rawBase64,'base64'));
  assert.equal(set.previousSetSha256,previous.sha256);
  assert.equal(set.version,3);
  assert.equal(set.items.length,36);
  assert.deepEqual(set.items.filter(item=>item.id!=='custody-audit'),old.items);
  const audit=Buffer.from(selected.audit.base64,'base64');
  assert.equal(audit.length,selected.audit.bytes);
  assert.equal(hash(audit),selected.audit.sha256);
  assert.equal(set.items.find(item=>item.id==='custody-audit').sha256,selected.audit.sha256);
  for(const [name,item] of Object.entries(selected.records)){
    const bytes=Buffer.from(item.rawBase64,'base64');
    assert.equal(bytes.length,item.rawBytes??bytes.length,name);
    assert.equal(hash(bytes),item.rawSha256,name);
  }
  for(const [name,item] of Object.entries(selected.heads)){
    assert.equal(item.entryIds.length,JSON.parse(Buffer.from(item.head.rawBase64,'base64')).treeSize,name);
    for(const part of [item.head,item.monitor])
      assert.equal(hash(Buffer.from(part.rawBase64,'base64')),part.rawSha256,name);
  }
}
const ldpSource=json('sources.json').sources.find(x=>x.id==='mtcLdp00');
const retirementBridge=json('vectors/coherent-relative-cross-format-retirement-bridge.json');
const retirementBridgeCases=json('vectors/coherent-relative-cross-format-retirement-bridge-cases.json');
assert.equal(retirementBridge.format,'original-cross-format-retirement-v1-v2-bridge-v1');
assert.equal(retirementBridge.sourceCorpus,'vectors/coherent-relative-cross-format-repeated-successor.json');
assert.equal(retirementBridgeCases.sourceCorpus,'vectors/coherent-relative-cross-format-retirement-bridge.json');
assert.deepEqual(Object.keys(retirementBridge.formats),['pades','jades']);
assert.deepEqual(json('cases.json').cases.filter(x=>
  x.component==='coherent-relative-cross-format-retirement-bridge').map(x=>[x.id,x.expected]),
retirementBridgeCases.cases.map(x=>[x.id,x.expected]));
for(const [format,selected] of Object.entries(retirementBridge.formats)){
  const hash=value=>createHash('sha256').update(value).digest('hex');
  const original=newTimestamp.formats[format].manifest;
  const first=Buffer.from(original.rawBase64,'base64');
  assert.equal(hash(first),selected.priorRawSha256);
  assert.equal(hash(Buffer.concat([first,Buffer.from(original.signatureBase64,'base64')])),
    selected.priorOriginalSha256);
  const current=Buffer.from(selected.manifest.rawBase64,'base64');
  assert.equal(hash(current),selected.manifest.rawSha256);
  const row=JSON.parse(current.toString('utf8'));
  assert.equal(row.version,2);
  assert.equal(row.sequence,1);
  assert.equal(row.previousInventorySha256,hash(first));
  assert.equal(row.items.length,36);
  assert.deepEqual(row.items,JSON.parse(Buffer.from(repeated.formats[format].thirdSet.base64,
    'base64')).items);
  assert.equal(row.items.find(item=>item.id==='retirement-manifest').sha256,
    selected.priorOriginalSha256);
  assert.equal(row.items.find(item=>item.id==='custody-audit').sha256,
    repeated.formats[format].audit.sha256);
  for(const item of [selected.wrongLinkManifest,selected.wrongPriorOriginalManifest,
    selected.transfer,
    selected.wrongDomainTransfer,selected.observation,selected.wrongSignerReceipt,
    ...Object.values(selected.receipts)]){
    assert.equal(hash(Buffer.from(item.rawBase64,'base64')),item.rawSha256);
    if(item.signatureBase64)assert.equal(Buffer.from(item.signatureBase64,'base64').length,64);
    else for(const key of ['predecessorSignatureBase64','successorSignatureBase64'])
      assert.equal(Buffer.from(item[key],'base64').length,64);
  }
  assert.equal(Object.keys(selected.receipts).length,36);
}
const keyContinuity=json('vectors/coherent-relative-cross-format-retirement-key-continuity.json');
const keyContinuityCases=json('vectors/coherent-relative-cross-format-retirement-key-continuity-cases.json');
assert.equal(keyContinuity.format,'original-cross-format-retirement-key-continuity-v1');
assert.equal(keyContinuity.sourceCorpus,
  'vectors/coherent-relative-cross-format-retirement-bridge.json');
assert.equal(keyContinuityCases.sourceCorpus,
  'vectors/coherent-relative-cross-format-retirement-key-continuity.json');
assert.deepEqual(json('cases.json').cases.filter(x=>
  x.component==='coherent-relative-cross-format-retirement-key-continuity')
  .map(x=>[x.id,x.expected]),keyContinuityCases.cases.map(x=>[x.id,x.expected]));
assert.deepEqual(Object.keys(keyContinuity.formats),['pades','jades']);
for(const [format,selected] of Object.entries(keyContinuity.formats)){
  const hash=value=>createHash('sha256').update(value).digest('hex');
  const prior=retirementBridge.formats[format].manifest;
  assert.equal(selected.v2OriginalSha256,
    hash(Buffer.concat([Buffer.from(prior.rawBase64,'base64'),
      Buffer.from(prior.signatureBase64,'base64')])));
  const first=Buffer.from(selected.firstV3.rawBase64,'base64');
  const last=Buffer.from(selected.finalV3.rawBase64,'base64');
  assert.equal(hash(first),selected.firstV3.rawSha256);
  assert.equal(hash(last),selected.finalV3.rawSha256);
  const firstRow=JSON.parse(first),lastRow=JSON.parse(last);
  assert.equal(firstRow.previousInventorySha256,prior.rawSha256);
  assert.equal(firstRow.nextInventoryKeySpkiSha256,
    selected.newInventoryKeySpkiSha256);
  assert.equal(lastRow.previousInventorySha256,selected.firstV3.rawSha256);
  assert.equal(lastRow.items.length,38);
  assert.equal(lastRow.items.find(x=>x.id==='retirement-manifest:2').sha256,
    hash(Buffer.concat([first,Buffer.from(selected.firstV3.signatureBase64,'base64')])));
  assert.equal(hash(Buffer.from(selected.newInventoryPublicKeySpkiBase64,'base64')),
    selected.newInventoryKeySpkiSha256);
  assert.equal(JSON.parse(Buffer.from(selected.transfer.rawBase64,'base64')).requiredSetSha256,
    selected.finalV3.rawSha256);
  assert.deepEqual(Object.keys(selected.receipts),
    ['retirement-manifest:1','retirement-manifest:2']);
  for(const value of [...Object.values(selected.receipts),selected.firstV3,selected.finalV3,
    selected.wrongFirstLink,selected.wrongFirstSequence,selected.oldKeyFinal,
    selected.wrongPriorOriginal,selected.observation]){
    assert.equal(hash(Buffer.from(value.rawBase64,'base64')),value.rawSha256);
    assert.equal(hash(Buffer.from(value.signatureBase64,'base64')),value.signatureSha256);
  }
}
assert(ldpSource && ldpSource.url.endsWith('/draft-ietf-plants-mtc-ldp-00.txt'));
for(const s of json('sources.json').sources){assert(s.url.startsWith('https://'));assert(/^[a-f0-9]{64}$/.test(s.sha256));}
function walk(dir=''){for(const e of readdirSync(join(root,dir),{withFileTypes:true})){if(['.git','.runtime','node_modules'].includes(e.name))continue;const p=join(dir,e.name);if(e.isDirectory())walk(p);else{const t=readFileSync(join(root,p),'utf8');assert(!/\p{Script=Han}/u.test(t),p);assert(!/-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/.test(t),p);assert(!/github_pat_[A-Za-z0-9_]{40,}|gh[pousr]_[A-Za-z0-9]{30,}/.test(t),p);}}}
walk();console.log('Draft sources, cases and publication content verified');
