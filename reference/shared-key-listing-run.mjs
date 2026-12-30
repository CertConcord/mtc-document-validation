import {archiveTsaStatus} from './archive-tsa-status.mjs';
import {results} from './tsa-key-compromise-run.mjs';

export function sharedKeyListingResult(corpus, row) {
  const objects = {...corpus.objects};
  for (const [alias, id] of Object.entries(corpus.objectAliases ?? {})) objects[alias] = corpus.objects[id];
  const bytes = id => Buffer.from(objects[id].derBase64, 'base64');
  const direct = row.probe;
  let observed;
  if (direct) {
    const admitted = direct.admitted.map(id => ({tsaDer: bytes('tsa-' + id), issuerDer: bytes('tsa-ca-' + id),
      ...(direct.otherIssuers?.[id] ? {otherIssuers: direct.otherIssuers[id].map(x => bytes('tsa-ca-' + x))} : {})}));
    const stamps = row.stamps.map((id, i) => ({tsa: direct.admitted.indexOf(id),
      lowerMicros: BigInt(corpus.times.T + 199 + i * 100) * 1000000n,
      upperMicros: BigInt(corpus.times.T + 201 + i * 100) * 1000000n}));
    const of = kind => row.records.filter(id => corpus.kinds[id] === kind).map(bytes);
    observed = archiveTsaStatus({admitted, stamps, crls: of('CRL'), ocsps: of('OCSP')});
  }
  if (row.format === 'archive') return {id: row.id, actual: observed.failure ?
    observed.failure.decision + ' ' + observed.failure.code : 'BOUND_CLAIMS', observed};
  const [document] = results({...corpus, objects, rows: [row]}, true);
  return {...document, observed};
}
