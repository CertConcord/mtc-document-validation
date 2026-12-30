// Runs the name constraints tags corpus (vectors/raw-name-constraints-tags.json): the rows of the entry timestamp through the
// timestamp entry (`DECISION FIRST_REASON`, or the decision alone, and `throws CODE` for a thrown DerError), every other row through
// the runner of the delegates corpus.
import {createHash} from 'node:crypto';
import {DerError} from './der.mjs';
import {results as delegateResults} from './name-constraints-delegates-run.mjs';
import {assessRawTimestamp} from './raw-timestamp.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');

export function results(v, cases = v.cases) {
  const d = id => { const o = v.objects[id]; if (!o) throw new Error(`no object ${id}`); return Buffer.from(o.derBase64, 'base64'); };
  const timestamp = c => {
    const tsaDer = d(c.tsa), issuerDer = d(c.issuer);
    try {
      const r = assessRawTimestamp({responseDer: d(c.token), coveredDer: d(v.covered), tsaDer, issuerDer, policy: {tsaSha256: sha(tsaDer),
        issuerSha256: sha(issuerDer), policyOid: v.policyOid, maxAccuracyMicros: v.maxAccuracyMicros}});
      return {id: c.id, actual: r.reasons?.length ? `${r.decision} ${r.reasons[0]}` : r.decision};
    } catch (error) {
      if (error instanceof DerError) return {id: c.id, actual: `throws ${error.code}`};
      throw error;
    }
  };
  return cases.map(c => c.entry === 'timestamp' ? timestamp(c) : delegateResults(v, [c])[0]);
}
