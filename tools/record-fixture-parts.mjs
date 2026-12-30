import {createHash} from 'node:crypto';

// A fixture can refer to complete signatures and certificates shared with other fixtures.
// The other bytes are literal, including every malformed tag and length.
export function fixtureParts() {
  const blobs = [], index = new Map();

  function describe(bytes, components, base64Field = 'base64') {
    const parts = [];
    let start = 0;
    const spans = components.filter(component => component.length >= 256).map(component =>
      ({component, offset: bytes.indexOf(component)})).sort((a, b) => a.offset - b.offset);
    for (const {component, offset} of spans) {
      if (offset < start) continue;
      const sha256 = createHash('sha256').update(component).digest('hex');
      if (!index.has(sha256)) {
        index.set(sha256, blobs.length);
        blobs.push({sha256, base64: component.toString('base64')});
      }
      parts.push(bytes.subarray(start, offset).toString('base64'), index.get(sha256));
      start = offset + component.length;
    }
    const metadata = {bytes: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex')};
    if (parts.length === 0) return {...metadata, [base64Field]: bytes.toString('base64')};
    parts.push(bytes.subarray(start).toString('base64'));
    return {...metadata, parts};
  }

  return {blobs, describe};
}

// The same key and signing operation can reuse a signature over identical signed octets.
export function fixtureSignatures() {
  const byKey = new WeakMap();
  return (key, mode, bytes, sign) => {
    if (!byKey.has(key)) byKey.set(key, new Map());
    const signatures = byKey.get(key);
    const input = mode + ':' + bytes.toString('base64');
    if (!signatures.has(input)) signatures.set(input, sign());
    return signatures.get(input);
  };
}
