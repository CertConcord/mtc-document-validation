import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {certificate, x509Verified} from './cert-der.mjs';
import {children, one, raw} from './der.mjs';

// Profile section P6.1 (ML-DSA algorithm identifiers in certificates) and P1.2.18: a certificate admitted by its hash has
// no check of the signature fields of other algorithms. certificate() reads one whose two fields name different classical
// algorithms, or the same unregistered OID; neither verifies under an issuer.
const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-timestamp-slh-dsa-archive.json', import.meta.url)));
const issuerDer = Buffer.from(corpus.cas['ml-dsa-87'].base64, 'base64');
const tlv = (tag, body) => {
  const n = body.length;
  const len = n < 0x80 ? Buffer.from([n]) : n < 0x100 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]);
  return Buffer.concat([Buffer.from([tag]), len, body]);
};
const seq = (...parts) => tlv(0x30, Buffer.concat(parts));
const hex = h => Buffer.from(h, 'hex');
const RSA_SHA256 = hex('300d06092a864886f70d01010b0500');
const ECDSA_SHA256 = hex('300a06082a8648ce3d040302');
// 1.3.6.1.4.1.55555.9999.1, not a registered signature algorithm.
const UNKNOWN = hex('300d060b2b0601040183b203ce0f01');

// The issuer certificate's own fields with the signature algorithm fields replaced and a 64-byte signature value.
function rewritten(inner, outer) {
  const [tbs] = children(one(issuerDer, 0x30));
  const fields = children(tbs).map(f => Buffer.from(raw(f)));
  fields[2] = inner;
  return seq(seq(...fields), outer, tlv(0x03, Buffer.concat([Buffer.from([0]), Buffer.alloc(64, 0x5a)])));
}
const verified = (cert, issuer) => {
  try { return x509Verified('certificate', cert, issuer); } catch (error) { if (!error.code) throw error; return false; }
};

test('hash-admitted certificates: other algorithms\' signature fields are not compared', () => {
  const issuer = certificate(issuerDer);
  for (const [label, der] of [['different classical identifiers', rewritten(RSA_SHA256, ECDSA_SHA256)],
    ['the same unregistered OID', rewritten(UNKNOWN, UNKNOWN)]]) {
    const cert = certificate(der);
    assert.ok(cert.subject.equals(issuer.subject), label);
    assert.equal(verified(cert, issuer), false, label);
  }
});
