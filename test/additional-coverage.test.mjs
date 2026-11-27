import test from 'node:test';
import assert from 'node:assert/strict';
import { SamlCageError, auditSamlResponse, validateSamlResponse } from '../src/index.mjs';
import { assertFinding, assertionXml, hasFinding, signatureXml, strictPolicy, validSaml } from './helpers.mjs';

function audit(input, overrides = {}) {
  return auditSamlResponse(input, strictPolicy(overrides));
}

const strongMethods = [
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384',
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512',
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256',
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384',
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512',
  'http://www.w3.org/2001/04/xmldsig-more#hmac-sha256'
];
for (const method of strongMethods) {
  test('strong signature method accepted: ' + method.split('#').pop(), () => {
    const report = audit(validSaml({ signature: signatureXml('response-id', { signatureMethod: method }) }));
    assert.equal(hasFinding(report, 'SAMLCAGE_SIGNATURE_ALGORITHM_WEAK'), false, method);
    assert.equal(hasFinding(report, 'SAMLCAGE_SIGNATURE_ALGORITHM_UNSUPPORTED'), false, method);
  });
}

const weakMethods = [
  'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
  'http://www.w3.org/2000/09/xmldsig#hmac-sha1',
  'http://www.w3.org/2000/09/xmldsig#dsa-sha1',
  'urn:example:RSA-SHA1',
  'urn:example:rsa-md5',
  'urn:example:ecdsa-sha1'
];
for (const method of weakMethods) {
  test('weak signature method rejected: ' + method, () => {
    assertFinding(audit(validSaml({ signature: signatureXml('response-id', { signatureMethod: method }) })), 'SAMLCAGE_SIGNATURE_ALGORITHM_WEAK');
  });
}

for (const method of ['http://www.w3.org/2000/09/xmldsig#sha1', 'http://www.w3.org/2001/04/xmldsig-more#md5', 'urn:example:SHA1']) {
  test('weak digest method rejected: ' + method, () => {
    assertFinding(audit(validSaml({ signature: signatureXml('response-id', { digestMethod: method }) })), 'SAMLCAGE_DIGEST_ALGORITHM_WEAK');
  });
}

const invalidTimes = [
  ['hour twenty four', '2026-01-01T24:00:00Z'],
  ['minute sixty', '2026-01-01T00:60:00Z'],
  ['second sixty', '2026-01-01T00:00:60Z'],
  ['non leap february twenty nine', '2026-02-29T00:00:00Z'],
  ['month zero', '2026-00-01T00:00:00Z'],
  ['day zero', '2026-01-00T00:00:00Z'],
  ['bad offset hour', '2026-01-01T00:00:00+24:00'],
  ['bad offset minute', '2026-01-01T00:00:00+05:60'],
  ['trailing junk', '2026-01-01T00:00:00Zjunk']
];
for (const [name, value] of invalidTimes) {
  test('invalid XML dateTime rejected: ' + name, () => {
    assertFinding(audit(validSaml({ assertionOptions: { notBefore: value } })), 'SAMLCAGE_TIME_INVALID');
  });
}

for (const value of ['2024-02-29T00:00:00Z', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.001Z']) {
  test('valid bounded XML dateTime shape accepted: ' + value, () => {
    const report = audit(validSaml({ assertionOptions: { notBefore: value } }));
    assert.equal(hasFinding(report, 'SAMLCAGE_TIME_INVALID'), false, value);
  });
}

test('typed error exposes code detail path and JSON representation', () => {
  const error = new SamlCageError('SAMLCAGE_INVALID_INPUT', 'message', { detail: { a: 1 }, path: '/x' });
  assert.equal(error.name, 'SamlCageError');
  assert.equal(error.code, 'SAMLCAGE_INVALID_INPUT');
  assert.equal(error.path, '/x');
  assert.equal(error.toJSON().code, 'SAMLCAGE_INVALID_INPUT');
});

test('validate throws first critical finding rather than a generic error', () => {
  assert.throws(() => validateSamlResponse(validSaml({ assertionOptions: { nameId: 'user@example.test<!-- -->.evil.test' } }), strictPolicy()), (error) => error.code === 'SAMLCAGE_NAMEID_COMMENT_TRUNCATION');
});

test('assertion signed valid envelope counts signed assertion topology', () => {
  const assertion = assertionXml({ signature: signatureXml('assertion-id') });
  const report = audit(validSaml({ signature: '', assertion }));
  assert.equal(report.topology.signedAssertions, 1);
});

test('response signed valid envelope counts response topology', () => {
  const report = audit(validSaml());
  assert.equal(report.topology.signedResponse, true);
  assert.equal(report.topology.signedAssertions, 0);
});

for (const length of [1, 8, 64, 256]) {
  test('assertion ID length accepted in replay-safe ordinary range: ' + length, () => {
    const id = 'a'.repeat(length);
    const assertion = assertionXml({ id, signature: signatureXml(id) });
    const report = audit(validSaml({ signature: '', assertion }));
    assert.equal(hasFinding(report, 'SAMLCAGE_EMPTY_ID'), false);
    assert.equal(hasFinding(report, 'SAMLCAGE_ID_INVALID'), false);
  });
}
