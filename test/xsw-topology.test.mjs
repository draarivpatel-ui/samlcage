import test from 'node:test';
import assert from 'node:assert/strict';
import { auditSamlResponse } from '../src/index.mjs';
import {
  assertFinding,
  assertionXml,
  codes,
  evilAssertion,
  hasFinding,
  signatureXml,
  strictPolicy,
  validSaml,
  C14N,
  ENVELOPED
} from './helpers.mjs';

function signedAssertion(id = 'assertion-id') {
  return assertionXml({ id, signature: signatureXml(id) });
}

function unsignedResponseWith(assertionContent) {
  return validSaml({ signature: '', assertion: assertionContent });
}

test('response-signed valid envelope passes topology checks', () => {
  const report = auditSamlResponse(validSaml(), strictPolicy());
  assert.equal(report.safe, true, JSON.stringify(report.findings));
  assert.equal(report.topology.signedResponse, true);
});

test('assertion-signed valid envelope passes topology checks', () => {
  const report = auditSamlResponse(unsignedResponseWith(signedAssertion()), strictPolicy());
  assert.equal(report.safe, true, JSON.stringify(report.findings));
  assert.equal(report.topology.signedResponse, false);
  assert.equal(report.topology.signedAssertions, 1);
});

test('dual-signed response and assertion passes topology checks', () => {
  const report = auditSamlResponse(validSaml({ assertion: signedAssertion() }), strictPolicy());
  assert.equal(report.safe, true, JSON.stringify(report.findings));
  assert.equal(report.topology.signedResponse, true);
  assert.equal(report.topology.signedAssertions, 1);
});

const signed = signedAssertion();
const evil = evilAssertion();

const xswCases = [
  ['XSW 1 cloned unsigned response content after signed content', () => validSaml({
    assertion: assertionXml() + '<samlp:Response ID="clone-response" IssueInstant="2026-01-01T00:01:00Z">' + evilAssertion('xsw1-evil') + '</samlp:Response>'
  }), ['SAMLCAGE_ASSERTION_WRAPPER_LOCATION', 'SAMLCAGE_MULTIPLE_ASSERTIONS']],
  ['XSW 2 cloned unsigned response content before signed content', () => validSaml({
    assertion: '<samlp:Response ID="clone-response" IssueInstant="2026-01-01T00:01:00Z">' + evilAssertion('xsw2-evil') + '</samlp:Response>' + assertionXml()
  }), ['SAMLCAGE_ASSERTION_WRAPPER_LOCATION', 'SAMLCAGE_MULTIPLE_ASSERTIONS']],
  ['XSW 3 forged assertion sibling before signed assertion', () => unsignedResponseWith(evil + signed), ['SAMLCAGE_MULTIPLE_ASSERTIONS', 'SAMLCAGE_ASSERTION_UNSIGNED']],
  ['XSW 4 signed assertion nested inside forged assertion', () => unsignedResponseWith(assertionXml({ id: 'evil', nameId: 'admin@example.test', subject: signed + assertionXml({ id: 'nested-subject-content' }).replace(/^<saml:Assertion[^>]*>/, '').replace(/<\/saml:Assertion>$/, '') })), ['SAMLCAGE_ASSERTION_WRAPPER_LOCATION', 'SAMLCAGE_MULTIPLE_ASSERTIONS']],
  ['XSW 5 altered signed assertion plus unsigned original clone at end', () => unsignedResponseWith(signedAssertion('assertion-id') + evilAssertion('assertion-id')), ['SAMLCAGE_DUPLICATE_ID', 'SAMLCAGE_MULTIPLE_ASSERTIONS']],
  ['XSW 6 altered signed assertion plus unsigned original clone after signature', () => unsignedResponseWith(signed + evilAssertion('assertion-id-copy')), ['SAMLCAGE_MULTIPLE_ASSERTIONS', 'SAMLCAGE_ASSERTION_UNSIGNED']],
  ['XSW 7 forged assertion hidden in Extensions', () => unsignedResponseWith(signed + '<samlp:Extensions>' + evil + '</samlp:Extensions>'), ['SAMLCAGE_ASSERTION_UNTRUSTED_CONTAINER', 'SAMLCAGE_ASSERTION_WRAPPER_LOCATION']],
  ['XSW 8 signed assertion hidden in ds Object while evil assertion is visible', () => unsignedResponseWith(evil + '<ds:Object>' + signed + '</ds:Object>'), ['SAMLCAGE_ASSERTION_UNTRUSTED_CONTAINER', 'SAMLCAGE_ASSERTION_WRAPPER_LOCATION', 'SAMLCAGE_ASSERTION_UNSIGNED']]
];

for (const [name, build, expectedCodes] of xswCases) {
  test('classic topology blocked: ' + name, () => {
    const report = auditSamlResponse(build(), strictPolicy());
    assert.equal(report.safe, false);
    for (const code of expectedCodes) assertFinding(report, code);
  });
}

for (const [name, build] of xswCases) {
  test('classic topology remains blocked with multiple assertions enabled: ' + name, () => {
    const report = auditSamlResponse(build(), strictPolicy({ allowMultipleAssertions: true }));
    assert.equal(report.safe, false, 'expected non-multiple topology findings in ' + codes(report).join(','));
  });
}

const duplicateCases = [
  ['assertion reuses response ID', validSaml({ assertion: assertionXml({ id: 'response-id' }) }), 'SAMLCAGE_DUPLICATE_ID'],
  ['two assertions reuse one ID', unsignedResponseWith(assertionXml({ id: 'same' }) + assertionXml({ id: 'same' })), 'SAMLCAGE_DUPLICATE_ID'],
  ['case insensitive collision', unsignedResponseWith(assertionXml({ id: 'AbC123' }) + assertionXml({ id: 'abc123' })), 'SAMLCAGE_DUPLICATE_ID_CASE_INSENSITIVE'],
  ['empty assertion ID', unsignedResponseWith(assertionXml({ id: '' })), 'SAMLCAGE_EMPTY_ID'],
  ['space padded assertion ID', unsignedResponseWith(assertionXml({ id: ' assertion-id ' })), 'SAMLCAGE_ID_INVALID']
];
for (const [name, input, code] of duplicateCases) {
  test('XML ID firewall: ' + name, () => {
    const report = auditSamlResponse(input, strictPolicy());
    assertFinding(report, code);
  });
}

test('multiple ID-like attributes on one element are ambiguous', () => {
  const input = validSaml({ assertion: assertionXml().replace('<saml:Assertion Version="2.0" ID="assertion-id"', '<saml:Assertion Version="2.0" ID="assertion-id" Id="other-id"') });
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_ID_ATTRIBUTE_AMBIGUOUS');
});

const referenceCases = [
  ['empty URI', signatureXml('response-id', { referenceUri: '' }), 'SAMLCAGE_SIGNATURE_REFERENCE_URI_INVALID'],
  ['fragment only URI', signatureXml('response-id', { referenceUri: '#' }), 'SAMLCAGE_SIGNATURE_REFERENCE_URI_INVALID'],
  ['external HTTPS URI', signatureXml('response-id', { referenceUri: 'https://evil.example.test/response.xml' }), 'SAMLCAGE_SIGNATURE_REFERENCE_EXTERNAL'],
  ['same host relative URI', signatureXml('response-id', { referenceUri: '/decoy' }), 'SAMLCAGE_SIGNATURE_REFERENCE_EXTERNAL'],
  ['missing target', signatureXml('response-id', { referenceUri: '#does-not-exist' }), 'SAMLCAGE_SIGNATURE_REFERENCE_TARGET_MISSING'],
  ['decoy assertion target from response signature', signatureXml('response-id', { referenceUri: '#assertion-id' }), 'SAMLCAGE_SIGNATURE_REFERENCE_TARGET_MISMATCH'],
  ['whitespace in fragment', signatureXml('response-id', { referenceUri: '#response-id%20x' }), 'SAMLCAGE_SIGNATURE_REFERENCE_TARGET_MISSING']
];
for (const [name, signature, code] of referenceCases) {
  test('reference firewall: ' + name, () => {
    const report = auditSamlResponse(validSaml({ signature }), strictPolicy());
    assertFinding(report, code);
  });
}

test('assertion signature pointing at response is non-enclosing', () => {
  const assertion = assertionXml({ signature: signatureXml('assertion-id', { referenceUri: '#response-id' }) });
  const report = auditSamlResponse(validSaml({ signature: '', assertion }), strictPolicy());
  assertFinding(report, 'SAMLCAGE_SIGNATURE_REFERENCE_TARGET_MISMATCH');
});

test('signature inside Extensions is not a valid trust anchor', () => {
  const input = validSaml({ signature: '', assertion: assertionXml() }).replace('</samlp:Response>', '<samlp:Extensions>' + signatureXml('response-id') + '</samlp:Extensions></samlp:Response>');
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_SIGNATURE_LOCATION_INVALID');
});

test('signature inside ds Object is not a valid trust anchor', () => {
  const input = validSaml({ signature: '', assertion: assertionXml() }).replace('</samlp:Response>', '<ds:Object>' + signatureXml('response-id') + '</ds:Object></samlp:Response>');
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_SIGNATURE_LOCATION_INVALID');
});

test('two signatures on the response are ambiguous', () => {
  const input = validSaml({ signature: signatureXml('response-id') + signatureXml('response-id') });
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_MULTIPLE_SIGNATURES');
});

test('signature count cap is enforced', () => {
  const input = validSaml({ signature: signatureXml('response-id') + signatureXml('response-id') + signatureXml('response-id') });
  const report = auditSamlResponse(input, strictPolicy({ maxSignatures: 2 }));
  assertFinding(report, 'SAMLCAGE_MULTIPLE_SIGNATURES');
});

function referenceWithTransforms(transformXml) {
  return signatureXml('response-id', { transforms: transformXml });
}

const transformCases = [
  ['no transforms', '', 'SAMLCAGE_TRANSFORM_MISSING_ENVELOPED'],
  ['c14n only without enveloped', `<ds:Transforms><ds:Transform Algorithm="${C14N}"/></ds:Transforms>`, 'SAMLCAGE_TRANSFORM_MISSING_ENVELOPED'],
  ['XSLT transform', `<ds:Transforms><ds:Transform Algorithm="${ENVELOPED}"/><ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xslt-19991116"/></ds:Transforms>`, 'SAMLCAGE_TRANSFORM_DANGEROUS'],
  ['XPath transform', `<ds:Transforms><ds:Transform Algorithm="${ENVELOPED}"/><ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"/></ds:Transforms>`, 'SAMLCAGE_TRANSFORM_DANGEROUS'],
  ['XPath filter 2 transform', `<ds:Transforms><ds:Transform Algorithm="${ENVELOPED}"/><ds:Transform Algorithm="http://www.w3.org/2002/06/xmldsig-filter2"/></ds:Transforms>`, 'SAMLCAGE_TRANSFORM_DANGEROUS'],
  ['unknown transform', `<ds:Transforms><ds:Transform Algorithm="${ENVELOPED}"/><ds:Transform Algorithm="urn:unknown-transform"/></ds:Transforms>`, 'SAMLCAGE_TRANSFORM_UNSUPPORTED']
];
for (const [name, transforms, code] of transformCases) {
  test('transform firewall: ' + name, () => {
    const report = auditSamlResponse(validSaml({ signature: referenceWithTransforms(transforms) }), strictPolicy());
    assertFinding(report, code);
  });
}

const weakAlgorithms = [
  ['rsa sha1 signature', { signatureMethod: 'http://www.w3.org/2000/09/xmldsig#rsa-sha1' }, 'SAMLCAGE_SIGNATURE_ALGORITHM_WEAK'],
  ['hmac sha1 signature', { signatureMethod: 'http://www.w3.org/2000/09/xmldsig#hmac-sha1' }, 'SAMLCAGE_SIGNATURE_ALGORITHM_WEAK'],
  ['dsa sha1 signature', { signatureMethod: 'http://www.w3.org/2000/09/xmldsig#dsa-sha1' }, 'SAMLCAGE_SIGNATURE_ALGORITHM_WEAK'],
  ['md5 signature', { signatureMethod: 'urn:example:rsa-md5' }, 'SAMLCAGE_SIGNATURE_ALGORITHM_WEAK'],
  ['sha1 digest', { digestMethod: 'http://www.w3.org/2000/09/xmldsig#sha1' }, 'SAMLCAGE_DIGEST_ALGORITHM_WEAK'],
  ['md5 digest', { digestMethod: 'http://www.w3.org/2001/04/xmldsig-more#md5' }, 'SAMLCAGE_DIGEST_ALGORITHM_WEAK'],
  ['unknown signature hash', { signatureMethod: 'urn:example:unknown' }, 'SAMLCAGE_SIGNATURE_ALGORITHM_UNSUPPORTED'],
  ['unknown digest hash', { digestMethod: 'urn:example:unknown' }, 'SAMLCAGE_DIGEST_ALGORITHM_UNSUPPORTED']
];
for (const [name, options, code] of weakAlgorithms) {
  test('weak algorithm firewall: ' + name, () => {
    const report = auditSamlResponse(validSaml({ signature: signatureXml('response-id', options) }), strictPolicy());
    assertFinding(report, code);
  });
}

for (const hash of ['sha256', 'sha384', 'sha512']) {
  test('approved digest strength accepted: ' + hash, () => {
    const signature = signatureXml('response-id', {
      signatureMethod: 'http://www.w3.org/2001/04/xmldsig-more#rsa-' + hash,
      digestMethod: 'http://www.w3.org/2001/04/xmlenc#' + hash
    });
    const report = auditSamlResponse(validSaml({ signature }), strictPolicy());
    assert.equal(hasFinding(report, 'SAMLCAGE_SIGNATURE_ALGORITHM_WEAK'), false);
    assert.equal(hasFinding(report, 'SAMLCAGE_DIGEST_ALGORITHM_WEAK'), false);
  });
}

test('sha224 fails sha256 minimum policy', () => {
  const signature = signatureXml('response-id', {
    signatureMethod: 'urn:example:rsa-sha224',
    digestMethod: 'urn:example:sha224'
  });
  const report = auditSamlResponse(validSaml({ signature }), strictPolicy());
  assertFinding(report, 'SAMLCAGE_SIGNATURE_ALGORITHM_WEAK');
  assertFinding(report, 'SAMLCAGE_DIGEST_ALGORITHM_WEAK');
});

const retrievalCases = [
  ['external HTTPS', 'https://evil.example.test/key.crt', 'SAMLCAGE_RETRIEVAL_METHOD_SSRF'],
  ['external HTTP', 'http://169.254.169.254/key.crt', 'SAMLCAGE_RETRIEVAL_METHOD_SSRF'],
  ['empty retrieval URI', '', 'SAMLCAGE_RETRIEVAL_METHOD_SSRF'],
  ['local fragment retrieval', '#key', 'SAMLCAGE_RETRIEVAL_METHOD_FORBIDDEN']
];
for (const [name, uri, code] of retrievalCases) {
  test('retrieval method firewall: ' + name, () => {
    const keyInfo = `<ds:KeyInfo><ds:RetrievalMethod URI="${uri}"/></ds:KeyInfo>`;
    const report = auditSamlResponse(validSaml({ signature: signatureXml('response-id', { keyInfo }) }), strictPolicy());
    assertFinding(report, code);
  });
}

test('multiple Reference elements are ambiguous', () => {
  const reference = `<ds:Reference URI="#response-id"><ds:Transforms><ds:Transform Algorithm="${ENVELOPED}"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AA==</ds:DigestValue></ds:Reference>`;
  const signature = `<ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="${C14N}"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>${reference}${reference}</ds:SignedInfo><ds:SignatureValue>AA==</ds:SignatureValue></ds:Signature>`;
  const report = auditSamlResponse(validSaml({ signature }), strictPolicy());
  assertFinding(report, 'SAMLCAGE_SIGNATURE_REFERENCE_MULTIPLE');
});

test('missing Reference element is rejected', () => {
  const signature = `<ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="${C14N}"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/></ds:SignedInfo><ds:SignatureValue>AA==</ds:SignatureValue></ds:Signature>`;
  const report = auditSamlResponse(validSaml({ signature }), strictPolicy());
  assertFinding(report, 'SAMLCAGE_SIGNATURE_REFERENCE_MISSING');
});

test('missing SignedInfo is rejected', () => {
  const signature = '<ds:Signature><ds:SignatureValue>AA==</ds:SignatureValue></ds:Signature>';
  const report = auditSamlResponse(validSaml({ signature }), strictPolicy());
  assertFinding(report, 'SAMLCAGE_SIGNED_INFO_INVALID');
});

test('unsigned assertion is rejected when only a decoy element is signed', () => {
  const input = validSaml({ signature: '', assertion: assertionXml() }).replace('</samlp:Response>', '<saml:Advice><x:decoy xmlns:x="urn:x" ID="decoy">' + signatureXml('decoy') + '</x:decoy></saml:Advice></samlp:Response>');
  const report = auditSamlResponse(input, strictPolicy());
  assert.equal(hasFinding(report, 'SAMLCAGE_ASSERTION_UNSIGNED') || hasFinding(report, 'SAMLCAGE_SIGNATURE_LOCATION_INVALID'), true);
});
