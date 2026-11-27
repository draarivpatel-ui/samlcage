import test from 'node:test';
import assert from 'node:assert/strict';
import {
  auditRelayState,
  auditSamlResponse,
  createReplayGuard,
  SAMLCAGE_ERROR_CODES,
  SamlCageError
} from '../src/index.mjs';
import {
  ACS,
  BEARER,
  DIGEST_SHA256,
  ENVELOPED,
  REQUEST_ID,
  C14N,
  assertionXml,
  base64,
  codes,
  assertFinding,
  signatureXml,
  strictPolicy,
  validSaml
} from './helpers.mjs';

const valid = validSaml();

function expectUnsafe(input, code, policy = strictPolicy()) {
  const report = auditSamlResponse(input, policy);
  assert.equal(report.safe, false);
  assertFinding(report, code);
  return report;
}

test('oversized raw XML input fails closed without an uncaught TypeError', () => {
  const report = auditSamlResponse(valid, strictPolicy({ maxInputBytes: 128 }));
  assert.equal(report.safe, false);
  assertFinding(report, 'SAMLCAGE_INPUT_TOO_LARGE');
});

test('canonical base64 is required instead of forgiving missing padding', () => {
  const encoded = base64(valid);
  const canonical = auditSamlResponse(encoded, strictPolicy());
  assert.equal(canonical.safe, true);
  expectUnsafe(encoded.replace(/=+$/u, ''), 'SAMLCAGE_INVALID_BASE64');
});

test('zero padded hostile numeric character references are decoded and rejected', () => {
  const input = valid.replace('user@example.test', 'admi&#x0000000202e;n@example.test');
  expectUnsafe(input, 'SAMLCAGE_XML_UNSAFE_CHARACTER');
});

test('raw unpaired UTF-16 surrogate input is invalid instead of lossy', () => {
  const input = valid.replace('user@example.test', 'user\uD800@example.test');
  expectUnsafe(input, 'SAMLCAGE_INVALID_INPUT');
});

test('XMLDSig and SAML security child namespace confusion is rejected', () => {
  const cases = [
    valid.replace('<ds:SignedInfo>', '<x:SignedInfo xmlns:x="http://evil.example">').replace('</ds:SignedInfo>', '</x:SignedInfo>'),
    valid.replace('<ds:Reference URI', '<x:Reference xmlns:x="http://evil.example" URI').replace('</ds:Reference>', '</x:Reference>'),
    valid.replace('<saml:Subject>', '<x:Subject xmlns:x="http://evil.example">').replace('</saml:Subject>', '</x:Subject>'),
    valid.replace('<saml:Issuer>', '<x:Issuer xmlns:x="http://evil.example">', 1).replace('</saml:Issuer>', '</x:Issuer>', 1)
  ];
  const expected = [
    'SAMLCAGE_SIGNATURE_NAMESPACE_INVALID',
    'SAMLCAGE_SIGNATURE_NAMESPACE_INVALID',
    'SAMLCAGE_ASSERTION_NAMESPACE_INVALID',
    'SAMLCAGE_ASSERTION_NAMESPACE_INVALID'
  ];
  for (let index = 0; index < cases.length; index += 1) expectUnsafe(cases[index], expected[index]);
});

test('correct custom namespace prefixes remain valid', () => {
  const input = valid
    .replaceAll('samlp:', 'sp:')
    .replaceAll('xmlns:samlp=', 'xmlns:sp=')
    .replaceAll('saml:', 'sa:')
    .replaceAll('xmlns:saml=', 'xmlns:sa=')
    .replaceAll('ds:', 'sig:')
    .replaceAll('xmlns:ds=', 'xmlns:sig=');
  const report = auditSamlResponse(input, strictPolicy());
  assert.equal(report.safe, true, JSON.stringify(report.findings));
});

test('SignatureValue is mandatory and must be simple non-empty content', () => {
  expectUnsafe(valid.replace('<ds:SignatureValue>AA==</ds:SignatureValue>', ''), 'SAMLCAGE_SIGNATURE_VALUE_MISSING');
  expectUnsafe(valid.replace('<ds:SignatureValue>AA==</ds:SignatureValue>', '<ds:SignatureValue/>'), 'SAMLCAGE_SIGNATURE_VALUE_INVALID');
});

test('DigestValue is mandatory and must be simple non-empty content', () => {
  expectUnsafe(valid.replace('<ds:DigestValue>AA==</ds:DigestValue>', ''), 'SAMLCAGE_DIGEST_VALUE_MISSING');
  expectUnsafe(valid.replace('<ds:DigestValue>AA==</ds:DigestValue>', '<ds:DigestValue/>'), 'SAMLCAGE_DIGEST_VALUE_INVALID');
});

test('DigestMethod must be a direct XMLDSig child of Reference', () => {
  const input = valid.replace(
    `<ds:DigestMethod Algorithm="${DIGEST_SHA256}"/>`,
    `<ds:Object><ds:DigestMethod Algorithm="${DIGEST_SHA256}"/></ds:Object>`
  );
  expectUnsafe(input, 'SAMLCAGE_DIGEST_ALGORITHM_UNSUPPORTED');
});

for (const [name, algorithm] of [
  ['unknown substring', 'urn:evil:sha256'],
  ['uppercase URI', 'HTTP://WWW.W3.ORG/2001/04/XMLDSIG-MORE#RSA-SHA256'],
  ['whitespace padded URI', ' http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'],
  ['symmetric HMAC', 'http://www.w3.org/2001/04/xmldsig-more#hmac-sha256']
]) {
  test('signature algorithm exact-match firewall rejects ' + name, () => {
    const input = valid.replace('http://www.w3.org/2001/04/xmldsig-more#rsa-sha256', algorithm);
    expectUnsafe(input, 'SAMLCAGE_SIGNATURE_ALGORITHM_UNSUPPORTED');
  });
}

test('modern exact signature and digest algorithm defaults are accepted', () => {
  const signature = signatureXml('response-id', {
    signatureMethod: 'http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1',
    digestMethod: 'http://www.w3.org/2001/04/xmlenc#sha512'
  });
  const report = auditSamlResponse(validSaml({ signature }), strictPolicy());
  assert.equal(report.safe, true, JSON.stringify(report.findings));
});

for (const id of ['_%61bc', '1abc', 'a:b', 'ab cd']) {
  test('strict ASCII XML ID shape rejects ' + JSON.stringify(id), () => {
    expectUnsafe(validSaml({ assertion: assertionXml({ id }) }), 'SAMLCAGE_ID_INVALID');
  });
}

test('percent encoded reference fragments do not receive parser-differential resolution', () => {
  const signature = signatureXml('response-id', { referenceUri: '#%72esponse-id' });
  expectUnsafe(validSaml({ signature }), 'SAMLCAGE_SIGNATURE_REFERENCE_URI_INVALID');
});

test('stray XMLDSig retrieval and object elements outside schema position are rejected', () => {
  const input = valid.replace('</samlp:Response>', '<ds:KeyInfo><ds:RetrievalMethod URI="https://169.254.169.254/key"/></ds:KeyInfo><ds:Object/></samlp:Response>');
  const report = auditSamlResponse(input, strictPolicy());
  assert.equal(report.safe, false);
  assertFinding(report, 'SAMLCAGE_SAML_ELEMENT_LOCATION_INVALID');
  assertFinding(report, 'SAMLCAGE_RETRIEVAL_METHOD_SSRF');
});

test('nested cloned Response elements are rejected even when IDs differ', () => {
  const nested = validSaml({ responseId: 'nested-response', assertion: assertionXml({ id: 'nested-assertion' }) });
  const input = valid.replace('</samlp:Response>', nested + '</samlp:Response>');
  expectUnsafe(input, 'SAMLCAGE_SAML_ELEMENT_LOCATION_INVALID');
});

test('Audience must be a direct child of AudienceRestriction', () => {
  const input = valid.replace('<saml:Audience>', '<x:wrapper xmlns:x="urn:x"><saml:Audience>').replace('</saml:Audience>', '</saml:Audience></x:wrapper>');
  expectUnsafe(input, 'SAMLCAGE_AUDIENCE_MISSING');
  expectUnsafe(input, 'SAMLCAGE_SAML_ELEMENT_LOCATION_INVALID');
});

test('nested non-success StatusCode cannot hide below a Success status', () => {
  const input = valid.replace(
    '<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>',
    '<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"/></samlp:StatusCode>'
  );
  expectUnsafe(input, 'SAMLCAGE_STATUS_NOT_SUCCESS');
});

test('multiple Subjects are ambiguous even without duplicate NameIDs', () => {
  const subject = `<saml:Subject><saml:NameID>user@example.test</saml:NameID><saml:SubjectConfirmation Method="${BEARER}"><saml:SubjectConfirmationData Recipient="${ACS}" NotOnOrAfter="2026-01-01T00:04:00Z" InResponseTo="${REQUEST_ID}"/></saml:SubjectConfirmation></saml:Subject><saml:Subject/>`;
  expectUnsafe(validSaml({ assertion: assertionXml({ subject }) }), 'SAMLCAGE_SUBJECT_MULTIPLE');
});

test('multiple AudienceRestriction elements are ambiguous', () => {
  const conditions = '<saml:Conditions NotBefore="2026-01-01T00:00:00Z" NotOnOrAfter="2026-01-01T00:04:00Z"><saml:AudienceRestriction><saml:Audience>https://sp.example.test/metadata</saml:Audience></saml:AudienceRestriction><saml:AudienceRestriction><saml:Audience>https://evil.example.test</saml:Audience></saml:AudienceRestriction></saml:Conditions>';
  expectUnsafe(validSaml({ assertion: assertionXml({ conditions }) }), 'SAMLCAGE_AUDIENCE_RESTRICTION_MULTIPLE');
});

test('nested elements cannot split and recombine Issuer text', () => {
  const input = valid.replace('<saml:Issuer>https://idp.example.test/metadata</saml:Issuer>', '<saml:Issuer>https://idp.example.test<x:split xmlns:x="urn:x">/</x:split>metadata</saml:Issuer>', 1);
  expectUnsafe(input, 'SAMLCAGE_IDENTITY_NESTED_ELEMENT');
});

for (const destination of ['https:\\\\sp.example.test\\\\acs', 'https:sp.example.test/acs', 'https://sp.example.test/a b', 'https://sp.example.test/%0d%0aacs', 'https://sp.example.test/%5cacs']) {
  test('unsafe Destination URL syntax rejected: ' + destination, () => {
    expectUnsafe(validSaml({ destination }), 'SAMLCAGE_DESTINATION_UNSAFE');
  });
}

test('future SubjectConfirmationData NotBefore is enforced', () => {
  const subject = `<saml:Subject><saml:NameID>user@example.test</saml:NameID><saml:SubjectConfirmation Method="${BEARER}"><saml:SubjectConfirmationData Recipient="${ACS}" NotBefore="2027-01-01T00:00:00Z" NotOnOrAfter="2027-01-01T00:04:00Z" InResponseTo="${REQUEST_ID}"/></saml:SubjectConfirmation></saml:Subject>`;
  expectUnsafe(validSaml({ assertion: assertionXml({ subject }) }), 'SAMLCAGE_SUBJECTCONFIRMATION_NOT_YET_VALID');
});

test('replay guard rejects unbounded clock values', () => {
  const guard = createReplayGuard({ now: () => 1e100 });
  assert.throws(() => guard.checkAndStore('assertion-id'), SamlCageError);
});

for (const value of ['%0d', '%250d', '%25250d', '%e2%80%ae', '%2525256aavascript:alert(1)', '/%2fevil.example', 'safe%20value']) {
  test('encoded RelayState attack rejected: ' + value, () => {
    const report = auditRelayState(value);
    assert.equal(report.safe, false);
  });
}

test('deeply encoded dangerous RelayState scheme is rejected', () => {
  let value = 'javascript:alert(1)';
  for (let round = 0; round < 9; round += 1) value = encodeURIComponent(value);
  const report = auditRelayState(value);
  assert.equal(report.safe, false);
  assert.equal(report.findings.some((finding) => finding.code === 'SAMLCAGE_RELAYSTATE_OPEN_REDIRECT'), true);
});

test('safe percent encoded RelayState token remains accepted after full decoding', () => {
  const report = auditRelayState('%257Btoken%257D');
  assert.equal(report.safe, true);
});

test('new adversarial error codes are exported immutably', () => {
  for (const key of [
    'SIGNATURE_VALUE_MISSING',
    'SIGNATURE_VALUE_INVALID',
    'DIGEST_VALUE_MISSING',
    'DIGEST_VALUE_INVALID',
    'IDENTITY_NESTED_ELEMENT',
    'SAML_ELEMENT_LOCATION_INVALID',
    'SUBJECT_MULTIPLE',
    'AUDIENCE_RESTRICTION_MULTIPLE',
    'SUBJECTCONFIRMATION_NOT_YET_VALID'
  ]) {
    assert.equal(typeof SAMLCAGE_ERROR_CODES[key], 'string');
  }
  assert.equal(Object.isFrozen(SAMLCAGE_ERROR_CODES), true);
});

test('correct exact transform and canonicalization URIs remain valid', () => {
  const transforms = `<ds:Transforms><ds:Transform Algorithm="${ENVELOPED}"/><ds:Transform Algorithm="${C14N}"/></ds:Transforms>`;
  const signature = signatureXml('response-id', { transforms });
  const report = auditSamlResponse(validSaml({ signature }), strictPolicy());
  assert.equal(report.safe, true, JSON.stringify(report.findings));
});

test('findings for hostile namespace input never leak attacker XML text', () => {
  const input = valid.replace('<ds:SignedInfo>', '<x:SignedInfo xmlns:x="http://evil.example/secret-marker">').replace('</ds:SignedInfo>', '</x:SignedInfo>');
  const report = auditSamlResponse(input, strictPolicy());
  assert.equal(JSON.stringify(report).includes('secret-marker'), false);
  assert.deepEqual(codes(report).includes('SAMLCAGE_SIGNATURE_NAMESPACE_INVALID'), true);
});
