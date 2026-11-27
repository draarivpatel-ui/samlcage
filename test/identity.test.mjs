import test from 'node:test';
import assert from 'node:assert/strict';
import { auditSamlResponse } from '../src/index.mjs';
import {
  ACS,
  assertFinding,
  assertionXml,
  hasFinding,
  strictPolicy,
  validSaml,
  BEARER,
  REQUEST_ID
} from './helpers.mjs';

function subjectWithNameId(nameIdXml) {
  return `<saml:Subject>${nameIdXml}<saml:SubjectConfirmation Method="${BEARER}"><saml:SubjectConfirmationData Recipient="${ACS}" NotOnOrAfter="2026-01-01T00:04:00Z" InResponseTo="${REQUEST_ID}"/></saml:SubjectConfirmation></saml:Subject>`;
}

test('valid identity envelope has no identity findings', () => {
  const report = auditSamlResponse(validSaml(), strictPolicy());
  assert.equal(report.safe, true, JSON.stringify(report.findings));
});

const nameIdCommentPayloads = [
  'admin@example.test<!-- -->.evil.test',
  'admin@example.test<!-- split -->.evil.test',
  '<!--prefix-->admin@example.test',
  'admin@example.test<!--suffix-->',
  'admin<!--a-->@example<!--b-->.test',
  'admin@example.test<!-- - --->.evil.test'
];
for (const payload of nameIdCommentPayloads) {
  test('NameID comment truncation blocked: ' + payload.slice(0, 28), () => {
    const input = validSaml({ assertionOptions: { nameId: payload } });
    const report = auditSamlResponse(input, strictPolicy());
    assert.equal(hasFinding(report, 'SAMLCAGE_NAMEID_COMMENT_TRUNCATION') || hasFinding(report, 'SAMLCAGE_XML_MALFORMED'), true);
  });
}

test('NameID CDATA injection is blocked', () => {
  const input = validSaml({ assertionOptions: { nameId: '<![CDATA[user@example.test]]>' } });
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_IDENTITY_CDATA');
});

test('split CDATA and text identity is blocked', () => {
  const input = validSaml({ assertionOptions: { nameId: '<![CDATA[user]]>@example.test' } });
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_IDENTITY_CDATA');
});

const issuerCommentPositions = [
  ['assertion issuer comment', { assertionOptions: { issuer: 'https://idp.example.test<!-- -->/metadata' } }],
  ['response issuer comment', { issuer: 'https://idp.example.test<!-- -->/metadata' }]
];
for (const [name, options] of issuerCommentPositions) {
  test('issuer comment injection blocked: ' + name, () => {
    const report = auditSamlResponse(validSaml(options), strictPolicy());
    assertFinding(report, 'SAMLCAGE_IDENTITY_COMMENT');
  });
}

test('audience comment injection is blocked', () => {
  const input = validSaml({ assertionOptions: { audience: 'https://sp.example.test<!-- -->/metadata' } });
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_IDENTITY_COMMENT');
});

test('audience CDATA injection is blocked', () => {
  const input = validSaml({ assertionOptions: { audience: '<![CDATA[https://sp.example.test/metadata]]>' } });
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_IDENTITY_CDATA');
});

function withAssertionFragment(fragment) {
  return validSaml().replace('</saml:Assertion>', fragment + '</saml:Assertion>');
}

test('AttributeValue comment injection is blocked', () => {
  const input = withAssertionFragment('<saml:AttributeStatement><saml:Attribute Name="role"><saml:AttributeValue>admin<!-- -->istrator</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>');
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_IDENTITY_COMMENT');
});

test('AttributeValue CDATA injection is blocked', () => {
  const input = withAssertionFragment('<saml:AttributeStatement><saml:Attribute Name="role"><saml:AttributeValue><![CDATA[admin]]></saml:AttributeValue></saml:Attribute></saml:AttributeStatement>');
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_IDENTITY_CDATA');
});

test('AuthnContextClassRef comment injection is blocked', () => {
  const input = withAssertionFragment('<saml:AuthnStatement AuthnInstant="2026-01-01T00:01:00Z"><saml:AuthnContext><saml:AuthnContextClassRef>urn:example<!--x-->:password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>');
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_IDENTITY_COMMENT');
});

test('StatusCode comment injection is blocked', () => {
  const input = validSaml().replace('<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>', '<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"><!--x--></samlp:StatusCode>');
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_IDENTITY_COMMENT');
});

test('multiple NameID elements are rejected', () => {
  const input = validSaml({
    assertionOptions: {
      subject: subjectWithNameId('<saml:NameID>user@example.test</saml:NameID><saml:NameID>admin@example.test</saml:NameID>')
    }
  });
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_MULTIPLE_NAMEID');
});

test('hidden nested second NameID is rejected', () => {
  const input = validSaml({
    assertionOptions: {
      subject: subjectWithNameId('<saml:NameID>user@example.test</saml:NameID>') + '<saml:NameID>admin@example.test</saml:NameID>'
    }
  });
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_MULTIPLE_NAMEID');
});

test('NameID outside Assertion Subject is rejected', () => {
  const input = validSaml().replace('</samlp:Response>', '<saml:NameID>admin@example.test</saml:NameID></samlp:Response>');
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_IDENTITY_ELEMENT_UNTRUSTED_LOCATION');
});

test('missing NameID is rejected', () => {
  const input = validSaml({
    assertionOptions: {
      subject: `<saml:Subject><saml:SubjectConfirmation Method="${BEARER}"><saml:SubjectConfirmationData Recipient="${ACS}" NotOnOrAfter="2026-01-01T00:04:00Z" InResponseTo="${REQUEST_ID}"/></saml:SubjectConfirmation></saml:Subject>`
    }
  });
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_NAMEID_MISSING');
});

test('missing Subject is rejected', () => {
  const input = validSaml({ assertionOptions: { subject: '' } });
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_SUBJECT_MISSING');
});

test('missing assertion Issuer is rejected', () => {
  const input = validSaml({ assertionOptions: { issuer: null } });
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_ISSUER_MISSING');
});

test('response Issuer and assertion Issuer mismatch is rejected', () => {
  const input = validSaml({ issuer: 'https://other-idp.example.test/metadata' });
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_ISSUER_MISMATCH');
});

test('assertion Issuer must exactly match expected Issuer', () => {
  const input = validSaml({ assertionOptions: { issuer: 'https://evil-idp.example.test/metadata' }, issuer: 'https://evil-idp.example.test/metadata' });
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_ISSUER_MISMATCH');
});

test('multiple assertion Issuer elements are rejected', () => {
  const input = validSaml().replace('</saml:Issuer>', '</saml:Issuer><saml:Issuer>https://evil.example.test/idp</saml:Issuer>');
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_MULTIPLE_ISSUER');
});

test('Issuer hidden in Extensions is rejected', () => {
  const input = validSaml().replace('</samlp:Response>', '<samlp:Extensions><saml:Issuer>https://evil.example.test/idp</saml:Issuer></samlp:Extensions></samlp:Response>');
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_IDENTITY_ELEMENT_UNTRUSTED_LOCATION');
});

const whitespaceNameIds = [
  ['leading space', ' user@example.test'],
  ['trailing space', 'user@example.test '],
  ['encoded trailing newline', 'user@example.test&#10;'],
  ['internal tab', 'user\t@example.test'],
  ['double internal space', 'user  admin@example.test'],
  ['unicode newline', 'user\n@example.test']
];
for (const [name, nameId] of whitespaceNameIds) {
  test('NameID whitespace spoofing blocked: ' + name, () => {
    const input = validSaml({ assertionOptions: { nameId } });
    const report = auditSamlResponse(input, strictPolicy());
    assertFinding(report, 'SAMLCAGE_IDENTITY_WHITESPACE');
  });
}

test('Issuer whitespace spoofing is blocked', () => {
  const input = validSaml({ assertionOptions: { issuer: ' https://idp.example.test/metadata' }, issuer: ' https://idp.example.test/metadata' });
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_IDENTITY_WHITESPACE');
});

const unsafeNameIds = [
  ['bidi override', 'user\u202E@example.test'],
  ['left to right mark', 'user\u200E@example.test'],
  ['zero width space', 'user\u200B@example.test'],
  ['soft hyphen', 'user\u00AD@example.test'],
  ['encoded bidi', 'user&#x202E;@example.test']
];
for (const [name, nameId] of unsafeNameIds) {
  test('NameID invisible character spoofing blocked: ' + name, () => {
    const input = validSaml({ assertionOptions: { nameId } });
    const report = auditSamlResponse(input, strictPolicy());
    assertFinding(report, 'SAMLCAGE_IDENTITY_UNSAFE_CHARACTERS');
  });
}

test('empty NameID is rejected as missing identity behavior', () => {
  const input = validSaml({ assertionOptions: { nameId: '' } });
  const report = auditSamlResponse(input, strictPolicy());
  assert.equal(hasFinding(report, 'SAMLCAGE_NAMEID_MISSING') || hasFinding(report, 'SAMLCAGE_IDENTITY_WHITESPACE'), true);
});

for (const payload of ['user@example.test', 'a@b', 'opaque-token-123', 'urn:example:user:42']) {
  test('ordinary non-whitespace NameID shape accepted: ' + payload, () => {
    const input = validSaml({ assertionOptions: { nameId: payload } });
    const report = auditSamlResponse(input, strictPolicy());
    assert.equal(hasFinding(report, 'SAMLCAGE_IDENTITY_WHITESPACE'), false);
    assert.equal(hasFinding(report, 'SAMLCAGE_IDENTITY_UNSAFE_CHARACTERS'), false);
  });
}
