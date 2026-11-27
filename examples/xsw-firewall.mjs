import { auditSamlResponse } from '../src/index.mjs';

const wrapped = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="response-xsw" IssueInstant="2026-01-01T00:01:00Z" Destination="https://sp.example.test/acs"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="evil-assertion" IssueInstant="2026-01-01T00:01:00Z"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><saml:Subject><saml:NameID>attacker@example.test</saml:NameID></saml:Subject></saml:Assertion><samlp:Extensions><saml:Assertion ID="signed-original" IssueInstant="2026-01-01T00:01:00Z"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#signed-original"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AA==</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AA==</ds:SignatureValue></ds:Signature></saml:Assertion></samlp:Extensions></samlp:Response>';

const report = auditSamlResponse(wrapped, {
  preset: 'auditOnly',
  now: '2026-01-01T00:01:30Z'
});

console.log('safe:', report.safe);
for (const finding of report.findings) console.log(finding.code, finding.path || '');
