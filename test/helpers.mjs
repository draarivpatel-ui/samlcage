import assert from 'node:assert/strict';
import { deflateRawSync } from 'node:zlib';

export const FIXED_NOW = '2026-01-01T00:01:30Z';
export const ISSUER = 'https://idp.example.test/metadata';
export const AUDIENCE = 'https://sp.example.test/metadata';
export const ACS = 'https://sp.example.test/acs';
export const REQUEST_ID = 'request-1';
export const BEARER = 'urn:oasis:names:tc:SAML:2.0:cm:bearer';
export const SUCCESS = 'urn:oasis:names:tc:SAML:2.0:status:Success';
export const C14N = 'http://www.w3.org/2001/10/xml-exc-c14n#';
export const ENVELOPED = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';
export const RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
export const DIGEST_SHA256 = 'http://www.w3.org/2001/04/xmlenc#sha256';

export function signatureXml(targetId, options = {}) {
  const transforms = options.transforms === undefined ? `<ds:Transforms><ds:Transform Algorithm="${ENVELOPED}"/><ds:Transform Algorithm="${C14N}"/></ds:Transforms>` : options.transforms;
  const signatureMethod = options.signatureMethod || RSA_SHA256;
  const digestMethod = options.digestMethod || DIGEST_SHA256;
  const referenceUri = options.referenceUri === undefined ? `#${targetId}` : options.referenceUri;
  const extraKeyInfo = options.keyInfo || '';
  return `<ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="${C14N}"/><ds:SignatureMethod Algorithm="${signatureMethod}"/><ds:Reference URI="${referenceUri}">${transforms}<ds:DigestMethod Algorithm="${digestMethod}"/><ds:DigestValue>AA==</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AA==</ds:SignatureValue>${extraKeyInfo}</ds:Signature>`;
}

export function assertionXml(options = {}) {
  const id = options.id === undefined ? 'assertion-id' : options.id;
  const nameId = options.nameId === undefined ? 'user@example.test' : options.nameId;
  const issuer = options.issuer === undefined ? ISSUER : options.issuer;
  const issueInstant = options.issueInstant === undefined ? '2026-01-01T00:01:00Z' : options.issueInstant;
  const notBefore = options.notBefore === undefined ? '2026-01-01T00:00:00Z' : options.notBefore;
  const notOnOrAfter = options.notOnOrAfter === undefined ? '2026-01-01T00:04:00Z' : options.notOnOrAfter;
  const subjectNotOnOrAfter = options.subjectNotOnOrAfter === undefined ? '2026-01-01T00:04:00Z' : options.subjectNotOnOrAfter;
  const recipient = options.recipient === undefined ? ACS : options.recipient;
  const inResponseTo = options.inResponseTo === undefined ? REQUEST_ID : options.inResponseTo;
  const audience = options.audience === undefined ? AUDIENCE : options.audience;
  const signature = options.signature === undefined ? '' : options.signature;
  const recipientAttr = recipient === null ? '' : ` Recipient="${recipient}"`;
  const subjectNotOnOrAfterAttr = subjectNotOnOrAfter === null ? '' : ` NotOnOrAfter="${subjectNotOnOrAfter}"`;
  const inResponseToAttr = inResponseTo === null ? '' : ` InResponseTo="${inResponseTo}"`;
  const subject = options.subject === undefined
    ? `<saml:Subject><saml:NameID>${nameId}</saml:NameID><saml:SubjectConfirmation Method="${BEARER}"><saml:SubjectConfirmationData${recipientAttr}${subjectNotOnOrAfterAttr}${inResponseToAttr}/></saml:SubjectConfirmation></saml:Subject>`
    : options.subject;
  const conditions = options.conditions === undefined
    ? `<saml:Conditions NotBefore="${notBefore}" NotOnOrAfter="${notOnOrAfter}"><saml:AudienceRestriction><saml:Audience>${audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>`
    : options.conditions;
  const issuerXml = issuer === null ? '' : `<saml:Issuer>${issuer}</saml:Issuer>`;
  return `<saml:Assertion Version="2.0" ID="${id}" IssueInstant="${issueInstant}">${issuerXml}${signature}${subject}${conditions}</saml:Assertion>`;
}

export function validSaml(options = {}) {
  const responseId = options.responseId || 'response-id';
  const issuer = options.issuer === undefined ? ISSUER : options.issuer;
  const issueInstant = options.issueInstant === undefined ? '2026-01-01T00:01:00Z' : options.issueInstant;
  const destination = options.destination === undefined ? ACS : options.destination;
  const inResponseTo = options.inResponseTo === undefined ? REQUEST_ID : options.inResponseTo;
  const status = options.status === undefined ? SUCCESS : options.status;
  const signature = options.signature === undefined ? signatureXml(responseId) : options.signature;
  const assertion = options.assertion || assertionXml(options.assertionOptions || {});
  const destinationAttr = destination === null ? '' : ` Destination="${destination}"`;
  const inResponseToAttr = inResponseTo === null ? '' : ` InResponseTo="${inResponseTo}"`;
  const issuerXml = issuer === null ? '' : `<saml:Issuer>${issuer}</saml:Issuer>`;
  return `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="${responseId}" Version="2.0" IssueInstant="${issueInstant}"${destinationAttr}${inResponseToAttr}>${issuerXml}${signature}<samlp:Status><samlp:StatusCode Value="${status}"/></samlp:Status>${assertion}</samlp:Response>`;
}

export function strictPolicy(overrides = {}) {
  return {
    preset: 'strict',
    now: FIXED_NOW,
    expectedIssuer: ISSUER,
    expectedAudience: AUDIENCE,
    expectedDestination: ACS,
    expectedInResponseTo: REQUEST_ID,
    ...overrides
  };
}

export function codes(report) {
  return report.findings.map((finding) => finding.code);
}

export function hasFinding(report, code) {
  return codes(report).includes(code);
}

export function assertFinding(report, code) {
  assert.equal(hasFinding(report, code), true, 'expected ' + code + ' in ' + codes(report).join(','));
}

export function assertNoFinding(report, code) {
  assert.equal(hasFinding(report, code), false, 'unexpected ' + code + ' in ' + codes(report).join(','));
}

export function base64(text) {
  return Buffer.from(text, 'utf8').toString('base64');
}

export function deflateBase64(text) {
  return deflateRawSync(Buffer.from(text, 'utf8')).toString('base64');
}

export function replaceOnce(text, needle, replacement) {
  const index = text.indexOf(needle);
  assert.notEqual(index, -1, 'mutation target missing: ' + needle.slice(0, 80));
  return text.slice(0, index) + replacement + text.slice(index + needle.length);
}

export function evilAssertion(id = 'evil-assertion', nameId = 'admin@example.test') {
  return assertionXml({ id, nameId });
}
