import test from 'node:test';
import assert from 'node:assert/strict';
import { auditSamlResponse, createReplayGuard, SamlCageError, validateSamlResponse } from '../src/index.mjs';
import { ACS, assertFinding, assertionXml, hasFinding, strictPolicy, validSaml, BEARER, REQUEST_ID } from './helpers.mjs';

function audit(input, overrides = {}) {
  return auditSamlResponse(input, strictPolicy(overrides));
}

test('valid temporal and binding envelope passes', () => {
  assert.equal(audit(validSaml()).safe, true);
});

const destinationCases = [
  ['missing when strict', { destination: null }, 'SAMLCAGE_DESTINATION_MISSING'],
  ['http URL', { destination: 'http://sp.example.test/acs' }, 'SAMLCAGE_DESTINATION_UNSAFE'],
  ['protocol relative', { destination: '//sp.example.test/acs' }, 'SAMLCAGE_DESTINATION_UNSAFE'],
  ['credentials', { destination: 'https://user:pass@sp.example.test/acs' }, 'SAMLCAGE_DESTINATION_UNSAFE'],
  ['fragment', { destination: 'https://sp.example.test/acs#fragment' }, 'SAMLCAGE_DESTINATION_UNSAFE'],
  ['wrong host', { destination: 'https://evil.example.test/acs' }, 'SAMLCAGE_DESTINATION_MISMATCH'],
  ['wrong path', { destination: 'https://sp.example.test/other' }, 'SAMLCAGE_DESTINATION_MISMATCH'],
  ['trailing slash difference', { destination: 'https://sp.example.test/acs/' }, 'SAMLCAGE_DESTINATION_MISMATCH'],
  ['case difference in path', { destination: 'https://sp.example.test/ACS' }, 'SAMLCAGE_DESTINATION_MISMATCH'],
  ['javascript scheme', { destination: 'javascript:alert(1)' }, 'SAMLCAGE_DESTINATION_UNSAFE']
];
for (const [name, options, code] of destinationCases) {
  test('destination policy: ' + name, () => {
    assertFinding(audit(validSaml(options)), code);
  });
}

test('enterprise policy permits missing destination when not expected', () => {
  const input = validSaml({ destination: null });
  const report = auditSamlResponse(input, { preset: 'enterprise', now: '2026-01-01T00:01:30Z', allowIdpInitiated: true, expectedInResponseTo: REQUEST_ID });
  assert.equal(hasFinding(report, 'SAMLCAGE_DESTINATION_MISSING'), false);
});

const audienceCases = [
  ['wrong audience', { audience: 'https://evil.example.test/metadata' }, 'SAMLCAGE_AUDIENCE_MISMATCH'],
  ['empty audience', { audience: '' }, 'SAMLCAGE_AUDIENCE_MISMATCH'],
  ['trailing space audience', { audience: 'https://sp.example.test/metadata ' }, 'SAMLCAGE_AUDIENCE_MISMATCH']
];
for (const [name, assertionOptions, code] of audienceCases) {
  test('audience policy: ' + name, () => {
    assertFinding(audit(validSaml({ assertionOptions })), code);
  });
}

test('missing audience is rejected in strict mode', () => {
  const conditions = '<saml:Conditions NotBefore="2026-01-01T00:00:00Z" NotOnOrAfter="2026-01-01T00:04:00Z"><saml:AudienceRestriction/></saml:Conditions>';
  assertFinding(audit(validSaml({ assertionOptions: { conditions } })), 'SAMLCAGE_AUDIENCE_MISSING');
});

test('one exact audience among several is accepted', () => {
  const conditions = '<saml:Conditions NotBefore="2026-01-01T00:00:00Z" NotOnOrAfter="2026-01-01T00:04:00Z"><saml:AudienceRestriction><saml:Audience>urn:other</saml:Audience><saml:Audience>https://sp.example.test/metadata</saml:Audience></saml:AudienceRestriction></saml:Conditions>';
  const report = audit(validSaml({ assertionOptions: { conditions } }));
  assert.equal(hasFinding(report, 'SAMLCAGE_AUDIENCE_MISMATCH'), false);
});

const recipientCases = [
  ['missing recipient', { recipient: null }, 'SAMLCAGE_RECIPIENT_MISSING'],
  ['http recipient', { recipient: 'http://sp.example.test/acs' }, 'SAMLCAGE_RECIPIENT_UNSAFE'],
  ['credential recipient', { recipient: 'https://u:p@sp.example.test/acs' }, 'SAMLCAGE_RECIPIENT_UNSAFE'],
  ['fragment recipient', { recipient: 'https://sp.example.test/acs#x' }, 'SAMLCAGE_RECIPIENT_UNSAFE'],
  ['wrong recipient', { recipient: 'https://evil.example.test/acs' }, 'SAMLCAGE_RECIPIENT_MISMATCH'],
  ['recipient trailing slash', { recipient: 'https://sp.example.test/acs/' }, 'SAMLCAGE_RECIPIENT_MISMATCH']
];
for (const [name, assertionOptions, code] of recipientCases) {
  test('recipient policy: ' + name, () => {
    assertFinding(audit(validSaml({ assertionOptions })), code);
  });
}

test('separate expected recipient is enforced', () => {
  const input = validSaml({ assertionOptions: { recipient: 'https://sp.example.test/alternate-acs' } });
  const report = audit(input, { expectedRecipient: 'https://sp.example.test/alternate-acs' });
  assert.equal(hasFinding(report, 'SAMLCAGE_RECIPIENT_MISMATCH'), false);
});

const irtCases = [
  ['missing response correlation', { inResponseTo: null }, 'SAMLCAGE_INRESPONSETO_MISSING'],
  ['wrong response correlation', { inResponseTo: 'wrong-request' }, 'SAMLCAGE_INRESPONSETO_MISMATCH'],
  ['missing subject confirmation correlation', { assertionOptions: { inResponseTo: null } }, 'SAMLCAGE_INRESPONSETO_MISSING'],
  ['wrong subject confirmation correlation', { assertionOptions: { inResponseTo: 'wrong-request' } }, 'SAMLCAGE_INRESPONSETO_MISMATCH']
];
for (const [name, options, code] of irtCases) {
  test('InResponseTo policy: ' + name, () => {
    const assertionOptions = options.assertionOptions || {};
    assertFinding(audit(validSaml({ ...options, assertionOptions })), code);
  });
}

test('unconfigured correlation is unexpected in strict mode', () => {
  const report = audit(validSaml(), { expectedInResponseTo: null });
  assertFinding(report, 'SAMLCAGE_INRESPONSETO_UNEXPECTED');
});

test('missing correlation requires explicit IdP-initiated opt in', () => {
  const input = validSaml({ inResponseTo: null, assertionOptions: { inResponseTo: null } });
  assertFinding(audit(input, { expectedInResponseTo: null }), 'SAMLCAGE_INRESPONSETO_MISSING');
  const allowed = audit(input, { expectedInResponseTo: null, allowIdpInitiated: true });
  assert.equal(hasFinding(allowed, 'SAMLCAGE_INRESPONSETO_MISSING'), false);
});

const statusCases = [
  ['failure status', 'urn:oasis:names:tc:SAML:2.0:status:Requester'],
  ['responder status', 'urn:oasis:names:tc:SAML:2.0:status:Responder'],
  ['version mismatch status', 'urn:oasis:names:tc:SAML:2.0:status:VersionMismatch'],
  ['empty status', '']
];
for (const [name, status] of statusCases) {
  test('status policy: ' + name, () => {
    assertFinding(audit(validSaml({ status })), 'SAMLCAGE_STATUS_NOT_SUCCESS');
  });
}

test('missing status is rejected', () => {
  const input = validSaml().replace(/<samlp:Status>.*<\/samlp:Status>/, '');
  assertFinding(audit(input), 'SAMLCAGE_STATUS_MISSING');
});

const timeCases = [
  ['expired conditions', { notOnOrAfter: '2026-01-01T00:00:20Z' }, 'SAMLCAGE_ASSERTION_EXPIRED'],
  ['not yet valid', { notBefore: '2026-01-01T00:03:00Z' }, 'SAMLCAGE_ASSERTI1ON_NOT_YET_VALID'],
  ['invalid month', { notBefore: '2026-13-01T00:00:00Z' }, 'SAMLCAGE_TIME_INVALID'],
  ['invalid day', { notBefore: '2026-02-30T00:00:00Z' }, 'SAMLCAGE_TIME_INVALID'],
  ['missing timezone', { notOnOrAfter: '2026-01-01T00:04:00' }, 'SAMLCAGE_TIME_INVALID'],
  ['date only', { notOnOrAfter: '2026-01-01' }, 'SAMLCAGE_TIME_INVALID'],
  ['notbefore after notonorafter', { notBefore: '2026-01-01T00:05:00Z', notOnOrAfter: '2026-01-01T00:04:00Z' }, 'SAMLCAGE_TIME_INVALID'],
  ['immortal assertion', { notBefore: '2026-01-01T00:00:00Z', notOnOrAfter: '2027-01-01T00:00:00Z' }, 'SAMLCAGE_ASSERTION_LIFETIME_EXCEEDED'],
  ['lifetime just over cap', { notBefore: '2026-01-01T00:00:00Z', notOnOrAfter: '2026-01-01T00:05:01Z' }, 'SAMLCAGE_ASSERTION_LIFETIME_EXCEEDED']
];
for (const [name, assertionOptions, code] of timeCases) {
  const fixedCode = code === 'SAMLCAGE_ASSERTI1ON_NOT_YET_VALID' ? 'SAMLCAGE_ASSERTION_NOT_YET_VALID' : code;
  test('time policy: ' + name, () => {
    assertFinding(audit(validSaml({ assertionOptions })), fixedCode);
  });
}

test('positive timezone offset is accepted', () => {
  const assertionOptions = { notBefore: '2026-01-01T05:30:00+05:30', notOnOrAfter: '2026-01-01T05:34:00+05:30', subjectNotOnOrAfter: '2026-01-01T05:34:00+05:30' };
  const report = audit(validSaml({ assertionOptions }));
  assert.equal(hasFinding(report, 'SAMLCAGE_TIME_INVALID'), false, JSON.stringify(report.findings));
});

test('negative timezone offset is accepted', () => {
  const assertionOptions = { notBefore: '2025-12-31T19:00:00-05:00', notOnOrAfter: '2025-12-31T19:04:00-05:00', subjectNotOnOrAfter: '2025-12-31T19:04:00-05:00' };
  const report = audit(validSaml({ assertionOptions }));
  assert.equal(hasFinding(report, 'SAMLCAGE_TIME_INVALID'), false, JSON.stringify(report.findings));
});

test('missing Conditions is rejected in strict mode', () => {
  assertFinding(audit(validSaml({ assertionOptions: { conditions: '' } })), 'SAMLCAGE_CONDITIONS_MISSING');
});

test('multiple Conditions are rejected', () => {
  const c = assertionXml().match(/<saml:Conditions[\s\S]*?<\/saml:Conditions>/)[0];
  const input = validSaml().replace('</saml:Assertion>', c + '</saml:Assertion>');
  assertFinding(audit(input), 'SAMLCAGE_CONDITIONS_MULTIPLE');
});

test('missing NotOnOrAfter is rejected', () => {
  const conditions = '<saml:Conditions NotBefore="2026-01-01T00:00:00Z"><saml:AudienceRestriction><saml:Audience>https://sp.example.test/metadata</saml:Audience></saml:AudienceRestriction></saml:Conditions>';
  assertFinding(audit(validSaml({ assertionOptions: { conditions } })), 'SAMLCAGE_NOTONORAFTER_MISSING');
});

test('missing IssueInstant is rejected in strict mode', () => {
  const input = validSaml().replace(' IssueInstant="2026-01-01T00:01:00Z"', '');
  assertFinding(audit(input), 'SAMLCAGE_ISSUEINSTANT_MISSING');
});

test('future IssueInstant beyond skew is rejected', () => {
  assertFinding(audit(validSaml({ issueInstant: '2026-01-01T00:04:00Z', assertionOptions: { issueInstant: '2026-01-01T00:04:00Z' } })), 'SAMLCAGE_ISSUEINSTANT_FUTURE');
});

test('invalid IssueInstant is rejected', () => {
  assertFinding(audit(validSaml({ issueInstant: 'not-a-time' })), 'SAMLCAGE_ISSUEINSTANT_INVALID');
});

test('clock skew boundary accepts small expiry difference', () => {
  const assertionOptions = { subjectNotOnOrAfter: '2026-01-01T00:00:31Z', notOnOrAfter: '2026-01-01T00:00:31Z' };
  const report = audit(validSaml({ assertionOptions }), { clockSkewSeconds: 60 });
  assert.equal(hasFinding(report, 'SAMLCAGE_ASSERTION_EXPIRED'), false);
});

function subjectConfirmationXml(inner) {
  return `<saml:Subject><saml:NameID>user@example.test</saml:NameID><saml:SubjectConfirmation Method="${BEARER}">${inner}</saml:SubjectConfirmation></saml:Subject>`;
}

test('missing SubjectConfirmation is rejected', () => {
  const subject = '<saml:Subject><saml:NameID>user@example.test</saml:NameID></saml:Subject>';
  assertFinding(audit(validSaml({ assertionOptions: { subject } })), 'SAMLCAGE_SUBJECTCONFIRMATION_MISSING');
});

test('multiple SubjectConfirmation elements are rejected', () => {
  const data = `<saml:SubjectConfirmationData Recipient="${ACS}" NotOnOrAfter="2026-01-01T00:04:00Z" InResponseTo="${REQUEST_ID}"/>`;
  const subject = `<saml:Subject><saml:NameID>user@example.test</saml:NameID><saml:SubjectConfirmation Method="${BEARER}">${data}</saml:SubjectConfirmation><saml:SubjectConfirmation Method="${BEARER}">${data}</saml:SubjectConfirmation></saml:Subject>`;
  assertFinding(audit(validSaml({ assertionOptions: { subject } })), 'SAMLCAGE_SUBJECTCONFIRMATION_MULTIPLE');
});

test('non bearer SubjectConfirmation is rejected', () => {
  const subject = `<saml:Subject><saml:NameID>user@example.test</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"><saml:SubjectConfirmationData Recipient="${ACS}" NotOnOrAfter="2026-01-01T00:04:00Z" InResponseTo="${REQUEST_ID}"/></saml:SubjectConfirmation></saml:Subject>`;
  assertFinding(audit(validSaml({ assertionOptions: { subject } })), 'SAMLCAGE_SUBJECTCONFIRMATION_METHOD_UNSUPPORTED');
});

test('missing SubjectConfirmationData is rejected', () => {
  assertFinding(audit(validSaml({ assertionOptions: { subject: subjectConfirmationXml('') } })), 'SAMLCAGE_SUBJECTCONFIRMATIONDATA_MISSING');
});

test('multiple SubjectConfirmationData elements are rejected', () => {
  const data = `<saml:SubjectConfirmationData Recipient="${ACS}" NotOnOrAfter="2026-01-01T00:04:00Z" InResponseTo="${REQUEST_ID}"/>`;
  assertFinding(audit(validSaml({ assertionOptions: { subject: subjectConfirmationXml(data + data) } })), 'SAMLCAGE_SUBJECTCONFIRMATIONDATA_MULTIPLE');
});

test('expired SubjectConfirmationData is rejected', () => {
  assertFinding(audit(validSaml({ assertionOptions: { subjectNotOnOrAfter: '2026-01-01T00:00:20Z' } })), 'SAMLCAGE_SUBJECTCONFIRMATION_EXPIRED');
});

test('missing assertion element is rejected', () => {
  const input = validSaml().replace(/<saml:Assertion[\s\S]*<\/saml:Assertion>/, '');
  assertFinding(audit(input), 'SAMLCAGE_ASSERTION_MISSING');
});

test('wrong root element is rejected', () => {
  const broken = validSaml().replace('<samlp:Response', '<samlp:EvilResponse');
  assertFinding(audit(broken), 'SAMLCAGE_XML_MALFORMED');
  const wrong = validSaml().replace('<samlp:Response', '<samlp:EvilResponse').replace('</samlp:Response>', '</samlp:EvilResponse>');
  assertFinding(audit(wrong), 'SAMLCAGE_RESPONSE_ROOT_INVALID');
});

test('wrong response namespace is rejected', () => {
  const input = validSaml().replace('urn:oasis:names:tc:SAML:2.0:protocol', 'urn:evil:protocol');
  assertFinding(audit(input), 'SAMLCAGE_RESPONSE_NAMESPACE_INVALID');
});

test('wrong assertion namespace is rejected', () => {
  const input = validSaml().replace('urn:oasis:names:tc:SAML:2.0:assertion', 'urn:evil:assertion');
  assertFinding(audit(input), 'SAMLCAGE_ASSERTION_NAMESPACE_INVALID');
});

test('replay guard accepts then rejects the same assertion ID', () => {
  const guard = createReplayGuard({ now: 1767225690000, ttlSeconds: 300 });
  assert.equal(guard.checkAndStore('a1').accepted, true);
  assert.equal(guard.checkAndStore('a1').replay, true);
});

test('replay guard expires entries after TTL', () => {
  let now = 100000;
  const guard = createReplayGuard({ now: () => now, ttlSeconds: 5 });
  assert.equal(guard.checkAndStore('a1').accepted, true);
  now += 5001;
  assert.equal(guard.checkAndStore('a1').accepted, true);
});

test('replay guard fails closed at capacity instead of evicting unexpired entries', () => {
  const guard = createReplayGuard({ now: 100000, ttlSeconds: 60, maxEntries: 2 });
  assert.equal(guard.checkAndStore('victim').accepted, true);
  assert.equal(guard.checkAndStore('flood-1').accepted, true);
  assert.throws(
    () => guard.checkAndStore('flood-2'),
    (error) => error instanceof SamlCageError && error.code === 'SAMLCAGE_REPLAY_CACHE_FULL',
  );
  assert.equal(guard.peek('victim').present, true);
  assert.equal(guard.peek('flood-2').present, false);
  const replay = guard.checkAndStore('victim');
  assert.equal(replay.accepted, false);
  assert.equal(replay.replay, true);
});

test('replay guard reuses capacity after entries expire', () => {
  let now = 100000;
  const guard = createReplayGuard({ now: () => now, ttlSeconds: 5, maxEntries: 2 });
  guard.checkAndStore('a');
  guard.checkAndStore('b');
  now += 5001;
  const result = guard.checkAndStore('c');
  assert.equal(result.accepted, true);
  assert.equal(result.evicted, 2);
  assert.equal(guard.peek('a').present, false);
  assert.equal(guard.peek('c').present, true);
});

test('replay guard rejects hostile IDs', () => {
  const guard = createReplayGuard({ now: 100000 });
  assert.throws(() => guard.checkAndStore('bad\u202Eid'), SamlCageError);
});

test('policy replay guard integration detects replayed assertions', () => {
  const guard = createReplayGuard({ now: 1767225690000 });
  const input = validSaml();
  assert.equal(guard.checkAndStore('assertion-id').accepted, true);
  const replayed = audit(input, { replayGuard: guard });
  assertFinding(replayed, 'SAMLCAGE_REPLAY_DETECTED');
});

test('policy replay guard audit is read-only before cryptographic verification', () => {
  const guard = createReplayGuard({ now: 1767225690000 });
  const input = validSaml();
  const report = audit(input, { replayGuard: guard });
  assert.equal(report.safe, true);
  assert.equal(guard.size(), 0);
  assert.equal(guard.checkAndStore('assertion-id').accepted, true);
});

test('unsigned flood traffic never consumes replay capacity or blocks a later valid assertion', () => {
  const guard = createReplayGuard({ now: 1767225690000, ttlSeconds: 300, maxEntries: 1 });
  for (let index = 0; index < 4; index += 1) {
    const input = validSaml({
      responseId: `flood-response-${index}`,
      signature: '',
      assertionOptions: { id: `flood-assertion-${index}` }
    });
    assert.throws(() => validateSamlResponse(input, strictPolicy({ replayGuard: guard })), SamlCageError);
  }
  assert.equal(guard.size(), 0);
  const input = validSaml({
    responseId: 'valid-response-after-flood',
    assertionOptions: { id: 'valid-assertion-after-flood' }
  });
  const report = validateSamlResponse(input, strictPolicy({ replayGuard: guard }));
  assert.equal(report.safe, true);
  assert.equal(guard.checkAndStore('valid-assertion-after-flood').accepted, true);
});

test('replay guard check is non-mutating and capacity aware', () => {
  let now = 100000;
  const guard = createReplayGuard({ now: () => now, ttlSeconds: 5, maxEntries: 1 });
  assert.equal(guard.checkAndStore('seen').accepted, true);
  const stored = guard.check('seen');
  assert.equal(stored.present, true);
  assert.equal(stored.replay, true);
  assert.equal(stored.capacityFull, true);
  const fresh = guard.check('fresh');
  assert.equal(fresh.present, false);
  assert.equal(fresh.replay, false);
  assert.equal(fresh.capacityFull, true);
  assert.equal(guard.size(), 1);
  now += 5001;
  const expired = guard.check('seen');
  assert.equal(expired.present, false);
  assert.equal(expired.replay, false);
  assert.equal(expired.capacityFull, false);
  assert.equal(guard.prune(), 1);
});

test('policy replay guard integration surfaces cache-full fail-closed state', () => {
  const guard = createReplayGuard({ now: 1767225690000, ttlSeconds: 300, maxEntries: 1 });
  assert.equal(guard.checkAndStore('seeded-unexpired').accepted, true);
  const report = audit(validSaml(), { replayGuard: guard });
  assertFinding(report, 'SAMLCAGE_REPLAY_CACHE_FULL');
});

test('replay guard capacity methods are deterministic', () => {
  const guard = createReplayGuard({ now: 1000, ttlSeconds: 10, maxEntries: 1 });
  assert.equal(guard.ttlSeconds(), 10);
  assert.equal(guard.maxEntries(), 1);
  guard.checkAndStore('one');
  assert.throws(() => guard.checkAndStore('two'), SamlCageError);
  assert.equal(guard.size(), 1);
  assert.equal(guard.peek('one').present, true);
  assert.equal(guard.peek('two').present, false);
  guard.clear();
  assert.equal(guard.size(), 0);
});
