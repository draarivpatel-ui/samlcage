import test from 'node:test';
import assert from 'node:assert/strict';
import samlcage, {
  SAMLCAGE_VERSION,
  SAMLCAGE_ERROR_CODES,
  CODE,
  SAMLCAGE_SEVERITY,
  SAML_POLICIES,
  SamlCageError,
  createSamlPolicy,
  getPolicy,
  auditSamlResponse,
  validateSamlResponse,
  isSafeSamlResponse,
  inspectSamlResponse
} from '../src/index.mjs';
import { strictPolicy, validSaml, assertFinding, hasFinding } from './helpers.mjs';

function expectInvalid(fn, label) {
  assert.throws(fn, (error) => error instanceof SamlCageError && error.code === 'SAMLCAGE_INVALID_OPTIONS', label);
}

test('public API exposes stable top level surface', () => {
  assert.equal(typeof SAMLCAGE_VERSION, 'string');
  assert.equal(typeof SAMLCAGE_ERROR_CODES, 'object');
  assert.equal(CODE, SAMLCAGE_ERROR_CODES);
  assert.equal(typeof SAMLCAGE_SEVERITY.CRITICAL, 'string');
  assert.equal(typeof SAML_POLICIES.strict, 'object');
  assert.equal(typeof createSamlPolicy, 'function');
  assert.equal(typeof getPolicy, 'function');
  assert.equal(typeof auditSamlResponse, 'function');
  assert.equal(typeof validateSamlResponse, 'function');
  assert.equal(typeof isSafeSamlResponse, 'function');
  assert.equal(typeof inspectSamlResponse, 'function');
});

test('default export mirrors named API', () => {
  for (const key of ['SAMLCAGE_VERSION','SAMLCAGE_ERROR_CODES','CODE','SAMLCAGE_SEVERITY','SAML_POLICIES','SamlCageError','createSamlPolicy','getPolicy','auditSamlResponse','validateSamlResponse','isSafeSamlResponse','inspectSamlResponse','createReplayGuard','auditRelayState','isSafeRelayState']) {
    assert.equal(Object.hasOwn(samlcage, key), true, key);
  }
  assert.equal(samlcage.auditSamlResponse, auditSamlResponse);
});

test('default export is deeply immutable at top level', () => {
  assert.equal(Object.isFrozen(samlcage), true);
  assert.throws(() => { samlcage.newKey = 1; }, TypeError);
});

for (const preset of ['strict', 'enterprise', 'auditOnly']) {
  test('preset exists and normalizes: ' + preset, () => {
    const policy = getPolicy(preset);
    assert.equal(policy.preset, preset);
    assert.equal(Object.isFrozen(policy), true);
  });
}

for (const badPreset of ['', 'STRICT', 'unknown', 'strict ', ' default']) {
  test('unknown preset rejected: ' + JSON.stringify(badPreset), () => {
    expectInvalid(() => getPolicy(badPreset));
  });
}

for (const invalidBase of [{}, [], 1, true, Symbol('x')]) {
  test('non string policy base rejected', () => {
    expectInvalid(() => createSamlPolicy(invalidBase));
  });
}

for (const invalidOverrides of [[], 'x', 1, true]) {
  test('non plain policy overrides rejected', () => {
    expectInvalid(() => createSamlPolicy('strict', invalidOverrides));
  });
}

for (const key of ['__proto__', 'constructor', 'prototype']) {
  test('prototype pollution policy key rejected: ' + key, () => {
    const overrides = JSON.parse('{"' + key + '":{}}');
    expectInvalid(() => createSamlPolicy('strict', overrides));
  });
}

test('unknown policy option is rejected', () => {
  expectInvalid(() => createSamlPolicy('strict', { notARealOption: true }));
});

const booleanKeys = ['allowMultipleAssertions','allowIdpInitiated','requireSignature','requireStatusSuccess','requireBearerConfirmation','requireConditions','requireIssueInstant','requireDestination','requireAudience','requireRecipient','requireInResponseTo','allowRetrievalMethod','reportOnly'];
for (const key of booleanKeys) {
  test('boolean policy type enforced: ' + key, () => {
    expectInvalid(() => createSamlPolicy('strict', { [key]: 1 }));
  });
}

const integerRanges = {
  maxInputBytes: [0, 16777217],
  maxXmlBytes: [0, 16777217],
  maxCompressionRatio: [0, 1001],
  maxDepth: [0, 257],
  maxElements: [0, 100001],
  maxAttributes: [0, 200001],
  maxAttributesPerElement: [0, 1025],
  maxTextLength: [0, 1048577],
  maxAttributeValueLength: [0, 1048577],
  maxNameLength: [0, 4097],
  maxComments: [-1, 10001],
  maxEntityReferences: [-1, 100001],
  maxFindings: [-1, 10001],
  clockSkewSeconds: [-1, 3601],
  maxAssertionLifetimeSeconds: [0, 86401],
  maxSignatures: [0, 33]
};
for (const [key, [low, high]] of Object.entries(integerRanges)) {
  test('integer policy lower bound enforced: ' + key, () => {
    expectInvalid(() => createSamlPolicy('strict', { [key]: low }));
  });
  test('integer policy upper bound enforced: ' + key, () => {
    expectInvalid(() => createSamlPolicy('strict', { [key]: high }));
  });
  test('integer policy fractional value rejected: ' + key, () => {
    expectInvalid(() => createSamlPolicy('strict', { [key]: 1.5 }));
  });
}

for (const encoding of ['', 'binary', 'base64url', 'AUTO']) {
  test('unsupported input encoding rejected: ' + encoding, () => {
    expectInvalid(() => createSamlPolicy('strict', { inputEncoding: encoding }));
  });
}

for (const key of ['minimumSignatureHash', 'minimumDigestHash']) {
  for (const value of ['SHA-256', '', 'sha999']) {
    test('minimum hash validation enforced: ' + key + ' ' + value, () => {
      expectInvalid(() => createSamlPolicy('strict', { [key]: value }));
    });
  }
}

for (const key of ['expectedIssuer','expectedAudience','expectedDestination','expectedRecipient','expectedInResponseTo']) {
  test('optional string policy type enforced: ' + key, () => {
    expectInvalid(() => createSamlPolicy('strict', { [key]: 42 }));
  });
}

for (const value of ['http://sp.example.test/acs', '//sp.example.test/acs', 'https://u:p@sp.example.test/acs', 'https://sp.example.test/acs#x']) {
  test('unsafe expectedDestination rejected: ' + value, () => {
    expectInvalid(() => createSamlPolicy('strict', { expectedDestination: value }));
  });
  test('unsafe expectedRecipient rejected: ' + value, () => {
    expectInvalid(() => createSamlPolicy('strict', { expectedRecipient: value }));
  });
}

const arrayKeys = ['allowedTransforms','allowedCanonicalizationMethods','allowedSignatureMethods','allowedDigestMethods'];
for (const key of arrayKeys) {
  test('algorithm allowlist type enforced: ' + key, () => {
    expectInvalid(() => createSamlPolicy('strict', { [key]: 'sha256' }));
  });
  test('algorithm allowlist entries enforced: ' + key, () => {
    expectInvalid(() => createSamlPolicy('strict', { [key]: [42] }));
  });
  test('algorithm allowlist is copied and frozen: ' + key, () => {
    const input = ['urn:Example'];
    const policy = createSamlPolicy('strict', { [key]: input });
    input.push('mutation');
    assert.equal(policy[key].length, 1);
    assert.equal(Object.isFrozen(policy[key]), true);
    assert.equal(policy[key][0], 'urn:example');
  });
}

for (const value of ['not-a-date', '2026-13-01T00:00:00Z', {}, '']) {
  test('invalid now rejected: ' + JSON.stringify(value), () => {
    expectInvalid(() => createSamlPolicy('strict', { now: value }));
  });
}

test('numeric epoch milliseconds now is accepted', () => {
  const policy = createSamlPolicy('strict', { now: 1767225690000 });
  assert.equal(policy.nowMs, 1767225690000);
});

test('policy is deeply frozen and does not freeze caller arrays', () => {
  const transforms = ['http://www.w3.org/2000/09/xmldsig#enveloped-signature'];
  const policy = createSamlPolicy('strict', { allowedTransforms: transforms });
  assert.equal(Object.isFrozen(policy), true);
  assert.equal(Object.isFrozen(policy.allowedTransforms), true);
  assert.equal(Object.isFrozen(transforms), false);
});

test('normalized policy object is reused without renormalization ambiguity', () => {
  const policy = createSamlPolicy('strict', strictPolicy());
  assert.equal(auditSamlResponse(validSaml(), policy).safe, true);
});

test('string preset shorthand audits a valid response', () => {
  const input = validSaml();
  const report = auditSamlResponse(input, 'auditOnly');
  assert.equal(report.policy, 'auditOnly');
});

test('validate returns report for safe input', () => {
  const report = validateSamlResponse(validSaml(), strictPolicy());
  assert.equal(report.safe, true);
});

test('validate throws typed first critical error for hostile input', () => {
  assert.throws(() => validateSamlResponse('<samlp:Response/>', strictPolicy()), (error) => error instanceof SamlCageError && typeof error.code === 'string' && error.code.startsWith('SAMLCAGE_'));
});

test('validate error carries redacted detail and path', () => {
  try {
    validateSamlResponse(validSaml({ destination: null }), strictPolicy());
    assert.fail('expected throw');
  } catch (error) {
    assert.equal(error.code, 'SAMLCAGE_DESTINATION_MISSING');
    assert.equal(typeof error.path, 'string');
    assert.equal(error.message.includes('<samlp:Response'), false);
  }
});

test('isSafeSamlResponse true and false are deterministic', () => {
  assert.equal(isSafeSamlResponse(validSaml(), strictPolicy()), true);
  assert.equal(isSafeSamlResponse(validSaml({ destination: null }), strictPolicy()), false);
});

test('inspectSamlResponse is an audit alias with stable report shape', () => {
  const report = inspectSamlResponse(validSaml(), strictPolicy());
  for (const key of ['safe','ok','enforced','findings','topology','stats','totalFindings','policy']) assert.equal(Object.hasOwn(report, key), true, key);
});

test('audit report and nested findings are frozen', () => {
  const report = auditSamlResponse(validSaml({ destination: null }), strictPolicy());
  assert.equal(Object.isFrozen(report), true);
  assert.equal(Object.isFrozen(report.findings), true);
  assert.equal(Object.isFrozen(report.findings[0]), true);
  assert.equal(Object.hasOwn(report, 'input'), false);
  assert.equal(Object.isFrozen(report.topology), true);
});

test('audit does not mutate or freeze caller input policy object', () => {
  const policy = strictPolicy();
  auditSamlResponse(validSaml(), policy);
  assert.equal(Object.isFrozen(policy), false);
});

test('auditOnly reports attacks without throwing through audit API', () => {
  const report = auditSamlResponse('<!DOCTYPE x><x/>', { preset: 'auditOnly' });
  assert.equal(report.safe, false);
  assertFinding(report, 'SAMLCAGE_XML_DOCTYPE_FORBIDDEN');
});

test('maxFindings zero fails closed in validate', () => {
  assert.throws(() => validateSamlResponse(validSaml({ destination: null }), strictPolicy({ maxFindings: 0 })), SamlCageError);
});

test('maxFindings truncates but preserves fail closed semantics', () => {
  const input = validSaml({ destination: null, inResponseTo: 'wrong' });
  const report = auditSamlResponse(input, strictPolicy({ maxFindings: 1 }));
  assert.equal(report.findings.length, 1);
  assert.equal(report.safe, false);
  assert.equal(report.truncated, true);
});

for (const input of [null, undefined, 1, true, {}, []]) {
  test('invalid input type produces typed failure: ' + String(input), () => {
    const report = auditSamlResponse(input, strictPolicy());
    assert.equal(report.safe, false);
    assertFinding(report, 'SAMLCAGE_INVALID_INPUT');
  });
}

test('finding count and total are consistent', () => {
  const report = auditSamlResponse(validSaml({ destination: null }), strictPolicy());
  assert.equal(report.findings.length, report.totalFindings);
  assert.equal(report.ok, report.safe);
});

test('redaction omits raw XML from reports', () => {
  const input = validSaml({ destination: null });
  const serialized = JSON.stringify(auditSamlResponse(input, strictPolicy()));
  assert.equal(serialized.includes('user@example.test'), false);
  assert.equal(serialized.includes(input), false);
});

test('error code registry is frozen and uses samlcage prefix', () => {
  assert.equal(Object.isFrozen(SAMLCAGE_ERROR_CODES), true);
  for (const [name, value] of Object.entries(SAMLCAGE_ERROR_CODES)) {
    assert.equal(value, 'SAMLCAGE_' + name, name);
  }
});
