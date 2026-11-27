import test from 'node:test';
import assert from 'node:assert/strict';
import { auditRelayState, isSafeRelayState, SamlCageError } from '../src/index.mjs';

function codes(report) {
  return report.findings.map((finding) => finding.code);
}
function expectCode(value, code, options) {
  const report = auditRelayState(value, options);
  assert.equal(codes(report).includes(code), true, 'expected ' + code + ' in ' + codes(report).join(','));
}
function expectSafe(value, options) {
  const report = auditRelayState(value, options);
  assert.equal(report.safe, true, JSON.stringify(report.findings));
}

for (const value of [undefined, null, '']) {
  test('empty RelayState is safe: ' + String(value), () => {
    const report = auditRelayState(value);
    assert.equal(report.safe, true);
    assert.equal(report.kind, 'empty');
    assert.equal(report.inputBytes, 0);
  });
}

const safeOpaque = ['abc123', 'token-42', 'idp.session.token', 'a+b_c~d', '%7Btoken%7D'];
for (const value of safeOpaque) {
  test('opaque RelayState token accepted: ' + value, () => expectSafe(value));
}

const safeRelative = ['/', '/acs', '/dashboard?x=1', '/deep/path'];
for (const value of safeRelative) {
  test('relative RelayState accepted by default: ' + value, () => expectSafe(value));
}

test('opaque tokens can be disabled', () => {
  expectCode('abc123', 'SAMLCAGE_RELAYSTATE_INVALID', { allowOpaque: false });
});

const openRedirectCases = [
  'javascript:alert(1)',
  'JavaScript:alert(1)',
  'data:text/html,evil',
  'vbscript:evil',
  'file:///etc/passwd',
  '%6aavascript:alert(1)',
  '%256aavascript:alert(1)',
  'https://evil.example.test/'
];
for (const value of openRedirectCases) {
  test('dangerous or absolute RelayState blocked: ' + value, () => {
    const report = auditRelayState(value);
    assert.equal(report.safe, false);
    assert.equal(isSafeRelayState(value), false);
  });
}

for (const value of ['javascript:alert(1)','data:text/html,evil','vbscript:evil','file:///etc/passwd']) {
  test('dangerous scheme exact code: ' + value, () => expectCode(value, 'SAMLCAGE_RELAYSTATE_OPEN_REDIRECT'));
}

const protocolRelativeCases = ['//evil.example.test/', '/%2fevil.example.test/', '%2f%2fevil.example.test/', '%252f%252fevil.example.test/'];
for (const value of protocolRelativeCases) {
  test('protocol-relative RelayState blocked: ' + value, () => expectCode(value, 'SAMLCAGE_RELAYSTATE_PROTOCOL_RELATIVE'));
}

const controlCases = [
  ['space', 'token with space'],
  ['newline', 'token\nnext'],
  ['carriage return', 'token\rnext'],
  ['tab', 'token\tnext'],
  ['nul', 'token\0next'],
  ['escape', 'token\u001B[31m'],
  ['bidi', 'token\u202Eevil'],
  ['line separator', 'token\u2028next'],
  ['c1', 'token\u0085next']
];
for (const [name, value] of controlCases) {
  test('RelayState hostile control blocked: ' + name, () => expectCode(value, 'SAMLCAGE_RELAYSTATE_CONTROL'));
}

const backslashCases = ['\\evil', 'token\\evil', 'https:%5c%5cevil.example.test', '%5Cevil'];
for (const value of backslashCases) {
  test('backslash RelayState differential blocked: ' + value, () => expectCode(value, 'SAMLCAGE_RELAYSTATE_BACKSLASH'));
}

test('oversized RelayState is bounded', () => {
  expectCode('a'.repeat(1025), 'SAMLCAGE_RELAYSTATE_TOO_LONG');
});

test('custom RelayState byte limit is enforced', () => {
  expectCode('a'.repeat(9), 'SAMLCAGE_RELAYSTATE_TOO_LONG', { maxBytes: 8 });
});

test('RelayState exactly at byte limit is accepted', () => {
  expectSafe('a'.repeat(8), { maxBytes: 8 });
});

test('multibyte RelayState counts UTF-8 bytes', () => {
  expectCode('é'.repeat(5), 'SAMLCAGE_RELAYSTATE_TOO_LONG', { maxBytes: 9 });
});

test('malformed percent encoding is rejected', () => {
  expectCode('%zz', 'SAMLCAGE_RELAYSTATE_INVALID');
});

test('truncated percent encoding is rejected', () => {
  expectCode('token%', 'SAMLCAGE_RELAYSTATE_INVALID');
});

test('lone surrogate is rejected', () => {
  expectCode('token\uD800x', 'SAMLCAGE_RELAYSTATE_CONTROL');
});

test('default absolute HTTPS URL is forbidden', () => {
  expectCode('https://sp.example.test/callback', 'SAMLCAGE_RELAYSTATE_ABSOLUTE_FORBIDDEN');
});

test('absolute HTTP URL uses invalid scheme', () => {
  expectCode('http://sp.example.test/callback', 'SAMLCAGE_RELAYSTATE_INVALID_SCHEME', { allowAbsolute: true, allowedHosts: ['sp.example.test'] });
});

test('absolute HTTPS URL requires host allowlist', () => {
  expectCode('https://evil.example.test/callback', 'SAMLCAGE_RELAYSTATE_HOST_NOT_ALLOWED', { allowAbsolute: true, allowedHosts: ['sp.example.test'] });
});

test('allowed exact host is accepted', () => {
  expectSafe('https://sp.example.test/callback', { allowAbsolute: true, allowedHosts: ['sp.example.test'] });
});

test('host allowlist is case insensitive', () => {
  expectSafe('https://SP.EXAMPLE.TEST/callback', { allowAbsolute: true, allowedHosts: ['sp.example.test'] });
});

test('subdomain is not implicitly allowed', () => {
  expectCode('https://evil.sp.example.test/callback', 'SAMLCAGE_RELAYSTATE_HOST_NOT_ALLOWED', { allowAbsolute: true, allowedHosts: ['sp.example.test'] });
});

test('credential URL is rejected', () => {
  expectCode('https://user:pass@sp.example.test/callback', 'SAMLCAGE_RELAYSTATE_CREDENTIALS', { allowAbsolute: true, allowedHosts: ['sp.example.test'] });
});

test('fragment URL is rejected', () => {
  expectCode('https://sp.example.test/callback#fragment', 'SAMLCAGE_RELAYSTATE_FRAGMENT', { allowAbsolute: true, allowedHosts: ['sp.example.test'] });
});

test('non string RelayState is invalid', () => {
  const report = auditRelayState(42);
  assert.equal(report.safe, false);
  assert.equal(report.kind, 'invalid');
  assert.equal(report.findings[0].code, 'SAMLCAGE_RELAYSTATE_INVALID');
});

test('RelayState report is frozen and redacted', () => {
  const report = auditRelayState('//evil.example.test');
  assert.equal(Object.isFrozen(report), true);
  assert.equal(Object.isFrozen(report.findings), true);
  assert.equal(JSON.stringify(report).includes('//evil.example.test'), false);
});

for (const options of [[], 'x', 42]) {
  test('non plain RelayState options rejected', () => {
    assert.throws(() => auditRelayState('abc', options), SamlCageError);
  });
}

for (const key of ['__proto__','constructor','prototype','unknown']) {
  test('unsafe RelayState option key rejected: ' + key, () => {
    const options = JSON.parse('{"' + key + '":true}');
    assert.throws(() => auditRelayState('abc', options), SamlCageError);
  });
}

for (const value of [0, 65537, 1.5, 'x']) {
  test('RelayState maxBytes validation enforced: ' + value, () => {
    assert.throws(() => auditRelayState('abc', { maxBytes: value }), SamlCageError);
  });
}

for (const key of ['allowAbsolute', 'allowOpaque']) {
  test('RelayState boolean validation enforced: ' + key, () => {
    assert.throws(() => auditRelayState('abc', { [key]: 1 }), SamlCageError);
  });
}

for (const value of ['x', [42], Array(65).fill('a'), [''], ['a'.repeat(254)]]) {
  test('RelayState allowedHosts validation enforced', () => {
    assert.throws(() => auditRelayState('abc', { allowedHosts: value }), SamlCageError);
  });
}

test('double decoded safe token remains safe', () => {
  expectSafe('%257Btoken%257D');
});
