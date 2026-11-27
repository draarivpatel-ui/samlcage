import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { deflateRawSync } from 'node:zlib';
import { ACS, AUDIENCE, FIXED_NOW, ISSUER, REQUEST_ID, validSaml } from './helpers.mjs';

const cli = fileURLToPath(new URL('../bin/samlcage.mjs', import.meta.url));
const valid = validSaml();
const policyArgs = ['--issuer', ISSUER, '--audience', AUDIENCE, '--destination', ACS, '--in-response-to', REQUEST_ID, '--now', FIXED_NOW];
const fixtureDirectory = mkdtempSync(join(tmpdir(), 'samlcage-cli-'));
const fixturePath = join(fixtureDirectory, 'valid.xml');
writeFileSync(fixturePath, valid);
after(() => rmSync(fixtureDirectory, { recursive: true, force: true }));

function run(args, input) {
  return spawnSync(process.execPath, [cli, ...args], { input, encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 });
}
function expectStatus(args, status, input) {
  const result = run(args, input);
  assert.equal(result.status, status, 'args ' + args.join(' ') + '\nstdout=' + result.stdout + '\nstderr=' + result.stderr);
  return result;
}

test('CLI help exits zero', () => {
  const result = expectStatus(['--help'], 0);
  assert.match(result.stdout, /Usage: samlcage/);
});

test('CLI help command exits zero', () => {
  expectStatus(['help'], 0);
});

test('CLI version exits zero', () => {
  const result = expectStatus(['--version'], 0);
  assert.match(result.stdout, /^samlcage \d+\.\d+\.\d+/);
});

for (const args of [[], ['unknown'], ['audit','--unknown'], ['audit','--policy'], ['audit','--issuer'], ['audit','--destination='], ['audit','one','two'], ['audit','--input','x','file'], ['audit','--base64','--deflate-base64','--input','x'], ['audit','--policy','unknown','--input','x']]) {
  test('CLI usage error exits two: ' + args.join(' '), () => {
    expectStatus(args, 2);
  });
}

test('CLI audit valid input exits zero', () => {
  const result = expectStatus(['audit', '--input', valid, ...policyArgs], 0);
  assert.match(result.stdout, /safe: yes/);
});

test('CLI audit valid input JSON exits zero', () => {
  const result = expectStatus(['audit', '--json', '--input', valid, ...policyArgs], 0);
  const parsed = JSON.parse(result.stdout);
  assert.equal(parsed.safe, true);
  assert.equal(parsed.stats.transport, 'xml');
});

test('CLI inspect valid input exits zero', () => {
  const result = expectStatus(['inspect', '--input', valid, ...policyArgs], 0);
  assert.match(result.stdout, /safe: yes/);
  assert.match(result.stdout, /root: Response/);
  assert.match(result.stdout, /signed response: yes/);
});

test('CLI inspect JSON reports topology', () => {
  const result = expectStatus(['inspect', '--json', '--input', valid, ...policyArgs], 0);
  const parsed = JSON.parse(result.stdout);
  assert.equal(parsed.topology.root, 'Response');
  assert.equal(parsed.topology.signedResponse, true);
});

test('CLI audit file input exits zero', () => {
  expectStatus(['audit', fixturePath, ...policyArgs], 0);
});

test('CLI audit stdin exits zero', () => {
  expectStatus(['audit', ...policyArgs], 0, valid);
});

test('CLI audit dash stdin exits zero', () => {
  expectStatus(['audit', '-', ...policyArgs], 0, valid);
});

test('CLI stdin trailing newline does not corrupt XML input', () => {
  expectStatus(['audit', ...policyArgs], 0, valid + '\n');
});

test('CLI invalid UTF-8 stdin fails closed instead of lossy decoding', () => {
  const result = expectStatus(['audit', ...policyArgs], 1, Buffer.from([0xff, 0xfe, 0xfd]));
  assert.match(result.stderr, /not valid UTF-8/);
});

test('CLI hostile Destination exits one', () => {
  const input = validSaml({ destination: 'https://evil.example.test/acs' });
  const result = expectStatus(['audit', '--input', input, ...policyArgs], 1);
  assert.match(result.stdout, /SAMLCAGE_DESTINATION_MISMATCH/);
});

test('CLI hostile XML is redacted in human output', () => {
  const input = validSaml({ assertionOptions: { nameId: 'user@example.test<!-- -->.evil.test' } });
  const result = expectStatus(['audit', '--input', input, ...policyArgs], 1);
  assert.match(result.stdout, /SAMLCAGE_NAMEID_COMMENT_TRUNCATION/);
  assert.equal(result.stdout.includes('user@example.test'), false);
});

test('CLI hostile XML is redacted in JSON output', () => {
  const input = validSaml({ assertionOptions: { nameId: 'user@example.test<!-- -->.evil.test' } });
  const result = expectStatus(['audit', '--json', '--input', input, ...policyArgs], 1);
  assert.equal(result.stdout.includes('user@example.test'), false);
});

test('CLI audit auditOnly still exits one for attack by default safety contract', () => {
  const input = validSaml({ assertionOptions: { nameId: 'user@example.test<!-- -->.evil.test' } });
  expectStatus(['audit', '--policy', 'auditOnly', '--input', input], 1);
});

test('CLI base64 valid input exits zero', () => {
  const encoded = Buffer.from(valid, 'utf8').toString('base64');
  expectStatus(['audit', '--base64', '--input', encoded, ...policyArgs], 0);
});

test('CLI deflate base64 valid input exits zero', () => {
  const encoded = deflateRawSync(Buffer.from(valid, 'utf8')).toString('base64');
  expectStatus(['audit', '--deflate-base64', '--input', encoded, ...policyArgs], 0);
});

test('CLI invalid base64 exits one not crash', () => {
  expectStatus(['audit', '--base64', '--input', 'not*base64', ...policyArgs], 1);
});

test('CLI malformed XML exits one', () => {
  expectStatus(['audit', '--input', '<samlp:Response>', ...policyArgs], 1);
});

for (const flag of ['--allow-multiple-assertions', '--allow-idp-initiated']) {
  test('CLI boolean flag accepted: ' + flag, () => {
    expectStatus(['audit', flag, '--input', valid, ...policyArgs], 0);
  });
}

test('CLI enterprise policy accepted', () => {
  expectStatus(['audit', '--policy', 'enterprise', '--input', valid, ...policyArgs], 0);
});

test('CLI strict default detects unexpected correlation without exact request flag', () => {
  const result = expectStatus(['audit', '--input', valid, '--issuer', ISSUER, '--audience', AUDIENCE, '--destination', ACS, '--now', FIXED_NOW], 1);
  assert.match(result.stdout, /SAMLCAGE_INRESPONSETO_UNEXPECTED/);
});

test('CLI exact recipient option accepted', () => {
  expectStatus(['audit', '--input', valid, ...policyArgs, '--recipient', ACS], 0);
});

for (const command of ['audit', 'inspect']) {
  test('CLI missing input reads empty stdin as invalid for ' + command, () => {
    expectStatus([command, '--input', '', ...policyArgs], 2);
  });
}

test('CLI audit-relay-state safe token exits zero', () => {
  const result = expectStatus(['audit-relay-state', 'token-123'], 0);
  assert.match(result.stdout, /safe: yes/);
});

test('CLI audit-relay-state JSON safe token exits zero', () => {
  const result = expectStatus(['audit-relay-state', '--json', 'token-123'], 0);
  assert.equal(JSON.parse(result.stdout).safe, true);
});

const hostileRelay = [
  ['open redirect', 'javascript:alert(1)', 'SAMLCAGE_RELAYSTATE_OPEN_REDIRECT'],
  ['protocol relative', '//evil.example.test/', 'SAMLCAGE_RELAYSTATE_PROTOCOL_RELATIVE'],
  ['absolute forbidden', 'https://evil.example.test/', 'SAMLCAGE_RELAYSTATE_ABSOLUTE_FORBIDDEN'],
  ['control newline', 'token\nnext', 'SAMLCAGE_RELAYSTATE_CONTROL'],
  ['backslash', 'token\\evil', 'SAMLCAGE_RELAYSTATE_BACKSLASH']
];
for (const [name, value, code] of hostileRelay) {
  test('CLI RelayState attack blocked: ' + name, () => {
    const result = expectStatus(['audit-relay-state', value], 1);
    assert.match(result.stdout, new RegExp(code));
  });
}

test('CLI RelayState stdin exits zero', () => {
  expectStatus(['audit-relay-state'], 0, 'token-123');
});

test('CLI RelayState dash stdin exits zero', () => {
  expectStatus(['audit-relay-state', '-'], 0, 'token-123');
});

test('CLI RelayState trailing newline is one terminal newline only', () => {
  expectStatus(['audit-relay-state'], 0, 'token-123\n');
});

test('CLI RelayState interior newline remains hostile', () => {
  expectStatus(['audit-relay-state'], 1, 'token\nnext\n');
});

test('CLI usage error RelayState extra positional exits two', () => {
  expectStatus(['audit-relay-state', 'one', 'two'], 2);
});

test('CLI output neutralizes ANSI escape characters', () => {
  const value = 'token\u001B[31m';
  const result = expectStatus(['audit-relay-state', value], 1);
  assert.equal(result.stdout.includes('\u001B'), false);
  assert.match(result.stdout, /SAMLCAGE_RELAYSTATE_CONTROL/);
});

test('CLI output neutralizes bidi control characters', () => {
  const value = 'token\u202Eevil';
  const result = expectStatus(['audit-relay-state', value], 1);
  assert.equal(result.stdout.includes('\u202E'), false);
});

test('CLI output neutralizes line separator characters', () => {
  const value = 'token\u2028evil';
  const result = expectStatus(['audit-relay-state', value], 1);
  assert.equal(result.stdout.includes('\u2028'), false);
});

test('CLI JSON output remains parseable after neutralization', () => {
  const result = expectStatus(['audit-relay-state', '--json', 'token\u001B[31m'], 1);
  assert.equal(JSON.parse(result.stdout).safe, false);
});

test('CLI double dash treats leading dashes as positional RelayState', () => {
  expectStatus(['audit-relay-state', '--', '--token'], 0);
});

test('CLI equals value option syntax accepted', () => {
  expectStatus(['audit', '--input=' + valid, '--issuer=' + ISSUER, '--audience=' + AUDIENCE, '--destination=' + ACS, '--in-response-to=' + REQUEST_ID, '--now=' + FIXED_NOW], 0);
});
