import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { validSaml, strictPolicy } from '../test/helpers.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cli = path.join(root, 'bin', 'samlcage.mjs');
const valid = validSaml();

function run(args, input = '') {
  return spawnSync(process.execPath, [cli, ...args], { cwd: root, input, encoding: 'utf8', timeout: 10000, maxBuffer: 1048576 });
}

assert.match(run(['--version']).stdout.trim(), /^samlcage 1\.0\.0$/);
const policy = strictPolicy();
const args = [
  'audit', '--input', valid,
  '--issuer', policy.expectedIssuer,
  '--audience', policy.expectedAudience,
  '--destination', policy.expectedDestination,
  '--in-response-to', policy.expectedInResponseTo,
  '--now', policy.now
];
assert.equal(run(args).status, 0);
assert.equal(run(['audit-relay-state', 'token-123']).status, 0);
assert.equal(run(['audit-relay-state', '//evil.example.test']).status, 1);
assert.equal(JSON.parse(run(['audit-relay-state', '--json', 'token-123']).stdout).safe, true);
process.stdout.write('samlcage CLI smoke passed\n');
