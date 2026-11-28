import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, extname } from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import esm from '../src/index.mjs';
import { strictPolicy, validSaml } from './helpers.mjs';

const require = createRequire(import.meta.url);
const root = fileURLToPath(new URL('..', import.meta.url));
const cjs = require('../cjs/index.cjs');

const exportedNames = ['SAMLCAGE_VERSION','SAMLCAGE_ERROR_CODES','CODE','SAMLCAGE_SEVERITY','SAML_POLICIES','SamlCageError','createSamlPolicy','getPolicy','auditSamlResponse','validateSamlResponse','isSafeSamlResponse','inspectSamlResponse','createReplayGuard','auditRelayState','isSafeRelayState'];

for (const name of exportedNames) {
  test('CJS export parity: ' + name, () => {
    assert.equal(Object.hasOwn(cjs, name), true);
  });
}

test('CJS version parity', () => {
  assert.equal(cjs.SAMLCAGE_VERSION, esm.SAMLCAGE_VERSION);
});

test('CJS valid audit parity', () => {
  const input = validSaml();
  const a = cjs.auditSamlResponse(input, strictPolicy());
  const b = esm.auditSamlResponse(input, strictPolicy());
  assert.deepEqual(a, b);
});

test('CJS hostile audit parity', () => {
  const input = validSaml({ destination: null });
  const a = cjs.auditSamlResponse(input, strictPolicy());
  const b = esm.auditSamlResponse(input, strictPolicy());
  assert.deepEqual(a, b);
});

test('CJS typed error parity', () => {
  assert.throws(() => cjs.validateSamlResponse('<x/>', strictPolicy()), cjs.SamlCageError);
});

test('CJS replay guard parity', () => {
  const guard = cjs.createReplayGuard({ now: 1000 });
  assert.equal(guard.checkAndStore('a').accepted, true);
  assert.equal(guard.checkAndStore('a').replay, true);
});

test('CJS replay guard cache-full parity', () => {
  const guard = cjs.createReplayGuard({ now: 1000, ttlSeconds: 10, maxEntries: 1 });
  assert.equal(guard.checkAndStore('a').accepted, true);
  assert.throws(
    () => guard.checkAndStore('b'),
    (error) => error instanceof cjs.SamlCageError && error.code === 'SAMLCAGE_REPLAY_CACHE_FULL',
  );
});

test('CJS replay guard non-mutating check parity', () => {
  const guard = cjs.createReplayGuard({ now: 1000, ttlSeconds: 10, maxEntries: 1 });
  assert.equal(guard.checkAndStore('a').accepted, true);
  const result = guard.check('a');
  assert.equal(result.present, true);
  assert.equal(result.replay, true);
  assert.equal(result.capacityFull, true);
  assert.equal(guard.size(), 1);
  assert.equal(guard.check('missing').present, false);
  assert.equal(guard.size(), 1);
});

test('CJS RelayState parity', () => {
  assert.deepEqual(cjs.auditRelayState('//evil.example.test'), esm.auditRelayState('//evil.example.test'));
});

test('CJS preset parity', () => {
  assert.equal(cjs.getPolicy('strict').preset, esm.getPolicy('strict').preset);
});

test('CJS API object has no unexpected core missing methods', () => {
  for (const name of ['auditSamlResponse','validateSamlResponse','isSafeSamlResponse','inspectSamlResponse','createReplayGuard','auditRelayState','isSafeRelayState']) assert.equal(typeof cjs[name], 'function', name);
});

const requiredFiles = [
  'package.json','README.md','LICENSE','CHANGELOG.md','SECURITY.md','CONTRIBUTING.md','src/index.mjs','cjs/index.cjs','types/index.d.ts','bin/samlcage.mjs','scripts/run-tests.mjs','scripts/build-cjs.mjs','scripts/check-types.mjs','scripts/cli-smoke.mjs','.github/workflows/ci.yml'
];
for (const file of requiredFiles) {
  test('required repository file exists: ' + file, () => {
    assert.equal(statSync(join(root, file)).isFile(), true);
  });
}

for (const dir of ['examples','test','types','scripts','bin','src','cjs']) {
  test('required repository directory exists: ' + dir, () => {
    assert.equal(statSync(join(root, dir)).isDirectory(), true);
  });
}

const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
for (const [key, value] of Object.entries({ name: 'samlcage', version: '1.0.0', type: 'module', license: 'MIT' })) {
  test('package metadata: ' + key, () => assert.equal(pkg[key], value));
}

test('package has zero runtime dependencies', () => {
  assert.deepEqual(pkg.dependencies || {}, {});
});

test('package exports ESM CJS and types', () => {
  assert.equal(pkg.exports['.'].import, './src/index.mjs');
  assert.equal(pkg.exports['.'].require, './cjs/index.cjs');
  assert.equal(pkg.exports['.'].types, './types/index.d.ts');
});

test('package supports Node eighteen and newer', () => {
  assert.match(pkg.engines.node, /^>=18(?:\.0\.0)?$/);
});

test('package files list is minimal and deterministic', () => {
  for (const item of ['src','cjs','types','bin','examples','README.md','LICENSE','CHANGELOG.md','SECURITY.md']) assert.equal(pkg.files.includes(item), true, item);
});

test('CLI binary is declared', () => {
  assert.match(pkg.bin.samlcage, /^(?:\.\/)?bin\/samlcage\.mjs$/);
});

test('CI workflow covers Ubuntu and Windows', () => {
  const ci = readFileSync(join(root, '.github/workflows/ci.yml'), 'utf8');
  assert.match(ci, /ubuntu-24\.04/);
  assert.match(ci, /windows-latest/);
});

for (const version of ['18','20','22','24']) {
  test('CI workflow covers Node ' + version, () => {
    assert.match(readFileSync(join(root, '.github/workflows/ci.yml'), 'utf8'), new RegExp('\\b' + version + '\\b'));
  });
}

test('license is MIT', () => {
  assert.match(readFileSync(join(root, 'LICENSE'), 'utf8'), /MIT License/);
});

for (const phrase of ['XSW', 'CVE-2017-11427', 'XXE', 'RelayState', 'replay']) {
  test('README documents defense: ' + phrase, () => {
    assert.match(readFileSync(join(root, 'README.md'), 'utf8'), new RegExp(phrase.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i'));
  });
}

function walk(dir, output = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === '.git' || entry.name === 'node_modules') continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) walk(full, output);
    else if (entry.isFile()) output.push(full);
  }
  return output;
}

function scanFiles() {
  return walk(root).filter((file) => ['.mjs','.cjs','.ts','.json','.md','.yml','.yaml'].includes(extname(file)) || file.endsWith('LICENSE'));
}

for (const [label, codePoint] of [['em dash', 0x2014], ['en dash', 0x2013]]) {
  test('repository contains no ' + label, () => {
    const forbidden = String.fromCodePoint(codePoint);
    const offenders = scanFiles().filter((file) => readFileSync(file, 'utf8').includes(forbidden)).map((file) => file.slice(root.length));
    assert.deepEqual(offenders, []);
  });
}

test('repository contains no home directory path fragments', () => {
  const forbidden = '/' + 'Users' + '/';
  const offenders = scanFiles().filter((file) => readFileSync(file, 'utf8').includes(forbidden)).map((file) => file.slice(root.length));
  assert.deepEqual(offenders, []);
});

test('repository contains no co authored trailers', () => {
  const offenders = scanFiles().filter((file) => readFileSync(file, 'utf8').includes('Co-' + 'Authored-By' + ':')).map((file) => file.slice(root.length));
  assert.deepEqual(offenders, []);
});

test('repository contains no npm or pypi credential placeholders', () => {
  const offenders = scanFiles().filter((file) => new RegExp('_auth' + 'Token|py' + 'pi-').test(readFileSync(file, 'utf8'))).map((file) => file.slice(root.length));
  assert.deepEqual(offenders, []);
});

for (const file of scanFiles().filter((file) => extname(file) === '.mjs' || extname(file) === '.cjs').slice(0, 80)) {
  test('source file avoids accidental tab indentation: ' + file.slice(root.length), () => {
    const text = readFileSync(file, 'utf8');
    assert.equal(text.split('\n').some((line) => line.startsWith('\t')), false);
  });
}

for (const file of scanFiles().filter((file) => extname(file) === '.md').slice(0, 20)) {
  test('markdown file ends with newline: ' + file.slice(root.length), () => {
    assert.equal(readFileSync(file, 'utf8').endsWith('\n'), true);
  });
}

test('type declarations contain no any keyword as a type', () => {
  const text = readFileSync(join(root, 'types/index.d.ts'), 'utf8');
  assert.equal(/:\s*any\b|<any>|\bany\[\]/.test(text), false);
});

test('type declarations export public API names', () => {
  const text = readFileSync(join(root, 'types/index.d.ts'), 'utf8');
  for (const name of ['auditSamlResponse','validateSamlResponse','createReplayGuard','auditRelayState','SamlCageError']) assert.match(text, new RegExp(name));
});

test('CLI has a node shebang', () => {
  assert.equal(readFileSync(join(root, 'bin/samlcage.mjs'), 'utf8').startsWith('#!/usr/bin/env node'), true);
});

test('build check passes in current repository state', async () => {
  const { spawnSync } = await import('node:child_process');
  const result = spawnSync(process.execPath, [join(root, 'scripts/build-cjs.mjs'), '--check'], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr + result.stdout);
});
