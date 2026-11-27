#!/usr/bin/env node

import { createReadStream } from 'node:fs';
import {
  SAMLCAGE_VERSION,
  SamlCageError,
  auditRelayState,
  auditSamlResponse
} from '../src/index.mjs';

const UNSAFE_OUTPUT = /[\u0000-\u0009\u000B-\u001F\u007F-\u009F\u00AD\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF\u2028\u2029]/gu;
const STREAM_BYTE_LIMIT = 1048576;

function neutralize(text) {
  return String(text).replace(UNSAFE_OUTPUT, '\uFFFD');
}

function writeStderr(text) {
  process.stderr.write(neutralize(text) + '\n');
}

function usage() {
  return [
    'Usage: samlcage <command> [options] [file|value]',
    '',
    'Commands:',
    '  audit [file]                 Audit a SAML Response XML document or encoded SAMLResponse',
    '  inspect [file]               Inspect SAML structure and print the same fail-closed audit status',
    '  audit-relay-state [value]    Validate RelayState against open redirect and injection rules',
    '',
    'Input:',
    '  omit the file or use - to read bounded standard input',
    '  --input <value>              pass input directly without shell redirection',
    '',
    'Options:',
    '  --policy <name>              strict, enterprise, or auditOnly; default strict',
    '  --base64                     force base64 SAMLResponse decoding',
    '  --deflate-base64             force HTTP-Redirect raw-deflate plus base64 decoding',
    '  --issuer <uri>               exact expected Issuer',
    '  --audience <uri>             exact expected Audience or SP entityID',
    '  --destination <url>          exact expected HTTPS ACS Destination',
    '  --recipient <url>            exact expected HTTPS Recipient, default Destination',
    '  --in-response-to <id>        exact expected authentication request ID',
    '  --now <xml-dateTime>         deterministic validation time',
    '  --allow-multiple-assertions  opt in to multiple assertions',
    '  --allow-idp-initiated        opt in to responses without InResponseTo',
    '  --json                       emit machine-readable JSON',
    '  --version                    print version',
    '  --help                       print help',
    '',
    'Exit codes: 0 means safe, 1 means unsafe or invalid, 2 means CLI usage error.'
  ].join('\n');
}

function parseArgs(argv) {
  const flags = new Set();
  const values = new Map();
  const positional = [];
  let afterDoubleDash = false;
  const valueFlags = new Set(['--policy', '--issuer', '--audience', '--destination', '--recipient', '--in-response-to', '--now', '--input']);
  const booleanFlags = new Set(['--base64', '--deflate-base64', '--json', '--allow-multiple-assertions', '--allow-idp-initiated', '--help', '--version']);
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (afterDoubleDash) {
      positional.push(arg);
      continue;
    }
    if (arg === '--') {
      afterDoubleDash = true;
      continue;
    }
    const equal = arg.startsWith('--') ? arg.indexOf('=') : -1;
    const name = equal === -1 ? arg : arg.slice(0, equal);
    if (valueFlags.has(name)) {
      const value = equal === -1 ? argv[index + 1] : arg.slice(equal + 1);
      if (value === undefined || value.length === 0) return { error: 'missing value for ' + name };
      if (equal === -1) index += 1;
      values.set(name, value);
      continue;
    }
    if (booleanFlags.has(name) && equal === -1) {
      flags.add(name);
      continue;
    }
    if (arg.startsWith('--')) return { error: 'unknown option ' + name };
    positional.push(arg);
  }
  return { flags, values, positional, error: null };
}

function removeOneTerminalNewline(text) {
  if (!text.endsWith('\n')) return text;
  let output = text.slice(0, -1);
  if (output.endsWith('\r')) output = output.slice(0, -1);
  return output;
}

async function readBoundedStream(stream, limit) {
  const chunks = [];
  let total = 0;
  let tooLong = false;
  for await (const chunk of stream) {
    const buffer = Buffer.from(chunk);
    total += buffer.length;
    if (total > limit) {
      tooLong = true;
      break;
    }
    chunks.push(buffer);
  }
  if (tooLong) return { error: 'input exceeds the CLI byte limit of ' + limit };
  try {
    const decoded = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
    return { text: removeOneTerminalNewline(decoded) };
  } catch {
    return { error: 'input is not valid UTF-8', invalidInput: true };
  }
}

async function readSamlInput(values, positional) {
  if (values.has('--input')) {
    if (positional.length > 0) return { error: 'use either --input or a file argument, not both' };
    return { input: values.get('--input') };
  }
  if (positional.length > 1) return { error: 'expected at most one input file' };
  if (positional.length === 0 || positional[0] === '-') {
    const result = await readBoundedStream(process.stdin, STREAM_BYTE_LIMIT);
    if (result.error) return { error: result.error, invalidInput: result.invalidInput === true };
    return { input: result.text };
  }
  const result = await readBoundedStream(createReadStream(positional[0]), STREAM_BYTE_LIMIT);
  if (result.error) return { error: result.error, invalidInput: result.invalidInput === true };
  return { input: result.text };
}

function policyFromFlags(flags, values) {
  const policy = values.get('--policy') || 'strict';
  if (!['strict', 'enterprise', 'auditOnly'].includes(policy)) return { error: 'unknown policy ' + policy };
  const overrides = { preset: policy };
  if (values.has('--issuer')) overrides.expectedIssuer = values.get('--issuer');
  if (values.has('--audience')) overrides.expectedAudience = values.get('--audience');
  if (values.has('--destination')) overrides.expectedDestination = values.get('--destination');
  if (values.has('--recipient')) overrides.expectedRecipient = values.get('--recipient');
  if (values.has('--in-response-to')) overrides.expectedInResponseTo = values.get('--in-response-to');
  if (values.has('--now')) overrides.now = values.get('--now');
  if (flags.has('--allow-multiple-assertions')) overrides.allowMultipleAssertions = true;
  if (flags.has('--allow-idp-initiated')) overrides.allowIdpInitiated = true;
  if (flags.has('--base64') && flags.has('--deflate-base64')) return { error: 'use only one input decoding flag' };
  if (flags.has('--base64')) overrides.inputEncoding = 'base64';
  if (flags.has('--deflate-base64')) overrides.inputEncoding = 'deflate-base64';
  return { overrides };
}

function emit(report, json, humanLines, status) {
  if (json) {
    process.stdout.write(neutralize(JSON.stringify(report, null, 2)) + '\n');
  } else {
    process.stdout.write(neutralize(humanLines.join('\n')) + '\n');
  }
  return status;
}

function errorReport(error) {
  if (error instanceof SamlCageError) return error.toJSON();
  return { code: 'SAMLCAGE_INVALID_INPUT', message: 'input could not be processed' };
}

function auditHuman(report, inspectMode) {
  const lines = [
    'safe: ' + (report.safe ? 'yes' : 'no'),
    'policy: ' + report.policy,
    'transport: ' + report.stats.transport,
    'findings: ' + report.totalFindings,
    'assertions: ' + report.topology.assertions,
    'signatures: ' + report.topology.signatures
  ];
  if (inspectMode) {
    lines.push('root: ' + String(report.topology.root));
    lines.push('signed response: ' + (report.topology.signedResponse ? 'yes' : 'no'));
    lines.push('signed assertions: ' + report.topology.signedAssertions);
    lines.push('xml bytes: ' + report.stats.xmlBytes);
    lines.push('elements: ' + report.stats.elements);
  }
  for (const finding of report.findings.slice(0, 12)) {
    lines.push(finding.severity + ' ' + finding.code + (finding.path ? ' at ' + finding.path : ''));
  }
  if (report.truncated) lines.push('finding output truncated; result failed closed');
  return lines;
}

async function auditCommand(command, flags, values, positional) {
  const policyResult = policyFromFlags(flags, values);
  if (policyResult.error) return { status: 2, message: policyResult.error };
  const inputResult = await readSamlInput(values, positional);
  if (inputResult.error) return { status: inputResult.invalidInput ? 1 : 2, message: inputResult.error };
  try {
    const report = auditSamlResponse(inputResult.input, policyResult.overrides);
    return {
      status: report.safe ? 0 : 1,
      report,
      human: auditHuman(report, command === 'inspect')
    };
  } catch (error) {
    const report = { safe: false, error: errorReport(error) };
    return { status: error instanceof SamlCageError ? 1 : 2, report, human: ['safe: no', report.error.code] };
  }
}

async function relayCommand(flags, positional) {
  if (positional.length > 1) return { status: 2, message: 'expected at most one RelayState value' };
  let value;
  if (positional.length === 0 || positional[0] === '-') {
    const result = await readBoundedStream(process.stdin, 65536);
    if (result.error) return { status: result.invalidInput ? 1 : 2, message: result.error };
    value = result.text;
  } else {
    value = positional[0];
  }
  const report = auditRelayState(value);
  return {
    status: report.safe ? 0 : 1,
    report,
    human: [
      'safe: ' + (report.safe ? 'yes' : 'no'),
      'kind: ' + report.kind,
      'findings: ' + report.findings.length,
      ...report.findings.slice(0, 12).map((finding) => finding.severity + ' ' + finding.code)
    ]
  };
}

async function main() {
  const argv = process.argv.slice(2);
  const command = argv.shift();
  const parsedArgs = parseArgs(argv);
  if (parsedArgs.error) {
    writeStderr(parsedArgs.error + '\n' + usage());
    return 2;
  }
  const flags = parsedArgs.flags;
  if (flags.has('--help') || command === 'help' || command === '--help') {
    process.stdout.write(usage() + '\n');
    return 0;
  }
  if (flags.has('--version') || command === '--version') {
    process.stdout.write('samlcage ' + SAMLCAGE_VERSION + '\n');
    return 0;
  }
  let result;
  if (command === 'audit' || command === 'inspect') {
    result = await auditCommand(command, flags, parsedArgs.values, parsedArgs.positional);
  } else if (command === 'audit-relay-state') {
    result = await relayCommand(flags, parsedArgs.positional);
  } else {
    writeStderr('unknown command' + '\n' + usage());
    return 2;
  }
  if (result.message) {
    writeStderr(result.message);
    return result.status;
  }
  return emit(result.report, flags.has('--json'), result.human, result.status);
}

process.exitCode = await main();
