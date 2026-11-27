import test from 'node:test';
import assert from 'node:assert/strict';
import { auditSamlResponse, isSafeSamlResponse } from '../src/index.mjs';
import {
  ACS,
  assertFinding,
  base64,
  deflateBase64,
  hasFinding,
  replaceOnce,
  strictPolicy,
  validSaml
} from './helpers.mjs';

const xml = validSaml();

const validInputs = [
  ['raw XML string', xml, {}, 'xml'],
  ['raw XML bytes', Buffer.from(xml, 'utf8'), {}, 'xml'],
  ['raw XML Uint8Array', new Uint8Array(Buffer.from(xml, 'utf8')), {}, 'xml'],
  ['raw XML ArrayBuffer', new Uint8Array(Buffer.from(xml, 'utf8')).buffer, {}, 'xml'],
  ['base64 auto', base64(xml), {}, 'base64'],
  ['base64 forced', base64(xml), { inputEncoding: 'base64' }, 'base64'],
  ['deflate base64 auto', deflateBase64(xml), {}, 'deflate-base64'],
  ['deflate base64 forced', deflateBase64(xml), { inputEncoding: 'deflate-base64' }, 'deflate-base64']
];
for (const [name, input, overrides, transport] of validInputs) {
  test('input form accepted: ' + name, () => {
    const report = auditSamlResponse(input, strictPolicy(overrides));
    assert.equal(report.safe, true, JSON.stringify(report.findings));
    assert.equal(report.stats.transport, transport);
  });
}

test('xml mode rejects encoded input', () => {
  const report = auditSamlResponse(base64(xml), strictPolicy({ inputEncoding: 'xml' }));
  assert.equal(report.safe, false);
});

test('unsafe boolean helper agrees with audit for valid input', () => {
  assert.equal(isSafeSamlResponse(xml, strictPolicy()), true);
});

const badBase64 = [
  ['empty encoded input', ''],
  ['illegal character', base64(xml).slice(0, 20) + '!' + base64(xml).slice(21)],
  ['embedded newline', base64(xml).slice(0, 20) + '\n' + base64(xml).slice(20)],
  ['embedded space', base64(xml).slice(0, 20) + ' ' + base64(xml).slice(20)],
  ['length modulo one', 'AAAAA'],
  ['excess padding', 'AAAA===='],
  ['padding in middle', 'AA=AAA'],
  ['non canonical bits', 'QR=='],
  ['only padding', '===='],
  ['base64 of plain text', Buffer.from('not xml at all').toString('base64')]
];
for (const [name, input] of badBase64) {
  test('invalid base64 rejected: ' + name, () => {
    const report = auditSamlResponse(input, strictPolicy({ inputEncoding: 'base64' }));
    assert.equal(report.safe, false);
    assert.equal(hasFinding(report, 'SAMLCAGE_INVALID_BASE64') || hasFinding(report, 'SAMLCAGE_INVALID_DEFLATE') || hasFinding(report, 'SAMLCAGE_XML_MALFORMED'), true);
  });
}

test('invalid deflate stream is rejected', () => {
  const report = auditSamlResponse(Buffer.from('not compressed').toString('base64'), strictPolicy({ inputEncoding: 'deflate-base64' }));
  assertFinding(report, 'SAMLCAGE_INVALID_DEFLATE');
});

test('deflate ratio bomb is rejected', () => {
  const payload = deflateBase64('A'.repeat(5000));
  const report = auditSamlResponse(payload, strictPolicy({ inputEncoding: 'deflate-base64' }));
  assertFinding(report, 'SAMLCAGE_COMPRESSION_RATIO_EXCEEDED');
});

test('decompressed byte cap is enforced', () => {
  const payload = deflateBase64('A'.repeat(300000));
  const report = auditSamlResponse(payload, strictPolicy({ inputEncoding: 'deflate-base64', maxCompressionRatio: 1000 }));
  assertFinding(report, 'SAMLCAGE_DECOMPRESSED_TOO_LARGE');
});

test('encoded input byte cap is enforced before decoding', () => {
  const report = auditSamlResponse('A'.repeat(4096), strictPolicy({ maxInputBytes: 128 }));
  assertFinding(report, 'SAMLCAGE_INPUT_TOO_LARGE');
});

test('unsupported input type is fail closed', () => {
  const report = auditSamlResponse({ xml }, strictPolicy());
  assertFinding(report, 'SAMLCAGE_INVALID_INPUT');
});

test('invalid UTF-8 bytes are rejected', () => {
  const report = auditSamlResponse(Uint8Array.from([0x3c, 0xff, 0x3e]), strictPolicy());
  assertFinding(report, 'SAMLCAGE_INVALID_INPUT');
});

const xmlAttacks = [
  ['doctype simple', '<!DOCTYPE samlp:Response>' + xml, 'SAMLCAGE_XML_DOCTYPE_FORBIDDEN'],
  ['doctype lowercase', '<!doctype samlp:Response>' + xml, 'SAMLCAGE_XML_DOCTYPE_FORBIDDEN'],
  ['doctype internal subset', '<!DOCTYPE samlp:Response [<!ENTITY xxe "x">]>' + xml, 'SAMLCAGE_XML_ENTITY_FORBIDDEN'],
  ['external entity', '<!DOCTYPE samlp:Response [<!ENTITY xxe SYSTEM "file:///secret">]>' + xml, 'SAMLCAGE_XML_EXTERNAL_ID_FORBIDDEN'],
  ['parameter entity', '<!DOCTYPE samlp:Response [<!ENTITY % p SYSTEM "https://evil.example.test/x">]>' + xml, 'SAMLCAGE_XML_ENTITY_FORBIDDEN'],
  ['notation declaration', '<!DOCTYPE samlp:Response [<!NOTATION n SYSTEM "n">]>' + xml, 'SAMLCAGE_XML_NOTATION_FORBIDDEN'],
  ['attlist declaration', '<!DOCTYPE samlp:Response [<!ATTLIST samlp:Response ID ID #IMPLIED>]>' + xml, 'SAMLCAGE_XML_ATTLIST_FORBIDDEN'],
  ['element declaration', '<!DOCTYPE samlp:Response [<!ELEMENT samlp:Response ANY>]>' + xml, 'SAMLCAGE_XML_ELEMENT_DECLARATION_FORBIDDEN'],
  ['unknown entity reference', replaceOnce(xml, 'user@example.test', 'user@example.test&madeup;'), 'SAMLCAGE_XML_UNKNOWN_ENTITY'],
  ['processing instruction', xml.replace('<samlp:Response', '<?evil probe?><samlp:Response'), 'SAMLCAGE_XML_PROCESSING_INSTRUCTION_FORBIDDEN'],
  ['stylesheet processing instruction', xml.replace('<samlp:Response', '<?xml-stylesheet href="https://evil.example.test/x"?><samlp:Response'), 'SAMLCAGE_XML_PROCESSING_INSTRUCTION_FORBIDDEN'],
  ['xi include prefix', xml.replace('</saml:Assertion>', '<xi:include xmlns:xi="http://www.w3.org/2001/XInclude" href="https://evil.example.test/x"/></saml:Assertion>'), 'SAMLCAGE_XML_XINCLUDE_FORBIDDEN'],
  ['external schema location', xml.replace('<samlp:Response', '<samlp:Response xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="urn:x https://evil.example.test/x.xsd"'), 'SAMLCAGE_XML_EXTERNAL_SCHEMA_FORBIDDEN']
];
for (const [name, input, code] of xmlAttacks) {
  test('xml attack blocked: ' + name, () => {
    const report = auditSamlResponse(input, strictPolicy());
    assertFinding(report, code);
  });
}

test('billion laughs style entity expansion is blocked before expansion', () => {
  const nested = '<!DOCTYPE samlp:Response [<!ENTITY a "xxxxxxxxxx"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]>' + replaceOnce(xml, 'user@example.test', '&c;');
  const report = auditSamlResponse(nested, strictPolicy());
  assertFinding(report, 'SAMLCAGE_XML_ENTITY_FORBIDDEN');
  assert.equal(report.safe, false);
});

const unicodeCases = [
  ['raw bidi override', 'admin\u202Eexample', 'control'],
  ['raw zero width joiner', 'admin\u200Dexample', 'control'],
  ['raw soft hyphen', 'admin\u00ADexample', 'control'],
  ['encoded bidi override', 'admin&#x202E;example', 'control'],
  ['encoded c1 control', 'admin&#x85;example', 'control'],
  ['encoded line separator', 'admin&#x2028;example', 'control']
];
for (const [name, nameId] of unicodeCases) {
  test('hostile unicode rejected: ' + name, () => {
    const input = validSaml({ assertionOptions: { nameId } });
    const report = auditSamlResponse(input, strictPolicy());
    assertFinding(report, 'SAMLCAGE_XML_UNSAFE_CHARACTER');
  });
}

test('encoded NUL character reference is rejected', () => {
  const input = validSaml({ assertionOptions: { nameId: 'admin&#0;example' } });
  const report = auditSamlResponse(input, strictPolicy());
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'SAMLCAGE_XML_UNSAFE_CHARACTER') || hasFinding(report, 'SAMLCAGE_XML_ILLEGAL_CHARACTER') || hasFinding(report, 'SAMLCAGE_XML_MALFORMED'), true);
});

const limits = [
  ['depth cap', (() => {
    let inner = '<x:leaf xmlns:x="urn:x"/>';
    for (let index = 0; index < 16; index += 1) inner = '<x:n xmlns:x="urn:x">' + inner + '</x:n>';
    return xml.replace('</saml:Assertion>', inner + '</saml:Assertion>');
  })(), { maxDepth: 8 }],
  ['element count cap', xml.replace('</saml:Assertion>', '<x:i xmlns:x="urn:x"/>'.repeat(40) + '</saml:Assertion>'), { maxElements: 20 }],
  ['attributes per element cap', xml.replace(' Version="2.0"', ' Version="2.0"' + Array.from({ length: 35 }, (unused, index) => ' a' + index + '="v"').join('')), { maxAttributesPerElement: 12 }],
  ['total attribute cap', xml, { maxAttributes: 5 }],
  ['text length cap', xml.replace('user@example.test', 'u'.repeat(300)), { maxTextLength: 40 }],
  ['attribute value length cap', xml, { maxAttributeValueLength: 12 }],
  ['xml byte cap', xml, { maxXmlBytes: 128 }],
  ['comment count cap', xml.replace('</saml:Assertion>', '<!--a--><!--b--></saml:Assertion>'), { maxComments: 1 }]
];
for (const [name, input, overrides] of limits) {
  test('xml resource cap enforced: ' + name, () => {
    const report = auditSamlResponse(input, strictPolicy(overrides));
    assert.equal(hasFinding(report, 'SAMLCAGE_XML_RESOURCE_LIMIT') || hasFinding(report, 'SAMLCAGE_INPUT_TOO_LARGE'), true);
  });
}

const prototypeCases = [
  ['toString element', '<toString/>'],
  ['valueOf element', '<valueOf/>'],
  ['constructor element', '<constructor/>'],
  ['prototype element', '<prototype/>']
];
for (const [name, fragment] of prototypeCases) {
  test('prototype pollution element rejected: ' + name, () => {
    const input = xml.replace('</saml:Assertion>', fragment + '</saml:Assertion>');
    const report = auditSamlResponse(input, strictPolicy());
    assert.equal(hasFinding(report, 'SAMLCAGE_PROTOTYPE_KEY') || hasFinding(report, 'SAMLCAGE_XML_PROTOTYPE_KEY'), true);
  });
}

const prototypeAttributes = ['toString', 'valueOf', 'constructor', 'prototype'];
for (const attribute of prototypeAttributes) {
  test('prototype pollution attribute rejected: ' + attribute, () => {
    const input = xml.replace('<saml:Assertion Version="2.0"', '<saml:Assertion Version="2.0" ' + attribute + '="x"');
    const report = auditSamlResponse(input, strictPolicy());
    assert.equal(hasFinding(report, 'SAMLCAGE_PROTOTYPE_KEY') || hasFinding(report, 'SAMLCAGE_XML_PROTOTYPE_KEY'), true);
  });
}

test('xml declaration is accepted when UTF-8', () => {
  const report = auditSamlResponse('<?xml version="1.0" encoding="UTF-8"?>' + xml, strictPolicy());
  assert.equal(report.safe, true, JSON.stringify(report.findings));
});

for (const encoding of ['UTF-16', 'utf-16', 'ISO-8859-1']) {
  test('non UTF-8 declaration rejected: ' + encoding, () => {
    const report = auditSamlResponse('<?xml version="1.0" encoding="' + encoding + '"?>' + xml, strictPolicy());
    assertFinding(report, 'SAMLCAGE_XML_ENCODING_MISMATCH');
  });
}

test('multiple roots are malformed', () => {
  const report = auditSamlResponse(xml + xml, strictPolicy());
  assertFinding(report, 'SAMLCAGE_XML_MALFORMED');
});

test('unclosed root is malformed', () => {
  const report = auditSamlResponse(xml.slice(0, -20), strictPolicy());
  assertFinding(report, 'SAMLCAGE_XML_MALFORMED');
});

test('duplicate XML attribute is rejected', () => {
  const input = xml.replace(' ID="response-id"', ' ID="response-id" ID="response-id"');
  const report = auditSamlResponse(input, strictPolicy());
  assertFinding(report, 'SAMLCAGE_XML_DUPLICATE_ATTRIBUTE');
});

test('terminal whitespace in raw XML remains acceptable without trimming semantics', () => {
  const report = auditSamlResponse(xml + '\n', strictPolicy());
  assert.equal(report.safe, true, JSON.stringify(report.findings));
});

test('base64 whitespace is not silently trimmed', () => {
  const report = auditSamlResponse(base64(xml) + '\n', strictPolicy({ inputEncoding: 'base64' }));
  assertFinding(report, 'SAMLCAGE_INVALID_BASE64');
});

test('large valid input honors explicit byte budget', () => {
  const padding = 'x'.repeat(1000);
  const input = xml.replace('user@example.test', 'user' + padding + '@example.test');
  const report = auditSamlResponse(input, strictPolicy());
  assert.equal(report.stats.xmlBytes > 2500, true);
  assert.equal(report.stats.inputBytes > 2500, true);
});
