/*
 * samlcage core.
 *
 * Zero-dependency SAML 2.0 XML security firewall. The XML parser in the first
 * section is an internal bounded parser derived from the same campaign's
 * parser hardening rules; it is not a public XML API. Public exports are the
 * SAML firewall functions at the end of this file.
 */
import { inflateRawSync } from 'node:zlib';

/*
 * xmlcage core.
 *
 * This file is the single source of truth for both module builds. It has no
 * static imports and no runtime dependencies. The CommonJS build is generated
 * by scripts/build-cjs.mjs.
 */

const XMLCAGE_VERSION = '1.0.0';

const XMLCAGE_ERROR_CODES = Object.freeze({
  DOCTYPE_FORBIDDEN: 'XMLCAGE_DOCTYPE_FORBIDDEN',
  ENTITY_FORBIDDEN: 'XMLCAGE_ENTITY_FORBIDDEN',
  EXTERNAL_ID_FORBIDDEN: 'XMLCAGE_EXTERNAL_ID_FORBIDDEN',
  NOTATION_FORBIDDEN: 'XMLCAGE_NOTATION_FORBIDDEN',
  ATTLIST_FORBIDDEN: 'XMLCAGE_ATTLIST_FORBIDDEN',
  ELEMENT_DECLARATION_FORBIDDEN: 'XMLCAGE_ELEMENT_DECLARATION_FORBIDDEN',
  UNKNOWN_ENTITY: 'XMLCAGE_UNKNOWN_ENTITY',
  ILLEGAL_CHAR_REF: 'XMLCAGE_ILLEGAL_CHAR_REF',
  XINCLUDE_FORBIDDEN: 'XMLCAGE_XINCLUDE_FORBIDDEN',
  PROCESSING_INSTRUCTION_FORBIDDEN: 'XMLCAGE_PROCESSING_INSTRUCTION_FORBIDDEN',
  EXTERNAL_SCHEMA_FORBIDDEN: 'XMLCAGE_EXTERNAL_SCHEMA_FORBIDDEN',
  DUPLICATE_ATTRIBUTE: 'XMLCAGE_DUPLICATE_ATTRIBUTE',
  PROTOTYPE_KEY: 'XMLCAGE_PROTOTYPE_KEY',
  MAX_DEPTH: 'XMLCAGE_MAX_DEPTH',
  MAX_BYTES: 'XMLCAGE_MAX_BYTES',
  MAX_ELEMENTS: 'XMLCAGE_MAX_ELEMENTS',
  MAX_ATTRIBUTES: 'XMLCAGE_MAX_ATTRIBUTES',
  MAX_TEXT_LENGTH: 'XMLCAGE_MAX_TEXT_LENGTH',
  MAX_ATTRIBUTE_VALUE_LENGTH: 'XMLCAGE_MAX_ATTRIBUTE_VALUE_LENGTH',
  MAX_NAME_LENGTH: 'XMLCAGE_MAX_NAME_LENGTH',
  MAX_COMMENTS: 'XMLCAGE_MAX_COMMENTS',
  MAX_ENTITY_REFERENCES: 'XMLCAGE_MAX_ENTITY_REFERENCES',
  MAX_EXPANDED_TEXT_BYTES: 'XMLCAGE_MAX_EXPANDED_TEXT_BYTES',
  MAX_PROCESSING_INSTRUCTIONS: 'XMLCAGE_MAX_PROCESSING_INSTRUCTIONS',
  INVALID_UTF8: 'XMLCAGE_INVALID_UTF8',
  MALFORMED_XML: 'XMLCAGE_MALFORMED_XML',
  ENCODING_MISMATCH: 'XMLCAGE_ENCODING_MISMATCH',
  INVALID_INPUT: 'XMLCAGE_INVALID_INPUT',
  INVALID_OPTIONS: 'XMLCAGE_INVALID_OPTIONS',
  UNSUPPORTED_VALUE: 'XMLCAGE_UNSUPPORTED_VALUE',
  CYCLE_DETECTED: 'XMLCAGE_CYCLE_DETECTED'
});


class XmlCageError extends Error {
  constructor(code, message, details) {
    super(code + ': ' + message);
    this.name = 'XmlCageError';
    this.code = code;
    this.reason = message;
    if (details && typeof details === 'object') {
      for (const key of Object.keys(details)) {
        if (details[key] === undefined) continue;
        if (key === 'name') this.xmlName = details[key];
        else this[key] = details[key];
      }
    }
  }

  toJSON() {
    const output = {
      name: this.name,
      code: this.code,
      reason: this.reason
    };
    for (const key of ['position', 'line', 'column', 'xmlName', 'attribute', 'key', 'limit', 'actual', 'depth']) {
      if (this[key] !== undefined) output[key] = this[key];
    }
    return output;
  }
}

const ERROR = XMLCAGE_ERROR_CODES;
const XML_NAMESPACE = 'http://www.w3.org/XML/1998/namespace';
const XMLNS_NAMESPACE = 'http://www.w3.org/2000/xmlns/';
const XINCLUDE_NAMESPACE = 'http://www.w3.org/2001/XInclude';
const XSI_NAMESPACE = 'http://www.w3.org/2001/XMLSchema-instance';
const DANGEROUS_NAMES = new Set(['__proto__', 'constructor', 'prototype']);

const DEFAULT_OPTIONS = Object.freeze({
  allowDoctype: false,
  allowXInclude: false,
  allowProcessingInstructions: false,
  allowXmlStylesheet: false,
  allowExternalSchemaLocations: false,
  maxBytes: 1048576,
  maxDepth: 32,
  maxElements: 10000,
  maxAttributesPerElement: 64,
  maxTotalAttributes: 25000,
  maxTextLength: 65536,
  maxAttributeValueLength: 8192,
  maxNameLength: 256,
  maxComments: 1000,
  maxEntityReferences: 10000,
  maxExpandedTextBytes: 1048576,
  maxProcessingInstructions: 1000,
  maxFindings: 1024
});

const OPTION_KEYS = new Set(Object.keys(DEFAULT_OPTIONS));
const INTEGER_OPTION_KEYS = [
  'maxBytes',
  'maxDepth',
  'maxElements',
  'maxAttributesPerElement',
  'maxTotalAttributes',
  'maxTextLength',
  'maxAttributeValueLength',
  'maxNameLength',
  'maxComments',
  'maxEntityReferences',
  'maxExpandedTextBytes',
  'maxProcessingInstructions',
  'maxFindings'
];
const BOOLEAN_OPTION_KEYS = [
  'allowDoctype',
  'allowXInclude',
  'allowProcessingInstructions',
  'allowXmlStylesheet',
  'allowExternalSchemaLocations'
];

function xmlInvalidOptions(message, key) {
  throw new XmlCageError(ERROR.INVALID_OPTIONS, message, { key });
}

function normalizeOptions(input) {
  if (input === undefined || input === null) input = {};
  if (typeof input !== 'object' || Array.isArray(input)) {
    xmlInvalidOptions('options must be a plain object');
  }
  const output = { ...DEFAULT_OPTIONS };
  for (const key of Object.keys(input)) {
    if (!OPTION_KEYS.has(key)) xmlInvalidOptions('unknown option', key);
    if (input[key] !== undefined) output[key] = input[key];
  }
  for (const key of INTEGER_OPTION_KEYS) {
    const value = output[key];
    const minimum = key === 'maxBytes' || key === 'maxDepth' || key === 'maxElements' || key === 'maxNameLength' || key === 'maxFindings' ? 1 : 0;
    if (!Number.isSafeInteger(value) || value < minimum || value > 4294967295) {
      xmlInvalidOptions(key + ' must be a safe integer within the supported range', key);
    }
  }
  for (const key of BOOLEAN_OPTION_KEYS) {
    if (typeof output[key] !== 'boolean') xmlInvalidOptions(key + ' must be a boolean', key);
  }
  return output;
}

function mergeOptions(base, overrides) {
  if (overrides === undefined || overrides === null) return normalizeOptions(base);
  if (typeof overrides !== 'object' || Array.isArray(overrides)) {
    xmlInvalidOptions('options must be a plain object');
  }
  return normalizeOptions({ ...base, ...overrides });
}

function mergeSerializeOptions(base, overrides) {
  if (overrides === undefined || overrides === null) return normalizeSerializeOptions(base);
  if (typeof overrides !== 'object' || Array.isArray(overrides)) {
    xmlInvalidOptions('options must be a plain object');
  }
  return normalizeSerializeOptions({ ...base, ...overrides });
}

function normalizeSerializeOptions(input) {
  if (input === undefined || input === null) input = {};
  if (typeof input !== 'object' || Array.isArray(input)) {
    xmlInvalidOptions('options must be a plain object');
  }
  let xmlDeclaration = false;
  const parserOptions = {};
  for (const key of Object.keys(input)) {
    if (key === 'xmlDeclaration') {
      xmlDeclaration = input[key];
    } else if (OPTION_KEYS.has(key)) {
      parserOptions[key] = input[key];
    } else {
      xmlInvalidOptions('unknown option', key);
    }
  }
  if (typeof xmlDeclaration !== 'boolean') xmlInvalidOptions('xmlDeclaration must be a boolean', 'xmlDeclaration');
  const output = normalizeOptions(parserOptions);
  output.xmlDeclaration = xmlDeclaration;
  return output;
}

function isHighSurrogate(unit) {
  return unit >= 0xd800 && unit <= 0xdbff;
}

function isLowSurrogate(unit) {
  return unit >= 0xdc00 && unit <= 0xdfff;
}

function utf8ByteLength(text) {
  let bytes = 0;
  for (let index = 0; index < text.length; index += 1) {
    const unit = text.charCodeAt(index);
    if (unit <= 0x7f) {
      bytes += 1;
    } else if (unit <= 0x7ff) {
      bytes += 2;
    } else if (isHighSurrogate(unit) && index + 1 < text.length && isLowSurrogate(text.charCodeAt(index + 1))) {
      bytes += 4;
      index += 1;
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

function xmlMakeFinding(code, message, details) {
  const finding = { code, message };
  if (details && typeof details === 'object') {
    for (const key of Object.keys(details)) {
      if (details[key] !== undefined) finding[key] = details[key];
    }
  }
  return finding;
}

function emptyStats() {
  return {
    bytes: 0,
    elements: 0,
    maxDepthObserved: 0,
    attributes: 0,
    textCharacters: 0,
    comments: 0,
    cdataSections: 0,
    processingInstructions: 0,
    entityReferences: 0,
    expandedTextBytes: 0
  };
}

function copyStats(stats) {
  return { ...stats };
}

function fail(code, message, details) {
  throw new XmlCageError(code, message, details);
}

function isXmlWhitespaceUnit(unit) {
  return unit === 0x20 || unit === 0x9 || unit === 0xa || unit === 0xd;
}

function isAsciiLetter(character) {
  return (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z');
}

function isLegalXmlCodePoint(codePoint) {
  return codePoint === 0x9 ||
    codePoint === 0xa ||
    codePoint === 0xd ||
    (codePoint >= 0x20 && codePoint <= 0xd7ff) ||
    (codePoint >= 0xe000 && codePoint <= 0xfffd) ||
    (codePoint >= 0x10000 && codePoint <= 0x10ffff);
}

function validateXmlCharacters(text) {
  for (let index = 0; index < text.length; index += 1) {
    const first = text.charCodeAt(index);
    let codePoint = first;
    if (isHighSurrogate(first)) {
      if (index + 1 >= text.length || !isLowSurrogate(text.charCodeAt(index + 1))) {
        fail(ERROR.MALFORMED_XML, 'lone UTF-16 surrogate is not a legal XML 1.0 character', {
          position: index,
          codePoint: first
        });
      }
      codePoint = 0x10000 + ((first - 0xd800) << 10) + text.charCodeAt(index + 1) - 0xdc00;
      index += 1;
    } else if (isLowSurrogate(first)) {
      fail(ERROR.MALFORMED_XML, 'lone UTF-16 surrogate is not a legal XML 1.0 character', {
        position: index,
        codePoint: first
      });
    }
    if (!isLegalXmlCodePoint(codePoint)) {
      fail(ERROR.MALFORMED_XML, 'character is outside the legal XML 1.0 character range', {
        position: index,
        codePoint
      });
    }
  }
}

function isXmlNameStartCodePoint(codePoint) {
  return codePoint === 0x3a ||
    codePoint === 0x5f ||
    (codePoint >= 0x41 && codePoint <= 0x5a) ||
    (codePoint >= 0x61 && codePoint <= 0x7a) ||
    (codePoint >= 0xc0 && codePoint <= 0xd6) ||
    (codePoint >= 0xd8 && codePoint <= 0xf6) ||
    (codePoint >= 0xf8 && codePoint <= 0x2ff) ||
    (codePoint >= 0x370 && codePoint <= 0x37d) ||
    (codePoint >= 0x37f && codePoint <= 0x1fff) ||
    (codePoint >= 0x200c && codePoint <= 0x200d) ||
    (codePoint >= 0x2070 && codePoint <= 0x218f) ||
    (codePoint >= 0x2c00 && codePoint <= 0x2fef) ||
    (codePoint >= 0x3001 && codePoint <= 0xd7ff) ||
    (codePoint >= 0xf900 && codePoint <= 0xfdcf) ||
    (codePoint >= 0xfdf0 && codePoint <= 0xfffd) ||
    (codePoint >= 0x10000 && codePoint <= 0xeffff);
}

function isXmlNameCodePoint(codePoint) {
  return isXmlNameStartCodePoint(codePoint) ||
    codePoint === 0x2d ||
    codePoint === 0x2e ||
    (codePoint >= 0x30 && codePoint <= 0x39) ||
    codePoint === 0xb7 ||
    (codePoint >= 0x300 && codePoint <= 0x36f) ||
    codePoint === 0x203f ||
    codePoint === 0x2040;
}

function codePointAt(text, index) {
  const first = text.charCodeAt(index);
  if (isHighSurrogate(first) && index + 1 < text.length && isLowSurrogate(text.charCodeAt(index + 1))) {
    return {
      codePoint: 0x10000 + ((first - 0xd800) << 10) + text.charCodeAt(index + 1) - 0xdc00,
      width: 2
    };
  }
  return { codePoint: first, width: 1 };
}

function splitQName(name) {
  const parts = name.split(':');
  if (parts.length > 2 || parts.some((part) => part.length === 0)) return null;
  if (parts.length === 1) return { prefix: null, localName: parts[0] };
  return { prefix: parts[0], localName: parts[1] };
}

function isDangerousXmlName(name) {
  const parts = splitQName(name);
  return DANGEROUS_NAMES.has(name) || (parts !== null && DANGEROUS_NAMES.has(parts.localName));
}

function validateQNameOrFail(name, position, options, kind) {
  if (name.length > options.maxNameLength) {
    fail(ERROR.MAX_NAME_LENGTH, 'maximum XML name length exceeded', {
      position,
      limit: options.maxNameLength,
      actual: name.length,
      name: name.slice(0, 80)
    });
  }
  const parts = splitQName(name);
  if (parts === null) {
    fail(ERROR.MALFORMED_XML, 'qualified XML name is malformed', { position, name });
  }
  if (parts.prefix !== null) {
    const localFirst = codePointAt(parts.localName, 0);
    if (!isXmlNameStartCodePoint(localFirst.codePoint)) {
      fail(ERROR.MALFORMED_XML, 'qualified XML name local part has an invalid first character', {
        position,
        name
      });
    }
  }
  if (isDangerousXmlName(name)) {
    fail(ERROR.PROTOTYPE_KEY, 'prototype pollution name rejected in XML ' + kind, {
      position,
      name,
      key: name
    });
  }
  return parts;
}

function readName(ctx) {
  const text = ctx.text;
  const start = ctx.pos;
  if (start >= text.length) return null;
  const first = codePointAt(text, start);
  if (!isXmlNameStartCodePoint(first.codePoint)) return null;
  let index = start + first.width;
  while (index < text.length) {
    if (index - start > ctx.options.maxNameLength) {
      fail(ERROR.MAX_NAME_LENGTH, 'maximum XML name length exceeded', {
        position: start,
        limit: ctx.options.maxNameLength,
        actual: index - start
      });
    }
    const next = codePointAt(text, index);
    if (!isXmlNameCodePoint(next.codePoint)) break;
    index += next.width;
  }
  const name = text.slice(start, index);
  if (name.length > ctx.options.maxNameLength) {
    fail(ERROR.MAX_NAME_LENGTH, 'maximum XML name length exceeded', {
      position: start,
      limit: ctx.options.maxNameLength,
      actual: name.length,
      name: name.slice(0, 80)
    });
  }
  ctx.pos = index;
  return name;
}

function skipWhitespace(ctx) {
  let moved = false;
  while (ctx.pos < ctx.text.length && isXmlWhitespaceUnit(ctx.text.charCodeAt(ctx.pos))) {
    ctx.pos += 1;
    moved = true;
  }
  return moved;
}

function expectCharacter(ctx, character, message) {
  if (ctx.text[ctx.pos] !== character) {
    fail(ERROR.MALFORMED_XML, message, { position: ctx.pos });
  }
  ctx.pos += 1;
}

function startsWithAt(text, position, value) {
  return text.startsWith(value, position);
}

function normalizeXmlText(input) {
  let text = input;
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  if (text.includes('\r')) text = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  return text;
}

function createLineIndexer(text) {
  let starts = null;
  return (position) => {
    if (starts === null) {
      starts = [0];
      for (let index = 0; index < text.length; index += 1) {
        if (text.charCodeAt(index) === 10) starts.push(index + 1);
      }
    }
    const end = Math.max(0, Math.min(position, text.length));
    let low = 0;
    let high = starts.length - 1;
    while (low < high) {
      const middle = Math.floor((low + high + 1) / 2);
      if (starts[middle] <= end) low = middle;
      else high = middle - 1;
    }
    return { line: low + 1, column: end - starts[low] + 1 };
  };
}

function addPositionDetails(finding, lineIndexer) {
  if (typeof finding.position !== 'number' || lineIndexer === null || lineIndexer === undefined) return finding;
  const location = lineIndexer(finding.position);
  finding.line = location.line;
  finding.column = location.column;
  return finding;
}

function pushLimitedFinding(findings, text, options, code, message, details, lineIndexer) {
  if (findings.length >= options.maxFindings) return;
  findings.push(addPositionDetails(xmlMakeFinding(code, message, details), lineIndexer));
}

function readMarkupKeyword(text, position) {
  let index = position + 2;
  let exact = '';
  let folded = '';
  let distorted = false;
  let inspected = 0;
  while (index < text.length && inspected < 128 && folded.length < 24) {
    if (text.startsWith('<!--', index)) {
      const commentEnd = text.indexOf('-->', index + 4);
      if (commentEnd === -1) break;
      distorted = true;
      inspected += commentEnd + 3 - index;
      index = commentEnd + 3;
      continue;
    }
    const character = text[index];
    if (isAsciiLetter(character)) {
      exact += character;
      folded += character.toUpperCase();
      index += 1;
      inspected += 1;
      continue;
    }
    break;
  }
  return { exact, folded, distorted, end: index };
}

function findMarkupEnd(text, position, limit) {
  let quote = null;
  let bracketDepth = 0;
  const endLimit = limit === undefined ? text.length : Math.min(limit, text.length);
  for (let index = position + 2; index < endLimit; index += 1) {
    const character = text[index];
    if (quote !== null) {
      if (character === quote) quote = null;
      continue;
    }
    if (character === '"' || character === "'") {
      quote = character;
      continue;
    }
    if (character === '[') {
      bracketDepth += 1;
      continue;
    }
    if (character === ']' && bracketDepth > 0) {
      bracketDepth -= 1;
      continue;
    }
    if (character === '>' && bracketDepth === 0) return index;
  }
  return -1;
}

function externalIdentifierPosition(text, start, end) {
  const length = Math.max(0, end - start + 1);
  const slice = text.slice(start, start + length);
  const match = /\b(?:SYSTEM|PUBLIC)\b/i.exec(slice);
  return match === null ? -1 : start + match.index;
}

function scanRawThreatRange(text, rangeStart, rangeEnd, options, findings, lineIndexer, depth) {
  let position = rangeStart;
  while (position < rangeEnd) {
    if (findings.length >= options.maxFindings) return;
    if (text.startsWith('<!--', position)) {
      const end = text.indexOf('-->', position + 4);
      if (end === -1 || end + 3 > rangeEnd) return;
      position = end + 3;
      continue;
    }
    if (text.startsWith('<![CDATA[', position)) {
      const end = text.indexOf(']]>', position + 9);
      if (end === -1 || end + 3 > rangeEnd) return;
      position = end + 3;
      continue;
    }
    if (text.startsWith('<?', position)) {
      const end = text.indexOf('?>', position + 2);
      if (end === -1 || end + 2 > rangeEnd) return;
      position = end + 2;
      continue;
    }
    if (text.charCodeAt(position) === 0x3c && text.charCodeAt(position + 1) === 0x21) {
      const keyword = readMarkupKeyword(text, position);
      const declarationKind = keyword.folded === 'DOCTYPE' || keyword.folded === 'ENTITY' || keyword.folded === 'NOTATION' || keyword.folded === 'ATTLIST' || keyword.folded === 'ELEMENT';
      if (declarationKind) {
        const end = findMarkupEnd(text, position, rangeEnd);
        const scanEnd = end === -1 ? rangeEnd : end + 1;
        const inclusiveEnd = scanEnd - 1;
        const canonical = !keyword.distorted && keyword.exact === keyword.folded;
        if (keyword.folded === 'DOCTYPE') {
          const externalPosition = externalIdentifierPosition(text, position, inclusiveEnd);
          const subsetStart = text.indexOf('[', position);
          const hasSubset = subsetStart !== -1 && subsetStart < scanEnd;
          if (!options.allowDoctype || !canonical || hasSubset) {
            const reason = hasSubset && options.allowDoctype
              ? 'DTD internal subsets are forbidden even when a simple DOCTYPE is allowed'
              : 'DOCTYPE declarations are forbidden by the XML security policy';
            pushLimitedFinding(findings, text, options, ERROR.DOCTYPE_FORBIDDEN, reason, { position }, lineIndexer);
          }
          if (externalPosition !== -1) {
            pushLimitedFinding(findings, text, options, ERROR.EXTERNAL_ID_FORBIDDEN, 'SYSTEM or PUBLIC external identifiers are forbidden', {
              position: externalPosition
            }, lineIndexer);
          }
          if (hasSubset && depth < 4) {
            scanRawThreatRange(text, subsetStart + 1, scanEnd, options, findings, lineIndexer, depth + 1);
          }
        } else if (keyword.folded === 'ENTITY') {
          const parameterProbe = text.slice(position, Math.min(scanEnd, position + 160));
          const parameter = /<!ENTITY\s+%/i.test(parameterProbe);
          pushLimitedFinding(findings, text, options, ERROR.ENTITY_FORBIDDEN, parameter
            ? 'parameter entity declarations are forbidden'
            : 'custom entity declarations are forbidden', { position, parameter }, lineIndexer);
          const externalPosition = externalIdentifierPosition(text, position, inclusiveEnd);
          if (externalPosition !== -1) {
            pushLimitedFinding(findings, text, options, ERROR.EXTERNAL_ID_FORBIDDEN, 'SYSTEM or PUBLIC external identifiers are forbidden', {
              position: externalPosition
            }, lineIndexer);
          }
        } else if (keyword.folded === 'NOTATION') {
          pushLimitedFinding(findings, text, options, ERROR.NOTATION_FORBIDDEN, 'NOTATION declarations are forbidden', { position }, lineIndexer);
          const externalPosition = externalIdentifierPosition(text, position, inclusiveEnd);
          if (externalPosition !== -1) {
            pushLimitedFinding(findings, text, options, ERROR.EXTERNAL_ID_FORBIDDEN, 'SYSTEM or PUBLIC external identifiers are forbidden', {
              position: externalPosition
            }, lineIndexer);
          }
        } else if (keyword.folded === 'ATTLIST') {
          pushLimitedFinding(findings, text, options, ERROR.ATTLIST_FORBIDDEN, 'ATTLIST declarations are forbidden', { position }, lineIndexer);
        } else if (keyword.folded === 'ELEMENT') {
          pushLimitedFinding(findings, text, options, ERROR.ELEMENT_DECLARATION_FORBIDDEN, 'ELEMENT declarations are forbidden', { position }, lineIndexer);
        }
        if (end === -1) return;
        position = end + 1;
        continue;
      }
    }
    position += 1;
  }
}

function scanRawThreats(text, options, lineIndexer) {
  const findings = [];
  scanRawThreatRange(text, 0, text.length, options, findings, lineIndexer, 0);
  return findings;
}

function throwFirstFinding(findings) {
  if (findings.length === 0) return;
  const first = findings[0];
  const details = {};
  for (const key of Object.keys(first)) {
    if (key !== 'code' && key !== 'message') details[key] = first[key];
  }
  throw new XmlCageError(first.code, first.message, details);
}

function scanAndThrow(text, options) {
  throwFirstFinding(scanRawThreats(text, { ...options, maxFindings: 1 }));
}

function createContext(text, options, byteLength, stats) {
  const context = {
    text,
    pos: 0,
    options,
    stats: stats || emptyStats(),
    nsBindings: Object.create(null),
    doctypeSeen: false
  };
  context.stats.bytes = byteLength;
  return context;
}

function newNode(type) {
  const node = Object.create(null);
  node.type = type;
  return node;
}

function addDocumentNode(ctx, documentNode, node, insideRoot) {
  if (insideRoot) {
    documentNode.epilog.push(node);
  } else {
    documentNode.prolog.push(node);
  }
  documentNode.children.push(node);
}

function countEntityReference(ctx, replacement, position) {
  ctx.stats.entityReferences += 1;
  if (ctx.stats.entityReferences > ctx.options.maxEntityReferences) {
    fail(ERROR.MAX_ENTITY_REFERENCES, 'maximum entity or character reference count exceeded', {
      position,
      limit: ctx.options.maxEntityReferences,
      actual: ctx.stats.entityReferences
    });
  }
  const expansionBytes = utf8ByteLength(replacement);
  if (ctx.stats.expandedTextBytes + expansionBytes > ctx.options.maxExpandedTextBytes) {
    fail(ERROR.MAX_EXPANDED_TEXT_BYTES, 'maximum expanded entity text byte count exceeded', {
      position,
      limit: ctx.options.maxExpandedTextBytes,
      actual: ctx.stats.expandedTextBytes + expansionBytes
    });
  }
  ctx.stats.expandedTextBytes += expansionBytes;
}

function isLegalXmlScalar(codePoint) {
  return isLegalXmlCodePoint(codePoint);
}

function decodeNumericReference(body, position) {
  let value = 0;
  let digits;
  let hexadecimal = false;
  if (body.startsWith('#x')) {
    hexadecimal = true;
    digits = body.slice(2);
  } else {
    digits = body.slice(1);
  }
  if (digits.length === 0) {
    fail(ERROR.ILLEGAL_CHAR_REF, 'numeric character reference has no digits', { position });
  }
  for (let index = 0; index < digits.length; index += 1) {
    const unit = digits.charCodeAt(index);
    let digit = -1;
    if (unit >= 0x30 && unit <= 0x39) digit = unit - 0x30;
    else if (hexadecimal && unit >= 0x41 && unit <= 0x46) digit = unit - 0x41 + 10;
    else if (hexadecimal && unit >= 0x61 && unit <= 0x66) digit = unit - 0x61 + 10;
    if (digit < 0) {
      fail(ERROR.ILLEGAL_CHAR_REF, 'numeric character reference contains a non-digit', { position });
    }
    value = value * (hexadecimal ? 16 : 10) + digit;
    if (value > 0x10ffff) {
      fail(ERROR.ILLEGAL_CHAR_REF, 'numeric character reference is outside the Unicode range', {
        position,
        actual: value
      });
    }
  }
  if (!isLegalXmlScalar(value)) {
    fail(ERROR.ILLEGAL_CHAR_REF, 'numeric character reference is not a legal XML 1.0 scalar', {
      position,
      actual: value
    });
  }
  return String.fromCodePoint(value);
}

function parseReference(ctx, position, end) {
  const text = ctx.text;
  let cursor = position + 1;
  if (cursor >= end) {
    fail(ERROR.MALFORMED_XML, 'unterminated entity reference', { position });
  }
  let semicolon = cursor;
  while (semicolon < end && text.charCodeAt(semicolon) !== 0x3b) {
    if (semicolon - cursor > ctx.options.maxNameLength) {
      fail(ERROR.MAX_NAME_LENGTH, 'maximum entity reference name length exceeded', {
        position,
        limit: ctx.options.maxNameLength,
        actual: semicolon - cursor
      });
    }
    semicolon += 1;
  }
  if (semicolon >= end) {
    fail(ERROR.MALFORMED_XML, 'unterminated entity reference', { position });
  }
  const body = text.slice(cursor, semicolon);
  if (body.length > ctx.options.maxNameLength) {
    fail(ERROR.MAX_NAME_LENGTH, 'maximum entity reference name length exceeded', {
      position,
      limit: ctx.options.maxNameLength,
      actual: body.length
    });
  }
  if (body.length === 0) {
    fail(ERROR.MALFORMED_XML, 'empty entity reference', { position });
  }
  let replacement;
  if (body.charCodeAt(0) === 0x23) {
    replacement = decodeNumericReference(body, position);
  } else if (body === 'amp') {
    replacement = '&';
  } else if (body === 'lt') {
    replacement = '<';
  } else if (body === 'gt') {
    replacement = '>';
  } else if (body === 'quot') {
    replacement = '"';
  } else if (body === 'apos') {
    replacement = "'";
  } else {
    fail(ERROR.UNKNOWN_ENTITY, 'unknown or custom entity reference rejected', {
      position,
      name: body.slice(0, 80)
    });
  }
  countEntityReference(ctx, replacement, position);
  return { replacement, end: semicolon + 1 };
}

function appendLimitedPart(parts, state, part, limit, position, code, message) {
  if (state.length + part.length > limit) {
    fail(code, message, {
      position,
      limit,
      actual: state.length + part.length
    });
  }
  state.length += part.length;
  parts.push(part);
}

function decodeTextRange(ctx, start, end, attributeMode) {
  const text = ctx.text;
  const parts = [];
  const state = { length: 0 };
  const limit = attributeMode ? ctx.options.maxAttributeValueLength : ctx.options.maxTextLength;
  const code = attributeMode ? ERROR.MAX_ATTRIBUTE_VALUE_LENGTH : ERROR.MAX_TEXT_LENGTH;
  const message = attributeMode ? 'maximum attribute value length exceeded' : 'maximum text node length exceeded';
  let chunkStart = start;
  let position = start;

  function flush(until) {
    if (until <= chunkStart) return;
    const rawLength = until - chunkStart;
    if (state.length + rawLength > limit) {
      fail(code, message, {
        position: chunkStart,
        limit,
        actual: state.length + rawLength
      });
    }
    let chunk = text.slice(chunkStart, until);
    if (attributeMode && (chunk.includes('\t') || chunk.includes('\n'))) {
      chunk = chunk.replace(/[\t\n]/g, ' ');
    }
    appendLimitedPart(parts, state, chunk, limit, chunkStart, code, message);
  }

  while (position < end) {
    const character = text[position];
    if (character === '&') {
      flush(position);
      const reference = parseReference(ctx, position, end);
      appendLimitedPart(parts, state, reference.replacement, limit, position, code, message);
      position = reference.end;
      chunkStart = position;
      continue;
    }
    if (attributeMode && character === '<') {
      fail(ERROR.MALFORMED_XML, 'raw less-than sign is forbidden in an attribute value', { position });
    }
    position += 1;
  }
  flush(end);
  return parts.join('');
}

function incrementElements(ctx, position) {
  if (ctx.stats.elements + 1 > ctx.options.maxElements) {
    fail(ERROR.MAX_ELEMENTS, 'maximum XML element count exceeded', {
      position,
      limit: ctx.options.maxElements,
      actual: ctx.stats.elements + 1
    });
  }
  ctx.stats.elements += 1;
}

function incrementAttributes(ctx, position) {
  if (ctx.stats.attributes + 1 > ctx.options.maxTotalAttributes) {
    fail(ERROR.MAX_ATTRIBUTES, 'maximum total XML attribute count exceeded', {
      position,
      limit: ctx.options.maxTotalAttributes,
      actual: ctx.stats.attributes + 1
    });
  }
  ctx.stats.attributes += 1;
}

function validateNamespaceUri(value, position) {
  if (value.length === 0) return;
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (isXmlWhitespaceUnit(unit) || unit < 0x20) {
      fail(ERROR.MALFORMED_XML, 'namespace URI contains whitespace or a control character', { position });
    }
  }
}

function applyNamespaceBindings(ctx, attributes) {
  const undo = [];
  for (const attribute of attributes) {
    let prefix = null;
    if (attribute.name === 'xmlns') prefix = '';
    else if (attribute.name.startsWith('xmlns:')) prefix = attribute.name.slice(6);
    if (prefix === null) continue;
    const value = attribute.value;
    validateNamespaceUri(value, attribute.position);
    if (prefix === 'xmlns') {
      fail(ERROR.MALFORMED_XML, 'the xmlns prefix must not be rebound', { position: attribute.position });
    }
    if (prefix === 'xml' && value !== XML_NAMESPACE) {
      fail(ERROR.MALFORMED_XML, 'the xml prefix must bind to its reserved namespace', { position: attribute.position });
    }
    if (prefix !== 'xml' && value === XML_NAMESPACE) {
      fail(ERROR.MALFORMED_XML, 'the reserved XML namespace must use the xml prefix', { position: attribute.position });
    }
    if (value === XMLNS_NAMESPACE) {
      fail(ERROR.MALFORMED_XML, 'the xmlns namespace URI must not be bound as a normal namespace', { position: attribute.position });
    }
    if (prefix !== '' && value.length === 0) {
      fail(ERROR.MALFORMED_XML, 'a prefixed namespace binding must not be empty', { position: attribute.position });
    }
    undo.push({
      prefix,
      had: Object.hasOwn(ctx.nsBindings, prefix),
      previous: ctx.nsBindings[prefix]
    });
    ctx.nsBindings[prefix] = value;
  }
  return undo;
}

function undoNamespaceBindings(ctx, undo) {
  for (let index = undo.length - 1; index >= 0; index -= 1) {
    const entry = undo[index];
    if (entry.had) ctx.nsBindings[entry.prefix] = entry.previous;
    else delete ctx.nsBindings[entry.prefix];
  }
}

function lookupNamespace(ctx, prefix) {
  if (prefix === 'xml') return XML_NAMESPACE;
  if (prefix === 'xmlns') return XMLNS_NAMESPACE;
  if (Object.hasOwn(ctx.nsBindings, prefix)) {
    const value = ctx.nsBindings[prefix];
    return value.length === 0 ? null : value;
  }
  return null;
}

function resolveElementNamespace(ctx, parts, position) {
  if (parts.prefix === null) {
    return lookupNamespace(ctx, '') || null;
  }
  if (parts.prefix === 'xmlns') {
    fail(ERROR.MALFORMED_XML, 'the xmlns prefix must not be used as an element prefix', { position });
  }
  const namespaceURI = lookupNamespace(ctx, parts.prefix);
  if (namespaceURI === null) {
    fail(ERROR.MALFORMED_XML, 'element namespace prefix is not bound', {
      position,
      name: parts.prefix
    });
  }
  return namespaceURI;
}

function resolveAttributeNamespaces(ctx, attributes) {
  const seen = new Set();
  for (const attribute of attributes) {
    if (attribute.name === 'xmlns' || attribute.name.startsWith('xmlns:')) {
      attribute.namespaceURI = XMLNS_NAMESPACE;
      continue;
    }
    const parts = splitQName(attribute.name);
    let namespaceURI = null;
    if (parts.prefix !== null) {
      if (parts.prefix === 'xmlns') {
        fail(ERROR.MALFORMED_XML, 'the xmlns prefix is reserved', { position: attribute.position });
      }
      namespaceURI = lookupNamespace(ctx, parts.prefix);
      if (namespaceURI === null) {
        fail(ERROR.MALFORMED_XML, 'attribute namespace prefix is not bound', {
          position: attribute.position,
          name: parts.prefix
        });
      }
    }
    attribute.namespaceURI = namespaceURI;
    const identity = (namespaceURI || '') + '\u0001' + parts.localName;
    if (seen.has(identity)) {
      fail(ERROR.DUPLICATE_ATTRIBUTE, 'duplicate attribute after namespace resolution', {
        position: attribute.position,
        attribute: attribute.name
      });
    }
    seen.add(identity);
  }
}

function isUnreservedUriByte(value) {
  return (value >= 0x41 && value <= 0x5a) ||
    (value >= 0x61 && value <= 0x7a) ||
    (value >= 0x30 && value <= 0x39) ||
    value === 0x2d ||
    value === 0x2e ||
    value === 0x5f ||
    value === 0x7e;
}

function normalizeSchemaUriReference(value) {
  return value.replace(/%([0-9A-Fa-f]{2})/g, (sequence, hexadecimal) => {
    const byte = Number.parseInt(hexadecimal, 16);
    return isUnreservedUriByte(byte) ? String.fromCharCode(byte) : sequence;
  });
}

function isExternalSchemaReference(value) {
  const reference = normalizeSchemaUriReference(value.trim());
  if (reference.length === 0) return false;
  if (reference.startsWith('//') || reference.startsWith('\\\\')) return true;
  if (reference.startsWith('/') || reference.startsWith('\\')) return true;
  if (/^[A-Za-z][A-Za-z0-9+.-]*:/.test(reference)) return true;
  const segments = reference.split(/[\\/]+/);
  return segments.includes('..');
}

function schemaAttributeIsExternal(attribute) {
  const localName = attribute.localName.toLowerCase();
  const tokens = attribute.value.trim().length === 0 ? [] : attribute.value.trim().split(/\s+/);
  if (localName === 'nonamespaceschemalocation') {
    return tokens.some((token) => isExternalSchemaReference(token));
  }
  if (tokens.length % 2 === 1) return true;
  for (let index = 1; index < tokens.length; index += 2) {
    if (isExternalSchemaReference(tokens[index])) return true;
  }
  return false;
}

function checkExternalSchemaAttributes(ctx, attributes) {
  if (ctx.options.allowExternalSchemaLocations) return;
  for (const attribute of attributes) {
    const localName = attribute.localName.toLowerCase();
    const schemaName = localName === 'schemalocation' || localName === 'nonamespaceschemalocation';
    if (!schemaName) continue;
    const namespaceMatch = attribute.namespaceURI === XSI_NAMESPACE;
    const prefixMatch = attribute.prefix !== null && attribute.prefix.toLowerCase() === 'xsi';
    if (!namespaceMatch && !prefixMatch) continue;
    if (schemaAttributeIsExternal(attribute)) {
      fail(ERROR.EXTERNAL_SCHEMA_FORBIDDEN, 'external XML schema locations are forbidden', {
        position: attribute.position,
        attribute: attribute.name
      });
    }
  }
}

function parseAttribute(ctx, elementPosition) {
  const position = ctx.pos;
  const name = readName(ctx);
  if (name === null) {
    fail(ERROR.MALFORMED_XML, 'expected an attribute name', { position });
  }
  const parts = validateQNameOrFail(name, position, ctx.options, 'attribute');
  skipWhitespace(ctx);
  expectCharacter(ctx, '=', 'expected equals sign after attribute name');
  skipWhitespace(ctx);
  const quote = ctx.text[ctx.pos];
  if (quote !== '"' && quote !== "'") {
    fail(ERROR.MALFORMED_XML, 'attribute value must be quoted', { position: ctx.pos });
  }
  ctx.pos += 1;
  const valueStart = ctx.pos;
  let valueEnd = valueStart;
  while (valueEnd < ctx.text.length && ctx.text[valueEnd] !== quote) {
    valueEnd += 1;
  }
  if (valueEnd >= ctx.text.length) {
    fail(ERROR.MALFORMED_XML, 'unterminated attribute value', { position: valueStart });
  }
  const value = decodeTextRange(ctx, valueStart, valueEnd, true);
  ctx.pos = valueEnd + 1;
  if (isDangerousXmlName(name)) {
    fail(ERROR.PROTOTYPE_KEY, 'prototype pollution attribute name rejected', {
      position,
      attribute: name,
      key: name
    });
  }
  if (value.length > ctx.options.maxAttributeValueLength) {
    fail(ERROR.MAX_ATTRIBUTE_VALUE_LENGTH, 'maximum attribute value length exceeded', {
      position: valueStart,
      limit: ctx.options.maxAttributeValueLength,
      actual: value.length
    });
  }
  return {
    name,
    prefix: parts.prefix,
    localName: parts.localName,
    namespaceURI: null,
    value,
    position,
    elementPosition
  };
}

function parseStartTag(ctx) {
  const startPosition = ctx.pos;
  const depth = ctx.openElements.length + 1;
  if (depth > ctx.options.maxDepth) {
    fail(ERROR.MAX_DEPTH, 'maximum XML nesting depth exceeded', {
      position: startPosition,
      limit: ctx.options.maxDepth,
      actual: depth,
      depth
    });
  }
  incrementElements(ctx, startPosition);
  ctx.pos += 1;
  const namePosition = ctx.pos;
  const name = readName(ctx);
  if (name === null) {
    fail(ERROR.MALFORMED_XML, 'expected an element name after less-than sign', { position: namePosition });
  }
  const parts = validateQNameOrFail(name, namePosition, ctx.options, 'element');
  if (isDangerousXmlName(name)) {
    fail(ERROR.PROTOTYPE_KEY, 'prototype pollution element name rejected', {
      position: namePosition,
      name,
      key: name
    });
  }

  const attributes = [];
  const rawNames = new Set();
  let selfClosing = false;
  let hadWhitespace = false;
  for (;;) {
    const whitespace = skipWhitespace(ctx);
    hadWhitespace = hadWhitespace || whitespace;
    if (startsWithAt(ctx.text, ctx.pos, '/>')) {
      ctx.pos += 2;
      selfClosing = true;
      break;
    }
    if (ctx.text[ctx.pos] === '>') {
      ctx.pos += 1;
      break;
    }
    if (ctx.pos >= ctx.text.length) {
      fail(ERROR.MALFORMED_XML, 'unterminated start tag', { position: startPosition });
    }
    if (!hadWhitespace) {
      fail(ERROR.MALFORMED_XML, 'attributes must be separated by whitespace', { position: ctx.pos });
    }
    if (attributes.length >= ctx.options.maxAttributesPerElement) {
      fail(ERROR.MAX_ATTRIBUTES, 'maximum attributes per element exceeded', {
        position: ctx.pos,
        limit: ctx.options.maxAttributesPerElement,
        actual: attributes.length + 1
      });
    }
    const attribute = parseAttribute(ctx, startPosition);
    if (rawNames.has(attribute.name)) {
      fail(ERROR.DUPLICATE_ATTRIBUTE, 'duplicate attribute on element', {
        position: attribute.position,
        attribute: attribute.name
      });
    }
    rawNames.add(attribute.name);
    incrementAttributes(ctx, attribute.position);
    attributes.push(attribute);
    hadWhitespace = false;
  }

  const undo = applyNamespaceBindings(ctx, attributes);
  checkExternalSchemaAttributes(ctx, attributes);
  const loweredName = name.toLowerCase();
  if (!ctx.options.allowXInclude && loweredName.startsWith('xi:')) {
    undoNamespaceBindings(ctx, undo);
    fail(ERROR.XINCLUDE_FORBIDDEN, 'XInclude elements are forbidden by the XML security policy', {
      position: startPosition,
      name
    });
  }
  const namespaceURI = resolveElementNamespace(ctx, parts, namePosition);
  resolveAttributeNamespaces(ctx, attributes);
  checkExternalSchemaAttributes(ctx, attributes);
  if (!ctx.options.allowXInclude && namespaceURI === XINCLUDE_NAMESPACE) {
    undoNamespaceBindings(ctx, undo);
    fail(ERROR.XINCLUDE_FORBIDDEN, 'XInclude elements are forbidden by the XML security policy', {
      position: startPosition,
      name
    });
  }

  const element = newNode('element');
  element.name = name;
  element.localName = parts.localName;
  element.prefix = parts.prefix;
  element.namespaceURI = namespaceURI;
  element.attributes = Object.create(null);
  const attributeList = [];
  for (const attribute of attributes) {
    element.attributes[attribute.name] = attribute.value;
    const exposed = Object.create(null);
    exposed.name = attribute.name;
    exposed.localName = attribute.localName;
    exposed.prefix = attribute.prefix;
    exposed.namespaceURI = attribute.namespaceURI;
    exposed.value = attribute.value;
    attributeList.push(exposed);
  }
  element.attributeList = attributeList;
  element.children = [];
  element.depth = depth;

  if (depth > ctx.stats.maxDepthObserved) ctx.stats.maxDepthObserved = depth;
  return { element, selfClosing, undo, name, depth };
}

function parseEndTag(ctx) {
  const position = ctx.pos;
  ctx.pos += 2;
  const namePosition = ctx.pos;
  const name = readName(ctx);
  if (name === null) {
    fail(ERROR.MALFORMED_XML, 'expected an element name in end tag', { position: namePosition });
  }
  validateQNameOrFail(name, namePosition, ctx.options, 'element');
  skipWhitespace(ctx);
  expectCharacter(ctx, '>', 'expected greater-than sign at end of end tag');
  if (ctx.openElements.length === 0) {
    fail(ERROR.MALFORMED_XML, 'end tag has no matching start tag', { position, name });
  }
  const frame = ctx.openElements[ctx.openElements.length - 1];
  if (frame.name !== name) {
    fail(ERROR.MALFORMED_XML, 'end tag does not match the open element', {
      position,
      name,
      expected: frame.name
    });
  }
  ctx.openElements.pop();
  undoNamespaceBindings(ctx, frame.undo);
}

function parseComment(ctx) {
  const position = ctx.pos;
  if (ctx.stats.comments + 1 > ctx.options.maxComments) {
    fail(ERROR.MAX_COMMENTS, 'maximum XML comment count exceeded', {
      position,
      limit: ctx.options.maxComments,
      actual: ctx.stats.comments + 1
    });
  }
  ctx.stats.comments += 1;
  const contentStart = position + 4;
  let cursor = contentStart;
  for (;;) {
    const hyphen = ctx.text.indexOf('--', cursor);
    if (hyphen === -1) {
      fail(ERROR.MALFORMED_XML, 'unterminated XML comment', { position });
    }
    if (ctx.text[hyphen + 2] === '>') {
      const value = ctx.text.slice(contentStart, hyphen);
      ctx.pos = hyphen + 3;
      const node = newNode('comment');
      node.value = value;
      return node;
    }
    fail(ERROR.MALFORMED_XML, 'double hyphen is forbidden inside an XML comment', { position: hyphen });
  }
}

function parseCdata(ctx) {
  const position = ctx.pos;
  const contentStart = position + 9;
  const end = ctx.text.indexOf(']]>', contentStart);
  if (end === -1) {
    fail(ERROR.MALFORMED_XML, 'unterminated CDATA section', { position });
  }
  const length = end - contentStart;
  if (length > ctx.options.maxTextLength) {
    fail(ERROR.MAX_TEXT_LENGTH, 'maximum CDATA section length exceeded', {
      position: contentStart,
      limit: ctx.options.maxTextLength,
      actual: length
    });
  }
  ctx.stats.cdataSections += 1;
  ctx.stats.textCharacters += length;
  const node = newNode('cdata');
  node.value = ctx.text.slice(contentStart, end);
  ctx.pos = end + 3;
  return node;
}

function parseProcessingInstruction(ctx) {
  const position = ctx.pos;
  if (ctx.stats.processingInstructions + 1 > ctx.options.maxProcessingInstructions) {
    fail(ERROR.MAX_PROCESSING_INSTRUCTIONS, 'maximum processing instruction count exceeded', {
      position,
      limit: ctx.options.maxProcessingInstructions,
      actual: ctx.stats.processingInstructions + 1
    });
  }
  ctx.pos += 2;
  const targetPosition = ctx.pos;
  const target = readName(ctx);
  if (target === null) {
    fail(ERROR.MALFORMED_XML, 'processing instruction target is missing', { position: targetPosition });
  }
  validateQNameOrFail(target, targetPosition, ctx.options, 'processing instruction target');
  if (ctx.pos < ctx.text.length && !isXmlWhitespaceUnit(ctx.text.charCodeAt(ctx.pos)) && !ctx.text.startsWith('?>', ctx.pos)) {
    fail(ERROR.MALFORMED_XML, 'processing instruction target must be followed by whitespace or its terminator', {
      position: ctx.pos
    });
  }
  if (isXmlWhitespaceUnit(ctx.text.charCodeAt(ctx.pos))) skipWhitespace(ctx);
  const dataStart = ctx.pos;
  const end = ctx.text.indexOf('?>', dataStart);
  if (end === -1) {
    fail(ERROR.MALFORMED_XML, 'unterminated processing instruction', { position });
  }
  const data = ctx.text.slice(dataStart, end);
  const stylesheet = target.toLowerCase() === 'xml-stylesheet';
  const forbidden = stylesheet ? !ctx.options.allowXmlStylesheet : !ctx.options.allowProcessingInstructions;
  if (forbidden) {
    fail(ERROR.PROCESSING_INSTRUCTION_FORBIDDEN, stylesheet
      ? 'xml-stylesheet processing instructions are forbidden'
      : 'processing instructions are forbidden by the XML security policy', {
      position,
      name: target
    });
  }
  if (target.toLowerCase().startsWith('xml') && !stylesheet) {
    fail(ERROR.MALFORMED_XML, 'processing instruction targets beginning with xml are reserved', { position: targetPosition });
  }
  ctx.stats.processingInstructions += 1;
  ctx.pos = end + 2;
  const node = newNode('processing-instruction');
  node.target = target;
  node.data = data;
  return node;
}

function parseVersionOrValue(ctx, label, position) {
  if (!ctx.text.startsWith(label, ctx.pos)) {
    fail(ERROR.MALFORMED_XML, 'expected ' + label + ' in XML declaration', { position: ctx.pos });
  }
  ctx.pos += label.length;
  skipWhitespace(ctx);
  expectCharacter(ctx, '=', 'expected equals sign in XML declaration');
  skipWhitespace(ctx);
  const quote = ctx.text[ctx.pos];
  if (quote !== '"' && quote !== "'") {
    fail(ERROR.MALFORMED_XML, 'XML declaration values must be quoted', { position: ctx.pos });
  }
  ctx.pos += 1;
  const end = ctx.text.indexOf(quote, ctx.pos);
  if (end === -1) {
    fail(ERROR.MALFORMED_XML, 'unterminated XML declaration value', { position });
  }
  const value = ctx.text.slice(ctx.pos, end);
  ctx.pos = end + 1;
  return value;
}

function parseXmlDeclaration(ctx) {
  const position = ctx.pos;
  ctx.pos += 5;
  if (!skipWhitespace(ctx)) {
    fail(ERROR.MALFORMED_XML, 'XML declaration must have whitespace before version', { position });
  }
  const version = parseVersionOrValue(ctx, 'version', position);
  if (version !== '1.0') {
    fail(ERROR.MALFORMED_XML, 'only XML version 1.0 is accepted', { position, actual: version });
  }
  let encoding = null;
  let standalone = null;
  const whitespace = skipWhitespace(ctx);
  if (!ctx.text.startsWith('?>', ctx.pos)) {
    if (!whitespace) {
      fail(ERROR.MALFORMED_XML, 'XML declaration fields must be separated by whitespace', { position: ctx.pos });
    }
    if (ctx.text.startsWith('encoding', ctx.pos)) {
      encoding = parseVersionOrValue(ctx, 'encoding', position);
      if (!/^[A-Za-z][A-Za-z0-9._-]*$/.test(encoding)) {
        fail(ERROR.MALFORMED_XML, 'XML declaration encoding name is malformed', { position, actual: encoding });
      }
      const standaloneWhitespace = skipWhitespace(ctx);
      if (!ctx.text.startsWith('?>', ctx.pos)) {
        if (!standaloneWhitespace) {
          fail(ERROR.MALFORMED_XML, 'XML declaration fields must be separated by whitespace', { position: ctx.pos });
        }
        standalone = parseVersionOrValue(ctx, 'standalone', position);
      }
    } else {
      standalone = parseVersionOrValue(ctx, 'standalone', position);
    }
  }
  if (standalone !== null) {
    if (standalone !== 'yes' && standalone !== 'no') {
      fail(ERROR.MALFORMED_XML, 'standalone must be yes or no', { position, actual: standalone });
    }
    standalone = standalone === 'yes';
  }
  if (encoding !== null && encoding.toLowerCase() !== 'utf-8') {
    fail(ERROR.ENCODING_MISMATCH, 'the SAML XML firewall accepts UTF-8 input only; declared encoding does not match', {
      position,
      actual: encoding
    });
  }
  skipWhitespace(ctx);
  if (!ctx.text.startsWith('?>', ctx.pos)) {
    fail(ERROR.MALFORMED_XML, 'XML declaration is malformed or has trailing content', { position: ctx.pos });
  }
  ctx.pos += 2;
  const declaration = Object.create(null);
  declaration.version = '1.0';
  declaration.encoding = encoding === null ? null : 'UTF-8';
  declaration.standalone = standalone;
  return declaration;
}

function parseDoctype(ctx) {
  const position = ctx.pos;
  if (!ctx.text.startsWith('<!DOCTYPE', position)) {
    fail(ERROR.DOCTYPE_FORBIDDEN, 'DOCTYPE-like markup is forbidden or malformed', { position });
  }
  if (ctx.doctypeSeen || ctx.rootSeen) {
    fail(ERROR.MALFORMED_XML, 'DOCTYPE is only allowed once before the root element', { position });
  }
  ctx.pos += 9;
  if (!skipWhitespace(ctx)) {
    fail(ERROR.MALFORMED_XML, 'DOCTYPE must have whitespace before its name', { position });
  }
  const namePosition = ctx.pos;
  const name = readName(ctx);
  if (name === null) {
    fail(ERROR.MALFORMED_XML, 'DOCTYPE name is missing', { position: namePosition });
  }
  validateQNameOrFail(name, namePosition, ctx.options, 'DOCTYPE');
  skipWhitespace(ctx);
  if (ctx.text.startsWith('[', ctx.pos)) {
    fail(ERROR.DOCTYPE_FORBIDDEN, 'DTD internal subsets are forbidden', { position: ctx.pos });
  }
  if (/^(?:SYSTEM|PUBLIC)\b/i.test(ctx.text.slice(ctx.pos, ctx.pos + 16))) {
    fail(ERROR.EXTERNAL_ID_FORBIDDEN, 'SYSTEM or PUBLIC external identifiers are forbidden', { position: ctx.pos });
  }
  expectCharacter(ctx, '>', 'DOCTYPE declaration is malformed');
  ctx.doctypeSeen = true;
}

function appendElement(ctx, documentNode, element) {
  if (ctx.openElements.length === 0) {
    documentNode.root = element;
    documentNode.children.push(element);
  } else {
    ctx.openElements[ctx.openElements.length - 1].element.children.push(element);
  }
}

function appendContentNode(ctx, node) {
  ctx.openElements[ctx.openElements.length - 1].element.children.push(node);
}

function parseTextNode(ctx) {
  const position = ctx.pos;
  let end = ctx.text.indexOf('<', position);
  if (end === -1) end = ctx.text.length;
  const cdataTerminator = ctx.text.indexOf(']]>', position);
  if (cdataTerminator !== -1 && cdataTerminator < end) {
    fail(ERROR.MALFORMED_XML, 'CDATA terminator sequence is forbidden in ordinary text', {
      position: cdataTerminator
    });
  }
  const value = decodeTextRange(ctx, position, end, false);
  ctx.stats.textCharacters += value.length;
  ctx.pos = end;
  const node = newNode('text');
  node.value = value;
  return node;
}

function deepFreeze(value) {
  const seen = new Set();
  const stack = [value];
  while (stack.length > 0) {
    const current = stack.pop();
    if (current === null || typeof current !== 'object' || seen.has(current)) continue;
    seen.add(current);
    Object.freeze(current);
    for (const key of Object.keys(current)) {
      stack.push(current[key]);
    }
    if (Array.isArray(current)) {
      for (const item of current) stack.push(item);
    }
  }
  return value;
}

function parseXmlText(text, options, preScanned, stats) {
  validateXmlCharacters(text);
  if (!preScanned) scanAndThrow(text, options);
  const ctx = createContext(text, options, stats ? stats.bytes : utf8ByteLength(text), stats);
  ctx.openElements = [];
  ctx.rootSeen = false;
  const documentNode = newNode('document');
  documentNode.xmlDeclaration = null;
  documentNode.root = null;
  documentNode.prolog = [];
  documentNode.epilog = [];
  documentNode.children = [];

  if (ctx.text.startsWith('<?xml', 0) && isXmlWhitespaceUnit(ctx.text.charCodeAt(5))) {
    documentNode.xmlDeclaration = parseXmlDeclaration(ctx);
  }

  while (ctx.pos < ctx.text.length) {
    if (ctx.openElements.length === 0) {
      if (isXmlWhitespaceUnit(ctx.text.charCodeAt(ctx.pos))) {
        ctx.pos += 1;
        continue;
      }
      if (ctx.text.startsWith('<!--', ctx.pos)) {
        const comment = parseComment(ctx);
        addDocumentNode(ctx, documentNode, comment, ctx.rootSeen);
        continue;
      }
      if (ctx.text.startsWith('<?', ctx.pos)) {
        const pi = parseProcessingInstruction(ctx);
        addDocumentNode(ctx, documentNode, pi, ctx.rootSeen);
        continue;
      }
      if (ctx.text.startsWith('<!', ctx.pos)) {
        if (!ctx.rootSeen && !ctx.doctypeSeen && ctx.text.startsWith('<!DOCTYPE', ctx.pos) && ctx.options.allowDoctype) {
          parseDoctype(ctx);
          continue;
        }
        if (/^<!doctype/i.test(ctx.text.slice(ctx.pos, ctx.pos + 9))) {
          fail(ERROR.DOCTYPE_FORBIDDEN, 'DOCTYPE declarations are forbidden by the XML security policy', { position: ctx.pos });
        }
        fail(ERROR.MALFORMED_XML, 'markup declaration is not allowed here', { position: ctx.pos });
      }
      if (ctx.text[ctx.pos] !== '<') {
        fail(ERROR.MALFORMED_XML, 'character data is not allowed outside the root element', { position: ctx.pos });
      }
      if (ctx.rootSeen) {
        fail(ERROR.MALFORMED_XML, 'XML document must contain exactly one root element', { position: ctx.pos });
      }
      if (ctx.text.startsWith('</', ctx.pos)) {
        fail(ERROR.MALFORMED_XML, 'end tag has no matching start tag', { position: ctx.pos });
      }
      const opened = parseStartTag(ctx);
      ctx.rootSeen = true;
      appendElement(ctx, documentNode, opened.element);
      if (!opened.selfClosing) {
        ctx.openElements.push({ name: opened.name, element: opened.element, undo: opened.undo, depth: opened.depth });
      } else {
        undoNamespaceBindings(ctx, opened.undo);
      }
      continue;
    }

    if (ctx.text.startsWith('</', ctx.pos)) {
      parseEndTag(ctx);
      continue;
    }
    if (ctx.text.startsWith('<!--', ctx.pos)) {
      appendContentNode(ctx, parseComment(ctx));
      continue;
    }
    if (ctx.text.startsWith('<![CDATA[', ctx.pos)) {
      appendContentNode(ctx, parseCdata(ctx));
      continue;
    }
    if (ctx.text.startsWith('<?', ctx.pos)) {
      appendContentNode(ctx, parseProcessingInstruction(ctx));
      continue;
    }
    if (ctx.text.startsWith('<!', ctx.pos)) {
      if (/^<!doctype/i.test(ctx.text.slice(ctx.pos, ctx.pos + 9))) {
        fail(ERROR.DOCTYPE_FORBIDDEN, 'DOCTYPE declarations are forbidden inside the root element', { position: ctx.pos });
      }
      fail(ERROR.MALFORMED_XML, 'markup declaration is not allowed inside element content', { position: ctx.pos });
    }
    if (ctx.text[ctx.pos] === '<') {
      const opened = parseStartTag(ctx);
      appendElement(ctx, documentNode, opened.element);
      if (!opened.selfClosing) {
        ctx.openElements.push({ name: opened.name, element: opened.element, undo: opened.undo, depth: opened.depth });
      } else {
        undoNamespaceBindings(ctx, opened.undo);
      }
      continue;
    }
    appendContentNode(ctx, parseTextNode(ctx));
  }

  if (ctx.openElements.length > 0) {
    const frame = ctx.openElements[ctx.openElements.length - 1];
    fail(ERROR.MALFORMED_XML, 'document ended before the root element was closed', {
      position: ctx.text.length,
      name: frame.name
    });
  }
  if (!ctx.rootSeen || documentNode.root === null) {
    fail(ERROR.MALFORMED_XML, 'XML document must contain a root element', { position: ctx.text.length });
  }
  return { document: deepFreeze(documentNode), stats: ctx.stats };
}

function normalizeBytesInput(input) {
  if (input instanceof Uint8Array) return input;
  if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (typeof SharedArrayBuffer !== 'undefined' && input instanceof SharedArrayBuffer) return new Uint8Array(input);
  return null;
}

function looksLikeUtf16OrUtf32(view) {
  if (view.byteLength >= 4) {
    if (view[0] === 0xff && view[1] === 0xfe && view[2] === 0x00 && view[3] === 0x00) return true;
    if (view[0] === 0x00 && view[1] === 0x00 && view[2] === 0xfe && view[3] === 0xff) return true;
    if (view[0] === 0xff && view[1] === 0xfe) return true;
    if (view[0] === 0xfe && view[1] === 0xff) return true;
  }
  const sample = Math.min(view.byteLength, 64);
  if (sample < 8) return false;
  let evenZeros = 0;
  let oddZeros = 0;
  let pairs = 0;
  for (let index = 0; index + 1 < sample; index += 2) {
    pairs += 1;
    if (view[index] === 0) evenZeros += 1;
    if (view[index + 1] === 0) oddZeros += 1;
  }
  return evenZeros / pairs > 0.6 || oddZeros / pairs > 0.6;
}

function decodeXmlBytes(input, options) {
  if (typeof input === 'string') {
    fail(ERROR.INVALID_INPUT, 'parseSafeXmlBytes expects bytes, not a string');
  }
  const view = normalizeBytesInput(input);
  if (view === null) {
    fail(ERROR.INVALID_INPUT, 'expected a Uint8Array, ArrayBuffer, or ArrayBuffer view');
  }
  if (view.byteLength > options.maxBytes) {
    const error = new XmlCageError(ERROR.MAX_BYTES, 'maximum XML byte length exceeded', {
      limit: options.maxBytes,
      actual: view.byteLength
    });
    error.stats = { ...emptyStats(), bytes: view.byteLength };
    throw error;
  }
  if (looksLikeUtf16OrUtf32(view)) {
    const error = new XmlCageError(ERROR.INVALID_UTF8, 'input has a UTF-16 or UTF-32 byte pattern; UTF-8 bytes are required');
    error.stats = { ...emptyStats(), bytes: view.byteLength };
    throw error;
  }
  try {
    return {
      text: new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(view),
      bytes: view.byteLength
    };
  } catch {
    const error = new XmlCageError(ERROR.INVALID_UTF8, 'input is not well-formed UTF-8');
    error.stats = { ...emptyStats(), bytes: view.byteLength };
    throw error;
  }
}

function prepareStringInput(input, options) {
  if (typeof input !== 'string') {
    fail(ERROR.INVALID_INPUT, 'expected an XML string input');
  }
  const bytes = utf8ByteLength(input);
  if (bytes > options.maxBytes) {
    const error = new XmlCageError(ERROR.MAX_BYTES, 'maximum XML byte length exceeded', {
      limit: options.maxBytes,
      actual: bytes
    });
    error.stats = { ...emptyStats(), bytes };
    throw error;
  }
  return { text: normalizeXmlText(input), bytes };
}

function parseStringWithOptions(input, options) {
  const prepared = prepareStringInput(input, options);
  return parseXmlText(prepared.text, options, false, emptyStatsWithBytes(prepared.bytes)).document;
}

function parseBytesWithOptions(input, options) {
  const decoded = decodeXmlBytes(input, options);
  const normalized = normalizeXmlText(decoded.text);
  return parseXmlText(normalized, options, false, emptyStatsWithBytes(decoded.bytes)).document;
}

function emptyStatsWithBytes(bytes) {
  const stats = emptyStats();
  stats.bytes = bytes;
  return stats;
}

function freezeFindings(findings) {
  for (const finding of findings) Object.freeze(finding);
  return Object.freeze(findings);
}

function freezeAuditReport(report) {
  Object.freeze(report.stats);
  report.findings = freezeFindings(report.findings);
  return Object.freeze(report);
}

function errorToFinding(error, text, lineIndexer) {
  const finding = xmlMakeFinding(error.code, error.reason, {
    position: error.position,
    limit: error.limit,
    actual: error.actual,
    depth: error.depth,
    xmlName: error.xmlName,
    attribute: error.attribute,
    key: error.key,
    expected: error.expected
  });
  if (typeof error.position === 'number') addPositionDetails(finding, lineIndexer);
  return finding;
}

function addErrorFinding(findings, error, text, options, lineIndexer) {
  if (findings.length >= options.maxFindings) return;
  const duplicate = findings.some((finding) => finding.code === error.code && finding.position === error.position);
  if (duplicate) return;
  findings.push(errorToFinding(error, text, lineIndexer));
}

function fallbackStatsForInput(input) {
  const stats = emptyStats();
  if (typeof input === 'string') stats.bytes = utf8ByteLength(input);
  else {
    const view = normalizeBytesInput(input);
    if (view !== null) stats.bytes = view.byteLength;
  }
  return stats;
}

function isByteInput(input) {
  return normalizeBytesInput(input) !== null;
}

function auditXml(input, options) {
  const normalized = normalizeOptions(options);
  const findings = [];
  let stats = fallbackStatsForInput(input);
  let prepared = null;
  let lineIndexer = null;

  if (typeof input === 'string') {
    try {
      prepared = prepareStringInput(input, normalized);
    } catch (error) {
      if (!(error instanceof XmlCageError)) throw error;
      addErrorFinding(findings, error, '', normalized);
      stats = error.stats || stats;
    }
  } else if (isByteInput(input)) {
    try {
      const decoded = decodeXmlBytes(input, normalized);
      prepared = { text: normalizeXmlText(decoded.text), bytes: decoded.bytes };
    } catch (error) {
      if (!(error instanceof XmlCageError)) throw error;
      addErrorFinding(findings, error, '', normalized);
      stats = error.stats || stats;
    }
  } else {
    const error = new XmlCageError(ERROR.INVALID_INPUT, 'expected an XML string, Uint8Array, ArrayBuffer, or ArrayBuffer view');
    addErrorFinding(findings, error, '', normalized);
  }

  if (prepared !== null) {
    lineIndexer = createLineIndexer(prepared.text);
    stats = emptyStatsWithBytes(prepared.bytes);
    for (const finding of scanRawThreats(prepared.text, normalized, lineIndexer)) {
      if (findings.length < normalized.maxFindings) findings.push(finding);
    }
    try {
      const result = parseXmlText(prepared.text, normalized, true, stats);
      stats = result.stats;
    } catch (error) {
      if (!(error instanceof XmlCageError)) throw error;
      addErrorFinding(findings, error, prepared.text, normalized, lineIndexer);
      stats = error.stats || stats;
    }
  }

  return freezeAuditReport({
    safe: findings.length === 0,
    findings,
    stats: copyStats(stats)
  });
}

function assertSafeXml(input, options) {
  const report = auditXml(input, options);
  if (report.safe) return report;
  const first = report.findings[0];
  const details = {};
  for (const key of Object.keys(first)) {
    if (key !== 'code' && key !== 'message') details[key] = first[key];
  }
  const error = new XmlCageError(first.code, first.message, details);
  error.findings = report.findings;
  error.stats = report.stats;
  throw error;
}

function parseSafeXml(input, options) {
  const normalized = normalizeOptions(options);
  return parseStringWithOptions(input, normalized);
}

function parseSafeXmlBytes(input, options) {
  const normalized = normalizeOptions(options);
  return parseBytesWithOptions(input, normalized);
}

export const SAMLCAGE_VERSION = '1.0.0';

export const SAMLCAGE_ERROR_CODES = Object.freeze({
  INVALID_INPUT: 'SAMLCAGE_INVALID_INPUT',
  INVALID_OPTIONS: 'SAMLCAGE_INVALID_OPTIONS',
  INPUT_TOO_LARGE: 'SAMLCAGE_INPUT_TOO_LARGE',
  INVALID_BASE64: 'SAMLCAGE_INVALID_BASE64',
  INVALID_DEFLATE: 'SAMLCAGE_INVALID_DEFLATE',
  DECOMPRESSED_TOO_LARGE: 'SAMLCAGE_DECOMPRESSED_TOO_LARGE',
  COMPRESSION_RATIO_EXCEEDED: 'SAMLCAGE_COMPRESSION_RATIO_EXCEEDED',
  XML_MALFORMED: 'SAMLCAGE_XML_MALFORMED',
  XML_DOCTYPE_FORBIDDEN: 'SAMLCAGE_XML_DOCTYPE_FORBIDDEN',
  XML_ENTITY_FORBIDDEN: 'SAMLCAGE_XML_ENTITY_FORBIDDEN',
  XML_EXTERNAL_ID_FORBIDDEN: 'SAMLCAGE_XML_EXTERNAL_ID_FORBIDDEN',
  XML_NOTATION_FORBIDDEN: 'SAMLCAGE_XML_NOTATION_FORBIDDEN',
  XML_ATTLIST_FORBIDDEN: 'SAMLCAGE_XML_ATTLIST_FORBIDDEN',
  XML_ELEMENT_DECLARATION_FORBIDDEN: 'SAMLCAGE_XML_ELEMENT_DECLARATION_FORBIDDEN',
  XML_UNKNOWN_ENTITY: 'SAMLCAGE_XML_UNKNOWN_ENTITY',
  XML_ILLEGAL_CHARACTER: 'SAMLCAGE_XML_ILLEGAL_CHARACTER',
  XML_XINCLUDE_FORBIDDEN: 'SAMLCAGE_XML_XINCLUDE_FORBIDDEN',
  XML_PROCESSING_INSTRUCTION_FORBIDDEN: 'SAMLCAGE_XML_PROCESSING_INSTRUCTION_FORBIDDEN',
  XML_EXTERNAL_SCHEMA_FORBIDDEN: 'SAMLCAGE_XML_EXTERNAL_SCHEMA_FORBIDDEN',
  XML_DUPLICATE_ATTRIBUTE: 'SAMLCAGE_XML_DUPLICATE_ATTRIBUTE',
  XML_PROTOTYPE_KEY: 'SAMLCAGE_XML_PROTOTYPE_KEY',
  XML_RESOURCE_LIMIT: 'SAMLCAGE_XML_RESOURCE_LIMIT',
  XML_ENCODING_MISMATCH: 'SAMLCAGE_XML_ENCODING_MISMATCH',
  XML_UNSAFE_CHARACTER: 'SAMLCAGE_XML_UNSAFE_CHARACTER',
  RESPONSE_ROOT_INVALID: 'SAMLCAGE_RESPONSE_ROOT_INVALID',
  RESPONSE_NAMESPACE_INVALID: 'SAMLCAGE_RESPONSE_NAMESPACE_INVALID',
  ASSERTION_NAMESPACE_INVALID: 'SAMLCAGE_ASSERTION_NAMESPACE_INVALID',
  SIGNATURE_NAMESPACE_INVALID: 'SAMLCAGE_SIGNATURE_NAMESPACE_INVALID',
  ASSERTION_MISSING: 'SAMLCAGE_ASSERTION_MISSING',
  MULTIPLE_ASSERTIONS: 'SAMLCAGE_MULTIPLE_ASSERTIONS',
  ASSERTION_WRAPPER_LOCATION: 'SAMLCAGE_ASSERTION_WRAPPER_LOCATION',
  ASSERTION_UNTRUSTED_CONTAINER: 'SAMLCAGE_ASSERTION_UNTRUSTED_CONTAINER',
  ASSERTION_UNSIGNED: 'SAMLCAGE_ASSERTION_UNSIGNED',
  SIGNATURE_MISSING: 'SAMLCAGE_SIGNATURE_MISSING',
  MULTIPLE_SIGNATURES: 'SAMLCAGE_MULTIPLE_SIGNATURES',
  SIGNATURE_LOCATION_INVALID: 'SAMLCAGE_SIGNATURE_LOCATION_INVALID',
  SIGNED_INFO_INVALID: 'SAMLCAGE_SIGNED_INFO_INVALID',
  SIGNATURE_REFERENCE_MISSING: 'SAMLCAGE_SIGNATURE_REFERENCE_MISSING',
  SIGNATURE_REFERENCE_MULTIPLE: 'SAMLCAGE_SIGNATURE_REFERENCE_MULTIPLE',
  SIGNATURE_REFERENCE_URI_INVALID: 'SAMLCAGE_SIGNATURE_REFERENCE_URI_INVALID',
  SIGNATURE_REFERENCE_EXTERNAL: 'SAMLCAGE_SIGNATURE_REFERENCE_EXTERNAL',
  SIGNATURE_REFERENCE_TARGET_MISSING: 'SAMLCAGE_SIGNATURE_REFERENCE_TARGET_MISSING',
  SIGNATURE_REFERENCE_TARGET_MISMATCH: 'SAMLCAGE_SIGNATURE_REFERENCE_TARGET_MISMATCH',
  SIGNATURE_REFERENCE_AMBIGUOUS: 'SAMLCAGE_SIGNATURE_REFERENCE_AMBIGUOUS',
  SIGNATURE_VALUE_MISSING: 'SAMLCAGE_SIGNATURE_VALUE_MISSING',
  SIGNATURE_VALUE_INVALID: 'SAMLCAGE_SIGNATURE_VALUE_INVALID',
  DIGEST_VALUE_MISSING: 'SAMLCAGE_DIGEST_VALUE_MISSING',
  DIGEST_VALUE_INVALID: 'SAMLCAGE_DIGEST_VALUE_INVALID',
  DUPLICATE_ID: 'SAMLCAGE_DUPLICATE_ID',
  DUPLICATE_ID_CASE_INSENSITIVE: 'SAMLCAGE_DUPLICATE_ID_CASE_INSENSITIVE',
  EMPTY_ID: 'SAMLCAGE_EMPTY_ID',
  ID_INVALID: 'SAMLCAGE_ID_INVALID',
  ID_ATTRIBUTE_AMBIGUOUS: 'SAMLCAGE_ID_ATTRIBUTE_AMBIGUOUS',
  TRANSFORM_MISSING_ENVELOPED: 'SAMLCAGE_TRANSFORM_MISSING_ENVELOPED',
  TRANSFORM_DANGEROUS: 'SAMLCAGE_TRANSFORM_DANGEROUS',
  TRANSFORM_UNSUPPORTED: 'SAMLCAGE_TRANSFORM_UNSUPPORTED',
  CANONICALIZATION_UNSUPPORTED: 'SAMLCAGE_CANONICALIZATION_UNSUPPORTED',
  SIGNATURE_ALGORITHM_WEAK: 'SAMLCAGE_SIGNATURE_ALGORITHM_WEAK',
  DIGEST_ALGORITHM_WEAK: 'SAMLCAGE_DIGEST_ALGORITHM_WEAK',
  SIGNATURE_ALGORITHM_UNSUPPORTED: 'SAMLCAGE_SIGNATURE_ALGORITHM_UNSUPPORTED',
  DIGEST_ALGORITHM_UNSUPPORTED: 'SAMLCAGE_DIGEST_ALGORITHM_UNSUPPORTED',
  RETRIEVAL_METHOD_SSRF: 'SAMLCAGE_RETRIEVAL_METHOD_SSRF',
  RETRIEVAL_METHOD_FORBIDDEN: 'SAMLCAGE_RETRIEVAL_METHOD_FORBIDDEN',
  PROTOTYPE_KEY: 'SAMLCAGE_PROTOTYPE_KEY',
  NAMEID_COMMENT_TRUNCATION: 'SAMLCAGE_NAMEID_COMMENT_TRUNCATION',
  IDENTITY_COMMENT: 'SAMLCAGE_IDENTITY_COMMENT',
  IDENTITY_CDATA: 'SAMLCAGE_IDENTITY_CDATA',
  MULTIPLE_NAMEID: 'SAMLCAGE_MULTIPLE_NAMEID',
  NAMEID_MISSING: 'SAMLCAGE_NAMEID_MISSING',
  MULTIPLE_ISSUER: 'SAMLCAGE_MULTIPLE_ISSUER',
  ISSUER_MISSING: 'SAMLCAGE_ISSUER_MISSING',
  ISSUER_MISMATCH: 'SAMLCAGE_ISSUER_MISMATCH',
  IDENTITY_WHITESPACE: 'SAMLCAGE_IDENTITY_WHITESPACE',
  IDENTITY_UNSAFE_CHARACTERS: 'SAMLCAGE_IDENTITY_UNSAFE_CHARACTERS',
  IDENTITY_ELEMENT_UNTRUSTED_LOCATION: 'SAMLCAGE_IDENTITY_ELEMENT_UNTRUSTED_LOCATION',
  IDENTITY_NESTED_ELEMENT: 'SAMLCAGE_IDENTITY_NESTED_ELEMENT',
  SAML_ELEMENT_LOCATION_INVALID: 'SAMLCAGE_SAML_ELEMENT_LOCATION_INVALID',
  SUBJECT_MULTIPLE: 'SAMLCAGE_SUBJECT_MULTIPLE',
  AUDIENCE_RESTRICTION_MULTIPLE: 'SAMLCAGE_AUDIENCE_RESTRICTION_MULTIPLE',
  STATUS_MISSING: 'SAMLCAGE_STATUS_MISSING',
  STATUS_NOT_SUCCESS: 'SAMLCAGE_STATUS_NOT_SUCCESS',
  DESTINATION_MISSING: 'SAMLCAGE_DESTINATION_MISSING',
  DESTINATION_MISMATCH: 'SAMLCAGE_DESTINATION_MISMATCH',
  DESTINATION_UNSAFE: 'SAMLCAGE_DESTINATION_UNSAFE',
  AUDIENCE_MISSING: 'SAMLCAGE_AUDIENCE_MISSING',
  AUDIENCE_MISMATCH: 'SAMLCAGE_AUDIENCE_MISMATCH',
  RECIPIENT_MISSING: 'SAMLCAGE_RECIPIENT_MISSING',
  RECIPIENT_MISMATCH: 'SAMLCAGE_RECIPIENT_MISMATCH',
  RECIPIENT_UNSAFE: 'SAMLCAGE_RECIPIENT_UNSAFE',
  INRESPONSETO_MISSING: 'SAMLCAGE_INRESPONSETO_MISSING',
  INRESPONSETO_MISMATCH: 'SAMLCAGE_INRESPONSETO_MISMATCH',
  INRESPONSETO_UNEXPECTED: 'SAMLCAGE_INRESPONSETO_UNEXPECTED',
  CONDITIONS_MISSING: 'SAMLCAGE_CONDITIONS_MISSING',
  CONDITIONS_MULTIPLE: 'SAMLCAGE_CONDITIONS_MULTIPLE',
  TIME_INVALID: 'SAMLCAGE_TIME_INVALID',
  NOTONORAFTER_MISSING: 'SAMLCAGE_NOTONORAFTER_MISSING',
  ASSERTION_EXPIRED: 'SAMLCAGE_ASSERTION_EXPIRED',
  ASSERTION_NOT_YET_VALID: 'SAMLCAGE_ASSERTION_NOT_YET_VALID',
  ASSERTION_LIFETIME_EXCEEDED: 'SAMLCAGE_ASSERTION_LIFETIME_EXCEEDED',
  ISSUEINSTANT_MISSING: 'SAMLCAGE_ISSUEINSTANT_MISSING',
  ISSUEINSTANT_INVALID: 'SAMLCAGE_ISSUEINSTANT_INVALID',
  ISSUEINSTANT_FUTURE: 'SAMLCAGE_ISSUEINSTANT_FUTURE',
  SUBJECT_MISSING: 'SAMLCAGE_SUBJECT_MISSING',
  SUBJECTCONFIRMATION_MISSING: 'SAMLCAGE_SUBJECTCONFIRMATION_MISSING',
  SUBJECTCONFIRMATION_MULTIPLE: 'SAMLCAGE_SUBJECTCONFIRMATION_MULTIPLE',
  SUBJECTCONFIRMATIONDATA_MISSING: 'SAMLCAGE_SUBJECTCONFIRMATIONDATA_MISSING',
  SUBJECTCONFIRMATIONDATA_MULTIPLE: 'SAMLCAGE_SUBJECTCONFIRMATIONDATA_MULTIPLE',
  SUBJECTCONFIRMATION_EXPIRED: 'SAMLCAGE_SUBJECTCONFIRMATION_EXPIRED',
  SUBJECTCONFIRMATION_NOT_YET_VALID: 'SAMLCAGE_SUBJECTCONFIRMATION_NOT_YET_VALID',
  SUBJECTCONFIRMATION_METHOD_UNSUPPORTED: 'SAMLCAGE_SUBJECTCONFIRMATION_METHOD_UNSUPPORTED',
  REPLAY_DETECTED: 'SAMLCAGE_REPLAY_DETECTED',
  REPLAY_CACHE_FULL: 'SAMLCAGE_REPLAY_CACHE_FULL',
  REPLAY_GUARD_INVALID: 'SAMLCAGE_REPLAY_GUARD_INVALID',
  RELAYSTATE_TOO_LONG: 'SAMLCAGE_RELAYSTATE_TOO_LONG',
  RELAYSTATE_CONTROL: 'SAMLCAGE_RELAYSTATE_CONTROL',
  RELAYSTATE_OPEN_REDIRECT: 'SAMLCAGE_RELAYSTATE_OPEN_REDIRECT',
  RELAYSTATE_INVALID_SCHEME: 'SAMLCAGE_RELAYSTATE_INVALID_SCHEME',
  RELAYSTATE_PROTOCOL_RELATIVE: 'SAMLCAGE_RELAYSTATE_PROTOCOL_RELATIVE',
  RELAYSTATE_BACKSLASH: 'SAMLCAGE_RELAYSTATE_BACKSLASH',
  RELAYSTATE_ABSOLUTE_FORBIDDEN: 'SAMLCAGE_RELAYSTATE_ABSOLUTE_FORBIDDEN',
  RELAYSTATE_HOST_NOT_ALLOWED: 'SAMLCAGE_RELAYSTATE_HOST_NOT_ALLOWED',
  RELAYSTATE_CREDENTIALS: 'SAMLCAGE_RELAYSTATE_CREDENTIALS',
  RELAYSTATE_FRAGMENT: 'SAMLCAGE_RELAYSTATE_FRAGMENT',
  RELAYSTATE_INVALID: 'SAMLCAGE_RELAYSTATE_INVALID'
});

export const CODE = SAMLCAGE_ERROR_CODES;

export const SAMLCAGE_SEVERITY = Object.freeze({
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
  INFO: 'info'
});

const SEVERITY = SAMLCAGE_SEVERITY;
const SAML_PROTOCOL_NS = 'urn:oasis:names:tc:SAML:2.0:protocol';
const SAML_ASSERTION_NS = 'urn:oasis:names:tc:SAML:2.0:assertion';
const XMLDSIG_NS = 'http://www.w3.org/2000/09/xmldsig#';
const BEARER_METHOD = 'urn:oasis:names:tc:SAML:2.0:cm:bearer';
const STATUS_SUCCESS = 'urn:oasis:names:tc:SAML:2.0:status:Success';
const ENVELOPED_TRANSFORM = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';
const DEFAULT_ALLOWED_TRANSFORMS = Object.freeze([
  ENVELOPED_TRANSFORM,
  'http://www.w3.org/2001/10/xml-exc-c14n#',
  'http://www.w3.org/2001/10/xml-exc-c14n#WithComments',
  'http://www.w3.org/TR/2001/REC-xml-c14n-20010315',
  'http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments'
]);
const DEFAULT_ALLOWED_CANONICALIZATION = Object.freeze([
  'http://www.w3.org/2001/10/xml-exc-c14n#',
  'http://www.w3.org/2001/10/xml-exc-c14n#WithComments',
  'http://www.w3.org/TR/2001/REC-xml-c14n-20010315',
  'http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments'
]);
const DEFAULT_ALLOWED_SIGNATURE_METHODS = Object.freeze([
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384',
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512',
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256',
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384',
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512',
  'http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1',
  'http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1',
  'http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1'
]);
const DEFAULT_ALLOWED_DIGEST_METHODS = Object.freeze([
  'http://www.w3.org/2001/04/xmlenc#sha256',
  'http://www.w3.org/2001/04/xmlenc#sha384',
  'http://www.w3.org/2001/04/xmlenc#sha512'
]);
const SAML_PROTOCOL_SECURITY_ELEMENTS = new Set(['Response', 'Status', 'StatusCode', 'StatusDetail', 'StatusMessage', 'Extensions']);
const SAML_ASSERTION_SECURITY_ELEMENTS = new Set([
  'Assertion', 'Issuer', 'Subject', 'NameID', 'SubjectConfirmation', 'SubjectConfirmationData',
  'Conditions', 'AudienceRestriction', 'Audience', 'Advice', 'AttributeStatement', 'Attribute',
  'AttributeValue', 'AuthnStatement', 'AuthnContext', 'AuthnContextClassRef', 'EncryptedAssertion',
  'EncryptedID', 'BaseID'
]);
const XMLDSIG_SECURITY_ELEMENTS = new Set([
  'Signature', 'SignedInfo', 'CanonicalizationMethod', 'SignatureMethod', 'Reference', 'Transforms',
  'Transform', 'DigestMethod', 'DigestValue', 'SignatureValue', 'KeyInfo', 'RetrievalMethod',
  'Object', 'X509Data', 'X509Certificate', 'KeyValue'
]);
const OBJECT_INJECTION_KEYS = new Set(['__proto__', 'constructor', 'prototype', 'toString', 'valueOf']);
const HASH_RANK = Object.freeze({ md5: 0, sha1: 1, sha224: 2, sha256: 3, sha384: 4, sha512: 5 });
const XML_UNSAFE_PATTERN = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00AD\u200B-\u200F\u2028\u2029\u202A-\u202E\u2066-\u2069\uFEFF]/u;
const XML_UNSAFE_PATTERN_GLOBAL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00AD\u200B-\u200F\u2028\u2029\u202A-\u202E\u2066-\u2069\uFEFF]/gu;

function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function neutralizeString(value, maximum = 160) {
  let text = String(value).replace(XML_UNSAFE_PATTERN_GLOBAL, '\uFFFD');
  if (text.length > maximum) return text.slice(0, maximum) + '...';
  return text;
}

function sanitizeDetail(value, depth = 0) {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return neutralizeString(value);
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (typeof value === 'bigint') return value.toString(10);
  if (depth >= 4) return '[truncated]';
  if (Array.isArray(value)) return Object.freeze(value.slice(0, 16).map((item) => sanitizeDetail(item, depth + 1)));
  if (typeof value === 'object') {
    const output = Object.create(null);
    let count = 0;
    for (const key of Object.keys(value)) {
      if (count >= 24) break;
      count += 1;
      if (/password|secret|private|credential|signaturevalue|x509certificate|keyvalue|token/i.test(key)) {
        output[neutralizeString(key, 80)] = '[redacted]';
      } else {
        output[neutralizeString(key, 80)] = sanitizeDetail(value[key], depth + 1);
      }
    }
    return Object.freeze(output);
  }
  return '[unsupported]';
}

export class SamlCageError extends Error {
  constructor(code, message, details) {
    super(code + ': ' + neutralizeString(message, 240));
    this.name = 'SamlCageError';
    this.code = code;
    this.detail = undefined;
    this.path = undefined;
    if (details && typeof details === 'object') {
      if (details.detail !== undefined) this.detail = sanitizeDetail(details.detail);
      if (typeof details.path === 'string') this.path = neutralizeString(details.path, 240);
    }
  }

  toJSON() {
    const output = {
      name: this.name,
      code: this.code,
      message: neutralizeString(this.message, 240)
    };
    if (this.detail !== undefined) output.detail = this.detail;
    if (this.path !== undefined) output.path = this.path;
    return output;
  }
}

function invalidOptions(message, key) {
  throw new SamlCageError(CODE.INVALID_OPTIONS, message, { detail: key === undefined ? undefined : { key } });
}

const POLICY_DEFAULTS = {
  preset: 'strict',
  inputEncoding: 'auto',
  maxInputBytes: 262144,
  maxXmlBytes: 262144,
  maxCompressionRatio: 25,
  maxDepth: 32,
  maxElements: 2048,
  maxAttributes: 4096,
  maxAttributesPerElement: 32,
  maxTextLength: 16384,
  maxAttributeValueLength: 16384,
  maxNameLength: 256,
  maxComments: 64,
  maxEntityReferences: 1024,
  maxFindings: 256,
  allowMultipleAssertions: false,
  allowIdpInitiated: false,
  requireSignature: true,
  requireStatusSuccess: true,
  requireBearerConfirmation: true,
  requireConditions: true,
  requireIssueInstant: true,
  requireDestination: true,
  requireAudience: true,
  requireRecipient: true,
  requireInResponseTo: true,
  clockSkewSeconds: 60,
  maxAssertionLifetimeSeconds: 300,
  maxSignatures: 2,
  allowRetrievalMethod: false,
  minimumSignatureHash: 'sha256',
  minimumDigestHash: 'sha256',
  expectedIssuer: null,
  expectedAudience: null,
  expectedDestination: null,
  expectedRecipient: null,
  expectedInResponseTo: null,
  now: null,
  replayGuard: null,
  reportOnly: false,
  allowedTransforms: DEFAULT_ALLOWED_TRANSFORMS,
  allowedCanonicalizationMethods: DEFAULT_ALLOWED_CANONICALIZATION,
  allowedSignatureMethods: DEFAULT_ALLOWED_SIGNATURE_METHODS,
  allowedDigestMethods: DEFAULT_ALLOWED_DIGEST_METHODS
};

const ENTERPRISE_OVERRIDES = {
  preset: 'enterprise',
  maxInputBytes: 524288,
  maxXmlBytes: 524288,
  maxDepth: 40,
  maxElements: 4096,
  maxAttributes: 8192,
  clockSkewSeconds: 120,
  maxAssertionLifetimeSeconds: 600,
  requireDestination: false,
  requireAudience: false,
  requireRecipient: false,
  requireInResponseTo: false,
  maxSignatures: 4
};

const AUDIT_ONLY_OVERRIDES = {
  preset: 'auditOnly',
  reportOnly: true,
  maxFindings: 512
};

function copyPolicyValue(value) {
  if (Array.isArray(value)) return value.slice();
  return value;
}

function makePreset(overrides) {
  const output = Object.create(null);
  for (const key of Object.keys(POLICY_DEFAULTS)) output[key] = copyPolicyValue(POLICY_DEFAULTS[key]);
  for (const key of Object.keys(overrides)) output[key] = copyPolicyValue(overrides[key]);
  if (Array.isArray(output.allowedTransforms)) output.allowedTransforms = Object.freeze(output.allowedTransforms.slice());
  if (Array.isArray(output.allowedCanonicalizationMethods)) output.allowedCanonicalizationMethods = Object.freeze(output.allowedCanonicalizationMethods.slice());
  if (Array.isArray(output.allowedSignatureMethods)) output.allowedSignatureMethods = Object.freeze(output.allowedSignatureMethods.slice());
  if (Array.isArray(output.allowedDigestMethods)) output.allowedDigestMethods = Object.freeze(output.allowedDigestMethods.slice());
  return Object.freeze(output);
}

export const SAML_POLICIES = Object.freeze({
  strict: makePreset({}),
  enterprise: makePreset(ENTERPRISE_OVERRIDES),
  auditOnly: makePreset({ ...ENTERPRISE_OVERRIDES, ...AUDIT_ONLY_OVERRIDES })
});

const POLICY_KEYS = new Set(Object.keys(POLICY_DEFAULTS));
const NORMALIZED_POLICIES = new WeakSet();

function booleanPolicyValue(output, key) {
  if (typeof output[key] !== 'boolean') invalidOptions(key + ' must be a boolean', key);
}

function integerPolicyValue(output, key, minimum, maximum) {
  const value = output[key];
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) invalidOptions(key + ' must be a safe integer in range', key);
}

function optionalStringPolicyValue(output, key, maximum) {
  const value = output[key];
  if (value === null) return;
  if (typeof value !== 'string' || value.length === 0 || value.length > maximum) invalidOptions(key + ' must be a bounded non-empty string or null', key);
  if (XML_UNSAFE_PATTERN.test(value) || hasUnpairedSurrogate(value)) invalidOptions(key + ' contains unsafe characters', key);
}

function stringArrayPolicyValue(output, key) {
  const value = output[key];
  if (value === null) return;
  if (!Array.isArray(value) || value.length > 64 || value.some((item) => typeof item !== 'string' || item.length === 0 || item.length > 512)) {
    invalidOptions(key + ' must be null or a bounded string array', key);
  }
}

function hashPolicyValue(output, key) {
  if (!Object.hasOwn(HASH_RANK, output[key])) invalidOptions(key + ' must name a supported digest hash', key);
}

function isValidHttpsUrlString(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 2048) return false;
  if (!value.startsWith('https://') || value.includes('\\') || /\s/u.test(value) || XML_UNSAFE_PATTERN.test(value) || hasUnpairedSurrogate(value)) return false;
  if (/%(?:0[0-9a-f]|1[0-9a-f]|20|5c|7f)/iu.test(value)) return false;
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    return false;
  }
  return parsed.protocol === 'https:' && parsed.username === '' && parsed.password === '' && parsed.hash === '';
}

export function createSamlPolicy(base, overrides) {
  let baseName = 'strict';
  if (typeof base === 'string') {
    baseName = base;
  } else if (base !== undefined && base !== null) {
    invalidOptions('createSamlPolicy base must be a preset name');
  }
  if (!Object.hasOwn(SAML_POLICIES, baseName)) invalidOptions('unknown SAML policy preset', 'preset');
  if (overrides === undefined || overrides === null) overrides = {};
  if (!isPlainObject(overrides)) invalidOptions('policy overrides must be a plain object');
  const output = Object.create(null);
  const source = SAML_POLICIES[baseName];
  for (const key of Object.keys(POLICY_DEFAULTS)) output[key] = copyPolicyValue(source[key]);
  for (const key of Object.keys(overrides)) {
    if (OBJECT_INJECTION_KEYS.has(key)) invalidOptions('prototype pollution key rejected in policy', key);
    if (key === 'preset') continue;
    if (!POLICY_KEYS.has(key)) invalidOptions('unknown SAML policy option', key);
    if (overrides[key] !== undefined) output[key] = copyPolicyValue(overrides[key]);
  }
  output.preset = baseName;

  for (const key of [
    'allowMultipleAssertions',
    'allowIdpInitiated',
    'requireSignature',
    'requireStatusSuccess',
    'requireBearerConfirmation',
    'requireConditions',
    'requireIssueInstant',
    'requireDestination',
    'requireAudience',
    'requireRecipient',
    'requireInResponseTo',
    'allowRetrievalMethod',
    'reportOnly'
  ]) booleanPolicyValue(output, key);

  integerPolicyValue(output, 'maxInputBytes', 1, 16777216);
  integerPolicyValue(output, 'maxXmlBytes', 1, 16777216);
  integerPolicyValue(output, 'maxCompressionRatio', 1, 1000);
  integerPolicyValue(output, 'maxDepth', 1, 256);
  integerPolicyValue(output, 'maxElements', 1, 100000);
  integerPolicyValue(output, 'maxAttributes', 1, 200000);
  integerPolicyValue(output, 'maxAttributesPerElement', 1, 1024);
  integerPolicyValue(output, 'maxTextLength', 1, 1048576);
  integerPolicyValue(output, 'maxAttributeValueLength', 1, 1048576);
  integerPolicyValue(output, 'maxNameLength', 1, 4096);
  integerPolicyValue(output, 'maxComments', 0, 10000);
  integerPolicyValue(output, 'maxEntityReferences', 0, 100000);
  integerPolicyValue(output, 'maxFindings', 0, 10000);
  integerPolicyValue(output, 'clockSkewSeconds', 0, 3600);
  integerPolicyValue(output, 'maxAssertionLifetimeSeconds', 1, 86400);
  integerPolicyValue(output, 'maxSignatures', 1, 32);

  if (!['auto', 'xml', 'base64', 'deflate-base64'].includes(output.inputEncoding)) invalidOptions('inputEncoding is unsupported', 'inputEncoding');
  hashPolicyValue(output, 'minimumSignatureHash');
  hashPolicyValue(output, 'minimumDigestHash');
  optionalStringPolicyValue(output, 'expectedIssuer', 2048);
  optionalStringPolicyValue(output, 'expectedAudience', 2048);
  optionalStringPolicyValue(output, 'expectedDestination', 2048);
  optionalStringPolicyValue(output, 'expectedRecipient', 2048);
  optionalStringPolicyValue(output, 'expectedInResponseTo', 512);
  if (output.expectedDestination !== null && !isValidHttpsUrlString(output.expectedDestination)) invalidOptions('expectedDestination must be an exact HTTPS URL without credentials or a fragment', 'expectedDestination');
  if (output.expectedRecipient !== null && !isValidHttpsUrlString(output.expectedRecipient)) invalidOptions('expectedRecipient must be an exact HTTPS URL without credentials or a fragment', 'expectedRecipient');
  stringArrayPolicyValue(output, 'allowedTransforms');
  stringArrayPolicyValue(output, 'allowedCanonicalizationMethods');
  stringArrayPolicyValue(output, 'allowedSignatureMethods');
  stringArrayPolicyValue(output, 'allowedDigestMethods');
  if (
    output.replayGuard !== null &&
    (typeof output.replayGuard !== 'object' || typeof output.replayGuard.check !== 'function' || typeof output.replayGuard.checkAndStore !== 'function')
  ) {
    invalidOptions('replayGuard must expose non-mutating check and atomic checkAndStore methods', 'replayGuard');
  }
  const normalizedNow = normalizeNow(output.now);
  output.nowMs = normalizedNow;
  output.now = null;
  if (Array.isArray(output.allowedTransforms)) output.allowedTransforms = Object.freeze(output.allowedTransforms.slice());
  if (Array.isArray(output.allowedCanonicalizationMethods)) output.allowedCanonicalizationMethods = Object.freeze(output.allowedCanonicalizationMethods.slice());
  if (Array.isArray(output.allowedSignatureMethods)) output.allowedSignatureMethods = Object.freeze(output.allowedSignatureMethods.slice());
  if (Array.isArray(output.allowedDigestMethods)) output.allowedDigestMethods = Object.freeze(output.allowedDigestMethods.slice());
  Object.defineProperty(output, 'nowMs', { enumerable: false, writable: false, configurable: false, value: normalizedNow });
  const frozen = Object.freeze(output);
  NORMALIZED_POLICIES.add(frozen);
  return frozen;
}

export function getPolicy(name, overrides) {
  if (typeof name !== 'string') invalidOptions('getPolicy requires a preset name', 'preset');
  return createSamlPolicy(name, overrides);
}

function resolvePolicy(policyLike) {
  if (policyLike === undefined || policyLike === null) return createSamlPolicy('strict');
  if (typeof policyLike === 'string') return createSamlPolicy(policyLike);
  if (NORMALIZED_POLICIES.has(policyLike)) return policyLike;
  if (!isPlainObject(policyLike)) invalidOptions('policy must be a preset name or plain object');
  const preset = typeof policyLike.preset === 'string' ? policyLike.preset : 'strict';
  return createSamlPolicy(preset, policyLike);
}

function hasUnpairedSurrogate(text) {
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code >= 0xD800 && code <= 0xDBFF) {
      const next = text.charCodeAt(index + 1);
      if (!(next >= 0xDC00 && next <= 0xDFFF)) return true;
      index += 1;
    } else if (code >= 0xDC00 && code <= 0xDFFF) {
      return true;
    }
  }
  return false;
}

function firstUnsafeCharacter(text) {
  for (let index = 0; index < text.length; index += 1) {
    const code = text.codePointAt(index);
    if (code <= 0x1F || (code >= 0x7F && code <= 0x9F)) {
      if (code === 0x09 || code === 0x0A || code === 0x0D) {
        continue;
      }
      return { kind: 'control', index, codePoint: code };
    }
    if (
      code === 0x00AD ||
      (code >= 0x200B && code <= 0x200F) ||
      code === 0x2028 ||
      code === 0x2029 ||
      (code >= 0x202A && code <= 0x202E) ||
      (code >= 0x2066 && code <= 0x2069) ||
      code === 0xFEFF
    ) {
      return { kind: 'bidi', index, codePoint: code };
    }
    if (code > 0xFFFF) index += 1;
  }
  return null;
}

function makeUtcYear(year, month, day, hour, minute, second, millisecond) {
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  date.setUTCHours(hour, minute, second, millisecond);
  return date.getTime();
}

function parseXmlDateTime(value) {
  if (typeof value !== 'string' || value.length > 64) return null;
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?(Z|[+-]\d{2}:\d{2})$/.exec(value);
  if (match === null) return null;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) return null;
  const fraction = match[7] === undefined ? 0 : Number('0.' + match[7]) * 1000;
  const millisecond = Math.floor(fraction + 1e-9);
  const utcNoOffset = makeUtcYear(year, month, day, hour, minute, second, millisecond);
  const check = new Date(utcNoOffset);
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month - 1 ||
    check.getUTCDate() !== day ||
    check.getUTCHours() !== hour ||
    check.getUTCMinutes() !== minute ||
    check.getUTCSeconds() !== second
  ) return null;
  let offsetMinutes = 0;
  if (match[8] !== 'Z') {
    const sign = match[8][0] === '+' ? 1 : -1;
    const offsetHour = Number(match[8].slice(1, 3));
    const offsetMinute = Number(match[8].slice(4, 6));
    if (offsetHour > 14 || offsetMinute > 59 || (offsetHour === 14 && offsetMinute !== 0)) return null;
    offsetMinutes = sign * (offsetHour * 60 + offsetMinute);
  }
  return utcNoOffset - offsetMinutes * 60000;
}

function normalizeNow(value) {
  if (value === undefined || value === null) return Date.now();
  if (value instanceof Date) {
    const ms = value.getTime();
    if (!Number.isFinite(ms)) invalidOptions('now Date is invalid', 'now');
    return ms;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || Math.abs(value) > 253402300799999) invalidOptions('now timestamp is out of range', 'now');
    return value;
  }
  if (typeof value === 'string') {
    const parsed = parseXmlDateTime(value);
    if (parsed === null) invalidOptions('now must be a valid XML dateTime', 'now');
    return parsed;
  }
  invalidOptions('now must be a Date, timestamp, XML dateTime string, or null', 'now');
}

function bytesOfString(text) {
  return Buffer.byteLength(text, 'utf8');
}

function fatalUtf8(bytes) {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

function addInputFinding(sink, code, message, detail) {
  sink.add({ code, severity: SEVERITY.CRITICAL, message, path: null, detail });
}

function decodeBase64Strict(text) {
  if (typeof text !== 'string' || text.length === 0) return null;
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(text)) return null;
  if (text.length % 4 !== 0) return null;
  const firstPadding = text.indexOf('=');
  if (firstPadding !== -1 && firstPadding < text.length - 2) return null;
  const decoded = Buffer.from(text, 'base64');
  if (decoded.length === 0 && text.length !== 0) return null;
  if (text !== decoded.toString('base64')) return null;
  return new Uint8Array(decoded.buffer, decoded.byteOffset, decoded.byteLength);
}

function looksLikeXmlString(text) {
  let index = 0;
  if (text.charCodeAt(0) === 0xFEFF) index = 1;
  while (index < text.length) {
    const unit = text.charCodeAt(index);
    if (unit !== 0x20 && unit !== 0x09 && unit !== 0x0A && unit !== 0x0D) break;
    index += 1;
  }
  return text.charCodeAt(index) === 0x3C;
}

function looksLikeXmlBytes(bytes) {
  let index = 0;
  if (bytes.length >= 3 && bytes[0] === 0xEF && bytes[1] === 0xBB && bytes[2] === 0xBF) index = 3;
  while (index < bytes.length && (bytes[index] === 0x20 || bytes[index] === 0x09 || bytes[index] === 0x0A || bytes[index] === 0x0D)) index += 1;
  return bytes[index] === 0x3C;
}

function inflateBounded(compressed, policy, sink) {
  if (compressed.length === 0) {
    addInputFinding(sink, CODE.INVALID_DEFLATE, 'deflate input is empty');
    return null;
  }
  let inflated;
  try {
    inflated = inflateRawSync(Buffer.from(compressed), { maxOutputLength: policy.maxXmlBytes + 1 });
  } catch (error) {
    const message = error && typeof error.message === 'string' ? error.message.toLowerCase() : '';
    if (message.includes('output length') || message.includes('buffer') || message.includes('max')) {
      addInputFinding(sink, CODE.DECOMPRESSED_TOO_LARGE, 'deflate decompression exceeded the output byte cap', { limit: policy.maxXmlBytes });
    } else {
      addInputFinding(sink, CODE.INVALID_DEFLATE, 'deflate input could not be decompressed');
    }
    return null;
  }
  if (inflated.length > policy.maxXmlBytes) {
    addInputFinding(sink, CODE.DECOMPRESSED_TOO_LARGE, 'deflate decompression exceeded the output byte cap', { limit: policy.maxXmlBytes, actual: inflated.length });
    return null;
  }
  const ratio = inflated.length / compressed.length;
  if (ratio > policy.maxCompressionRatio) {
    addInputFinding(sink, CODE.COMPRESSION_RATIO_EXCEEDED, 'deflate compression ratio exceeded the policy cap', {
      limit: policy.maxCompressionRatio,
      actual: Math.round(ratio * 1000) / 1000
    });
    return null;
  }
  return new Uint8Array(inflated.buffer, inflated.byteOffset, inflated.byteLength);
}

function decodeSamlInput(input, policy, sink) {
  const encoding = policy.inputEncoding;
  let xmlBytes = null;
  let transport = 'xml';
  let inputBytes = 0;
  let compressedBytes = 0;

  const useXmlBytes = (bytes) => {
    if (bytes.length > policy.maxXmlBytes) {
      addInputFinding(sink, CODE.INPUT_TOO_LARGE, 'SAML XML input exceeds the byte cap', { limit: policy.maxXmlBytes, actual: bytes.length });
      return null;
    }
    const text = fatalUtf8(bytes);
    if (text === null) {
      addInputFinding(sink, CODE.INVALID_INPUT, 'SAML XML input is not valid UTF-8');
      return null;
    }
    xmlBytes = bytes.length;
    return text;
  };

  const decodeEncodedText = (text, forceKind) => {
    inputBytes = bytesOfString(text);
    if (inputBytes > policy.maxInputBytes) {
      addInputFinding(sink, CODE.INPUT_TOO_LARGE, 'encoded SAML input exceeds the byte cap', { limit: policy.maxInputBytes, actual: inputBytes });
      return null;
    }
    const decoded = decodeBase64Strict(text);
    if (decoded === null) {
      addInputFinding(sink, CODE.INVALID_BASE64, 'SAML input is not canonical base64');
      return null;
    }
    if (forceKind === 'deflate') {
      transport = 'deflate-base64';
      compressedBytes = decoded.length;
      const inflated = inflateBounded(decoded, policy, sink);
      return inflated === null ? null : useXmlBytes(inflated);
    }
    if (forceKind === 'base64') {
      transport = 'base64';
      return useXmlBytes(decoded);
    }
    if (looksLikeXmlBytes(decoded)) {
      transport = 'base64';
      return useXmlBytes(decoded);
    }
    transport = 'deflate-base64';
    compressedBytes = decoded.length;
    const inflated = inflateBounded(decoded, policy, sink);
    return inflated === null ? null : useXmlBytes(inflated);
  };

  if (typeof input === 'string') {
    if (encoding === 'xml' || (encoding === 'auto' && looksLikeXmlString(input))) {
      inputBytes = bytesOfString(input);
      if (inputBytes > policy.maxInputBytes) {
        addInputFinding(sink, CODE.INPUT_TOO_LARGE, 'SAML XML input exceeds the byte cap', { limit: policy.maxInputBytes, actual: inputBytes });
        return { text: null, transport, inputBytes, xmlBytes, compressedBytes };
      }
      if (hasUnpairedSurrogate(input)) {
        addInputFinding(sink, CODE.INVALID_INPUT, 'SAML XML input contains an unpaired UTF-16 surrogate');
        return { text: null, transport, inputBytes, xmlBytes, compressedBytes };
      }
      const bytes = new Uint8Array(Buffer.from(input, 'utf8'));
      return { text: useXmlBytes(bytes), transport, inputBytes, xmlBytes, compressedBytes };
    }
    const text = decodeEncodedText(input, encoding === 'deflate-base64' ? 'deflate' : encoding === 'base64' ? 'base64' : 'auto');
    return { text, transport, inputBytes, xmlBytes, compressedBytes };
  }

  const view = normalizeBytesInput(input);
  if (view === null) {
    addInputFinding(sink, CODE.INVALID_INPUT, 'expected SAML XML as a string, Uint8Array, ArrayBuffer, or base64 SAMLResponse string');
    return { text: null, transport, inputBytes, xmlBytes, compressedBytes };
  }
  inputBytes = view.byteLength;
  if (inputBytes > policy.maxInputBytes) {
    addInputFinding(sink, CODE.INPUT_TOO_LARGE, 'SAML input exceeds the byte cap', { limit: policy.maxInputBytes, actual: inputBytes });
    return { text: null, transport, inputBytes, xmlBytes, compressedBytes };
  }
  if (encoding === 'xml' || (encoding === 'auto' && looksLikeXmlBytes(view))) {
    const text = useXmlBytes(view);
    return { text, transport, inputBytes, xmlBytes, compressedBytes };
  }
  const encodedText = fatalUtf8(view);
  if (encodedText === null) {
    addInputFinding(sink, CODE.INVALID_BASE64, 'byte input is neither UTF-8 XML nor UTF-8 base64');
    return { text: null, transport, inputBytes, xmlBytes, compressedBytes };
  }
  const text = decodeEncodedText(encodedText, encoding === 'deflate-base64' ? 'deflate' : encoding === 'base64' ? 'base64' : 'auto');
  return { text, transport, inputBytes, xmlBytes, compressedBytes };
}

function makeFinding(code, severity, message, path, detail) {
  const finding = { code, severity, message: neutralizeString(message, 240) };
  if (path !== undefined && path !== null) finding.path = neutralizeString(path, 240);
  if (detail !== undefined) finding.detail = sanitizeDetail(detail);
  return finding;
}

function createFindingSink(maxFindings) {
  const findings = [];
  let total = 0;
  let capped = false;
  return {
    findings,
    add(finding) {
      total += 1;
      if (findings.length < maxFindings) findings.push(finding);
      else capped = true;
    },
    total() {
      return total;
    },
    capped() {
      return capped || total > maxFindings;
    }
  };
}

function freezeGenerated(value, seen = new Set()) {
  if (value === null || typeof value !== 'object' || seen.has(value)) return value;
  seen.add(value);
  for (const key of Object.keys(value)) freezeGenerated(value[key], seen);
  return Object.freeze(value);
}

function finishAuditReport(policy, sink, stats, topology) {
  const totalFindings = sink.total();
  const truncated = sink.capped();
  const safe = totalFindings === 0 && !truncated;
  return freezeGenerated({
    safe,
    ok: safe,
    enforced: !policy.reportOnly,
    policy: policy.preset,
    findings: sink.findings.slice(),
    truncated,
    totalFindings,
    stats,
    topology
  });
}

function xmlOptionsFromPolicy(policy) {
  return {
    allowDoctype: false,
    allowXInclude: false,
    allowProcessingInstructions: false,
    allowXmlStylesheet: false,
    allowExternalSchemaLocations: false,
    maxBytes: policy.maxXmlBytes,
    maxDepth: policy.maxDepth,
    maxElements: policy.maxElements,
    maxAttributesPerElement: policy.maxAttributesPerElement,
    maxTotalAttributes: policy.maxAttributes,
    maxTextLength: policy.maxTextLength,
    maxAttributeValueLength: policy.maxAttributeValueLength,
    maxNameLength: policy.maxNameLength,
    maxComments: policy.maxComments,
    maxEntityReferences: policy.maxEntityReferences,
    maxExpandedTextBytes: policy.maxXmlBytes,
    maxProcessingInstructions: 64,
    maxFindings: Math.max(1, policy.maxFindings)
  };
}

function xmlFindingFor(finding) {
  const detail = {};
  for (const key of ['position', 'line', 'column', 'limit', 'actual', 'depth', 'xmlName', 'attribute', 'expected']) {
    if (finding[key] !== undefined) detail[key] = finding[key];
  }
  const table = new Map([
    [ERROR.DOCTYPE_FORBIDDEN, [CODE.XML_DOCTYPE_FORBIDDEN, SEVERITY.CRITICAL, 'DOCTYPE declarations are forbidden in SAML XML']],
    [ERROR.ENTITY_FORBIDDEN, [CODE.XML_ENTITY_FORBIDDEN, SEVERITY.CRITICAL, 'custom XML entity declarations are forbidden in SAML XML']],
    [ERROR.EXTERNAL_ID_FORBIDDEN, [CODE.XML_EXTERNAL_ID_FORBIDDEN, SEVERITY.CRITICAL, 'external XML identifiers are forbidden in SAML XML']],
    [ERROR.NOTATION_FORBIDDEN, [CODE.XML_NOTATION_FORBIDDEN, SEVERITY.CRITICAL, 'XML notation declarations are forbidden in SAML XML']],
    [ERROR.ATTLIST_FORBIDDEN, [CODE.XML_ATTLIST_FORBIDDEN, SEVERITY.CRITICAL, 'XML ATTLIST declarations are forbidden in SAML XML']],
    [ERROR.ELEMENT_DECLARATION_FORBIDDEN, [CODE.XML_ELEMENT_DECLARATION_FORBIDDEN, SEVERITY.CRITICAL, 'XML ELEMENT declarations are forbidden in SAML XML']],
    [ERROR.UNKNOWN_ENTITY, [CODE.XML_UNKNOWN_ENTITY, SEVERITY.CRITICAL, 'unknown XML entity reference in SAML XML']],
    [ERROR.ILLEGAL_CHAR_REF, [CODE.XML_ILLEGAL_CHARACTER, SEVERITY.CRITICAL, 'illegal XML character reference in SAML XML']],
    [ERROR.XINCLUDE_FORBIDDEN, [CODE.XML_XINCLUDE_FORBIDDEN, SEVERITY.CRITICAL, 'XInclude is forbidden in SAML XML']],
    [ERROR.PROCESSING_INSTRUCTION_FORBIDDEN, [CODE.XML_PROCESSING_INSTRUCTION_FORBIDDEN, SEVERITY.CRITICAL, 'processing instructions are forbidden in SAML XML']],
    [ERROR.EXTERNAL_SCHEMA_FORBIDDEN, [CODE.XML_EXTERNAL_SCHEMA_FORBIDDEN, SEVERITY.CRITICAL, 'external schema locations are forbidden in SAML XML']],
    [ERROR.DUPLICATE_ATTRIBUTE, [CODE.XML_DUPLICATE_ATTRIBUTE, SEVERITY.CRITICAL, 'duplicate XML attribute in SAML XML']],
    [ERROR.PROTOTYPE_KEY, [CODE.XML_PROTOTYPE_KEY, SEVERITY.CRITICAL, 'prototype pollution name rejected in SAML XML']],
    [ERROR.INVALID_UTF8, [CODE.XML_MALFORMED, SEVERITY.CRITICAL, 'SAML XML input is not valid UTF-8']],
    [ERROR.MALFORMED_XML, [CODE.XML_MALFORMED, SEVERITY.CRITICAL, 'SAML XML is malformed']],
    [ERROR.ENCODING_MISMATCH, [CODE.XML_ENCODING_MISMATCH, SEVERITY.CRITICAL, 'SAML XML must use UTF-8']],
    [ERROR.INVALID_INPUT, [CODE.INVALID_INPUT, SEVERITY.CRITICAL, 'SAML XML input type is invalid']]
  ]);
  const resourceLimits = new Set([
    ERROR.MAX_DEPTH,
    ERROR.MAX_BYTES,
    ERROR.MAX_ELEMENTS,
    ERROR.MAX_ATTRIBUTES,
    ERROR.MAX_TEXT_LENGTH,
    ERROR.MAX_ATTRIBUTE_VALUE_LENGTH,
    ERROR.MAX_NAME_LENGTH,
    ERROR.MAX_COMMENTS,
    ERROR.MAX_ENTITY_REFERENCES,
    ERROR.MAX_EXPANDED_TEXT_BYTES,
    ERROR.MAX_PROCESSING_INSTRUCTIONS
  ]);
  let entry = table.get(finding.code);
  if (entry === undefined && resourceLimits.has(finding.code)) {
    entry = [CODE.XML_RESOURCE_LIMIT, SEVERITY.CRITICAL, 'SAML XML parser resource limit exceeded'];
  }
  if (entry === undefined) entry = [CODE.XML_MALFORMED, SEVERITY.CRITICAL, 'SAML XML is unsafe or malformed'];
  return makeFinding(entry[0], entry[1], entry[2], null, detail);
}

function hostileUnicodeKind(codePoint) {
  if ((codePoint <= 0x1F && codePoint !== 0x09 && codePoint !== 0x0A && codePoint !== 0x0D) || (codePoint >= 0x7F && codePoint <= 0x9F)) return 'control';
  if (
    codePoint === 0x00AD ||
    (codePoint >= 0x200B && codePoint <= 0x200F) ||
    codePoint === 0x2028 ||
    codePoint === 0x2029 ||
    (codePoint >= 0x202A && codePoint <= 0x202E) ||
    (codePoint >= 0x2066 && codePoint <= 0x2069) ||
    codePoint === 0xFEFF
  ) return 'bidi';
  return null;
}

function scanUnicodeHostility(text, sink) {
  for (let index = 0; index < text.length; index += 1) {
    const codePoint = text.codePointAt(index);
    const kind = hostileUnicodeKind(codePoint);
    if (kind !== null) {
      sink.add(makeFinding(CODE.XML_UNSAFE_CHARACTER, SEVERITY.CRITICAL, 'SAML XML contains a hidden control or bidirectional formatting character', null, {
        kind,
        position: index,
        codePoint
      }));
    }
    if (codePoint > 0xFFFF) index += 1;
  }
  const referencePattern = /&#(?:x([0-9A-Fa-f]+)|([0-9]+));/g;
  let match;
  while ((match = referencePattern.exec(text)) !== null) {
    const codePoint = match[1] === undefined ? Number.parseInt(match[2], 10) : Number.parseInt(match[1], 16);
    const kind = hostileUnicodeKind(codePoint);
    if (kind !== null) {
      sink.add(makeFinding(CODE.XML_UNSAFE_CHARACTER, SEVERITY.CRITICAL, 'SAML XML character reference decodes to a hidden control or bidirectional formatting character', null, {
        kind,
        position: match.index,
        codePoint
      }));
    }
  }
}

function elementChildren(element) {
  const output = [];
  for (const child of element.children) {
    if (child.type === 'element') output.push(child);
  }
  return output;
}

function buildElementIndex(document) {
  const records = [];
  const byElement = new Map();
  const childrenOf = new Map();
  if (document.root === null) return { records, byElement, childrenOf, rootRecord: null };
  const stack = [{ element: document.root, parent: null, path: '/' + document.root.name + '[1]' }];
  let rootRecord = null;
  while (stack.length > 0) {
    const item = stack.pop();
    const record = {
      element: item.element,
      parent: item.parent,
      path: item.path,
      depth: item.element.depth,
      index: records.length
    };
    records.push(record);
    byElement.set(item.element, record);
    if (item.parent !== null) {
      if (!childrenOf.has(item.parent)) childrenOf.set(item.parent, []);
      childrenOf.get(item.parent).push(record);
    }
    if (rootRecord === null) rootRecord = record;
    const children = elementChildren(item.element);
    const occurrences = new Map();
    const frames = [];
    for (const child of children) {
      const occurrence = (occurrences.get(child.name) || 0) + 1;
      occurrences.set(child.name, occurrence);
      frames.push({
        element: child,
        parent: record,
        path: item.path + '/' + child.name + '[' + occurrence + ']'
      });
    }
    for (let index = frames.length - 1; index >= 0; index -= 1) stack.push(frames[index]);
  }
  return { records, byElement, childrenOf, rootRecord };
}

function childRecords(index, record, localName) {
  const children = index.childrenOf.get(record) || [];
  return children.filter((child) => child.element.localName === localName);
}

function childRecordsInNamespace(index, record, localName, namespaceURI) {
  const children = index.childrenOf.get(record) || [];
  return children.filter((child) => child.element.localName === localName && child.element.namespaceURI === namespaceURI);
}

function isDescendantOf(record, ancestor) {
  let current = record.parent;
  while (current !== null) {
    if (current === ancestor) return true;
    current = current.parent;
  }
  return false;
}

function descendantRecords(index, record, localName) {
  return index.records.filter((candidate) => candidate !== record && candidate.element.localName === localName && isDescendantOf(candidate, record));
}

function descendantRecordsInNamespace(index, record, localName, namespaceURI) {
  return index.records.filter((candidate) => candidate !== record && candidate.element.localName === localName && candidate.element.namespaceURI === namespaceURI && isDescendantOf(candidate, record));
}

function attributeValue(element, name) {
  if (!Object.hasOwn(element.attributes, name)) return undefined;
  return element.attributes[name];
}

function textContent(element) {
  const parts = [];
  const visit = (node) => {
    for (const child of node.children) {
      if (child.type === 'text' || child.type === 'cdata') parts.push(child.value);
      else if (child.type === 'element') visit(child);
    }
  };
  visit(element);
  return parts.join('');
}

function hasNodeTypeWithin(element, type) {
  const stack = [element];
  while (stack.length > 0) {
    const current = stack.pop();
    for (const child of current.children) {
      if (child.type === type) return true;
      if (child.type === 'element') stack.push(child);
    }
  }
  return false;
}

function idAttributes(element) {
  return element.attributeList.filter((attribute) => {
    if (attribute.name === 'ID' || attribute.name === 'Id' || attribute.name === 'id' || attribute.name === 'xml:id') return true;
    return attribute.localName.toLowerCase() === 'id';
  });
}

function firstIdValue(element) {
  const attributes = idAttributes(element);
  return attributes.length === 0 ? null : attributes[0].value;
}

function auditSecurityNamespaces(index, sink) {
  for (const record of index.records) {
    const localName = record.element.localName;
    let expected = null;
    let code = null;
    let label = null;
    if (SAML_PROTOCOL_SECURITY_ELEMENTS.has(localName)) {
      expected = SAML_PROTOCOL_NS;
      code = CODE.RESPONSE_NAMESPACE_INVALID;
      label = 'SAML protocol security element is not in the SAML protocol namespace';
    } else if (SAML_ASSERTION_SECURITY_ELEMENTS.has(localName)) {
      expected = SAML_ASSERTION_NS;
      code = CODE.ASSERTION_NAMESPACE_INVALID;
      label = 'SAML assertion security element is not in the SAML assertion namespace';
    } else if (XMLDSIG_SECURITY_ELEMENTS.has(localName)) {
      expected = XMLDSIG_NS;
      code = CODE.SIGNATURE_NAMESPACE_INVALID;
      label = 'XMLDSig security element is not in the XMLDSig namespace';
    }
    if (expected !== null && record.element.namespaceURI !== expected) {
      sink.add(makeFinding(code, SEVERITY.CRITICAL, label, record.path, { element: localName }));
    }
  }
}

function auditSecurityElementLocations(index, sink) {
  const parentRules = new Map([
    ['Response', null],
    ['Issuer', new Set(['Response', 'Assertion'])],
    ['Subject', new Set(['Assertion'])],
    ['NameID', new Set(['Subject'])],
    ['SubjectConfirmation', new Set(['Subject'])],
    ['SubjectConfirmationData', new Set(['SubjectConfirmation'])],
    ['Conditions', new Set(['Assertion'])],
    ['AudienceRestriction', new Set(['Conditions'])],
    ['Audience', new Set(['AudienceRestriction'])],
    ['Status', new Set(['Response'])],
    ['StatusCode', new Set(['Status', 'StatusCode'])],
    ['Signature', new Set(['Response', 'Assertion'])],
    ['SignedInfo', new Set(['Signature'])],
    ['CanonicalizationMethod', new Set(['SignedInfo'])],
    ['SignatureMethod', new Set(['SignedInfo'])],
    ['Reference', new Set(['SignedInfo'])],
    ['Transforms', new Set(['Reference'])],
    ['Transform', new Set(['Transforms'])],
    ['DigestMethod', new Set(['Reference'])],
    ['DigestValue', new Set(['Reference'])],
    ['SignatureValue', new Set(['Signature'])],
    ['KeyInfo', new Set(['Signature'])],
    ['RetrievalMethod', new Set(['KeyInfo'])],
    ['Object', new Set(['Signature'])],
    ['X509Data', new Set(['KeyInfo'])],
    ['X509Certificate', new Set(['X509Data'])],
    ['KeyValue', new Set(['KeyInfo'])]
  ]);
  for (const record of index.records) {
    const localName = record.element.localName;
    if (!parentRules.has(localName)) continue;
    const allowed = parentRules.get(localName);
    const parentName = record.parent === null ? null : record.parent.element.localName;
    const valid = allowed === null ? record.parent === null && record === index.rootRecord : parentName !== null && allowed.has(parentName);
    if (!valid) {
      sink.add(makeFinding(CODE.SAML_ELEMENT_LOCATION_INVALID, SEVERITY.CRITICAL, 'security-critical SAML element appears outside its schema-valid parent position', record.path, { element: localName }));
    }
  }
}

function scanPrototypeNames(index, sink) {
  for (const record of index.records) {
    if (OBJECT_INJECTION_KEYS.has(record.element.name) || OBJECT_INJECTION_KEYS.has(record.element.localName)) {
      sink.add(makeFinding(CODE.PROTOTYPE_KEY, SEVERITY.CRITICAL, 'prototype pollution element name rejected', record.path, { name: record.element.name }));
    }
    for (const attribute of record.element.attributeList) {
      if (OBJECT_INJECTION_KEYS.has(attribute.name) || OBJECT_INJECTION_KEYS.has(attribute.localName)) {
        sink.add(makeFinding(CODE.PROTOTYPE_KEY, SEVERITY.CRITICAL, 'prototype pollution attribute name rejected', record.path, { attribute: attribute.name }));
      }
    }
  }
}

function auditIds(index, sink) {
  const exact = new Map();
  const folded = new Map();
  for (const record of index.records) {
    const attributes = idAttributes(record.element);
    if (attributes.length > 1) {
      sink.add(makeFinding(CODE.ID_ATTRIBUTE_AMBIGUOUS, SEVERITY.CRITICAL, 'element carries multiple XML ID-like attributes', record.path, { count: attributes.length }));
    }
    for (const attribute of attributes) {
      const value = attribute.value;
      if (value.length === 0) {
        sink.add(makeFinding(CODE.EMPTY_ID, SEVERITY.CRITICAL, 'XML ID attribute is empty', record.path, { attribute: attribute.name }));
      }
      if (!/^[A-Za-z_][A-Za-z0-9._-]*$/u.test(value) || XML_UNSAFE_PATTERN.test(value) || hasUnpairedSurrogate(value)) {
        sink.add(makeFinding(CODE.ID_INVALID, SEVERITY.HIGH, 'XML ID must be a strict ASCII NCName with no whitespace, percent encoding, colon, or hostile characters', record.path, { attribute: attribute.name }));
      }
      if (!exact.has(value)) exact.set(value, []);
      exact.get(value).push(record);
      const lower = value.toLowerCase();
      if (!folded.has(lower)) folded.set(lower, []);
      folded.get(lower).push(record);
    }
  }
  for (const [value, records] of exact.entries()) {
    if (records.length > 1) {
      sink.add(makeFinding(CODE.DUPLICATE_ID, SEVERITY.CRITICAL, 'duplicate XML ID values create signature wrapping ambiguity', records[1].path, {
        count: records.length,
        valueLength: value.length
      }));
    }
  }
  for (const [value, records] of folded.entries()) {
    const exactValues = new Set(records.map((record) => {
      const attributes = idAttributes(record.element);
      return attributes.length === 0 ? '' : attributes[0].value;
    }));
    if (records.length > 1 && exactValues.size > 1) {
      sink.add(makeFinding(CODE.DUPLICATE_ID_CASE_INSENSITIVE, SEVERITY.CRITICAL, 'case-insensitive XML ID collision creates parser differential risk', records[1].path, {
        count: records.length,
        foldedLength: value.length
      }));
    }
  }
  return { exact, folded };
}

function hashFromAlgorithm(value) {
  if (typeof value !== 'string') return null;
  const match = /(sha512|sha384|sha256|sha224|sha1|md5)/i.exec(value);
  return match === null ? null : match[1].toLowerCase();
}

function auditAlgorithm(value, minimumHash, allowedList, weakCode, unsupportedCode, path, label, sink) {
  if (typeof value !== 'string' || value.length === 0) {
    sink.add(makeFinding(unsupportedCode, SEVERITY.CRITICAL, label + ' algorithm is missing', path));
    return false;
  }
  let unacceptable = false;
  if (/\s/u.test(value) || XML_UNSAFE_PATTERN.test(value) || hasUnpairedSurrogate(value)) {
    sink.add(makeFinding(unsupportedCode, SEVERITY.CRITICAL, label + ' algorithm URI contains whitespace or hostile characters', path, { algorithmLength: value.length }));
    unacceptable = true;
  }
  const lower = value.toLowerCase();
  const hash = hashFromAlgorithm(lower);
  if (hash === null) {
    sink.add(makeFinding(unsupportedCode, SEVERITY.CRITICAL, label + ' algorithm does not identify an approved hash function', path, { algorithmLength: value.length }));
    unacceptable = true;
  } else if (HASH_RANK[hash] < HASH_RANK[minimumHash]) {
    sink.add(makeFinding(weakCode, SEVERITY.CRITICAL, label + ' uses a weak or deprecated hash algorithm', path, { minimum: minimumHash }));
    unacceptable = true;
  }
  if (label === 'SignatureMethod' && lower.includes('hmac')) {
    sink.add(makeFinding(unsupportedCode, SEVERITY.CRITICAL, 'symmetric HMAC signature methods are not accepted for SAML IdP signatures', path, { algorithmLength: value.length }));
    unacceptable = true;
  }
  if (allowedList !== null && !allowedList.includes(value)) {
    sink.add(makeFinding(unsupportedCode, SEVERITY.CRITICAL, label + ' algorithm is outside the configured exact-match allowlist', path, { algorithmLength: value.length }));
    unacceptable = true;
  }
  return !unacceptable;
}

function auditTransforms(referenceRecord, index, policy, sink) {
  const transformsContainers = childRecordsInNamespace(index, referenceRecord, 'Transforms', XMLDSIG_NS);
  const transformRecords = [];
  for (const container of transformsContainers) {
    transformRecords.push(...childRecordsInNamespace(index, container, 'Transform', XMLDSIG_NS));
  }
  let hasEnveloped = false;
  let acceptable = transformsContainers.length <= 1;
  if (!acceptable) {
    sink.add(makeFinding(CODE.TRANSFORM_UNSUPPORTED, SEVERITY.CRITICAL, 'reference contains multiple Transforms containers', referenceRecord.path));
  }
  for (const transform of transformRecords) {
    const algorithm = attributeValue(transform.element, 'Algorithm');
    if (typeof algorithm !== 'string' || algorithm.length === 0) {
      sink.add(makeFinding(CODE.TRANSFORM_UNSUPPORTED, SEVERITY.CRITICAL, 'transform algorithm is missing', transform.path));
      acceptable = false;
      continue;
    }
    const lower = algorithm.toLowerCase();
    if (algorithm === ENVELOPED_TRANSFORM) hasEnveloped = true;
    if (/\s/u.test(algorithm) || XML_UNSAFE_PATTERN.test(algorithm) || hasUnpairedSurrogate(algorithm)) {
      sink.add(makeFinding(CODE.TRANSFORM_UNSUPPORTED, SEVERITY.CRITICAL, 'transform algorithm URI contains whitespace or hostile characters', transform.path));
      acceptable = false;
    } else if (lower.includes('xslt') || lower.includes('xpath') || lower.includes('xmldsig-filter2')) {
      sink.add(makeFinding(CODE.TRANSFORM_DANGEROUS, SEVERITY.CRITICAL, 'dangerous XSLT or XPath signature transform rejected', transform.path));
      acceptable = false;
    } else if (policy.allowedTransforms !== null && !policy.allowedTransforms.includes(algorithm)) {
      sink.add(makeFinding(CODE.TRANSFORM_UNSUPPORTED, SEVERITY.CRITICAL, 'signature transform is outside the configured exact-match allowlist', transform.path, { algorithmLength: algorithm.length }));
      acceptable = false;
    }
  }
  if (!hasEnveloped) {
    sink.add(makeFinding(CODE.TRANSFORM_MISSING_ENVELOPED, SEVERITY.HIGH, 'enveloped signature transform is missing', referenceRecord.path));
    acceptable = false;
  }
  return acceptable;
}

function auditKeyInfo(signatureRecord, index, policy, sink) {
  let acceptable = true;
  const retrievalMethods = descendantRecords(index, signatureRecord, 'RetrievalMethod');
  for (const retrieval of retrievalMethods) {
    const uri = attributeValue(retrieval.element, 'URI');
    const external = typeof uri !== 'string' || uri.length === 0 || !uri.startsWith('#');
    if (external) {
      sink.add(makeFinding(CODE.RETRIEVAL_METHOD_SSRF, SEVERITY.CRITICAL, 'external KeyInfo RetrievalMethod can trigger SSRF during key resolution', retrieval.path));
    } else {
      sink.add(makeFinding(CODE.RETRIEVAL_METHOD_FORBIDDEN, SEVERITY.HIGH, 'KeyInfo RetrievalMethod resolution is disabled by policy', retrieval.path));
    }
    if (!policy.allowRetrievalMethod) acceptable = false;
  }
  return acceptable;
}

function auditRequiredSimpleValue(parentRecord, index, localName, missingCode, invalidCode, sink) {
  const records = childRecordsInNamespace(index, parentRecord, localName, XMLDSIG_NS);
  if (records.length === 0) {
    sink.add(makeFinding(missingCode, SEVERITY.CRITICAL, localName + ' is missing', parentRecord.path));
    return false;
  }
  if (records.length !== 1) {
    sink.add(makeFinding(invalidCode, SEVERITY.CRITICAL, 'multiple ' + localName + ' elements create signature ambiguity', parentRecord.path, { count: records.length }));
    return false;
  }
  const record = records[0];
  const compact = textContent(record.element).replace(/\s+/gu, '');
  if (compact.length === 0 || elementChildren(record.element).length > 0 || hasNodeTypeWithin(record.element, 'comment') || hasNodeTypeWithin(record.element, 'cdata')) {
    sink.add(makeFinding(invalidCode, SEVERITY.CRITICAL, localName + ' is empty or contains non-text content', record.path));
    return false;
  }
  return true;
}

function auditSignatures(index, ids, policy, sink) {
  const signatures = index.records.filter((record) => record.element.localName === 'Signature');
  const validTargets = [];
  const targetOwners = new Map();
  const perParent = new Map();
  for (const signature of signatures) {
    if (signature.parent !== null) perParent.set(signature.parent, (perParent.get(signature.parent) || 0) + 1);
  }
  for (const count of perParent.values()) {
    if (count > 1) {
      sink.add(makeFinding(CODE.MULTIPLE_SIGNATURES, SEVERITY.CRITICAL, 'multiple signatures on one SAML element create reference ambiguity'));
      break;
    }
  }
  if (signatures.length === 0 && policy.requireSignature) {
    sink.add(makeFinding(CODE.SIGNATURE_MISSING, SEVERITY.CRITICAL, 'SAML response carries no XML signature', index.rootRecord === null ? null : index.rootRecord.path));
  }
  if (signatures.length > policy.maxSignatures) {
    sink.add(makeFinding(CODE.MULTIPLE_SIGNATURES, SEVERITY.CRITICAL, 'too many XML signatures create wrapping ambiguity', index.rootRecord === null ? null : index.rootRecord.path, {
      count: signatures.length,
      limit: policy.maxSignatures
    }));
  }

  for (const signature of signatures) {
    let structurallyValid = true;
    if (signature.element.namespaceURI !== XMLDSIG_NS) {
      structurallyValid = false;
    }
    const parent = signature.parent;
    if (parent === null || (parent.element.localName !== 'Response' && parent.element.localName !== 'Assertion')) {
      sink.add(makeFinding(CODE.SIGNATURE_LOCATION_INVALID, SEVERITY.CRITICAL, 'Signature is not a direct child of the Response or Assertion it claims to protect', signature.path));
      structurallyValid = false;
    }
    if (!auditRequiredSimpleValue(signature, index, 'SignatureValue', CODE.SIGNATURE_VALUE_MISSING, CODE.SIGNATURE_VALUE_INVALID, sink)) structurallyValid = false;
    const signedInfos = childRecordsInNamespace(index, signature, 'SignedInfo', XMLDSIG_NS);
    if (signedInfos.length !== 1) {
      sink.add(makeFinding(CODE.SIGNED_INFO_INVALID, SEVERITY.CRITICAL, 'Signature must contain exactly one SignedInfo element in the XMLDSig namespace', signature.path, { count: signedInfos.length }));
      structurallyValid = false;
      continue;
    }
    const signedInfo = signedInfos[0];
    const canonicalizations = childRecordsInNamespace(index, signedInfo, 'CanonicalizationMethod', XMLDSIG_NS);
    if (canonicalizations.length !== 1) {
      sink.add(makeFinding(CODE.CANONICALIZATION_UNSUPPORTED, SEVERITY.CRITICAL, 'SignedInfo must contain exactly one CanonicalizationMethod in the XMLDSig namespace', signedInfo.path, { count: canonicalizations.length }));
      structurallyValid = false;
    } else {
      const algorithm = attributeValue(canonicalizations[0].element, 'Algorithm');
      const lower = typeof algorithm === 'string' ? algorithm.toLowerCase() : '';
      const hostile = typeof algorithm !== 'string' || algorithm.length === 0 || /\s/u.test(algorithm) || XML_UNSAFE_PATTERN.test(algorithm) || hasUnpairedSurrogate(algorithm);
      if (hostile || lower.includes('xslt') || lower.includes('xpath') || (policy.allowedCanonicalizationMethods !== null && !policy.allowedCanonicalizationMethods.includes(algorithm))) {
        sink.add(makeFinding(CODE.CANONICALIZATION_UNSUPPORTED, SEVERITY.CRITICAL, 'canonicalization algorithm is dangerous or outside the configured exact-match allowlist', canonicalizations[0].path));
        structurallyValid = false;
      }
    }
    const signatureMethods = childRecordsInNamespace(index, signedInfo, 'SignatureMethod', XMLDSIG_NS);
    if (signatureMethods.length !== 1) {
      sink.add(makeFinding(CODE.SIGNATURE_ALGORITHM_UNSUPPORTED, SEVERITY.CRITICAL, 'SignedInfo must contain exactly one SignatureMethod in the XMLDSig namespace', signedInfo.path, { count: signatureMethods.length }));
      structurallyValid = false;
    } else if (!auditAlgorithm(
      attributeValue(signatureMethods[0].element, 'Algorithm'),
      policy.minimumSignatureHash,
      policy.allowedSignatureMethods,
      CODE.SIGNATURE_ALGORITHM_WEAK,
      CODE.SIGNATURE_ALGORITHM_UNSUPPORTED,
      signatureMethods[0].path,
      'SignatureMethod',
      sink
    )) structurallyValid = false;

    const references = childRecordsInNamespace(index, signedInfo, 'Reference', XMLDSIG_NS);
    if (references.length === 0) {
      sink.add(makeFinding(CODE.SIGNATURE_REFERENCE_MISSING, SEVERITY.CRITICAL, 'SignedInfo contains no Reference element in the XMLDSig namespace', signedInfo.path));
      structurallyValid = false;
    }
    if (references.length > 1) {
      sink.add(makeFinding(CODE.SIGNATURE_REFERENCE_MULTIPLE, SEVERITY.CRITICAL, 'SignedInfo contains multiple Reference elements', signedInfo.path, { count: references.length }));
      structurallyValid = false;
    }
    for (const reference of references) {
      const uri = attributeValue(reference.element, 'URI');
      if (typeof uri !== 'string' || uri.length === 0) {
        sink.add(makeFinding(CODE.SIGNATURE_REFERENCE_URI_INVALID, SEVERITY.CRITICAL, 'Reference URI is missing or empty', reference.path));
        structurallyValid = false;
        continue;
      }
      if (!uri.startsWith('#')) {
        sink.add(makeFinding(CODE.SIGNATURE_REFERENCE_EXTERNAL, SEVERITY.CRITICAL, 'Reference URI must be a same-document fragment', reference.path, { uriLength: uri.length }));
        structurallyValid = false;
        continue;
      }
      if (uri.length === 1 || uri.includes('%') || XML_UNSAFE_PATTERN.test(uri) || /\s/u.test(uri)) {
        sink.add(makeFinding(CODE.SIGNATURE_REFERENCE_URI_INVALID, SEVERITY.CRITICAL, 'Reference URI fragment is empty, percent-encoded, or contains hostile characters', reference.path, { uriLength: uri.length }));
        structurallyValid = false;
        continue;
      }
      const targetId = uri.slice(1);
      const candidates = ids.exact.get(targetId) || [];
      if (candidates.length === 0) {
        sink.add(makeFinding(CODE.SIGNATURE_REFERENCE_TARGET_MISSING, SEVERITY.CRITICAL, 'Reference URI points to no element in this document', reference.path));
        structurallyValid = false;
        continue;
      }
      if (candidates.length > 1) {
        sink.add(makeFinding(CODE.SIGNATURE_REFERENCE_AMBIGUOUS, SEVERITY.CRITICAL, 'Reference URI resolves to more than one XML ID', reference.path, { count: candidates.length }));
        structurallyValid = false;
        continue;
      }
      const target = candidates[0];
      if (targetOwners.has(target)) {
        sink.add(makeFinding(CODE.SIGNATURE_REFERENCE_AMBIGUOUS, SEVERITY.CRITICAL, 'multiple signatures reference the same element', reference.path));
        structurallyValid = false;
      }
      targetOwners.set(target, signature);
      if (parent === null || target !== parent) {
        sink.add(makeFinding(CODE.SIGNATURE_REFERENCE_TARGET_MISMATCH, SEVERITY.CRITICAL, 'Reference URI does not point to the exact Response or Assertion enclosing the Signature', reference.path));
        structurallyValid = false;
      }
      if (!auditTransforms(reference, index, policy, sink)) structurallyValid = false;
      const digestMethods = childRecordsInNamespace(index, reference, 'DigestMethod', XMLDSIG_NS);
      if (digestMethods.length !== 1) {
        sink.add(makeFinding(CODE.DIGEST_ALGORITHM_UNSUPPORTED, SEVERITY.CRITICAL, 'Reference must contain exactly one direct DigestMethod in the XMLDSig namespace', reference.path, { count: digestMethods.length }));
        structurallyValid = false;
      } else if (!auditAlgorithm(
        attributeValue(digestMethods[0].element, 'Algorithm'),
        policy.minimumDigestHash,
        policy.allowedDigestMethods,
        CODE.DIGEST_ALGORITHM_WEAK,
        CODE.DIGEST_ALGORITHM_UNSUPPORTED,
        digestMethods[0].path,
        'DigestMethod',
        sink
      )) structurallyValid = false;
      if (!auditRequiredSimpleValue(reference, index, 'DigestValue', CODE.DIGEST_VALUE_MISSING, CODE.DIGEST_VALUE_INVALID, sink)) structurallyValid = false;
      if (structurallyValid && parent !== null && target === parent) validTargets.push({ signature, target });
    }
    if (!auditKeyInfo(signature, index, policy, sink)) structurallyValid = false;
  }
  for (const retrieval of index.records.filter((record) => record.element.localName === 'RetrievalMethod')) {
    if (signatures.some((signature) => isDescendantOf(retrieval, signature))) continue;
    const uri = attributeValue(retrieval.element, 'URI');
    const external = typeof uri !== 'string' || uri.length === 0 || !uri.startsWith('#');
    sink.add(makeFinding(
      external ? CODE.RETRIEVAL_METHOD_SSRF : CODE.RETRIEVAL_METHOD_FORBIDDEN,
      external ? SEVERITY.CRITICAL : SEVERITY.HIGH,
      external ? 'out-of-position external KeyInfo RetrievalMethod can trigger SSRF during key resolution' : 'out-of-position KeyInfo RetrievalMethod resolution is disabled by policy',
      retrieval.path
    ));
  }
  return { signatures, validTargets, targetOwners };
}

function auditAssertionTopology(index, signatureAudit, policy, sink, topology) {
  const root = index.rootRecord;
  const assertions = index.records.filter((record) => record.element.localName === 'Assertion');
  topology.assertions = assertions.length;
  topology.signatures = signatureAudit.signatures.length;
  if (assertions.length === 0) {
    sink.add(makeFinding(CODE.ASSERTION_MISSING, SEVERITY.CRITICAL, 'SAML Response contains no Assertion element', root === null ? null : root.path));
    return { assertions, signedTargets: new Set(), responseSigned: false };
  }
  if (assertions.length > 1 && !policy.allowMultipleAssertions) {
    sink.add(makeFinding(CODE.MULTIPLE_ASSERTIONS, SEVERITY.CRITICAL, 'multiple Assertion elements create identity selection ambiguity', assertions[1].path, { count: assertions.length }));
  }
  const trustedContainers = new Set(['Extensions', 'Advice', 'Object', 'Signature']);
  for (const assertion of assertions) {
    if (assertion.element.namespaceURI !== SAML_ASSERTION_NS) {
      sink.add(makeFinding(CODE.ASSERTION_NAMESPACE_INVALID, SEVERITY.CRITICAL, 'Assertion element is not in the SAML assertion namespace', assertion.path));
    }
    if (root === null || assertion.parent !== root) {
      sink.add(makeFinding(CODE.ASSERTION_WRAPPER_LOCATION, SEVERITY.CRITICAL, 'Assertion is not a direct child of the SAML Response', assertion.path));
    }
    let ancestor = assertion.parent;
    while (ancestor !== null) {
      if (trustedContainers.has(ancestor.element.localName)) {
        sink.add(makeFinding(CODE.ASSERTION_UNTRUSTED_CONTAINER, SEVERITY.CRITICAL, 'Assertion is hidden inside a container commonly used by signature wrapping attacks', assertion.path, {
          container: ancestor.element.localName
        }));
        break;
      }
      ancestor = ancestor.parent;
    }
  }
  const signedTargets = new Set();
  for (const item of signatureAudit.validTargets) signedTargets.add(item.target);
  const responseSigned = root !== null && signedTargets.has(root);
  topology.signedResponse = responseSigned;
  let signedAssertions = 0;
  for (const assertion of assertions) {
    if (signedTargets.has(assertion)) signedAssertions += 1;
  }
  topology.signedAssertions = signedAssertions;
  if (policy.requireSignature) {
    for (const assertion of assertions) {
      if (!responseSigned && !signedTargets.has(assertion)) {
        sink.add(makeFinding(CODE.ASSERTION_UNSIGNED, SEVERITY.CRITICAL, 'Assertion is not covered by a structurally valid same-document signature', assertion.path));
      }
    }
  }
  return { assertions, signedTargets, responseSigned };
}

function directTextIdentityValue(records) {
  if (records.length === 0) return null;
  let output = '';
  for (const child of records[0].element.children) {
    if (child.type === 'text' || child.type === 'cdata') output += child.value;
  }
  return output;
}

function auditSimpleIdentityShape(record, sink) {
  if (record.element.localName === 'AttributeValue' || record.element.localName === 'StatusCode') return;
  if (elementChildren(record.element).length > 0) {
    sink.add(makeFinding(CODE.IDENTITY_NESTED_ELEMENT, SEVERITY.CRITICAL, 'simple SAML identity content contains a nested element and can be interpreted differently by XML parsers', record.path));
  }
}

function identityWhitespaceOrUnsafe(value) {
  if (typeof value !== 'string' || value.length === 0) return 'empty';
  if (/\s/u.test(value)) return 'whitespace';
  if (firstUnsafeCharacter(value) !== null) return 'unsafe';
  return null;
}

function auditIdentity(index, rootRecord, assertions, policy, sink) {
  const identityNames = new Set(['NameID', 'Issuer', 'Audience', 'AttributeValue', 'StatusCode', 'AuthnContextClassRef']);
  const expectedIssuers = new Set();
  if (rootRecord !== null) {
    for (const issuer of childRecords(index, rootRecord, 'Issuer')) expectedIssuers.add(issuer);
  }
  for (const assertion of assertions) {
    for (const issuer of childRecords(index, assertion, 'Issuer')) expectedIssuers.add(issuer);
  }
  for (const record of index.records) {
    if (record.element.localName === 'Issuer' && !expectedIssuers.has(record)) {
      sink.add(makeFinding(CODE.IDENTITY_ELEMENT_UNTRUSTED_LOCATION, SEVERITY.CRITICAL, 'Issuer element appears outside the Response or Assertion issuer position', record.path));
    }
    if (record.element.localName === 'NameID') {
      const parent = record.parent;
      const grandparent = parent === null ? null : parent.parent;
      const validPosition = parent !== null && parent.element.localName === 'Subject' && grandparent !== null && grandparent.element.localName === 'Assertion';
      if (!validPosition) {
        sink.add(makeFinding(CODE.IDENTITY_ELEMENT_UNTRUSTED_LOCATION, SEVERITY.CRITICAL, 'NameID element appears outside an Assertion Subject', record.path));
      }
    }
  }
  for (const record of index.records) {
    if (!identityNames.has(record.element.localName)) continue;
    const hasComment = hasNodeTypeWithin(record.element, 'comment');
    const hasCdata = hasNodeTypeWithin(record.element, 'cdata');
    if (hasComment) {
      const isNameId = record.element.localName === 'NameID';
      sink.add(makeFinding(
        isNameId ? CODE.NAMEID_COMMENT_TRUNCATION : CODE.IDENTITY_COMMENT,
        SEVERITY.CRITICAL,
        isNameId ? 'XML comment inside NameID enables comment-truncation identity injection' : 'XML comment inside a SAML identity element enables parser differential identity injection',
        record.path
      ));
    }
    if (hasCdata) {
      sink.add(makeFinding(CODE.IDENTITY_CDATA, SEVERITY.HIGH, 'CDATA inside a SAML identity element enables parser differential identity handling', record.path));
    }
    auditSimpleIdentityShape(record, sink);
  }

  const responseIssuers = rootRecord === null ? [] : childRecords(index, rootRecord, 'Issuer');
  if (responseIssuers.length > 1) {
    sink.add(makeFinding(CODE.MULTIPLE_ISSUER, SEVERITY.CRITICAL, 'Response contains multiple Issuer elements', responseIssuers[1].path));
  }
  const responseIssuer = directTextIdentityValue(responseIssuers);

  for (const assertion of assertions) {
    const assertionIssuers = childRecords(index, assertion, 'Issuer');
    if (assertionIssuers.length === 0) {
      sink.add(makeFinding(CODE.ISSUER_MISSING, SEVERITY.CRITICAL, 'Assertion Issuer is missing', assertion.path));
    }
    if (assertionIssuers.length > 1) {
      sink.add(makeFinding(CODE.MULTIPLE_ISSUER, SEVERITY.CRITICAL, 'Assertion contains multiple Issuer elements', assertionIssuers[1].path));
    }
    const assertionIssuer = directTextIdentityValue(assertionIssuers);
    if (responseIssuer !== null && assertionIssuer !== null && responseIssuer !== assertionIssuer) {
      sink.add(makeFinding(CODE.ISSUER_MISMATCH, SEVERITY.CRITICAL, 'Response Issuer and Assertion Issuer differ', assertionIssuers[0].path));
    }
    if (policy.expectedIssuer !== null && assertionIssuer !== null && assertionIssuer !== policy.expectedIssuer) {
      sink.add(makeFinding(CODE.ISSUER_MISMATCH, SEVERITY.CRITICAL, 'Assertion Issuer does not exactly match the expected issuer', assertionIssuers[0].path));
    }

    const subjects = childRecords(index, assertion, 'Subject');
    if (subjects.length === 0) {
      sink.add(makeFinding(CODE.SUBJECT_MISSING, SEVERITY.CRITICAL, 'Assertion Subject is missing', assertion.path));
    }
    if (subjects.length > 1) {
      sink.add(makeFinding(CODE.SUBJECT_MULTIPLE, SEVERITY.CRITICAL, 'multiple Subject elements create identity selection ambiguity', subjects[1].path, { count: subjects.length }));
    }
    const nameIds = descendantRecords(index, assertion, 'NameID');
    if (nameIds.length === 0) {
      sink.add(makeFinding(CODE.NAMEID_MISSING, SEVERITY.CRITICAL, 'Assertion Subject NameID is missing', assertion.path));
    }
    if (nameIds.length > 1) {
      sink.add(makeFinding(CODE.MULTIPLE_NAMEID, SEVERITY.CRITICAL, 'multiple NameID elements create identity ambiguity', nameIds[1].path, { count: nameIds.length }));
    }
    if (nameIds.length > 0) {
      const value = textContent(nameIds[0].element);
      const reason = identityWhitespaceOrUnsafe(value);
      if (reason === 'empty') {
        sink.add(makeFinding(CODE.NAMEID_MISSING, SEVERITY.CRITICAL, 'NameID is empty', nameIds[0].path));
      } else if (reason === 'whitespace') {
        sink.add(makeFinding(CODE.IDENTITY_WHITESPACE, SEVERITY.HIGH, 'NameID contains whitespace that can diverge across identity comparisons', nameIds[0].path, { valueLength: value.length }));
      } else if (reason === 'unsafe') {
        sink.add(makeFinding(CODE.IDENTITY_UNSAFE_CHARACTERS, SEVERITY.CRITICAL, 'NameID contains hidden control or bidirectional formatting characters', nameIds[0].path, { valueLength: value.length }));
      }
    }
    for (const issuerRecord of assertionIssuers) {
      const value = textContent(issuerRecord.element);
      const reason = identityWhitespaceOrUnsafe(value);
      if (reason === 'empty') {
        sink.add(makeFinding(CODE.ISSUER_MISSING, SEVERITY.CRITICAL, 'Issuer is empty', issuerRecord.path));
      } else if (reason === 'whitespace') {
        sink.add(makeFinding(CODE.IDENTITY_WHITESPACE, SEVERITY.HIGH, 'Issuer contains whitespace that can diverge across identity comparisons', issuerRecord.path, { valueLength: value.length }));
      } else if (reason === 'unsafe') {
        sink.add(makeFinding(CODE.IDENTITY_UNSAFE_CHARACTERS, SEVERITY.CRITICAL, 'Issuer contains hidden control or bidirectional formatting characters', issuerRecord.path, { valueLength: value.length }));
      }
    }
  }
}

function auditStatus(index, rootRecord, policy, sink) {
  if (rootRecord === null || !policy.requireStatusSuccess) return;
  const statuses = childRecords(index, rootRecord, 'Status');
  if (statuses.length !== 1) {
    sink.add(makeFinding(CODE.STATUS_MISSING, SEVERITY.CRITICAL, 'Response must contain exactly one Status element', rootRecord.path, { count: statuses.length }));
    return;
  }
  const statusCodes = childRecords(index, statuses[0], 'StatusCode');
  if (statusCodes.length !== 1) {
    sink.add(makeFinding(CODE.STATUS_MISSING, SEVERITY.CRITICAL, 'Status must contain exactly one top-level StatusCode', statuses[0].path, { count: statusCodes.length }));
    return;
  }
  const value = attributeValue(statusCodes[0].element, 'Value');
  if (value !== STATUS_SUCCESS) {
    sink.add(makeFinding(CODE.STATUS_NOT_SUCCESS, SEVERITY.CRITICAL, 'SAML StatusCode is not Success', statusCodes[0].path));
  }
  const nestedCodes = descendantRecords(index, statusCodes[0], 'StatusCode');
  for (const nested of nestedCodes) {
    const nestedValue = attributeValue(nested.element, 'Value');
    if (nestedValue !== STATUS_SUCCESS) {
      sink.add(makeFinding(CODE.STATUS_NOT_SUCCESS, SEVERITY.CRITICAL, 'nested SAML StatusCode is not Success even when the top-level status claims Success', nested.path));
    }
  }
}

function timeAttribute(element, name, path, required, label, sink) {
  const value = attributeValue(element, name);
  if (value === undefined || value.length === 0) {
    if (required) {
      sink.add(makeFinding(name === 'NotOnOrAfter' ? CODE.NOTONORAFTER_MISSING : CODE.TIME_INVALID, SEVERITY.CRITICAL, label + ' ' + name + ' is missing', path));
    }
    return null;
  }
  const parsed = parseXmlDateTime(value);
  if (parsed === null) {
    sink.add(makeFinding(CODE.TIME_INVALID, SEVERITY.CRITICAL, label + ' ' + name + ' is not a valid bounded XML dateTime', path));
    return null;
  }
  return parsed;
}

function auditIssueInstant(record, label, policy, nowMs, sink) {
  const value = attributeValue(record.element, 'IssueInstant');
  if (value === undefined || value.length === 0) {
    if (policy.requireIssueInstant) {
      sink.add(makeFinding(CODE.ISSUEINSTANT_MISSING, SEVERITY.HIGH, label + ' IssueInstant is missing', record.path));
    }
    return null;
  }
  const parsed = parseXmlDateTime(value);
  if (parsed === null) {
    sink.add(makeFinding(CODE.ISSUEINSTANT_INVALID, SEVERITY.CRITICAL, label + ' IssueInstant is not a valid bounded XML dateTime', record.path));
    return null;
  }
  if (parsed > nowMs + policy.clockSkewSeconds * 1000) {
    sink.add(makeFinding(CODE.ISSUEINSTANT_FUTURE, SEVERITY.CRITICAL, label + ' IssueInstant is in the future beyond allowed clock skew', record.path));
  }
  return parsed;
}

function validateHttpsAttribute(value) {
  return isValidHttpsUrlString(value);
}

function auditAudience(index, conditionsRecord, assertion, policy, sink) {
  if (conditionsRecord === null) {
    if (policy.requireAudience || policy.expectedAudience !== null) {
      sink.add(makeFinding(CODE.AUDIENCE_MISSING, SEVERITY.CRITICAL, 'AudienceRestriction Audience is missing', assertion.path));
    }
    return;
  }
  const restrictions = childRecords(index, conditionsRecord, 'AudienceRestriction');
  if (restrictions.length > 1) {
    sink.add(makeFinding(CODE.AUDIENCE_RESTRICTION_MULTIPLE, SEVERITY.CRITICAL, 'multiple AudienceRestriction elements create audience selection ambiguity', restrictions[1].path, { count: restrictions.length }));
  }
  const audienceRecords = [];
  for (const restriction of restrictions) audienceRecords.push(...childRecords(index, restriction, 'Audience'));
  const values = audienceRecords.map((record) => textContent(record.element));
  if ((policy.requireAudience || policy.expectedAudience !== null) && values.length === 0) {
    sink.add(makeFinding(CODE.AUDIENCE_MISSING, SEVERITY.CRITICAL, 'AudienceRestriction Audience is missing', assertion.path));
    return;
  }
  for (let position = 0; position < audienceRecords.length; position += 1) {
    const value = values[position];
    const reason = identityWhitespaceOrUnsafe(value);
    if (reason === 'empty') {
      sink.add(makeFinding(CODE.AUDIENCE_MISSING, SEVERITY.CRITICAL, 'Audience is empty', audienceRecords[position].path));
    } else if (reason === 'whitespace') {
      sink.add(makeFinding(CODE.IDENTITY_WHITESPACE, SEVERITY.HIGH, 'Audience contains whitespace that can diverge across identity comparisons', audienceRecords[position].path, { valueLength: value.length }));
    } else if (reason === 'unsafe') {
      sink.add(makeFinding(CODE.IDENTITY_UNSAFE_CHARACTERS, SEVERITY.CRITICAL, 'Audience contains hidden control or bidirectional formatting characters', audienceRecords[position].path, { valueLength: value.length }));
    }
  }
  if (policy.expectedAudience !== null && !values.includes(policy.expectedAudience)) {
    sink.add(makeFinding(CODE.AUDIENCE_MISMATCH, SEVERITY.CRITICAL, 'Audience does not exactly match the expected service provider entityID', conditionsRecord.path));
  }
}

function auditSubjectConfirmation(index, rootRecord, assertion, policy, nowMs, sink) {
  const subjects = childRecords(index, assertion, 'Subject');
  if (subjects.length === 0) return;
  const subject = subjects[0];
  const confirmations = childRecords(index, subject, 'SubjectConfirmation');
  if (confirmations.length === 0) {
    if (policy.requireBearerConfirmation) {
      sink.add(makeFinding(CODE.SUBJECTCONFIRMATION_MISSING, SEVERITY.CRITICAL, 'bearer SubjectConfirmation is missing', subject.path));
    }
    return;
  }
  if (confirmations.length > 1) {
    sink.add(makeFinding(CODE.SUBJECTCONFIRMATION_MULTIPLE, SEVERITY.CRITICAL, 'multiple SubjectConfirmation elements create bearer selection ambiguity', confirmations[1].path, { count: confirmations.length }));
  }
  const confirmation = confirmations[0];
  const method = attributeValue(confirmation.element, 'Method');
  if (method !== BEARER_METHOD) {
    sink.add(makeFinding(CODE.SUBJECTCONFIRMATION_METHOD_UNSUPPORTED, SEVERITY.CRITICAL, 'only bearer SubjectConfirmation is accepted', confirmation.path));
  }
  const dataRecords = childRecords(index, confirmation, 'SubjectConfirmationData');
  if (dataRecords.length === 0) {
    sink.add(makeFinding(CODE.SUBJECTCONFIRMATIONDATA_MISSING, SEVERITY.CRITICAL, 'SubjectConfirmationData is missing', confirmation.path));
    return;
  }
  if (dataRecords.length > 1) {
    sink.add(makeFinding(CODE.SUBJECTCONFIRMATIONDATA_MULTIPLE, SEVERITY.CRITICAL, 'multiple SubjectConfirmationData elements create confirmation ambiguity', dataRecords[1].path));
  }
  const data = dataRecords[0];
  const recipient = attributeValue(data.element, 'Recipient');
  const expectedRecipient = policy.expectedRecipient !== null ? policy.expectedRecipient : policy.expectedDestination;
  if ((policy.requireRecipient || expectedRecipient !== null) && (recipient === undefined || recipient.length === 0)) {
    sink.add(makeFinding(CODE.RECIPIENT_MISSING, SEVERITY.CRITICAL, 'SubjectConfirmationData Recipient is missing', data.path));
  }
  if (recipient !== undefined && recipient.length > 0) {
    if (!validateHttpsAttribute(recipient)) {
      sink.add(makeFinding(CODE.RECIPIENT_UNSAFE, SEVERITY.CRITICAL, 'SubjectConfirmationData Recipient is not a safe HTTPS URL', data.path));
    }
    if (expectedRecipient !== null && recipient !== expectedRecipient) {
      sink.add(makeFinding(CODE.RECIPIENT_MISMATCH, SEVERITY.CRITICAL, 'SubjectConfirmationData Recipient does not exactly match the expected ACS URL', data.path));
    }
  }

  const confirmationNotBefore = timeAttribute(data.element, 'NotBefore', data.path, false, 'SubjectConfirmationData', sink);
  const confirmationNotOnOrAfter = timeAttribute(data.element, 'NotOnOrAfter', data.path, policy.requireBearerConfirmation, 'SubjectConfirmationData', sink);
  if (confirmationNotBefore !== null && confirmationNotOnOrAfter !== null && confirmationNotBefore > confirmationNotOnOrAfter) {
    sink.add(makeFinding(CODE.TIME_INVALID, SEVERITY.CRITICAL, 'SubjectConfirmationData NotBefore is after NotOnOrAfter', data.path));
  }
  if (confirmationNotBefore !== null && nowMs + policy.clockSkewSeconds * 1000 < confirmationNotBefore) {
    sink.add(makeFinding(CODE.SUBJECTCONFIRMATION_NOT_YET_VALID, SEVERITY.CRITICAL, 'SubjectConfirmationData NotBefore is in the future beyond allowed clock skew', data.path));
  }
  if (confirmationNotOnOrAfter !== null && nowMs - policy.clockSkewSeconds * 1000 >= confirmationNotOnOrAfter) {
    sink.add(makeFinding(CODE.SUBJECTCONFIRMATION_EXPIRED, SEVERITY.CRITICAL, 'SubjectConfirmationData NotOnOrAfter has expired beyond allowed clock skew', data.path));
  }

  const responseInResponseTo = attributeValue(rootRecord.element, 'InResponseTo');
  const confirmationInResponseTo = attributeValue(data.element, 'InResponseTo');
  const expected = policy.expectedInResponseTo;
  if (expected !== null) {
    if (responseInResponseTo === undefined || responseInResponseTo.length === 0) {
      sink.add(makeFinding(CODE.INRESPONSETO_MISSING, SEVERITY.CRITICAL, 'Response InResponseTo is missing', rootRecord.path));
    } else if (responseInResponseTo !== expected) {
      sink.add(makeFinding(CODE.INRESPONSETO_MISMATCH, SEVERITY.CRITICAL, 'Response InResponseTo does not exactly match the expected authentication request ID', rootRecord.path));
    }
    if (confirmationInResponseTo === undefined || confirmationInResponseTo.length === 0) {
      sink.add(makeFinding(CODE.INRESPONSETO_MISSING, SEVERITY.CRITICAL, 'SubjectConfirmationData InResponseTo is missing', data.path));
    } else if (confirmationInResponseTo !== expected) {
      sink.add(makeFinding(CODE.INRESPONSETO_MISMATCH, SEVERITY.CRITICAL, 'SubjectConfirmationData InResponseTo does not exactly match the expected authentication request ID', data.path));
    }
  } else if (policy.requireInResponseTo) {
    const present = (responseInResponseTo !== undefined && responseInResponseTo.length > 0) || (confirmationInResponseTo !== undefined && confirmationInResponseTo.length > 0);
    if (!present && !policy.allowIdpInitiated) {
      sink.add(makeFinding(CODE.INRESPONSETO_MISSING, SEVERITY.CRITICAL, 'InResponseTo is missing and IdP-initiated responses are not allowed', data.path));
    } else if (present) {
      sink.add(makeFinding(CODE.INRESPONSETO_UNEXPECTED, SEVERITY.HIGH, 'InResponseTo is present but no expected request ID was configured for exact correlation', data.path));
    }
  }
}

function auditConditionsAndBinding(index, rootRecord, assertions, policy, sink) {
  const nowMs = policy.nowMs;
  const skewMs = policy.clockSkewSeconds * 1000;
  const responseIssueInstant = auditIssueInstant(rootRecord, 'Response', policy, nowMs, sink);
  const destination = attributeValue(rootRecord.element, 'Destination');
  if ((policy.requireDestination || policy.expectedDestination !== null) && (destination === undefined || destination.length === 0)) {
    sink.add(makeFinding(CODE.DESTINATION_MISSING, SEVERITY.CRITICAL, 'Response Destination is missing', rootRecord.path));
  }
  if (destination !== undefined && destination.length > 0) {
    if (!validateHttpsAttribute(destination)) {
      sink.add(makeFinding(CODE.DESTINATION_UNSAFE, SEVERITY.CRITICAL, 'Response Destination is not a safe HTTPS URL', rootRecord.path));
    }
    if (policy.expectedDestination !== null && destination !== policy.expectedDestination) {
      sink.add(makeFinding(CODE.DESTINATION_MISMATCH, SEVERITY.CRITICAL, 'Response Destination does not exactly match the expected ACS URL', rootRecord.path));
    }
  }

  for (const assertion of assertions) {
    const assertionIssueInstant = auditIssueInstant(assertion, 'Assertion', policy, nowMs, sink);
    const conditionsRecords = childRecords(index, assertion, 'Conditions');
    if (conditionsRecords.length === 0 && policy.requireConditions) {
      sink.add(makeFinding(CODE.CONDITIONS_MISSING, SEVERITY.CRITICAL, 'Assertion Conditions element is missing', assertion.path));
    }
    if (conditionsRecords.length > 1) {
      sink.add(makeFinding(CODE.CONDITIONS_MULTIPLE, SEVERITY.CRITICAL, 'multiple Conditions elements create validity-window ambiguity', conditionsRecords[1].path));
    }
    const conditions = conditionsRecords.length === 0 ? null : conditionsRecords[0];
    if (conditions !== null) {
      const notBefore = timeAttribute(conditions.element, 'NotBefore', conditions.path, false, 'Conditions', sink);
      const notOnOrAfter = timeAttribute(conditions.element, 'NotOnOrAfter', conditions.path, true, 'Conditions', sink);
      if (notBefore !== null && notOnOrAfter !== null && notBefore > notOnOrAfter) {
        sink.add(makeFinding(CODE.TIME_INVALID, SEVERITY.CRITICAL, 'Conditions NotBefore is after NotOnOrAfter', conditions.path));
      }
      if (notBefore !== null && nowMs + skewMs < notBefore) {
        sink.add(makeFinding(CODE.ASSERTION_NOT_YET_VALID, SEVERITY.CRITICAL, 'Assertion is not valid yet beyond allowed clock skew', conditions.path));
      }
      if (notOnOrAfter !== null && nowMs - skewMs >= notOnOrAfter) {
        sink.add(makeFinding(CODE.ASSERTION_EXPIRED, SEVERITY.CRITICAL, 'Assertion has expired beyond allowed clock skew', conditions.path));
      }
      const lifetimeStart = notBefore !== null ? notBefore : assertionIssueInstant !== null ? assertionIssueInstant : responseIssueInstant;
      if (notOnOrAfter !== null && lifetimeStart !== null && notOnOrAfter - lifetimeStart > policy.maxAssertionLifetimeSeconds * 1000) {
        sink.add(makeFinding(CODE.ASSERTION_LIFETIME_EXCEEDED, SEVERITY.CRITICAL, 'Assertion lifetime exceeds the configured maximum and is effectively immortal', conditions.path, {
          limitSeconds: policy.maxAssertionLifetimeSeconds
        }));
      }
    }
    auditAudience(index, conditions, assertion, policy, sink);
    auditSubjectConfirmation(index, rootRecord, assertion, policy, nowMs, sink);
  }
}

function auditRequiredSamlIds(index, rootRecord, assertions, sink) {
  if (rootRecord !== null && firstIdValue(rootRecord.element) === null) {
    sink.add(makeFinding(CODE.ID_INVALID, SEVERITY.HIGH, 'Response is missing an XML ID attribute needed for exact signature references and replay correlation', rootRecord.path));
  }
  for (const assertion of assertions) {
    if (firstIdValue(assertion.element) === null) {
      sink.add(makeFinding(CODE.ID_INVALID, SEVERITY.HIGH, 'Assertion is missing an XML ID attribute needed for exact signature references and replay correlation', assertion.path));
    }
  }
}

function auditReplay(assertions, policy, sink) {
  if (policy.replayGuard === null) return;
  for (const assertion of assertions) {
    const id = firstIdValue(assertion.element);
    if (id === null || id.length === 0) continue;
    let result;
    try {
      result = policy.replayGuard.check(id);
    } catch {
      sink.add(makeFinding(CODE.REPLAY_GUARD_INVALID, SEVERITY.CRITICAL, 'replay guard rejected the assertion ID or failed closed', assertion.path));
      continue;
    }
    if (!result || typeof result !== 'object' || typeof result.replay !== 'boolean' || typeof result.capacityFull !== 'boolean') {
      sink.add(makeFinding(CODE.REPLAY_GUARD_INVALID, SEVERITY.CRITICAL, 'replay guard returned an invalid non-mutating check result', assertion.path));
      continue;
    }
    if (result.replay) {
      sink.add(makeFinding(CODE.REPLAY_DETECTED, SEVERITY.CRITICAL, 'assertion ID has already been seen by the replay guard', assertion.path));
    } else if (result.capacityFull) {
      sink.add(makeFinding(CODE.REPLAY_CACHE_FULL, SEVERITY.CRITICAL, 'replay guard is full of unexpired assertion IDs and failed closed', assertion.path));
    }
  }
}

function auditDocument(document, policy, sink, stats, topology) {
  const index = buildElementIndex(document);
  const root = index.rootRecord;
  if (root === null) {
    sink.add(makeFinding(CODE.RESPONSE_ROOT_INVALID, SEVERITY.CRITICAL, 'SAML document has no root element'));
    return;
  }
  if (root.element.localName !== 'Response') {
    sink.add(makeFinding(CODE.RESPONSE_ROOT_INVALID, SEVERITY.CRITICAL, 'SAML document root must be a Response element', root.path, { rootName: root.element.name }));
  }
  if (root.element.localName === 'Response' && root.element.namespaceURI !== SAML_PROTOCOL_NS) {
    sink.add(makeFinding(CODE.RESPONSE_NAMESPACE_INVALID, SEVERITY.CRITICAL, 'Response element is not in the SAML protocol namespace', root.path));
  }
  scanPrototypeNames(index, sink);
  auditSecurityNamespaces(index, sink);
  auditSecurityElementLocations(index, sink);
  const ids = auditIds(index, sink);
  const signatureAudit = auditSignatures(index, ids, policy, sink);
  const topologyResult = auditAssertionTopology(index, signatureAudit, policy, sink, topology);
  auditRequiredSamlIds(index, root, topologyResult.assertions, sink);
  auditIdentity(index, root, topologyResult.assertions, policy, sink);
  auditStatus(index, root, policy, sink);
  if (root.element.localName === 'Response') {
    auditConditionsAndBinding(index, root, topologyResult.assertions, policy, sink);
  }
  auditReplay(topologyResult.assertions, policy, sink);
  stats.elements = index.records.length;
  stats.ids = ids.exact.size;
  stats.signatures = signatureAudit.signatures.length;
  stats.assertions = topologyResult.assertions.length;
}

export function createReplayGuard(options) {
  if (options === undefined || options === null) options = {};
  if (!isPlainObject(options)) invalidOptions('createReplayGuard options must be a plain object');
  const allowed = new Set(['ttlSeconds', 'maxEntries', 'maxIdLength', 'now']);
  for (const key of Object.keys(options)) {
    if (OBJECT_INJECTION_KEYS.has(key) || !allowed.has(key)) invalidOptions('unknown or unsafe replay guard option', key);
  }
  const ttlSeconds = options.ttlSeconds === undefined ? 300 : options.ttlSeconds;
  const maxEntries = options.maxEntries === undefined ? 1024 : options.maxEntries;
  const maxIdLength = options.maxIdLength === undefined ? 256 : options.maxIdLength;
  if (!Number.isSafeInteger(ttlSeconds) || ttlSeconds < 1 || ttlSeconds > 86400) invalidOptions('ttlSeconds must be a safe integer in range', 'ttlSeconds');
  if (!Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > 1000000) invalidOptions('maxEntries must be a safe integer in range', 'maxEntries');
  if (!Number.isSafeInteger(maxIdLength) || maxIdLength < 1 || maxIdLength > 4096) invalidOptions('maxIdLength must be a safe integer in range', 'maxIdLength');
  const nowOption = options.now;
  if (nowOption !== undefined && typeof nowOption !== 'function' && typeof nowOption !== 'number') invalidOptions('now must be a function or fixed timestamp', 'now');
  const entries = new Map();
  const ttlMs = ttlSeconds * 1000;
  const nowMs = () => {
    const value = typeof nowOption === 'function' ? nowOption() : typeof nowOption === 'number' ? nowOption : Date.now();
    if (!Number.isFinite(value) || Math.abs(value) > 253402300799999) throw new SamlCageError(CODE.REPLAY_GUARD_INVALID, 'replay guard clock returned a non-finite or unbounded timestamp');
    return value;
  };
  const validateId = (id) => {
    if (typeof id !== 'string' || id.length === 0 || id.length > maxIdLength) {
      throw new SamlCageError(CODE.REPLAY_GUARD_INVALID, 'assertion ID must be a bounded non-empty string');
    }
    if (XML_UNSAFE_PATTERN.test(id) || hasUnpairedSurrogate(id)) {
      throw new SamlCageError(CODE.REPLAY_GUARD_INVALID, 'assertion ID contains hidden control or bidirectional formatting characters');
    }
  };
  const pruneAt = (now) => {
    let evicted = 0;
    for (const [id, expiresAt] of entries.entries()) {
      if (expiresAt <= now) {
        entries.delete(id);
        evicted += 1;
      }
    }
    return evicted;
  };
  const unexpiredSizeAt = (now) => {
    let size = 0;
    for (const expiresAt of entries.values()) {
      if (expiresAt > now) size += 1;
    }
    return size;
  };
  const lookupAt = (id, now) => {
    const storedExpiresAt = entries.has(id) ? entries.get(id) : null;
    const present = storedExpiresAt !== null && storedExpiresAt > now;
    const size = unexpiredSizeAt(now);
    return Object.freeze({
      present,
      replay: present,
      expiresAt: present ? storedExpiresAt : null,
      size,
      capacityFull: size >= maxEntries
    });
  };
  const guard = {
    check(id) {
      validateId(id);
      return lookupAt(id, nowMs());
    },
    checkAndStore(id) {
      validateId(id);
      const now = nowMs();
      let evicted = pruneAt(now);
      if (entries.has(id)) {
        return Object.freeze({ accepted: false, replay: true, evicted, expiresAt: entries.get(id), size: entries.size });
      }
      if (entries.size >= maxEntries) {
        throw new SamlCageError(
          CODE.REPLAY_CACHE_FULL,
          'replay guard capacity is full of unexpired assertion IDs; failing closed instead of evicting replay protection',
        );
      }
      const expiresAt = now + ttlMs;
      entries.set(id, expiresAt);
      return Object.freeze({ accepted: true, replay: false, evicted, expiresAt, size: entries.size });
    },
    peek(id) {
      validateId(id);
      return lookupAt(id, nowMs());
    },
    prune() {
      return pruneAt(nowMs());
    },
    size() {
      return unexpiredSizeAt(nowMs());
    },
    clear() {
      entries.clear();
    },
    maxEntries() {
      return maxEntries;
    },
    ttlSeconds() {
      return ttlSeconds;
    }
  };
  return Object.freeze(guard);
}

const RELAY_OPTION_KEYS = new Set(['maxBytes', 'allowAbsolute', 'allowedHosts', 'allowOpaque']);

function normalizeRelayOptions(options) {
  if (options === undefined || options === null) options = {};
  if (!isPlainObject(options)) invalidOptions('auditRelayState options must be a plain object');
  for (const key of Object.keys(options)) {
    if (OBJECT_INJECTION_KEYS.has(key) || !RELAY_OPTION_KEYS.has(key)) invalidOptions('unknown or unsafe RelayState option', key);
  }
  const output = {
    maxBytes: options.maxBytes === undefined ? 1024 : options.maxBytes,
    allowAbsolute: options.allowAbsolute === undefined ? false : options.allowAbsolute,
    allowedHosts: options.allowedHosts === undefined ? [] : options.allowedHosts,
    allowOpaque: options.allowOpaque === undefined ? true : options.allowOpaque
  };
  if (!Number.isSafeInteger(output.maxBytes) || output.maxBytes < 1 || output.maxBytes > 65536) invalidOptions('maxBytes must be a safe integer in range', 'maxBytes');
  if (typeof output.allowAbsolute !== 'boolean') invalidOptions('allowAbsolute must be a boolean', 'allowAbsolute');
  if (typeof output.allowOpaque !== 'boolean') invalidOptions('allowOpaque must be a boolean', 'allowOpaque');
  if (!Array.isArray(output.allowedHosts) || output.allowedHosts.length > 64) invalidOptions('allowedHosts must be a bounded array', 'allowedHosts');
  output.allowedHosts = output.allowedHosts.map((host) => {
    if (typeof host !== 'string' || host.length === 0 || host.length > 253 || XML_UNSAFE_PATTERN.test(host)) invalidOptions('allowedHosts entries must be bounded safe host names', 'allowedHosts');
    return host.toLowerCase();
  });
  return output;
}

function relayFinding(code, severity, message, detail) {
  return makeFinding(code, severity, message, null, detail);
}

function percentDecodeOnce(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return null;
  }
}

export function auditRelayState(value, options) {
  const relayOptions = normalizeRelayOptions(options);
  const findings = [];
  const add = (finding) => findings.push(finding);
  let kind = 'empty';
  if (value === undefined || value === null || value === '') {
    return freezeGenerated({ safe: true, ok: true, kind, findings, inputBytes: 0, inputLength: 0 });
  }
  if (typeof value !== 'string') {
    add(relayFinding(CODE.RELAYSTATE_INVALID, SEVERITY.CRITICAL, 'RelayState must be a string when present'));
    return freezeGenerated({ safe: false, ok: false, kind: 'invalid', findings, inputBytes: 0, inputLength: 0 });
  }
  const inputBytes = bytesOfString(value);
  if (inputBytes > relayOptions.maxBytes) {
    add(relayFinding(CODE.RELAYSTATE_TOO_LONG, SEVERITY.HIGH, 'RelayState exceeds the configured byte limit', { limit: relayOptions.maxBytes, actual: inputBytes }));
  }
  if (/\s/u.test(value) || XML_UNSAFE_PATTERN.test(value) || hasUnpairedSurrogate(value)) {
    add(relayFinding(CODE.RELAYSTATE_CONTROL, SEVERITY.CRITICAL, 'RelayState contains whitespace, CRLF, control, ANSI, or bidirectional formatting characters'));
  }
  const decodings = [value];
  let current = value;
  for (let round = 0; round < 32; round += 1) {
    const decoded = percentDecodeOnce(current);
    if (decoded === null) {
      add(relayFinding(CODE.RELAYSTATE_INVALID, SEVERITY.HIGH, 'RelayState percent encoding is malformed'));
      break;
    }
    if (decoded === current) break;
    decodings.push(decoded);
    current = decoded;
  }
  for (const decodedValue of decodings) {
    if (/\s/u.test(decodedValue) || XML_UNSAFE_PATTERN.test(decodedValue) || hasUnpairedSurrogate(decodedValue)) {
      add(relayFinding(CODE.RELAYSTATE_CONTROL, SEVERITY.CRITICAL, 'RelayState contains literal or percent-encoded whitespace, control, or bidirectional formatting characters'));
      break;
    }
  }
  const probes = decodings.map((item) => item.toLowerCase());
  if (probes.some((item) => item.startsWith('//'))) {
    add(relayFinding(CODE.RELAYSTATE_PROTOCOL_RELATIVE, SEVERITY.CRITICAL, 'protocol-relative RelayState can become an open redirect'));
    kind = 'protocol-relative';
  }
  if (probes.some((item) => item.includes('\\'))) {
    add(relayFinding(CODE.RELAYSTATE_BACKSLASH, SEVERITY.HIGH, 'backslash in RelayState creates browser URL parser differentials'));
  }
  const dangerousScheme = probes.some((item) => /^(?:javascript|data|vbscript|file):/.test(item));
  if (dangerousScheme) {
    add(relayFinding(CODE.RELAYSTATE_OPEN_REDIRECT, SEVERITY.CRITICAL, 'RelayState uses a dangerous URL scheme'));
    kind = 'dangerous-scheme';
  }
  const hasScheme = /^[A-Za-z][A-Za-z0-9+.-]*:/.test(value) || /^[A-Za-z][A-Za-z0-9+.-]*:/.test(current);
  if (hasScheme && !dangerousScheme) {
    kind = 'absolute';
    if (!relayOptions.allowAbsolute) {
      add(relayFinding(CODE.RELAYSTATE_ABSOLUTE_FORBIDDEN, SEVERITY.HIGH, 'absolute RelayState URLs are disabled by policy'));
    }
    if (!probes.some((item) => item.startsWith('https:'))) {
      add(relayFinding(CODE.RELAYSTATE_INVALID_SCHEME, SEVERITY.CRITICAL, 'absolute RelayState URLs must use HTTPS'));
    } else {
      let parsed = null;
      try {
        parsed = new URL(current);
      } catch {
        add(relayFinding(CODE.RELAYSTATE_INVALID, SEVERITY.HIGH, 'absolute RelayState URL is malformed'));
      }
      if (parsed !== null) {
        if (parsed.username !== '' || parsed.password !== '') {
          add(relayFinding(CODE.RELAYSTATE_CREDENTIALS, SEVERITY.CRITICAL, 'RelayState URL contains credentials'));
        }
        if (parsed.hash !== '') {
          add(relayFinding(CODE.RELAYSTATE_FRAGMENT, SEVERITY.MEDIUM, 'RelayState URL fragments are not accepted'));
        }
        if (!relayOptions.allowedHosts.includes(parsed.hostname.toLowerCase())) {
          add(relayFinding(CODE.RELAYSTATE_HOST_NOT_ALLOWED, SEVERITY.CRITICAL, 'RelayState host is outside the explicit allowlist'));
        }
      }
    }
  } else if (!dangerousScheme && kind !== 'protocol-relative') {
    if (value.startsWith('/')) kind = 'relative';
    else kind = 'opaque';
    if (kind === 'opaque' && !relayOptions.allowOpaque) {
      add(relayFinding(CODE.RELAYSTATE_INVALID, SEVERITY.HIGH, 'opaque RelayState tokens are disabled by policy'));
    }
  }
  const safe = findings.length === 0;
  return freezeGenerated({
    safe,
    ok: safe,
    kind,
    findings,
    inputBytes,
    inputLength: value.length
  });
}

export function isSafeRelayState(value, options) {
  return auditRelayState(value, options).safe;
}

export function auditSamlResponse(input, policyLike) {
  const policy = resolvePolicy(policyLike);
  const sink = createFindingSink(policy.maxFindings);
  const stats = {
    transport: 'unparsed',
    inputBytes: 0,
    xmlBytes: 0,
    compressedBytes: 0,
    elements: 0,
    assertions: 0,
    signatures: 0,
    ids: 0,
    maxDepthObserved: 0,
    attributes: 0,
    comments: 0,
    cdataSections: 0
  };
  const topology = {
    root: null,
    assertions: 0,
    signatures: 0,
    signedResponse: false,
    signedAssertions: 0
  };
  const decoded = decodeSamlInput(input, policy, sink);
  stats.transport = decoded.transport;
  stats.inputBytes = decoded.inputBytes;
  stats.xmlBytes = decoded.xmlBytes;
  stats.compressedBytes = decoded.compressedBytes;
  if (decoded.text === null) return finishAuditReport(policy, sink, stats, topology);

  scanUnicodeHostility(decoded.text, sink);
  const xmlOptions = xmlOptionsFromPolicy(policy);
  const xmlReport = auditXml(decoded.text, xmlOptions);
  for (const finding of xmlReport.findings) sink.add(xmlFindingFor(finding));
  stats.maxDepthObserved = xmlReport.stats.maxDepthObserved;
  stats.attributes = xmlReport.stats.attributes;
  stats.comments = xmlReport.stats.comments;
  stats.cdataSections = xmlReport.stats.cdataSections;
  if (xmlReport.safe) {
    let document = null;
    try {
      document = parseSafeXml(decoded.text, xmlOptions);
    } catch (error) {
      if (error instanceof XmlCageError) {
        sink.add(makeFinding(CODE.XML_MALFORMED, SEVERITY.CRITICAL, 'SAML XML is malformed', null, { parserCode: error.code }));
      } else throw error;
    }
    if (document !== null) {
      topology.root = document.root === null ? null : document.root.localName;
      auditDocument(document, policy, sink, stats, topology);
    }
  }
  return finishAuditReport(policy, sink, stats, topology);
}

export function validateSamlResponse(input, policyLike) {
  const policy = resolvePolicy(policyLike);
  const report = auditSamlResponse(input, policy);
  if (!report.safe && !policy.reportOnly) {
    const first = report.findings.length === 0 ? null : report.findings[0];
    if (first === null) {
      throw new SamlCageError(CODE.INVALID_INPUT, 'SAML response rejected fail closed because the finding limit was zero or output was truncated');
    }
    throw new SamlCageError(first.code, first.message, { detail: first.detail, path: first.path });
  }
  return report;
}

export function isSafeSamlResponse(input, policyLike) {
  return auditSamlResponse(input, policyLike).safe;
}

export function inspectSamlResponse(input, policyLike) {
  return auditSamlResponse(input, policyLike);
}

const samlcage = Object.freeze({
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
  inspectSamlResponse,
  createReplayGuard,
  auditRelayState,
  isSafeRelayState
});

export default samlcage;
