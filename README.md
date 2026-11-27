# samlcage

`samlcage` is a zero-dependency SAML 2.0 security firewall for Node.js service providers. It audits a SAML Response before signature verification and rejects the document structures behind classic SAML authentication bypasses.

It defends against:

- XML Signature Wrapping topologies XSW 1 through XSW 8
- duplicate and case-variant XML ID confusion
- missing, empty, external, multiple, ambiguous, and non-enclosing XMLDSig references
- XSLT and XPath signature transforms
- weak, symmetric-HMAC, unknown, and non-canonical signature and digest algorithms
- external `KeyInfo` `RetrievalMethod` SSRF
- XXE, DTDs, entity expansion, XInclude, external schema locations, and processing instructions
- comment-truncation and CDATA injection in `NameID` and other identity-bearing elements, including CVE-2017-11427
- issuer, audience, destination, recipient, status, and `InResponseTo` confusion
- expired, not-yet-valid, and effectively immortal assertions
- assertion replay through a bounded TTL replay guard
- unsafe `RelayState` open redirects and terminal-control injection
- base64 and raw-deflate decompression bombs

## Important trust boundary

`samlcage` is a pre-verification firewall and policy validator. It intentionally does not replace cryptographic XMLDSig verification, certificate chain validation, or IdP key pinning. A safe result means the XML is structurally unambiguous and ready for cryptographic verification by a carefully configured SAML implementation. It does not mean a signature is cryptographically valid.

The correct order is:

1. Run `validateSamlResponse` or reject when `auditSamlResponse` is unsafe.
2. Verify XMLDSig cryptography with pinned IdP keys in the existing SAML stack.
3. Re-check application authorization and session policy.

## Install

```sh
npm install samlcage
```

Node.js 18 or newer is required. There are no runtime or development dependencies.

## Quick start

```js
import { validateSamlResponse } from 'samlcage';

const report = validateSamlResponse(samlResponseBase64, {
  preset: 'strict',
  inputEncoding: 'base64',
  expectedIssuer: 'https://idp.example.test/metadata',
  expectedAudience: 'https://sp.example.test/metadata',
  expectedDestination: 'https://sp.example.test/acs',
  expectedInResponseTo: 'request-id-from-your-sp-session',
  now: new Date()
});

if (!report.safe) throw new Error('unreachable in enforce mode');
```

`validateSamlResponse` throws a typed `SamlCageError` on the first blocking finding. `auditSamlResponse` returns every bounded finding without throwing for hostile input. `isSafeSamlResponse` returns only the boolean result.

```js
import { auditSamlResponse } from 'samlcage';

const report = auditSamlResponse(xml, { preset: 'auditOnly' });
if (!report.safe) {
  for (const finding of report.findings) {
    console.error(finding.code, finding.severity, finding.path);
  }
}
```

## Inputs

The firewall accepts:

- raw SAML XML strings
- UTF-8 `Uint8Array`, `Buffer`, `ArrayBuffer`, and other array-buffer views
- canonical base64 SAMLResponse values
- HTTP-Redirect binding values using raw deflate plus base64

`inputEncoding` can be `auto`, `xml`, `base64`, or `deflate-base64`. Auto mode recognizes XML first, then base64 XML, then raw-deflate base64. Decompression is bounded by byte and ratio caps.

Base64 input is intentionally strict. Embedded whitespace, missing padding, and non-canonical padding are rejected because transport ambiguity is a parser differential.

## Policies

Use `strict` unless a compatibility requirement forces otherwise.

- `strict`: one assertion, exact bearer correlation, an exact allowlist of modern asymmetric SHA-2 signature methods and SHA-2 digest methods, tight time windows, strict response structure
- `enterprise`: wider byte and time limits, optional IdP-initiated support when explicitly enabled, the same exact modern algorithm allowlist
- `auditOnly`: reports findings without throwing from `validateSamlResponse`; the report still correctly says `safe: false`

```js
import { getPolicy } from 'samlcage';

const policy = getPolicy('enterprise', {
  allowIdpInitiated: true,
  clockSkewSeconds: 120,
  expectedAudience: 'https://sp.example.test/metadata'
});
```

Policies are deeply frozen copies. Caller-owned override objects are not frozen or mutated.

Useful limits include `maxInputBytes`, `maxXmlBytes`, `maxDepth`, `maxElements`, `maxAttributes`, `maxAttributesPerElement`, `maxTextLength`, `maxComments`, `maxCompressionRatio`, and `maxFindings`. Setting `maxFindings` to zero is fail-closed: any finding makes the response unsafe even though no finding detail is emitted.

## Signature wrapping defense

The firewall builds a namespace-aware tree and exact parent-child paths. It checks that:

- every XML ID-like attribute is unique and uses a strict ASCII NCName shape
- case-insensitive, whitespace, percent-encoding, leading-digit, and colon ID collisions cannot exploit parser differentials
- a `Signature` is a direct child of the exact `Response` or `Assertion` it references
- XMLDSig and SAML security elements must use their correct namespace URIs even when prefixes are valid
- each `SignedInfo` has exactly one same-document `Reference`
- the reference target exists exactly once and is the enclosing response or assertion
- no assertion is hidden in `Extensions`, `Advice`, `Object`, or `Signature`
- every assertion is covered structurally by a response or assertion signature
- multiple assertions and multiple signatures are rejected unless explicitly configured
- `SignatureValue`, `DigestValue`, `DigestMethod`, and transform elements must occupy their exact XMLDSig schema positions
- transforms and canonicalization methods are exact-match allowlisted; HMAC and unknown algorithm URIs are rejected
- transforms are limited to enveloped signature and canonicalization transforms

These structural checks are necessary before cryptographic verification because XSW attacks exploit the gap between the bytes a verifier signs and the elements an application later reads.

## Identity injection defense

XML comments and CDATA inside `NameID`, `Issuer`, `Audience`, `AttributeValue`, `StatusCode`, and `AuthnContextClassRef` are reported. In particular, this blocks comment-truncation attacks such as splitting a victim identity and attacker-controlled suffix across an XML comment.

The firewall also detects multiple `NameID`, `Issuer`, `Subject`, or `AudienceRestriction` elements, missing issuers, response and assertion issuer mismatch, nested elements inside simple identity values, hidden control characters, bidirectional formatting characters, and whitespace spoofing.

## Time, audience, and replay validation

The validator checks exact destination, recipient, audience, issuer, status, and `InResponseTo` values. Nested non-success status codes cannot hide under a top-level success status. Time values must be bounded XML dateTime values. `NotBefore`, `NotOnOrAfter`, `SubjectConfirmationData` including its optional `NotBefore`, clock skew, and maximum assertion lifetime are enforced.

```js
import { createReplayGuard, validateSamlResponse } from 'samlcage';

const replayGuard = createReplayGuard({
  ttlSeconds: 300,
  maxEntries: 10000
});

validateSamlResponse(xml, {
  replayGuard,
  expectedInResponseTo: 'request-id',
  expectedDestination: 'https://sp.example.test/acs'
});
```

The replay guard is bounded. Expired entries are removed, and the oldest entries are evicted when the configured capacity is reached.

## RelayState validation

```js
import { auditRelayState } from 'samlcage';

const relative = auditRelayState('/after-login');
const absolute = auditRelayState('https://app.example.test/after-login', {
  allowAbsolute: true,
  allowedHosts: ['app.example.test']
});
```

The default policy accepts empty values, root-relative paths, and bounded opaque tokens. It rejects protocol-relative URLs, dangerous schemes, credentials, fragments, malformed percent encoding, backslashes, CRLF, control characters, bidirectional controls, and oversized values. Percent encoding is decoded repeatedly before those checks so encoded or multiply-encoded control characters and dangerous schemes cannot bypass validation.

## CLI

```sh
samlcage audit response.xml \
  --issuer https://idp.example.test/metadata \
  --audience https://sp.example.test/metadata \
  --destination https://sp.example.test/acs \
  --in-response-to request-id \
  --now 2026-01-01T00:01:30Z

samlcage audit --base64 --json < response.b64
samlcage inspect response.xml
samlcage audit-relay-state '/after-login'
```

Exit code 0 means safe. Exit code 1 means unsafe or invalid. Exit code 2 means CLI usage error. CLI output is terminal-neutralized and does not print raw XML, certificate material, or signature values.

## CommonJS and TypeScript

```js
const { auditSamlResponse } = require('samlcage');
```

The package publishes ESM, generated CommonJS, and complete TypeScript declarations with identical runtime behavior.

## Security model notes

- SAML XML must be UTF-8; invalid or unpaired-surrogate input is rejected instead of lossy re-decoded.
- Destination and recipient URLs must be canonical HTTPS URL strings without whitespace, encoded controls, backslashes, credentials, or fragments.
- DTDs and custom entities are never required by SAML Responses and are forbidden.
- External schema and key resolution is forbidden.
- Error messages and reports never include raw XML documents or private key material.
- Public report objects are frozen. Input objects and caller-owned policy objects are never frozen or mutated.
- The core is offline and deterministic when `now` is supplied.
