# Security policy

## Reporting a vulnerability

Please do not open a public issue for a vulnerability report. Use a private GitHub Security Advisory for this repository.

Include:

- the exact input shape or API call, with secrets removed
- the expected classification or policy result
- the actual result
- the Node.js version and operating system
- whether the issue depends on XML parser differentials, XMLDSig topology, identity comparison, compression, replay state, or RelayState validation

## Scope

In scope:

- XML Signature Wrapping topology bypasses
- duplicate or case-variant XML ID confusion
- unsigned or wrongly signed assertion acceptance
- XSLT, XPath, weak digest, or weak signature algorithm acceptance
- XXE, entity expansion, XInclude, external schema resolution, or processing instruction bypasses
- comment-truncation or CDATA identity injection
- destination, audience, recipient, issuer, status, or `InResponseTo` validation bypasses
- replay guard memory or TTL bypasses
- decompression byte or ratio cap bypasses
- CLI injection or terminal-control output

Out of scope:

- cryptographic verification of XML signatures, which is deliberately outside this package
- certificate chain validation or IdP key rollover policy
- attacks that require the caller to disable an explicit protection exactly as documented
- framework behavior after a response has been accepted by the caller

## Supported versions

Only the latest release line receives security fixes.
