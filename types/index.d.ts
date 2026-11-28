export const SAMLCAGE_VERSION: '1.0.0';

export interface SamlCageErrorCodes {
  readonly INVALID_INPUT: 'SAMLCAGE_INVALID_INPUT';
  readonly INVALID_OPTIONS: 'SAMLCAGE_INVALID_OPTIONS';
  readonly INPUT_TOO_LARGE: 'SAMLCAGE_INPUT_TOO_LARGE';
  readonly INVALID_BASE64: 'SAMLCAGE_INVALID_BASE64';
  readonly INVALID_DEFLATE: 'SAMLCAGE_INVALID_DEFLATE';
  readonly DECOMPRESSED_TOO_LARGE: 'SAMLCAGE_DECOMPRESSED_TOO_LARGE';
  readonly COMPRESSION_RATIO_EXCEEDED: 'SAMLCAGE_COMPRESSION_RATIO_EXCEEDED';
  readonly XML_MALFORMED: 'SAMLCAGE_XML_MALFORMED';
  readonly XML_DOCTYPE_FORBIDDEN: 'SAMLCAGE_XML_DOCTYPE_FORBIDDEN';
  readonly XML_ENTITY_FORBIDDEN: 'SAMLCAGE_XML_ENTITY_FORBIDDEN';
  readonly XML_EXTERNAL_ID_FORBIDDEN: 'SAMLCAGE_XML_EXTERNAL_ID_FORBIDDEN';
  readonly XML_NOTATION_FORBIDDEN: 'SAMLCAGE_XML_NOTATION_FORBIDDEN';
  readonly XML_ATTLIST_FORBIDDEN: 'SAMLCAGE_XML_ATTLIST_FORBIDDEN';
  readonly XML_ELEMENT_DECLARATION_FORBIDDEN: 'SAMLCAGE_XML_ELEMENT_DECLARATION_FORBIDDEN';
  readonly XML_UNKNOWN_ENTITY: 'SAMLCAGE_XML_UNKNOWN_ENTITY';
  readonly XML_ILLEGAL_CHARACTER: 'SAMLCAGE_XML_ILLEGAL_CHARACTER';
  readonly XML_XINCLUDE_FORBIDDEN: 'SAMLCAGE_XML_XINCLUDE_FORBIDDEN';
  readonly XML_PROCESSING_INSTRUCTION_FORBIDDEN: 'SAMLCAGE_XML_PROCESSING_INSTRUCTION_FORBIDDEN';
  readonly XML_EXTERNAL_SCHEMA_FORBIDDEN: 'SAMLCAGE_XML_EXTERNAL_SCHEMA_FORBIDDEN';
  readonly XML_DUPLICATE_ATTRIBUTE: 'SAMLCAGE_XML_DUPLICATE_ATTRIBUTE';
  readonly XML_PROTOTYPE_KEY: 'SAMLCAGE_XML_PROTOTYPE_KEY';
  readonly XML_RESOURCE_LIMIT: 'SAMLCAGE_XML_RESOURCE_LIMIT';
  readonly XML_ENCODING_MISMATCH: 'SAMLCAGE_XML_ENCODING_MISMATCH';
  readonly XML_UNSAFE_CHARACTER: 'SAMLCAGE_XML_UNSAFE_CHARACTER';
  readonly RESPONSE_ROOT_INVALID: 'SAMLCAGE_RESPONSE_ROOT_INVALID';
  readonly RESPONSE_NAMESPACE_INVALID: 'SAMLCAGE_RESPONSE_NAMESPACE_INVALID';
  readonly ASSERTION_NAMESPACE_INVALID: 'SAMLCAGE_ASSERTION_NAMESPACE_INVALID';
  readonly SIGNATURE_NAMESPACE_INVALID: 'SAMLCAGE_SIGNATURE_NAMESPACE_INVALID';
  readonly ASSERTION_MISSING: 'SAMLCAGE_ASSERTION_MISSING';
  readonly MULTIPLE_ASSERTIONS: 'SAMLCAGE_MULTIPLE_ASSERTIONS';
  readonly ASSERTION_WRAPPER_LOCATION: 'SAMLCAGE_ASSERTION_WRAPPER_LOCATION';
  readonly ASSERTION_UNTRUSTED_CONTAINER: 'SAMLCAGE_ASSERTION_UNTRUSTED_CONTAINER';
  readonly ASSERTION_UNSIGNED: 'SAMLCAGE_ASSERTION_UNSIGNED';
  readonly SIGNATURE_MISSING: 'SAMLCAGE_SIGNATURE_MISSING';
  readonly MULTIPLE_SIGNATURES: 'SAMLCAGE_MULTIPLE_SIGNATURES';
  readonly SIGNATURE_LOCATION_INVALID: 'SAMLCAGE_SIGNATURE_LOCATION_INVALID';
  readonly SIGNED_INFO_INVALID: 'SAMLCAGE_SIGNED_INFO_INVALID';
  readonly SIGNATURE_REFERENCE_MISSING: 'SAMLCAGE_SIGNATURE_REFERENCE_MISSING';
  readonly SIGNATURE_REFERENCE_MULTIPLE: 'SAMLCAGE_SIGNATURE_REFERENCE_MULTIPLE';
  readonly SIGNATURE_REFERENCE_URI_INVALID: 'SAMLCAGE_SIGNATURE_REFERENCE_URI_INVALID';
  readonly SIGNATURE_REFERENCE_EXTERNAL: 'SAMLCAGE_SIGNATURE_REFERENCE_EXTERNAL';
  readonly SIGNATURE_REFERENCE_TARGET_MISSING: 'SAMLCAGE_SIGNATURE_REFERENCE_TARGET_MISSING';
  readonly SIGNATURE_REFERENCE_TARGET_MISMATCH: 'SAMLCAGE_SIGNATURE_REFERENCE_TARGET_MISMATCH';
  readonly SIGNATURE_REFERENCE_AMBIGUOUS: 'SAMLCAGE_SIGNATURE_REFERENCE_AMBIGUOUS';
  readonly SIGNATURE_VALUE_MISSING: 'SAMLCAGE_SIGNATURE_VALUE_MISSING';
  readonly SIGNATURE_VALUE_INVALID: 'SAMLCAGE_SIGNATURE_VALUE_INVALID';
  readonly DIGEST_VALUE_MISSING: 'SAMLCAGE_DIGEST_VALUE_MISSING';
  readonly DIGEST_VALUE_INVALID: 'SAMLCAGE_DIGEST_VALUE_INVALID';
  readonly DUPLICATE_ID: 'SAMLCAGE_DUPLICATE_ID';
  readonly DUPLICATE_ID_CASE_INSENSITIVE: 'SAMLCAGE_DUPLICATE_ID_CASE_INSENSITIVE';
  readonly EMPTY_ID: 'SAMLCAGE_EMPTY_ID';
  readonly ID_INVALID: 'SAMLCAGE_ID_INVALID';
  readonly ID_ATTRIBUTE_AMBIGUOUS: 'SAMLCAGE_ID_ATTRIBUTE_AMBIGUOUS';
  readonly TRANSFORM_MISSING_ENVELOPED: 'SAMLCAGE_TRANSFORM_MISSING_ENVELOPED';
  readonly TRANSFORM_DANGEROUS: 'SAMLCAGE_TRANSFORM_DANGEROUS';
  readonly TRANSFORM_UNSUPPORTED: 'SAMLCAGE_TRANSFORM_UNSUPPORTED';
  readonly CANONICALIZATION_UNSUPPORTED: 'SAMLCAGE_CANONICALIZATION_UNSUPPORTED';
  readonly SIGNATURE_ALGORITHM_WEAK: 'SAMLCAGE_SIGNATURE_ALGORITHM_WEAK';
  readonly DIGEST_ALGORITHM_WEAK: 'SAMLCAGE_DIGEST_ALGORITHM_WEAK';
  readonly SIGNATURE_ALGORITHM_UNSUPPORTED: 'SAMLCAGE_SIGNATURE_ALGORITHM_UNSUPPORTED';
  readonly DIGEST_ALGORITHM_UNSUPPORTED: 'SAMLCAGE_DIGEST_ALGORITHM_UNSUPPORTED';
  readonly RETRIEVAL_METHOD_SSRF: 'SAMLCAGE_RETRIEVAL_METHOD_SSRF';
  readonly RETRIEVAL_METHOD_FORBIDDEN: 'SAMLCAGE_RETRIEVAL_METHOD_FORBIDDEN';
  readonly PROTOTYPE_KEY: 'SAMLCAGE_PROTOTYPE_KEY';
  readonly NAMEID_COMMENT_TRUNCATION: 'SAMLCAGE_NAMEID_COMMENT_TRUNCATION';
  readonly IDENTITY_COMMENT: 'SAMLCAGE_IDENTITY_COMMENT';
  readonly IDENTITY_CDATA: 'SAMLCAGE_IDENTITY_CDATA';
  readonly MULTIPLE_NAMEID: 'SAMLCAGE_MULTIPLE_NAMEID';
  readonly NAMEID_MISSING: 'SAMLCAGE_NAMEID_MISSING';
  readonly MULTIPLE_ISSUER: 'SAMLCAGE_MULTIPLE_ISSUER';
  readonly ISSUER_MISSING: 'SAMLCAGE_ISSUER_MISSING';
  readonly ISSUER_MISMATCH: 'SAMLCAGE_ISSUER_MISMATCH';
  readonly IDENTITY_WHITESPACE: 'SAMLCAGE_IDENTITY_WHITESPACE';
  readonly IDENTITY_UNSAFE_CHARACTERS: 'SAMLCAGE_IDENTITY_UNSAFE_CHARACTERS';
  readonly IDENTITY_ELEMENT_UNTRUSTED_LOCATION: 'SAMLCAGE_IDENTITY_ELEMENT_UNTRUSTED_LOCATION';
  readonly IDENTITY_NESTED_ELEMENT: 'SAMLCAGE_IDENTITY_NESTED_ELEMENT';
  readonly SAML_ELEMENT_LOCATION_INVALID: 'SAMLCAGE_SAML_ELEMENT_LOCATION_INVALID';
  readonly SUBJECT_MULTIPLE: 'SAMLCAGE_SUBJECT_MULTIPLE';
  readonly AUDIENCE_RESTRICTION_MULTIPLE: 'SAMLCAGE_AUDIENCE_RESTRICTION_MULTIPLE';
  readonly STATUS_MISSING: 'SAMLCAGE_STATUS_MISSING';
  readonly STATUS_NOT_SUCCESS: 'SAMLCAGE_STATUS_NOT_SUCCESS';
  readonly DESTINATION_MISSING: 'SAMLCAGE_DESTINATION_MISSING';
  readonly DESTINATION_MISMATCH: 'SAMLCAGE_DESTINATION_MISMATCH';
  readonly DESTINATION_UNSAFE: 'SAMLCAGE_DESTINATION_UNSAFE';
  readonly AUDIENCE_MISSING: 'SAMLCAGE_AUDIENCE_MISSING';
  readonly AUDIENCE_MISMATCH: 'SAMLCAGE_AUDIENCE_MISMATCH';
  readonly RECIPIENT_MISSING: 'SAMLCAGE_RECIPIENT_MISSING';
  readonly RECIPIENT_MISMATCH: 'SAMLCAGE_RECIPIENT_MISMATCH';
  readonly RECIPIENT_UNSAFE: 'SAMLCAGE_RECIPIENT_UNSAFE';
  readonly INRESPONSETO_MISSING: 'SAMLCAGE_INRESPONSETO_MISSING';
  readonly INRESPONSETO_MISMATCH: 'SAMLCAGE_INRESPONSETO_MISMATCH';
  readonly INRESPONSETO_UNEXPECTED: 'SAMLCAGE_INRESPONSETO_UNEXPECTED';
  readonly CONDITIONS_MISSING: 'SAMLCAGE_CONDITIONS_MISSING';
  readonly CONDITIONS_MULTIPLE: 'SAMLCAGE_CONDITIONS_MULTIPLE';
  readonly TIME_INVALID: 'SAMLCAGE_TIME_INVALID';
  readonly NOTONORAFTER_MISSING: 'SAMLCAGE_NOTONORAFTER_MISSING';
  readonly ASSERTION_EXPIRED: 'SAMLCAGE_ASSERTION_EXPIRED';
  readonly ASSERTION_NOT_YET_VALID: 'SAMLCAGE_ASSERTION_NOT_YET_VALID';
  readonly ASSERTION_LIFETIME_EXCEEDED: 'SAMLCAGE_ASSERTION_LIFETIME_EXCEEDED';
  readonly ISSUEINSTANT_MISSING: 'SAMLCAGE_ISSUEINSTANT_MISSING';
  readonly ISSUEINSTANT_INVALID: 'SAMLCAGE_ISSUEINSTANT_INVALID';
  readonly ISSUEINSTANT_FUTURE: 'SAMLCAGE_ISSUEINSTANT_FUTURE';
  readonly SUBJECT_MISSING: 'SAMLCAGE_SUBJECT_MISSING';
  readonly SUBJECTCONFIRMATION_MISSING: 'SAMLCAGE_SUBJECTCONFIRMATION_MISSING';
  readonly SUBJECTCONFIRMATION_MULTIPLE: 'SAMLCAGE_SUBJECTCONFIRMATION_MULTIPLE';
  readonly SUBJECTCONFIRMATIONDATA_MISSING: 'SAMLCAGE_SUBJECTCONFIRMATIONDATA_MISSING';
  readonly SUBJECTCONFIRMATIONDATA_MULTIPLE: 'SAMLCAGE_SUBJECTCONFIRMATIONDATA_MULTIPLE';
  readonly SUBJECTCONFIRMATION_EXPIRED: 'SAMLCAGE_SUBJECTCONFIRMATION_EXPIRED';
  readonly SUBJECTCONFIRMATION_NOT_YET_VALID: 'SAMLCAGE_SUBJECTCONFIRMATION_NOT_YET_VALID';
  readonly SUBJECTCONFIRMATION_METHOD_UNSUPPORTED: 'SAMLCAGE_SUBJECTCONFIRMATION_METHOD_UNSUPPORTED';
  readonly REPLAY_DETECTED: 'SAMLCAGE_REPLAY_DETECTED';
  readonly REPLAY_CACHE_FULL: 'SAMLCAGE_REPLAY_CACHE_FULL';
  readonly REPLAY_GUARD_INVALID: 'SAMLCAGE_REPLAY_GUARD_INVALID';
  readonly RELAYSTATE_TOO_LONG: 'SAMLCAGE_RELAYSTATE_TOO_LONG';
  readonly RELAYSTATE_CONTROL: 'SAMLCAGE_RELAYSTATE_CONTROL';
  readonly RELAYSTATE_OPEN_REDIRECT: 'SAMLCAGE_RELAYSTATE_OPEN_REDIRECT';
  readonly RELAYSTATE_INVALID_SCHEME: 'SAMLCAGE_RELAYSTATE_INVALID_SCHEME';
  readonly RELAYSTATE_PROTOCOL_RELATIVE: 'SAMLCAGE_RELAYSTATE_PROTOCOL_RELATIVE';
  readonly RELAYSTATE_BACKSLASH: 'SAMLCAGE_RELAYSTATE_BACKSLASH';
  readonly RELAYSTATE_ABSOLUTE_FORBIDDEN: 'SAMLCAGE_RELAYSTATE_ABSOLUTE_FORBIDDEN';
  readonly RELAYSTATE_HOST_NOT_ALLOWED: 'SAMLCAGE_RELAYSTATE_HOST_NOT_ALLOWED';
  readonly RELAYSTATE_CREDENTIALS: 'SAMLCAGE_RELAYSTATE_CREDENTIALS';
  readonly RELAYSTATE_FRAGMENT: 'SAMLCAGE_RELAYSTATE_FRAGMENT';
  readonly RELAYSTATE_INVALID: 'SAMLCAGE_RELAYSTATE_INVALID';
}

export const SAMLCAGE_ERROR_CODES: SamlCageErrorCodes;
export const CODE: SamlCageErrorCodes;
export type SamlCageErrorCode = SamlCageErrorCodes[keyof SamlCageErrorCodes];

export interface SamlCageSeverityLevels {
  readonly CRITICAL: 'critical';
  readonly HIGH: 'high';
  readonly MEDIUM: 'medium';
  readonly LOW: 'low';
  readonly INFO: 'info';
}

export const SAMLCAGE_SEVERITY: SamlCageSeverityLevels;
export type SamlCageSeverity = SamlCageSeverityLevels[keyof SamlCageSeverityLevels];
export type SamlPolicyPresetName = 'strict' | 'enterprise' | 'auditOnly';
export type SamlInputEncoding = 'auto' | 'xml' | 'base64' | 'deflate-base64';
export type SamlHashName = 'md5' | 'sha1' | 'sha224' | 'sha256' | 'sha384' | 'sha512';
export type SamlNowInput = Date | number | string | null;
export type SamlByteInput = Uint8Array | ArrayBuffer | ArrayBufferView;
export type SamlInput = string | SamlByteInput;

export class SamlCageError extends Error {
  constructor(code: SamlCageErrorCode, message: string, details?: { detail?: unknown; path?: string });
  readonly name: 'SamlCageError';
  readonly code: SamlCageErrorCode;
  readonly detail?: unknown;
  readonly path?: string;
  toJSON(): Record<string, unknown>;
}

export interface SamlReplayCheckResult {
  readonly accepted: boolean;
  readonly replay: boolean;
  readonly evicted: number;
  readonly expiresAt: number;
  readonly size: number;
}

export interface SamlReplayLookupResult {
  readonly present: boolean;
  readonly replay: boolean;
  readonly expiresAt: number | null;
  readonly size: number;
  readonly capacityFull: boolean;
}

export type SamlReplayPeekResult = SamlReplayLookupResult;

export interface SamlReplayGuardCheckResultLike {
  readonly replay: boolean;
  readonly capacityFull: boolean;
}

export interface SamlReplayGuardLike {
  check(assertionId: string, nowMs?: number): SamlReplayGuardCheckResultLike;
  checkAndStore(assertionId: string, nowMs?: number): unknown;
}

export interface SamlReplayGuard {
  check(id: string): SamlReplayLookupResult;
  checkAndStore(id: string): SamlReplayCheckResult;
  peek(id: string): SamlReplayPeekResult;
  prune(): number;
  size(): number;
  clear(): void;
  maxEntries(): number;
  ttlSeconds(): number;
}

export interface SamlReplayGuardOptions {
  readonly ttlSeconds?: number;
  readonly maxEntries?: number;
  readonly maxIdLength?: number;
  readonly now?: number | (() => number);
}

export interface SamlPolicyOptions {
  readonly preset?: SamlPolicyPresetName;
  readonly inputEncoding?: SamlInputEncoding;
  readonly maxInputBytes?: number;
  readonly maxXmlBytes?: number;
  readonly maxCompressionRatio?: number;
  readonly maxDepth?: number;
  readonly maxElements?: number;
  readonly maxAttributes?: number;
  readonly maxAttributesPerElement?: number;
  readonly maxTextLength?: number;
  readonly maxAttributeValueLength?: number;
  readonly maxNameLength?: number;
  readonly maxComments?: number;
  readonly maxEntityReferences?: number;
  readonly maxFindings?: number;
  readonly allowMultipleAssertions?: boolean;
  readonly allowIdpInitiated?: boolean;
  readonly requireSignature?: boolean;
  readonly requireStatusSuccess?: boolean;
  readonly requireBearerConfirmation?: boolean;
  readonly requireConditions?: boolean;
  readonly requireIssueInstant?: boolean;
  readonly requireDestination?: boolean;
  readonly requireAudience?: boolean;
  readonly requireRecipient?: boolean;
  readonly requireInResponseTo?: boolean;
  readonly clockSkewSeconds?: number;
  readonly maxAssertionLifetimeSeconds?: number;
  readonly maxSignatures?: number;
  readonly allowRetrievalMethod?: boolean;
  readonly minimumSignatureHash?: SamlHashName;
  readonly minimumDigestHash?: SamlHashName;
  readonly expectedIssuer?: string | null;
  readonly expectedAudience?: string | null;
  readonly expectedDestination?: string | null;
  readonly expectedRecipient?: string | null;
  readonly expectedInResponseTo?: string | null;
  readonly now?: SamlNowInput;
  readonly replayGuard?: SamlReplayGuardLike | null;
  readonly reportOnly?: boolean;
  readonly allowedTransforms?: readonly string[] | null;
  readonly allowedCanonicalizationMethods?: readonly string[] | null;
  readonly allowedSignatureMethods?: readonly string[] | null;
  readonly allowedDigestMethods?: readonly string[] | null;
}

export interface SamlPolicy {
  readonly preset: SamlPolicyPresetName;
  readonly inputEncoding: SamlInputEncoding;
  readonly maxInputBytes: number;
  readonly maxXmlBytes: number;
  readonly maxCompressionRatio: number;
  readonly maxDepth: number;
  readonly maxElements: number;
  readonly maxAttributes: number;
  readonly maxAttributesPerElement: number;
  readonly maxTextLength: number;
  readonly maxAttributeValueLength: number;
  readonly maxNameLength: number;
  readonly maxComments: number;
  readonly maxEntityReferences: number;
  readonly maxFindings: number;
  readonly allowMultipleAssertions: boolean;
  readonly allowIdpInitiated: boolean;
  readonly requireSignature: boolean;
  readonly requireStatusSuccess: boolean;
  readonly requireBearerConfirmation: boolean;
  readonly requireConditions: boolean;
  readonly requireIssueInstant: boolean;
  readonly requireDestination: boolean;
  readonly requireAudience: boolean;
  readonly requireRecipient: boolean;
  readonly requireInResponseTo: boolean;
  readonly clockSkewSeconds: number;
  readonly maxAssertionLifetimeSeconds: number;
  readonly maxSignatures: number;
  readonly allowRetrievalMethod: boolean;
  readonly minimumSignatureHash: SamlHashName;
  readonly minimumDigestHash: SamlHashName;
  readonly expectedIssuer: string | null;
  readonly expectedAudience: string | null;
  readonly expectedDestination: string | null;
  readonly expectedRecipient: string | null;
  readonly expectedInResponseTo: string | null;
  readonly now: null;
  readonly replayGuard: SamlReplayGuardLike | null;
  readonly reportOnly: boolean;
  readonly allowedTransforms: readonly string[] | null;
  readonly allowedCanonicalizationMethods: readonly string[] | null;
  readonly allowedSignatureMethods: readonly string[] | null;
  readonly allowedDigestMethods: readonly string[] | null;
}

export const SAML_POLICIES: {
  readonly strict: SamlPolicy;
  readonly enterprise: SamlPolicy;
  readonly auditOnly: SamlPolicy;
};

export interface SamlFinding {
  readonly code: SamlCageErrorCode;
  readonly severity: SamlCageSeverity;
  readonly message: string;
  readonly path?: string;
  readonly detail?: unknown;
}

export interface SamlAuditStats {
  readonly transport: 'unparsed' | 'xml' | 'base64' | 'deflate-base64';
  readonly inputBytes: number;
  readonly xmlBytes: number;
  readonly compressedBytes: number;
  readonly elements: number;
  readonly assertions: number;
  readonly signatures: number;
  readonly ids: number;
  readonly maxDepthObserved: number;
  readonly attributes: number;
  readonly comments: number;
  readonly cdataSections: number;
}

export interface SamlTopology {
  readonly root: string | null;
  readonly assertions: number;
  readonly signatures: number;
  readonly signedResponse: boolean;
  readonly signedAssertions: number;
}

export interface SamlAuditReport {
  readonly safe: boolean;
  readonly ok: boolean;
  readonly enforced: boolean;
  readonly policy: SamlPolicyPresetName;
  readonly findings: readonly SamlFinding[];
  readonly truncated: boolean;
  readonly totalFindings: number;
  readonly stats: SamlAuditStats;
  readonly topology: SamlTopology;
}

export interface RelayStateOptions {
  readonly maxBytes?: number;
  readonly allowAbsolute?: boolean;
  readonly allowedHosts?: readonly string[];
  readonly allowOpaque?: boolean;
}

export interface RelayStateFinding {
  readonly code: SamlCageErrorCode;
  readonly severity: SamlCageSeverity;
  readonly message: string;
  readonly detail?: unknown;
}

export interface RelayStateAuditReport {
  readonly safe: boolean;
  readonly ok: boolean;
  readonly kind: 'empty' | 'invalid' | 'protocol-relative' | 'dangerous-scheme' | 'absolute' | 'relative' | 'opaque';
  readonly findings: readonly RelayStateFinding[];
  readonly inputBytes: number;
  readonly inputLength: number;
}

export type SamlPolicyInput = SamlPolicyPresetName | SamlPolicyOptions | SamlPolicy;

export function createSamlPolicy(base?: SamlPolicyPresetName, overrides?: SamlPolicyOptions): SamlPolicy;
export function getPolicy(name: SamlPolicyPresetName, overrides?: SamlPolicyOptions): SamlPolicy;
export function auditSamlResponse(input: SamlInput, policy?: SamlPolicyInput): SamlAuditReport;
export function validateSamlResponse(input: SamlInput, policy?: SamlPolicyInput): SamlAuditReport;
export function isSafeSamlResponse(input: SamlInput, policy?: SamlPolicyInput): boolean;
export function inspectSamlResponse(input: SamlInput, policy?: SamlPolicyInput): SamlAuditReport;
export function createReplayGuard(options?: SamlReplayGuardOptions): SamlReplayGuard;
export function auditRelayState(value: string | null | undefined, options?: RelayStateOptions): RelayStateAuditReport;
export function isSafeRelayState(value: string | null | undefined, options?: RelayStateOptions): boolean;

declare const samlcage: {
  readonly SAMLCAGE_VERSION: typeof SAMLCAGE_VERSION;
  readonly SAMLCAGE_ERROR_CODES: typeof SAMLCAGE_ERROR_CODES;
  readonly CODE: typeof CODE;
  readonly SAMLCAGE_SEVERITY: typeof SAMLCAGE_SEVERITY;
  readonly SAML_POLICIES: typeof SAML_POLICIES;
  readonly SamlCageError: typeof SamlCageError;
  readonly createSamlPolicy: typeof createSamlPolicy;
  readonly getPolicy: typeof getPolicy;
  readonly auditSamlResponse: typeof auditSamlResponse;
  readonly validateSamlResponse: typeof validateSamlResponse;
  readonly isSafeSamlResponse: typeof isSafeSamlResponse;
  readonly inspectSamlResponse: typeof inspectSamlResponse;
  readonly createReplayGuard: typeof createReplayGuard;
  readonly auditRelayState: typeof auditRelayState;
  readonly isSafeRelayState: typeof isSafeRelayState;
};

export default samlcage;
