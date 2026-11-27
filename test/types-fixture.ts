import samlcage, {
  SAMLCAGE_VERSION,
  SamlCageError,
  auditRelayState,
  auditSamlResponse,
  createReplayGuard,
  createSamlPolicy,
  getPolicy,
  inspectSamlResponse,
  isSafeRelayState,
  isSafeSamlResponse,
  validateSamlResponse
} from 'samlcage';

const version: string = SAMLCAGE_VERSION;
const policy = createSamlPolicy('strict', {
  expectedIssuer: 'https://idp.example.test/metadata',
  expectedAudience: 'https://sp.example.test/metadata',
  expectedDestination: 'https://sp.example.test/acs',
  expectedInResponseTo: 'request-1',
  now: '2026-01-01T00:01:30Z'
});
const input = '<samlp:Response />';
const report = auditSamlResponse(input, policy);
const safe: boolean = report.safe;
const findingCount: number = report.totalFindings;
const inspected = inspectSamlResponse(input, policy);
const valid = validateSamlResponse(input, 'auditOnly');
const yes: boolean = isSafeSamlResponse(input, policy);
const guard = createReplayGuard({ ttlSeconds: 60, maxEntries: 2, now: 1000 });
const accepted: boolean = guard.checkAndStore('assertion-id').accepted;
const relay = auditRelayState('token');
const relaySafe: boolean = isSafeRelayState('token');
const enterprise = getPolicy('enterprise');
const defaultVersion: string = samlcage.SAMLCAGE_VERSION;
const error = new SamlCageError('SAMLCAGE_INVALID_INPUT', 'example');
const code: string = error.code;
void version;
void safe;
void findingCount;
void inspected;
void valid;
void yes;
void accepted;
void relay;
void relaySafe;
void enterprise;
void defaultVersion;
void code;
