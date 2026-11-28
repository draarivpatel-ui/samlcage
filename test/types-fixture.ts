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
import type { SamlReplayGuard, SamlReplayGuardLike } from 'samlcage';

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
const builtInGuardTypeCheck: SamlReplayGuard = guard;
const builtInAsPolicyGuard: SamlReplayGuardLike = guard;
const storeResult = guard.checkAndStore('assertion-id');
const accepted: boolean = storeResult.accepted;
const storeReplay: boolean = storeResult.replay;
const evicted: number = storeResult.evicted;
const storeExpiresAt: number = storeResult.expiresAt;
const storeSize: number = storeResult.size;
const replayLookup = guard.check('assertion-id');
const replayDetected: boolean = replayLookup.replay;
const replayCapacityFull: boolean = replayLookup.capacityFull;
const replayPresent: boolean = replayLookup.present;
const replayExpiresAt: number | null = replayLookup.expiresAt;
const replayLookupSize: number = replayLookup.size;
const peekResult = guard.peek('assertion-id');
const peekPresent: boolean = peekResult.present;
const peekReplay: boolean = peekResult.replay;
const peekExpiresAt: number | null = peekResult.expiresAt;
const peekSize: number = peekResult.size;
const peekCapacityFull: boolean = peekResult.capacityFull;
const pruned: number = guard.prune();
const currentGuardSize: number = guard.size();
const maxEntries: number = guard.maxEntries();
const ttlSeconds: number = guard.ttlSeconds();
guard.clear();
const minimalCustomReplayGuard = {
  check(assertionId: string) {
    void assertionId;
    return { replay: false, capacityFull: false };
  },
  checkAndStore(assertionId: string) {
    void assertionId;
    return { replay: false, capacityFull: false };
  }
};
const customGuardTypeCheck: SamlReplayGuardLike = minimalCustomReplayGuard;
const builtInPolicy = createSamlPolicy('strict', { replayGuard: guard });
const customPolicy = createSamlPolicy('strict', { replayGuard: minimalCustomReplayGuard });
const customPolicyReport = auditSamlResponse(input, { replayGuard: minimalCustomReplayGuard });
const customPolicyGuard = customPolicy.replayGuard;
if (customPolicyGuard !== null) {
  const customLookup = customPolicyGuard.check('assertion-id');
  const customReplay: boolean = customLookup.replay;
  const customCapacityFull: boolean = customLookup.capacityFull;
  void customReplay;
  void customCapacityFull;
}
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
void builtInGuardTypeCheck;
void builtInAsPolicyGuard;
void storeReplay;
void evicted;
void storeExpiresAt;
void storeSize;
void replayDetected;
void replayCapacityFull;
void replayPresent;
void replayExpiresAt;
void replayLookupSize;
void peekPresent;
void peekReplay;
void peekExpiresAt;
void peekSize;
void peekCapacityFull;
void pruned;
void currentGuardSize;
void maxEntries;
void ttlSeconds;
void customGuardTypeCheck;
void builtInPolicy;
void customPolicyReport;
void relay;
void relaySafe;
void enterprise;
void defaultVersion;
void code;
