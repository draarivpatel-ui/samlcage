import { auditRelayState, createReplayGuard } from '../src/index.mjs';

const guard = createReplayGuard({ ttlSeconds: 300, maxEntries: 1000, now: 1767225660000 });
console.log('first assertion accepted:', guard.checkAndStore('assertion-1').accepted);
console.log('replayed assertion accepted:', guard.checkAndStore('assertion-1').accepted);

for (const relayState of ['/after-login', '//evil.example.test', 'javascript:alert(1)']) {
  const report = auditRelayState(relayState);
  console.log(relayState, report.safe ? 'safe' : report.findings.map((finding) => finding.code).join(','));
}
