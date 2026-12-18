// Run the built checker (dist/) against every demo profile and confirm it flags what each
// profile breaks. Build first: pnpm run build && pnpm run examples

import { checkServer } from '../dist/index.js';
import { PROFILES, startDemoServer } from './demo-server.mjs';

/** For each profile: the check that must flag it, and how. `good` must have no warnings. */
const EXPECTED = {
  good: undefined,
  'no-401': ['rs.unauthenticated-401', 'fail'],
  'no-challenge': ['rs.www-authenticate', 'warn'],
  'no-scope-in-challenge': ['scopes.hint', 'warn'],
  'root-metadata-only': ['prm.resource', 'warn'],
  'resource-trailing-slash': ['prm.resource', 'fail'],
  'issuer-mismatch': ['as.issuer', 'fail'],
  'no-pkce': ['as.pkce-s256', 'fail'],
  'plain-pkce-only': ['as.pkce-s256', 'fail'],
  'offline-access-at-resource': ['scopes.offline-access-at-resource', 'warn'],
  'no-offline-access': ['as.offline-access', 'warn'],
  'no-iss': ['as.iss-parameter', 'warn'],
  'dcr-only': ['reg.mechanism', 'warn'],
  'no-registration': ['reg.mechanism', 'fail'],
  'cimd-without-none': ['reg.cimd-public-client', 'warn'],
  'no-rotation': ['token.rotation', 'fail'],
  'no-replay-detection': ['token.replay', 'fail'],
  'cacheable-tokens': ['token.no-store', 'fail'],
};

let failures = 0;
for (const [name, options] of Object.entries(PROFILES)) {
  const demo = await startDemoServer(options);
  try {
    const report = await checkServer(demo.mcpUrl, {
      allowHttp: true,
      register: true,
      refresh: { clientId: demo.clientId, refreshToken: demo.refreshToken, checkReplay: true },
    });
    const expected = EXPECTED[name];
    const flagged = report.checks.filter((c) => c.status === 'fail' || c.status === 'warn');
    let ok;
    let note;
    if (expected === undefined) {
      ok = flagged.length === 0;
      note = ok ? 'no failures or warnings' : `unexpected: ${flagged.map((c) => c.id).join(', ')}`;
    } else {
      const [id, status] = expected;
      ok = report.checks.some((c) => c.id === id && c.status === status);
      note = `${id} -> ${status}`;
    }
    if (!ok) failures++;
    console.log(`${ok ? 'ok  ' : 'FAIL'}  ${name.padEnd(28)} ${note}`);
  } finally {
    await demo.close();
  }
}

if (failures > 0) {
  console.error(`\n${failures} example(s) did not behave as expected.`);
  process.exitCode = 1;
} else {
  console.log(`\nAll ${Object.keys(PROFILES).length} profiles behaved as expected.`);
}
