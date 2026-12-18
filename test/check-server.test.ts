import { afterEach, describe, expect, it } from 'vitest';
import { PROFILES, startDemoServer } from '../examples/demo-server.mjs';
import { checkServer } from '../src/checks.js';
import type { CheckOptions, Report, Status } from '../src/types.js';

type Demo = Awaited<ReturnType<typeof startDemoServer>>;
const running: Demo[] = [];

afterEach(async () => {
  await Promise.all(running.splice(0).map((demo) => demo.close()));
});

async function run(
  profile: string,
  extra: Partial<CheckOptions> = {},
): Promise<{ demo: Demo; report: Report }> {
  const demo = await startDemoServer(PROFILES[profile]);
  running.push(demo);
  const report = await checkServer(demo.mcpUrl, { allowHttp: true, timeoutMs: 5000, ...extra });
  return { demo, report };
}

function statusOf(report: Report, id: string): Status | undefined {
  return report.checks.find((check) => check.id === id)?.status;
}

function withTokens(demo: Demo, checkReplay = true): CheckOptions {
  return { refresh: { clientId: demo.clientId, refreshToken: demo.refreshToken, checkReplay } };
}

describe('checkServer against the demo server', () => {
  it('passes a well-configured server with no warnings (read-only checks)', async () => {
    const { report } = await run('good');
    expect(report.summary.fail).toBe(0);
    expect(report.summary.warn).toBe(0);
    expect(statusOf(report, 'rs.https')).toBe('skip'); // loopback HTTP is allowed, not passed
    expect(statusOf(report, 'reg.dcr-register')).toBe('skip');
    expect(statusOf(report, 'token.refresh')).toBe('skip');
    expect(report.discovered.authorizationServer).toBe(new URL(report.target).origin);
  });

  it('passes the opt-in registration, refresh, rotation and replay checks', async () => {
    const demo = await startDemoServer(PROFILES.good);
    running.push(demo);
    const report = await checkServer(demo.mcpUrl, {
      allowHttp: true,
      register: true,
      ...withTokens(demo),
    });
    for (const id of [
      'reg.dcr-register',
      'token.refresh',
      'token.no-store',
      'token.expires-in',
      'token.rotation',
      'token.replay',
    ]) {
      expect(statusOf(report, id), id).toBe('pass');
    }
  });

  it('never puts token values in the report', async () => {
    const demo = await startDemoServer(PROFILES.good);
    running.push(demo);
    const report = await checkServer(demo.mcpUrl, { allowHttp: true, ...withTokens(demo) });
    expect(JSON.stringify(report)).not.toContain(demo.refreshToken);
    expect(JSON.stringify(report)).not.toMatch(/rt_demo_|at_demo_/);
  });

  it.each([
    ['no-401', 'rs.unauthenticated-401', 'fail'],
    ['no-challenge', 'rs.www-authenticate', 'warn'],
    ['no-scope-in-challenge', 'scopes.hint', 'warn'],
    ['root-metadata-only', 'prm.resource', 'warn'],
    ['resource-trailing-slash', 'prm.resource', 'fail'],
    ['issuer-mismatch', 'as.issuer', 'fail'],
    ['no-pkce', 'as.pkce-s256', 'fail'],
    ['plain-pkce-only', 'as.pkce-s256', 'fail'],
    ['offline-access-at-resource', 'scopes.offline-access-at-resource', 'warn'],
    ['no-offline-access', 'as.offline-access', 'warn'],
    ['no-iss', 'as.iss-parameter', 'warn'],
    ['dcr-only', 'reg.mechanism', 'warn'],
    ['no-registration', 'reg.mechanism', 'fail'],
    ['cimd-without-none', 'reg.cimd-public-client', 'warn'],
  ] as const)('profile %s: %s is %s', async (profile, id, expected) => {
    const { report } = await run(profile);
    expect(statusOf(report, id)).toBe(expected);
  });

  it.each([
    ['no-rotation', 'token.rotation', 'fail'],
    ['no-replay-detection', 'token.replay', 'fail'],
    ['cacheable-tokens', 'token.no-store', 'fail'],
  ] as const)('profile %s: %s is %s', async (profile, id, expected) => {
    const demo = await startDemoServer(PROFILES[profile]);
    running.push(demo);
    const report = await checkServer(demo.mcpUrl, { allowHttp: true, ...withTokens(demo) });
    expect(statusOf(report, id)).toBe(expected);
  });

  it('finds metadata through the well-known URL when the challenge has no pointer', async () => {
    const { report } = await run('no-challenge');
    expect(statusOf(report, 'prm.document')).toBe('pass');
    expect(report.discovered.resourceMetadataUrl).toMatch(
      /\/\.well-known\/oauth-protected-resource\/mcp$/,
    );
  });

  it('skips the replay check unless asked, and rejects a used refresh token', async () => {
    const demo = await startDemoServer(PROFILES.good);
    running.push(demo);
    const first = await checkServer(demo.mcpUrl, { allowHttp: true, ...withTokens(demo, false) });
    expect(statusOf(first, 'token.replay')).toBe('skip');
    // The seeded token was rotated by the first run, so it no longer works.
    const second = await checkServer(demo.mcpUrl, { allowHttp: true, ...withTokens(demo, false) });
    expect(statusOf(second, 'token.refresh')).toBe('fail');
    expect(second.checks.find((c) => c.id === 'token.refresh')?.detail).toContain('invalid_grant');
  });

  it('fails plain HTTP on a non-loopback host and skips nothing silently', async () => {
    const report = await checkServer('http://mcp.example.invalid/mcp', {
      timeoutMs: 2000,
      fetch: () => Promise.reject(new TypeError('fetch failed')),
    });
    expect(statusOf(report, 'rs.https')).toBe('fail');
    expect(statusOf(report, 'rs.unauthenticated-401')).toBe('fail');
    expect(statusOf(report, 'prm.document')).toBe('fail');
    expect(statusOf(report, 'as.document')).toBe('skip');
  });

  it('rejects a URL with a fragment', async () => {
    await expect(checkServer('https://mcp.example.com/mcp#x')).rejects.toThrow(TypeError);
  });
});
