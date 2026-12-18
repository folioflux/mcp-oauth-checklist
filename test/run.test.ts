import { afterEach, describe, expect, it } from 'vitest';
import { PROFILES, startDemoServer } from '../examples/demo-server.mjs';
import { main, type Io } from '../src/run.js';
import type { Report } from '../src/types.js';

type Demo = Awaited<ReturnType<typeof startDemoServer>>;
const running: Demo[] = [];

afterEach(async () => {
  await Promise.all(running.splice(0).map((demo) => demo.close()));
});

function capture(env: Record<string, string | undefined> = {}): {
  io: Io;
  out: () => string;
  err: () => string;
} {
  let out = '';
  let err = '';
  return {
    io: {
      stdout: (text) => {
        out += text;
      },
      stderr: (text) => {
        err += text;
      },
      env,
    },
    out: () => out,
    err: () => err,
  };
}

describe('mcp-oauth-check CLI', () => {
  it('prints help and the version', async () => {
    const help = capture();
    expect(await main(['--help'], help.io)).toBe(0);
    expect(help.out()).toContain('Usage: mcp-oauth-check <mcp-server-url>');
    const version = capture();
    expect(await main(['--version'], version.io)).toBe(0);
    expect(version.out()).toBe('0.1.0\n');
  });

  it.each([
    [[], 'exactly one MCP server URL'],
    [['not a url'], 'Not an absolute http(s) URL'],
    [['https://a.example/mcp', '--timeout', '-5'], '--timeout'],
    [['https://a.example/mcp', '--check-replay'], '--check-replay needs --refresh'],
    [['https://a.example/mcp', '--refresh'], 'MCP_CLIENT_ID and MCP_REFRESH_TOKEN'],
    [['https://a.example/mcp', '--unknown'], 'Unknown option'],
  ])('exits 2 on usage errors: %j', async (argv, message) => {
    const { io, err } = capture();
    expect(await main(argv, io)).toBe(2);
    expect(err()).toContain(message);
  });

  it('exits 0 and prints a text report for a good server', async () => {
    const demo = await startDemoServer(PROFILES.good);
    running.push(demo);
    const { io, out } = capture();
    expect(await main([demo.mcpUrl, '--allow-http'], io)).toBe(0);
    expect(out()).toContain(`mcp-oauth-check ${demo.mcpUrl}`);
    expect(out()).toContain('Result: READY (0 failed, 0 warnings');
  });

  it('exits 1 and explains the failure for a broken server', async () => {
    const demo = await startDemoServer(PROFILES['no-pkce']);
    running.push(demo);
    const { io, out } = capture();
    expect(await main([demo.mcpUrl, '--allow-http'], io)).toBe(1);
    expect(out()).toContain('FAIL  PKCE with S256 is advertised');
    expect(out()).toContain('code_challenge_methods_supported is missing');
    expect(out()).toContain('Result: NOT READY');
  });

  it('reads refresh credentials from the environment and prints JSON', async () => {
    const demo = await startDemoServer(PROFILES.good);
    running.push(demo);
    const { io, out } = capture({
      MCP_CLIENT_ID: demo.clientId,
      MCP_REFRESH_TOKEN: demo.refreshToken,
    });
    expect(
      await main([demo.mcpUrl, '--allow-http', '--refresh', '--check-replay', '--json'], io),
    ).toBe(0);
    const report = JSON.parse(out()) as Report;
    expect(report.checks.find((c) => c.id === 'token.replay')?.status).toBe('pass');
    expect(out()).not.toContain(demo.refreshToken);
  });
});
