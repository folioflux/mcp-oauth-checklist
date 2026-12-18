import { parseArgs } from 'node:util';
import { checkServer } from './checks.js';
import { formatJson, formatText } from './format.js';
import type { CheckOptions } from './types.js';
import { parseHttpUrl } from './urls.js';

export const VERSION = '0.1.0';

export const HELP = `Usage: mcp-oauth-check <mcp-server-url> [options]

Check a remote MCP server's OAuth setup: discovery, authorization server
metadata, PKCE, client registration and, on request, refresh token rotation.

By default it only reads: one MCP request without a token, then GET requests
for metadata documents.

Options:
  --json                    Print the report as JSON.
  --verbose                 Show details for passing and skipped checks too.
  --allow-http              Accept http:// on localhost, 127.0.0.1 and [::1]
                            (local testing only).
  --timeout <ms>            Timeout per request in milliseconds (default 10000).
  --protocol-version <ver>  Send this MCP-Protocol-Version header on the request
                            without a token.
  --register                Register a test client through Dynamic Client
                            Registration. This creates a client on your server.
  --refresh                 Exchange a refresh token at the token endpoint.
                            Reads MCP_CLIENT_ID and MCP_REFRESH_TOKEN from the
                            environment. Use a throwaway connection.
  --check-replay            With --refresh: send the replaced refresh token
                            again and expect invalid_grant. A server with
                            replay detection may end the whole connection.
  -h, --help                Show this help.
  -v, --version             Show the version.

Exit codes: 0 no failed checks, 1 at least one failed check, 2 usage error.
`;

export interface Io {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  env: Record<string, string | undefined>;
  fetch?: typeof fetch;
}

/** Run the CLI. Returns the process exit code. */
export async function main(argv: string[], io: Io): Promise<number> {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        json: { type: 'boolean' },
        verbose: { type: 'boolean' },
        'allow-http': { type: 'boolean' },
        timeout: { type: 'string' },
        'protocol-version': { type: 'string' },
        register: { type: 'boolean' },
        refresh: { type: 'boolean' },
        'check-replay': { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
        version: { type: 'boolean', short: 'v' },
      },
    });
  } catch (error) {
    return usageError(io, error instanceof Error ? error.message : String(error));
  }
  const { values, positionals } = parsed;

  if (values.help === true) {
    io.stdout(HELP);
    return 0;
  }
  if (values.version === true) {
    io.stdout(`${VERSION}\n`);
    return 0;
  }
  if (positionals.length !== 1) {
    return usageError(io, 'Give exactly one MCP server URL.');
  }
  const [target = ''] = positionals;
  const url = parseHttpUrl(target);
  if (url?.hash !== '') {
    return usageError(io, `Not an absolute http(s) URL without a fragment: ${target}`);
  }

  const options: CheckOptions = {
    allowHttp: values['allow-http'] ?? false,
    register: values.register ?? false,
    protocolVersion: values['protocol-version'],
    fetch: io.fetch,
  };
  if (values.timeout !== undefined) {
    const timeoutMs = Number(values.timeout);
    if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) {
      return usageError(io, '--timeout must be a positive whole number of milliseconds.');
    }
    options.timeoutMs = timeoutMs;
  }
  if (values['check-replay'] === true && values.refresh !== true) {
    return usageError(io, '--check-replay needs --refresh.');
  }
  if (values.refresh === true) {
    const clientId = io.env.MCP_CLIENT_ID;
    const refreshToken = io.env.MCP_REFRESH_TOKEN;
    if (
      clientId === undefined ||
      clientId === '' ||
      refreshToken === undefined ||
      refreshToken === ''
    ) {
      return usageError(
        io,
        '--refresh needs MCP_CLIENT_ID and MCP_REFRESH_TOKEN in the environment (not as flags, so they stay out of shell history).',
      );
    }
    options.refresh = { clientId, refreshToken, checkReplay: values['check-replay'] ?? false };
  }

  const report = await checkServer(target, options);
  io.stdout(
    values.json === true
      ? formatJson(report)
      : formatText(report, { verbose: values.verbose ?? false }),
  );
  return report.summary.fail > 0 ? 1 : 0;
}

function usageError(io: Io, message: string): number {
  io.stderr(`mcp-oauth-check: ${message}\nRun mcp-oauth-check --help for usage.\n`);
  return 2;
}
