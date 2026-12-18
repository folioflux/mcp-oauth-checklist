/** Outcome of one check. `skip` means the check did not apply or was not requested. */
export type Status = 'pass' | 'warn' | 'fail' | 'skip';

/**
 * Where a requirement comes from.
 *
 * - `MUST` and `SHOULD`: the MCP authorization specification or an RFC it builds on.
 * - `HOST`: a documented requirement or behaviour of a specific host (ChatGPT, Claude, Codex,
 *   VS Code or Cursor).
 * - `TIP`: practical advice that no specification or host requires.
 */
export type Requirement = 'MUST' | 'SHOULD' | 'HOST' | 'TIP';

export type Group =
  | 'Resource server'
  | 'Protected resource metadata'
  | 'Authorization server metadata'
  | 'Client registration'
  | 'Tokens';

export interface CheckResult {
  /** Stable identifier, for example `as.pkce-s256`. */
  id: string;
  group: Group;
  title: string;
  status: Status;
  requirement: Requirement;
  /** What was observed, and what to change when the check does not pass. */
  detail: string;
  /** Where the requirement is documented. */
  reference?: string;
}

export interface Discovered {
  resourceMetadataUrl?: string;
  authorizationServer?: string;
  authorizationServerMetadataUrl?: string;
  tokenEndpoint?: string;
  registrationEndpoint?: string;
}

export interface Summary {
  pass: number;
  warn: number;
  fail: number;
  skip: number;
}

export interface Report {
  /** The MCP server URL that was checked. */
  target: string;
  checks: CheckResult[];
  discovered: Discovered;
  summary: Summary;
}

export interface RefreshOptions {
  /** The OAuth client ID that the refresh token was issued to. */
  clientId: string;
  /** A refresh token from a throwaway connection. It is never printed. */
  refreshToken: string;
  /**
   * After a successful refresh, send the replaced refresh token again and expect `invalid_grant`.
   * A server with replay detection may end the whole connection when this happens.
   */
  checkReplay?: boolean;
}

export interface CheckOptions {
  /** Timeout for each HTTP request in milliseconds. Default: 10000. */
  timeoutMs?: number;
  /** Accept `http://` URLs on loopback hosts (localhost, 127.0.0.1, [::1]) for local testing. */
  allowHttp?: boolean;
  /** Send this value in the `MCP-Protocol-Version` header of the unauthenticated request. */
  protocolVersion?: string;
  /** Register a test client through Dynamic Client Registration. This creates a client. */
  register?: boolean;
  /** Exercise the token endpoint with a refresh token. */
  refresh?: RefreshOptions;
  /** Custom fetch implementation, for tests. Defaults to the global `fetch`. */
  fetch?: typeof fetch;
}
