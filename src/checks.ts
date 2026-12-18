import { type HttpResult, type JsonObject, request, safeText, stringArray } from './http.js';
import { REF } from './references.js';
import type {
  CheckOptions,
  CheckResult,
  Discovered,
  Group,
  Report,
  Requirement,
  Status,
  Summary,
} from './types.js';
import {
  authorizationServerMetadataUrls,
  classifyTransport,
  parseHttpUrl,
  protectedResourceMetadataUrls,
  sameResourceLoosely,
} from './urls.js';
import { type Challenge, findBearerChallenge } from './www-authenticate.js';

const DEFAULT_TIMEOUT_MS = 10_000;
const DAY_SECONDS = 86_400;

class Results {
  readonly list: CheckResult[] = [];

  add(
    id: string,
    group: Group,
    title: string,
    requirement: Requirement,
    status: Status,
    detail: string,
    reference?: string,
  ): void {
    this.list.push({ id, group, title, requirement, status, detail, reference });
  }
}

interface Context {
  target: string;
  serverUrl: URL;
  allowHttp: boolean;
  get: (url: string) => Promise<HttpResult>;
  post: (url: string, headers: Record<string, string>, body: string) => Promise<HttpResult>;
  results: Results;
  discovered: Discovered;
}

/**
 * Check an MCP server's OAuth setup against the MCP authorization spec and documented host
 * requirements.
 *
 * By default only read-only requests are made: one unauthenticated MCP request and GET requests
 * for metadata documents. Client registration and token requests run only when asked for in
 * `options`.
 *
 * @throws TypeError when `target` is not an absolute http(s) URL without a fragment.
 */
export async function checkServer(target: string, options: CheckOptions = {}): Promise<Report> {
  const serverUrl = parseHttpUrl(target);
  if (serverUrl?.hash !== '') {
    throw new TypeError(`Not an absolute http(s) URL without a fragment: ${target}`);
  }
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const fetchImpl = options.fetch ?? globalThis.fetch;
  const ctx: Context = {
    target,
    serverUrl,
    allowHttp: options.allowHttp ?? false,
    get: (url) => request(url, { timeoutMs, fetch: fetchImpl }),
    post: (url, headers, body) =>
      request(url, { method: 'POST', headers, body, timeoutMs, fetch: fetchImpl }),
    results: new Results(),
    discovered: {},
  };

  const challenge = await checkResourceServer(ctx, options.protocolVersion);
  const prm = await checkProtectedResourceMetadata(ctx, challenge);
  const as = await checkAuthorizationServerMetadata(ctx, prm);
  await checkClientRegistration(ctx, as, options.register ?? false);
  await checkTokens(ctx, as, options);

  return {
    target,
    checks: ctx.results.list,
    discovered: ctx.discovered,
    summary: summarize(ctx.results.list),
  };
}

function summarize(checks: CheckResult[]): Summary {
  const summary: Summary = { pass: 0, warn: 0, fail: 0, skip: 0 };
  for (const check of checks) summary[check.status]++;
  return summary;
}

function describeResponse(result: HttpResult): string {
  if (result.status === 0) return result.error ?? 'request failed';
  if (result.status !== 200) return `HTTP ${result.status}`;
  return result.error ?? 'HTTP 200';
}

// ---------------------------------------------------------------------------------------------
// Resource server

interface ChallengeInfo {
  status: number;
  bearer?: Challenge;
}

async function checkResourceServer(ctx: Context, protocolVersion?: string): Promise<ChallengeInfo> {
  const G: Group = 'Resource server';
  const { results } = ctx;

  const transport = classifyTransport(ctx.target, ctx.allowHttp);
  if (transport === 'https') {
    results.add(
      'rs.https',
      G,
      'Server URL uses HTTPS',
      'MUST',
      'pass',
      ctx.target,
      REF.specTransport,
    );
  } else if (transport === 'loopback-http') {
    results.add(
      'rs.https',
      G,
      'Server URL uses HTTPS',
      'MUST',
      'skip',
      'Plain HTTP accepted on loopback for local testing (--allow-http). Use HTTPS in production.',
      REF.specTransport,
    );
  } else {
    results.add(
      'rs.https',
      G,
      'Server URL uses HTTPS',
      'MUST',
      'fail',
      'Remote MCP servers and their OAuth endpoints must be served over HTTPS. For a local server use --allow-http with localhost or 127.0.0.1.',
      REF.specTransport,
    );
  }

  const headers: Record<string, string> = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
  };
  if (protocolVersion !== undefined) headers['mcp-protocol-version'] = protocolVersion;
  const body = JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: {
      protocolVersion: protocolVersion ?? '2025-06-18',
      capabilities: {},
      clientInfo: { name: 'mcp-oauth-check', version: '0.1.0' },
    },
  });
  const probe = await ctx.post(ctx.target, headers, body);

  if (probe.status === 401) {
    results.add(
      'rs.unauthenticated-401',
      G,
      'A request without a token gets HTTP 401',
      'HOST',
      'pass',
      'HTTP 401',
      REF.claudeDiscovery,
    );
  } else {
    let hint =
      'Hosts start the OAuth flow only after a 401. Claude does not honour WWW-Authenticate on a 200 response.';
    if ([400, 404, 405, 406, 415].includes(probe.status)) {
      hint +=
        ' The server may have rejected the request itself before checking for a token: check the URL, and try --protocol-version with a version your server supports.';
    }
    results.add(
      'rs.unauthenticated-401',
      G,
      'A request without a token gets HTTP 401',
      'HOST',
      'fail',
      `Got ${describeResponse(probe)}. ${hint}`,
      REF.claudeDiscovery,
    );
  }

  const bearer =
    probe.status === 401 ? findBearerChallenge(probe.headers.get('www-authenticate')) : undefined;
  return { status: probe.status, bearer };
}

// ---------------------------------------------------------------------------------------------
// Protected Resource Metadata (RFC 9728)

async function checkProtectedResourceMetadata(
  ctx: Context,
  info: ChallengeInfo,
): Promise<JsonObject | undefined> {
  const G: Group = 'Protected resource metadata';
  const { results } = ctx;
  const tried: string[] = [];

  // 1. The resource_metadata URL from the 401 challenge, as clients use it first.
  const headerUrl = info.bearer?.params.resource_metadata;
  let prm: JsonObject | undefined;
  let prmUrl: string | undefined;
  let fromRoot = false;
  let headerProblem: string | undefined;

  if (headerUrl !== undefined) {
    const transport = classifyTransport(headerUrl, ctx.allowHttp);
    if (transport === 'invalid' || transport === 'insecure') {
      headerProblem = `resource_metadata is not an absolute HTTPS URL: ${safeText(headerUrl)}`;
    } else {
      const res = await ctx.get(headerUrl);
      if (res.status === 200 && res.json !== undefined) {
        prm = res.json;
        prmUrl = headerUrl;
      } else {
        headerProblem = `resource_metadata points to ${headerUrl}, which returned ${describeResponse(res)}`;
        tried.push(`${headerUrl} (${describeResponse(res)})`);
      }
    }
  }

  // 2. Well-known fallbacks: path-inserted, then root.
  if (prm === undefined) {
    const candidates = protectedResourceMetadataUrls(ctx.serverUrl);
    for (const [index, url] of candidates.entries()) {
      const res = await ctx.get(url);
      if (res.status === 200 && res.json !== undefined) {
        prm = res.json;
        prmUrl = url;
        fromRoot = index === candidates.length - 1 && candidates.length > 1;
        break;
      }
      tried.push(`${url} (${describeResponse(res)})`);
    }
  }
  ctx.discovered.resourceMetadataUrl = prmUrl;

  // The 401 challenge points at the metadata.
  if (info.status !== 401) {
    results.add(
      'rs.www-authenticate',
      'Resource server',
      '401 response has a Bearer challenge with resource_metadata',
      'HOST',
      'skip',
      'Needs a 401 response first.',
      REF.claudeDiscovery,
    );
  } else if (headerUrl === undefined || headerProblem !== undefined) {
    const what =
      info.bearer === undefined
        ? 'The 401 response has no WWW-Authenticate: Bearer challenge.'
        : (headerProblem ?? 'The Bearer challenge has no resource_metadata parameter.');
    const fallback =
      prm === undefined
        ? ' No metadata was found at the well-known URLs either, so no host can find your authorization server.'
        : ` Hosts can still find the metadata at ${prmUrl ?? ''}, but the header is the most reliable way: Claude treats probing as a fallback.`;
    results.add(
      'rs.www-authenticate',
      'Resource server',
      '401 response has a Bearer challenge with resource_metadata',
      'HOST',
      prm === undefined ? 'fail' : 'warn',
      what + fallback,
      REF.claudeDiscovery,
    );
  } else {
    results.add(
      'rs.www-authenticate',
      'Resource server',
      '401 response has a Bearer challenge with resource_metadata',
      'HOST',
      'pass',
      `resource_metadata="${headerUrl}"`,
      REF.claudeDiscovery,
    );
  }

  if (prm === undefined) {
    results.add(
      'prm.document',
      G,
      'Protected resource metadata is published',
      'MUST',
      'fail',
      `Not found. Tried: ${tried.join('; ')}.`,
      REF.specDiscovery,
    );
  } else {
    results.add(
      'prm.document',
      G,
      'Protected resource metadata is published',
      'MUST',
      'pass',
      `Found at ${prmUrl ?? ''}`,
      REF.specDiscovery,
    );
  }

  checkResourceField(ctx, prm, fromRoot);
  checkAuthorizationServersField(ctx, prm);
  checkScopeHints(ctx, info, prm);
  return prm;
}

function checkResourceField(ctx: Context, prm: JsonObject | undefined, fromRoot: boolean): void {
  const G: Group = 'Protected resource metadata';
  const title = '`resource` is exactly the MCP server URL';
  const { results, target } = ctx;
  if (prm === undefined) {
    results.add('prm.resource', G, title, 'MUST', 'skip', 'No metadata.', REF.rfc9728Validation);
    return;
  }
  const resource = prm.resource;
  if (typeof resource !== 'string') {
    results.add(
      'prm.resource',
      G,
      title,
      'MUST',
      'fail',
      'The `resource` field is missing.',
      REF.rfc9728Validation,
    );
  } else if (resource === target) {
    results.add('prm.resource', G, title, 'MUST', 'pass', resource, REF.rfc9728Validation);
  } else if (fromRoot && sameResourceLoosely(resource, ctx.serverUrl.origin)) {
    results.add(
      'prm.resource',
      G,
      title,
      'HOST',
      'warn',
      `The root metadata names the origin (${safeText(resource)}). RFC 9728 allows that for a root document, but Claude needs \`resource\` to equal the URL the user enters, ${target}. Serve the metadata at the path-inserted URL with the full server URL, or point to it from the 401 challenge.`,
      REF.claudeDiscovery,
    );
  } else if (sameResourceLoosely(resource, target)) {
    results.add(
      'prm.resource',
      G,
      title,
      'MUST',
      'fail',
      `\`resource\` is ${safeText(resource)}, which differs from ${target} only by a trailing slash or letter case. Clients compare it exactly: Claude needs it to equal the URL the user enters, and ChatGPT sends this exact value as the \`resource\` parameter.`,
      REF.rfc9728Validation,
    );
  } else {
    results.add(
      'prm.resource',
      G,
      title,
      'MUST',
      'fail',
      `\`resource\` is ${safeText(resource)}, but the server URL is ${target}. Clients must not use metadata for a different resource.`,
      REF.rfc9728Validation,
    );
  }
}

function checkAuthorizationServersField(ctx: Context, prm: JsonObject | undefined): void {
  const G: Group = 'Protected resource metadata';
  const title = '`authorization_servers` lists an HTTPS issuer';
  const { results } = ctx;
  if (prm === undefined) {
    results.add(
      'prm.authorization-servers',
      G,
      title,
      'MUST',
      'skip',
      'No metadata.',
      REF.specDiscovery,
    );
    return;
  }
  const servers = stringArray(prm.authorization_servers);
  if (servers === undefined || servers.length === 0) {
    results.add(
      'prm.authorization-servers',
      G,
      title,
      'MUST',
      'fail',
      '`authorization_servers` must be an array with at least one issuer URL.',
      REF.specDiscovery,
    );
    return;
  }
  const bad = servers.filter((server) => {
    const transport = classifyTransport(server, ctx.allowHttp);
    return transport === 'invalid' || transport === 'insecure';
  });
  if (bad.length > 0) {
    results.add(
      'prm.authorization-servers',
      G,
      title,
      'MUST',
      'fail',
      `Not absolute HTTPS URLs: ${bad.map((s) => safeText(s)).join(', ')}`,
      REF.specTransport,
    );
    return;
  }
  const [first] = servers;
  ctx.discovered.authorizationServer = first;
  const note =
    servers.length > 1
      ? ` ${servers.length} servers listed. Claude uses only the first and does not fall back to the others.`
      : '';
  results.add(
    'prm.authorization-servers',
    G,
    title,
    'MUST',
    'pass',
    `${first ?? ''}${note}`,
    REF.specDiscovery,
  );
}

function checkScopeHints(ctx: Context, info: ChallengeInfo, prm: JsonObject | undefined): void {
  const G: Group = 'Protected resource metadata';
  const { results } = ctx;
  const challengeScope = info.bearer?.params.scope?.trim();
  const prmScopes = prm === undefined ? undefined : stringArray(prm.scopes_supported);

  if (info.bearer === undefined && prm === undefined) {
    results.add(
      'scopes.hint',
      G,
      'Hosts are told which scopes to request',
      'SHOULD',
      'skip',
      'No challenge or metadata.',
      REF.specScopes,
    );
  } else if (challengeScope !== undefined && challengeScope !== '') {
    results.add(
      'scopes.hint',
      G,
      'Hosts are told which scopes to request',
      'SHOULD',
      'pass',
      `The 401 challenge asks for: ${safeText(challengeScope)}`,
      REF.specScopes,
    );
  } else if (prmScopes !== undefined && prmScopes.length > 0) {
    results.add(
      'scopes.hint',
      G,
      'Hosts are told which scopes to request',
      'SHOULD',
      'warn',
      `The 401 challenge has no \`scope\`, so hosts fall back to scopes_supported (${prmScopes.map((s) => safeText(s)).join(' ')}). Add scope="…" to the challenge to ask for the least privilege first.`,
      REF.specScopes,
    );
  } else {
    results.add(
      'scopes.hint',
      G,
      'Hosts are told which scopes to request',
      'SHOULD',
      'warn',
      'Neither the 401 challenge nor scopes_supported names a scope, so hosts cannot tell what to ask for.',
      REF.specScopes,
    );
  }

  const offlineAtResource =
    (challengeScope?.split(/\s+/).includes('offline_access') ?? false) ||
    (prmScopes?.includes('offline_access') ?? false);
  if (info.bearer === undefined && prm === undefined) {
    results.add(
      'scopes.offline-access-at-resource',
      G,
      '`offline_access` is not requested by the resource',
      'SHOULD',
      'skip',
      'No challenge or metadata.',
      REF.specRefreshTokens,
    );
  } else if (offlineAtResource) {
    results.add(
      'scopes.offline-access-at-resource',
      G,
      '`offline_access` is not requested by the resource',
      'SHOULD',
      'warn',
      'MCP servers should not put offline_access in the WWW-Authenticate scope or in scopes_supported of the protected resource metadata: refresh tokens are not a resource requirement. List it in the authorization server metadata instead.',
      REF.specRefreshTokens,
    );
  } else {
    results.add(
      'scopes.offline-access-at-resource',
      G,
      '`offline_access` is not requested by the resource',
      'SHOULD',
      'pass',
      'Not in the challenge or the resource metadata.',
      REF.specRefreshTokens,
    );
  }
}

// ---------------------------------------------------------------------------------------------
// Authorization server metadata (RFC 8414 / OpenID Connect Discovery)

const AS_CHECKS: [id: string, title: string, requirement: Requirement][] = [
  ['as.document', 'Authorization server metadata is published', 'MUST'],
  ['as.issuer', '`issuer` matches the authorization server URL exactly', 'MUST'],
  ['as.endpoints', 'Authorization and token endpoints use HTTPS', 'MUST'],
  ['as.pkce-s256', 'PKCE with S256 is advertised', 'MUST'],
  ['as.response-type-code', '`response_types_supported` includes `code`', 'MUST'],
  ['as.refresh-grant', '`grant_types_supported` includes `refresh_token`', 'TIP'],
  ['as.offline-access', '`offline_access` is listed in `scopes_supported`', 'HOST'],
  ['as.iss-parameter', 'Issuer identification in authorization responses (RFC 9207)', 'SHOULD'],
];

async function checkAuthorizationServerMetadata(
  ctx: Context,
  prm: JsonObject | undefined,
): Promise<JsonObject | undefined> {
  const G: Group = 'Authorization server metadata';
  const { results } = ctx;
  const issuer = ctx.discovered.authorizationServer;
  const issuerUrl = parseHttpUrl(issuer);

  if (prm === undefined || issuer === undefined || issuerUrl === undefined) {
    for (const [id, title, requirement] of AS_CHECKS) {
      results.add(id, G, title, requirement, 'skip', 'No authorization server to check.');
    }
    return undefined;
  }

  const tried: string[] = [];
  let as: JsonObject | undefined;
  for (const url of authorizationServerMetadataUrls(issuerUrl)) {
    const res = await ctx.get(url);
    if (res.status === 200 && res.json !== undefined) {
      as = res.json;
      ctx.discovered.authorizationServerMetadataUrl = url;
      break;
    }
    tried.push(`${url} (${describeResponse(res)})`);
  }

  if (as === undefined) {
    results.add(
      'as.document',
      G,
      'Authorization server metadata is published',
      'MUST',
      'fail',
      `Not found. Tried: ${tried.join('; ')}.`,
      REF.specAsMetadataDiscovery,
    );
    for (const [id, title, requirement] of AS_CHECKS.slice(1)) {
      results.add(id, G, title, requirement, 'skip', 'No authorization server metadata.');
    }
    return undefined;
  }
  results.add(
    'as.document',
    G,
    'Authorization server metadata is published',
    'MUST',
    'pass',
    `Found at ${ctx.discovered.authorizationServerMetadataUrl ?? ''}`,
    REF.specAsMetadataDiscovery,
  );

  // issuer
  if (as.issuer === issuer) {
    results.add(
      'as.issuer',
      G,
      '`issuer` matches the authorization server URL exactly',
      'MUST',
      'pass',
      issuer,
      REF.specAsMetadataDiscovery,
    );
  } else {
    results.add(
      'as.issuer',
      G,
      '`issuer` matches the authorization server URL exactly',
      'MUST',
      'fail',
      `\`issuer\` is ${typeof as.issuer === 'string' ? safeText(as.issuer) : 'missing'}, but authorization_servers lists ${issuer}. They must be identical strings, or clients must not use the metadata.`,
      REF.specAsMetadataDiscovery,
    );
  }

  // endpoints
  const endpointProblems: string[] = [];
  for (const field of ['authorization_endpoint', 'token_endpoint'] as const) {
    const transport = classifyTransport(as[field], ctx.allowHttp);
    if (transport === 'invalid') endpointProblems.push(`${field} is missing or not a URL`);
    if (transport === 'insecure') endpointProblems.push(`${field} is not HTTPS`);
  }
  if (endpointProblems.length === 0) {
    ctx.discovered.tokenEndpoint = as.token_endpoint as string;
    results.add(
      'as.endpoints',
      G,
      'Authorization and token endpoints use HTTPS',
      'MUST',
      'pass',
      `token_endpoint: ${safeText(as.token_endpoint)}`,
      REF.specTransport,
    );
  } else {
    results.add(
      'as.endpoints',
      G,
      'Authorization and token endpoints use HTTPS',
      'MUST',
      'fail',
      endpointProblems.join('; '),
      REF.specTransport,
    );
  }

  // PKCE
  const pkce = stringArray(as.code_challenge_methods_supported);
  if (pkce?.includes('S256') === true) {
    results.add(
      'as.pkce-s256',
      G,
      'PKCE with S256 is advertised',
      'MUST',
      'pass',
      `code_challenge_methods_supported: ${pkce.join(', ')}`,
      REF.specPkce,
    );
  } else {
    results.add(
      'as.pkce-s256',
      G,
      'PKCE with S256 is advertised',
      'MUST',
      'fail',
      pkce === undefined
        ? 'code_challenge_methods_supported is missing. MCP clients must then refuse to proceed, even if your server supports PKCE.'
        : `code_challenge_methods_supported is ${pkce.join(', ') || 'empty'}; it must include S256.`,
      REF.specPkce,
    );
  }

  // response types
  const responseTypes = stringArray(as.response_types_supported);
  if (responseTypes?.includes('code') === true) {
    results.add(
      'as.response-type-code',
      G,
      '`response_types_supported` includes `code`',
      'MUST',
      'pass',
      responseTypes.join(', '),
      REF.rfc8414,
    );
  } else {
    results.add(
      'as.response-type-code',
      G,
      '`response_types_supported` includes `code`',
      'MUST',
      'fail',
      responseTypes === undefined
        ? 'response_types_supported is missing; RFC 8414 requires it.'
        : `response_types_supported is ${responseTypes.join(', ') || 'empty'}; MCP uses the authorization code flow.`,
      REF.rfc8414,
    );
  }

  // grant types
  const grantTypes = stringArray(as.grant_types_supported);
  if (grantTypes === undefined) {
    results.add(
      'as.refresh-grant',
      G,
      '`grant_types_supported` includes `refresh_token`',
      'TIP',
      'warn',
      'grant_types_supported is missing. RFC 8414 then means authorization_code and implicit only. If you issue refresh tokens, list authorization_code and refresh_token so clients and reviewers can see it.',
      REF.rfc8414,
    );
  } else if (!grantTypes.includes('authorization_code')) {
    results.add(
      'as.refresh-grant',
      G,
      '`grant_types_supported` includes `refresh_token`',
      'MUST',
      'fail',
      `grant_types_supported is ${grantTypes.join(', ') || 'empty'}; MCP needs authorization_code.`,
      REF.rfc8414,
    );
  } else if (grantTypes.includes('refresh_token')) {
    results.add(
      'as.refresh-grant',
      G,
      '`grant_types_supported` includes `refresh_token`',
      'TIP',
      'pass',
      grantTypes.join(', '),
      REF.rfc8414,
    );
  } else {
    results.add(
      'as.refresh-grant',
      G,
      '`grant_types_supported` includes `refresh_token`',
      'TIP',
      'warn',
      'No refresh_token grant. Without refresh tokens, people must sign in again every time an access token expires.',
      REF.claudeTokenRefresh,
    );
  }

  // offline_access (Claude)
  const asScopes = stringArray(as.scopes_supported);
  if (asScopes?.includes('offline_access') === true) {
    results.add(
      'as.offline-access',
      G,
      '`offline_access` is listed in `scopes_supported`',
      'HOST',
      'pass',
      'Claude adds offline_access to its request to get a refresh token.',
      REF.claudeScopes,
    );
  } else {
    results.add(
      'as.offline-access',
      G,
      '`offline_access` is listed in `scopes_supported`',
      'HOST',
      'warn',
      'Claude appends offline_access, to obtain a refresh token, only when the authorization server metadata lists it in scopes_supported. If you issue refresh tokens only for offline_access, list it here.',
      REF.claudeScopes,
    );
  }

  // RFC 9207
  if (as.authorization_response_iss_parameter_supported === true) {
    results.add(
      'as.iss-parameter',
      G,
      'Issuer identification in authorization responses (RFC 9207)',
      'SHOULD',
      'pass',
      'authorization_response_iss_parameter_supported: true. Make sure every authorization response, including errors, carries the exact issuer as `iss`.',
      REF.specIssuerValidation,
    );
  } else {
    results.add(
      'as.iss-parameter',
      G,
      'Issuer identification in authorization responses (RFC 9207)',
      'SHOULD',
      'warn',
      'authorization_response_iss_parameter_supported is not true. Authorization servers should return `iss` in authorization responses, and ChatGPT and Codex use their stable redirect URIs only when this is advertised.',
      REF.chatgptIssuer,
    );
  }

  return as;
}

// ---------------------------------------------------------------------------------------------
// Client registration

async function checkClientRegistration(
  ctx: Context,
  as: JsonObject | undefined,
  register: boolean,
): Promise<void> {
  const G: Group = 'Client registration';
  const { results } = ctx;
  if (as === undefined) {
    results.add(
      'reg.mechanism',
      G,
      'Hosts can register without manual setup (CIMD or DCR)',
      'SHOULD',
      'skip',
      'No authorization server metadata.',
    );
    results.add(
      'reg.cimd-public-client',
      G,
      'CIMD works for Claude and Codex: `none` is a token endpoint auth method',
      'HOST',
      'skip',
      'No authorization server metadata.',
    );
    results.add(
      'reg.dcr-register',
      G,
      'Dynamic Client Registration returns a client_id',
      'MUST',
      'skip',
      'No authorization server metadata.',
    );
    return;
  }

  const cimd = as.client_id_metadata_document_supported === true;
  const registrationEndpoint =
    typeof as.registration_endpoint === 'string' ? as.registration_endpoint : undefined;
  const dcrTransport =
    registrationEndpoint === undefined
      ? undefined
      : classifyTransport(registrationEndpoint, ctx.allowHttp);
  const dcr = dcrTransport === 'https' || dcrTransport === 'loopback-http';
  if (dcr) ctx.discovered.registrationEndpoint = registrationEndpoint;

  const title = 'Hosts can register without manual setup (CIMD or DCR)';
  if (dcrTransport === 'insecure' || dcrTransport === 'invalid') {
    results.add(
      'reg.mechanism',
      G,
      title,
      'MUST',
      'fail',
      `registration_endpoint is not an HTTPS URL: ${safeText(registrationEndpoint)}`,
      REF.specTransport,
    );
  } else if (cimd && dcr) {
    results.add(
      'reg.mechanism',
      G,
      title,
      'SHOULD',
      'pass',
      `Client ID Metadata Documents are advertised, with Dynamic Client Registration at ${registrationEndpoint ?? ''} as a fallback.`,
      REF.specRegistration,
    );
  } else if (cimd) {
    results.add(
      'reg.mechanism',
      G,
      title,
      'SHOULD',
      'pass',
      'Client ID Metadata Documents are advertised. There is no registration_endpoint, so a host that falls back to DCR cannot register.',
      REF.specCimd,
    );
  } else if (dcr) {
    results.add(
      'reg.mechanism',
      G,
      title,
      'SHOULD',
      'warn',
      `Only Dynamic Client Registration (${registrationEndpoint ?? ''}). DCR is deprecated as of MCP 2026-07-28; add Client ID Metadata Document support. Claude registers a new client on every fresh connection through DCR.`,
      REF.specDcr,
    );
  } else {
    results.add(
      'reg.mechanism',
      G,
      title,
      'SHOULD',
      'fail',
      'No client_id_metadata_document_supported and no registration_endpoint. People can connect only with an OAuth client created by hand for each host.',
      REF.specRegistration,
    );
  }

  // Claude uses CIMD only with `none`.
  const authMethods = stringArray(as.token_endpoint_auth_methods_supported);
  const cimdTitle = 'CIMD works for Claude and Codex: `none` is a token endpoint auth method';
  if (!cimd) {
    results.add(
      'reg.cimd-public-client',
      G,
      cimdTitle,
      'HOST',
      'skip',
      'CIMD is not advertised.',
      REF.claudeRegistration,
    );
  } else if (authMethods?.includes('none') === true) {
    results.add(
      'reg.cimd-public-client',
      G,
      cimdTitle,
      'HOST',
      'pass',
      `token_endpoint_auth_methods_supported: ${authMethods.join(', ')}`,
      REF.claudeRegistration,
    );
  } else {
    results.add(
      'reg.cimd-public-client',
      G,
      cimdTitle,
      'HOST',
      'warn',
      `token_endpoint_auth_methods_supported is ${authMethods === undefined ? 'missing (RFC 8414 default: client_secret_basic)' : authMethods.join(', ') || 'empty'}. Claude and Codex use CIMD only when it includes \`none\`, and otherwise fall back to DCR.`,
      REF.claudeRegistration,
    );
  }

  // Optional live DCR request.
  const dcrTitle = 'Dynamic Client Registration returns a client_id';
  if (!dcr || registrationEndpoint === undefined) {
    results.add(
      'reg.dcr-register',
      G,
      dcrTitle,
      'MUST',
      'skip',
      'No registration_endpoint.',
      REF.rfc7591Response,
    );
    return;
  }
  if (!register) {
    results.add(
      'reg.dcr-register',
      G,
      dcrTitle,
      'MUST',
      'skip',
      'Not run. Pass --register to register a test client (this creates a client on your server).',
      REF.rfc7591Response,
    );
    return;
  }
  const res = await ctx.post(
    registrationEndpoint,
    { 'content-type': 'application/json' },
    JSON.stringify({
      client_name: 'mcp-oauth-check test client',
      redirect_uris: ['http://127.0.0.1:33418/callback'],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
      application_type: 'native',
    }),
  );
  const clientId = res.json?.client_id;
  if (
    (res.status === 201 || res.status === 200) &&
    typeof clientId === 'string' &&
    clientId !== ''
  ) {
    const note =
      res.status === 200 ? ' The server answered 200; RFC 7591 specifies 201 Created.' : '';
    results.add(
      'reg.dcr-register',
      G,
      dcrTitle,
      'MUST',
      res.status === 201 ? 'pass' : 'warn',
      `Registered a public native client with a loopback redirect URI.${note}`,
      REF.rfc7591Response,
    );
  } else {
    const error = typeof res.json?.error === 'string' ? ` (${safeText(res.json.error)})` : '';
    results.add(
      'reg.dcr-register',
      G,
      dcrTitle,
      'MUST',
      'fail',
      `Got ${describeResponse(res)}${error}. Hosts register public clients with token_endpoint_auth_method "none"; native ones use loopback redirect URIs on a changing port.`,
      REF.rfc7591Response,
    );
  }
}

// ---------------------------------------------------------------------------------------------
// Tokens

const TOKEN_CHECKS: [id: string, title: string, requirement: Requirement][] = [
  ['token.refresh', 'A refresh token can be exchanged at the token endpoint', 'MUST'],
  ['token.no-store', 'Token responses are not cached (Cache-Control: no-store)', 'MUST'],
  ['token.expires-in', 'Access tokens are short-lived and say when they expire', 'SHOULD'],
  ['token.rotation', 'Refresh tokens rotate', 'MUST'],
  ['token.replay', 'A replaced refresh token is rejected with invalid_grant', 'MUST'],
];

async function checkTokens(
  ctx: Context,
  as: JsonObject | undefined,
  options: CheckOptions,
): Promise<void> {
  const G: Group = 'Tokens';
  const { results } = ctx;
  const skipAll = (detail: string, from = 0): void => {
    for (const [id, title, requirement] of TOKEN_CHECKS.slice(from)) {
      results.add(id, G, title, requirement, 'skip', detail);
    }
  };

  const refresh = options.refresh;
  if (refresh === undefined) {
    skipAll(
      'Not run. Use --refresh with a refresh token from a throwaway connection to test refresh, rotation and replay detection.',
    );
    return;
  }
  const tokenEndpoint = ctx.discovered.tokenEndpoint;
  if (as === undefined || tokenEndpoint === undefined) {
    skipAll('No usable token endpoint in the authorization server metadata.');
    return;
  }

  const send = (refreshToken: string): Promise<HttpResult> =>
    ctx.post(
      tokenEndpoint,
      { 'content-type': 'application/x-www-form-urlencoded' },
      new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: refreshToken,
        client_id: refresh.clientId,
        resource: ctx.target,
      }).toString(),
    );

  const first = await send(refresh.refreshToken);
  const body = first.json;
  const accessToken = body?.access_token;
  const tokenType = body?.token_type;
  if (first.status !== 200 || typeof accessToken !== 'string' || typeof tokenType !== 'string') {
    const error = typeof body?.error === 'string' ? safeText(body.error) : undefined;
    const hint =
      error === 'invalid_grant'
        ? ' The refresh token was rejected: get a fresh one from a throwaway connection.'
        : ' The token endpoint must accept application/x-www-form-urlencoded and return JSON with access_token and token_type.';
    results.add(
      'token.refresh',
      G,
      'A refresh token can be exchanged at the token endpoint',
      'MUST',
      'fail',
      `Got ${describeResponse(first)}${error === undefined ? '' : ` (${error})`}.${hint}`,
      REF.rfc6749TokenResponse,
    );
    skipAll('The refresh request did not succeed.', 1);
    return;
  }
  results.add(
    'token.refresh',
    G,
    'A refresh token can be exchanged at the token endpoint',
    'MUST',
    'pass',
    `HTTP 200, token_type ${safeText(tokenType)}. Sent resource=${ctx.target}.`,
    REF.specResource,
  );

  // Cache-Control: no-store
  const cacheControl = first.headers.get('cache-control') ?? '';
  if (/(^|,)\s*no-store\s*(,|$)/i.test(cacheControl)) {
    results.add(
      'token.no-store',
      G,
      'Token responses are not cached (Cache-Control: no-store)',
      'MUST',
      'pass',
      `Cache-Control: ${safeText(cacheControl)}`,
      REF.rfc6749TokenResponse,
    );
  } else {
    results.add(
      'token.no-store',
      G,
      'Token responses are not cached (Cache-Control: no-store)',
      'MUST',
      'fail',
      cacheControl === ''
        ? 'No Cache-Control header on the token response.'
        : `Cache-Control: ${safeText(cacheControl)}`,
      REF.rfc6749TokenResponse,
    );
  }

  // expires_in
  const expiresIn = body?.expires_in;
  if (typeof expiresIn !== 'number') {
    results.add(
      'token.expires-in',
      G,
      'Access tokens are short-lived and say when they expire',
      'SHOULD',
      'warn',
      'No expires_in. Hosts cannot refresh ahead of expiry (Claude refreshes up to five minutes early) and find out only from a 401.',
      REF.claudeTokenRefresh,
    );
  } else if (expiresIn > DAY_SECONDS) {
    results.add(
      'token.expires-in',
      G,
      'Access tokens are short-lived and say when they expire',
      'SHOULD',
      'warn',
      `Access tokens live ${expiresIn} s. Authorization servers should issue short-lived access tokens; keep long-lived access in rotating refresh tokens instead.`,
      REF.specTokenTheft,
    );
  } else {
    results.add(
      'token.expires-in',
      G,
      'Access tokens are short-lived and say when they expire',
      'SHOULD',
      'pass',
      `expires_in: ${expiresIn} s`,
      REF.specTokenTheft,
    );
  }

  // rotation
  const newRefreshToken = body?.refresh_token;
  let rotated = false;
  if (typeof newRefreshToken !== 'string' || newRefreshToken === '') {
    results.add(
      'token.rotation',
      G,
      'Refresh tokens rotate',
      'MUST',
      'warn',
      'No new refresh token in the response. For public clients the authorization server must rotate refresh tokens or sender-constrain them; if the old token simply stays valid, a copied token keeps working.',
      REF.specTokenTheft,
    );
  } else if (newRefreshToken === refresh.refreshToken) {
    results.add(
      'token.rotation',
      G,
      'Refresh tokens rotate',
      'MUST',
      'fail',
      'The response returned the same refresh token. Public clients need a new refresh token on every refresh.',
      REF.specTokenTheft,
    );
  } else {
    rotated = true;
    results.add(
      'token.rotation',
      G,
      'Refresh tokens rotate',
      'MUST',
      'pass',
      'A new refresh token was issued (values are never printed).',
      REF.specTokenTheft,
    );
  }

  // replay
  const replayTitle = 'A replaced refresh token is rejected with invalid_grant';
  if (refresh.checkReplay !== true) {
    results.add(
      'token.replay',
      G,
      replayTitle,
      'MUST',
      'skip',
      'Not run. Add --check-replay to send the replaced refresh token again (a server with replay detection may end the whole connection).',
      REF.rfc6749TokenError,
    );
    return;
  }
  if (!rotated) {
    results.add(
      'token.replay',
      G,
      replayTitle,
      'MUST',
      'skip',
      'Needs a rotated refresh token.',
      REF.rfc6749TokenError,
    );
    return;
  }
  const replay = await send(refresh.refreshToken);
  const replayError = typeof replay.json?.error === 'string' ? replay.json.error : undefined;
  if (replay.status === 200) {
    results.add(
      'token.replay',
      G,
      replayTitle,
      'MUST',
      'fail',
      'The replaced refresh token still works. Reject it, and consider ending the whole connection when a replaced token comes back: it may have been copied.',
      REF.specTokenTheft,
    );
  } else if (replay.status === 400 && replayError === 'invalid_grant') {
    results.add(
      'token.replay',
      G,
      replayTitle,
      'MUST',
      'pass',
      'HTTP 400 invalid_grant',
      REF.rfc6749TokenError,
    );
  } else {
    results.add(
      'token.replay',
      G,
      replayTitle,
      'MUST',
      'fail',
      `Got ${describeResponse(replay)}${replayError === undefined ? '' : ` (${safeText(replayError)})`}. A dead refresh token should get HTTP 400 with error invalid_grant; Claude asks for exactly that code.`,
      REF.claudeTokenRefresh,
    );
  }
}
