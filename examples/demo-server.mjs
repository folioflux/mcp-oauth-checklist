// A made-up MCP server with its own OAuth authorization server, for trying the checker and for
// the tests. Everything lives in memory and every value is synthetic. It implements only what
// the checks need: it is not a real MCP server and has no browser sign-in.
//
//   node examples/demo-server.mjs [profile] [--port 8765]

import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';

/**
 * @typedef {object} DemoOptions
 * @property {number} [unauthenticatedStatus] Status for MCP requests without a valid token.
 * @property {'full' | 'no-scope' | 'none'} [challenge] What the 401 WWW-Authenticate header holds.
 * @property {'path' | 'root'} [metadataAt] Where the protected resource metadata is served.
 * @property {string} [resourceSuffix] Appended to `resource` in the metadata.
 * @property {string} [issuerSuffix] Appended to `issuer` in the authorization server metadata.
 * @property {string[]} [prmScopes] scopes_supported in the protected resource metadata.
 * @property {boolean} [cimd] Advertise Client ID Metadata Documents.
 * @property {boolean} [dcr] Offer Dynamic Client Registration.
 * @property {boolean} [offlineAccess] List offline_access in the authorization server metadata.
 * @property {boolean} [rotateRefreshTokens] Issue a new refresh token on every refresh.
 * @property {boolean} [replayDetection] Reject a replaced refresh token and end the connection.
 * @property {boolean} [noStore] Send Cache-Control: no-store on token responses.
 * @property {Record<string, unknown>} [asOverrides] Fields to set (or, with `undefined`, remove)
 *   in the authorization server metadata.
 */

/**
 * @typedef {object} DemoServer
 * @property {string} origin
 * @property {string} mcpUrl The MCP endpoint, for example http://127.0.0.1:8765/mcp.
 * @property {string} clientId A made-up client ID that the seeded refresh token belongs to.
 * @property {string} refreshToken A made-up refresh token, valid until it is used.
 * @property {() => Promise<void>} close
 */

/** Ready-made misconfigurations. Each one breaks a single thing. */
/** @type {Record<string, DemoOptions>} */
export const PROFILES = {
  good: {},
  'no-401': { unauthenticatedStatus: 200 },
  'no-challenge': { challenge: 'none' },
  'no-scope-in-challenge': { challenge: 'no-scope' },
  'root-metadata-only': { challenge: 'none', metadataAt: 'root' },
  'resource-trailing-slash': { resourceSuffix: '/' },
  'issuer-mismatch': { issuerSuffix: '/' },
  'no-pkce': { asOverrides: { code_challenge_methods_supported: undefined } },
  'plain-pkce-only': { asOverrides: { code_challenge_methods_supported: ['plain'] } },
  'offline-access-at-resource': { prmScopes: ['notes:read', 'notes:write', 'offline_access'] },
  'no-offline-access': { offlineAccess: false },
  'no-iss': { asOverrides: { authorization_response_iss_parameter_supported: undefined } },
  'dcr-only': { cimd: false },
  'no-registration': { cimd: false, dcr: false },
  'cimd-without-none': {
    asOverrides: { token_endpoint_auth_methods_supported: ['client_secret_basic'] },
  },
  'no-rotation': { rotateRefreshTokens: false },
  'no-replay-detection': { replayDetection: false },
  'cacheable-tokens': { noStore: false },
};

/** @type {Required<DemoOptions>} */
const DEFAULTS = {
  unauthenticatedStatus: 401,
  challenge: 'full',
  metadataAt: 'path',
  resourceSuffix: '',
  issuerSuffix: '',
  prmScopes: ['notes:read', 'notes:write'],
  cimd: true,
  dcr: true,
  offlineAccess: true,
  rotateRefreshTokens: true,
  replayDetection: true,
  noStore: true,
  asOverrides: {},
};

const DEMO_CLIENT_ID = 'https://client.example/oauth/client-metadata.json';

/**
 * Start the demo server on 127.0.0.1.
 *
 * @param {DemoOptions} [options]
 * @param {number} [port] 0 picks a free port.
 * @returns {Promise<DemoServer>}
 */
export async function startDemoServer(options = {}, port = 0) {
  const config = { ...DEFAULTS, ...options };

  /** refresh token -> client ID, for tokens that still work */
  const refreshTokens = new Map();
  /** refresh tokens that were replaced by rotation -> client ID */
  const replaced = new Map();
  const accessTokens = new Set();
  let clients = 0;

  const server = createServer((req, res) => {
    handle(req, res).catch(() => {
      if (!res.headersSent) send(res, 500, { error: 'server_error' });
    });
  });
  await new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve(undefined)));
  const address = server.address();
  if (address === null || typeof address === 'string') throw new Error('no address');
  const origin = `http://127.0.0.1:${address.port}`;
  const mcpUrl = `${origin}/mcp`;
  const metadataPath =
    config.metadataAt === 'root'
      ? '/.well-known/oauth-protected-resource'
      : '/.well-known/oauth-protected-resource/mcp';
  const metadataUrl = `${origin}${metadataPath}`;

  /** @param {string} clientId */
  const issueRefreshToken = (clientId) => {
    const token = `rt_demo_${randomBytes(12).toString('hex')}`;
    refreshTokens.set(token, clientId);
    return token;
  };
  const seededRefreshToken = issueRefreshToken(DEMO_CLIENT_ID);

  /**
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:http').ServerResponse} res
   */
  async function handle(req, res) {
    const url = new URL(req.url ?? '/', origin);
    const body = req.method === 'POST' ? await readBody(req) : '';

    if (url.pathname === '/mcp' && req.method === 'POST') {
      const auth = req.headers.authorization ?? '';
      const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
      if (accessTokens.has(token) || config.unauthenticatedStatus !== 401) {
        return send(res, 200, { jsonrpc: '2.0', id: 1, result: {} });
      }
      /** @type {Record<string, string>} */
      const headers = {};
      if (config.challenge !== 'none') {
        headers['www-authenticate'] =
          `Bearer resource_metadata="${metadataUrl}"` +
          (config.challenge === 'full' ? ', scope="notes:read"' : '');
      }
      return send(res, 401, { error: 'unauthorized' }, headers);
    }

    if (url.pathname === metadataPath && req.method === 'GET') {
      return send(res, 200, {
        resource: config.metadataAt === 'root' ? origin : mcpUrl + config.resourceSuffix,
        authorization_servers: [origin],
        scopes_supported: config.prmScopes,
        resource_documentation: `${origin}/docs`,
      });
    }

    if (url.pathname === '/.well-known/oauth-authorization-server' && req.method === 'GET') {
      /** @type {Record<string, unknown>} */
      const metadata = {
        issuer: origin + config.issuerSuffix,
        authorization_endpoint: `${origin}/authorize`,
        token_endpoint: `${origin}/token`,
        response_types_supported: ['code'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
        code_challenge_methods_supported: ['S256'],
        token_endpoint_auth_methods_supported: ['none'],
        authorization_response_iss_parameter_supported: true,
        scopes_supported: ['notes:read', 'notes:write'].concat(
          config.offlineAccess ? ['offline_access'] : [],
        ),
      };
      if (config.cimd) metadata.client_id_metadata_document_supported = true;
      if (config.dcr) metadata.registration_endpoint = `${origin}/register`;
      for (const [key, value] of Object.entries(config.asOverrides)) {
        if (value === undefined) delete metadata[key];
        else metadata[key] = value;
      }
      return send(res, 200, metadata);
    }

    if (url.pathname === '/register' && req.method === 'POST' && config.dcr) {
      let input;
      try {
        input = JSON.parse(body);
      } catch {
        return send(res, 400, { error: 'invalid_client_metadata' });
      }
      if (!Array.isArray(input?.redirect_uris) || input.redirect_uris.length === 0) {
        return send(res, 400, { error: 'invalid_redirect_uri' });
      }
      clients++;
      return send(res, 201, {
        ...input,
        client_id: `demo-client-${clients}`,
        client_id_issued_at: 1766016000,
      });
    }

    if (url.pathname === '/token' && req.method === 'POST') {
      const tokenHeaders = config.noStore
        ? { 'cache-control': 'no-store', pragma: 'no-cache' }
        : {};
      const form = new URLSearchParams(body);
      if (form.get('grant_type') !== 'refresh_token') {
        return send(res, 400, { error: 'unsupported_grant_type' }, tokenHeaders);
      }
      if (form.get('resource') !== mcpUrl) {
        return send(res, 400, { error: 'invalid_target' }, tokenHeaders);
      }
      const presented = form.get('refresh_token') ?? '';
      const clientId = form.get('client_id') ?? '';

      if (replaced.has(presented) && config.replayDetection) {
        // A replaced token came back: it may have been copied. End the whole connection.
        for (const [token, owner] of refreshTokens) {
          if (owner === replaced.get(presented)) refreshTokens.delete(token);
        }
        return send(res, 400, { error: 'invalid_grant' }, tokenHeaders);
      }
      const owner = refreshTokens.get(presented) ?? replaced.get(presented);
      if (owner === undefined || owner !== clientId) {
        return send(res, 400, { error: 'invalid_grant' }, tokenHeaders);
      }

      const accessToken = `at_demo_${randomBytes(12).toString('hex')}`;
      accessTokens.add(accessToken);
      let refreshToken = presented;
      if (config.rotateRefreshTokens) {
        if (config.replayDetection) refreshTokens.delete(presented);
        replaced.set(presented, owner);
        refreshToken = issueRefreshToken(owner);
      }
      return send(
        res,
        200,
        {
          access_token: accessToken,
          token_type: 'Bearer',
          expires_in: 3600,
          refresh_token: refreshToken,
          scope: 'notes:read',
        },
        tokenHeaders,
      );
    }

    if (url.pathname === '/authorize') {
      return send(res, 400, {
        error: 'invalid_request',
        error_description: 'No browser sign-in in this demo.',
      });
    }
    return send(res, 404, { error: 'not_found' });
  }

  return {
    origin,
    mcpUrl,
    clientId: DEMO_CLIENT_ID,
    refreshToken: seededRefreshToken,
    close: () =>
      new Promise((resolve, reject) => {
        server.closeAllConnections();
        server.close((error) => (error ? reject(error) : resolve()));
      }),
  };
}

/**
 * @param {import('node:http').ServerResponse} res
 * @param {number} status
 * @param {unknown} body
 * @param {Record<string, string>} [headers]
 */
function send(res, status, body, headers = {}) {
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(JSON.stringify(body));
}

/** @param {import('node:http').IncomingMessage} req */
async function readBody(req) {
  let body = '';
  for await (const chunk of req) {
    body += chunk;
    if (body.length > 100_000) throw new Error('body too large');
  }
  return body;
}

// Run directly: start a server and print how to check it.
if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  const portIndex = args.indexOf('--port');
  const port = portIndex === -1 ? 8765 : Number(args[portIndex + 1]);
  const profile =
    args.find((arg, index) => !arg.startsWith('--') && index !== portIndex + 1) ?? 'good';
  const options = PROFILES[profile];
  if (options === undefined) {
    console.error(`Unknown profile "${profile}". Profiles: ${Object.keys(PROFILES).join(', ')}`);
    process.exit(2);
  }
  const demo = await startDemoServer(options, port);
  console.log(`Demo MCP server (profile: ${profile}) at ${demo.mcpUrl}

Check it:
  node dist/cli.js ${demo.mcpUrl} --allow-http

Also test refresh, rotation and replay detection with the made-up refresh token:
  MCP_CLIENT_ID='${demo.clientId}' MCP_REFRESH_TOKEN='${demo.refreshToken}' \\
    node dist/cli.js ${demo.mcpUrl} --allow-http --refresh --check-replay

Other profiles: ${Object.keys(PROFILES)
    .filter((name) => name !== profile)
    .join(', ')}
Press Ctrl+C to stop.`);
}
