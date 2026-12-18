const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

/** Parse an absolute http(s) URL, or return undefined. */
export function parseHttpUrl(value: unknown): URL | undefined {
  if (typeof value !== 'string') return undefined;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' || url.protocol === 'http:' ? url : undefined;
  } catch {
    return undefined;
  }
}

export function isLoopback(url: URL): boolean {
  return LOOPBACK_HOSTS.has(url.hostname.toLowerCase());
}

export type Transport = 'https' | 'loopback-http' | 'insecure' | 'invalid';

/**
 * Classify a URL for transport security. The MCP authorization spec requires HTTPS for all
 * authorization server endpoints; plain HTTP is only acceptable on loopback for local testing.
 */
export function classifyTransport(value: unknown, allowHttp: boolean): Transport {
  const url = parseHttpUrl(value);
  if (url === undefined) return 'invalid';
  if (url.protocol === 'https:') return 'https';
  return allowHttp && isLoopback(url) ? 'loopback-http' : 'insecure';
}

/**
 * Well-known URLs for Protected Resource Metadata (RFC 9728), in the order MCP clients try them:
 * the path-inserted form first, then the root.
 */
export function protectedResourceMetadataUrls(serverUrl: URL): string[] {
  const urls: string[] = [];
  const path = serverUrl.pathname.replace(/\/+$/, '');
  if (path !== '') {
    urls.push(`${serverUrl.origin}/.well-known/oauth-protected-resource${path}`);
  }
  urls.push(`${serverUrl.origin}/.well-known/oauth-protected-resource`);
  return urls;
}

/**
 * Authorization server metadata URLs for an issuer, in the priority order defined by the MCP
 * authorization spec (RFC 8414 with path insertion, then OpenID Connect Discovery).
 */
export function authorizationServerMetadataUrls(issuer: URL): string[] {
  const path = issuer.pathname.replace(/\/+$/, '');
  if (path === '') {
    return [
      `${issuer.origin}/.well-known/oauth-authorization-server`,
      `${issuer.origin}/.well-known/openid-configuration`,
    ];
  }
  return [
    `${issuer.origin}/.well-known/oauth-authorization-server${path}`,
    `${issuer.origin}/.well-known/openid-configuration${path}`,
    `${issuer.origin}${path}/.well-known/openid-configuration`,
  ];
}

/** Compare two URLs ignoring a trailing slash and the case of the scheme and host. */
export function sameResourceLoosely(a: string, b: string): boolean {
  const ua = parseHttpUrl(a);
  const ub = parseHttpUrl(b);
  if (ua === undefined || ub === undefined) return false;
  const norm = (u: URL): string => `${u.origin}${u.pathname.replace(/\/+$/, '')}${u.search}`;
  return norm(ua) === norm(ub);
}
