import { describe, expect, it } from 'vitest';
import {
  authorizationServerMetadataUrls,
  classifyTransport,
  protectedResourceMetadataUrls,
  sameResourceLoosely,
} from '../src/urls.js';

describe('protectedResourceMetadataUrls', () => {
  it('tries the path-inserted URL first, then the root', () => {
    expect(protectedResourceMetadataUrls(new URL('https://example.com/public/mcp'))).toEqual([
      'https://example.com/.well-known/oauth-protected-resource/public/mcp',
      'https://example.com/.well-known/oauth-protected-resource',
    ]);
  });

  it('uses only the root for a server at the origin', () => {
    expect(protectedResourceMetadataUrls(new URL('https://mcp.example.com'))).toEqual([
      'https://mcp.example.com/.well-known/oauth-protected-resource',
    ]);
  });
});

describe('authorizationServerMetadataUrls', () => {
  it('follows the MCP priority order for issuers with a path', () => {
    expect(authorizationServerMetadataUrls(new URL('https://auth.example.com/tenant1'))).toEqual([
      'https://auth.example.com/.well-known/oauth-authorization-server/tenant1',
      'https://auth.example.com/.well-known/openid-configuration/tenant1',
      'https://auth.example.com/tenant1/.well-known/openid-configuration',
    ]);
  });

  it('follows the MCP priority order for issuers without a path', () => {
    expect(authorizationServerMetadataUrls(new URL('https://auth.example.com'))).toEqual([
      'https://auth.example.com/.well-known/oauth-authorization-server',
      'https://auth.example.com/.well-known/openid-configuration',
    ]);
  });
});

describe('classifyTransport', () => {
  it('accepts HTTPS, and HTTP only on loopback when allowed', () => {
    expect(classifyTransport('https://a.example/x', false)).toBe('https');
    expect(classifyTransport('http://127.0.0.1:3000/mcp', true)).toBe('loopback-http');
    expect(classifyTransport('http://localhost/mcp', false)).toBe('insecure');
    expect(classifyTransport('http://a.example/mcp', true)).toBe('insecure');
    expect(classifyTransport('mcp.example.com', true)).toBe('invalid');
    expect(classifyTransport(undefined, true)).toBe('invalid');
  });
});

describe('sameResourceLoosely', () => {
  it('ignores a trailing slash and the case of scheme and host only', () => {
    expect(sameResourceLoosely('https://MCP.example.com/mcp/', 'https://mcp.example.com/mcp')).toBe(
      true,
    );
    expect(sameResourceLoosely('https://mcp.example.com/MCP', 'https://mcp.example.com/mcp')).toBe(
      false,
    );
  });
});
