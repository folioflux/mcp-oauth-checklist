import { describe, expect, it } from 'vitest';
import { findBearerChallenge, parseWwwAuthenticate } from '../src/www-authenticate.js';

describe('parseWwwAuthenticate', () => {
  it('reads a Bearer challenge with quoted parameters', () => {
    const header =
      'Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource", scope="files:read"';
    expect(parseWwwAuthenticate(header)).toEqual([
      {
        scheme: 'bearer',
        params: {
          resource_metadata: 'https://mcp.example.com/.well-known/oauth-protected-resource',
          scope: 'files:read',
        },
      },
    ]);
  });

  it('reads an insufficient_scope challenge spread over several lines', () => {
    const header = `Bearer error="insufficient_scope",
                         scope="files:read files:write",
                         resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource",
                         error_description="File write permission required"`;
    const [challenge] = parseWwwAuthenticate(header.replace(/\n/g, ' '));
    expect(challenge?.params).toEqual({
      error: 'insufficient_scope',
      scope: 'files:read files:write',
      resource_metadata: 'https://mcp.example.com/.well-known/oauth-protected-resource',
      error_description: 'File write permission required',
    });
  });

  it('handles commas and escaped quotes inside quoted values', () => {
    const [challenge] = parseWwwAuthenticate(
      'Bearer error_description="a, b and \\"c\\"", realm=example',
    );
    expect(challenge?.params).toEqual({ error_description: 'a, b and "c"', realm: 'example' });
  });

  it('separates several challenges and lower-cases scheme and parameter names', () => {
    const challenges = parseWwwAuthenticate(
      'Basic realm="files", BEARER Resource_Metadata="https://a.example/m", DPoP algs="ES256"',
    );
    expect(challenges.map((c) => c.scheme)).toEqual(['basic', 'bearer', 'dpop']);
    expect(challenges[1]?.params).toEqual({ resource_metadata: 'https://a.example/m' });
    expect(challenges[2]?.params).toEqual({ algs: 'ES256' });
  });

  it('reads token68 values, including padding', () => {
    expect(parseWwwAuthenticate('Negotiate dGVzdA==, Bearer realm="x"')).toEqual([
      { scheme: 'negotiate', params: {}, token68: 'dGVzdA==' },
      { scheme: 'bearer', params: { realm: 'x' } },
    ]);
  });

  it('accepts a bare scheme and does not throw on junk', () => {
    expect(parseWwwAuthenticate('Bearer')).toEqual([{ scheme: 'bearer', params: {} }]);
    expect(() => parseWwwAuthenticate('"=,,= ;;')).not.toThrow();
  });
});

describe('findBearerChallenge', () => {
  it('returns the Bearer challenge or undefined', () => {
    expect(findBearerChallenge('Basic realm="x", Bearer scope="a"')?.params.scope).toBe('a');
    expect(findBearerChallenge('Basic realm="x"')).toBeUndefined();
    expect(findBearerChallenge(null)).toBeUndefined();
  });
});
