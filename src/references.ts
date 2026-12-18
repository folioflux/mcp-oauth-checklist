/** Documentation links used in check results. All were checked on 2026-12-18. */

const SPEC = 'https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization';

export const REF = {
  specAuthorization: SPEC,
  specScopes: `${SPEC}#scope-selection-strategy`,
  specScopeChallenge: `${SPEC}#scope-challenge-handling`,
  specIssuerValidation: `${SPEC}#authorization-response-validation`,
  specRefreshTokens: `${SPEC}#refresh-tokens`,
  specResource: `${SPEC}#resource-parameter-implementation`,
  specDiscovery: `${SPEC}/authorization-server-discovery`,
  specAsMetadataDiscovery: `${SPEC}/authorization-server-discovery#authorization-server-metadata-discovery`,
  specRegistration: `${SPEC}/client-registration`,
  specCimd: `${SPEC}/client-registration#client-id-metadata-documents`,
  specDcr: `${SPEC}/client-registration#dynamic-client-registration`,
  specSecurity: `${SPEC}/security-considerations`,
  specPkce: `${SPEC}/security-considerations#authorization-code-protection`,
  specTokenTheft: `${SPEC}/security-considerations#token-theft`,
  specTransport: `${SPEC}/security-considerations#communication-security`,
  rfc6749TokenResponse: 'https://www.rfc-editor.org/rfc/rfc6749#section-5.1',
  rfc6749TokenError: 'https://www.rfc-editor.org/rfc/rfc6749#section-5.2',
  rfc7591Response: 'https://www.rfc-editor.org/rfc/rfc7591#section-3.2.1',
  rfc8414: 'https://www.rfc-editor.org/rfc/rfc8414#section-2',
  rfc9728Validation: 'https://www.rfc-editor.org/rfc/rfc9728#section-3.3',
  claudeAuth: 'https://claude.com/docs/connectors/building/authentication',
  claudeDiscovery:
    'https://claude.com/docs/connectors/building/authentication#serve-discovery-metadata',
  claudeRegistration:
    'https://claude.com/docs/connectors/building/authentication#dcr-and-cimd-details',
  claudeScopes:
    'https://claude.com/docs/connectors/building/authentication#pkce-and-requested-scopes',
  claudeTokenRefresh: 'https://claude.com/docs/connectors/building/authentication#token-refresh',
  chatgptAuth: 'https://developers.openai.com/plugins/build/auth',
  chatgptIssuer:
    'https://developers.openai.com/plugins/build/auth#protect-callbacks-with-issuer-identification',
  codexMcp: 'https://learn.chatgpt.com/docs/extend/mcp?surface=cli',
} as const;
