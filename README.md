# mcp-oauth-checklist

[![CI](https://github.com/folioflux/mcp-oauth-checklist/actions/workflows/ci.yml/badge.svg)](https://github.com/folioflux/mcp-oauth-checklist/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A practical checklist for connecting a remote MCP server with OAuth to ChatGPT, Claude, Codex, VS Code and Cursor, and a small CLI that checks your server's discovery metadata, PKCE, client registration and refresh token rotation.

> **Status:** early (v0.1.0). Host behaviour changes often; every host fact below links to the page it comes from, checked on 2026-12-18. Not yet published to npm; install from source for now.

## Why

Getting an MCP server to answer a demo question is quick. Getting it to sign people in reliably in several AI hosts is mostly OAuth work: discovery documents, client registration, redirect URIs, refresh token rotation and asking for more permission later. The [MCP authorization spec](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) defines the protocol, but each host reads it a little differently.

This repository collects what we learned while [building the FolioFlux MCP server](https://www.folioflux.com/blog/how-we-built-the-folioflux-mcp-server), checked against the spec and the hosts' own documentation. It contains no FolioFlux code; the examples are made up.

## Quick start

Requires Node.js 24 or later.

```sh
git clone https://github.com/folioflux/mcp-oauth-checklist.git
cd mcp-oauth-checklist
pnpm install
pnpm build
node dist/cli.js https://mcp.example.com/mcp
```

By default the checker only reads: it sends one MCP request without a token, then fetches the metadata documents that request points to. Nothing is created or changed on your server.

```text
Authorization server metadata
  PASS  Authorization server metadata is published  [as.document, MUST]
  PASS  `issuer` matches the authorization server URL exactly  [as.issuer, MUST]
  FAIL  PKCE with S256 is advertised  [as.pkce-s256, MUST]
      code_challenge_methods_supported is missing. MCP clients must then refuse to proceed, even if
      your server supports PKCE.
      See https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations#authorization-code-protection
...
Result: NOT READY (1 failed, 2 warnings, 19 passed, 2 skipped)
```

The exit code is `0` when no check failed, `1` when at least one failed and `2` for usage errors, so it works in CI. `--json` prints the report as JSON.

### Optional checks that touch your server

| Option                     | What it does                                                                                                                                                                                                                                                           |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--register`               | Registers a test client through Dynamic Client Registration, like a host would. This creates a client on your authorization server.                                                                                                                                    |
| `--refresh`                | Exchanges a refresh token at your token endpoint and checks the response, `Cache-Control: no-store`, `expires_in` and rotation. Reads `MCP_CLIENT_ID` and `MCP_REFRESH_TOKEN` from the environment, so they stay out of shell history. Token values are never printed. |
| `--refresh --check-replay` | Then sends the replaced refresh token again and expects `invalid_grant`. A server with replay detection may end the whole connection, which is the point: use a throwaway connection.                                                                                  |

### Try it without a server

`examples/demo-server.mjs` is a made-up MCP server with its own authorization server, plus 17 profiles that each break one thing:

```sh
node examples/demo-server.mjs              # a well-configured server on 127.0.0.1:8765
node examples/demo-server.mjs no-pkce      # the same server without PKCE metadata
node dist/cli.js http://127.0.0.1:8765/mcp --allow-http
```

`pnpm run examples` runs the checker against every profile.

## The checklist

Each item says who requires it: **spec** (the MCP authorization spec or an RFC it uses), a named **host**, or **lesson** (not required anywhere, but it cost us time). Items the CLI checks carry the check ID.

### 1. Discovery: let every host find your authorization server

- [ ] Answer an MCP request without a token with **HTTP 401**, not 200 or a redirect to a login page. Claude does not honour `WWW-Authenticate` on a 200. _(host: [Claude](https://claude.com/docs/connectors/building/authentication#serve-discovery-metadata); `rs.unauthenticated-401`)_
- [ ] Put `WWW-Authenticate: Bearer resource_metadata="…"` on that 401. Hosts can also probe the well-known URLs, but the header is the most reliable path. _(spec, host: Claude; `rs.www-authenticate`)_
- [ ] Publish [Protected Resource Metadata (RFC 9728)](https://www.rfc-editor.org/rfc/rfc9728) at the URL in the header, and ideally at `/.well-known/oauth-protected-resource/<your-mcp-path>` as well. _(spec; `prm.document`)_
- [ ] Make `resource` **exactly** the URL people paste into the host, including the path and without a trailing slash you did not mean. Claude needs an exact match, and ChatGPT sends this value as the `resource` parameter. _(spec, hosts: Claude, ChatGPT; `prm.resource`)_
- [ ] List your issuer in `authorization_servers`. If you list several, put your primary one first: Claude uses only the first entry. _(spec, host: Claude; `prm.authorization-servers`)_
- [ ] Serve everything over HTTPS. _(spec; `rs.https`, `as.endpoints`)_

### 2. Authorization server metadata

- [ ] Serve [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414) metadata at `/.well-known/oauth-authorization-server` (with path insertion if your issuer has a path) or OpenID Connect Discovery. _(spec; `as.document`)_
- [ ] Make `issuer` identical to the entry in `authorization_servers`. Clients must reject metadata whose issuer differs, even by a trailing slash. _(spec; `as.issuer`)_
- [ ] Advertise `code_challenge_methods_supported: ["S256"]`. Without it, MCP clients must refuse to continue, even if your server does PKCE. _(spec; `as.pkce-s256`)_
- [ ] Advertise `response_types_supported: ["code"]` and `grant_types_supported: ["authorization_code", "refresh_token"]`. _(RFC 8414, lesson; `as.response-type-code`, `as.refresh-grant`)_
- [ ] Return `iss` in every authorization response, including errors, and advertise `authorization_response_iss_parameter_supported: true` ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)). The spec says SHOULD today and expects MUST later; ChatGPT and Codex use their stable redirect URIs only when it is advertised. _(spec, hosts: ChatGPT, Codex; `as.iss-parameter`)_

### 3. Client registration: CIMD first, DCR as a fallback

- [ ] Support [Client ID Metadata Documents](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration#client-id-metadata-documents) (CIMD): the host's `client_id` is an HTTPS URL to its metadata, and you fetch it. Advertise `client_id_metadata_document_supported: true`. _(spec SHOULD; `reg.mechanism`)_
- [ ] For Claude and Codex to pick CIMD, also list `none` in `token_endpoint_auth_methods_supported`; otherwise they fall back to DCR. _(hosts: Claude, Codex; `reg.cimd-public-client`)_
- [ ] Decide which CIMD URLs you accept. An allowlist of reviewed metadata URLs (the hosts' documents are listed below) keeps a stranger's self-declared client off your consent screen. _(lesson)_
- [ ] Keep [Dynamic Client Registration](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration#dynamic-client-registration) (DCR) only as a fallback: it is deprecated as of MCP 2026-07-28, and Claude registers a new client on every fresh connection through it. If you keep it, consider limiting it to native clients with loopback redirect URIs, whose port changes between sign-ins. _(spec, host: Claude; `reg.dcr-register` with `--register`)_
- [ ] Treat every host as a public client: no client secrets, PKCE on every authorization. _(spec, lesson)_

### 4. Redirect URIs: allow each host's callback exactly

- [ ] Add each host's redirect URI to your allowlist (see [the table below](#redirect-uris)). Match them exactly, except loopback ports for native clients. _(spec, hosts)_
- [ ] For native clients (Claude Code, Codex CLI, VS Code), accept loopback redirects on any port, for both `localhost` and `127.0.0.1` where the host uses both. _(host: Claude Code; [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252#section-7.3))_
- [ ] On the consent screen, show the redirect URI's host clearly, and warn when it is only `localhost`. _(spec)_

### 5. Tokens: audience, lifetime, rotation and replay

- [ ] Accept the `resource` parameter in authorization and token requests and bind the token to it; reject tokens issued for another resource. Never pass a client's token through to an upstream API. _(spec)_
- [ ] Issue short-lived access tokens with `expires_in`. Claude refreshes on a 401 and up to five minutes before expiry. _(spec, host: Claude; `token.expires-in`)_
- [ ] Send `Cache-Control: no-store` on token responses. _(RFC 6749; `token.no-store`)_
- [ ] Issue refresh tokens, or people reconnect every time an access token expires. Our first version had one-hour grants with no refresh, and nobody will sign in every hour. _(lesson; `token.refresh`)_
- [ ] Rotate refresh tokens: every refresh returns a new one and retires the old one. Required for public clients unless tokens are sender-constrained. _(spec; `token.rotation`)_
- [ ] Treat a replaced refresh token that comes back as a possible copy: reject it with `invalid_grant`, end that connection and write an audit entry. Allow for hosts that send two refreshes at once: the token replaced moments ago can get a plain `invalid_grant` instead of ending everything. _(spec for the error code, lesson for the rest; `token.replay` with `--check-replay`)_
- [ ] Return RFC 6749 error codes, `invalid_grant` for a dead refresh token, not `invalid_request` or your own code. _(host: Claude)_
- [ ] Accept `application/x-www-form-urlencoded` at the token endpoint, and answer within 10 seconds (30 for refreshes). _(host: Claude)_
- [ ] Store only hashes of refresh tokens. _(lesson)_
- [ ] List `offline_access` in the authorization server's `scopes_supported` if you issue refresh tokens only for it: Claude and Claude Code add it to their request only when it is listed. Do not put it in the resource's `scopes_supported` or `WWW-Authenticate`. _(spec, host: Claude; `as.offline-access`, `scopes.offline-access-at-resource`)_

### 6. Scopes and asking for more permission

- [ ] Put a `scope` parameter on the 401 challenge with the minimum needed to start. Without it, Claude and Codex fall back to everything in the resource's `scopes_supported`. _(spec SHOULD, hosts: Claude, Codex; `scopes.hint`)_
- [ ] Make the default grant read-only, and ask for write access later. _(lesson)_
- [ ] When a call needs a scope the token lacks, answer with an `insufficient_scope` challenge that lists **all** scopes the operation needs, in one go. _(spec)_
- [ ] Deliver that challenge where each host reads it. Claude and Claude Code act on an HTTP 403 with `WWW-Authenticate: Bearer error="insufficient_scope", scope="…"`. ChatGPT reads it from a tool result with `isError: true` and `_meta["mcp/www_authenticate"]`, and also needs `securitySchemes` on the tool. Our server sends the same refusal either way depending on the client. _(spec, hosts: ChatGPT, Claude Code; observed with Claude)_
- [ ] Expect a host to create a **new** connection when it signs in again for more scope. Group connections by owner, client and redirect URI so one Revoke ends them all, and so the settings page does not show the same assistant twice. _(lesson)_

### 7. Consent and revocation

- [ ] Show the client's self-declared name, its redirect host, the permissions and how long access lasts. _(spec for the redirect host, lesson for the rest)_
- [ ] Scope each connection to one account or workspace the person picks. _(lesson)_
- [ ] Check the token, its scope and the person's access to the data on every call, in the backend that owns the data, not only in the MCP layer. _(spec, lesson)_
- [ ] Let people revoke a connection in your app, and check that revoking blocks the next request at once. _(lesson)_

### 8. Test in every host you claim to support

- [ ] Run `mcp-oauth-check` in CI against a staging server.
- [ ] Sign in from each host with a test account and synthetic data: first connection, a refresh after the access token expires, a step-up for a write scope, and a revoke. SDK tests are necessary but not enough; each host handles refresh, permission prompts and reconnection in its own way. _(lesson)_
- [ ] Debug a single OAuth step with the [MCP Inspector](https://modelcontextprotocol.io/docs/tools/inspector) auth settings, which [OpenAI's guide](https://developers.openai.com/plugins/build/auth) also recommends.

## Host differences

What each host documents, checked on 2026-12-18. "Not documented" means we found nothing on the pages listed in [Sources](#sources), not that the host lacks the feature.

|                        | ChatGPT                                                                          | Claude (web, desktop, mobile, Claude Code)                                                                                                               | Codex CLI                                                                                                                   | VS Code                                                        | Cursor                                                                          |
| ---------------------- | -------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| Client registration    | CIMD when advertised (preferred), DCR, or a predefined client                    | CIMD when `client_id_metadata_document_supported` and `none` are advertised, otherwise DCR; or a client you give Anthropic. Claude Code has its own CIMD | CIMD when advertised with `none` (and a loopback callback), otherwise DCR; or a pre-registered client (`--oauth-client-id`) | CIMD when advertised, otherwise DCR or a pre-registered client | DCR as a public client, or a static client in `mcp.json`; CIMD not documented   |
| Token endpoint auth    | `none` or `private_key_jwt`                                                      | `none` for CIMD and DCR; `private_key_jwt` in some cases                                                                                                 | `none` for CIMD; `--oauth-client-secret` for a confidential pre-registered client                                           | Not documented                                                 | No secret with DCR; optional `CLIENT_SECRET` for static clients                 |
| Scopes requested       | Advertised OIDC scopes by default                                                | `scope` from the 401, else `scopes_supported`; adds `offline_access` if the authorization server lists it                                                | Configured scopes, else the 401 `scope`, else `scopes_supported`; may add `offline_access`                                  | Not documented                                                 | Configured `auth.scopes`, else `scopes_supported` from the authorization server |
| Refresh                | Not documented beyond "tokens can expire or rotate normally"                     | On a 401 and up to 5 minutes before expiry; expects `invalid_grant` and rotation                                                                         | Not documented                                                                                                              | Not documented                                                 | Uses the refresh token; signs in again without one                              |
| Step-up for more scope | Tool result with `_meta["mcp/www_authenticate"]` plus per-tool `securitySchemes` | Claude Code: 403 `insufficient_scope` marks the server as needing sign-in. Web: 403 with `WWW-Authenticate` (observed, not documented)                   | Not documented                                                                                                              | Not documented                                                 | Not documented                                                                  |
| RFC 9207 `iss`         | Checked when advertised; a missing or different `iss` is rejected                | Not documented                                                                                                                                           | Checked when advertised, as in ChatGPT                                                                                      | Not documented                                                 | Not documented                                                                  |
| Time limits            | Not documented                                                                   | 10 s for discovery, registration and token; 30 s for refresh                                                                                             | Not documented                                                                                                              | Not documented                                                 | Not documented                                                                  |

### Redirect URIs

| Host                                  | Redirect URI to allow                                                                                                                                                                                                                |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| ChatGPT                               | `https://chatgpt.com/connector_platform_oauth_redirect` when your server meets the RFC 9207 issuer requirements; otherwise `https://chatgpt.com/connector/oauth/{callback_id}`. Copy the exact value from the app's management page. |
| Claude (web, desktop, mobile, Cowork) | `https://claude.ai/api/mcp/auth_callback`                                                                                                                                                                                            |
| Claude Code                           | `http://localhost/callback` and `http://127.0.0.1/callback` on any port                                                                                                                                                              |
| Codex CLI                             | `http://127.0.0.1/callback` on any port when your server supports RFC 9207 `iss`; otherwise a server-specific path, `http://127.0.0.1/callback/<callback_id>`, on any port. Match host and path exactly.                             |
| VS Code                               | `http://127.0.0.1:33418/` and `https://vscode.dev/redirect`                                                                                                                                                                          |
| Cursor                                | `https://www.cursor.com/agents/mcp/oauth/callback` (web and cloud agents) and `http://localhost:8787/callback` (desktop app)                                                                                                         |

### Client ID Metadata Document URLs

If you allowlist CIMD clients, these are the documents the hosts name:

- Claude Code: `https://claude.ai/oauth/claude-code-client-metadata`
- VS Code: `https://vscode.dev/oauth/client-metadata.json`
- Codex CLI: `https://chatgpt.com/oauth/codex/client.json` when your server supports RFC 9207 `iss`, otherwise `https://chatgpt.com/oauth/codex/<callback_id>/client.json`
- ChatGPT: see [OpenAI's guide](https://developers.openai.com/plugins/build/auth#client-registration) for the current document and its `token_endpoint_auth_methods_supported`.

## What the CLI checks

| ID                                  | Requirement | Checks                                                                                      |
| ----------------------------------- | ----------- | ------------------------------------------------------------------------------------------- |
| `rs.https`                          | MUST        | The server URL uses HTTPS (`--allow-http` permits loopback for local testing)               |
| `rs.unauthenticated-401`            | HOST        | A request without a token gets HTTP 401                                                     |
| `rs.www-authenticate`               | HOST        | The 401 has a `Bearer` challenge with a working `resource_metadata` URL                     |
| `prm.document`                      | MUST        | Protected resource metadata is found (header URL, then path-inserted, then root well-known) |
| `prm.resource`                      | MUST        | `resource` equals the server URL exactly                                                    |
| `prm.authorization-servers`         | MUST        | At least one HTTPS issuer; notes that Claude uses only the first                            |
| `scopes.hint`                       | SHOULD      | The 401 `scope`, or at least `scopes_supported`, tells hosts what to request                |
| `scopes.offline-access-at-resource` | SHOULD      | `offline_access` is not requested by the resource                                           |
| `as.document`                       | MUST        | Authorization server metadata is found, in the spec's priority order                        |
| `as.issuer`                         | MUST        | `issuer` is identical to the `authorization_servers` entry                                  |
| `as.endpoints`                      | MUST        | Authorization and token endpoints exist and use HTTPS                                       |
| `as.pkce-s256`                      | MUST        | `code_challenge_methods_supported` includes `S256`                                          |
| `as.response-type-code`             | MUST        | `response_types_supported` includes `code`                                                  |
| `as.refresh-grant`                  | TIP         | `grant_types_supported` includes `authorization_code` and `refresh_token`                   |
| `as.offline-access`                 | HOST        | `offline_access` is in the authorization server's `scopes_supported` (Claude)               |
| `as.iss-parameter`                  | SHOULD      | `authorization_response_iss_parameter_supported` is `true`                                  |
| `reg.mechanism`                     | SHOULD      | CIMD is advertised; DCR alone is a warning, neither is a failure                            |
| `reg.cimd-public-client`            | HOST        | With CIMD, `none` is in `token_endpoint_auth_methods_supported` (Claude, Codex)             |
| `reg.dcr-register`                  | MUST        | With `--register`: DCR returns 201 and a `client_id`                                        |
| `token.refresh`                     | MUST        | With `--refresh`: the refresh grant, with `resource`, returns an access token               |
| `token.no-store`                    | MUST        | With `--refresh`: the token response has `Cache-Control: no-store`                          |
| `token.expires-in`                  | SHOULD      | With `--refresh`: `expires_in` is present and at most one day                               |
| `token.rotation`                    | MUST        | With `--refresh`: a new refresh token is issued                                             |
| `token.replay`                      | MUST        | With `--check-replay`: the replaced refresh token gets `invalid_grant`                      |

**Requirement** says where a check comes from: `MUST` and `SHOULD` from the spec or an RFC, `HOST` from a host's documentation, `TIP` from experience.

It also works as a library:

```ts
import { checkServer, formatText } from '@folioflux/mcp-oauth-checklist';

const report = await checkServer('https://mcp.example.com/mcp');
console.log(formatText(report));
if (report.summary.fail > 0) process.exitCode = 1;
```

## Limits

- It cannot sign in. The browser part of the flow (consent, redirect URIs, `iss` in the authorization response, step-up) is in the checklist, not the CLI.
- It checks what your server advertises, not what every host does with it. Hosts change; test in each host you support.
- It follows only the first entry in `authorization_servers`.
- The unauthenticated request is an `initialize` call. If your server rejects it before looking for a token, try `--protocol-version`.
- `--register` creates a client on your server, and `--check-replay` may end the connection it tests. Use a staging server or a throwaway connection.

## Sources

Checked on 2026-12-18:

- MCP authorization spec, version 2026-07-28: [Authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization), [Authorization Server Discovery](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery), [Client Registration](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration), [Security Considerations](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations)
- ChatGPT: [Authentication](https://developers.openai.com/plugins/build/auth) (OpenAI developer docs)
- Claude: [Authentication for connectors](https://claude.com/docs/connectors/building/authentication) and [Claude Code MCP](https://code.claude.com/docs/en/mcp)
- Codex: [Model Context Protocol](https://learn.chatgpt.com/docs/extend/mcp?surface=cli) (the old `developers.openai.com/codex/mcp` link redirects here)
- VS Code: [MCP developer guide](https://code.visualstudio.com/api/extension-guides/ai/mcp)
- Cursor: [MCP](https://cursor.com/docs/context/mcp). When we checked, this link redirected to a page on docs.grok.com; the Cursor facts above come from that page, which still lists the `cursor.com` callback URLs.
- Lessons: [What it took to connect a finance app to Claude and ChatGPT over MCP](https://www.folioflux.com/blog/how-we-built-the-folioflux-mcp-server)

Found something out of date? Please open an issue with a link to the source.

## Contributing

Corrections with a source link, new checks and new host notes are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md). Please report security problems privately, as described in [SECURITY.md](SECURITY.md).

## License

Released under the [MIT License](LICENSE).

## About

Made by [FolioFlux](https://folioflux.com). Questions: [hello@folioflux.com](mailto:hello@folioflux.com). Security reports: [security@folioflux.com](mailto:security@folioflux.com).
