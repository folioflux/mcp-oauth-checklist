# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Checklist for connecting a remote MCP server with OAuth to ChatGPT, Claude, Codex, VS Code and Cursor, with a table of host differences, redirect URIs and sources (checked on 2026-12-18 against MCP specification 2026-07-28).
- CLI `mcp-oauth-check`: read-only checks for the 401 challenge, protected resource metadata, authorization server metadata, PKCE, issuer identification and client registration.
- CLI options `--register` (Dynamic Client Registration), `--refresh` (refresh, `Cache-Control: no-store`, `expires_in`, rotation) and `--check-replay` (a replaced refresh token gets `invalid_grant`).
- Text and JSON reports; exit codes for CI.
- Library: `checkServer`, `formatText`, `formatJson` and `parseWwwAuthenticate`.
- A made-up demo server with 17 misconfiguration profiles, used by the examples and tests.
