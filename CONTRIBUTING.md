# Contributing to mcp-oauth-checklist

Thanks for your interest in improving mcp-oauth-checklist. Corrections, new checks and new host notes are welcome.

## Scope

This project is a checklist and a small checker for OAuth in remote MCP servers. Please keep changes in that spirit: generic, sourced and easy to verify. Larger ideas are best discussed in an issue first.

## Ground rules

- Be kind and follow the [Code of Conduct](CODE_OF_CONDUCT.md).
- **Cite a source for every host fact.** Link the host's own documentation, the MCP specification or an RFC. If you observed a behaviour that is not documented, say so and describe how you tested it; the README marks such facts as observed.
- **Never paste real tokens, client secrets or authorization codes** in issues, pull requests, tests or fixtures. Use made-up values, like the demo server does.
- Use synthetic data only. Never commit real personal or financial data, or secrets.
- Report security problems privately, as described in [SECURITY.md](SECURITY.md).

## Development setup

You need Node.js 24 or later and pnpm (the version is pinned in `package.json`; `corepack enable` installs it).

```sh
git clone https://github.com/folioflux/mcp-oauth-checklist.git
cd mcp-oauth-checklist
pnpm install
pnpm run check
```

Useful scripts:

| Script               | What it does                                             |
| -------------------- | -------------------------------------------------------- |
| `pnpm run lint`      | ESLint                                                   |
| `pnpm run format`    | Format with Prettier (`format:check` only checks)        |
| `pnpm run typecheck` | TypeScript, no output                                    |
| `pnpm run test`      | Vitest                                                   |
| `pnpm run build`     | Compile `src/` to `dist/`                                |
| `pnpm run examples`  | Run the checker against every demo profile (build first) |
| `pnpm run check`     | Lint, format check, typecheck, test and build            |

## Adding a check

1. Add the check in `src/checks.ts` with a stable ID, the requirement level (`MUST`, `SHOULD`, `HOST` or `TIP`) and a reference link.
2. Add a demo profile in `examples/demo-server.mjs` that breaks exactly that thing, and add it to `examples/run-examples.mjs` and the tests.
3. Add the item to the README checklist and the "What the CLI checks" table.

Checks must stay read-only by default. Anything that creates or changes state on a server needs its own opt-in flag.

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Make your change with tests. Keep pull requests small and focused.
3. Run `pnpm run check` and `pnpm run examples`.
4. Update the README and `CHANGELOG.md` when behaviour or host facts change.
5. Open a pull request and fill in the template.

Pull requests are squash-merged once CI passes and a maintainer has reviewed them.

## License

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
