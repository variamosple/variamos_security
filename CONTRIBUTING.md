# Contributing to @variamosple/variamos-security

Thank you for contributing to the shared VariaMos security library (Node.js and Python).

## Prerequisites

- **Node.js 26** (pinned in `.nvmrc` and `.mise.toml`)
- **Python 3** with `pytest` when working on `python/` or changing JWT token claims

Install Node dependencies strictly from the lockfile:

```bash
npm ci
```

## Security & compatibility rules

This repository publishes both `@variamosple/variamos-security` (npm) and `variamos-security` (PyPI), shared across VariaMos microservices:

- Any change to JWT claims, headers, or signing format must be verified against both the Node and Python test suites.
- Keep `check-package` green so only `dist/`, `package.json`, `README.md`, and `LICENSE` are included in the published tarball.
- Never silence a linter or type rule with inline comments (`scripts/check-suppressions.mjs` blocks them).
- Never commit private keys, tokens, or secrets.

## Verification before opening a PR

Run the same checks enforced in CI:

```bash
npm run typecheck
npm run lint
npm run spell
npm run find-deadcode
npm test
npm run build
npm run check-package
```

If `python/` or JWT payload fields changed, run the Python tests documented in [python/README.md](python/README.md).

## Commits & Pull Requests

- Use **Conventional Commits** in English (`type(scope): imperative summary`, max 72 characters, enforced by `commitlint`).
- Keep PRs focused on one coherent change and fill out the Dual-Audience PR template completely.
- Releases use GitHub Actions trusted publishing (see [README.md](README.md#release)).
