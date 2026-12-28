## Mental model (Before → After)
- **Before:** <!-- What JWT signing, verification, or middleware guard behavior existed before -->
- **After:** <!-- What changes in token claims, guards, or error responses now -->
- **Why / Decision:** <!-- Rationale and rejected alternatives in plain English -->

## Architecture & contract surface
- **Packages affected:** <!-- Node (@variamosple/variamos-security), Python (variamos-security), or both -->
- **Services affected:** <!-- variamos_ms_admin, vms_projects, vms_language_reviews, variamos_ms_languages -->
- **Cross-language token compatibility:** verified | n/a <!-- Python tests must verify tokens signed by the Node package -->
- **Breaking change:** no

## Risks, unverified surface & rollback
- **Risks / assumptions:** <!-- Risk of rejecting valid sessions or weakening claim enforcement -->
- **Not verified here:** <!-- What CI or local runs did not cover, and why -->
- **Rollback:** <!-- e.g. revert PR or hold npm/PyPI release -->

## Human review focus (2–3 checks before merge)
1. <!-- Key security invariant (RS256, issuer/audience, cutoff, error body) to validate -->
2. <!-- Cross-service deployment compatibility (Node + Python) -->

## Key changes
- `src/...` / `python/...`: <!-- concise summary of the change (max 5–7 bullets) -->

## How to test
- Prerequisites: Node 26 (`.nvmrc` / `.mise.toml`); Python 3 + `pytest` if `python/` changed
1. `npm ci && npm run typecheck && npm run lint && npm run spell && npm run find-deadcode && npm test && npm run build && npm run check-package`
2. <!-- Python verification command if python/ changed -->

## Checklist
- [ ] `npm run typecheck` passes
- [ ] `npm run lint` and `npm run spell` pass with zero warnings
- [ ] `npm run find-deadcode` passes
- [ ] `npm test`, `npm run build`, and `npm run check-package` (pack + publint) pass
- [ ] Python test suite passes if JWT claims or `python/` changed
- [ ] No secrets, private keys, or internal-only notebook references included (published publicly on npm & PyPI)
