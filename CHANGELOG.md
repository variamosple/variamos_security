# Changelog

Changes of the npm package `@variamosple/variamos-security`. The Python package `variamos-security` has its own versions and tags (`python-vX.Y.Z`, [python/README.md](python/README.md)). Each version is described in detail in the section of the [README](README.md) that bears its number.

## 0.3.1

Changed, nothing to do for a service:

- **Empty issuer or audience**: `VARIAMOS_JWT_ISSUER` or `VARIAMOS_JWT_AUDIENCE` set but empty (or spaces only) still counts as the default, as before, and now a warning names the variable once per process. An absent variable stays silent. See [Issuer, audience and algorithm of session tokens](README.md#issuer-audience-and-algorithm-of-session-tokens-0017).

## 0.3.0

Added, nothing changes for a service that does not use it:

- **Time of the original sign-in**: `createJwt` writes `auth_time`, the time the user signed in, in seconds. It is the time of issue by default; `createJwt(user, aud, { authTime })` keeps the time of a token being refreshed. `validateToken` and `validateSession` return it in `auth_time` (`SessionInfo`). The issuer can bound how long a session lasts in all, however often it is refreshed. See [Time of the original sign-in](README.md#time-of-the-original-sign-in-030).
- **Contract**: `contract/token-shape.json` holds a token with `auth_time` and one whose `auth_time` is not a number; both are sessions, in Node as in Python. The Python package does not read the claim and needs no new version.

Changed:

- `errorMessage` in the 500 answer of `hasRoles` and `hasPermissions` is kept: its removal, announced for the version after 0.2.0, waits for a release that announces it as breaking.

## 0.2.0

Node 20.19 or later and CommonJS only; the guards read the cookie, then the `Authorization` header, as the Python package does; a token without the shape of a session is refused; `initKeyStore` rejects without a key; one error answer for the guards. Published by GitHub Actions with provenance, approved by a maintainer.

## 0.1.1

`VARIAMOS_JWT_EXP_IN_SECONDS` falls back to 900 seconds when its value is not a whole number of seconds above 0.

## 0.0.17

Session tokens carry an issuer and the platform audience, and are checked for them and for the RS256 algorithm (`VARIAMOS_JWT_CLAIMS_MODE`).
