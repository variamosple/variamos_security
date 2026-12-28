# VariaMos Security

## Overview

This project utilizes JSON Web Tokens (JWT) for authentication and authorization. It includes key management using `jose` and middleware functions to handle role-based and permission-based access control.

### Node version and module format (0.2.0)

The library needs Node 20.19 or later (`engines`). It is published as CommonJS only (`dist/index.js`), the file that `main` names. It loads `jose` 6, an ES module, with `require`, which Node runs without a flag only from 20.19 (and 22.12 in the 22 line). An older Node stops at startup with `ERR_REQUIRE_ESM`.

Up to 0.1.1, the package also held an ES module copy (`dist/index.mjs`). No field of `package.json` pointed to it, so Node and the bundlers always loaded the CommonJS file, from `import` as from `require`: removing it changes nothing for a service.

### Python package

The Python services (FastAPI, such as `vms_projects`) verify the same session tokens with the Python package [`variamos-security`](https://pypi.org/project/variamos-security/), whose source is in [`python/`](python/README.md). A change to the claims of the tokens must be made in both, and the tests of `python/` check a token signed by this library.

## Config

### Environment Variables

To configure the key management, you need to set the following environment variables:

- **`VARIAMOS_PRIVATE_KEY_PATH`**: The path to the private key file used for signing JWT tokens. This file should be in PEM format. For example:

  ```sh
  VARIAMOS_PRIVATE_KEY_PATH=path/to/private-key.pem
  ```

- **`VARIAMOS_PUBLIC_KEY_PATH`**: The path to the public key file used for verifying JWT tokens. This file should be in PEM format (RSA). For example:
  ```sh
  VARIAMOS_PUBLIC_KEY_PATH=path/to/public-key.pem
  ```

- **`VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH`** *(optional)*: The path to the previous RSA public key file during a zero-downtime key rotation. Verification always tries the current public key first (or the cached public half derived from the private key when `VARIAMOS_PUBLIC_KEY_PATH` is absent) and falls back to the previous key only on a signature mismatch. Signing (`createJwt`) always uses `VARIAMOS_PRIVATE_KEY_PATH`. Every configured key file must be a readable RSA key; non-RSA keys (such as EC, Ed25519 or RSA-PSS) are rejected at startup.
  ```sh
  VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH=path/to/previous-public-key.pem
  ```

### Issuer, audience and algorithm of session tokens (0.0.17)

Every VariaMos service accepts the same session token (single sign-on). Besides its signature, a token is checked for:

- **its algorithm**: RS256 only, the one `createJwt` signs with. Any other algorithm is refused.
- **its issuer** (`iss`): `VARIAMOS_JWT_ISSUER`, `variamos_ms_admin` by default.
- **its audience** (`aud`): it must hold `VARIAMOS_JWT_AUDIENCE`, `variamos-platform` by default. The audience names the platform, not one service.

`createJwt(user, host)` sets the issuer and `aud: ["variamos-platform", host]`. The host is the domain the user goes to, as before. Given the `aud` of a token being refreshed, it keeps the host and sets the platform again. `audienceHost(aud)` returns that host, for a token issued before or after 0.0.17.

`VARIAMOS_JWT_CLAIMS_MODE` says what a verifier does with a token whose issuer or audience is wrong or missing:

| Value | Effect |
| --- | --- |
| `off` | Nothing, as before 0.0.17. |
| `warn` (default) | The token is accepted and the reason is logged (`JWT accepted although ...`). |
| `enforce` | The token is refused with a 401. |

An unknown value counts as `warn`. Tokens issued before 0.0.17 have no issuer: switch a service to `enforce` only once the issuer runs 0.0.17 and those tokens have expired.

Since 0.3.1, `VARIAMOS_JWT_ISSUER` or `VARIAMOS_JWT_AUDIENCE` set but empty (or spaces only) still counts as the default, and a warning names the variable once per process (`VARIAMOS_JWT_ISSUER is set but empty: "variamos_ms_admin" is used`). An absent variable stays silent.

### Lifetime of session tokens (0.1.1)

`VARIAMOS_JWT_EXP_IN_SECONDS` sets how long a token of `createJwt` lasts, 900 seconds (15 minutes) by default. It must be a whole number of seconds above 0, spaces around it aside. Any other value (empty, not a number, negative, `0`, a decimal such as `1.5`, `1e3`) counts as the default, and a warning names it once (`VARIAMOS_JWT_EXP_IN_SECONDS "..." is not a whole number of seconds above 0: 900 is used`). Before 0.1.1, an empty value signed tokens that were expired at once.

`validateToken` still returns an expired token, so the admin service can refresh it. Its signature, issuer and audience are checked as for any other token. `validateSession` refuses it.

### Time of the original sign-in (0.3.0)

A session token carries `auth_time`, the time the user signed in, in seconds since the epoch (the name of OpenID Connect). It lets the issuer bound how long a session lasts in all, however often it is refreshed: `iat` is new at each refresh, `auth_time` is not.

- `createJwt(user, aud)` sets `auth_time` to the time of issue (`iat`): a new sign-in needs nothing more.
- `createJwt(user, aud, { authTime })` keeps the time of a token being refreshed: give the `auth_time` of the old token. A token issued before 0.3.0 has none: leave `authTime` out, and the refreshed token gets one from then on.
- `authTime` must be a whole number of seconds above 0, not later than now beyond the clock tolerance (30 seconds); any other value makes `createJwt` reject, as for a missing user.
- `validateToken` and `validateSession` return it in `auth_time` when it is a whole number of seconds above 0, and leave it out otherwise. They do not refuse a token for it, with or without it (`contract/token-shape.json`): the Python package does not read it.
- The library sets no maximum: the issuer (`variamos_ms_admin`) refuses to refresh a session whose `auth_time` is too old. The other services are not concerned; they keep refusing a token at its `exp`.

### Reading the session token (0.2.0)

`isAuthenticated`, `isNamedAccount`, `hasRoles` and `hasPermissions` read the same tokens as the Python package, in the same order (`contract/token-reading.json`, played by the tests of both):

- **Cookie, then header**: the `authToken` cookie is tried first. When it is refused as unauthenticated (expired, invalid), the `Authorization: Bearer` header is tried (`getTokens`, `firstValid`). A valid cookie without the permission answers 403: the header is not tried to gain rights. Before, a stale cookie hid a valid header. `getToken` still returns one token, the cookie first.
- **Bearer scheme**: the header must start with `Bearer`, in any case, followed by the token (`bearerToken`). A header without it, such as the token alone, gives no token.
- **Clock tolerance**: `validateSession` accepts a token up to 30 seconds after its expiry, for the clock difference between services. `isSessionExpired(exp)` has no tolerance, so the issuer refreshes a token as soon as it expires; `isSessionExpired(exp, seconds)` applies one.

### Shape of the session token and keys at startup (0.2.0)

- **Shape**: a genuine token (signed by the platform key) is a session only with the claims of one, as in the Python package (`contract/token-shape.json`, played by the tests of both): `sub` a non-empty string; `name`, `userName` and `email` strings; `roles` and `permissions` lists of strings, which may be absent; `iss` a string and `aud` a string or a list of strings, which may be absent; `iat` and `exp` safe whole integers when present (decimals, numeric strings, booleans and `null` are refused). Any other token answers 401 (`sessionInfoOf`). Before, a token without `sub` passed with `req.user.id` undefined. A session without roles or permissions answers 403 to `hasRoles` and `hasPermissions`.
- **Logs**: a refused token logs the error code of jose (`JWT refused: ERR_JWS_SIGNATURE_VERIFICATION_FAILED`) or the names of the claims that are not those of a session, never the token or the values of its claims.
- **Keys**: `initKeyStore` rejects when any configured key variable (`VARIAMOS_PRIVATE_KEY_PATH`, `VARIAMOS_PUBLIC_KEY_PATH`, `VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH`) is set but its file is missing, unreadable or not an RSA key, and when neither `VARIAMOS_PUBLIC_KEY_PATH` nor `VARIAMOS_PRIVATE_KEY_PATH` is set. When `VARIAMOS_PUBLIC_KEY_PATH` is absent and a private key is loaded, its public half is derived once at startup and cached. Await `initKeyStore()` before the service listens and stop on a rejection: a service without a primary key answers 401 to everyone.
- **Types**: `req.user` is optional, as other libraries (Passport) declare it.

### Error answers (0.2.0)

Every error of `isAuthenticated`, `isNamedAccount`, `hasRoles` and `hasPermissions` has one body, the same as the Python package (`contract/error-answers.json`, played by the tests of both): the `ResponseModel` at the root, whose `errorCode` is the HTTP status as a number, with its message and no other field.

| Status | When | Body |
| --- | --- | --- |
| 401 | No token, or none that is a valid, unexpired session | `{ "errorCode": 401, "message": "Please log in." }` (or another message) |
| 403 | A valid session without the rights | `{ "errorCode": 403, "message": "Access denied, not enough permissions." }` |
| 500 | An error the guard did not expect | `{ "errorCode": 500, "message": "Internal server error" }` |

- A client decides on the HTTP status, or on `errorCode`, which is the same number. The codes in letters (`"UNAUTHORIZED_ACCESS"`, `"FORBIDDEN"`) belong to the routes of `variamos_ms_admin`, not to these guards. Show `message` to the user; its words may change.
- An error that `isAuthenticated` did not expect answers 500, as in the other guards; it answered 401 before, which signed the user out for a failure of the service.
- Kept for one version, beside these fields: the 500 of `hasRoles` and `hasPermissions` still holds `errorMessage`, its whole body up to 0.1.1. It will be removed in a release that announces the change as breaking, not in a minor one.

Ensure that these environment variables are set in your environment or in a `.env` file if you are using a package like `dotenv` to manage environment variables.

### Example `.env` File

Create a `.env` file in the root of your project with the following content:

```env
VARIAMOS_PRIVATE_KEY_PATH=path/to/private-key.pem
VARIAMOS_PUBLIC_KEY_PATH=path/to/public-key.pem
# Optional: previous RSA public key accepted during key rotation
VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH=path/to/previous-public-key.pem
# Optional (0.0.17): defaults shown
VARIAMOS_JWT_ISSUER=variamos_ms_admin
VARIAMOS_JWT_AUDIENCE=variamos-platform
VARIAMOS_JWT_CLAIMS_MODE=warn
# Optional (0.1.1): default shown, a whole number of seconds above 0
VARIAMOS_JWT_EXP_IN_SECONDS=900
```

## Development

Requires Node 26 (`.nvmrc`, `.mise.toml`). `npm install` sets up the Git hooks: Biome and cspell on the staged files before a commit, the conventional commit format, and typecheck, lint and tests before a push. The CI runs the same commands on every pull request, and loads the built package on Node 20.19, the oldest version `engines` allows. A release is published by GitHub Actions (see [Release](#release)).

```sh
npm ci
npm run typecheck
npm run lint            # Biome (shared configuration of the admin module), no rule silenced in a comment
npm run spell           # cspell
npm run find-deadcode   # knip: unused files, exports and dependencies
npm test
npm run build
npm run check-package   # what npm pack would publish, then publint
```

`npm run format` formats the code with Biome.

## Release

A release is staged on npm by GitHub Actions, with trusted publishing: npm trusts the workflow `publish-npm.yml` of this repository in the `npm` environment, so no token is stored, and the package carries its provenance (the commit and the workflow that built it). The workflow cannot publish on its own: a maintainer approves the staged version with two-factor authentication.

1. Raise `version` in `package.json` (`npm version X.Y.Z --no-git-tag-version`) in a pull request, and merge it.
2. Push the tag `vX.Y.Z` on that commit of `main`: the workflow checks that the commit is on `main` and that the tag matches the version, runs the checks, builds the package and waits for an approval in the `npm` environment.
3. Once approved, the workflow stages the version on npm (`npm stage publish`).
4. A maintainer publishes it: on npmjs.com, Staged Packages, Approve, or `npm stage list` then `npm stage approve STAGE_ID`, with two-factor authentication. The version is then on npm with its provenance (`npm view @variamosple/variamos-security dist.attestations`).

Settings on npmjs.com (package `@variamosple/variamos-security`, Settings, Trusted publishing): GitHub Actions, organization `variamosple`, repository `variamos_security`, workflow `publish-npm.yml`, environment `npm`, staged publishing allowed and direct publishing (`npm publish`) not allowed. The Python package has its own tag and workflow ([python/README.md](python/README.md#release)).

## Key Management

### Dependencies

- `fs` - File system module to read key files.
- `jose` - Library for signing and verifying JSON Web Signatures (JWS, RS256).
- `crypto` - Node.js module that parses PEM keys (KeyObject).
- `path` - Module to handle and transform file paths.
- `@types/express` - Type definitions for Express.

### Key Management Functions

#### `initKeyStore`

Initializes the key store by loading public and private keys from the filesystem and adding them to the JWK key store.

**Function Signature:**

```typescript
export const initKeyStore: () => Promise<void>;
```

**Description:**

- Reads the private key from the path specified in the environment variable `VARIAMOS_PRIVATE_KEY_PATH`.
- Reads the current public key from the path specified in `VARIAMOS_PUBLIC_KEY_PATH`, and an optional previous public key from `VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH` for key rotation.
- Keeps the private key under the ID `private-signing-key`, which signs the tokens, and verifies tokens with the current public key first (or the cached public half derived once from the private key when `VARIAMOS_PUBLIC_KEY_PATH` is absent), falling back to the previous public key only on a signature verification failure.
- Loads each key on its own: an unreadable private key does not keep the public key out.
- Rejects when any configured variable points to a missing, unreadable or non-RSA key, and when neither `VARIAMOS_PUBLIC_KEY_PATH` nor `VARIAMOS_PRIVATE_KEY_PATH` is set. The message names the variable, never the key or its path. A service that only verifies sets the public key alone.

```typescript
await initKeyStore(); // before app.listen; stop the process on a rejection
```

## Middleware Functions

The four guards read the session token as described in [Reading the session token](#reading-the-session-token-020), set `req.user` and call `next()` when they let the request through, and otherwise answer as described in [Error answers](#error-answers-020).

### `isAuthenticated`

Lets through any valid session.

```typescript
export const isAuthenticated: (
  req: Request,
  res: Response,
  next: NextFunction
) => Promise<void>;
```

- 401 without a valid session; 500 to an error it did not expect.

### `isNamedAccount`

Lets through any valid session that does not hold only the `Guest` role (case-insensitive).

```typescript
export const isNamedAccount: (
  req: Request,
  res: Response,
  next: NextFunction
) => Promise<void>;
```

- 401 without a valid session; 403 when the session only holds the `Guest` role (case-insensitive); 500 to an error it did not expect.
- A session holding another role alongside `Guest` is accepted as a named account.

### `hasRoles`

Lets through a session that holds at least one of `roles`.

```typescript
export const hasRoles: (
  roles?: string[]
) => (req: Request, res: Response, next: NextFunction) => Promise<void>;
```

- 401 without a valid session; 403 when the session holds none of `roles`.
- `hasRoles()` and `hasRoles([])` refuse everyone.

### `hasPermissions`

Lets through a session that holds at least one of `permissions` **and**, when `roles` is not empty, at least one of `roles`.

```typescript
export const hasPermissions: (
  permissions?: string[],
  roles?: string[]
) => (req: Request, res: Response, next: NextFunction) => Promise<void>;
```

- 401 without a valid session; 403 when the session lacks one of the permissions, or, with `roles`, one of the roles.
- A permission is always needed: `hasPermissions()` and `hasPermissions([], ["Administrator"])` refuse everyone. For a route open to a role alone, use `hasRoles`.
- `hasPermissions(["projects::query"], ["Developer"])` needs `projects::query` and the role `Developer`.
