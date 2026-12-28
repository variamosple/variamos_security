# VariaMos Security Library

This library provides security functionalities for the VariaMos platform, including JWT creation, session validation, role and permission checks, and exception handling.

## Installation

Install it from PyPI, with the FastAPI helpers (`is_authenticated`, `is_named_account`, `has_roles`, `has_permissions`):

```bash
pip install "variamos-security[fastapi]"
```

Since 0.2.0, it installs `PyJWT[crypto]` 2.10.1 or later in place of `python-jose[cryptography]`: no version of `python-jose` fixes its last security advisory, nor any version of `ecdsa`, which it installs. The tokens it signs and the answers of the guards do not change. A service that imports `jose` itself must now declare `python-jose` in its own dependencies. From 0.1.0 to 0.2.0, it installed `python-jose[cryptography]` 3.4.0 or later.

## Session tokens signed by variamos_ms_admin (0.0.3)

`variamos_ms_admin` signs the session tokens with the Node library of this repository (`@variamosple/variamos-security`). Since its 0.0.17, a token carries:

- an issuer, `iss`: `variamos_ms_admin`;
- an audience, `aud`, that is a list: `["variamos-platform", host]`.

Version 0.0.2 of this package read `aud` as a string only: such a token failed its validation and every authenticated request answered 500. Version 0.0.3 reads `aud` as a string or a list and keeps `iss` (`SessionInfo.iss`, `SessionInfo.aud`).

## Verification (0.0.4)

The verifier follows the rules of the Node library:

- **Signature**: RS256 only, with the current public key (`VARIAMOS_PUBLIC_KEY_PATH`) first and an optional previous public key (`VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH`) only on a signature mismatch during zero-downtime key rotation. With the private key alone, its public half is derived once during `load_keys()` and cached (with a single warning logged at startup).
- **Issuer and audience**: the issuer must be `VARIAMOS_JWT_ISSUER` (`variamos_ms_admin` by default) and the audience must hold `VARIAMOS_JWT_AUDIENCE` (`variamos-platform` by default). Since 0.2.1, either variable set but empty (or spaces only) still counts as the default, and a warning names the variable once per process (`VARIAMOS_JWT_ISSUER is set but empty: "variamos_ms_admin" is used`), as in the Node library 0.3.1; an absent variable stays silent. `VARIAMOS_JWT_CLAIMS_MODE` says what happens to a token whose issuer or audience is wrong or missing:

| Value | Effect |
| --- | --- |
| `off` | Nothing. |
| `warn` (default) | The token is accepted and the reason is logged (`JWT accepted although ...`). |
| `enforce` | The token is refused with a 401 (`JWT refused: ...`). |

- **Session fields**: a genuine token without the fields of a session (`sub`, `name`, `userName`, `email`), with an empty `sub`, with `iat`/`exp` that is not a safe whole integer (strings, decimals, booleans and `null` are refused), or with a field of the wrong type, is refused with a 401, not a 500. The log names the fields, never their values. A session without `roles` or `permissions` answers 403 to `has_roles` and `has_permissions`, not 500. The Node library refuses the same shapes (`contract/token-shape.json`, played by the tests of both).
- **Cookie and header**: the `authToken` cookie is read first. When it is refused as unauthenticated (expired, invalid), the `Authorization: Bearer` header is tried. A valid cookie without the permission answers 403: the header is not tried to gain rights. The header must start with `Bearer`, in any case, followed by the token (`bearer_token`); the token alone gives no token. The Node library reads the same way (`contract/token-reading.json`, played by the tests of both).
- **Clock tolerance**: `validate_session` accepts a token up to 30 seconds after its expiry, for the clock difference between services. `is_session_expired(exp)` has no tolerance, so the issuer refreshes a token as soon as it expires; `is_session_expired(exp, seconds)` applies one.

`create_jwt(user, host)` signs as the Node library does: the issuer, and `aud: ["variamos-platform", host]`, or `"variamos-platform"` without host. Given the `aud` of a token being refreshed, it keeps the host.

## Error answers (0.1.0)

With `variamos_security_exception_handler`, every error of `is_authenticated`, `is_named_account`, `has_roles` and `has_permissions` has one body, the same as the Node library (`contract/error-answers.json`, played by the tests of both): the `ResponseModel` at the root, whose `errorCode` is the HTTP status as a number, with its message and no empty field.

| Status | When | Body |
| --- | --- | --- |
| 401 | No token, or none that is a valid, unexpired session | `{"errorCode": 401, "message": "Please log in."}` (or another message) |
| 403 | A valid session without the rights | `{"errorCode": 403, "message": "Access denied, not enough permissions."}` |
| 500 | An error the guard did not expect | `{"errorCode": 500, "message": "Internal server error"}` |

- Up to 0.0.5, the body was `{"error": {...}}`: a client that read `response.data.message` found nothing. The former body stays under `error`, empty fields as `null`, for one version: it is removed in a later version (0.2.0 keeps it: it only replaces `python-jose`). Read the fields at the root.
- An error that `is_authenticated` did not expect answers 500 in this body, as in the other guards; it escaped to FastAPI before.

## Configuration

1. **Create Public and Private Keys for Session Management:**

   - Generate a private key:
     ```bash
     openssl genpkey -algorithm RSA -out jwtRS256.key -pkeyopt rsa_keygen_bits:4096
     ```
   - Generate a public key:
     ```bash
     openssl rsa -in jwtRS256.key -pubout -out jwtRS256.key.pub
     ```

2. **Set Environment Variables:**

   - Set the `VARIAMOS_PRIVATE_KEY_PATH` in your environment:
     ```env
     VARIAMOS_PRIVATE_KEY_PATH=./jwtRS256.key
     ```
   - Set the `VARIAMOS_PUBLIC_KEY_PATH` in your environment:
     ```env
     VARIAMOS_PUBLIC_KEY_PATH=./jwtRS256.key.pub
     ```
   - Optionally set `VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH` during a zero-downtime key rotation:
     ```env
     VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH=./jwtRS256.previous.key.pub
     ```
   - Set the `VARIAMOS_JWT_EXP_IN_SECONDS` in your environment (optional, default is 900 seconds):
     ```env
     VARIAMOS_JWT_EXP_IN_SECONDS=900
     ```
     It must be a whole number of seconds above 0, spaces around it aside. Any other value (empty, not a number, negative, `0`, a decimal) counts as the default, and a warning names it once, as in the Node library 0.1.1. Before 0.0.5, such a value stopped `create_jwt` with a `ValueError` or signed tokens that were expired at once.

## Usage

### Functions

#### `create_jwt`

- **Function:** `create_jwt(user: SessionUser, aud: str | List[str] = None) -> str`
- **Description:** Creates a JWT for the given user, with the issuer and the platform audience.
- **Parameters:**
  - `user` (SessionUser): The user for whom the JWT is created.
  - `aud` (str or list, optional): The host the user goes to, or the `aud` of the token being refreshed.
- **Returns:** The generated JWT as a string.

#### `is_authenticated`

- **Function:** `is_authenticated(request: Request) -> SessionUser`
- **Description:** Validates the session and returns the authenticated user; 401 without a valid session.
- **Parameters:**
  - `request` (Request): The incoming request.
- **Returns:** The authenticated user as a `SessionUser`.

#### `is_named_account`

- **Function:** `is_named_account(request: Request) -> SessionUser`
- **Description:** Validates the session and refuses guest-only sessions (holding only the `Guest` role, case-insensitive); 401 without a valid session, 403 for a guest-only session.
- **Parameters:**
  - `request` (Request): The incoming request.
- **Returns:** The authenticated user as a `SessionUser`.

#### `has_roles`

- **Function:** `has_roles(roles: List[str] = [])`
- **Description:** Lets through a session that holds at least one of `roles`; 401 without a valid session, 403 otherwise. `has_roles()` and `has_roles([])` refuse everyone.
- **Parameters:**
  - `roles` (List[str]): The roles, one of which is needed.
- **Returns:** The authenticated user as a `SessionUser`.

#### `has_permissions`

- **Function:** `has_permissions(permissions: List[str] = [], roles: List[str] = [])`
- **Description:** Lets through a session that holds at least one of `permissions` **and**, when `roles` is not empty, at least one of `roles`; 401 without a valid session, 403 otherwise. A permission is always needed: `has_permissions([], ["Administrator"])` refuses everyone; for a role alone, use `has_roles`.
- **Parameters:**
  - `permissions` (List[str]): The permissions, one of which is needed.
  - `roles` (List[str]): The roles, one of which is needed when not empty.
- **Returns:** The authenticated user as a `SessionUser`.

### Exception Handling

#### `variamos_security_exception`

- **Class:** `VariamosSecurityException`
- **Description:** Custom exception class for security-related errors.
- **Parameters:**

  - `status_code` (int): The HTTP status code.
  - `detail` (ResponseModel): The response model containing error details.
  - `headers` (dict, optional): Additional headers.

- **Function:** `variamos_security_exception_handler(request: Request, exc: VariamosSecurityException)`
- **Description:** Exception handler for `VariamosSecurityException`.
- **Parameters:**
  - `request` (Request): The incoming request.
  - `exc` (VariamosSecurityException): The raised exception.
- **Returns:** A JSON response with the error body described in [Error answers](#error-answers-after-005). Register it on the application: `app.add_exception_handler(VariamosSecurityException, variamos_security_exception_handler)`.

### Configuration

#### `security_config`

- **Function:** `load_keys()`
- **Description:** Loads the private key (`VARIAMOS_PRIVATE_KEY_PATH`), the current public key (`VARIAMOS_PUBLIC_KEY_PATH`), and the optional previous public key (`VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH`), each on its own. When `VARIAMOS_PUBLIC_KEY_PATH` is absent and a private key is loaded, its public half is derived once here and cached (with a single warning). Raises `SecurityKeysError` when any configured variable points to a missing, unreadable or non-RSA key in PEM (PKCS#1, PKCS#8 or SubjectPublicKeyInfo), and when neither `VARIAMOS_PUBLIC_KEY_PATH` nor `VARIAMOS_PRIVATE_KEY_PATH` is set: call it at startup, without catching the error, so that a service without a primary key does not start. The message names the variable, never the key or its path.
- **Function:** `get_private_key()`
- **Description:** Returns the private key, or `None` when none is loaded. Since 0.2.0, it is a `cryptography` RSA key (`RSAPrivateKey`), not a `python-jose` key: it has no `to_pem()`, and `jwt.encode` of PyJWT takes it as it is.
- **Function:** `get_public_key()`
- **Description:** Returns the public key, or `None` when none is loaded. Since 0.2.0, it is a `cryptography` RSA key (`RSAPublicKey`), the public half of a private key given in `VARIAMOS_PUBLIC_KEY_PATH`.
- **Function:** `get_previous_public_key()`
- **Description:** Returns the optional previous RSA public key loaded from `VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH`, or `None`.
- **Function:** `get_verification_keys()`
- **Description:** Returns the cached RSA public keys used for verification in priority order (current or derived public key first, optional previous public key second).

## Models

### `session_info`

- **Class:** `SessionInfo`
- **Description:** Model representing session information.

### `session_user`

- **Class:** `SessionUser`
- **Description:** Model representing a session user.

### `response_model`

- **Class:** `ResponseModel`
- **Description:** Model representing a response with data or error information.

## Development

The source of this package lives in the `python/` folder of [variamos_security](https://github.com/variamosple/variamos_security), next to the Node library. Its tests check, among other things, that a token signed by the Node library is accepted here. With Python 3.9 or later, and Node 26 for that check:

```bash
npm ci && npm run build
cd python
python -m venv .venv && . .venv/bin/activate
pip install --require-hashes --only-binary :all: -r requirements-test.txt
python -m pytest
```

The test and build dependencies are listed in `requirements-test.in` and `requirements-build.in`, and locked with their hashes in the matching `.txt` files. After a change to a `.in` file, compile it again with the command written at its top.

Without Node or without `npm run build`, the tests of Node tokens are skipped; the CI runs them.

## Release

A release is published to PyPI by GitHub Actions (trusted publishing, no token):

1. Raise `version` in `setup.py` in a pull request, and merge it.
2. Push the tag `python-vX.Y.Z` on that commit of `main`: the workflow `publish-python.yml` checks that the tag matches the version, runs the tests, builds the package and waits for an approval in the `pypi` environment.
3. Once approved, the version is on PyPI.

## License

This project is licensed under the MIT License.
