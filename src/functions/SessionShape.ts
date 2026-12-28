import type { JWTPayload } from "jose";
import type { SessionInfo } from "../types";

const isString = (value: unknown): value is string => typeof value === "string";

const isFilledString = (value: unknown): value is string =>
  isString(value) && value !== "";

const isStringList = (value: unknown): value is string[] =>
  Array.isArray(value) && value.every(isString);

const isAbsent = (value: unknown): value is null | undefined =>
  value === undefined || value === null;

const isOptionalString = (value: unknown): value is string | null | undefined =>
  isAbsent(value) || isString(value);

const isOptionalList = (value: unknown): value is string[] | null | undefined =>
  isAbsent(value) || isStringList(value);

const isTime = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value > 0;

const isOptionalSafeInteger = (value: unknown): value is number | undefined =>
  value === undefined ||
  (typeof value === "number" && Number.isSafeInteger(value));

const isOptionalAudience = (
  value: unknown,
): value is string | string[] | null | undefined =>
  isOptionalString(value) || isStringList(value);

/**
 * The session a verified payload carries, or the names of the claims that do
 * not have the shape of a session (never their values). The same shape as
 * `SessionInfo` in the Python package: `sub` a non-empty string; `name`,
 * `userName` and `email` strings; `roles` and `permissions` lists of strings,
 * which may be absent; `iss` a string and `aud` a string or a list of
 * strings, which may be absent. Whether the issuer and the audience are the
 * expected ones is checked apart (`claimsProblem`). `auth_time`, the time of
 * the original sign-in (0.3.0), is returned when it is a whole number of
 * seconds; otherwise it is left out, and the token is not refused for it:
 * the Python package does not read it.
 */
export const sessionInfoOf = (payload: JWTPayload): SessionInfo | string[] => {
  const invalid: string[] = [];
  const read = <Value>(
    claim: string,
    check: (value: unknown) => value is Value,
  ): Value | undefined => {
    const value = payload[claim];
    if (check(value)) {
      return value;
    }
    invalid.push(claim);
    return undefined;
  };

  const sub = read("sub", isFilledString);
  const name = read("name", isString);
  const userName = read("userName", isString);
  const email = read("email", isString);
  const roles = read("roles", isOptionalList);
  const permissions = read("permissions", isOptionalList);
  const iss = read("iss", isOptionalString);
  const aud = read("aud", isOptionalAudience);
  const iat = read("iat", isOptionalSafeInteger);
  const exp = read("exp", isOptionalSafeInteger);

  if (
    invalid.length > 0 ||
    sub === undefined ||
    name === undefined ||
    userName === undefined ||
    email === undefined
  ) {
    return invalid;
  }

  return {
    sub,
    name,
    userName,
    email,
    roles: roles ?? undefined,
    permissions: permissions ?? undefined,
    iss: iss ?? undefined,
    aud: aud ?? undefined,
    iat,
    exp,
    auth_time: isTime(payload.auth_time) ? payload.auth_time : undefined,
  };
};
