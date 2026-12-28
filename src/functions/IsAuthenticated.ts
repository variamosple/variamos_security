import type { KeyObject } from "node:crypto";
import type { NextFunction, Request, Response } from "express";
import { decodeJwt, errors, type JWTPayload, jwtVerify } from "jose";
import { getVerificationKeys } from "../config/SecurityConfig";
import {
  claimsMode,
  claimsProblem,
  JWT_ALGORITHMS,
  JWT_CLOCK_TOLERANCE_SECONDS,
} from "../config/TokenClaims";
import { ResponseModel, type SessionInfo } from "../types";
import { sendError, sendInternalError } from "./ErrorAnswer";
import { sessionInfoToSessionUser } from "./Mappers";
import { sessionInfoOf } from "./SessionShape";

// The scheme of an Authorization header is case-insensitive (RFC 9110)
const BEARER = /^Bearer +(\S+)\s*$/i;

/**
 * The token of an `Authorization: Bearer <token>` header, whatever the case
 * of the scheme, or an empty string when the header does not start with it.
 */
export const bearerToken = (header?: string): string =>
  BEARER.exec(header ?? "")?.[1] ?? "";

// A service without cookie-parser has no request.cookies
const cookieToken = (request: Request): string =>
  request.cookies?.authToken || "";

/**
 * The session token of a request: the `authToken` cookie, otherwise the
 * `Authorization: Bearer` header. The guards read both tokens (`getTokens`).
 */
export const getToken = (request: Request): string =>
  cookieToken(request) || bearerToken(request.headers.authorization);

/**
 * The session tokens a request carries, the cookie first, then the
 * `Authorization` header when it holds another one: a stale cookie must not
 * hide a valid header. At least one entry, empty without any token. As
 * `get_tokens` in the Python package.
 */
export const getTokens = (request: Request): string[] => {
  const tokens: string[] = [];
  const cookie = cookieToken(request);
  if (cookie) {
    tokens.push(cookie);
  }

  const header = bearerToken(request.headers.authorization);
  if (header && !tokens.includes(header)) {
    tokens.push(header);
  }

  return tokens.length > 0 ? tokens : [""];
};

/**
 * The answer of `validate` for the first token it does not refuse as
 * unauthenticated (401), or its answer for the last one. A valid token
 * without the permission (403) ends the search: the next token is not tried
 * to gain rights. As `first_valid` in the Python package.
 */
export const firstValid = async <Answer extends { errorCode?: number }>(
  tokens: string[],
  validate: (token: string) => Promise<Answer>,
): Promise<Answer> => {
  const [first = "", ...others] = tokens;
  let answer = await validate(first);
  for (const token of others) {
    if (answer.errorCode !== 401) {
      return answer;
    }
    answer = await validate(token);
  }
  return answer;
};

/**
 * Checks if the session has expired.
 *
 * @param {number} [expirationDateInSeconds] - The expiration date of the session in seconds.
 * @param {number} [toleranceSeconds] - How long after that date the session
 *   still counts, for the clock difference between services: none by
 *   default, so the issuer refreshes a token as soon as it expires.
 *   `validateSession` gives `JWT_CLOCK_TOLERANCE_SECONDS`.
 * @returns {boolean} - `true` if the session has expired; otherwise, `false`.
 */
export const isSessionExpired = (
  expirationDateInSeconds?: number,
  toleranceSeconds = 0,
): boolean => {
  return (
    !expirationDateInSeconds ||
    Date.now() > (expirationDateInSeconds + toleranceSeconds) * 1000
  );
};

/**
 * Validates a given JWT token and returns session information.
 *
 * The signature must be RS256 by the platform key, and the claims must have
 * the shape of a session (`sessionInfoOf`), as in the Python package. The
 * issuer and the audience are checked as `VARIAMOS_JWT_CLAIMS_MODE` says (see
 * `config/TokenClaims`). An expired token is still returned: the admin
 * service refreshes it; `validateSession` refuses it.
 *
 * @param {string} [token] - The JWT token to be validated. If not provided, an error response is returned.
 * @returns {Promise<ResponseModel<SessionInfo>>} - A promise that resolves to a ResponseModel containing session information or an error message.
 *
 * @example
 * const response = await validateToken("your-jwt-token");
 * if (response.errorCode) {
 *   console.error(response.message);
 * } else {
 *   console.log(response.data);
 * }
 */
/**
 * Verifies a token against the configured verification keys in order
 * (current public key first, optional previous public key only on a signature
 * verification failure).
 */
const verifyWithKeys = async (
  token: string,
  keys: KeyObject[],
): Promise<JWTPayload> => {
  let lastError: unknown;
  for (const key of keys) {
    try {
      const { payload } = await jwtVerify(token, key, {
        algorithms: JWT_ALGORITHMS,
        clockTolerance: JWT_CLOCK_TOLERANCE_SECONDS,
      });
      return payload;
    } catch (err) {
      if (err instanceof errors.JWTExpired) {
        // jose checks the signature before the claims: an expired token is
        // genuine. Its expiry is checked by validateSession.
        return decodeJwt(token);
      }
      lastError = err;
      if (!(err instanceof errors.JWSSignatureVerificationFailed)) {
        throw err;
      }
    }
  }
  throw lastError;
};

export const validateToken = async (
  token?: string,
): Promise<ResponseModel<SessionInfo>> => {
  const response = new ResponseModel<SessionInfo>();

  if (!token) {
    return response.withError(401, "Please log in.");
  }

  const keys = getVerificationKeys();

  if (keys.length === 0) {
    console.error("Public and/or private key not found in keystore");
    return response.withError(
      401,
      "Error on session validation, please try again.",
    );
  }

  let verified: JWTPayload;
  try {
    verified = await verifyWithKeys(token, keys);
  } catch (err) {
    // The code alone: a jose error holds the claims of the token
    console.error(`JWT refused: ${errorCode(err)}`);
    return response.withError(
      401,
      "Error on session validation, please try again.",
    );
  }

  const payload = sessionInfoOf(verified);
  if (Array.isArray(payload)) {
    // A genuine token without the claims of a session (no sub, roles that
    // are not a list): no session. The claim names only, never the values.
    console.error(`JWT refused, not a session token: ${payload.join(", ")}`);
    return response.withError(
      401,
      "Error on session validation, please try again.",
    );
  }

  const problem = claimsProblem(payload);
  if (problem) {
    const mode = claimsMode();
    if (mode === "enforce") {
      console.error(`JWT refused: ${problem}`);
      return response.withError(
        401,
        "Error on session validation, please try again.",
      );
    }
    if (mode === "warn") {
      console.warn(`JWT accepted although ${problem}`);
    }
  }

  return response.withResponse(payload);
};

/** The code of an error, without its message nor its data. */
const errorCode = (err: unknown): string => {
  if (err instanceof errors.JOSEError) {
    return err.code;
  }
  return err instanceof Error ? err.name : "unknown error";
};

export const validateSession = async (
  token?: string,
): Promise<ResponseModel<SessionInfo>> => {
  const validationResponse = await validateToken(token);

  if (validationResponse.errorCode) {
    return validationResponse;
  }
  if (
    isSessionExpired(validationResponse.data?.exp, JWT_CLOCK_TOLERANCE_SECONDS)
  ) {
    return new ResponseModel<SessionInfo>().withError(
      401,
      "Your session has expired, please log in again.",
    );
  }

  return validationResponse;
};

/**
 * Middleware function to authenticate a request by validating the JWT token and attaching user information.
 *
 * @param {Request} request - The Express request object. The session token is read from the `authToken` cookie, then from the `Authorization: Bearer` header when the cookie is refused (`getTokens`); the middleware attaches the decoded user information to the request object.
 * @param {Response} response - The Express response object, used to send responses to the client.
 * @param {NextFunction} next - The Express next function, used to pass control to the next middleware or route handler.
 *
 * @returns {Promise<void>} - A promise that resolves when the middleware completes its operation.
 *
 * If token validation is successful:
 * - The decoded user information is attached to `request.user`.
 * - Calls `next()` to proceed to the next middleware or route handler.
 *
 * Otherwise, it responds `401 Unauthorized` with `{ errorCode: 401, message }`
 * (no token, invalid, expired, or not a session). An error it did not expect
 * is logged and answered `500` with `{ errorCode: 500, message }`: a failure of
 * the service does not sign the user out (`contract/error-answers.json`).
 */
export const isAuthenticated = async (
  request: Request,
  response: Response,
  next: NextFunction,
) => {
  try {
    const validationResponse = await firstValid(
      getTokens(request),
      validateSession,
    );

    if (validationResponse.errorCode) {
      return sendError(
        response,
        validationResponse.errorCode,
        validationResponse.message,
      );
    }

    request.user = sessionInfoToSessionUser(validationResponse.data);
    next();
  } catch (err) {
    console.error("Error verifying session:", err);
    sendInternalError(response);
  }
};
