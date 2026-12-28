import type { NextFunction, Request, Response } from "express";
import { ResponseModel, type SessionInfo } from "../types";
import { sendError, sendInternalError } from "./ErrorAnswer";
import { firstValid, getTokens, validateSession } from "./IsAuthenticated";
import { sessionInfoToSessionUser } from "./Mappers";

const GUEST_ROLE = "guest";

const isGuestOnly = (roles: string[] | undefined): boolean =>
  Boolean(
    roles &&
      roles.length > 0 &&
      roles.every((role) => role.trim().toLowerCase() === GUEST_ROLE),
  );

/**
 * Validates the session of a token, then checks that it does not belong to a
 * guest-only session (holding only the `Guest` role, case-insensitive).
 *
 * @param token - The token representing the user's session.
 * @returns A promise that resolves to a `ResponseModel<SessionInfo>`: the
 *   answer of `validateSession` (its 401 included), or a 403 when the
 *   session only holds the guest role.
 */
export const validateNamedAccount = async (
  token?: string,
): Promise<ResponseModel<SessionInfo>> => {
  const validationResponse = await validateSession(token);

  if (validationResponse.errorCode) {
    return validationResponse;
  }

  if (isGuestOnly(validationResponse.data?.roles)) {
    return new ResponseModel<SessionInfo>().withError(
      403,
      "Access denied, not enough permissions.",
    );
  }

  return validationResponse;
};

/**
 * Middleware that lets through any valid session that is not guest-only.
 *
 * The session token is read from the `authToken` cookie, then from the
 * `Authorization: Bearer` header when the cookie is refused as
 * unauthenticated; a 403 ends the search (`getTokens`, `firstValid`).
 *
 * - Sets `request.user` and calls `next()` for a named account session.
 * - Responds `401` with `{ errorCode: 401, message }` without a valid session.
 * - Responds `403` with `{ errorCode: 403, message }` when the session only
 *   holds the `Guest` role (case-insensitive).
 * - Responds `500` with `{ errorCode: 500, message }` to an error it did not
 *   expect.
 */
export const isNamedAccount = async (
  request: Request,
  response: Response,
  next: NextFunction,
) => {
  try {
    const validationResponse = await firstValid(
      getTokens(request),
      validateNamedAccount,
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
    console.error("Error verifying named account session:", err);
    sendInternalError(response);
  }
};
