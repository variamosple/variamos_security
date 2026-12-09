import type { NextFunction, Request, Response } from "express";
import { ResponseModel, type SessionInfo } from "../types";
import { sendError, sendInternalError } from "./ErrorAnswer";
import { firstValid, getTokens, validateSession } from "./IsAuthenticated";
import { sessionInfoToSessionUser } from "./Mappers";

/**
 * Validates the session of a token, then checks that it holds at least one
 * of `roles`. Without any role given, every session is refused.
 *
 * @param token - The token representing the user's session.
 * @param roles - The roles, one of which the session must hold.
 * @returns A promise that resolves to a `ResponseModel<SessionInfo>`: the
 *   answer of `validateSession` (its 401 included), or a 403 when the
 *   session holds none of the roles.
 */
export const validateRoles = async (
  token: string,
  roles: string[],
): Promise<ResponseModel<SessionInfo>> => {
  const response = new ResponseModel<SessionInfo>();
  const validationResponse = await validateSession(token);

  if (validationResponse.errorCode) {
    return validationResponse;
  }

  const userRoles = validationResponse.data?.roles ?? [];

  if (!userRoles.some((role) => roles.includes(role))) {
    return response.withError(403, "Access denied, not enough permissions.");
  }

  return validationResponse;
};

/**
 * Middleware that lets through a session holding at least one of `roles`.
 * `hasRoles()` and `hasRoles([])` refuse everyone.
 *
 * The session token is read from the `authToken` cookie, then from the
 * `Authorization: Bearer` header when the cookie is refused as
 * unauthenticated; a 403 ends the search (`getTokens`, `firstValid`).
 *
 * - Sets `request.user` and calls `next()` when the session has a role.
 * - Responds `401` with `{ errorCode: 401, message }` without a valid session.
 * - Responds `403` with `{ errorCode: 403, message }` without any of the roles.
 * - Responds `500` with `{ errorCode: 500, message }` to an error it did not
 *   expect (and `errorMessage`, kept until a breaking release).
 *
 * @param {string[]} roles - The roles, one of which is needed.
 * @returns An Express middleware.
 */
export const hasRoles =
  (roles: string[] = []) =>
  async (request: Request, response: Response, next: NextFunction) => {
    try {
      const validationResponse = await firstValid(getTokens(request), (token) =>
        validateRoles(token, roles),
      );

      if (validationResponse.errorCode) {
        return sendError(
          response,
          validationResponse.errorCode,
          validationResponse.message,
        );
      }
      request.user = sessionInfoToSessionUser(validationResponse.data);

      return next();
    } catch (err) {
      console.error("Error verifying user roles:", err);
      sendInternalError(response);
    }
  };
