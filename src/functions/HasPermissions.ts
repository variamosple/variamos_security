import type { NextFunction, Request, Response } from "express";
import { ResponseModel, type SessionInfo } from "../types";
import { sendError, sendInternalError } from "./ErrorAnswer";
import { firstValid, getTokens, validateSession } from "./IsAuthenticated";
import { sessionInfoToSessionUser } from "./Mappers";

/**
 * Validates the session of a token, then its rights: the session must hold at
 * least one of `permissions` AND, when `roles` is not empty, at least one of
 * `roles`. Without any permission given, every session is refused.
 *
 * @param token - The authentication token of the user.
 * @param permissions - The permissions, one of which the session must hold.
 * @param roles - The roles, one of which the session must hold; none asked
 *   when empty, or null from a JavaScript caller.
 * @returns A promise that resolves to a `ResponseModel<SessionInfo>`: the
 *   answer of `validateSession` (its 401 included), or a 403 when the
 *   session lacks the rights.
 */
export const validateRolesAndPermissions = async (
  token: string,
  permissions: string[] = [],
  roles: string[] = [],
): Promise<ResponseModel<SessionInfo>> => {
  const response = new ResponseModel<SessionInfo>().withError(
    403,
    "Access denied, not enough permissions.",
  );
  const validationResponse = await validateSession(token);

  if (validationResponse.errorCode) {
    return validationResponse;
  }

  const userRoles = validationResponse.data?.roles ?? [];

  // A JavaScript caller may pass null: no role is then required
  const requiredRoles = roles ?? [];
  if (
    requiredRoles.length > 0 &&
    !userRoles.some((role) => requiredRoles.includes(role))
  ) {
    return response;
  }

  const userPermission = validationResponse.data?.permissions ?? [];

  if (!userPermission.some((permission) => permissions.includes(permission))) {
    return response;
  }

  return validationResponse;
};

/**
 * Middleware that lets through a session holding at least one of
 * `permissions` AND, when `roles` is not empty, at least one of `roles`.
 * A permission is always needed: `hasPermissions([], ["Administrator"])`
 * refuses everyone, as `hasPermissions()` does.
 *
 * The session token is read from the `authToken` cookie, then from the
 * `Authorization: Bearer` header when the cookie is refused as
 * unauthenticated; a 403 ends the search (`getTokens`, `firstValid`).
 *
 * - Sets `request.user` and calls `next()` when the session has the rights.
 * - Responds `401` with `{ errorCode: 401, message }` without a valid session.
 * - Responds `403` with `{ errorCode: 403, message }` without the rights.
 * - Responds `500` with `{ errorCode: 500, message }` to an error it did not
 *   expect (and `errorMessage`, kept until a breaking release).
 *
 * @param {string[]} permissions - The permissions, one of which is needed.
 * @param {string[]} roles - The roles, one of which is needed when not empty.
 * @returns An Express middleware.
 */
export const hasPermissions =
  (permissions: string[] = [], roles: string[] = []) =>
  async (request: Request, response: Response, next: NextFunction) => {
    try {
      const validationResponse = await firstValid(getTokens(request), (token) =>
        validateRolesAndPermissions(token, permissions, roles),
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
      console.error(
        "Error verifying user permissions and roles:",
        permissions,
        roles,
        err,
      );
      sendInternalError(response);
    }
  };
