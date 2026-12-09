import type { Response } from "express";
import { ResponseModel } from "../types";

const INTERNAL_ERROR_MESSAGE = "Internal server error";

/**
 * Sends the error answer of a guard: the ResponseModel at the root, its
 * `errorCode` the HTTP status as a number, and its message alone; no data.
 * Python sends the same body (`contract/error-answers.json`).
 */
export const sendError = (
  response: Response,
  errorCode: number,
  message = "",
) =>
  response
    .status(errorCode)
    .json(new ResponseModel().withError(errorCode, message));

/**
 * Sends the answer of a guard to an error it did not expect: a 500, never a
 * 401, which would sign the user out for a failure of the service.
 * `errorMessage` was the whole body up to 0.1.1: kept until a breaking release.
 */
export const sendInternalError = (response: Response) =>
  response.status(500).json({
    ...new ResponseModel().withError(500, INTERNAL_ERROR_MESSAGE),
    errorMessage: INTERNAL_ERROR_MESSAGE,
  });
