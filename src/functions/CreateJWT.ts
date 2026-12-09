import { CompactSign } from "jose";
import { getPrivateKey, PRIVATE_KEY_ID } from "../config/SecurityConfig";
import {
  audienceHost,
  JWT_CLOCK_TOLERANCE_SECONDS,
  jwtAudience,
  jwtIssuer,
} from "../config/TokenClaims";
import { jwtExpiresInSeconds } from "../config/TokenLifetime";
import type { SessionUser } from "../types";

/** The options of `createJwt`. */
export interface CreateJwtOptions {
  /**
   * When the user signed in, in seconds since the epoch (`auth_time`): the
   * `auth_time` of a token being refreshed, so that the session keeps the
   * time of its original sign-in. Left out for a new sign-in: the token is
   * issued now.
   */
  authTime?: number;
}

/**
 * Signs a session token for `user`. It carries the issuer
 * (`VARIAMOS_JWT_ISSUER`) and the platform audience
 * (`VARIAMOS_JWT_AUDIENCE`), followed by the host the user goes to, when
 * one is given: `aud` is then `[platform, host]`. Given the `aud` of a
 * token being refreshed, the host is kept and the platform set again.
 *
 * It also carries the time of the original sign-in (`auth_time`, as in
 * OpenID Connect, 0.3.0): `options.authTime` when given, otherwise the time
 * the token is issued (`iat`). A service that does not read it is not
 * concerned. The issuer refreshing a session gives the `auth_time` of the
 * old token, and decides itself how long a session may last after it.
 */
export const createJwt = async (
  user: SessionUser,
  aud?: string | string[],
  options: CreateJwtOptions = {},
) => {
  const key = getPrivateKey();

  if (!user) {
    console.error("User is undefined");
    throw new Error("No user information provided");
  }

  if (!key) {
    console.error("Private key not found in keystore");
    throw new Error("Error on jwt creation");
  }

  const { id, name, user: userName, email, roles, permissions } = user;

  const expiresInSeconds = jwtExpiresInSeconds();
  const currentDateInSeconds = Math.floor(Date.now() / 1000);
  const host = audienceHost(aud);
  const authTime = options.authTime ?? currentDateInSeconds;

  if (!isAuthTime(authTime, currentDateInSeconds)) {
    console.error("authTime is not a past time in whole seconds");
    throw new Error("Error on jwt creation");
  }

  const payload = {
    sub: id,
    name,
    userName,
    email,
    roles,
    permissions,
    iat: currentDateInSeconds,
    exp: currentDateInSeconds + expiresInSeconds,
    iss: jwtIssuer(),
    aud: host ? [jwtAudience(), host] : jwtAudience(),
    auth_time: authTime,
  };

  // Compact JWS, RS256. The protected header stays `{"alg":"RS256","kid":...}`,
  // the same bytes the previous node-jose signer produced.
  const createdToken = await new CompactSign(
    Buffer.from(JSON.stringify(payload), "utf8"),
  )
    .setProtectedHeader({ alg: "RS256", kid: PRIVATE_KEY_ID })
    .sign(key);

  return createdToken;
};

// A time in whole seconds since the epoch, not after the time of issue
// beyond the clock tolerance between services
const isAuthTime = (value: number, nowInSeconds: number): boolean =>
  Number.isSafeInteger(value) &&
  value > 0 &&
  value <= nowInSeconds + JWT_CLOCK_TOLERANCE_SECONDS;
