import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { NextFunction, Request, Response } from "express";
import { CompactSign } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { initKeyStore } from "../config/SecurityConfig";
import { hasPermissions } from "./HasPermissions";
import { hasRoles } from "./HasRole";
import {
  bearerToken,
  firstValid,
  getToken,
  getTokens,
  isAuthenticated,
  isSessionExpired,
} from "./IsAuthenticated";

// The cases shared with the Python tests (python/tests/test_token_reading.py)
const CONTRACT = join(__dirname, "../../contract/token-reading.json");

type Guard = "authenticated" | "permission" | "role";
const GUARDS: Guard[] = ["authenticated", "permission", "role"];

interface ContractCase {
  name: string;
  cookie?: string;
  authorization?: string;
  expect: Record<Guard, number>;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const optionalString = (value: unknown, field: string) => {
  if (value !== undefined && typeof value !== "string") {
    throw new Error(`${field} is not a string`);
  }
  return value;
};

const parseCase = (value: unknown): ContractCase => {
  if (!isRecord(value) || typeof value.name !== "string") {
    throw new Error("A case has no name");
  }
  const expected = value.expect;
  if (!isRecord(expected)) {
    throw new Error(`${value.name}: no expected statuses`);
  }
  const statuses = Object.fromEntries(
    GUARDS.map((guard) => {
      const status = expected[guard];
      if (typeof status !== "number") {
        throw new Error(`${value.name}: no status for ${guard}`);
      }
      return [guard, status];
    }),
  );
  return {
    name: value.name,
    cookie: optionalString(value.cookie, `${value.name}: cookie`),
    authorization: optionalString(
      value.authorization,
      `${value.name}: authorization`,
    ),
    expect: {
      authenticated: statuses.authenticated,
      permission: statuses.permission,
      role: statuses.role,
    },
  };
};

const readContract = (): ContractCase[] => {
  const contract: unknown = JSON.parse(readFileSync(CONTRACT, "utf8"));
  if (!isRecord(contract) || !Array.isArray(contract.cases)) {
    throw new Error("The contract has no cases");
  }
  return contract.cases.map(parseCase);
};

const keys = generateKeyPairSync("rsa", { modulusLength: 2048 });
const now = () => Math.floor(Date.now() / 1000);

const signed = (payload: Record<string, unknown>) =>
  new CompactSign(Buffer.from(JSON.stringify(payload), "utf8"))
    .setProtectedHeader({ alg: "RS256", kid: "private-signing-key" })
    .sign(keys.privateKey);

const session = (
  roles: string[],
  permissions: string[],
  expiresIn: number,
) => ({
  sub: "user-1",
  name: "Ada",
  userName: "ada",
  email: "ada@example.com",
  roles,
  permissions,
  iat: now() - 900,
  exp: now() + expiresIn,
  iss: "variamos_ms_admin",
  aud: ["variamos-platform", "app.variamos.com"],
});

const tokens: Record<string, string> = { garbage: "not-a-token" };
let dir: string;

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), "variamos-token-reading-"));
  const publicPath = join(dir, "public.pem");
  writeFileSync(
    publicPath,
    keys.publicKey.export({ type: "spki", format: "pem" }),
  );
  vi.stubEnv("VARIAMOS_PUBLIC_KEY_PATH", publicPath);
  vi.stubEnv("VARIAMOS_PRIVATE_KEY_PATH", "");
  vi.spyOn(console, "info").mockImplementation(() => {});
  await initKeyStore();

  const permitted = ["Developer"];
  const permissions = ["projects::query"];
  tokens.valid = await signed(session(permitted, permissions, 900));
  tokens.notPermitted = await signed(
    session(["Guest"], ["my-account::query"], 900),
  );
  tokens.expired = await signed(session(permitted, permissions, -3600));
  tokens.recentlyExpired = await signed(session(permitted, permissions, -10));
  tokens.lateExpired = await signed(session(permitted, permissions, -60));
});

afterAll(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  rmSync(dir, { recursive: true, force: true });
});

const fill = (template: string) =>
  template.replace(/\{(\w+)\}/g, (_, name: string) => {
    const token = tokens[name];
    if (token === undefined) throw new Error(`No token named ${name}`);
    return token;
  });

const requestOf = (cookie?: string, authorization?: string) => {
  const cookies: Record<string, string> = {};
  if (cookie) cookies.authToken = fill(cookie);
  const headers: Record<string, string> = {};
  if (authorization !== undefined) headers.authorization = fill(authorization);
  const request = { cookies, headers } as Request;
  return request;
};

// The status a guard answers, 200 when it lets the request through
const statusOf = async (
  guard: (request: Request, response: Response, next: NextFunction) => unknown,
  request: Request,
) => {
  let status = 0;
  const fake = {
    status(code: number) {
      status = code;
      return fake;
    },
    json(_body: unknown) {
      return fake;
    },
  };
  let passed = false;
  await guard(request, fake as Response, () => {
    passed = true;
  });
  return passed ? 200 : status;
};

const guards: Record<
  Guard,
  (request: Request, response: Response, next: NextFunction) => unknown
> = {
  authenticated: isAuthenticated,
  permission: hasPermissions(["projects::query"]),
  role: hasRoles(["Developer"]),
};

describe("the token reading contract shared with Python", () => {
  for (const contractCase of readContract()) {
    it(`${contractCase.name}`, async () => {
      vi.spyOn(console, "error").mockImplementation(() => {});
      vi.spyOn(console, "warn").mockImplementation(() => {});

      const statuses = Object.fromEntries(
        await Promise.all(
          GUARDS.map(async (guard) => [
            guard,
            await statusOf(
              guards[guard],
              requestOf(
                // The table names the token of the cookie
                contractCase.cookie && `{${contractCase.cookie}}`,
                contractCase.authorization,
              ),
            ),
          ]),
        ),
      );

      expect(statuses).toEqual(contractCase.expect);
    });
  }
});

describe("bearerToken", () => {
  it("reads the token after the scheme, whatever its case", () => {
    expect(bearerToken("Bearer abc")).toBe("abc");
    expect(bearerToken("bearer abc")).toBe("abc");
    expect(bearerToken("BeArEr   abc  ")).toBe("abc");
  });

  it("gives nothing without the scheme at the start", () => {
    expect(bearerToken(undefined)).toBe("");
    expect(bearerToken("abc")).toBe("");
    expect(bearerToken("Basic Bearer abc")).toBe("");
    expect(bearerToken("Bearer")).toBe("");
    expect(bearerToken("Bearer ")).toBe("");
  });
});

describe("getTokens", () => {
  it("gives the cookie, then the header when it holds another token", () => {
    expect(getTokens(requestOf("{valid}", "Bearer {expired}"))).toEqual([
      tokens.valid,
      tokens.expired,
    ]);
  });

  it("gives a token once when the cookie and the header hold the same", () => {
    expect(getTokens(requestOf("{valid}", "Bearer {valid}"))).toEqual([
      tokens.valid,
    ]);
  });

  it("gives an empty token without any", () => {
    expect(getTokens(requestOf())).toEqual([""]);
  });

  it("reads the header of a service without cookie parser", () => {
    const request = { headers: { authorization: "Bearer abc" } } as Request;

    expect(getTokens(request)).toEqual(["abc"]);
    expect(getToken(request)).toBe("abc");
  });
});

describe("firstValid", () => {
  const answer = (errorCode?: number) => ({ errorCode });

  it("stops at the first answer that is not a 401", async () => {
    const validate = vi.fn(async (token: string) =>
      answer(token === "b" ? 403 : 401),
    );

    expect(await firstValid(["a", "b", "c"], validate)).toEqual(answer(403));
    expect(validate).toHaveBeenCalledTimes(2);
  });

  it("gives the answer for the last token when all are refused", async () => {
    const validate = async (token: string) => ({ errorCode: 401, token });

    expect(await firstValid(["a", "b"], validate)).toEqual({
      errorCode: 401,
      token: "b",
    });
  });
});

describe("isSessionExpired", () => {
  it("has no tolerance by default, for the issuer that refreshes", () => {
    expect(isSessionExpired(now() - 10)).toBe(true);
    expect(isSessionExpired(now() + 10)).toBe(false);
    expect(isSessionExpired(undefined)).toBe(true);
  });

  it("applies the tolerance it is given", () => {
    expect(isSessionExpired(now() - 10, 30)).toBe(false);
    expect(isSessionExpired(now() - 60, 30)).toBe(true);
  });
});
