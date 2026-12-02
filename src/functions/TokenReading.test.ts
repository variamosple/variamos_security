import type { Request } from "express";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  caseHead,
  type Guard,
  now,
  readCases,
  session,
  signed,
  statusesOf,
  usePlatformKey,
} from "../test-support/contract";
import {
  bearerToken,
  firstValid,
  getToken,
  getTokens,
  isSessionExpired,
} from "./IsAuthenticated";

// The cases shared with the Python tests (python/tests/test_token_reading.py)
interface ContractCase {
  name: string;
  cookie?: string;
  authorization?: string;
  expect: Record<Guard, number>;
}

const optionalString = (value: unknown, field: string) => {
  if (value !== undefined && typeof value !== "string") {
    throw new Error(`${field} is not a string`);
  }
  return value;
};

const parseCase = (value: unknown): ContractCase => {
  const { name, expect, fields } = caseHead(value);
  return {
    name,
    cookie: optionalString(fields.cookie, `${name}: cookie`),
    authorization: optionalString(
      fields.authorization,
      `${name}: authorization`,
    ),
    expect,
  };
};

const tokens: Record<string, string> = { garbage: "not-a-token" };
let restore: () => void;

beforeAll(async () => {
  restore = await usePlatformKey();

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

afterAll(() => restore());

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

describe("the token reading contract shared with Python", () => {
  for (const contractCase of readCases("token-reading.json", parseCase)) {
    it(`${contractCase.name}`, async () => {
      vi.spyOn(console, "error").mockImplementation(() => {});
      vi.spyOn(console, "warn").mockImplementation(() => {});

      const statuses = await statusesOf(() =>
        requestOf(
          // The table names the token of the cookie
          contractCase.cookie && `{${contractCase.cookie}}`,
          contractCase.authorization,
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
