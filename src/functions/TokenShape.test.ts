import type { Request } from "express";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  caseHead,
  type Guard,
  isRecord,
  readCases,
  session,
  signed,
  statusesOf,
  usePlatformKey,
} from "../test-support/contract";
import { validateToken } from "./IsAuthenticated";

// The cases shared with the Python tests (python/tests/test_token_shape.py)
interface ShapeCase {
  name: string;
  set: Record<string, unknown>;
  remove: string[];
  expect: Record<Guard, number>;
}

const parseCase = (value: unknown): ShapeCase => {
  const { name, expect, fields } = caseHead(value);
  const set = fields.set ?? {};
  if (!isRecord(set)) throw new Error(`${name}: set is not an object`);
  const remove = fields.remove ?? [];
  if (
    !Array.isArray(remove) ||
    !remove.every((claim) => typeof claim === "string")
  ) {
    throw new Error(`${name}: remove is not a list of claims`);
  }
  return { name, set, remove, expect };
};

const claimsOf = (shapeCase: ShapeCase) => {
  const claims = {
    ...session(["Developer"], ["projects::query"], 900),
    ...shapeCase.set,
  };
  for (const claim of shapeCase.remove) delete claims[claim];
  return claims;
};

let restore: () => void;
beforeAll(async () => {
  restore = await usePlatformKey();
});
afterAll(() => restore());

const quiet = () => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  vi.spyOn(console, "warn").mockImplementation(() => {});
};

describe("the token shape contract shared with Python", () => {
  for (const shapeCase of readCases("token-shape.json", parseCase)) {
    it(`${shapeCase.name}`, async () => {
      quiet();
      const token = await signed(claimsOf(shapeCase));

      const statuses = await statusesOf(
        () =>
          ({
            cookies: {},
            headers: { authorization: `Bearer ${token}` },
          }) as Request,
      );

      expect(statuses).toEqual(shapeCase.expect);
    });
  }
});

describe("validateToken", () => {
  it("names the claims a token lacks, never their values", async () => {
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    const claims = {
      ...session(["Developer"], [], 900),
      sub: "",
      email: 12345,
    };

    const answer = await validateToken(await signed(claims));

    expect(answer.errorCode).toBe(401);
    const logged = error.mock.calls.flat().join(" ");
    expect(logged).toContain("sub");
    expect(logged).toContain("email");
    expect(logged).not.toContain("12345");
    expect(logged).not.toContain("Ada");
  });

  it("logs the code of a refused token, never the token or its claims", async () => {
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    const claims = {
      ...session([], [], 900),
      nbf: Math.floor(Date.now() / 1000) + 3600,
    };

    const answer = await validateToken(await signed(claims));

    expect(answer.errorCode).toBe(401);
    const logged = error.mock.calls
      .flat()
      .map((part) => (typeof part === "string" ? part : JSON.stringify(part)))
      .join(" ");
    expect(logged).toContain("ERR_JWT_CLAIM_VALIDATION_FAILED");
    expect(logged).not.toContain("ada@example.com");
  });
});
