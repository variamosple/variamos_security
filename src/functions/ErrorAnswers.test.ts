import type { Request } from "express";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  answersOf,
  caseHead,
  type Guard,
  isRecord,
  readCases,
  session,
  signed,
  usePlatformKey,
} from "../test-support/contract";

// The cases shared with the Python tests (python/tests/test_error_answers.py)
interface ErrorCase {
  name: string;
  cookie?: string;
  failure: boolean;
  expect: Record<Guard, number>;
  body?: Record<string, unknown>;
}

const parseCase = (value: unknown): ErrorCase => {
  const { name, expect, fields } = caseHead(value);
  const { cookie, failure = false, body } = fields;
  if (cookie !== undefined && typeof cookie !== "string") {
    throw new Error(`${name}: cookie is not a string`);
  }
  if (typeof failure !== "boolean") {
    throw new Error(`${name}: failure is not a boolean`);
  }
  if (body !== undefined && !isRecord(body)) {
    throw new Error(`${name}: body is not an object`);
  }
  return { name, cookie, failure, expect, body };
};

const tokens: Record<string, string> = { garbage: "not-a-token" };
let restore: () => void;

beforeAll(async () => {
  restore = await usePlatformKey();
  tokens.valid = await signed(session(["Developer"], ["projects::query"], 900));
  tokens.notPermitted = await signed(
    session(["Guest"], ["my-account::query"], 900),
  );
  tokens.expired = await signed(
    session(["Developer"], ["projects::query"], -3600),
  );
});

afterAll(() => restore());

const requestOf = ({ cookie, failure }: ErrorCase): Request => {
  const cookies: Record<string, string> = {};
  if (cookie) {
    const token = tokens[cookie];
    if (token === undefined) throw new Error(`No token named ${cookie}`);
    cookies.authToken = token;
  }
  const request = { cookies, headers: {} } as Request;
  if (failure) {
    // The guards read the headers of every request: reading them fails
    Object.defineProperty(request, "headers", {
      get() {
        throw new Error("headers unavailable");
      },
    });
  }
  return request;
};

const GUARDS: Guard[] = ["authenticated", "namedAccount", "permission", "role"];

// Kept for one version beside the fields of the contract (0.1.1 sent it)
const LEGACY_FIELDS = ["errorMessage"];

const withoutLegacyFields = (body: unknown) =>
  isRecord(body)
    ? Object.fromEntries(
        Object.entries(body).filter(([key]) => !LEGACY_FIELDS.includes(key)),
      )
    : body;

describe("the error answer contract shared with Python", () => {
  for (const errorCase of readCases("error-answers.json", parseCase)) {
    it(`${errorCase.name}`, async () => {
      vi.spyOn(console, "error").mockImplementation(() => {});
      vi.spyOn(console, "warn").mockImplementation(() => {});

      const answers = await answersOf(() => requestOf(errorCase));

      for (const guard of GUARDS) {
        const status = errorCase.expect[guard];
        // A guard that lets the request through sends no body
        const body = status === 200 ? undefined : errorCase.body;
        expect(
          {
            status: answers[guard].status,
            body: withoutLegacyFields(answers[guard].body),
          },
          guard,
        ).toEqual({ status, body });
      }
    });
  }
});

describe("the fields kept until a breaking release", () => {
  it("a 500 still holds errorMessage", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});

    const answers = await answersOf(() =>
      requestOf({
        name: "failure",
        cookie: "valid",
        failure: true,
        expect: {
          authenticated: 500,
          namedAccount: 500,
          permission: 500,
          role: 500,
        },
      }),
    );

    for (const answer of Object.values(answers)) {
      expect(answer.body).toMatchObject({
        errorMessage: "Internal server error",
      });
    }
  });

  it("a 401 or a 403 has no errorMessage", async () => {
    const answers = await answersOf(() =>
      requestOf({
        name: "not permitted",
        cookie: "notPermitted",
        failure: false,
        expect: {
          authenticated: 200,
          namedAccount: 403,
          permission: 403,
          role: 403,
        },
      }),
    );

    expect(answers.namedAccount.body).not.toHaveProperty("errorMessage");
    expect(answers.permission.body).not.toHaveProperty("errorMessage");
    expect(answers.role.body).not.toHaveProperty("errorMessage");
  });
});
