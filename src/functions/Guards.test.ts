import type { Request } from "express";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  answerOf,
  session,
  signed,
  usePlatformKey,
} from "../test-support/contract";
import { hasPermissions } from "./HasPermissions";
import { hasRoles } from "./HasRole";
import { getToken, isAuthenticated } from "./IsAuthenticated";
import { isNamedAccount, validateNamedAccount } from "./IsNamedAccount";

// The decisions of the three guards, one by one (SEC-05): the contracts
// (contract/*.json) check how they read a token and how they answer

let restore: () => void;

beforeAll(async () => {
  restore = await usePlatformKey();
});

afterAll(() => restore());

/** A request carrying, in its cookie, a session with these rights. */
const requestWith = async (
  roles: string[] | undefined,
  permissions: string[] | undefined,
): Promise<Request> => {
  const {
    roles: _roles,
    permissions: _permissions,
    ...identity
  } = session([], [], 900);
  const claims = {
    ...identity,
    ...(roles && { roles }),
    ...(permissions && { permissions }),
  };
  return {
    cookies: { authToken: await signed(claims) },
    headers: {},
  } as Request;
};

const DENIED = {
  errorCode: 403,
  message: "Access denied, not enough permissions.",
};

describe("isAuthenticated", () => {
  it("lets a session through and sets request.user", async () => {
    const request = await requestWith(["Developer"], ["projects::query"]);

    const answer = await answerOf(isAuthenticated, request);

    expect(answer.passed).toBe(true);
    expect(request.user).toEqual({
      id: "user-1",
      name: "Ada",
      user: "ada",
      email: "ada@example.com",
      roles: ["Developer"],
      permissions: ["projects::query"],
    });
  });

  it("lets a session without rights through", async () => {
    const answer = await answerOf(
      isAuthenticated,
      await requestWith(undefined, undefined),
    );

    expect(answer.passed).toBe(true);
  });

  it("refuses a request without session, and leaves request.user unset", async () => {
    const request = { cookies: {}, headers: {} } as Request;

    const answer = await answerOf(isAuthenticated, request);

    expect(answer).toEqual({
      status: 401,
      body: { errorCode: 401, message: "Please log in." },
      passed: false,
    });
    expect(request.user).toBeUndefined();
  });
});

describe("isNamedAccount", () => {
  it("lets a named account session through and sets request.user", async () => {
    const request = await requestWith(["Developer"], ["projects::query"]);

    const answer = await answerOf(isNamedAccount, request);

    expect(answer.passed).toBe(true);
    expect(request.user?.id).toBe("user-1");
  });

  it("lets through a session that holds another role alongside Guest", async () => {
    const request = await requestWith(
      ["Guest", "Developer"],
      ["projects::query"],
    );

    const answer = await answerOf(isNamedAccount, request);

    expect(answer.passed).toBe(true);
  });

  it("lets through a valid session with no roles", async () => {
    expect(
      (await answerOf(isNamedAccount, await requestWith(undefined, undefined)))
        .passed,
    ).toBe(true);
    expect(
      (await answerOf(isNamedAccount, await requestWith([], []))).passed,
    ).toBe(true);
  });

  it.each([
    [["Guest"]],
    [["guest"]],
    [["GUEST"]],
    [["Guest", "guest"]],
    [[" Guest "]],
  ])(
    "refuses a guest-only session (%j) with 403 and leaves request.user unset",
    async (roles) => {
      const request = await requestWith(roles, ["projects::query"]);

      const answer = await answerOf(isNamedAccount, request);

      expect(answer).toEqual({ status: 403, body: DENIED, passed: false });
      expect(request.user).toBeUndefined();
    },
  );

  it("refuses a request without session with 401", async () => {
    const request = { cookies: {}, headers: {} } as Request;

    const answer = await answerOf(isNamedAccount, request);

    expect(answer).toEqual({
      status: 401,
      body: { errorCode: 401, message: "Please log in." },
      passed: false,
    });
    expect(request.user).toBeUndefined();
  });

  it("validateNamedAccount returns 403 for a guest-only token and the session for a named one", async () => {
    const guestToken = await signed(
      session(["guest"], ["projects::query"], 900),
    );
    const namedToken = await signed(
      session(["Developer"], ["projects::query"], 900),
    );

    expect((await validateNamedAccount(guestToken)).errorCode).toBe(403);
    expect((await validateNamedAccount(namedToken)).errorCode).toBeUndefined();
  });
});

describe("hasPermissions", () => {
  it("lets through a session with one of the permissions, and sets request.user", async () => {
    const request = await requestWith(["Guest"], ["projects::query"]);

    const answer = await answerOf(
      hasPermissions(["projects::delete", "projects::query"]),
      request,
    );

    expect(answer.passed).toBe(true);
    expect(request.user?.id).toBe("user-1");
  });

  it("needs one of the permissions, not all of the session's", async () => {
    const request = await requestWith(
      ["Guest"],
      ["projects::query", "my-account::query"],
    );

    const answer = await answerOf(hasPermissions(["projects::query"]), request);

    expect(answer.passed).toBe(true);
  });

  it("refuses a session without any of the permissions", async () => {
    const request = await requestWith(["Developer"], ["my-account::query"]);

    const answer = await answerOf(hasPermissions(["projects::query"]), request);

    expect(answer).toEqual({ status: 403, body: DENIED, passed: false });
    expect(request.user).toBeUndefined();
  });

  it("refuses a session without permissions", async () => {
    const answer = await answerOf(
      hasPermissions(["projects::query"]),
      await requestWith(["Developer"], undefined),
    );

    expect(answer.status).toBe(403);
  });

  it("refuses everyone when no permission is given, even with the role", async () => {
    const request = await requestWith(["Developer"], ["projects::query"]);

    expect((await answerOf(hasPermissions(), request)).status).toBe(403);
    expect(
      (await answerOf(hasPermissions([], ["Developer"]), request)).status,
    ).toBe(403);
  });

  describe("with roles", () => {
    it("needs the permission and one of the roles", async () => {
      const request = await requestWith(
        ["Guest", "Developer"],
        ["projects::query"],
      );

      const answer = await answerOf(
        hasPermissions(["projects::query"], ["Administrator", "Developer"]),
        request,
      );

      expect(answer.passed).toBe(true);
    });

    it("refuses the permission without one of the roles", async () => {
      const request = await requestWith(["Guest"], ["projects::query"]);

      const answer = await answerOf(
        hasPermissions(["projects::query"], ["Developer"]),
        request,
      );

      expect(answer).toEqual({ status: 403, body: DENIED, passed: false });
    });

    it("refuses one of the roles without the permission", async () => {
      const request = await requestWith(["Developer"], ["my-account::query"]);

      const answer = await answerOf(
        hasPermissions(["projects::query"], ["Developer"]),
        request,
      );

      expect(answer.status).toBe(403);
    });

    it("refuses a session without roles", async () => {
      const answer = await answerOf(
        hasPermissions(["projects::query"], ["Developer"]),
        await requestWith(undefined, ["projects::query"]),
      );

      expect(answer.status).toBe(403);
    });

    it("asks for no role when a JavaScript caller gives null", async () => {
      const request = await requestWith(["Guest"], ["projects::query"]);
      const roles: string[] = JSON.parse("null");

      const answer = await answerOf(
        hasPermissions(["projects::query"], roles),
        request,
      );

      expect(answer.passed).toBe(true);
    });
  });
});

describe("hasRoles", () => {
  it("lets through a session with one of the roles, and sets request.user", async () => {
    const request = await requestWith(["Guest", "Developer"], []);

    const answer = await answerOf(
      hasRoles(["Administrator", "Developer"]),
      request,
    );

    expect(answer.passed).toBe(true);
    expect(request.user?.roles).toEqual(["Guest", "Developer"]);
  });

  it("refuses a session without any of the roles", async () => {
    const request = await requestWith(["Guest"], ["projects::query"]);

    const answer = await answerOf(hasRoles(["Developer"]), request);

    expect(answer).toEqual({ status: 403, body: DENIED, passed: false });
    expect(request.user).toBeUndefined();
  });

  it("refuses a session without roles", async () => {
    const answer = await answerOf(
      hasRoles(["Developer"]),
      await requestWith(undefined, ["projects::query"]),
    );

    expect(answer.status).toBe(403);
  });

  it("refuses everyone when no role is given", async () => {
    const request = await requestWith(["Developer"], ["projects::query"]);

    expect((await answerOf(hasRoles(), request)).status).toBe(403);
    expect((await answerOf(hasRoles([]), request)).status).toBe(403);
  });
});

describe("an unexpected error", () => {
  const failingRequest = () => {
    const request = { cookies: {} } as Request;
    Object.defineProperty(request, "headers", {
      get() {
        throw new Error("headers unavailable");
      },
    });
    return request;
  };

  it.each([
    ["isAuthenticated", isAuthenticated],
    ["isNamedAccount", isNamedAccount],
    ["hasPermissions", hasPermissions(["projects::query"])],
    ["hasRoles", hasRoles(["Developer"])],
  ])("%s answers 500 and logs it, never lets through", async (_, guard) => {
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});

    const answer = await answerOf(guard, failingRequest());

    expect(answer.passed).toBe(false);
    expect(answer.status).toBe(500);
    expect(answer.body).toMatchObject({
      errorCode: 500,
      message: "Internal server error",
    });
    // The error goes to the log
    expect(logged.mock.calls[0]).toContainEqual(
      new Error("headers unavailable"),
    );
    logged.mockRestore();
  });
});

describe("getToken", () => {
  it("gives the cookie before the header", () => {
    const request = {
      cookies: { authToken: "cookie" },
      headers: { authorization: "Bearer header" },
    } as Request;

    expect(getToken(request)).toBe("cookie");
  });

  it("gives the header without cookie", () => {
    const request = {
      cookies: {},
      headers: { authorization: "Bearer header" },
    } as Request;

    expect(getToken(request)).toBe("header");
  });

  it("gives an empty token without any", () => {
    expect(getToken({ cookies: {}, headers: {} } as Request)).toBe("");
  });
});
