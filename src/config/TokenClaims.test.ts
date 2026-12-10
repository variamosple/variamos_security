import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// The warning is given once per process: each test loads a fresh module
let claims: typeof import("./TokenClaims");

beforeEach(async () => {
  vi.resetModules();
  claims = await import("./TokenClaims");
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

const warnings = () => vi.spyOn(console, "warn").mockImplementation(() => {});

describe.each([
  ["VARIAMOS_JWT_ISSUER", "jwtIssuer", "variamos_ms_admin"],
  ["VARIAMOS_JWT_AUDIENCE", "jwtAudience", "variamos-platform"],
] as const)("%s", (name, read, fallback) => {
  it("is the default without the variable, silently", () => {
    vi.stubEnv(name, undefined);
    const warn = warnings();

    expect(claims[read]()).toBe(fallback);
    expect(warn).not.toHaveBeenCalled();
  });

  it("reads a value without its surrounding spaces, silently", () => {
    vi.stubEnv(name, "  value-x ");
    const warn = warnings();

    expect(claims[read]()).toBe("value-x");
    expect(warn).not.toHaveBeenCalled();
  });

  it.each(["", "   "])(
    "uses the default for %j and says it, naming the variable",
    (value) => {
      vi.stubEnv(name, value);
      const warn = warnings();

      expect(claims[read]()).toBe(fallback);
      expect(warn).toHaveBeenCalledOnce();
      expect(warn.mock.calls[0][0]).toBe(
        `${name} is set but empty: "${fallback}" is used`,
      );
    },
  );

  it("says it once per process, not at every token", () => {
    vi.stubEnv(name, "");
    const warn = warnings();

    claims[read]();
    claims[read]();
    vi.stubEnv(name, " ");
    claims[read]();

    expect(warn).toHaveBeenCalledOnce();
  });
});

describe("an empty issuer and an empty audience", () => {
  it("each have their own warning", () => {
    vi.stubEnv("VARIAMOS_JWT_ISSUER", "");
    vi.stubEnv("VARIAMOS_JWT_AUDIENCE", "");
    const warn = warnings();

    expect(claims.claimsProblem({})).toBe("no issuer (iss)");
    expect(
      claims.claimsProblem({
        iss: "variamos_ms_admin",
        aud: ["variamos-platform", "host"],
      }),
    ).toBeNull();

    expect(warn.mock.calls.map(([message]) => message)).toEqual([
      'VARIAMOS_JWT_ISSUER is set but empty: "variamos_ms_admin" is used',
      'VARIAMOS_JWT_AUDIENCE is set but empty: "variamos-platform" is used',
    ]);
  });
});
