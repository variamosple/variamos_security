// Helpers of the contract tests shared with Python (contract/*.json): not
// part of the package, imported by the tests alone.
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { NextFunction, Request, Response } from "express";
import { CompactSign } from "jose";
import { vi } from "vitest";
import { initKeyStore } from "../config/SecurityConfig";
import { hasPermissions } from "../functions/HasPermissions";
import { hasRoles } from "../functions/HasRole";
import { isAuthenticated } from "../functions/IsAuthenticated";
import { isNamedAccount } from "../functions/IsNamedAccount";

export type Guard = "authenticated" | "namedAccount" | "permission" | "role";
const GUARDS: Guard[] = ["authenticated", "namedAccount", "permission", "role"];

type Middleware = (
  request: Request,
  response: Response,
  next: NextFunction,
) => unknown;

/** The guards the contracts play, with the rights they ask for. */
const guards: Record<Guard, Middleware> = {
  authenticated: isAuthenticated,
  namedAccount: isNamedAccount,
  permission: hasPermissions(["projects::query"]),
  role: hasRoles(["Developer"]),
};

export const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** The cases of a contract file, each read by `parse`. */
export const readCases = <Case>(
  file: string,
  parse: (value: unknown) => Case,
): Case[] => {
  const contract: unknown = JSON.parse(
    readFileSync(join(__dirname, "../../contract", file), "utf8"),
  );
  if (!isRecord(contract) || !Array.isArray(contract.cases)) {
    throw new Error(`${file} has no cases`);
  }
  return contract.cases.map(parse);
};

/** The name and the status each guard is expected to answer, of a case. */
export const caseHead = (
  value: unknown,
): {
  name: string;
  expect: Record<Guard, number>;
  fields: Record<string, unknown>;
} => {
  if (!isRecord(value) || typeof value.name !== "string") {
    throw new Error("A case has no name");
  }
  const expected = value.expect;
  if (!isRecord(expected)) {
    throw new Error(`${value.name}: no expected statuses`);
  }
  const status = (guard: Guard): number => {
    const code = expected[guard];
    if (typeof code !== "number") {
      throw new Error(`${value.name}: no status for ${guard}`);
    }
    return code;
  };
  return {
    name: value.name,
    expect: {
      authenticated: status("authenticated"),
      namedAccount: status("namedAccount"),
      permission: status("permission"),
      role: status("role"),
    },
    fields: value,
  };
};

/** What a guard did with a request. */
export interface GuardAnswer {
  /** 200 when the guard lets the request through. */
  status: number;
  /** The body sent, as it goes on the wire (JSON), or undefined. */
  body: unknown;
  passed: boolean;
}

/** Runs a middleware with a fake response, and tells what it answered. */
export const answerOf = async (
  guard: Middleware,
  request: Request,
): Promise<GuardAnswer> => {
  let status = 0;
  let body: unknown;
  const fake = {
    status(code: number) {
      status = code;
      return fake;
    },
    json(sent: unknown) {
      // Undefined fields are left out, as Express sends them
      body = JSON.parse(JSON.stringify(sent));
      return fake;
    },
  };
  let passed = false;
  await guard(request, fake as Response, () => {
    passed = true;
  });
  return { status: passed ? 200 : status, body, passed };
};

/** What every guard answers to the same request. */
export const answersOf = async (
  request: () => Request,
): Promise<Record<Guard, GuardAnswer>> => {
  const answers = await Promise.all(
    GUARDS.map(async (guard) => answerOf(guards[guard], request())),
  );
  const [authenticated, namedAccount, permission, role] = answers;
  if (!(authenticated && namedAccount && permission && role)) {
    throw new Error("A guard gave no answer");
  }
  return { authenticated, namedAccount, permission, role };
};

/** The status of every guard for the same request. */
export const statusesOf = async (request: () => Request) => {
  const answers = await answersOf(request);
  return {
    authenticated: answers.authenticated.status,
    namedAccount: answers.namedAccount.status,
    permission: answers.permission.status,
    role: answers.role.status,
  };
};

const keys = generateKeyPairSync("rsa", { modulusLength: 2048 });

export const now = () => Math.floor(Date.now() / 1000);

/** A token signed by the platform key, whatever its claims. */
export const signed = (payload: Record<string, unknown>) =>
  new CompactSign(Buffer.from(JSON.stringify(payload), "utf8"))
    .setProtectedHeader({ alg: "RS256", kid: "private-signing-key" })
    .sign(keys.privateKey);

/** The claims of a session, as the admin service signs them. */
export const session = (
  roles: string[],
  permissions: string[],
  expiresIn: number,
): Record<string, unknown> => ({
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

/**
 * Loads the public key of `signed` in the key store, and gives what undoes
 * it.
 */
export const usePlatformKey = async (): Promise<() => void> => {
  const dir = mkdtempSync(join(tmpdir(), "variamos-contract-"));
  const publicPath = join(dir, "public.pem");
  writeFileSync(
    publicPath,
    keys.publicKey.export({ type: "spki", format: "pem" }),
  );
  vi.stubEnv("VARIAMOS_PUBLIC_KEY_PATH", publicPath);
  vi.stubEnv("VARIAMOS_PRIVATE_KEY_PATH", "");
  vi.stubEnv("VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH", "");
  vi.spyOn(console, "info").mockImplementation(() => {});
  await initKeyStore();
  return () => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
    rmSync(dir, { recursive: true, force: true });
  };
};
