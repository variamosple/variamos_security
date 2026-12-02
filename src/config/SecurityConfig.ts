import { createPrivateKey, createPublicKey, type KeyObject } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const encoding = "utf8";
export const PRIVATE_KEY_ID = "private-signing-key";
const PUBLIC_KEY_ID = "public-verification-key";

const keyStore = new Map<string, KeyObject>();

/**
 * Stores a key under its key ID. The first key added under a given ID wins,
 * as it did with the previous node-jose key store.
 */
const addKey = (kid: string, key: KeyObject) => {
  if (!keyStore.has(kid)) {
    keyStore.set(kid, key);
  }
};

/** Why a key could not be loaded: an error code, never the key. */
const keyProblem = (err: unknown): string => {
  if (err instanceof Error) {
    const code = "code" in err ? err.code : undefined;
    return typeof code === "string" ? code : err.message;
  }
  return "unknown error";
};

/**
 * Loads the key whose path `variable` gives, when it gives one. Gives what
 * went wrong, or `null` when the key is loaded or no path is given.
 */
const loadKey = (
  variable: string,
  kid: string,
  create: (pem: string) => KeyObject,
): { loaded: boolean; problem: string | null } => {
  const keyPath = process.env[variable]?.trim();
  if (!keyPath) {
    return { loaded: false, problem: null };
  }
  try {
    const pem = fs.readFileSync(path.resolve(process.cwd(), keyPath), encoding);
    addKey(kid, create(pem));
    return { loaded: true, problem: null };
  } catch (err) {
    return {
      loaded: false,
      problem: `${variable} does not lead to a readable key (${keyProblem(err)})`,
    };
  }
};

/**
 * Initializes the key store by loading and adding public and private keys from the filesystem.
 *
 * Reads the private key from the path specified in the environment variable `VARIAMOS_PRIVATE_KEY_PATH`
 * and the public key from the path specified in `VARIAMOS_PUBLIC_KEY_PATH`.
 *
 * The private key is added to the key store with a key ID (`kid`) of "private-signing-key".
 * The public key is added to the key store with a key ID of "public-verification-key".
 *
 * Each key is loaded on its own: an unreadable private key does not keep the
 * public key out. A service without a key answers 401 to every request, so
 * the promise rejects when a variable is set but its file is missing,
 * unreadable or not a key, and when neither variable is set. The service
 * should not start then. The message names the variable, never the key.
 *
 * @returns {Promise<void>} - A promise that resolves when the key store is initialized.
 *
 * @throws {Error} - When a key cannot be read, or when no key is configured.
 */
export const initKeyStore = (): Promise<void> => {
  const privateKey = loadKey(
    "VARIAMOS_PRIVATE_KEY_PATH",
    PRIVATE_KEY_ID,
    createPrivateKey,
  );
  const publicKey = loadKey(
    "VARIAMOS_PUBLIC_KEY_PATH",
    PUBLIC_KEY_ID,
    createPublicKey,
  );

  const problems = [privateKey.problem, publicKey.problem].filter(
    (problem): problem is string => problem !== null,
  );
  if (problems.length === 0 && !privateKey.loaded && !publicKey.loaded) {
    problems.push(
      "neither VARIAMOS_PUBLIC_KEY_PATH nor VARIAMOS_PRIVATE_KEY_PATH is set",
    );
  }
  return problems.length > 0
    ? Promise.reject(
        new Error(`VariaMos-security keys: ${problems.join("; ")}`),
      )
    : Promise.resolve();
};

/**
 * Retrieves the public key from the key store.
 *
 * @returns {KeyObject | undefined} - The public key, or `undefined` if the key store holds none.
 */
export const getPublicKey = (): KeyObject | undefined =>
  keyStore.get(PUBLIC_KEY_ID);

/**
 * Retrieves the private key from the key store.
 *
 * @returns {KeyObject | undefined} - The private key, or `undefined` if the key store holds none.
 */
export const getPrivateKey = (): KeyObject | undefined =>
  keyStore.get(PRIVATE_KEY_ID);
