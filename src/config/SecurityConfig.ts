import { createPrivateKey, createPublicKey, type KeyObject } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const encoding = "utf8";
export const PRIVATE_KEY_ID = "private-signing-key";
const PUBLIC_KEY_ID = "public-verification-key";
const PREVIOUS_PUBLIC_KEY_ID = "previous-public-verification-key";
const DERIVED_PUBLIC_KEY_ID = "derived-public-verification-key";

const keyStore = new Map<string, KeyObject>();

/** Why a key could not be loaded: an error code, never the key. */
const keyProblem = (err: unknown): string => {
  if (err instanceof Error) {
    const code = "code" in err ? err.code : undefined;
    return typeof code === "string" ? code : err.message;
  }
  return "unknown error";
};

/**
 * Loads the RSA key whose path `variable` gives, when it gives one. Gives what
 * went wrong, or `null` when the key is loaded or no path is given.
 */
const loadKey = (
  variable: string,
  kid: string,
  create: (pem: string) => KeyObject,
): { loaded: boolean; problem: string | null } => {
  keyStore.delete(kid);
  const keyPath = process.env[variable]?.trim();
  if (!keyPath) {
    return { loaded: false, problem: null };
  }
  try {
    const pem = fs.readFileSync(path.resolve(process.cwd(), keyPath), encoding);
    const key = create(pem);
    if (key.asymmetricKeyType !== "rsa") {
      return {
        loaded: false,
        problem: `${variable} does not lead to a readable key (not an RSA key)`,
      };
    }
    keyStore.set(kid, key);
    return { loaded: true, problem: null };
  } catch (err) {
    return {
      loaded: false,
      problem: `${variable} does not lead to a readable key (${keyProblem(err)})`,
    };
  }
};

/**
 * Initializes the key store by loading and adding RSA public and private keys
 * from the filesystem.
 *
 * Reads the private key from `VARIAMOS_PRIVATE_KEY_PATH`, the current public
 * key from `VARIAMOS_PUBLIC_KEY_PATH`, and an optional previous public key
 * from `VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH` for zero-downtime key rotation.
 *
 * When `VARIAMOS_PUBLIC_KEY_PATH` is not set and a private key is loaded, its
 * public half is derived once here and cached for token verification.
 *
 * Each key is loaded on its own: an unreadable private key does not keep the
 * public key out. A service without a primary key answers 401 to every
 * request, so the promise rejects when a variable is set but its file is
 * missing, unreadable or not an RSA key, and when neither
 * `VARIAMOS_PUBLIC_KEY_PATH` nor `VARIAMOS_PRIVATE_KEY_PATH` is set. The
 * service should not start then. The message names the variable, never the
 * key or its path.
 *
 * @returns {Promise<void>} - A promise that resolves when the key store is initialized.
 *
 * @throws {Error} - When a key cannot be read, is not RSA, or when no primary key is configured.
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
  const previousPublicKey = loadKey(
    "VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH",
    PREVIOUS_PUBLIC_KEY_ID,
    createPublicKey,
  );

  keyStore.delete(DERIVED_PUBLIC_KEY_ID);
  if (!keyStore.has(PUBLIC_KEY_ID)) {
    const loadedPrivateKey = keyStore.get(PRIVATE_KEY_ID);
    if (loadedPrivateKey) {
      keyStore.set(DERIVED_PUBLIC_KEY_ID, createPublicKey(loadedPrivateKey));
    }
  }

  const problems = [
    privateKey.problem,
    publicKey.problem,
    previousPublicKey.problem,
  ].filter((problem): problem is string => problem !== null);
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
 * Retrieves the optional previous public key from the key store.
 *
 * @returns {KeyObject | undefined} - The previous public key, or `undefined` if none is configured.
 */
export const getPreviousPublicKey = (): KeyObject | undefined =>
  keyStore.get(PREVIOUS_PUBLIC_KEY_ID);

/**
 * Retrieves the private key from the key store.
 *
 * @returns {KeyObject | undefined} - The private key, or `undefined` if the key store holds none.
 */
export const getPrivateKey = (): KeyObject | undefined =>
  keyStore.get(PRIVATE_KEY_ID);

/**
 * Returns the RSA public keys used to verify tokens in priority order:
 * the current public key (or the cached public half derived from the private
 * key), followed by the optional previous public key when configured.
 */
export const getVerificationKeys = (): KeyObject[] => {
  const keys: KeyObject[] = [];
  const primary =
    keyStore.get(PUBLIC_KEY_ID) ?? keyStore.get(DERIVED_PUBLIC_KEY_ID);
  if (primary) {
    keys.push(primary);
  }
  const previous = keyStore.get(PREVIOUS_PUBLIC_KEY_ID);
  if (previous) {
    keys.push(previous);
  }
  return keys;
};
