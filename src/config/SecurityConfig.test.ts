import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";

const keys = generateKeyPairSync("rsa", { modulusLength: 2048 });
const dir = mkdtempSync(join(tmpdir(), "variamos-key-store-"));
const file = (name: string, content: string) => {
  const filePath = join(dir, name);
  writeFileSync(filePath, content);
  return filePath;
};
const publicPem = file(
  "public.pem",
  keys.publicKey.export({ type: "spki", format: "pem" }).toString(),
);
const privatePem = file(
  "private.pem",
  keys.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
);
const notAKey = file("not-a-key.pem", "-----BEGIN PUBLIC KEY-----\nabc\n");
const missing = join(dir, "missing.pem");

// A new key store for every test: the module keeps its keys
const keyStore = async (privatePath: string, publicPath: string) => {
  vi.resetModules();
  vi.stubEnv("VARIAMOS_PRIVATE_KEY_PATH", privatePath);
  vi.stubEnv("VARIAMOS_PUBLIC_KEY_PATH", publicPath);
  return import("./SecurityConfig");
};

afterEach(() => vi.unstubAllEnvs());
afterAll(() => rmSync(dir, { recursive: true, force: true }));

describe("initKeyStore", () => {
  it("loads both keys", async () => {
    const store = await keyStore(privatePem, publicPem);

    await expect(store.initKeyStore()).resolves.toBeUndefined();
    expect(store.getPrivateKey()?.type).toBe("private");
    expect(store.getPublicKey()?.type).toBe("public");
  });

  it("is enough with the public key alone, for a service that verifies", async () => {
    const store = await keyStore("", publicPem);

    await expect(store.initKeyStore()).resolves.toBeUndefined();
    expect(store.getPublicKey()?.type).toBe("public");
    expect(store.getPrivateKey()).toBeUndefined();
  });

  it("is enough with the private key alone, for the service that signs", async () => {
    const store = await keyStore(privatePem, " ");

    await expect(store.initKeyStore()).resolves.toBeUndefined();
    expect(store.getPrivateKey()?.type).toBe("private");
  });

  it("refuses to start without any key", async () => {
    const store = await keyStore("", "");

    await expect(store.initKeyStore()).rejects.toThrow(
      "neither VARIAMOS_PUBLIC_KEY_PATH nor VARIAMOS_PRIVATE_KEY_PATH is set",
    );
  });

  it("refuses a path that leads to no file, and names the variable", async () => {
    const store = await keyStore("", missing);

    await expect(store.initKeyStore()).rejects.toThrow(
      "VARIAMOS_PUBLIC_KEY_PATH does not lead to a readable key (ENOENT)",
    );
  });

  it("refuses a file that is not a key, without showing it", async () => {
    const store = await keyStore("", notAKey);

    const failure = store.initKeyStore();

    await expect(failure).rejects.toThrow(
      "VARIAMOS_PUBLIC_KEY_PATH does not lead to a readable key",
    );
    await expect(failure).rejects.not.toThrow("abc");
  });

  it("still loads the public key when the private one cannot be read", async () => {
    const store = await keyStore(missing, publicPem);

    await expect(store.initKeyStore()).rejects.toThrow(
      "VARIAMOS_PRIVATE_KEY_PATH does not lead to a readable key",
    );
    expect(store.getPublicKey()?.type).toBe("public");
  });

  it("names every key it cannot read", async () => {
    const store = await keyStore(notAKey, missing);

    await expect(store.initKeyStore()).rejects.toThrow(
      /VARIAMOS_PRIVATE_KEY_PATH .*; VARIAMOS_PUBLIC_KEY_PATH /,
    );
  });
});
