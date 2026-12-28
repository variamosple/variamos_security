import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";

const keys = generateKeyPairSync("rsa", { modulusLength: 2048 });
const previousKeys = generateKeyPairSync("rsa", { modulusLength: 2048 });
const ecKeys = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const edKeys = generateKeyPairSync("ed25519");
const rsaPssKeys = generateKeyPairSync("rsa-pss", { modulusLength: 2048 });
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
const previousPublicPem = file(
  "previous-public.pem",
  previousKeys.publicKey.export({ type: "spki", format: "pem" }).toString(),
);
const privatePem = file(
  "private.pem",
  keys.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
);
const ecPrivatePem = file(
  "ec-private.pem",
  ecKeys.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
);
const ecPublicPem = file(
  "ec-public.pem",
  ecKeys.publicKey.export({ type: "spki", format: "pem" }).toString(),
);
const edPublicPem = file(
  "ed-public.pem",
  edKeys.publicKey.export({ type: "spki", format: "pem" }).toString(),
);
const rsaPssPublicPem = file(
  "rsa-pss-public.pem",
  rsaPssKeys.publicKey.export({ type: "spki", format: "pem" }).toString(),
);
const notAKey = file("not-a-key.pem", "-----BEGIN PUBLIC KEY-----\nabc\n");
const missing = join(dir, "missing.pem");

// A new key store for every test: the module keeps its keys
const keyStore = async (
  privatePath: string,
  publicPath: string,
  previousPublicPath = "",
) => {
  vi.resetModules();
  vi.stubEnv("VARIAMOS_PRIVATE_KEY_PATH", privatePath);
  vi.stubEnv("VARIAMOS_PUBLIC_KEY_PATH", publicPath);
  vi.stubEnv("VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH", previousPublicPath);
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

  it("loads an optional previous public key alongside the current public key", async () => {
    const store = await keyStore("", publicPem, previousPublicPem);

    await expect(store.initKeyStore()).resolves.toBeUndefined();
    expect(store.getPublicKey()?.type).toBe("public");
    expect(store.getPreviousPublicKey()?.type).toBe("public");
    expect(store.getVerificationKeys()).toHaveLength(2);
  });

  it("refuses to start with only a previous public key and no primary key", async () => {
    const store = await keyStore("", "", previousPublicPem);

    await expect(store.initKeyStore()).rejects.toThrow(
      "neither VARIAMOS_PUBLIC_KEY_PATH nor VARIAMOS_PRIVATE_KEY_PATH is set",
    );
  });

  it("refuses a previous public key that cannot be read and names only the variable", async () => {
    const store = await keyStore("", publicPem, missing);

    const failure = store.initKeyStore();

    await expect(failure).rejects.toThrow(
      "VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH does not lead to a readable key (ENOENT)",
    );
    await expect(failure).rejects.not.toThrow(missing);
    expect(store.getPublicKey()?.type).toBe("public");
  });

  it("refuses non-RSA keys on every key variable without leaking the path", async () => {
    for (const [variable, priv, pub, prev] of [
      ["VARIAMOS_PRIVATE_KEY_PATH", ecPrivatePem, "", ""],
      ["VARIAMOS_PUBLIC_KEY_PATH", "", ecPublicPem, ""],
      ["VARIAMOS_PUBLIC_KEY_PATH", "", edPublicPem, ""],
      ["VARIAMOS_PUBLIC_KEY_PATH", "", rsaPssPublicPem, ""],
      ["VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH", "", publicPem, ecPublicPem],
    ] as const) {
      const store = await keyStore(priv, pub, prev);

      const failure = store.initKeyStore();

      await expect(failure).rejects.toThrow(
        `${variable} does not lead to a readable key (not an RSA key)`,
      );
      await expect(failure).rejects.not.toThrow(dir);
    }
  });

  it("caches the public key derived from the private key when VARIAMOS_PUBLIC_KEY_PATH is absent", async () => {
    const store = await keyStore(privatePem, "");

    await expect(store.initKeyStore()).resolves.toBeUndefined();
    expect(store.getPublicKey()).toBeUndefined();
    const first = store.getVerificationKeys();
    const second = store.getVerificationKeys();
    expect(first).toHaveLength(1);
    expect(first[0]?.type).toBe("public");
    expect(second[0]).toBe(first[0]);
  });

  it("updates loaded keys when initKeyStore is called again", async () => {
    const store = await keyStore("", publicPem);
    await store.initKeyStore();
    const initial = store.getPublicKey();

    vi.stubEnv("VARIAMOS_PUBLIC_KEY_PATH", previousPublicPem);
    await store.initKeyStore();

    expect(store.getPublicKey()).not.toBe(initial);
    expect(store.getPublicKey()?.export({ type: "spki", format: "pem" })).toBe(
      previousKeys.publicKey.export({ type: "spki", format: "pem" }),
    );
  });
});
