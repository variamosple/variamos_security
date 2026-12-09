// Signs session tokens with the built Node library, for the tests of the
// Python package (python/tests): the Python verifier must accept what the
// Node issuer signs, and check its issuer and audience. Uses a fresh key pair
// of the test alone, whose private key is written to a temporary folder of
// its own and removed once read. Prints on stdout
// {"publicKey": ..., "tokens": {"session": ..., "otherIssuer": ...,
// "otherAudience": ..., "expired": ..., "refreshed": ...}}; "expired" is
// signed with the clock an hour back, so it expired 45 minutes ago;
// "refreshed" keeps a sign-in of three days ago (auth_time, 0.3.0).
//
// It loads dist/index.js, the CommonJS build the services require (the only
// entry of package.json), not the ES module copy that nobody loads.
//
//   npm run build && node scripts/python-test-token.mjs

import { generateKeyPairSync } from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";

const { privateKey, publicKey } = generateKeyPairSync("rsa", {
  modulusLength: 2048,
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
  publicKeyEncoding: { type: "spki", format: "pem" },
});

// The library reads its key from a file
const directory = fs.mkdtempSync(path.join(os.tmpdir(), "variamos-token-"));
try {
  const privatePath = path.join(directory, "private.pem");
  fs.writeFileSync(privatePath, privateKey, { mode: 0o600 });
  process.env.VARIAMOS_PRIVATE_KEY_PATH = privatePath;
  process.env.VARIAMOS_JWT_EXP_IN_SECONDS = "900";

  const { createJwt, initKeyStore } = createRequire(import.meta.url)(
    "../dist/index.js",
  );
  await initKeyStore();
  const user = {
    id: "user-1",
    name: "Node Signed",
    user: "node-signed",
    email: "node-signed@example.com",
    roles: ["Developer"],
    permissions: ["projects::query"],
  };
  // The library reads the issuer and the audience at each signature
  const signedWith = (claims) => {
    process.env.VARIAMOS_JWT_ISSUER = claims.issuer ?? "";
    process.env.VARIAMOS_JWT_AUDIENCE = claims.audience ?? "";
    return createJwt(user, "app.variamos.com", { authTime: claims.authTime });
  };
  // createJwt reads the clock of Date.now
  const signedAnHourAgo = async (sign) => {
    const realNow = Date.now;
    Date.now = () => realNow() - 3600 * 1000;
    try {
      return await sign();
    } finally {
      Date.now = realNow;
    }
  };
  const tokens = {
    session: await signedWith({}),
    otherIssuer: await signedWith({ issuer: "another-issuer" }),
    otherAudience: await signedWith({ audience: "another-platform" }),
    expired: await signedAnHourAgo(() => signedWith({})),
    refreshed: await signedWith({
      authTime: Math.floor(Date.now() / 1000) - 3 * 24 * 3600,
    }),
  };
  process.stdout.write(JSON.stringify({ publicKey, tokens }));
} finally {
  fs.rmSync(directory, { recursive: true, force: true });
}
