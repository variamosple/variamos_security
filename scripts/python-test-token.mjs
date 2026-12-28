// Signs session tokens with the built Node library, for the tests of the
// Python package (python/tests): the Python verifier must accept what the
// Node issuer signs, and check its issuer, audience, roles and key rotation.
// Uses fresh key pairs of the test alone, whose private keys are written to a
// temporary folder of its own and removed once read. Prints on stdout
// {"publicKey": ..., "previousPublicKey": ..., "tokens": {"session": ...,
// "otherIssuer": ..., "otherAudience": ..., "expired": ..., "refreshed": ...,
// "guest": ..., "previousKey": ...}}; "expired" is signed with the clock an
// hour back, so it expired 45 minutes ago; "refreshed" keeps a sign-in of
// three days ago (auth_time, 0.3.0); "guest" holds only the Guest role;
// "previousKey" is signed with the previous RSA key pair.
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

const generateRsaPair = () =>
  generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });

const currentKeys = generateRsaPair();
const previousKeys = generateRsaPair();

// The library reads its key from a file
const directory = fs.mkdtempSync(path.join(os.tmpdir(), "variamos-token-"));
try {
  const privatePath = path.join(directory, "private.pem");
  const previousPrivatePath = path.join(directory, "previous-private.pem");
  fs.writeFileSync(privatePath, currentKeys.privateKey, { mode: 0o600 });
  fs.writeFileSync(previousPrivatePath, previousKeys.privateKey, {
    mode: 0o600,
  });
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
  const guestUser = {
    id: "guest-1",
    name: "Guest",
    user: "Guest",
    email: "guest@variamos.com",
    roles: ["Guest"],
    permissions: ["projects::query"],
  };
  // The library reads the issuer and the audience at each signature
  const signedWith = (claims, subject = user) => {
    process.env.VARIAMOS_JWT_ISSUER = claims.issuer ?? "";
    process.env.VARIAMOS_JWT_AUDIENCE = claims.audience ?? "";
    return createJwt(subject, "app.variamos.com", {
      authTime: claims.authTime,
    });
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

  const sessionToken = await signedWith({});
  const otherIssuerToken = await signedWith({ issuer: "another-issuer" });
  const otherAudienceToken = await signedWith({ audience: "another-platform" });
  const expiredToken = await signedAnHourAgo(() => signedWith({}));
  const refreshedToken = await signedWith({
    authTime: Math.floor(Date.now() / 1000) - 3 * 24 * 3600,
  });
  const guestToken = await signedWith({}, guestUser);

  // Switch signer to the previous key pair to produce a rotation token
  process.env.VARIAMOS_PRIVATE_KEY_PATH = previousPrivatePath;
  await initKeyStore();
  const previousKeyToken = await signedWith({});

  const tokens = {
    session: sessionToken,
    otherIssuer: otherIssuerToken,
    otherAudience: otherAudienceToken,
    expired: expiredToken,
    refreshed: refreshedToken,
    guest: guestToken,
    previousKey: previousKeyToken,
  };
  process.stdout.write(
    JSON.stringify({
      publicKey: currentKeys.publicKey,
      previousPublicKey: previousKeys.publicKey,
      tokens,
    }),
  );
} finally {
  fs.rmSync(directory, { recursive: true, force: true });
}
