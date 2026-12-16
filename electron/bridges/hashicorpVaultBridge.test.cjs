const test = require("node:test");
const assert = require("node:assert/strict");
const { generateKeyPairSync } = require("node:crypto");
const { hasConfiguredSecretPath, resolveSecretPath, normalizePrivateKey } = require("./hashicorpVaultBridge.cjs");

test("hasConfiguredSecretPath requires a non-empty explicit path", () => {
  assert.equal(hasConfiguredSecretPath({}), false);
  assert.equal(hasConfiguredSecretPath({ secretPath: "  " }), false);
  assert.equal(hasConfiguredSecretPath({ secretPath: "/team/app/root/" }), true);
});

test("resolveSecretPath defaults to <prefix>/<host>/<user>", () => {
  assert.equal(resolveSecretPath({}, "web01", "alice"), "kv/web01/alice");
});

test("resolveSecretPath prefers an explicit secretPath", () => {
  assert.equal(
    resolveSecretPath({ secretPath: "/custom/path/" }, "web01", "alice"),
    "custom/path",
  );
});

test("normalizePrivateKey appends the missing trailing newline", () => {
  // ssh2 parses PKCS1 RSA PEM; PKCS8 is not supported by its key parser.
  const { privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { type: "pkcs1", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
  const stripped = privateKey.replace(/\n$/, "");
  assert.equal(normalizePrivateKey(stripped, "p").endsWith("\n"), true);
});

test("normalizePrivateKey rejects empty and non-key values", () => {
  assert.throws(() => normalizePrivateKey("", "p"), /no private_key field/);
  assert.throws(() => normalizePrivateKey("not a key", "p"), /not a valid SSH private key/);
});
