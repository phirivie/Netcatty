import test from "node:test";
import assert from "node:assert/strict";

import { resolveHashicorpVaultConfig } from "./hashicorpVault.ts";

const globals = { address: " https://vault.global ", oidcPath: "oidc" };

test("host address takes precedence over globals", () => {
  const resolved = resolveHashicorpVaultConfig(
    { enabled: true, address: "https://vault.host", secretPath: "kv/h/u" },
    globals,
  );
  assert.equal(resolved.address, "https://vault.host");
  assert.equal(resolved.oidcPath, "oidc");
});

test("empty host fields fall back to trimmed globals", () => {
  const resolved = resolveHashicorpVaultConfig({ enabled: true, address: "  ", secretPath: "kv/h/u" }, globals);
  assert.equal(resolved.address, "https://vault.global");
  assert.equal(resolved.oidcPath, "oidc");
});

test("empty host and global fields resolve to undefined", () => {
  const resolved = resolveHashicorpVaultConfig({ enabled: true, secretPath: "kv/h/u" }, { address: "", oidcPath: " " });
  assert.equal(resolved.address, undefined);
  assert.equal(resolved.oidcPath, undefined);
});
