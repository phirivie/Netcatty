/**
 * HashiCorp Vault SSH key source.
 *
 * Wraps the `vault` CLI (same workflow as the user's vload script): checks the
 * token, logs in via OIDC when needed, renews the token, and reads the
 * `private_key` field from a KV v2 secret. Keys are returned to the caller in
 * memory only; nothing is written to disk or persisted by Netcatty.
 */
const { execFile } = require("node:child_process");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { utils: sshUtils } = require("ssh2");

const DEFAULT_SECRET_PREFIX = "kv";
const DEFAULT_OIDC_PATH = "oidc";
const CLI_TIMEOUT_MS = 30 * 1000;
const LOGIN_TIMEOUT_MS = 5 * 60 * 1000;
const TOKEN_ERROR_PATTERN = /permission denied|missing client token|invalid token|token not found|bad token|token is expired|403/i;

const VAULT_CANCELLED_MESSAGE = "Vault request cancelled";

function throwIfCancelled(signal) {
  if (signal?.aborted) throw new Error(VAULT_CANCELLED_MESSAGE);
}

function runVault(args, address, timeout = CLI_TIMEOUT_MS, signal) {
  return new Promise((resolve) => {
    const env = { ...process.env };
    if (address) env.VAULT_ADDR = address;
    const options = { env, timeout, windowsHide: true, maxBuffer: 1024 * 1024 };
    if (signal) options.signal = signal;
    execFile("vault", args, options, (error, stdout, stderr) => {
      resolve({
        ok: !error,
        cancelled: Boolean(signal?.aborted),
        stdout: String(stdout || ""),
        stderr: String(stderr || error?.message || ""),
      });
    });
  });
}

function normalizeConfig(config = {}) {
  return {
    address: typeof config.address === "string" ? config.address.trim() : "",
    oidcPath: (typeof config.oidcPath === "string" && config.oidcPath.trim()) || DEFAULT_OIDC_PATH,
    secretPrefix: (typeof config.secretPrefix === "string" && config.secretPrefix.trim().replace(/^\/+|\/+$/g, ""))
      || DEFAULT_SECRET_PREFIX,
  };
}

/**
 * Secret path for a host: `<prefix>/<hostname>/<username>`, unless the host
 * sets an explicit `secretPath`.
 */
function resolveSecretPath(config, hostname, username) {
  const explicit = typeof config?.secretPath === "string" ? config.secretPath.trim().replace(/^\/+|\/+$/g, "") : "";
  if (explicit) return explicit;
  const { secretPrefix } = normalizeConfig(config);
  return `${secretPrefix}/${hostname}/${username}`;
}

/**
 * The Vault CLI sends the token from ~/.vault-token even on the unauthenticated
 * OIDC login request, and an expired token there makes that request fail with
 * 403. Callers only reach login after the token was found invalid, so drop it.
 */
async function clearStoredToken() {
  await fs.rm(path.join(os.homedir(), ".vault-token"), { force: true }).catch(() => {});
}

/**
 * `hooks.onLoginStart` / `hooks.onLoginEnd` fire around the OIDC login, which
 * usually opens a browser and waits for the user, so callers can show it.
 */
async function loginWithOidc(cfg, hooks = {}) {
  throwIfCancelled(hooks.signal);
  await clearStoredToken();
  hooks.onLoginStart?.();
  try {
    const result = await runVault(
      ["login", "-no-print", "-method=oidc", `-path=${cfg.oidcPath}`],
      cfg.address,
      LOGIN_TIMEOUT_MS,
      hooks.signal,
    );
    if (result.cancelled) throw new Error(VAULT_CANCELLED_MESSAGE);
    if (!result.ok) {
      throw new Error(`Vault OIDC login failed: ${result.stderr.trim() || "unknown error"}`);
    }
  } finally {
    hooks.onLoginEnd?.();
  }
}

async function isTokenValid(cfg, signal) {
  return (await runVault(["token", "lookup"], cfg.address, CLI_TIMEOUT_MS, signal)).ok;
}

/** Returns true if the current token was renewed. */
async function renewToken(cfg, signal) {
  return (await runVault(["token", "renew"], cfg.address, CLI_TIMEOUT_MS, signal)).ok;
}

async function ensureLoggedIn(cfg, hooks) {
  throwIfCancelled(hooks.signal);
  if (!(await isTokenValid(cfg, hooks.signal))) {
    await loginWithOidc(cfg, hooks);
  }
}

/**
 * Normalizes the key the way vload does: Vault omits the trailing newline,
 * which OpenSSH tooling rejects. Validates the result with ssh2.
 */
function normalizePrivateKey(raw, secretPath) {
  let key = String(raw || "").replace(/\r\n/g, "\n");
  if (!key.trim()) {
    throw new Error(`Vault secret "${secretPath}" has no private_key field`);
  }
  if (!key.endsWith("\n")) key += "\n";

  const parsed = sshUtils.parseKey(key);
  // Encrypted keys are valid but need a passphrase, which Vault does not provide here.
  if (parsed instanceof Error && !/encrypted/i.test(parsed.message)) {
    throw new Error(`Vault secret "${secretPath}" is not a valid SSH private key: ${parsed.message}`);
  }
  return key;
}

async function readPrivateKeyOnce(cfg, secretPath, signal) {
  const result = await runVault(["kv", "get", "-field=private_key", secretPath], cfg.address, CLI_TIMEOUT_MS, signal);
  if (result.cancelled) throw new Error(VAULT_CANCELLED_MESSAGE);
  if (!result.ok) {
    return { ok: false, tokenInvalid: TOKEN_ERROR_PATTERN.test(result.stderr), error: result.stderr.trim() };
  }
  return { ok: true, key: normalizePrivateKey(result.stdout, secretPath) };
}

/**
 * Reads a host's private key from Vault. Logs in (OIDC) if the token is
 * missing or invalid, and re-authenticates once if the read is rejected.
 */
async function fetchPrivateKey(vaultConfig, hostname, username, hooks) {
  const cfg = normalizeConfig(vaultConfig);
  const secretPath = resolveSecretPath(vaultConfig, hostname, username);

  await ensureLoggedIn(cfg, hooks);
  let read = await readPrivateKeyOnce(cfg, secretPath, hooks.signal);
  // A 403 on the secret can also mean the token lacks access to this path.
  // Only log in again when the token itself is no longer valid.
  if (!read.ok && read.tokenInvalid && !(await isTokenValid(cfg, hooks.signal))) {
    await loginWithOidc(cfg, hooks);
    read = await readPrivateKeyOnce(cfg, secretPath, hooks.signal);
  }
  if (!read.ok) {
    throw new Error(`Failed to read SSH key from Vault "${secretPath}": ${read.error || "unknown error"}`);
  }
  return read.key;
}

/**
 * Called after SSH publickey rejection. Keys may have been rotated, so renew
 * the token silently first, then re-read. If renewal fails, fall back to OIDC.
 */
async function refreshPrivateKey(vaultConfig, hostname, username, hooks) {
  const cfg = normalizeConfig(vaultConfig);
  const secretPath = resolveSecretPath(vaultConfig, hostname, username);

  throwIfCancelled(hooks.signal);
  if (!(await renewToken(cfg, hooks.signal))) {
    await ensureLoggedIn(cfg, hooks);
  }
  let read = await readPrivateKeyOnce(cfg, secretPath, hooks.signal);
  if (!read.ok && !(await isTokenValid(cfg, hooks.signal))) {
    await loginWithOidc(cfg, hooks);
    read = await readPrivateKeyOnce(cfg, secretPath, hooks.signal);
  }
  if (!read.ok) {
    throw new Error(`Failed to refresh SSH key from Vault "${secretPath}": ${read.error || "unknown error"}`);
  }
  return read.key;
}

module.exports = {
  resolveSecretPath,
  normalizePrivateKey,
  fetchPrivateKey,
  refreshPrivateKey,
};
