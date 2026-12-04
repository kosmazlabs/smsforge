#!/usr/bin/env node

"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const USERS = Object.freeze([
  ["70000000-0000-4000-8000-000000000001", "platform-admin@sms.example.invalid", "platform_admin"],
  ["70000000-0000-4000-8000-000000000002", "owner@tenant-a.sms.example.invalid", "owner"],
  ["70000000-0000-4000-8000-000000000003", "admin@tenant-a.sms.example.invalid", "admin"],
  ["70000000-0000-4000-8000-000000000004", "finance@tenant-a.sms.example.invalid", "finance"],
  ["70000000-0000-4000-8000-000000000005", "compliance@tenant-a.sms.example.invalid", "compliance"],
  ["70000000-0000-4000-8000-000000000006", "operator@tenant-a.sms.example.invalid", "operator"],
  ["70000000-0000-4000-8000-000000000007", "analyst@tenant-a.sms.example.invalid", "analyst"],
  ["70000000-0000-4000-8000-000000000008", "developer@tenant-a.sms.example.invalid", "developer"],
]);

const credentialFile = requiredEnv("LOCAL_DEMO_CREDENTIALS_FILE");
const outputDir = requiredEnv("LOCAL_DEMO_SEED_MATERIAL_DIR");
const authURL = new URL(requiredEnv("AUTH_INTERNAL_URL"));
const serviceRoleKey = requiredEnv("SUPABASE_SERVICE_ROLE_KEY");
const apiSecret = requiredEnv("API_SECRET");

if (!new Set(["local", "ci"]).has(requiredEnv("APP_ENV"))) {
  fail("local Auth fixtures are restricted to local/ci");
}
if (requiredEnv("REAL_SEND_ENABLED") !== "false") {
  fail("local Auth fixtures require real sending to remain disabled");
}
if (authURL.protocol !== "http:" || authURL.hostname !== "auth" || authURL.port !== "9999") {
  fail("AUTH_INTERNAL_URL must resolve to the private Compose Auth service");
}
if (Buffer.byteLength(serviceRoleKey) < 32 || Buffer.byteLength(apiSecret) < 16) {
  fail("required local key material is malformed");
}

const credentials = readCredentialFile(credentialFile);
const demoPassword = requireCredential(credentials, "LOCAL_DEMO_PASSWORD", 28, 128);
const apiKey = requireCredential(credentials, "LOCAL_DEMO_API_KEY", 64, 80);
requireCredential(credentials, "LOCAL_DEMO_SMPP_PASSWORD", 24, 72);

if (!/^[A-Za-z0-9_!@%+=.,:-]+$/.test(demoPassword) ||
    !/[A-Z]/.test(demoPassword) || !/[a-z]/.test(demoPassword) ||
    !/[0-9]/.test(demoPassword) || !/[!@%+=.,:-]/.test(demoPassword)) {
  fail("LOCAL_DEMO_PASSWORD does not meet the local strong-password contract");
}
const keyMatch = /^(smsk_v1_[A-Za-z0-9_-]{12})_[A-Za-z0-9_-]{43}$/.exec(apiKey);
if (!keyMatch) {
  fail("LOCAL_DEMO_API_KEY has an invalid local API-key shape");
}

main().catch((error) => {
  const safeMessage = error && error.safeMessage ? error.safeMessage : "local Auth provisioning failed";
  fail(safeMessage);
});

async function main() {
  await waitUntilHealthy();
  const usersByEmail = await listUsers();

  for (const [id, email, demoRole] of USERS) {
    const emailOwner = usersByEmail.get(email);
    if (emailOwner && emailOwner !== id) {
      throw safeError("an existing Auth email is bound to a different deterministic user id");
    }

    const existing = await getUser(id);
    if (existing && normalizeEmail(existing.email) !== email) {
      throw safeError("an existing deterministic Auth user id is bound to a different email");
    }

    const payload = {
      email,
      password: demoPassword,
      email_confirm: true,
      app_metadata: { fixture: "local-ci", demo_role: demoRole },
      user_metadata: { fixture: "local-ci", demo_role: demoRole },
    };
    if (existing) {
      const updated = await request(`/admin/users/${id}`, { method: "PUT", body: payload });
      assertExactUser(updated, id, email);
    } else {
      const created = await request("/admin/users", { method: "POST", body: { id, ...payload } });
      assertExactUser(created, id, email);
    }
  }

  writeSeedMaterial(keyMatch[1], apiKey, apiSecret, outputDir);
  process.stderr.write(`local Auth users are current: ${USERS.length}\n`);
}

async function waitUntilHealthy() {
  for (let attempt = 0; attempt < 60; attempt += 1) {
    try {
      const response = await fetch(new URL("/health", authURL), {
        signal: AbortSignal.timeout(2_000),
        redirect: "error",
      });
      if (response.ok) return;
    } catch (_) {
      // Bounded readiness retry. Never include a response or credential in logs.
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  throw safeError("private Auth service did not become healthy");
}

async function listUsers() {
  const byEmail = new Map();
  for (let page = 1; page <= 100; page += 1) {
    const response = await request(`/admin/users?page=${page}&per_page=1000`, { method: "GET" });
    const users = Array.isArray(response) ? response : response && response.users;
    if (!Array.isArray(users)) throw safeError("Auth Admin list returned an invalid envelope");
    for (const user of users) {
      if (!user || typeof user.id !== "string" || typeof user.email !== "string") {
        throw safeError("Auth Admin list returned an invalid user");
      }
      const email = normalizeEmail(user.email);
      if (!email) throw safeError("Auth Admin list returned an invalid email");
      const previous = byEmail.get(email);
      if (previous && previous !== user.id) throw safeError("Auth contains duplicate normalized emails");
      byEmail.set(email, user.id);
    }
    if (users.length < 1000) return byEmail;
  }
  throw safeError("Auth Admin pagination exceeded the local safety bound");
}

async function getUser(id) {
  const response = await request(`/admin/users/${id}`, { method: "GET", allowNotFound: true });
  return response === null ? null : response;
}

async function request(relative, options) {
  const response = await fetch(new URL(relative, authURL), {
    method: options.method,
    redirect: "error",
    signal: AbortSignal.timeout(10_000),
    headers: {
      Authorization: `Bearer ${serviceRoleKey}`,
      apikey: serviceRoleKey,
      Accept: "application/json",
      ...(options.body ? { "Content-Type": "application/json" } : {}),
    },
    body: options.body ? JSON.stringify(options.body) : undefined,
  });
  if (options.allowNotFound && response.status === 404) return null;
  if (!response.ok) throw safeError(`Auth Admin request failed with HTTP ${response.status}`);
  const text = await readBounded(response, 1_048_576);
  try {
    return JSON.parse(text);
  } catch (_) {
    throw safeError("Auth Admin returned invalid JSON");
  }
}

async function readBounded(response, maximum) {
  const buffer = Buffer.from(await response.arrayBuffer());
  if (buffer.length < 2 || buffer.length > maximum) throw safeError("Auth Admin response size is invalid");
  return buffer.toString("utf8");
}

function assertExactUser(value, id, email) {
  const user = value && value.user ? value.user : value;
  if (!user || user.id !== id || normalizeEmail(user.email) !== email) {
    throw safeError("Auth Admin response did not preserve deterministic identity");
  }
}

function readCredentialFile(filename) {
  const stat = fs.statSync(filename, { bigint: false });
  if (!stat.isFile() || (stat.mode & 0o777) !== 0o600) {
    fail("local demo credential file must be a regular 0600 file");
  }
  const content = fs.readFileSync(filename, { encoding: "utf8", flag: "r" });
  if (Buffer.byteLength(content) > 4096) fail("local demo credential file is oversized");
  const values = new Map();
  for (const line of content.split("\n")) {
    if (!line) continue;
    const match = /^([A-Z][A-Z0-9_]*)=([^\r\n]*)$/.exec(line);
    if (!match || values.has(match[1])) fail("local demo credential file is malformed");
    values.set(match[1], match[2]);
  }
  if (values.size !== 3) fail("local demo credential file has an unexpected key set");
  return values;
}

function requireCredential(values, name, minimum, maximum) {
  const value = values.get(name);
  if (typeof value !== "string" || value.length < minimum || value.length > maximum) {
    fail(`${name} is missing or malformed`);
  }
  return value;
}

function writeSeedMaterial(visiblePrefix, plaintext, secret, directory) {
  const pepper = crypto.createHash("sha256")
    .update("sms/auth/api-key/v1\0", "utf8").update(secret, "utf8").digest();
  const digest = crypto.createHmac("sha256", pepper)
    .update("sms-platform/api-key/v1\0", "utf8").update(plaintext, "utf8").digest("hex");
  pepper.fill(0);

  const stat = fs.statSync(directory, { bigint: false });
  if (!stat.isDirectory() || (stat.mode & 0o077) !== 0) {
    fail("local seed-material directory must not be accessible to group or other users");
  }
  const temporary = path.join(directory, `.seed-material.env.tmp.${process.pid}`);
  const destination = path.join(directory, "seed-material.env");
  fs.writeFileSync(temporary,
    `LOCAL_DEMO_API_KEY_VISIBLE_PREFIX=${visiblePrefix}\nLOCAL_DEMO_API_KEY_DIGEST_HEX=${digest}\n`,
    { encoding: "utf8", mode: 0o600, flag: "wx" });
  fs.renameSync(temporary, destination);
  fs.chmodSync(destination, 0o600);
}

function normalizeEmail(value) {
  return typeof value === "string" ? value.trim().toLowerCase() : "";
}

function requiredEnv(name) {
  const value = process.env[name];
  if (typeof value !== "string" || value.length === 0 || value.length > 8192) {
    fail(`${name} is required`);
  }
  return value;
}

function safeError(message) {
  const error = new Error("redacted");
  error.safeMessage = message;
  return error;
}

function fail(message) {
  process.stderr.write(`error: ${message}\n`);
  process.exit(1);
}
