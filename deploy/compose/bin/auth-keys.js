#!/usr/bin/env node

"use strict";

const crypto = require("crypto");
const fs = require("fs");

function fail(message) {
  process.stderr.write(`auth key generation failed: ${message}\n`);
  process.exit(1);
}

const jwtSecret = fs.readFileSync(0, "utf8");
if (!jwtSecret || jwtSecret.length < 32) {
  fail("JWT_SECRET must be at least 32 characters");
}

const { privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
const privateJwk = privateKey.export({ format: "jwk" });
const kid = crypto.randomUUID();
const octKey = {
  kty: "oct",
  k: Buffer.from(jwtSecret).toString("base64url"),
  alg: "HS256",
};

const signingKey = {
  kty: "EC",
  kid,
  use: "sig",
  key_ops: ["sign", "verify"],
  alg: "ES256",
  ext: true,
  crv: privateJwk.crv,
  x: privateJwk.x,
  y: privateJwk.y,
  d: privateJwk.d,
};
const verifyingKey = {
  kty: "EC",
  kid,
  use: "sig",
  key_ops: ["verify"],
  alg: "ES256",
  ext: true,
  crv: privateJwk.crv,
  x: privateJwk.x,
  y: privateJwk.y,
};

function sign(role) {
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ alg: "ES256", typ: "JWT", kid })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ role, iss: "supabase", iat: now, exp: now + 5 * 365 * 24 * 3600 })).toString("base64url");
  const unsigned = `${header}.${payload}`;
  const signature = crypto.sign("SHA256", Buffer.from(unsigned), {
    key: privateKey,
    dsaEncoding: "ieee-p1363",
  }).toString("base64url");
  return `${unsigned}.${signature}`;
}

function opaque(prefix) {
  const intermediate = prefix + crypto.randomBytes(17).toString("base64url").slice(0, 22);
  const checksum = crypto.createHash("sha256")
    .update(`supabase-self-hosted|${intermediate}`)
    .digest("base64url")
    .slice(0, 8);
  return `${intermediate}_${checksum}`;
}

const output = {
  SUPABASE_PUBLISHABLE_KEY: opaque("sb_publishable_"),
  SUPABASE_SECRET_KEY: opaque("sb_secret_"),
  ANON_KEY_ASYMMETRIC: sign("anon"),
  SERVICE_ROLE_KEY_ASYMMETRIC: sign("service_role"),
  JWT_KEYS: JSON.stringify([signingKey, octKey]),
  JWT_JWKS: JSON.stringify({ keys: [verifyingKey, octKey] }),
};

for (const [key, value] of Object.entries(output)) {
  process.stdout.write(`${key}=${value}\n`);
}
