#!/usr/bin/env node

"use strict";

const crypto = require("crypto");
const fs = require("fs");

function fail(message) {
  process.stderr.write(`auth key validation failed: ${message}\n`);
  process.exit(1);
}

const envPath = process.argv[2];
if (!envPath) fail("environment path is required");

const values = new Map();
for (const rawLine of fs.readFileSync(envPath, "utf8").split(/\r?\n/)) {
  if (!rawLine || rawLine.startsWith("#")) continue;
  const separator = rawLine.indexOf("=");
  if (separator < 1) continue;
  const key = rawLine.slice(0, separator);
  if (values.has(key)) fail(`duplicate environment key: ${key}`);
  values.set(key, rawLine.slice(separator + 1));
}

const required = [
  "JWT_SECRET",
  "SUPABASE_PUBLISHABLE_KEY",
  "SUPABASE_SECRET_KEY",
  "ANON_KEY_ASYMMETRIC",
  "SERVICE_ROLE_KEY_ASYMMETRIC",
  "JWT_KEYS",
  "JWT_JWKS",
];
for (const key of required) {
  if (!values.get(key)) fail(`${key} is missing or empty`);
}

if (!/^sb_publishable_[A-Za-z0-9_-]{22}_[A-Za-z0-9_-]{8}$/.test(values.get("SUPABASE_PUBLISHABLE_KEY"))) {
  fail("publishable key shape is invalid");
}
if (!/^sb_secret_[A-Za-z0-9_-]{22}_[A-Za-z0-9_-]{8}$/.test(values.get("SUPABASE_SECRET_KEY"))) {
  fail("secret key shape is invalid");
}

let privateKeys;
let publicJwks;
try {
  privateKeys = JSON.parse(values.get("JWT_KEYS"));
  publicJwks = JSON.parse(values.get("JWT_JWKS"));
} catch {
  fail("JWT_KEYS or JWT_JWKS is not valid JSON");
}
if (!Array.isArray(privateKeys) || !publicJwks || !Array.isArray(publicJwks.keys)) {
  fail("JWKS container shape is invalid");
}

const privateEc = privateKeys.find((key) => key.kty === "EC" && key.alg === "ES256");
const publicEc = publicJwks.keys.find((key) => key.kty === "EC" && key.alg === "ES256");
const privateOct = privateKeys.find((key) => key.kty === "oct" && key.alg === "HS256");
const publicOct = publicJwks.keys.find((key) => key.kty === "oct" && key.alg === "HS256");
if (!privateEc || !publicEc || !privateOct || !publicOct) fail("required EC and legacy oct keys are absent");
if (privateEc.crv !== "P-256" || publicEc.crv !== "P-256" || !privateEc.d || publicEc.d) {
  fail("EC private/public key material is incorrectly scoped");
}
if (!privateEc.kid || privateEc.kid !== publicEc.kid || privateEc.x !== publicEc.x || privateEc.y !== publicEc.y) {
  fail("EC private/public key pair does not match");
}
const expectedOct = Buffer.from(values.get("JWT_SECRET")).toString("base64url");
if (privateOct.k !== expectedOct || publicOct.k !== expectedOct) fail("legacy oct key does not match JWT_SECRET");

const publicKey = crypto.createPublicKey({ key: publicEc, format: "jwk" });
function validateToken(name, expectedRole) {
  const token = values.get(name);
  const parts = token.split(".");
  if (parts.length !== 3) fail(`${name} is not a JWT`);
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(parts[0], "base64url"));
    payload = JSON.parse(Buffer.from(parts[1], "base64url"));
  } catch {
    fail(`${name} header or payload is invalid`);
  }
  if (header.alg !== "ES256" || header.kid !== publicEc.kid || payload.role !== expectedRole || payload.iss !== "supabase") {
    fail(`${name} claims or header are invalid`);
  }
  const valid = crypto.verify(
    "SHA256",
    Buffer.from(`${parts[0]}.${parts[1]}`),
    { key: publicKey, dsaEncoding: "ieee-p1363" },
    Buffer.from(parts[2], "base64url"),
  );
  if (!valid) fail(`${name} signature is invalid`);
}

validateToken("ANON_KEY_ASYMMETRIC", "anon");
validateToken("SERVICE_ROLE_KEY_ASYMMETRIC", "service_role");
process.stdout.write("local ES256 auth key material is structurally and cryptographically valid\n");
