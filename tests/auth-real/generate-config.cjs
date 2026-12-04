"use strict";
// Disposable, network-none integration environment. Never a bootstrap tool.
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const dir = process.argv[2];
if (dir !== "/run/auth-real" || fs.readdirSync(dir).length !== 0) throw new Error("empty test directory required");
const random = () => crypto.randomBytes(32).toString("hex");
const authPassword = random(), adminPassword = random(), controlPassword = random();
const jwtSecret = random();
const { privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
const jwk = { ...privateKey.export({ format: "jwk" }), alg: "ES256", kid: crypto.randomUUID(), use: "sig", key_ops: ["sign", "verify"] };
const encode = (v) => Buffer.from(JSON.stringify(v)).toString("base64url");
const now = Math.floor(Date.now() / 1000);
const unsigned = `${encode({ alg: "ES256", typ: "JWT", kid: jwk.kid })}.${encode({ role: "service_role", iss: "supabase", iat: now, exp: now + 1800 })}`;
const adminToken = `${unsigned}.${crypto.sign("SHA256", Buffer.from(unsigned), { key: privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url")}`;
const write = (file, value) => fs.writeFileSync(path.join(dir, file), value, { mode: 0o600, flag: "wx" });
write("setup.sql", `ALTER ROLE supabase_auth_admin PASSWORD '${authPassword}';
ALTER ROLE supabase_admin PASSWORD '${adminPassword}';
CREATE ROLE auth_real_control LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '${controlPassword}';
GRANT svc_control_api TO auth_real_control;
`);
write("auth.env", Object.entries({
  GOTRUE_API_HOST: "127.0.0.1", GOTRUE_API_PORT: "9999", API_EXTERNAL_URL: "http://127.0.0.1:9999",
  GOTRUE_SITE_URL: "https://localhost", GOTRUE_DB_DRIVER: "postgres",
  GOTRUE_DB_DATABASE_URL: `postgres://supabase_auth_admin:${authPassword}@127.0.0.1:5432/postgres?sslmode=disable`,
  GOTRUE_JWT_SECRET: jwtSecret, GOTRUE_JWT_KEYS: JSON.stringify([jwk]), GOTRUE_JWT_EXP: "900",
  GOTRUE_JWT_AUD: "authenticated", GOTRUE_JWT_DEFAULT_GROUP_NAME: "authenticated",
  GOTRUE_JWT_ADMIN_ROLES: "service_role", GOTRUE_JWT_ISSUER: "http://127.0.0.1:9999",
  GOTRUE_DISABLE_SIGNUP: "true", GOTRUE_EXTERNAL_EMAIL_ENABLED: "true",
  GOTRUE_EXTERNAL_ANONYMOUS_USERS_ENABLED: "false", GOTRUE_MAILER_AUTOCONFIRM: "true",
  GOTRUE_EXTERNAL_PHONE_ENABLED: "false", GOTRUE_MFA_TOTP_ENROLL_ENABLED: "true",
  GOTRUE_MFA_TOTP_VERIFY_ENABLED: "true", GOTRUE_PASSWORD_MIN_LENGTH: "12", GOTRUE_LOG_LEVEL: "error",
}).map(([k,v]) => `${k}=${v}`).join("\n") + "\n");
write("config.json", JSON.stringify({ auth_url: "http://127.0.0.1:9999", admin_token: adminToken,
  admin_dsn: `postgres://supabase_admin:${adminPassword}@127.0.0.1:5432/postgres?sslmode=disable`,
  control_dsn: `postgres://auth_real_control:${controlPassword}@127.0.0.1:5432/postgres?sslmode=disable`,
}));
