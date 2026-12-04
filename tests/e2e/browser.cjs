"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const puppeteer = require("/usr/src/app/node_modules/puppeteer");

const origin = "http://127.0.0.1:4173";
const distRoot = path.resolve(__dirname, "../../apps/web/dist");
const tenantID = "40000000-0000-4000-8000-00000000000a";
const messageID = "60000000-0000-4000-8000-00000000000a";
const email = "owner@active.local.test";
const password = crypto.randomBytes(24).toString("base64url");
const publishableKey = "local-publishable-e2e-browser-only";
const factorID = "91000000-0000-4000-8000-000000000001";
const challengeID = "92000000-0000-4000-8000-000000000001";
const mfaCode = "123456";
const platformSubjectID = "50000000-0000-4000-8000-00000000000f";
const platformMembershipID = "51000000-0000-4000-8000-00000000000f";
const platformQueueItemID = "52000000-0000-4000-8000-00000000000f";
const desktopViewport = Object.freeze({ width: 1440, height: 900 });
const mobileViewport = Object.freeze({ width: 390, height: 844 });

// These are distinct HttpOnly BFF sessions, not client-supplied role switches.
// Each fixture has only the permission needed by its representative allowed route.
const roleMatrix = Object.freeze([
  {
    id: "owner", scope: "tenant", role: "owner", cookie: "e2e-role-owner",
    permissions: ["messages.read"], bootstrapPath: "/dashboard",
    allowedPath: "/messages", allowedHeading: "Messages", allowedState: "12 TRY",
    allowedEndpoint: "/v1/messages",
    deniedPath: "/ops/queues", deniedHeading: "Queues",
    deniedEndpoint: "/v1/admin/ops/queues", deniedNavigationVisible: false,
  },
  {
    id: "admin", scope: "tenant", role: "admin", cookie: "e2e-role-admin",
    permissions: ["tenant.read"], bootstrapPath: "/dashboard",
    allowedPath: "/developers/docs", allowedHeading: "API documentation",
    allowedState: "Machine-readable contracts", allowedEndpoint: undefined,
    deniedPath: "/ops/queues", deniedHeading: "Queues",
    deniedEndpoint: "/v1/admin/ops/queues", deniedNavigationVisible: false,
  },
  {
    id: "finance", scope: "tenant", role: "finance", cookie: "e2e-role-finance",
    permissions: ["messages.read"], bootstrapPath: "/dashboard",
    allowedPath: "/messages", allowedHeading: "Messages", allowedState: "12 TRY",
    allowedEndpoint: "/v1/messages",
    deniedPath: "/campaigns", deniedHeading: "Campaigns",
    deniedEndpoint: "/v1/campaigns", deniedNavigationVisible: false,
  },
  {
    id: "compliance", scope: "tenant", role: "compliance", cookie: "e2e-role-compliance",
    permissions: ["messages.read"], bootstrapPath: "/dashboard",
    allowedPath: "/messages", allowedHeading: "Messages", allowedState: "12 TRY",
    allowedEndpoint: "/v1/messages",
    deniedPath: "/wallet", deniedHeading: "Wallet",
    deniedEndpoint: "/v1/wallet", deniedNavigationVisible: false,
  },
  {
    id: "operator", scope: "platform", role: "platform_operator", cookie: "e2e-role-operator",
    permissions: ["platform.queues.read"], bootstrapPath: "/ops/overview",
    allowedPath: "/ops/queues", allowedHeading: "Queues",
    allowedState: "Transactional outbox", allowedEndpoint: "/v1/admin/ops/queues",
    deniedPath: "/ops/pricing", deniedHeading: "Pricing",
    deniedEndpoint: "/v1/admin/pricing", deniedNavigationVisible: false,
  },
  {
    id: "analyst", scope: "tenant", role: "reporter", cookie: "e2e-role-analyst",
    permissions: ["messages.read"], bootstrapPath: "/dashboard",
    allowedPath: "/messages", allowedHeading: "Messages", allowedState: "12 TRY",
    allowedEndpoint: "/v1/messages",
    deniedPath: "/wallet", deniedHeading: "Wallet",
    deniedEndpoint: "/v1/wallet", deniedNavigationVisible: false,
  },
  {
    id: "developer", scope: "tenant", role: "developer", cookie: "e2e-role-developer",
    permissions: ["tenant.read"], bootstrapPath: "/dashboard",
    allowedPath: "/developers/docs", allowedHeading: "API documentation",
    allowedState: "Machine-readable contracts", allowedEndpoint: undefined,
    deniedPath: "/messages", deniedHeading: "Messages",
    deniedEndpoint: "/v1/messages", deniedNavigationVisible: false,
  },
]);
const roleFixtureByCookie = new Map(roleMatrix.map((fixture) => [fixture.cookie, fixture]));
function fixtureAccessToken(aal) {
  return [
    Buffer.from(JSON.stringify({ alg: "ES256", kid: "e2e-fixture", typ: "JWT" })).toString("base64url"),
    Buffer.from(JSON.stringify({
      aal,
      role: "authenticated",
      sub: "50000000-0000-4000-8000-00000000000a",
    })).toString("base64url"),
    "e2e_signature_material_that_is_not_a_real_secret_000000000000",
  ].join(".");
}
const aal1AccessToken = fixtureAccessToken("aal1");
const aal2AccessToken = fixtureAccessToken("aal2");
const counters = {
  challenge: 0, exchange: 0, logout: 0, me: 0, memberships: 0,
  messageDetail: 0, messageEvents: 0, messages: 0, refresh: 0,
  signIn: 0, verify: 0,
};
const roleCounters = Object.fromEntries(roleMatrix.map((fixture) => [fixture.id, {
  refresh: 0, memberships: 0, me: 0, platformSession: 0,
}]));
const requestAudit = [];
const browserErrors = [];
const expectedScopeDenialResponses = [];
const expectedScopeDenialConsoles = [];
const successfulLogoutRequests = new WeakSet();
const expectedLogoutResponseSteps = [];
const expectedLogoutAbortSteps = [];
let sessionVersion = 0;
let csrfToken = "";
let currentStep = "startup";

function nextCSRF() {
  return crypto.createHash("sha256").update(`e2e-csrf-${sessionVersion}`).digest("base64url");
}

function expiresAt() {
  return new Date(Date.now() + 60 * 60 * 1000).toISOString();
}

function json(response, status, value, headers = {}) {
  const body = JSON.stringify(value);
  response.writeHead(status, {
    "Cache-Control": "no-store",
    "Content-Length": Buffer.byteLength(body),
    "Content-Type": "application/json; charset=utf-8",
    ...headers,
  });
  response.end(body);
}

function noContent(response, headers = {}) {
  response.writeHead(204, { "Cache-Control": "no-store", ...headers });
  response.end();
}

async function readJSON(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > 16 * 1024) throw new Error("request_too_large");
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

function bffCookie(request) {
  const entry = (request.headers.cookie || "")
    .split(/;\s*/)
    .find((value) => value.startsWith("sms_bff="));
  return entry === undefined ? "" : entry.slice("sms_bff=".length);
}

function roleFixtureFor(request) {
  return roleFixtureByCookie.get(bffCookie(request));
}

function hasJourneyCookie(request) {
  return bffCookie(request) === `e2e-session-${sessionVersion}`;
}

function setSessionCookie() {
  return `sms_bff=e2e-session-${sessionVersion}; Path=/; HttpOnly; SameSite=Strict`;
}

function staticHeaders(type) {
  return {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    "Content-Type": type,
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
  };
}

function contentType(file) {
  switch (path.extname(file)) {
    case ".css": return "text/css; charset=utf-8";
    case ".html": return "text/html; charset=utf-8";
    case ".js": return "text/javascript; charset=utf-8";
    case ".json": return "application/json; charset=utf-8";
    case ".svg": return "image/svg+xml";
    default: return "application/octet-stream";
  }
}

async function handler(request, response) {
  const url = new URL(request.url || "/", origin);
  const roleFixture = roleFixtureFor(request);
  requestAudit.push({
    fixture: roleFixture?.id ?? (hasJourneyCookie(request) ? "owner-journey" : "none"),
    hasAuthorization: request.headers.authorization !== undefined,
    method: request.method,
    pathname: url.pathname,
    query: url.search,
  });
  try {
    if (request.method === "GET" && url.pathname === "/runtime-config.json") {
      return json(response, 200, {
        environment: "local", apiBaseUrl: origin, supabaseUrl: origin,
        supabasePublishableKey: publishableKey,
      });
    }
    if (request.method === "GET" && url.pathname === "/favicon.ico") {
      return noContent(response);
    }
    if (request.method === "POST" && url.pathname === "/auth/v1/token" && url.search === "?grant_type=password") {
      counters.signIn += 1;
      const input = await readJSON(request);
      if (request.headers.apikey !== publishableKey || request.headers.authorization !== undefined ||
          input.email !== email || input.password !== password) {
        return json(response, 400, { error: "invalid_credentials" });
      }
      return json(response, 200, {
        access_token: aal1AccessToken,
        token_type: "bearer",
        expires_in: 300,
        user: {
          factors: [{ id: factorID, factor_type: "totp", status: "verified" }],
        },
      });
    }
    if (request.method === "GET" && url.pathname === "/v1/auth/setup") {
      if (request.headers.cookie !== undefined || url.search !== "") return json(response, 400, { error: "invalid_request" });
      if (![ `Bearer ${aal1AccessToken}`, `Bearer ${aal2AccessToken}` ].includes(request.headers.authorization)) {
        return json(response, 401, { error: "unauthorized" });
      }
      return json(response, 200, { password_change_required: false,
        mfa_required: request.headers.authorization !== `Bearer ${aal2AccessToken}` });
    }
    if (request.method === "POST" && url.pathname === `/auth/v1/factors/${factorID}/challenge`) {
      counters.challenge += 1;
      const input = await readJSON(request);
      if (request.headers.apikey !== publishableKey ||
          request.headers.authorization !== `Bearer ${aal1AccessToken}` ||
          Object.keys(input).length !== 0) {
        return json(response, 401, { error: "unauthorized" });
      }
      return json(response, 200, { id: challengeID });
    }
    if (request.method === "POST" && url.pathname === `/auth/v1/factors/${factorID}/verify`) {
      counters.verify += 1;
      const input = await readJSON(request);
      if (request.headers.apikey !== publishableKey ||
          request.headers.authorization !== `Bearer ${aal1AccessToken}` ||
          input.challenge_id !== challengeID || input.code !== mfaCode) {
        return json(response, 401, { error: "unauthorized" });
      }
      return json(response, 200, {
        access_token: aal2AccessToken,
        token_type: "bearer",
        expires_in: 300,
      });
    }
    if (request.method === "POST" && url.pathname === "/v1/auth/session/exchange") {
      counters.exchange += 1;
      if (request.headers.authorization !== `Bearer ${aal2AccessToken}`) {
        return json(response, 401, { error: "unauthorized" });
      }
      sessionVersion += 1;
      csrfToken = nextCSRF();
      return json(response, 201, { csrf_token: csrfToken, expires_at: expiresAt() }, { "Set-Cookie": setSessionCookie() });
    }
    if (request.method === "POST" && url.pathname === "/v1/auth/session/refresh") {
      if (roleFixture !== undefined) {
        roleCounters[roleFixture.id].refresh += 1;
        if (request.headers.origin !== origin) {
          return json(response, 401, { error: "unauthorized" });
        }
        const fixtureCSRF = crypto.createHash("sha256")
          .update(`e2e-role-csrf-${roleFixture.id}`)
          .digest("base64url");
        return json(
          response,
          200,
          { csrf_token: fixtureCSRF, expires_at: expiresAt() },
          { "Set-Cookie": `sms_bff=${roleFixture.cookie}; Path=/; HttpOnly; SameSite=Strict` },
        );
      }
      counters.refresh += 1;
      if (request.headers.origin !== origin || !hasJourneyCookie(request)) {
        return json(response, 401, { error: "unauthorized" });
      }
      sessionVersion += 1;
      csrfToken = nextCSRF();
      return json(response, 200, { csrf_token: csrfToken, expires_at: expiresAt() }, { "Set-Cookie": setSessionCookie() });
    }
    if (request.method === "POST" && url.pathname === "/v1/auth/session/logout") {
      counters.logout += 1;
      if (request.headers.origin !== origin || !hasJourneyCookie(request) || request.headers["x-csrf-token"] !== csrfToken) {
        return json(response, 401, { error: "unauthorized" });
      }
      return noContent(response, { "Set-Cookie": "sms_bff=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0" });
    }
    if (request.method === "GET" && url.pathname === "/v1/memberships") {
      counters.memberships += 1;
      if (roleFixture !== undefined) {
        roleCounters[roleFixture.id].memberships += 1;
        if (roleFixture.scope !== "tenant") return json(response, 403, { error: "permission_denied" });
        return json(response, 200, { memberships: [{
          tenant_id: tenantID,
          permissions: roleFixture.permissions,
        }] });
      }
      if (!hasJourneyCookie(request)) return json(response, 401, { error: "unauthorized" });
      return json(response, 200, { memberships: [{
        tenant_id: tenantID,
        permissions: ["messages.preview", "messages.send", "messages.read", "contacts.read"],
      }] });
    }
    if (request.method === "GET" && url.pathname === "/v1/me") {
      counters.me += 1;
      if (roleFixture !== undefined) {
        roleCounters[roleFixture.id].me += 1;
        if (roleFixture.scope !== "tenant" || request.headers["x-tenant-id"] !== tenantID) {
          return json(response, 403, { error: "permission_denied" });
        }
        return json(response, 200, {
          tenant_id: tenantID, credential: "bff_session",
          membership: { permissions: roleFixture.permissions, roles: [roleFixture.role] },
        });
      }
      if (!hasJourneyCookie(request) || request.headers["x-tenant-id"] !== tenantID) {
        return json(response, 401, { error: "unauthorized" });
      }
      return json(response, 200, {
        tenant_id: tenantID, credential: "bff_session",
        membership: {
          permissions: ["messages.preview", "messages.send", "messages.read", "contacts.read"], roles: ["owner"],
        },
      });
    }
    if (request.method === "GET" && url.pathname === "/v1/admin/ops/session") {
      if (roleFixture === undefined) return json(response, 403, { error: "platform_permission_missing" });
      roleCounters[roleFixture.id].platformSession += 1;
      if (roleFixture.scope !== "platform") {
        return json(response, 403, { error: "platform_permission_missing" });
      }
      return json(response, 200, {
        subject_id: platformSubjectID,
        credential: "bff_session",
        permissions: roleFixture.permissions,
        roles: [{
          membership_id: platformMembershipID,
          role_code: roleFixture.role,
          permissions: roleFixture.permissions,
        }],
      });
    }
    if (request.method === "GET" && url.pathname === "/v1/messages") {
      counters.messages += 1;
      const roleCanReadMessages = roleFixture !== undefined &&
        roleFixture.scope === "tenant" && roleFixture.permissions.includes("messages.read");
      if ((!hasJourneyCookie(request) && !roleCanReadMessages) ||
          request.headers["x-tenant-id"] !== tenantID || url.searchParams.get("limit") !== "50") {
        return json(response, 401, { error: "unauthorized" });
      }
      return json(response, 200, { items: [{
        id: messageID, message_class: "transactional", state: "DELIVERED",
        state_version: 2, segments: 1, quote: { amount_minor: "12", currency: "TRY" },
        accepted_at: "2026-08-24T20:00:00Z", updated_at: "2026-08-24T20:01:00Z",
      }] });
    }
    if (request.method === "GET" && url.pathname === "/v1/admin/ops/queues") {
      if (roleFixture?.scope !== "platform" ||
          !roleFixture.permissions.includes("platform.queues.read") ||
          url.searchParams.get("limit") !== "50") {
        return json(response, 403, { error: "permission_denied" });
      }
      return json(response, 200, {
        resource: "queues",
        items: [{
          id: platformQueueItemID,
          title: "Transactional outbox",
          status: "healthy",
          summary: "Queue projection is available without payload data.",
          occurred_at: "2026-08-24T20:02:00Z",
          facts: { depth: 0, oldest_age_seconds: 0 },
        }],
      });
    }
    if (request.method === "GET" && url.pathname === `/v1/messages/${messageID}`) {
      counters.messageDetail += 1;
      if (!hasJourneyCookie(request) || request.headers["x-tenant-id"] !== tenantID) {
        return json(response, 401, { error: "unauthorized" });
      }
      return json(response, 200, {
        id: messageID, message_class: "transactional", state: "DELIVERED",
        state_version: 2, segments: 1,
        accepted_at: "2026-08-24T20:00:00Z", updated_at: "2026-08-24T20:01:00Z",
      });
    }
    if (request.method === "GET" && url.pathname === `/v1/messages/${messageID}/events`) {
      counters.messageEvents += 1;
      if (!hasJourneyCookie(request) || request.headers["x-tenant-id"] !== tenantID || url.searchParams.get("limit") !== "200") {
        return json(response, 401, { error: "unauthorized" });
      }
      return json(response, 200, { items: [{
        id: "70000000-0000-4000-8000-00000000000a", message_id: messageID,
        from_state: "ACCEPTED", to_state: "DELIVERED", state_version: 2,
        occurred_at: "2026-08-24T20:01:00Z",
      }] });
    }
    if (url.pathname.startsWith("/v1/") || url.pathname.startsWith("/auth/v1/")) {
      return json(response, 404, { error: "not_found" });
    }

    let relative = decodeURIComponent(url.pathname).replace(/^\/+/, "");
    if (relative === "" || !path.extname(relative)) relative = "index.html";
    const file = path.resolve(distRoot, relative);
    if (!file.startsWith(distRoot + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
      response.writeHead(404, staticHeaders("text/plain; charset=utf-8"));
      return response.end("not found");
    }
    const body = fs.readFileSync(file);
    response.writeHead(200, { ...staticHeaders(contentType(file)), "Content-Length": body.length });
    response.end(body);
  } catch {
    json(response, 400, { error: "invalid_request" });
  }
}

function attachBrowserDiagnostics(page) {
  page.on("pageerror", (error) => browserErrors.push(`pageerror:${error.message}`));
  page.on("requestfailed", (request) => {
    const url = new URL(request.url());
    const failure = request.failure()?.errorText ?? "unknown";
    const responseCount = expectedLogoutResponseSteps.filter((step) => step === currentStep).length;
    const abortCount = expectedLogoutAbortSteps.filter((step) => step === currentStep).length;
    if (currentStep === "logout" && request.method() === "POST" &&
        url.pathname === "/v1/auth/session/logout" && failure === "net::ERR_ABORTED" &&
        successfulLogoutRequests.has(request) && responseCount === abortCount + 1) {
      expectedLogoutAbortSteps.push(currentStep);
      return;
    }
    browserErrors.push(
      `requestfailed:${currentStep}:${request.method()} ${url.pathname}:${failure}`,
    );
  });
  page.on("response", (response) => {
    const url = new URL(response.url());
    const request = response.request();
    if (currentStep === "logout" && response.status() === 204 &&
        request.method() === "POST" && url.pathname === "/v1/auth/session/logout") {
      successfulLogoutRequests.add(request);
      expectedLogoutResponseSteps.push(currentStep);
    }
    const stepAllowed = currentStep === "aal2_exchange" || currentStep === "role_owner_denied_deep_link" ||
      currentStep === "role_admin_denied_deep_link";
    if (stepAllowed && request.method() === "GET" && response.status() === 403 &&
        url.pathname === "/v1/admin/ops/session") {
      expectedScopeDenialResponses.push(currentStep);
    }
  });
  page.on("console", (message) => {
    if (message.type() !== "error") return;
    const responseCount = expectedScopeDenialResponses
      .filter((step) => step === currentStep).length;
    const consoleCount = expectedScopeDenialConsoles
      .filter((step) => step === currentStep).length;
    if ((currentStep === "aal2_exchange" || currentStep === "role_owner_denied_deep_link" ||
         currentStep === "role_admin_denied_deep_link") &&
        responseCount === consoleCount + 1 &&
        message.text() === "Failed to load resource: the server responded with a status of 403 (Forbidden)") {
      expectedScopeDenialConsoles.push(currentStep);
      return;
    }
    browserErrors.push(`console:${message.text()}`);
  });
}

async function assertFocused(page, selector, label) {
  const state = await page.evaluate((candidate) => {
    const element = document.querySelector(candidate);
    if (!(element instanceof HTMLElement)) return undefined;
    const style = getComputedStyle(element);
    const bounds = element.getBoundingClientRect();
    return {
      active: document.activeElement === element,
      focusVisible: element.matches(":focus-visible"),
      outlineStyle: style.outlineStyle,
      outlineWidth: Number.parseFloat(style.outlineWidth),
      visible: bounds.width > 0 && bounds.height > 0 &&
        style.display !== "none" && style.visibility !== "hidden",
    };
  }, selector);
  assert.ok(state !== undefined, `${label}: focus target is missing`);
  assert.equal(state.active, true, `${label}: unexpected tab order`);
  assert.equal(state.focusVisible, true, `${label}: keyboard focus is not visible`);
  assert.equal(state.visible, true, `${label}: focused element is not visible`);
  assert.notEqual(state.outlineStyle, "none", `${label}: focus outline is disabled`);
  assert.ok(state.outlineWidth >= 2, `${label}: focus outline is too narrow`);
}

async function assertSemanticBasics(page, heading, authenticated) {
  const snapshot = await page.evaluate(() => {
    const visible = (element) => {
      const style = getComputedStyle(element);
      const bounds = element.getBoundingClientRect();
      return style.display !== "none" && style.visibility !== "hidden" &&
        bounds.width > 0 && bounds.height > 0;
    };
    const accessibleName = (element) => {
      const labelledBy = element.getAttribute("aria-labelledby");
      if (labelledBy !== null) {
        return labelledBy.split(/\s+/)
          .map((id) => document.getElementById(id)?.textContent ?? "")
          .join(" ").trim();
      }
      return (element.getAttribute("aria-label") ?? element.textContent ?? "").trim();
    };
    const controls = [...document.querySelectorAll("input, select, textarea")]
      .filter((element) => element.getAttribute("type") !== "hidden" && visible(element));
    const unlabeledControls = controls.filter((element) => {
      const labelledBy = element.getAttribute("aria-labelledby");
      return !("labels" in element && element.labels?.length > 0) &&
        (element.getAttribute("aria-label") ?? "").trim() === "" &&
        (labelledBy === null || labelledBy.trim() === "");
    }).map((element) => element.id || element.getAttribute("name") || element.tagName);
    const unnamedActions = [...document.querySelectorAll("button, a[href]")]
      .filter((element) => visible(element) && accessibleName(element) === "")
      .map((element) => element.outerHTML.slice(0, 160));
    const seenIds = new Set();
    const duplicateIds = [...document.querySelectorAll("[id]")]
      .map((element) => element.id)
      .filter((id) => {
        if (seenIds.has(id)) return true;
        seenIds.add(id);
        return false;
      });
    return {
      duplicateIds,
      headerCount: document.querySelectorAll("header").length,
      h1Texts: [...document.querySelectorAll("h1")].map((element) => element.textContent?.trim() ?? ""),
      mainCount: document.querySelectorAll("main").length,
      navCount: document.querySelectorAll("nav").length,
      unlabeledControls,
      unnamedActions,
    };
  });
  assert.equal(snapshot.mainCount, 1, `${heading}: expected exactly one main landmark`);
  assert.deepEqual(snapshot.h1Texts, [heading], `${heading}: expected one exact h1`);
  assert.deepEqual(snapshot.duplicateIds, [], `${heading}: duplicate DOM ids`);
  assert.deepEqual(snapshot.unlabeledControls, [], `${heading}: visible form control lacks a label`);
  assert.deepEqual(snapshot.unnamedActions, [], `${heading}: visible action lacks an accessible name`);
  if (authenticated) {
    assert.ok(snapshot.headerCount >= 1, `${heading}: authenticated page lacks a header landmark`);
    assert.ok(snapshot.navCount >= 1, `${heading}: authenticated page lacks a navigation landmark`);
  }
}

async function assertNoHorizontalOverflow(page, label) {
  const layout = await page.evaluate(() => {
    const clientWidth = document.documentElement.clientWidth;
    const selectorFor = (element) => {
      if (element.id !== "") return `${element.tagName.toLowerCase()}#${element.id}`;
      const classes = [...element.classList].slice(0, 3);
      return `${element.tagName.toLowerCase()}${classes.map((value) => `.${value}`).join("")}`;
    };
    const culprits = [...document.body.querySelectorAll("*")]
      .map((element) => {
        const bounds = element.getBoundingClientRect();
        const style = getComputedStyle(element);
        return {
          selector: selectorFor(element),
          left: Math.round(bounds.left),
          right: Math.round(bounds.right),
          width: Math.round(bounds.width),
          scrollWidth: element.scrollWidth,
          display: style.display,
          minWidth: style.minWidth,
          maxWidth: style.maxWidth,
          overflowX: style.overflowX,
        };
      })
      .filter((entry) => entry.left < -1 || entry.right > clientWidth + 1)
      .sort((left, right) => right.right - left.right || right.width - left.width ||
        left.selector.localeCompare(right.selector))
      .slice(0, 6);
    return {
      clientWidth,
      culprits,
      innerWidth: window.innerWidth,
      scrollWidth: document.documentElement.scrollWidth,
    };
  });
  assert.equal(layout.clientWidth, layout.innerWidth, `${label}: viewport/client width mismatch`);
  assert.ok(
    layout.scrollWidth <= layout.clientWidth + 1,
    `${label}: horizontal document overflow ${layout.scrollWidth}>${layout.clientWidth} culprits=${JSON.stringify(layout.culprits)}`,
  );
}

async function assertNoBrowserAuthLeak(page, label) {
  const snapshot = await page.evaluate(() => ({
    body: document.body.innerText,
    cookies: document.cookie,
    localStorage: Object.keys(localStorage),
    sessionStorage: Object.keys(sessionStorage),
  }));
  assert.equal(snapshot.cookies, "", `${label}: HttpOnly BFF cookie became script-readable`);
  assert.deepEqual(snapshot.localStorage, [], `${label}: localStorage contains authentication state`);
  assert.deepEqual(snapshot.sessionStorage, [], `${label}: sessionStorage contains authentication state`);
  const forbidden = [
    aal1AccessToken, aal2AccessToken, password,
    ...roleMatrix.map((fixture) => fixture.cookie),
    ...roleMatrix.map((fixture) => crypto.createHash("sha256")
      .update(`e2e-role-csrf-${fixture.id}`).digest("base64url")),
  ];
  for (const secret of forbidden) {
    assert.ok(!snapshot.body.includes(secret), `${label}: authentication material leaked into rendered content`);
  }
}

function requestCount(fixtureID, pathname) {
  return requestAudit.filter((entry) => entry.fixture === fixtureID && entry.pathname === pathname).length;
}

async function runRoleMatrix(browser) {
  for (const fixture of roleMatrix) {
    currentStep = `role_${fixture.id}_bootstrap`;
    const page = await browser.newPage();
    attachBrowserDiagnostics(page);
    try {
      await page.setViewport(desktopViewport);
      await page.setCookie({
        name: "sms_bff", value: fixture.cookie, url: origin,
        httpOnly: true, sameSite: "Strict", secure: false,
      });
      await page.goto(`${origin}${fixture.bootstrapPath}`, { waitUntil: "networkidle0" });
      if (fixture.scope === "platform") {
        await page.waitForFunction((role) => document.body.innerText.includes(role), {}, fixture.role);
      } else {
        await page.waitForFunction(() => document.body.innerText.includes("Sign out"));
      }

      const allowedSelector = `aside nav a[href="${fixture.allowedPath}"]`;
      const deniedSelector = `aside nav a[href="${fixture.deniedPath}"]`;
      assert.equal(
        await page.evaluate((selector) => document.querySelector(selector) !== null, allowedSelector),
        true,
        `${fixture.id}: allowed navigation is hidden`,
      );
      assert.equal(
        await page.evaluate((selector) => document.querySelector(selector) !== null, deniedSelector),
        fixture.deniedNavigationVisible,
        `${fixture.id}: denied navigation visibility`,
      );

      currentStep = `role_${fixture.id}_allowed_navigation`;
      await page.focus(allowedSelector);
      assert.equal(
        await page.evaluate((selector) => document.activeElement === document.querySelector(selector), allowedSelector),
        true,
        `${fixture.id}: allowed navigation could not receive focus`,
      );
      await page.keyboard.press("Enter");
      await page.waitForFunction(
        (pathname, heading, state) => window.location.pathname === pathname &&
          [...document.querySelectorAll("h1")].some((element) => element.textContent?.trim() === heading) &&
          document.body.innerText.includes(state),
        {}, fixture.allowedPath, fixture.allowedHeading, fixture.allowedState,
      );
      await assertSemanticBasics(page, fixture.allowedHeading, true);
      await assertNoBrowserAuthLeak(page, `${fixture.id} allowed`);
      await assertNoHorizontalOverflow(page, `${fixture.id} desktop`);

      currentStep = `role_${fixture.id}_mobile`;
      await page.setViewport(mobileViewport);
      await page.waitForFunction((width) => window.innerWidth === width, {}, mobileViewport.width);
      await assertNoHorizontalOverflow(page, `${fixture.id} mobile`);
      await assertSemanticBasics(page, fixture.allowedHeading, true);
      await page.setViewport(desktopViewport);
      await page.waitForFunction((width) => window.innerWidth === width, {}, desktopViewport.width);
      await assertNoHorizontalOverflow(page, `${fixture.id} desktop restored`);

      if (fixture.allowedEndpoint !== undefined) {
        assert.equal(
          requestCount(fixture.id, fixture.allowedEndpoint),
          1,
          `${fixture.id}: allowed backend endpoint count`,
        );
      }

      currentStep = `role_${fixture.id}_denied_deep_link`;
      const deniedRequestsBefore = requestCount(fixture.id, fixture.deniedEndpoint);
      await page.goto(`${origin}${fixture.deniedPath}`, { waitUntil: "domcontentloaded" });
      await page.waitForFunction(
        (pathname, heading) => window.location.pathname === pathname &&
          [...document.querySelectorAll("h1")].some((element) => element.textContent?.trim() === heading) &&
          document.body.innerText.includes("Access denied"),
        {}, fixture.deniedPath, fixture.deniedHeading,
      );
      assert.equal(
        requestCount(fixture.id, fixture.deniedEndpoint),
        deniedRequestsBefore,
        `${fixture.id}: denied route called ${fixture.deniedEndpoint}`,
      );
      await assertSemanticBasics(page, fixture.deniedHeading, true);
      await assertNoBrowserAuthLeak(page, `${fixture.id} denied`);

      const stats = roleCounters[fixture.id];
      assert.equal(stats.refresh, 2, `${fixture.id}: BFF refresh count`);
      if (fixture.scope === "platform") {
        assert.equal(stats.platformSession, 2, `${fixture.id}: platform context count`);
        assert.equal(stats.memberships, 0, `${fixture.id}: crossed into tenant memberships`);
        assert.equal(stats.me, 0, `${fixture.id}: crossed into tenant identity`);
      } else if (fixture.deniedPath.startsWith("/ops/")) {
        assert.equal(stats.memberships, 1, `${fixture.id}: tenant membership count`);
        assert.equal(stats.me, 1, `${fixture.id}: tenant identity count`);
        assert.equal(stats.platformSession, 1, `${fixture.id}: platform denial context count`);
      } else {
        assert.equal(stats.memberships, 2, `${fixture.id}: tenant membership count`);
        assert.equal(stats.me, 2, `${fixture.id}: tenant identity count`);
        assert.equal(stats.platformSession, 0, `${fixture.id}: unexpected platform context`);
      }
    } finally {
      await page.close();
    }
  }
}

async function main() {
  assert.ok(fs.existsSync(path.join(distRoot, "index.html")), "frontend dist/index.html is missing");
  const server = http.createServer((request, response) => void handler(request, response));
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(4173, "127.0.0.1", resolve);
  });

  let browser;
  try {
    browser = await puppeteer.launch({
      executablePath: process.env.PUPPETEER_EXECUTABLE_PATH || "/usr/bin/chromium-browser",
      headless: true,
      args: ["--disable-dev-shm-usage", "--disable-gpu", "--no-sandbox", "--no-zygote"],
    });
    const page = await browser.newPage();
    attachBrowserDiagnostics(page);
    await page.setViewport(desktopViewport);

    currentStep = "open_login";
    await page.goto(`${origin}/login`, { waitUntil: "networkidle0" });
    await assertSemanticBasics(page, "Sign in to your account", false);
    await page.keyboard.press("Tab");
    await assertFocused(page, "#email", "login email");
    await page.keyboard.type(email);
    await page.keyboard.press("Tab");
    await assertFocused(page, "#password", "login password");
    await page.keyboard.type(password);
    await page.keyboard.press("Tab");
    await assertFocused(page, 'button[type="submit"]', "login submit");
    currentStep = "login_exchange";
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => window.location.pathname === "/auth/mfa");
    currentStep = "mfa_challenge";
    await page.waitForSelector("#mfa-code", { visible: true });
    await assertSemanticBasics(page, "Multi-factor authentication", false);
    await page.keyboard.press("Tab");
    await assertFocused(page, "#mfa-code", "TOTP code");
    await page.keyboard.type(mfaCode);
    await page.keyboard.press("Tab");
    await assertFocused(page, 'form.operations-form button[type="submit"]', "TOTP submit");
    currentStep = "aal2_exchange";
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => window.location.pathname === "/dashboard");
    await page.waitForFunction(() => document.body.innerText.includes("0000000a"));
    await page.waitForNetworkIdle({ idleTime: 500, timeout: 5_000 });
    await assertSemanticBasics(page, "Overview", true);
    await assertNoBrowserAuthLeak(page, "owner journey dashboard");

    currentStep = "keyboard_skip_link";
    await page.evaluate(() => {
      if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
      window.scrollTo(0, 0);
    });
    await page.keyboard.press("Tab");
    await assertFocused(page, ".skip-link", "skip link");
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => document.activeElement?.id === "main-content");
    await page.focus(".skip-link");
    const tabSequence = [];
    for (let index = 0; index < 6; index += 1) {
      await page.keyboard.press("Tab");
      tabSequence.push(await page.evaluate(() => {
        const active = document.activeElement;
        if (!(active instanceof HTMLElement)) return "none";
        return [active.tagName, active.id, active.getAttribute("href") ?? "", active.textContent?.trim() ?? ""]
          .join(":");
      }));
    }
    assert.ok(tabSequence.every((entry) => !entry.startsWith("BODY:")), "keyboard traversal escaped to body");
    assert.ok(new Set(tabSequence).size >= 4, `keyboard focus trap detected: ${JSON.stringify(tabSequence)}`);

    currentStep = "reload_rotation";
    await page.reload({ waitUntil: "networkidle0" });
    await page.waitForFunction(() => document.body.innerText.includes("0000000a"));
    currentStep = "message_list";
    await page.click('a[href="/messages"]');
    await page.waitForFunction(() => window.location.pathname === "/messages");
    currentStep = "message_list_data";
    try {
      await page.waitForFunction(() => ["12 TRY", "Access denied", "Unable to load data"].some((value) => document.body.innerText.includes(value)), { timeout: 5_000 });
    } catch (error) {
      const visibleText = await page.evaluate(() => document.body.innerText);
      throw new Error(`message_list_timeout visible_text=${JSON.stringify(visibleText.slice(0, 2_000))}`, { cause: error });
    }
    const messageListBody = await page.evaluate(() => document.body.innerText);
    assert.ok(
      messageListBody.includes("12 TRY"),
      `message list did not reach its ready state visible_text=${JSON.stringify(messageListBody.slice(0, 2_000))}`,
    );
    currentStep = "message_detail";
    await page.click(`a[href="/messages/${messageID}"]`);
    await page.waitForFunction(() => window.location.pathname.startsWith("/messages/") && document.body.innerText.includes("ACCEPTED → DELIVERED"));
    currentStep = "logout";
    await page.focus("header button.secondary-button");
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => window.location.pathname === "/login");
    await page.waitForSelector("#email");
    await page.waitForNetworkIdle({ idleTime: 500, timeout: 5_000 });

    assert.equal(counters.signIn, 1, "password sign-in count");
    assert.equal(counters.challenge, 1, "TOTP challenge count");
    assert.equal(counters.verify, 1, "TOTP verify count");
    assert.equal(counters.exchange, 1, "access-token exchange count");
    assert.ok(counters.refresh >= 1, "reload did not rotate the BFF session");
    assert.ok(counters.memberships >= 2, "membership context was not revalidated");
    assert.ok(counters.me >= 2, "identity context was not revalidated");
    assert.equal(counters.messages, 1, "message list count");
    assert.equal(counters.messageDetail, 1, "message detail count");
    assert.equal(counters.messageEvents, 1, "message event count");
    assert.equal(counters.logout, 1, "logout count");

    await page.close();
    await runRoleMatrix(browser);
    assert.deepEqual(expectedLogoutResponseSteps, ["logout"], "unexpected logout response set");
    assert.deepEqual(expectedLogoutAbortSteps, ["logout"], "unexpected Chromium logout abort set");
    assert.deepEqual(
      expectedScopeDenialResponses,
      ["aal2_exchange", "role_owner_denied_deep_link", "role_admin_denied_deep_link"],
      "unexpected browser-level scope denial response set",
    );
    assert.deepEqual(
      expectedScopeDenialConsoles,
      ["aal2_exchange", "role_owner_denied_deep_link", "role_admin_denied_deep_link"],
      "unexpected browser-level scope denial console set",
    );
    assert.equal(browserErrors.length, 0, browserErrors.join("\n"));
    const authorizationUses = requestAudit.filter((entry) => entry.hasAuthorization);
    assert.deepEqual(
      authorizationUses.map((entry) => `${entry.method} ${entry.pathname}`),
      [
        "GET /v1/auth/setup",
        `POST /auth/v1/factors/${factorID}/challenge`,
        `POST /auth/v1/factors/${factorID}/verify`,
        "GET /v1/auth/setup",
        "POST /v1/auth/session/exchange",
      ],
      "access token crossed an unexpected boundary",
    );
    assert.ok(requestAudit.every((entry) => !entry.query.includes(password)), "password leaked into a URL");
    const requestLog = JSON.stringify(requestAudit);
    for (const secret of [aal1AccessToken, aal2AccessToken, password, ...roleMatrix.map((fixture) => fixture.cookie)]) {
      assert.ok(!requestLog.includes(secret), "authentication material leaked into request audit");
    }
    process.stdout.write(
      `browser-e2e PASS sign_in=${counters.signIn} mfa_challenge=${counters.challenge} mfa_verify=${counters.verify} exchange=${counters.exchange} refresh=${counters.refresh} logout=${counters.logout} roles=${roleMatrix.map((fixture) => fixture.id).join(",")} viewports=${desktopViewport.width}x${desktopViewport.height},${mobileViewport.width}x${mobileViewport.height}\n`,
    );
  } finally {
    if (browser !== undefined) await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
}

main().catch((error) => {
  process.stderr.write(`browser-e2e FAIL step=${currentStep} ${error instanceof Error ? error.message : "unknown_error"} counters=${JSON.stringify(counters)} role_counters=${JSON.stringify(roleCounters)} expected_logout_responses=${JSON.stringify(expectedLogoutResponseSteps)} expected_logout_aborts=${JSON.stringify(expectedLogoutAbortSteps)} expected_scope_denial_responses=${JSON.stringify(expectedScopeDenialResponses)} expected_scope_denial_consoles=${JSON.stringify(expectedScopeDenialConsoles)} browser_errors=${JSON.stringify(browserErrors.slice(-4))} requests=${JSON.stringify(requestAudit.slice(-12))}\n`);
  process.exitCode = 1;
});
