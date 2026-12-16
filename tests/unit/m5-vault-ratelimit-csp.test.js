"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const http = require("node:http");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const vm = require("node:vm");

const dpapiVault = require("../../src/core/dpapi-vault");
const { createSecurityGuard } = require("../../src/api/security");
const { createRouter, buildHtmlCsp } = require("../../src/api/router");
const { TEPEGOZ_WORKBENCH_HTML, TEPEGOZ_KYC_HTML, TEPEGOZ_OSINT_HTML } = require("../../src/api/tepegoz-workbench");
const storage = require("../../src/core/storage");

function mockReq(overrides = {}) {
  return {
    method: "GET",
    url: "/api/status",
    headers: { host: "127.0.0.1:4545" },
    socket: { remoteAddress: "192.168.1.50" },
    ...overrides,
  };
}

function makeTestRouter({ securityGuard }) {
  return createRouter({
    eventBus: { addSseClient: () => {}, getClientCount: () => 0 },
    storage,
    securityGuard,
    getActivePort: () => 0,
  });
}

describe("M5 — DPAPI Vault, IP Auth Rate Limiter, Strict SHA-256 CSP", () => {
  it("dpapi-vault seals and unseals secrets with mock DPAPI runner", () => {
    const fakeRunner = (action, b64) => {
      if (action === "protect") return Buffer.from(`SEALED:${b64}`, "utf8").toString("base64");
      if (action === "unprotect") {
        const decoded = Buffer.from(b64, "base64").toString("utf8");
        assert.ok(decoded.startsWith("SEALED:"));
        return decoded.slice("SEALED:".length);
      }
      throw new Error("unexpected action");
    };

    const sealed = dpapiVault.sealSecret("super-secret-api-key", fakeRunner);
    assert.ok(sealed.startsWith(dpapiVault.DPAPI_PREFIX));
    assert.notEqual(sealed, "super-secret-api-key");
    const unsealed = dpapiVault.unsealSecret(sealed, fakeRunner);
    assert.equal(unsealed, "super-secret-api-key");

    const cfg = dpapiVault.sealConfigSecrets(
      { grokApiKey: "xai-test-123", groqApiKey: "gsk-test-456", provider: "grok" },
      dpapiVault.SECRET_CONFIG_FIELDS,
      fakeRunner
    );
    assert.ok(cfg.grokApiKey.startsWith(dpapiVault.DPAPI_PREFIX));
    assert.ok(cfg.groqApiKey.startsWith(dpapiVault.DPAPI_PREFIX));
    assert.equal(cfg.provider, "grok");
    const restored = dpapiVault.unsealConfigSecrets(cfg, dpapiVault.SECRET_CONFIG_FIELDS, fakeRunner);
    assert.equal(restored.grokApiKey, "xai-test-123");
    assert.equal(restored.groqApiKey, "gsk-test-456");
  });

  it("security guard enforces per-IP rate limiting (429 + Retry-After) on repeated failed auth attempts", async () => {
    const guard = createSecurityGuard({
      initialConfig: {
        lanLockEnabled: true,
        pin: "482910",
        rateLimitMaxFailures: 3,
        rateLimitWindowMs: 60000,
      },
    });

    const attackerReq = mockReq({ method: "POST", socket: { remoteAddress: "10.0.0.99" } });
    for (let i = 0; i < 3; i++) {
      const res = await guard.handleSecurityAction(attackerReq, { action: "verify", pin: "000000" });
      assert.equal(res.status, 401);
    }

    const blocked = await guard.handleSecurityAction(attackerReq, { action: "verify", pin: "482910" });
    assert.equal(blocked.status, 429);
    assert.ok(Number(blocked.headers?.["Retry-After"]) >= 1);
    assert.equal(guard.isRateLimited(attackerReq), true);

    const apiBlocked = guard.authorizeRequest(
      mockReq({ method: "GET", socket: { remoteAddress: "10.0.0.99" } }),
      "/api/aidd/dossiers"
    );
    assert.equal(apiBlocked.ok, false);
    assert.equal(apiBlocked.status, 429);
    assert.ok(Number(apiBlocked.headers?.["Retry-After"]) >= 1);

    // Different IP is unaffected
    const legitReq = mockReq({ method: "POST", socket: { remoteAddress: "10.0.0.100" } });
    const ok = await guard.handleSecurityAction(legitReq, { action: "verify", pin: "482910" });
    assert.equal(ok.status, 200);
    assert.ok(ok.body.token);
  });

  it("POST /api/security enforces rate-limit (429 + Retry-After) against action=disable and action=enable brute force and clears failures on valid auth", async () => {
    // 1. Brute-forcing action: "disable" with wrong currentPin over HTTP
    const disableGuard = createSecurityGuard({
      initialConfig: {
        lanLockEnabled: true,
        requireLocalhostAuth: true,
        pin: "482910",
        rateLimitMaxFailures: 3,
        rateLimitWindowMs: 60000,
      },
    });
    const disableServer = http.createServer(makeTestRouter({ securityGuard: disableGuard }));
    await new Promise((resolve) => disableServer.listen(0, "127.0.0.1", resolve));
    const disablePort = disableServer.address().port;
    try {
      for (let i = 0; i < 3; i++) {
        const res = await fetch(`http://127.0.0.1:${disablePort}/api/security`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "disable", currentPin: `00000${i}` }),
        });
        assert.equal(res.status, 401);
      }

      // 4th attempt even with the CORRECT currentPin must be blocked with HTTP 429 + Retry-After
      const blocked = await fetch(`http://127.0.0.1:${disablePort}/api/security`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "disable", currentPin: "482910" }),
      });
      assert.equal(blocked.status, 429);
      const retryAfter = Number(blocked.headers.get("retry-after"));
      assert.ok(Number.isFinite(retryAfter) && retryAfter >= 1, "expected positive Retry-After header");
      const blockedJson = await blocked.json();
      assert.equal(blockedJson.ok, false);
      assert.ok(blockedJson.retryAfterSec >= 1);

      // LAN lock must remain enabled
      const statusRes = await fetch(`http://127.0.0.1:${disablePort}/api/security`);
      const statusJson = await statusRes.json();
      assert.equal(statusJson.lanLockEnabled, true);
      assert.equal(statusJson.rateLimited, true);
    } finally {
      await new Promise((resolve) => disableServer.close(resolve));
    }

    // 2. Brute-forcing action: "enable" (changing PIN with wrong currentPin) over HTTP
    const enableGuard = createSecurityGuard({
      initialConfig: {
        lanLockEnabled: true,
        requireLocalhostAuth: true,
        pin: "654321",
        rateLimitMaxFailures: 3,
        rateLimitWindowMs: 60000,
      },
    });
    const enableServer = http.createServer(makeTestRouter({ securityGuard: enableGuard }));
    await new Promise((resolve) => enableServer.listen(0, "127.0.0.1", resolve));
    const enablePort = enableServer.address().port;
    try {
      for (let i = 0; i < 3; i++) {
        const res = await fetch(`http://127.0.0.1:${enablePort}/api/security`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "enable", currentPin: `99999${i}`, pin: "111111" }),
        });
        assert.equal(res.status, 401);
      }

      // 4th attempt even with valid currentPin must be rate-limited (429 + Retry-After)
      const blocked = await fetch(`http://127.0.0.1:${enablePort}/api/security`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "enable", currentPin: "654321", pin: "111111" }),
      });
      assert.equal(blocked.status, 429);
      const retryAfter = Number(blocked.headers.get("retry-after"));
      assert.ok(Number.isFinite(retryAfter) && retryAfter >= 1, "expected positive Retry-After header");
      assert.equal(enableGuard.verifyPin("654321"), true);
      assert.equal(enableGuard.verifyPin("111111"), false);

      // Protected API route also returns 429 + Retry-After for the locked-out IP
      const dossiersBlocked = await fetch(`http://127.0.0.1:${enablePort}/api/aidd/dossiers`);
      assert.equal(dossiersBlocked.status, 429);
      assert.ok(Number(dossiersBlocked.headers.get("retry-after")) >= 1);
    } finally {
      await new Promise((resolve) => enableServer.close(resolve));
    }

    // 3. Valid currentPin clears previous failed attempts; shared bucket blocks cross-action splitting
    const clearGuard = createSecurityGuard({
      initialConfig: {
        lanLockEnabled: true,
        pin: "778899",
        rateLimitMaxFailures: 3,
        rateLimitWindowMs: 60000,
      },
    });
    const lanReq = mockReq({ method: "POST", socket: { remoteAddress: "10.0.0.55" } });
    assert.equal((await clearGuard.handleSecurityAction(lanReq, { action: "enable", currentPin: "bad1", pin: "1234" })).status, 401);
    assert.equal((await clearGuard.handleSecurityAction(lanReq, { action: "disable", currentPin: "bad2" })).status, 401);
    // Valid auth on attempt #3 succeeds and clears the failure counter
    const okChange = await clearGuard.handleSecurityAction(lanReq, {
      action: "enable",
      currentPin: "778899",
      pin: "112233",
    });
    assert.equal(okChange.status, 200);
    assert.equal(clearGuard.isRateLimited(lanReq), false);

    // Next 2 failures must return 401 (counter was reset), 3rd reaches limit, 4th returns 429 + Retry-After
    assert.equal((await clearGuard.handleSecurityAction(lanReq, { action: "verify", pin: "0000" })).status, 401);
    assert.equal((await clearGuard.handleSecurityAction(lanReq, { action: "enable", currentPin: "0000", pin: "4444" })).status, 401);
    assert.equal((await clearGuard.handleSecurityAction(lanReq, { action: "disable", currentPin: "0000" })).status, 401);
    const rateLimitedAfterMix = await clearGuard.handleSecurityAction(lanReq, { action: "disable", currentPin: "112233" });
    assert.equal(rateLimitedAfterMix.status, 429);
    assert.ok(Number(rateLimitedAfterMix.headers?.["Retry-After"]) >= 1);
  });

  it("rotates tokenSecret on PIN change (enable) and disable, immediately invalidating old HMAC tokens", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-sec-rotate-"));
    const secFile = path.join(tmpDir, "security.json");
    try {
      const guard = createSecurityGuard({
        securityFile: secFile,
        storage,
        initialConfig: {
          lanLockEnabled: true,
          requireLocalhostAuth: true,
          pin: "1234",
        },
      });
      const server = http.createServer(makeTestRouter({ securityGuard: guard }));
      await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
      const { port } = server.address();

      try {
        // 1. Mint session token with initial PIN
        const verifyRes = await fetch(`http://127.0.0.1:${port}/api/security`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "verify", pin: "1234" }),
        });
        assert.equal(verifyRes.status, 200);
        const { token: tokenBeforeChange } = await verifyRes.json();
        assert.ok(tokenBeforeChange);
        assert.equal(guard.verifyToken(tokenBeforeChange), true);

        const dossiersBefore = await fetch(`http://127.0.0.1:${port}/api/aidd/dossiers`, {
          headers: { Authorization: `Bearer ${tokenBeforeChange}` },
        });
        assert.equal(dossiersBefore.status, 200);

        // 2. Change PIN via action: "enable" -> rotates tokenSecret
        const changeRes = await fetch(`http://127.0.0.1:${port}/api/security`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "enable", currentPin: "1234", pin: "5678" }),
        });
        assert.equal(changeRes.status, 200);
        const { token: tokenAfterChange } = await changeRes.json();
        assert.ok(tokenAfterChange);
        assert.notEqual(tokenAfterChange, tokenBeforeChange);

        // Old token is immediately rejected both directly and over HTTP
        assert.equal(guard.verifyToken(tokenBeforeChange), false);
        const dossiersOldToken = await fetch(`http://127.0.0.1:${port}/api/aidd/dossiers`, {
          headers: { Authorization: `Bearer ${tokenBeforeChange}` },
        });
        assert.equal(dossiersOldToken.status, 401);

        // New token works immediately
        assert.equal(guard.verifyToken(tokenAfterChange), true);
        const dossiersNewToken = await fetch(`http://127.0.0.1:${port}/api/aidd/dossiers`, {
          headers: { Authorization: `Bearer ${tokenAfterChange}` },
        });
        assert.equal(dossiersNewToken.status, 200);

        const savedAfterChange = storage.readJson(secFile, null);
        // No DPAPI in tests: the secret must never reach disk in plaintext.
        assert.ok(savedAfterChange);
        if ("tokenSecret" in savedAfterChange) {
          assert.equal(typeof savedAfterChange.tokenSecret, "string");
          assert.ok(savedAfterChange.tokenSecret.startsWith("dpapi:v1:"));
        } else {
          assert.ok(!("tokenSecret" in savedAfterChange));
        }

        // 3. Disable LAN lock -> rotates tokenSecret again
        const disableRes = await fetch(`http://127.0.0.1:${port}/api/security`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "disable", currentPin: "5678" }),
        });
        assert.equal(disableRes.status, 200);
        assert.equal(guard.verifyToken(tokenAfterChange), false);

        const savedAfterDisable = storage.readJson(secFile, null);
        if ("tokenSecret" in savedAfterDisable) {
          assert.equal(typeof savedAfterDisable.tokenSecret, "string");
          assert.ok(savedAfterDisable.tokenSecret.startsWith("dpapi:v1:"));
        } else {
          assert.ok(!("tokenSecret" in savedAfterDisable));
        }

        // Re-enabling LAN lock without changing PIN must NOT revive tokenAfterChange
        const reEnableRes = await fetch(`http://127.0.0.1:${port}/api/security`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "enable", requireLocalhostAuth: true }),
        });
        assert.equal(reEnableRes.status, 200);
        const replayOld = await fetch(`http://127.0.0.1:${port}/api/aidd/dossiers`, {
          headers: { Authorization: `Bearer ${tokenAfterChange}` },
        });
        assert.equal(replayOld.status, 401);
      } finally {
        await new Promise((resolve) => server.close(resolve));
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("eliminates all inline on* handlers in TEPEGÖZ surfaces and produces valid CSP hashes for /, /kyc, /osint, and /tepegoz", async () => {
    const views = [
      { route: "/", name: "TEPEGOZ_KYC_HTML (/)", html: TEPEGOZ_KYC_HTML },
      { route: "/kyc", name: "TEPEGOZ_KYC_HTML (/kyc)", html: TEPEGOZ_KYC_HTML },
      { route: "/osint", name: "TEPEGOZ_OSINT_HTML (/osint)", html: TEPEGOZ_OSINT_HTML },
      { route: "/tepegoz", name: "TEPEGOZ_WORKBENCH_HTML (/tepegoz)", html: TEPEGOZ_WORKBENCH_HTML },
    ];

    for (const view of views) {
      const normalized = view.html.replace(/\r\n?/g, "\n");
      const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
      const scriptBodies = [];
      let match;
      while ((match = scriptRe.exec(normalized)) !== null) {
        if (/\bsrc\s*=/i.test(match[1] || "")) continue;
        scriptBodies.push(match[2] || "");
      }
      assert.ok(scriptBodies.length >= 1, `${view.name} must contain at least one inline script`);

      const csp = buildHtmlCsp(view.html);
      const scriptDirective = csp
        .split(";")
        .map((s) => s.trim())
        .find((s) => s.startsWith("script-src "));
      assert.ok(scriptDirective, `${view.name} missing script-src directive`);
      assert.ok(
        !scriptDirective.includes("'unsafe-inline'"),
        `${view.name} script-src must never contain unsafe-inline`
      );
      assert.ok(csp.includes("object-src 'none'"), `${view.name} missing object-src 'none'`);
      assert.ok(csp.includes("frame-ancestors 'none'"), `${view.name} missing frame-ancestors 'none'`);

      for (const body of scriptBodies) {
        assert.doesNotThrow(
          () => new vm.Script(body, { filename: `${view.route}-inline.js` }),
          `${view.name} inline script must parse cleanly`
        );

        const htmlInlineEventRe = /<[a-z][^>]*\bon[a-z]+\s*=\s*["']/gi;
        const inlineEventAttrRe =
          /\bon(click|dblclick|change|input|keydown|keyup|keypress|submit|focus|blur|mousedown|mouseup|mouseover|mouseout|load|error)\s*=\s*["']/gi;
        assert.deepEqual(
          body.match(htmlInlineEventRe) || [],
          [],
          `${view.name} must not contain dynamic HTML tags with inline on* handlers inside <script>`
        );
        assert.deepEqual(
          body.match(inlineEventAttrRe) || [],
          [],
          `${view.name} must not contain dynamic inline event handler attributes inside <script>`
        );

        const expectedHash = `'sha256-${crypto.createHash("sha256").update(body, "utf8").digest("base64")}'`;
        assert.ok(
          scriptDirective.includes(expectedHash),
          `${view.name} CSP script-src missing hash ${expectedHash}`
        );
      }
    }

    const server = http.createServer(
      makeTestRouter({
        securityGuard: createSecurityGuard(),
      })
    );
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address();
    try {
      for (const view of views) {
        const res = await fetch(`http://127.0.0.1:${port}${view.route}`);
        assert.equal(res.status, 200, `GET ${view.route} expected 200`);
        const csp = res.headers.get("content-security-policy") || "";
        assert.equal(csp, buildHtmlCsp(view.html), `GET ${view.route} CSP header mismatch`);
      }
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });
});
