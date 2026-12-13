"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");

const { createApp, resolveBindHost } = require("../../server");
const { ArgusEventBus } = require("../../src/core/event-bus");
const { foldTurkish, truncateCleanly } = require("../../src/core/text-utils");
const { buildHtmlCsp } = require("../../src/api/router");
const { TEPEGOZ_WORKBENCH_HTML, TEPEGOZ_KYC_HTML, TEPEGOZ_OSINT_HTML } = require("../../src/api/tepegoz-workbench");

const REPO_ROOT = path.resolve(__dirname, "..", "..");

function httpReq(port, method, reqPath, rawBody = null, extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const payload =
      rawBody === null
        ? null
        : typeof rawBody === "string"
        ? rawBody
        : JSON.stringify(rawBody);
    const headers = {
      ...(payload !== null
        ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) }
        : {}),
      ...extraHeaders,
    };
    const req = http.request(
      { hostname: "127.0.0.1", port, path: reqPath, method, agent: false, headers },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            json = null;
          }
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      }
    );
    req.on("error", reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

async function withTempApp(opts, fn) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m31-"));
  const prevDemo = process.env.ARGUS_DEMO_MODE;
  const prevDefault = process.env.TEPEGOZ_DEFAULT_APP;
  if (opts.demoMode) process.env.ARGUS_DEMO_MODE = "1";
  else delete process.env.ARGUS_DEMO_MODE;
  if (opts.defaultApp) process.env.TEPEGOZ_DEFAULT_APP = opts.defaultApp;
  else delete process.env.TEPEGOZ_DEFAULT_APP;

  const app = createApp({
    baseDir: tmpDir,
    dataDir: tmpDir,
    port: 0,
    host: "127.0.0.1",
    eventBus: new ArgusEventBus({ keepAliveMs: 60000 }),
    ...(opts.security ? { security: opts.security } : {}),
  });

  try {
    await app.start();
    await fn(app.getPort(), tmpDir, app);
  } finally {
    await app.stop().catch(() => {});
    if (prevDemo === undefined) delete process.env.ARGUS_DEMO_MODE;
    else process.env.ARGUS_DEMO_MODE = prevDemo;
    if (prevDefault === undefined) delete process.env.TEPEGOZ_DEFAULT_APP;
    else process.env.TEPEGOZ_DEFAULT_APP = prevDefault;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

describe("M31 (v7.0): Pure TEPEGÖZ Platform Separation & Argus Removal", () => {
  it("1. confirms all legacy Argus PC Assistant files/dirs are removed and package.json/text-utils/bat are v7.0", () => {
    const removedPaths = [
      "src/api/mobile-pwa.js",
      "src/api/static-cache.js",
      "src/ai/brain.js",
      "src/ai/memory.js",
      "src/ai/neon-orchestrator.js",
      "src/services",
      "src/services/agent-ops.js",
      "src/services/automation.js",
      "src/services/notes-service.js",
      "src/services/speech-queue.js",
      "src/services/system-monitor.js",
    ];
    for (const rel of removedPaths) {
      assert.equal(fs.existsSync(path.join(REPO_ROOT, rel)), false, `Expected deleted: ${rel}`);
    }
    if (fs.existsSync(path.join(REPO_ROOT, "index.html"))) {
      const rootHtml = fs.readFileSync(path.join(REPO_ROOT, "index.html"), "utf8");
      assert.equal(/binance|ram-boost|speech-queue|neon-orchestrator/i.test(rootHtml), false, "Root index.html must not contain legacy Argus PC Assistant code");
    }

    assert.equal(foldTurkish("ŞÜKRÜ ÖZTÜRK"), "sukru ozturk");
    assert.equal(truncateCleanly("hello world test", 11), "hello world");

    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "package.json"), "utf8"));
    assert.equal(pkg.name, "tepegoz");
    assert.equal(pkg.version, "7.0.0");
    assert.ok(pkg.scripts["start:kyc"]);
    assert.ok(pkg.scripts["start:osint"]);

    const bat = fs.readFileSync(path.join(REPO_ROOT, "Baslat-Tepegoz-4546.bat"), "utf8");
    assert.equal(bat.includes("/kyc"), true);
    assert.equal(bat.includes("/osint"), true);
  });

  it("2. returns 404 on all removed Argus routes and serves /kyc, /osint, /tepegoz, and /api/status v7.0", async () => {
    await withTempApp({}, async (port) => {
      const removedRoutes = [
        ["GET", "/mobile"],
        ["POST", "/api/chat"],
        ["GET", "/api/notes"],
        ["GET", "/api/alarms"],
        ["GET", "/api/plugins"],
        ["GET", "/api/twin"],
        ["GET", "/api/processes"],
        ["POST", "/api/ram-boost"],
        ["POST", "/api/cool-down"],
        ["GET", "/api/downloads"],
        ["GET", "/api/autostart"],
        ["POST", "/api/command"],
        ["POST", "/api/run"],
        ["GET", "/api/proactive"],
        ["GET", "/api/devices"],
        ["GET", "/api/ops/health"],
        ["GET", "/api/orchestrate"],
        ["GET", "/api/ai-config"],
        ["GET", "/api/architecture"],
      ];
      for (const [method, reqPath] of removedRoutes) {
        const res = await httpReq(port, method, reqPath, method === "POST" ? {} : null);
        assert.equal(res.status, 404, `${method} ${reqPath} should return 404`);
      }

      const status = await httpReq(port, "GET", "/api/status");
      assert.equal(status.status, 200);
      assert.equal(status.json.ok, true);
      assert.equal(status.json.product, "TEPEGÖZ");
      assert.equal(status.json.version, "7.0.0");
      assert.deepEqual(status.json.surfaces, ["/kyc", "/osint", "/tepegoz"]);

      const root = await httpReq(port, "GET", "/");
      assert.equal(root.status, 200);
      assert.equal(root.text.includes('data-tepegoz-surface="kyc"'), true);
      assert.equal(root.headers["content-security-policy"], buildHtmlCsp(TEPEGOZ_KYC_HTML));

      const kyc = await httpReq(port, "GET", "/kyc");
      assert.equal(kyc.status, 200);
      assert.equal(kyc.text.includes('data-tepegoz-surface="kyc"'), true);

      const osint = await httpReq(port, "GET", "/osint");
      assert.equal(osint.status, 200);
      assert.equal(osint.text.includes('data-tepegoz-surface="osint"'), true);
      assert.equal(osint.headers["content-security-policy"], buildHtmlCsp(TEPEGOZ_OSINT_HTML));

      const tepegoz = await httpReq(port, "GET", "/tepegoz");
      assert.equal(tepegoz.status, 200);
      assert.equal(tepegoz.text.includes('data-tepegoz-surface="all"'), true);
      assert.equal(tepegoz.headers["content-security-policy"], buildHtmlCsp(TEPEGOZ_WORKBENCH_HTML));

      for (const html of [TEPEGOZ_WORKBENCH_HTML, TEPEGOZ_KYC_HTML, TEPEGOZ_OSINT_HTML]) {
        assert.equal(html.includes("Argus Paneli"), false);
        assert.equal(html.includes('id="navSurfaceKyc"'), true);
        assert.equal(html.includes('id="navSurfaceOsint"'), true);
      }
    });

    // TEPEGOZ_DEFAULT_APP=osint routes GET / to OSINT surface
    await withTempApp({ defaultApp: "osint" }, async (port) => {
      const rootOsint = await httpReq(port, "GET", "/");
      assert.equal(rootOsint.status, 200);
      assert.equal(rootOsint.text.includes('data-tepegoz-surface="osint"'), true);
    });
  });

  it("3. enforces Origin 403, PIN 401/200, 400/413/405/404, SSE /api/stream, lockfile, bind host, render.yaml & demo 403", async () => {
    assert.equal(resolveBindHost({}, {}), "127.0.0.1");
    assert.equal(resolveBindHost({}, { TEPEGOZ_HOST: "127.0.0.2" }), "127.0.0.2");
    assert.equal(resolveBindHost({}, { TEPEGOZ_LAN: "1" }), "0.0.0.0");

    const renderYaml = fs.readFileSync(path.join(REPO_ROOT, "render.yaml"), "utf8");
    assert.equal(renderYaml.includes("healthCheckPath: /api/status"), true);
    assert.equal(renderYaml.includes("ARGUS_DEMO_MODE"), true);

    await withTempApp({ security: { lanLockEnabled: true, requireLocalhostAuth: true, pin: "246810" } }, async (port, tmpDir) => {
      // Foreign Origin rejected with 403
      const badOrigin = await httpReq(port, "GET", "/api/aidd/dossiers", null, { Origin: "https://evil.example" });
      assert.equal(badOrigin.status, 403);

      // Missing PIN rejected with 401
      const unauth = await httpReq(port, "GET", "/api/aidd/dossiers");
      assert.equal(unauth.status, 401);

      // Authenticate and receive token
      const login = await httpReq(port, "POST", "/api/security", { action: "verify", pin: "246810" });
      assert.equal(login.status, 200);
      const authHdr = { Authorization: `Bearer ${login.json.token}` };

      // Authenticated read works
      const authed = await httpReq(port, "GET", "/api/aidd/dossiers", null, authHdr);
      assert.equal(authed.status, 200);

      // 400 malformed JSON & array JSON, 413 >1MB body, 405 method not allowed
      assert.equal((await httpReq(port, "POST", "/api/aidd/kyc-advisory", "{bad json", authHdr)).status, 400);
      assert.equal((await httpReq(port, "POST", "/api/aidd/kyc-advisory", "[1,2,3]", authHdr)).status, 400);
      const oversized = JSON.stringify({ freeTextQuery: "x".repeat(1024 * 1024 + 128) });
      assert.equal((await httpReq(port, "POST", "/api/aidd/kyc-advisory", oversized, authHdr)).status, 413);
      assert.equal((await httpReq(port, "PUT", "/api/status", {}, authHdr)).status, 405);

      // Duplicate instance lock blocks second app on same dataDir
      const second = createApp({ dataDir: tmpDir, port: 0, host: "127.0.0.1" });
      await assert.rejects(() => second.start(), (err) => err && err.code === "EINSTANCE_LOCKED");

      // SSE /api/stream sends retry: 5000 and event: connected
      const sseText = await new Promise((resolve, reject) => {
        const req = http.get(
          { hostname: "127.0.0.1", port, path: "/api/stream", headers: authHdr },
          (res) => {
            let acc = "";
            res.on("data", (c) => {
              acc += c.toString("utf8");
              if (acc.includes("event: connected")) {
                req.destroy();
                resolve(acc);
              }
            });
          }
        );
        req.on("error", reject);
      });
      assert.equal(sseText.includes("retry: 5000"), true);
      assert.equal(sseText.includes("event: connected"), true);
    });

    // Demo mode serves showcase on / and refuses /kyc and /osint with 403
    await withTempApp({ demoMode: true }, async (port) => {
      assert.equal((await httpReq(port, "GET", "/")).status, 200);
      assert.equal((await httpReq(port, "GET", "/kyc")).status, 403);
      assert.equal((await httpReq(port, "GET", "/osint")).status, 403);
    });
  });
});
