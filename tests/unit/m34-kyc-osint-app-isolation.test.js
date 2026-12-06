"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const vm = require("node:vm");

const { createApp, resolveAppMode } = require("../../server");
const { ArgusEventBus } = require("../../src/core/event-bus");
const { buildHtmlCsp } = require("../../src/api/router");
const {
  TEPEGOZ_WORKBENCH_HTML,
  TEPEGOZ_KYC_STANDALONE_HTML,
  TEPEGOZ_OSINT_STANDALONE_HTML,
} = require("../../src/api/tepegoz-workbench");

const REPO_ROOT = path.resolve(__dirname, "..", "..");

function httpReq(port, method, reqPath, body = null) {
  return new Promise((resolve, reject) => {
    const payload = body === null ? null : JSON.stringify(body);
    const headers = payload
      ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) }
      : {};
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

async function withStandaloneApp(appMode, fn) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `tepegoz-m34-${appMode}-`));
  const prevDemo = process.env.ARGUS_DEMO_MODE;
  delete process.env.ARGUS_DEMO_MODE;

  const app = createApp({
    appMode,
    baseDir: tmpDir,
    dataDir: tmpDir,
    lockPath: path.join(tmpDir, `.lock-${appMode}`),
    port: 0,
    host: "127.0.0.1",
    eventBus: new ArgusEventBus({ keepAliveMs: 60000 }),
  });

  try {
    await app.start();
    await fn(app.getPort(), tmpDir, app);
  } finally {
    await app.stop().catch(() => {});
    if (prevDemo === undefined) delete process.env.ARGUS_DEMO_MODE;
    else process.env.ARGUS_DEMO_MODE = prevDemo;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

describe("M34: Strict Runtime & UI Separation for Standalone KYC and OSINT Apps", () => {
  it("1. appMode=kyc serves isolated KYC UI on / and /kyc and returns 404 on OSINT endpoints", async () => {
    await withStandaloneApp("kyc", async (port) => {
      const root = await httpReq(port, "GET", "/");
      assert.equal(root.status, 200);
      assert.equal(root.text.includes('data-tepegoz-surface="kyc" data-tepegoz-isolated="1"'), true);
      assert.equal(root.headers["content-security-policy"], buildHtmlCsp(TEPEGOZ_KYC_STANDALONE_HTML));

      const kyc = await httpReq(port, "GET", "/kyc");
      assert.equal(kyc.status, 200);

      const st = await httpReq(port, "GET", "/api/status");
      assert.equal(st.status, 200);
      assert.equal(st.json.appMode, "kyc");
      assert.deepEqual(st.json.surfaces, ["/kyc"]);

      // KYC APIs & helper routes work
      assert.equal((await httpReq(port, "GET", "/api/aidd/kyc-advisory/catalog")).status, 200);
      assert.equal((await httpReq(port, "GET", "/api/osint/keys")).status, 200);

      // Pure OSINT routes & combined surfaces must 404
      for (const reqPath of [
        "/osint",
        "/tepegoz",
        "/api/osint",
        "/api/osint/lookup?q=example.com",
        "/api/osint/deep-scan?q=example.com",
        "/api/osint/cases",
        "/api/osint/tools-status",
        "/api/reach",
      ]) {
        assert.equal((await httpReq(port, "GET", reqPath)).status, 404, `Expected 404 for ${reqPath} on KYC app`);
      }
      assert.equal((await httpReq(port, "POST", "/api/osint/exif", { base64: "" })).status, 404);
    });
  });

  it("2. appMode=osint serves isolated OSINT UI on / and /osint and returns 404 on KYC/AIDD endpoints", async () => {
    await withStandaloneApp("osint", async (port) => {
      const root = await httpReq(port, "GET", "/");
      assert.equal(root.status, 200);
      assert.equal(root.text.includes('data-tepegoz-surface="osint" data-tepegoz-isolated="1"'), true);
      assert.equal(root.headers["content-security-policy"], buildHtmlCsp(TEPEGOZ_OSINT_STANDALONE_HTML));

      const osint = await httpReq(port, "GET", "/osint");
      assert.equal(osint.status, 200);

      const st = await httpReq(port, "GET", "/api/status");
      assert.equal(st.status, 200);
      assert.equal(st.json.appMode, "osint");
      assert.deepEqual(st.json.surfaces, ["/osint"]);

      // OSINT APIs work
      assert.equal((await httpReq(port, "GET", "/api/osint")).status, 200);
      assert.equal((await httpReq(port, "GET", "/api/osint/tools-status")).status, 200);

      // KYC/AIDD static + dynamic routes & combined surfaces must 404
      for (const reqPath of [
        "/kyc",
        "/tepegoz",
        "/api/aidd/dossiers",
        "/api/aidd/kyc-advisory/catalog",
        "/api/aidd/cases",
        "/api/aidd/export/nonexistent",
      ]) {
        assert.equal((await httpReq(port, "GET", reqPath)).status, 404, `Expected 404 for ${reqPath} on OSINT app`);
      }
    });
  });

  it("3. runs standalone KYC & OSINT apps simultaneously without conflict and validates launchers & CSP/vm.Script", async () => {
    assert.equal(resolveAppMode({}, {}), "all");
    assert.equal(resolveAppMode({ appMode: "KYC" }, {}), "kyc");
    assert.equal(resolveAppMode({}, { TEPEGOZ_APP_MODE: "osint" }), "osint");

    const kycDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m34-sim-kyc-"));
    const osintDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m34-sim-osint-"));
    const kycApp = createApp({ appMode: "kyc", baseDir: kycDir, port: 0, host: "127.0.0.1" });
    const osintApp = createApp({ appMode: "osint", baseDir: osintDir, port: 0, host: "127.0.0.1" });
    try {
      await Promise.all([kycApp.start(), osintApp.start()]);
      const [sKyc, sOsint] = await Promise.all([
        httpReq(kycApp.getPort(), "GET", "/api/status"),
        httpReq(osintApp.getPort(), "GET", "/api/status"),
      ]);
      assert.equal(sKyc.json.appMode, "kyc");
      assert.equal(sOsint.json.appMode, "osint");
      assert.notEqual(kycApp.getPort(), osintApp.getPort());
    } finally {
      await Promise.all([kycApp.stop().catch(() => {}), osintApp.stop().catch(() => {})]);
      fs.rmSync(kycDir, { recursive: true, force: true });
      fs.rmSync(osintDir, { recursive: true, force: true });
    }

    const batKyc = fs.readFileSync(path.join(REPO_ROOT, "Baslat-Kurumsal-Uyum-4546.bat"), "utf8");
    const batOsint = fs.readFileSync(path.join(REPO_ROOT, "Baslat-Dijital-Iz-4547.bat"), "utf8");
    assert.equal(batKyc.includes("TEPEGOZ_APP_MODE=kyc"), true);
    assert.equal(batKyc.includes("PORT=4546"), true);
    assert.equal(batOsint.includes("TEPEGOZ_APP_MODE=osint"), true);
    assert.equal(batOsint.includes("PORT=4547"), true);

    for (const [label, html] of [
      ["workbench", TEPEGOZ_WORKBENCH_HTML],
      ["kyc-standalone", TEPEGOZ_KYC_STANDALONE_HTML],
      ["osint-standalone", TEPEGOZ_OSINT_STANDALONE_HTML],
    ]) {
      assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(html), false, `${label} unsafe DOM sink`);
      const m = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
      assert.equal(m.length, 1, `${label} script block`);
      assert.doesNotThrow(() => new vm.Script(m[0][1], { filename: `${label}.js` }));
    }
  });
});
