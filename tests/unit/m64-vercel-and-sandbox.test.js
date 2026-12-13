"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const vm = require("node:vm");

const { createApp } = require("../../server");
const { buildSandboxCsp, isDemoAllowed } = require("../../src/api/router");
const vercelHandler = require("../../api/index");

const ROOT = path.resolve(__dirname, "..", "..");

function saveEnv(keys) {
  const snap = {};
  for (const k of keys) {
    snap[k] = process.env[k];
  }
  return function restore() {
    for (const k of keys) {
      if (snap[k] === undefined) delete process.env[k];
      else process.env[k] = snap[k];
    }
  };
}

describe("M64: Vercel Serverless Entrypoint & Zero-Egress Self-Serve Compliance Sandbox", () => {
  it("1. ships valid vercel.json, createApp().init(), and zero-dependency api/index.js serverless handler", async () => {
    const vercelConfigPath = path.join(ROOT, "vercel.json");
    assert.equal(fs.existsSync(vercelConfigPath), true, "vercel.json must exist");
    const vercelCfg = JSON.parse(fs.readFileSync(vercelConfigPath, "utf8"));
    assert.equal(vercelCfg.version, 2);
    assert.ok(Array.isArray(vercelCfg.rewrites) && vercelCfg.rewrites.length >= 1);
    assert.equal(vercelCfg.rewrites[0].destination, "/api/index");

    const apiIndexSrc = fs.readFileSync(path.join(ROOT, "api", "index.js"), "utf8");
    const requires = [...apiIndexSrc.matchAll(/require\(\s*["']([^"']+)["']\s*\)/g)].map((m) => m[1]);
    for (const reqName of requires) {
      assert.ok(
        reqName === "fs" || reqName === "path" || reqName.startsWith("../") || reqName.startsWith("./"),
        `api/index.js must not import external dependencies: ${reqName}`
      );
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m64-vercel-"));
    const restoreEnv = saveEnv([
      "TEPEGOZ_DATA_DIR",
      "ARGUS_DATA_DIR",
      "ARGUS_TRUST_PROXY",
      "TEPEGOZ_ALLOW_ANY_HOST",
      "ARGUS_DEMO_MODE",
      "TEPEGOZ_DEMO_MODE",
      "TEPEGOZ_SANDBOX_DEMO",
    ]);

    let srv = null;
    try {
      delete process.env.ARGUS_TRUST_PROXY;
      delete process.env.TEPEGOZ_ALLOW_ANY_HOST;
      delete process.env.ARGUS_DEMO_MODE;
      delete process.env.TEPEGOZ_DEMO_MODE;
      delete process.env.TEPEGOZ_SANDBOX_DEMO;
      process.env.TEPEGOZ_DATA_DIR = tmpDir;

      vercelHandler.resetServerlessApp();
      srv = http.createServer((req, res) => vercelHandler(req, res));
      await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
      const port = srv.address().port;
      const base = `http://127.0.0.1:${port}`;

      // Verify GET /api/status works with custom Vercel Host header
      const statusRes = await fetch(`${base}/api/status`, {
        headers: { Host: "tepegoz-workbench.vercel.app" },
      });
      assert.equal(statusRes.status, 200);
      const statusBody = await statusRes.json();
      assert.equal(statusBody.ok, true);
      assert.equal(statusBody.demoMode, true);
      assert.equal(process.env.ARGUS_TRUST_PROXY, "1");
      assert.equal(process.env.TEPEGOZ_ALLOW_ANY_HOST, "1");
      assert.equal(process.env.ARGUS_DEMO_MODE, "1");
      assert.equal(process.env.TEPEGOZ_SANDBOX_DEMO, "1");

      // Verify direct /api/index normalizes to /
      const rootViaApiIdx = await fetch(`${base}/api/index`, {
        headers: { Host: "tepegoz-workbench.vercel.app" },
      });
      assert.equal(rootViaApiIdx.status, 200);
      const rootHtml = await rootViaApiIdx.text();
      assert.ok(rootHtml.includes("Güvenlik Vitrini"));

      // Verify GET /sandbox succeeds in demo mode via Vercel handler with strict zero-egress CSP
      const sandboxRes = await fetch(`${base}/sandbox`, {
        headers: { Host: "tepegoz-workbench.vercel.app" },
      });
      assert.equal(sandboxRes.status, 200);
      const sandboxCsp = sandboxRes.headers.get("content-security-policy") || "";
      assert.ok(sandboxCsp.includes("default-src 'none'"));
      assert.ok(sandboxCsp.includes("connect-src 'none'"));
      assert.equal(sandboxCsp.includes("'unsafe-inline'"), false);
      const sandboxBody = await sandboxRes.text();
      assert.ok(sandboxBody.includes("TEPEGÖZ"));

      // Verify mutating internal endpoint remains locked (403) in demo mode
      const blockedRes = await fetch(`${base}/api/aidd/assess`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Host: "tepegoz-workbench.vercel.app",
          Origin: "http://tepegoz-workbench.vercel.app",
        },
        body: JSON.stringify({ companyName: "Test" }),
      });
      assert.equal(blockedRes.status, 403);

      // Verify explicit ARGUS_DEMO_MODE=0 opt-out is respected
      process.env.ARGUS_DEMO_MODE = "0";
      vercelHandler.applyServerlessDefaults(process.env);
      assert.equal(process.env.ARGUS_DEMO_MODE, "0");
    } finally {
      vercelHandler.resetServerlessApp();
      restoreEnv();
      if (srv) {
        await new Promise((resolve) => srv.close(resolve));
      }
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("2. enforces byte-exact LF-normalized SHA-256 CSP, zero unsafe DOM sinks, and bilingual compliance engines in index.html", async () => {
    assert.equal(isDemoAllowed("GET", "/sandbox"), true);
    assert.equal(isDemoAllowed("HEAD", "/sandbox"), true);

    const indexPath = path.join(ROOT, "index.html");
    assert.equal(fs.existsSync(indexPath), true, "Root index.html must exist for GitHub Pages");

    const rawHtml = fs.readFileSync(indexPath, "utf8");
    assert.equal(rawHtml.includes("\r"), false, "index.html must be LF-normalized (no CRLF)");
    const lfHtml = rawHtml.replace(/\r\n?/g, "\n");

    const styleBlocks = [...lfHtml.matchAll(/<style>([\s\S]*?)<\/style>/g)];
    const scriptBlocks = [...lfHtml.matchAll(/<script>([\s\S]*?)<\/script>/g)];
    assert.equal(styleBlocks.length, 1, "index.html must contain exactly one inline <style> block");
    assert.equal(scriptBlocks.length, 1, "index.html must contain exactly one inline <script> block");

    const styleContent = styleBlocks[0][1];
    const scriptContent = scriptBlocks[0][1];

    // Syntax check embedded JS
    assert.doesNotThrow(() => new vm.Script(scriptContent, { filename: "index.html" }));

    const styleHash = crypto.createHash("sha256").update(styleContent, "utf8").digest("base64");
    const scriptHash = crypto.createHash("sha256").update(scriptContent, "utf8").digest("base64");

    const expectedMetaCsp =
      `default-src 'none'; script-src 'sha256-${scriptHash}'; style-src 'sha256-${styleHash}'; ` +
      "img-src 'self' data:; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';";

    const metaMatch = lfHtml.match(/<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"/i);
    assert.ok(metaMatch, "Missing <meta http-equiv=\"Content-Security-Policy\"> in index.html");
    assert.equal(metaMatch[1], expectedMetaCsp, "Meta CSP SHA-256 hashes must match LF-normalized script & style blocks byte-for-byte");

    // Verify router buildSandboxCsp matches the exact same hashes
    const headerCsp = buildSandboxCsp(lfHtml);
    assert.ok(headerCsp.includes(`script-src 'sha256-${scriptHash}'`));
    assert.ok(headerCsp.includes(`style-src 'sha256-${styleHash}'`));
    assert.ok(headerCsp.includes("connect-src 'none'"));
    assert.ok(headerCsp.includes("default-src 'none'"));

    // Zero unsafe sinks, inline attributes, banned CSS, or personal paths
    assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(lfHtml), false, "Unsafe DOM sink found");
    assert.equal(/document\.write/.test(lfHtml), false, "document.write found");
    assert.equal(/\beval\s*\(|new\s+Function\b/.test(lfHtml), false, "eval / new Function found");
    assert.equal(/\bstyle\s*=/i.test(lfHtml), false, "Inline style= attribute found");
    assert.equal(/\bon[a-z]+\s*=/i.test(lfHtml), false, "Inline on*= handler found");
    assert.equal(/::-webkit-scrollbar/.test(styleContent), false, "::-webkit-scrollbar disallowed");

    const winUsersRe = new RegExp(["C:", "Users", ""].join("\\\\"), "i");
    const unixHomeRe = new RegExp(["", "home", ""].join("/"), "i");
    assert.equal(winUsersRe.test(lfHtml), false, "Hardcoded Windows user path found");
    assert.equal(unixHomeRe.test(lfHtml), false, "Hardcoded Unix home path found");

    // Verify all 4 cases + custom + domain compliance hooks
    const requiredHooks = [
      "caseBtn1",
      "caseBtn2",
      "caseBtn3",
      "caseBtn4",
      "caseBtnCustom",
      "langToggleBtn",
      "VICTIM_TARGET",
      "FP-THR",
      "FATF R.12",
      "FATF R.19",
      "trRef",
      "5549 S.K.",
      "pacs.008",
      "MT103",
      "FATCA F1/F2/F5",
      "OECD CRS C2/C5/R10",
    ];
    for (const hook of requiredHooks) {
      assert.ok(lfHtml.includes(hook), `index.html missing required sandbox capability hook: ${hook}`);
    }

    // Verify createApp().init() + GET /sandbox in non-demo mode as well
    const tmpAppDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m64-app-"));
    let app = null;
    try {
      app = createApp({ dataDir: tmpAppDir, port: 0, host: "127.0.0.1", enableInstanceLock: false, skipWarmup: true });
      assert.equal(typeof app.init, "function", "createApp must expose init()");
      await app.start();
      const res = await fetch(`http://127.0.0.1:${app.getPort()}/sandbox`);
      assert.equal(res.status, 200);
      assert.equal(res.headers.get("content-security-policy"), headerCsp);
    } finally {
      if (app) await app.stop();
      fs.rmSync(tmpAppDir, { recursive: true, force: true });
    }
  });
});
