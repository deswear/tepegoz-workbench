"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const vm = require("node:vm");

const osintTruth = require("../../src/ai/osint-truth-engine");
const aiddSanctions = require("../../src/ai/aidd-sanctions");
const documentIntake = require("../../src/ai/aidd-document-intake");
const { buildHtmlCsp } = require("../../src/api/router");
const {
  TEPEGOZ_WORKBENCH_HTML,
  TEPEGOZ_KYC_STANDALONE_HTML,
  TEPEGOZ_OSINT_STANDALONE_HTML,
} = require("../../src/api/tepegoz-workbench");
const { createApp } = require("../../server");

function httpReq({ port, path: reqPath, method = "GET", body = null }) {
  return new Promise((resolve, reject) => {
    const b = body ? Buffer.from(body, "utf8") : null;
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port,
        path: reqPath,
        method,
        headers: b ? { "Content-Type": "application/json", "Content-Length": b.length } : {},
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try {
            json = text ? JSON.parse(text) : null;
          } catch {}
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      }
    );
    req.on("error", reject);
    if (b) req.write(b);
    req.end();
  });
}

describe("M40: SSRF Redirect Guard, Subprocess Env Isolation, OSINT Rate/Audit & Simpler UX", () => {
  it("1. blocks SSRF redirects in runWebCheckStage and permits public HTTPS redirects", async () => {
    const evilRedirectFetch = async (url) => {
      if (String(url).startsWith("https://example.com")) {
        return {
          ok: false,
          status: 302,
          headers: { get: (k) => (k.toLowerCase() === "location" ? "http://127.0.0.1:4546/api/audit" : null) },
        };
      }
      throw new Error("Should never fetch redirected internal IP");
    };
    const blocked1 = await osintTruth.runWebCheckStage("example.com", evilRedirectFetch);
    assert.equal(blocked1.ok, false);
    assert.match(String(blocked1.error || ""), /SSRF engeli/i);

    const metadataRedirectFetch = async () => ({
      ok: false,
      status: 302,
      headers: { get: (k) => (k.toLowerCase() === "location" ? "http://169.254.169.254/latest/meta-data/" : null) },
    });
    const blocked2 = await osintTruth.runWebCheckStage("example.com", metadataRedirectFetch);
    assert.equal(blocked2.ok, false);
    assert.match(String(blocked2.error || ""), /SSRF engeli/i);

    const publicRedirectFetch = async (url) => {
      if (url === "https://example.com/") {
        return {
          ok: false,
          status: 301,
          headers: { get: (k) => (k.toLowerCase() === "location" ? "https://www.example.com/" : null) },
        };
      }
      if (url.endsWith("/robots.txt") || url.endsWith("/.well-known/security.txt")) {
        return { ok: false, status: 404, text: async () => "" };
      }
      return {
        ok: true,
        status: 200,
        url,
        headers: { get: (k) => (k.toLowerCase() === "x-content-type-options" ? "nosniff" : null) },
      };
    };
    const okRes = await osintTruth.runWebCheckStage("example.com", publicRedirectFetch);
    assert.equal(okRes.ok, true);
    assert.equal(okRes.finalUrl, "https://www.example.com/");
  });

  it("2. blocks unsafe/private redirects in aiddSanctions.fetchFeedText while allowing safe HTTPS redirects", async () => {
    const feedUrl = aiddSanctions.OFFICIAL_FEEDS.OFAC_SDN_PRIM;

    const unsafeLoopback = await aiddSanctions.fetchFeedText(feedUrl, {
      fetchFn: async () => ({
        ok: false,
        status: 302,
        headers: { get: (k) => (k.toLowerCase() === "location" ? "http://127.0.0.1/evil.csv" : null) },
      }),
    });
    assert.equal(unsafeLoopback.ok, false);
    assert.match(String(unsafeLoopback.error || ""), /SSRF engeli/i);

    const unsafePlainHttp = await aiddSanctions.fetchFeedText(feedUrl, {
      fetchFn: async () => ({
        ok: false,
        status: 302,
        headers: { get: (k) => (k.toLowerCase() === "location" ? "http://example.com/sdn.csv" : null) },
      }),
    });
    assert.equal(unsafePlainHttp.ok, false);
    assert.match(String(unsafePlainHttp.error || ""), /SSRF engeli/i);

    const safeHttps = await aiddSanctions.fetchFeedText(feedUrl, {
      fetchFn: async (u) => {
        if (u === feedUrl) {
          return {
            ok: false,
            status: 302,
            headers: { get: (k) => (k.toLowerCase() === "location" ? "https://sanctionslistservice.ofac.treas.gov/sdn.csv" : null) },
          };
        }
        return { ok: true, status: 200, text: async () => "row1\n" };
      },
    });
    assert.equal(safeHttps.ok, true);
    assert.equal(safeHttps.text, "row1\n");
  });

  it("3. strips secrets from WinRT PowerShell subprocess env while retaining runtime keys", () => {
    const cleanEnv = documentIntake.buildMinimalWinrtEnv({
      SystemRoot: "C:\\Windows",
      TEMP: "C:\\Temp",
      PATH: "C:\\Windows\\System32",
      OPENAI_API_KEY: "sk-secret",
      AWS_SECRET_ACCESS_KEY: "aws-secret",
      TEPEGOZ_TEST_SECRET: "top-secret",
    });
    assert.equal(cleanEnv.SystemRoot, "C:\\Windows");
    assert.equal(cleanEnv.TEMP, "C:\\Temp");
    assert.equal(cleanEnv.PATH, "C:\\Windows\\System32");
    assert.equal(cleanEnv.OPENAI_API_KEY, undefined);
    assert.equal(cleanEnv.AWS_SECRET_ACCESS_KEY, undefined);
    assert.equal(cleanEnv.TEPEGOZ_TEST_SECRET, undefined);
  });

  it("4. audits /api/osint/keys without secret leakage and rate-limits /api/osint/lookup without blocking jobId polling", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m40-osint-"));
    const app = createApp({
      port: 0,
      host: "127.0.0.1",
      enableInstanceLock: false,
      dataDir: tmpDir,
      appMode: "osint",
    });
    try {
      const started = await app.start(0);
      const port = started.port;

      const keySave = await httpReq({
        port,
        path: "/api/osint/keys",
        method: "POST",
        body: JSON.stringify({ provider: "__m40_test_provider__", apiKey: "MY-ULTRA-SECRET-SHODAN-KEY-999" }),
      });
      assert.equal(keySave.status, 400);

      const auditRes = await httpReq({ port, path: "/api/audit?limit=10" });
      assert.equal(auditRes.status, 200);
      assert.equal(auditRes.text.includes("MY-ULTRA-SECRET-SHODAN-KEY-999"), false);
      assert.ok(
        auditRes.json?.entries?.some(
          (e) =>
            e.tool === "osint_api_key_save" &&
            e.reason === "__m40_test_provider__" &&
            e.decision === "rejected"
        )
      );

      // Poll nonexistent jobId 20 times -> never blocked by start rate limit (always 404)
      for (let i = 0; i < 20; i += 1) {
        const poll = await httpReq({ port, path: "/api/osint/deep-scan?jobId=missing-job-123" });
        assert.equal(poll.status, 404);
      }

      // Exceed lookup rate limit (30/min) -> 429 + Retry-After
      let got429 = false;
      for (let i = 0; i < 35; i += 1) {
        const lk = await httpReq({ port, path: "/api/osint/lookup?target=" });
        if (lk.status === 429) {
          got429 = true;
          assert.ok(lk.headers["retry-after"]);
          break;
        }
      }
      assert.equal(got429, true);
    } finally {
      await app.stop();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("5. hides idle intent badge, puts search/drop before status footer, and preserves strict CSP & vm.Script", () => {
    assert.ok(TEPEGOZ_WORKBENCH_HTML.includes('<span class="badge hidden" id="universalIntentBadge">'));
    const searchIdx = TEPEGOZ_WORKBENCH_HTML.indexOf('id="universalInput"');
    const docIdx = TEPEGOZ_WORKBENCH_HTML.indexOf('id="docUploadZone"');
    const footerStatusIdx = TEPEGOZ_WORKBENCH_HTML.indexOf('id="universalLiveStatusBar"');
    assert.ok(searchIdx > 0 && docIdx > searchIdx && footerStatusIdx > docIdx);

    for (const [name, html] of [
      ["all", TEPEGOZ_WORKBENCH_HTML],
      ["kyc-standalone", TEPEGOZ_KYC_STANDALONE_HTML],
      ["osint-standalone", TEPEGOZ_OSINT_STANDALONE_HTML],
    ]) {
      assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(html), false, `${name} unsafe sink`);
      const noScript = html.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, "");
      assert.equal(/\bon[a-z]+\s*=/i.test(noScript), false, `${name} inline on*=`);
      const csp = buildHtmlCsp(html);
      const scriptSrc = csp.split(";").map((s) => s.trim()).find((s) => s.startsWith("script-src ")) || "";
      assert.equal(scriptSrc.includes("'sha256-"), true, `${name} sha256 CSP`);
      assert.equal(scriptSrc.includes("'unsafe-inline'"), false, `${name} unsafe-inline disallowed`);
      const m = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
      assert.equal(m.length, 1);
      assert.doesNotThrow(() => new vm.Script(m[0][1], { filename: `${name}.js` }));
    }
  });
});
