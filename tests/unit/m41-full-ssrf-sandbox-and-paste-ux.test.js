"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const path = require("node:path");
const vm = require("node:vm");

const agentReachKb = require("../../src/ai/agent-reach-kb");
const osintLive = require("../../src/ai/osint-live");
const osintTruth = require("../../src/ai/osint-truth-engine");
const { buildHtmlCsp } = require("../../src/api/router");
const {
  TEPEGOZ_WORKBENCH_HTML,
  TEPEGOZ_KYC_STANDALONE_HTML,
  TEPEGOZ_OSINT_STANDALONE_HTML,
} = require("../../src/api/tepegoz-workbench");

describe("M41: Full SSRF Redirect, Stream Cap, Python Sandbox & 0-Click Paste/Drop UX", () => {
  it("1. blocks SSRF redirects in agentReachKb.fetchWithTimeout and allows public HTTPS redirects", async () => {
    await assert.rejects(
      () =>
        agentReachKb.fetchWithTimeout("https://example.com/", {}, async () => ({
          status: 302,
          headers: { get: (k) => (k.toLowerCase() === "location" ? "http://127.0.0.1:4546/api/audit" : null) },
        })),
      (err) => err.code === agentReachKb.ERROR_CODES.SSRF_BLOCKED
    );

    const okRes = await agentReachKb.fetchWithTimeout("https://example.com/", {}, async (url) => {
      if (url === "https://example.com/") {
        return {
          status: 301,
          headers: { get: (k) => (k.toLowerCase() === "location" ? "https://www.example.com/ok" : null) },
        };
      }
      return { ok: true, status: 200, url };
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.url, "https://www.example.com/ok");
  });

  it("2. enforces streaming byte cap in agentReachKb.readBoundedText without buffering full payload", async () => {
    let cancelCalled = false;
    const hugeStreamRes = {
      body: {
        getReader() {
          let reads = 0;
          return {
            async read() {
              reads += 1;
              if (reads <= 3) return { done: false, value: new Uint8Array(512) };
              return { done: true };
            },
            async cancel() {
              cancelCalled = true;
            },
          };
        },
      },
    };
    await assert.rejects(
      () => agentReachKb.readBoundedText(hugeStreamRes, 1024),
      (err) => err.code === agentReachKb.ERROR_CODES.UPSTREAM_BROKEN
    );
    assert.equal(cancelCalled, true);
  });

  it("3. blocks SSRF redirects in osintLive.fetchJsonCapped and fetchTextCapped", async () => {
    const evilFetch = async () => ({
      ok: false,
      status: 302,
      headers: { get: (k) => (k.toLowerCase() === "location" ? "http://169.254.169.254/latest/meta-data/" : null) },
    });
    const jRes = await osintLive.fetchJsonCapped("https://api.github.com/users/octocat", { fetchFn: evilFetch });
    assert.equal(jRes.ok, false);
    assert.match(String(jRes.error || ""), /SSRF engeli/i);

    const tRes = await osintLive.fetchTextCapped("https://api.github.com/users/octocat", { fetchFn: evilFetch });
    assert.equal(tRes.ok, false);
    assert.match(String(tRes.error || ""), /SSRF engeli/i);
  });

  it("4. isolates Python subprocess env and validates --exif-file inside temp tepegoz_exif_* dir", (t) => {
    const env = osintTruth.buildMinimalPythonEnv({
      SystemRoot: "C:\\Windows",
      TEMP: "C:\\Temp",
      PATH: "C:\\Python312",
      OPENAI_API_KEY: "sk-hidden",
      GITHUB_TOKEN: "ghp-hidden",
      TEPEGOZ_SECRET: "secret-hidden",
    });
    assert.equal(env.SystemRoot, "C:\\Windows");
    assert.equal(env.PYTHONIOENCODING, "utf-8");
    assert.equal(env.OPENAI_API_KEY, undefined);
    assert.equal(env.GITHUB_TOKEN, undefined);
    assert.equal(env.TEPEGOZ_SECRET, undefined);

    const pythonBin = process.env.ARGUS_PYTHON_BIN || "python";
    const workerPath = path.resolve(__dirname, "../../src/ai/osint-deep-worker.py");
    const repoPkg = path.resolve(__dirname, "../../package.json");
    const pyCheck = spawnSync(pythonBin, ["-u", workerPath, "--exif-file", repoPkg], {
      encoding: "utf8",
      windowsHide: true,
    });
    if (pyCheck.error) {
      t.skip("Python executable not available in environment");
      return;
    }
    assert.equal(pyCheck.status, 1);
    const out = JSON.parse(String(pyCheck.stdout || "{}").trim());
    assert.equal(out.ok, false);
    assert.match(String(out.error || ""), /Gecersiz EXIF gecici dosya yolu/i);
  });

  it("5. exposes global Ctrl+V paste, full-window drop, OSINT dropzone, strict CSP & valid vm.Script", () => {
    for (const hook of [
      "function analyzeQuickOsintExifFile(",
      'document.addEventListener("paste"',
      'window.addEventListener("drop"',
      "Ctrl+V",
      "osintExifQuickZone.addEventListener",
    ]) {
      assert.ok(TEPEGOZ_WORKBENCH_HTML.includes(hook), `Missing M41 UX hook: ${hook}`);
    }
    for (const [name, html] of [
      ["all", TEPEGOZ_WORKBENCH_HTML],
      ["kyc-standalone", TEPEGOZ_KYC_STANDALONE_HTML],
      ["osint-standalone", TEPEGOZ_OSINT_STANDALONE_HTML],
    ]) {
      assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(html), false, `${name} unsafe DOM sink`);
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
