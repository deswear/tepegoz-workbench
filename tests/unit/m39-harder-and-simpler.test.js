"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { PassThrough } = require("node:stream");
const vm = require("node:vm");

const { createSecurityGuard, isAllowedHost } = require("../../src/api/security");
const {
  createRouter,
  buildHtmlCsp,
  readJsonBody,
  BASELINE_SECURITY_HEADERS,
  MAX_URL_LENGTH,
  MAX_JSON_DEPTH,
  exceedsJsonDepth,
} = require("../../src/api/router");
const {
  TEPEGOZ_WORKBENCH_HTML,
  TEPEGOZ_KYC_STANDALONE_HTML,
  TEPEGOZ_OSINT_STANDALONE_HTML,
} = require("../../src/api/tepegoz-workbench");
const { createApp } = require("../../server");

function httpRawRequest({ port, path: reqPath = "/", method = "GET", headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const bodyBuf = body ? Buffer.from(body, "utf8") : null;
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port,
        path: reqPath,
        method,
        headers: {
          ...(bodyBuf ? { "Content-Type": "application/json", "Content-Length": bodyBuf.length } : {}),
          ...headers,
        },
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
    if (bodyBuf) req.write(bodyBuf);
    req.end();
  });
}

describe("M39: Harder Security (DNS Rebinding, URL/Depth Guards, 500 Masking, Headers) & Simpler UX", () => {
  it("1. blocks DNS-rebinding Host headers on localhost while allowing proxy Host forwarding", () => {
    const guard = createSecurityGuard();

    const evilHost = guard.authorizeRequest(
      { method: "GET", headers: { host: "evil.com:4546" }, socket: { remoteAddress: "127.0.0.1" } },
      "/api/status"
    );
    assert.equal(evilHost.ok, false);
    assert.equal(evilHost.status, 403);
    assert.match(evilHost.error, /DNS rebinding/i);

    const missingHost = guard.authorizeRequest(
      { method: "GET", headers: {}, socket: { remoteAddress: "127.0.0.1" } },
      "/api/status"
    );
    assert.equal(missingHost.ok, false);
    assert.equal(missingHost.status, 403);

    for (const h of ["127.0.0.1:4546", "localhost:4546", "[::1]:4546"]) {
      const ok = guard.authorizeRequest(
        { method: "GET", headers: { host: h }, socket: { remoteAddress: "127.0.0.1" } },
        "/api/status"
      );
      assert.equal(ok.ok, true, `Expected localhost Host ${h} to pass`);
    }

    assert.equal(
      isAllowedHost({ headers: { host: "argus.example" }, socket: { remoteAddress: "10.0.0.1" } }, 0),
      true
    );
  });

  it("2. enforces MAX_URL_LENGTH (414), rejects NUL/CRLF in URL (400), and enforces JSON depth cap (MAX_JSON_DEPTH)", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m39-url-"));
    const app = createApp({
      port: 0,
      host: "127.0.0.1",
      enableInstanceLock: false,
      dataDir: tmpDir,
      appMode: "kyc",
    });

    try {
      const started = await app.start(0);
      assert.equal(started.server.maxRequestsPerSocket, 200);

      assert.equal(BASELINE_SECURITY_HEADERS["Cross-Origin-Opener-Policy"], "same-origin");
      assert.equal(BASELINE_SECURITY_HEADERS["X-Permitted-Cross-Domain-Policies"], "none");

      const okRes = await httpRawRequest({ port: started.port, path: "/api/status" });
      assert.equal(okRes.status, 200);
      assert.equal(okRes.headers["cross-origin-opener-policy"], "same-origin");
      assert.equal(okRes.headers["x-permitted-cross-domain-policies"], "none");

      const badHostRes = await httpRawRequest({
        port: started.port,
        path: "/api/status",
        headers: { Host: "evil.example:4546" },
      });
      assert.equal(badHostRes.status, 403);

      const longUrlRes = await httpRawRequest({
        port: started.port,
        path: "/api/status?q=" + "a".repeat(MAX_URL_LENGTH + 20),
      });
      assert.equal(longUrlRes.status, 414);

      const nulUrlRes = await httpRawRequest({
        port: started.port,
        path: "/api/status?q=abc%00def",
      });
      assert.equal(nulUrlRes.status, 400);
    } finally {
      await app.stop();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    let deepObj = { leaf: 1 };
    for (let i = 0; i < MAX_JSON_DEPTH + 6; i += 1) {
      deepObj = { next: deepObj };
    }
    assert.equal(exceedsJsonDepth(deepObj, MAX_JSON_DEPTH), true);
    assert.equal(exceedsJsonDepth({ a: { b: { c: 1 } } }, MAX_JSON_DEPTH), false);

    const req = new PassThrough();
    const pending = readJsonBody(req);
    req.end(JSON.stringify(deepObj));
    await assert.rejects(pending, (err) => err.statusCode === 400 && /derinlik sınırı/i.test(err.message));
  });

  it("3. masks unhandled 500 internal error details from HTTP clients", async () => {
    const router = createRouter({
      appMode: "kyc",
      auditLog: {
        verify: () => {
          throw new Error("C:\\secret\\internal\\path\\token.json");
        },
        list: () => [],
      },
      getActivePort: () => 0,
    });
    const srv = http.createServer((req, res) => router(req, res));
    await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
    const port = srv.address().port;

    try {
      const res = await httpRawRequest({ port, path: "/api/audit" });
      assert.equal(res.status, 500);
      assert.equal(res.json?.ok, false);
      assert.equal(res.json?.error, "Sunucu içi hata oluştu.");
      assert.equal(res.text.includes("secret"), false);
      assert.equal(res.text.includes("token.json"), false);
    } finally {
      await new Promise((resolve) => srv.close(resolve));
    }
  });

  it("4. removes personal email PII, simplifies labels/hiding, keeps strict CSP & valid vm.Script", () => {
    for (const [name, html] of [
      ["all", TEPEGOZ_WORKBENCH_HTML],
      ["kyc-standalone", TEPEGOZ_KYC_STANDALONE_HTML],
      ["osint-standalone", TEPEGOZ_OSINT_STANDALONE_HTML],
    ]) {
      assert.equal(/@gmail\.com/i.test(html), false, `${name} must not leak personal Gmail address`);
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
    assert.ok(TEPEGOZ_WORKBENCH_HTML.includes("analist@example.com"));
    assert.ok(TEPEGOZ_WORKBENCH_HTML.includes('e.key === "/"'));
    assert.ok(TEPEGOZ_WORKBENCH_HTML.includes("universalSaveLedgerBtn.classList.toggle(\"hidden\", !ledgerPayload)"));
  });
});
