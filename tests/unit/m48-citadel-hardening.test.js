"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");

const { buildHtmlCsp, createRouter } = require("../../src/api/router");
const {
  TEPEGOZ_WORKBENCH_HTML,
  TEPEGOZ_KYC_HTML,
  TEPEGOZ_OSINT_HTML,
  TEPEGOZ_KYC_STANDALONE_HTML,
  TEPEGOZ_OSINT_STANDALONE_HTML,
} = require("../../src/api/tepegoz-workbench");
const osintTruth = require("../../src/ai/osint-truth-engine");
const aiddCases = require("../../src/ai/aidd-cases");
const auditLog = require("../../src/core/audit-log");
const { ArgusEventBus } = require("../../src/core/event-bus");

function rawHttpReq({ port, path: reqPath, method = "GET", headers = {} }) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port,
        path: reqPath,
        method,
        headers,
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
    req.end();
  });
}

describe("M48: Citadel Hardening", () => {
  it("1. enforces zero unsafe-inline in BOTH script-src and style-src across all 5 surfaces + no-store + X-DNS-Prefetch-Control", async () => {
    const surfaces = [
      ["all", TEPEGOZ_WORKBENCH_HTML],
      ["kyc", TEPEGOZ_KYC_HTML],
      ["osint", TEPEGOZ_OSINT_HTML],
      ["kyc-standalone", TEPEGOZ_KYC_STANDALONE_HTML],
      ["osint-standalone", TEPEGOZ_OSINT_STANDALONE_HTML],
    ];
    for (const [name, html] of surfaces) {
      const csp = buildHtmlCsp(html);
      const parts = csp.split(";").map((s) => s.trim());
      const scriptSrc = parts.find((p) => p.startsWith("script-src ")) || "";
      const styleSrc = parts.find((p) => p.startsWith("style-src ")) || "";
      assert.equal(csp.includes("'unsafe-inline'"), false, `${name} CSP still contains unsafe-inline: ${csp}`);
      assert.equal(scriptSrc.includes("'sha256-"), true, `${name} script-src missing sha256`);
      assert.equal(styleSrc.includes("'sha256-"), true, `${name} style-src missing sha256`);
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m48-hdr-"));
    const srv = http.createServer(
      createRouter({ appMode: "kyc", dataDir: tmpDir, eventBus: new ArgusEventBus() })
    );
    try {
      await new Promise((r) => srv.listen(0, "127.0.0.1", r));
      const { port } = srv.address();
      const home = await rawHttpReq({ port, path: "/", headers: { Host: `127.0.0.1:${port}` } });
      assert.equal(home.status, 200);
      assert.equal(home.headers["cache-control"], "no-store");
      assert.equal(home.headers["x-dns-prefetch-control"], "off");
      assert.equal(String(home.headers["content-security-policy"] || "").includes("'unsafe-inline'"), false);
    } finally {
      await new Promise((r) => srv.close(r));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("2. enforces DNS rebinding Host guard before 404/OPTIONS even when securityGuard is omitted", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m48-dns-"));
    const srv = http.createServer(
      createRouter({ appMode: "kyc", dataDir: tmpDir, eventBus: new ArgusEventBus() })
    );
    try {
      await new Promise((r) => srv.listen(0, "127.0.0.1", r));
      const { port } = srv.address();

      const evilGet = await rawHttpReq({ port, path: "/", headers: { Host: "evil.attacker.com" } });
      assert.equal(evilGet.status, 403);

      const evil404 = await rawHttpReq({ port, path: "/nonexistent-probe", headers: { Host: "evil.attacker.com" } });
      assert.equal(evil404.status, 403);

      const evilOptions = await rawHttpReq({
        port,
        path: "/api/aidd/screen",
        method: "OPTIONS",
        headers: { Host: "evil.attacker.com" },
      });
      assert.equal(evilOptions.status, 403);

      const foreignOpt = await rawHttpReq({
        port,
        path: "/api/aidd/screen",
        method: "OPTIONS",
        headers: { Host: `127.0.0.1:${port}`, Origin: "https://evil.example" },
      });
      assert.equal(foreignOpt.status, 403);
    } finally {
      await new Promise((r) => srv.close(r));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("3. isolates osint-truth-engine vault and cases paths via TEPEGOZ_DATA_DIR", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m48-osint-iso-"));
    const prevTepegozDir = process.env.TEPEGOZ_DATA_DIR;
    try {
      process.env.TEPEGOZ_DATA_DIR = tmpDir;
      assert.equal(osintTruth.resolveOsintDataDir(), path.resolve(tmpDir));

      const mockDpapi = (_action, b64) => `mock-${b64}`;
      const saved = osintTruth.saveOsintApiKey("virustotal", "vt-m48-test-key-12345", { dpapiRunner: mockDpapi });
      assert.equal(saved.ok, true);
      assert.equal(fs.existsSync(path.join(tmpDir, "osint-keys.vault.json")), true);
    } finally {
      if (prevTepegozDir === undefined) delete process.env.TEPEGOZ_DATA_DIR;
      else process.env.TEPEGOZ_DATA_DIR = prevTepegozDir;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("4. enforces capacity caps on AIDD cases, evidence, and watchlist items", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m48-caps-"));
    try {
      const c1 = aiddCases.createCase({ subjectName: "Cap Entity 1" }, { dataDir: tmpDir, maxCases: 1 });
      assert.throws(
        () => aiddCases.createCase({ subjectName: "Cap Entity 2" }, { dataDir: tmpDir, maxCases: 1 }),
        (err) => err && err.code === "CASE_LIMIT_EXCEEDED"
      );

      aiddCases.addCaseEvidence(c1.id, { title: "Ev 1" }, { dataDir: tmpDir, maxEvidence: 1 });
      assert.throws(
        () => aiddCases.addCaseEvidence(c1.id, { title: "Ev 2" }, { dataDir: tmpDir, maxEvidence: 1 }),
        (err) => err && err.code === "CASE_LIMIT_EXCEEDED"
      );

      aiddCases.addWatchlistItem({ name: "Watch 1" }, { dataDir: tmpDir, maxItems: 1 });
      assert.throws(
        () => aiddCases.addWatchlistItem({ name: "Watch 2" }, { dataDir: tmpDir, maxItems: 1 }),
        (err) => err && err.code === "WATCHLIST_LIMIT_EXCEEDED"
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("5. strips control characters, handles circular/BigInt args, and verifies hash chain safely in audit-log", () => {
    const circular = { big: 12345678901234567890n };
    circular.self = circular;

    const e1 = auditLog.buildEntry(
      null,
      {
        tool: "test_tool\r\nFAKE_LOG",
        decision: "ok\x00",
        reason: "line1\nline2",
        args: circular,
      },
      1700000000000
    );
    assert.equal(/[\x00-\x1F\x7F]/.test(e1.tool + e1.decision + e1.reason), false);
    assert.match(e1.hash, /^[a-f0-9]{64}$/);
    assert.equal(auditLog.verifyChain([e1]).ok, true);

    assert.equal(auditLog.verifyChain([null]).ok, false);
    const badHash = { ...e1, hash: "z".repeat(64) };
    assert.equal(auditLog.verifyChain([badHash]).ok, false);
    const tamperedHash = { ...e1, hash: e1.hash.slice(0, -1) + (e1.hash.endsWith("0") ? "1" : "0") };
    assert.equal(auditLog.verifyChain([tamperedHash]).ok, false);
  });
});
