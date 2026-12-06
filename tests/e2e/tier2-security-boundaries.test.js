"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const { startIsolatedServer } = require("./helpers/harness");

function rawGetStatus(port, rawPath) {
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: "127.0.0.1", port, path: rawPath, method: "GET", agent: false }, (res) => {
      res.resume();
      res.on("end", () => resolve(res.statusCode));
    });
    req.on("error", reject);
    req.end();
  });
}

describe("Tier 2 E2E — Security Boundaries (SSRF, Traversal, XSS Export, Demo Mode)", () => {
  it("blocks SSRF/metachar corp-recon inputs, dossier path traversal, and escapes XSS in exported HTML", async (t) => {
    const srv = await startIsolatedServer({ t });

    for (const bad of ["localhost", "127.0.0.1", "169.254.169.254", "10.0.0.1", "corp.local", "example.com;whoami"]) {
      const r = await srv.request("/api/osint/corp-recon", {
        method: "POST",
        body: { domain: bad },
      });
      assert.equal(r.status, 400, `Expected 400 for ${bad}`);
      assert.equal(r.json?.ok, false);
    }

    assert.equal(await rawGetStatus(srv.port, "/api/aidd/dossiers/../etc/export"), 400);
    assert.equal((await srv.request("/api/aidd/dossiers/..%2Fetc/export")).status, 400);
    assert.equal((await srv.request("/api/aidd/dossiers/bad!id/export")).status, 400);
    assert.equal((await srv.request("/api/aidd/dossiers/AIDD-20261204-FFFFFF/export")).status, 404);
    assert.equal((await srv.request("/api/aidd/dossiers/AIDD-20261204-FFFFFF/export?format=exe")).status, 400);

    const xssExport = await srv.request("/api/aidd/export", {
      method: "POST",
      body: {
        format: "html",
        dossier: {
          dossierId: "AIDD-20261204-XSS001",
          companyName: `Acme <script>alert(1)</script>`,
          overallScore: 55,
          riskTier: "MEDIUM",
          decision: "STANDARD_DUE_DILIGENCE_CDD",
          adverseMediaPep: {
            pepMatches: [],
            adverseHits: [{ eventCode: "REG", stageCode: "INV", rdcScore: 40, source: "T", title: "Link", url: "javascript:alert(1)" }],
          },
        },
      },
    });
    assert.equal(xssExport.status, 200);
    assert.equal(xssExport.headers["x-content-type-options"], "nosniff");
    assert.ok(String(xssExport.headers["content-security-policy"]).includes("default-src 'none'"));
    assert.equal(/<script\b/i.test(xssExport.text), false);
    assert.equal(/<[a-z][^>]*\bon[a-z]+\s*=/i.test(xssExport.text), false);
    assert.equal(/href\s*=\s*["']\s*javascript:/i.test(xssExport.text), false);
    assert.ok(xssExport.text.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
  });

  it("enforces ARGUS_DEMO_MODE=1 with 403 across all M18/M19 endpoints", async (t) => {
    const srv = await startIsolatedServer({
      t,
      env: { ARGUS_DEMO_MODE: "1" },
    });

    assert.equal((await srv.request("/")).status, 200);
    assert.equal((await srv.request("/api/status")).status, 200);
    assert.equal((await srv.request("/api/osint/corp-recon", { method: "POST", body: { domain: "example.com" } })).status, 403);
    assert.equal((await srv.request("/api/aidd/dossiers/AIDD-20261204-AAAAAA/export")).status, 403);
    assert.equal((await srv.request("/api/aidd/export", { method: "POST", body: { dossier: { companyName: "X" }, format: "html" } })).status, 403);
    assert.equal((await srv.request("/api/aidd/dossiers/compare", { method: "POST", body: { baseId: "AIDD-20261204-AAAAAA", targetId: "AIDD-20261204-BBBBBB" } })).status, 403);
    assert.equal((await srv.request("/api/aidd/assess", { method: "POST", body: { companyName: "X" } })).status, 403);
  });
});
