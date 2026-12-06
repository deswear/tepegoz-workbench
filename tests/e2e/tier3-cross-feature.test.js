"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { startIsolatedServer } = require("./helpers/harness");

describe("Tier 3 E2E — Cross-Feature Auth Guard & Live SSE Sync", () => {
  it("enforces PIN Bearer auth on M19 endpoints when localhost auth is enabled and accepts valid tokens", async (t) => {
    const srv = await startIsolatedServer({ t });

    const enable = await srv.request("/api/security", {
      method: "POST",
      body: { action: "enable", pin: "987654", requireLocalhostAuth: true },
    });
    assert.equal(enable.status, 200);
    assert.equal(enable.json?.ok, true);
    const token = enable.json?.token;
    assert.ok(typeof token === "string" && token.includes("."));

    // Unauthenticated calls must be rejected with 401
    assert.equal((await srv.request("/api/osint/corp-recon", { method: "POST", body: { domain: "example.com" } })).status, 401);
    assert.equal((await srv.request("/api/aidd/export", { method: "POST", body: { dossier: { companyName: "X" }, format: "bods" } })).status, 401);
    assert.equal((await srv.request("/api/aidd/dossiers/compare", { method: "POST", body: { baseId: "AIDD-20261204-AAA111", targetId: "AIDD-20261204-BBB222" } })).status, 401);
    assert.equal((await srv.request("/api/aidd/dossiers/AIDD-20261204-AAA111/export")).status, 401);

    // Authenticated requests succeed
    const authHeaders = { Authorization: `Bearer ${token}` };
    const bods = await srv.request("/api/aidd/export", {
      method: "POST",
      headers: authHeaders,
      body: {
        format: "bods",
        dossier: { dossierId: "AIDD-20261204-AUTH01", companyName: "Auth Corp", ubo: { nodes: [], edges: [] } },
      },
    });
    assert.equal(bods.status, 200);
    assert.equal(bods.json?.schemaVersion, "0.4.0");

    // Authenticated SSRF input reaches validation (400, not 401)
    const ssrf = await srv.request("/api/osint/corp-recon", {
      method: "POST",
      headers: authHeaders,
      body: { domain: "127.0.0.1" },
    });
    assert.equal(ssrf.status, 400);
  });

  it("streams SSE /api/stream connected handshake and serves /kyc + /osint surfaces cleanly", async (t) => {
    const srv = await startIsolatedServer({ t });
    const sse = await srv.connectSse("/api/stream");
    try {
      const ev = await sse.waitForEvent("connected", 4000);
      assert.ok(ev);
      const kyc = await srv.request("/kyc");
      assert.equal(kyc.status, 200);
      assert.ok(kyc.text.includes('data-tepegoz-surface="kyc"'));
      const osint = await srv.request("/osint");
      assert.equal(osint.status, 200);
      assert.ok(osint.text.includes('data-tepegoz-surface="osint"'));
    } finally {
      sse.close();
    }
  });
});
