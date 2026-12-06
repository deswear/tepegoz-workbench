"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { startIsolatedServer } = require("./helpers/harness");

describe("Tier 1 E2E — Core Surfaces, Workbench CSP & Read-Only APIs", () => {
  it("serves /, /kyc, /osint, /tepegoz with strict sha256 CSP and baseline security headers", async (t) => {
    const srv = await startIsolatedServer({ t });

    for (const pagePath of ["/", "/kyc", "/osint", "/tepegoz"]) {
      const res = await srv.request(pagePath);
      assert.equal(res.status, 200, `${pagePath} should return 200`);
      assert.equal(res.headers["x-content-type-options"], "nosniff");
      assert.equal(res.headers["x-frame-options"], "DENY");
      const csp = String(res.headers["content-security-policy"] || "");
      const scriptSrc = csp.split(";").map((s) => s.trim()).find((s) => s.startsWith("script-src ")) || "";
      assert.ok(scriptSrc.includes("'sha256-"), `${pagePath} script-src must use sha256 hash`);
      assert.equal(scriptSrc.includes("'unsafe-inline'"), false, `${pagePath} script-src must not allow unsafe-inline`);
    }

    const wb = await srv.request("/tepegoz");
    assert.ok(wb.text.includes('id="aiddCorpReconBtn"'));
    assert.ok(wb.text.includes('id="aiddExportHtmlBtn"'));
    assert.ok(wb.text.includes('id="aiddCompareBtn"'));
    const noScripts = wb.text.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, "");
    assert.deepEqual(noScripts.match(/\bon[a-z]+\s*=\s*(?:"[^"]*"|'[^']*')/gi) || [], []);
  });

  it("serves core status, OSINT tools, AIDD read endpoints, and SSE /api/stream", async (t) => {
    const srv = await startIsolatedServer({ t });

    const status = await srv.request("/api/status");
    assert.equal(status.status, 200);
    assert.equal(status.json?.ok, true);

    const tools = await srv.request("/api/osint/tools-status");
    assert.equal(tools.status, 200);
    assert.equal(tools.json?.ok, true);
    assert.ok(tools.json?.tools?.corp_recon);

    const sanc = await srv.request("/api/aidd/sanctions/status");
    assert.equal(sanc.status, 200);
    assert.equal(sanc.json?.ok, true);

    const dossiers = await srv.request("/api/aidd/dossiers");
    assert.equal(dossiers.status, 200);
    assert.equal(dossiers.json?.ok, true);
    assert.ok(Array.isArray(dossiers.json?.dossiers));

    const sse = await srv.connectSse("/api/stream");
    try {
      const connected = await sse.waitForEvent("connected", 4000);
      assert.ok(connected);
    } finally {
      sse.close();
    }
  });

  it("runs M27–M28 live flow: GET /api/aidd/eval, POST /api/aidd/ledger (ingest_scan), and sealed POST /api/aidd/export with ledgerId", async (t) => {
    const srv = await startIsolatedServer({ t });

    const evalRes = await srv.request("/api/aidd/eval");
    assert.equal(evalRes.status, 200);
    assert.equal(evalRes.json?.ok, true);
    assert.equal(evalRes.json?.overall?.passedGate, true);
    assert.ok(evalRes.json?.overall?.f1 >= 0.90);
    assert.ok(evalRes.json?.overall?.fpr <= 0.15);

    const assessRes = await srv.request("/api/aidd/assess", {
      method: "POST",
      body: {
        companyName: "E2E Horizon Maritime AS",
        jurisdiction: "TR",
        includeAdverseMedia: false,
        includeWebFootprint: false,
      },
    });
    assert.equal(assessRes.status, 200);
    assert.equal(assessRes.json?.ok, true);
    const dossierId = assessRes.json?.dossierId;
    assert.ok(dossierId);

    const ingestRes = await srv.request("/api/aidd/ledger", {
      method: "POST",
      body: {
        action: "ingest_scan",
        id: "E2E-INV-M28-01",
        kind: "aidd",
        subject: "E2E Horizon Maritime AS",
        jurisdiction: "TR",
        scanResult: assessRes.json,
      },
    });
    assert.equal(ingestRes.status, 200);
    assert.equal(ingestRes.json?.ok, true);
    assert.equal(ingestRes.json?.chainVerification?.valid, true);
    const headHash = ingestRes.json?.chainVerification?.headHash;
    assert.ok(headHash && headHash.length === 64);

    const exportRes = await srv.request("/api/aidd/export", {
      method: "POST",
      body: {
        dossierId,
        ledgerId: "E2E-INV-M28-01",
        format: "html",
        lang: "en",
      },
    });
    assert.equal(exportRes.status, 200);
    assert.equal(exportRes.text.includes("Investigation Coverage Matrix"), true);
    assert.equal(exportRes.text.includes("E2E-INV-M28-01"), true);
    assert.equal(exportRes.text.includes(headHash), true);
    assert.equal(/<script\b/i.test(exportRes.text), false);
    assert.equal(/\bon[a-z]+\s*=/i.test(exportRes.text), false);
  });
});
