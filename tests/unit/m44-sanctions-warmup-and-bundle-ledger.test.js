"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const vm = require("node:vm");

const aiddSanctions = require("../../src/ai/aidd-sanctions");
const { buildHtmlCsp } = require("../../src/api/router");
const { ArgusEventBus } = require("../../src/core/event-bus");
const {
  TEPEGOZ_WORKBENCH_HTML,
  TEPEGOZ_KYC_STANDALONE_HTML,
  TEPEGOZ_OSINT_STANDALONE_HTML,
} = require("../../src/api/tepegoz-workbench");
const { createApp } = require("../../server");

function writeSyntheticCache(dataDir, records) {
  const cachePath = path.join(dataDir, "aidd-sanctions-cache.json");
  fs.writeFileSync(
    cachePath,
    JSON.stringify({
      version: 2,
      syncedAt: new Date().toISOString(),
      sha256: `sha-${records.length}`,
      totalRecords: records.length,
      countsByList: { TEST_LIST: records.length },
      countsByCategory: { SANCTIONS: records.length, TER: 0, PEP: 0, DEBARMENT: 0 },
      feedStatuses: { TEST_LIST: { ok: true, status: 200, bytes: 100 } },
      records,
    }),
    "utf8"
  );
  return cachePath;
}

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
          resolve({ status: res.statusCode, json, text });
        });
      }
    );
    req.on("error", reject);
    if (b) req.write(b);
    req.end();
  });
}

describe("M44: Stat-Validated Sanctions Payload Cache, Startup Warmup & Bundle Ledger Seal", () => {
  it("1. warms sanctions index into memory, avoids disk re-read, and auto-invalidates on file change", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m44-warm-"));
    try {
      aiddSanctions._clearIndexCache();
      const emptyWarm = aiddSanctions.warmupSanctionsIndex({ dataDir: tmpDir });
      assert.equal(emptyWarm.ok, true);
      assert.equal(emptyWarm.warmed, false);
      assert.equal(emptyWarm.totalRecords, 0);

      writeSyntheticCache(tmpDir, [
        { name: "Alpha Sanctioned Co", displayName: "Alpha Sanctioned Co", list: "TEST_LIST", categories: ["SANCTIONS"], aliases: [] },
        { name: "Beta Entity Ltd", displayName: "Beta Entity Ltd", list: "TEST_LIST", categories: ["SANCTIONS"], aliases: [] },
      ]);

      const warm = aiddSanctions.warmupSanctionsIndex({ dataDir: tmpDir });
      assert.equal(warm.ok, true);
      assert.equal(warm.warmed, true);
      assert.equal(warm.totalRecords, 2);

      assert.equal(aiddSanctions.getSanctionsStatus({ dataDir: tmpDir }).totalRecords, 2);
      const hit1 = await aiddSanctions.screenEntity({ name: "Alpha Sanctioned Co" }, { dataDir: tmpDir });
      assert.ok(hit1.hitCount >= 1);

      // Update cache on disk -> stat change must automatically invalidate cache & return updated records
      writeSyntheticCache(tmpDir, [
        { name: "Alpha Sanctioned Co", displayName: "Alpha Sanctioned Co", list: "TEST_LIST", categories: ["SANCTIONS"], aliases: [] },
        { name: "Beta Entity Ltd", displayName: "Beta Entity Ltd", list: "TEST_LIST", categories: ["SANCTIONS"], aliases: [] },
        { name: "Gamma Newly Listed Corp", displayName: "Gamma Newly Listed Corp", list: "TEST_LIST", categories: ["SANCTIONS"], aliases: [] },
      ]);
      assert.equal(aiddSanctions.getSanctionsStatus({ dataDir: tmpDir }).totalRecords, 3);
      const hit2 = await aiddSanctions.screenEntity({ name: "Gamma Newly Listed Corp" }, { dataDir: tmpDir });
      assert.ok(hit2.hitCount >= 1);
    } finally {
      aiddSanctions._clearIndexCache();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("2. warms up KYC server after start() and seals multi-document bundle into Audit Ledger", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m44-srv-"));
    writeSyntheticCache(tmpDir, [
      { name: "Synthetic Watchlist Holdings LLC", displayName: "Synthetic Watchlist Holdings LLC", list: "TEST_LIST", categories: ["SANCTIONS"], aliases: [] },
    ]);

    const app = createApp({
      appMode: "kyc",
      baseDir: tmpDir,
      dataDir: tmpDir,
      port: 0,
      host: "127.0.0.1",
      eventBus: new ArgusEventBus({ keepAliveMs: 60000 }),
    });

    try {
      const started = await app.start(0);
      // Give the 50ms background warmup timer a moment to run cleanly
      await new Promise((r) => setTimeout(r, 140));

      const st = await httpReq({ port: started.port, path: "/api/aidd/sanctions/status" });
      assert.equal(st.status, 200);
      assert.equal(st.json.totalRecords, 1);

      const bundleRes = await httpReq({
        port: started.port,
        path: "/api/aidd/document-analyze",
        method: "POST",
        body: JSON.stringify({
          files: [
            { filename: "beyan.txt", textContent: "Şirket: Synthetic Watchlist Holdings LLC\nIBAN: TR330006100519786457841326" },
            { filename: "vergi.txt", textContent: "VKN: 1234567890" },
          ],
        }),
      });
      assert.equal(bundleRes.status, 200);
      assert.equal(bundleRes.json.bundle, true);
      assert.equal(bundleRes.json.analystSummary.level, "bad");

      const invId = "INV-M44-TEST-01";
      const createInv = await httpReq({
        port: started.port,
        path: "/api/aidd/ledger",
        method: "POST",
        body: JSON.stringify({
          action: "create",
          id: invId,
          subject: "Synthetic Watchlist Holdings LLC",
          profile: "standard_cdd",
          jurisdiction: "TR",
        }),
      });
      assert.ok([200, 201].includes(createInv.status));

      const recFact = await httpReq({
        port: started.port,
        path: "/api/aidd/ledger",
        method: "POST",
        body: JSON.stringify({
          action: "record_fact",
          id: invId,
          factType: "document",
          label: "KYC Belge Paketi (2/2)",
          value: { bundle: true, fileCount: 2, level: bundleRes.json.analystSummary.level },
          source: "aidd-document-bundle",
        }),
      });
      assert.equal(recFact.status, 200);

      const verifyRes = await httpReq({
        port: started.port,
        path: "/api/aidd/ledger",
        method: "POST",
        body: JSON.stringify({ action: "verify", id: invId }),
      });
      assert.equal(verifyRes.status, 200);
      assert.equal(verifyRes.json.ok, true);
    } finally {
      await app.stop();
      aiddSanctions._clearIndexCache();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("3. wires bundle_fact into universalSaveLedgerBtn while keeping CSP & zero cosmetics", () => {
    for (const hook of ['kind: "bundle_fact"', "aidd-document-bundle", 'if (lp.kind === "bundle_fact")']) {
      assert.ok(TEPEGOZ_WORKBENCH_HTML.includes(hook), `Missing M44 UI hook: ${hook}`);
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
