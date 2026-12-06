"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const vm = require("node:vm");

const { createApp } = require("../../server");
const { ArgusEventBus } = require("../../src/core/event-bus");
const aiddCompliance = require("../../src/ai/aidd-identifiers-fatca-crs");
const aiddLedger = require("../../src/ai/aidd-ledger");
const aiddEngine = require("../../src/ai/aidd-engine");
const aiddExport = require("../../src/ai/aidd-export");
const { buildHtmlCsp, isDemoAllowed } = require("../../src/api/router");
const { TEPEGOZ_WORKBENCH_HTML } = require("../../src/api/tepegoz-workbench");

const REPO_ROOT = path.resolve(__dirname, "..", "..");

function httpReq(port, method, reqPath, body = null, extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === null ? null : JSON.stringify(body);
    const headers = {
      ...(payload
        ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) }
        : {}),
      ...extraHeaders,
    };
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

async function withTempApp(demoMode, fn) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m28-"));
  const indexFile = path.join(tmpDir, "index.html");
  fs.writeFileSync(indexFile, "<html><body>TEPEGOZ</body></html>", "utf8");
  const prevDemo = process.env.ARGUS_DEMO_MODE;
  if (demoMode) process.env.ARGUS_DEMO_MODE = "1";
  else delete process.env.ARGUS_DEMO_MODE;

  const app = createApp({
    baseDir: tmpDir,
    dataDir: tmpDir,
    indexFile,
    port: 0,
    host: "127.0.0.1",
    eventBus: new ArgusEventBus({ keepAliveMs: 60000 }),
    enableAutoStart: false,
    enableBackgroundTimers: false,
    disableSideEffects: true,
  });

  try {
    await app.start();
    const { port } = app.server.address();
    await fn(port, tmpDir);
  } finally {
    await app.stop().catch(() => {});
    if (prevDemo === undefined) delete process.env.ARGUS_DEMO_MODE;
    else process.env.ARGUS_DEMO_MODE = prevDemo;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

describe("M28: Modular Router, CRS Partner Tables, One-Click Ledger Ingest, Sealed Export & Workbench Polish", () => {
  it("1. loads 120 CRS partner countries, validates 12 TIN country patterns, and populates crsPartnerJurisdictions", async () => {
    const crsJsonPath = path.join(REPO_ROOT, "src", "knowledge", "crs-partners.json");
    assert.equal(fs.existsSync(crsJsonPath), true);
    const parsedJson = JSON.parse(fs.readFileSync(crsJsonPath, "utf8"));
    assert.equal(Array.isArray(parsedJson.countries), true);
    assert.equal(parsedJson.countries.length, 120);

    assert.equal(aiddCompliance.CRS_PARTNER_COUNTRIES.size, 120);
    assert.equal(aiddCompliance.isCrsPartnerCountry("DE"), true);
    assert.equal(aiddCompliance.isCrsPartnerCountry("tr"), true);
    assert.equal(aiddCompliance.isCrsPartnerCountry("US"), false); // US uses FATCA, not CRS partner list

    assert.equal(Object.keys(aiddCompliance.TIN_COUNTRY_FORMATS).length, 12);
    assert.equal(aiddCompliance.validateTin("2468135790123", "FR").valid, true);
    assert.equal(aiddCompliance.validateTin("BAD-TIN", "FR").valid, false);
    assert.equal(aiddCompliance.validateTin("246813579", "NL").valid, true);
    assert.equal(aiddCompliance.validateTin("7561234567890", "CH").valid, true);
    assert.equal(aiddCompliance.validateTin("12345678A", "ES").valid, true);
    assert.equal(aiddCompliance.validateTin("RSSMRA85M01H501Z", "IT").valid, true);
    assert.equal(aiddCompliance.validateTin("246813579", "CA").valid, true);
    assert.equal(aiddCompliance.validateTin("246813579", "AU").valid, true);
    assert.equal(aiddCompliance.validateTin("S1234567A", "SG").valid, true);

    const crsRes = aiddCompliance.runCrsReasonableness({
      taxResidencies: [{ country: "DE", tin: "12345678901" }],
      addressCountry: "US",
    });
    assert.deepEqual(crsRes.crsPartnerJurisdictions, ["DE"]);
    assert.deepEqual(crsRes.nonPartnerJurisdictions, ["US"]);

    await withTempApp(false, async (port) => {
      const compRes = await httpReq(port, "POST", "/api/aidd/compliance-check", {
        identifiers: { ibans: ["DE89370400440532013000"] },
        crs: { taxResidencies: [{ country: "DE", tin: "12345678901" }], phones: ["+49 30 901820"] },
      });
      assert.equal(compRes.status, 200);
      assert.deepEqual(compRes.json.crs.crsPartnerJurisdictions, ["DE"]);
      assert.deepEqual(compRes.json.crs.nonPartnerJurisdictions, []);
    });
  });

  it("2. ingestScanResult & POST /api/aidd/ledger (ingest_scan) map all 5 scan kinds and enforce ARGUS_DEMO_MODE=1 403", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m28-ingest-"));
    try {
      const r1 = aiddLedger.ingestScanResult(
        "M28-SCAN-01",
        {
          kind: "aidd",
          subject: "Marmara Logistics AS",
          jurisdiction: "TR",
          scanResult: {
            dossierId: "DOS-M28-1",
            companyName: "Marmara Logistics AS",
            overallScore: 10,
            riskTier: "LOW",
            decision: "CLEAR",
            sanctions: { directHit: false },
            adverseMediaPep: { score: 0, pepMatches: [], adverseMatches: [] },
            ubo: { ofac50Triggered: false },
          },
        },
        { dataDir: tmpDir }
      );
      assert.equal(r1.ok, true);
      assert.deepEqual(r1.recordedChecks, ["sanctions_ofac_un_eu", "pep_check", "adverse_media", "ubo_ownership_50pct"]);
      assert.equal(r1.chainVerification.valid, true);

      const r2 = aiddLedger.ingestScanResult(
        "M28-SCAN-01",
        {
          kind: "compliance",
          scanResult: {
            checkId: "COMP-1",
            overallStatus: "PASS",
            riskScore: 0,
            identifiers: { invalidCount: 0 },
            fatca: { status: "PASS" },
            crs: { status: "PASS" },
          },
        },
        { dataDir: tmpDir }
      );
      assert.deepEqual(r2.recordedChecks, ["identifier_checksum", "fatca_crs"]);
      assert.equal(r2.goalProof.readyForSignOff, true);
      assert.equal(r2.goalProof.coveragePct, 100);

      const r3 = aiddLedger.ingestScanResult(
        "M28-SCAN-01",
        {
          kind: "payment",
          scanResult: { screeningId: "PAY-1", riskScore: 80, riskTier: "HIGH", recommendedAction: "HOLD", alerts: [{ code: "BIC_HIT" }] },
        },
        { dataDir: tmpDir }
      );
      assert.deepEqual(r3.recordedChecks, ["swift_tbml"]);
      assert.equal(r3.investigation.coverage.swift_tbml.status, "hit");

      const r4 = aiddLedger.ingestScanResult(
        "M28-SCAN-01",
        {
          kind: "crypto",
          scanResult: { traceId: "CRY-1", address: "0x1111", chain: "ETH", exposureScore: 0, exposureType: "CLEAN_NO_EXPOSURE", hopHits: [] },
        },
        { dataDir: tmpDir }
      );
      assert.deepEqual(r4.recordedChecks, ["crypto_taint"]);

      const r5 = aiddLedger.ingestScanResult(
        "M28-SCAN-01",
        {
          kind: "registry",
          scanResult: { primaryEntity: { legalName: "Marmara Logistics AS", lei: "5493001KJTIIGC8Y1R12" }, warnings: [] },
        },
        { dataDir: tmpDir }
      );
      assert.deepEqual(r5.recordedChecks, ["registry_gleif_sec"]);
      assert.equal(r5.chainVerification.valid, true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    await withTempApp(false, async (port) => {
      const badId = await httpReq(port, "POST", "/api/aidd/ledger", {
        action: "ingest_scan",
        id: "!!",
        kind: "payment",
        scanResult: {},
      });
      assert.equal(badId.status, 400);

      const badKind = await httpReq(port, "POST", "/api/aidd/ledger", {
        action: "ingest_scan",
        id: "M28-HTTP-01",
        kind: "bogus",
        scanResult: {},
      });
      assert.equal(badKind.status, 400);

      const okRes = await httpReq(port, "POST", "/api/aidd/ledger", {
        action: "ingest_scan",
        id: "M28-HTTP-01",
        kind: "compliance",
        subject: "Aegean Shipping Ltd",
        jurisdiction: "TR",
        scanResult: {
          checkId: "COMP-HTTP-1",
          overallStatus: "PASS",
          riskScore: 0,
          identifiers: { invalidCount: 0 },
          fatca: { status: "PASS" },
          crs: { status: "PASS" },
        },
      });
      assert.equal(okRes.status, 200);
      assert.equal(okRes.json.ok, true);
      assert.deepEqual(okRes.json.recordedChecks, ["identifier_checksum", "fatca_crs"]);
      assert.equal(okRes.json.chainVerification.valid, true);
    });

    await withTempApp(true, async (port) => {
      assert.equal(isDemoAllowed("POST", "/api/aidd/ledger"), false);
      const demoRes = await httpReq(port, "POST", "/api/aidd/ledger", {
        action: "ingest_scan",
        id: "M28-DEMO-01",
        kind: "payment",
        scanResult: { riskScore: 0 },
      });
      assert.equal(demoRes.status, 403);
    });
  });

  it("3. Executive HTML export with ledgerId renders Coverage Matrix + SHA-256 chain seal with zero <script> / on*=", async () => {
    await withTempApp(false, async (port, tmpDir) => {
      // Seed a real dossier via runAiddAssessment + an investigation ledger
      const dossier = await aiddEngine.runAiddAssessment(
        {
          companyName: "Bosphorus <script>alert(1)</script> Corp",
          jurisdiction: "TR",
          includeAdverseMedia: false,
          includeWebFootprint: false,
        },
        { dataDir: tmpDir }
      );
      const dossierId = dossier.dossierId;
      assert.ok(dossierId);

      const ledgerOut = aiddLedger.ingestScanResult(
        "LEDGER-M28-SEAL",
        {
          kind: "aidd",
          subject: "Bosphorus Corp",
          jurisdiction: "TR",
          scanResult: dossier,
        },
        { dataDir: tmpDir }
      );
      const headHash = ledgerOut.chainVerification.headHash;
      assert.ok(headHash && headHash.length === 64);

      const postExp = await httpReq(port, "POST", "/api/aidd/export", {
        dossierId,
        ledgerId: "LEDGER-M28-SEAL",
        format: "html",
        lang: "en",
      });
      assert.equal(postExp.status, 200);
      assert.equal(postExp.text.includes("Investigation Coverage Matrix"), true);
      assert.equal(postExp.text.includes("LEDGER-M28-SEAL"), true);
      assert.equal(postExp.text.includes(headHash), true);
      assert.equal(/<script\b/i.test(postExp.text), false);
      assert.equal(/\bon[a-z]+\s*=/i.test(postExp.text), false);

      const getExp = await httpReq(
        port,
        "GET",
        `/api/aidd/dossiers/${encodeURIComponent(dossierId)}/export?format=html&lang=tr&ledgerId=LEDGER-M28-SEAL`
      );
      assert.equal(getExp.status, 200);
      assert.equal(getExp.text.includes("Soruşturma Kapsama Matrisi"), true);
      assert.equal(getExp.text.includes(headHash), true);
      assert.equal(/<script\b/i.test(getExp.text), false);

      const badLedger = await httpReq(port, "POST", "/api/aidd/export", {
        dossierId,
        ledgerId: "!!",
        format: "html",
      });
      assert.equal(badLedger.status, 400);

      const missingLedger = await httpReq(port, "POST", "/api/aidd/export", {
        dossierId,
        ledgerId: "LEDGER-MISSING",
        format: "html",
      });
      assert.equal(missingLedger.status, 404);

      // Direct renderExecutiveHtmlReport test with raw ledger object
      const directHtml = aiddExport.renderExecutiveHtmlReport(dossier, { ledger: ledgerOut, lang: "en" });
      assert.equal(directHtml.includes(headHash), true);
    });
  });

  it("4. modular router split keeps router.js < 2000 lines, extracts osint-routes & aidd-routes, and preserves routes", async () => {
    const routerPath = path.join(REPO_ROOT, "src", "api", "router.js");
    const osintPath = path.join(REPO_ROOT, "src", "api", "routes", "osint-routes.js");
    const aiddPath = path.join(REPO_ROOT, "src", "api", "routes", "aidd-routes.js");

    assert.equal(fs.existsSync(osintPath), true);
    assert.equal(fs.existsSync(aiddPath), true);
    const lineCount = fs.readFileSync(routerPath, "utf8").split(/\r?\n/).length;
    assert.ok(lineCount < 2000, `Expected router.js < 2000 lines, got ${lineCount}`);

    await withTempApp(false, async (port) => {
      const osintRes = await httpReq(port, "GET", "/api/osint");
      assert.equal(osintRes.status, 200);
      assert.equal(osintRes.json.ok, true);

      const reachRes = await httpReq(port, "GET", "/api/reach");
      assert.equal(reachRes.status, 200);
      assert.equal(reachRes.json.ok, true);

      const sanctionsRes = await httpReq(port, "GET", "/api/aidd/sanctions/status");
      assert.equal(sanctionsRes.status, 200);

      const tepegozRes = await httpReq(port, "GET", "/tepegoz");
      assert.equal(tepegozRes.status, 200);
      assert.ok(String(tepegozRes.headers["content-security-policy"] || "").includes("'sha256-"));
    });
  });

  it("5. M28 Workbench UI hooks, ARIA tablist, focus-visible, zero innerHTML/on*=, strict sha256 CSP, and vm.Script pass", () => {
    for (const id of [
      "aiddSendAiddToLedgerBtn",
      "aiddSendPaymentToLedgerBtn",
      "aiddSendCompToLedgerBtn",
      "aiddSendCryptoToLedgerBtn",
      "aiddExportIncludeLedger",
    ]) {
      assert.equal(TEPEGOZ_WORKBENCH_HTML.includes(id), true, `Missing M28 UI hook: ${id}`);
    }

    assert.equal(TEPEGOZ_WORKBENCH_HTML.includes('role="tablist"'), true);
    assert.equal(TEPEGOZ_WORKBENCH_HTML.includes('role="tab"'), true);
    assert.equal(TEPEGOZ_WORKBENCH_HTML.includes("aria-selected"), true);
    assert.equal(TEPEGOZ_WORKBENCH_HTML.includes(":focus-visible"), true);
    assert.equal(TEPEGOZ_WORKBENCH_HTML.includes("TEPEGÖZ SUPREME v3"), true);

    assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(TEPEGOZ_WORKBENCH_HTML), false);
    const inlineOnRe =
      /\bon(?:click|dblclick|change|input|keydown|keyup|keypress|submit|focus|blur|mousedown|mouseup|mouseover|mouseout|load|error)\s*=\s*["']/i;
    assert.equal(inlineOnRe.test(TEPEGOZ_WORKBENCH_HTML), false);

    const scriptMatches = [...TEPEGOZ_WORKBENCH_HTML.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
    assert.equal(scriptMatches.length, 1);
    assert.doesNotThrow(() => new vm.Script(scriptMatches[0][1], { filename: "tepegoz-workbench-m28.js" }));

    const csp = buildHtmlCsp(TEPEGOZ_WORKBENCH_HTML);
    const scriptSrc = csp.split(";").find((d) => d.trim().startsWith("script-src")) || "";
    assert.equal(scriptSrc.includes("'sha256-"), true);
    assert.equal(scriptSrc.includes("'unsafe-inline'"), false);
  });
});
