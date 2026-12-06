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
const aiddKycAdvisory = require("../../src/ai/aidd-kyc-advisory");
const { createMcpServer } = require("../../src/mcp/tepegoz-mcp");
const { buildHtmlCsp, isDemoAllowed } = require("../../src/api/router");
const { TEPEGOZ_WORKBENCH_HTML } = require("../../src/api/tepegoz-workbench");

const REPO_ROOT = path.resolve(__dirname, "..", "..");

function httpReq(port, method, reqPath, body = null) {
  return new Promise((resolve, reject) => {
    const payload = body === null ? null : JSON.stringify(body);
    const headers = payload
      ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) }
      : {};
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
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m30-"));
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
    await fn(port);
  } finally {
    await app.stop().catch(() => {});
    if (prevDemo === undefined) delete process.env.ARGUS_DEMO_MODE;
    else process.env.ARGUS_DEMO_MODE = prevDemo;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

describe("M30: Calm Universal Minimalist UI & KYC Advisory / UBO / High-Risk Sector / ESR Engine", () => {
  it("1. enforces KYC Advisory UBO drill-down, stop rules, FATF R.25 5 roles, Pseudo-UBO exhaustion, and bearer/nominee 10% EDD", () => {
    const listed = aiddKycAdvisory.evaluateKycAdvisory({ entityType: "listed_company" });
    assert.equal(listed.ok, true);
    assert.equal(listed.uboDecision.mode, "EXEMPT_LISTED_STOP");
    assert.equal(listed.uboDecision.uboThresholdPct, null);

    const soe = aiddKycAdvisory.evaluateKycAdvisory({ entityType: "state_owned" });
    assert.equal(soe.uboDecision.mode, "SOVEREIGN_SMO_PEP");
    assert.equal(soe.uboDecision.pseudoUboRequired, true);

    const trust = aiddKycAdvisory.evaluateKycAdvisory({ entityType: "trust_foundation" });
    assert.equal(trust.uboDecision.mode, "ROLE_BASED_FATF_R25");
    assert.equal(trust.uboDecision.drillDownSteps.length, 5);
    const joinedSteps = trust.uboDecision.drillDownSteps.join(" ");
    for (const role of ["Settlor", "Trustee", "Protector", "Beneficiaries", "Effective Control"]) {
      assert.equal(joinedSteps.includes(role), true, `Missing FATF R.25 role: ${role}`);
    }

    const pseudo = aiddKycAdvisory.evaluateKycAdvisory({
      entityType: "private_company",
      maxEffectiveNaturalPersonPct: 12,
      hasControlByOtherMeans: false,
    });
    assert.equal(pseudo.uboDecision.mode, "PSEUDO_UBO_SMO");
    assert.equal(pseudo.uboDecision.pseudoUboRequired, true);
    assert.equal(pseudo.uboDecision.exhaustionRationaleRequired, true);

    const bearerNominee = aiddKycAdvisory.evaluateKycAdvisory({
      entityType: "private_company",
      hasBearerShares: true,
      hasNomineeShareholder: true,
      maxEffectiveNaturalPersonPct: 15,
    });
    assert.equal(bearerNominee.uboDecision.uboThresholdPct, 10);
    assert.equal(bearerNominee.uboDecision.mode, "NATURAL_PERSON_UBO");
    assert.equal(bearerNominee.overallAdvisoryVerdict.tier, "HIGH_EDD");
  });

  it("2. detects high-risk sectors (crypto_vasp, defense_dual_use, precious_metals_dpms) and lowers UBO threshold to 10%", () => {
    for (const secId of ["crypto_vasp", "defense_dual_use", "precious_metals_dpms"]) {
      const res = aiddKycAdvisory.evaluateKycAdvisory({
        entityType: "private_company",
        sector: secId,
      });
      assert.equal(res.sectorAssessment.matchedSectors.some((s) => s.id === secId), true);
      assert.equal(res.uboDecision.uboThresholdPct, 10);
      assert.ok(res.sectorAssessment.mandatoryEddControls.length > 0);
      assert.equal(res.overallAdvisoryVerdict.tier, "HIGH_EDD");
    }
  });

  it("3. classifies ESR Category A / B / C and contains ZERO proprietary bank/ING references", () => {
    const catA = aiddKycAdvisory.evaluateKycAdvisory({
      entityType: "private_company",
      esrFactors: ["coal_thermal", "deforestation_palm", "forced_child_labor", "controversial_weapons"],
    });
    assert.equal(catA.esrAssessment.category, "CATEGORY_A");
    assert.equal(catA.esrAssessment.esrScore, 100);
    assert.ok(catA.esrAssessment.exclusionTriggers.length >= 2);
    assert.equal(catA.overallAdvisoryVerdict.tier, "PROHIBITED_ESCALATE");

    const catB = aiddKycAdvisory.evaluateKycAdvisory({
      entityType: "private_company",
      esrFactors: ["manufacturing_emissions"],
    });
    assert.equal(catB.esrAssessment.category, "CATEGORY_B");
    assert.equal(catB.esrAssessment.esrScore, 50);

    const catC = aiddKycAdvisory.evaluateKycAdvisory({
      entityType: "private_company",
      esrFactors: ["low_impact_services"],
    });
    assert.equal(catC.esrAssessment.category, "CATEGORY_C");
    assert.equal(catC.esrAssessment.esrScore, 10);

    // Zero proprietary bank references in aidd-kyc-advisory.js and tepegoz-workbench.html
    const advSrc = fs.readFileSync(path.join(REPO_ROOT, "src", "ai", "aidd-kyc-advisory.js"), "utf8");
    const proprietaryRe = /\bING\b|\bING\s*Bank\b/i;
    assert.equal(proprietaryRe.test(advSrc), false);
    assert.equal(proprietaryRe.test(TEPEGOZ_WORKBENCH_HTML), false);
  });

  it("4. auto-detects entityType, sectors, and ESR factors from free-text queries", () => {
    const q1 = aiddKycAdvisory.evaluateKycAdvisory({ freeTextQuery: "vakıf pseudo ubo" });
    assert.equal(q1.entityType, "trust_foundation");
    assert.equal(q1.uboDecision.mode, "ROLE_BASED_FATF_R25");

    const q2 = aiddKycAdvisory.evaluateKycAdvisory({ freeTextQuery: "kömür madeni esr" });
    assert.equal(q2.esrAssessment.category, "CATEGORY_A");
    assert.ok(q2.detectedFromQuery.esrFactors.includes("coal_thermal"));
    assert.ok(q2.esrAssessment.pillars.environmental.includes("coal_thermal"));
    assert.equal(q2.overallAdvisoryVerdict.tier, "HIGH_EDD");
  });

  it("5. serves GET /api/aidd/kyc-advisory/catalog, POST /api/aidd/kyc-advisory, demo mode 403, and MCP tool #12", async () => {
    await withTempApp(false, async (port) => {
      const cat = await httpReq(port, "GET", "/api/aidd/kyc-advisory/catalog");
      assert.equal(cat.status, 200);
      assert.equal(cat.json.ok, true);
      assert.equal(Object.keys(cat.json.entityTypes).length, 9);
      assert.equal(cat.json.highRiskSectors.length, 12);

      const badEmpty = await httpReq(port, "POST", "/api/aidd/kyc-advisory", {});
      assert.equal(badEmpty.status, 400);

      const badType = await httpReq(port, "POST", "/api/aidd/kyc-advisory", { entityType: "invalid_entity" });
      assert.equal(badType.status, 400);

      const post = await httpReq(port, "POST", "/api/aidd/kyc-advisory", {
        entityType: "listed_company",
        sector: "maritime_shipping",
      });
      assert.equal(post.status, 200);
      assert.equal(post.json.ok, true);
      assert.equal(post.json.uboDecision.mode, "EXEMPT_LISTED_STOP");
    });

    await withTempApp(true, async (port) => {
      assert.equal(isDemoAllowed("GET", "/api/aidd/kyc-advisory/catalog"), false);
      assert.equal(isDemoAllowed("POST", "/api/aidd/kyc-advisory"), false);
      assert.equal((await httpReq(port, "GET", "/api/aidd/kyc-advisory/catalog")).status, 403);
      assert.equal((await httpReq(port, "POST", "/api/aidd/kyc-advisory", { entityType: "listed_company" })).status, 403);
    });

    // MCP tool #12 tepegoz_kyc_advisory
    const server = createMcpServer();
    const listResp = await server.handleMessage({ jsonrpc: "2.0", id: 1, method: "tools/list" });
    assert.equal(listResp.result.tools.length, 12);
    assert.equal(listResp.result.tools.some((t) => t.name === "tepegoz_kyc_advisory"), true);

    const callResp = await server.handleMessage({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "tepegoz_kyc_advisory", arguments: { freeTextQuery: "vakıf pseudo ubo" } },
    });
    assert.equal(callResp.result.isError, false);
    const out = JSON.parse(callResp.result.content[0].text);
    assert.equal(out.entityType, "trust_foundation");
    assert.equal(out.uboDecision.mode, "ROLE_BASED_FATF_R25");
  });

  it("6. Workbench M30 & Calm UI hooks, zero innerHTML/on*=, strict sha256 CSP, and vm.Script pass", () => {
    for (const hook of [
      "supWorkspaceToggleBtn",
      "supOpenWorkspaceBtn",
      "calm-mode",
      "aiddAdvEntityType",
      "aiddAdvMaxPct",
      "aiddAdvSector",
      "aiddAdvEsr",
      "aiddAdvQuery",
      "aiddAdvRunBtn",
      "aiddAdvResultWrap",
      'data-aidd-sub="advisory"',
    ]) {
      assert.equal(TEPEGOZ_WORKBENCH_HTML.includes(hook), true, `Missing M30/Calm UI hook: ${hook}`);
    }

    assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(TEPEGOZ_WORKBENCH_HTML), false);
    const inlineOnRe =
      /\bon(?:click|dblclick|change|input|keydown|keyup|keypress|submit|focus|blur|mousedown|mouseup|mouseover|mouseout|load|error)\s*=\s*["']/i;
    assert.equal(inlineOnRe.test(TEPEGOZ_WORKBENCH_HTML), false);

    const scriptMatches = [...TEPEGOZ_WORKBENCH_HTML.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
    assert.equal(scriptMatches.length, 1);
    assert.doesNotThrow(() => new vm.Script(scriptMatches[0][1], { filename: "tepegoz-workbench-m30.js" }));

    const csp = buildHtmlCsp(TEPEGOZ_WORKBENCH_HTML);
    const scriptSrc = csp.split(";").find((d) => d.trim().startsWith("script-src")) || "";
    assert.equal(scriptSrc.includes("'sha256-"), true);
    assert.equal(scriptSrc.includes("'unsafe-inline'"), false);
  });
});
