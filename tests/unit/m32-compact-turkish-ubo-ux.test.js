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
const aiddEngine = require("../../src/ai/aidd-engine");
const aiddSanctions = require("../../src/ai/aidd-sanctions");
const { buildHtmlCsp } = require("../../src/api/router");
const {
  TEPEGOZ_WORKBENCH_HTML,
  TEPEGOZ_KYC_HTML,
  TEPEGOZ_OSINT_HTML,
} = require("../../src/api/tepegoz-workbench");

const LEI_TARGET = "5493001KJTIIGC8Y1R12";
const LEI_PARENT = "INR2EJN1ERAN0W5ZP974";
const LEI_SUB = "54930088888888888881";

function makeJsonResp(obj, status = 200) {
  const txt = JSON.stringify(obj);
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => "application/json" },
    text: async () => txt,
    json: async () => obj,
  };
}

function makeGleifRecord(lei, name, country) {
  return {
    id: lei,
    attributes: {
      lei,
      entity: {
        legalName: { name },
        jurisdiction: country,
        status: "ACTIVE",
        legalAddress: { country },
      },
    },
  };
}

function makeM32StubFetch() {
  return async (url) => {
    const u = String(url);
    if (u.includes("api.gleif.org")) {
      // Force discoverCorporateRegistry (filter[fulltext]) empty so M32 resolveLiveCorporateTree fallback runs
      if (u.includes("filter[fulltext]")) {
        return makeJsonResp({ data: [] });
      }
      if (u.includes("filter[entity.legalName]")) {
        return makeJsonResp({
          data: [makeGleifRecord(LEI_TARGET, "Anadolu Target AS", "TR")],
        });
      }
      if (u.includes(`/lei-records/${LEI_TARGET}/direct-parent`)) {
        return makeJsonResp({
          data: makeGleifRecord(LEI_PARENT, "Bosphorus Parent Holding AS", "US"),
        });
      }
      if (u.includes(`/lei-records/${LEI_TARGET}/ultimate-parent`)) {
        return makeJsonResp({
          data: makeGleifRecord(LEI_PARENT, "Bosphorus Parent Holding AS", "US"),
        });
      }
      if (u.includes(`/lei-records/${LEI_TARGET}/direct-children`)) {
        return makeJsonResp({
          data: [makeGleifRecord(LEI_SUB, "Marmara Subsidiary AS", "TR")],
        });
      }
      if (u.includes(`/lei-records/${LEI_PARENT}/direct-parent`) || u.includes(`/lei-records/${LEI_PARENT}/ultimate-parent`)) {
        return makeJsonResp({ data: null }, 404);
      }
      if (u.includes(`/lei-records/${LEI_TARGET}`)) {
        return makeJsonResp({ data: makeGleifRecord(LEI_TARGET, "Anadolu Target AS", "TR") });
      }
      if (u.includes(`/lei-records/${LEI_PARENT}`)) {
        return makeJsonResp({ data: makeGleifRecord(LEI_PARENT, "Bosphorus Parent Holding AS", "US") });
      }
      return makeJsonResp({ data: [] });
    }
    if (u.includes("efts.sec.gov")) {
      return makeJsonResp({
        hits: {
          total: { value: 1 },
          hits: [{ _source: { ciks: ["0000320193"], display_names: ["Anadolu Target AS"] } }],
        },
      });
    }
    if (u.includes("data.sec.gov")) {
      return makeJsonResp({
        cik: "0000320193",
        name: "Anadolu Target AS",
        tickers: ["ATRG"],
        sicDescription: "Maritime Logistics",
      });
    }
    return makeJsonResp({}, 404);
  };
}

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

describe("M32: Auto-UBO Registry Fallback, Compact Risk-First Executive Summary & Turkish Terminology", () => {
  it("1. auto-merges GLEIF/SEC parent & subsidiary tree into dossier.ubo and handles offline/rejecting fetchFn gracefully", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m32-"));
    try {
      const dossier = await aiddEngine.runAiddAssessment(
        {
          companyName: "Anadolu Target AS",
          jurisdiction: "TR",
          includeAdverseMedia: false,
          includeWebFootprint: false,
        },
        {
          dataDir: tmpDir,
          vaultPath: path.join(tmpDir, "vault.json"),
          fetchFn: makeM32StubFetch(),
          timeoutMs: 2500,
        }
      );

      assert.equal(dossier.ok, true);
      assert.ok(dossier.ubo && Array.isArray(dossier.ubo.nodes), "Expected UBO nodes array");
      assert.ok(dossier.ubo.nodes.length > 1, `Expected merged UBO nodes > 1, got ${dossier.ubo.nodes.length}`);
      assert.ok(dossier.ubo.edges.length > 0, `Expected merged UBO edges > 0, got ${dossier.ubo.edges.length}`);

      const labels = dossier.ubo.nodes.map((n) => n.label);
      assert.equal(labels.filter((l) => l === "Anadolu Target AS").length, 1, "Target node must not be duplicated");
      assert.equal(labels.includes("Bosphorus Parent Holding AS"), true, "Expected parent node merged");
      assert.equal(labels.includes("Marmara Subsidiary AS"), true, "Expected subsidiary node merged");

      assert.ok(dossier.registryTreeSummary && typeof dossier.registryTreeSummary === "object");
      assert.equal(dossier.registryTreeSummary.secMatched, true);
      assert.ok(dossier.registryTreeSummary.parentCount >= 1);
      assert.ok(dossier.registryTreeSummary.subsidiaryCount >= 1);

      // Offline / rejecting fetchFn must never fail runAiddAssessment
      const offlineDossier = await aiddEngine.runAiddAssessment(
        {
          companyName: "Offline Local Ltd. Sti.",
          jurisdiction: "TR",
          includeAdverseMedia: false,
          includeWebFootprint: false,
        },
        {
          dataDir: tmpDir,
          vaultPath: path.join(tmpDir, "vault.json"),
          fetchFn: async () => {
            throw new Error("ETIMEDOUT simulated offline failure");
          },
          timeoutMs: 1000,
        }
      );

      assert.equal(offlineDossier.ok, true);
      assert.ok(offlineDossier.ubo && Array.isArray(offlineDossier.ubo.nodes));
      assert.ok(offlineDossier.registryTreeSummary && typeof offlineDossier.registryTreeSummary === "object");
      assert.equal(offlineDossier.registryTreeSummary.secMatched, false);
    } finally {
      aiddSanctions._clearIndexCache();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("2. enforces Turkish product names, compact risk-first verdict hooks, TR_LABELS & strict CSP/security across all 3 surfaces", async () => {
    const surfaces = [
      ["all", TEPEGOZ_WORKBENCH_HTML],
      ["kyc", TEPEGOZ_KYC_HTML],
      ["osint", TEPEGOZ_OSINT_HTML],
    ];

    for (const [surfaceName, html] of surfaces) {
      assert.equal(html.includes(`data-tepegoz-surface="${surfaceName}"`), true);
      assert.equal(html.includes('id="navSurfaceKyc"'), true);
      assert.equal(html.includes(">Kurumsal Uyum</a>"), true);
      assert.equal(html.includes('id="navSurfaceOsint"'), true);
      assert.equal(html.includes(">Dijital İz</a>"), true);
      assert.equal(html.includes('id="universalRiskFlags"'), true);
      assert.equal(html.includes('id="universalUboWrap"'), true);
      assert.equal(html.includes('id="universalUboSvg"'), true);

      // TR_LABELS Turkish equivalents for key KYC/ESR codes
      assert.equal(html.includes("const TR_LABELS ="), true);
      for (const key of ["EXEMPT_LISTED_STOP", "PSEUDO_UBO_SMO", "ROLE_BASED_FATF_R25", "CATEGORY_A"]) {
        assert.equal(html.includes(`${key}:`), true, `Missing TR_LABELS key ${key} on ${surfaceName}`);
      }
      assert.equal(html.includes("Borsaya Kote Şirket — Kırılım Durur"), true);
      assert.equal(html.includes("Üst Düzey Yönetici (Pseudo-UBO) Gerekli"), true);
      assert.equal(html.includes("Rol Bazlı Kırılım (Kurucu / Mütevelli / Lehtar)"), true);
      assert.equal(html.includes("Kategori A (Yüksek Çevresel-Sosyal Risk)"), true);

      // Strict XSS/security/CSP invariants
      assert.equal(/innerHTML|outerHTML|insertAdjacentHTML/i.test(html), false, `${surfaceName} must have zero innerHTML/outerHTML/insertAdjacentHTML`);
      assert.equal(/\bING\b/.test(html), false, `${surfaceName} must not contain proprietary ING references`);
      const noScripts = html.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, "");
      assert.deepEqual(noScripts.match(/\bon[a-z]+\s*=\s*(?:"[^"]*"|'[^']*')/gi) || [], []);

      const scriptMatches = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
      assert.ok(scriptMatches.length >= 1, `${surfaceName} must contain inline script`);
      for (const m of scriptMatches) {
        assert.doesNotThrow(() => new vm.Script(m[1]), `${surfaceName} inline script must parse cleanly`);
      }

      const csp = buildHtmlCsp(html);
      const scriptSrc = csp.split(";").map((s) => s.trim()).find((s) => s.startsWith("script-src ")) || "";
      assert.ok(scriptSrc.includes("'sha256-"), `${surfaceName} CSP must contain sha256 hash`);
      assert.equal(scriptSrc.includes("'unsafe-inline'"), false, `${surfaceName} CSP must not allow unsafe-inline`);
    }

    // Quick HTTP smoke check on /kyc and /osint
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m32-http-"));
    const prevDemo = process.env.ARGUS_DEMO_MODE;
    delete process.env.ARGUS_DEMO_MODE;
    const app = createApp({
      baseDir: tmpDir,
      dataDir: tmpDir,
      port: 0,
      host: "127.0.0.1",
      eventBus: new ArgusEventBus({ keepAliveMs: 60000 }),
    });
    try {
      await app.start();
      const port = app.getPort();
      for (const [reqPath, expectedSurface] of [["/kyc", "kyc"], ["/osint", "osint"]]) {
        const res = await httpReq(port, "GET", reqPath);
        assert.equal(res.status, 200);
        assert.equal(res.text.includes(`data-tepegoz-surface="${expectedSurface}"`), true);
        assert.equal(res.text.includes("Kurumsal Uyum"), true);
        assert.equal(res.text.includes("Dijital İz"), true);
        assert.equal(res.text.includes('id="universalRiskFlags"'), true);
        assert.equal(res.text.includes('id="universalUboSvg"'), true);
        assert.ok(String(res.headers["content-security-policy"] || "").includes("'sha256-"));
      }
    } finally {
      await app.stop().catch(() => {});
      if (prevDemo === undefined) delete process.env.ARGUS_DEMO_MODE;
      else process.env.ARGUS_DEMO_MODE = prevDemo;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
