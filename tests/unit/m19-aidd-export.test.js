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
const aiddExport = require("../../src/ai/aidd-export");
const aiddSanctions = require("../../src/ai/aidd-sanctions");
const { buildHtmlCsp } = require("../../src/api/router");
const { TEPEGOZ_WORKBENCH_HTML } = require("../../src/api/tepegoz-workbench");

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
          try { json = JSON.parse(text); } catch { json = null; }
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
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m19-export-"));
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
    aiddSanctions._clearIndexCache();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function makeFixtureDossier(overrides = {}) {
  return {
    ok: true,
    dossierId: "AIDD-20261204-AAA111",
    createdAt: "2026-12-04T10:00:00.000Z",
    companyName: "Bosphorus Maritime A.S.",
    jurisdiction: "TR",
    lei: "549300SYNTHETIC00001",
    registrationNumber: "TR-12345",
    domain: "bosphorus.example",
    overallScore: 28,
    riskTier: "LOW",
    decision: "AUTO_APPROVE_SDD",
    reviewCycleMonths: 36,
    sha256: "a".repeat(64),
    pillars: {
      sanctions: 0,
      uboTransparency: 15,
      jurisdiction: 20,
      corporateFootprint: 18,
      adverseMediaPep: 10,
      fatcaCrsCompliance: 10,
    },
    sanctions: {
      directHit: false,
      ofac50Triggered: false,
      entityResults: [
        {
          entity: "Bosphorus Maritime A.S.",
          riskLevel: "POSSIBLE",
          highestScore: 76,
          hitCount: 1,
          matches: [
            {
              id: "OFAC_SDN:1001",
              list: "OFAC_SDN",
              name: "BOSPHORUS OLD MATCH",
              score: 76,
              categories: ["SANCTIONS"],
              disposition: "FALSE_POSITIVE",
              discountReasons: ["Common corporate noise token"],
            },
          ],
        },
      ],
    },
    adverseMediaPep: {
      score: 10,
      pepMatches: [],
      adverseHits: [
        {
          eventCode: "REG",
          stageCode: "INV",
          rdcScore: 42,
          source: "Bing News",
          title: "Routine port inspection completed",
          url: "https://news.example.com/inspection",
        },
      ],
    },
    ubo: {
      opacityScore: 15,
      ofac50Triggered: false,
      ofac50Alerts: [],
      ubos: [
        { id: "p1", label: "Zeynep Kaya", kind: "person", country: "TR", effectivePct: 100, basis: "ownership" },
      ],
      nodes: [
        { id: "t1", label: "Bosphorus Maritime A.S.", kind: "entity", country: "TR", isTarget: true },
        { id: "p1", label: "Zeynep Kaya", kind: "person", country: "TR" },
      ],
      edges: [{ from: "p1", to: "t1", pct: 100 }],
      guoSummary: {
        guo50: [{ label: "Zeynep Kaya", effectivePct: 100 }],
        guo25: [{ label: "Zeynep Kaya", effectivePct: 100 }],
        guo10: [{ label: "Zeynep Kaya", effectivePct: 100 }],
      },
    },
    corporateFootprint: {
      score: 18,
      shellSignals: [],
      domainFootprint: {
        domain: "bosphorus.example",
        mxCount: 1,
        hasDmarc: true,
        hasSpf: true,
        providers: ["Google Workspace"],
      },
      corpRecon: {
        ok: true,
        domain: "bosphorus.example",
        toolsUsed: ["python_dns", "subfinder"],
        emails: ["info@bosphorus.example"],
        emailCount: 1,
        subdomains: ["www.bosphorus.example"],
        subdomainCount: 1,
        hosts: [
          { host: "bosphorus.example", url: "https://bosphorus.example", statusCode: 200, title: "Bosphorus", tech: ["Nginx"] },
        ],
        hostCount: 1,
        ips: ["93.184.216.34"],
        dnsIntel: {
          mx: ["10 mail.bosphorus.example"],
          spf: ["v=spf1 include:_spf.google.com ~all"],
          dmarc: ["v=DMARC1; p=reject;"],
          txt_providers: ["Google Workspace"],
        },
        notes: ["Clean baseline footprint"],
      },
    },
    eddChecklist: [
      { priority: "P2_STANDARD", action: "Collect trade registry extract", detail: "Verify active status." },
    ],
    ...overrides,
  };
}

describe("M19.2 Corporate AIDD Reporting, Export & Case Diff", () => {
  it("renders print-ready Executive HTML escaping XSS payloads and neutralizing unsafe links", () => {
    const xssDossier = makeFixtureDossier({
      companyName: `Evil Corp <script>alert(1)</script> & "Quoted"`,
      adverseMediaPep: {
        score: 80,
        pepMatches: [{ entity: `<img src=x onerror="alert(2)">`, role: "Minister", source: "TBMM" }],
        adverseHits: [
          {
            eventCode: "MLD",
            stageCode: "CVT",
            rdcScore: 95,
            source: "News",
            title: `<script>alert('xss')</script> Money laundering conviction`,
            url: "javascript:alert(1)",
          },
          {
            eventCode: "SAN",
            stageCode: "IND",
            rdcScore: 88,
            source: "Official",
            title: "Safe HTTPS citation",
            url: "https://treasury.gov/ofac/notice",
          },
          {
            eventCode: "FRD",
            stageCode: "INV",
            rdcScore: 60,
            source: "DataUrl",
            title: "Data scheme link",
            url: "data:text/html,<script>alert(3)</script>",
          },
        ],
      },
    });

    const html = aiddExport.renderExecutiveHtmlReport(xssDossier);
    assert.equal(typeof html, "string");
    assert.ok(html.includes("@media print"), "Executive HTML must include print stylesheet");
    assert.equal(/<script\b/i.test(html), false, "Executive HTML must contain ZERO <script> tags");
    assert.equal(/<[a-z][^>]*\bon[a-z]+\s*=/i.test(html), false, "Executive HTML must contain ZERO inline on*= tag attributes");
    assert.equal(/\bon[a-z]+\s*=/i.test(aiddExport.renderExecutiveHtmlReport(makeFixtureDossier())), false, "Clean Executive HTML must contain ZERO on*= occurrences");
    assert.equal(/href\s*=\s*["']\s*(?:javascript|data|vbscript):/i.test(html), false, "Unsafe URL schemes must never be rendered in href");
    assert.ok(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"), "XSS payload must be HTML-escaped");
    assert.ok(html.includes("&lt;img src=x onerror=&quot;alert(2)&quot;&gt;"), "Event-handler XSS payload must be HTML-escaped");
    assert.ok(html.includes(`href="https://treasury.gov/ofac/notice"`), "Valid HTTPS links must remain clickable");
    assert.ok(html.includes(`rel="noopener noreferrer"`), "External links must set noopener noreferrer");
    assert.ok(html.includes("bosphorus.example"));
    assert.ok(html.includes("Google Workspace"));
  });

  it("builds OpenOwnership BODS v0.4 package and deterministic SAR/STR pre-filing draft", () => {
    const dossier = makeFixtureDossier({
      overallScore: 95,
      riskTier: "CRITICAL",
      decision: "STOP_ESCALATE_MLRO",
    });

    const bods = aiddExport.buildBodsPackage(dossier);
    assert.equal(bods.schemaVersion, "0.4.0");
    assert.equal(bods.standard, "OpenOwnership BODS");
    assert.equal(bods.dossierId, dossier.dossierId);
    assert.ok(Array.isArray(bods.statements) && bods.statements.length >= 3);
    assert.equal(bods.statementCount, bods.statements.length);

    const sar1 = aiddExport.buildSarStrDraft(dossier);
    const sar2 = aiddExport.buildSarStrDraft(dossier);
    assert.ok(typeof sar1.draftId === "string" && sar1.draftId.length > 0);
    assert.equal(sar1.dossierId, dossier.dossierId);
    assert.match(sar1.sha256Fingerprint, /^[0-9a-f]{64}$/);
    assert.equal(sar1.sha256Fingerprint, sar2.sha256Fingerprint, "SAR SHA-256 fingerprint must be deterministic");
    assert.ok(
      /not an official|resmi.*değildir|internal.*draft|taslak/i.test(sar1.disclaimer),
      "SAR/STR draft must carry explicit non-filing disclaimer"
    );
    assert.ok(Array.isArray(sar1.triggeringRedFlags));
    assert.ok(Array.isArray(sar1.evidenceTimeline));
    assert.ok(Array.isArray(sar1.recommendedEddSteps));
    assert.ok(typeof sar1.narrativeMarkdown === "string" && sar1.narrativeMarkdown.includes(dossier.companyName));
  });

  it("computes deterministic dossier diff across score, tier, pillars, sanctions, adverse media, UBO, and corpRecon", () => {
    const base = makeFixtureDossier();
    const current = makeFixtureDossier({
      dossierId: "AIDD-20261204-BBB222",
      createdAt: "2026-12-04T12:00:00.000Z",
      overallScore: 88,
      riskTier: "CRITICAL",
      decision: "STOP_ESCALATE_MLRO",
      pillars: {
        sanctions: 100,
        uboTransparency: 45,
        jurisdiction: 20,
        corporateFootprint: 25,
        adverseMediaPep: 70,
        fatcaCrsCompliance: 10,
      },
      sanctions: {
        directHit: true,
        ofac50Triggered: true,
        entityResults: [
          {
            entity: "Bosphorus Maritime A.S.",
            riskLevel: "EXACT",
            highestScore: 99,
            hitCount: 1,
            matches: [
              { id: "OFAC_SDN:9999", list: "OFAC_SDN", name: "BOSPHORUS SANCTIONED NEW", score: 99, categories: ["SANCTIONS"] },
            ],
          },
        ],
      },
      adverseMediaPep: {
        score: 70,
        pepMatches: [],
        adverseHits: [
          {
            eventCode: "REG",
            stageCode: "INV",
            rdcScore: 42,
            source: "Bing News",
            title: "Routine port inspection completed",
            url: "https://news.example.com/inspection",
          },
          {
            eventCode: "SAN",
            stageCode: "CVT",
            rdcScore: 96,
            source: "Reuters",
            title: "Treasury designates maritime operator",
            url: "https://reuters.example.com/designated",
          },
        ],
      },
      ubo: {
        opacityScore: 45,
        ubos: [
          { id: "p2", label: "Sergey Ivanov", kind: "person", country: "RU", effectivePct: 60, basis: "ownership" },
        ],
      },
      corporateFootprint: {
        score: 25,
        shellSignals: ["New offshore link"],
        corpRecon: {
          ok: true,
          domain: "bosphorus.example",
          emails: ["info@bosphorus.example", "ops@bosphorus.example"],
          subdomains: ["portal.bosphorus.example"],
          hosts: [
            { host: "bosphorus.example", url: "https://bosphorus.example", statusCode: 200 },
            { host: "portal.bosphorus.example", url: "https://portal.bosphorus.example", statusCode: 200 },
          ],
          dnsIntel: { mx: [], spf: [], dmarc: [], txt_providers: [] },
        },
      },
    });

    const diff = aiddExport.compareDossiers(base, current);
    assert.equal(diff.scoreDelta, 60);
    assert.equal(diff.riskTierChanged, true);
    assert.ok(String(diff.riskTierTransition).includes("LOW") && String(diff.riskTierTransition).includes("CRITICAL"));
    assert.equal(diff.pillarDeltas.sanctions, 100);
    assert.equal(diff.sanctions.added.length, 1);
    assert.equal(diff.sanctions.removed.length, 1);
    assert.equal(diff.adverseMedia.added.length, 1);
    assert.equal(diff.adverseMedia.unchangedCount, 1);
    assert.equal(diff.ubo.addedUbos.length, 1);
    assert.equal(diff.ubo.removedUbos.length, 1);
    assert.equal(diff.ubo.opacityChanged, true);
    assert.deepEqual(diff.corpRecon.addedEmails, ["ops@bosphorus.example"]);
    assert.deepEqual(diff.corpRecon.addedSubdomains, ["portal.bosphorus.example"]);
    assert.deepEqual(diff.corpRecon.removedSubdomains, ["www.bosphorus.example"]);
    assert.equal(diff.corpRecon.addedHosts.length, 1);
    assert.ok(Array.isArray(diff.summaryLines) && diff.summaryLines.length > 0);
  });

  it("serves GET /api/aidd/dossiers/:id/export, POST /api/aidd/export, POST /api/aidd/dossiers/compare and blocks in DEMO_MODE", async () => {
    await withTempApp(false, async (port) => {
      const r1 = await httpReq(port, "POST", "/api/aidd/assess", {
        companyName: "Anatolia Clean Logistics A.S.",
        jurisdiction: "TR",
        includeWebFootprint: false,
        includeAdverseMedia: false,
        structureText: "Zeynep Kaya [TR, person] -> Anatolia Clean Logistics A.S. : 100%",
      });
      assert.equal(r1.status, 200);
      const id1 = r1.json.dossierId;

      const r2 = await httpReq(port, "POST", "/api/aidd/assess", {
        companyName: "Anatolia Clean Logistics A.S.",
        jurisdiction: "VG",
        includeWebFootprint: false,
        includeAdverseMedia: false,
        structureText: "Opaque Holding Ltd [VG, entity] -> Anatolia Clean Logistics A.S. : 100%",
      });
      assert.equal(r2.status, 200);
      const id2 = r2.json.dossierId;

      // 1. GET export HTML (default + explicit)
      const htmlRes = await httpReq(port, "GET", `/api/aidd/dossiers/${id1}/export?format=html`);
      assert.equal(htmlRes.status, 200);
      assert.match(String(htmlRes.headers["content-type"]), /^text\/html; charset=utf-8/i);
      assert.equal(htmlRes.headers["x-content-type-options"], "nosniff");
      assert.ok(String(htmlRes.headers["content-security-policy"]).includes("default-src 'none'"));
      assert.match(String(htmlRes.headers["content-disposition"]), /filename="tepegoz-aidd-[A-Za-z0-9_-]+\.html"/);
      assert.equal(/<script\b/i.test(htmlRes.text), false);

      // 2. GET export BODS, SAR, SAR-MD, JSON
      const bodsRes = await httpReq(port, "GET", `/api/aidd/dossiers/${id1}/export?format=bods`);
      assert.equal(bodsRes.status, 200);
      assert.equal(bodsRes.json?.schemaVersion, "0.4.0");

      const sarRes = await httpReq(port, "GET", `/api/aidd/dossiers/${id1}/export?format=sar`);
      assert.equal(sarRes.status, 200);
      assert.match(String(sarRes.json?.sha256Fingerprint || ""), /^[0-9a-f]{64}$/);

      const sarMdRes = await httpReq(port, "GET", `/api/aidd/dossiers/${id1}/export?format=sar&raw=md`);
      assert.equal(sarMdRes.status, 200);
      assert.match(String(sarMdRes.headers["content-type"]), /^text\/markdown; charset=utf-8/i);

      const jsonRes = await httpReq(port, "GET", `/api/aidd/dossiers/${id1}/export?format=json`);
      assert.equal(jsonRes.status, 200);
      assert.equal(jsonRes.json?.dossierId, id1);

      // 3. Invalid format, path traversal, and missing dossier
      assert.equal((await httpReq(port, "GET", `/api/aidd/dossiers/${id1}/export?format=exe`)).status, 400);
      assert.equal((await httpReq(port, "GET", "/api/aidd/dossiers/../etc/export")).status, 400);
      assert.equal((await httpReq(port, "GET", "/api/aidd/dossiers/..%2Fetc/export")).status, 400);
      assert.equal((await httpReq(port, "GET", "/api/aidd/dossiers/bad!id/export")).status, 400);
      assert.equal((await httpReq(port, "GET", "/api/aidd/dossiers/AIDD-20261204-FFFFFF/export")).status, 404);

      // 4. POST /api/aidd/export (unsaved inline dossier + saved dossierId)
      const inlineExport = await httpReq(port, "POST", "/api/aidd/export", {
        dossier: makeFixtureDossier(),
        format: "html",
      });
      assert.equal(inlineExport.status, 200);
      assert.equal(inlineExport.headers["x-content-type-options"], "nosniff");
      assert.ok(inlineExport.text.includes("Bosphorus Maritime A.S."));

      const savedExport = await httpReq(port, "POST", "/api/aidd/export", {
        dossierId: id1,
        format: "bods",
      });
      assert.equal(savedExport.status, 200);
      assert.equal(savedExport.json?.dossierId, id1);
      assert.equal((await httpReq(port, "POST", "/api/aidd/export", { dossierId: "../etc", format: "html" })).status, 400);
      assert.equal((await httpReq(port, "POST", "/api/aidd/export", { dossierId: "AIDD-20261204-FFFFFF", format: "html" })).status, 404);

      // 5. POST /api/aidd/dossiers/compare (saved IDs + inline + error cases)
      const cmpSaved = await httpReq(port, "POST", "/api/aidd/dossiers/compare", {
        baseId: id1,
        targetId: id2,
      });
      assert.equal(cmpSaved.status, 200);
      assert.equal(cmpSaved.json?.ok, true);
      assert.equal(cmpSaved.json?.base?.id, id1);
      assert.equal(cmpSaved.json?.current?.id, id2);
      assert.ok(cmpSaved.json?.scoreDelta > 0);

      const cmpInline = await httpReq(port, "POST", "/api/aidd/dossiers/compare", {
        baseDossier: makeFixtureDossier({ overallScore: 20, riskTier: "LOW" }),
        targetDossier: makeFixtureDossier({ overallScore: 65, riskTier: "HIGH" }),
      });
      assert.equal(cmpInline.status, 200);
      assert.equal(cmpInline.json?.scoreDelta, 45);
      assert.equal(cmpInline.json?.riskTierChanged, true);

      assert.equal((await httpReq(port, "POST", "/api/aidd/dossiers/compare", { baseId: "../bad", targetId: id2 })).status, 400);
      assert.equal((await httpReq(port, "POST", "/api/aidd/dossiers/compare", { baseId: id1, targetId: "AIDD-20261204-FFFFFF" })).status, 404);
    });

    // 6. ARGUS_DEMO_MODE=1 must block ALL new endpoints with 403
    await withTempApp(true, async (port) => {
      assert.equal((await httpReq(port, "GET", "/api/aidd/dossiers/AIDD-20261204-AAAAAA/export")).status, 403);
      assert.equal((await httpReq(port, "POST", "/api/aidd/export", { dossier: makeFixtureDossier(), format: "html" })).status, 403);
      assert.equal((await httpReq(port, "POST", "/api/aidd/dossiers/compare", { baseId: "AIDD-20261204-AAAAAA", targetId: "AIDD-20261204-BBBBBB" })).status, 403);
    });
  });

  it("exposes AIDD export & timeline diff UI hooks in tepegoz-workbench.html with zero inline on*= handlers (CSP sha256 safe)", () => {
    for (const token of [
      'id="aiddExportHtmlBtn"',
      'id="aiddExportBodsBtn"',
      'id="aiddExportSarBtn"',
      'id="aiddSarPreview"',
      'id="aiddCompareBaseSelect"',
      'id="aiddCompareTargetSelect"',
      'id="aiddCompareBtn"',
      'id="aiddCompareResult"',
      "/api/aidd/export",
      "/api/aidd/dossiers/compare",
    ]) {
      assert.ok(TEPEGOZ_WORKBENCH_HTML.includes(token), `Missing UI hook: ${token}`);
    }

    const htmlWithoutScripts = TEPEGOZ_WORKBENCH_HTML.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, "");
    const inlineHandlerMatches = htmlWithoutScripts.match(/\bon[a-z]+\s*=\s*(?:"[^"]*"|'[^']*')/gi) || [];
    assert.deepEqual(inlineHandlerMatches, [], "Workbench HTML must have zero inline on*= event handlers");

    const csp = buildHtmlCsp(TEPEGOZ_WORKBENCH_HTML);
    const scriptSrc = csp.split(";").map((s) => s.trim()).find((s) => s.startsWith("script-src ")) || "";
    assert.ok(scriptSrc.includes("'sha256-"));
    assert.equal(scriptSrc.includes("'unsafe-inline'"), false);
    assert.equal(scriptSrc.includes("'unsafe-hashes'"), false);

    const scriptMatches = [...TEPEGOZ_WORKBENCH_HTML.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
    assert.ok(scriptMatches.length >= 1);
    for (const m of scriptMatches) {
      assert.doesNotThrow(() => new vm.Script(m[1]));
    }
  });
});
