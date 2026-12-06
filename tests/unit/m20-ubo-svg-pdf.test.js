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

function httpReqBuf(port, method, reqPath, body = null, extraHeaders = {}) {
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
          const buffer = Buffer.concat(chunks);
          const text = buffer.toString("utf8");
          let json = null;
          try { json = JSON.parse(text); } catch { json = null; }
          resolve({ status: res.statusCode, headers: res.headers, buffer, text, json });
        });
      }
    );
    req.on("error", reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

async function withTempApp(demoMode, fn) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m20-svgpdf-"));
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
    if (typeof aiddExport._setPdfRunnerForTests === "function") {
      aiddExport._setPdfRunnerForTests(null);
    }
    await app.stop().catch(() => {});
    if (prevDemo === undefined) delete process.env.ARGUS_DEMO_MODE;
    else process.env.ARGUS_DEMO_MODE = prevDemo;
    aiddSanctions._clearIndexCache();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function makeRichDossier(overrides = {}) {
  return {
    ok: true,
    dossierId: "AIDD-20261205-M20001",
    createdAt: "2026-12-05T00:10:00.000Z",
    companyName: "Boğaziçi Denizcilik ve Lojistik A.Ş. — ĞÜŞİÖÇğüşıöç",
    jurisdiction: "TR",
    lei: "549300SYNTHETICM2001",
    registrationNumber: "TR-987654",
    domain: "bogazici.example",
    overallScore: 91,
    riskTier: "CRITICAL",
    decision: "STOP_ESCALATE_MLRO",
    reviewCycleMonths: 0,
    sha256: "b".repeat(64),
    pillars: {
      sanctions: 100,
      uboTransparency: 72,
      jurisdiction: 65,
      corporateFootprint: 28,
      adverseMediaPep: 60,
      fatcaCrsCompliance: 15,
    },
    sanctions: {
      directHit: true,
      ofac50Triggered: true,
      entityResults: [
        {
          entity: "Sergey Ivanov",
          riskLevel: "EXACT",
          highestScore: 98,
          hitCount: 1,
          matches: [
            {
              id: "OFAC_SDN:1001",
              list: "OFAC_SDN",
              name: "IVANOV, Sergey",
              score: 98,
              categories: ["SANCTIONS"],
            },
          ],
        },
      ],
    },
    adverseMediaPep: {
      score: 60,
      pepMatches: [{ entity: "Ahmet Yılmaz", role: "Former Minister", source: "TBMM" }],
      adverseHits: [
        {
          eventCode: "SAN",
          stageCode: "CVT",
          rdcScore: 94,
          source: "Official Gazette",
          title: "Sanctions compliance warning & <b>alert</b>",
          url: "https://treasury.gov/ofac",
        },
      ],
    },
    ubo: {
      opacityScore: 72,
      ofac50Triggered: true,
      ofac50Alerts: [{ reason: "Sanctioned UBO holds >= 50% effective control" }],
      ubos: [
        { id: "p1", label: "Sergey Ivanov", kind: "person", country: "RU", effectivePct: 51, basis: "ownership" },
        { id: "p2", label: "Ahmet Yılmaz", kind: "person", country: "TR", effectivePct: 29, basis: "ownership" },
      ],
      nodes: [
        { id: "t1", label: "Boğaziçi Denizcilik A.Ş.", kind: "entity", country: "TR", isTarget: true, effectivePct: 100 },
        { id: "h1", label: "Aegean Offshore Holding Ltd", kind: "entity", country: "VG", effectivePct: 60 },
        { id: "h2", label: "Nordic Listed Corp", kind: "entity", country: "SE", isPublicListed: true, effectivePct: 20 },
        { id: "p1", label: "Sergey Ivanov", kind: "person", country: "RU", directlySanctioned: true, effectivePct: 51 },
        { id: "p2", label: "Ahmet Yılmaz", kind: "person", country: "TR", effectivePct: 29 },
      ],
      edges: [
        { from: "h1", to: "t1", pct: 60, controlRights: ["voting"] },
        { from: "h2", to: "t1", pct: 20, controlRights: [] },
        { from: "p1", to: "h1", pct: 85, controlRights: ["board_control"] },
        { from: "p2", to: "t1", pct: 20, controlRights: ["SMO"] },
      ],
      guoSummary: {
        guo50: [{ label: "Sergey Ivanov", effectivePct: 51 }],
        guo25: [{ label: "Sergey Ivanov", effectivePct: 51 }, { label: "Ahmet Yılmaz", effectivePct: 29 }],
        guo10: [{ label: "Sergey Ivanov", effectivePct: 51 }, { label: "Ahmet Yılmaz", effectivePct: 29 }],
      },
    },
    corporateFootprint: {
      score: 28,
      shellSignals: ["Offshore BVI parent holding"],
      corpRecon: {
        ok: true,
        domain: "bogazici.example",
        toolsUsed: ["python_dns"],
        emails: ["uyum@bogazici.example"],
        emailCount: 1,
        subdomains: ["portal.bogazici.example"],
        subdomainCount: 1,
        hosts: [{ host: "bogazici.example", url: "https://bogazici.example", statusCode: 200, title: "Boğaziçi", tech: ["Nginx"] }],
        hostCount: 1,
        ips: ["93.184.216.34"],
        dnsIntel: {
          mx: ["10 mail.bogazici.example"],
          spf: ["v=spf1 include:_spf.google.com ~all"],
          dmarc: ["v=DMARC1; p=reject;"],
          txt_providers: ["Google Workspace"],
        },
        notes: ["Türkçe karakter testi: ğüşıöçĞÜŞİÖÇ"],
      },
    },
    eddChecklist: [
      { priority: "P0_CRITICAL", action: "MLRO Esakalasyonu", detail: "OFAC %50 kuralı tetiklendi." },
    ],
    ...overrides,
  };
}

describe("M20: Visual UBO Ownership Graph SVG & Binary PDF Executive Export", () => {
  it("renders multi-tier UBO SVG with %/control labels, empty placeholder, and strict XSS escaping", () => {
    const dossier = makeRichDossier();
    const svg = aiddExport.renderUboGraphSvg(dossier);
    assert.equal(typeof svg, "string");
    assert.ok(svg.includes('xmlns="http://www.w3.org/2000/svg"'));
    assert.ok(svg.includes("viewBox="));
    assert.ok(svg.includes("Sergey Ivanov"));
    assert.ok(svg.includes("Aegean Offshore Holding") || svg.includes("Aegean Offshore"));
    assert.ok(svg.includes("60%"));
    assert.ok(svg.includes("voting") || svg.includes("85%"));
    assert.equal(/<script\b/i.test(svg), false);
    assert.equal(/<[a-z][^>]*\bon[a-z]+\s*=/i.test(svg), false);
    assert.equal(/javascript:/i.test(svg), false);
    assert.equal(/\b(?:xlink:)?href\s*=/i.test(svg), false);

    // Empty graph fallback
    const emptySvg = aiddExport.renderUboGraphSvg({ ubo: { nodes: [], edges: [] } });
    assert.ok(emptySvg.includes('xmlns="http://www.w3.org/2000/svg"'));
    assert.ok(emptySvg.includes("viewBox="));
    assert.equal(/<script\b/i.test(emptySvg), false);

    // Adversarial XSS payload in node/edge labels
    const xssDossier = makeRichDossier({
      ubo: {
        nodes: [
          { id: "t1", label: `<script>alert(1)</script>`, kind: "entity", country: "TR", isTarget: true },
          { id: "p1", label: `Evil" onload="alert(2)" javascript:alert(3)`, kind: "person", country: "RU", directlySanctioned: true },
        ],
        edges: [{ from: "p1", to: "t1", pct: 100, controlRights: [`<img onerror=alert(4)>`] }],
        ubos: [{ id: "p1", label: "Evil", effectivePct: 100 }],
      },
    });
    const xssSvg = aiddExport.renderUboGraphSvg(xssDossier);
    assert.equal(/<script\b/i.test(xssSvg), false);
    assert.equal(/<[a-z][^>]*\bon[a-z]+\s*=/i.test(xssSvg), false);
    assert.ok(xssSvg.includes("&lt;script&gt;"));
  });

  it("embeds UBO SVG inside renderExecutiveHtmlReport while preserving zero <script> and zero on*= invariants", () => {
    const html = aiddExport.renderExecutiveHtmlReport(makeRichDossier());
    assert.ok(html.includes("<svg "), "Executive HTML report must embed the UBO SVG graph");
    assert.equal(/<script\b/i.test(html), false);
    assert.equal(/<[a-z][^>]*\bon[a-z]+\s*=/i.test(html), false);
  });

  it("generates real binary %PDF- Buffer with Turkish UTF-8 and adversarial XML/XSS strings via aidd-pdf-worker.py", async () => {
    const adversarialDossier = makeRichDossier({
      companyName: `Çelik & <script>alert(1)</script> <b>Şirketi</b> ĞÜŞİÖÇğüşıöç`,
    });
    const buf = await aiddExport.renderExecutivePdfBuffer(adversarialDossier);
    assert.ok(Buffer.isBuffer(buf), "Expected PDF output to be a Buffer");
    assert.ok(buf.length > 2000, `Expected PDF > 2000 bytes, got ${buf.length}`);
    assert.equal(buf.subarray(0, 5).toString("ascii"), "%PDF-");
    assert.ok(buf.toString("latin1").includes("%%EOF"), "Expected valid %%EOF trailer in PDF");
  });

  it("serves format=svg and format=pdf on GET & POST export routes with security headers, traversal 400, 404, 401 auth, 403 demo mode, and 503 PDF_UNAVAILABLE fallback", async () => {
    await withTempApp(false, async (port) => {
      const assess = await httpReqBuf(port, "POST", "/api/aidd/assess", {
        companyName: "Karadeniz Lojistik A.Ş.",
        jurisdiction: "TR",
        includeWebFootprint: false,
        includeAdverseMedia: false,
        structureText: "Mehmet Öztürk [TR, person] -> Karadeniz Lojistik A.Ş. : 100%",
      });
      assert.equal(assess.status, 200);
      const id = assess.json.dossierId;

      // GET format=svg
      const getSvg = await httpReqBuf(port, "GET", `/api/aidd/dossiers/${id}/export?format=svg`);
      assert.equal(getSvg.status, 200);
      assert.match(String(getSvg.headers["content-type"]), /^image\/svg\+xml; charset=utf-8/i);
      assert.equal(getSvg.headers["x-content-type-options"], "nosniff");
      assert.ok(String(getSvg.headers["content-security-policy"]).includes("default-src 'none'"));
      assert.match(String(getSvg.headers["content-disposition"]), /filename="tepegoz-aidd-[A-Za-z0-9_-]+\.ubo-graph\.svg"/);
      assert.ok(getSvg.text.includes("<svg "));
      assert.equal(/<script\b/i.test(getSvg.text), false);

      // GET format=pdf (real binary PDF)
      const getPdf = await httpReqBuf(port, "GET", `/api/aidd/dossiers/${id}/export?format=pdf`);
      assert.equal(getPdf.status, 200);
      assert.match(String(getPdf.headers["content-type"]), /^application\/pdf/i);
      assert.equal(getPdf.headers["x-content-type-options"], "nosniff");
      assert.match(String(getPdf.headers["content-disposition"]), /filename="tepegoz-aidd-[A-Za-z0-9_-]+\.dossier\.pdf"/);
      assert.equal(getPdf.buffer.subarray(0, 5).toString("ascii"), "%PDF-");
      assert.ok(getPdf.buffer.length > 2000);

      // POST /api/aidd/export format=svg & format=pdf
      const postSvg = await httpReqBuf(port, "POST", "/api/aidd/export", {
        dossier: makeRichDossier(),
        format: "svg",
      });
      assert.equal(postSvg.status, 200);
      assert.match(String(postSvg.headers["content-type"]), /^image\/svg\+xml/i);
      assert.ok(postSvg.text.includes("Sergey Ivanov"));

      const postPdf = await httpReqBuf(port, "POST", "/api/aidd/export", {
        dossier: makeRichDossier(),
        format: "pdf",
      });
      assert.equal(postPdf.status, 200);
      assert.match(String(postPdf.headers["content-type"]), /^application\/pdf/i);
      assert.equal(postPdf.buffer.subarray(0, 5).toString("ascii"), "%PDF-");

      // Path traversal 400 & missing ID 404
      assert.equal((await httpReqBuf(port, "GET", "/api/aidd/dossiers/../etc/export?format=svg")).status, 400);
      assert.equal((await httpReqBuf(port, "GET", "/api/aidd/dossiers/..%2Fetc/export?format=pdf")).status, 400);
      assert.equal((await httpReqBuf(port, "GET", "/api/aidd/dossiers/AIDD-20261205-FFFFFF/export?format=svg")).status, 404);
      assert.equal((await httpReqBuf(port, "GET", "/api/aidd/dossiers/AIDD-20261205-FFFFFF/export?format=pdf")).status, 404);

      // 503 graceful fallback when PDF worker is unavailable
      aiddExport._setPdfRunnerForTests(async () => {
        const err = new Error("reportlab missing");
        err.code = "PDF_UNAVAILABLE";
        throw err;
      });
      const unavail = await httpReqBuf(port, "POST", "/api/aidd/export", {
        dossier: makeRichDossier(),
        format: "pdf",
      });
      assert.equal(unavail.status, 503);
      assert.equal(unavail.json?.ok, false);
      assert.equal(unavail.json?.code, "PDF_UNAVAILABLE");
      aiddExport._setPdfRunnerForTests(null);

      // Auth 401 when PIN + requireLocalhostAuth enabled
      const sec = await httpReqBuf(port, "POST", "/api/security", {
        action: "enable",
        pin: "246810",
        requireLocalhostAuth: true,
      });
      assert.equal(sec.status, 200);
      const token = sec.json.token;

      assert.equal((await httpReqBuf(port, "GET", `/api/aidd/dossiers/${id}/export?format=svg`)).status, 401);
      assert.equal((await httpReqBuf(port, "GET", `/api/aidd/dossiers/${id}/export?format=pdf`)).status, 401);
      assert.equal((await httpReqBuf(port, "POST", "/api/aidd/export", { dossierId: id, format: "svg" })).status, 401);

      const authedSvg = await httpReqBuf(
        port,
        "GET",
        `/api/aidd/dossiers/${id}/export?format=svg`,
        null,
        { Authorization: `Bearer ${token}` }
      );
      assert.equal(authedSvg.status, 200);
    });

    // ARGUS_DEMO_MODE=1 -> 403 for svg & pdf on GET and POST
    await withTempApp(true, async (port) => {
      assert.equal((await httpReqBuf(port, "GET", "/api/aidd/dossiers/AIDD-20261205-M20001/export?format=svg")).status, 403);
      assert.equal((await httpReqBuf(port, "GET", "/api/aidd/dossiers/AIDD-20261205-M20001/export?format=pdf")).status, 403);
      assert.equal((await httpReqBuf(port, "POST", "/api/aidd/export", { dossier: makeRichDossier(), format: "svg" })).status, 403);
      assert.equal((await httpReqBuf(port, "POST", "/api/aidd/export", { dossier: makeRichDossier(), format: "pdf" })).status, 403);
    });
  });

  it("exposes PDF/SVG export buttons and live DOM-SVG UBO graph in tepegoz-workbench.html with zero on*= and zero innerHTML", () => {
    for (const token of [
      'id="aiddExportPdfBtn"',
      'id="aiddExportSvgBtn"',
      'id="aiddUboGraphWrap"',
      "createElementNS",
    ]) {
      assert.ok(TEPEGOZ_WORKBENCH_HTML.includes(token), `Missing Workbench hook: ${token}`);
    }

    assert.equal(/\binnerHTML\b/.test(TEPEGOZ_WORKBENCH_HTML), false, "Workbench HTML must not use innerHTML");

    const htmlWithoutScripts = TEPEGOZ_WORKBENCH_HTML.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, "");
    const inlineHandlerMatches = htmlWithoutScripts.match(/\bon[a-z]+\s*=\s*(?:"[^"]*"|'[^']*')/gi) || [];
    assert.deepEqual(inlineHandlerMatches, [], "Workbench HTML must have zero inline on*= attributes");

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
