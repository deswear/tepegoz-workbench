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
const aiddBatch = require("../../src/ai/aidd-batch");
const aiddSanctions = require("../../src/ai/aidd-sanctions");
const { buildHtmlCsp } = require("../../src/api/router");
const { TEPEGOZ_WORKBENCH_HTML } = require("../../src/api/tepegoz-workbench");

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
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m21-batch-"));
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
    if (typeof aiddBatch._setBatchScreenFnForTests === "function") {
      aiddBatch._setBatchScreenFnForTests(null);
    }
    await app.stop().catch(() => {});
    if (prevDemo === undefined) delete process.env.ARGUS_DEMO_MODE;
    else process.env.ARGUS_DEMO_MODE = prevDemo;
    aiddSanctions._clearIndexCache();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function makeStubScreenFn() {
  return async (query) => {
    const name = String(query.name || "");
    const ids = Array.isArray(query.identifiers) ? query.identifiers : [];
    if (/sergey ivanov/i.test(name)) {
      return {
        ok: true,
        hitCount: 1,
        highestScore: 99,
        riskLevel: "EXACT",
        suppressedCount: 0,
        matches: [
          { id: "OFAC_SDN:1001", list: "OFAC_SDN", name: "IVANOV, Sergey", score: 99, categories: ["SANCTIONS"] },
        ],
      };
    }
    if (ids.some((i) => /^0xdeadbeef/i.test(String(i)))) {
      return {
        ok: true,
        hitCount: 1,
        highestScore: 100,
        riskLevel: "EXACT",
        suppressedCount: 0,
        matches: [
          {
            id: "OFAC_SDN:CRYPTO1",
            list: "OFAC_SDN",
            name: "LAZARUS WALLET",
            score: 100,
            categories: ["SANCTIONS"],
            matchReason: "EXACT_CRYPTO_ADDRESS",
            cryptoAddresses: ["0xdeadbeef00000000000000000000000000000001"],
          },
        ],
      };
    }
    if (/good guy corp/i.test(name)) {
      return {
        ok: true,
        hitCount: 0,
        highestScore: 0,
        riskLevel: "CLEAR",
        suppressedCount: 1,
        matches: [],
      };
    }
    return {
      ok: true,
      hitCount: 0,
      highestScore: 0,
      riskLevel: "CLEAR",
      suppressedCount: 0,
      matches: [],
    };
  };
}

function makeNetworkFixtures() {
  const d1 = {
    dossierId: "AIDD-20261205-NET001",
    companyName: "Aegean Maritime A.S.",
    jurisdiction: "TR",
    lei: "549300SHAREDLEI00001",
    domain: "aegean-shell.example",
    overallScore: 92,
    riskTier: "CRITICAL",
    sanctions: {
      entityResults: [
        {
          entity: "Sergey Ivanov",
          hitCount: 1,
          highestScore: 99,
          matches: [{ id: "OFAC_SDN:1001", list: "OFAC_SDN", name: "IVANOV, Sergey", score: 99 }],
        },
      ],
    },
    ubo: {
      ubos: [{ id: "u1", label: "Sergey Ivanov", country: "RU", effectivePct: 60 }],
      nodes: [
        { id: "t1", label: "Aegean Maritime A.S.", kind: "entity", isTarget: true },
        { id: "u1", label: "Sergey Ivanov", kind: "person", country: "RU" },
      ],
    },
    corporateFootprint: {
      corpRecon: {
        ok: true,
        domain: "aegean-shell.example",
        ips: ["198.51.100.77"],
        emails: ["ops@shell-hub.example"],
        subdomains: ["mail.aegean-shell.example"],
        dnsIntel: { mx: ["10 mx.private-shell-relay.example"], spf: [], dmarc: [], txt_providers: [] },
      },
    },
  };

  const d2 = {
    dossierId: "AIDD-20261205-NET002",
    companyName: "BlackSea Freight Ltd",
    jurisdiction: "VG",
    domain: "blacksea-freight.example",
    overallScore: 86,
    riskTier: "CRITICAL",
    sanctions: {
      entityResults: [
        {
          entity: "Sergey Ivanov",
          hitCount: 1,
          highestScore: 99,
          matches: [{ id: "OFAC_SDN:1001", list: "OFAC_SDN", name: "IVANOV, Sergey", score: 99 }],
        },
      ],
    },
    ubo: {
      ubos: [{ id: "u1", label: "Sergey Ivanov", country: "RU", effectivePct: 55 }],
      nodes: [
        { id: "t2", label: "BlackSea Freight Ltd", kind: "entity", isTarget: true },
        { id: "u1", label: "Sergey Ivanov", kind: "person", country: "RU" },
      ],
    },
    corporateFootprint: {
      corpRecon: {
        ok: true,
        domain: "blacksea-freight.example",
        ips: ["198.51.100.77"],
        emails: ["ops@shell-hub.example"],
        subdomains: ["portal.blacksea-freight.example"],
        dnsIntel: { mx: ["10 mx.private-shell-relay.example"], spf: [], dmarc: [], txt_providers: [] },
      },
    },
  };

  const d3 = {
    dossierId: "AIDD-20261205-NET003",
    companyName: "Anatolia Clean Foods A.S.",
    jurisdiction: "TR",
    domain: "anatolia-clean.example",
    overallScore: 15,
    riskTier: "LOW",
    sanctions: { entityResults: [] },
    ubo: {
      ubos: [{ id: "u3", label: "Zeynep Kaya", country: "TR", effectivePct: 100 }],
      nodes: [
        { id: "t3", label: "Anatolia Clean Foods A.S.", kind: "entity", isTarget: true },
        { id: "u3", label: "Zeynep Kaya", kind: "person", country: "TR" },
      ],
    },
    corporateFootprint: {
      corpRecon: {
        ok: true,
        domain: "anatolia-clean.example",
        ips: ["203.0.113.10"],
        emails: ["info@anatolia-clean.example"],
        subdomains: [],
        dnsIntel: { mx: ["10 aspmx.l.google.com"], spf: [], dmarc: [], txt_providers: ["Google Workspace"] },
      },
    },
  };

  return [d1, d2, d3];
}

describe("M21: Batch Portfolio Screening (CSV/JSON) & Cross-Case Link Intelligence", () => {
  it("parses RFC-4180 CSV with BOM, Turkish headers/chars, quoted commas, and enforces 200-row / 1MB limits", () => {
    const csv =
      `\uFEFFÜnvan,Tür,Ülke,Alan Adı,Cüzdan\r\n` +
      `"Boğaziçi Denizcilik, ""Lojistik"" A.Ş.",entity,TR,bogazici.example,\r\n` +
      `Sergey Ivanov,individual,RU,,0xdeadbeef00000000000000000000000000000001\n`;

    const rows = aiddBatch.parseBatchCsv(csv);
    assert.equal(rows.length, 2);
    assert.equal(rows[0].name, `Boğaziçi Denizcilik, "Lojistik" A.Ş.`);
    assert.equal(rows[0].jurisdiction, "TR");
    assert.equal(rows[0].domain, "bogazici.example");
    assert.equal(rows[1].name, "Sergey Ivanov");
    assert.equal(rows[1].wallet, "0xdeadbeef00000000000000000000000000000001");

    // >200 rows -> BATCH_LIMIT_EXCEEDED
    const tooMany = ["name,country", ...Array.from({ length: 201 }, (_, i) => `Entity ${i},TR`)].join("\n");
    assert.throws(
      () => aiddBatch.parseBatchCsv(tooMany),
      (err) => err && err.code === "BATCH_LIMIT_EXCEEDED"
    );

    // >1 MB -> BATCH_LIMIT_EXCEEDED
    const tooBig = "name,notes\n" + "A," + "X".repeat(1024 * 1024 + 100);
    assert.throws(
      () => aiddBatch.parseBatchCsv(tooBig),
      (err) => err && err.code === "BATCH_LIMIT_EXCEEDED"
    );

    // Empty -> BATCH_INVALID_INPUT
    assert.throws(
      () => aiddBatch.parseBatchCsv("   "),
      (err) => err && err.code === "BATCH_INVALID_INPUT"
    );
  });

  it("neutralizes Excel/Calc CSV formula injection in sanitizeCsvCell and exportBatchResultsCsv", () => {
    const payloads = [
      `=CMD|' /C calc'!A0`,
      `=HYPERLINK("http://evil.example","click")`,
      `+1+1`,
      `-2+3`,
      `@SUM(A1:A10)`,
      `\t=1+1`,
      `\r=1+1`,
      `   =1+1`,
    ];
    for (const p of payloads) {
      const cell = aiddBatch.sanitizeCsvCell(p);
      const unquoted = cell.startsWith('"') && cell.endsWith('"') ? cell.slice(1, -1).replace(/""/g, '"') : cell;
      assert.ok(unquoted.startsWith("'"), `Formula payload must be apostrophe-prefixed: ${JSON.stringify(p)} -> ${cell}`);
    }

    const csvOut = aiddBatch.exportBatchResultsCsv({
      results: [
        {
          rowIndex: 1,
          inputName: `=HYPERLINK("http://evil","x")`,
          entityType: "entity",
          jurisdiction: "TR",
          riskTier: "HIGH",
          riskScore: 75,
          topMatchName: `+CMD`,
          topMatchSource: `@OFAC`,
          matchScore: 88,
          disposition: `-FP`,
          cryptoHit: false,
          flags: [`\t=BAD`],
          screenedAt: "2026-12-05T11:00:00.000Z",
        },
      ],
    });
    const lines = csvOut.trim().split(/\r?\n/);
    assert.equal(lines.length, 2);
    assert.ok(lines[0].includes("rowIndex") && lines[0].includes("inputName") && lines[0].includes("cryptoHit"));
    assert.ok(lines[1].includes(`"'=HYPERLINK`), "Exported CSV must neutralize formula in inputName");
    assert.ok(lines[1].includes(`'+CMD`) || lines[1].includes(`"'+CMD"`));
    assert.ok(lines[1].includes(`'@OFAC`) || lines[1].includes(`"'@OFAC"`));
  });

  it("runs batch screening with sanctions, Watchman crypto wallet, Good Guy FP suppression, and high-risk jurisdiction KPIs", async () => {
    const res = await aiddBatch.runBatchScreening(
      {
        format: "json",
        data: [
          { name: "Sergey Ivanov", type: "individual", jurisdiction: "RU" },
          { name: "Crypto Suspect", type: "entity", jurisdiction: "US", wallet: "0xdeadbeef00000000000000000000000000000001" },
          { name: "Good Guy Corp", type: "entity", jurisdiction: "TR" },
          { name: "Tehran Trading Co", type: "entity", jurisdiction: "IR" },
          { name: "Clean Ankara A.S.", type: "entity", jurisdiction: "TR" },
        ],
      },
      { screenFn: makeStubScreenFn() }
    );

    assert.equal(res.ok, true);
    assert.equal(res.totalRows, 5);
    assert.ok(res.summary.CRITICAL >= 2);
    assert.ok(res.summary.sanctionedCount >= 2);
    assert.equal(res.summary.cryptoHitCount, 1);
    assert.equal(res.summary.suppressedFalsePositives, 1);
    assert.ok(res.summary.highRiskJurisdictionCount >= 2);
    assert.equal(res.results.length, 5);
    assert.ok(Array.isArray(res.topAlerts) && res.topAlerts.length >= 2);
  });

  it("builds cross-case link intelligence network (shared UBO/IP/email/sanction + clusters) and XSS-safe SVG", () => {
    const dossiers = makeNetworkFixtures();
    const net = aiddBatch.buildCrossCaseNetwork(dossiers);
    assert.equal(net.ok, true);
    assert.equal(net.dossierCount, 3);

    const sharedKinds = new Set(net.sharedPivots.map((p) => p.kind));
    assert.ok(sharedKinds.has("ubo"), "Expected shared UBO pivot");
    assert.ok(sharedKinds.has("sanction"), "Expected shared sanction pivot");
    assert.ok(sharedKinds.has("infra_ip"), "Expected shared CorpRecon IP pivot");
    assert.ok(sharedKinds.has("email"), "Expected shared CorpRecon email pivot");
    assert.equal(net.clusters.length, 1);
    assert.equal(net.clusters[0].dossierIds.length, 2);
    assert.ok(Array.isArray(net.riskHighlights) && net.riskHighlights.length >= 1);

    // SVG rendering + XSS safety
    const xssDossiers = [
      {
        ...dossiers[0],
        companyName: `<script>alert(1)</script> Corp`,
        ubo: { ubos: [{ id: "u1", label: `<img src=x onerror="alert(2)">`, effectivePct: 80 }], nodes: [] },
      },
      {
        ...dossiers[1],
        companyName: `javascript:alert(3)`,
        ubo: { ubos: [{ id: "u1", label: `<img src=x onerror="alert(2)">`, effectivePct: 80 }], nodes: [] },
      },
    ];
    const xssNet = aiddBatch.buildCrossCaseNetwork(xssDossiers);
    const svg = aiddBatch.renderCrossCaseNetworkSvg(xssNet);
    assert.ok(svg.includes('xmlns="http://www.w3.org/2000/svg"'));
    assert.ok(svg.includes("viewBox="));
    assert.equal(/<script\b/i.test(svg), false);
    assert.equal(/<[a-z][^>]*\bon[a-z]+\s*=/i.test(svg), false);
    assert.equal(/\b(?:xlink:)?href\s*=/i.test(svg), false);
    assert.ok(svg.includes("&lt;script&gt;"));
  });

  it("serves POST /api/aidd/batch-screen, GET/POST /api/aidd/network, enforces limits, traversal 400, auth 401, and DEMO_MODE 403", async () => {
    await withTempApp(false, async (port) => {
      aiddBatch._setBatchScreenFnForTests(makeStubScreenFn());

      // 1. POST /api/aidd/batch-screen JSON
      const batchJson = await httpReq(port, "POST", "/api/aidd/batch-screen", {
        format: "csv",
        data: `name,type,jurisdiction,wallet\nSergey Ivanov,individual,RU,\n=HYPERLINK("http://evil","x"),entity,TR,\n`,
      });
      assert.equal(batchJson.status, 200);
      assert.equal(batchJson.json?.ok, true);
      assert.equal(batchJson.json?.totalRows, 2);
      assert.ok(batchJson.json?.summary?.CRITICAL >= 1);

      // 2. POST /api/aidd/batch-screen?export=csv (formula-injection safe)
      const batchCsv = await httpReq(port, "POST", "/api/aidd/batch-screen?export=csv", {
        format: "csv",
        data: `name,type,jurisdiction\n=CMD|' /C calc'!A0,entity,TR\n+1+1,entity,TR\n`,
      });
      assert.equal(batchCsv.status, 200);
      assert.match(String(batchCsv.headers["content-type"]), /^text\/csv; charset=utf-8/i);
      assert.equal(batchCsv.headers["x-content-type-options"], "nosniff");
      assert.match(String(batchCsv.headers["content-disposition"]), /filename="tepegoz-batch-[A-Za-z0-9_-]+\.csv"/);
      assert.ok(batchCsv.text.includes("'=CMD"));
      assert.ok(batchCsv.text.includes("'+1+1"));

      // 3. >200 rows -> 400 BATCH_LIMIT_EXCEEDED
      const overLimit = await httpReq(port, "POST", "/api/aidd/batch-screen", {
        format: "json",
        data: Array.from({ length: 201 }, (_, i) => ({ name: `Row ${i}`, jurisdiction: "TR" })),
      });
      assert.equal(overLimit.status, 400);
      assert.equal(overLimit.json?.code, "BATCH_LIMIT_EXCEEDED");

      // 4. Create 2 saved dossiers sharing a UBO and verify GET /api/aidd/network (JSON & SVG)
      const a1 = await httpReq(port, "POST", "/api/aidd/assess", {
        companyName: "Alpha Holding A.S.",
        jurisdiction: "TR",
        includeWebFootprint: false,
        includeAdverseMedia: false,
        structureText: "Shared Nominee [CY, person] -> Alpha Holding A.S. : 60%",
      });
      const a2 = await httpReq(port, "POST", "/api/aidd/assess", {
        companyName: "Beta Shipping Ltd",
        jurisdiction: "VG",
        includeWebFootprint: false,
        includeAdverseMedia: false,
        structureText: "Shared Nominee [CY, person] -> Beta Shipping Ltd : 75%",
      });
      assert.equal(a1.status, 200);
      assert.equal(a2.status, 200);

      const getNet = await httpReq(port, "GET", "/api/aidd/network");
      assert.equal(getNet.status, 200);
      assert.equal(getNet.json?.ok, true);
      assert.equal(getNet.json?.dossierCount, 2);
      assert.ok(getNet.json?.sharedPivots?.length >= 1);

      const getNetSvg = await httpReq(port, "GET", "/api/aidd/network?format=svg");
      assert.equal(getNetSvg.status, 200);
      assert.match(String(getNetSvg.headers["content-type"]), /^image\/svg\+xml; charset=utf-8/i);
      assert.equal(getNetSvg.headers["x-content-type-options"], "nosniff");
      assert.ok(String(getNetSvg.headers["content-security-policy"]).includes("default-src 'none'"));
      assert.ok(getNetSvg.text.includes("<svg "));
      assert.equal(/<script\b/i.test(getNetSvg.text), false);

      // 5. POST /api/aidd/network (inline dossiers + saved dossierIds + traversal 400 + missing 404)
      const postInline = await httpReq(port, "POST", "/api/aidd/network", {
        dossiers: makeNetworkFixtures(),
      });
      assert.equal(postInline.status, 200);
      assert.equal(postInline.json?.clusters?.length, 1);

      const postIds = await httpReq(port, "POST", "/api/aidd/network", {
        dossierIds: [a1.json.dossierId, a2.json.dossierId],
      });
      assert.equal(postIds.status, 200);
      assert.equal(postIds.json?.dossierCount, 2);

      assert.equal((await httpReq(port, "POST", "/api/aidd/network", { dossierIds: ["../etc"] })).status, 400);
      assert.equal((await httpReq(port, "POST", "/api/aidd/network", { dossierIds: ["AIDD-20261205-FFFFFF"] })).status, 404);

      // 6. Auth 401 when PIN + requireLocalhostAuth enabled
      const sec = await httpReq(port, "POST", "/api/security", {
        action: "enable",
        pin: "135790",
        requireLocalhostAuth: true,
      });
      assert.equal(sec.status, 200);
      const token = sec.json.token;

      assert.equal((await httpReq(port, "POST", "/api/aidd/batch-screen", { format: "json", data: [{ name: "Test" }] })).status, 401);
      assert.equal((await httpReq(port, "GET", "/api/aidd/network")).status, 401);
      assert.equal((await httpReq(port, "POST", "/api/aidd/network", { dossiers: [] })).status, 401);

      const authedNet = await httpReq(port, "GET", "/api/aidd/network", null, { Authorization: `Bearer ${token}` });
      assert.equal(authedNet.status, 200);
    });

    // 7. ARGUS_DEMO_MODE=1 -> 403 on all M21 routes
    await withTempApp(true, async (port) => {
      assert.equal((await httpReq(port, "POST", "/api/aidd/batch-screen", { format: "json", data: [{ name: "Test" }] })).status, 403);
      assert.equal((await httpReq(port, "GET", "/api/aidd/network")).status, 403);
      assert.equal((await httpReq(port, "POST", "/api/aidd/network", { dossiers: [] })).status, 403);
    });
  });

  it("exposes Batch Screening & Cross-Case Network UI hooks in tepegoz-workbench.html with zero on*= and zero innerHTML", () => {
    for (const token of [
      'id="aiddBatchInput"',
      'id="aiddBatchFileInput"',
      'id="aiddBatchRunBtn"',
      'id="aiddBatchCsvBtn"',
      'id="aiddBatchJsonBtn"',
      'id="aiddBatchKpiGrid"',
      'id="aiddBatchTableWrap"',
      'id="aiddNetworkRunBtn"',
      'id="aiddNetworkSvgBtn"',
      'id="aiddNetworkGraphWrap"',
      "/api/aidd/batch-screen",
      "/api/aidd/network",
    ]) {
      assert.ok(TEPEGOZ_WORKBENCH_HTML.includes(token), `Missing Workbench hook: ${token}`);
    }

    assert.equal(/\binnerHTML\b/.test(TEPEGOZ_WORKBENCH_HTML), false, "Workbench HTML must have zero innerHTML");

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
