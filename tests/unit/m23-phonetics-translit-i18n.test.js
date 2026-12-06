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
const aiddPhonetics = require("../../src/ai/aidd-phonetics");
const aiddSanctions = require("../../src/ai/aidd-sanctions");
const aiddExport = require("../../src/ai/aidd-export");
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
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m23-i18n-"));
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

function makeSampleDossier() {
  return {
    ok: true,
    dossierId: "AIDD-20261205-M23001",
    createdAt: "2026-12-05T11:55:00.000Z",
    companyName: "Bosphorus Trade & Logistics A.Ş.",
    jurisdiction: "TR",
    lei: "549300SYNTHETICM2301",
    domain: "bosphorus.example",
    overallScore: 68,
    riskTier: "HIGH",
    decision: "ENHANCED_DUE_DILIGENCE_EDD",
    reviewCycleMonths: 6,
    sha256: "c".repeat(64),
    pillars: {
      sanctions: 75,
      uboTransparency: 40,
      jurisdiction: 35,
      corporateFootprint: 20,
      adverseMediaPep: 50,
      fatcaCrsCompliance: 15,
    },
    sanctions: { directHit: false, ofac50Triggered: false, entityResults: [] },
    adverseMediaPep: { score: 50, pepMatches: [], adverseHits: [] },
    ubo: {
      opacityScore: 40,
      ubos: [{ id: "p1", label: "Ahmet Şahin", kind: "person", country: "TR", effectivePct: 100 }],
      nodes: [
        { id: "t1", label: "Bosphorus Trade A.Ş.", kind: "entity", country: "TR", isTarget: true, effectivePct: 100 },
        { id: "p1", label: "Ahmet Şahin", kind: "person", country: "TR", effectivePct: 100 },
      ],
      edges: [{ from: "p1", to: "t1", pct: 100, controlRights: [] }],
    },
    corporateFootprint: { score: 20, shellSignals: [] },
    eddChecklist: [{ priority: "P1_HIGH", action: "Verify source of funds", detail: "Obtain audited financials." }],
  };
}

describe("M23: Multi-Script Transliteration, Homoglyph Anti-Evasion, Phonetics & TR/EN i18n", () => {
  it("transliterates Cyrillic/Arabic/Turkish, flags homoglyph bypass, matches phonetic variants, and suppresses generic noise words", () => {
    // Cyrillic -> Latin
    assert.match(aiddPhonetics.transliterateToLatin("Владимир Путин"), /vladimir\s+putin/i);
    assert.match(aiddPhonetics.transliterateToLatin("Сбербанк"), /sberbank/i);
    assert.match(aiddPhonetics.transliterateToLatin("Олег Дерипаска"), /oleg\s+deripaska/i);
    assert.equal(aiddPhonetics.detectScriptInfo("Сбербанк").hasNonLatin, true);
    assert.ok(aiddPhonetics.detectScriptInfo("Сбербанк").scripts.includes("Cyrillic"));

    // Arabic -> Latin + Phonetic match
    const arInfo = aiddPhonetics.detectScriptInfo("محمد القذافي");
    assert.equal(arInfo.hasNonLatin, true);
    assert.ok(arInfo.scripts.includes("Arabic"));
    const arScore = aiddPhonetics.phoneticNameScore("محمد القذافي", "Mohammed Qaddafi", aiddSanctions.GENERIC_NOISE_WORDS);
    assert.ok(arScore >= 75, `Expected high phonetic score for Arabic->Latin Gaddafi, got ${arScore}`);

    // Homoglyph anti-evasion: "Sbеrbank" with Cyrillic small letter ie (\u0435)
    const spoofed = "Sb\u0435rbank";
    const homoInfo = aiddPhonetics.detectScriptInfo(spoofed);
    assert.equal(homoInfo.homoglyphEvasion, true);
    assert.ok(homoInfo.mixedTokens.length >= 1);
    assert.match(aiddPhonetics.transliterateToLatin(spoofed), /^sberbank$/i);

    // Compliance phonetic variants
    const variantPairs = [
      ["Muammar Gaddafi", "Muammar Qadhafi"],
      ["Mohammed Al-Mansur", "Muhammad Al Mansur"],
      ["Aleksandr Ivanov", "Alexander Ivanov"],
      ["Sergei Petrov", "Sergey Petrov"],
      ["Ahmet Şahin", "Ahmet Sahin"],
    ];
    for (const [a, b] of variantPairs) {
      const sc = aiddPhonetics.phoneticNameScore(a, b, aiddSanctions.GENERIC_NOISE_WORDS);
      assert.ok(sc >= 80, `Expected >=80 phonetic score for "${a}" vs "${b}", got ${sc}`);
    }

    // Generic noise-word non-collision
    const noiseScore = aiddPhonetics.phoneticNameScore(
      "Global Trading Bank",
      "International Capital Bank",
      aiddSanctions.GENERIC_NOISE_WORDS
    );
    assert.ok(noiseScore < 65, `Expected low noise-word score (<65), got ${noiseScore}`);
  });

  it("matches Cyrillic, Arabic, Homoglyph, and Phonetic queries in screenEntity with scriptSignals and zero noise false positives", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m23-sanc-"));
    try {
      const records = [
        {
          id: "OFAC_SDN:1",
          list: "OFAC_SDN",
          categories: ["SANCTIONS"],
          entityType: "individual",
          name: "PUTIN, Vladimir",
          aliases: ["Vladimir Vladimirovich Putin"],
          countries: ["RU"],
          identifiers: [],
          remarks: "",
        },
        {
          id: "OFAC_SDN:2",
          list: "OFAC_SDN",
          categories: ["SANCTIONS"],
          entityType: "entity",
          name: "SBERBANK OF RUSSIA",
          aliases: ["Sberbank"],
          countries: ["RU"],
          identifiers: [],
          remarks: "",
        },
        {
          id: "UN_SC:3",
          list: "UN_SC",
          categories: ["SANCTIONS"],
          entityType: "individual",
          name: "MUHAMMAD AL-QADDAFI",
          aliases: ["Mohammed Qaddafi"],
          countries: ["LY"],
          identifiers: [],
          remarks: "",
        },
        {
          id: "OFAC_SDN:4",
          list: "OFAC_SDN",
          categories: ["SANCTIONS"],
          entityType: "entity",
          name: "INTERNATIONAL CAPITAL BANK",
          aliases: [],
          countries: ["US"],
          identifiers: [],
          remarks: "",
        },
      ];

      // 1. Cyrillic individual
      const rPutin = await aiddSanctions.screenEntity({ name: "Владимир Путин" }, { dataDir: tmpDir, records });
      assert.ok(rPutin.hitCount >= 1);
      assert.equal(rPutin.matches[0].id, "OFAC_SDN:1");
      assert.equal(rPutin.scriptSignals?.hasNonLatin, true);
      assert.ok(rPutin.scriptSignals?.scripts?.includes("Cyrillic"));

      // 2. Cyrillic bank
      const rSber = await aiddSanctions.screenEntity({ name: "Сбербанк" }, { dataDir: tmpDir, records });
      assert.ok(rSber.hitCount >= 1);
      assert.equal(rSber.matches[0].id, "OFAC_SDN:2");

      // 3. Homoglyph bypass ("Sbеrbank" with Cyrillic е)
      const rHomo = await aiddSanctions.screenEntity({ name: "Sb\u0435rbank" }, { dataDir: tmpDir, records });
      assert.ok(rHomo.hitCount >= 1);
      assert.equal(rHomo.matches[0].id, "OFAC_SDN:2");
      assert.equal(rHomo.scriptSignals?.homoglyphEvasion, true);
      assert.equal(rHomo.matches[0].homoglyphEvasion, true);

      // 4. Arabic query -> Latin UN_SC record
      const rArabic = await aiddSanctions.screenEntity({ name: "محمد القذافي" }, { dataDir: tmpDir, records });
      assert.ok(rArabic.hitCount >= 1);
      assert.equal(rArabic.matches[0].id, "UN_SC:3");
      assert.ok(rArabic.scriptSignals?.scripts?.includes("Arabic"));

      // 5. Phonetic variant ("Mohammed Qadhafi")
      const rPhon = await aiddSanctions.screenEntity({ name: "Mohammed Qadhafi" }, { dataDir: tmpDir, records });
      assert.ok(rPhon.hitCount >= 1);
      assert.equal(rPhon.matches[0].id, "UN_SC:3");

      // 6. Noise-word non-collision
      const rNoise = await aiddSanctions.screenEntity({ name: "Global Trading Bank" }, { dataDir: tmpDir, records });
      assert.equal(rNoise.hitCount, 0, "Generic noise-word query must not false-positive");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("renders bilingual TR and EN exports across HTML, UBO SVG, SAR/STR draft, and real binary PDF", async () => {
    const dossier = makeSampleDossier();

    const htmlTr = aiddExport.renderExecutiveHtmlReport(dossier, { lang: "tr" });
    const htmlEn = aiddExport.renderExecutiveHtmlReport(dossier, { lang: "en" });
    assert.notEqual(htmlTr, htmlEn);
    assert.match(htmlEn, /Executive Due Diligence|Risk Breakdown|Compliance Disclaimer|Beneficial Owner/i);
    assert.equal(/<script\b/i.test(htmlEn), false);
    assert.equal(/<[a-z][^>]*\bon[a-z]+\s*=/i.test(htmlEn), false);

    const svgTr = aiddExport.renderUboGraphSvg(dossier, { lang: "tr" });
    const svgEn = aiddExport.renderUboGraphSvg(dossier, { lang: "en" });
    assert.notEqual(svgTr, svgEn);
    assert.equal(/<script\b/i.test(svgEn), false);

    const sarTr = aiddExport.buildSarStrDraft(dossier, { lang: "tr" });
    const sarEn = aiddExport.buildSarStrDraft(dossier, { lang: "en" });
    assert.notEqual(sarTr.disclaimer, sarEn.disclaimer);
    assert.match(sarEn.disclaimer, /internal|draft|official/i);

    const pdfTr = await aiddExport.renderExecutivePdfBuffer(dossier, { lang: "tr" });
    const pdfEn = await aiddExport.renderExecutivePdfBuffer(dossier, { lang: "en" });
    for (const buf of [pdfTr, pdfEn]) {
      assert.ok(Buffer.isBuffer(buf) && buf.length > 2000);
      assert.equal(buf.subarray(0, 5).toString("ascii"), "%PDF-");
      assert.ok(buf.toString("latin1").includes("%%EOF"));
    }
  });

  it("serves POST /api/aidd/transliterate and bilingual lang=tr|en export routes with validation, auth 401, and DEMO_MODE 403", async () => {
    await withTempApp(false, async (port) => {
      // 1. POST /api/aidd/transliterate (homoglyph + compareTo)
      const trRes = await httpReqBuf(port, "POST", "/api/aidd/transliterate", {
        text: "Sb\u0435rbank",
        compareTo: "Sberbank",
      });
      assert.equal(trRes.status, 200);
      assert.equal(trRes.json?.ok, true);
      assert.equal(trRes.json?.homoglyphEvasion, true);
      assert.ok(trRes.json?.phoneticScore >= 90);

      // Invalid inputs -> 400
      assert.equal((await httpReqBuf(port, "POST", "/api/aidd/transliterate", { text: "" })).status, 400);
      assert.equal((await httpReqBuf(port, "POST", "/api/aidd/transliterate", { text: "A".repeat(501) })).status, 400);

      // 2. Bilingual export routes (GET & POST + invalid lang -> 400)
      const assess = await httpReqBuf(port, "POST", "/api/aidd/assess", {
        companyName: "Bosphorus Clean Corp",
        jurisdiction: "TR",
        includeWebFootprint: false,
        includeAdverseMedia: false,
        structureText: "Ahmet Sahin [TR, person] -> Bosphorus Clean Corp : 100%",
      });
      assert.equal(assess.status, 200);
      const id = assess.json.dossierId;

      const getEnHtml = await httpReqBuf(port, "GET", `/api/aidd/dossiers/${id}/export?format=html&lang=en`);
      assert.equal(getEnHtml.status, 200);
      assert.match(getEnHtml.text, /Executive|Risk|Compliance|Disclaimer/i);

      const getEnPdf = await httpReqBuf(port, "GET", `/api/aidd/dossiers/${id}/export?format=pdf&lang=en`);
      assert.equal(getEnPdf.status, 200);
      assert.equal(getEnPdf.buffer.subarray(0, 5).toString("ascii"), "%PDF-");

      const postEnSar = await httpReqBuf(port, "POST", "/api/aidd/export", {
        dossier: makeSampleDossier(),
        format: "sar",
        lang: "en",
      });
      assert.equal(postEnSar.status, 200);
      assert.match(String(postEnSar.json?.disclaimer || ""), /internal|draft|official/i);

      assert.equal((await httpReqBuf(port, "GET", `/api/aidd/dossiers/${id}/export?format=html&lang=zz`)).status, 400);
      assert.equal((await httpReqBuf(port, "POST", "/api/aidd/export", { dossier: makeSampleDossier(), format: "html", lang: "xx" })).status, 400);

      // 3. Auth 401
      const sec = await httpReqBuf(port, "POST", "/api/security", {
        action: "enable",
        pin: "778899",
        requireLocalhostAuth: true,
      });
      assert.equal(sec.status, 200);
      const token = sec.json.token;

      assert.equal((await httpReqBuf(port, "POST", "/api/aidd/transliterate", { text: "Сбербанк" })).status, 401);
      assert.equal(
        (await httpReqBuf(port, "POST", "/api/aidd/transliterate", { text: "Сбербанк" }, { Authorization: `Bearer ${token}` })).status,
        200
      );
    });

    // 4. ARGUS_DEMO_MODE=1 -> 403
    await withTempApp(true, async (port) => {
      assert.equal((await httpReqBuf(port, "POST", "/api/aidd/transliterate", { text: "Сбербанк" })).status, 403);
      assert.equal((await httpReqBuf(port, "GET", "/api/aidd/dossiers/AIDD-20261205-M23001/export?format=html&lang=en")).status, 403);
    });
  });

  it("exposes TR/EN language toggle and anti-evasion script badges in tepegoz-workbench.html with zero on*= and zero innerHTML", () => {
    for (const token of [
      'id="aiddLangToggleBtn"',
      "applyAiddLanguage",
      "Homoglyph Evasion",
      "[Phonetic]",
      "lang: currentAiddLang",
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
