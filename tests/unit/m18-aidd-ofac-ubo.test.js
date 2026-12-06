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
const osintTruth = require("../../src/ai/osint-truth-engine");
const aiddSanctions = require("../../src/ai/aidd-sanctions");
const aiddUbo = require("../../src/ai/aidd-ubo");
const aiddEngine = require("../../src/ai/aidd-engine");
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
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m18-aidd-"));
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

const SYNTHETIC_SDN_PRIM = [
  `1001,"IVANOV, Sergey Petrovich","individual","RUSSIA-EO14024","-0-","-0-","-0-","-0-","-0-","-0-","-0-","DOB 14 May 1975; Passport 710012345 (Russia)"`,
  `1002,"AEGEAN SANCTIONED SHELL CORP","entity","SDGT","-0-","-0-","-0-","-0-","-0-","-0-","-0-","Registration ID CY-998877; LEI 549300SYNTHETIC00001"`,
  `1003,"AL-QASIM TRADING CO.","entity","IRAN","-0-","-0-","-0-","-0-","-0-","-0-","-0-","Tax ID No. IR-554433"`,
].join("\n");

const SYNTHETIC_SDN_ALT = [
  `1001,201,"aka","IVANOV, Sergei",-0-`,
  `1003,202,"aka","EL KASIM TRADING",-0-`,
].join("\n");

const SYNTHETIC_SDN_ADD = [
  `1001,301,"12 Tverskaya St","Moscow","Russia",-0-`,
  `1002,302,"PO Box 44","Limassol","Cyprus",-0-`,
].join("\n");

const SYNTHETIC_CONS_PRIM = [
  `2001,"NORTHERN BOREAL HOLDINGS LTD","entity","NS-PLC","-0-","-0-","-0-","-0-","-0-","-0-","-0-","Registration Number VG-441122"`,
].join("\n");

const SYNTHETIC_UN_XML = `<?xml version="1.0" encoding="UTF-8"?>
<CONSOLIDATED_LIST>
  <INDIVIDUALS>
    <INDIVIDUAL>
      <DATAID>690001</DATAID>
      <FIRST_NAME>MUHAMMAD</FIRST_NAME>
      <SECOND_NAME>AL-MANSUR</SECOND_NAME>
      <UN_LIST_TYPE>Al-Qaida</UN_LIST_TYPE>
      <REFERENCE_NUMBER>QDi.999</REFERENCE_NUMBER>
      <INDIVIDUAL_ALIAS><QUALITY>Good</QUALITY><ALIAS_NAME>MOHAMMED AL MANSOUR</ALIAS_NAME></INDIVIDUAL_ALIAS>
      <NATIONALITY><VALUE>Syria</VALUE></NATIONALITY>
      <INDIVIDUAL_DATE_OF_BIRTH><YEAR>1970</YEAR></INDIVIDUAL_DATE_OF_BIRTH>
      <INDIVIDUAL_DOCUMENT><TYPE_OF_DOCUMENT>Passport</TYPE_OF_DOCUMENT><NUMBER>SY998811</NUMBER></INDIVIDUAL_DOCUMENT>
    </INDIVIDUAL>
  </INDIVIDUALS>
  <ENTITIES>
    <ENTITY>
      <DATAID>790002</DATAID>
      <FIRST_NAME>BLACKWATER MARITIME SHIPPING LLC</FIRST_NAME>
      <UN_LIST_TYPE>DPRK</UN_LIST_TYPE>
      <REFERENCE_NUMBER>KPe.888</REFERENCE_NUMBER>
    </ENTITY>
  </ENTITIES>
</CONSOLIDATED_LIST>`;

const SIMPLE_HDR = `"id","schema","name","aliases","birth_date","countries","addresses","identifiers","sanctions","phones","emails","program_ids","dataset"`;

const SYNTHETIC_SIMPLE_FEEDS = {
  "/eu_fsf/targets.simple.csv": [SIMPLE_HDR, `"eu-1","Organization","EURO SANCTION ENTITY SA","EuroSanct","","ru","","","EU Asset Freeze","","","","EU Financial Sanctions Files"`].join("\n"),
  "/gb_fcdo_sanctions/targets.simple.csv": [SIMPLE_HDR, `"uk-1","Organization","BRITANNIA BLOCKED LTD","","","by","","","UK Sanctions List","","","","UK FCDO Sanctions"`].join("\n"),
  "/ch_seco_sanctions/targets.simple.csv": [SIMPLE_HDR, `"ch-1","Organization","ALPINE RESTRICTED AG","","","ir","","","SECO Sanctions","","","","Swiss SECO Sanctions"`].join("\n"),
  "/worldbank_debarred/targets.simple.csv": [SIMPLE_HDR, `"wb-1","LegalEntity","DEBARRED INFRASTRUCTURE CORP","","","ng","","","World Bank Debarment","","","","World Bank Debarred Firms"`].join("\n"),
  "/tr_fcib/targets.simple.csv": [SIMPLE_HDR, `"masak-1","Person","ORNEK MASAK KISI","","1980-01-01","tr","","TR11223344","6415 Sayili Kanun Malvarligi Dondurma","","","6415","Turkiye MASAK"`].join("\n"),
  "/tr_wanted/targets.simple.csv": [SIMPLE_HDR, `"ter-1","Person","ORNEK TEROR ARANAN","","1985","tr","","","","","","","Turkiye Teror Arananlar"`].join("\n"),
  "/interpol_red_notices/targets.simple.csv": [SIMPLE_HDR, `"int-1","Person","RED NOTICE FUGITIVE","","1979","ua","","","","","","","Interpol Red Notices"`].join("\n"),
  "/us_fbi_most_wanted/targets.simple.csv": [SIMPLE_HDR, `"fbi-1","Person","FBI WANTED SUSPECT","","1977","us","","","","","","","FBI Most Wanted"`].join("\n"),
  "/tr_parliament/targets.simple.csv": [SIMPLE_HDR, `"pep-tr-1","Person","ÖRNEK MİLLETVEKİLİ","","1972","tr","","","","","","","TBMM"`].join("\n"),
  "/us_cia_world_leaders/targets.simple.csv": [SIMPLE_HDR, `"pep-cia-1","Person","SYNTHETIC FOREIGN MINISTER","","1968","de","","","","","","","CIA World Leaders"`].join("\n"),
  "/un_ga_protocol/targets.simple.csv": [SIMPLE_HDR, `"pep-un-1","Person","HEAD OF STATE SAMPLE","","1965","fr","","","","","","","UN GA"`].join("\n"),
  "/eu_meps/targets.simple.csv": [SIMPLE_HDR, `"pep-eu-1","Person","EUROPEAN PARLIAMENT MEMBER","","1982","it","","","","","","","EU MEPs"`].join("\n"),
  "/us_congress/targets.simple.csv": [SIMPLE_HDR, `"pep-us-1","Person","US SENATOR SAMPLE","","1960","us","","","","","","","US Congress"`].join("\n"),
};

function makeMockSanctionsFetch() {
  return async (url) => {
    const u = String(url);
    let body = "";
    if (u.endsWith("/sdn.csv")) body = SYNTHETIC_SDN_PRIM;
    else if (u.endsWith("/alt.csv")) body = SYNTHETIC_SDN_ALT;
    else if (u.endsWith("/add.csv")) body = SYNTHETIC_SDN_ADD;
    else if (u.endsWith("/cons_prim.csv")) body = SYNTHETIC_CONS_PRIM;
    else if (u.endsWith("/cons_alt.csv") || u.endsWith("/cons_add.csv")) body = "";
    else if (u.endsWith("/consolidated.xml")) body = SYNTHETIC_UN_XML;
    else {
      const matchKey = Object.keys(SYNTHETIC_SIMPLE_FEEDS).find((k) => u.endsWith(k));
      if (matchKey) body = SYNTHETIC_SIMPLE_FEEDS[matchKey];
      else return { ok: false, status: 404, text: async () => "" };
    }
    return { ok: true, status: 200, text: async () => body };
  };
}

describe("M18: TEPEGÖZ AIDD — OFAC/UN Sanctions, Multi-Tier UBO & 6-Pillar Due Diligence", () => {
  it("parses OFAC SDN, Consolidated, UN SC XML, syncs atomic cache, and screens Turkish/fuzzy/phonetic/ID queries", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aidd-sanc-"));
    try {
      const syncRes = await aiddSanctions.syncSanctionsFeeds({
        dataDir: tmpDir,
        fetchFn: makeMockSanctionsFetch(),
      });
      assert.equal(syncRes.ok, true);
      assert.equal(syncRes.totalRecords, 19);
      assert.equal(syncRes.countsByList.OFAC_SDN, 3);
      assert.equal(syncRes.countsByList.OFAC_CONS, 1);
      assert.equal(syncRes.countsByList.UN_SC, 2);
      assert.equal(syncRes.countsByList.TR_MASAK_TER, 1);
      assert.equal(syncRes.countsByList.TR_TBMM_PEP, 1);
      assert.equal(syncRes.countsByList.WB_DEBAR, 1);
      assert.ok(syncRes.countsByCategory.SANCTIONS >= 10);
      assert.ok(syncRes.countsByCategory.TER >= 6);
      assert.equal(syncRes.countsByCategory.PEP, 5);
      assert.equal(syncRes.countsByCategory.DEBARMENT, 1);

      const status = aiddSanctions.getSanctionsStatus({ dataDir: tmpDir });
      assert.equal(status.loaded, true);
      assert.equal(status.stale, false);
      assert.equal(status.totalRecords, 19);

      // Category-filtered PEP & TER queries
      const pepRes = await aiddSanctions.screenEntity(
        { name: "Ornek Milletvekili", entityType: "individual" },
        { dataDir: tmpDir, categories: ["PEP"] }
      );
      assert.equal(pepRes.hitCount, 1);
      assert.equal(pepRes.matches[0].list, "TR_TBMM_PEP");
      assert.equal(pepRes.hitsByCategory.PEP.length, 1);

      const terRes = await aiddSanctions.screenEntity(
        { name: "Ornek Masak Kisi", entityType: "individual" },
        { dataDir: tmpDir, categories: ["TER"] }
      );
      assert.equal(terRes.hitCount, 1);
      assert.equal(terRes.matches[0].list, "TR_MASAK_TER");
      assert.ok(terRes.matches[0].categories.includes("SANCTIONS"));
      assert.ok(terRes.matches[0].categories.includes("TER"));

      const wbRes = await aiddSanctions.screenEntity(
        { name: "Debarred Infrastructure Corp", entityType: "entity" },
        { dataDir: tmpDir, categories: ["DEBARMENT"] }
      );
      assert.equal(wbRes.hitCount, 1);
      assert.equal(wbRes.matches[0].list, "WB_DEBAR");

      // Exact suffix-stripped & flipped individual match + country/DOB boost
      const s1 = await aiddSanctions.screenEntity(
        { name: "Sergey Ivanov", entityType: "individual", country: "RU", dob: "1975" },
        { dataDir: tmpDir }
      );
      assert.ok(s1.hitCount >= 1);
      assert.ok(s1.highestScore >= 95);
      assert.equal(s1.matches[0].list, "OFAC_SDN");

      // Turkish character normalization & legal suffix stripping ("Blackwater Maritime Shipping A.Ş.")
      const s2 = await aiddSanctions.screenEntity(
        { name: "Blackwater Marİtime Şipping A.Ş.", entityType: "entity" },
        { dataDir: tmpDir, threshold: 70 }
      );
      assert.ok(s2.hitCount >= 1);
      assert.equal(s2.matches[0].list, "UN_SC");

      // Phonetic / alias transliteration match ("Mohammed Al Mansour")
      const s3 = await aiddSanctions.screenEntity(
        { name: "Mohammed Al-Mansur", entityType: "individual" },
        { dataDir: tmpDir }
      );
      assert.ok(s3.hitCount >= 1);
      assert.ok(s3.highestScore >= 85);

      // Exact identifier match (LEI / Passport)
      const s4 = await aiddSanctions.screenEntity(
        { name: "Completely Different Name", identifiers: ["549300SYNTHETIC00001"] },
        { dataDir: tmpDir }
      );
      assert.equal(s4.highestScore, 100);
      assert.equal(s4.riskLevel, "EXACT");

      // Non-match clean company suppression
      const clean = await aiddSanctions.screenEntity(
        { name: "Anadolu Yazılım ve Mühendislik Ltd.", country: "TR" },
        { dataDir: tmpDir }
      );
      assert.equal(clean.riskLevel, "CLEAR");
      assert.equal(clean.hitCount, 0);
    } finally {
      aiddSanctions._clearIndexCache();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("solves multi-tier UBO effective ownership, cycles, gaps, control-by-other-means, and SMO fallback", () => {
    // Direct 15% + Indirect (40% * 30% = 12%) = 27% >= 25% UBO
    const structureText = [
      "Holding Alpha Ltd [CY, entity] -> Target Corp A.S. : 40%",
      "Deniz Kaya [TR, person] -> Holding Alpha Ltd : 30%",
      "Deniz Kaya [TR, person] -> Target Corp A.S. : 15%",
      "Mert Yilmaz [TR, person, director] -> Target Corp A.S. : 5% [voting, board_control]",
      // Cycle test: Beta <-> Alpha should not hang
      "Beta Offshore [VG, entity] -> Holding Alpha Ltd : 20%",
      "Holding Alpha Ltd -> Beta Offshore : 10%",
    ].join("\n");

    const parsed = aiddUbo.parseStructureText(structureText, "Target Corp A.S.", "TR");
    assert.equal(parsed.parseWarnings.length, 0);

    const solved = aiddUbo.solveUboGraph({
      target: { label: "Target Corp A.S.", country: "TR" },
      nodes: parsed.nodes,
      edges: parsed.edges,
      thresholdPct: 25,
    });

    assert.equal(solved.smoFallbackRequired, false);
    assert.ok(solved.cycles.length >= 1);
    const deniz = solved.ubos.find((u) => u.label === "Deniz Kaya");
    assert.ok(deniz);
    assert.equal(deniz.directPct, 15);
    assert.equal(deniz.indirectPct, 12);
    assert.equal(deniz.effectivePct, 27);
    assert.equal(deniz.basis, "UBO_BY_EQUITY");

    const mert = solved.ubos.find((u) => u.label === "Mert Yilmaz");
    assert.ok(mert);
    assert.equal(mert.basis, "UBO_BY_CONTROL");

    // Ownership gap: Target only accounted for 40 + 15 + 5 = 60% -> 40% gap
    const targetGap = solved.ownershipGaps.find((g) => g.entity === "Target Corp A.S.");
    assert.ok(targetGap);
    assert.equal(targetGap.unaccountedPct, 40);

    // SMO fallback when dispersed ownership (< 25% each) and no control rights
    const dispersed = aiddUbo.solveUboGraph({
      target: { label: "Dispersed A.S.", country: "TR" },
      nodes: [
        { label: "Alice", kind: "person", country: "TR", role: "CEO" },
        { label: "Bob", kind: "person", country: "TR" },
      ],
      edges: [
        { fromLabel: "Alice", toLabel: "Dispersed A.S.", pct: 15 },
        { fromLabel: "Bob", toLabel: "Dispersed A.S.", pct: 15 },
      ],
      thresholdPct: 25,
    });
    assert.equal(dispersed.ubos.length, 0);
    assert.equal(dispersed.smoFallbackRequired, true);
    assert.equal(dispersed.smoCandidates.length, 1);

    // Tight 10% EDD threshold promotes both Alice & Bob
    const edd10 = aiddUbo.solveUboGraph({
      target: { label: "Dispersed A.S.", country: "TR" },
      nodes: [
        { label: "Alice", kind: "person", country: "TR" },
        { label: "Bob", kind: "person", country: "TR" },
      ],
      edges: [
        { fromLabel: "Alice", toLabel: "Dispersed A.S.", pct: 15 },
        { fromLabel: "Bob", toLabel: "Dispersed A.S.", pct: 15 },
      ],
      thresholdPct: 10,
    });
    assert.equal(edd10.ubos.length, 2);
  });

  it("triggers OFAC 50% Rule when two sanctioned owners aggregate >= 50% and escalates AIDD to CRITICAL", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aidd-50-"));
    try {
      await aiddSanctions.syncSanctionsFeeds({
        dataDir: tmpDir,
        fetchFn: makeMockSanctionsFetch(),
      });

      const mockExternalFetch = async (url) => {
        const u = String(url);
        if (u.includes("api.gleif.org")) {
          return { ok: true, status: 200, text: async () => JSON.stringify({ data: [] }) };
        }
        return { ok: false, status: 404, text: async () => "" };
      };

      const dossier = await aiddEngine.runAiddAssessment(
        {
          companyName: "Temiz Görünen Anadolu Ticaret A.Ş.",
          jurisdiction: "TR",
          includeWebFootprint: false,
          includeAdverseMedia: false,
          structureText: [
            "Aegean Sanctioned Shell Corp [CY, entity] -> Temiz Görünen Anadolu Ticaret A.Ş. : 30%",
            "Northern Boreal Holdings Ltd [VG, entity] -> Temiz Görünen Anadolu Ticaret A.Ş. : 30%",
            "Mehmet Öztürk [TR, person, director] -> Temiz Görünen Anadolu Ticaret A.Ş. : 40%",
          ].join("\n"),
        },
        { dataDir: tmpDir, fetchFn: mockExternalFetch }
      );

      assert.equal(dossier.ok, true);
      assert.equal(dossier.ubo.ofac50Triggered, true);
      assert.ok(dossier.ubo.ofac50Alerts.length >= 1);
      assert.equal(dossier.ubo.ofac50Alerts[0].aggregatedBlockedPct, 60);
      assert.equal(dossier.pillars.sanctions, 100);
      assert.equal(dossier.riskTier, "CRITICAL");
      assert.equal(dossier.decision, "STOP_ESCALATE_MLRO");
      assert.ok(dossier.overallScore >= 94);
      assert.match(dossier.sha256, /^[0-9a-f]{64}$/);
      assert.ok(dossier.markdownReport.includes("OFAC 50% RULE"));

      // Verify FATCA / CRS pre-check disclaimer & dossier persistence
      assert.ok(dossier.fatcaCrs.disclaimer.includes("Ön kontrol niteliğindedir"));
      const listed = aiddEngine.listDossiers({ dataDir: tmpDir });
      assert.equal(listed.length, 1);
      assert.equal(listed[0].dossierId, dossier.dossierId);
    } finally {
      aiddSanctions._clearIndexCache();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("discovers GLEIF corporate registry hierarchy and evaluates FATF Black/Grey & US FATCA indicia", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aidd-gleif-"));
    try {
      const mockFetch = async (url) => {
        const u = String(url);
        if (u.includes("filter%5Bfulltext%5D=") || u.includes("filter[fulltext]=")) {
          return {
            ok: true,
            status: 200,
            text: async () => JSON.stringify({
              data: [{
                id: "549300TESTLEI0000001",
                attributes: {
                  entity: {
                    legalName: { name: "Synthetic Tech Inc." },
                    status: "ACTIVE",
                    jurisdiction: "US",
                    legalAddress: { city: "Seattle", country: "US" },
                  },
                  registration: { status: "ISSUED" },
                },
              }],
            }),
          };
        }
        if (u.endsWith("/direct-parent")) {
          return {
            ok: true,
            status: 200,
            text: async () => JSON.stringify({
              data: {
                id: "549300PARENTLEI00002",
                attributes: {
                  entity: {
                    legalName: { name: "Synthetic Global Parent LLC" },
                    status: "ACTIVE",
                    jurisdiction: "US",
                  },
                },
              },
            }),
          };
        }
        if (u.endsWith("/ultimate-parent") || u.includes("/direct-children")) {
          return { ok: true, status: 404, text: async () => "" };
        }
        return { ok: false, status: 404, text: async () => "" };
      };

      const dossier = await aiddEngine.runAiddAssessment(
        {
          companyName: "Synthetic Tech Inc.",
          jurisdiction: "US",
          includeWebFootprint: false,
          includeAdverseMedia: false,
        },
        { dataDir: tmpDir, fetchFn: mockFetch, sanctionsRecords: [] }
      );

      assert.equal(dossier.ok, true);
      assert.equal(dossier.registry.gleifPrimary?.lei, "549300TESTLEI0000001");
      assert.equal(dossier.registry.gleifPrimary?.directParent?.legalName, "Synthetic Global Parent LLC");
      assert.equal(dossier.fatcaCrs.usIndiciaDetected, true);
      assert.ok(dossier.fatcaCrs.usIndicia.some((x) => x.includes("US")));
      assert.equal(aiddEngine.classifyJurisdiction("KP").score, 95);
      assert.ok(aiddEngine.classifyJurisdiction("KP").flags.includes("FATF_BLACK_LIST"));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("exposes AIDD HTTP API endpoints, blocks them in DEMO_MODE, validates DPAPI vault providers & workbench CSP", async () => {
    // 1. Workbench HTML & CSP/XSS safety checks
    const scriptMatches = [...TEPEGOZ_WORKBENCH_HTML.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
    assert.equal(scriptMatches.length, 1);
    assert.doesNotThrow(() => new vm.Script(scriptMatches[0][1], { filename: "tepegoz-workbench-aidd.js" }));
    assert.ok(TEPEGOZ_WORKBENCH_HTML.includes('id="paneAidd"'));
    assert.ok(TEPEGOZ_WORKBENCH_HTML.includes('id="aiddUboSvg"'));
    assert.ok(TEPEGOZ_WORKBENCH_HTML.includes("companies_house"));
    assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(TEPEGOZ_WORKBENCH_HTML), false);

    // 2. DPAPI provider allowlist check
    assert.equal(osintTruth.VALID_API_KEY_PROVIDERS.has("companies_house"), true);
    assert.equal(osintTruth.VALID_API_KEY_PROVIDERS.has("opencorporates"), true);

    // 3. Normal mode HTTP endpoints
    await withTempApp(false, async (port, tmpDir) => {
      await aiddSanctions.syncSanctionsFeeds({
        dataDir: tmpDir,
        fetchFn: makeMockSanctionsFetch(),
      });

      const wb = await httpReq(port, "GET", "/tepegoz");
      assert.equal(wb.status, 200);
      assert.ok(wb.headers["content-security-policy"]?.includes("sha256-"));

      const st = await httpReq(port, "GET", "/api/aidd/sanctions/status");
      assert.equal(st.status, 200);
      assert.equal(st.json.loaded, true);
      assert.equal(st.json.totalRecords, 19);

      const scr = await httpReq(port, "POST", "/api/aidd/screen", {
        name: "Sergey Ivanov",
        entityType: "individual",
        country: "RU",
      });
      assert.equal(scr.status, 200);
      assert.ok(scr.json.hitCount >= 1);

      const amsHttp = await httpReq(port, "POST", "/api/aidd/ams", {
        name: "Anadolu Lojistik A.Ş.",
        country: "TR",
        includeLive: false,
      });
      assert.equal(amsHttp.status, 200);
      assert.equal(amsHttp.json.ok, true);
      assert.ok(amsHttp.json.queryPack?.queries?.length >= 5);

      const fullScr = await httpReq(port, "POST", "/api/aidd/full-screen", {
        name: "Ornek Masak Kisi",
        entityType: "individual",
        country: "TR",
        includeAms: false,
      });
      assert.equal(fullScr.status, 200);
      assert.equal(fullScr.json.watchlist.hitsByCategory.TER.length, 1);
      assert.ok(fullScr.json.queryPack?.queries?.some((q) => q.id === "TER"));

      const ubo = await httpReq(port, "POST", "/api/aidd/ubo", {
        companyName: "Bosphorus Trade A.Ş.",
        jurisdiction: "TR",
        includeRegistry: false,
        structureText: "Atlas Holding [TR, entity] -> Bosphorus Trade A.Ş. : 80%\nAli Veli [TR, person] -> Atlas Holding : 50%",
      });
      assert.equal(ubo.status, 200);
      assert.equal(ubo.json.ubos.length, 1);
      assert.equal(ubo.json.ubos[0].effectivePct, 40);

      const assess = await httpReq(port, "POST", "/api/aidd/assess", {
        companyName: "Bosphorus Trade A.Ş.",
        jurisdiction: "TR",
        includeWebFootprint: false,
        includeAdverseMedia: false,
        structureText: "Aegean Sanctioned Shell Corp [CY, entity] -> Bosphorus Trade A.Ş. : 55%",
      });
      assert.equal(assess.status, 200);
      assert.equal(assess.json.riskTier, "CRITICAL");
      assert.equal(assess.json.decision, "STOP_ESCALATE_MLRO");

      const listRes = await httpReq(port, "GET", "/api/aidd/dossiers");
      assert.equal(listRes.status, 200);
      assert.equal(listRes.json.dossiers.length, 1);

      const getRes = await httpReq(port, "GET", `/api/aidd/dossiers?id=${encodeURIComponent(assess.json.dossierId)}`);
      assert.equal(getRes.status, 200);
      assert.equal(getRes.json.dossier.companyName, "Bosphorus Trade A.Ş.");

      const delRes = await httpReq(port, "DELETE", `/api/aidd/dossiers?id=${encodeURIComponent(assess.json.dossierId)}`);
      assert.equal(delRes.status, 200);
      assert.equal(delRes.json.deleted, true);
    });

    // 4. Demo mode isolation check (must return 403)
    await withTempApp(true, async (port) => {
      const st = await httpReq(port, "GET", "/api/aidd/sanctions/status");
      assert.equal(st.status, 403);
      const assess = await httpReq(port, "POST", "/api/aidd/assess", { companyName: "Test Co" });
      assert.equal(assess.status, 403);
      const amsDemo = await httpReq(port, "POST", "/api/aidd/ams", { name: "Test Co" });
      assert.equal(amsDemo.status, 403);
      const fullDemo = await httpReq(port, "POST", "/api/aidd/full-screen", { name: "Test Co" });
      assert.equal(fullDemo.status, 403);
    });
  });

  it("executes live multi-source AMS (Bing RSS EN/TR, Wikipedia, Wikidata PEP), builds query packs, and escalates PEP UBOs to HIGH EDD", async () => {
    const mockAmsFetch = async (url) => {
      const u = String(url);
      if (u.includes("bing.com/news/search") && u.includes("format=rss")) {
        return {
          ok: true,
          status: 200,
          text: async () => `<?xml version="1.0"?><rss><channel><item><title>Synthetic Minister linked to money laundering probe</title><link>https://example.com/news/1</link><pubDate>Fri, 04 Dec 2026 10:00:00 GMT</pubDate><source>Global Wire</source></item></channel></rss>`,
        };
      }
      if (u.includes("wikipedia.org/w/api.php")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ query: { search: [{ title: "Synthetic Foreign Minister", snippet: "Accused of bribery and sanctions evasion" }] } }),
        };
      }
      if (u.includes("wikidata.org/w/api.php")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ search: [{ id: "Q12345", label: "Synthetic Foreign Minister", description: "Minister of Trade and politician", concepturi: "https://www.wikidata.org/entity/Q12345" }] }),
        };
      }
      if (u.includes("gdeltproject.org") || u.includes("api.gleif.org") || u.includes("sec.gov")) {
        return { ok: false, status: 404, text: async () => "" };
      }
      return { ok: false, status: 404, text: async () => "" };
    };

    const amsRes = await aiddEngine.runAdverseMediaAndPep(
      [{ label: "Synthetic Foreign Minister", country: "DE", isTarget: true }],
      { fetchFn: mockAmsFetch, includeAdverseMedia: true }
    );
    assert.ok(amsRes.adverseHits.length >= 2);
    assert.ok(amsRes.adverseHits.some((h) => h.category === "AMS_FINANCIAL_CRIME" || h.category === "AMS_CORRUPTION"));
    assert.ok(amsRes.pepMatches.some((p) => p.source.includes("Wikidata")));
    assert.ok(amsRes.executedQueries.length >= 5);
    assert.equal(amsRes.queryPacks[0].queries.length, 5);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aidd-pep-edd-"));
    try {
      await aiddSanctions.syncSanctionsFeeds({ dataDir: tmpDir, fetchFn: makeMockSanctionsFetch() });
      const pepDossier = await aiddEngine.runAiddAssessment(
        {
          companyName: "Clean Holding GmbH",
          jurisdiction: "DE",
          includeWebFootprint: false,
          includeAdverseMedia: false,
          structureText: "Synthetic Foreign Minister [DE, person] -> Clean Holding GmbH : 50%",
        },
        { dataDir: tmpDir, fetchFn: mockAmsFetch }
      );
      assert.equal(pepDossier.sanctions.pepHit, true);
      assert.equal(pepDossier.riskTier, "HIGH");
      assert.equal(pepDossier.decision, "ENHANCED_DUE_DILIGENCE_EDD");
      assert.ok(pepDossier.eddChecklist.some((x) => x.action.includes("PEP")));
    } finally {
      aiddSanctions._clearIndexCache();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("applies Fircosoft noise weighting, auto-discounting, Watchman crypto wallet match, and Good Guy delta reopen", async () => {
    // 1. Generic noise words only -> suppressed <= 42
    assert.ok(aiddSanctions.similarityScore("Global Trading Bank", "International Trading Bank") <= 42);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aidd-firco-"));
    try {
      const cryptoAddr = "0x1234567890abcdef1234567890abcdef12345678";
      const customRecords = [
        {
          id: "OFAC_SDN:9001",
          entNum: "9001",
          list: "OFAC_SDN",
          categories: ["SANCTIONS"],
          name: "IVANOV, Sergey Petrovich",
          displayName: "Sergey Petrovich IVANOV",
          entityType: "individual",
          programs: ["RUSSIA-EO14024"],
          aliases: ["Sergey Ivanov"],
          countries: ["RU"],
          dob: "14 May 1975",
          identifiers: ["OFAC:9001", "9001"],
          remarks: "DOB 14 May 1975",
        },
        {
          id: "OFAC_SDN:9002",
          entNum: "9002",
          list: "OFAC_SDN",
          categories: ["SANCTIONS", "CYBER"],
          name: "LAZARUS CRYPTO OPERATOR",
          displayName: "LAZARUS CRYPTO OPERATOR",
          entityType: "entity",
          programs: ["CYBER2"],
          aliases: [],
          countries: ["KP"],
          dob: "",
          identifiers: [cryptoAddr.toUpperCase()],
          cryptoAddresses: [cryptoAddr],
          remarks: `Digital Currency Address - ETH ${cryptoAddr}`,
        },
      ];

      // 2. DOB mismatch (-22) + Type mismatch (-18) drops Sergey Ivanov below 72 threshold
      const discounted = await aiddSanctions.screenEntity(
        { name: "Sergey Ivanov", entityType: "entity", dob: "1992", country: "DE" },
        { dataDir: tmpDir, records: customRecords, threshold: 72 }
      );
      assert.equal(discounted.hitCount, 0);

      // Verify discountReasons appear at lower threshold
      const discountedLow = await aiddSanctions.screenEntity(
        { name: "Sergey Ivanov", entityType: "entity", dob: "1992", country: "DE" },
        { dataDir: tmpDir, records: customRecords, threshold: 40 }
      );
      assert.equal(discountedLow.hitCount, 1);
      assert.ok(discountedLow.matches[0].discountReasons.includes("DOB_MISMATCH(-22)"));
      assert.ok(discountedLow.matches[0].discountReasons.includes("TYPE_MISMATCH(-18)"));

      // 3. Watchman-style OFAC crypto wallet exact screening
      const walletHit = await aiddSanctions.screenEntity(
        { name: cryptoAddr },
        { dataDir: tmpDir, records: customRecords }
      );
      assert.equal(walletHit.hitCount, 1);
      assert.equal(walletHit.highestScore, 100);
      assert.equal(walletHit.riskLevel, "EXACT");

      // 4. Good Guy Whitelist suppression & Delta Reopen
      const initialHit = await aiddSanctions.screenEntity(
        { name: "Sergey Ivanov", entityType: "individual", dob: "1975", country: "RU" },
        { dataDir: tmpDir, records: customRecords }
      );
      assert.equal(initialHit.hitCount, 1);
      const savedDisp = aiddSanctions.saveDisposition(
        {
          entityName: "Sergey Ivanov",
          recordId: initialHit.matches[0].id,
          recordHash: initialHit.matches[0].recordHash,
          status: "FALSE_POSITIVE",
          rationale: "Verified passport mismatch",
        },
        { dataDir: tmpDir }
      );
      assert.equal(savedDisp.ok, true);

      const suppressed = await aiddSanctions.screenEntity(
        { name: "Sergey Ivanov", entityType: "individual", dob: "1975", country: "RU" },
        { dataDir: tmpDir, records: customRecords }
      );
      assert.equal(suppressed.hitCount, 0);
      assert.equal(suppressed.suppressedCount, 1);
      assert.equal(suppressed.riskLevel, "CLEAR");

      // Mutate record -> hash changes -> Delta Reopen!
      const updatedRecords = [
        { ...customRecords[0], remarks: "DOB 14 May 1975; New Sanctions Designation 2026" },
      ];
      updatedRecords._sha256 = "updated-v2";
      const reopened = await aiddSanctions.screenEntity(
        { name: "Sergey Ivanov", entityType: "individual", dob: "1975", country: "RU" },
        { dataDir: tmpDir, records: updatedRecords }
      );
      assert.equal(reopened.hitCount, 1);
      assert.equal(reopened.matches[0].deltaReopened, true);
      assert.equal(reopened.matches[0].disposition, "DELTA_REOPENED");
    } finally {
      aiddSanctions._clearIndexCache();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("scores RDC/GRID event/stage/recency, computes Moody's GUO/BODS, and runs pKYC Delta Re-Screen over HTTP", () => {
    const nowMs = Date.parse("2026-12-04T00:00:00Z");
    const cvt = aiddEngine.classifyRdcEvent("Company convicted of money laundering", "2026-11-01", nowMs);
    const ind = aiddEngine.classifyRdcEvent("Executive indicted for money laundering", "2026-11-01", nowMs);
    const inv = aiddEngine.classifyRdcEvent("Probe investigation into money laundering", "2026-11-01", nowMs);
    const oldAll = aiddEngine.classifyRdcEvent("Alleged money laundering dispute", "2018-01-01", nowMs);
    const acq = aiddEngine.classifyRdcEvent("Executive acquitted of money laundering", "2026-11-01", nowMs);

    assert.equal(cvt.eventCode, "MLD");
    assert.equal(cvt.stageCode, "CVT");
    assert.ok(cvt.rdcScore > ind.rdcScore);
    assert.ok(ind.rdcScore > inv.rdcScore);
    assert.ok(inv.rdcScore > oldAll.rdcScore);
    assert.ok(oldAll.rdcScore > acq.rdcScore);
    assert.equal(aiddEngine.matchesHomonymContext("Anadolu Lojistik", "Unrelated Bakery News"), false);
    assert.equal(aiddEngine.matchesHomonymContext("Anadolu Lojistik", "Anadolu Lojistik fined by regulator"), true);

    // Moody's GUO-50/25/10 + Public Listed exemption + OpenOwnership BODS export
    const parsed = aiddUbo.parseStructureText(
      [
        "Mega Public Corp [US, entity, listed] -> Local Sub A.S. : 70%",
        "Minority Founder [TR, person] -> Local Sub A.S. : 15%",
      ].join("\n"),
      "Local Sub A.S.",
      "TR"
    );
    const solved = aiddUbo.solveUboGraph({ target: { label: "Local Sub A.S.", country: "TR" }, nodes: parsed.nodes, edges: parsed.edges });
    assert.equal(solved.hasListedExemption, true);
    assert.equal(solved.smoFallbackRequired, false);
    assert.equal(solved.guoSummary.guo50.length, 1);
    assert.equal(solved.guoSummary.guo25.length, 1);
    assert.equal(solved.guoSummary.guo10.length, 2);
    const bods = aiddUbo.buildBodsExport(solved);
    assert.ok(bods.some((s) => s.statementType === "entityStatement"));
    assert.ok(bods.some((s) => s.statementType === "personStatement"));
    assert.ok(bods.some((s) => s.statementType === "ownershipOrControlStatement"));
  });

  it("handles /api/aidd/dispositions CRUD and /api/aidd/pkyc/rescreen delta alerts + DEMO_MODE 403", async () => {
    await withTempApp(false, async (port, tmpDir) => {
      await aiddSanctions.syncSanctionsFeeds({ dataDir: tmpDir, fetchFn: makeMockSanctionsFetch() });

      // Assess a clean company first
      const cleanDossier = await httpReq(port, "POST", "/api/aidd/assess", {
        companyName: "Bosphorus Clean Co A.Ş.",
        jurisdiction: "TR",
        includeWebFootprint: false,
        includeAdverseMedia: false,
        structureText: "Zeynep Kaya [TR, person] -> Bosphorus Clean Co A.Ş. : 100%",
      });
      assert.equal(cleanDossier.status, 200);
      assert.equal(cleanDossier.json.riskTier, "LOW");
      assert.ok(Array.isArray(cleanDossier.json.bodsStatements) && cleanDossier.json.bodsStatements.length >= 3);

      // Now update cache so "Zeynep Kaya" becomes sanctioned in a subsequent feed sync!
      const newPrim = `${SYNTHETIC_SDN_PRIM}\n9999,"KAYA, Zeynep","individual","SDGT","-0-","-0-","-0-","-0-","-0-","-0-","-0-","DOB 1985"`;
      await aiddSanctions.syncSanctionsFeeds({
        dataDir: tmpDir,
        fetchFn: async (url) => {
          if (String(url).endsWith("/sdn.csv")) return { ok: true, status: 200, text: async () => newPrim };
          return makeMockSanctionsFetch()(url);
        },
      });

      const pkyc = await httpReq(port, "POST", "/api/aidd/pkyc/rescreen");
      assert.equal(pkyc.status, 200);
      assert.equal(pkyc.json.totalDossiers, 1);
      assert.equal(pkyc.json.changedCount, 1);
      assert.equal(pkyc.json.alerts[0].newRiskTier, "CRITICAL");

      // Dispositions CRUD
      const dPost = await httpReq(port, "POST", "/api/aidd/dispositions", {
        entityName: "Sergey Ivanov",
        recordId: "OFAC_SDN:1001",
        recordHash: "abc123",
        status: "FALSE_POSITIVE",
        rationale: "Different DOB",
      });
      assert.equal(dPost.status, 200);
      const dispId = dPost.json.disposition.dispositionId;
      const dList = await httpReq(port, "GET", "/api/aidd/dispositions");
      assert.equal(dList.status, 200);
      assert.equal(dList.json.dispositions.length, 1);
      const dDel = await httpReq(port, "DELETE", `/api/aidd/dispositions?id=${encodeURIComponent(dispId)}`);
      assert.equal(dDel.status, 200);
      assert.equal(dDel.json.deleted, true);
    });

    await withTempApp(true, async (port) => {
      assert.equal((await httpReq(port, "GET", "/api/aidd/dispositions")).status, 403);
      assert.equal((await httpReq(port, "POST", "/api/aidd/pkyc/rescreen")).status, 403);
    });
  });
});
