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
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m25-comp-"));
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

describe("M25: Financial Identifier Checksums & FATCA–CRS Reasonableness Engine", () => {
  it("validates ISO 13616 IBANs (mod-97, lengths, offshore) and ISO 17442 LEIs", () => {
    const validIbans = [
      ["TR330006100519786457841326", "TR", false],
      ["DE89370400440532013000", "DE", false],
      ["GB82WEST12345698765432", "GB", false],
      ["VG96VPVG0000012345678901", "VG", true],
    ];
    for (const [iban, cc, offshore] of validIbans) {
      const r = aiddCompliance.validateIban(iban);
      assert.equal(r.valid, true, `Expected valid IBAN: ${iban}`);
      assert.equal(r.countryCode, cc);
      assert.equal(r.isOffshore, offshore);
    }
    // Flipped digit & wrong length fail
    assert.equal(aiddCompliance.validateIban("TR330006100519786457841327").valid, false);
    assert.equal(aiddCompliance.validateIban("TR33000610051978").valid, false);

    // ISO 17442 LEI mod-97 (Microsoft & Bloomberg public sample LEIs)
    assert.equal(aiddCompliance.validateLei("INR2EJN1ERAN0W5ZP974").valid, true);
    assert.equal(aiddCompliance.validateLei("5493001KJTIIGC8Y1R12").valid, true);
    assert.equal(aiddCompliance.validateLei("5493001KJTIIGC8Y1R13").valid, false);
    assert.equal(aiddCompliance.validateLei("SHORTLEI").valid, false);
  });

  it("validates Turkish GİB VKN, NVİ TCKN (masked), MERSİS, and TIN rules", () => {
    // 1234567890 satisfies authentic GİB VKN checksum
    assert.equal(aiddCompliance.validateTurkishVkn("1234567890").valid, true);
    assert.equal(aiddCompliance.validateTurkishVkn("1234567891").valid, false);

    // 10000000146 satisfies authentic NVİ TCKN checksum; raw value must NEVER be exposed unmasked
    const tcknOk = aiddCompliance.validateTurkishTckn("10000000146");
    assert.equal(tcknOk.valid, true);
    assert.equal(JSON.stringify(tcknOk).includes("10000000146"), false, "TCKN output must be masked");
    assert.ok(tcknOk.masked.includes("*"));
    assert.equal(aiddCompliance.validateTurkishTckn("10000000147").valid, false);
    assert.equal(aiddCompliance.validateTurkishTckn("01234567890").valid, false);

    // MERSİS: 0 + valid 10-digit VKN + 5-digit suffix (entity), or valid 11-digit TCKN + 5-digit suffix (sole proprietor)
    const mEnt = aiddCompliance.validateTurkishMersis("0123456789000015");
    assert.equal(mEnt.valid, true);
    assert.equal(mEnt.embeddedVknValid, true);
    assert.equal(aiddCompliance.validateTurkishMersis("0123456789100015").valid, false);

    const mSole = aiddCompliance.validateTurkishMersis("1000000014600019");
    assert.equal(mSole.valid, true);
    assert.equal(mSole.embeddedTcknValid, true);

    // Dummy TINs rejected
    assert.equal(aiddCompliance.validateTin("000000000", "US").valid, false);
    assert.equal(aiddCompliance.validateTin("000000000", "US").isDummy, true);
    assert.equal(aiddCompliance.validateTin("111111111", "TR").valid, false);
    assert.equal(aiddCompliance.validateTin("12-3456789", "US").isDummy, true);
    assert.equal(aiddCompliance.validateTin("47-2938471", "US").valid, true);
  });

  it("evaluates IRS FATCA reasonableness (all indicia, contradictions, cure docs, Passive NFFE) and OECD CRS rules", () => {
    // 1. Clean non-US profile -> PASS
    const cleanFatca = aiddCompliance.runFatcaReasonableness({
      declaredUsPerson: false,
      birthCountry: "TR",
      citizenships: ["TR"],
      addresses: [{ country: "TR", text: "Istanbul, TR" }],
      phones: ["+90-212-555-0100"],
    });
    assert.equal(cleanFatca.status, "PASS");
    assert.equal(cleanFatca.indiciaFound.length, 0);

    // 2. Non-US declaration contradicting US birthplace + US phone + US standing instruction
    const badFatca = aiddCompliance.runFatcaReasonableness({
      declaredUsPerson: false,
      birthCountry: "US",
      phones: ["+1-212-555-0199"],
      standingInstructionsToUs: true,
      entityClassification: "PASSIVE_NFFE",
      controllingPersons: [{ name: "John Smith", citizenships: ["US"] }],
    });
    assert.ok(badFatca.status === "CURE_REQUIRED" || badFatca.status === "FAIL_CONTRADICTION");
    const codes = badFatca.indiciaFound.map((x) => (typeof x === "string" ? x : x.code));
    assert.ok(codes.includes("FATCA-IND-02"));
    assert.ok(codes.includes("FATCA-IND-04"));
    assert.ok(codes.includes("FATCA-IND-05"));
    assert.ok(badFatca.requiredCureDocs.some((d) => /W-8BEN/i.test(d)));
    assert.ok(badFatca.requiredCureDocs.some((d) => /CLN|Certificate of Loss/i.test(d)));

    // 3. CRS: Reason B rejected for TR/DE, IBAN/phone residency mismatch, CBI/RBI KN/MT, Passive NFE missing CPs
    const badCrs = aiddCompliance.runCrsReasonableness({
      entityClassification: "PASSIVE_NFE",
      taxResidencies: [
        { country: "TR", tin: "", noTinReason: "B" },
        { country: "KN", tin: "KN998877" },
      ],
      ibanCountries: ["DE"],
      phones: ["+44-20-7946-0000"],
      controllingPersons: [],
    });
    assert.equal(badCrs.status, "FAIL");
    assert.ok(badCrs.errors.length >= 2, "Expected Reason B error + Passive NFE missing CP error");
    assert.ok(badCrs.cbiRbiFlags.length >= 1, "Expected KN CBI/RBI golden passport flag");
    assert.ok(badCrs.warnings.length >= 1 || badCrs.manualReviewItems.length >= 1, "Expected IBAN/phone residency mismatch");
  });

  it("serves POST /api/aidd/compliance-check, masks PII in audit log, rejects >256KB/empty 400, auth 401, and DEMO_MODE 403", async () => {
    await withTempApp(false, async (port, tmpDir) => {
      const rawTckn = "10000000146";
      const rawSsn = "123-45-6789";

      const res = await httpReq(port, "POST", "/api/aidd/compliance-check", {
        rawDocumentText: "KYC Self-Cert: IBAN TR330006100519786457841326, LEI 5493001KJTIIGC8Y1R12, standing instruction to US account.",
        identifiers: {
          ibans: ["VG96VPVG0000012345678901"],
          vkn: "1234567890",
          tckn: rawTckn,
          tins: [{ country: "US", tin: rawSsn }],
        },
        profile: {
          declaredUsPerson: false,
          birthCountry: "US",
          phones: ["+1-212-555-0199"],
          taxResidencies: [{ country: "TR", tin: "", noTinReason: "B" }],
        },
      });
      assert.equal(res.status, 200);
      assert.equal(res.json?.ok, true);
      assert.ok(["FAIL", "CURE_REQUIRED"].includes(res.json?.overallStatus));
      assert.ok(res.json?.identifiers?.ibans?.length >= 2);
      assert.equal(res.text.includes(rawTckn), false, "Response must NOT echo raw TCKN");
      assert.equal(res.text.includes(rawSsn), false, "Response must NOT echo raw SSN");

      // Verify audit log on disk contains ZERO raw TCKN or SSN
      const auditPath = path.join(tmpDir, "audit-log.json");
      if (fs.existsSync(auditPath)) {
        const auditRaw = fs.readFileSync(auditPath, "utf8");
        assert.equal(auditRaw.includes(rawTckn), false, "Audit log must NEVER contain raw TCKN");
        assert.equal(auditRaw.includes(rawSsn), false, "Audit log must NEVER contain raw SSN");
      }

      // Empty & >256 KB -> 400
      assert.equal((await httpReq(port, "POST", "/api/aidd/compliance-check", {})).status, 400);
      const big = await httpReq(port, "POST", "/api/aidd/compliance-check", {
        rawDocumentText: "A".repeat(262145),
      });
      assert.equal(big.status, 400);
      assert.equal(big.json?.code, "COMPLIANCE_LIMIT_EXCEEDED");

      // Auth 401
      const sec = await httpReq(port, "POST", "/api/security", {
        action: "enable",
        pin: "556677",
        requireLocalhostAuth: true,
      });
      assert.equal(sec.status, 200);
      const token = sec.json.token;

      assert.equal(
        (await httpReq(port, "POST", "/api/aidd/compliance-check", { identifiers: { vkn: "1234567890" } })).status,
        401
      );
      assert.equal(
        (await httpReq(
          port,
          "POST",
          "/api/aidd/compliance-check",
          { identifiers: { vkn: "1234567890" } },
          { Authorization: `Bearer ${token}` }
        )).status,
        200
      );
    });

    // ARGUS_DEMO_MODE=1 -> 403
    await withTempApp(true, async (port) => {
      const demo = await httpReq(port, "POST", "/api/aidd/compliance-check", {
        identifiers: { vkn: "1234567890" },
      });
      assert.equal(demo.status, 403);
      assert.equal(demo.json?.demo, true);
    });
  });

  it("exposes Financial Identifiers & FATCA/CRS panel hooks in tepegoz-workbench.html with zero on*= and zero innerHTML", () => {
    for (const token of [
      'id="aiddCompIban"',
      'id="aiddCompLei"',
      'id="aiddCompVkn"',
      'id="aiddCompTaxRes"',
      'id="aiddCompUsDeclared"',
      'id="aiddCompBirthCountry"',
      'id="aiddCompPhone"',
      'id="aiddCompDocText"',
      'id="aiddCompSampleBtn"',
      'id="aiddCompRunBtn"',
      'id="aiddCompResultWrap"',
      "/api/aidd/compliance-check",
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
