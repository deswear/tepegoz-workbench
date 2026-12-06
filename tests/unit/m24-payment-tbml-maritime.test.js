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
const aiddPaymentTbml = require("../../src/ai/aidd-payment-tbml");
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
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m24-pay-"));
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
    if (typeof aiddPaymentTbml._setPaymentScreenFnForTests === "function") {
      aiddPaymentTbml._setPaymentScreenFnForTests(null);
    }
    await app.stop().catch(() => {});
    if (prevDemo === undefined) delete process.env.ARGUS_DEMO_MODE;
    else process.env.ARGUS_DEMO_MODE = prevDemo;
    aiddSanctions._clearIndexCache();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

const SAMPLE_MT103 = [
  "{1:F01ISBKTRISXXXX0000000001}{2:I103SABRRUMMXXXXN}{4:",
  ":20:REF-2026-001",
  ":23B:CRED",
  ":32A:261205USD450000,00",
  ":50K:/TR000000000000000000000001",
  "ANATOLIA TRANSIT LTD",
  ":57A:SABRRUMMXXX",
  ":59:/RU000000000000000000000099",
  "Sb\u0435rbank Trading LLC",
  ":70:HS 8542.31 INTEGRATED CIRCUITS VIA IMO 9123453 MMSI 626123456 STS TRANSFER NOVOROSSIYSK",
  ":72:/INS/DO NOT MENTION INTERMEDIARY BANK",
  "-}",
].join("\n");

const SAMPLE_PACS008 = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  '<ns:Document xmlns:ns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08">',
  "  <ns:FIToFICstmrCdtTrf>",
  "    <ns:GrpHdr><ns:MsgId>MSG-PACS-2026-99</ns:MsgId></ns:GrpHdr>",
  "    <ns:CdtTrfTxInf>",
  '      <ns:IntrBkSttlmAmt Ccy="EUR">190000.50</ns:IntrBkSttlmAmt>',
  "      <ns:Dbtr><ns:Nm>Nordic Precision GmbH</ns:Nm><ns:PstlAdr><ns:Ctry>DE</ns:Ctry></ns:PstlAdr></ns:Dbtr>",
  "      <ns:DbtrAgt><ns:FinInstnId><ns:BICFI>DEUTDEFFXXX</ns:BICFI></ns:FinInstnId></ns:DbtrAgt>",
  "      <ns:CdtrAgt><ns:FinInstnId><ns:BICFI>BMELIRTHXXX</ns:BICFI></ns:FinInstnId></ns:CdtrAgt>",
  "      <ns:Cdtr><ns:Nm>Gulf Aero Components FZE</ns:Nm><ns:PstlAdr><ns:Ctry>AE</ns:Ctry></ns:PstlAdr></ns:Cdtr>",
  "      <ns:RmtInf><ns:Ustrd>GTIP 8806.22 UAV MODULE AIRCRAFT EP-SYN BANDAR ABBAS</ns:Ustrd></ns:RmtInf>",
  "    </ns:CdtTrfTxInf>",
  "  </ns:FIToFICstmrCdtTrf>",
  "</ns:Document>",
].join("\n");

const CLEAN_PACS008 = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  '<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08">',
  "  <FIToFICstmrCdtTrf>",
  "    <GrpHdr><MsgId>CLEAN-2026-01</MsgId></GrpHdr>",
  "    <CdtTrfTxInf>",
  '      <IntrBkSttlmAmt Ccy="EUR">12500.00</IntrBkSttlmAmt>',
  "      <Dbtr><Nm>Bosphorus Bakery A.S.</Nm><PstlAdr><Ctry>TR</Ctry></PstlAdr></Dbtr>",
  "      <DbtrAgt><FinInstnId><BICFI>ISBKTRISXXX</BICFI></FinInstnId></DbtrAgt>",
  "      <CdtrAgt><FinInstnId><BICFI>DEUTDEFFXXX</BICFI></FinInstnId></CdtrAgt>",
  "      <Cdtr><Nm>Bavaria Flour Mills GmbH</Nm><PstlAdr><Ctry>DE</Ctry></PstlAdr></Cdtr>",
  "      <RmtInf><Ustrd>Invoice 2026-044 wheat flour delivery</Ustrd></RmtInf>",
  "    </CdtTrfTxInf>",
  "  </FIToFICstmrCdtTrf>",
  "</Document>",
].join("\n");

describe("M24: SWIFT MT103 / ISO 20022 pacs.008 Payment Screening, Shadow Fleet & Dual-Use TBML", () => {
  it("parses MT103 & namespaced pacs.008, rejects XXE DOCTYPE/ENTITY, and enforces 256KB limit", () => {
    const mt = aiddPaymentTbml.parseSwiftMt103(SAMPLE_MT103);
    assert.equal(mt.format, "mt103");
    assert.equal(mt.reference, "REF-2026-001");
    assert.equal(mt.currency, "USD");
    assert.equal(mt.amount, 450000);
    assert.ok(mt.bics.some((b) => b.startsWith("SABRRU")));
    assert.ok(mt.parties.length >= 2);

    const pacs = aiddPaymentTbml.parseIso20022Pacs008(SAMPLE_PACS008);
    assert.equal(pacs.format, "pacs008");
    assert.equal(pacs.msgId, "MSG-PACS-2026-99");
    assert.equal(pacs.currency, "EUR");
    assert.equal(pacs.amount, 190000.5);
    assert.ok(pacs.bics.includes("BMELIRTHXXX"));
    assert.ok(pacs.bics.includes("DEUTDEFFXXX"));

    // XXE rejection
    const xxeXml = `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Document>&xxe;</Document>`;
    assert.throws(
      () => aiddPaymentTbml.parseIso20022Pacs008(xxeXml),
      (err) => err && err.code === "PAYMENT_XXE_REJECTED"
    );

    // >256 KB oversize cap
    const huge = "A".repeat(262145);
    assert.throws(
      () => aiddPaymentTbml.parseSwiftMt103(huge),
      (err) => err && err.code === "PAYMENT_LIMIT_EXCEEDED"
    );
  });

  it("verifies IMO check digits, resolves shadow-fleet MMSI MIDs, aircraft tails, ports & evasion phrases", () => {
    // 9*7+1*6+2*5+3*4+4*3+5*2 = 113 -> check digit 3
    assert.equal(aiddPaymentTbml.verifyImoCheckDigit("9123453"), true);
    assert.equal(aiddPaymentTbml.verifyImoCheckDigit("9123454"), false);
    assert.equal(aiddPaymentTbml.verifyImoCheckDigit("9074729"), true); // 9*7+0+7*5+4*4+7*3+2*2 = 139 -> 9
    assert.equal(aiddPaymentTbml.verifyImoCheckDigit("9074728"), false);

    const ma = aiddPaymentTbml.extractMaritimeAviationIds(
      "Vessel IMO 9123453 and invalid IMO 9123454 with MMSI 626123456, MMSI 273987654, MMSI 422111222; Aircraft RA-89001 & EP-SYN calling Bandar Abbas with STS transfer and AIS dark transshipment."
    );
    assert.equal(ma.imos.length, 2);
    assert.equal(ma.imos.find((x) => x.imo === "9123453")?.validCheckDigit, true);
    assert.equal(ma.imos.find((x) => x.imo === "9123454")?.validCheckDigit, false);
    assert.ok(ma.mmsis.some((m) => m.mid === "626" && /gabon/i.test(m.flagState)));
    assert.ok(ma.mmsis.some((m) => m.mid === "273" && /russia/i.test(m.flagState)));
    assert.ok(ma.mmsis.some((m) => m.mid === "422" && /iran/i.test(m.flagState)));
    assert.ok(ma.tails.some((t) => t.tail === "RA-89001"));
    assert.ok(ma.tails.some((t) => t.tail === "EP-SYN"));
    assert.ok(ma.ports.length >= 1);
    assert.ok(ma.evasionPhrases.length >= 2);
    assert.ok(ma.highRiskCount >= 4);
  });

  it("detects CHPL dual-use HS/GTIP codes, wire-stripping TBML red flags, and sanctioned BICs", () => {
    const du = aiddPaymentTbml.scanDualUseHsCodes(
      "Invoice for HS 8542.31 ICs, GTİP 8806.22 UAV drones, HS:8457.10 CNC machining center; please omit bank name and do not mention origin on cover payment."
    );
    const codes = du.hsHits.map((h) => h.code);
    assert.ok(codes.some((c) => c.startsWith("8542")));
    assert.ok(codes.some((c) => c.startsWith("8806")));
    assert.ok(codes.some((c) => c.startsWith("8457")));
    assert.ok(du.wireStrippingFlags.length >= 2);
    assert.ok(du.highestScore >= 85);

    const sber = aiddPaymentTbml.analyzeBic("SABRRUMMXXX");
    assert.equal(sber.valid, true);
    assert.equal(sber.countryCode, "RU");
    assert.equal(sber.sanctionedBankHit, true);

    const melli = aiddPaymentTbml.analyzeBic("BMELIRTHXXX");
    assert.equal(melli.valid, true);
    assert.equal(melli.countryCode, "IR");
    assert.equal(melli.sanctionedBankHit, true);
    assert.equal(melli.highRiskCountry, true);

    const clean = aiddPaymentTbml.analyzeBic("DEUTDEFFXXX");
    assert.equal(clean.valid, true);
    assert.equal(clean.sanctionedBankHit, false);
    assert.equal(clean.highRiskCountry, false);

    assert.equal(aiddPaymentTbml.analyzeBic("BAD!").valid, false);
  });

  it("serves POST /api/aidd/payment-screen for MT103, pacs.008, clean release, XXE 400, oversize 400, auth 401, and DEMO_MODE 403", async () => {
    await withTempApp(false, async (port) => {
      aiddPaymentTbml._setPaymentScreenFnForTests(async (query) => {
        const nm = String(query.name || "");
        if (/sberbank/i.test(nm) || /sb\u0435rbank/i.test(nm)) {
          return {
            ok: true,
            hitCount: 1,
            highestScore: 98,
            riskLevel: "EXACT",
            scriptSignals: { homoglyphEvasion: nm.includes("\u0435"), hasNonLatin: nm.includes("\u0435"), scripts: ["Latin", "Cyrillic"] },
            matches: [{ id: "OFAC:SBER", list: "OFAC_SDN", name: "SBERBANK", score: 98, categories: ["SANCTIONS"], homoglyphEvasion: nm.includes("\u0435") }],
          };
        }
        return { ok: true, hitCount: 0, highestScore: 0, riskLevel: "CLEAR", matches: [] };
      });

      // 1. High-risk MT103 -> BLOCK_HOLD / CRITICAL
      const mtRes = await httpReq(port, "POST", "/api/aidd/payment-screen", {
        rawText: SAMPLE_MT103,
        format: "auto",
      });
      assert.equal(mtRes.status, 200);
      assert.equal(mtRes.json?.ok, true);
      assert.equal(mtRes.json?.detectedFormat, "mt103");
      assert.equal(mtRes.json?.recommendedAction, "BLOCK_HOLD");
      assert.equal(mtRes.json?.riskTier, "CRITICAL");
      assert.ok(mtRes.json?.alerts?.length >= 4);

      // 2. High-risk pacs.008 -> BLOCK_HOLD / CRITICAL
      const pacsRes = await httpReq(port, "POST", "/api/aidd/payment-screen", {
        rawText: SAMPLE_PACS008,
        format: "auto",
      });
      assert.equal(pacsRes.status, 200);
      assert.equal(pacsRes.json?.detectedFormat, "pacs008");
      assert.equal(pacsRes.json?.recommendedAction, "BLOCK_HOLD");
      assert.equal(pacsRes.json?.riskTier, "CRITICAL");

      // 3. Clean pacs.008 -> RELEASE / LOW
      const cleanRes = await httpReq(port, "POST", "/api/aidd/payment-screen", {
        rawText: CLEAN_PACS008,
        format: "pacs008",
      });
      assert.equal(cleanRes.status, 200);
      assert.equal(cleanRes.json?.recommendedAction, "RELEASE");
      assert.equal(cleanRes.json?.riskTier, "LOW");

      // 4. XXE -> 400 PAYMENT_XXE_REJECTED
      const xxeRes = await httpReq(port, "POST", "/api/aidd/payment-screen", {
        rawText: `<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><Document>&x;</Document>`,
        format: "auto",
      });
      assert.equal(xxeRes.status, 400);
      assert.equal(xxeRes.json?.code, "PAYMENT_XXE_REJECTED");

      // 5. >256 KB oversize -> 400 PAYMENT_LIMIT_EXCEEDED
      const overRes = await httpReq(port, "POST", "/api/aidd/payment-screen", {
        rawText: "X".repeat(262145),
        format: "text",
      });
      assert.equal(overRes.status, 400);
      assert.equal(overRes.json?.code, "PAYMENT_LIMIT_EXCEEDED");

      // 6. Empty -> 400 PAYMENT_INVALID_INPUT
      const emptyRes = await httpReq(port, "POST", "/api/aidd/payment-screen", { rawText: "" });
      assert.equal(emptyRes.status, 400);
      assert.equal(emptyRes.json?.code, "PAYMENT_INVALID_INPUT");

      // 7. Auth 401 when PIN + requireLocalhostAuth enabled
      const sec = await httpReq(port, "POST", "/api/security", {
        action: "enable",
        pin: "314159",
        requireLocalhostAuth: true,
      });
      assert.equal(sec.status, 200);
      const token = sec.json.token;

      assert.equal((await httpReq(port, "POST", "/api/aidd/payment-screen", { rawText: CLEAN_PACS008 })).status, 401);
      assert.equal(
        (await httpReq(port, "POST", "/api/aidd/payment-screen", { rawText: CLEAN_PACS008 }, { Authorization: `Bearer ${token}` })).status,
        200
      );
    });

    // 8. ARGUS_DEMO_MODE=1 -> 403
    await withTempApp(true, async (port) => {
      const demoRes = await httpReq(port, "POST", "/api/aidd/payment-screen", { rawText: CLEAN_PACS008 });
      assert.equal(demoRes.status, 403);
      assert.equal(demoRes.json?.demo, true);
    });
  });

  it("exposes SWIFT/ISO 20022 & TBML panel hooks in tepegoz-workbench.html with zero on*= and zero innerHTML", () => {
    for (const token of [
      'id="aiddPaymentFormat"',
      'id="aiddPaymentInput"',
      'id="aiddPaymentSampleMt103Btn"',
      'id="aiddPaymentSamplePacsBtn"',
      'id="aiddPaymentRunBtn"',
      'id="aiddPaymentResultWrap"',
      "/api/aidd/payment-screen",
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
