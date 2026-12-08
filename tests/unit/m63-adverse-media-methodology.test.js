"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");

const aiddEngine = require("../../src/ai/aidd-engine");
const { buildHtmlCsp } = require("../../src/api/router");
const {
  TEPEGOZ_WORKBENCH_HTML,
  TEPEGOZ_KYC_HTML,
  TEPEGOZ_OSINT_HTML,
  TEPEGOZ_KYC_STANDALONE_HTML,
  TEPEGOZ_OSINT_STANDALONE_HTML,
} = require("../../src/api/tepegoz-workbench");

describe("M63: Wolfsberg NNS / ACAMS / FATF Adverse Media False Positive Reduction", () => {
  it("1. enforces word boundaries and multi-token entity resolution while preserving inflections", () => {
    // Word-boundary check rejects substring accidents
    assert.equal(aiddEngine.matchesHomonymContext("Can", "Canlı yayında dolandırıcılık ihbarı"), false);

    // 2-token entity requires both distinctive tokens (prevents common surname homonyms)
    assert.equal(aiddEngine.matchesHomonymContext("Mehmet Kaya", "Kaya Petrol hakkında vergi incelemesi"), false);
    assert.equal(aiddEngine.matchesHomonymContext("Mehmet Kaya", "Mehmet Kaya hakkında kara para soruşturması"), true);

    // 3-token entity allows 2-of-3 coverage (preserves M18 foreign minister coverage)
    assert.equal(
      aiddEngine.matchesHomonymContext("Synthetic Foreign Minister", "Synthetic Minister linked to money laundering probe"),
      true
    );

    // English possessives & Turkish agglutinative suffixes remain supported
    assert.equal(aiddEngine.matchesHomonymContext("Apple Inc.", "Apple's regulatory fine settled"), true);
    assert.equal(aiddEngine.matchesHomonymContext("Anadolu Lojistik", "Anadolu Lojistik'e MASAK incelemesi"), true);
  });

  it("2. applies Wolfsberg Role Disambiguation (victim, bystander, civil) and isolates false positives from score", async () => {
    const victimText = "Scammers impersonating Apple Inc. in phishing fraud warning";
    const victimCls = aiddEngine.classifyRdcEvent(victimText, "2026-12-01");
    const victimCtx = aiddEngine.evaluateAdverseHitContext({
      entityName: "Apple Inc.",
      text: victimText,
      pubDate: "2026-12-01",
      source: "Reuters",
      cls: victimCls,
    });
    assert.equal(victimCtx.roleClassification, "VICTIM_TARGET");
    assert.equal(victimCtx.autoDiscounted, true);
    assert.equal(victimCtx.suggestedDispositionCode, "FP-THR");
    assert.equal(victimCtx.confidenceLevel, "LOW");

    const trVictimText = "Akbank müşterilerini hedef alan oltalama ve dolandırıcılık uyarısı";
    const trVictimCtx = aiddEngine.evaluateAdverseHitContext({
      entityName: "Akbank",
      text: trVictimText,
      pubDate: "2026-12-01",
      source: "aa.com.tr",
      cls: aiddEngine.classifyRdcEvent(trVictimText, "2026-12-01"),
    });
    assert.equal(trVictimCtx.roleClassification, "VICTIM_TARGET");
    assert.equal(trVictimCtx.autoDiscounted, true);
    assert.equal(trVictimCtx.suggestedDispositionCode, "FP-THR");

    const civilText = "Acme Corp patent dispute settlement";
    const civilCtx = aiddEngine.evaluateAdverseHitContext({
      entityName: "Acme Corp",
      text: civilText,
      pubDate: "2026-12-01",
      source: "Bloomberg",
      cls: { eventCode: "REG", stageCode: "ALL", rdcScore: 45, matchedKeywords: ["settlement"] },
    });
    assert.equal(civilCtx.roleClassification, "NON_FINCRIME_CIVIL");
    assert.equal(civilCtx.autoDiscounted, true);
    assert.equal(civilCtx.suggestedDispositionCode, "FP-CIV");

    // End-to-end runAdverseMediaAndPep keeps victim articles out of active score & adverseHits
    const mockFetch = async (url) => {
      const u = String(url);
      if (u.includes("bing.com/news/search")) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            `<?xml version="1.0"?><rss><channel><item><title>Scammers impersonating Clean Bank Ltd in phishing fraud</title><link>https://reuters.com/news/1</link><pubDate>Tue, 01 Dec 2026 10:00:00 GMT</pubDate><source>Reuters</source></item></channel></rss>`,
        };
      }
      return { ok: false, status: 404, text: async () => "", json: async () => ({}) };
    };
    const ams = await aiddEngine.runAdverseMediaAndPep(
      [{ label: "Clean Bank Ltd", country: "TR", isTarget: true }],
      { fetchFn: mockFetch, includeAdverseMedia: true }
    );
    assert.equal(ams.adverseHits.length, 0);
    assert.equal(ams.score, 0);
    assert.equal(ams.discountedAdverseHits.length, 1);
    assert.equal(ams.discountedAdverseHits[0].suggestedDispositionCode, "FP-THR");
  });

  it("3. scores linguistic proximity, source tiering, stale lookback & exposes ACAMS/FATF metadata", () => {
    const nowMs = Date.parse("2026-12-09T00:00:00Z");
    const tightText = "Northwind Trading indicted for money laundering scheme";
    const padding = new Array(38).fill("general market commentary update word").join(" ");
    const distantText = `Northwind Trading announced quarterly earnings today ${padding} while another unrelated regulator investigated money laundering`;

    const tightCls = aiddEngine.classifyRdcEvent(tightText, "2026-11-20", nowMs);
    const distantCls = aiddEngine.classifyRdcEvent(distantText, "2026-11-20", nowMs);

    const tightCtx = aiddEngine.evaluateAdverseHitContext({
      entityName: "Northwind Trading",
      text: tightText,
      pubDate: "2026-11-20",
      source: "Reuters",
      url: "https://www.reuters.com/world/a",
      cls: tightCls,
      nowMs,
    });
    const distantCtx = aiddEngine.evaluateAdverseHitContext({
      entityName: "Northwind Trading",
      text: distantText,
      pubDate: "2026-11-20",
      source: "Random Forum",
      url: "https://example.blogspot.com/post",
      cls: distantCls,
      nowMs,
    });

    assert.equal(tightCtx.roleClassification, "SUBJECT_PRIMARY");
    assert.equal(tightCtx.autoDiscounted, false);
    assert.equal(tightCtx.proximityTier, "TIGHT");
    assert.equal(tightCtx.confidenceLevel, "HIGH");
    assert.equal(tightCtx.sourceTier, "TIER_1_OFFICIAL_WIRE");

    assert.equal(distantCtx.proximityTier, "DISTANT");
    assert.equal(distantCtx.sourceTier, "TIER_3_UNVERIFIED");
    assert.equal(distantCtx.confidenceLevel, "LOW");
    assert.ok(tightCtx.adjustedScore > distantCtx.adjustedScore);

    const staleCtx = aiddEngine.evaluateAdverseHitContext({
      entityName: "Northwind Trading",
      text: tightText,
      pubDate: "2018-01-15",
      source: "Bloomberg",
      cls: aiddEngine.classifyRdcEvent("Northwind Trading investigated for money laundering", "2018-01-15", nowMs),
      nowMs,
    });
    assert.equal(staleCtx.staleLookback, true);
    assert.equal(staleCtx.suggestedDispositionCode, "FP-STA");

    const codes = new Set(aiddEngine.AMS_DISPOSITION_CODES.map((c) => c.code));
    for (const reqCode of ["FP-HOM", "FP-THR", "FP-CIV", "FP-STA", "FP-DUP", "FP-SRC", "TP-ESC"]) {
      assert.ok(codes.has(reqCode), `Missing disposition code: ${reqCode}`);
    }
    assert.ok(aiddEngine.FATF_PREDICATE_MAP.MLD.tr.includes("FATF"));
  });

  it("4. ships M63 disposition controls & confidence pills with strict CSP across all 5 surfaces", () => {
    const hooks = [
      "ams-disp-select",
      "ams-disp-btn",
      "ams-conf-pill",
      "FP-HOM",
      "FP-THR",
      "WOLFSBERG NNS",
      "Hatalı Eşleşme (Dışla)",
    ];
    for (const [name, html] of [
      ["all", TEPEGOZ_WORKBENCH_HTML],
      ["kyc", TEPEGOZ_KYC_HTML],
      ["osint", TEPEGOZ_OSINT_HTML],
      ["kyc-standalone", TEPEGOZ_KYC_STANDALONE_HTML],
      ["osint-standalone", TEPEGOZ_OSINT_STANDALONE_HTML],
    ]) {
      for (const hook of hooks) {
        assert.ok(html.includes(hook), `${name} missing M63 hook: ${hook}`);
      }
      assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(html), false, `${name} unsafe DOM sink`);
      const noScript = html.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, "");
      assert.equal(/\bon[a-z]+\s*=/i.test(noScript), false, `${name} inline on*=`);
      assert.equal(/\bstyle\s*=/i.test(noScript), false, `${name} inline style=`);
      const styleBlock = (html.match(/<style>([\s\S]*?)<\/style>/i) || ["", ""])[1];
      assert.equal(/::-webkit-scrollbar/.test(styleBlock), false);
      assert.equal(/transition\s*:/.test(styleBlock), false);
      assert.equal(/\b999px\b/.test(styleBlock), false);
      assert.equal(/\bdashed\b/.test(styleBlock), false);

      const csp = buildHtmlCsp(html);
      const parts = csp.split(";").map((s) => s.trim());
      const scriptSrc = parts.find((s) => s.startsWith("script-src ")) || "";
      const styleSrc = parts.find((s) => s.startsWith("style-src ")) || "";
      assert.equal(csp.includes("'unsafe-inline'"), false);
      assert.equal(scriptSrc.includes("'sha256-"), true);
      assert.equal(styleSrc.includes("'sha256-"), true);

      const m = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
      assert.equal(m.length, 1);
      assert.doesNotThrow(() => new vm.Script(m[0][1], { filename: `${name}.js` }));
    }
  });
});
