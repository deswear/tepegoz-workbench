"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");

const {
  TEPEGOZ_WORKBENCH_HTML,
  TEPEGOZ_KYC_HTML,
  TEPEGOZ_OSINT_HTML,
} = require("../../src/api/tepegoz-workbench");
const { buildHtmlCsp } = require("../../src/api/router");

describe("M33: Guided Home Cards, No-Code Visual UBO Builder & Jargon-Free Turkish UX", () => {
  it("exposes all M33 guided task cards, no-code UBO builder, and Turkish glossary hooks", () => {
    const requiredHooks = [
      'id="guidedTasksGrid"',
      'data-guided-task="entity"',
      'data-guided-task="ubo-builder"',
      'data-guided-task="advisory"',
      'data-guided-task="payment-crypto"',
      'id="uboBuilderCard"',
      'id="uboBuilderCompany"',
      'id="uboBuilderCountry"',
      'id="uboBuilderThreshold"',
      'id="uboBuilderRows"',
      'id="uboBuilderAddRowBtn"',
      'id="uboBuilderSampleBtn"',
      'id="uboBuilderRunBtn"',
      'id="guidedAdvisoryBar"',
      'id="guidedAdvEntity"',
      'id="guidedAdvSector"',
      'id="guidedAdvEsr"',
      'id="guidedAdvRunBtn"',
      'id="glossaryToggleBtn"',
      'id="glossaryDrawer"',
      "createUboBuilderRow",
      "compileUboBuilderDsl",
      "setGuidedTaskMode",
    ];
    for (const token of requiredHooks) {
      assert.ok(TEPEGOZ_WORKBENCH_HTML.includes(token), `Missing M33 workbench hook: ${token}`);
    }
  });

  it("uses jargon-free Turkish labels and explains GLEIF/LEI/UBO/PEP/ESR/EDD in plain Turkish", () => {
    const requiredTurkishTerms = [
      "Yönetici Raporu (Yazdır)",
      "Sahiplik Verisi (JSON)",
      "Şüpheli İşlem Taslağı",
      "Özet Rapor (MD)",
      "Temiz İşaretlenen: 0",
      "Değişiklikleri Yeniden Tara",
      "Küresel Tüzel Kişi Kimlik Vakfı",
      "Ortaklık (UBO) Şeması Kur",
      "+ Ortak Ekle",
      "Şemayı Çiz &amp; Tara",
      "Terim Rehberi",
    ];
    for (const phrase of requiredTurkishTerms) {
      assert.ok(TEPEGOZ_WORKBENCH_HTML.includes(phrase), `Missing M33 Turkish phrase: ${phrase}`);
    }
  });

  it("maintains strict CSP, zero unsafe DOM sinks, zero inline on*=, zero ING, and valid vm.Script across all 3 surfaces", () => {
    for (const [name, html] of [
      ["all", TEPEGOZ_WORKBENCH_HTML],
      ["kyc", TEPEGOZ_KYC_HTML],
      ["osint", TEPEGOZ_OSINT_HTML],
    ]) {
      assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(html), false, `${name} must not use unsafe HTML sinks`);
      assert.equal(/\bing\s*bank\b/i.test(html), false, `${name} must contain zero proprietary bank names`);
      assert.ok(html.includes("TEPEGÖZ SUPREME v3"), `${name} must preserve TEPEGÖZ SUPREME v3`);

      const noScripts = html.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, "");
      assert.equal(/\bon[a-z]+\s*=/i.test(noScripts), false, `${name} must have zero inline on*= attributes`);

      const csp = buildHtmlCsp(html);
      const scriptSrc = csp.split(";").map((s) => s.trim()).find((s) => s.startsWith("script-src ")) || "";
      assert.ok(scriptSrc.includes("'sha256-"), `${name} CSP must include sha256 script hash`);
      assert.equal(scriptSrc.includes("'unsafe-inline'"), false, `${name} CSP must disallow unsafe-inline`);

      const scriptMatches = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
      assert.ok(scriptMatches.length >= 1, `${name} must contain inline script`);
      for (const m of scriptMatches) {
        assert.doesNotThrow(() => new vm.Script(m[1], { filename: `m33-${name}.js` }));
      }
    }
  });
});
