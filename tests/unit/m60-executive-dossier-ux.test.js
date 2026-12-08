"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");

const { buildHtmlCsp } = require("../../src/api/router");
const {
  TEPEGOZ_WORKBENCH_HTML,
  TEPEGOZ_KYC_HTML,
  TEPEGOZ_OSINT_HTML,
  TEPEGOZ_KYC_STANDALONE_HTML,
  TEPEGOZ_OSINT_STANDALONE_HTML,
} = require("../../src/api/tepegoz-workbench");

describe("M60: Executive Dossier UX, Dossier Tabs & Interactive Compliance Checklist", () => {
  it("1. ships executive CSS restraint tokens, dossier tabs & interactive checklist classes with zero banned patterns", () => {
    const cssHooks = [
      ".verdict-hero",
      ".dossier-tabs",
      ".dossier-tab.active",
      ".dossier-tab-cnt",
      ".docs-panel",
      ".docs-progress-fill",
      ".docs-toolbar",
      ".docs-mode-btn.active",
      ".docs-list-sheet",
      ".docs-row.is-checked",
      ".doc-check-input",
      ".tab-hidden",
    ];
    for (const hook of cssHooks) {
      assert.ok(TEPEGOZ_WORKBENCH_HTML.includes(hook), `Missing M60 CSS hook: ${hook}`);
    }
    const styleBlock = (TEPEGOZ_WORKBENCH_HTML.match(/<style>([\s\S]*?)<\/style>/i) || ["", ""])[1];
    assert.equal(/::-webkit-scrollbar/.test(styleBlock), false);
    assert.equal(/transition\s*:/.test(styleBlock), false);
    assert.equal(/\b999px\b/.test(styleBlock), false);
    assert.equal(/\bdashed\b/.test(styleBlock), false);
  });

  it("2. exposes M60 dossier tabs, interactive docs checklist, citation switcher & committee memo hooks across all 5 surfaces", () => {
    const hooks = [
      "universalTaglineKyc",
      "universalTaglineOsint",
      "universalDossierTabs",
      "universalDocsPanel",
      "dossierTabFindingsLbl",
      "dossierTabDocsLbl",
      "dossierTabUboLbl",
      "dossierTabAllLbl",
      "setActiveDossierTab",
      "renderUniversalDocsPanel",
      "buildExecutiveMemo",
      "Müşteri Belge Talebi Kopyala",
      "TR Mevzuatı + FATF",
      "Yalnız TR Mevzuatı",
      "Yalnız FATF",
      "Müşterinin Tanınması",
      "Sıkılaştırılmış Tedbirler",
      "Kamusal Nüfuz Sahibi",
      "Uyum Görevlisi",
      "5549 S.K.",
      "Md. 17/A",
      "Md. 26/A",
      'activeDossierTab !== "ubo" && activeDossierTab !== "findings"',
      'defaultTab === "all" && tabCount >= 2',
    ];
    const surfaces = [
      ["all", TEPEGOZ_WORKBENCH_HTML],
      ["kyc", TEPEGOZ_KYC_HTML],
      ["osint", TEPEGOZ_OSINT_HTML],
      ["kyc-standalone", TEPEGOZ_KYC_STANDALONE_HTML],
      ["osint-standalone", TEPEGOZ_OSINT_STANDALONE_HTML],
    ];
    for (const [name, html] of surfaces) {
      for (const hook of hooks) {
        assert.ok(html.includes(hook), `${name} missing M60 hook: ${hook}`);
      }
      assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(html), false, `${name} unsafe DOM sink`);
      assert.equal(/\bING\b/.test(html), false, `${name} proprietary ING ref disallowed`);
      const noScript = html.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, "");
      assert.equal(/\bon[a-z]+\s*=/i.test(noScript), false, `${name} inline on*=`);
      assert.equal(/\bstyle\s*=/i.test(noScript), false, `${name} inline style=`);

      const csp = buildHtmlCsp(html);
      const parts = csp.split(";").map((s) => s.trim());
      const scriptSrc = parts.find((s) => s.startsWith("script-src ")) || "";
      const styleSrc = parts.find((s) => s.startsWith("style-src ")) || "";
      assert.equal(csp.includes("'unsafe-inline'"), false, `${name} CSP unsafe-inline disallowed`);
      assert.equal(scriptSrc.includes("'sha256-"), true, `${name} sha256 script-src`);
      assert.equal(styleSrc.includes("'sha256-"), true, `${name} sha256 style-src`);

      const m = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
      assert.equal(m.length, 1);
      assert.doesNotThrow(() => new vm.Script(m[0][1], { filename: `${name}.js` }));
    }
  });
});
