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

describe("M56: Informative Semantic Color Palettes & UX/UI Hardening", () => {
  it("1. ships 3 semantic palettes (dark, colorblind Okabe-Ito, light) and 6+ channel tokens with print & high-contrast rules", () => {
    const cssHooks = [
      'data-tepegoz-palette="colorblind"',
      'data-tepegoz-palette="light"',
      "--bad-bg",
      "--high-bg",
      "--warn-bg",
      "--ok-bg",
      "--info-bg",
      "--violet-bg",
      "--teal-bg",
      "--gold-bg",
      "@media (prefers-contrast: more)",
      "@media print",
      ".hidden { display: none !important; }",
      ".finding-group.hidden",
    ];
    for (const hook of cssHooks) {
      assert.ok(TEPEGOZ_WORKBENCH_HTML.includes(hook), `Missing M56 CSS hook: ${hook}`);
    }
  });

  it("2. exposes M56 informative UI, accessibility, and hardening hooks across all 5 surfaces with strict CSP", () => {
    const uiHooks = [
      "aiddPaletteToggleBtn",
      "universalSignalBar",
      "universalVerdictTimestamp",
      "uboBuilderSumBadge",
      "finding-toolbar",
      "finding-sev-mark",
      "passedStripEl",
      "aria-pressed",
      "_cntPill",
      "getPaletteColors",
      "applyPalette",
      "updateUboBuilderSum",
      "is-loading",
      "is-error",
      'role="status"',
      'aria-live="polite"',
      'tabindex", "0"',
    ];

    const surfaces = [
      ["all", TEPEGOZ_WORKBENCH_HTML],
      ["kyc", TEPEGOZ_KYC_HTML],
      ["osint", TEPEGOZ_OSINT_HTML],
      ["kyc-standalone", TEPEGOZ_KYC_STANDALONE_HTML],
      ["osint-standalone", TEPEGOZ_OSINT_STANDALONE_HTML],
    ];

    for (const [name, html] of surfaces) {
      for (const hook of uiHooks) {
        assert.ok(html.includes(hook), `${name} missing M56 hook: ${hook}`);
      }

      assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(html), false, `${name} unsafe DOM sink`);
      const noScript = html.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, "");
      assert.equal(/\bon[a-z]+\s*=/i.test(noScript), false, `${name} inline on*=`);
      assert.equal(/\bstyle\s*=/i.test(noScript), false, `${name} inline style=`);

      const styleBlock = (html.match(/<style>([\s\S]*?)<\/style>/i) || ["", ""])[1];
      assert.equal(/::-webkit-scrollbar/.test(styleBlock), false, `${name} banned scrollbar rule`);
      assert.equal(/transition\s*:/.test(styleBlock), false, `${name} banned transition`);
      assert.equal(/\b999px\b/.test(styleBlock), false, `${name} banned 999px radius`);
      assert.equal(/\bdashed\b/.test(styleBlock), false, `${name} banned dashed word`);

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
