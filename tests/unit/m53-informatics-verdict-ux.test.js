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

describe("M53: Informatics & Signal-First Verdict Presentation", () => {
  it("1. ships scannable verdict KPI strip, structured finding rows, passed-strip, and complete Turkish labels across all 5 surfaces", () => {
    const requiredHooks = [
      "universalMetricsStrip",
      "renderUniversalMetrics",
      "verdict-metrics",
      "passed-strip",
      "finding-row",
      "finding-tag",
      "Tam Eşleşme",
      "İngiltere UK",
      "AB Yaptırım",
      "Doğrudan Yaptırımlı Cüzdan",
    ];

    const surfaces = [
      ["all", TEPEGOZ_WORKBENCH_HTML],
      ["kyc", TEPEGOZ_KYC_HTML],
      ["osint", TEPEGOZ_OSINT_HTML],
      ["kyc-standalone", TEPEGOZ_KYC_STANDALONE_HTML],
      ["osint-standalone", TEPEGOZ_OSINT_STANDALONE_HTML],
    ];

    for (const [name, html] of surfaces) {
      for (const hook of requiredHooks) {
        assert.ok(html.includes(hook), `${name} missing M53 hook: ${hook}`);
      }

      assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(html), false, `${name} unsafe DOM sink`);
      const noScript = html.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, "");
      assert.equal(/\bon[a-z]+\s*=/i.test(noScript), false, `${name} inline on*=`);
      assert.equal(/\bstyle\s*=/i.test(noScript), false, `${name} inline style=`);

      const styleBlock = (html.match(/<style>([\s\S]*?)<\/style>/i) || ["", ""])[1];
      assert.equal(/::-webkit-scrollbar/.test(styleBlock), false, `${name} banned scrollbar rule`);
      assert.equal(/transition\s*:/.test(styleBlock), false, `${name} banned transition`);
      assert.equal(/\b999px\b/.test(styleBlock), false, `${name} banned 999px radius`);
      assert.equal(/\bdashed\b/.test(styleBlock), false, `${name} banned dashed style`);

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
