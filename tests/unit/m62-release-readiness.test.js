"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const { buildHtmlCsp } = require("../../src/api/router");
const {
  TEPEGOZ_WORKBENCH_HTML,
  TEPEGOZ_KYC_HTML,
  TEPEGOZ_OSINT_HTML,
  TEPEGOZ_KYC_STANDALONE_HTML,
  TEPEGOZ_OSINT_STANDALONE_HTML,
} = require("../../src/api/tepegoz-workbench");

const ROOT = path.resolve(__dirname, "..", "..");

describe("M62: Shareable & Release-Ready Packaging, Polish & Hygiene", () => {
  it("1. ships required open-source & deployment files with zero hardcoded user paths", () => {
    const requiredFiles = [
      "README.md",
      "SECURITY.md",
      "LICENSE",
      "CONTRIBUTING.md",
      "CHANGELOG.md",
      "Dockerfile",
      ".dockerignore",
      ".env.example",
      "render.yaml",
      "docs/ARCHITECTURE.md",
      ".github/PULL_REQUEST_TEMPLATE.md",
      ".github/workflows/ci.yml",
    ];
    for (const rel of requiredFiles) {
      const full = path.join(ROOT, rel);
      assert.equal(fs.existsSync(full), true, `Missing release file: ${rel}`);
      assert.ok(fs.statSync(full).size > 40, `Release file looks empty: ${rel}`);
    }

    const portableCheckFiles = [
      "README.md",
      "Dockerfile",
      ".env.example",
      "package.json",
      "render.yaml",
      "CONTRIBUTING.md",
      "CHANGELOG.md",
      "docs/ARCHITECTURE.md",
      "Baslat-Kurumsal-Uyum-4546.bat",
      "Baslat-Dijital-Iz-4547.bat",
      "Baslat-Tepegoz-4546.bat",
      "assets/tepegoz-launch.bat",
    ];
    for (const rel of portableCheckFiles) {
      const full = path.join(ROOT, rel);
      if (!fs.existsSync(full)) continue;
      const content = fs.readFileSync(full, "utf8");
      assert.equal(/C:\\Users\\lenovo/i.test(content), false, `Hardcoded user path in ${rel}`);
    }
  });

  it("2. removes unsafe DOM sinks from security-showcase.js", () => {
    const showcaseSrc = fs.readFileSync(path.join(ROOT, "src", "api", "security-showcase.js"), "utf8");
    assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(showcaseSrc), false, "security-showcase.js must have zero unsafe DOM sinks");
  });

  it("3. exposes favicon, empty-state capability guide, legal footer & strict CSP across all 5 surfaces", () => {
    const hooks = [
      '<link rel="icon"',
      "universalEmptyGuide",
      "empty-guide-card",
      "appFooter",
      "appFooterNote",
      "TEPEGÖZ v7.0",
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
        assert.ok(html.includes(hook), `${name} missing M62 hook: ${hook}`);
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
      assert.equal(csp.includes("'unsafe-inline'"), false, `${name} CSP unsafe-inline disallowed`);
      assert.equal(scriptSrc.includes("'sha256-"), true, `${name} sha256 script-src`);
      assert.equal(styleSrc.includes("'sha256-"), true, `${name} sha256 style-src`);

      const m = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
      assert.equal(m.length, 1);
      assert.doesNotThrow(() => new vm.Script(m[0][1], { filename: `${name}.js` }));
    }
  });
});
