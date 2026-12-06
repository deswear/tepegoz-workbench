"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const { buildHtmlCsp } = require("../../src/api/router");
const {
  UI_DIR,
  UI_PART_FILES,
  TEPEGOZ_WORKBENCH_HTML,
  TEPEGOZ_KYC_HTML,
  TEPEGOZ_OSINT_HTML,
  TEPEGOZ_KYC_STANDALONE_HTML,
  TEPEGOZ_OSINT_STANDALONE_HTML,
} = require("../../src/api/tepegoz-workbench");

const ROOT = path.resolve(__dirname, "../..");

describe("M45: Modular Workbench UI (src/api/ui/) & Hardened Daily Launchers", () => {
  it("1. replaces obsolete tepegoz-workbench.html monolith with modular src/api/ui/* files", () => {
    assert.equal(fs.existsSync(path.join(ROOT, "src", "api", "tepegoz-workbench.html")), false);
    assert.equal(UI_PART_FILES.length, 6);

    for (const part of UI_PART_FILES) {
      const fullPath = path.join(UI_DIR, part);
      assert.equal(fs.existsSync(fullPath), true, `Missing UI module: ${part}`);
      const content = fs.readFileSync(fullPath, "utf8");
      assert.ok(content.trim().length > 100, `Empty UI module: ${part}`);
      if (part.endsWith(".js")) {
        const res = spawnSync(process.execPath, ["--check", fullPath], { encoding: "utf8" });
        assert.equal(res.status, 0, `Syntax check failed for ${part}: ${res.stderr}`);
      }
    }
  });

  it("2. preserves strict CSP, zero unsafe sinks/cosmetics, and valid vm.Script across all 5 surfaces", () => {
    for (const [name, html] of [
      ["all", TEPEGOZ_WORKBENCH_HTML],
      ["kyc", TEPEGOZ_KYC_HTML],
      ["osint", TEPEGOZ_OSINT_HTML],
      ["kyc-standalone", TEPEGOZ_KYC_STANDALONE_HTML],
      ["osint-standalone", TEPEGOZ_OSINT_STANDALONE_HTML],
    ]) {
      assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(html), false, `${name} unsafe sink`);
      const noScript = html.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, "");
      assert.equal(/\bon[a-z]+\s*=/i.test(noScript), false, `${name} inline on*=`);
      const styleBlock = (html.match(/<style>([\s\S]*?)<\/style>/i) || ["", ""])[1];
      assert.equal(/::-webkit-scrollbar/.test(styleBlock), false);
      assert.equal(/transition\s*:/.test(styleBlock), false);
      assert.equal(/\b999px\b/.test(styleBlock), false);
      assert.equal(/\bdashed\b/.test(styleBlock), false);

      const csp = buildHtmlCsp(html);
      const scriptSrc = csp.split(";").map((s) => s.trim()).find((s) => s.startsWith("script-src ")) || "";
      assert.equal(scriptSrc.includes("'sha256-"), true, `${name} sha256 CSP`);
      assert.equal(scriptSrc.includes("'unsafe-inline'"), false, `${name} unsafe-inline disallowed`);
      const m = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
      assert.equal(m.length, 1);
      assert.doesNotThrow(() => new vm.Script(m[0][1], { filename: `${name}.js` }));
    }
  });

  it("3. hardens Baslat-Kurumsal-Uyum-4546.bat and Baslat-Dijital-Iz-4547.bat launchers", () => {
    const kycBat = fs.readFileSync(path.join(ROOT, "Baslat-Kurumsal-Uyum-4546.bat"), "utf8");
    const osintBat = fs.readFileSync(path.join(ROOT, "Baslat-Dijital-Iz-4547.bat"), "utf8");

    for (const [name, content, mode, port, dir] of [
      ["kyc", kycBat, "TEPEGOZ_APP_MODE=kyc", "PORT=4546", "data-kyc"],
      ["osint", osintBat, "TEPEGOZ_APP_MODE=osint", "PORT=4547", "data-osint"],
    ]) {
      assert.ok(content.includes("chcp 65001 >nul"), `${name} launcher must set UTF-8 codepage`);
      assert.ok(content.includes("where node >nul 2>&1"), `${name} launcher must guard missing node`);
      assert.ok(content.includes(mode), `${name} launcher missing ${mode}`);
      assert.ok(content.includes(port), `${name} launcher missing ${port}`);
      assert.ok(content.includes(dir), `${name} launcher missing ${dir}`);
    }
  });
});
