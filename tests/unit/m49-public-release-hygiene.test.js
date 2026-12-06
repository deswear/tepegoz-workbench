"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.resolve(__dirname, "../..");

function collectRepoFiles() {
  const out = [];
  const topFiles = ["package.json", "server.js", "README.md", "SECURITY.md", "LICENSE", ".gitignore"];
  for (const rel of topFiles) {
    const full = path.join(ROOT, rel);
    if (fs.existsSync(full)) out.push({ rel, full });
  }
  const walk = (subRel) => {
    const base = path.join(ROOT, subRel);
    if (!fs.existsSync(base)) return;
    for (const ent of fs.readdirSync(base, { withFileTypes: true })) {
      const rel = `${subRel}/${ent.name}`;
      const full = path.join(base, ent.name);
      if (ent.isDirectory()) {
        walk(rel);
      } else if (ent.isFile() && /\.(js|mjs|py|md|yml|yaml|html|css|bat)$/i.test(ent.name)) {
        out.push({ rel, full });
      }
    }
  };
  walk("src");
  walk("tests");
  walk("scripts");
  walk(".github");
  return out;
}

describe("M49: Public-Release Hygiene (PII, Secrets, License & Docs)", () => {
  it("1. ships MIT LICENSE, SECURITY.md, refreshed README.md, and hardened .gitignore", () => {
    const license = fs.readFileSync(path.join(ROOT, "LICENSE"), "utf8");
    const security = fs.readFileSync(path.join(ROOT, "SECURITY.md"), "utf8");
    const readme = fs.readFileSync(path.join(ROOT, "README.md"), "utf8");
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
    const gitignore = fs.readFileSync(path.join(ROOT, ".gitignore"), "utf8");

    assert.equal(pkg.license, "MIT");
    assert.ok(license.includes("MIT License"));
    assert.ok(security.includes("127.0.0.1") && security.includes("unsafe-inline"));
    assert.ok(readme.includes("TEPEGÖZ") && readme.includes("SECURITY.md") && readme.includes("LICENSE"));

    for (const requiredIgnore of ["data/", "data-kyc/", "data-osint/", "*vault*.json", "security.json", ".env"]) {
      assert.ok(gitignore.includes(requiredIgnore), `.gitignore missing ${requiredIgnore}`);
    }
    for (const legacyJunk of ["live-trader-state", "trader-portfolio", "setup-binance-live", "jarvis-watchdog"]) {
      assert.equal(gitignore.includes(legacyJunk), false, `.gitignore still has legacy entry ${legacyJunk}`);
    }
  });

  it("2. contains zero personal handles, workstation home paths, or live credentials across source/tests/docs", () => {
    const files = collectRepoFiles();
    assert.ok(files.length >= 40);
    const blockedIdentityRe = new RegExp(Buffer.from("YmVya2VoYW58YnVkYWs=", "base64").toString("utf8"), "i");
    const blockedHomePathRe = new RegExp("C:\\\\Users\\\\", "i");

    for (const { rel, full } of files) {
      const text = fs.readFileSync(full, "utf8");
      if (rel !== "tests/unit/m49-public-release-hygiene.test.js") {
        assert.equal(blockedHomePathRe.test(text), false, `${rel} contains hardcoded Windows user path`);
      }
      assert.equal(blockedIdentityRe.test(text), false, `${rel} contains personal name/handle`);
      assert.equal(/ghp_[0-9A-Za-z]{20,}|sk-[0-9A-Za-z]{24,}|gsk_[0-9A-Za-z]{24,}|AIza[0-9A-Za-z_-]{30,}/.test(text), false, `${rel} contains live API key pattern`);
    }
  });
});
