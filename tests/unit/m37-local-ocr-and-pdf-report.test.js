"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const vm = require("node:vm");

const documentIntake = require("../../src/ai/aidd-document-intake");
const { buildHtmlCsp } = require("../../src/api/router");
const {
  TEPEGOZ_WORKBENCH_HTML,
  TEPEGOZ_KYC_STANDALONE_HTML,
  TEPEGOZ_OSINT_STANDALONE_HTML,
} = require("../../src/api/tepegoz-workbench");

const PNG_HEADER = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]);

describe("M37: Local Windows WinRT OCR for Scanned PDFs/Images & 1-Click PDF Report", () => {
  it("1. detects image/scanned-PDF, runs injected ocrRunner, and extracts IBAN + entities cleanly", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m37-mock-"));
    try {
      assert.equal(documentIntake.detectImageFormat(PNG_HEADER, "imza.bin"), ".png");
      assert.equal(documentIntake.detectImageFormat(Buffer.from("plain text"), "note.txt"), null);

      const okRes = await documentIntake.analyzeKycDocument(
        { filename: "taranmis-vergi-levhasi.png", contentBase64: PNG_HEADER.toString("base64") },
        {
          dataDir: tmpDir,
          ocrRunner: async () => ({
            ok: true,
            text: "Şirket: Yıldız Denizcilik A.Ş.\nIBAN: TR330006100519786457841326\nVKN: 1234567890",
            pages: 1,
            language: "tr",
          }),
        }
      );
      assert.equal(okRes.ok, true);
      assert.equal(okRes.format, "image");
      assert.equal(okRes.ocrUsed, true);
      assert.equal(okRes.ocrLanguage, "tr");
      assert.equal(okRes.ocrLikelyNeeded, false);
      assert.ok(okRes.compliance.identifiers.ibans.length >= 1);
      assert.equal(okRes.compliance.identifiers.ibans[0].valid, true);
      assert.ok(okRes.candidates.some((c) => c.name.includes("Yıldız Denizcilik")));
      assert.equal(okRes.analystSummary.copyableMemoTr.includes("Yerel OCR:tr"), true);

      const failRes = await documentIntake.analyzeKycDocument(
        { filename: "okunamayan.jpg", contentBase64: PNG_HEADER.toString("base64") },
        {
          dataDir: tmpDir,
          ocrRunner: async () => ({ ok: false, error: "Bulanik goruntu" }),
        }
      );
      assert.equal(failRes.ok, true);
      assert.equal(failRes.ocrUsed, false);
      assert.equal(failRes.ocrLikelyNeeded, true);
      assert.equal(failRes.analystSummary.level, "warn");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("2. runs real local Windows WinRT OCR on a generated Turkish KYC image on win32", async (t) => {
    if (process.platform !== "win32") {
      t.skip("WinRT OCR is Windows-only");
      return;
    }
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m37-winrt-"));
    const pngPath = path.join(tmpDir, "kyc-sample.png");
    const psScriptPath = path.join(tmpDir, "render.ps1");
    try {
      const psScript = [
        "Add-Type -AssemblyName System.Drawing",
        "$bmp = New-Object System.Drawing.Bitmap(900, 260)",
        "$g = [System.Drawing.Graphics]::FromImage($bmp)",
        "$g.Clear([System.Drawing.Color]::White)",
        "$font = New-Object System.Drawing.Font('Arial', 22, [System.Drawing.FontStyle]::Bold)",
        "$brush = [System.Drawing.Brushes]::Black",
        "$g.DrawString('Sirket: Anadolu Lojistik A.S.', $font, $brush, 30, 40)",
        "$g.DrawString('IBAN: TR330006100519786457841326', $font, $brush, 30, 110)",
        `$bmp.Save('${pngPath.replace(/'/g, "''")}', [System.Drawing.Imaging.ImageFormat]::Png)`,
        "$g.Dispose(); $bmp.Dispose()",
      ].join("\n");
      fs.writeFileSync(psScriptPath, psScript, "utf8");
      const gen = spawnSync(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", psScriptPath],
        { encoding: "utf8", windowsHide: true }
      );
      assert.equal(gen.status, 0, `Image render failed: ${gen.stderr}`);
      const pngBytes = fs.readFileSync(pngPath);

      const res = await documentIntake.analyzeKycDocument(
        { filename: "kyc-sample.png", contentBase64: pngBytes.toString("base64") },
        { dataDir: tmpDir }
      );
      assert.equal(res.ok, true);
      assert.equal(res.ocrUsed, true, `Expected real WinRT OCR to extract text, got warning: ${res.warning}`);
      assert.ok(String(res.ocrLanguage || "").toLowerCase().startsWith("tr"));
      assert.ok(res.extractedTextLength > 15);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("3. exposes universalPdfBtn, image OCR accept extensions, strict CSP, zero unsafe sinks & valid vm.Script", () => {
    for (const hook of ['id="universalPdfBtn"', ".png,.jpg,.jpeg", "d.ocrUsed", "triggerBlobDownload"]) {
      assert.ok(TEPEGOZ_WORKBENCH_HTML.includes(hook), `Missing M37 hook: ${hook}`);
    }
    for (const [name, html] of [
      ["all", TEPEGOZ_WORKBENCH_HTML],
      ["kyc-standalone", TEPEGOZ_KYC_STANDALONE_HTML],
      ["osint-standalone", TEPEGOZ_OSINT_STANDALONE_HTML],
    ]) {
      assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(html), false, `${name} unsafe DOM sink`);
      const noScript = html.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, "");
      assert.equal(/\bon[a-z]+\s*=/i.test(noScript), false, `${name} inline on*=`);
      const csp = buildHtmlCsp(html);
      const scriptSrc = csp.split(";").map((s) => s.trim()).find((s) => s.startsWith("script-src ")) || "";
      assert.equal(scriptSrc.includes("'sha256-"), true, `${name} sha256 CSP`);
      assert.equal(scriptSrc.includes("'unsafe-inline'"), false, `${name} unsafe-inline disallowed`);
      const m = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
      assert.equal(m.length, 1);
      assert.doesNotThrow(() => new vm.Script(m[0][1], { filename: `${name}.js` }));
    }
  });
});
