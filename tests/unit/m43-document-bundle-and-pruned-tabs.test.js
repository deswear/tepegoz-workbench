"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const vm = require("node:vm");
const zlib = require("zlib");

const documentIntake = require("../../src/ai/aidd-document-intake");
const { buildHtmlCsp } = require("../../src/api/router");
const { ArgusEventBus } = require("../../src/core/event-bus");
const {
  TEPEGOZ_WORKBENCH_HTML,
  TEPEGOZ_KYC_STANDALONE_HTML,
  TEPEGOZ_OSINT_STANDALONE_HTML,
} = require("../../src/api/tepegoz-workbench");
const { createApp } = require("../../server");

function buildMinZip(entryName, payloadBuf, method = 8) {
  const nameBuf = Buffer.from(entryName, "utf8");
  const comp = method === 8 ? zlib.deflateRawSync(payloadBuf) : payloadBuf;
  const h = Buffer.alloc(30 + nameBuf.length);
  h.writeUInt32LE(0x04034b50, 0);
  h.writeUInt16LE(20, 4);
  h.writeUInt16LE(method, 8);
  h.writeUInt32LE(comp.length, 18);
  h.writeUInt32LE(payloadBuf.length, 22);
  h.writeUInt16LE(nameBuf.length, 26);
  nameBuf.copy(h, 30);
  return Buffer.concat([h, comp]);
}

function httpReq({ port, path: reqPath, method = "GET", body = null }) {
  return new Promise((resolve, reject) => {
    const b = body ? Buffer.from(body, "utf8") : null;
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port,
        path: reqPath,
        method,
        headers: b ? { "Content-Type": "application/json", "Content-Length": b.length } : {},
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try {
            json = text ? JSON.parse(text) : null;
          } catch {}
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      }
    );
    req.on("error", reject);
    if (b) req.write(b);
    req.end();
  });
}

describe("M43: Multi-Document KYC Packet & Pruned Advanced Mode", () => {
  it("1. consolidates mixed TXT + DOCX + mock-OCR PNG documents into one deduplicated verdict & memo", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m43-bundle-"));
    try {
      const docxBuf = buildMinZip(
        "word/document.xml",
        Buffer.from("<w:p><w:r><w:t>Şirket: Kuzey Yıldızı Lojistik A.Ş.</w:t></w:r></w:p><w:p><w:r><w:t>IBAN: TR330006100519786457841326</w:t></w:r></w:p><w:p><w:r><w:t>VKN: 1234567890</w:t></w:r></w:p>", "utf8"),
        0
      );
      const pngHeader = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]);
      const swiftTxt = "{1:F01ISBKTRISXXXX0000000001}{2:I103SABRRUMMXXXXN}{4:\n:20:SYNTH-MT103-010\n:32A:261205USD485000,00\n:50K:Kuzey Yıldızı Lojistik A.Ş.\n:59:NORTHERN MARITIME SUPPLY LLC\n:70:HS 8542.31 IMO 9123453\n-}";

      const bundle = await documentIntake.analyzeKycDocumentBundle(
        [
          { filename: "vergi-ve-sicil.docx", contentBase64: docxBuf.toString("base64") },
          { filename: "swift-havale.txt", textContent: swiftTxt },
          { filename: "imza-sirkuleri.png", contentBase64: pngHeader.toString("base64") },
        ],
        {
          dataDir: tmpDir,
          ocrRunner: async () => ({
            ok: true,
            text: "Şirket: Kuzey Yıldızı Lojistik A.Ş.\nYetkili: Ahmet Demir",
            pages: 1,
            language: "tr",
          }),
        }
      );

      assert.equal(bundle.ok, true);
      assert.equal(bundle.bundle, true);
      assert.equal(bundle.fileCount, 3);
      assert.equal(bundle.succeededCount, 3);
      assert.equal(bundle.failedCount, 0);
      assert.equal(bundle.ocrCount, 1);
      assert.ok(bundle.analystSummary.idSummaryParts.some((s) => s.includes("TR330006100519786457841326")));
      assert.equal(
        bundle.candidates.filter((c) => c.name.toLowerCase().includes("kuzey yıldızı")).length,
        1,
        "Duplicate company entity should be deduplicated across docs"
      );
      assert.ok(bundle.analystSummary.copyableMemoTr.includes("ÇOKLU BELGE PAKETİ NOTU"));
      assert.ok(bundle.analystSummary.copyableMemoTr.includes("vergi-ve-sicil.docx"));
      assert.ok(bundle.analystSummary.copyableMemoTr.includes("swift-havale.txt"));
      assert.ok(bundle.analystSummary.copyableMemoTr.includes("imza-sirkuleri.png"));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("2. enforces MAX_BUNDLE_FILES / MAX_BUNDLE_TOTAL_BYTES and isolates failing/bomb files inside bundle", async () => {
    const tooMany = Array.from({ length: documentIntake.MAX_BUNDLE_FILES + 1 }, (_, i) => ({
      filename: `d${i}.txt`,
      textContent: "hello",
    }));
    const limitRes = await documentIntake.analyzeKycDocumentBundle(tooMany);
    assert.equal(limitRes.ok, false);
    assert.equal(limitRes.code, "DOC_BUNDLE_LIMIT");

    const huge = [
      { filename: "a.txt", contentBase64: "A".repeat(7 * 1024 * 1024) },
      { filename: "b.txt", contentBase64: "A".repeat(7 * 1024 * 1024) },
    ];
    const sizeRes = await documentIntake.analyzeKycDocumentBundle(huge);
    assert.equal(sizeRes.ok, false);
    assert.equal(sizeRes.code, "DOC_BUNDLE_TOO_LARGE");

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m43-iso-"));
    try {
      const bombDocx = buildMinZip("word/document.xml", Buffer.alloc(10 * 1024 * 1024, 0x41), 8);
      const res = await documentIntake.analyzeKycDocumentBundle(
        [
          { filename: "temiz.txt", textContent: "Şirket: Anadolu Denizcilik A.Ş.\nIBAN: TR330006100519786457841326" },
          { filename: "bomb.docx", contentBase64: bombDocx.toString("base64") },
        ],
        { dataDir: tmpDir }
      );
      assert.equal(res.ok, true);
      assert.equal(res.succeededCount, 1);
      assert.equal(res.failedCount, 1);
      assert.equal(res.failedFiles[0].code, "DOC_DECOMPRESSION_LIMIT");
      assert.notEqual(res.analystSummary.level, "ok");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("3. serves POST /api/aidd/document-analyze packet on KYC, audits aidd_document_bundle, and 404s on OSINT", async () => {
    const tmpKyc = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m43-kyc-"));
    const tmpOsint = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m43-osint-"));
    const kycApp = createApp({ appMode: "kyc", baseDir: tmpKyc, dataDir: tmpKyc, port: 0, host: "127.0.0.1", eventBus: new ArgusEventBus({ keepAliveMs: 60000 }) });
    const osintApp = createApp({ appMode: "osint", baseDir: tmpOsint, dataDir: tmpOsint, port: 0, host: "127.0.0.1", eventBus: new ArgusEventBus({ keepAliveMs: 60000 }) });

    try {
      await Promise.all([kycApp.start(), osintApp.start()]);
      const kp = kycApp.getPort();
      const op = osintApp.getPort();

      const okRes = await httpReq({
        port: kp,
        path: "/api/aidd/document-analyze",
        method: "POST",
        body: JSON.stringify({
          files: [
            { filename: "beyan.txt", textContent: "Şirket: Yıldız Lojistik A.Ş.\nVKN: 1234567890" },
            { filename: "iban.txt", textContent: "IBAN: TR330006100519786457841326" },
          ],
        }),
      });
      assert.equal(okRes.status, 200);
      assert.equal(okRes.json.bundle, true);
      assert.equal(okRes.json.fileCount, 2);

      const auditRes = await httpReq({ port: kp, path: "/api/audit?limit=10" });
      assert.equal(auditRes.status, 200);
      assert.ok(auditRes.json.entries.some((e) => e.tool === "aidd_document_bundle"));

      const osintRes = await httpReq({
        port: op,
        path: "/api/aidd/document-analyze",
        method: "POST",
        body: JSON.stringify({ files: [{ filename: "a.txt", textContent: "hello" }] }),
      });
      assert.equal(osintRes.status, 404);
    } finally {
      await Promise.all([kycApp.stop().catch(() => {}), osintApp.stop().catch(() => {})]);
      fs.rmSync(tmpKyc, { recursive: true, force: true });
      fs.rmSync(tmpOsint, { recursive: true, force: true });
    }
  });

  it("4. exposes multi-file input, bundle renderer, pruned advanced tabs, zero cosmetics & strict CSP", () => {
    for (const hook of [
      'id="docUploadInput" class="hidden" multiple',
      "function renderDocumentBundleVerdict(",
      "function analyzeUploadedDocumentFiles(",
      'html[data-tepegoz-surface="kyc"] #supTabs',
      'class="tab-btn osint-only pruned-tab" data-tab="timeline"',
      'class="tab-btn osint-only pruned-tab" data-tab="graph"',
      'class="tab-btn osint-only pruned-tab" data-tab="neural"',
      'class="subnav-btn pruned-tab" data-aidd-sub="crypto"',
      'class="subnav-btn pruned-tab" data-aidd-sub="ledger"',
      'class="subnav-btn pruned-tab" data-aidd-sub="all"',
    ]) {
      assert.ok(TEPEGOZ_WORKBENCH_HTML.includes(hook), `Missing M43 hook: ${hook}`);
    }

    const styleBlock = (TEPEGOZ_WORKBENCH_HTML.match(/<style>([\s\S]*?)<\/style>/i) || ["", ""])[1];
    assert.equal(/::-webkit-scrollbar/.test(styleBlock), false);
    assert.equal(/transition\s*:/.test(styleBlock), false);
    assert.equal(/\b999px\b/.test(styleBlock), false);
    assert.equal(/\bdashed\b/.test(styleBlock), false);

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
