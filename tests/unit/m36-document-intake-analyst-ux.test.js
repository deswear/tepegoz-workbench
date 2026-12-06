"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const vm = require("node:vm");
const zlib = require("zlib");

const { createApp } = require("../../server");
const { ArgusEventBus } = require("../../src/core/event-bus");
const { buildHtmlCsp } = require("../../src/api/router");
const documentIntake = require("../../src/ai/aidd-document-intake");
const {
  TEPEGOZ_WORKBENCH_HTML,
  TEPEGOZ_KYC_STANDALONE_HTML,
  TEPEGOZ_OSINT_STANDALONE_HTML,
} = require("../../src/api/tepegoz-workbench");

function buildMinimalZipDocx(xmlStr, compressed = true) {
  const nameBuf = Buffer.from("word/document.xml", "utf8");
  const raw = Buffer.from(xmlStr, "utf8");
  const payload = compressed ? zlib.deflateRawSync(raw) : raw;
  const method = compressed ? 8 : 0;

  const localHeader = Buffer.alloc(30 + nameBuf.length);
  localHeader.writeUInt32LE(0x04034b50, 0);
  localHeader.writeUInt16LE(20, 4);
  localHeader.writeUInt16LE(0, 6);
  localHeader.writeUInt16LE(method, 8);
  localHeader.writeUInt32LE(0, 14);
  localHeader.writeUInt32LE(payload.length, 18);
  localHeader.writeUInt32LE(raw.length, 22);
  localHeader.writeUInt16LE(nameBuf.length, 26);
  localHeader.writeUInt16LE(0, 28);
  nameBuf.copy(localHeader, 30);

  return Buffer.concat([localHeader, payload]);
}

function buildMinimalPdf(contentStreamText, compressed = true) {
  const rawStream = Buffer.from(contentStreamText, "latin1");
  const data = compressed ? zlib.deflateSync(rawStream) : rawStream;
  return Buffer.concat([
    Buffer.from("%PDF-1.4\n1 0 obj\n<< /Length " + data.length + " >>\nstream\n", "latin1"),
    data,
    Buffer.from("\nendstream\nendobj\n%%EOF", "latin1"),
  ]);
}

function httpReq(port, method, reqPath, body = null) {
  return new Promise((resolve, reject) => {
    const payload = body === null ? null : typeof body === "string" ? body : JSON.stringify(body);
    const headers = payload
      ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) }
      : {};
    const req = http.request(
      { hostname: "127.0.0.1", port, path: reqPath, method, agent: false, headers },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            json = null;
          }
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      }
    );
    req.on("error", reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

describe("M36: Zero-Dep KYC Document Upload & Simplified Analyst UX", () => {
  it("1. extracts & analyzes TXT, FlateDecode PDF, DOCX (compressed & stored), and detects scanned PDF", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m36-doc-"));
    try {
      // 1a. TXT corporate KYC note with valid IBAN + VKN + candidate entity
      const txtRes = await documentIntake.analyzeKycDocument(
        {
          filename: "musteri-formu.txt",
          textContent: [
            "Şirket: Anadolu Denizcilik A.Ş.",
            "IBAN: TR330006100519786457841326",
            "VKN: 1234567890",
            "Ortak: Ahmet Yılmaz",
          ].join("\n"),
        },
        { dataDir: tmpDir }
      );
      assert.equal(txtRes.ok, true);
      assert.equal(txtRes.ocrLikelyNeeded, false);
      assert.ok(txtRes.compliance.identifiers.ibans.length >= 1);
      assert.equal(txtRes.compliance.identifiers.ibans[0].valid, true);
      assert.ok(txtRes.candidates.some((c) => c.name.includes("Anadolu Denizcilik")));
      assert.ok(txtRes.analystSummary.copyableMemoTr.includes("TEPEGÖZ KURUMSAL UYUM"));

      // 1b. FlateDecode compressed PDF
      const pdfBuf = buildMinimalPdf("BT /F1 12 Tf 72 720 Td (Sirket: Bosphorus Holding A.S. IBAN: TR330006100519786457841326) Tj ET", true);
      const pdfRes = await documentIntake.analyzeKycDocument(
        { filename: "beyan.pdf", contentBase64: pdfBuf.toString("base64") },
        { dataDir: tmpDir }
      );
      assert.equal(pdfRes.ok, true);
      assert.equal(pdfRes.format, "pdf");
      assert.equal(pdfRes.ocrLikelyNeeded, false);
      assert.ok(pdfRes.compliance.identifiers.ibans.length >= 1);

      // 1c. Scanned image PDF fallback flag
      const scannedPdf = Buffer.from("%PDF-1.4\n1 0 obj << /Subtype /Image >> endobj\n%%EOF", "latin1");
      const scanRes = await documentIntake.analyzeKycDocument(
        { filename: "tarama.pdf", contentBase64: scannedPdf.toString("base64") },
        { dataDir: tmpDir }
      );
      assert.equal(scanRes.ok, true);
      assert.equal(scanRes.ocrLikelyNeeded, true);
      assert.equal(scanRes.analystSummary.level, "warn");

      // 1d. DOCX compressed & uncompressed
      const docxXml = '<?xml version="1.0"?><w:document><w:body><w:p><w:r><w:t>Company: Yıldız Lojistik A.Ş. IBAN: TR330006100519786457841326</w:t></w:r></w:p></w:body></w:document>';
      for (const flag of [true, false]) {
        const docxBuf = buildMinimalZipDocx(docxXml, flag);
        const docxRes = await documentIntake.analyzeKycDocument(
          { filename: "ortaklik.docx", contentBase64: docxBuf.toString("base64") },
          { dataDir: tmpDir }
        );
        assert.equal(docxRes.ok, true);
        assert.equal(docxRes.format, "docx");
        assert.ok(docxRes.compliance.identifiers.ibans.length >= 1);
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("2. mounts POST /api/aidd/document-analyze on KYC mode, enforces 400/403, and 404s on OSINT mode", async () => {
    const tmpKyc = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m36-kyc-"));
    const tmpOsint = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m36-osint-"));
    const kycApp = createApp({ appMode: "kyc", baseDir: tmpKyc, dataDir: tmpKyc, port: 0, host: "127.0.0.1", eventBus: new ArgusEventBus({ keepAliveMs: 60000 }) });
    const osintApp = createApp({ appMode: "osint", baseDir: tmpOsint, dataDir: tmpOsint, port: 0, host: "127.0.0.1", eventBus: new ArgusEventBus({ keepAliveMs: 60000 }) });

    const prevDemo = process.env.ARGUS_DEMO_MODE;
    delete process.env.ARGUS_DEMO_MODE;
    try {
      await Promise.all([kycApp.start(), osintApp.start()]);
      const kp = kycApp.getPort();
      const op = osintApp.getPort();

      const okRes = await httpReq(kp, "POST", "/api/aidd/document-analyze", {
        filename: "test.txt",
        textContent: "Şirket: Deniz Lojistik A.Ş.\nIBAN: TR330006100519786457841326\n",
      });
      assert.equal(okRes.status, 200);
      assert.equal(okRes.json.ok, true);
      assert.ok(okRes.json.analystSummary.copyableMemoTr);

      const emptyRes = await httpReq(kp, "POST", "/api/aidd/document-analyze", { filename: "empty.txt", textContent: "" });
      assert.equal(emptyRes.status, 400);

      // Isolated OSINT server rejects KYC document intake with 404
      const osintRes = await httpReq(op, "POST", "/api/aidd/document-analyze", { filename: "a.txt", textContent: "hello" });
      assert.equal(osintRes.status, 404);

      // Demo mode refuses with 403
      process.env.ARGUS_DEMO_MODE = "1";
      const demoRes = await httpReq(kp, "POST", "/api/aidd/document-analyze", { filename: "a.txt", textContent: "hello" });
      assert.equal(demoRes.status, 403);
    } finally {
      if (prevDemo === undefined) delete process.env.ARGUS_DEMO_MODE;
      else process.env.ARGUS_DEMO_MODE = prevDemo;
      await Promise.all([kycApp.stop().catch(() => {}), osintApp.stop().catch(() => {})]);
      fs.rmSync(tmpKyc, { recursive: true, force: true });
      fs.rmSync(tmpOsint, { recursive: true, force: true });
    }
  });

  it("3. exposes document upload, copy memo, quick EXIF hooks, zero unsafe DOM/fluff, strict CSP & valid vm.Script", () => {
    const requiredHooks = [
      'id="docUploadZone"',
      'id="docUploadInput"',
      'id="docUploadBtn"',
      'id="docUploadSampleBtn"',
      'id="osintExifQuickZone"',
      'id="osintExifQuickBtn"',
      'id="universalCopyMemoBtn"',
      "/api/aidd/document-analyze",
    ];
    for (const h of requiredHooks) {
      assert.ok(TEPEGOZ_WORKBENCH_HTML.includes(h), `Missing workbench hook: ${h}`);
    }
    for (const [name, html] of [
      ["all", TEPEGOZ_WORKBENCH_HTML],
      ["kyc-standalone", TEPEGOZ_KYC_STANDALONE_HTML],
      ["osint-standalone", TEPEGOZ_OSINT_STANDALONE_HTML],
    ]) {
      assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(html), false, `${name} unsafe sink`);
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
