"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { PassThrough } = require("node:stream");
const zlib = require("zlib");

const documentIntake = require("../../src/ai/aidd-document-intake");
const { readJsonBody } = require("../../src/api/router");
const { ArgusEventBus } = require("../../src/core/event-bus");
const { createApp } = require("../../server");

function buildMinimalZip(entryName, payloadBuf, method = 8) {
  const nameBuf = Buffer.from(entryName, "utf8");
  const compressed = method === 8 ? zlib.deflateRawSync(payloadBuf) : payloadBuf;
  const header = Buffer.alloc(30 + nameBuf.length);
  header.writeUInt32LE(0x04034b50, 0);
  header.writeUInt16LE(20, 4);
  header.writeUInt16LE(0, 6);
  header.writeUInt16LE(method, 8);
  header.writeUInt16LE(0, 10);
  header.writeUInt16LE(0, 12);
  header.writeUInt32LE(0, 14);
  header.writeUInt32LE(compressed.length, 18);
  header.writeUInt32LE(payloadBuf.length, 22);
  header.writeUInt16LE(nameBuf.length, 26);
  header.writeUInt16LE(0, 28);
  nameBuf.copy(header, 30);
  return Buffer.concat([header, compressed]);
}

function httpRequest(urlStr, opts = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const bodyBuf = opts.body ? Buffer.from(opts.body, "utf8") : null;
    const req = http.request(
      {
        hostname: u.hostname,
        port: u.port,
        path: u.pathname + u.search,
        method: opts.method || "GET",
        headers: {
          ...(bodyBuf ? { "Content-Type": "application/json", "Content-Length": bodyBuf.length } : {}),
          ...(opts.headers || {}),
        },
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
    if (bodyBuf) req.write(bodyBuf);
    req.end();
  });
}

describe("M38: Defense-in-Depth Hardening (Decompression Bombs, OCR Sandbox, Proto Pollution, Timeouts, SSE)", () => {
  it("1. rejects DOCX ZIP bomb & PDF FlateDecode bomb with DOC_DECOMPRESSION_LIMIT", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m38-bomb-"));
    try {
      const docxBomb = buildMinimalZip("word/document.xml", Buffer.alloc(10 * 1024 * 1024, 0x41), 8);
      assert.ok(docxBomb.length < 100 * 1024);
      const docxRes = await documentIntake.analyzeKycDocument(
        { filename: "bomb.docx", contentBase64: docxBomb.toString("base64") },
        { dataDir: tmpDir }
      );
      assert.equal(docxRes.ok, false);
      assert.equal(docxRes.code, "DOC_DECOMPRESSION_LIMIT");

      const pdfBomb = Buffer.concat([
        Buffer.from("%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n", "latin1"),
        zlib.deflateSync(Buffer.alloc(5 * 1024 * 1024, 0x42)),
        Buffer.from("\nendstream\nendobj\n", "latin1"),
      ]);
      const pdfRes = await documentIntake.analyzeKycDocument(
        { filename: "bomb.pdf", contentBase64: pdfBomb.toString("base64") },
        { dataDir: tmpDir, disableOcr: true }
      );
      assert.equal(pdfRes.ok, false);
      assert.equal(pdfRes.code, "DOC_DECOMPRESSION_LIMIT");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("2. enforces pre-decode base64 cap, sanitizes path-traversal filenames, and neutralizes unsafe XML entities", async () => {
    const oversizedB64 = "A".repeat(documentIntake.MAX_BASE64_LENGTH + 16);
    const sizeRes = await documentIntake.analyzeKycDocument({
      filename: "huge.txt",
      contentBase64: oversizedB64,
    });
    assert.equal(sizeRes.ok, false);
    assert.equal(sizeRes.code, "DOC_TOO_LARGE");

    assert.equal(documentIntake.sanitizeFilename("..\\..\\Windows\\win.ini\r\n"), "win.ini");
    assert.equal(documentIntake.sanitizeFilename("..."), "belge.txt");
    assert.equal(documentIntake.sanitizeFilename("a/b/c<evil>:doc?.pdf"), "c_evil__doc_.pdf");

    const xmlDocx = buildMinimalZip(
      "word/document.xml",
      Buffer.from("<w:p><w:r><w:t>&#0;&#7;&#65;&#x42;&#x110000;</w:t></w:r></w:p>", "utf8"),
      0
    );
    const extracted = documentIntake.extractTextFromBuffer(xmlDocx, "entities.docx");
    assert.equal(extracted.ok, true);
    assert.equal(extracted.text, "AB");
  });

  it("3. winrt-ocr-worker.ps1 rejects file paths outside Windows TEMP directory", (t) => {
    if (process.platform !== "win32") {
      t.skip("WinRT OCR worker test is Windows-only");
      return;
    }
    const workerPath = path.resolve(__dirname, "../../src/ai/winrt-ocr-worker.ps1");
    const repoPkg = path.resolve(__dirname, "../../package.json");
    const res = spawnSync(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", workerPath, "-FilePath", repoPkg, "-MaxPages", "2"],
      { encoding: "utf8", windowsHide: true }
    );
    assert.equal(res.status, 0);
    const lastLine = String(res.stdout || "").trim().split(/\r?\n/).filter(Boolean).pop() || "";
    const parsed = JSON.parse(lastLine);
    assert.equal(parsed.ok, false);
    assert.match(String(parsed.error || ""), /Gecersiz OCR gecici dosya yolu/i);
  });

  it("4. readJsonBody strips __proto__, constructor, and prototype keys cleanly", async () => {
    const req = new PassThrough();
    const pending = readJsonBody(req);
    req.end('{"safe":"ok","__proto__":{"polluted":true},"nested":{"constructor":{"prototype":{"evil":1}},"keep":42},"prototype":{"x":1}}');
    const parsed = await pending;
    assert.equal(parsed.safe, "ok");
    assert.equal(parsed.nested.keep, 42);
    assert.equal(Object.prototype.hasOwnProperty.call(parsed, "__proto__"), false);
    assert.equal(Object.prototype.hasOwnProperty.call(parsed, "prototype"), false);
    assert.equal(Object.prototype.hasOwnProperty.call(parsed.nested, "constructor"), false);
    assert.equal(({}).polluted, undefined);
    assert.equal(({}).evil, undefined);
  });

  it("5. server exposes Slowloris timeouts, OPTIONS security headers, document-analyze 429 concurrency cap & SSE limit", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m38-srv-"));
    let releaseDoc;
    const holdPromise = new Promise((r) => { releaseDoc = r; });

    const app = createApp({
      port: 0,
      host: "127.0.0.1",
      enableInstanceLock: false,
      dataDir: tmpDir,
      appMode: "kyc",
      documentAnalyzer: async (body) => {
        if (body?.hold) await holdPromise;
        return {
          ok: true,
          filename: "test.txt",
          format: "txt",
          sha256: "0".repeat(64),
          analystSummary: { level: "ok" },
        };
      },
    });

    try {
      const started = await app.start(0);
      const base = `http://127.0.0.1:${started.port}`;

      assert.equal(started.server.headersTimeout, 15000);
      assert.equal(started.server.keepAliveTimeout, 10000);
      assert.equal(started.server.requestTimeout, 65000);
      assert.equal(started.server.maxHeadersCount, 64);

      const optRes = await httpRequest(`${base}/api/status`, { method: "OPTIONS" });
      assert.equal(optRes.status, 204);
      assert.equal(optRes.headers["x-content-type-options"], "nosniff");
      assert.equal(optRes.headers["x-frame-options"], "DENY");
      assert.equal(optRes.headers["referrer-policy"], "no-referrer");

      const req1 = httpRequest(`${base}/api/aidd/document-analyze`, {
        method: "POST",
        body: JSON.stringify({ hold: true, textContent: "abc" }),
      });
      const req2 = httpRequest(`${base}/api/aidd/document-analyze`, {
        method: "POST",
        body: JSON.stringify({ hold: true, textContent: "abc" }),
      });
      await new Promise((r) => setTimeout(r, 60));

      const req3 = await httpRequest(`${base}/api/aidd/document-analyze`, {
        method: "POST",
        body: JSON.stringify({ textContent: "abc" }),
      });
      assert.equal(req3.status, 429);
      assert.equal(req3.json?.code, "DOC_BUSY");
      assert.ok(req3.headers["retry-after"]);

      releaseDoc();
      const [r1, r2] = await Promise.all([req1, req2]);
      assert.equal(r1.status, 200);
      assert.equal(r2.status, 200);

      const bus = new ArgusEventBus({ maxSseClients: 1 });
      const makeMockRes = () => {
        const chunks = [];
        let head = null;
        return {
          writableEnded: false,
          destroyed: false,
          writableLength: 0,
          headers: null,
          statusCode: null,
          writeHead(code, headers) {
            this.statusCode = code;
            this.headers = headers;
            head = { code, headers };
          },
          write(d) { chunks.push(d); return true; },
          end(d) { if (d) chunks.push(d); this.writableEnded = true; },
          on() {},
          once() {},
          off() {},
          destroy() { this.destroyed = true; },
          _getHead: () => head,
        };
      };
      const sse1 = makeMockRes();
      const sse2 = makeMockRes();
      assert.equal(bus.addSseClient({ headers: {}, on() {}, off() {} }, sse1), true);
      assert.equal(sse1._getHead().headers["X-Content-Type-Options"], "nosniff");
      assert.equal(bus.addSseClient({ headers: {}, on() {}, off() {} }, sse2), false);
      assert.equal(sse2._getHead().code, 503);
      bus.shutdown();
    } finally {
      await app.stop();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
