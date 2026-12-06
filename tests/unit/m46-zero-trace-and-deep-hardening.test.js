"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { PassThrough } = require("node:stream");
const vm = require("node:vm");

const { buildHtmlCsp, createRouter } = require("../../src/api/router");
const {
  TEPEGOZ_WORKBENCH_HTML,
  TEPEGOZ_KYC_HTML,
  TEPEGOZ_OSINT_HTML,
  TEPEGOZ_KYC_STANDALONE_HTML,
  TEPEGOZ_OSINT_STANDALONE_HTML,
} = require("../../src/api/tepegoz-workbench");
const storage = require("../../src/core/storage");
const { ArgusEventBus } = require("../../src/core/event-bus");
const {
  createMcpServer,
  MAX_MCP_FRAME_BYTES,
  MAX_MCP_BUFFER_BYTES,
  safeParseMcpJson,
} = require("../../src/mcp/tepegoz-mcp");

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

describe("M46: Zero-Trace Privacy & Deep Hardening", () => {
  it("1. removes Son Aramalar UI & recent-query localStorage writes while purging legacy keys", () => {
    const surfaces = [
      ["all", TEPEGOZ_WORKBENCH_HTML],
      ["kyc", TEPEGOZ_KYC_HTML],
      ["osint", TEPEGOZ_OSINT_HTML],
      ["kyc-standalone", TEPEGOZ_KYC_STANDALONE_HTML],
      ["osint-standalone", TEPEGOZ_OSINT_STANDALONE_HTML],
    ];
    for (const [name, html] of surfaces) {
      assert.equal(html.includes("Son Aramalar"), false, `${name} still contains Son Aramalar`);
      assert.equal(html.includes("universalRecentRow"), false, `${name} still contains universalRecentRow`);
      assert.equal(html.includes("recordRecentQuery"), false, `${name} still contains recordRecentQuery`);
      assert.equal(html.includes("RECENT_STORAGE_KEY"), false, `${name} still contains RECENT_STORAGE_KEY`);
      assert.equal(html.includes("purgeLegacyRecentQueries"), true, `${name} must purge legacy recent keys`);
      assert.equal(html.includes("tepegoz_recent_kyc"), true, `${name} must purge tepegoz_recent_kyc`);
      assert.equal(html.includes("tepegoz_recent_osint"), true, `${name} must purge tepegoz_recent_osint`);

      const csp = buildHtmlCsp(html);
      assert.equal(csp.includes("'sha256-"), true, `${name} missing sha256 CSP`);
      const m = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
      assert.equal(m.length, 1);
      assert.doesNotThrow(() => new vm.Script(m[0][1], { filename: `m46-${name}.js` }));
    }
  });

  it("2. enforces concurrency lock and rate limit (429 + Retry-After) on /api/aidd/sanctions/sync", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m46-sync-"));
    let releaseFirst;
    const firstGate = new Promise((resolve) => {
      releaseFirst = resolve;
    });
    let calls = 0;

    const handler = createRouter({
      appMode: "kyc",
      dataDir: tmpDir,
      eventBus: new ArgusEventBus(),
      sanctionsSyncFn: async () => {
        calls += 1;
        if (calls === 1) await firstGate;
        return { ok: true, totalRecords: 100 };
      },
    });
    const srv = http.createServer(handler);

    try {
      await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
      const port = srv.address().port;

      // 1) In-flight concurrency lock check
      const p1 = httpReq({ port, path: "/api/aidd/sanctions/sync", method: "POST", body: "{}" });
      await new Promise((r) => setTimeout(r, 40));
      const concurrentResp = await httpReq({ port, path: "/api/aidd/sanctions/sync", method: "POST", body: "{}" });
      assert.equal(concurrentResp.status, 429);
      assert.equal(concurrentResp.json?.ok, false);

      releaseFirst();
      const r1 = await p1;
      assert.equal(r1.status, 200);

      // 2) Sequential window rate limit check (max 4 / 60s; 1 already succeeded -> 3 more pass, 5th gets 429)
      for (let i = 0; i < 3; i += 1) {
        const okRes = await httpReq({ port, path: "/api/aidd/sanctions/sync", method: "POST", body: "{}" });
        assert.equal(okRes.status, 200);
      }
      const blocked = await httpReq({ port, path: "/api/aidd/sanctions/sync", method: "POST", body: "{}" });
      assert.equal(blocked.status, 429);
      assert.ok(Number(blocked.headers["retry-after"]) >= 1);
    } finally {
      if (releaseFirst) releaseFirst();
      await new Promise((resolve) => srv.close(resolve));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("3. rejects atomic writes through symlinks / Windows junctions with ELOOP", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-m46-sym-"));
    try {
      const targetDir = path.join(tmpDir, "real-dir");
      const targetFile = path.join(tmpDir, "real.json");
      fs.mkdirSync(targetDir, { recursive: true });
      fs.writeFileSync(targetFile, '{"untouched":true}', "utf8");

      const linkPath = path.join(tmpDir, "link-target.json");
      let created = false;
      try {
        fs.symlinkSync(targetFile, linkPath, "file");
        created = true;
      } catch (err) {
        if (err && (err.code === "EPERM" || err.code === "ENOTSUP")) {
          // Windows non-admin fallback: directory junction still sets isSymbolicLink() in lstatSync
          fs.symlinkSync(targetDir, linkPath, "junction");
          created = true;
        } else {
          throw err;
        }
      }
      assert.equal(created, true);

      assert.throws(
        () => storage.writeJsonAtomic(linkPath, { tampered: true }),
        (err) => err && err.code === "ELOOP"
      );
      assert.equal(fs.readFileSync(targetFile, "utf8"), '{"untouched":true}');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("4. hardens MCP stdio framing & JSON parsing against prototype pollution, deep nesting & oversized frames", async () => {
    const protoAttempt = '{"jsonrpc":"2.0","id":1,"method":"ping","__proto__":{"m46Polluted":true},"constructor":{"prototype":{"m46Polluted2":true}}}';
    const cleaned = safeParseMcpJson(protoAttempt);
    assert.equal(Object.prototype.m46Polluted, undefined);
    assert.equal(Object.prototype.m46Polluted2, undefined);
    assert.equal(Object.prototype.hasOwnProperty.call(cleaned, "__proto__"), false);
    assert.equal(Object.prototype.hasOwnProperty.call(cleaned, "constructor"), false);

    let deep = "1";
    for (let i = 0; i < 30; i += 1) deep = `{"a":${deep}}`;
    assert.throws(
      () => safeParseMcpJson(deep),
      (err) => err && err.code === "MCP_DEPTH_EXCEEDED"
    );

    const server = createMcpServer();
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const chunks = [];
    stdout.on("data", (c) => chunks.push(c.toString("utf8")));
    server.attachStdio(stdin, stdout);

    // 1) Oversized Content-Length header
    stdin.write(`Content-Length: ${MAX_MCP_FRAME_BYTES + 1024}\r\n\r\n{}`);
    await new Promise((r) => setTimeout(r, 25));

    // 2) Oversized buffered chunk (> MAX_MCP_BUFFER_BYTES)
    const hugeChunk = Buffer.alloc(MAX_MCP_BUFFER_BYTES + 128, 0x20);
    stdin.write(hugeChunk);
    await new Promise((r) => setTimeout(r, 25));

    // 3) Recover cleanly with a valid JSONL ping frame
    stdin.write('{"jsonrpc":"2.0","id":99,"method":"ping"}\n');
    await new Promise((r) => setTimeout(r, 40));
    stdin.end();

    const outText = chunks.join("");
    assert.ok(outText.includes("Content-Length exceeds limit"));
    assert.ok(outText.includes("input buffer limit exceeded"));
    assert.ok(outText.includes('"id":99'));
  });
});
