"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const os = require("node:os");
const path = require("node:path");
const { PassThrough } = require("node:stream");

const aiddUbo = require("../../src/ai/aidd-ubo");
const aiddEngine = require("../../src/ai/aidd-engine");
const aiddExport = require("../../src/ai/aidd-export");
const dpapiVault = require("../../src/core/dpapi-vault");
const mcp = require("../../src/mcp/tepegoz-mcp");

const REPO_ROOT = path.resolve(__dirname, "../..");

describe("M47: Outbound SSRF Guards, Subprocess Env Isolation & MCP dataDir Sandbox", () => {
  it("1. blocks private/loopback/metadata redirects & enforces streaming byte cap in aidd-ubo.fetchJsonSafe", async () => {
    let called = 0;
    const blockedRes = await aiddUbo.fetchJsonSafe("https://api.gleif.org/api/v1/lei-records/123", {
      fetchFn: async (_url, opts) => {
        called += 1;
        assert.equal(opts.redirect, "manual");
        return {
          status: 302,
          ok: false,
          headers: new Map([["location", "http://169.254.169.254/latest/meta-data"]]),
        };
      },
    });
    assert.equal(called, 1);
    assert.equal(blockedRes.ok, false);
    assert.match(blockedRes.error, /yonlendirme hedefi engellendi/i);

    let loopCalled = 0;
    const loopRes = await aiddUbo.fetchJsonSafe("https://api.gleif.org/api/v1/lei-records/123", {
      fetchFn: async () => {
        loopCalled += 1;
        return {
          status: 307,
          ok: false,
          headers: new Map([["location", "https://127.0.0.1:4546/api/security"]]),
        };
      },
    });
    assert.equal(loopCalled, 1);
    assert.equal(loopRes.ok, false);

    // Safe public HTTPS redirect succeeds and strips Authorization on cross-origin hop
    const seenHeaders = [];
    const safeRes = await aiddUbo.fetchJsonSafe("https://api.gleif.org/start", {
      headers: { Authorization: "Bearer top-secret" },
      fetchFn: async (u, opts) => {
        seenHeaders.push({ u, headers: opts.headers });
        if (u.startsWith("https://api.gleif.org/")) {
          return {
            status: 302,
            ok: false,
            headers: new Map([["location", "https://data.sec.gov/target.json"]]),
          };
        }
        return {
          status: 200,
          ok: true,
          text: async () => '{"ok":true,"hop":2}',
        };
      },
    });
    assert.equal(safeRes.ok, true);
    assert.equal(safeRes.data?.hop, 2);
    assert.equal(seenHeaders[0].headers.Authorization, "Bearer top-secret");
    assert.equal(seenHeaders[1].headers.Authorization, undefined);

    // Streaming body size limit cancels reader immediately when exceeded
    let cancelled = false;
    const bigStream = new ReadableStream({
      pull(controller) {
        controller.enqueue(new Uint8Array(600 * 1024));
      },
      cancel() {
        cancelled = true;
      },
    });
    const bigRes = await aiddUbo.fetchJsonSafe("https://api.gleif.org/huge", {
      fetchFn: async () => ({
        status: 200,
        ok: true,
        body: bigStream,
      }),
    });
    assert.equal(bigRes.ok, false);
    assert.equal(cancelled, true);
    assert.match(bigRes.error, /boyut limiti/i);
  });

  it("2. blocks SSRF redirects in aidd-engine.fetchWithTimeout and disables redirects on OpenSanctions key fetches", async () => {
    await assert.rejects(
      () =>
        aiddEngine.fetchWithTimeout(
          "https://en.wikipedia.org/w/api.php",
          async (_url, opts) => {
            assert.equal(opts.redirect, "manual");
            return {
              status: 302,
              headers: new Map([["location", "http://10.0.0.1/internal"]]),
            };
          },
          2000
        ),
      /SSRF redirect blocked/
    );

    let osRedirectMode = "";
    const hits = await aiddEngine.queryOptionalOpenSanctions("Test Entity", "os-key-123", async (_u, opts) => {
      osRedirectMode = opts.redirect;
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ results: [{ id: "os-1", caption: "Test Entity", score: 0.9 }] }),
      };
    });
    assert.equal(osRedirectMode, "error");
    assert.equal(hits.length, 1);
  });

  it("3. isolates DPAPI PowerShell subprocess env and round-trips via stdin on win32", () => {
    const cleanEnv = dpapiVault.buildMinimalDpapiEnv({
      PATH: "C:\\Windows\\System32",
      SystemRoot: "C:\\Windows",
      GEMINI_API_KEY: "secret-gemini",
      GROQ_API_KEY: "secret-groq",
      ARGUS_DPAPI_B64: "secret-dpapi-env",
    });
    assert.equal(cleanEnv.PATH, "C:\\Windows\\System32");
    assert.equal(cleanEnv.SystemRoot, "C:\\Windows");
    assert.equal(cleanEnv.GEMINI_API_KEY, undefined);
    assert.equal(cleanEnv.GROQ_API_KEY, undefined);
    assert.equal(cleanEnv.ARGUS_DPAPI_B64, undefined);

    assert.throws(() => dpapiVault.runPowerShellDpapi("exec", "AAAA"), /Invalid DPAPI action/);

    if (process.platform === "win32") {
      const sampleB64 = Buffer.from("m47-stdin-dpapi-check", "utf8").toString("base64");
      const sealed = dpapiVault.runPowerShellDpapi("protect", sampleB64);
      assert.ok(sealed.length > 10 && sealed !== sampleB64);
      const unsealed = dpapiVault.runPowerShellDpapi("unprotect", sealed);
      assert.equal(Buffer.from(unsealed, "base64").toString("utf8"), "m47-stdin-dpapi-check");
    }
  });

  it("4. isolates PDF worker env and enforces 16 MB stdout cap", async () => {
    const minEnv = aiddExport.buildMinimalPdfPythonEnv({
      PATH: "/usr/bin",
      TEMP: "/tmp",
      GEMINI_API_KEY: "do-not-leak",
      VIRUSTOTAL_API_KEY: "do-not-leak-vt",
    });
    assert.equal(minEnv.PATH, "/usr/bin");
    assert.equal(minEnv.PYTHONUTF8, "1");
    assert.equal(minEnv.GEMINI_API_KEY, undefined);
    assert.equal(minEnv.VIRUSTOTAL_API_KEY, undefined);

    const sampleDossier = { dossierId: "DOSSIER-M47", companyName: "M47 Test A.S.", riskTier: "LOW", overallScore: 10 };

    // Verify captured spawn env & normal PDF header check
    let capturedSpawnOpts = null;
    const validPdf = await aiddExport.renderExecutivePdfBuffer(sampleDossier, {
      spawnImpl: (_bin, _args, opts) => {
        capturedSpawnOpts = opts;
        const child = new EventEmitter();
        child.stdin = new PassThrough();
        child.stdout = new PassThrough();
        child.stderr = new PassThrough();
        child.kill = () => {};
        child.stdin.on("finish", () => {
          child.stdout.end(Buffer.from("%PDF-1.4\n%M47 mock binary stream payload\n%%EOF\n"));
          child.stderr.end();
          child.emit("close", 0);
        });
        return child;
      },
    });
    assert.equal(validPdf.subarray(0, 5).toString("ascii"), "%PDF-");
    assert.equal(capturedSpawnOpts.shell, false);
    assert.equal(capturedSpawnOpts.env.PYTHONUTF8, "1");
    assert.equal(capturedSpawnOpts.env.GEMINI_API_KEY, undefined);

    // Verify oversized stdout triggers SIGKILL and PDF_INVALID_OUTPUT
    let killed = false;
    await assert.rejects(
      () =>
        aiddExport.renderExecutivePdfBuffer(sampleDossier, {
          spawnImpl: () => {
            const child = new EventEmitter();
            child.stdin = new PassThrough();
            child.stdout = new PassThrough();
            child.stderr = new PassThrough();
            child.kill = () => {
              killed = true;
            };
            child.stdin.on("finish", () => {
              child.stdout.write(Buffer.alloc(aiddExport.MAX_PDF_OUTPUT_BYTES + 1024, 0x41));
            });
            return child;
          },
        }),
      (err) => err && err.code === "PDF_INVALID_OUTPUT" && killed === true
    );
  });

  it("5. sandboxes MCP dataDir within workspace or temp directory", async () => {
    const validTemp = path.join(os.tmpdir(), "tepegoz-m47-mcp-safe");
    const validRepo = path.join(REPO_ROOT, "data-kyc");
    assert.equal(mcp.resolveSafeMcpDataDir(validTemp), path.resolve(validTemp));
    assert.equal(mcp.resolveSafeMcpDataDir(validRepo), path.resolve(validRepo));
    assert.equal(mcp.resolveSafeMcpDataDir(undefined), undefined);

    const unsafePath = process.platform === "win32" ? "C:\\Windows\\System32\\drivers\\etc" : "/etc";
    assert.throws(() => mcp.resolveSafeMcpDataDir(unsafePath), (e) => e && e.rpcCode === -32602);
    assert.throws(() => mcp.resolveSafeMcpDataDir("bad\x00dir"), (e) => e && e.rpcCode === -32602);

    const server = mcp.createMcpServer();
    const rpcRes = await server.handleMessage({
      jsonrpc: "2.0",
      id: 47,
      method: "tools/call",
      params: {
        name: "tepegoz_ledger",
        arguments: {
          action: "list",
          dataDir: unsafePath,
        },
      },
    });
    assert.equal(rpcRes.error?.code, -32602);
    assert.match(rpcRes.error?.message || "", /Invalid dataDir/);
  });
});
