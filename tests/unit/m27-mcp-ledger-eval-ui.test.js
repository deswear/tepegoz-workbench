"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { PassThrough } = require("node:stream");
const vm = require("node:vm");

const { createApp } = require("../../server");
const { ArgusEventBus } = require("../../src/core/event-bus");
const aiddLedger = require("../../src/ai/aidd-ledger");
const { runEvalSuite, QUALITY_GATES } = require("../../eval/run-eval");
const { createMcpServer, TOOLS_SPEC, PROTOCOL_VERSION } = require("../../src/mcp/tepegoz-mcp");
const { buildHtmlCsp, isDemoAllowed } = require("../../src/api/router");
const { TEPEGOZ_WORKBENCH_HTML } = require("../../src/api/tepegoz-workbench");

const REPO_ROOT = path.resolve(__dirname, "..", "..");

function httpReq(port, method, reqPath, body = null, extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === null ? null : JSON.stringify(body);
    const headers = {
      ...(payload
        ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) }
        : {}),
      ...extraHeaders,
    };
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

async function withTempApp(demoMode, fn) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m27-"));
  const indexFile = path.join(tmpDir, "index.html");
  fs.writeFileSync(indexFile, "<html><body>TEPEGOZ</body></html>", "utf8");
  const prevDemo = process.env.ARGUS_DEMO_MODE;
  if (demoMode) process.env.ARGUS_DEMO_MODE = "1";
  else delete process.env.ARGUS_DEMO_MODE;

  const app = createApp({
    baseDir: tmpDir,
    dataDir: tmpDir,
    indexFile,
    port: 0,
    host: "127.0.0.1",
    eventBus: new ArgusEventBus({ keepAliveMs: 60000 }),
    enableAutoStart: false,
    enableBackgroundTimers: false,
    disableSideEffects: true,
  });

  try {
    await app.start();
    const { port } = app.server.address();
    await fn(port, tmpDir);
  } finally {
    await app.stop().catch(() => {});
    if (prevDemo === undefined) delete process.env.ARGUS_DEMO_MODE;
    else process.env.ARGUS_DEMO_MODE = prevDemo;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

describe("M27: Lean Codebase Cleanup, Ledger, Eval Suite, MCP Server & Workbench v3", () => {
  it("1. removes Goliath & legacy batch bloat and returns 404 on /goliath-11d and /goliath-lab", async () => {
    assert.equal(fs.existsSync(path.join(REPO_ROOT, "src", "goliath")), false);
    assert.equal(fs.existsSync(path.join(REPO_ROOT, "Baslat-Hepsini.bat")), false);
    assert.equal(fs.existsSync(path.join(REPO_ROOT, "Baslat-Jarvis.bat")), false);
    assert.equal(fs.existsSync(path.join(REPO_ROOT, "Baslat-Tepegoz-4546.bat")), true);

    const serverSrc = fs.readFileSync(path.join(REPO_ROOT, "server.js"), "utf8");
    assert.equal(serverSrc.includes("Baslat-Jarvis.bat"), false);
    assert.equal(serverSrc.includes("Baslat-Hepsini.bat"), false);
    assert.equal(serverSrc.includes("goliath_11d_status"), false);

    await withTempApp(false, async (port) => {
      const r1 = await httpReq(port, "GET", "/goliath-11d");
      assert.equal(r1.status, 404);
      const r2 = await httpReq(port, "GET", "/goliath-lab");
      assert.equal(r2.status, 404);
      const r3 = await httpReq(port, "POST", "/api/run", { action: "goliath_11d_status" });
      assert.equal(r3.status, 404);
    });
  });

  it("2a. aidd-ledger enforces goal-proving completeness, hit rationale >= 8 chars, and detects hash-chain tampering", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m27-ledger-"));
    try {
      const created = aiddLedger.createInvestigation(
        {
          id: "INV-M27-001",
          subject: "Anadolu Maritime Holdings AS",
          subjectType: "entity",
          jurisdiction: "TR",
          profile: "standard_cdd",
          actor: "analyst-1",
        },
        { dataDir: tmpDir }
      );
      assert.equal(created.created, true);
      assert.equal(created.goalProof.readyForSignOff, false);
      assert.equal(created.chainVerification.valid, true);

      const withFact = aiddLedger.recordFact(
        "INV-M27-001",
        {
          factType: "entity",
          label: "MERSIS Registration",
          value: "0123456789000015",
          source: "TR_REGISTRY",
          confidence: 0.98,
          actor: "analyst-1",
        },
        { dataDir: tmpDir }
      );
      assert.equal(withFact.facts.length, 1);
      assert.equal(withFact.chainVerification.valid, true);

      // Record all 5 required checks, leaving 1 hit with short rationale (< 8 chars)
      aiddLedger.recordCoverage(
        "INV-M27-001",
        { checkKey: "sanctions_ofac_un_eu", status: "checked_no_hit", rationale: "No exact or fuzzy match", actor: "analyst-1" },
        { dataDir: tmpDir }
      );
      aiddLedger.recordCoverage(
        "INV-M27-001",
        { checkKey: "pep_check", status: "hit", rationale: "short", actor: "analyst-1" },
        { dataDir: tmpDir }
      );
      aiddLedger.recordCoverage(
        "INV-M27-001",
        { checkKey: "adverse_media", status: "checked_no_hit", rationale: "No RDC/GRID risk signals", actor: "analyst-1" },
        { dataDir: tmpDir }
      );
      aiddLedger.recordCoverage(
        "INV-M27-001",
        { checkKey: "ubo_ownership_50pct", status: "checked_no_hit", rationale: "UBO below 50% OFAC threshold", actor: "analyst-1" },
        { dataDir: tmpDir }
      );
      const blockedRes = aiddLedger.recordCoverage(
        "INV-M27-001",
        { checkKey: "identifier_checksum", status: "checked_no_hit", rationale: "IBAN and VKN valid", actor: "analyst-1" },
        { dataDir: tmpDir }
      );

      assert.equal(blockedRes.goalProof.coveragePct, 100);
      assert.equal(blockedRes.goalProof.readyForSignOff, false);
      assert.equal(blockedRes.goalProof.verdict, "BLOCKED_UNRESOLVED_HITS");
      assert.deepEqual(blockedRes.goalProof.unresolvedHits, ["pep_check"]);

      // Resolve hit with rationale >= 8 chars -> readyForSignOff becomes true
      const resolvedRes = aiddLedger.recordCoverage(
        "INV-M27-001",
        {
          checkKey: "pep_check",
          status: "hit",
          rationale: "False positive: different DOB and passport nationality verified.",
          actor: "analyst-1",
        },
        { dataDir: tmpDir }
      );
      assert.equal(resolvedRes.goalProof.readyForSignOff, true);
      assert.equal(resolvedRes.goalProof.verdict, "READY_WITH_MITIGATED_HITS");
      assert.equal(resolvedRes.chainVerification.valid, true);

      // Tamper with an event on disk and verify detection
      const ledgerFile = aiddLedger.resolveLedgerPath(tmpDir);
      const rawStore = JSON.parse(fs.readFileSync(ledgerFile, "utf8"));
      rawStore.investigations["INV-M27-001"].events[1].payload.label = "TAMPERED_LABEL";
      fs.writeFileSync(ledgerFile, JSON.stringify(rawStore, null, 2), "utf8");

      const tamperedCheck = aiddLedger.verifyLedgerById("INV-M27-001", { dataDir: tmpDir });
      assert.equal(tamperedCheck.found, true);
      assert.equal(tamperedCheck.valid, false);
      assert.equal(tamperedCheck.brokenAtSeq, 2);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("2b. HTTP /api/aidd/ledger works end-to-end and returns 403 in demo mode", async () => {
    await withTempApp(false, async (port) => {
      const badId = await httpReq(port, "GET", "/api/aidd/ledger?id=!!");
      assert.equal(badId.status, 400);

      const missing = await httpReq(port, "GET", "/api/aidd/ledger?id=INV-MISSING");
      assert.equal(missing.status, 404);

      const created = await httpReq(port, "POST", "/api/aidd/ledger", {
        action: "create",
        id: "INV-HTTP-01",
        subject: "Bosphorus Trade Co",
        jurisdiction: "TR",
        profile: "standard_cdd",
      });
      assert.equal(created.status, 201);
      assert.equal(created.json.ok, true);
      assert.equal(created.json.id, "INV-HTTP-01");

      const factRes = await httpReq(port, "POST", "/api/aidd/ledger", {
        action: "record_fact",
        id: "INV-HTTP-01",
        factType: "osint",
        label: "Domain DNS",
        value: "bosphorus.example",
      });
      assert.equal(factRes.status, 200);
      assert.equal(factRes.json.facts.length, 1);

      const covRes = await httpReq(port, "POST", "/api/aidd/ledger", {
        action: "record_coverage",
        id: "INV-HTTP-01",
        checkKey: "sanctions_ofac_un_eu",
        status: "checked_no_hit",
        rationale: "Screened OFAC/EU/UN/MASAK with 0 matches",
      });
      assert.equal(covRes.status, 200);
      assert.equal(covRes.json.goalProof.completedChecks.includes("sanctions_ofac_un_eu"), true);

      const proveRes = await httpReq(port, "POST", "/api/aidd/ledger", {
        action: "prove_goal",
        id: "INV-HTTP-01",
      });
      assert.equal(proveRes.status, 200);
      assert.equal(proveRes.json.goalProof.readyForSignOff, false);

      const verifyRes = await httpReq(port, "POST", "/api/aidd/ledger", {
        action: "verify",
        id: "INV-HTTP-01",
      });
      assert.equal(verifyRes.status, 200);
      assert.equal(verifyRes.json.valid, true);

      const listRes = await httpReq(port, "GET", "/api/aidd/ledger");
      assert.equal(listRes.status, 200);
      assert.equal(listRes.json.investigations.length, 1);

      const getRes = await httpReq(port, "GET", "/api/aidd/ledger?id=INV-HTTP-01");
      assert.equal(getRes.status, 200);
      assert.equal(getRes.json.id, "INV-HTTP-01");
      assert.equal(getRes.json.chainVerification.valid, true);

      const badAction = await httpReq(port, "POST", "/api/aidd/ledger", { action: "drop_all" });
      assert.equal(badAction.status, 400);
    });

    await withTempApp(true, async (port) => {
      assert.equal(isDemoAllowed("GET", "/api/aidd/ledger"), false);
      assert.equal(isDemoAllowed("POST", "/api/aidd/ledger"), false);
      const g = await httpReq(port, "GET", "/api/aidd/ledger");
      assert.equal(g.status, 403);
      const p = await httpReq(port, "POST", "/api/aidd/ledger", { action: "create", id: "INV-DEMO-1", subject: "Demo" });
      assert.equal(p.status, 403);
    });
  });

  it("3. eval/run-eval.js and GET /api/aidd/eval pass all 4 suites with F1 >= 0.90 & FPR <= 0.15, and 403 in demo mode", async () => {
    const report = await runEvalSuite();
    assert.equal(report.ok, true);
    assert.equal(report.overall.passedGate, true);
    assert.ok(report.overall.f1 >= QUALITY_GATES.minF1 && report.overall.f1 >= 0.90);
    assert.ok(report.overall.fpr <= QUALITY_GATES.maxFpr && report.overall.fpr <= 0.15);
    assert.deepEqual(Object.keys(report.suites).sort(), [
      "crypto_multi_hop",
      "identifiers_fatca_crs",
      "payment_tbml_maritime",
      "phonetics_transliteration",
    ]);

    await withTempApp(false, async (port) => {
      const res = await httpReq(port, "GET", "/api/aidd/eval");
      assert.equal(res.status, 200);
      assert.equal(res.json.ok, true);
      assert.equal(res.json.overall.passedGate, true);
      assert.ok(res.json.overall.f1 >= 0.90);
      assert.ok(res.json.overall.fpr <= 0.15);
    });

    await withTempApp(true, async (port) => {
      assert.equal(isDemoAllowed("GET", "/api/aidd/eval"), false);
      const res = await httpReq(port, "GET", "/api/aidd/eval");
      assert.equal(res.status, 403);
    });
  });

  it("4. src/mcp/tepegoz-mcp.js handles initialize, tools/list (12 tools), tools/call, stdio framing, and JSON-RPC errors", async () => {
    const server = createMcpServer();
    assert.equal(TOOLS_SPEC.length, 12);

    const initResp = await server.handleMessage({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    assert.equal(initResp.result.protocolVersion, PROTOCOL_VERSION);
    assert.equal(initResp.result.serverInfo.name, "tepegoz-mcp");

    const listResp = await server.handleMessage({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    assert.equal(listResp.result.tools.length, 12);
    for (const tool of listResp.result.tools) {
      assert.ok(tool.name && tool.description && tool.inputSchema && tool.inputSchema.type === "object");
    }

    // tepegoz_transliterate
    const trResp = await server.handleMessage({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "tepegoz_transliterate", arguments: { text: "Владимир Путин", compareTo: "Vladimir Putin" } },
    });
    assert.equal(trResp.result.isError, false);
    const trOut = JSON.parse(trResp.result.content[0].text);
    assert.ok(trOut.phoneticScore >= 85);

    // tepegoz_compliance_check
    const ccResp = await server.handleMessage({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "tepegoz_compliance_check",
        arguments: { identifiers: { ibans: ["TR330006100519786457841326"], tckns: ["10000000146"] } },
      },
    });
    assert.equal(ccResp.result.isError, false);
    const ccOut = JSON.parse(ccResp.result.content[0].text);
    assert.equal(ccOut.overallStatus, "PASS");

    // tepegoz_ledger
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m27-mcp-"));
    try {
      const lgCreate = await server.handleMessage({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: {
          name: "tepegoz_ledger",
          arguments: { action: "create", id: "MCP-INV-1", subject: "MCP Test Corp", dataDir: tmpDir },
        },
      });
      assert.equal(lgCreate.result.isError, false);
      assert.equal(JSON.parse(lgCreate.result.content[0].text).created, true);

      const lgVerify = await server.handleMessage({
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: {
          name: "tepegoz_ledger",
          arguments: { action: "verify", id: "MCP-INV-1", dataDir: tmpDir },
        },
      });
      assert.equal(JSON.parse(lgVerify.result.content[0].text).valid, true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    // tepegoz_run_eval
    const evResp = await server.handleMessage({
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: { name: "tepegoz_run_eval", arguments: {} },
    });
    assert.equal(evResp.result.isError, false);
    const evOut = JSON.parse(evResp.result.content[0].text);
    assert.equal(evOut.ok, true);
    assert.ok(evOut.overall.f1 >= 0.90);

    // Unknown tool & unknown method JSON-RPC errors
    const badTool = await server.handleMessage({
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: { name: "unknown_tool", arguments: {} },
    });
    assert.equal(badTool.error.code, -32602);

    const badMethod = await server.handleMessage({
      jsonrpc: "2.0",
      id: 9,
      method: "resources/unknown",
      params: {},
    });
    assert.equal(badMethod.error.code, -32601);

    // Content-Length stdio framing check
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    server.attachStdio(stdin, stdout);
    const outChunks = [];
    stdout.on("data", (c) => outChunks.push(c));
    const reqJson = JSON.stringify({ jsonrpc: "2.0", id: 10, method: "ping" });
    stdin.write(`Content-Length: ${Buffer.byteLength(reqJson, "utf8")}\r\n\r\n${reqJson}`);
    await new Promise((r) => setTimeout(r, 30));
    const rawOut = Buffer.concat(outChunks).toString("utf8");
    assert.ok(rawOut.includes("Content-Length:"));
    assert.ok(rawOut.includes('"id":10'));
  });

  it("5. Workbench M27 UI & security contract: SVG brand mark, #aiddSubNav, M27 hooks, SUPREME v3, strict sha256 CSP, zero unsafe DOM", () => {
    assert.equal(TEPEGOZ_WORKBENCH_HTML.includes("TEPEGÖZ SUPREME v3"), true);
    assert.equal(/<svg\b[^>]*>/i.test(TEPEGOZ_WORKBENCH_HTML), true);
    assert.equal(TEPEGOZ_WORKBENCH_HTML.includes('id="aiddSubNav"'), true);

    for (const hookId of [
      "aiddLedgerRecordBtn",
      "aiddLedgerVerifyBtn",
      "aiddLedgerWrap",
      "aiddEvalRunBtn",
      "aiddEvalWrap",
    ]) {
      assert.equal(TEPEGOZ_WORKBENCH_HTML.includes(hookId), true, `Missing M27 UI hook: ${hookId}`);
    }

    // Security hygiene
    assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(TEPEGOZ_WORKBENCH_HTML), false);
    const inlineOnRe =
      /\bon(?:click|dblclick|change|input|keydown|keyup|keypress|submit|focus|blur|mousedown|mouseup|mouseover|mouseout|load|error)\s*=\s*["']/i;
    assert.equal(inlineOnRe.test(TEPEGOZ_WORKBENCH_HTML), false);

    // Script syntax check via vm.Script
    const scriptMatches = [...TEPEGOZ_WORKBENCH_HTML.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
    assert.equal(scriptMatches.length, 1);
    assert.doesNotThrow(() => new vm.Script(scriptMatches[0][1], { filename: "tepegoz-workbench-v3.js" }));

    // Strict sha256 CSP
    const csp = buildHtmlCsp(TEPEGOZ_WORKBENCH_HTML);
    const scriptSrc = csp.split(";").find((d) => d.trim().startsWith("script-src")) || "";
    assert.equal(scriptSrc.includes("'sha256-"), true);
    assert.equal(scriptSrc.includes("'unsafe-inline'"), false);
    assert.equal(scriptSrc.includes("'unsafe-hashes'"), false);
  });
});
