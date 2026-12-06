"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { spawn, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const vm = require("node:vm");

const aiddLedger = require("../../src/ai/aidd-ledger");
const { buildHtmlCsp } = require("../../src/api/router");
const { TEPEGOZ_WORKBENCH_HTML } = require("../../src/api/tepegoz-workbench");

const REPO_ROOT = path.resolve(__dirname, "..", "..");
const MCP_SCRIPT = path.join(REPO_ROOT, "src", "mcp", "tepegoz-mcp.js");

function runMcpJsonlSession(requests, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [MCP_SCRIPT], {
      cwd: REPO_ROOT,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });

    let stdoutText = "";
    let stderrText = "";
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try { child.kill(); } catch {}
      reject(new Error(`MCP JSONL child process timed out after ${timeoutMs}ms. stderr=${stderrText}`));
    }, timeoutMs);

    const expectedResponses = requests.filter((r) => r && r.id !== undefined).length;
    const checkDone = () => {
      const lines = stdoutText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      if (lines.length >= expectedResponses && !settled) {
        settled = true;
        clearTimeout(timer);
        try { child.stdin.end(); } catch {}
        try { child.kill(); } catch {}
        resolve({ lines, stdoutText, stderrText });
      }
    };

    child.stdout.on("data", (chunk) => {
      stdoutText += chunk.toString("utf8");
      checkDone();
    });
    child.stderr.on("data", (chunk) => {
      stderrText += chunk.toString("utf8");
    });
    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
    child.on("close", () => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        const lines = stdoutText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
        resolve({ lines, stdoutText, stderrText });
      }
    });

    for (const req of requests) {
      child.stdin.write(`${JSON.stringify(req)}\n`);
    }
  });
}

function runMcpLspSession(requests, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [MCP_SCRIPT], {
      cwd: REPO_ROOT,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });

    let buf = Buffer.alloc(0);
    let stderrText = "";
    const responses = [];
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try { child.kill(); } catch {}
      reject(new Error(`MCP LSP child process timed out after ${timeoutMs}ms. stderr=${stderrText}`));
    }, timeoutMs);

    const drain = () => {
      while (buf.length > 0) {
        const sep = buf.indexOf("\r\n\r\n");
        if (sep === -1) break;
        const header = buf.subarray(0, sep).toString("ascii");
        const m = header.match(/^Content-Length:\s*(\d+)$/i);
        if (!m) {
          settled = true;
          clearTimeout(timer);
          try { child.kill(); } catch {}
          reject(new Error(`Non-LSP header output on stdout: ${JSON.stringify(header)}`));
          return;
        }
        const len = Number(m[1]);
        const start = sep + 4;
        if (buf.length < start + len) break;
        const body = buf.subarray(start, start + len).toString("utf8");
        buf = buf.subarray(start + len);
        responses.push(JSON.parse(body));
      }

      if (responses.length >= requests.length && !settled) {
        settled = true;
        clearTimeout(timer);
        try { child.stdin.end(); } catch {}
        try { child.kill(); } catch {}
        resolve({ responses, leftoverBytes: buf.length, stderrText });
      }
    };

    child.stdout.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      drain();
    });
    child.stderr.on("data", (chunk) => {
      stderrText += chunk.toString("utf8");
    });
    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });

    for (const req of requests) {
      const json = JSON.stringify(req);
      child.stdin.write(`Content-Length: ${Buffer.byteLength(json, "utf8")}\r\n\r\n${json}`);
    }
  });
}

describe("M29: Release Hardening, MCP Child-Process Stdio E2E, Ledger Corruption Recovery & CI Gates", () => {
  it("1a. real child-process MCP stdio E2E with JSONL framing and zero non-JSON noise on stdout", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m29-mcp-"));
    try {
      const requests = [
        { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
        { jsonrpc: "2.0", method: "notifications/initialized" },
        { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
        {
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: {
            name: "tepegoz_transliterate",
            arguments: { text: "Владимир Путин", compareTo: "Vladimir Putin" },
          },
        },
        {
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: {
            name: "tepegoz_ledger",
            arguments: { action: "create", id: "STDIO-INV-1", subject: "Stdio Test Corp", dataDir: tmpDir },
          },
        },
        {
          jsonrpc: "2.0",
          id: 5,
          method: "tools/call",
          params: {
            name: "tepegoz_ledger",
            arguments: {
              action: "record_coverage",
              id: "STDIO-INV-1",
              checkKey: "sanctions_ofac_un_eu",
              status: "checked_no_hit",
              rationale: "Verified clean via stdio MCP tool call",
              dataDir: tmpDir,
            },
          },
        },
        {
          jsonrpc: "2.0",
          id: 6,
          method: "tools/call",
          params: {
            name: "tepegoz_ledger",
            arguments: { action: "verify", id: "STDIO-INV-1", dataDir: tmpDir },
          },
        },
        {
          jsonrpc: "2.0",
          id: 7,
          method: "tools/call",
          params: { name: "tepegoz_run_eval", arguments: {} },
        },
      ];

      const { lines, stderrText } = await runMcpJsonlSession(requests);
      assert.equal(lines.length, 7);
      assert.ok(stderrText.includes("[tepegoz-mcp] Ready"));

      // Every single stdout line must parse cleanly as JSON-RPC 2.0 (zero non-JSON noise)
      const parsed = lines.map((line) => {
        const obj = JSON.parse(line);
        assert.equal(obj.jsonrpc, "2.0");
        return obj;
      });

      const byId = new Map(parsed.map((m) => [m.id, m]));
      assert.equal(byId.get(1).result.protocolVersion, "2024-11-05");
      assert.equal(byId.get(2).result.tools.length, 12);

      const trOut = JSON.parse(byId.get(3).result.content[0].text);
      assert.ok(trOut.phoneticScore >= 85);

      const lgCreateOut = JSON.parse(byId.get(4).result.content[0].text);
      assert.equal(lgCreateOut.created, true);

      const lgCovOut = JSON.parse(byId.get(5).result.content[0].text);
      assert.equal(lgCovOut.goalProof.completedChecks.includes("sanctions_ofac_un_eu"), true);

      const lgVerifyOut = JSON.parse(byId.get(6).result.content[0].text);
      assert.equal(lgVerifyOut.valid, true);

      const evalOut = JSON.parse(byId.get(7).result.content[0].text);
      assert.equal(evalOut.ok, true);
      assert.ok(evalOut.overall.f1 >= 0.90);
      assert.ok(evalOut.overall.fpr <= 0.15);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("1b. real child-process MCP stdio E2E with Content-Length framing and zero stray stdout bytes", async () => {
    const requests = [
      { jsonrpc: "2.0", id: 101, method: "ping", params: {} },
      {
        jsonrpc: "2.0",
        id: 102,
        method: "tools/call",
        params: {
          name: "tepegoz_transliterate",
          arguments: { text: "P\u0430ypal", compareTo: "Paypal" },
        },
      },
    ];

    const { responses, leftoverBytes } = await runMcpLspSession(requests);
    assert.equal(leftoverBytes, 0);
    assert.equal(responses.length, 2);
    assert.deepEqual(responses[0].result, {});
    assert.equal(responses[1].id, 102);
    const out = JSON.parse(responses[1].result.content[0].text);
    assert.equal(out.homoglyphEvasion, true);
  });

  it("2. aidd-ledger quarantines corrupt JSON & invalid structures and enforces field/fact caps", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m29-ledger-"));
    try {
      const ledgerPath = aiddLedger.resolveLedgerPath(tmpDir);

      // Case A: Truncated / corrupt JSON on disk
      fs.writeFileSync(ledgerPath, '{"version":1,"investigations":{"broken": ', "utf8");
      const listA = aiddLedger.listInvestigations({ dataDir: tmpDir });
      assert.deepEqual(listA, []);
      const filesAfterA = fs.readdirSync(tmpDir);
      assert.equal(filesAfterA.some((f) => f.startsWith("aidd-ledger.json.corrupt.")), true);

      // Creating a new investigation after corruption succeeds cleanly
      const created = aiddLedger.createInvestigation(
        { id: "REC-01", subject: "S".repeat(10000), jurisdiction: "TR", actor: "analyst" },
        { dataDir: tmpDir }
      );
      assert.equal(created.created, true);
      assert.equal(created.subject.length, 4000);
      assert.equal(created.chainVerification.valid, true);

      // Case B: Valid JSON but invalid top-level structure (array instead of { investigations: {} })
      fs.writeFileSync(ledgerPath, "[]", "utf8");
      const listB = aiddLedger.listInvestigations({ dataDir: tmpDir });
      assert.deepEqual(listB, []);
      const corruptCount = fs.readdirSync(tmpDir).filter((f) => f.startsWith("aidd-ledger.json.corrupt.")).length;
      assert.ok(corruptCount >= 2);

      // Oversized payload caps on recordFact & recordCoverage
      aiddLedger.createInvestigation({ id: "CAP-01", subject: "Cap Corp" }, { dataDir: tmpDir });
      const factRes = aiddLedger.recordFact(
        "CAP-01",
        {
          factType: "osint",
          label: "L".repeat(9000),
          value: "V".repeat(9000),
          evidenceRef: "E".repeat(1200),
        },
        { dataDir: tmpDir }
      );
      assert.equal(factRes.fact.label.length, 4000);
      assert.equal(factRes.fact.value.length, 4000);
      assert.equal(factRes.fact.evidenceRef.length, 512);
      assert.equal(factRes.chainVerification.valid, true);

      const covRes = aiddLedger.recordCoverage(
        "CAP-01",
        {
          checkKey: "sanctions_ofac_un_eu",
          status: "checked_no_hit",
          rationale: "R".repeat(9000),
          evidenceRef: "R".repeat(1000),
        },
        { dataDir: tmpDir }
      );
      assert.equal(covRes.coverageEntry.rationale.length, 4000);
      assert.equal(covRes.coverageEntry.evidenceRef.length, 512);
      assert.equal(covRes.chainVerification.valid, true);

      // Fact limit (500) enforcement
      const rawStore = JSON.parse(fs.readFileSync(ledgerPath, "utf8"));
      rawStore.investigations["CAP-01"].facts = new Array(500).fill({ factId: "F", factType: "osint", label: "x" });
      fs.writeFileSync(ledgerPath, JSON.stringify(rawStore), "utf8");
      assert.throws(
        () => aiddLedger.recordFact("CAP-01", { factType: "osint", label: "overflow" }, { dataDir: tmpDir }),
        (err) => err && err.code === "LEDGER_FACT_LIMIT_EXCEEDED"
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("3. CI workflow and package.json cross-platform test runner contract", () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "package.json"), "utf8"));
    assert.equal(pkg.scripts.test, "node scripts/run-tests.js");
    assert.equal(pkg.scripts.e2e, "node tests/e2e/run-e2e.js");
    assert.equal(fs.existsSync(path.join(REPO_ROOT, "scripts", "run-tests.js")), true);

    const ciYml = fs.readFileSync(path.join(REPO_ROOT, ".github", "workflows", "ci.yml"), "utf8");
    assert.equal(ciYml.includes("npm run check"), true);
    assert.equal(ciYml.includes("npm test"), true);
    assert.equal(ciYml.includes("npm run eval"), true);
    assert.equal(ciYml.includes("npm run e2e"), true);

    // Run scripts/run-tests.js with NODE_ENV removed to verify cross-platform env setup
    const cleanEnv = { ...process.env };
    delete cleanEnv.NODE_ENV;
    const res = spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, "scripts", "run-tests.js"), "tests/unit/m7-vault-cli.test.js"],
      { cwd: REPO_ROOT, env: cleanEnv, encoding: "utf8", windowsHide: true }
    );
    assert.equal(res.status, 0, `Expected exit 0 from run-tests.js, got ${res.status}: ${res.stderr}`);
  });

  it("4. Universal Smart Mode DOM hooks, zero innerHTML/on*=, strict sha256 CSP, and vm.Script pass", () => {
    for (const hookId of [
      "universalShell",
      "universalInput",
      "universalIntentBadge",
      "universalRunBtn",
      "universalVerdictCard",
      "universalOpenDetailBtn",
      "universalSaveLedgerBtn",
    ]) {
      assert.equal(TEPEGOZ_WORKBENCH_HTML.includes(hookId), true, `Missing Universal Mode hook: ${hookId}`);
    }

    assert.equal(TEPEGOZ_WORKBENCH_HTML.includes("detectUniversalIntent"), true);
    assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(TEPEGOZ_WORKBENCH_HTML), false);
    const inlineOnRe =
      /\bon(?:click|dblclick|change|input|keydown|keyup|keypress|submit|focus|blur|mousedown|mouseup|mouseover|mouseout|load|error)\s*=\s*["']/i;
    assert.equal(inlineOnRe.test(TEPEGOZ_WORKBENCH_HTML), false);

    const scriptMatches = [...TEPEGOZ_WORKBENCH_HTML.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
    assert.equal(scriptMatches.length, 1);
    assert.doesNotThrow(() => new vm.Script(scriptMatches[0][1], { filename: "tepegoz-workbench-m29.js" }));

    const csp = buildHtmlCsp(TEPEGOZ_WORKBENCH_HTML);
    const scriptSrc = csp.split(";").find((d) => d.trim().startsWith("script-src")) || "";
    assert.equal(scriptSrc.includes("'sha256-"), true);
    assert.equal(scriptSrc.includes("'unsafe-inline'"), false);
  });
});
