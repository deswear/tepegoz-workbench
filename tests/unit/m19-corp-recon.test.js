"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const vm = require("node:vm");

const { createApp } = require("../../server");
const { ArgusEventBus } = require("../../src/core/event-bus");
const osintLive = require("../../src/ai/osint-live");
const osintTruth = require("../../src/ai/osint-truth-engine");
const aiddEngine = require("../../src/ai/aidd-engine");
const { buildHtmlCsp } = require("../../src/api/router");
const { TEPEGOZ_WORKBENCH_HTML } = require("../../src/api/tepegoz-workbench");

function httpReq(port, method, reqPath, body = null) {
  return new Promise((resolve, reject) => {
    const payload = body === null ? null : JSON.stringify(body);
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
          try { json = JSON.parse(text); } catch { json = null; }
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
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m19-corp-"));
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
    osintLive._resetForTests();
    await app.stop().catch(() => {});
    if (prevDemo === undefined) delete process.env.ARGUS_DEMO_MODE;
    else process.env.ARGUS_DEMO_MODE = prevDemo;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function createFakeSpawn(stdoutLines, exitCode = 0) {
  const calls = [];
  const spawnImpl = (bin, args, opts) => {
    calls.push({ bin, args, opts });
    const child = new EventEmitter();
    child.stdout = new EventEmitter();
    child.stderr = new EventEmitter();
    child.stdin = { write() {}, end() {} };
    child.kill = () => {};
    process.nextTick(() => {
      for (const line of stdoutLines) {
        child.stdout.emit("data", Buffer.from(`${line}\n`, "utf8"));
      }
      child.emit("close", exitCode);
    });
    return child;
  };
  return { spawnImpl, calls };
}

const SAMPLE_CORP_RECON_PAYLOAD = {
  ok: true,
  domain: "example.com",
  tools_used: ["subfinder", "httpx", "python_dns", "python_crtsh"],
  tools_available: { bbot: false, theHarvester: false, subfinder: true, httpx: true },
  emails: ["info@example.com", "security@example.com"],
  subdomains: ["www.example.com", "mail.example.com", "portal.example.com"],
  hosts: [
    {
      host: "example.com",
      url: "https://example.com",
      statusCode: 200,
      title: "Example Corp",
      tech: ["Cloudflare", "Nginx"],
    },
  ],
  ips: ["93.184.216.34"],
  dns_intel: {
    mx: ["10 mail.example.com"],
    spf: ["v=spf1 include:_spf.google.com ~all"],
    dmarc: ["v=DMARC1; p=reject;"],
    txt_providers: ["Google Workspace"],
  },
  notes: ["Passive CT and DNS intel collected."],
  durationMs: 420,
};

describe("M19.1 Corporate OSINT Recon (corp_recon)", () => {
  it("validates public domains and rejects SSRF, private IPs, local domains, and shell metacharacters", () => {
    assert.deepEqual(osintLive.validateCorpReconDomain("EXAMPLE.COM"), {
      ok: true,
      blocked: false,
      domain: "example.com",
    });
    assert.deepEqual(osintLive.validateCorpReconDomain("https://Sub.Example.com/contact"), {
      ok: true,
      blocked: false,
      domain: "sub.example.com",
    });
    assert.deepEqual(osintLive.validateCorpReconDomain("compliance@example.com"), {
      ok: true,
      blocked: false,
      domain: "example.com",
    });

    const badInputs = [
      "",
      "localhost",
      "127.0.0.1",
      "169.254.169.254",
      "10.0.0.1",
      "192.168.1.50",
      "172.16.0.1",
      "::1",
      "[::1]",
      "8.8.8.8",
      "intranet.local",
      "metadata.google.internal",
      "app.localhost",
      "example.com; whoami",
      "example.com && calc",
      "example.com | dir",
      "`whoami`.example.com",
      "$(id).example.com",
      "example.com\nid",
      "--help",
      "user:pass@example.com",
    ];
    for (const bad of badInputs) {
      const res = osintLive.validateCorpReconDomain(bad);
      assert.equal(res.ok, false, `Expected rejection for: ${JSON.stringify(bad)}`);
    }
  });

  it("spawns python with shell:false and parses --corp-recon output and exit-code-2 SSRF blocks", async () => {
    const fake = createFakeSpawn([JSON.stringify(SAMPLE_CORP_RECON_PAYLOAD)], 0);
    const res = await osintLive.runCorpRecon("example.com", {
      spawnImpl: fake.spawnImpl,
      timeoutSec: 20,
    });
    assert.equal(res.ok, true);
    assert.equal(res.domain, "example.com");
    assert.deepEqual(res.emails, ["info@example.com", "security@example.com"]);
    assert.deepEqual(res.subdomains, ["www.example.com", "mail.example.com", "portal.example.com"]);
    assert.equal(res.hosts.length, 1);
    assert.equal(res.hosts[0].statusCode, 200);
    assert.deepEqual(res.dns_intel.txt_providers, ["Google Workspace"]);

    assert.equal(fake.calls.length, 1);
    assert.equal(fake.calls[0].opts.shell, false);
    assert.ok(fake.calls[0].args.includes("--corp-recon"));
    assert.ok(fake.calls[0].args.includes("example.com"));
    assert.ok(fake.calls[0].args.includes("--corp-timeout"));
    assert.ok(fake.calls[0].args.includes("20"));

    // Blocked input must NEVER spawn python
    let spawnCalled = false;
    const blockedRes = await osintLive.runCorpRecon("127.0.0.1", {
      spawnImpl: () => {
        spawnCalled = true;
        throw new Error("should not spawn");
      },
    });
    assert.equal(blockedRes.ok, false);
    assert.equal(blockedRes.blocked, true);
    assert.equal(spawnCalled, false);

    // Worker exit code 2 maps to blocked BAD_INPUT
    const fakeBlocked = createFakeSpawn(
      [JSON.stringify({ ok: false, blocked: true, domain: "example.com", error: "SSRF blocked by worker" })],
      2
    );
    const workerBlockedRes = await osintLive.runCorpRecon("example.com", {
      spawnImpl: fakeBlocked.spawnImpl,
    });
    assert.equal(workerBlockedRes.ok, false);
    assert.equal(workerBlockedRes.blocked, true);
    assert.equal(workerBlockedRes.error.code, "BAD_INPUT");
  });

  it("enforces 400 SSRF/metachar rejection, 200 stubbed recon, and 403 in ARGUS_DEMO_MODE=1 on POST /api/osint/corp-recon", async () => {
    await withTempApp(false, async (port) => {
      let runnerCalls = 0;
      osintLive._setCorpReconRunnerForTests(async (domain) => {
        runnerCalls += 1;
        return { ...SAMPLE_CORP_RECON_PAYLOAD, domain };
      });

      const rejected = [
        "localhost",
        "127.0.0.1",
        "169.254.169.254",
        "10.1.2.3",
        "corp.local",
        "example.com;whoami",
        "example.com | cat /etc/passwd",
      ];
      for (const bad of rejected) {
        const r = await httpReq(port, "POST", "/api/osint/corp-recon", { domain: bad });
        assert.equal(r.status, 400, `Expected 400 for ${bad}, got ${r.status}`);
        assert.equal(r.json?.ok, false);
      }
      assert.equal(runnerCalls, 0, "Blocked inputs must never invoke runner");

      const okRes = await httpReq(port, "POST", "/api/osint/corp-recon", { domain: "example.com" });
      assert.equal(okRes.status, 200);
      assert.equal(okRes.json?.ok, true);
      assert.equal(okRes.json?.domain, "example.com");
      assert.equal(okRes.json?.emails?.length, 2);
      assert.equal(okRes.json?.dns_intel?.mx?.length, 1);
      assert.equal(runnerCalls, 1);
    });

    await withTempApp(true, async (port) => {
      const demoRes = await httpReq(port, "POST", "/api/osint/corp-recon", { domain: "example.com" });
      assert.equal(demoRes.status, 403);
      assert.equal(demoRes.json?.ok, false);
      assert.equal(demoRes.json?.demo, true);
    });
  });

  it("streams corp_recon NDJSON stage events into deep scan job, truth buckets, and dossier", async () => {
    const ndjson = [
      JSON.stringify({ ts: 1, stage: "corp_recon", status: "running", data: null }),
      JSON.stringify({ ts: 2, stage: "corp_recon", status: "done", data: SAMPLE_CORP_RECON_PAYLOAD }),
      JSON.stringify({ ts: 3, stage: "done", status: "done", data: { durationMs: 420 } }),
    ];
    const fake = createFakeSpawn(ndjson, 0);
    const started = osintTruth.startDeepScanJob("example.com", {
      type: "domain",
      disableCaseSave: true,
      keys: {},
      spawnImpl: fake.spawnImpl,
      lookupImpl: async () => ({
        ok: true,
        target: "example.com",
        type: "domain",
        cached: false,
        elapsedMs: 5,
        summaryLines: ["stub domain lookup"],
        facts: [],
        assets: [],
        data: {},
      }),
    });
    assert.equal(started.ok, true);
    assert.equal(started.stages.corp_recon, "pending");

    // Wait briefly for fake child stdout + close to finish
    let snapshot = null;
    for (let i = 0; i < 40; i += 1) {
      snapshot = osintTruth.getDeepScanJob(started.jobId);
      if (snapshot?.status === "done") break;
      await new Promise((r) => setTimeout(r, 15));
    }

    assert.equal(snapshot?.status, "done");
    assert.equal(snapshot?.stages?.corp_recon, "done");
    assert.equal(snapshot?.deepScan?.corp_recon?.domain, "example.com");
    assert.equal(snapshot?.deepScan?.corp_recon?.emails?.length, 2);
    assert.ok(
      snapshot.mergedResult.truthBuckets.verified.some((v) => v.source === "CorpRecon" && v.label === "info@example.com")
    );
    assert.ok(
      snapshot.mergedResult.dossier.secondHopDiscoveries.some((line) => line.includes("CorpRecon (example.com)"))
    );
    assert.ok(
      snapshot.mergedResult.dossier.recommendedPivots.some((p) => p.value === "info@example.com")
    );
  });

  it("enriches AIDD corporate due diligence with injectable corpReconRunner deterministically", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m19-aidd-"));
    try {
      const healthyDossier = await aiddEngine.runAiddAssessment(
        {
          companyName: "Example Corp Inc.",
          jurisdiction: "US",
          domain: "example.com",
          includeWebFootprint: false,
          includeAdverseMedia: false,
          structureText: "Alice Founder [US, person] -> Example Corp Inc. : 100%",
        },
        {
          dataDir: tmpDir,
          skipPersist: true,
          sanctionsRecords: [],
          fetchFn: async () => ({ ok: false, status: 404, json: async () => ({}), text: async () => "" }),
          corpReconRunner: async () => SAMPLE_CORP_RECON_PAYLOAD,
        }
      );

      assert.equal(healthyDossier.ok, true);
      assert.equal(healthyDossier.corporateFootprint.corpRecon?.ok, true);
      assert.equal(healthyDossier.corporateFootprint.corpRecon.emailCount, 2);
      assert.equal(healthyDossier.corporateFootprint.corpRecon.subdomainCount, 3);
      assert.deepEqual(healthyDossier.corporateFootprint.corpRecon.dnsIntel.txt_providers, ["Google Workspace"]);
      assert.equal(healthyDossier.corporateFootprint.domainFootprint?.mxCount, 1);
      assert.equal(healthyDossier.corporateFootprint.domainFootprint?.hasDmarc, true);
      assert.equal(healthyDossier.corporateFootprint.domainFootprint?.hasSpf, true);
      assert.ok(healthyDossier.markdownReport.includes("Kurumsal OSINT Keşfi (CorpRecon)"));

      // Sparse/shell domain with no MX, SPF, DMARC, emails, or subdomains raises shell signals
      const shellDossier = await aiddEngine.runAiddAssessment(
        {
          companyName: "Empty Shell Ltd",
          jurisdiction: "VG",
          website: "https://empty-shell-corp.example",
          includeWebFootprint: false,
          includeAdverseMedia: false,
          structureText: "Opaque Holding [VG, entity] -> Empty Shell Ltd : 100%",
        },
        {
          dataDir: tmpDir,
          skipPersist: true,
          sanctionsRecords: [],
          fetchFn: async () => ({ ok: false, status: 404, json: async () => ({}), text: async () => "" }),
          corpReconRunner: async (dom) => ({
            ok: true,
            domain: dom,
            tools_used: ["python_dns"],
            tools_available: { bbot: false, theHarvester: false, subfinder: false, httpx: false },
            emails: [],
            subdomains: [],
            hosts: [],
            ips: [],
            dns_intel: { mx: [], spf: [], dmarc: [], txt_providers: [] },
            notes: [],
            durationMs: 50,
          }),
        }
      );

      assert.equal(shellDossier.ok, true);
      assert.equal(shellDossier.corporateFootprint.corpRecon?.ok, true);
      assert.ok(shellDossier.corporateFootprint.score > healthyDossier.corporateFootprint.score);
      assert.ok(shellDossier.corporateFootprint.shellSignals.some((s) => s.includes("CorpRecon")));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("exposes CorpRecon UI hooks in tepegoz-workbench.html with zero inline on*= handlers (CSP sha256 safe)", () => {
    assert.ok(TEPEGOZ_WORKBENCH_HTML.includes('id="aiddCorpReconBtn"'));
    assert.ok(TEPEGOZ_WORKBENCH_HTML.includes('id="aiddCorpReconResult"'));
    assert.ok(TEPEGOZ_WORKBENCH_HTML.includes("/api/osint/corp-recon"));
    assert.ok(TEPEGOZ_WORKBENCH_HTML.includes("corp_recon"));
    assert.ok(TEPEGOZ_WORKBENCH_HTML.includes("CorpRecon"));

    // Strip <script> blocks and verify ZERO inline event handler attributes like onclick=, onerror=, onload=
    const htmlWithoutScripts = TEPEGOZ_WORKBENCH_HTML.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, "");
    const inlineHandlerMatches = htmlWithoutScripts.match(/\bon[a-z]+\s*=\s*(?:"[^"]*"|'[^']*')/gi) || [];
    assert.deepEqual(inlineHandlerMatches, [], "Workbench HTML must not contain inline on*= event handlers");

    // Verify CSP uses sha256 script hashes with no unsafe-inline or unsafe-hashes in script-src
    const csp = buildHtmlCsp(TEPEGOZ_WORKBENCH_HTML);
    const scriptSrc = csp.split(";").map((s) => s.trim()).find((s) => s.startsWith("script-src ")) || "";
    assert.ok(scriptSrc.includes("'sha256-"), "script-src must include sha256 hash");
    assert.equal(scriptSrc.includes("'unsafe-inline'"), false, "script-src must not allow unsafe-inline");
    assert.equal(scriptSrc.includes("'unsafe-hashes'"), false, "script-src must not require unsafe-hashes");

    // Verify inline script parses cleanly with Node vm.Script
    const scriptMatches = [...TEPEGOZ_WORKBENCH_HTML.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
    assert.ok(scriptMatches.length >= 1);
    for (const m of scriptMatches) {
      assert.doesNotThrow(() => new vm.Script(m[1]));
    }
  });
});
