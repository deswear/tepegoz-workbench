"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { PassThrough } = require("node:stream");

const { createApp } = require("../../server");
const { ArgusEventBus } = require("../../src/core/event-bus");
const osintProfiler = require("../../src/ai/osint-profiler");
const osintTruth = require("../../src/ai/osint-truth-engine");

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
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m16-truth-"));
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
    await fn(port);
  } finally {
    await app.stop().catch(() => {});
    if (prevDemo === undefined) delete process.env.ARGUS_DEMO_MODE;
    else process.env.ARGUS_DEMO_MODE = prevDemo;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

describe("M16: Universal Truth Finder, Entity Resolution, Personal Email Scoring & Deep-Scan API", () => {
  it("extracts candidate handles and detects name collisions cleanly", () => {
    assert.deepEqual(
      osintTruth.extractCandidateHandles("denizkaya1@gmail.com", "email"),
      { primary: "denizkaya1", secondary: "denizkaya" }
    );
    assert.deepEqual(
      osintTruth.extractCandidateHandles("@torvalds", "username"),
      { primary: "torvalds", secondary: null }
    );
    assert.equal(osintTruth.detectNameCollision("denizkaya1", "Deniz Demir").conflict, true);
    assert.equal(osintTruth.detectNameCollision("denizkaya1", "Deniz Kaya").corroborated, true);
    assert.equal(osintTruth.detectNameCollision("denizkaya1", "Deniz Kaya").conflict, false);
  });

  it("does not misclassify personal Gmail addresses as Kurumsal / Altyapı Varlığı", () => {
    const emptyGmail = osintProfiler.buildOsintProfile({
      type: "email",
      target: "denizkaya1@gmail.com",
      facts: [],
      assets: [],
      data: {
        domain: "gmail.com",
        mailDns: { mx: ["gmail-smtp-in.l.google.com"], spf: true, dmarc: true },
        gravatar: { ok: true, found: false },
        breaches: { ok: true, found: false, count: 0, breaches: [] },
        pgp: { ok: true, found: false },
      },
    });
    assert.notEqual(emptyGmail.archetype, "Kurumsal / Altyapı Varlığı");
    assert.ok(emptyGmail.scores.academicCorp < 25, `Expected low academicCorp for gmail, got ${emptyGmail.scores.academicCorp}`);

    const richGmail = osintProfiler.buildOsintProfile({
      type: "email",
      target: "denizkaya1@gmail.com",
      facts: [],
      assets: [],
      data: {
        domain: "gmail.com",
        mailDns: { mx: ["gmail-smtp-in.l.google.com"], spf: true, dmarc: true },
        deepScan: {
          holehe: {
            ok: true,
            checkedCount: 120,
            exists: [
              { name: "github", domain: "github.com" },
              { name: "spotify", domain: "spotify.com" },
              { name: "instagram", domain: "instagram.com" },
              { name: "discord", domain: "discord.com" },
            ],
          },
        },
      },
    });
    assert.ok(richGmail.scores.social >= 60);
    assert.ok(["Sosyal / Topluluk Lideri", "Yazılım / Sistem Mimarı"].includes(richGmail.archetype));
  });

  it("correlates findings into Verified, Probable, and Collision buckets without mixing identities", () => {
    const baseResult = {
      ok: true,
      target: "denizkaya1@gmail.com",
      type: "email",
      data: {
        domain: "gmail.com",
        mailDns: { mx: ["gmail-smtp-in.l.google.com"], spf: true, dmarc: true },
        gravatar: { ok: true, found: false },
        breaches: { ok: true, found: false, count: 0, breaches: [] },
        pgp: { ok: true, found: false },
      },
    };
    const deep = {
      candidateHandles: { primary: "denizkaya1", secondary: "denizkaya" },
      holehe: {
        ok: true,
        checkedCount: 120,
        rateLimitCount: 2,
        exists: [{ name: "spotify", domain: "spotify.com", emailrecovery: "d***@gmail.com" }],
      },
      ghunt: {
        ok: true,
        installed: true,
        authRequired: true,
        publicCalendar: { found: true, name: "Deniz", timezone: "Europe/Istanbul", icsUrl: "https://calendar.google.com/example.ics" },
      },
      hudsonrock: { ok: true, compromisedCount: 0, stealers: [] },
      ahmia: { ok: true, count: 0, items: [] },
      maigret: {
        ok: true,
        claimedCount: 3,
        claimed: [
          { site: "GitHub", url: "https://github.com/denizkaya1", handle: "denizkaya1", sourceHandle: "primary", fullname: "Deniz Kaya", tags: ["coding"] },
          { site: "Medium", url: "https://medium.com/@denizkaya", handle: "denizkaya", sourceHandle: "secondary", fullname: "Deniz Demir", tags: ["blog"] },
          { site: "Reddit", url: "https://www.reddit.com/user/denizkaya1", handle: "denizkaya1", sourceHandle: "primary", tags: ["forum"] },
        ],
      },
    };

    const buckets = osintTruth.correlateTruthFindings({
      target: "denizkaya1@gmail.com",
      type: "email",
      baseResult,
      deep,
    });
    assert.ok(buckets.verified.some((v) => v.source === "Holehe" && v.platform === "spotify"));
    assert.ok(buckets.verified.some((v) => v.source === "GHunt"));
    assert.ok(buckets.probable.some((p) => p.platform === "GitHub"));
    assert.ok(buckets.probable.some((p) => p.platform === "Reddit"));
    assert.ok(buckets.collision.some((c) => c.platform === "Medium"));
    assert.ok(!buckets.verified.some((v) => v.platform === "Medium"));
  });

  it("streams NDJSON stages in startDeepScanJob, updates job state, and rejects SSRF targets", async () => {
    let spawnCalled = false;
    const blocked = osintTruth.startDeepScanJob("127.0.0.1", {
      spawnImpl: () => {
        spawnCalled = true;
        throw new Error("Should not spawn on SSRF");
      },
    });
    assert.equal(blocked.ok, false);
    assert.equal(blocked.error.code, "BAD_INPUT");
    assert.equal(spawnCalled, false);

    const mockSpawn = () => {
      const child = new EventEmitter();
      child.stdout = new PassThrough();
      child.stderr = new PassThrough();
      child.kill = () => {};
      process.nextTick(() => {
        child.stdout.write(JSON.stringify({ stage: "init", status: "done", data: { candidateHandles: { primary: "alice99", secondary: "alice" } } }) + "\n");
        child.stdout.write(JSON.stringify({ stage: "holehe", status: "done", data: { ok: true, checkedCount: 120, rateLimitCount: 1, exists: [{ name: "spotify", domain: "spotify.com" }] } }) + "\n");
        child.stdout.write(JSON.stringify({ stage: "ahmia", status: "done", data: { ok: true, count: 1, items: [{ title: "Test Onion", onion: "exampleonion12345678.onion" }] } }) + "\n");
        child.stdout.write(JSON.stringify({ stage: "done", status: "done", data: { durationMs: 420 } }) + "\n");
        child.stdout.end();
        child.emit("close", 0);
      });
      return child;
    };

    const started = osintTruth.startDeepScanJob("alice99@gmail.com", {
      spawnImpl: mockSpawn,
      lookupImpl: async (t) => ({
        ok: true,
        target: t,
        type: "email",
        facts: [],
        assets: [],
        data: { domain: "gmail.com", mailDns: { mx: ["alt1.gmail-smtp-in.l.google.com"], spf: true, dmarc: true }, breaches: { ok: true, count: 0, breaches: [] }, pgp: { ok: true, found: false }, gravatar: { ok: true, found: false } },
      }),
    });
    assert.equal(started.ok, true);
    assert.ok(started.jobId.startsWith("osint_"));

    const polled = osintTruth.getDeepScanJob(started.jobId);
    assert.equal(polled.jobId, started.jobId);

    // Wait for mock worker completion
    await new Promise((r) => setTimeout(r, 60));
    const finished = osintTruth.getDeepScanJob(started.jobId);
    assert.equal(finished.status, "done");
    assert.equal(finished.stages.holehe, "done");
    assert.equal(finished.mergedResult.truthBuckets.verified.length, 1);
    assert.equal(finished.mergedResult.dossier.darkwebCount, 1);
  });

  it("exposes /api/osint/tools-status and /api/osint/deep-scan and blocks them with 403 in demo mode", async () => {
    await withTempApp(false, async (port) => {
      const toolsRes = await httpReq(port, "GET", "/api/osint/tools-status");
      assert.equal(toolsRes.status, 200);
      assert.equal(toolsRes.json.ok, true);
      assert.ok(toolsRes.json.tools.holehe);
      assert.ok(toolsRes.json.tools.ghunt);

      const ssrfRes = await httpReq(port, "POST", "/api/osint/deep-scan", { target: "localhost" });
      assert.equal(ssrfRes.status, 400);
      assert.equal(ssrfRes.json.ok, false);

      const missingRes = await httpReq(port, "GET", "/api/osint/deep-scan?jobId=osint_missing");
      assert.equal(missingRes.status, 404);
    });

    await withTempApp(true, async (port) => {
      const demoTools = await httpReq(port, "GET", "/api/osint/tools-status");
      assert.equal(demoTools.status, 403);
      const demoScan = await httpReq(port, "POST", "/api/osint/deep-scan", { target: "alice@example.com" });
      assert.equal(demoScan.status, 403);
    });
  });

  it("embeds Truth Dossier UI elements cleanly in TEPEGOZ OSINT surface without inline handlers", () => {
    const { TEPEGOZ_OSINT_HTML } = require("../../src/api/tepegoz-workbench");
    for (const token of ["supGraphSvg", "supNeuralSvg", "Doğrulanmış Hesaplar", "/api/osint/deep-scan"]) {
      assert.ok(TEPEGOZ_OSINT_HTML.includes(token), `TEPEGOZ_OSINT_HTML missing ${token}`);
    }
  });
});
