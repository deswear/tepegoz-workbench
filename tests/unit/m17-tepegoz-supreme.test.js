"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { PassThrough } = require("node:stream");
const vm = require("node:vm");

const { createApp } = require("../../server");
const { ArgusEventBus } = require("../../src/core/event-bus");
const osintLive = require("../../src/ai/osint-live");
const osintProfiler = require("../../src/ai/osint-profiler");
const osintTruth = require("../../src/ai/osint-truth-engine");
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
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m17-sup-"));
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

describe("M17: TEPEGÖZ SUPREME v2 — Workbench, Phone, Calendar Forensics, 2nd-Hop Scrape, Vault & Cases", () => {
  it("parses TEPEGOZ_WORKBENCH_HTML inline script via vm.Script with zero inline on* handlers and zero innerHTML", () => {
    const scriptMatches = [...TEPEGOZ_WORKBENCH_HTML.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
    assert.equal(scriptMatches.length, 1);
    const scriptBody = scriptMatches[0][1];
    assert.doesNotThrow(() => new vm.Script(scriptBody, { filename: "tepegoz-workbench-inline.js" }));
    assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(TEPEGOZ_WORKBENCH_HTML), false);
    const inlineOnRe = /\bon(?:click|dblclick|change|input|keydown|keyup|keypress|submit|focus|blur|mousedown|mouseup|mouseover|mouseout|load|error)\s*=\s*["']/i;
    assert.equal(inlineOnRe.test(TEPEGOZ_WORKBENCH_HTML), false);
  });

  it("classifies TR and international phone numbers without breaking IP SSRF blocks", () => {
    assert.deepEqual(osintLive.classifyTarget("+90 532 123 45 67"), { type: "phone", value: "+905321234567" });
    assert.deepEqual(osintLive.classifyTarget("05321234567"), { type: "phone", value: "+905321234567" });
    assert.equal(osintLive.classifyTarget("127.0.0.1").type, "blocked");
    assert.equal(osintLive.classifyTarget("0177.0.0.1").type, "blocked");
    assert.equal(osintLive.classifyTarget("2130706433").type, "blocked");
  });

  it("correlates LeakCheck, Sherlock, 2nd-hop scraped links, avatar pHash matches, Wayback, and Google Calendar ICS forensics", () => {
    const baseResult = {
      ok: true,
      target: "alice.dev@gmail.com",
      type: "email",
      facts: [],
      assets: [],
      data: { domain: "gmail.com", mailDns: { mx: ["mx.google.com"], spf: true, dmarc: true }, breaches: { ok: true, count: 0, breaches: [] }, pgp: { ok: true, found: false }, gravatar: { ok: true, found: false } },
    };
    const deep = {
      candidateHandles: { primary: "alice.dev", secondary: null },
      ghunt: {
        ok: true,
        installed: true,
        authRequired: true,
        publicCalendar: {
          found: true,
          timezone: "Europe/Istanbul",
          eventCount: 42,
          earliestDate: "2026-01-01",
          latestDate: "2026-12-01",
          hourlyUtc: [0, 0, 0, 0, 0, 0, 0, 2, 5, 10, 8, 6, 4, 3, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0],
          weekdayEvents: 38,
          weekendEvents: 4,
          locations: [{ location: "Kadıköy, Istanbul", count: 5 }],
          attendeeEmails: ["bob.partner@example.org"],
          sampleEvents: [{ start: "2026-12-01 09:00 UTC", summary: "Sync Meeting", location: "Kadıköy, Istanbul" }],
        },
      },
      leakcheck: { ok: true, found: true, count: 2, fields: ["email", "password"], sources: [{ name: "Collection1", date: "2020-01" }] },
      sherlock: { ok: true, foundCount: 1, found: [{ site: "GitHub", url: "https://github.com/alice.dev", handle: "alice.dev" }] },
      deep_scrape: {
        ok: true,
        scrapedCount: 1,
        pages: [{ site: "GitHub", url: "https://github.com/alice.dev", title: "Alice Dev", description: "Security engineer in Istanbul" }],
        discoveredEmails: ["contact@alice-sec.example"],
        discoveredSocialLinks: [{ fromSite: "GitHub", host: "x.com", url: "https://x.com/alice_sec" }],
        discoveredDomains: ["alice-sec.example"],
      },
      avatar_hash: {
        ok: true,
        avatars: [{ site: "GitHub", url: "https://github.com/a.png", phash: "ff00ff00ff00ff00" }],
        matches: [{ siteA: "GitHub", siteB: "Medium", distance: 2, similarityPct: 97 }],
      },
      wayback_cdx: {
        ok: true,
        snapshotCount: 1,
        snapshots: [{ timestamp: "2024-05-01", original: "https://alice-sec.example", statusCode: "200", archiveUrl: "https://web.archive.org/web/20240501/https://alice-sec.example" }],
      },
    };

    const merged = osintTruth.mergeDeepScanIntoResult(baseResult, deep);
    assert.ok(merged.truthBuckets.verified.some((v) => v.source === "LeakCheck"));
    assert.ok(merged.truthBuckets.verified.some((v) => v.source === "GHunt"));
    assert.ok(merged.truthBuckets.probable.some((p) => p.source === "Sherlock"));
    assert.ok(merged.dossier.opsecAlerts.some((a) => a.severity === "HIGH" && a.title.includes("Takvim")));
    assert.equal(merged.dossier.calendarSummary.eventCount, 42);
    assert.equal(merged.profile.temporal.totalEvents, 42);
    assert.equal(merged.profile.temporal.peakHourUtc, 9);
    assert.ok(merged.profile.identity.discoveredEmails.includes("bob.partner@example.org"));
    assert.ok(merged.profile.identity.discoveredEmails.includes("contact@alice-sec.example"));
    assert.ok(merged.profile.identity.linkedDomains.includes("alice-sec.example"));
    assert.equal(merged.dossier.avatarCorrelations.length, 1);

    const profWithLeak = osintProfiler.buildOsintProfile(merged);
    assert.ok(profWithLeak.evidence.some((e) => e.includes("Takvim")));
  });

  it("seals OSINT API keys with DPAPI, manages cases atomically, and validates EXIF image inputs", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m17-vault-"));
    try {
      const vaultPath = path.join(tmpDir, "keys.json");
      const casesPath = path.join(tmpDir, "cases.json");
      const mockRunner = (act, b64) => (act === "protect" ? `QUFB${b64}` : b64.replace(/^QUFB/, ""));

      const saved = osintTruth.saveOsintApiKey("hibp", "test-secret-api-key-1234", { vaultPath, dpapiRunner: mockRunner });
      assert.equal(saved.ok, true);
      const rawDisk = fs.readFileSync(vaultPath, "utf8");
      assert.equal(rawDisk.includes("test-secret-api-key-1234"), false);
      assert.ok(rawDisk.includes("dpapi:v1:"));

      const listed = osintTruth.listOsintApiKeys({ vaultPath, dpapiRunner: mockRunner });
      assert.equal(listed.providers.hibp.configured, true);
      assert.equal(JSON.stringify(listed).includes("test-secret-api-key-1234"), false);

      const unsealed = osintTruth.loadUnsealedOsintKeys({ vaultPath, dpapiRunner: mockRunner });
      assert.equal(unsealed.hibp, "test-secret-api-key-1234");

      osintTruth.saveCase({ target: "denizkaya1@example.com", type: "email", dossier: { verifiedCount: 4, probableCount: 10, headline: "Test" } }, { casesPath });
      const cases = osintTruth.listCases({ casesPath });
      assert.equal(cases.length, 1);
      assert.equal(cases[0].target, "denizkaya1@example.com");
      const fullCase = osintTruth.getCase(cases[0].caseId, { casesPath });
      assert.equal(fullCase.target, "denizkaya1@example.com");
      osintTruth.deleteCase(cases[0].caseId, { casesPath });
      assert.equal(osintTruth.listCases({ casesPath }).length, 0);

      // Bad magic bytes rejected before spawning Python
      const badExif = await osintTruth.analyzeImageBuffer(Buffer.from("not-an-image"), "bad.txt");
      assert.equal(badExif.ok, false);

      // Valid PNG magic header spawns worker safely
      const fakePng = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 73, 72, 68, 82]);
      const mockSpawn = () => {
        const child = new EventEmitter();
        child.stdout = new PassThrough();
        child.stderr = new PassThrough();
        child.kill = () => {};
        process.nextTick(() => {
          child.stdout.write(JSON.stringify({ ok: true, format: "PNG", width: 10, height: 10, phash: "0000", exifTags: {} }) + "\n");
          child.stdout.end();
          child.emit("close", 0);
        });
        return child;
      };
      const okExif = await osintTruth.analyzeImageBuffer(fakePng, "ok.png", { spawnImpl: mockSpawn });
      assert.equal(okExif.ok, true);
      assert.equal(okExif.format, "PNG");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("serves /tepegoz with strict SHA-256 CSP and enforces demo 403 on all TEPEGOZ SUPREME endpoints", async () => {
    await withTempApp(false, async (port) => {
      const page = await httpReq(port, "GET", "/tepegoz");
      assert.equal(page.status, 200);
      assert.ok(page.text.includes("TEPEGÖZ SUPREME v3"));
      const csp = String(page.headers["content-security-policy"] || "");
      const scriptSrc = (csp.split(";").find((s) => s.includes("script-src")) || "");
      assert.ok(scriptSrc.includes("'sha256-"), `Missing SHA-256 hash in CSP: ${csp}`);
      assert.equal(scriptSrc.includes("'unsafe-inline'"), false);

      const casesRes = await httpReq(port, "GET", "/api/osint/cases");
      assert.equal(casesRes.status, 200);
      const keysRes = await httpReq(port, "GET", "/api/osint/keys");
      assert.equal(keysRes.status, 200);
    });

    await withTempApp(true, async (port) => {
      for (const [m, p] of [
        ["GET", "/tepegoz"],
        ["GET", "/api/osint/cases"],
        ["GET", "/api/osint/keys"],
        ["POST", "/api/osint/exif"],
      ]) {
        const r = await httpReq(port, m, p, m === "POST" ? {} : null);
        assert.equal(r.status, 403, `Expected 403 in demo mode for ${m} ${p}`);
      }
    });
  });

  it("reports multi-language tool inventory (Python, Go, Rust, JS) and correlates Supreme v3 engine findings", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz-v3-"));
    try {
      const vaultPath = path.join(tmpDir, "vault.json");
      const status = osintTruth.getToolsStatus({ vaultPath });
      assert.equal(status.ok, true);
      for (const [key, expectedLang] of [
        ["blackbird", "Python"],
        ["socialscan", "Python"],
        ["social_analyzer", "JS/Py"],
        ["ignorant", "Python"],
        ["mosint", "Go"],
        ["phoneinfoga", "Go"],
        ["dnsx", "Go"],
        ["tlsx", "Go"],
        ["asnmap", "Go"],
        ["cdncheck", "Go"],
        ["gau", "Go"],
        ["findomain", "Rust"],
        ["web_check", "JS"],
      ]) {
        assert.ok(status.tools[key], `Missing tool entry: ${key}`);
        assert.equal(status.tools[key].lang, expectedLang);
        assert.equal(typeof status.tools[key].installed, "boolean");
      }

      const emailCor = osintTruth.correlateTruthFindings({
        target: "denizkaya1@example.com",
        type: "email",
        baseResult: { summary: { displayName: "Deniz Kaya" } },
        deep: {
          blackbird: { found: [{ site: "GitHub", url: "https://github.com/denizkaya" }] },
          socialscan: { found: [{ platform: "GitHub", message: "Registered" }, { platform: "Twitter", message: "Registered" }] },
          social_analyzer: {
            found: [
              { site: "Medium", title: "Deniz Kaya", url: "https://medium.com/@denizkaya", rate: "95%" },
              { site: "TikTok", title: "Deniz Yilmaz", url: "https://tiktok.com/@other", rate: "60%" },
            ],
          },
          mosint: { hits: ["Google Workspace verified", "Breach dump mention"] },
          phone_deep: { ignorantHits: ["[+] snapchat.com"] },
        },
      });
      assert.ok(emailCor.verified.some((v) => v.source === "Blackbird" && v.platform === "GitHub"));
      assert.ok(emailCor.verified.some((v) => v.source === "SocialScan" && v.platform === "Twitter"));
      assert.ok(emailCor.verified.some((v) => v.source === "Mosint"));
      assert.ok(emailCor.verified.some((v) => v.source === "Ignorant"));
      assert.ok(emailCor.probable.some((p) => p.source === "SocialAnalyzer" && p.platform === "Medium"));
      assert.ok(emailCor.collision.some((c) => c.source === "SocialAnalyzer" && c.platform === "TikTok"));

      const domCor = osintTruth.correlateTruthFindings({
        target: "example.com",
        type: "domain",
        baseResult: {},
        deep: {
          domain_arsenal: {
            tls: { cn: "*.example.com", san: ["example.com", "www.example.com"], org: ["Example Inc"], jarm: "29d29d000" },
            dnsxRecords: [{ host: "example.com", a: ["93.184.216.34"], cdn: "cloudflare", asn: "CLOUDFLARE" }],
            gauUrls: ["https://example.com/robots.txt", "https://example.com/api/v1"],
          },
          web_check: {
            ok: true,
            statusCode: 200,
            securityGrade: "C",
            presentHeaders: ["strict-transport-security"],
            missingHeaders: ["content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy"],
            finalUrl: "https://example.com/",
          },
        },
      });
      assert.ok(domCor.verified.some((v) => v.source === "TLSX"));
      assert.ok(domCor.verified.some((v) => v.source === "DNSX" && v.platform === "example.com"));
      assert.ok(domCor.verified.some((v) => v.source === "Web-Check"));
      assert.ok(domCor.probable.some((p) => p.source === "GAU"));

      const alerts = osintTruth.buildOpsecAlerts({
        target: "example.com",
        baseResult: {},
        deep: {
          web_check: {
            ok: true,
            missingHeaders: ["content-security-policy", "x-frame-options", "x-content-type-options"],
          },
        },
      });
      assert.ok(alerts.some((a) => a.title.includes("Eksik HTTP Güvenlik")));

      // runWebCheckStage rejects private SSRF targets and grades public HTTP headers
      const ssrf = await osintTruth.runWebCheckStage("http://127.0.0.1:4545");
      assert.equal(ssrf.ok, false);

      const mockHeaders = new Map([
        ["strict-transport-security", "max-age=31536000"],
        ["content-security-policy", "default-src 'self'"],
        ["x-frame-options", "DENY"],
        ["x-content-type-options", "nosniff"],
        ["referrer-policy", "strict-origin"],
        ["server", "nginx"],
      ]);
      const mockFetch = async (url) => {
        if (url.endsWith("/robots.txt")) {
          return { ok: true, status: 200, text: async () => "User-agent: *\nDisallow: /admin\n" };
        }
        if (url.endsWith("/.well-known/security.txt")) {
          return { ok: true, status: 200, text: async () => "Contact: mailto:sec@example.com\n" };
        }
        return {
          ok: true,
          status: 200,
          url: "https://example.com/",
          headers: { get: (k) => mockHeaders.get(String(k).toLowerCase()) || null },
        };
      };
      const wcRes = await osintTruth.runWebCheckStage("example.com", mockFetch);
      assert.equal(wcRes.ok, true);
      assert.equal(wcRes.securityGrade, "A");
      assert.equal(wcRes.securityTxtFound, true);
      assert.deepEqual(wcRes.robotsDisallow, ["Disallow: /admin"]);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
