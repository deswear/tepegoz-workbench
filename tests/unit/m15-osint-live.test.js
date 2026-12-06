"use strict";

const { describe, it, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");

const osintLive = require("../../src/ai/osint-live");
const osintProfiler = require("../../src/ai/osint-profiler");
const taint = require("../../src/ai/taint");
const { TEPEGOZ_OSINT_HTML } = require("../../src/api/tepegoz-workbench");
const { createApp } = require("../../server");
const { ArgusEventBus } = require("../../src/core/event-bus");

function makeJsonResponse(status, data) {
  const text = JSON.stringify(data);
  return {
    ok: status >= 200 && status < 300,
    status,
    text: async () => text,
    json: async () => data,
  };
}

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
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m15-live-"));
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
    enableDesktopShortcut: false,
    enableInstanceLock: false,
  });
  await app.start();
  try {
    await fn(app.getPort());
  } finally {
    if (prevDemo === undefined) delete process.env.ARGUS_DEMO_MODE;
    else process.env.ARGUS_DEMO_MODE = prevDemo;
    await app.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

describe("M15: Live OSINT Lookup Engine, SSRF Guards, Taint & PWA", () => {
  beforeEach(() => {
    osintLive._resetForTests();
  });

  it("classifies valid targets and blocks private/loopback/octal/metadata SSRF targets", () => {
    assert.deepEqual(osintLive.classifyTarget("1.1.1.1"), { type: "ip", value: "1.1.1.1" });
    assert.deepEqual(osintLive.classifyTarget("https://Sub.Example.COM/path?x=1"), {
      type: "domain",
      value: "sub.example.com",
    });
    assert.deepEqual(osintLive.classifyTarget("Alice@Example.com"), {
      type: "email",
      value: "alice@example.com",
      domain: "example.com",
    });
    assert.deepEqual(osintLive.classifyTarget("cve-2024-3094"), {
      type: "cve",
      value: "CVE-2024-3094",
    });
    assert.deepEqual(osintLive.classifyTarget("@torvalds"), {
      type: "username",
      value: "torvalds",
    });
    assert.deepEqual(osintLive.classifyTarget("open source threat intel"), {
      type: "query",
      value: "open source threat intel",
    });

    for (const blocked of [
      "127.0.0.1",
      "192.168.1.1",
      "10.0.0.1",
      "169.254.169.254",
      "0177.0.0.1",
      "0x7f000001",
      "localhost",
      "admin@localhost",
      "http://metadata.google.internal/computeMetadata",
    ]) {
      const cls = osintLive.classifyTarget(blocked);
      assert.equal(cls.type, "blocked", `Expected ${blocked} to be blocked, got ${cls.type}`);
    }
    assert.equal(osintLive.classifyTarget("").type, "invalid");
  });

  it("runs mocked IP lookup (RDAP + ipwho.is + PTR)", async () => {
    const mockFetch = async (url) => {
      if (url === "https://rdap.org/ip/1.1.1.1") {
        return makeJsonResponse(200, {
          handle: "1.1.1.0 - 1.1.1.255",
          name: "APNIC-LABS",
          country: "AU",
          startAddress: "1.1.1.0",
          endAddress: "1.1.1.255",
          status: ["active"],
          events: [{ eventAction: "registration", eventDate: "2011-08-10T00:00:00Z" }],
        });
      }
      if (url === "https://ipwho.is/1.1.1.1") {
        return makeJsonResponse(200, {
          success: true,
          country: "Australia",
          country_code: "AU",
          region: "Queensland",
          city: "Brisbane",
          connection: { asn: 13335, org: "Cloudflare, Inc.", isp: "Cloudflare, Inc." },
          timezone: { id: "Australia/Brisbane" },
        });
      }
      throw new Error(`Unexpected URL: ${url}`);
    };
    const mockDns = { reverse: async () => ["one.one.one.one"] };

    const res = await osintLive.runLiveOsintLookup("1.1.1.1", {
      fetchFn: mockFetch,
      dnsImpl: mockDns,
    });
    assert.equal(res.ok, true);
    assert.equal(res.type, "ip");
    assert.equal(res.data.rdap.name, "APNIC-LABS");
    assert.equal(res.data.geo.asn, 13335);
    assert.deepEqual(res.data.ptr.hostnames, ["one.one.one.one"]);
    assert.ok(res.summaryLines.some((l) => l.includes("AS13335")));
    assert.ok(res.summaryLines.some((l) => l.includes("one.one.one.one")));
  });

  it("runs mocked domain lookup (DNS + SPF/DMARC + RDAP + crt.sh + Wayback)", async () => {
    const mockFetch = async (url) => {
      if (url === "https://rdap.org/domain/example.com") {
        return makeJsonResponse(200, {
          status: ["client transfer prohibited"],
          entities: [{ roles: ["registrar"], vcardArray: ["vcard", [["fn", {}, "text", "Example Registrar"]]] }],
          events: [
            { eventAction: "registration", eventDate: "1995-08-14T04:00:00Z" },
            { eventAction: "expiration", eventDate: "2027-08-13T04:00:00Z" },
          ],
          nameservers: [{ ldhName: "a.iana-servers.net" }],
        });
      }
      if (url === "https://crt.sh/?q=%25.example.com&output=json") {
        return makeJsonResponse(200, [
          { name_value: "www.example.com\n*.example.com", issuer_name: "C=US, O=DigiCert Inc" },
          { name_value: "api.example.com", issuer_name: "C=US, O=Let's Encrypt" },
        ]);
      }
      if (url === "https://archive.org/wayback/available?url=example.com") {
        return makeJsonResponse(200, {
          archived_snapshots: {
            closest: {
              available: true,
              url: "https://web.archive.org/web/20260101000000/http://example.com/",
              timestamp: "20260101000000",
            },
          },
        });
      }
      throw new Error(`Unexpected URL: ${url}`);
    };
    const mockDns = {
      resolve4: async () => ["93.184.216.34"],
      resolve6: async () => ["2606:2800:220:1:248:1893:25c8:1946"],
      resolveNs: async () => ["a.iana-servers.net"],
      resolveMx: async () => [{ exchange: "mail.example.com", priority: 10 }],
      resolveTxt: async (host) =>
        host.startsWith("_dmarc.") ? [["v=DMARC1; p=reject"]] : [["v=spf1 -all"]],
    };

    const res = await osintLive.runLiveOsintLookup("example.com", {
      fetchFn: mockFetch,
      dnsImpl: mockDns,
    });
    assert.equal(res.ok, true);
    assert.equal(res.type, "domain");
    assert.deepEqual(res.data.dns.a, ["93.184.216.34"]);
    assert.equal(res.data.dns.spf, "v=spf1 -all");
    assert.equal(res.data.dns.dmarc, "v=DMARC1; p=reject");
    assert.equal(res.data.rdap.registrar, "Example Registrar");
    assert.equal(res.data.crtsh.totalCerts, 2);
    assert.ok(res.data.crtsh.subdomains.includes("api.example.com"));
    assert.equal(res.data.wayback.available, true);
  });

  it("runs mocked email, CVE, and @username lookups", async () => {
    const mockFetch = async (url) => {
      if (url.startsWith("https://gravatar.com/") && !url.endsWith("/torvalds.json")) {
        return makeJsonResponse(200, {
          entry: [{ displayName: "Alice", profileUrl: "https://gravatar.com/alice" }],
        });
      }
      if (url === "https://gravatar.com/torvalds.json") {
        return makeJsonResponse(404, {});
      }
      if (url === "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-3094") {
        return makeJsonResponse(200, {
          vulnerabilities: [
            {
              cve: {
                id: "CVE-2024-3094",
                published: "2024-03-29T17:15:00.000",
                vulnStatus: "Analyzed",
                descriptions: [{ lang: "en", value: "Malicious code discovered in upstream xz tarballs." }],
                metrics: { cvssMetricV31: [{ cvssData: { baseScore: 10.0, baseSeverity: "CRITICAL" } }] },
              },
            },
          ],
        });
      }
      if (url === "https://api.github.com/users/torvalds") {
        return makeJsonResponse(200, { login: "torvalds", name: "Linus Torvalds", html_url: "https://github.com/torvalds", public_repos: 9 });
      }
      if (url.includes("gitlab.com")) return makeJsonResponse(200, []);
      if (url.includes("hacker-news.firebaseio.com")) return makeJsonResponse(200, null);
      if (url.includes("keybase.io")) return makeJsonResponse(200, { them: [null] });
      if (url.includes("reddit.com")) return makeJsonResponse(404, {});
      throw new Error(`Unexpected URL: ${url}`);
    };
    const mockDns = {
      resolveMx: async () => [{ exchange: "mx.example.com", priority: 10 }],
      resolveTxt: async () => [["v=spf1 -all"]],
    };

    const emailRes = await osintLive.runLiveOsintLookup("alice@example.com", { fetchFn: mockFetch, dnsImpl: mockDns });
    assert.equal(emailRes.ok, true);
    assert.equal(emailRes.type, "email");
    assert.equal(emailRes.data.gravatar.found, true);

    const cveRes = await osintLive.runLiveOsintLookup("CVE-2024-3094", { fetchFn: mockFetch });
    assert.equal(cveRes.ok, true);
    assert.equal(cveRes.type, "cve");
    assert.equal(cveRes.data.nvd.cvssScore, 10);
    assert.equal(cveRes.data.nvd.cvssSeverity, "CRITICAL");

    const userRes = await osintLive.runLiveOsintLookup("@torvalds", { fetchFn: mockFetch });
    assert.equal(userRes.ok, true);
    assert.equal(userRes.type, "username");
    assert.equal(userRes.data.foundCount, 1);
    assert.equal(userRes.data.platforms.find((p) => p.platform === "GitHub").found, true);
    assert.equal(userRes.data.platforms.find((p) => p.platform === "Reddit").found, false);
  });

  it("never calls fetch or dns for SSRF-blocked targets", async () => {
    let called = false;
    const failIfCalled = async () => {
      called = true;
      throw new Error("Should never be called");
    };
    for (const target of ["127.0.0.1", "192.168.1.1", "0177.0.0.1", "localhost", "169.254.169.254"]) {
      const res = await osintLive.runLiveOsintLookup(target, {
        fetchFn: failIfCalled,
        dnsImpl: { reverse: failIfCalled, resolve4: failIfCalled },
        reachRunner: failIfCalled,
      });
      assert.equal(res.ok, false);
      assert.equal(res.error.code, "BAD_INPUT");
    }
    assert.equal(called, false);
  });

  it("enforces HTTP /api/osint/lookup SSRF rejection, demo 403, taint mark, and OSINT surface controls", async () => {
    assert.equal(taint.UNTRUSTED_SOURCE_TOOLS.has("osint_lookup"), true);
    assert.match(TEPEGOZ_OSINT_HTML, /id="supInput"/);
    assert.match(TEPEGOZ_OSINT_HTML, /\/api\/osint\/lookup/);

    await withTempApp(false, async (port) => {
      const blocked = await httpReq(port, "GET", "/api/osint/lookup?target=127.0.0.1");
      assert.equal(blocked.status, 400);
      assert.equal(blocked.json.ok, false);
      assert.equal(blocked.json.error.code, "BAD_INPUT");
    });

    await withTempApp(true, async (port) => {
      const demo = await httpReq(port, "POST", "/api/osint/lookup", { target: "1.1.1.1" });
      assert.equal(demo.status, 403);
      assert.equal(demo.json.demo, true);
    });
  });

  it("extracts ARTEX-style enrichment facts, pivotable assets, and domain reverse PTR records", async () => {
    const mockFetch = async (url) => {
      if (url.startsWith("https://rdap.org/domain/")) {
        return makeJsonResponse(200, {
          entities: [{ roles: ["registrar"], vcardArray: ["vcard", [["fn", {}, "text", "Example Registrar"]]] }],
          events: [{ eventAction: "registration", eventDate: "1995-08-14T04:00:00Z" }],
          nameservers: [{ ldhName: "ns1.example.com" }],
        });
      }
      if (url.startsWith("https://crt.sh/")) {
        return makeJsonResponse(200, [{ name_value: "portal.example.com", issuer_name: "O=Let's Encrypt" }]);
      }
      if (url.startsWith("https://archive.org/")) {
        return makeJsonResponse(200, { archived_snapshots: {} });
      }
      if (url === "https://rdap.org/ip/1.1.1.1") {
        return makeJsonResponse(200, { handle: "APNIC", name: "APNIC-LABS", country: "AU" });
      }
      if (url === "https://ipwho.is/1.1.1.1") {
        return makeJsonResponse(200, {
          success: true,
          country: "Australia",
          city: "Brisbane",
          connection: { asn: 13335, org: "Cloudflare, Inc." },
        });
      }
      if (url === "https://api.github.com/users/torvalds") {
        return makeJsonResponse(200, { login: "torvalds", name: "Linus Torvalds", html_url: "https://github.com/torvalds", public_repos: 9 });
      }
      if (url.includes("gitlab.com")) return makeJsonResponse(200, []);
      if (url.includes("hacker-news.firebaseio.com")) return makeJsonResponse(200, null);
      if (url.includes("keybase.io")) return makeJsonResponse(200, { them: [null] });
      if (url.includes("reddit.com")) return makeJsonResponse(404, {});
      throw new Error(`Unexpected URL: ${url}`);
    };
    const mockDns = {
      resolve4: async () => ["93.184.216.34"],
      resolve6: async () => [],
      resolveNs: async () => ["ns1.example.com"],
      resolveMx: async () => [{ exchange: "mail.example.com", priority: 10 }],
      resolveTxt: async () => [["v=spf1 -all"]],
      reverse: async (ip) => (ip === "93.184.216.34" ? ["edge.example.com"] : ["one.one.one.one"]),
    };

    const domRes = await osintLive.runLiveOsintLookup("example.com", { fetchFn: mockFetch, dnsImpl: mockDns });
    assert.equal(domRes.ok, true);
    assert.deepEqual(domRes.data.dns.ptr, [{ ip: "93.184.216.34", hostnames: ["edge.example.com"] }]);
    assert.ok(domRes.facts.some((f) => f.source === "reverse-dns" && f.text.includes("edge.example.com")));
    assert.ok(domRes.assets.some((a) => a.type === "ip" && a.value === "93.184.216.34" && a.pivotable === true));
    assert.ok(domRes.assets.some((a) => a.type === "subdomain" && a.value === "edge.example.com" && a.pivotable === true));
    assert.ok(domRes.assets.some((a) => a.type === "subdomain" && a.value === "portal.example.com" && a.pivotable === true));

    const ipRes = await osintLive.runLiveOsintLookup("1.1.1.1", { fetchFn: mockFetch, dnsImpl: mockDns });
    assert.equal(ipRes.ok, true);
    assert.ok(ipRes.facts.some((f) => f.source === "geo" && f.text.includes("AS13335")));
    assert.ok(ipRes.assets.some((a) => a.type === "asn" && a.value.includes("AS13335") && a.pivotable === false));
    assert.ok(ipRes.assets.some((a) => a.type === "subdomain" && a.value === "one.one.one.one" && a.pivotable === true));

    const userRes = await osintLive.runLiveOsintLookup("@torvalds", { fetchFn: mockFetch });
    assert.equal(userRes.ok, true);
    assert.ok(userRes.facts.some((f) => f.source === "profile" && f.text.includes("GitHub")));
    assert.ok(userRes.assets.some((a) => a.type === "profile" && a.value === "GitHub:torvalds" && a.pivotable === false));
  });

  it("embeds OSINT workspace, asset graph, and evidence dossier in TEPEGOZ_OSINT_HTML", () => {
    assert.match(TEPEGOZ_OSINT_HTML, /<title>[^<]*TEPEGÖZ/i);
    for (const token of [
      "supInput",
      "supGraphSvg",
      "/api/osint/lookup",
      "/api/osint/deep-scan",
      'data-tepegoz-surface="osint"',
    ]) {
      assert.ok(TEPEGOZ_OSINT_HTML.includes(token), `TEPEGOZ_OSINT_HTML missing ${token}`);
    }
  });

  it("never issues reverse PTR queries or pivotable assets for private/loopback/metadata A/AAAA records", async () => {
    const reverseCalls = [];
    const mockFetch = async () => ({
      ok: true,
      status: 200,
      text: async () => JSON.stringify([]),
    });
    const mockDns = {
      resolve4: async () => ["127.0.0.1", "192.168.1.5", "10.0.0.1", "169.254.169.254", "93.184.216.34"],
      resolve6: async () => ["::1", "fe80::1"],
      resolveNs: async () => [],
      resolveMx: async () => [],
      resolveTxt: async () => [],
      reverse: async (ip) => {
        reverseCalls.push(ip);
        return ["edge.rebind.example"];
      },
    };

    const res = await osintLive.runLiveOsintLookup("rebind.example", { fetchFn: mockFetch, dnsImpl: mockDns });
    assert.equal(res.ok, true);
    assert.deepEqual(reverseCalls, ["93.184.216.34"]);
    assert.deepEqual(res.data.dns.ptr, [{ ip: "93.184.216.34", hostnames: ["edge.rebind.example"] }]);

    const ipAssets = res.assets.filter((a) => a.type === "ip");
    for (const priv of ["127.0.0.1", "192.168.1.5", "10.0.0.1", "169.254.169.254", "::1", "fe80::1"]) {
      const entry = ipAssets.find((a) => a.value === priv);
      assert.ok(entry, `Missing IP asset for ${priv}`);
      assert.equal(entry.pivotable, false, `Expected pivotable=false for ${priv}`);
    }
    const pubEntry = ipAssets.find((a) => a.value === "93.184.216.34");
    assert.ok(pubEntry);
    assert.equal(pubEntry.pivotable, true);
  });

  it("classifies deepweb targets, generates pivotLinks, and enriches IP/Domain/Email/Username/DeepWeb with CTI & deep-web sources", async () => {
    assert.deepEqual(osintLive.classifyTarget("deepweb:acme"), { type: "deepweb", value: "acme" });
    assert.deepEqual(osintLive.classifyTarget("darkweb:ransomware"), { type: "deepweb", value: "ransomware" });
    assert.deepEqual(osintLive.classifyTarget("zero-day exploit", "deepweb"), { type: "deepweb", value: "zero-day exploit" });
    assert.equal(osintLive.classifyTarget("deepweb:localhost").type, "blocked");

    const domainPivots = osintLive.buildPivotLinks("domain", "example.com");
    assert.ok(domainPivots.some((p) => p.url.includes("ahmia.fi")));
    assert.ok(domainPivots.some((p) => p.url.includes("shodan.io")));

    const mockFetch = async (url) => {
      if (url === "https://rdap.org/ip/1.1.1.1") return makeJsonResponse(200, { handle: "APNIC", name: "APNIC-LABS", country: "AU" });
      if (url === "https://ipwho.is/1.1.1.1") return makeJsonResponse(200, { success: true, country: "Australia", connection: { asn: 13335, org: "Cloudflare" } });
      if (url === "https://internetdb.shodan.io/1.1.1.1" || url === "https://internetdb.shodan.io/93.184.216.34") {
        return makeJsonResponse(200, { ports: [80, 443], cpes: ["cpe:/a:cloudflare:cloudflare"], vulns: ["CVE-2024-3094"], hostnames: ["edge.example.com"], tags: ["cdn"] });
      }
      if (url.startsWith("https://stat.ripe.net/")) {
        return makeJsonResponse(200, { data: { resource: "1.1.1.0/24", announced: true, asns: [{ asn: 13335, holder: "CLOUDFLARENET" }], block: { name: "IANA" } } });
      }
      if (url.startsWith("https://otx.alienvault.com/")) {
        return makeJsonResponse(200, { pulse_info: { count: 2, pulses: [{ name: "Suspicious Scanner" }] } });
      }
      if (url.startsWith("https://rdap.org/domain/")) return makeJsonResponse(200, { entities: [], events: [], nameservers: [] });
      if (url.startsWith("https://crt.sh/")) return makeJsonResponse(200, []);
      if (url.startsWith("https://archive.org/")) return makeJsonResponse(200, { archived_snapshots: {} });
      if (url.startsWith("https://api.ransomware.live/")) {
        return makeJsonResponse(200, [{ victim: "Acme Corp", group: "lockbit", attackdate: "2026-10-06", country: "US", activity: "Tech", claim_url: "http://exampleonion.onion/post/1" }]);
      }
      if (url.startsWith("https://api.xposedornot.com/")) {
        return makeJsonResponse(200, { breaches: [["Adobe", "Dropbox"]] });
      }
      if (url.startsWith("https://keys.openpgp.org/")) {
        return { ok: true, status: 200, text: async () => "-----BEGIN PGP PUBLIC KEY BLOCK-----" };
      }
      if (url.startsWith("https://gravatar.com/")) return makeJsonResponse(404, {});
      if (url.startsWith("https://api.openalex.org/")) {
        return makeJsonResponse(200, { meta: { count: 12 }, results: [{ display_name: "Zero-Day OSINT", publication_year: 2026, cited_by_count: 5, doi: "https://doi.org/10.1000/test" }] });
      }
      if (url.startsWith("https://api.crossref.org/")) {
        return makeJsonResponse(200, { message: { "total-results": 4, items: [{ title: ["Threat Paper"], DOI: "10.1000/abc", URL: "https://doi.org/10.1000/abc" }] } });
      }
      if (url.startsWith("https://www.wikidata.org/")) {
        return makeJsonResponse(200, { search: [{ id: "Q123", label: "Acme", description: "Fictional company", concepturi: "https://www.wikidata.org/entity/Q123" }] });
      }
      if (url.startsWith("https://api.github.com/search/repositories")) {
        return makeJsonResponse(200, { total_count: 3, items: [{ full_name: "acme/osint-kit", stargazers_count: 42, description: "Recon toolkit", html_url: "https://github.com/acme/osint-kit" }] });
      }
      if (url.startsWith("https://public.api.bsky.app/")) return makeJsonResponse(200, { handle: "alice.bsky.social", displayName: "Alice" });
      if (url.startsWith("https://dev.to/")) return makeJsonResponse(200, { username: "alice", name: "Alice Dev" });
      if (url.startsWith("https://huggingface.co/")) return makeJsonResponse(200, { user: "alice", fullname: "Alice AI", numModels: 2 });
      if (url.startsWith("https://mastodon.social/")) return makeJsonResponse(200, { username: "alice", acct: "alice", url: "https://mastodon.social/@alice" });
      if (url.startsWith("https://lichess.org/")) return makeJsonResponse(200, { id: "alice", username: "Alice" });
      if (url.startsWith("https://api.chess.com/")) return makeJsonResponse(200, { username: "alice", country: "https://api.chess.com/pub/country/TR" });
      if (url.startsWith("https://registry.npmjs.org/")) return makeJsonResponse(200, { total: 2 });
      return makeJsonResponse(404, {});
    };
    const mockDns = {
      resolve4: async () => ["93.184.216.34"],
      resolve6: async () => [],
      resolveNs: async () => ["ns1.example.com"],
      resolveMx: async () => [{ exchange: "mx.example.com", priority: 10 }],
      resolveTxt: async () => [["v=spf1 -all"]],
      resolveCaa: async () => [{ issue: "letsencrypt.org" }],
      reverse: async () => ["one.one.one.one"],
    };

    const ipRes = await osintLive.runLiveOsintLookup("1.1.1.1", { fetchFn: mockFetch, dnsImpl: mockDns });
    assert.deepEqual(ipRes.data.shodan.ports, [80, 443]);
    assert.equal(ipRes.data.ripestat.resource, "1.1.1.0/24");
    assert.equal(ipRes.data.otx.pulseCount, 2);
    assert.ok(ipRes.assets.some((a) => a.type === "cve" && a.value === "CVE-2024-3094" && a.pivotable === true));
    assert.ok(Array.isArray(ipRes.pivotLinks) && ipRes.pivotLinks.length > 0);
    assert.equal(ipRes.profile.archetype, "Kurumsal / Altyapı Varlığı");

    const domRes = await osintLive.runLiveOsintLookup("acme.example", { fetchFn: mockFetch, dnsImpl: mockDns });
    assert.deepEqual(domRes.data.dns.caa, ["letsencrypt.org"]);
    assert.equal(domRes.data.shodan.ip, "93.184.216.34");
    assert.equal(domRes.data.ransomware.count, 1);

    const emailRes = await osintLive.runLiveOsintLookup("alice@example.com", { fetchFn: mockFetch, dnsImpl: mockDns });
    assert.equal(emailRes.data.breaches.found, true);
    assert.deepEqual(emailRes.data.breaches.breaches, ["Adobe", "Dropbox"]);
    assert.equal(emailRes.data.pgp.found, true);

    const userRes = await osintLive.runLiveOsintLookup("@alice", { fetchFn: mockFetch, dnsImpl: mockDns });
    assert.equal(userRes.data.platforms.length, 24);
    assert.equal(userRes.data.foundCount, 7);

    const deepRes = await osintLive.runLiveOsintLookup("deepweb:acme", {
      fetchFn: mockFetch,
      reachRunner: async () => ({ ok: true, backend: "exa", items: [{ title: "Acme Leak Report", url: "https://example.com/report" }] }),
    });
    assert.equal(deepRes.ok, true);
    assert.equal(deepRes.type, "deepweb");
    assert.equal(deepRes.data.ransomware.count, 1);
    assert.equal(deepRes.data.openalex.count, 12);
    assert.equal(deepRes.data.crossref.count, 4);
    assert.equal(deepRes.data.wikidata.items[0].id, "Q123");
    assert.equal(deepRes.data.githubRepos.totalCount, 3);
    assert.ok(deepRes.assets.some((a) => a.type === "darknet"));
    assert.ok(deepRes.pivotLinks.some((p) => p.url.includes("ahmia.fi")));
  });

  it("embeds deepweb selector and neural profiler SVG in TEPEGOZ_OSINT_HTML", () => {
    for (const token of ['deepweb:', "supNeuralSvg", "supGraphSvg", "paneNeural"]) {
      assert.ok(TEPEGOZ_OSINT_HTML.includes(token), `TEPEGOZ_OSINT_HTML missing ${token}`);
    }
  });

  it("classifies bare handles as username and runs 8-12-6 MLP neural profiler + 24-platform 2nd-hop behavioral enrichment", async () => {
    assert.deepEqual(osintLive.classifyTarget("torvalds"), { type: "username", value: "torvalds" });
    assert.deepEqual(osintLive.classifyTarget("open source threat intel"), { type: "query", value: "open source threat intel" });
    assert.equal(osintLive.classifyTarget("localhost").type, "blocked");

    const nn = osintProfiler.runNeuralProfiler({
      developer: 0.9,
      social: 0.2,
      academicCorp: 0.1,
      deepwebSignal: 0.05,
      exposure: 0.05,
      opsec: 0.6,
      activityVelocity: 0.7,
      crossLink: 0.7,
    });
    assert.equal(nn.inputLayer.length, 8);
    assert.equal(nn.hiddenLayer.length, 12);
    assert.equal(nn.outputLayer.length, 6);
    assert.ok(nn.hiddenLayer.every((h) => h.activation >= 0));
    const probSum = nn.outputLayer.reduce((acc, o) => acc + o.probability, 0);
    assert.ok(Math.abs(probSum - 1.0) <= 0.002, `Expected softmax sum ~1.0, got ${probSum}`);
    assert.equal(nn.topClass.label, "Yazılım / Sistem Mimarı");

    const riskProfile = osintProfiler.buildOsintProfile({
      type: "domain",
      target: "vuln.example",
      facts: [],
      assets: [],
      data: {
        dns: { a: ["1.2.3.4"], spf: null, dmarc: null },
        shodan: { ok: true, ports: [22, 80, 443, 3389], vulns: ["CVE-2024-1", "CVE-2024-2", "CVE-2024-3"] },
        otx: { ok: true, pulseCount: 15, pulses: ["Botnet"] },
        ransomware: { ok: true, count: 2, items: [{ victim: "Vuln", group: "lockbit" }] },
      },
    });
    assert.ok(riskProfile.scores.exposure >= 75);
    assert.equal(riskProfile.archetype, "Yüksek Maruziyet / Kritik Risk");

    const multiPortIpProfile = osintProfiler.buildOsintProfile({
      type: "ip",
      target: "1.1.1.1",
      facts: [],
      assets: [],
      data: {
        geo: { ok: true, country: "Australia", asn: 13335, org: "Cloudflare" },
        rdap: { ok: true, name: "APNIC-LABS" },
        ripestat: { ok: true, announced: true, asns: [{ asn: 13335, holder: "CLOUDFLARENET" }] },
        shodan: { ok: true, ports: [21, 22, 53, 80, 443, 8080, 8443, 9000, 9090, 9443, 5000], vulns: [] },
      },
    });
    assert.equal(multiPortIpProfile.archetype, "Kurumsal / Altyapı Varlığı");

    const mockFetch = async (url) => {
      if (url === "https://api.github.com/users/torvalds") {
        return makeJsonResponse(200, {
          login: "torvalds",
          name: "Linus Torvalds",
          company: "Linux Foundation",
          location: "Portland, OR",
          blog: "https://kernel.org",
          bio: "Creator of Linux and Git",
          public_repos: 9,
          followers: 200000,
          html_url: "https://github.com/torvalds",
          created_at: "2011-09-03T15:26:22Z",
        });
      }
      if (url.startsWith("https://api.github.com/users/torvalds/repos")) {
        return makeJsonResponse(200, [
          { name: "linux", full_name: "torvalds/linux", language: "C", stargazers_count: 180000, updated_at: "2026-12-01T10:00:00Z", html_url: "https://github.com/torvalds/linux" },
          { name: "subsurface", full_name: "torvalds/subsurface", language: "C++", stargazers_count: 2800, updated_at: "2026-11-28T10:00:00Z", html_url: "https://github.com/torvalds/subsurface" },
        ]);
      }
      if (url.startsWith("https://api.github.com/users/torvalds/events/public")) {
        return makeJsonResponse(200, [
          {
            type: "PushEvent",
            created_at: "2026-12-01T18:15:00Z",
            payload: { commits: [{ author: { name: "Linus Torvalds", email: "torvalds@linux-foundation.org" } }] },
          },
          {
            type: "PushEvent",
            created_at: "2026-12-02T18:45:00Z",
            payload: { commits: [{ author: { name: "Linus Torvalds", email: "torvalds@linux-foundation.org" } }] },
          },
        ]);
      }
      if (url.startsWith("https://www.reddit.com/user/torvalds/submitted.json")) {
        return makeJsonResponse(200, {
          data: {
            children: [
              { data: { subreddit: "linux", created_utc: 1733076000 } },
              { data: { subreddit: "kernel", created_utc: 1733162400 } },
            ],
          },
        });
      }
      if (url.startsWith("https://api.xposedornot.com/v1/check-email/torvalds%40linux-foundation.org")) {
        return makeJsonResponse(200, { breaches: [["LinuxOrgLeak"]] });
      }
      if (url.startsWith("https://keys.openpgp.org/vks/v1/by-email/torvalds%40linux-foundation.org")) {
        return { ok: true, status: 200, text: async () => "-----BEGIN PGP PUBLIC KEY BLOCK-----" };
      }
      if (url === "https://rdap.org/domain/kernel.org") {
        return makeJsonResponse(200, { ldhName: "kernel.org", entities: [{ roles: ["registrar"], vcardArray: ["vcard", [["fn", {}, "text", "Gandi SAS"]]] }] });
      }
      if (url.startsWith("https://huggingface.co/")) return makeJsonResponse(200, { user: "torvalds", fullname: "Linus", numModels: 1 });
      if (url.startsWith("https://registry.npmjs.org/")) return makeJsonResponse(200, { total: 4 });
      if (url.startsWith("https://api.github.com/search/repositories")) {
        return makeJsonResponse(200, { total_count: 100, items: [{ full_name: "torvalds/linux", stargazers_count: 180000, html_url: "https://github.com/torvalds/linux" }] });
      }
      if (url.startsWith("https://www.wikidata.org/")) {
        return makeJsonResponse(200, { search: [{ id: "Q34253", label: "Linus Torvalds", description: "Finnish-American software engineer" }] });
      }
      if (url.startsWith("https://api.openalex.org/")) {
        return makeJsonResponse(200, { meta: { count: 2 }, results: [{ display_name: "Linux Kernel", publication_year: 2020, cited_by_count: 50 }] });
      }
      return makeJsonResponse(404, {});
    };

    const mockDns = {
      resolve4: async () => ["145.40.73.55"],
      resolve6: async () => [],
      resolveNs: async () => ["ns1.kernel.org"],
      resolveMx: async () => [{ exchange: "mail.kernel.org", priority: 10 }],
      resolveTxt: async () => [["v=spf1 -all"]],
      resolveCaa: async () => [],
      reverse: async () => [],
    };

    const res = await osintLive.runLiveOsintLookup("torvalds", {
      fetchFn: mockFetch,
      dnsImpl: mockDns,
      reachRunner: async () => ({ ok: true, backend: "exa", items: [{ title: "Linus Bio", url: "https://kernel.org" }] }),
    });
    assert.equal(res.ok, true);
    assert.equal(res.type, "username");
    assert.equal(res.data.platforms.length, 24);
    assert.ok(res.data.activity);
    assert.ok(res.data.activity.techStack.some((t) => t.language === "C"));
    assert.equal(res.data.activity.hourlyUtc[18], 4);
    assert.ok(res.data.activity.discoveredEmails.includes("torvalds@linux-foundation.org"));
    assert.ok(res.data.activity.topSubreddits.some((s) => s.name === "linux"));
    assert.ok(res.data.secondHop);
    assert.equal(res.data.secondHop.emailIntel.email, "torvalds@linux-foundation.org");
    assert.equal(res.data.secondHop.emailIntel.breachCount, 1);
    assert.equal(res.data.secondHop.emailIntel.pgpFound, true);
    assert.equal(res.data.secondHop.domainIntel.domain, "kernel.org");
    assert.equal(res.data.secondHop.domainIntel.spf, true);
    assert.ok(res.data.deepweb);
    assert.equal(res.data.deepweb.githubRepos.totalCount, 100);
    assert.equal(res.data.deepweb.wikidata.items[0].id, "Q34253");
    assert.ok(res.profile);
    assert.ok(res.profile.temporal);
    assert.equal(res.profile.temporal.peakHourUtc, 18);
    assert.ok(res.neuralNetwork);
    assert.equal(res.neuralNetwork.outputLayer.length, 6);
    assert.equal(res.profile.archetype, "Yazılım / Sistem Mimarı");
    assert.ok(res.profile.identity.displayNames.includes("Linus Torvalds"));
    assert.ok(res.profile.identity.orgs.includes("Linux Foundation"));
    assert.ok(res.assets.some((a) => a.type === "email" && a.value === "torvalds@linux-foundation.org"));
  });
});
