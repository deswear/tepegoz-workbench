"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const vm = require("node:vm");

const { createApp } = require("../../server");
const { ArgusEventBus } = require("../../src/core/event-bus");
const aiddCryptoRegistry = require("../../src/ai/aidd-crypto-registry");
const aiddSanctions = require("../../src/ai/aidd-sanctions");
const { buildHtmlCsp } = require("../../src/api/router");
const { TEPEGOZ_WORKBENCH_HTML } = require("../../src/api/tepegoz-workbench");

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
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m26-cr-"));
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
    if (typeof aiddCryptoRegistry._setFetchImplForTests === "function") {
      aiddCryptoRegistry._setFetchImplForTests(null);
    }
    await app.stop().catch(() => {});
    if (prevDemo === undefined) delete process.env.ARGUS_DEMO_MODE;
    else process.env.ARGUS_DEMO_MODE = prevDemo;
    aiddSanctions._clearIndexCache();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function makeJsonResp(obj, status = 200) {
  const txt = JSON.stringify(obj);
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => "application/json" },
    text: async () => txt,
    json: async () => obj,
  };
}

const TORNADO_ETH = "0x8589427373d6d84e98730d7795d8f6f8731fda16";
const ETH_CLEAN = "0x1111111111111111111111111111111111111111";
const ETH_HOP1_TARGET = "0x2222222222222222222222222222222222222222";
const ETH_HOP2_TARGET = "0x3333333333333333333333333333333333333333";
const ETH_INTERMEDIARY = "0x4444444444444444444444444444444444444444";

// Valid ISO 17442 LEIs
const LEI_CHILD = "5493001KJTIIGC8Y1R12";
const LEI_PARENT = "INR2EJN1ERAN0W5ZP974";
const LEI_ULTIMATE = "HWUPKR0MPOU8FGXBT394";

function makeStubFetch() {
  return async (url) => {
    const u = String(url);
    // Blockscout ETH v2 transactions
    if (u.includes("eth.blockscout.com")) {
      if (u.toLowerCase().includes(ETH_HOP1_TARGET)) {
        return makeJsonResp({
          items: [{ hash: "0xtx1", from: { hash: ETH_HOP1_TARGET }, to: { hash: TORNADO_ETH }, value: "1000000000000000000" }],
        });
      }
      if (u.toLowerCase().includes(ETH_HOP2_TARGET)) {
        return makeJsonResp({
          items: [{ hash: "0xtx2", from: { hash: ETH_HOP2_TARGET }, to: { hash: ETH_INTERMEDIARY }, value: "500000000000000000" }],
        });
      }
      if (u.toLowerCase().includes(ETH_INTERMEDIARY)) {
        return makeJsonResp({
          items: [{ hash: "0xtx3", from: { hash: ETH_INTERMEDIARY }, to: { hash: TORNADO_ETH }, value: "500000000000000000" }],
        });
      }
      return makeJsonResp({ items: [] });
    }

    // GLEIF API
    if (u.includes("api.gleif.org")) {
      const makeGleifRec = (lei, name, country) => ({
        id: lei,
        attributes: {
          lei,
          entity: {
            legalName: { name },
            jurisdiction: country,
            status: "ACTIVE",
            legalAddress: { country },
          },
        },
      });
      if (u.includes(`/lei-records/${LEI_CHILD}/direct-parent`)) {
        return makeJsonResp({ data: makeGleifRec(LEI_PARENT, "Parent Holding Corp", "US") });
      }
      if (u.includes(`/lei-records/${LEI_CHILD}/ultimate-parent`)) {
        return makeJsonResp({ data: makeGleifRec(LEI_ULTIMATE, "Ultimate Global Group Inc.", "US") });
      }
      if (u.includes(`/lei-records/${LEI_PARENT}/direct-parent`)) {
        return makeJsonResp({ data: makeGleifRec(LEI_ULTIMATE, "Ultimate Global Group Inc.", "US") });
      }
      if (u.includes(`/lei-records/${LEI_ULTIMATE}/direct-parent`)) {
        // Intentional cycle back to LEI_CHILD to test cycle safety!
        return makeJsonResp({ data: makeGleifRec(LEI_CHILD, "Child Operating Co.", "TR") });
      }
      if (u.includes(`/direct-children`)) {
        if (u.includes(LEI_CHILD)) {
          return makeJsonResp({ data: [makeGleifRec("54930088888888888881", "Sub Unit A.S.", "TR")] });
        }
        return makeJsonResp({ data: [] });
      }
      if (u.includes(`/lei-records/${LEI_CHILD}`)) {
        return makeJsonResp({ data: makeGleifRec(LEI_CHILD, "Child Operating Co.", "TR") });
      }
      if (u.includes(`/lei-records/${LEI_PARENT}`)) {
        return makeJsonResp({ data: makeGleifRec(LEI_PARENT, "Parent Holding Corp", "US") });
      }
      if (u.includes(`/lei-records/${LEI_ULTIMATE}`)) {
        return makeJsonResp({ data: makeGleifRec(LEI_ULTIMATE, "Ultimate Global Group Inc.", "US") });
      }
      return makeJsonResp({ data: [makeGleifRec(LEI_CHILD, "Child Operating Co.", "TR")] });
    }

    // SEC EDGAR
    if (u.includes("efts.sec.gov")) {
      return makeJsonResp({ hits: { total: { value: 1 }, hits: [{ _source: { ciks: ["0000320193"], display_names: ["Ultimate Global Group Inc."] } }] } });
    }
    if (u.includes("data.sec.gov")) {
      return makeJsonResp({ cik: "0000320193", name: "Ultimate Global Group Inc.", tickers: ["UGG"], sicDescription: "Technology" });
    }
    return makeJsonResp({}, 404);
  };
}

describe("M26: Multi-Hop On-Chain Crypto Taint Tracer & Live Corporate Registry Auto-UBO Resolver", () => {
  it("validates BTC/ETH/TRX addresses and enforces strict HTTPS host allowlist against SSRF", async () => {
    assert.equal(aiddCryptoRegistry.detectCryptoAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").chain, "BTC");
    assert.equal(aiddCryptoRegistry.detectCryptoAddress("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy").chain, "BTC");
    assert.equal(aiddCryptoRegistry.detectCryptoAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").chain, "BTC");
    assert.equal(aiddCryptoRegistry.detectCryptoAddress(TORNADO_ETH).chain, "ETH");
    assert.equal(aiddCryptoRegistry.detectCryptoAddress("TN9RRaXkCFtTXRso2GdTZxSxxwufSfLQPP").chain, "TRX");
    assert.equal(aiddCryptoRegistry.detectCryptoAddress("not-a-wallet").valid, false);
    assert.equal(aiddCryptoRegistry.detectCryptoAddress("0x123").valid, false);

    // SSRF / non-allowlisted host rejection
    const blockedUrls = [
      "http://127.0.0.1:4545/api/status",
      "http://169.254.169.254/latest/meta-data/",
      "https://evil.example.com/api",
      "http://api.gleif.org/api/v1/lei-records",
    ];
    for (const badUrl of blockedUrls) {
      await assert.rejects(
        () => aiddCryptoRegistry.safeAllowlistedFetch(badUrl, { fetchImpl: makeStubFetch() }),
        (err) => err && err.code === "EXTERNAL_HOST_BLOCKED",
        `Expected EXTERNAL_HOST_BLOCKED for ${badUrl}`
      );
    }
  });

  it("traces Hop 0/1/2 crypto exposure with deterministic fetchImpl and renders XSS-safe flow SVG", async () => {
    const fetchImpl = makeStubFetch();

    // Hop 0: Direct OFAC Tornado Cash
    const hop0 = await aiddCryptoRegistry.traceCryptoExposure(TORNADO_ETH, { maxHops: 0, fetchImpl });
    assert.equal(hop0.ok, true);
    assert.equal(hop0.exposureScore, 100);
    assert.equal(hop0.riskTier, "CRITICAL");
    assert.equal(hop0.exposureType, "DIRECT_SANCTIONED");

    // Hop 1: Direct counterparty hit
    const hop1 = await aiddCryptoRegistry.traceCryptoExposure(ETH_HOP1_TARGET, { maxHops: 1, fetchImpl });
    assert.equal(hop1.exposureScore, 85);
    assert.equal(hop1.riskTier, "CRITICAL");
    assert.equal(hop1.exposureType, "HOP1_DIRECT_EXPOSURE");
    assert.ok(hop1.hopHits.length >= 1);

    // Hop 2: Indirect counterparty hit
    const hop2 = await aiddCryptoRegistry.traceCryptoExposure(ETH_HOP2_TARGET, { maxHops: 2, fetchImpl });
    assert.equal(hop2.exposureScore, 55);
    assert.equal(hop2.riskTier, "HIGH");
    assert.equal(hop2.exposureType, "HOP2_INDIRECT_EXPOSURE");

    // Clean wallet
    const clean = await aiddCryptoRegistry.traceCryptoExposure(ETH_CLEAN, { maxHops: 2, fetchImpl });
    assert.equal(clean.exposureScore, 0);
    assert.equal(clean.riskTier, "LOW");
    assert.equal(clean.exposureType, "CLEAN_NO_EXPOSURE");

    // SVG XSS check
    const xssTrace = {
      ...hop1,
      graph: {
        nodes: [
          { id: "n0", hop: 0, label: `<script>alert(1)</script>`, sanctioned: false },
          { id: "n1", hop: 1, label: `<img src=x onerror="alert(2)">`, sanctioned: true },
        ],
        edges: [{ from: "n0", to: "n1", tainted: true }],
      },
    };
    const svg = aiddCryptoRegistry.renderCryptoFlowSvg(xssTrace);
    assert.ok(svg.includes('xmlns="http://www.w3.org/2000/svg"'));
    assert.equal(/<script\b/i.test(svg), false);
    assert.equal(/<[a-z][^>]*\bon[a-z]+\s*=/i.test(svg), false);
    assert.equal(/\b(?:xlink:)?href\s*=/i.test(svg), false);
    assert.ok(svg.includes("&lt;script&gt;"));
  });

  it("resolves live corporate hierarchy (parent -> ultimate -> subsidiary + cycle safety + SEC EDGAR + BODS/SVG)", async () => {
    const res = await aiddCryptoRegistry.resolveLiveCorporateTree(
      { lei: LEI_CHILD, maxDepth: 3, includeChildren: true, includeSecEdgar: true },
      { fetchImpl: makeStubFetch() }
    );
    assert.equal(res.ok, true);
    assert.equal(res.primaryEntity?.lei, LEI_CHILD);
    assert.ok(res.hierarchy.nodes.length >= 3, "Expected child + parent + ultimate nodes");
    assert.ok(res.hierarchy.edges.length >= 2);
    assert.ok(res.uboAnalysis && typeof res.uboAnalysis === "object");
    assert.ok(Array.isArray(res.bodsStatements) && res.bodsStatements.length >= 1);
    assert.ok(typeof res.uboGraphSvg === "string" && res.uboGraphSvg.includes("<svg "));
    assert.equal(/<script\b/i.test(res.uboGraphSvg), false);
    assert.equal(/<[a-z][^>]*\bon[a-z]+\s*=/i.test(res.uboGraphSvg), false);
  });

  it("serves POST /api/aidd/crypto-trace and POST /api/aidd/registry-ubo (JSON & SVG CSP, 400 validation, 401 auth, 403 demo mode)", async () => {
    await withTempApp(false, async (port) => {
      aiddCryptoRegistry._setFetchImplForTests(makeStubFetch());

      // 1. POST /api/aidd/crypto-trace JSON & SVG
      const cJson = await httpReq(port, "POST", "/api/aidd/crypto-trace", {
        address: ETH_HOP1_TARGET,
        maxHops: 1,
      });
      assert.equal(cJson.status, 200);
      assert.equal(cJson.json?.exposureType, "HOP1_DIRECT_EXPOSURE");

      const cSvg = await httpReq(port, "POST", "/api/aidd/crypto-trace?format=svg", {
        address: TORNADO_ETH,
        maxHops: 0,
      });
      assert.equal(cSvg.status, 200);
      assert.match(String(cSvg.headers["content-type"]), /^image\/svg\+xml; charset=utf-8/i);
      assert.equal(cSvg.headers["x-content-type-options"], "nosniff");
      assert.ok(String(cSvg.headers["content-security-policy"]).includes("default-src 'none'"));
      assert.ok(cSvg.text.includes("<svg "));
      assert.equal(/<script\b/i.test(cSvg.text), false);

      // Invalid wallet -> 400
      const badWallet = await httpReq(port, "POST", "/api/aidd/crypto-trace", { address: "invalid!!" });
      assert.equal(badWallet.status, 400);
      assert.equal(badWallet.json?.code, "CRYPTO_INVALID_ADDRESS");

      // 2. POST /api/aidd/registry-ubo JSON & SVG
      const rJson = await httpReq(port, "POST", "/api/aidd/registry-ubo", { lei: LEI_CHILD });
      assert.equal(rJson.status, 200);
      assert.equal(rJson.json?.ok, true);
      assert.equal(rJson.json?.primaryEntity?.lei, LEI_CHILD);

      const rSvg = await httpReq(port, "POST", "/api/aidd/registry-ubo?format=svg", { lei: LEI_CHILD });
      assert.equal(rSvg.status, 200);
      assert.match(String(rSvg.headers["content-type"]), /^image\/svg\+xml; charset=utf-8/i);
      assert.equal(rSvg.headers["x-content-type-options"], "nosniff");
      assert.ok(String(rSvg.headers["content-security-policy"]).includes("default-src 'none'"));
      assert.ok(rSvg.text.includes("<svg "));

      // Invalid LEI -> 400
      const badLei = await httpReq(port, "POST", "/api/aidd/registry-ubo", { lei: "BADLEI123" });
      assert.equal(badLei.status, 400);
      assert.equal(badLei.json?.code, "REGISTRY_INVALID_INPUT");

      // 3. Auth 401
      const sec = await httpReq(port, "POST", "/api/security", {
        action: "enable",
        pin: "654321",
        requireLocalhostAuth: true,
      });
      assert.equal(sec.status, 200);
      const token = sec.json.token;

      assert.equal((await httpReq(port, "POST", "/api/aidd/crypto-trace", { address: TORNADO_ETH, maxHops: 0 })).status, 401);
      assert.equal((await httpReq(port, "POST", "/api/aidd/registry-ubo", { lei: LEI_CHILD })).status, 401);
      assert.equal(
        (await httpReq(port, "POST", "/api/aidd/crypto-trace", { address: TORNADO_ETH, maxHops: 0 }, { Authorization: `Bearer ${token}` })).status,
        200
      );
    });

    // 4. ARGUS_DEMO_MODE=1 -> 403
    await withTempApp(true, async (port) => {
      assert.equal((await httpReq(port, "POST", "/api/aidd/crypto-trace", { address: TORNADO_ETH, maxHops: 0 })).status, 403);
      assert.equal((await httpReq(port, "POST", "/api/aidd/registry-ubo", { lei: LEI_CHILD })).status, 403);
    });
  });

  it("exposes Crypto Multi-Hop & Live Registry Auto-UBO UI hooks in tepegoz-workbench.html with zero on*= and zero innerHTML", () => {
    for (const token of [
      'id="aiddCryptoAddr"',
      'id="aiddCryptoHops"',
      'id="aiddCryptoSampleBtn"',
      'id="aiddCryptoTraceBtn"',
      'id="aiddCryptoSvgBtn"',
      'id="aiddCryptoResultWrap"',
      'id="aiddCryptoGraphWrap"',
      'id="aiddRegLei"',
      'id="aiddRegQuery"',
      'id="aiddRegRunBtn"',
      'id="aiddRegSvgBtn"',
      'id="aiddRegResultWrap"',
      'id="aiddRegGraphWrap"',
      "/api/aidd/crypto-trace",
      "/api/aidd/registry-ubo",
    ]) {
      assert.ok(TEPEGOZ_WORKBENCH_HTML.includes(token), `Missing Workbench hook: ${token}`);
    }

    assert.equal(/\binnerHTML\b/.test(TEPEGOZ_WORKBENCH_HTML), false, "Workbench HTML must have zero innerHTML");

    const htmlWithoutScripts = TEPEGOZ_WORKBENCH_HTML.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, "");
    const inlineHandlerMatches = htmlWithoutScripts.match(/\bon[a-z]+\s*=\s*(?:"[^"]*"|'[^']*')/gi) || [];
    assert.deepEqual(inlineHandlerMatches, [], "Workbench HTML must have zero inline on*= attributes");

    const csp = buildHtmlCsp(TEPEGOZ_WORKBENCH_HTML);
    const scriptSrc = csp.split(";").map((s) => s.trim()).find((s) => s.startsWith("script-src ")) || "";
    assert.ok(scriptSrc.includes("'sha256-"));
    assert.equal(scriptSrc.includes("'unsafe-inline'"), false);
    assert.equal(scriptSrc.includes("'unsafe-hashes'"), false);

    const scriptMatches = [...TEPEGOZ_WORKBENCH_HTML.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
    assert.ok(scriptMatches.length >= 1);
    for (const m of scriptMatches) {
      assert.doesNotThrow(() => new vm.Script(m[1]));
    }
  });
});
