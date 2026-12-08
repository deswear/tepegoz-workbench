"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");

const aiddSanctions = require("../../src/ai/aidd-sanctions");
const aiddCryptoRegistry = require("../../src/ai/aidd-crypto-registry");
const aiddEngine = require("../../src/ai/aidd-engine");
const { buildHtmlCsp } = require("../../src/api/router");
const {
  TEPEGOZ_WORKBENCH_HTML,
  TEPEGOZ_KYC_HTML,
  TEPEGOZ_OSINT_HTML,
  TEPEGOZ_KYC_STANDALONE_HTML,
  TEPEGOZ_OSINT_STANDALONE_HTML,
} = require("../../src/api/tepegoz-workbench");

describe("M55: Precision Screening, Strict SEC Matching, Clean AMS & Executive UX", () => {
  it("1. prevents short-acronym phonetic false positive ('Apple Inc.' vs 'PPL') while keeping exact acronym & entity hits", async () => {
    assert.ok(aiddSanctions.similarityScore("Apple Inc.", "PPL") < 50);
    assert.ok(aiddSanctions.similarityScore("Apple Inc.", "\u201cPPL\u201d") < 50);
    assert.equal(aiddSanctions.similarityScore("PPL", "PPL"), 100);

    const records = [
      {
        id: "UK_FCDO:PETRO-1",
        list: "UK_FCDO",
        categories: ["SANCTIONS"],
        name: "PETROPARS IRAN Co",
        aliases: ["PPL", "Petropars Ltd"],
        entityType: "entity",
        countries: ["IR"],
        programs: ["GB-IRAN-NW"],
      },
      {
        id: "CH_SECO:PETRO-2",
        list: "CH_SECO",
        categories: ["SANCTIONS"],
        name: "Petropars Iran Company",
        aliases: ["\u201cPPL\u201d"],
        entityType: "entity",
        countries: ["IR"],
        programs: ["CH-IRAN"],
      },
      {
        id: "EU_FSF:SBER-1",
        list: "EU_FSF",
        categories: ["SANCTIONS"],
        name: "Sberbank of Russia",
        aliases: ["Sberbank", "PJSC Sberbank"],
        entityType: "entity",
        countries: ["RU"],
        programs: ["EU-UKR"],
      },
    ];

    const appleRes = await aiddSanctions.screenEntity("Apple Inc.", { records });
    assert.equal(appleRes.hitCount, 0);
    assert.equal(appleRes.riskLevel, "CLEAR");

    const pplExact = await aiddSanctions.screenEntity("PPL", { records });
    assert.equal(pplExact.hitCount, 2);
    assert.ok(pplExact.matches.some((m) => m.list === "UK_FCDO"));
    assert.ok(pplExact.matches.some((m) => m.list === "CH_SECO"));

    const sberRes = await aiddSanctions.screenEntity("Sberbank", { records });
    assert.equal(sberRes.hitCount, 1);
    assert.equal(sberRes.matches[0].list, "EU_FSF");
  });

  it("2. rejects unrelated SEC EDGAR fulltext hit ('Mechel OAO' for Sberbank) and exposes secMatched + ticker for Apple Inc.", async () => {
    aiddCryptoRegistry._clearRegistryCacheForTests();
    const fetchImpl = async (url) => {
      if (url.includes("filter[entity.legalName]") && url.includes("Sberbank")) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              data: [
                {
                  id: "549300WE6TAF5EEWQS81",
                  attributes: { entity: { legalName: { name: "Sberbank" }, legalAddress: { country: "RU" }, status: "ACTIVE" } },
                  relationships: { "direct-children": { links: { related: "https://api.gleif.org/api/v1/lei-records/549300WE6TAF5EEWQS81/direct-children" } } },
                },
              ],
            }),
        };
      }
      if (url.includes("filter[entity.legalName]") && url.includes("Apple")) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              data: [
                {
                  id: "HWUPKR0MPOU8FGXBT394",
                  attributes: { entity: { legalName: { name: "Apple Inc." }, legalAddress: { country: "US" }, status: "ACTIVE" } },
                  relationships: { "direct-children": { links: { related: "https://api.gleif.org/api/v1/lei-records/HWUPKR0MPOU8FGXBT394/direct-children" } } },
                },
              ],
            }),
        };
      }
      if (url.includes("efts.sec.gov") && url.includes("Sberbank")) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              hits: { hits: [{ _source: { ciks: ["0001302362"], display_names: ["Mechel OAO  (CIK 0001302362)"], form: "20-F", file_date: "2016-05-13" } }] },
            }),
        };
      }
      if (url.includes("efts.sec.gov") && url.includes("Apple")) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              hits: { hits: [{ _source: { ciks: ["0000320193"], display_names: ["Apple Inc.  (AAPL)  (CIK 0000320193)"], form: "10-K", file_date: "2026-11-03" } }] },
            }),
        };
      }
      return { ok: true, status: 200, text: async () => JSON.stringify({ data: [] }) };
    };

    const sberTree = await aiddCryptoRegistry.resolveLiveCorporateTree(
      { companyName: "Sberbank", maxDepth: 1, includeChildren: false, includeSecEdgar: true },
      { fetchImpl }
    );
    assert.equal(sberTree.secEdgar, null);
    assert.equal(sberTree.secMatched, false);

    const appleTree = await aiddCryptoRegistry.resolveLiveCorporateTree(
      { companyName: "Apple Inc.", maxDepth: 1, includeChildren: false, includeSecEdgar: true },
      { fetchImpl }
    );
    assert.equal(appleTree.secMatched, true);
    assert.equal(appleTree.secEdgar?.cik, "0000320193");
    assert.deepEqual(appleTree.secEdgar?.tickers, ["AAPL"]);
  });

  it("3. decodes numeric HTML entities cleanly and drops neutral news & unrelated Wikipedia titles", async () => {
    const mockFetch = async (url) => {
      const u = String(url);
      if (u.includes("bing.com/news/search")) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            `<?xml version="1.0"?><rss><channel><item><title>Apple Inc. unveils new M5 desktop lineup</title><link>https://example.com/1</link><pubDate>Sun, 06 Dec 2026 10:00:00 GMT</pubDate><source>Tech Wire</source></item></channel></rss>`,
        };
      }
      if (u.includes("en.wikipedia.org")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            query: {
              search: [
                { title: "Voice phishing", snippet: "Spoofing caller ID of Microsoft or Apple Inc. to commit fraud" },
                { title: "Apple Inc.", snippet: "Apple&#039;s regulatory fine &amp; tax evasion case" },
              ],
            },
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}), text: async () => "" };
    };

    const ams = await aiddEngine.runAdverseMediaAndPep(
      [{ label: "Apple Inc.", country: "US", isTarget: true }],
      { fetchFn: mockFetch, includeAdverseMedia: true }
    );
    assert.equal(ams.adverseHits.some((h) => h.title.includes("unveils new M5")), false);
    assert.equal(ams.adverseHits.some((h) => h.title.includes("Voice phishing")), false);
    const appleWiki = ams.adverseHits.find((h) => h.title.startsWith("Apple Inc.:"));
    assert.ok(appleWiki, "Title-matched Wikipedia article with adverse keywords should remain");
    assert.equal(appleWiki.title.includes("&#039;"), false);
    assert.ok(appleWiki.title.includes("Apple's"));
  });

  it("4. preserves strict CSP, zero unsafe sinks/cosmetics, and M55 UI hooks across all 5 surfaces", () => {
    const hooks = ["verdict-context-lbl", "ANALİST DEĞERLENDİRMESİ", "isSecListed", "AMS_FINANCIAL_CRIME", "AMS_SANCTIONS"];
    for (const [name, html] of [
      ["all", TEPEGOZ_WORKBENCH_HTML],
      ["kyc", TEPEGOZ_KYC_HTML],
      ["osint", TEPEGOZ_OSINT_HTML],
      ["kyc-standalone", TEPEGOZ_KYC_STANDALONE_HTML],
      ["osint-standalone", TEPEGOZ_OSINT_STANDALONE_HTML],
    ]) {
      for (const hook of hooks) {
        assert.ok(html.includes(hook), `${name} missing M55 hook: ${hook}`);
      }
      assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(html), false, `${name} unsafe DOM sink`);
      const noScript = html.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, "");
      assert.equal(/\bon[a-z]+\s*=/i.test(noScript), false, `${name} inline on*=`);
      assert.equal(/\bstyle\s*=/i.test(noScript), false, `${name} inline style=`);
      const styleBlock = (html.match(/<style>([\s\S]*?)<\/style>/i) || ["", ""])[1];
      assert.equal(/::-webkit-scrollbar/.test(styleBlock), false);
      assert.equal(/transition\s*:/.test(styleBlock), false);
      assert.equal(/\b999px\b/.test(styleBlock), false);
      assert.equal(/\bdashed\b/.test(styleBlock), false);

      const csp = buildHtmlCsp(html);
      const parts = csp.split(";").map((s) => s.trim());
      const scriptSrc = parts.find((s) => s.startsWith("script-src ")) || "";
      const styleSrc = parts.find((s) => s.startsWith("style-src ")) || "";
      assert.equal(csp.includes("'unsafe-inline'"), false, `${name} CSP unsafe-inline disallowed`);
      assert.equal(scriptSrc.includes("'sha256-"), true, `${name} sha256 script-src`);
      assert.equal(styleSrc.includes("'sha256-"), true, `${name} sha256 style-src`);

      const m = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
      assert.equal(m.length, 1);
      assert.doesNotThrow(() => new vm.Script(m[0][1], { filename: `${name}.js` }));
    }
  });
});
