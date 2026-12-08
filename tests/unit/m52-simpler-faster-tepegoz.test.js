"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");

const cryptoReg = require("../../src/ai/aidd-crypto-registry");
const { buildHtmlCsp } = require("../../src/api/router");
const {
  TEPEGOZ_WORKBENCH_HTML,
  TEPEGOZ_KYC_HTML,
  TEPEGOZ_OSINT_HTML,
  TEPEGOZ_KYC_STANDALONE_HTML,
  TEPEGOZ_OSINT_STANDALONE_HTML,
} = require("../../src/api/tepegoz-workbench");

describe("M52: TEPEGÖZ Simpler, Faster & Smarter", () => {
  it("1. resolves up to 12 subsidiaries in parallel GLEIF/SEC branches and serves repeated queries from TTL cache", async () => {
    cryptoReg._clearRegistryCacheForTests();
    let fetchCount = 0;

    const childRecords = Array.from({ length: 12 }, (_, idx) => ({
      id: `549300CHILD0000000${String(idx + 1).padStart(2, "0")}`,
      attributes: {
        entity: {
          legalName: { name: `Subsidiary Corp ${idx + 1}` },
          legalAddress: { country: "TR" },
          status: "ACTIVE",
        },
      },
    }));

    const fetchImpl = async (url) => {
      fetchCount += 1;
      if (url.includes("filter[entity.legalName]")) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              data: [
                {
                  id: "549300MAINHOLDING001",
                  attributes: {
                    entity: {
                      legalName: { name: "Parallel Holding Corp" },
                      legalAddress: { country: "US" },
                      status: "ACTIVE",
                    },
                  },
                  relationships: {
                    "direct-parent": { links: { related: "https://api.gleif.org/api/v1/lei-records/549300MAINHOLDING001/direct-parent" } },
                    "direct-children": { links: { related: "https://api.gleif.org/api/v1/lei-records/549300MAINHOLDING001/direct-children" } },
                  },
                },
              ],
            }),
        };
      }
      if (url.includes("/549300MAINHOLDING001/direct-parent")) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              data: {
                id: "549300TOPPARENT00002",
                attributes: {
                  entity: {
                    legalName: { name: "Top Parent Group Inc." },
                    legalAddress: { country: "US" },
                    status: "ACTIVE",
                  },
                },
              },
            }),
        };
      }
      if (url.includes("/549300TOPPARENT00002/direct-parent") || url.includes("/ultimate-parent")) {
        return { ok: false, status: 404, text: async () => "{}" };
      }
      if (url.includes("/direct-children")) {
        assert.ok(url.includes("page[size]=12"), `Expected page[size]=12 in ${url}`);
        return {
          ok: true,
          status: 200,
          text: async () => JSON.stringify({ data: childRecords }),
        };
      }
      if (url.includes("efts.sec.gov")) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              hits: {
                hits: [{ _source: { ciks: ["0001234567"], display_names: ["Parallel Holding Corp"] } }],
              },
            }),
        };
      }
      return { ok: false, status: 404, text: async () => "{}" };
    };

    try {
      const first = await cryptoReg.resolveLiveCorporateTree(
        { companyName: "Parallel Holding Corp", maxDepth: 2, includeChildren: true, includeSecEdgar: true },
        { fetchImpl, useCache: true }
      );
      assert.equal(first.ok, true);
      assert.equal(first.cached, undefined);
      assert.equal(first.hierarchy.nodes.length, 14, "1 target + 1 parent + 12 subsidiaries");
      assert.equal(first.secEdgar?.isPublicIssuer, true);

      const callsAfterFirst = fetchCount;
      assert.ok(callsAfterFirst >= 4);

      const second = await cryptoReg.resolveLiveCorporateTree(
        { companyName: "Parallel Holding Corp", maxDepth: 2, includeChildren: true, includeSecEdgar: true },
        { fetchImpl, useCache: true }
      );
      assert.equal(second.ok, true);
      assert.equal(second.cached, true);
      assert.equal(fetchCount, callsAfterFirst, "Cache hit must trigger zero fetch calls");

      cryptoReg._clearRegistryCacheForTests();
      const third = await cryptoReg.resolveLiveCorporateTree(
        { companyName: "Parallel Holding Corp", maxDepth: 2, includeChildren: true, includeSecEdgar: true },
        { fetchImpl, useCache: true }
      );
      assert.equal(third.cached, undefined);
      assert.ok(fetchCount > callsAfterFirst, "Cleared cache must re-fetch");
    } finally {
      cryptoReg._clearRegistryCacheForTests();
    }
  });

  it("2. exposes M52 UI simplification/intelligence hooks across all 5 surfaces with strict CSP & zero cosmetics", () => {
    const requiredHooks = [
      "pasted_doc",
      "ensureAdvancedAiddLoaded",
      "universalUboDownloadBtn",
      "ubo-node-clickable",
      "universalAbortController",
      'data-preset-group="entity"',
      'data-preset-group="payment-crypto"',
    ];
    for (const hook of requiredHooks) {
      assert.ok(TEPEGOZ_WORKBENCH_HTML.includes(hook), `Missing M52 hook: ${hook}`);
    }
    for (const deadRef of ["universalSub", "guidedSubEntity", "guidedSubUbo", "guidedSubAdv", "guidedSubPay"]) {
      assert.equal(TEPEGOZ_WORKBENCH_HTML.includes(deadRef), false, `Dead DOM ref still present: ${deadRef}`);
    }

    const surfaces = [
      ["all", TEPEGOZ_WORKBENCH_HTML],
      ["kyc", TEPEGOZ_KYC_HTML],
      ["osint", TEPEGOZ_OSINT_HTML],
      ["kyc-standalone", TEPEGOZ_KYC_STANDALONE_HTML],
      ["osint-standalone", TEPEGOZ_OSINT_STANDALONE_HTML],
    ];
    for (const [name, html] of surfaces) {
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
