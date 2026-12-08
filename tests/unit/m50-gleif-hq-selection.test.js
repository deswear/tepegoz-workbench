"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");

const cryptoReg = require("../../src/ai/aidd-crypto-registry");
const { buildHtmlCsp } = require("../../src/api/router");
const { TEPEGOZ_KYC_STANDALONE_HTML } = require("../../src/api/tepegoz-workbench");

describe("M50: GLEIF HQ Candidate Ranking & Fulltext Fallback", () => {
  it("1. prefers active linked HQ from fulltext over isolated subsidiary in legalName results", async () => {
    const fetchImpl = async (url) => {
      if (url.includes("filter[entity.legalName]")) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              data: [
                {
                  id: "2138003IOCVHLRQ5VD03",
                  attributes: { entity: { legalName: { name: "SBERBANK INVESTMENTS LIMITED" }, legalAddress: { country: "CY" }, status: "ACTIVE" } },
                  relationships: {},
                },
                {
                  id: "31570010000000029583",
                  attributes: { entity: { legalName: { name: "Sberbank CZ, a.s. v likvidaci" }, legalAddress: { country: "CZ" }, status: "ACTIVE" } },
                  relationships: {},
                },
              ],
            }),
        };
      }
      if (url.includes("filter[fulltext]")) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              data: [
                {
                  id: "549300WE6TAF5EEWQS81",
                  attributes: { entity: { legalName: { name: 'Sberbank of Russia' }, legalAddress: { country: "RU" }, status: "ACTIVE" } },
                  relationships: {
                    "direct-children": { links: { related: "https://api.gleif.org/api/v1/lei-records/549300WE6TAF5EEWQS81/direct-children" } },
                  },
                },
              ],
            }),
        };
      }
      if (url.includes("/direct-children")) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              data: [
                {
                  id: "549300CHILD000000001",
                  attributes: { entity: { legalName: { name: "Sberbank Europe AG" }, legalAddress: { country: "AT" }, status: "ACTIVE" } },
                },
              ],
            }),
        };
      }
      return { ok: false, status: 404, text: async () => "{}" };
    };

    const res = await cryptoReg.resolveLiveCorporateTree(
      { companyName: "Sberbank", maxDepth: 2, includeSecEdgar: false },
      { fetchImpl }
    );
    assert.equal(res.ok, true);
    assert.equal(res.primaryEntity.lei, "549300WE6TAF5EEWQS81");
    assert.ok(["Sberbank", "Sberbank of Russia"].includes(res.primaryEntity.legalName));
    assert.ok(res.hierarchy.nodes.length >= 2);
    assert.ok(res.hierarchy.edges.length >= 1);
  });

  it("2. preserves first candidate on ties when relationships are omitted", async () => {
    let fulltextCalls = 0;
    const fetchImpl = async (url) => {
      if (url.includes("filter[entity.legalName]")) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              data: [
                {
                  id: "5493001KJTIIGC8Y1R12",
                  attributes: { entity: { legalName: { name: "Acme Holdings Ltd" }, legalAddress: { country: "GB" }, status: "ACTIVE" } },
                  relationships: { "direct-children": { links: { related: "https://api.gleif.org/api/v1/lei-records/5493001KJTIIGC8Y1R12/direct-children" } } },
                },
              ],
            }),
        };
      }
      if (url.includes("filter[fulltext]")) {
        fulltextCalls += 1;
      }
      return { ok: true, status: 200, text: async () => JSON.stringify({ data: [] }) };
    };

    const res = await cryptoReg.resolveLiveCorporateTree(
      { companyName: "Acme Holdings", maxDepth: 1, includeSecEdgar: false },
      { fetchImpl }
    );
    assert.equal(res.primaryEntity.lei, "5493001KJTIIGC8Y1R12");
    assert.equal(fulltextCalls, 0);
  });

  it("3. resolves Cyrillic GLEIF legalName to official English otherNames and falls back to Latin transliteration", async () => {
    const fetchImpl = async (url) => {
      if (url.includes("filter[entity.legalName]")) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              data: [
                {
                  id: "549300WE6TAF5EEWQS81",
                  attributes: {
                    entity: {
                      legalName: { name: 'Публичное акционерное общество "Сбербанк России"', language: "ru" },
                      otherNames: [
                        { name: "ПАО Сбербанк", language: "ru", type: "TRADING_OR_OPERATING_NAME" },
                        { name: "Sberbank", language: "en", type: "ALTERNATIVE_LANGUAGE_LEGAL_NAME" },
                        { name: "Sberbank of Russia", language: "en", type: "ALTERNATIVE_LANGUAGE_LEGAL_NAME" },
                      ],
                      legalAddress: { country: "RU" },
                      status: "ACTIVE",
                    },
                  },
                  relationships: {
                    "direct-children": { links: { related: "https://api.gleif.org/api/v1/lei-records/549300WE6TAF5EEWQS81/direct-children" } },
                  },
                },
              ],
            }),
        };
      }
      if (url.includes("/direct-children")) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              data: [
                {
                  id: "253400JKMNH6T2NPDN52",
                  attributes: {
                    entity: {
                      legalName: { name: 'Общество с ограниченной ответственностью "Сбербанк страхование"', language: "ru" },
                      otherNames: [
                        { name: 'Insurance company "Sberbank insurance" LLC', language: "en", type: "ALTERNATIVE_LANGUAGE_LEGAL_NAME" },
                      ],
                      legalAddress: { country: "RU" },
                      status: "ACTIVE",
                    },
                  },
                },
                {
                  id: "25340000000000000002",
                  attributes: {
                    entity: {
                      legalName: { name: "Газпром", language: "ru" },
                      otherNames: [],
                      legalAddress: { country: "RU" },
                      status: "ACTIVE",
                    },
                  },
                },
              ],
            }),
        };
      }
      return { ok: false, status: 404, text: async () => "{}" };
    };

    const res = await cryptoReg.resolveLiveCorporateTree(
      { companyName: "Sberbank", maxDepth: 2, includeSecEdgar: false },
      { fetchImpl }
    );
    assert.ok(["Sberbank", "Sberbank of Russia"].includes(res.primaryEntity.legalName));
    assert.ok(res.primaryEntity.nativeLegalName.includes("Сбербанк"));
    for (const node of res.hierarchy.nodes) {
      assert.equal(/[\u0400-\u04FF]/.test(node.label), false, `Cyrillic remained in label: ${node.label}`);
    }
    assert.ok(res.hierarchy.nodes.some((n) => n.label.includes("Gazprom")));
  });

  it("4. renders multi-row non-overlapping grid for all nodes + top SMO node with strict CSP & valid vm.Script", () => {
    const html = TEPEGOZ_KYC_STANDALONE_HTML;
    assert.equal(html.includes("const sSlice = subs.slice(0, 12);"), true);
    assert.equal(html.includes("const sSlice = subs.slice(0, 4);"), false);
    assert.equal(html.includes("layoutGridRow"), true);
    assert.equal(html.includes("showTopSmoNode"), true);
    assert.equal(html.includes("DEF 14A"), true);
    assert.equal(html.includes("universalUboSvg.setAttribute(\"viewBox\""), true);

    const csp = buildHtmlCsp(html);
    assert.equal(csp.includes("'unsafe-inline'"), false, "CSP must remain zero unsafe-inline");
    const m = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
    assert.equal(m.length, 1);
    assert.doesNotThrow(() => new vm.Script(m[0][1], { filename: "m50-kyc-ui.js" }));
  });
});
