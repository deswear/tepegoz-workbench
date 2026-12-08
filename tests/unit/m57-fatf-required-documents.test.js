"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");

const aiddEngine = require("../../src/ai/aidd-engine");
const aiddKycAdvisory = require("../../src/ai/aidd-kyc-advisory");
const { buildHtmlCsp } = require("../../src/api/router");
const {
  TEPEGOZ_WORKBENCH_HTML,
  TEPEGOZ_KYC_HTML,
  TEPEGOZ_OSINT_HTML,
  TEPEGOZ_KYC_STANDALONE_HTML,
  TEPEGOZ_OSINT_STANDALONE_HTML,
} = require("../../src/api/tepegoz-workbench");

describe("M57: FATF-Verified Required Documents & Oct 2026 FATF Lists", () => {
  it("1. enforces complete FATF R.10 / INR.10 / R.24 / R.25 / OECD CRS documents for core entity types", () => {
    const priv = aiddKycAdvisory.evaluateKycAdvisory({ entityType: "private_company" });
    const privJoined = priv.uboDecision.requiredDocuments.join(" | ");
    const privRefs = new Set(priv.uboDecision.requiredDocumentsDetailed.map((d) => d.ref));
    assert.ok(priv.uboDecision.requiredDocuments.length >= 9);
    assert.ok(privJoined.includes("Esas Sözleşme"));
    assert.ok(privJoined.includes("Fiili Faaliyet Adresi"));
    assert.ok(privJoined.includes("Vergi Kimlik"));
    assert.ok(privJoined.includes("Amacı, Niteliği"));
    assert.ok(privJoined.includes("FATCA / OECD CRS"));
    assert.ok(privRefs.has("FATF R.10(c)"));
    assert.ok(privRefs.has("FATF R.24"));
    assert.ok(privRefs.has("OECD CRS / FATCA"));

    const listed = aiddKycAdvisory.evaluateKycAdvisory({ entityType: "listed_company" });
    const listedJoined = listed.uboDecision.requiredDocuments.join(" | ");
    assert.ok(listed.uboDecision.requiredDocuments.length >= 6);
    assert.ok(listedJoined.includes("Borsa Kotasyon"));
    assert.ok(listedJoined.includes("Amacı, Niteliği"));
    assert.ok(listedJoined.includes("FATCA / OECD CRS"));

    const trust = aiddKycAdvisory.evaluateKycAdvisory({ entityType: "trust_foundation" });
    const trustJoined = trust.uboDecision.requiredDocuments.join(" | ");
    assert.ok(trust.uboDecision.requiredDocuments.length >= 6);
    assert.ok(trustJoined.includes("Trust Deed / Vakıf Senedi"));
    assert.ok(trustJoined.includes("Settlor, Trustee, Protector, Beneficiaries"));
    assert.ok(trustJoined.includes("Devredilen Varlıkların Kaynağı"));
    assert.ok(trustJoined.includes("FATCA / OECD CRS"));
  });

  it("2. enforces Oct 30, 2026 FATF Black/Grey Lists and triggers R.19 + R.12 + SoW/SoF + Sector/ESR docs without duplicates", () => {
    // Sync between aidd-engine.js and aidd-kyc-advisory.js
    for (const cc of ["KP", "IR", "MM"]) {
      assert.equal(aiddEngine.FATF_BLACK_LIST.has(cc), true);
      assert.equal(aiddKycAdvisory.FATF_BLACK_LIST.has(cc), true);
    }
    for (const cc of ["KW", "VG", "BO", "LA", "VN", "HT", "SY", "YE"]) {
      assert.equal(aiddEngine.FATF_GREY_LIST.has(cc), true, `Missing Oct 2026 grey-list country: ${cc}`);
      assert.equal(aiddKycAdvisory.FATF_GREY_LIST.has(cc), true, `Missing Oct 2026 grey-list country in advisory: ${cc}`);
    }
    for (const delisted of ["BG", "MC", "ZA", "NG", "CD", "CI", "PH"]) {
      assert.equal(aiddEngine.FATF_GREY_LIST.has(delisted), false, `Delisted country should not be in Oct 2026 grey list: ${delisted}`);
    }

    const blackIr = aiddKycAdvisory.evaluateKycAdvisory({ entityType: "private_company", jurisdiction: "IR" });
    assert.equal(blackIr.jurisdictionAssessment.fatfList, "BLACK");
    assert.equal(blackIr.jurisdictionAssessment.countermeasureRequired, true);
    assert.equal(blackIr.overallAdvisoryVerdict.tier, "PROHIBITED_ESCALATE");
    assert.equal(blackIr.uboDecision.uboThresholdPct, 10);
    assert.ok(blackIr.uboDecision.requiredDocumentsDetailed.some((d) => d.ref === "FATF R.19"));
    assert.ok(blackIr.uboDecision.requiredDocumentsDetailed.some((d) => d.ref === "FATF INR.10 §15"));

    const greyKw = aiddKycAdvisory.evaluateKycAdvisory({
      entityType: "private_company",
      jurisdiction: "KW",
      hasPep: true,
      sector: "crypto_vasp",
      esrFactors: ["coal_thermal"],
    });
    assert.equal(greyKw.jurisdictionAssessment.fatfList, "GREY");
    assert.equal(greyKw.jurisdictionAssessment.countermeasureRequired, false);
    assert.equal(greyKw.overallAdvisoryVerdict.tier, "HIGH_EDD");
    assert.equal(greyKw.uboDecision.uboThresholdPct, 10);
    const refs = new Set(greyKw.uboDecision.requiredDocumentsDetailed.map((d) => d.ref));
    assert.ok(refs.has("FATF R.19"));
    assert.ok(refs.has("FATF R.12"));
    assert.ok(refs.has("FATF R.15"));
    assert.ok(refs.has("EP4 / IFC PS"));

    // No duplicate docs
    assert.equal(new Set(greyKw.uboDecision.requiredDocuments).size, greyKw.uboDecision.requiredDocuments.length);
  });

  it("3. surfaces FATF-tagged documents & context refresh in UI across all 5 surfaces with strict CSP", () => {
    const hooks = [
      "buildDocChecklistItems",
      "FATF R.10 / R.24 / R.25",
      "hasPep",
      "hasSanctionsHit",
      "requiredDocumentsDetailed",
    ];
    for (const [name, html] of [
      ["all", TEPEGOZ_WORKBENCH_HTML],
      ["kyc", TEPEGOZ_KYC_HTML],
      ["osint", TEPEGOZ_OSINT_HTML],
      ["kyc-standalone", TEPEGOZ_KYC_STANDALONE_HTML],
      ["osint-standalone", TEPEGOZ_OSINT_STANDALONE_HTML],
    ]) {
      for (const hook of hooks) {
        assert.ok(html.includes(hook), `${name} missing M57 hook: ${hook}`);
      }
      assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(html), false, `${name} unsafe DOM sink`);
      const noScript = html.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, "");
      assert.equal(/\bon[a-z]+\s*=/i.test(noScript), false, `${name} inline on*=`);
      assert.equal(/\bstyle\s*=/i.test(noScript), false, `${name} inline style=`);

      const csp = buildHtmlCsp(html);
      assert.equal(csp.includes("'unsafe-inline'"), false, `${name} CSP unsafe-inline disallowed`);
      const m = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)];
      assert.equal(m.length, 1);
      assert.doesNotThrow(() => new vm.Script(m[0][1], { filename: `${name}.js` }));
    }
  });

  it("4. attaches verified Turkish statutory legal basis (trRef) to every required document across entity types, sectors & EDD triggers", () => {
    for (const [entityType, rule] of Object.entries(aiddKycAdvisory.ENTITY_TYPE_RULES)) {
      assert.ok(rule.trStandardRef && rule.trStandardRef.trim().length > 5, `${entityType} missing trStandardRef`);
      const res = aiddKycAdvisory.evaluateKycAdvisory({ entityType });
      assert.ok(res.uboDecision.trStandardRef && res.uboDecision.trStandardRef.length > 5);
      for (const item of res.uboDecision.requiredDocumentsDetailed) {
        assert.ok(item.trRef && item.trRef.trim().length > 4, `${entityType} doc missing trRef: ${item.doc}`);
      }
    }

    for (const sec of aiddKycAdvisory.HIGH_RISK_SECTORS) {
      for (const item of sec.requiredDocumentsDetailed || []) {
        assert.ok(item.trRef && item.trRef.trim().length > 4, `sector ${sec.id} doc missing trRef`);
      }
    }

    const combinedEdd = aiddKycAdvisory.evaluateKycAdvisory({
      entityType: "private_company",
      jurisdiction: "KW",
      hasBearerShares: true,
      hasNomineeShareholder: true,
      maxEffectiveNaturalPersonPct: 10,
      hasPep: true,
      sector: "crypto_vasp",
      esrFactors: ["coal_thermal"],
    });
    const allTrRefs = combinedEdd.uboDecision.requiredDocumentsDetailed.map((d) => d.trRef).join(" | ");
    for (const expectedLaw of ["5549", "MASAK", "VUK 529", "6677", "7262", "6102 TTK", "7518", "2872", "Sıra No: 21", "26/A"]) {
      assert.ok(allTrRefs.includes(expectedLaw), `Missing Turkish statutory citation: ${expectedLaw}`);
    }
    for (const item of combinedEdd.uboDecision.requiredDocumentsDetailed) {
      assert.ok(item.trRef && item.trRef.trim().length > 4, `Combined EDD doc missing trRef: ${item.doc}`);
    }

    for (const [name, html] of [
      ["all", TEPEGOZ_WORKBENCH_HTML],
      ["kyc", TEPEGOZ_KYC_HTML],
      ["osint", TEPEGOZ_OSINT_HTML],
      ["kyc-standalone", TEPEGOZ_KYC_STANDALONE_HTML],
      ["osint-standalone", TEPEGOZ_OSINT_STANDALONE_HTML],
    ]) {
      assert.ok(html.includes("finding-law-pill"), `${name} missing finding-law-pill`);
      assert.ok(html.includes("TR Mevzuat:"), `${name} missing TR Mevzuat label`);
    }
  });
});
