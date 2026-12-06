"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { startIsolatedServer } = require("./helpers/harness");

describe("Tier 4 E2E — Full AIDD Dossier Lifecycle, Export, Diff & Persistence Across Restart", () => {
  it("runs assess -> list -> export (html/bods/sar/sar-md/json) -> compare -> pKYC rescreen -> restart persistence -> delete", async (t) => {
    const srv = await startIsolatedServer({ t });

    const r1 = await srv.request("/api/aidd/assess", {
      method: "POST",
      body: {
        companyName: "Marmara Clean Trade A.S.",
        jurisdiction: "TR",
        includeWebFootprint: false,
        includeAdverseMedia: false,
        structureText: "Ayse Demir [TR, person] -> Marmara Clean Trade A.S. : 100%",
      },
    });
    assert.equal(r1.status, 200);
    assert.equal(r1.json?.ok, true);
    const id1 = r1.json.dossierId;

    const r2 = await srv.request("/api/aidd/assess", {
      method: "POST",
      body: {
        companyName: "Marmara Clean Trade A.S.",
        jurisdiction: "VG",
        includeWebFootprint: false,
        includeAdverseMedia: false,
        structureText: "BVI Opaque Holding Ltd [VG, entity] -> Marmara Clean Trade A.S. : 100%",
      },
    });
    assert.equal(r2.status, 200);
    const id2 = r2.json.dossierId;

    // Export all formats for saved dossier
    const htmlRes = await srv.request(`/api/aidd/dossiers/${id1}/export?format=html`);
    assert.equal(htmlRes.status, 200);
    assert.ok(htmlRes.text.includes("Marmara Clean Trade A.S."));
    assert.ok(htmlRes.text.includes("@media print"));

    const bodsRes = await srv.request(`/api/aidd/dossiers/${id1}/export?format=bods`);
    assert.equal(bodsRes.status, 200);
    assert.equal(bodsRes.json?.schemaVersion, "0.4.0");
    assert.ok(bodsRes.json?.statementCount >= 3);

    const sarRes = await srv.request(`/api/aidd/dossiers/${id1}/export?format=sar`);
    assert.equal(sarRes.status, 200);
    assert.match(String(sarRes.json?.sha256Fingerprint || ""), /^[0-9a-f]{64}$/);

    const sarMdRes = await srv.request(`/api/aidd/dossiers/${id1}/export?format=sar-md`);
    assert.equal(sarMdRes.status, 200);
    assert.match(String(sarMdRes.headers["content-type"]), /^text\/markdown/i);

    const jsonRes = await srv.request(`/api/aidd/dossiers/${id1}/export?format=json`);
    assert.equal(jsonRes.status, 200);
    assert.equal(jsonRes.json?.dossierId, id1);

    // Compare saved dossiers
    const cmp = await srv.request("/api/aidd/dossiers/compare", {
      method: "POST",
      body: { baseId: id1, targetId: id2 },
    });
    assert.equal(cmp.status, 200);
    assert.equal(cmp.json?.ok, true);
    assert.ok(cmp.json?.scoreDelta > 0);
    assert.equal(cmp.json?.ubo?.opacityChanged, true);

    // pKYC rescreen
    const pkyc = await srv.request("/api/aidd/pkyc/rescreen", { method: "POST" });
    assert.equal(pkyc.status, 200);
    assert.equal(pkyc.json?.totalDossiers, 2);

    // Restart isolated server and confirm saved dossiers persist on disk
    await srv.restart();
    const afterRestart = await srv.request("/api/aidd/dossiers");
    assert.equal(afterRestart.status, 200);
    assert.equal(afterRestart.json?.dossiers?.length, 2);

    // Clean delete
    const del1 = await srv.request(`/api/aidd/dossiers?id=${encodeURIComponent(id1)}`, { method: "DELETE" });
    assert.equal(del1.status, 200);
    assert.equal(del1.json?.deleted, true);
  });
});
