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
const aiddCases = require("../../src/ai/aidd-cases");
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
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-m22-cases-"));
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
    if (typeof aiddCases._setWatchlistScreenFnForTests === "function") {
      aiddCases._setWatchlistScreenFnForTests(null);
    }
    await app.stop().catch(() => {});
    if (prevDemo === undefined) delete process.env.ARGUS_DEMO_MODE;
    else process.env.ARGUS_DEMO_MODE = prevDemo;
    aiddSanctions._clearIndexCache();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

describe("M22: Enterprise Case Management, 4-Eyes Maker-Checker, Custody Ledger & pKYC Watchlist", () => {
  it("runs full case lifecycle with SLA, strict 4-Eyes Maker-Checker enforcement, and SHA-256 tamper detection", async () => {
    await withTempApp(false, async (port, tmpDir) => {
      // Seed a saved AIDD dossier to verify auto-hydration
      const assess = await httpReq(port, "POST", "/api/aidd/assess", {
        companyName: "Bosphorus Maritime A.S.",
        jurisdiction: "TR",
        includeWebFootprint: false,
        includeAdverseMedia: false,
        structureText: "Ayse Kaya [TR, person] -> Bosphorus Maritime A.S. : 100%",
      });
      assert.equal(assess.status, 200);
      const dossierId = assess.json.dossierId;

      // 1. Create case from dossier -> OPEN
      const created = await httpReq(port, "POST", "/api/aidd/cases", {
        dossierId,
        ownerId: "Analyst-1",
      });
      assert.equal(created.status, 201);
      assert.equal(created.json?.ok, true);
      const caseId = created.json.case.id;
      assert.equal(created.json.case.status, "OPEN");
      assert.equal(created.json.case.subjectName, "Bosphorus Maritime A.S.");
      assert.equal(created.json.case.slaStatus, "ON_TRACK");
      assert.equal(created.json.case.chainVerification?.valid, true);

      // List cases returns KPI summary
      const listRes = await httpReq(port, "GET", "/api/aidd/cases");
      assert.equal(listRes.status, 200);
      assert.equal(listRes.json?.total, 1);
      assert.equal(listRes.json?.summary?.byStatus?.OPEN, 1);

      // 2. Reject javascript: sourceUrl on evidence (400), accept valid https URL -> IN_REVIEW
      const badEv = await httpReq(port, "POST", `/api/aidd/cases/${caseId}/evidence`, {
        title: "Unsafe link",
        sourceUrl: "javascript:alert(1)",
        actorId: "Analyst-1",
      });
      assert.equal(badEv.status, 400);

      const ev = await httpReq(port, "POST", `/api/aidd/cases/${caseId}/evidence`, {
        title: "Trade Registry Extract",
        summary: "Verified active corporate status in Istanbul registry.",
        sourceUrl: "https://registry.example.com/12345",
        actorId: "Analyst-1",
      });
      assert.equal(ev.status, 200);
      assert.equal(ev.json?.case?.status, "IN_REVIEW");
      assert.equal(ev.json?.chainVerification?.valid, true);
      assert.equal(ev.json?.chainVerification?.entryCount, 2);

      // Approving before submission -> 409 CASE_INVALID_STATE
      const earlyApprove = await httpReq(port, "POST", `/api/aidd/cases/${caseId}/approve`, {
        checkerId: "mlro-2",
        action: "APPROVE",
        rationale: "Too early",
      });
      assert.equal(earlyApprove.status, 409);
      assert.equal(earlyApprove.json?.code, "CASE_INVALID_STATE");

      // 3. Maker submits for 4-Eyes approval -> PENDING_APPROVAL
      const sub = await httpReq(port, "POST", `/api/aidd/cases/${caseId}/submit`, {
        makerId: "Analyst-1",
        recommendation: "APPROVE_ONBOARD",
        rationale: "Clean UBO and verified registry extract.",
      });
      assert.equal(sub.status, 200);
      assert.equal(sub.json?.case?.status, "PENDING_APPROVAL");
      assert.equal(sub.json?.chainVerification?.entryCount, 3);

      // 4. HARD 4-EYES RULE: same actor across case/whitespace variants -> 409 CASE_FOUR_EYES_VIOLATION
      for (const selfVariant of ["Analyst-1", "analyst-1", "  ANALYST-1  ", "analyst-1   "]) {
        const selfApprove = await httpReq(port, "POST", `/api/aidd/cases/${caseId}/approve`, {
          checkerId: selfVariant,
          action: "APPROVE",
          rationale: "Attempting self-approval",
        });
        assert.equal(selfApprove.status, 409, `Expected 409 for self variant ${JSON.stringify(selfVariant)}`);
        assert.equal(selfApprove.json?.code, "CASE_FOUR_EYES_VIOLATION");
      }

      // 5. Distinct Checker approves -> APPROVED
      const approved = await httpReq(port, "POST", `/api/aidd/cases/${caseId}/approve`, {
        checkerId: "MLRO-Officer-2",
        action: "APPROVE",
        rationale: "Independent 4-eyes sign-off completed.",
      });
      assert.equal(approved.status, 200);
      assert.equal(approved.json?.case?.status, "APPROVED");
      assert.equal(approved.json?.case?.slaStatus, "COMPLETED");
      assert.equal(approved.json?.chainVerification?.valid, true);
      assert.equal(approved.json?.chainVerification?.entryCount, 4);

      const verifyOk = await httpReq(port, "GET", `/api/aidd/cases/${caseId}/verify`);
      assert.equal(verifyOk.status, 200);
      assert.equal(verifyOk.json?.valid, true);
      assert.equal(verifyOk.json?.entryCount, 4);

      // 6. Tamper detection: mutate 1 field of entry #2 on disk -> verify returns valid: false, brokenAtSeq: 2
      const casesFile = aiddCases.resolveCasesPath(tmpDir);
      const persisted = JSON.parse(fs.readFileSync(casesFile, "utf8"));
      const targetRec = persisted.find((c) => c.id === caseId);
      assert.ok(targetRec && targetRec.custodyLedger.length === 4);
      targetRec.custodyLedger[1].payload.title = "TAMPERED Trade Registry Extract";
      fs.writeFileSync(casesFile, JSON.stringify(persisted, null, 2), "utf8");

      const verifyTampered = await httpReq(port, "GET", `/api/aidd/cases/${caseId}/verify`);
      assert.equal(verifyTampered.status, 200);
      assert.equal(verifyTampered.json?.valid, false);
      assert.equal(verifyTampered.json?.brokenAtSeq, 2);
    });
  });

  it("runs continuous pKYC Watchlist sweep, appends PKYC_DELTA_ALERT, auto-reopens APPROVED case with intact hash chain, and supports DELETE", async () => {
    await withTempApp(false, async (port) => {
      // Create -> Submit -> Approve a case
      const created = await httpReq(port, "POST", "/api/aidd/cases", {
        subjectName: "Aegean Shipping Ltd",
        jurisdiction: "TR",
        riskScore: 20,
        riskTier: "LOW",
        ownerId: "maker-a",
      });
      assert.equal(created.status, 201);
      const caseId = created.json.case.id;

      assert.equal(
        (await httpReq(port, "POST", `/api/aidd/cases/${caseId}/submit`, {
          makerId: "maker-a",
          recommendation: "APPROVE_ONBOARD",
          rationale: "Initial clean screening.",
        })).status,
        200
      );
      assert.equal(
        (await httpReq(port, "POST", `/api/aidd/cases/${caseId}/approve`, {
          checkerId: "checker-b",
          action: "APPROVE",
          rationale: "Approved.",
        })).status,
        200
      );

      // Add linked watchlist item
      const added = await httpReq(port, "POST", "/api/aidd/watchlist", {
        name: "Aegean Shipping Ltd",
        entityType: "entity",
        jurisdiction: "TR",
        caseId,
        cadenceDays: 14,
        baselineScore: 0,
        baselineMatchIds: [],
      });
      assert.equal(added.status, 201);
      const watchId = added.json.item.id;

      const wList = await httpReq(port, "GET", "/api/aidd/watchlist");
      assert.equal(wList.status, 200);
      assert.equal(wList.json?.total, 1);

      // Inject deterministic delta sanctions hit and run forced sweep
      aiddCases._setWatchlistScreenFnForTests(async () => ({
        ok: true,
        hitCount: 1,
        highestScore: 98,
        riskLevel: "EXACT",
        suppressedCount: 0,
        matches: [
          {
            id: "OFAC_SDN:9999",
            list: "OFAC_SDN",
            name: "AEGEAN SHIPPING LTD",
            score: 98,
            categories: ["SANCTIONS"],
          },
        ],
      }));

      const sweep = await httpReq(port, "POST", "/api/aidd/watchlist/sweep", { force: true });
      assert.equal(sweep.status, 200);
      assert.equal(sweep.json?.ok, true);
      assert.equal(sweep.json?.checkedCount, 1);
      assert.equal(sweep.json?.alertCount, 1);
      assert.deepEqual(sweep.json?.reopenedCaseIds, [caseId]);

      // Linked case must now be REOPENED with PKYC_DELTA_ALERT in custody ledger and valid SHA-256 chain
      const reopened = await httpReq(port, "GET", `/api/aidd/cases/${caseId}`);
      assert.equal(reopened.status, 200);
      assert.equal(reopened.json?.case?.status, "REOPENED");
      assert.equal(reopened.json?.chainVerification?.valid, true);
      assert.ok(
        reopened.json.case.custodyLedger.some((e) => e.eventType === "PKYC_DELTA_ALERT"),
        "Expected PKYC_DELTA_ALERT in custody ledger"
      );

      // DELETE watchlist item cleanly
      const del1 = await httpReq(port, "DELETE", `/api/aidd/watchlist/${watchId}`);
      assert.equal(del1.status, 200);
      assert.equal(del1.json?.deleted, true);
      assert.equal((await httpReq(port, "DELETE", `/api/aidd/watchlist/${watchId}`)).status, 404);
    });
  });

  it("enforces path traversal 400, missing 404, auth 401, and ARGUS_DEMO_MODE=1 403 across all M22 endpoints", async () => {
    await withTempApp(false, async (port) => {
      // Traversal / invalid IDs -> 400
      assert.equal((await httpReq(port, "GET", "/api/aidd/cases/../etc")).status, 400);
      assert.equal((await httpReq(port, "GET", "/api/aidd/cases/..%2Fetc")).status, 400);
      assert.equal((await httpReq(port, "GET", "/api/aidd/cases/..%2Fetc/verify")).status, 400);
      assert.equal((await httpReq(port, "POST", "/api/aidd/cases/../etc/evidence", { title: "X" })).status, 400);
      assert.equal((await httpReq(port, "POST", "/api/aidd/cases/..%2Fetc/submit", { makerId: "a" })).status, 400);
      assert.equal((await httpReq(port, "POST", "/api/aidd/cases/..%2Fetc/approve", { checkerId: "b" })).status, 400);
      assert.equal((await httpReq(port, "DELETE", "/api/aidd/watchlist/../etc")).status, 400);

      // Missing valid ID -> 404
      assert.equal((await httpReq(port, "GET", "/api/aidd/cases/CASE-20261205-FFFFFF")).status, 404);
      assert.equal((await httpReq(port, "GET", "/api/aidd/cases/CASE-20261205-FFFFFF/verify")).status, 404);
      assert.equal((await httpReq(port, "DELETE", "/api/aidd/watchlist/WATCH-20261205-FFFFFF")).status, 404);

      // Auth 401 when PIN + requireLocalhostAuth enabled
      const sec = await httpReq(port, "POST", "/api/security", {
        action: "enable",
        pin: "424242",
        requireLocalhostAuth: true,
      });
      assert.equal(sec.status, 200);
      const token = sec.json.token;

      assert.equal((await httpReq(port, "GET", "/api/aidd/cases")).status, 401);
      assert.equal((await httpReq(port, "POST", "/api/aidd/cases", { subjectName: "X" })).status, 401);
      assert.equal((await httpReq(port, "GET", "/api/aidd/cases/CASE-20261205-FFFFFF")).status, 401);
      assert.equal((await httpReq(port, "GET", "/api/aidd/cases/CASE-20261205-FFFFFF/verify")).status, 401);
      assert.equal((await httpReq(port, "POST", "/api/aidd/cases/CASE-20261205-FFFFFF/evidence", {})).status, 401);
      assert.equal((await httpReq(port, "POST", "/api/aidd/cases/CASE-20261205-FFFFFF/submit", {})).status, 401);
      assert.equal((await httpReq(port, "POST", "/api/aidd/cases/CASE-20261205-FFFFFF/approve", {})).status, 401);
      assert.equal((await httpReq(port, "GET", "/api/aidd/watchlist")).status, 401);
      assert.equal((await httpReq(port, "POST", "/api/aidd/watchlist", { name: "X" })).status, 401);
      assert.equal((await httpReq(port, "DELETE", "/api/aidd/watchlist/WATCH-20261205-FFFFFF")).status, 401);
      assert.equal((await httpReq(port, "POST", "/api/aidd/watchlist/sweep", {})).status, 401);

      const authed = await httpReq(port, "GET", "/api/aidd/cases", null, { Authorization: `Bearer ${token}` });
      assert.equal(authed.status, 200);
    });

    // ARGUS_DEMO_MODE=1 -> 403 across ALL M22 routes
    await withTempApp(true, async (port) => {
      assert.equal((await httpReq(port, "GET", "/api/aidd/cases")).status, 403);
      assert.equal((await httpReq(port, "POST", "/api/aidd/cases", { subjectName: "X" })).status, 403);
      assert.equal((await httpReq(port, "GET", "/api/aidd/cases/CASE-20261205-AAAAAA")).status, 403);
      assert.equal((await httpReq(port, "GET", "/api/aidd/cases/CASE-20261205-AAAAAA/verify")).status, 403);
      assert.equal((await httpReq(port, "POST", "/api/aidd/cases/CASE-20261205-AAAAAA/evidence", {})).status, 403);
      assert.equal((await httpReq(port, "POST", "/api/aidd/cases/CASE-20261205-AAAAAA/submit", {})).status, 403);
      assert.equal((await httpReq(port, "POST", "/api/aidd/cases/CASE-20261205-AAAAAA/approve", {})).status, 403);
      assert.equal((await httpReq(port, "GET", "/api/aidd/watchlist")).status, 403);
      assert.equal((await httpReq(port, "POST", "/api/aidd/watchlist", { name: "X" })).status, 403);
      assert.equal((await httpReq(port, "DELETE", "/api/aidd/watchlist/WATCH-20261205-AAAAAA")).status, 403);
      assert.equal((await httpReq(port, "POST", "/api/aidd/watchlist/sweep", {})).status, 403);
    });
  });

  it("exposes Case Management, 4-Eyes Maker-Checker & pKYC Watchlist UI hooks in tepegoz-workbench.html with zero on*= and zero innerHTML", () => {
    for (const token of [
      'id="aiddCaseOpenBtn"',
      'id="aiddCaseRefreshBtn"',
      'id="aiddCaseListWrap"',
      'id="aiddEvidenceTitle"',
      'id="aiddEvidenceSummary"',
      'id="aiddEvidenceActor"',
      'id="aiddEvidenceAddBtn"',
      'id="aiddMakerId"',
      'id="aiddMakerRec"',
      'id="aiddMakerRationale"',
      'id="aiddMakerSubmitBtn"',
      'id="aiddCheckerId"',
      'id="aiddCheckerAction"',
      'id="aiddCheckerRationale"',
      'id="aiddCheckerApproveBtn"',
      'id="aiddCaseVerifyBtn"',
      'id="aiddWatchName"',
      'id="aiddWatchCadence"',
      'id="aiddWatchAddBtn"',
      'id="aiddWatchListWrap"',
      'id="aiddWatchSweepBtn"',
      "/api/aidd/cases",
      "/api/aidd/watchlist",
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
