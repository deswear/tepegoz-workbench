/**
 * TEPEGÖZ AIDD (M22) — Enterprise Case Management, 4-Eyes Maker-Checker Approval,
 * SHA-256 Chain-of-Custody Ledger & Continuous pKYC Watchlist Engine.
 *
 * Zero external dependencies (Node >=22 built-ins only).
 * - Atomic JSON persistence in ARGUS_DATA_DIR / opts.dataDir
 * - Risk-tiered SLA tracking (CRITICAL 24h, HIGH 72h, MEDIUM 168h, LOW 720h)
 * - Strict 4-Eyes segregation of duties (Maker != Checker across case/whitespace variants)
 * - Deterministic SHA-256 tamper-evident chain-of-custody ledger per case
 * - Continuous pKYC Watchlist delta sweep with automatic case reopening
 */

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { readJson, writeJsonAtomic } = require("../core/storage");
const aiddSanctions = require("./aidd-sanctions");
const aiddEngine = require("./aidd-engine");
const { sanitizeSafeUrl } = require("./aidd-export");

const CASES_FILENAME = "aidd-cases.json";
const WATCHLIST_FILENAME = "aidd-watchlist.json";
const MAX_CASES = 500;
const MAX_EVIDENCE_PER_CASE = 100;
const MAX_WATCHLIST_ITEMS = 500;
const ID_RE = /^[A-Za-z0-9_-]{4,80}$/;
const CRYPTO_WALLET_RE = /^(?:0x[a-fA-F0-9]{40}|bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|T[A-Za-z1-9]{33}|4[0-9AB][1-9A-HJ-NP-Za-km-z]{93})$/;

const CASE_STATUSES = [
  "OPEN",
  "IN_REVIEW",
  "PENDING_APPROVAL",
  "APPROVED",
  "REJECTED",
  "ESCALATED_SAR",
  "CLOSED",
  "REOPENED",
];

const TERMINAL_STATUSES = new Set(["APPROVED", "REJECTED", "CLOSED"]);

const MAKER_RECOMMENDATIONS = new Set([
  "APPROVE_ONBOARD",
  "APPROVE_WITH_EDD",
  "REJECT_EXIT",
  "ESCALATE_SAR",
  "FALSE_POSITIVE_CLOSE",
]);

const CHECKER_ACTIONS = new Set([
  "APPROVE",
  "RETURN_TO_MAKER",
  "REJECT",
  "ESCALATE_SAR",
]);

const SLA_HOURS_BY_TIER = {
  CRITICAL: 24,
  HIGH: 72,
  MEDIUM: 168,
  LOW: 720,
};

let _watchlistScreenFnOverride = null;

function _makeError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function _setWatchlistScreenFnForTests(fn) {
  _watchlistScreenFnOverride = typeof fn === "function" ? fn : null;
}

function normalizeActor(actorId) {
  return String(actorId ?? "")
    .trim()
    .toLowerCase()
    .replace(/\s+/g, " ");
}

function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",")}]`;
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
}

function sha256Hex(text) {
  return crypto.createHash("sha256").update(String(text), "utf8").digest("hex");
}

function resolveCasesPath(dataDir) {
  return path.join(aiddSanctions.resolveDataDir(dataDir), CASES_FILENAME);
}

function resolveWatchlistPath(dataDir) {
  return path.join(aiddSanctions.resolveDataDir(dataDir), WATCHLIST_FILENAME);
}

function _readCasesRaw(dataDir) {
  const arr = readJson(resolveCasesPath(dataDir), []);
  return Array.isArray(arr) ? arr : [];
}

function _writeCasesRaw(cases, dataDir) {
  const fp = resolveCasesPath(dataDir);
  const dir = path.dirname(fp);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  writeJsonAtomic(fp, cases);
}

function _readWatchlistRaw(dataDir) {
  const arr = readJson(resolveWatchlistPath(dataDir), []);
  return Array.isArray(arr) ? arr : [];
}

function _writeWatchlistRaw(items, dataDir) {
  const fp = resolveWatchlistPath(dataDir);
  const dir = path.dirname(fp);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  writeJsonAtomic(fp, items);
}

function _validateId(id, errCode, label = "ID") {
  const s = String(id ?? "").trim();
  if (!ID_RE.test(s)) {
    throw _makeError(errCode, `Geçersiz ${label} formatı (yalnızca A-Za-z0-9_-, 4..80 karakter).`);
  }
  return s;
}

function _normalizeTier(tier, score = 0) {
  const t = String(tier || "").trim().toUpperCase();
  if (SLA_HOURS_BY_TIER[t]) return t;
  const n = Number(score || 0);
  if (n >= 85) return "CRITICAL";
  if (n >= 60) return "HIGH";
  if (n >= 35) return "MEDIUM";
  return "LOW";
}

function _computeEntryHash(entry) {
  return sha256Hex(
    canonicalJson({
      seq: entry.seq,
      ts: entry.ts,
      eventType: entry.eventType,
      actorId: entry.actorId,
      payload: entry.payload,
      prevHash: entry.prevHash,
    })
  );
}

function _appendLedgerEntry(caseRecord, { eventType, actorId, payload, ts }) {
  if (!Array.isArray(caseRecord.custodyLedger)) caseRecord.custodyLedger = [];
  const prev = caseRecord.custodyLedger[caseRecord.custodyLedger.length - 1] || null;
  const entry = {
    seq: prev ? prev.seq + 1 : 1,
    ts: ts || new Date().toISOString(),
    eventType: String(eventType || "EVENT"),
    actorId: String(actorId || "system").trim().slice(0, 120) || "system",
    payload: payload && typeof payload === "object" ? payload : {},
    prevHash: prev ? prev.entryHash : "GENESIS",
  };
  entry.entryHash = _computeEntryHash(entry);
  caseRecord.custodyLedger.push(entry);
  return entry;
}

function verifyCaseChain(caseRecord) {
  const ledger = Array.isArray(caseRecord?.custodyLedger) ? caseRecord.custodyLedger : [];
  if (ledger.length === 0) {
    return {
      valid: false,
      entryCount: 0,
      brokenAtSeq: 1,
      reason: "Kanıt zinciri (custodyLedger) boş.",
      headHash: null,
    };
  }

  for (let i = 0; i < ledger.length; i += 1) {
    const entry = ledger[i];
    const expectedSeq = i + 1;
    if (!entry || typeof entry !== "object") {
      return {
        valid: false,
        entryCount: ledger.length,
        brokenAtSeq: expectedSeq,
        reason: `Sıra #${expectedSeq} geçersiz kayıt nesnesi.`,
        headHash: i > 0 ? ledger[i - 1].entryHash : null,
      };
    }
    if (entry.seq !== expectedSeq) {
      return {
        valid: false,
        entryCount: ledger.length,
        brokenAtSeq: expectedSeq,
        reason: `Sıra numarası tutarsız (beklenen ${expectedSeq}, bulunan ${entry.seq}).`,
        headHash: i > 0 ? ledger[i - 1].entryHash : null,
      };
    }
    const expectedPrev = i === 0 ? "GENESIS" : ledger[i - 1].entryHash;
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        entryCount: ledger.length,
        brokenAtSeq: entry.seq,
        reason: `Önceki hash bağlantısı (prevHash) #${entry.seq} kaydında kopuk.`,
        headHash: i > 0 ? ledger[i - 1].entryHash : null,
      };
    }
    const recomputed = _computeEntryHash(entry);
    if (entry.entryHash !== recomputed) {
      return {
        valid: false,
        entryCount: ledger.length,
        brokenAtSeq: entry.seq,
        reason: `SHA-256 içerik özeti #${entry.seq} kaydında uyuşmuyor (kurcalama tespit edildi).`,
        headHash: i > 0 ? ledger[i - 1].entryHash : null,
      };
    }
  }

  return {
    valid: true,
    entryCount: ledger.length,
    brokenAtSeq: null,
    reason: null,
    headHash: ledger[ledger.length - 1].entryHash,
  };
}

function computeSlaStatus(caseRecord, nowMs = Date.now()) {
  if (!caseRecord || typeof caseRecord !== "object") return "ON_TRACK";
  if (TERMINAL_STATUSES.has(String(caseRecord.status || "").toUpperCase())) {
    return "COMPLETED";
  }
  const dueMs = Date.parse(caseRecord.slaDueAt || "");
  if (!Number.isFinite(dueMs)) return "ON_TRACK";
  const startMs = Date.parse(caseRecord.slaStartedAt || caseRecord.createdAt || "");
  const remainingMs = dueMs - nowMs;
  if (remainingMs <= 0) return "BREACHED";
  const totalMs = Number.isFinite(startMs) && dueMs > startMs
    ? (dueMs - startMs)
    : ((SLA_HOURS_BY_TIER[caseRecord.riskTier] || 168) * 3600_000);
  if (remainingMs / totalMs <= 0.25) return "AT_RISK";
  return "ON_TRACK";
}

function _hydrateCaseView(c, nowMs = Date.now()) {
  const slaStatus = computeSlaStatus(c, nowMs);
  const chainVerification = verifyCaseChain(c);
  return {
    ...c,
    slaStatus,
    chainVerification,
  };
}

function createCase(input = {}, opts = {}) {
  if (!input || typeof input !== "object") {
    throw _makeError("CASE_INVALID_INPUT", "Vaka oluşturma verisi nesne olmalıdır.");
  }

  const dataDir = opts.dataDir;
  let dossier = null;
  let dossierId = "";
  if (input.dossierId !== undefined && input.dossierId !== null && String(input.dossierId).trim() !== "") {
    dossierId = _validateId(input.dossierId, "CASE_INVALID_INPUT", "dossierId");
    dossier = aiddEngine.getDossier(dossierId, { dataDir });
  }

  const subjectName = String(
    input.subjectName || input.companyName || input.target || dossier?.companyName || ""
  ).trim().slice(0, 200);
  if (!subjectName) {
    throw _makeError("CASE_INVALID_INPUT", "subjectName veya geçerli bir dossierId zorunludur.");
  }

  const entityType = String(input.entityType || "entity").trim().toLowerCase() === "individual" ? "individual" : "entity";
  const jurisdiction = aiddSanctions.normalizeCountryCode(input.jurisdiction || input.country || dossier?.jurisdiction || "");
  const riskScore = Math.max(0, Math.min(100, Math.round(Number(input.riskScore ?? dossier?.overallScore ?? 0) || 0)));
  const riskTier = _normalizeTier(input.riskTier || dossier?.riskTier, riskScore);
  const ownerId = String(input.ownerId || input.actorId || "analyst-1").trim().slice(0, 120) || "analyst-1";
  const notes = String(input.notes || "").trim().slice(0, 600);

  const nowMs = typeof opts.nowMs === "number" ? opts.nowMs : Date.now();
  const createdAt = new Date(nowMs).toISOString();
  const slaHours = SLA_HOURS_BY_TIER[riskTier] || 168;
  const slaDueAt = new Date(nowMs + slaHours * 3600_000).toISOString();
  const id = `CASE-${createdAt.slice(0, 10).replace(/-/g, "")}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;

  const caseRecord = {
    id,
    dossierId,
    subjectName,
    entityType,
    jurisdiction,
    riskScore,
    riskTier,
    ownerId,
    status: "OPEN",
    slaHours,
    slaStartedAt: createdAt,
    slaDueAt,
    createdAt,
    updatedAt: createdAt,
    notes,
    evidence: [],
    pendingSubmission: null,
    approvalRecord: null,
    approvalHistory: [],
    custodyLedger: [],
  };

  _appendLedgerEntry(caseRecord, {
    eventType: "CASE_CREATED",
    actorId: ownerId,
    ts: createdAt,
    payload: {
      caseId: id,
      dossierId,
      subjectName,
      jurisdiction,
      riskScore,
      riskTier,
      slaHours,
      slaDueAt,
    },
  });

  const all = _readCasesRaw(dataDir);
  const maxCases = Number.isInteger(opts.maxCases) && opts.maxCases > 0 ? opts.maxCases : MAX_CASES;
  if (all.length >= maxCases) {
    throw _makeError("CASE_LIMIT_EXCEEDED", `En fazla ${maxCases} vaka saklanabilir.`);
  }
  all.unshift(caseRecord);
  _writeCasesRaw(all, dataDir);

  return _hydrateCaseView(caseRecord, nowMs);
}

function listCases(opts = {}) {
  const nowMs = typeof opts.nowMs === "number" ? opts.nowMs : Date.now();
  const all = _readCasesRaw(opts.dataDir);
  const byStatus = {};
  for (const s of CASE_STATUSES) byStatus[s] = 0;
  const bySla = { ON_TRACK: 0, AT_RISK: 0, BREACHED: 0, COMPLETED: 0 };

  const cases = all.map((c) => {
    const view = _hydrateCaseView(c, nowMs);
    if (byStatus[view.status] !== undefined) byStatus[view.status] += 1;
    if (bySla[view.slaStatus] !== undefined) bySla[view.slaStatus] += 1;
    return {
      id: view.id,
      dossierId: view.dossierId,
      subjectName: view.subjectName,
      entityType: view.entityType,
      jurisdiction: view.jurisdiction,
      riskScore: view.riskScore,
      riskTier: view.riskTier,
      ownerId: view.ownerId,
      status: view.status,
      slaHours: view.slaHours,
      slaDueAt: view.slaDueAt,
      slaStatus: view.slaStatus,
      evidenceCount: Array.isArray(view.evidence) ? view.evidence.length : 0,
      ledgerCount: view.chainVerification.entryCount,
      chainValid: view.chainVerification.valid,
      pendingMakerId: view.pendingSubmission?.makerId || null,
      createdAt: view.createdAt,
      updatedAt: view.updatedAt,
    };
  });

  return {
    ok: true,
    total: cases.length,
    summary: { byStatus, bySla },
    cases,
  };
}

function summarizeCaseBacklog(cases) {
  const items = Array.isArray(cases) ? cases : [];
  const byStatus = {};
  let closedCount = 0;
  for (const item of items) {
    const status = String(item?.status ?? "").trim().toLowerCase();
    byStatus[status] = (byStatus[status] || 0) + 1;
    if (["closed", "resolved", "archived"].includes(status)) closedCount += 1;
  }
  return { total: items.length, openCount: items.length - closedCount, closedCount, byStatus };
}

function analyzeBacklogSla(cases, { asOfMs, slaHours = 48 } = {}) {
  const items = Array.isArray(cases) ? cases : [];
  const thresholdHours = Number(slaHours);
  if (!Number.isFinite(thresholdHours) || thresholdHours <= 0) {
    throw _makeError("CASE_INVALID_INPUT", "slaHours pozitif bir sayı olmalıdır.");
  }
  const nowMs = typeof asOfMs === "number" && Number.isFinite(asOfMs) ? asOfMs : Date.now();
  const openCases = [];
  for (const item of items) {
    if (!item || typeof item !== "object") continue;
    const status = String(item.status || "").trim().toUpperCase();
    if (TERMINAL_STATUSES.has(status) || ["CLOSED", "RESOLVED", "ARCHIVED"].includes(status)) continue;
    const startedMs = Date.parse(item.slaStartedAt || item.createdAt || "");
    if (!Number.isFinite(startedMs) || startedMs > nowMs) continue;
    openCases.push({
      id: String(item.id || ""),
      ageHours: (nowMs - startedMs) / 3600000,
    });
  }
  const breached = openCases.filter((item) => item.ageHours >= thresholdHours);
  const atRisk = openCases.filter((item) => item.ageHours >= thresholdHours * 0.75);
  const averageOpenAgeHours = openCases.length
    ? openCases.reduce((sum, item) => sum + item.ageHours, 0) / openCases.length
    : 0;
  breached.sort((a, b) => b.ageHours - a.ageHours || a.id.localeCompare(b.id));
  return {
    openCount: openCases.length,
    breachedCount: breached.length,
    atRiskCount: atRisk.length,
    averageOpenAgeHours,
    breachedCaseIds: breached.map((item) => item.id),
  };
}

function getCase(caseId, opts = {}) {
  const id = _validateId(caseId, "CASE_INVALID_INPUT", "caseId");
  const nowMs = typeof opts.nowMs === "number" ? opts.nowMs : Date.now();
  const found = _readCasesRaw(opts.dataDir).find((c) => c && c.id === id) || null;
  if (!found) return null;
  return _hydrateCaseView(found, nowMs);
}

function verifyCaseById(caseId, opts = {}) {
  const id = _validateId(caseId, "CASE_INVALID_INPUT", "caseId");
  const found = _readCasesRaw(opts.dataDir).find((c) => c && c.id === id) || null;
  if (!found) {
    throw _makeError("CASE_NOT_FOUND", `Vaka bulunamadı: ${id}`);
  }
  const verification = verifyCaseChain(found);
  return {
    ok: true,
    caseId: id,
    ...verification,
  };
}

function addCaseEvidence(caseId, evidence = {}, opts = {}) {
  const id = _validateId(caseId, "CASE_INVALID_INPUT", "caseId");
  if (!evidence || typeof evidence !== "object") {
    throw _makeError("CASE_INVALID_INPUT", "Kanıt verisi nesne olmalıdır.");
  }
  const title = String(evidence.title || "").trim().slice(0, 180);
  if (!title) {
    throw _makeError("CASE_INVALID_INPUT", "Kanıt başlığı (title) zorunludur.");
  }

  const rawUrl = String(evidence.sourceUrl || "").trim();
  let sourceUrl = "";
  if (rawUrl) {
    sourceUrl = sanitizeSafeUrl(rawUrl);
    if (!sourceUrl) {
      throw _makeError("CASE_INVALID_INPUT", "sourceUrl yalnızca geçerli http:// veya https:// bağlantısı olabilir.");
    }
  }

  const kind = String(evidence.kind || "DOCUMENT").trim().toUpperCase().slice(0, 40) || "DOCUMENT";
  const summary = String(evidence.summary || "").trim().slice(0, 1000);
  const actorId = String(evidence.actorId || "analyst-1").trim().slice(0, 120) || "analyst-1";

  const all = _readCasesRaw(opts.dataDir);
  const idx = all.findIndex((c) => c && c.id === id);
  if (idx < 0) {
    throw _makeError("CASE_NOT_FOUND", `Vaka bulunamadı: ${id}`);
  }

  const caseRecord = all[idx];
  const nowMs = typeof opts.nowMs === "number" ? opts.nowMs : Date.now();
  const addedAt = new Date(nowMs).toISOString();
  const contentHash = String(evidence.contentHash || "").trim()
    ? String(evidence.contentHash).trim().slice(0, 128)
    : sha256Hex(canonicalJson({ kind, title, summary, sourceUrl }));

  const evidenceItem = {
    evidenceId: `EV-${crypto.randomBytes(4).toString("hex").toUpperCase()}`,
    kind,
    title,
    summary,
    sourceUrl,
    contentHash,
    actorId,
    addedAt,
  };

  if (!Array.isArray(caseRecord.evidence)) caseRecord.evidence = [];
  const maxEvidence = Number.isInteger(opts.maxEvidence) && opts.maxEvidence > 0 ? opts.maxEvidence : MAX_EVIDENCE_PER_CASE;
  if (caseRecord.evidence.length >= maxEvidence) {
    throw _makeError("CASE_LIMIT_EXCEEDED", `Bir vakada en fazla ${maxEvidence} kanıt eklenebilir.`);
  }
  caseRecord.evidence.push(evidenceItem);

  const prevStatus = caseRecord.status;
  if (caseRecord.status === "OPEN") {
    caseRecord.status = "IN_REVIEW";
  }
  caseRecord.updatedAt = addedAt;

  _appendLedgerEntry(caseRecord, {
    eventType: "EVIDENCE_ADDED",
    actorId,
    ts: addedAt,
    payload: {
      evidenceId: evidenceItem.evidenceId,
      kind,
      title,
      contentHash,
      sourceUrl,
      statusTransition: `${prevStatus} -> ${caseRecord.status}`,
    },
  });

  all[idx] = caseRecord;
  _writeCasesRaw(all, opts.dataDir);

  const hydrated = _hydrateCaseView(caseRecord, nowMs);
  return {
    ok: true,
    case: hydrated,
    evidence: evidenceItem,
    chainVerification: hydrated.chainVerification,
  };
}

function submitCaseForApproval(caseId, payload = {}, opts = {}) {
  const id = _validateId(caseId, "CASE_INVALID_INPUT", "caseId");
  if (!payload || typeof payload !== "object") {
    throw _makeError("CASE_INVALID_INPUT", "Maker gönderim verisi nesne olmalıdır.");
  }

  const makerId = String(payload.makerId || "").trim().slice(0, 120);
  const makerKey = normalizeActor(makerId);
  if (!makerKey) {
    throw _makeError("CASE_INVALID_INPUT", "makerId zorunludur.");
  }

  const recommendation = String(payload.recommendation || "").trim().toUpperCase();
  if (!MAKER_RECOMMENDATIONS.has(recommendation)) {
    throw _makeError(
      "CASE_INVALID_INPUT",
      `Geçersiz recommendation. İzin verilenler: ${[...MAKER_RECOMMENDATIONS].join(", ")}`
    );
  }

  const rationale = String(payload.rationale || "").trim().slice(0, 1000);
  if (!rationale) {
    throw _makeError("CASE_INVALID_INPUT", "Maker gerekçesi (rationale) zorunludur.");
  }

  const all = _readCasesRaw(opts.dataDir);
  const idx = all.findIndex((c) => c && c.id === id);
  if (idx < 0) {
    throw _makeError("CASE_NOT_FOUND", `Vaka bulunamadı: ${id}`);
  }

  const caseRecord = all[idx];
  if (caseRecord.status === "PENDING_APPROVAL" || TERMINAL_STATUSES.has(caseRecord.status)) {
    throw _makeError(
      "CASE_INVALID_STATE",
      `Vaka şu an ${caseRecord.status} durumunda; onaya gönderilemez.`
    );
  }

  const nowMs = typeof opts.nowMs === "number" ? opts.nowMs : Date.now();
  const submittedAt = new Date(nowMs).toISOString();
  const prevStatus = caseRecord.status;

  caseRecord.status = "PENDING_APPROVAL";
  caseRecord.pendingSubmission = {
    makerId,
    makerKey,
    recommendation,
    rationale,
    submittedAt,
  };
  caseRecord.updatedAt = submittedAt;

  _appendLedgerEntry(caseRecord, {
    eventType: "MAKER_SUBMITTED",
    actorId: makerId,
    ts: submittedAt,
    payload: {
      makerId,
      recommendation,
      rationale,
      statusTransition: `${prevStatus} -> PENDING_APPROVAL`,
    },
  });

  all[idx] = caseRecord;
  _writeCasesRaw(all, opts.dataDir);

  const hydrated = _hydrateCaseView(caseRecord, nowMs);
  return {
    ok: true,
    case: hydrated,
    pendingSubmission: caseRecord.pendingSubmission,
    chainVerification: hydrated.chainVerification,
  };
}

function decideCaseApproval(caseId, payload = {}, opts = {}) {
  const id = _validateId(caseId, "CASE_INVALID_INPUT", "caseId");
  if (!payload || typeof payload !== "object") {
    throw _makeError("CASE_INVALID_INPUT", "Checker karar verisi nesne olmalıdır.");
  }

  const checkerId = String(payload.checkerId || "").trim().slice(0, 120);
  const checkerKey = normalizeActor(checkerId);
  if (!checkerKey) {
    throw _makeError("CASE_INVALID_INPUT", "checkerId zorunludur.");
  }

  const action = String(payload.action || "").trim().toUpperCase();
  if (!CHECKER_ACTIONS.has(action)) {
    throw _makeError(
      "CASE_INVALID_INPUT",
      `Geçersiz Checker aksiyonu. İzin verilenler: ${[...CHECKER_ACTIONS].join(", ")}`
    );
  }

  const rationale = String(payload.rationale || "").trim().slice(0, 1000);
  if (!rationale) {
    throw _makeError("CASE_INVALID_INPUT", "Checker gerekçesi (rationale) zorunludur.");
  }

  const all = _readCasesRaw(opts.dataDir);
  const idx = all.findIndex((c) => c && c.id === id);
  if (idx < 0) {
    throw _makeError("CASE_NOT_FOUND", `Vaka bulunamadı: ${id}`);
  }

  const caseRecord = all[idx];
  if (caseRecord.status !== "PENDING_APPROVAL" || !caseRecord.pendingSubmission) {
    throw _makeError(
      "CASE_INVALID_STATE",
      `Vaka PENDING_APPROVAL durumunda değil (mevcut: ${caseRecord.status}).`
    );
  }

  // HARD 4-EYES SEGREGATION OF DUTIES ENFORCEMENT
  const makerKey = normalizeActor(caseRecord.pendingSubmission.makerId);
  if (checkerKey === makerKey) {
    throw _makeError(
      "CASE_FOUR_EYES_VIOLATION",
      "4-Göz (Maker-Checker) ihlali: Vakayı onaya gönderen analist kendi kararını onaylayamaz."
    );
  }

  const statusMap = {
    APPROVE: "APPROVED",
    REJECT: "REJECTED",
    ESCALATE_SAR: "ESCALATED_SAR",
    RETURN_TO_MAKER: "IN_REVIEW",
  };
  const nextStatus = statusMap[action];
  const nowMs = typeof opts.nowMs === "number" ? opts.nowMs : Date.now();
  const decidedAt = new Date(nowMs).toISOString();

  const approvalRecord = {
    approvalId: `APR-${crypto.randomBytes(4).toString("hex").toUpperCase()}`,
    makerId: caseRecord.pendingSubmission.makerId,
    checkerId,
    recommendation: caseRecord.pendingSubmission.recommendation,
    action,
    rationale,
    resultingStatus: nextStatus,
    decidedAt,
  };

  caseRecord.status = nextStatus;
  caseRecord.approvalRecord = approvalRecord;
  if (!Array.isArray(caseRecord.approvalHistory)) caseRecord.approvalHistory = [];
  caseRecord.approvalHistory.push(approvalRecord);
  caseRecord.pendingSubmission = null;
  caseRecord.updatedAt = decidedAt;

  _appendLedgerEntry(caseRecord, {
    eventType: "CHECKER_DECIDED",
    actorId: checkerId,
    ts: decidedAt,
    payload: {
      approvalId: approvalRecord.approvalId,
      makerId: approvalRecord.makerId,
      checkerId,
      recommendation: approvalRecord.recommendation,
      action,
      rationale,
      statusTransition: `PENDING_APPROVAL -> ${nextStatus}`,
    },
  });

  all[idx] = caseRecord;
  _writeCasesRaw(all, opts.dataDir);

  const hydrated = _hydrateCaseView(caseRecord, nowMs);
  return {
    ok: true,
    case: hydrated,
    approvalRecord,
    chainVerification: hydrated.chainVerification,
  };
}

function listWatchlist(opts = {}) {
  const nowMs = typeof opts.nowMs === "number" ? opts.nowMs : Date.now();
  const items = _readWatchlistRaw(opts.dataDir);
  const activeCount = items.filter((it) => it && it.status === "ACTIVE").length;
  const dueCount = items.filter(
    (it) => it && it.status === "ACTIVE" && (!it.nextDueAt || Date.parse(it.nextDueAt) <= nowMs)
  ).length;
  return {
    ok: true,
    total: items.length,
    activeCount,
    dueCount,
    items,
  };
}

function addWatchlistItem(input = {}, opts = {}) {
  if (!input || typeof input !== "object") {
    throw _makeError("WATCHLIST_INVALID_INPUT", "Watchlist girdisi nesne olmalıdır.");
  }

  const name = String(input.name || input.subjectName || input.companyName || "").trim().slice(0, 200);
  const wallet = String(input.wallet || input.crypto || "").trim().slice(0, 128);
  const lei = String(input.lei || "").trim().toUpperCase().slice(0, 32);
  if (!name && !wallet && !lei) {
    throw _makeError("WATCHLIST_INVALID_INPUT", "İzlenecek kurum/kişi adı (name), LEI veya kripto cüzdanı zorunludur.");
  }

  let dossierId = "";
  if (input.dossierId !== undefined && input.dossierId !== null && String(input.dossierId).trim() !== "") {
    dossierId = _validateId(input.dossierId, "WATCHLIST_INVALID_INPUT", "dossierId");
  }
  let caseId = "";
  if (input.caseId !== undefined && input.caseId !== null && String(input.caseId).trim() !== "") {
    caseId = _validateId(input.caseId, "WATCHLIST_INVALID_INPUT", "caseId");
  }

  const rawCadence = input.cadenceDays !== undefined ? Number(input.cadenceDays) : 30;
  if (!Number.isFinite(rawCadence) || rawCadence < 1 || rawCadence > 365) {
    throw _makeError("WATCHLIST_INVALID_INPUT", "cadenceDays 1 ile 365 arasında olmalıdır.");
  }
  const cadenceDays = Math.round(rawCadence);

  const nowMs = typeof opts.nowMs === "number" ? opts.nowMs : Date.now();
  const createdAt = new Date(nowMs).toISOString();
  const id = `WATCH-${createdAt.slice(0, 10).replace(/-/g, "")}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;

  const baselineScore = Math.max(0, Math.min(100, Math.round(Number(input.baselineScore || 0) || 0)));
  const baselineMatchIds = Array.isArray(input.baselineMatchIds)
    ? [...new Set(input.baselineMatchIds.map((x) => String(x || "").trim()).filter(Boolean))]
    : [];

  const nextDueAt = input.nextDueAt && Number.isFinite(Date.parse(input.nextDueAt))
    ? new Date(Date.parse(input.nextDueAt)).toISOString()
    : new Date(nowMs + cadenceDays * 86400_000).toISOString();

  const item = {
    id,
    name: name || wallet || lei,
    entityType: String(input.entityType || "entity").trim().toLowerCase() === "individual" ? "individual" : "entity",
    jurisdiction: aiddSanctions.normalizeCountryCode(input.jurisdiction || input.country || ""),
    domain: String(input.domain || "").trim().toLowerCase().slice(0, 160),
    dob: String(input.dob || "").trim().slice(0, 32),
    lei,
    wallet: wallet || (CRYPTO_WALLET_RE.test(name) ? name : ""),
    dossierId,
    caseId,
    cadenceDays,
    baselineScore,
    baselineMatchIds,
    baselineCryptoHit: Boolean(input.baselineCryptoHit),
    lastScreenedAt: input.lastScreenedAt || null,
    nextDueAt,
    status: "ACTIVE",
    createdAt,
  };

  const all = _readWatchlistRaw(opts.dataDir);
  const maxItems = Number.isInteger(opts.maxItems) && opts.maxItems > 0 ? opts.maxItems : MAX_WATCHLIST_ITEMS;
  if (all.length >= maxItems) {
    throw _makeError("WATCHLIST_LIMIT_EXCEEDED", `İzleme listesinde en fazla ${maxItems} kayıt tutulabilir.`);
  }
  all.unshift(item);
  _writeWatchlistRaw(all, opts.dataDir);

  return item;
}

function removeWatchlistItem(itemId, opts = {}) {
  const id = _validateId(itemId, "WATCHLIST_INVALID_INPUT", "watchlistId");
  const all = _readWatchlistRaw(opts.dataDir);
  const next = all.filter((it) => it && it.id !== id);
  if (next.length === all.length) {
    throw _makeError("WATCHLIST_NOT_FOUND", `Watchlist kaydı bulunamadı: ${id}`);
  }
  _writeWatchlistRaw(next, opts.dataDir);
  return { ok: true, deleted: true, id };
}

async function runWatchlistSweep(opts = {}) {
  const dataDir = opts.dataDir;
  const nowMs = typeof opts.nowMs === "number" ? opts.nowMs : Date.now();
  const sweptAt = new Date(nowMs).toISOString();
  const sweepId = `SWEEP-${sweptAt.slice(0, 10).replace(/-/g, "")}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
  const force = Boolean(opts.force);

  const screenFn =
    typeof opts.screenFn === "function"
      ? opts.screenFn
      : (_watchlistScreenFnOverride || aiddSanctions.screenEntity);

  const screenOpts = {
    dataDir,
    records: opts.records,
    dispositions: opts.dispositions,
    threshold: Number.isFinite(Number(opts.threshold)) ? Number(opts.threshold) : 72,
    limit: 10,
  };

  const watchlist = _readWatchlistRaw(dataDir);
  const cases = _readCasesRaw(dataDir);
  let casesMutated = false;

  const alerts = [];
  const reopenedCaseIds = [];
  let checkedCount = 0;

  for (const item of watchlist) {
    if (!item || item.status !== "ACTIVE") continue;
    const isDue = !item.nextDueAt || Date.parse(item.nextDueAt) <= nowMs;
    if (!force && !isDue) continue;

    checkedCount += 1;
    const identifiers = [];
    if (item.lei) identifiers.push(item.lei);
    if (item.wallet) identifiers.push(item.wallet);
    if (!item.wallet && CRYPTO_WALLET_RE.test(item.name)) identifiers.push(item.name);

    let sRes;
    try {
      sRes = await screenFn(
        {
          name: item.name,
          entityType: item.entityType,
          country: item.jurisdiction,
          dob: item.dob,
          identifiers,
        },
        screenOpts
      );
    } catch {
      sRes = { ok: false, highestScore: 0, matches: [] };
    }

    const matches = Array.isArray(sRes?.matches) ? sRes.matches : [];
    const currentScore = Math.max(0, Math.min(100, Math.round(Number(sRes?.highestScore || matches[0]?.score || 0) || 0)));
    const currentMatchIds = matches
      .map((m) => String(m?.id || m?.name || "").trim())
      .filter(Boolean);

    const prevSet = new Set(Array.isArray(item.baselineMatchIds) ? item.baselineMatchIds : []);
    const newMatchIds = currentMatchIds.filter((mid) => !prevSet.has(mid));

    const walletLower = (item.wallet || (CRYPTO_WALLET_RE.test(item.name) ? item.name : "")).toLowerCase();
    const cryptoHit = Boolean(
      sRes?.cryptoHit ||
      matches.some((m) => {
        if (!m) return false;
        const reason = String(m.matchReason || "").toUpperCase();
        const addrs = Array.isArray(m.cryptoAddresses) ? m.cryptoAddresses.map((a) => String(a).toLowerCase()) : [];
        return (walletLower && addrs.includes(walletLower)) || reason.includes("CRYPTO");
      })
    );
    const newCryptoHit = cryptoHit && !item.baselineCryptoHit;

    const prevScore = Number(item.baselineScore || 0);
    const scoreDelta = currentScore - prevScore;
    const materialDelta = newMatchIds.length > 0 || newCryptoHit || scoreDelta >= 15;

    item.lastScreenedAt = sweptAt;
    item.nextDueAt = new Date(nowMs + (Number(item.cadenceDays) || 30) * 86400_000).toISOString();
    item.baselineScore = currentScore;
    item.baselineMatchIds = [...new Set([...prevSet, ...currentMatchIds])];
    if (cryptoHit) item.baselineCryptoHit = true;

    if (materialDelta) {
      let reopened = false;
      let linkedCaseStatus = null;

      if (item.caseId) {
        const cIdx = cases.findIndex((c) => c && c.id === item.caseId);
        if (cIdx >= 0) {
          const c = cases[cIdx];
          const prevStatus = c.status;
          if (prevStatus === "APPROVED" || prevStatus === "CLOSED") {
            c.status = "REOPENED";
            reopened = true;
            const escalatedTier = currentScore >= 85 || newCryptoHit ? "CRITICAL" : _normalizeTier(c.riskTier, Math.max(c.riskScore, currentScore));
            c.riskTier = escalatedTier;
            c.riskScore = Math.max(Number(c.riskScore || 0), currentScore);
            c.slaHours = SLA_HOURS_BY_TIER[escalatedTier] || 72;
            c.slaStartedAt = sweptAt;
            c.slaDueAt = new Date(nowMs + c.slaHours * 3600_000).toISOString();
            if (!reopenedCaseIds.includes(c.id)) reopenedCaseIds.push(c.id);
          }
          c.updatedAt = sweptAt;
          linkedCaseStatus = c.status;

          _appendLedgerEntry(c, {
            eventType: "PKYC_DELTA_ALERT",
            actorId: "pkyc-watchlist-engine",
            ts: sweptAt,
            payload: {
              sweepId,
              watchlistId: item.id,
              subjectName: item.name,
              prevScore,
              currentScore,
              scoreDelta,
              newMatchIds,
              newCryptoHit,
              statusTransition: `${prevStatus} -> ${c.status}`,
            },
          });
          casesMutated = true;
        }
      }

      alerts.push({
        watchlistId: item.id,
        name: item.name,
        caseId: item.caseId || null,
        dossierId: item.dossierId || null,
        prevScore,
        currentScore,
        scoreDelta,
        newMatchIds,
        newCryptoHit,
        reopened,
        linkedCaseStatus,
        topMatch: matches[0] ? { id: matches[0].id, list: matches[0].list, name: matches[0].displayName || matches[0].name, score: matches[0].score } : null,
      });
    }
  }

  _writeWatchlistRaw(watchlist, dataDir);
  if (casesMutated) {
    _writeCasesRaw(cases, dataDir);
  }

  return {
    ok: true,
    sweepId,
    sweptAt,
    checkedCount,
    alertCount: alerts.length,
    reopenedCaseIds,
    alerts,
  };
}

module.exports = {
  ID_RE,
  MAX_CASES,
  MAX_EVIDENCE_PER_CASE,
  MAX_WATCHLIST_ITEMS,
  CASE_STATUSES,
  SLA_HOURS_BY_TIER,
  MAKER_RECOMMENDATIONS,
  CHECKER_ACTIONS,
  normalizeActor,
  canonicalJson,
  computeSlaStatus,
  resolveCasesPath,
  resolveWatchlistPath,
  createCase,
  listCases,
  summarizeCaseBacklog,
  analyzeBacklogSla,
  getCase,
  addCaseEvidence,
  submitCaseForApproval,
  decideCaseApproval,
  verifyCaseChain,
  verifyCaseById,
  listWatchlist,
  addWatchlistItem,
  removeWatchlistItem,
  runWatchlistSweep,
  _setWatchlistScreenFnForTests,
};
