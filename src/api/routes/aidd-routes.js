"use strict";

const aiddSanctions = require("../../ai/aidd-sanctions");
const aiddUbo = require("../../ai/aidd-ubo");
const aiddEngine = require("../../ai/aidd-engine");
const aiddExport = require("../../ai/aidd-export");
const aiddBatch = require("../../ai/aidd-batch");
const aiddCases = require("../../ai/aidd-cases");
const aiddPhonetics = require("../../ai/aidd-phonetics");
const aiddPaymentTbml = require("../../ai/aidd-payment-tbml");
const aiddCompliance = require("../../ai/aidd-identifiers-fatca-crs");
const aiddCryptoRegistry = require("../../ai/aidd-crypto-registry");
const aiddLedger = require("../../ai/aidd-ledger");
const aiddKycAdvisory = require("../../ai/aidd-kyc-advisory");
const aiddDocumentIntake = require("../../ai/aidd-document-intake");
const osintTruth = require("../../ai/osint-truth-engine");

const DOSSIER_ID_RE = /^[A-Za-z0-9_-]{4,80}$/;
const VALID_AIDD_EXPORT_FORMATS = new Set(["html", "bods", "sar", "sar-md", "json", "svg", "pdf"]);
const AIDD_EXPORT_HTML_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'";
const AIDD_EXPORT_SVG_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'";

function sanitizeExportFilename(rawId, ext) {
  const safe = String(rawId || "")
    .replace(/[^A-Za-z0-9_-]/g, "")
    .slice(0, 64) || "dossier";
  const safeExt = String(ext || "txt").replace(/[^A-Za-z0-9.-]/g, "") || "txt";
  return `tepegoz-aidd-${safe}.${safeExt}`;
}

function createRateLimiter(windowMs, maxCount) {
  const rateMap = new Map();
  return function checkLimit(req) {
    const key = String(req?.socket?.remoteAddress || "local");
    const now = Date.now();
    let rec = rateMap.get(key);
    if (!rec || now - rec.windowStart > windowMs) {
      if (rateMap.size > 128) rateMap.clear();
      rec = { windowStart: now, count: 0 };
      rateMap.set(key, rec);
    }
    if (rec.count >= maxCount) {
      const retryAfterSec = Math.max(1, Math.ceil((windowMs - (now - rec.windowStart)) / 1000));
      return { ok: false, retryAfterSec };
    }
    rec.count += 1;
    return { ok: true };
  };
}

/**
 * Create static routes and dynamic route matcher for /api/aidd/*.
 */
function createAiddRoutes({
  sendJson,
  readJsonBody,
  auditLog,
  aiddDataDir,
  corpReconRunner,
  batchScreenFn,
  documentAnalyzer,
  documentBundleAnalyzer,
  sanctionsSyncFn,
  BASELINE_SECURITY_HEADERS,
  MAX_JSON_BODY_BYTES,
}) {
  const BATCH_MAX_CONCURRENT = 2;
  let batchActive = 0;

  const PAYMENT_MAX_CONCURRENT = 4;
  let paymentActive = 0;

  const M26_MAX_CONCURRENT = 2;
  let m26Active = 0;

  const DOC_ANALYZE_MAX_CONCURRENT = 2;
  let docAnalyzeActive = 0;

  const SYNC_MAX_CONCURRENT = 1;
  let syncActive = 0;

  const runDocumentAnalyzer =
    typeof documentAnalyzer === "function" ? documentAnalyzer : aiddDocumentIntake.analyzeKycDocument;
  const runDocumentBundleAnalyzer =
    typeof documentBundleAnalyzer === "function" ? documentBundleAnalyzer : aiddDocumentIntake.analyzeKycDocumentBundle;
  const runSanctionsSync =
    typeof sanctionsSyncFn === "function" ? sanctionsSyncFn : aiddSanctions.syncSanctionsFeeds;

  const checkM26RateLimit = createRateLimiter(60 * 1000, 20);
  const checkDocAnalyzeRateLimit = createRateLimiter(60 * 1000, 15);
  const checkComplianceRateLimit = createRateLimiter(60 * 1000, 40);
  const checkPaymentRateLimit = createRateLimiter(60 * 1000, 40);
  const checkBatchRateLimit = createRateLimiter(60 * 1000, 30);
  const checkSyncRateLimit = createRateLimiter(60 * 1000, 4);
  const checkAssessRateLimit = createRateLimiter(60 * 1000, 40);
  const checkExportRateLimit = createRateLimiter(60 * 1000, 40);
  const checkScreenRateLimit = createRateLimiter(60 * 1000, 80);

  function enforceRateLimit(req, res, checker, message) {
    const rl = checker(req);
    if (!rl.ok) {
      sendJson(
        res,
        429,
        { ok: false, error: message, retryAfterSec: rl.retryAfterSec },
        { "Retry-After": String(rl.retryAfterSec) }
      );
      return false;
    }
    return true;
  }

  function isValidRawParamId(rawId) {
    return Boolean(
      rawId &&
      !rawId.includes("/") &&
      !rawId.includes("\\") &&
      !rawId.includes("%") &&
      !rawId.includes("..") &&
      DOSSIER_ID_RE.test(rawId)
    );
  }

  function handleCaseError(res, err) {
    const code = String(err?.code || "");
    if (
      code === "CASE_INVALID_INPUT" ||
      code === "WATCHLIST_INVALID_INPUT" ||
      code === "CASE_LIMIT_EXCEEDED" ||
      code === "WATCHLIST_LIMIT_EXCEEDED"
    ) {
      sendJson(res, 400, { ok: false, code, error: err.message });
      return true;
    }
    if (code === "CASE_NOT_FOUND" || code === "WATCHLIST_NOT_FOUND") {
      sendJson(res, 404, { ok: false, code, error: err.message });
      return true;
    }
    if (code === "CASE_FOUR_EYES_VIOLATION" || code === "CASE_INVALID_STATE") {
      sendJson(res, 409, { ok: false, code, error: err.message });
      return true;
    }
    return false;
  }

  function handleLedgerError(res, err) {
    const code = String(err?.code || "");
    if (
      code === "LEDGER_INVALID_ID" ||
      code === "LEDGER_INVALID_INPUT" ||
      code === "LEDGER_INVALID_SUBJECT" ||
      code === "LEDGER_INVALID_PROFILE" ||
      code === "LEDGER_INVALID_FACT_TYPE" ||
      code === "LEDGER_INVALID_COVERAGE_STATUS" ||
      code === "LEDGER_INVALID_KIND"
    ) {
      sendJson(res, 400, { ok: false, code, error: err.message });
      return true;
    }
    if (code === "LEDGER_NOT_FOUND") {
      sendJson(res, 404, { ok: false, code, error: err.message });
      return true;
    }
    return false;
  }

  function sendAiddNetworkResponse(res, network, rawFormat) {
    const fmt = String(rawFormat || "json").trim().toLowerCase();
    if (fmt !== "json" && fmt !== "svg") {
      sendJson(res, 400, { ok: false, error: "Geçersiz ağ formatı (desteklenenler: json, svg)." });
      return;
    }
    try {
      auditLog.append({
        tool: "aidd_network",
        decision: "executed",
        reason: `dossiers_${network.dossierCount || 0}_pivots_${(network.sharedPivots || []).length}_${fmt}`,
      });
    } catch {
      // ignore audit failure
    }
    if (fmt === "svg") {
      const svg = aiddBatch.renderCrossCaseNetworkSvg(network);
      const buf = Buffer.from(String(svg || ""), "utf8");
      if (res.writableEnded || res.destroyed) return;
      res.writeHead(200, {
        ...BASELINE_SECURITY_HEADERS,
        "Content-Type": "image/svg+xml; charset=utf-8",
        "Content-Length": buf.length,
        "Cache-Control": "no-store",
        "Content-Security-Policy": AIDD_EXPORT_SVG_CSP,
        "Content-Disposition": 'attachment; filename="tepegoz-cross-case-network.svg"',
      });
      res.end(buf);
      return;
    }
    sendJson(res, 200, network);
  }

  function parseExportLang(rawLang) {
    if (rawLang === undefined || rawLang === null || String(rawLang).trim() === "") {
      return { ok: true, lang: "tr" };
    }
    const norm = String(rawLang).trim().toLowerCase();
    if (norm === "tr" || norm === "en") {
      return { ok: true, lang: norm };
    }
    return { ok: false, error: "Geçersiz dil parametresi (desteklenenler: tr, en)." };
  }

  function resolveOptionalExportLedger(rawLedgerId) {
    if (rawLedgerId === undefined || rawLedgerId === null || String(rawLedgerId).trim() === "") {
      return { ok: true, ledger: null };
    }
    const lid = String(rawLedgerId).trim();
    if (!aiddLedger.LEDGER_ID_RE.test(lid)) {
      return {
        ok: false,
        status: 400,
        code: "LEDGER_INVALID_ID",
        error: "Geçersiz defter kimliği (ledgerId).",
      };
    }
    const inv = aiddLedger.getInvestigation(lid, { dataDir: aiddDataDir });
    if (!inv) {
      return {
        ok: false,
        status: 404,
        code: "LEDGER_NOT_FOUND",
        error: "İnceleme defteri kaydı bulunamadı.",
      };
    }
    return { ok: true, ledger: inv };
  }

  async function sendAiddExportResponse(res, dossier, rawFormat, rawMd = false, lang = "tr", extraOpts = {}) {
    let fmt = String(rawFormat || "html").trim().toLowerCase();
    if (!VALID_AIDD_EXPORT_FORMATS.has(fmt)) {
      sendJson(res, 400, {
        ok: false,
        error: "Geçersiz dışa aktarma formatı. Desteklenenler: html, bods, sar, sar-md, json, svg, pdf.",
      });
      return;
    }
    if (fmt === "sar" && rawMd) fmt = "sar-md";
    const baseId = dossier?.dossierId || dossier?.id || "dossier";
    const exportOpts = { lang, ...(extraOpts && extraOpts.ledger ? { ledger: extraOpts.ledger } : {}) };

    if (fmt === "pdf") {
      try {
        const pdfBuf = await aiddExport.renderExecutivePdfBuffer(dossier, exportOpts);
        try {
          auditLog.append({
            tool: "aidd_export",
            decision: "executed",
            reason: `pdf_${lang}`,
            args: { dossierId: String(baseId).slice(0, 80), format: "pdf", lang, bytes: pdfBuf.length },
          });
        } catch {
          // ignore audit failure
        }
        if (res.writableEnded || res.destroyed) return;
        res.writeHead(200, {
          ...BASELINE_SECURITY_HEADERS,
          "Content-Type": "application/pdf",
          "Content-Length": pdfBuf.length,
          "Cache-Control": "no-store",
          "Content-Disposition": `attachment; filename="${sanitizeExportFilename(baseId, "dossier.pdf")}"`,
        });
        res.end(pdfBuf);
        return;
      } catch (err) {
        const code = String(err?.code || "PDF_ERROR");
        try {
          auditLog.append({
            tool: "aidd_export",
            decision: "failed",
            reason: code,
            args: { dossierId: String(baseId).slice(0, 80), format: "pdf", lang },
          });
        } catch {
          // ignore audit failure
        }
        const status =
          code === "PDF_UNAVAILABLE"
            ? 503
            : code === "PDF_INVALID_INPUT"
            ? 400
            : code === "PDF_TIMEOUT"
            ? 504
            : 502;
        sendJson(res, status, {
          ok: false,
          code,
          error: err?.message || "PDF raporu oluşturulamadı.",
        });
        return;
      }
    }

    try {
      auditLog.append({
        tool: "aidd_export",
        decision: "executed",
        reason: `${fmt}_${lang}`,
        args: { dossierId: String(baseId).slice(0, 80), format: fmt, lang },
      });
    } catch {
      // ignore audit failure
    }

    if (fmt === "svg") {
      const svg = aiddExport.renderUboGraphSvg(dossier, { lang });
      const buf = Buffer.from(String(svg || ""), "utf8");
      if (res.writableEnded || res.destroyed) return;
      res.writeHead(200, {
        ...BASELINE_SECURITY_HEADERS,
        "Content-Type": "image/svg+xml; charset=utf-8",
        "Content-Length": buf.length,
        "Cache-Control": "no-store",
        "Content-Security-Policy": AIDD_EXPORT_SVG_CSP,
        "Content-Disposition": `attachment; filename="${sanitizeExportFilename(baseId, "ubo-graph.svg")}"`,
      });
      res.end(buf);
      return;
    }

    if (fmt === "html") {
      const html = aiddExport.renderExecutiveHtmlReport(dossier, exportOpts);
      const buf = Buffer.from(String(html || ""), "utf8");
      if (res.writableEnded || res.destroyed) return;
      res.writeHead(200, {
        ...BASELINE_SECURITY_HEADERS,
        "Content-Type": "text/html; charset=utf-8",
        "Content-Length": buf.length,
        "Cache-Control": "no-store",
        "Content-Security-Policy": AIDD_EXPORT_HTML_CSP,
        "Content-Disposition": `inline; filename="${sanitizeExportFilename(baseId, "html")}"`,
      });
      res.end(buf);
      return;
    }
    if (fmt === "bods") {
      const pkg = aiddExport.buildBodsPackage(dossier);
      sendJson(res, 200, pkg, {
        "Content-Disposition": `attachment; filename="${sanitizeExportFilename(baseId, "bods.json")}"`,
      });
      return;
    }
    if (fmt === "sar") {
      const draft = aiddExport.buildSarStrDraft(dossier, { lang });
      sendJson(res, 200, draft, {
        "Content-Disposition": `attachment; filename="${sanitizeExportFilename(baseId, "sar.json")}"`,
      });
      return;
    }
    if (fmt === "sar-md") {
      const draft = aiddExport.buildSarStrDraft(dossier, { lang });
      const buf = Buffer.from(String(draft.narrativeMarkdown || ""), "utf8");
      if (res.writableEnded || res.destroyed) return;
      res.writeHead(200, {
        ...BASELINE_SECURITY_HEADERS,
        "Content-Type": "text/markdown; charset=utf-8",
        "Content-Length": buf.length,
        "Cache-Control": "no-store",
        "Content-Disposition": `attachment; filename="${sanitizeExportFilename(baseId, "sar.md")}"`,
      });
      res.end(buf);
      return;
    }
    sendJson(res, 200, dossier, {
      "Content-Disposition": `attachment; filename="${sanitizeExportFilename(baseId, "json")}"`,
    });
  }

  const routes = {
    "/api/aidd/sanctions/status": {
      GET: async (_req, res) => {
        sendJson(res, 200, aiddSanctions.getSanctionsStatus({ dataDir: aiddDataDir }));
      },
    },
    "/api/aidd/sanctions/sync": {
      POST: async (req, res) => {
        if (syncActive >= SYNC_MAX_CONCURRENT) {
          sendJson(res, 429, {
            ok: false,
            error: "Yaptırım listesi güncellemesi zaten sürüyor.",
          });
          return;
        }
        if (!enforceRateLimit(req, res, checkSyncRateLimit, "Yaptırım listesi güncelleme hız sınırı aşıldı; lütfen kısa süre bekleyin.")) {
          return;
        }
        syncActive += 1;
        let result;
        try {
          result = await runSanctionsSync({ dataDir: aiddDataDir });
        } finally {
          syncActive = Math.max(0, syncActive - 1);
        }
        try {
          auditLog.append({
            tool: "aidd_sanctions_sync",
            decision: result.ok ? "executed" : "failed",
            reason: result.ok ? `synced_${result.totalRecords}` : String(result.error || "sync_failed"),
          });
        } catch {
          // ignore audit failure
        }
        sendJson(res, result.ok ? 200 : 502, result);
      },
    },
    "/api/aidd/screen": {
      POST: async (req, res) => {
        if (!enforceRateLimit(req, res, checkScreenRateLimit, "İstek hız sınırı aşıldı; lütfen kısa süre bekleyin.")) return;
        const body = await readJsonBody(req);
        const result = await aiddSanctions.screenEntity(
          {
            name: body.name || body.query || body.target || "",
            entityType: body.entityType || body.type || "",
            country: body.country || "",
            dob: body.dob || "",
            identifiers: Array.isArray(body.identifiers) ? body.identifiers : [],
          },
          {
            dataDir: aiddDataDir,
            categories: body.categories,
            lists: body.lists,
            threshold: body.threshold,
            limit: body.limit,
            autoSync: Boolean(body.autoSync),
          }
        );
        sendJson(res, result.ok ? 200 : 400, result);
      },
    },
    "/api/aidd/ams": {
      POST: async (req, res) => {
        if (!enforceRateLimit(req, res, checkAssessRateLimit, "İnceleme/tarama hız sınırı aşıldı; lütfen kısa süre bekleyin.")) return;
        const body = await readJsonBody(req);
        const name = String(body.name || body.query || body.target || "").trim();
        const country = String(body.country || "").trim();
        if (!name) {
          sendJson(res, 400, { ok: false, error: "Taranacak kişi veya kurum adı boş." });
          return;
        }
        const includeLive = body.includeLive !== false;
        const ams = await aiddEngine.runAdverseMediaAndPep(
          [{ label: name, country, isTarget: true }],
          { includeAdverseMedia: includeLive }
        );
        sendJson(res, 200, {
          ok: true,
          query: name,
          country,
          score: ams.score,
          adverseHits: ams.adverseHits,
          pepMatches: ams.pepMatches,
          executedQueries: ams.executedQueries,
          queryPack: ams.queryPacks?.[0] || aiddEngine.buildComplianceQueryPack(name, { country }),
        });
      },
    },
    "/api/aidd/full-screen": {
      POST: async (req, res) => {
        if (!enforceRateLimit(req, res, checkAssessRateLimit, "İnceleme/tarama hız sınırı aşıldı; lütfen kısa süre bekleyin.")) return;
        const body = await readJsonBody(req);
        const result = await aiddEngine.runFullEntityScreen(body, { dataDir: aiddDataDir });
        sendJson(res, result.ok ? 200 : 400, result);
      },
    },
    "/api/aidd/ubo": {
      POST: async (req, res) => {
        if (!enforceRateLimit(req, res, checkAssessRateLimit, "İnceleme/tarama hız sınırı aşıldı; lütfen kısa süre bekleyin.")) return;
        const body = await readJsonBody(req);
        const companyName = String(body.companyName || body.target || "").trim();
        const jurisdiction = String(body.jurisdiction || body.country || "").trim();
        const lei = String(body.lei || "").trim();
        if (!companyName && !lei && !body.structureText && !Array.isArray(body.nodes)) {
          sendJson(res, 400, { ok: false, error: "Şirket adı, LEI veya ortaklık yapısı gerekli." });
          return;
        }
        const companiesHouseKey = osintTruth.getUnsealedOsintApiKey("companies_house");
        const registry = body.includeRegistry === false
          ? { ok: true, registryNodes: [], registryEdges: [], filings: [], pivotLinks: [], sourcesQueried: [] }
          : await aiddUbo.discoverCorporateRegistry({ companyName, jurisdiction, lei, companiesHouseKey });
        const parsed = aiddUbo.parseStructureText(
          body.structureText || "",
          companyName,
          jurisdiction || registry.gleifPrimary?.jurisdiction || ""
        );
        const nodes = [
          ...registry.registryNodes,
          ...parsed.nodes,
          ...(Array.isArray(body.nodes) ? body.nodes : []),
        ];
        const edges = [
          ...registry.registryEdges,
          ...parsed.edges,
          ...(Array.isArray(body.edges) ? body.edges : []),
        ];
        const solved = aiddUbo.solveUboGraph({
          target: {
            label: companyName || registry.gleifPrimary?.legalName || "Hedef Kurum",
            country: jurisdiction || registry.gleifPrimary?.jurisdiction || "",
            lei: lei || registry.gleifPrimary?.lei || "",
          },
          nodes,
          edges,
          thresholdPct: body.thresholdPct ?? 25,
        });
        sendJson(res, 200, { ok: true, registry, parseWarnings: parsed.parseWarnings, ...solved });
      },
    },
    "/api/aidd/assess": {
      POST: async (req, res) => {
        if (!enforceRateLimit(req, res, checkAssessRateLimit, "İnceleme/tarama hız sınırı aşıldı; lütfen kısa süre bekleyin.")) return;
        const body = await readJsonBody(req);
        const result = await aiddEngine.runAiddAssessment(body, {
          dataDir: aiddDataDir,
          ...(corpReconRunner ? { corpReconRunner } : {}),
        });
        if (result.ok) {
          try {
            auditLog.append({
              tool: "aidd_assess",
              decision: result.decision,
              reason: `${result.riskTier}_${result.overallScore}`,
              args: { companyName: result.companyName, dossierId: result.dossierId },
            });
          } catch {
            // ignore audit failure
          }
        }
        sendJson(res, result.ok ? 200 : 400, result);
      },
    },
    "/api/aidd/dossiers": {
      GET: async (_req, res, reqUrl) => {
        const id = String(reqUrl.searchParams.get("id") || "").trim();
        if (id) {
          const item = aiddEngine.getDossier(id, { dataDir: aiddDataDir });
          if (!item) {
            sendJson(res, 404, { ok: false, error: "AIDD dosyası bulunamadı." });
            return;
          }
          sendJson(res, 200, { ok: true, dossier: item });
          return;
        }
        sendJson(res, 200, { ok: true, dossiers: aiddEngine.listDossiers({ dataDir: aiddDataDir }) });
      },
      DELETE: async (req, res, reqUrl) => {
        if (!enforceRateLimit(req, res, checkScreenRateLimit, "İstek hız sınırı aşıldı; lütfen kısa süre bekleyin.")) return;
        const id = String(reqUrl.searchParams.get("id") || "").trim();
        sendJson(res, 200, aiddEngine.deleteDossier(id, { dataDir: aiddDataDir }));
      },
    },
    "/api/aidd/export": {
      POST: async (req, res, reqUrl) => {
        if (!enforceRateLimit(req, res, checkExportRateLimit, "Dışa aktarma hız sınırı aşıldı; lütfen kısa süre bekleyin.")) return;
        const body = await readJsonBody(req);
        const fmt = String(body.format || "html").trim().toLowerCase();
        const rawMd = String(body.raw || "").trim().toLowerCase() === "md";
        const parsedLang = parseExportLang(body.lang ?? reqUrl.searchParams.get("lang"));
        if (!parsedLang.ok) {
          sendJson(res, 400, { ok: false, error: parsedLang.error });
          return;
        }
        if (!VALID_AIDD_EXPORT_FORMATS.has(fmt)) {
          sendJson(res, 400, {
            ok: false,
            error: "Geçersiz dışa aktarma formatı. Desteklenenler: html, bods, sar, sar-md, json, svg, pdf.",
          });
          return;
        }
        let dossier = null;
        if (body.dossier && typeof body.dossier === "object" && !Array.isArray(body.dossier)) {
          dossier = body.dossier;
        } else if (body.dossierId !== undefined) {
          const id = String(body.dossierId || "").trim();
          if (!DOSSIER_ID_RE.test(id)) {
            sendJson(res, 400, { ok: false, error: "Geçersiz dosya kimliği (dossierId)." });
            return;
          }
          dossier = aiddEngine.getDossier(id, { dataDir: aiddDataDir });
          if (!dossier) {
            sendJson(res, 404, { ok: false, error: "AIDD dosyası bulunamadı." });
            return;
          }
        } else {
          sendJson(res, 400, { ok: false, error: "Dışa aktarma için dossierId veya dossier nesnesi gerekli." });
          return;
        }
        const ledgerResolved = resolveOptionalExportLedger(body.ledgerId ?? reqUrl.searchParams.get("ledgerId"));
        if (!ledgerResolved.ok) {
          sendJson(res, ledgerResolved.status, {
            ok: false,
            code: ledgerResolved.code,
            error: ledgerResolved.error,
          });
          return;
        }
        await sendAiddExportResponse(
          res,
          dossier,
          fmt,
          rawMd,
          parsedLang.lang,
          ledgerResolved.ledger ? { ledger: ledgerResolved.ledger } : {}
        );
      },
    },
    "/api/aidd/transliterate": {
      POST: async (req, res) => {
        if (!enforceRateLimit(req, res, checkScreenRateLimit, "İstek hız sınırı aşıldı; lütfen kısa süre bekleyin.")) return;
        const body = await readJsonBody(req);
        const rawText = typeof body.text === "string"
          ? body.text
          : typeof body.name === "string"
          ? body.name
          : "";
        const text = rawText.trim();
        if (!text || text.length > 500) {
          sendJson(res, 400, { ok: false, error: "text veya name alanı 1..500 karakter uzunluğunda olmalıdır." });
          return;
        }
        const compareTo = typeof body.compareTo === "string" ? body.compareTo.trim() : "";
        if (compareTo.length > 500) {
          sendJson(res, 400, { ok: false, error: "compareTo alanı en fazla 500 karakter olabilir." });
          return;
        }
        const analysis = aiddPhonetics.analyzeNameScript(text);
        const result = { ok: true, ...analysis };
        if (compareTo) {
          result.compareTo = compareTo;
          result.phoneticScore = aiddPhonetics.phoneticNameScore(
            text,
            compareTo,
            aiddSanctions.GENERIC_NOISE_WORDS
          );
        }
        try {
          auditLog.append({
            tool: "aidd_transliterate",
            decision: analysis.homoglyphEvasion ? "HOMOGLYPH_FLAG" : "executed",
            reason: `${(analysis.scripts || []).join("+") || "none"}`,
          });
        } catch {
          // ignore audit failure
        }
        sendJson(res, 200, result);
      },
    },
    "/api/aidd/payment-screen": {
      POST: async (req, res) => {
        const body = await readJsonBody(req, Math.max(MAX_JSON_BODY_BYTES, 512 * 1024));
        const rl = checkPaymentRateLimit(req);
        if (!rl.ok) {
          sendJson(
            res,
            429,
            { ok: false, error: "Ödeme/TBML tarama hız sınırı aşıldı; lütfen kısa süre bekleyin.", retryAfterSec: rl.retryAfterSec },
            { "Retry-After": String(rl.retryAfterSec) }
          );
          return;
        }
        if (paymentActive >= PAYMENT_MAX_CONCURRENT) {
          sendJson(res, 429, {
            ok: false,
            error: "Aynı anda en fazla 4 ödeme/TBML taraması çalıştırılabilir.",
          });
          return;
        }
        paymentActive += 1;
        let result;
        try {
          result = await aiddPaymentTbml.screenPaymentOrTrade(body, { dataDir: aiddDataDir });
        } catch (err) {
          const code = String(err?.code || "");
          if (
            code === "PAYMENT_INVALID_INPUT" ||
            code === "PAYMENT_LIMIT_EXCEEDED" ||
            code === "PAYMENT_XXE_REJECTED"
          ) {
            try {
              auditLog.append({
                tool: "aidd_payment_screen",
                decision: "blocked",
                reason: code,
              });
            } catch {}
            sendJson(res, 400, { ok: false, code, error: err.message });
            return;
          }
          throw err;
        } finally {
          paymentActive = Math.max(0, paymentActive - 1);
        }
        try {
          auditLog.append({
            tool: "aidd_payment_screen",
            decision: result.recommendedAction || result.riskTier,
            reason: `${result.detectedFormat || "text"}_${result.riskTier}_${result.riskScore}`,
            args: { screeningId: result.screeningId },
          });
        } catch {
          // ignore audit failure
        }
        sendJson(res, 200, result);
      },
    },
    "/api/aidd/compliance-check": {
      POST: async (req, res) => {
        const body = await readJsonBody(req, Math.max(MAX_JSON_BODY_BYTES, 512 * 1024));
        const rl = checkComplianceRateLimit(req);
        if (!rl.ok) {
          sendJson(
            res,
            429,
            { ok: false, error: "Uyum kontrol hız sınırı aşıldı; lütfen kısa süre bekleyin.", retryAfterSec: rl.retryAfterSec },
            { "Retry-After": String(rl.retryAfterSec) }
          );
          return;
        }
        let result;
        try {
          result = aiddCompliance.runFinancialComplianceCheck(body);
        } catch (err) {
          const code = String(err?.code || "");
          if (code === "COMPLIANCE_INVALID_INPUT" || code === "COMPLIANCE_LIMIT_EXCEEDED") {
            sendJson(res, 400, { ok: false, code, error: err.message });
            return;
          }
          throw err;
        }
        try {
          auditLog.append({
            tool: "aidd_compliance_check",
            decision: result.overallStatus || "CHECKED",
            reason: `${result.riskTier || "LOW"}_${result.riskScore ?? 0}`,
            args: {
              checkId: result.checkId,
              overallStatus: result.overallStatus,
              riskTier: result.riskTier,
              invalidIdentifiers: result.identifiers?.invalidCount || 0,
            },
          });
        } catch {
          // ignore audit failure
        }
        sendJson(res, 200, result);
      },
    },
    "/api/aidd/crypto-trace": {
      POST: async (req, res, reqUrl) => {
        const body = await readJsonBody(req);
        const fmt = String(reqUrl.searchParams.get("format") || body.format || "json").trim().toLowerCase();
        if (fmt !== "json" && fmt !== "svg") {
          sendJson(res, 400, { ok: false, error: "Geçersiz çıktı formatı (json veya svg)." });
          return;
        }
        const rl = checkM26RateLimit(req);
        if (!rl.ok) {
          sendJson(
            res,
            429,
            { ok: false, error: "Kripto izleyici hız sınırı aşıldı; lütfen kısa süre bekleyin.", retryAfterSec: rl.retryAfterSec },
            { "Retry-After": String(rl.retryAfterSec) }
          );
          return;
        }
        if (m26Active >= M26_MAX_CONCURRENT) {
          sendJson(res, 429, { ok: false, error: "Aynı anda en fazla 2 canlı kripto/sicil sorgusu çalıştırılabilir." });
          return;
        }
        m26Active += 1;
        let result;
        try {
          result = await aiddCryptoRegistry.traceCryptoExposure(body.address, {
            maxHops: body.maxHops,
            maxNeighborsPerHop: body.maxNeighborsPerHop,
            dataDir: aiddDataDir,
          });
        } catch (err) {
          const code = String(err?.code || "");
          if (code === "CRYPTO_INVALID_ADDRESS" || code === "EXTERNAL_HOST_BLOCKED") {
            sendJson(res, 400, { ok: false, code, error: err.message });
            return;
          }
          throw err;
        } finally {
          m26Active = Math.max(0, m26Active - 1);
        }
        try {
          auditLog.append({
            tool: "aidd_crypto_trace",
            decision: result.exposureType || result.riskTier,
            reason: `${result.chain}_${result.riskTier}_${result.exposureScore}_${fmt}`,
            args: { traceId: result.traceId, chain: result.chain },
          });
        } catch {}
        if (fmt === "svg") {
          const svg = aiddCryptoRegistry.renderCryptoFlowSvg(result);
          const buf = Buffer.from(String(svg || ""), "utf8");
          const safeId = String(result.traceId || "flow").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 64) || "flow";
          if (res.writableEnded || res.destroyed) return;
          res.writeHead(200, {
            ...BASELINE_SECURITY_HEADERS,
            "Content-Type": "image/svg+xml; charset=utf-8",
            "Content-Length": buf.length,
            "Cache-Control": "no-store",
            "Content-Security-Policy": AIDD_EXPORT_SVG_CSP,
            "Content-Disposition": `attachment; filename="tepegoz-crypto-${safeId}.svg"`,
          });
          res.end(buf);
          return;
        }
        sendJson(res, 200, result);
      },
    },
    "/api/aidd/registry-ubo": {
      POST: async (req, res, reqUrl) => {
        const body = await readJsonBody(req);
        const fmt = String(reqUrl.searchParams.get("format") || body.format || "json").trim().toLowerCase();
        if (fmt !== "json" && fmt !== "svg") {
          sendJson(res, 400, { ok: false, error: "Geçersiz çıktı formatı (json veya svg)." });
          return;
        }
        const parsedLang = parseExportLang(body.lang ?? reqUrl.searchParams.get("lang"));
        if (!parsedLang.ok) {
          sendJson(res, 400, { ok: false, error: parsedLang.error });
          return;
        }
        const rl = checkM26RateLimit(req);
        if (!rl.ok) {
          sendJson(
            res,
            429,
            { ok: false, error: "Kurumsal sicil sorgu hız sınırı aşıldı; lütfen kısa süre bekleyin.", retryAfterSec: rl.retryAfterSec },
            { "Retry-After": String(rl.retryAfterSec) }
          );
          return;
        }
        if (m26Active >= M26_MAX_CONCURRENT) {
          sendJson(res, 429, { ok: false, error: "Aynı anda en fazla 2 canlı kripto/sicil sorgusu çalıştırılabilir." });
          return;
        }
        m26Active += 1;
        let result;
        try {
          result = await aiddCryptoRegistry.resolveLiveCorporateTree(
            {
              lei: body.lei,
              companyName: body.companyName,
              cik: body.cik,
              maxDepth: body.maxDepth,
              includeChildren: body.includeChildren,
              includeSecEdgar: body.includeSecEdgar,
            },
            { lang: parsedLang.lang }
          );
        } catch (err) {
          const code = String(err?.code || "");
          if (code === "REGISTRY_INVALID_INPUT" || code === "EXTERNAL_HOST_BLOCKED") {
            sendJson(res, 400, { ok: false, code, error: err.message });
            return;
          }
          throw err;
        } finally {
          m26Active = Math.max(0, m26Active - 1);
        }
        try {
          auditLog.append({
            tool: "aidd_registry_ubo",
            decision: "executed",
            reason: `gleif_${result.gleifRecordsCount || 0}_depth_${result.hierarchy?.depth || 0}_${fmt}`,
            args: { lei: result.primaryEntity?.lei || "" },
          });
        } catch {}
        if (fmt === "svg") {
          const svg = String(result.uboGraphSvg || "");
          const buf = Buffer.from(svg, "utf8");
          const safeId = String(result.primaryEntity?.lei || "ubo").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 64) || "ubo";
          if (res.writableEnded || res.destroyed) return;
          res.writeHead(200, {
            ...BASELINE_SECURITY_HEADERS,
            "Content-Type": "image/svg+xml; charset=utf-8",
            "Content-Length": buf.length,
            "Cache-Control": "no-store",
            "Content-Security-Policy": AIDD_EXPORT_SVG_CSP,
            "Content-Disposition": `attachment; filename="tepegoz-registry-ubo-${safeId}.svg"`,
          });
          res.end(buf);
          return;
        }
        sendJson(res, 200, result);
      },
    },
    "/api/aidd/dossiers/compare": {
      POST: async (req, res) => {
        const body = await readJsonBody(req);
        let baseDossier = null;
        let targetDossier = null;

        const hasInlineBase = body.baseDossier && typeof body.baseDossier === "object" && !Array.isArray(body.baseDossier);
        const rawTargetObj = body.targetDossier || body.currentDossier;
        const hasInlineTarget = rawTargetObj && typeof rawTargetObj === "object" && !Array.isArray(rawTargetObj);

        if (hasInlineBase || hasInlineTarget) {
          if (!hasInlineBase || !hasInlineTarget) {
            sendJson(res, 400, { ok: false, error: "Karşılaştırma için hem baseDossier hem targetDossier gerekli." });
            return;
          }
          baseDossier = body.baseDossier;
          targetDossier = rawTargetObj;
        } else {
          const baseId = String(body.baseId || "").trim();
          const targetId = String(body.targetId || body.currentId || "").trim();
          if (!DOSSIER_ID_RE.test(baseId) || !DOSSIER_ID_RE.test(targetId)) {
            sendJson(res, 400, { ok: false, error: "Geçersiz baseId veya targetId." });
            return;
          }
          baseDossier = aiddEngine.getDossier(baseId, { dataDir: aiddDataDir });
          targetDossier = aiddEngine.getDossier(targetId, { dataDir: aiddDataDir });
          if (!baseDossier || !targetDossier) {
            sendJson(res, 404, { ok: false, error: "Karşılaştırılacak AIDD dosyalarından biri veya ikisi bulunamadı." });
            return;
          }
        }

        const diff = aiddExport.compareDossiers(baseDossier, targetDossier);
        try {
          auditLog.append({
            tool: "aidd_compare",
            decision: diff.riskTierChanged ? "TIER_CHANGED" : "COMPARED",
            reason: `delta_${diff.scoreDelta}`,
            args: { baseId: diff.base?.id || "", targetId: diff.current?.id || "" },
          });
        } catch {
          // ignore audit failure
        }
        sendJson(res, 200, { ok: true, ...diff });
      },
    },
    "/api/aidd/dispositions": {
      GET: async (_req, res) => {
        sendJson(res, 200, {
          ok: true,
          dispositions: aiddSanctions.listDispositions({ dataDir: aiddDataDir }),
        });
      },
      POST: async (req, res) => {
        if (!enforceRateLimit(req, res, checkScreenRateLimit, "İstek hız sınırı aşıldı; lütfen kısa süre bekleyin.")) return;
        const body = await readJsonBody(req);
        const result = aiddSanctions.saveDisposition(body, { dataDir: aiddDataDir });
        if (result.ok) {
          try {
            auditLog.append({
              tool: "aidd_disposition",
              decision: result.disposition.status,
              reason: result.disposition.recordId,
              args: { entityName: result.disposition.entityName, rationale: result.disposition.rationale },
            });
          } catch {
            // ignore audit failure
          }
        }
        sendJson(res, result.ok ? 200 : 400, result);
      },
      DELETE: async (req, res, reqUrl) => {
        if (!enforceRateLimit(req, res, checkScreenRateLimit, "İstek hız sınırı aşıldı; lütfen kısa süre bekleyin.")) return;
        const id = String(reqUrl.searchParams.get("id") || "").trim();
        sendJson(res, 200, aiddSanctions.deleteDisposition(id, { dataDir: aiddDataDir }));
      },
    },
    "/api/aidd/pkyc/rescreen": {
      POST: async (req, res) => {
        if (!enforceRateLimit(req, res, checkAssessRateLimit, "İnceleme/tarama hız sınırı aşıldı; lütfen kısa süre bekleyin.")) return;
        const result = await aiddEngine.runPkycDeltaRescreen({ dataDir: aiddDataDir });
        try {
          auditLog.append({
            tool: "aidd_pkyc_rescreen",
            decision: result.changedCount > 0 ? "DELTA_ALERT" : "CLEAR",
            reason: `${result.totalDossiers}_dossiers_${result.changedCount}_changed`,
          });
        } catch {
          // ignore audit failure
        }
        sendJson(res, 200, result);
      },
    },
    "/api/aidd/batch-screen": {
      POST: async (req, res, reqUrl) => {
        const body = await readJsonBody(req, Math.max(MAX_JSON_BODY_BYTES, 1536 * 1024));
        const exportFmt = String(
          reqUrl.searchParams.get("export") || body.exportFormat || "json"
        ).trim().toLowerCase();
        if (exportFmt !== "json" && exportFmt !== "csv") {
          sendJson(res, 400, { ok: false, error: "Geçersiz çıktı formatı (json veya csv)." });
          return;
        }
        const rl = checkBatchRateLimit(req);
        if (!rl.ok) {
          sendJson(
            res,
            429,
            { ok: false, error: "Toplu tarama hız sınırı aşıldı; lütfen kısa süre bekleyin.", retryAfterSec: rl.retryAfterSec },
            { "Retry-After": String(rl.retryAfterSec) }
          );
          return;
        }
        if (batchActive >= BATCH_MAX_CONCURRENT) {
          sendJson(res, 429, {
            ok: false,
            error: "Aynı anda en fazla 2 toplu portföy taraması çalıştırılabilir.",
          });
          return;
        }
        const opts = {
          ...(body.options && typeof body.options === "object" && !Array.isArray(body.options) ? body.options : {}),
          dataDir: aiddDataDir,
          ...(batchScreenFn ? { screenFn: batchScreenFn } : {}),
        };
        batchActive += 1;
        let result;
        try {
          result = await aiddBatch.runBatchScreening(body, opts);
        } catch (err) {
          if (err?.code === "BATCH_LIMIT_EXCEEDED" || err?.code === "BATCH_INVALID_INPUT") {
            sendJson(res, 400, { ok: false, code: err.code, error: err.message });
            return;
          }
          throw err;
        } finally {
          batchActive = Math.max(0, batchActive - 1);
        }
        try {
          auditLog.append({
            tool: "aidd_batch_screen",
            decision: "executed",
            reason: `rows_${result.totalRows || 0}_crit_${result.summary?.CRITICAL || 0}_${exportFmt}`,
            args: { batchId: result.batchId, totalRows: result.totalRows },
          });
        } catch {
          // ignore audit failure
        }
        if (exportFmt === "csv") {
          const csv = aiddBatch.exportBatchResultsCsv(result);
          const buf = Buffer.from(String(csv || ""), "utf8");
          const safeBatchId = String(result.batchId || "results").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 64) || "results";
          if (res.writableEnded || res.destroyed) return;
          res.writeHead(200, {
            ...BASELINE_SECURITY_HEADERS,
            "Content-Type": "text/csv; charset=utf-8",
            "Content-Length": buf.length,
            "Cache-Control": "no-store",
            "Content-Disposition": `attachment; filename="tepegoz-batch-${safeBatchId}.csv"`,
          });
          res.end(buf);
          return;
        }
        sendJson(res, 200, result);
      },
    },
    "/api/aidd/network": {
      GET: async (_req, res, reqUrl) => {
        const summaries = aiddEngine.listDossiers({ dataDir: aiddDataDir });
        const dossiers = summaries
          .map((s) => aiddEngine.getDossier(s.dossierId, { dataDir: aiddDataDir }))
          .filter(Boolean);
        const network = aiddBatch.buildCrossCaseNetwork(dossiers);
        sendAiddNetworkResponse(res, network, reqUrl.searchParams.get("format") || "json");
      },
      POST: async (req, res, reqUrl) => {
        if (!enforceRateLimit(req, res, checkScreenRateLimit, "İstek hız sınırı aşıldı; lütfen kısa süre bekleyin.")) return;
        const body = await readJsonBody(req, Math.max(MAX_JSON_BODY_BYTES, 1536 * 1024));
        const fmt = reqUrl.searchParams.get("format") || body.format || "json";
        let dossiers = [];
        if (Array.isArray(body.dossiers)) {
          if (body.dossiers.length > aiddBatch.MAX_BATCH_ROWS) {
            sendJson(res, 400, { ok: false, code: "BATCH_LIMIT_EXCEEDED", error: `En fazla ${aiddBatch.MAX_BATCH_ROWS} dosya analiz edilebilir.` });
            return;
          }
          dossiers = body.dossiers.filter((d) => d && typeof d === "object" && !Array.isArray(d));
        } else if (Array.isArray(body.dossierIds)) {
          if (body.dossierIds.length > aiddBatch.MAX_BATCH_ROWS) {
            sendJson(res, 400, { ok: false, code: "BATCH_LIMIT_EXCEEDED", error: `En fazla ${aiddBatch.MAX_BATCH_ROWS} dosya kimliği analiz edilebilir.` });
            return;
          }
          for (const rawId of body.dossierIds) {
            const id = String(rawId || "").trim();
            if (!DOSSIER_ID_RE.test(id)) {
              sendJson(res, 400, { ok: false, error: `Geçersiz dosya kimliği (dossierId): ${id.slice(0, 40)}` });
              return;
            }
            const loaded = aiddEngine.getDossier(id, { dataDir: aiddDataDir });
            if (!loaded) {
              sendJson(res, 404, { ok: false, error: `AIDD dosyası bulunamadı: ${id}` });
              return;
            }
            dossiers.push(loaded);
          }
        } else {
          sendJson(res, 400, { ok: false, error: "Ağ analizi için dossiers veya dossierIds dizisi gerekli." });
          return;
        }
        const network = aiddBatch.buildCrossCaseNetwork(dossiers);
        sendAiddNetworkResponse(res, network, fmt);
      },
    },
    "/api/aidd/cases": {
      GET: async (_req, res) => {
        sendJson(res, 200, aiddCases.listCases({ dataDir: aiddDataDir }));
      },
      POST: async (req, res) => {
        if (!enforceRateLimit(req, res, checkScreenRateLimit, "İstek hız sınırı aşıldı; lütfen kısa süre bekleyin.")) return;
        const body = await readJsonBody(req);
        try {
          const created = aiddCases.createCase(body, { dataDir: aiddDataDir });
          try {
            auditLog.append({
              tool: "aidd_case_create",
              decision: created.status,
              reason: `${created.riskTier}_${created.id}`,
              args: { caseId: created.id, dossierId: created.dossierId || "" },
            });
          } catch {
            // ignore audit failure
          }
          sendJson(res, 201, { ok: true, case: created });
        } catch (err) {
          if (handleCaseError(res, err)) return;
          throw err;
        }
      },
    },
    "/api/aidd/watchlist": {
      GET: async (_req, res) => {
        sendJson(res, 200, aiddCases.listWatchlist({ dataDir: aiddDataDir }));
      },
      POST: async (req, res) => {
        if (!enforceRateLimit(req, res, checkScreenRateLimit, "İstek hız sınırı aşıldı; lütfen kısa süre bekleyin.")) return;
        const body = await readJsonBody(req);
        try {
          const item = aiddCases.addWatchlistItem(body, { dataDir: aiddDataDir });
          try {
            auditLog.append({
              tool: "aidd_watchlist_add",
              decision: "executed",
              reason: item.id,
              args: { id: item.id, name: item.name, caseId: item.caseId || "" },
            });
          } catch {
            // ignore audit failure
          }
          sendJson(res, 201, { ok: true, item });
        } catch (err) {
          if (handleCaseError(res, err)) return;
          throw err;
        }
      },
    },
    "/api/aidd/watchlist/sweep": {
      POST: async (req, res) => {
        if (!enforceRateLimit(req, res, checkAssessRateLimit, "İnceleme/tarama hız sınırı aşıldı; lütfen kısa süre bekleyin.")) return;
        const body = await readJsonBody(req);
        try {
          const result = await aiddCases.runWatchlistSweep({
            dataDir: aiddDataDir,
            force: Boolean(body.force),
            ...(Number.isFinite(Number(body.threshold)) ? { threshold: Number(body.threshold) } : {}),
          });
          try {
            auditLog.append({
              tool: "aidd_watchlist_sweep",
              decision: result.alertCount > 0 ? "DELTA_ALERT" : "CLEAR",
              reason: `checked_${result.checkedCount}_alerts_${result.alertCount}`,
              args: { sweepId: result.sweepId, reopenedCaseIds: result.reopenedCaseIds },
            });
          } catch {
            // ignore audit failure
          }
          sendJson(res, 200, result);
        } catch (err) {
          if (handleCaseError(res, err)) return;
          throw err;
        }
      },
    },
    "/api/aidd/ledger": {
      GET: async (_req, res, reqUrl) => {
        if (reqUrl?.searchParams?.has("id")) {
          const rawId = String(reqUrl.searchParams.get("id") || "").trim();
          if (!aiddLedger.LEDGER_ID_RE.test(rawId)) {
            sendJson(res, 400, {
              ok: false,
              code: "LEDGER_INVALID_ID",
              error: "Geçersiz inceleme kimliği (id).",
            });
            return;
          }
          const inv = aiddLedger.getInvestigation(rawId, { dataDir: aiddDataDir });
          if (!inv) {
            sendJson(res, 404, {
              ok: false,
              code: "LEDGER_NOT_FOUND",
              error: "İnceleme kaydı bulunamadı.",
            });
            return;
          }
          sendJson(res, 200, { ok: true, ...inv, investigation: inv });
          return;
        }
        sendJson(res, 200, {
          ok: true,
          investigations: aiddLedger.listInvestigations({ dataDir: aiddDataDir }),
        });
      },
      POST: async (req, res) => {
        const rl = checkComplianceRateLimit(req);
        if (!rl.ok) {
          sendJson(
            res,
            429,
            { ok: false, error: "Soruşturma defteri hız sınırı aşıldı; lütfen kısa süre bekleyin.", retryAfterSec: rl.retryAfterSec },
            { "Retry-After": String(rl.retryAfterSec) }
          );
          return;
        }
        const body = await readJsonBody(req);
        const action = typeof body.action === "string" ? body.action.trim() : "";
        const allowedActions = new Set(["create", "record_fact", "record_coverage", "prove_goal", "verify", "ingest_scan"]);
        if (!allowedActions.has(action)) {
          sendJson(res, 400, {
            ok: false,
            code: "LEDGER_INVALID_ACTION",
            error: "Geçersiz action. Desteklenenler: create, record_fact, record_coverage, prove_goal, verify, ingest_scan.",
          });
          return;
        }
        try {
          if (action === "ingest_scan") {
            const out = aiddLedger.ingestScanResult(
              body.id,
              {
                kind: body.kind,
                subject: body.subject,
                jurisdiction: body.jurisdiction,
                scanResult: body.scanResult,
                actor: body.actor,
                profile: body.profile,
              },
              { dataDir: aiddDataDir, ...(body.profile ? { profile: body.profile } : {}) }
            );
            try {
              auditLog.append({
                tool: "aidd_ledger_ingest",
                decision: out.goalProof?.verdict || "executed",
                reason: `${out.kind}_${out.id}`,
                args: { action, id: out.id, kind: out.kind, recordedChecks: out.recordedChecks || [] },
              });
            } catch {}
            sendJson(res, 200, { ok: true, ...out });
            return;
          }
          if (action === "create") {
            const out = aiddLedger.createInvestigation(
              {
                id: body.id,
                subject: body.subject,
                subjectType: body.subjectType,
                jurisdiction: body.jurisdiction,
                profile: body.profile,
                actor: body.actor,
              },
              { dataDir: aiddDataDir }
            );
            try {
              auditLog.append({
                tool: "aidd_ledger_create",
                decision: out.created ? "CREATED" : "EXISTING",
                reason: out.id,
                args: { action, id: out.id, profile: out.profile },
              });
            } catch {}
            sendJson(res, out.created ? 201 : 200, { ok: true, ...out, investigation: out });
            return;
          }
          if (action === "record_fact") {
            const out = aiddLedger.recordFact(
              body.id,
              {
                factType: body.factType,
                label: body.label,
                value: body.value,
                source: body.source,
                confidence: body.confidence,
                evidenceRef: body.evidenceRef,
                actor: body.actor,
              },
              { dataDir: aiddDataDir }
            );
            try {
              auditLog.append({
                tool: "aidd_ledger_record_fact",
                decision: "executed",
                reason: out.id,
                args: { action, id: out.id, factType: out.fact?.factType || "" },
              });
            } catch {}
            sendJson(res, 200, { ok: true, ...out, investigation: out });
            return;
          }
          if (action === "record_coverage") {
            const out = aiddLedger.recordCoverage(
              body.id,
              {
                checkKey: body.checkKey,
                status: body.status,
                rationale: body.rationale,
                evidenceRef: body.evidenceRef,
                actor: body.actor,
              },
              { dataDir: aiddDataDir }
            );
            try {
              auditLog.append({
                tool: "aidd_ledger_record_coverage",
                decision: out.coverageEntry?.status || "executed",
                reason: out.id,
                args: { action, id: out.id, checkKey: out.coverageEntry?.checkKey || "" },
              });
            } catch {}
            sendJson(res, 200, { ok: true, ...out, investigation: out });
            return;
          }
          if (action === "prove_goal") {
            const inv = aiddLedger.getInvestigation(body.id, { dataDir: aiddDataDir });
            if (!inv) {
              sendJson(res, 404, { ok: false, code: "LEDGER_NOT_FOUND", error: "İnceleme kaydı bulunamadı." });
              return;
            }
            try {
              auditLog.append({
                tool: "aidd_ledger_prove_goal",
                decision: inv.goalProof?.verdict || "CHECKED",
                reason: inv.id,
                args: { action, id: inv.id, readyForSignOff: Boolean(inv.goalProof?.readyForSignOff) },
              });
            } catch {}
            sendJson(res, 200, { ok: true, ...inv, investigation: inv });
            return;
          }
          const verified = aiddLedger.verifyLedgerById(body.id, { dataDir: aiddDataDir });
          if (!verified.found) {
            sendJson(res, 404, { ok: false, code: "LEDGER_NOT_FOUND", error: "İnceleme kaydı bulunamadı." });
            return;
          }
          try {
            auditLog.append({
              tool: "aidd_ledger_verify",
              decision: verified.valid ? "VALID" : "TAMPERED",
              reason: verified.id,
              args: { action, id: verified.id, checkedEvents: verified.checkedEvents },
            });
          } catch {}
          sendJson(res, 200, { ok: true, ...verified });
        } catch (err) {
          if (handleLedgerError(res, err)) return;
          throw err;
        }
      },
    },
    "/api/aidd/eval": {
      GET: async (req, res) => {
        const rl = checkComplianceRateLimit(req);
        if (!rl.ok) {
          sendJson(
            res,
            429,
            { ok: false, error: "Değerlendirme hız sınırı aşıldı; lütfen kısa süre bekleyin.", retryAfterSec: rl.retryAfterSec },
            { "Retry-After": String(rl.retryAfterSec) }
          );
          return;
        }
        let runEvalSuite;
        try {
          ({ runEvalSuite } = require("../../../eval/run-eval"));
        } catch (err) {
          if (err && err.code === "MODULE_NOT_FOUND") {
            sendJson(res, 503, {
              ok: false,
              code: "EVAL_UNAVAILABLE",
              error: "Eval paketi bu çalışma alanında mevcut değil.",
            });
            return;
          }
          throw err;
        }
        const scorecard = await runEvalSuite();
        sendJson(res, 200, { ok: true, ...scorecard });
      },
    },
    "/api/aidd/kyc-advisory/catalog": {
      GET: async (_req, res) => {
        sendJson(res, 200, { ok: true, ...aiddKycAdvisory.getAdvisoryCatalog() });
      },
    },
    "/api/aidd/kyc-advisory": {
      POST: async (req, res) => {
        const rl = checkComplianceRateLimit(req);
        if (!rl.ok) {
          sendJson(
            res,
            429,
            { ok: false, error: "KYC Advisory hız sınırı aşıldı; lütfen kısa süre bekleyin.", retryAfterSec: rl.retryAfterSec },
            { "Retry-After": String(rl.retryAfterSec) }
          );
          return;
        }
        const body = await readJsonBody(req);
        if (!body || typeof body !== "object" || Array.isArray(body)) {
          sendJson(res, 400, { ok: false, code: "ADVISORY_INVALID_INPUT", error: "Geçerli bir JSON nesnesi bekleniyor." });
          return;
        }
        const hasAnyInput = Boolean(
          (typeof body.entityType === "string" && body.entityType.trim()) ||
          (typeof body.freeTextQuery === "string" && body.freeTextQuery.trim()) ||
          (typeof body.query === "string" && body.query.trim()) ||
          (typeof body.ownershipChainSummary === "string" && body.ownershipChainSummary.trim()) ||
          (typeof body.sector === "string" && body.sector.trim()) ||
          (Array.isArray(body.sectors) && body.sectors.length > 0) ||
          (Array.isArray(body.esrFactors) && body.esrFactors.length > 0) ||
          (typeof body.esrFactors === "string" && body.esrFactors.trim()) ||
          (typeof body.esrFactor === "string" && body.esrFactor.trim())
        );
        if (!hasAnyInput) {
          sendJson(res, 400, {
            ok: false,
            code: "ADVISORY_INVALID_INPUT",
            error: "entityType, freeTextQuery, sector veya esrFactors alanlarından en az biri gereklidir.",
          });
          return;
        }
        if (
          body.entityType !== undefined &&
          body.entityType !== null &&
          String(body.entityType).trim() !== "" &&
          !aiddKycAdvisory.ENTITY_TYPE_RULES[String(body.entityType).trim()]
        ) {
          sendJson(res, 400, {
            ok: false,
            code: "ADVISORY_INVALID_ENTITY_TYPE",
            error: `Geçersiz entityType: ${String(body.entityType).slice(0, 40)}`,
          });
          return;
        }
        if (
          body.maxEffectiveNaturalPersonPct !== undefined &&
          body.maxEffectiveNaturalPersonPct !== null &&
          body.maxEffectiveNaturalPersonPct !== "" &&
          !Number.isFinite(Number(body.maxEffectiveNaturalPersonPct))
        ) {
          sendJson(res, 400, {
            ok: false,
            code: "ADVISORY_INVALID_INPUT",
            error: "maxEffectiveNaturalPersonPct sayısal olmalıdır.",
          });
          return;
        }
        const result = aiddKycAdvisory.evaluateKycAdvisory(body);
        try {
          auditLog.append({
            tool: "aidd_kyc_advisory",
            decision: result.overallAdvisoryVerdict?.tier || "CHECKED",
            reason: `${result.entityType}_${result.uboDecision?.mode || ""}_${result.esrAssessment?.category || ""}`,
            args: {
              entityType: result.entityType,
              mode: result.uboDecision?.mode || "",
              esrCategory: result.esrAssessment?.category || "",
            },
          });
        } catch {}
        sendJson(res, 200, result);
      },
    },
    "/api/aidd/document-analyze": {
      POST: async (req, res) => {
        const rl = checkDocAnalyzeRateLimit(req);
        if (!rl.ok) {
          sendJson(
            res,
            429,
            { ok: false, error: "Belge analiz hız sınırı aşıldı; lütfen kısa süre bekleyin.", retryAfterSec: rl.retryAfterSec },
            { "Retry-After": String(rl.retryAfterSec) }
          );
          return;
        }
        if (docAnalyzeActive >= DOC_ANALYZE_MAX_CONCURRENT) {
          sendJson(
            res,
            429,
            {
              ok: false,
              code: "DOC_BUSY",
              error: "Aynı anda en fazla 2 belge/OCR analizi çalıştırılabilir; lütfen bekleyin.",
            },
            { "Retry-After": "3" }
          );
          return;
        }
        const body = await readJsonBody(req, 12 * 1024 * 1024);
        const isBundle = Array.isArray(body.files);
        docAnalyzeActive += 1;
        let result;
        try {
          result = isBundle
            ? await runDocumentBundleAnalyzer(body.files, { dataDir: aiddDataDir })
            : await runDocumentAnalyzer(body, { dataDir: aiddDataDir });
        } finally {
          docAnalyzeActive = Math.max(0, docAnalyzeActive - 1);
        }
        if (!result.ok) {
          sendJson(res, 400, result);
          return;
        }
        try {
          if (isBundle) {
            auditLog.append({
              tool: "aidd_document_bundle",
              decision: "executed",
              reason: `bundle_${result.fileCount}_${result.analystSummary?.level || "ok"}`,
              args: { fileCount: result.fileCount },
            });
          } else {
            auditLog.append({
              tool: "aidd_document_analyze",
              decision: "executed",
              reason: `${result.format}_${result.analystSummary?.level || "ok"}`,
              args: { filename: result.filename, sha256: String(result.sha256 || "").slice(0, 16) },
            });
          }
        } catch {}
        sendJson(res, 200, result);
      },
    },
  };

  function matchDynamicRoute(rawPathname) {
    const dossierExportMatch = rawPathname.match(/^\/api\/aidd\/dossiers\/(.+)\/export$/);
    const caseEvidenceMatch = !dossierExportMatch && rawPathname.match(/^\/api\/aidd\/cases\/(.+)\/evidence$/);
    const caseSubmitMatch = !dossierExportMatch && !caseEvidenceMatch && rawPathname.match(/^\/api\/aidd\/cases\/(.+)\/submit$/);
    const caseApproveMatch = !dossierExportMatch && !caseEvidenceMatch && !caseSubmitMatch && rawPathname.match(/^\/api\/aidd\/cases\/(.+)\/approve$/);
    const caseVerifyMatch = !dossierExportMatch && !caseEvidenceMatch && !caseSubmitMatch && !caseApproveMatch && rawPathname.match(/^\/api\/aidd\/cases\/(.+)\/verify$/);
    const caseGetMatch = !dossierExportMatch && !caseEvidenceMatch && !caseSubmitMatch && !caseApproveMatch && !caseVerifyMatch && rawPathname.match(/^\/api\/aidd\/cases\/(.+)$/);
    const watchlistDeleteMatch = !dossierExportMatch && !caseEvidenceMatch && !caseSubmitMatch && !caseApproveMatch && !caseVerifyMatch && !caseGetMatch && rawPathname.match(/^\/api\/aidd\/watchlist\/(.+)$/);

    if (dossierExportMatch) {
      const rawId = dossierExportMatch[1];
      return {
        GET: async (reqInner, resInner, urlInner) => {
          if (!enforceRateLimit(reqInner, resInner, checkExportRateLimit, "Dışa aktarma hız sınırı aşıldı; lütfen kısa süre bekleyin.")) {
            return;
          }
          if (!isValidRawParamId(rawId)) {
            sendJson(resInner, 400, { ok: false, error: "Geçersiz dosya kimliği (dossierId)." });
            return;
          }
          const fmt = String(urlInner.searchParams.get("format") || "html").trim().toLowerCase();
          const rawMd = String(urlInner.searchParams.get("raw") || "").trim().toLowerCase() === "md";
          const parsedLang = parseExportLang(urlInner.searchParams.get("lang"));
          if (!parsedLang.ok) {
            sendJson(resInner, 400, { ok: false, error: parsedLang.error });
            return;
          }
          if (!VALID_AIDD_EXPORT_FORMATS.has(fmt)) {
            sendJson(resInner, 400, {
              ok: false,
              error: "Geçersiz dışa aktarma formatı. Desteklenenler: html, bods, sar, sar-md, json, svg, pdf.",
            });
            return;
          }
          const dossier = aiddEngine.getDossier(rawId, { dataDir: aiddDataDir });
          if (!dossier) {
            sendJson(resInner, 404, { ok: false, error: "AIDD dosyası bulunamadı." });
            return;
          }
          const ledgerResolved = resolveOptionalExportLedger(urlInner.searchParams.get("ledgerId"));
          if (!ledgerResolved.ok) {
            sendJson(resInner, ledgerResolved.status, {
              ok: false,
              code: ledgerResolved.code,
              error: ledgerResolved.error,
            });
            return;
          }
          await sendAiddExportResponse(
            resInner,
            dossier,
            fmt,
            rawMd,
            parsedLang.lang,
            ledgerResolved.ledger ? { ledger: ledgerResolved.ledger } : {}
          );
        },
      };
    }

    if (caseEvidenceMatch) {
      const rawId = caseEvidenceMatch[1];
      return {
        POST: async (reqInner, resInner) => {
          if (!enforceRateLimit(reqInner, resInner, checkScreenRateLimit, "İstek hız sınırı aşıldı; lütfen kısa süre bekleyin.")) return;
          if (!isValidRawParamId(rawId)) {
            sendJson(resInner, 400, { ok: false, code: "CASE_INVALID_INPUT", error: "Geçersiz vaka kimliği (caseId)." });
            return;
          }
          const body = await readJsonBody(reqInner);
          try {
            const out = aiddCases.addCaseEvidence(rawId, body, { dataDir: aiddDataDir });
            try {
              auditLog.append({
                tool: "aidd_case_evidence",
                decision: "executed",
                reason: rawId,
                args: { caseId: rawId, title: out.evidence?.title || "" },
              });
            } catch {}
            sendJson(resInner, 200, out);
          } catch (err) {
            if (handleCaseError(resInner, err)) return;
            throw err;
          }
        },
      };
    }

    if (caseSubmitMatch) {
      const rawId = caseSubmitMatch[1];
      return {
        POST: async (reqInner, resInner) => {
          if (!enforceRateLimit(reqInner, resInner, checkScreenRateLimit, "İstek hız sınırı aşıldı; lütfen kısa süre bekleyin.")) return;
          if (!isValidRawParamId(rawId)) {
            sendJson(resInner, 400, { ok: false, code: "CASE_INVALID_INPUT", error: "Geçersiz vaka kimliği (caseId)." });
            return;
          }
          const body = await readJsonBody(reqInner);
          try {
            const out = aiddCases.submitCaseForApproval(rawId, body, { dataDir: aiddDataDir });
            try {
              auditLog.append({
                tool: "aidd_case_submit",
                decision: "PENDING_APPROVAL",
                reason: out.pendingSubmission?.recommendation || rawId,
                args: { caseId: rawId, makerId: out.pendingSubmission?.makerId || "" },
              });
            } catch {}
            sendJson(resInner, 200, out);
          } catch (err) {
            if (handleCaseError(resInner, err)) return;
            throw err;
          }
        },
      };
    }

    if (caseApproveMatch) {
      const rawId = caseApproveMatch[1];
      return {
        POST: async (reqInner, resInner) => {
          if (!enforceRateLimit(reqInner, resInner, checkScreenRateLimit, "İstek hız sınırı aşıldı; lütfen kısa süre bekleyin.")) return;
          if (!isValidRawParamId(rawId)) {
            sendJson(resInner, 400, { ok: false, code: "CASE_INVALID_INPUT", error: "Geçersiz vaka kimliği (caseId)." });
            return;
          }
          const body = await readJsonBody(reqInner);
          try {
            const out = aiddCases.decideCaseApproval(rawId, body, { dataDir: aiddDataDir });
            try {
              auditLog.append({
                tool: "aidd_case_approve",
                decision: out.case?.status || "DECIDED",
                reason: out.approvalRecord?.action || rawId,
                args: { caseId: rawId, checkerId: out.approvalRecord?.checkerId || "" },
              });
            } catch {}
            sendJson(resInner, 200, out);
          } catch (err) {
            if (handleCaseError(resInner, err)) return;
            throw err;
          }
        },
      };
    }

    if (caseVerifyMatch) {
      const rawId = caseVerifyMatch[1];
      return {
        GET: async (_req, resInner) => {
          if (!isValidRawParamId(rawId)) {
            sendJson(resInner, 400, { ok: false, code: "CASE_INVALID_INPUT", error: "Geçersiz vaka kimliği (caseId)." });
            return;
          }
          try {
            const out = aiddCases.verifyCaseById(rawId, { dataDir: aiddDataDir });
            sendJson(resInner, 200, out);
          } catch (err) {
            if (handleCaseError(resInner, err)) return;
            throw err;
          }
        },
      };
    }

    if (caseGetMatch) {
      const rawId = caseGetMatch[1];
      return {
        GET: async (_req, resInner) => {
          if (!isValidRawParamId(rawId)) {
            sendJson(resInner, 400, { ok: false, code: "CASE_INVALID_INPUT", error: "Geçersiz vaka kimliği (caseId)." });
            return;
          }
          try {
            const item = aiddCases.getCase(rawId, { dataDir: aiddDataDir });
            if (!item) {
              sendJson(resInner, 404, { ok: false, code: "CASE_NOT_FOUND", error: "AIDD vakası bulunamadı." });
              return;
            }
            sendJson(resInner, 200, { ok: true, case: item, chainVerification: item.chainVerification });
          } catch (err) {
            if (handleCaseError(resInner, err)) return;
            throw err;
          }
        },
      };
    }

    if (watchlistDeleteMatch) {
      const rawId = watchlistDeleteMatch[1];
      return {
        DELETE: async (reqInner, resInner) => {
          if (!enforceRateLimit(reqInner, resInner, checkScreenRateLimit, "İstek hız sınırı aşıldı; lütfen kısa süre bekleyin.")) return;
          if (!isValidRawParamId(rawId)) {
            sendJson(resInner, 400, { ok: false, code: "WATCHLIST_INVALID_INPUT", error: "Geçersiz izleme kimliği." });
            return;
          }
          try {
            const out = aiddCases.removeWatchlistItem(rawId, { dataDir: aiddDataDir });
            try {
              auditLog.append({
                tool: "aidd_watchlist_remove",
                decision: "executed",
                reason: rawId,
                args: { id: rawId },
              });
            } catch {}
            sendJson(resInner, 200, out);
          } catch (err) {
            if (handleCaseError(resInner, err)) return;
            throw err;
          }
        },
      };
    }

    return null;
  }

  return { routes, matchDynamicRoute };
}

module.exports = {
  createAiddRoutes,
  DOSSIER_ID_RE,
  VALID_AIDD_EXPORT_FORMATS,
};
