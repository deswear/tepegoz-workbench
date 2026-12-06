"use strict";

const path = require("path");
const agentReachKb = require("../../ai/agent-reach-kb");
const osintKb = require("../../ai/osint-kb");
const osintLive = require("../../ai/osint-live");
const osintTruth = require("../../ai/osint-truth-engine");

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
 * Create static route handlers for /api/reach and /api/osint/*.
 */
function createOsintRoutes({ sendJson, readJsonBody, auditLog, corpReconRunner }) {
  const CORP_RECON_MAX_CONCURRENT = 2;
  let corpReconActive = 0;

  const EXIF_MAX_CONCURRENT = 2;
  const MAX_EXIF_BASE64_LEN = Math.ceil((6 * 1024 * 1024 * 4) / 3) + 64;
  let exifActive = 0;

  const checkCorpReconRateLimit = createRateLimiter(60 * 1000, 20);
  const checkExifRateLimit = createRateLimiter(60 * 1000, 20);
  const checkLookupRateLimit = createRateLimiter(60 * 1000, 30);
  const checkDeepScanStartRateLimit = createRateLimiter(60 * 1000, 15);
  const checkKeysRateLimit = createRateLimiter(60 * 1000, 15);
  const checkCaseMutateRateLimit = createRateLimiter(60 * 1000, 30);

  function sendRateLimit(res, msg, retryAfterSec) {
    sendJson(
      res,
      429,
      { ok: false, error: msg, retryAfterSec },
      { "Retry-After": String(retryAfterSec) }
    );
  }

  return {
    "/api/reach": {
      GET: async (req, res, reqUrl) => {
        const channel = String(reqUrl.searchParams.get("channel") || "").trim();
        const action = String(reqUrl.searchParams.get("action") || "").trim();
        const target = String(reqUrl.searchParams.get("target") || reqUrl.searchParams.get("url") || "").trim();
        const query = String(reqUrl.searchParams.get("q") || reqUrl.searchParams.get("query") || "").trim();
        const limit = Number(reqUrl.searchParams.get("limit") || 5);
        if (!channel && !action && !target && !query) {
          sendJson(res, 200, {
            ok: true,
            schema_version: agentReachKb.SCHEMA_VERSION,
            channels: agentReachKb.CHANNELS,
          });
          return;
        }
        const rl = checkLookupRateLimit(req);
        if (!rl.ok) {
          sendRateLimit(res, "Web/Reach hız sınırı aşıldı; lütfen kısa süre bekleyin.", rl.retryAfterSec);
          return;
        }
        const effectiveChannel = channel || (target ? "auto" : "web");
        const effectiveAction = action || (target ? "read" : "search");
        const envelope = await agentReachKb.runReachAction(effectiveChannel, effectiveAction, {
          target,
          query,
          limit,
        });
        sendJson(res, envelope.ok ? 200 : 400, envelope);
      },
      POST: async (req, res) => {
        const rl = checkLookupRateLimit(req);
        if (!rl.ok) {
          sendRateLimit(res, "Web/Reach hız sınırı aşıldı; lütfen kısa süre bekleyin.", rl.retryAfterSec);
          return;
        }
        const body = await readJsonBody(req);
        const channel = typeof body.channel === "string" && body.channel.trim() ? body.channel.trim() : body.target || body.url ? "auto" : "web";
        const action = typeof body.action === "string" && body.action.trim() ? body.action.trim() : body.target || body.url ? "read" : "search";
        const params = body.params && typeof body.params === "object" && !Array.isArray(body.params)
          ? body.params
          : {
              target: body.target || body.url || "",
              query: body.query || body.q || "",
              limit: body.limit,
            };
        const envelope = await agentReachKb.runReachAction(channel, action, params);
        sendJson(res, envelope.ok ? 200 : 400, envelope);
      },
    },
    "/api/osint": {
      GET: async (_req, res, reqUrl) => {
        const q = String(reqUrl.searchParams.get("q") || reqUrl.searchParams.get("query") || "").trim();
        const category = String(reqUrl.searchParams.get("category") || "").trim();
        const rawLimit = Number(reqUrl.searchParams.get("limit") || 18);
        const limit = Number.isFinite(rawLimit) ? Math.max(1, Math.min(50, rawLimit)) : 18;
        const includeDeprecated = ["1", "true"].includes(
          String(reqUrl.searchParams.get("includeDeprecated") || "").toLowerCase()
        );
        const overview = osintKb.listCategories();
        if (!q && !category) {
          sendJson(res, 200, { ok: true, ...overview });
          return;
        }
        const searched = osintKb.searchTools(q, { category, limit, includeDeprecated });
        sendJson(res, 200, { ok: true, ...overview, ...searched });
      },
    },
    "/api/osint/lookup": {
      GET: async (req, res, reqUrl) => {
        const rl = checkLookupRateLimit(req);
        if (!rl.ok) {
          sendRateLimit(res, "OSINT sorgu hız sınırı aşıldı; lütfen kısa süre bekleyin.", rl.retryAfterSec);
          return;
        }
        const target = String(
          reqUrl.searchParams.get("target") ||
          reqUrl.searchParams.get("q") ||
          reqUrl.searchParams.get("query") ||
          ""
        ).trim();
        const type = String(reqUrl.searchParams.get("type") || "").trim();
        const result = await osintLive.runLiveOsintLookup(target, { type });
        sendJson(res, result.ok ? 200 : 400, result);
      },
      POST: async (req, res) => {
        const rl = checkLookupRateLimit(req);
        if (!rl.ok) {
          sendRateLimit(res, "OSINT sorgu hız sınırı aşıldı; lütfen kısa süre bekleyin.", rl.retryAfterSec);
          return;
        }
        const body = await readJsonBody(req);
        const target = String(body.target || body.q || body.query || "").trim();
        const type = typeof body.type === "string" ? body.type.trim() : "";
        const result = await osintLive.runLiveOsintLookup(target, { type });
        sendJson(res, result.ok ? 200 : 400, result);
      },
    },
    "/api/osint/tools-status": {
      GET: async (_req, res) => {
        sendJson(res, 200, osintTruth.getToolsStatus());
      },
    },
    "/api/osint/cases": {
      GET: async (_req, res, reqUrl) => {
        const id = String(reqUrl.searchParams.get("id") || "").trim();
        if (id) {
          const item = osintTruth.getCase(id);
          if (!item) {
            sendJson(res, 404, { ok: false, error: "Vaka bulunamadı." });
            return;
          }
          sendJson(res, 200, { ok: true, case: item });
          return;
        }
        sendJson(res, 200, { ok: true, cases: osintTruth.listCases() });
      },
      DELETE: async (req, res, reqUrl) => {
        const rl = checkCaseMutateRateLimit(req);
        if (!rl.ok) {
          sendRateLimit(res, "Vaka silme hız sınırı aşıldı; lütfen kısa süre bekleyin.", rl.retryAfterSec);
          return;
        }
        const id = String(reqUrl.searchParams.get("id") || "").trim();
        const out = osintTruth.deleteCase(id);
        try {
          auditLog.append({
            tool: "osint_case_delete",
            decision: "executed",
            reason: id.slice(0, 64) || "empty",
            args: { id: id.slice(0, 64) },
          });
        } catch {}
        sendJson(res, 200, out);
      },
    },
    "/api/osint/keys": {
      GET: async (_req, res) => {
        sendJson(res, 200, osintTruth.listOsintApiKeys());
      },
      POST: async (req, res) => {
        const rl = checkKeysRateLimit(req);
        if (!rl.ok) {
          sendRateLimit(res, "API anahtarı işlem hız sınırı aşıldı.", rl.retryAfterSec);
          return;
        }
        const body = await readJsonBody(req);
        const provider = String(body.provider || "").slice(0, 40);
        const result = osintTruth.saveOsintApiKey(body.provider, body.apiKey);
        try {
          auditLog.append({
            tool: "osint_api_key_save",
            decision: result.ok ? "executed" : "rejected",
            reason: provider || "unknown",
            args: { provider },
          });
        } catch {}
        sendJson(res, result.ok ? 200 : 400, result);
      },
      DELETE: async (req, res, reqUrl) => {
        const rl = checkKeysRateLimit(req);
        if (!rl.ok) {
          sendRateLimit(res, "API anahtarı işlem hız sınırı aşıldı.", rl.retryAfterSec);
          return;
        }
        const provider = String(reqUrl.searchParams.get("provider") || "").trim();
        const out = osintTruth.deleteOsintApiKey(provider);
        try {
          auditLog.append({
            tool: "osint_api_key_delete",
            decision: "executed",
            reason: provider.slice(0, 40) || "unknown",
            args: { provider: provider.slice(0, 40) },
          });
        } catch {}
        sendJson(res, 200, out);
      },
    },
    "/api/osint/exif": {
      POST: async (req, res) => {
        const rl = checkExifRateLimit(req);
        if (!rl.ok) {
          sendJson(
            res,
            429,
            { ok: false, error: "Görsel EXIF analiz hız sınırı aşıldı; lütfen kısa süre bekleyin.", retryAfterSec: rl.retryAfterSec },
            { "Retry-After": String(rl.retryAfterSec) }
          );
          return;
        }
        if (exifActive >= EXIF_MAX_CONCURRENT) {
          sendJson(
            res,
            429,
            { ok: false, error: "Aynı anda en fazla 2 EXIF analizi çalıştırılabilir; lütfen bekleyin." },
            { "Retry-After": "3" }
          );
          return;
        }
        const body = await readJsonBody(req, 8 * 1024 * 1024);
        const b64 = String(body.base64 || "").replace(/^data:image\/[^;]+;base64,/i, "").trim();
        if (!b64) {
          sendJson(res, 400, { ok: false, error: "Görsel base64 verisi boş." });
          return;
        }
        if (b64.length > MAX_EXIF_BASE64_LEN) {
          sendJson(res, 400, { ok: false, error: "Görsel boyutu 6 MB sınırını aşıyor." });
          return;
        }
        const safeFilename =
          path.posix
            .basename(String(body.filename || "upload").replace(/\\/g, "/"))
            .replace(/[\x00-\x1F\x7F]/g, "")
            .replace(/[<>:"|?*]/g, "_")
            .replace(/\.{2,}/g, ".")
            .replace(/^\.+/, "")
            .trim()
            .slice(0, 120) || "upload";
        const buf = Buffer.from(b64, "base64");
        exifActive += 1;
        let result;
        try {
          result = await osintTruth.analyzeImageBuffer(buf, safeFilename);
        } finally {
          exifActive = Math.max(0, exifActive - 1);
        }
        sendJson(res, result.ok ? 200 : 400, result);
      },
    },
    "/api/osint/deep-scan": {
      GET: async (req, res, reqUrl) => {
        const jobId = String(reqUrl.searchParams.get("jobId") || "").trim();
        if (jobId) {
          const job = osintTruth.getDeepScanJob(jobId);
          if (!job) {
            sendJson(res, 404, { ok: false, error: "Tarama işi bulunamadı veya süresi doldu." });
            return;
          }
          sendJson(res, 200, job);
          return;
        }
        const rl = checkDeepScanStartRateLimit(req);
        if (!rl.ok) {
          sendRateLimit(res, "Derin OSINT tarama başlatma sınırı aşıldı; lütfen kısa süre bekleyin.", rl.retryAfterSec);
          return;
        }
        const target = String(
          reqUrl.searchParams.get("target") ||
          reqUrl.searchParams.get("q") ||
          ""
        ).trim();
        const type = String(reqUrl.searchParams.get("type") || "").trim();
        const started = osintTruth.startDeepScanJob(target, { type });
        sendJson(res, started.ok ? 200 : (started.error?.code === "BUSY" ? 429 : 400), started);
      },
      POST: async (req, res) => {
        const rl = checkDeepScanStartRateLimit(req);
        if (!rl.ok) {
          sendRateLimit(res, "Derin OSINT tarama başlatma sınırı aşıldı; lütfen kısa süre bekleyin.", rl.retryAfterSec);
          return;
        }
        const body = await readJsonBody(req);
        const target = String(body.target || body.q || "").trim();
        const type = typeof body.type === "string" ? body.type.trim() : "";
        const started = osintTruth.startDeepScanJob(target, { type });
        sendJson(res, started.ok ? 200 : (started.error?.code === "BUSY" ? 429 : 400), started);
      },
    },
    "/api/osint/corp-recon": {
      POST: async (req, res) => {
        const body = await readJsonBody(req);
        const rawDomain = body.domain ?? body.target ?? body.q ?? "";
        const valid = osintLive.validateCorpReconDomain(rawDomain);
        if (!valid.ok) {
          sendJson(res, 400, {
            ok: false,
            blocked: true,
            error: valid.error,
          });
          return;
        }
        const rl = checkCorpReconRateLimit(req);
        if (!rl.ok) {
          sendJson(
            res,
            429,
            { ok: false, error: "Kurumsal OSINT hız sınırı aşıldı; lütfen kısa süre bekleyin.", retryAfterSec: rl.retryAfterSec },
            { "Retry-After": String(rl.retryAfterSec) }
          );
          return;
        }
        if (corpReconActive >= CORP_RECON_MAX_CONCURRENT) {
          sendJson(res, 429, {
            ok: false,
            error: "Aynı anda en fazla 2 kurumsal OSINT keşfi çalıştırılabilir; lütfen bekleyin.",
          });
          return;
        }
        corpReconActive += 1;
        let result;
        try {
          result = await osintLive.runCorpRecon(valid.domain, {
            timeoutSec: body.timeoutSec,
            ...(corpReconRunner ? { runner: corpReconRunner } : {}),
          });
        } finally {
          corpReconActive = Math.max(0, corpReconActive - 1);
        }
        try {
          auditLog.append({
            tool: "osint_corp_recon",
            decision: result.ok ? "executed" : (result.blocked ? "blocked" : "failed"),
            reason: result.ok
              ? `${result.domain}_em${(result.emails || []).length}_sub${(result.subdomains || []).length}`
              : String(result.error?.code || "error"),
            args: { domain: valid.domain },
          });
        } catch {
          // ignore audit failure
        }
        const status = result.ok
          ? 200
          : (result.blocked || result.error?.code === "BAD_INPUT" ? 400 : 502);
        sendJson(res, status, result);
      },
    },
  };
}

module.exports = { createOsintRoutes };
