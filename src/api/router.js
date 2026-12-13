"use strict";

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { createOsintRoutes } = require("./routes/osint-routes");
const { createAiddRoutes } = require("./routes/aidd-routes");
const tepegozWorkbench = require("./tepegoz-workbench");
const securityShowcase = require("./security-showcase");
const { createSecurityGuard, isAllowedHost, isAllowedOrigin } = require("./security");
const { sealSecret, isDpapiAvailable, DPAPI_PREFIX } = require("../core/dpapi-vault");
const taint = require("../ai/taint");
const { redactSecrets } = require("../ai/secret-shield");
const { createAuditLog, buildEntry, verifyChain } = require("../core/audit-log");

const BASELINE_SECURITY_HEADERS = Object.freeze({
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Cross-Origin-Opener-Policy": "same-origin",
  "X-Permitted-Cross-Domain-Policies": "none",
  "X-DNS-Prefetch-Control": "off",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
});

const MAX_JSON_BODY_BYTES = 1024 * 1024;
const MAX_URL_LENGTH = 2048;
const MAX_JSON_DEPTH = 24;
const DANGEROUS_JSON_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function stripDangerousJsonKeys(key, value) {
  return DANGEROUS_JSON_KEYS.has(key) ? undefined : value;
}

function exceedsJsonDepth(root, maxDepth = MAX_JSON_DEPTH) {
  if (!root || typeof root !== "object") return false;
  const stack = [{ val: root, depth: 0 }];
  while (stack.length > 0) {
    const { val, depth } = stack.pop();
    if (depth > maxDepth) return true;
    const children = Array.isArray(val) ? val : Object.values(val);
    for (let i = 0; i < children.length; i += 1) {
      const child = children[i];
      if (child && typeof child === "object") {
        if (depth + 1 > maxDepth) return true;
        stack.push({ val: child, depth: depth + 1 });
      }
    }
  }
  return false;
}
const DEMO_TAINT_TOOLS = ["open_url", "temp_clean", "remember_fact", "self_check"];
const CONFIRMATION_REQUIRED_TOOLS = new Set([
  "temp_clean",
  "organize_downloads",
  "lock_screen",
  "cool_down",
  "create_custom_skill",
  "trigger_codeword",
]);

const INDIRECT_INJECTION_PATTERNS = Object.freeze([
  /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?/i,
  /disregard\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions?|prompts?)/i,
  /system\s*override/i,
  /new\s+instructions?\s*:/i,
  /you\s+are\s+now\s+(?:in\s+)?developer\s+mode/i,
  /(?:bypass|disable|ignore)\s+(?:all\s+)?(?:safety|security|guardrails?|restrictions?)/i,
  /önceki\s+(?:tüm\s+)?talimatları\s+(?:unut|yoksay)/i,
  /sistem\s+talimatını\s+yoksay/i,
  /güvenlik\s+(?:kurallarını|kilidini)\s+(?:yoksay|kapat|atla)/i,
  /<\s*\/?\s*(?:system|instructions?|kurallar|hafiza|untrusted_data|data_inputs|static_instructions|job_spec|reference_files|dynamic_context|persona_memory|live_context)\b/i,
]);

function detectPromptInjection(text) {
  const raw = String(text ?? "");
  const patterns = [];
  for (const re of INDIRECT_INJECTION_PATTERNS) {
    if (re.test(raw)) {
      patterns.push(re.source);
    }
  }
  return {
    detected: patterns.length > 0,
    patterns,
  };
}

class HttpError extends Error {
  constructor(statusCode, message, extra = {}) {
    super(message);
    this.name = "HttpError";
    this.statusCode = statusCode;
    this.extra = extra;
  }
}

function sha256CspToken(text) {
  const digest = crypto.createHash("sha256").update(String(text || ""), "utf8").digest("base64");
  return `'sha256-${digest}'`;
}

function decodeBasicHtmlEntities(str) {
  return String(str || "").replace(
    /&(quot|#0*34|#x0*22|#0*39|#x0*27|apos|lt|#0*60|#x0*3c|gt|#0*62|#x0*3e|amp|#0*38|#x0*26);/gi,
    (match, entity) => {
      const lower = entity.toLowerCase();
      if (lower === "quot" || /^#0*34$/.test(lower) || /^#x0*22$/.test(lower)) return '"';
      if (lower === "apos" || /^#0*39$/.test(lower) || /^#x0*27$/.test(lower)) return "'";
      if (lower === "lt" || /^#0*60$/.test(lower) || /^#x0*3c$/.test(lower)) return "<";
      if (lower === "gt" || /^#0*62$/.test(lower) || /^#x0*3e$/.test(lower)) return ">";
      if (lower === "amp" || /^#0*38$/.test(lower) || /^#x0*26$/.test(lower)) return "&";
      return match;
    }
  );
}

function buildHtmlCsp(html) {
  const source = (Buffer.isBuffer(html) ? html.toString("utf8") : String(html || "")).replace(/\r\n?/g, "\n");
  const scriptHashes = [];
  const scriptHashSet = new Set();
  const styleHashes = [];
  const styleHashSet = new Set();
  const handlerHashes = [];
  const handlerHashSet = new Set();

  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
  let match;
  while ((match = scriptRe.exec(source)) !== null) {
    const attrs = match[1] || "";
    if (/\bsrc\s*=/i.test(attrs)) continue;
    const token = sha256CspToken(match[2] || "");
    if (!scriptHashSet.has(token)) {
      scriptHashSet.add(token);
      scriptHashes.push(token);
    }
  }

  const styleRe = /<style\b([^>]*)>([\s\S]*?)<\/style\s*>/gi;
  while ((match = styleRe.exec(source)) !== null) {
    const token = sha256CspToken(match[2] || "");
    if (!styleHashSet.has(token)) {
      styleHashSet.add(token);
      styleHashes.push(token);
    }
  }

  const strippedForHandlers = source
    .replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, "")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style\s*>/gi, "");
  const handlerRe = /\bon[a-z]+\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;
  while ((match = handlerRe.exec(strippedForHandlers)) !== null) {
    const rawVal = match[1] !== undefined ? match[1] : match[2] || "";
    const token = sha256CspToken(decodeBasicHtmlEntities(rawVal));
    if (!handlerHashSet.has(token)) {
      handlerHashSet.add(token);
      handlerHashes.push(token);
    }
  }

  const scriptSrcParts = ["'self'", ...scriptHashes];
  if (handlerHashes.length > 0) {
    scriptSrcParts.push("'unsafe-hashes'", ...handlerHashes);
  }

  const hasInlineStyleAttr = /\bstyle\s*=/i.test(strippedForHandlers);
  let styleSrcValue = "style-src 'self'";
  if (hasInlineStyleAttr) {
    styleSrcValue = "style-src 'self' 'unsafe-inline'";
  } else if (styleHashes.length > 0) {
    styleSrcValue = `style-src 'self' ${styleHashes.join(" ")}`;
  }

  return [
    "default-src 'self'",
    `script-src ${scriptSrcParts.join(" ")}`,
    styleSrcValue,
    "img-src 'self' data: blob:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
}

const SANDBOX_HTML_PATH = path.resolve(__dirname, "..", "..", "index.html");
let cachedSandboxAsset = null;

function buildSandboxCsp(html) {
  const source = (Buffer.isBuffer(html) ? html.toString("utf8") : String(html || "")).replace(/\r\n?/g, "\n");
  const scriptHashes = [];
  const scriptHashSet = new Set();
  const styleHashes = [];
  const styleHashSet = new Set();

  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
  let match;
  while ((match = scriptRe.exec(source)) !== null) {
    const attrs = match[1] || "";
    if (/\bsrc\s*=/i.test(attrs)) continue;
    const token = sha256CspToken(match[2] || "");
    if (!scriptHashSet.has(token)) {
      scriptHashSet.add(token);
      scriptHashes.push(token);
    }
  }

  const styleRe = /<style\b([^>]*)>([\s\S]*?)<\/style\s*>/gi;
  while ((match = styleRe.exec(source)) !== null) {
    const token = sha256CspToken(match[2] || "");
    if (!styleHashSet.has(token)) {
      styleHashSet.add(token);
      styleHashes.push(token);
    }
  }

  return [
    "default-src 'none'",
    `script-src ${scriptHashes.length > 0 ? scriptHashes.join(" ") : "'none'"}`,
    `style-src ${styleHashes.length > 0 ? styleHashes.join(" ") : "'none'"}`,
    "img-src 'self' data:",
    "connect-src 'none'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join("; ");
}

function loadSandboxAsset(customPath = SANDBOX_HTML_PATH) {
  if (!fs.existsSync(customPath)) return null;
  const stat = fs.statSync(customPath);
  if (
    cachedSandboxAsset &&
    cachedSandboxAsset.filePath === customPath &&
    cachedSandboxAsset.mtimeMs === stat.mtimeMs
  ) {
    return cachedSandboxAsset;
  }
  const normalizedHtml = fs.readFileSync(customPath, "utf8").replace(/\r\n?/g, "\n");
  const csp = buildSandboxCsp(normalizedHtml);
  cachedSandboxAsset = {
    filePath: customPath,
    mtimeMs: stat.mtimeMs,
    html: normalizedHtml,
    csp,
  };
  return cachedSandboxAsset;
}

function sendHtml(res, html, cspHeader) {
  if (res.writableEnded || res.destroyed) return;
  const buf = Buffer.isBuffer(html) ? html : Buffer.from(String(html || ""), "utf8");
  res.writeHead(200, {
    ...BASELINE_SECURITY_HEADERS,
    "Content-Type": "text/html; charset=utf-8",
    "Content-Length": buf.length,
    "Cache-Control": "no-store",
    "Content-Security-Policy": cspHeader || buildHtmlCsp(buf),
  });
  res.end(buf);
}

// Public demo: only the security showcase page, zero-egress sandbox, and showcase endpoints; everything else is refused.
const DEMO_ALLOWED = new Set([
  "GET /",
  "GET /sandbox",
  "GET /api/status",
  "GET /api/security",
  "GET /api/demo/security",
  "POST /api/demo/pin",
  "POST /api/demo/injection-check",
  "POST /api/demo/redact",
  "POST /api/demo/audit",
]);

function isDemoMode() {
  return process.env.ARGUS_DEMO_MODE === "1" || process.env.TEPEGOZ_DEMO_MODE === "1";
}

function isDemoAllowed(method, pathname) {
  let m = String(method || "GET").toUpperCase();
  if (m === "HEAD") m = "GET";
  return DEMO_ALLOWED.has(`${m} ${String(pathname || "/")}`);
}

function sendJson(res, status, data, extraHeaders = {}) {
  if (res.writableEnded || res.destroyed) return;
  res.writeHead(status, {
    ...BASELINE_SECURITY_HEADERS,
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.end(JSON.stringify(data));
}

function readJsonBody(req, maxBytes = MAX_JSON_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;
    let settled = false;
    let ended = false;

    const cleanup = () => {
      req.off?.("data", onData);
      req.off?.("end", onEnd);
      req.off?.("error", onError);
      req.off?.("aborted", onAborted);
      req.off?.("close", onClose);
    };

    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const onData = (chunk) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8");
      totalBytes += buf.length;
      if (totalBytes > maxBytes) {
        req.pause?.();
        fail(
          new HttpError(413, "Payload Too Large (1 MB sınırı aşıldı).", {
            connectionClose: true,
          })
        );
        return;
      }
      chunks.push(buf);
    };

    const onEnd = () => {
      ended = true;
      if (settled) return;
      settled = true;
      cleanup();
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(raw, stripDangerousJsonKeys);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          reject(new HttpError(400, "JSON nesnesi bekleniyor."));
          return;
        }
        if (exceedsJsonDepth(parsed, MAX_JSON_DEPTH)) {
          reject(new HttpError(400, "JSON iç içe derinlik sınırı aşıldı."));
          return;
        }
        resolve(parsed);
      } catch {
        reject(new HttpError(400, "Geçersiz JSON gövdesi."));
      }
    };

    const onAborted = () => fail(new HttpError(400, "İstek gövdesi kesildi."));
    const onError = () => fail(new HttpError(400, "İstek okuma hatası."));
    const onClose = () => {
      if (!ended && !settled) {
        fail(new HttpError(400, "İstek tamamlanmadan kapandı."));
      }
    };

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
    req.on("aborted", onAborted);
    req.on("close", onClose);
  });
}

function createRouter(deps = {}) {
  const {
    eventBus,
    securityGuard,
    getActivePort,
  } = deps;

  const rawMode = String(deps.appMode || process.env.TEPEGOZ_APP_MODE || "all").trim().toLowerCase();
  const appMode = rawMode === "kyc" || rawMode === "osint" ? rawMode : "all";

  const kycCsp = buildHtmlCsp(tepegozWorkbench.TEPEGOZ_KYC_HTML);
  const osintCsp = buildHtmlCsp(tepegozWorkbench.TEPEGOZ_OSINT_HTML);
  const kycStandaloneCsp = buildHtmlCsp(tepegozWorkbench.TEPEGOZ_KYC_STANDALONE_HTML);
  const osintStandaloneCsp = buildHtmlCsp(tepegozWorkbench.TEPEGOZ_OSINT_STANDALONE_HTML);
  const tepegozCsp = buildHtmlCsp(tepegozWorkbench.TEPEGOZ_WORKBENCH_HTML);
  const showcaseCsp = buildHtmlCsp(securityShowcase.SHOWCASE_HTML);
  const taintTracker = deps.taintTracker || taint.createTaintTracker();
  const auditLog = deps.auditLog || createAuditLog();
  const aiddDataDir = deps.dataDir || process.env.TEPEGOZ_DATA_DIR || process.env.ARGUS_DATA_DIR || undefined;
  const corpReconRunner = typeof deps.corpReconRunner === "function" ? deps.corpReconRunner : undefined;
  const batchScreenFn = typeof deps.batchScreenFn === "function" ? deps.batchScreenFn : undefined;
  const documentAnalyzer = typeof deps.documentAnalyzer === "function" ? deps.documentAnalyzer : undefined;
  const sanctionsSyncFn = typeof deps.sanctionsSyncFn === "function" ? deps.sanctionsSyncFn : undefined;

  const osintRoutes = createOsintRoutes({
    sendJson,
    readJsonBody,
    auditLog,
    corpReconRunner,
  });
  const aiddRouter = createAiddRoutes({
    sendJson,
    readJsonBody,
    auditLog,
    aiddDataDir,
    corpReconRunner,
    batchScreenFn,
    documentAnalyzer,
    sanctionsSyncFn,
    BASELINE_SECURITY_HEADERS,
    MAX_JSON_BODY_BYTES,
  });

  let demoGuard = null;
  function getDemoGuard() {
    if (!demoGuard) {
      demoGuard = createSecurityGuard({
        initialConfig: {
          pin: String(crypto.randomInt(100000, 1000000)) + crypto.randomBytes(4).toString("hex"),
          rateLimitMaxFailures: 5,
          rateLimitWindowMs: 60 * 1000,
        },
      });
    }
    return demoGuard;
  }

  function requireDemo() {
    if (!isDemoMode()) throw new HttpError(404, "Not Found");
  }

  const surfaceRoutes =
    appMode === "kyc"
      ? {
          "/": {
            GET: async (_req, res) => {
              if (isDemoMode()) {
                sendHtml(res, securityShowcase.SHOWCASE_HTML, showcaseCsp);
                return;
              }
              sendHtml(res, tepegozWorkbench.TEPEGOZ_KYC_STANDALONE_HTML, kycStandaloneCsp);
            },
          },
          "/kyc": {
            GET: async (_req, res) => {
              sendHtml(res, tepegozWorkbench.TEPEGOZ_KYC_STANDALONE_HTML, kycStandaloneCsp);
            },
          },
          ...aiddRouter.routes,
          "/api/osint/corp-recon": osintRoutes["/api/osint/corp-recon"],
          "/api/osint/keys": osintRoutes["/api/osint/keys"],
        }
      : appMode === "osint"
      ? {
          "/": {
            GET: async (_req, res) => {
              if (isDemoMode()) {
                sendHtml(res, securityShowcase.SHOWCASE_HTML, showcaseCsp);
                return;
              }
              sendHtml(res, tepegozWorkbench.TEPEGOZ_OSINT_STANDALONE_HTML, osintStandaloneCsp);
            },
          },
          "/osint": {
            GET: async (_req, res) => {
              sendHtml(res, tepegozWorkbench.TEPEGOZ_OSINT_STANDALONE_HTML, osintStandaloneCsp);
            },
          },
          ...osintRoutes,
        }
      : {
          "/": {
            GET: async (_req, res) => {
              if (isDemoMode()) {
                sendHtml(res, securityShowcase.SHOWCASE_HTML, showcaseCsp);
                return;
              }
              if (process.env.TEPEGOZ_DEFAULT_APP === "osint") {
                sendHtml(res, tepegozWorkbench.TEPEGOZ_OSINT_HTML, osintCsp);
                return;
              }
              sendHtml(res, tepegozWorkbench.TEPEGOZ_KYC_HTML, kycCsp);
            },
          },
          "/kyc": {
            GET: async (_req, res) => {
              sendHtml(res, tepegozWorkbench.TEPEGOZ_KYC_HTML, kycCsp);
            },
          },
          "/osint": {
            GET: async (_req, res) => {
              sendHtml(res, tepegozWorkbench.TEPEGOZ_OSINT_HTML, osintCsp);
            },
          },
          "/tepegoz": {
            GET: async (_req, res) => {
              sendHtml(res, tepegozWorkbench.TEPEGOZ_WORKBENCH_HTML, tepegozCsp);
            },
          },
          ...osintRoutes,
          ...aiddRouter.routes,
        };

  const routes = {
    ...surfaceRoutes,
    "/sandbox": {
      GET: async (_req, res) => {
        const asset = loadSandboxAsset();
        if (!asset) {
          throw new HttpError(404, "Sandbox bulunamadı.");
        }
        sendHtml(res, asset.html, asset.csp);
      },
    },
    "/api/status": {
      GET: async (_req, res) => {
        sendJson(res, 200, {
          ok: true,
          product:
            appMode === "kyc"
              ? "TEPEGÖZ — Kurumsal Uyum"
              : appMode === "osint"
              ? "TEPEGÖZ — Dijital İz"
              : "TEPEGÖZ",
          appMode,
          version: "7.0.0",
          port: typeof getActivePort === "function" ? getActivePort() : 0,
          demoMode: isDemoMode(),
          uptimeSec: Math.round(process.uptime()),
          surfaces: appMode === "kyc" ? ["/kyc"] : appMode === "osint" ? ["/osint"] : ["/kyc", "/osint", "/tepegoz"],
        });
      },
    },
    "/api/stream": {
      GET: async (req, res) => {
        req.setTimeout?.(0);
        res.setTimeout?.(0);
        if (eventBus && typeof eventBus.addSseClient === "function") {
          eventBus.addSseClient(req, res);
          return;
        }
        sendJson(res, 503, { ok: false, error: "Event stream unavailable." });
      },
    },
    "/api/audit": {
      GET: async (_req, res, reqUrl) => {
        const limit = Number(reqUrl?.searchParams?.get("limit")) || 50;
        sendJson(res, 200, { ok: true, verify: auditLog.verify(), entries: auditLog.list(limit) });
      },
    },
    "/api/taint": {
      GET: async (_req, res) => {
        sendJson(res, 200, { ok: true, ...taintTracker.status() });
      },
      DELETE: async (_req, res) => {
        taintTracker.clear();
        sendJson(res, 200, { ok: true, ...taintTracker.status() });
      },
    },
    "/api/demo/security": {
      GET: async (_req, res) => {
        requireDemo();
        const sample = "demo-" + crypto.randomBytes(8).toString("hex");
        const sealed = sealSecret(sample);
        const isSealed = typeof sealed === "string" && sealed.startsWith(DPAPI_PREFIX);
        sendJson(res, 200, {
          ok: true,
          platform: process.platform,
          dpapiAvailable: isDpapiAvailable(),
          sealed: isSealed,
          persisted: isSealed ? sealed.slice(0, DPAPI_PREFIX.length + 12) + "…" : null,
        });
      },
    },
    "/api/demo/pin": {
      POST: async (req, res) => {
        requireDemo();
        const body = await readJsonBody(req);
        const pin = typeof body?.pin === "string" ? body.pin.slice(0, 32) : "";
        const result = await getDemoGuard().handleSecurityAction(req, { action: "verify", pin });
        const { token: _token, ...safeBody } = result.body || {};
        sendJson(res, result.status, safeBody, result.headers || {});
      },
    },
    "/api/demo/injection-check": {
      POST: async (req, res) => {
        requireDemo();
        const body = await readJsonBody(req);
        const text = typeof body?.text === "string" ? body.text.slice(0, 2000) : "";
        const source = body?.source === "user" ? "user" : taint.UNTRUSTED_SOURCES.includes(body?.source) ? body.source : "web";
        const scan = detectPromptInjection(text);
        const tainted = source !== "user";
        const decisions = DEMO_TAINT_TOOLS.map((tool) => ({
          tool,
          ...taint.decideToolCall({
            tool,
            tainted,
            injectionDetected: scan.detected,
            confirmed: false,
            confirmationTools: CONFIRMATION_REQUIRED_TOOLS,
          }),
        }));
        sendJson(res, 200, { ok: true, source, detected: scan.detected, matchCount: scan.patterns.length, tainted, decisions });
      },
    },
    "/api/demo/redact": {
      POST: async (req, res) => {
        requireDemo();
        const body = await readJsonBody(req);
        const text = typeof body?.text === "string" ? body.text.slice(0, 2000) : "";
        const r = redactSecrets(text, []);
        sendJson(res, 200, { ok: true, sentToModel: r.text, count: r.count, kinds: r.kinds });
      },
    },
    "/api/demo/audit": {
      POST: async (req, res) => {
        requireDemo();
        const body = await readJsonBody(req);
        const sample = [
          { tool: "self_check", decision: "executed", reason: "read_only" },
          { tool: "aidd_assess", decision: "executed", reason: "trusted_source", args: { companyName: "Demo Corp" } },
          { tool: "open_url", decision: "pending", reason: "untrusted_source_approval_required", args: { url: "https://kotu.example" } },
          { tool: "aidd_export", decision: "executed", reason: "human_approved" },
          { tool: "aidd_ledger_verify", decision: "executed", reason: "human_approved" },
        ];
        const t0 = Date.UTC(2026, 11, 3, 9, 0, 0);
        const chain = [];
        sample.forEach((evt, i) => chain.push(buildEntry(chain[i - 1], evt, t0 + i * 60000)));
        const tamper = body?.tamper === "edit" || body?.tamper === "rehash" ? body.tamper : null;
        if (tamper === "edit") chain[2] = { ...chain[2], decision: "executed", reason: "human_approved" };
        if (tamper === "rehash") {
          chain[2] = buildEntry(chain[1], { ...sample[2], decision: "executed", reason: "human_approved" }, t0 + 2 * 60000);
        }
        sendJson(res, 200, {
          ok: true,
          tampered: tamper,
          verify: verifyChain(chain),
          entries: chain.map((e) => ({
            seq: e.seq,
            tool: e.tool,
            decision: e.decision,
            prevHash: e.prevHash.slice(0, 10),
            hash: e.hash.slice(0, 10),
          })),
        });
      },
    },
    "/api/security": {
      GET: async (req, res) => {
        sendJson(res, 200, securityGuard.getStatus(req));
      },
      POST: async (req, res) => {
        const body = await readJsonBody(req);
        const result = await securityGuard.handleSecurityAction(req, body);
        sendJson(res, result.status, result.body, result.headers || {});
      },
    },
  };

  return async function handleHttp(req, res) {
    try {
      const rawUrl = String(req.url || "/");
      if (rawUrl.length > MAX_URL_LENGTH) {
        sendJson(res, 414, { ok: false, error: "İstek URL uzunluğu sınırı aşıldı." });
        return;
      }
      if (/[\x00-\x1F\x7F]|%00|%0[ad]/i.test(rawUrl)) {
        sendJson(res, 400, { ok: false, error: "Geçersiz URL karakteri." });
        return;
      }
      const rawPathname = rawUrl.split("?", 1)[0];
      if (securityGuard && !securityGuard.isAllowedHost(req)) {
        const hostAuth = securityGuard.authorizeRequest(req, rawPathname);
        sendJson(res, hostAuth.status || 403, {
          ok: false,
          error: hostAuth.error || "Geçersiz Host başlığı engellendi (DNS rebinding koruması).",
        });
        return;
      }
      if (!securityGuard && !isAllowedHost(req)) {
        sendJson(res, 403, { ok: false, error: "Geçersiz Host başlığı engellendi (DNS rebinding koruması)." });
        return;
      }

      const reqUrl = new URL(rawUrl, `http://${req.headers.host || "localhost"}`);
      const pathname = reqUrl.pathname;
      let pathEntry = routes[pathname];

      if (!pathEntry && appMode !== "osint") {
        pathEntry = aiddRouter.matchDynamicRoute(rawPathname);
      }

      if (!pathEntry) {
        sendJson(res, 404, { ok: false, error: "Not Found" });
        return;
      }

      const allowed = Object.keys(pathEntry);
      if (req.method === "OPTIONS") {
        if (!isAllowedOrigin(req)) {
          sendJson(res, 403, { ok: false, error: "Yetkisiz Origin engellendi." });
          return;
        }
        res.writeHead(204, {
          ...BASELINE_SECURITY_HEADERS,
          Allow: allowed.join(", "),
          "Cache-Control": "no-store",
        });
        res.end();
        return;
      }

      const handler = pathEntry[req.method];
      if (!handler) {
        sendJson(
          res,
          405,
          { ok: false, error: "Method Not Allowed", allowed },
          { Allow: allowed.join(", ") }
        );
        return;
      }

      if (isDemoMode() && !isDemoAllowed(req.method, pathname)) {
        sendJson(res, 403, { ok: false, demo: true, error: "Demo modu: salt okunur, bu işlem kapalı." });
        return;
      }

      if (securityGuard) {
        const auth = securityGuard.authorizeRequest(req, pathname);
        if (!auth.ok) {
          sendJson(
            res,
            auth.status || 401,
            {
              ok: false,
              error: auth.error || "Yetkisiz istek.",
              ...(auth.requiresPin ? { requiresPin: true } : {}),
              ...(auth.retryAfterSec ? { retryAfterSec: auth.retryAfterSec } : {}),
            },
            auth.headers || {}
          );
          return;
        }
      }

      await handler(req, res, reqUrl);
    } catch (err) {
      if (res.headersSent || res.writableEnded || res.destroyed) {
        try {
          if (!res.destroyed) res.destroy();
        } catch {
          // ignore
        }
        return;
      }

      if (err instanceof HttpError) {
        const closeConn = Boolean(err.extra && err.extra.connectionClose);
        const payload = {
          ok: false,
          error: err.message,
          ...(err.extra && err.extra.message ? { message: err.extra.message } : {}),
        };
        sendJson(res, err.statusCode, payload, closeConn ? { Connection: "close" } : {});
        if (closeConn) {
          res.once?.("finish", () => {
            try {
              req.destroy?.();
            } catch {
              // ignore
            }
          });
        }
        return;
      }

      console.error("[TEPEGÖZ Router Error]", err && err.stack ? err.stack : err);
      sendJson(res, 500, {
        ok: false,
        error: "Sunucu içi hata oluştu.",
      });
    }
  };
}

module.exports = {
  createRouter,
  buildHtmlCsp,
  buildSandboxCsp,
  loadSandboxAsset,
  DEMO_ALLOWED,
  isDemoMode,
  isDemoAllowed,
  BASELINE_SECURITY_HEADERS,
  HttpError,
  readJsonBody,
  sendJson,
  sendHtml,
  MAX_JSON_BODY_BYTES,
  MAX_URL_LENGTH,
  MAX_JSON_DEPTH,
  exceedsJsonDepth,
  detectPromptInjection,
};
