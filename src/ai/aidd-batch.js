/**
 * TEPEGÖZ AIDD (M21) — Enterprise Batch Portfolio Screening (CSV/JSON)
 * & Cross-Case Link Intelligence / Network Graph Engine.
 *
 * Zero external dependencies (Node >=22 built-ins only).
 * - RFC-4180 CSV parser + Excel/Calc formula-injection neutralization
 * - Bounded-concurrency sanctions/PEP/Watchman crypto/jurisdiction batch screening
 * - Sayari/Maltego-style cross-case pivot resolution, cluster detection & CSP-safe SVG graph
 */

const crypto = require("crypto");
const aiddSanctions = require("./aidd-sanctions");
const aiddEngine = require("./aidd-engine");
const { escapeHtml } = require("./aidd-export");

const MAX_BATCH_ROWS = 200;
const MAX_BATCH_BYTES = 1024 * 1024; // 1 MB
const FORMULA_TRIGGER_RE = /^[=+\-@\t\r]/;
const CRYPTO_WALLET_RE = /^(?:0x[a-fA-F0-9]{40}|bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|T[A-Za-z1-9]{33}|4[0-9AB][1-9A-HJ-NP-Za-km-z]{93})$/;

// Generic shared SaaS/cloud mail hosts that should NOT link unrelated companies as private infra
const GENERIC_MX_SUFFIXES = [
  "google.com",
  "googlemail.com",
  "outlook.com",
  "protection.outlook.com",
  "pphosted.com",
  "mimecast.com",
  "zoho.com",
  "zoho.eu",
  "yandex.net",
  "yandex.ru",
  "amazonses.com",
  "mailgun.org",
  "sendgrid.net",
  "cloudflare.net",
  "messagelabs.com",
  "yahoodns.net",
  "icloud.com",
  "protonmail.ch",
  "secureserver.net",
];

const HEADER_ALIAS_MAP = {
  name: "name",
  company: "name",
  companyname: "name",
  entity: "name",
  entityname: "name",
  target: "name",
  fullname: "name",
  ad: "name",
  adi: "name",
  adsoyad: "name",
  unvan: "name",
  sirket: "name",
  kurum: "name",
  kisi: "name",

  type: "entityType",
  entitytype: "entityType",
  kind: "entityType",
  tur: "entityType",
  tip: "entityType",

  jurisdiction: "jurisdiction",
  country: "jurisdiction",
  countrycode: "jurisdiction",
  ulke: "jurisdiction",
  cc: "jurisdiction",

  domain: "domain",
  website: "domain",
  web: "domain",
  site: "domain",
  url: "domain",
  alanadi: "domain",

  dob: "dob",
  birthyear: "dob",
  birthdate: "dob",
  dogum: "dob",
  dogumtarihi: "dob",
  yob: "dob",

  lei: "lei",
  leicode: "lei",

  wallet: "wallet",
  crypto: "wallet",
  cryptoaddress: "wallet",
  cryptowallet: "wallet",
  address: "wallet",
  cuzdan: "wallet",

  notes: "notes",
  note: "notes",
  ref: "notes",
  reference: "notes",
  id: "notes",
  externalid: "notes",
  not: "notes",
  aciklama: "notes",
};

const PIVOT_SEVERITY_RANK = {
  sanction: 6,
  ubo: 5,
  infra_ip: 4,
  email: 3,
  lei: 2,
  infra_domain: 1,
};

let _batchScreenFnOverride = null;

function _makeBatchError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function _setBatchScreenFnForTests(fn) {
  _batchScreenFnOverride = typeof fn === "function" ? fn : null;
}

function _normalizeHeaderKey(raw) {
  return String(raw || "")
    .replace(/^\uFEFF/, "")
    .trim()
    .toLowerCase()
    .replace(/ğ/g, "g")
    .replace(/ü/g, "u")
    .replace(/ş/g, "s")
    .replace(/ı/g, "i")
    .replace(/İ/g, "i")
    .replace(/ö/g, "o")
    .replace(/ç/g, "c")
    .replace(/[^a-z0-9]/g, "");
}

function _normalizeEntityType(raw) {
  const s = _normalizeHeaderKey(raw);
  if (["person", "individual", "ind", "gercek", "gercekkisi", "kisi", "sahis", "naturalperson"].includes(s)) {
    return "individual";
  }
  return "entity";
}

function _normalizeDomainToken(raw) {
  let s = String(raw || "").trim().toLowerCase();
  if (!s) return "";
  s = s.replace(/^https?:\/\//, "").split(/[/?#]/)[0].split(":")[0].replace(/\.$/, "");
  if (s.startsWith("www.") && s.split(".").length >= 3) s = s.slice(4);
  if (!/^[a-z0-9.-]+\.[a-z]{2,24}$/.test(s)) return "";
  return s;
}

function _parseRfc4180Matrix(text) {
  const input = String(text || "").replace(/^\uFEFF/, "");
  const rows = [];
  let row = [];
  let cell = "";
  let inQuotes = false;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (inQuotes) {
      if (ch === '"') {
        if (input[i + 1] === '"') {
          cell += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        cell += ch;
      }
    } else if (ch === '"') {
      if (cell.length === 0) {
        inQuotes = true;
      } else {
        cell += ch;
      }
    } else if (ch === ",") {
      row.push(cell);
      cell = "";
    } else if (ch === "\r") {
      if (input[i + 1] === "\n") i += 1;
      row.push(cell);
      rows.push(row);
      row = [];
      cell = "";
    } else if (ch === "\n") {
      row.push(cell);
      rows.push(row);
      row = [];
      cell = "";
    } else {
      cell += ch;
    }
  }

  if (inQuotes) {
    throw _makeBatchError("BATCH_INVALID_INPUT", "Geçersiz CSV: kapanmamış tırnak işareti.");
  }
  if (cell.length > 0 || row.length > 0) {
    row.push(cell);
    rows.push(row);
  }

  // Filter completely blank rows
  return rows.filter((r) => r.some((c) => String(c || "").trim().length > 0));
}

function _normalizeRowObject(raw, rowIndex) {
  if (typeof raw === "string") {
    const nm = raw.trim();
    if (!nm) return null;
    return {
      rowIndex,
      name: nm.slice(0, 240),
      entityType: "entity",
      jurisdiction: "",
      domain: "",
      dob: "",
      lei: "",
      wallet: CRYPTO_WALLET_RE.test(nm) ? nm : "",
      notes: "",
    };
  }
  if (!raw || typeof raw !== "object") return null;

  // Map keys via aliases
  const mapped = {};
  for (const [k, v] of Object.entries(raw)) {
    const canonical = HEADER_ALIAS_MAP[_normalizeHeaderKey(k)];
    if (canonical && mapped[canonical] === undefined && v !== undefined && v !== null) {
      mapped[canonical] = String(v).trim();
    }
  }

  const name = String(mapped.name || raw.name || raw.companyName || raw.company || raw.entity || "").trim();
  const wallet = String(mapped.wallet || raw.wallet || raw.crypto || "").trim();
  const lei = String(mapped.lei || raw.lei || "").trim().toUpperCase();

  if (!name && !wallet && !lei) return null;

  return {
    rowIndex,
    name: (name || wallet || lei).slice(0, 240),
    entityType: _normalizeEntityType(mapped.entityType || raw.entityType || raw.type || "entity"),
    jurisdiction: aiddSanctions.normalizeCountryCode(mapped.jurisdiction || raw.jurisdiction || raw.country || ""),
    domain: _normalizeDomainToken(mapped.domain || raw.domain || raw.website || ""),
    dob: String(mapped.dob || raw.dob || "").trim().slice(0, 32),
    lei: lei.slice(0, 32),
    wallet: (wallet || (CRYPTO_WALLET_RE.test(name) ? name : "")).slice(0, 128),
    notes: String(mapped.notes || raw.notes || raw.ref || "").trim().slice(0, 300),
  };
}

function parseBatchCsv(csvText, opts = {}) {
  if (typeof csvText !== "string" || !csvText.trim()) {
    throw _makeBatchError("BATCH_INVALID_INPUT", "CSV içeriği boş veya geçersiz.");
  }
  const maxBytes = Math.max(1024, Number(opts.maxBytes) || MAX_BATCH_BYTES);
  const maxRows = Math.max(1, Math.min(1000, Number(opts.maxRows) || MAX_BATCH_ROWS));

  const byteLen = Buffer.byteLength(csvText, "utf8");
  if (byteLen > maxBytes) {
    throw _makeBatchError(
      "BATCH_LIMIT_EXCEEDED",
      `CSV boyutu izin verilen sınırı aşıyor (${byteLen} > ${maxBytes} bayt).`
    );
  }

  const matrix = _parseRfc4180Matrix(csvText);
  if (matrix.length === 0) {
    throw _makeBatchError("BATCH_INVALID_INPUT", "CSV içinde işlenecek satır bulunamadı.");
  }

  const firstRowMapped = matrix[0].map((col) => HEADER_ALIAS_MAP[_normalizeHeaderKey(col)] || null);
  const hasRecognizedHeader = firstRowMapped.some(Boolean);
  const dataRows = hasRecognizedHeader ? matrix.slice(1) : matrix;

  if (dataRows.length === 0) {
    throw _makeBatchError("BATCH_INVALID_INPUT", "CSV başlık satırından sonra veri satırı yok.");
  }
  if (dataRows.length > maxRows) {
    throw _makeBatchError(
      "BATCH_LIMIT_EXCEEDED",
      `Satır sayısı izin verilen sınırı aşıyor (${dataRows.length} > ${maxRows} satır).`
    );
  }

  const out = [];
  dataRows.forEach((cols, idx) => {
    let rawObj;
    if (hasRecognizedHeader) {
      rawObj = {};
      firstRowMapped.forEach((field, ci) => {
        if (field && cols[ci] !== undefined && rawObj[field] === undefined) {
          rawObj[field] = cols[ci];
        }
      });
      if (!rawObj.name && !rawObj.wallet && !rawObj.lei && cols[0]) {
        rawObj.name = cols[0];
      }
    } else {
      rawObj = {
        name: cols[0] || "",
        entityType: cols[1] || "entity",
        jurisdiction: cols[2] || "",
        domain: cols[3] || "",
        dob: cols[4] || "",
        lei: cols[5] || "",
        wallet: cols[6] || "",
        notes: cols[7] || "",
      };
    }
    const normalized = _normalizeRowObject(rawObj, idx + 1);
    if (normalized) out.push(normalized);
  });

  if (out.length === 0) {
    throw _makeBatchError("BATCH_INVALID_INPUT", "CSV içinde geçerli kurum/kişi satırı bulunamadı.");
  }
  return out;
}

function sanitizeCsvCell(val) {
  let s;
  if (val === null || val === undefined) {
    s = "";
  } else if (Array.isArray(val)) {
    s = val.map((x) => String(x ?? "")).join("; ");
  } else {
    s = String(val);
  }

  // Neutralize Excel/Calc/Sheets CSV formula injection on raw OR leading-whitespace-trimmed content
  if (s.length > 0 && (FORMULA_TRIGGER_RE.test(s) || FORMULA_TRIGGER_RE.test(s.trimStart()))) {
    s = `'${s}`;
  }

  if (/[",\r\n]/.test(s) || /^\s|\s$/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function exportBatchResultsCsv(batchResult) {
  const headers = [
    "rowIndex",
    "inputName",
    "entityType",
    "jurisdiction",
    "riskTier",
    "riskScore",
    "topMatchName",
    "topMatchSource",
    "matchScore",
    "disposition",
    "cryptoHit",
    "flags",
    "screenedAt",
  ];
  const results = Array.isArray(batchResult?.results) ? batchResult.results : [];
  const lines = [headers.join(",")];

  for (const r of results) {
    if (!r || typeof r !== "object") continue;
    const rowValues = [
      r.rowIndex ?? "",
      r.inputName ?? r.name ?? "",
      r.entityType ?? "",
      r.jurisdiction ?? "",
      r.riskTier ?? "LOW",
      r.riskScore ?? 0,
      r.topMatchName ?? "",
      r.topMatchSource ?? "",
      r.matchScore ?? 0,
      r.disposition ?? "CLEAR",
      r.cryptoHit ? "true" : "false",
      Array.isArray(r.flags) ? r.flags.join(" | ") : String(r.flags || ""),
      r.screenedAt ?? batchResult?.screenedAt ?? "",
    ];
    lines.push(rowValues.map(sanitizeCsvCell).join(","));
  }

  return lines.join("\r\n");
}

function _extractNormalizedRows(input, opts = {}) {
  const maxRows = Math.max(1, Math.min(1000, Number(opts.maxRows) || MAX_BATCH_ROWS));
  const maxBytes = Math.max(1024, Number(opts.maxBytes) || MAX_BATCH_BYTES);

  if (Array.isArray(input)) {
    if (input.length === 0) throw _makeBatchError("BATCH_INVALID_INPUT", "Taranacak liste boş.");
    if (input.length > maxRows) {
      throw _makeBatchError("BATCH_LIMIT_EXCEEDED", `Satır sayısı sınırı aşıyor (${input.length} > ${maxRows}).`);
    }
    const rows = input.map((r, idx) => _normalizeRowObject(r, idx + 1)).filter(Boolean);
    if (!rows.length) throw _makeBatchError("BATCH_INVALID_INPUT", "Listede geçerli kayıt bulunamadı.");
    return rows;
  }

  if (!input || typeof input !== "object") {
    throw _makeBatchError("BATCH_INVALID_INPUT", "Geçersiz toplu tarama girdisi.");
  }

  const fmt = String(input.format || "").trim().toLowerCase();

  if (Array.isArray(input.rows)) {
    return _extractNormalizedRows(input.rows, opts);
  }

  if (fmt === "csv" || (typeof input.data === "string" && fmt !== "json")) {
    return parseBatchCsv(String(input.data || ""), { maxRows, maxBytes });
  }

  if (fmt === "json" || Array.isArray(input.data)) {
    let arr = input.data;
    if (typeof arr === "string") {
      if (Buffer.byteLength(arr, "utf8") > maxBytes) {
        throw _makeBatchError("BATCH_LIMIT_EXCEEDED", "JSON girdi boyutu 1 MB sınırını aşıyor.");
      }
      try {
        arr = JSON.parse(arr);
      } catch {
        throw _makeBatchError("BATCH_INVALID_INPUT", "Geçersiz JSON dizisi.");
      }
    }
    if (!Array.isArray(arr)) {
      throw _makeBatchError("BATCH_INVALID_INPUT", "JSON formatı bir dizi (array) olmalıdır.");
    }
    return _extractNormalizedRows(arr, opts);
  }

  throw _makeBatchError("BATCH_INVALID_INPUT", "Desteklenen girdi: { rows }, { format: 'csv', data }, veya { format: 'json', data }.");
}

async function runBatchScreening(input, opts = {}) {
  const t0 = Date.now();
  const rows = _extractNormalizedRows(input, opts);
  const concurrency = Math.max(1, Math.min(16, Number(opts.concurrency) || 6));
  const screenedAt = new Date().toISOString();
  const batchId = `BATCH-${screenedAt.slice(0, 10).replace(/-/g, "")}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;

  const screenFn =
    typeof opts.screenFn === "function"
      ? opts.screenFn
      : (_batchScreenFnOverride || aiddSanctions.screenEntity);

  const screenOpts = {
    dataDir: opts.dataDir,
    records: opts.records,
    dispositions: opts.dispositions,
    threshold: Number.isFinite(Number(opts.threshold)) ? Number(opts.threshold) : 72,
    limit: 10,
  };

  const results = new Array(rows.length);
  let cursor = 0;

  async function screenOne(row) {
    const identifiers = [];
    if (row.lei) identifiers.push(row.lei);
    if (row.wallet) identifiers.push(row.wallet);
    if (!row.wallet && CRYPTO_WALLET_RE.test(row.name)) identifiers.push(row.name);

    let sRes;
    try {
      sRes = await screenFn(
        {
          name: row.name,
          entityType: row.entityType,
          country: row.jurisdiction,
          dob: row.dob,
          identifiers,
        },
        screenOpts
      );
    } catch (err) {
      sRes = {
        ok: false,
        error: err.message,
        hitCount: 0,
        suppressedCount: 0,
        highestScore: 0,
        riskLevel: "CLEAR",
        matches: [],
        suppressedMatches: [],
      };
    }

    const matches = Array.isArray(sRes?.matches) ? sRes.matches : [];
    const suppressedMatches = Array.isArray(sRes?.suppressedMatches) ? sRes.suppressedMatches : [];
    const suppressedCount = Number.isFinite(Number(sRes?.suppressedCount))
      ? Number(sRes.suppressedCount)
      : suppressedMatches.length;
    const topMatch = matches[0] || null;
    const highestScore = Number(sRes?.highestScore || topMatch?.score || 0);

    // Watchman crypto wallet match detection
    const walletLower = (row.wallet || (CRYPTO_WALLET_RE.test(row.name) ? row.name : "")).toLowerCase();
    const cryptoHit = Boolean(
      sRes?.cryptoHit ||
      matches.some((m) => {
        if (!m) return false;
        const reason = String(m.matchReason || "").toUpperCase();
        const addrs = Array.isArray(m.cryptoAddresses) ? m.cryptoAddresses.map((a) => String(a).toLowerCase()) : [];
        if (walletLower && addrs.includes(walletLower)) return true;
        if (walletLower && (reason.includes("CRYPTO") || reason.includes("EXACT_ID")) && m.score >= 85) return true;
        if (reason.includes("CRYPTO_ADDRESS") || reason.includes("WATCHMAN_CRYPTO")) return true;
        return false;
      })
    );

    const hasCat = (cat, minScore = 85) =>
      matches.some((m) => Number(m?.score || 0) >= minScore && (Array.isArray(m.categories) ? m.categories : ["SANCTIONS"]).includes(cat));

    const directSanctionsHit = hasCat("SANCTIONS", 85) || hasCat("TER", 85);
    const pepHit = hasCat("PEP", 85);
    const debarmentHit = hasCat("DEBARMENT", 85);
    const possibleHit = !directSanctionsHit && (sRes?.riskLevel === "POSSIBLE" || (matches.length > 0 && highestScore >= 72));

    const jInfo = aiddEngine.classifyJurisdiction(row.jurisdiction);
    const highRiskJurisdiction =
      jInfo.flags.includes("FATF_BLACK_LIST") ||
      jInfo.flags.includes("HIGH_SANCTIONS_JURISDICTION") ||
      jInfo.flags.includes("FATF_GREY_LIST");

    const flags = [];
    if (directSanctionsHit) flags.push("SANCTIONS_HIT");
    if (cryptoHit) flags.push("CRYPTO_WATCHMAN_HIT");
    if (pepHit) flags.push("PEP_HIT");
    if (debarmentHit) flags.push("DEBARMENT_HIT");
    if (possibleHit) flags.push("POSSIBLE_WATCHLIST_MATCH");
    if (suppressedCount > 0) flags.push(`GOOD_GUY_SUPPRESSED:${suppressedCount}`);
    for (const jf of jInfo.flags) flags.push(jf);
    if (topMatch?.deltaReopened) flags.push("DELTA_REOPENED");

    let riskScore = Math.min(100, Math.round(jInfo.score * 0.45));
    if (directSanctionsHit || cryptoHit) {
      riskScore = Math.max(95, highestScore);
    } else if (jInfo.flags.includes("FATF_BLACK_LIST")) {
      riskScore = Math.max(riskScore, 84);
    } else if (pepHit || debarmentHit) {
      riskScore = Math.max(riskScore, Math.min(82, Math.max(68, highestScore - 12)));
    } else if (possibleHit) {
      riskScore = Math.max(riskScore, Math.min(79, Math.max(55, highestScore - 10)));
    } else if (jInfo.flags.includes("HIGH_SANCTIONS_JURISDICTION")) {
      riskScore = Math.max(riskScore, 65);
    } else if (jInfo.flags.includes("FATF_GREY_LIST")) {
      riskScore = Math.max(riskScore, 52);
    } else if (jInfo.flags.includes("OFFSHORE_SECRECY_HUB")) {
      riskScore = Math.max(riskScore, 42);
    }
    riskScore = Math.max(0, Math.min(100, riskScore));

    let riskTier = "LOW";
    if (directSanctionsHit || cryptoHit || riskScore >= 85) {
      riskTier = "CRITICAL";
    } else if (riskScore >= 60 || pepHit || debarmentHit || possibleHit || jInfo.flags.includes("FATF_BLACK_LIST")) {
      riskTier = "HIGH";
    } else if (riskScore >= 35) {
      riskTier = "MEDIUM";
    }

    let disposition = "CLEAR";
    if (topMatch) {
      disposition = topMatch.deltaReopened ? "DELTA_REOPENED" : String(topMatch.disposition || "OPEN");
    } else if (suppressedCount > 0) {
      disposition = "FALSE_POSITIVE_SUPPRESSED";
    }

    return {
      rowIndex: row.rowIndex,
      inputName: row.name,
      entityType: row.entityType,
      jurisdiction: row.jurisdiction,
      domain: row.domain,
      lei: row.lei,
      wallet: row.wallet,
      notes: row.notes,
      riskTier,
      riskScore,
      topMatchName: topMatch ? String(topMatch.displayName || topMatch.name || "") : "",
      topMatchSource: topMatch ? String(topMatch.list || "") : "",
      matchScore: topMatch ? Number(topMatch.score || 0) : 0,
      disposition,
      cryptoHit,
      suppressedCount,
      highRiskJurisdiction,
      flags,
      matches: matches.slice(0, 5).map((m) => ({
        id: m.id,
        list: m.list,
        name: m.displayName || m.name,
        score: m.score,
        rawScore: m.rawScore,
        categories: m.categories || ["SANCTIONS"],
        discountReasons: m.discountReasons || [],
        disposition: m.disposition || "OPEN",
      })),
      screenedAt,
    };
  }

  async function worker() {
    while (true) {
      const idx = cursor;
      cursor += 1;
      if (idx >= rows.length) break;
      results[idx] = await screenOne(rows[idx]);
    }
  }

  const workers = Array.from({ length: Math.min(concurrency, rows.length) }, () => worker());
  await Promise.all(workers);

  const summary = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    sanctionedCount: 0,
    cryptoHitCount: 0,
    suppressedFalsePositives: 0,
    highRiskJurisdictionCount: 0,
  };

  for (const r of results) {
    if (summary[r.riskTier] !== undefined) summary[r.riskTier] += 1;
    if (r.flags.includes("SANCTIONS_HIT")) summary.sanctionedCount += 1;
    if (r.cryptoHit) summary.cryptoHitCount += 1;
    summary.suppressedFalsePositives += Number(r.suppressedCount || 0);
    if (r.highRiskJurisdiction) summary.highRiskJurisdictionCount += 1;
  }

  const topAlerts = results
    .filter((r) => r.riskTier === "CRITICAL" || r.riskTier === "HIGH")
    .sort((a, b) => b.riskScore - a.riskScore || a.rowIndex - b.rowIndex)
    .slice(0, 25);

  return {
    ok: true,
    batchId,
    screenedAt,
    durationMs: Date.now() - t0,
    totalRows: results.length,
    summary,
    results,
    topAlerts,
  };
}

function _isGenericMxHost(host) {
  const h = String(host || "").toLowerCase().replace(/\.$/, "");
  if (!h || !h.includes(".")) return true;
  return GENERIC_MX_SUFFIXES.some((sfx) => h === sfx || h.endsWith(`.${sfx}`));
}

function _extractMxHost(mxLine) {
  const parts = String(mxLine || "").trim().split(/\s+/);
  const host = (parts.length >= 2 ? parts[parts.length - 1] : parts[0] || "").toLowerCase().replace(/\.$/, "");
  if (!host || host === "." || !/^[a-z0-9.-]+\.[a-z]{2,24}$/.test(host)) return "";
  return host;
}

function _dossierId(d, fallbackIdx) {
  return String(d?.dossierId || d?.id || `DOSSIER-${fallbackIdx + 1}`).trim();
}

function _dossierName(d, fallbackIdx) {
  if (typeof d?.companyName === "string" && d.companyName.trim()) return d.companyName.trim();
  if (typeof d?.target === "string" && d.target.trim()) return d.target.trim();
  if (d?.target && typeof d.target === "object") {
    const n = d.target.name || d.target.companyName || d.target.label;
    if (typeof n === "string" && n.trim()) return n.trim();
  }
  return `Kurum #${fallbackIdx + 1}`;
}

function buildCrossCaseNetwork(dossiers, opts = {}) {
  const list = Array.isArray(dossiers) ? dossiers.filter((d) => d && typeof d === "object") : [];
  const generatedAt = String(opts.generatedAt || new Date().toISOString());

  const nodesById = new Map();
  const edges = [];
  const edgeSeen = new Set();

  function upsertNode(id, patch) {
    let n = nodesById.get(id);
    if (!n) {
      n = {
        id,
        label: String(patch.label || id),
        kind: patch.kind || "dossier",
        riskTier: patch.riskTier || "LOW",
        riskScore: Number(patch.riskScore || 0),
        degree: 0,
        linkedDossiers: [],
      };
      nodesById.set(id, n);
    } else {
      if (patch.riskScore !== undefined && Number(patch.riskScore) > n.riskScore) {
        n.riskScore = Number(patch.riskScore);
      }
      const tierRank = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
      if (patch.riskTier && (tierRank[patch.riskTier] || 0) > (tierRank[n.riskTier] || 0)) {
        n.riskTier = patch.riskTier;
      }
    }
    return n;
  }

  function linkPivot(dossierNodeId, pivotId, pivotPatch, relation, weight = 1, label = "") {
    const pivot = upsertNode(pivotId, pivotPatch);
    if (!pivot.linkedDossiers.includes(dossierNodeId)) {
      pivot.linkedDossiers.push(dossierNodeId);
    }
    const ek = `${dossierNodeId}|${pivotId}|${relation}`;
    if (!edgeSeen.has(ek)) {
      edgeSeen.add(ek);
      edges.push({
        from: dossierNodeId,
        to: pivotId,
        relation,
        weight,
        label: label || relation,
      });
      const dn = nodesById.get(dossierNodeId);
      if (dn) dn.degree += 1;
      pivot.degree += 1;
    }
  }

  list.forEach((d, idx) => {
    const did = _dossierId(d, idx);
    const dName = _dossierName(d, idx);
    const dScore = Number(d.overallScore ?? d.riskScore ?? 0);
    const dTier = String(d.riskTier || "LOW").toUpperCase();
    const dossierNodeId = `dossier:${did}`;

    const dNode = upsertNode(dossierNodeId, {
      label: dName,
      kind: "dossier",
      riskTier: dTier,
      riskScore: dScore,
    });
    if (!dNode.linkedDossiers.includes(did)) dNode.linkedDossiers.push(did);

    // 1. UBO / Director / GUO pivots
    const uboCandidates = [];
    if (Array.isArray(d.ubo?.ubos)) uboCandidates.push(...d.ubo.ubos);
    if (Array.isArray(d.ubo?.nodes)) {
      for (const n of d.ubo.nodes) {
        if (!n || n.isTarget || (d.ubo?.target && n.id === d.ubo.target.id)) continue;
        if (n.kind === "person" || /director|ubo|smo|nominee|shareholder/i.test(String(n.role || ""))) {
          uboCandidates.push(n);
        }
      }
    }
    if (Array.isArray(d.ubo?.guoSummary?.guo25)) uboCandidates.push(...d.ubo.guoSummary.guo25);

    for (const u of uboCandidates) {
      const label = String(u?.label || u?.name || "").trim();
      const norm = aiddSanctions.normalizeEntityName(label, { stripSuffixes: true });
      if (!norm || norm.length < 3) continue;
      const uTier = (u.directlySanctioned || u.blockedByOfac50Rule) ? "CRITICAL" : (dTier === "CRITICAL" ? "HIGH" : "MEDIUM");
      const uScore = (u.directlySanctioned || u.blockedByOfac50Rule) ? 95 : Math.max(40, Math.round(dScore * 0.7));
      linkPivot(
        dossierNodeId,
        `ubo:${norm}`,
        { label, kind: "ubo", riskTier: uTier, riskScore: uScore },
        "HAS_UBO",
        3,
        u.effectivePct ? `UBO %${u.effectivePct}` : "UBO / Yönetici"
      );
    }

    // 2. Sanctions / PEP / Watchman Crypto pivots
    const sanctionMatches = [];
    if (Array.isArray(d.sanctions?.entityResults)) {
      for (const er of d.sanctions.entityResults) {
        for (const m of (er?.matches || [])) {
          if (m && !m.suppressedByGoodGuy) sanctionMatches.push(m);
        }
      }
    }
    if (Array.isArray(d.sanctions?.matches)) {
      for (const m of d.sanctions.matches) {
        if (m && !m.suppressedByGoodGuy) sanctionMatches.push(m);
      }
    }
    for (const m of sanctionMatches) {
      const mId = String(m.id || "").trim().toLowerCase();
      const mName = String(m.displayName || m.name || "").trim();
      const normKey = mId || aiddSanctions.normalizeEntityName(mName, { stripSuffixes: true });
      if (normKey) {
        const sc = Number(m.score || 85);
        linkPivot(
          dossierNodeId,
          `sanction:${normKey}`,
          {
            label: `${mName || normKey}${m.list ? ` (${m.list})` : ""}`,
            kind: "sanction",
            riskTier: sc >= 85 ? "CRITICAL" : "HIGH",
            riskScore: sc,
          },
          "SANCTIONS_MATCH",
          5,
          `${m.list || "WATCHLIST"} (${sc})`
        );
      }
      if (Array.isArray(m.cryptoAddresses)) {
        for (const addr of m.cryptoAddresses) {
          const cleanAddr = String(addr || "").trim();
          if (!cleanAddr) continue;
          linkPivot(
            dossierNodeId,
            `sanction:crypto:${cleanAddr.toLowerCase()}`,
            { label: `Wallet ${cleanAddr.slice(0, 18)}…`, kind: "sanction", riskTier: "CRITICAL", riskScore: 98 },
            "CRYPTO_WALLET_HIT",
            5,
            "Watchman Crypto"
          );
        }
      }
    }

    // 3. CorpRecon Infrastructure IPs, Domains/MX, Emails
    const cr = d.corporateFootprint?.corpRecon || d.corpRecon || null;
    if (cr && typeof cr === "object") {
      for (const ip of (cr.ips || [])) {
        const cleanIp = String(ip || "").trim().toLowerCase();
        if (!cleanIp) continue;
        linkPivot(
          dossierNodeId,
          `infra_ip:${cleanIp}`,
          { label: cleanIp, kind: "infra_ip", riskTier: "MEDIUM", riskScore: 55 },
          "RESOLVES_IP",
          2,
          "Shared IP"
        );
      }

      const domSet = new Set();
      const mainDom = _normalizeDomainToken(cr.domain || d.domain);
      if (mainDom) domSet.add(mainDom);
      for (const sub of (cr.subdomains || [])) {
        const sd = _normalizeDomainToken(sub);
        if (sd) domSet.add(sd);
      }
      const dns = cr.dnsIntel || cr.dns_intel || {};
      for (const mxLine of (dns.mx || [])) {
        const mxh = _extractMxHost(mxLine);
        if (mxh && !_isGenericMxHost(mxh)) domSet.add(mxh);
      }
      for (const dom of domSet) {
        linkPivot(
          dossierNodeId,
          `infra_domain:${dom}`,
          { label: dom, kind: "infra_domain", riskTier: "LOW", riskScore: 30 },
          "USES_DOMAIN",
          2,
          "Domain / MX"
        );
      }

      for (const em of (cr.emails || [])) {
        const cleanEm = String(em || "").trim().toLowerCase();
        if (!cleanEm || !cleanEm.includes("@")) continue;
        linkPivot(
          dossierNodeId,
          `email:${cleanEm}`,
          { label: cleanEm, kind: "email", riskTier: "MEDIUM", riskScore: 48 },
          "USES_EMAIL",
          3,
          "Corp Email"
        );
      }
    } else if (d.domain) {
      const mainDom = _normalizeDomainToken(d.domain);
      if (mainDom) {
        linkPivot(
          dossierNodeId,
          `infra_domain:${mainDom}`,
          { label: mainDom, kind: "infra_domain", riskTier: "LOW", riskScore: 25 },
          "USES_DOMAIN",
          1,
          "Domain"
        );
      }
    }

    // 4. GLEIF LEI / Parent LEI pivots
    const leis = new Set();
    if (d.lei) leis.add(String(d.lei).trim().toUpperCase());
    if (d.ubo?.target?.lei) leis.add(String(d.ubo.target.lei).trim().toUpperCase());
    if (d.registry?.gleifPrimary?.lei) leis.add(String(d.registry.gleifPrimary.lei).trim().toUpperCase());
    if (d.registry?.gleifPrimary?.parentLei) leis.add(String(d.registry.gleifPrimary.parentLei).trim().toUpperCase());
    if (Array.isArray(d.ubo?.nodes)) {
      for (const n of d.ubo.nodes) {
        if (n?.lei) leis.add(String(n.lei).trim().toUpperCase());
      }
    }
    for (const leiCode of leis) {
      if (leiCode.length < 10) continue;
      linkPivot(
        dossierNodeId,
        `lei:${leiCode}`,
        { label: `LEI ${leiCode}`, kind: "lei", riskTier: "LOW", riskScore: 25 },
        "HAS_LEI",
        2,
        "GLEIF LEI"
      );
    }
  });

  const nodes = [...nodesById.values()];
  const sharedPivots = nodes
    .filter((n) => n.kind !== "dossier" && n.linkedDossiers.length >= 2)
    .sort((a, b) => {
      const rDiff = (PIVOT_SEVERITY_RANK[b.kind] || 0) - (PIVOT_SEVERITY_RANK[a.kind] || 0);
      if (rDiff !== 0) return rDiff;
      if (b.linkedDossiers.length !== a.linkedDossiers.length) return b.linkedDossiers.length - a.linkedDossiers.length;
      return b.riskScore - a.riskScore || a.label.localeCompare(b.label);
    });

  // Build connected components (clusters) of dossiers linked via >= 1 shared pivot
  const adj = new Map();
  const pivotsBetweenDossier = new Map();
  for (const sp of sharedPivots) {
    for (const dNodeId of sp.linkedDossiers) {
      if (!adj.has(dNodeId)) adj.set(dNodeId, new Set());
      if (!pivotsBetweenDossier.has(dNodeId)) pivotsBetweenDossier.set(dNodeId, new Set());
      pivotsBetweenDossier.get(dNodeId).add(sp.id);
      for (const other of sp.linkedDossiers) {
        if (other !== dNodeId) adj.get(dNodeId).add(other);
      }
    }
  }

  const visited = new Set();
  const clusters = [];
  for (const startId of adj.keys()) {
    if (visited.has(startId)) continue;
    const queue = [startId];
    visited.add(startId);
    const compDossierNodeIds = [];
    const compPivotIds = new Set();

    while (queue.length > 0) {
      const cur = queue.shift();
      compDossierNodeIds.push(cur);
      for (const pid of (pivotsBetweenDossier.get(cur) || [])) compPivotIds.add(pid);
      for (const nxt of (adj.get(cur) || [])) {
        if (!visited.has(nxt)) {
          visited.add(nxt);
          queue.push(nxt);
        }
      }
    }

    if (compDossierNodeIds.length >= 2) {
      const dossierIds = compDossierNodeIds.map((nid) => nid.replace(/^dossier:/, ""));
      const dossierNames = compDossierNodeIds.map((nid) => nodesById.get(nid)?.label || nid);
      const maxRiskScore = Math.max(
        ...compDossierNodeIds.map((nid) => nodesById.get(nid)?.riskScore || 0),
        ...[...compPivotIds].map((pid) => nodesById.get(pid)?.riskScore || 0)
      );
      const hasSanctionPivot = [...compPivotIds].some((pid) => nodesById.get(pid)?.kind === "sanction");
      const hasUboAndInfra =
        [...compPivotIds].some((pid) => nodesById.get(pid)?.kind === "ubo") &&
        [...compPivotIds].some((pid) => ["infra_ip", "infra_domain", "email"].includes(nodesById.get(pid)?.kind));

      let suspicionLevel = "MEDIUM";
      if (hasSanctionPivot || maxRiskScore >= 85) suspicionLevel = "CRITICAL";
      else if (hasUboAndInfra || compPivotIds.size >= 2 || maxRiskScore >= 60) suspicionLevel = "HIGH";

      clusters.push({
        clusterId: `CLUSTER-${clusters.length + 1}`,
        dossierIds,
        dossierNames,
        sharedPivots: [...compPivotIds],
        sharedPivotCount: compPivotIds.size,
        maxRiskScore,
        suspicionLevel,
      });
    }
  }

  clusters.sort((a, b) => b.maxRiskScore - a.maxRiskScore || b.sharedPivotCount - a.sharedPivotCount);

  // Analytical risk highlights
  const riskHighlights = [];
  for (const sp of sharedPivots.slice(0, 12)) {
    const names = sp.linkedDossiers.map((nid) => nodesById.get(nid)?.label || nid).join(", ");
    if (sp.kind === "sanction") {
      riskHighlights.push(`KRİTİK ÇAPRAZ BAĞ: "${sp.label}" yaptırım/kripto kaydı ${sp.linkedDossiers.length} dosyada ortak (${names}).`);
    } else if (sp.kind === "ubo") {
      riskHighlights.push(`ORTAK UBO / NOMINEE KÜMESİ: "${sp.label}" ${sp.linkedDossiers.length} farklı kurumda yönetici/faydalanıcı (${names}).`);
    } else if (sp.kind === "infra_ip") {
      riskHighlights.push(`ORTAK ALTYAPI IP: ${sp.label} adresi ${sp.linkedDossiers.length} kurum tarafından paylaşılıyor (${names}).`);
    } else if (sp.kind === "email") {
      riskHighlights.push(`ORTAK KURUMSAL E-POSTA: ${sp.label} ${sp.linkedDossiers.length} dosyada tespit edildi (${names}).`);
    } else if (sp.kind === "infra_domain") {
      riskHighlights.push(`ORTAK ALAN ADI / MX: ${sp.label} ${sp.linkedDossiers.length} kurum arasında ortak (${names}).`);
    } else if (sp.kind === "lei") {
      riskHighlights.push(`ORTAK GLEIF LEI: ${sp.label} ${sp.linkedDossiers.length} dosyada eşleşti (${names}).`);
    }
  }
  if (riskHighlights.length === 0 && list.length >= 2) {
    riskHighlights.push(`İncelenen ${list.length} dosya arasında ortak UBO, yaptırım veya altyapı pivotu tespit edilmedi.`);
  }

  return {
    ok: true,
    generatedAt,
    dossierCount: list.length,
    nodes,
    edges,
    sharedPivots,
    clusters,
    riskHighlights,
  };
}

function _truncateSvgText(str, maxLen = 24) {
  const s = String(str ?? "").replace(/\s+/g, " ").trim();
  if (s.length <= maxLen) return s;
  return s.slice(0, Math.max(4, maxLen - 1)) + "…";
}

function renderCrossCaseNetworkSvg(network, opts = {}) {
  const net = network && typeof network === "object" ? network : {};
  const allNodes = Array.isArray(net.nodes) ? net.nodes : [];
  const allEdges = Array.isArray(net.edges) ? net.edges : [];
  const sharedPivots = Array.isArray(net.sharedPivots) ? net.sharedPivots : [];
  const dossierNodes = allNodes.filter((n) => n && n.kind === "dossier").slice(0, 16);

  if (dossierNodes.length === 0) {
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 190" width="720" height="190" role="img" aria-label="Çapraz-Vaka İstihbarat Ağı">
  <rect x="0" y="0" width="720" height="190" rx="8" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1"/>
  <text x="360" y="42" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="14" font-weight="700" fill="#0f172a">TEPEGÖZ Çapraz-Vaka İstihbarat Ağı (Link Intelligence)</text>
  <rect x="140" y="68" width="440" height="72" rx="8" fill="#ffffff" stroke="#94a3b8" stroke-dasharray="6,4" stroke-width="1.2"/>
  <text x="360" y="100" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="12" font-weight="600" fill="#475569">Karşılaştırılacak Kayıtlı AIDD Dosyası Bulunamadı</text>
  <text x="360" y="120" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="10.5" fill="#64748b">En az iki AIDD dosyası kaydedildiğinde ortak UBO, IP, e-posta ve yaptırım bağları burada görünür.</text>
</svg>`;
  }

  // Pick visible pivot nodes: prioritize sharedPivots (up to 14), else top unique pivots (up to 10)
  const visiblePivots = sharedPivots.length > 0
    ? sharedPivots.slice(0, 14)
    : allNodes.filter((n) => n && n.kind !== "dossier").slice(0, 10);

  const sharedSet = new Set(sharedPivots.map((p) => p.id));
  const visibleIds = new Set([...dossierNodes.map((d) => d.id), ...visiblePivots.map((p) => p.id)]);
  const visibleEdges = allEdges.filter((e) => visibleIds.has(e.from) && visibleIds.has(e.to));

  const nodeW = 192;
  const nodeH = 66;
  const gapX = 26;
  const gapY = 108;
  const padX = 28;
  const headerH = 48;
  const legendH = 46;
  const padBottom = 16;

  const maxCols = Math.max(dossierNodes.length, visiblePivots.length, 1);
  const width = Math.max(760, padX * 2 + maxCols * nodeW + Math.max(0, maxCols - 1) * gapX);
  const hasPivotRow = visiblePivots.length > 0;
  const height = headerH + nodeH + (hasPivotRow ? gapY + nodeH : 20) + legendH + padBottom;

  const coords = new Map();
  const placeRow = (arr, y) => {
    const rowW = arr.length * nodeW + Math.max(0, arr.length - 1) * gapX;
    const startX = Math.round((width - rowW) / 2);
    arr.forEach((n, idx) => {
      const x = startX + idx * (nodeW + gapX);
      coords.set(n.id, { x, y, cx: x + nodeW / 2, cy: y + nodeH / 2 });
    });
  };
  placeRow(dossierNodes, headerH);
  if (hasPivotRow) {
    placeRow(visiblePivots, headerH + nodeH + gapY);
  }

  const tierStyle = (tier) => {
    const t = String(tier || "LOW").toUpperCase();
    if (t === "CRITICAL") return { fill: "#fef2f2", stroke: "#dc2626", bg: "#fee2e2", fg: "#991b1b" };
    if (t === "HIGH") return { fill: "#fff7ed", stroke: "#d97706", bg: "#ffedd5", fg: "#9a3412" };
    if (t === "MEDIUM") return { fill: "#fefce8", stroke: "#ca8a04", bg: "#fef08a", fg: "#854d0e" };
    return { fill: "#f0fdfa", stroke: "#0d9488", bg: "#ccfbf1", fg: "#115e59" };
  };

  const pivotStyle = (p) => {
    const isShared = sharedSet.has(p.id);
    if (p.kind === "sanction") return { fill: "#fef2f2", stroke: "#dc2626", sw: isShared ? "2.6" : "1.8", bg: "#fee2e2", fg: "#991b1b", tag: "SANCTION" };
    if (p.kind === "ubo") return { fill: "#fffbeb", stroke: "#d97706", sw: isShared ? "2.6" : "1.6", bg: "#fef3c7", fg: "#92400e", tag: "UBO" };
    if (p.kind === "infra_ip") return { fill: "#f5f3ff", stroke: "#7c3aed", sw: isShared ? "2.4" : "1.6", bg: "#ede9fe", fg: "#5b21b6", tag: "IP" };
    if (p.kind === "email") return { fill: "#eff6ff", stroke: "#2563eb", sw: isShared ? "2.4" : "1.6", bg: "#dbeafe", fg: "#1e40af", tag: "EMAIL" };
    if (p.kind === "lei") return { fill: "#f0fdf4", stroke: "#16a34a", sw: isShared ? "2.2" : "1.6", bg: "#dcfce7", fg: "#166534", tag: "LEI" };
    return { fill: "#f8fafc", stroke: "#475569", sw: isShared ? "2.2" : "1.5", bg: "#e2e8f0", fg: "#334155", tag: "DOMAIN" };
  };

  const edgeParts = visibleEdges.map((e) => {
    const p1 = coords.get(e.from);
    const p2 = coords.get(e.to);
    if (!p1 || !p2) return "";
    const isShared = sharedSet.has(e.to);
    const x1 = p1.cx;
    const y1 = p1.y + nodeH;
    const x2 = p2.cx;
    const y2 = p2.y;
    const dy = Math.max(30, (y2 - y1) * 0.5);
    const stroke = isShared ? "#d97706" : "#94a3b8";
    const sw = isShared ? "2.1" : "1.3";
    return `  <path d="M ${x1} ${y1} C ${x1} ${y1 + dy}, ${x2} ${y2 - dy}, ${x2} ${y2}" fill="none" stroke="${stroke}" stroke-width="${sw}" opacity="${isShared ? "0.92" : "0.65"}"/>`;
  }).filter(Boolean);

  const dossierParts = dossierNodes.map((dn) => {
    const pos = coords.get(dn.id);
    if (!pos) return "";
    const st = tierStyle(dn.riskTier);
    const badge = `${dn.riskTier} · ${dn.riskScore}`;
    const bw = Math.max(58, badge.length * 6.1 + 12);
    return `  <g class="net-dossier">
    <rect x="${pos.x}" y="${pos.y}" width="${nodeW}" height="${nodeH}" rx="8" fill="${st.fill}" stroke="${st.stroke}" stroke-width="2"/>
    <rect x="${pos.x + 10}" y="${pos.y + 8}" width="${Math.round(bw)}" height="16" rx="4" fill="${st.bg}"/>
    <text x="${pos.x + 10 + Math.round(bw / 2)}" y="${pos.y + 19.5}" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="9" font-weight="700" fill="${st.fg}">${escapeHtml(badge)}</text>
    <text x="${pos.x + 10}" y="${pos.y + 42}" font-family="Segoe UI, Arial, sans-serif" font-size="11.5" font-weight="700" fill="#0f172a">${escapeHtml(_truncateSvgText(dn.label, 23))}</text>
    <text x="${pos.x + 10}" y="${pos.y + 57}" font-family="Segoe UI, Arial, sans-serif" font-size="9.5" fill="#475569">${escapeHtml(_truncateSvgText(dn.id.replace(/^dossier:/, ""), 28))}</text>
  </g>`;
  });

  const pivotParts = visiblePivots.map((pv) => {
    const pos = coords.get(pv.id);
    if (!pos) return "";
    const st = pivotStyle(pv);
    const isShared = sharedSet.has(pv.id);
    const tagText = isShared ? `${st.tag} · ORTAK (${pv.linkedDossiers.length}x)` : st.tag;
    const tw = Math.min(nodeW - 20, Math.max(56, tagText.length * 5.9 + 12));
    return `  <g class="net-pivot">
    <rect x="${pos.x}" y="${pos.y}" width="${nodeW}" height="${nodeH}" rx="12" fill="${st.fill}" stroke="${st.stroke}" stroke-width="${st.sw}"/>
    <rect x="${pos.x + 10}" y="${pos.y + 8}" width="${Math.round(tw)}" height="16" rx="4" fill="${st.bg}"/>
    <text x="${pos.x + 10 + Math.round(tw / 2)}" y="${pos.y + 19.5}" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="8.8" font-weight="700" fill="${st.fg}">${escapeHtml(tagText)}</text>
    <text x="${pos.x + 10}" y="${pos.y + 42}" font-family="Segoe UI, Arial, sans-serif" font-size="11" font-weight="700" fill="#0f172a">${escapeHtml(_truncateSvgText(pv.label, 24))}</text>
    <text x="${pos.x + 10}" y="${pos.y + 57}" font-family="Segoe UI, Arial, sans-serif" font-size="9.5" fill="#475569">${escapeHtml(`${pv.linkedDossiers.length} vaka bağlantısı`)}</text>
  </g>`;
  });

  const title = escapeHtml(
    opts.title ||
      `Çapraz-Vaka İstihbarat Ağı — ${net.dossierCount || dossierNodes.length} Vaka, ${sharedPivots.length} Ortak Pivot, ${(net.clusters || []).length} Küme`
  );
  const legendY = height - legendH + 14;

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="${title}">
  <rect x="0" y="0" width="${width}" height="${height}" rx="8" fill="#f8fafc" stroke="#e2e8f0" stroke-width="1"/>
  <text x="${Math.round(width / 2)}" y="28" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="13.5" font-weight="700" fill="#0f172a">${title}</text>
${edgeParts.join("\n")}
${dossierParts.join("\n")}
${pivotParts.join("\n")}
  <g class="net-legend">
    <line x1="20" y1="${legendY - 12}" x2="${width - 20}" y2="${legendY - 12}" stroke="#e2e8f0" stroke-width="1"/>
    <rect x="24" y="${legendY}" width="12" height="12" rx="3" fill="#fef2f2" stroke="#dc2626" stroke-width="1.8"/>
    <text x="42" y="${legendY + 10}" font-family="Segoe UI, Arial, sans-serif" font-size="10.5" fill="#334155">Kritik / Yaptırım</text>
    <rect x="160" y="${legendY}" width="12" height="12" rx="3" fill="#fffbeb" stroke="#d97706" stroke-width="1.8"/>
    <text x="178" y="${legendY + 10}" font-family="Segoe UI, Arial, sans-serif" font-size="10.5" fill="#334155">Ortak UBO / Yüksek Risk</text>
    <rect x="330" y="${legendY}" width="12" height="12" rx="3" fill="#f5f3ff" stroke="#7c3aed" stroke-width="1.8"/>
    <text x="348" y="${legendY + 10}" font-family="Segoe UI, Arial, sans-serif" font-size="10.5" fill="#334155">Ortak IP</text>
    <rect x="422" y="${legendY}" width="12" height="12" rx="3" fill="#eff6ff" stroke="#2563eb" stroke-width="1.8"/>
    <text x="440" y="${legendY + 10}" font-family="Segoe UI, Arial, sans-serif" font-size="10.5" fill="#334155">Ortak E-posta</text>
    <rect x="542" y="${legendY}" width="12" height="12" rx="3" fill="#f0fdfa" stroke="#0d9488" stroke-width="1.8"/>
    <text x="560" y="${legendY + 10}" font-family="Segoe UI, Arial, sans-serif" font-size="10.5" fill="#334155">Temiz Vaka / LEI</text>
  </g>
</svg>`;
}

module.exports = {
  MAX_BATCH_ROWS,
  MAX_BATCH_BYTES,
  parseBatchCsv,
  sanitizeCsvCell,
  exportBatchResultsCsv,
  runBatchScreening,
  _setBatchScreenFnForTests,
  buildCrossCaseNetwork,
  renderCrossCaseNetworkSvg,
};
