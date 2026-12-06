/**
 * TEPEGÖZ AIDD — Executive Export, BODS v0.4 Packaging, SAR/STR Pre-Filing Draft & Case Diff Engine.
 * Zero external dependencies (Node >=22 built-ins only).
 * Strictly pure/deterministic; HTML output escapes every dynamic string and neutralizes unsafe URLs.
 */

const crypto = require("crypto");
const path = require("path");
const { spawn } = require("child_process");
const aiddUbo = require("./aidd-ubo");

const MAX_PDF_INPUT_BYTES = 2 * 1024 * 1024;
const MAX_PDF_OUTPUT_BYTES = 16 * 1024 * 1024;
const MAX_PDF_STDERR_BYTES = 64 * 1024;
const PDF_ALLOWED_ENV_KEYS = Object.freeze([
  "PATH",
  "Path",
  "SystemRoot",
  "SystemDrive",
  "WINDIR",
  "TEMP",
  "TMP",
  "LOCALAPPDATA",
  "APPDATA",
  "USERPROFILE",
  "HOME",
  "HOMEDRIVE",
  "HOMEPATH",
  "PYTHONPATH",
  "PYTHONHOME",
  "VIRTUAL_ENV",
  "CONDA_PREFIX",
]);
let _pdfRunnerOverride = null;

function buildMinimalPdfPythonEnv(sourceEnv = process.env) {
  const out = {};
  for (const key of PDF_ALLOWED_ENV_KEYS) {
    if (typeof sourceEnv?.[key] === "string" && sourceEnv[key]) {
      out[key] = sourceEnv[key];
    }
  }
  out.PYTHONUTF8 = "1";
  out.PYTHONIOENCODING = "utf-8";
  return out;
}

const SAR_STR_DISCLAIMER =
  "UYARI / DISCLAIMER: Bu belge yalnızca dahili analitik bir ön değerlendirme taslağıdır (Internal Analytical Pre-Filing Draft). " +
  "Resmi bir MASAK ŞİB veya FinCEN SAR bildirimi değildir; herhangi bir yasal bildirim öncesinde yetkili Uyum Görevlisi (MLRO / Compliance Officer) " +
  "tarafından bağımsız inceleme, doğrulama ve onay zorunludur.";

const SAR_STR_DISCLAIMER_EN =
  "DISCLAIMER: This document is strictly an Internal Analytical Pre-Filing Draft. " +
  "It is NOT an official MASAK STR or FinCEN SAR filing; independent review, verification, and approval by a qualified " +
  "Compliance Officer (MLRO) is mandatory prior to any regulatory submission.";

const EXECUTIVE_DISCLAIMER =
  "Bu yönetici durum tespiti (AIDD) raporu otomatik açık kaynak ve yaptırım önbelleği verilerinden üretilmiştir; " +
  "hukuki görüş veya nihai mevzuat kararı yerine geçmez. Nihai müşteri kabul/red ve yasal bildirim kararları yetkili Uyum Birimi (MLRO) onayına tabidir.";

const EXECUTIVE_DISCLAIMER_EN =
  "This Executive AI Due Diligence (AIDD) report is generated from automated open-source intelligence and sanctions cache data; " +
  "it does not constitute legal advice or a final regulatory determination. Final onboarding, exit, and regulatory filing decisions remain subject to qualified Compliance Officer (MLRO) approval.";

const VALID_EXPORT_LANGS = new Set(["tr", "en"]);

function normalizeLang(lang) {
  return String(lang || "tr").trim().toLowerCase() === "en" ? "en" : "tr";
}

const PILLAR_DEFS = [
  { key: "sanctions", label: "Yaptırım, TER & OFAC %50 Kuralı", labelEn: "Sanctions, TER & OFAC 50% Rule", weight: "34%" },
  { key: "uboTransparency", label: "UBO Şeffaflığı & Zincir Opaklığı", labelEn: "UBO Transparency & Chain Opacity", weight: "22%" },
  { key: "jurisdiction", label: "Yargı Alanı (FATF / Offshore)", labelEn: "Jurisdiction Risk (FATF / Offshore)", weight: "18%" },
  { key: "corporateFootprint", label: "Kurumsal & Dijital Ayak İzi", labelEn: "Corporate & Digital Footprint", weight: "10%" },
  { key: "adverseMediaPep", label: "Olumsuz Basın (AMS) & PEP", labelEn: "Adverse Media (AMS) & PEP", weight: "10%" },
  { key: "fatcaCrsCompliance", label: "FATCA / CRS Ön Kontrol", labelEn: "FATCA / CRS Pre-Check", weight: "6%" },
];

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function sanitizeSafeUrl(rawUrl) {
  const s = String(rawUrl ?? "").trim();
  if (!s) return "";
  try {
    const parsed = new URL(s);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.href;
    }
    return "";
  } catch {
    return "";
  }
}

function renderSafeLinkOrText(rawUrl, labelText) {
  const safe = sanitizeSafeUrl(rawUrl);
  const label = escapeHtml(labelText || safe || rawUrl || "-");
  if (!safe) {
    const rawStr = String(rawUrl ?? "").trim();
    if (!rawStr) return "-";
    // Strip dangerous scheme prefix from displayed plain text too, while keeping escaped info clear
    const cleaned = rawStr.replace(/^\s*(?:javascript|data|vbscript)\s*:/i, "[blocked-scheme]:");
    return `<span class="muted">${escapeHtml(labelText || cleaned)}</span>`;
  }
  return `<a href="${escapeHtml(safe)}" target="_blank" rel="noopener noreferrer">${label}</a>`;
}

function toNum(val, fallback = 0) {
  const n = Number(val);
  return Number.isFinite(n) ? n : fallback;
}

function normalizeTargetName(dossier) {
  if (!dossier || typeof dossier !== "object") return "Bilinmeyen Kurum";
  if (typeof dossier.companyName === "string" && dossier.companyName.trim()) return dossier.companyName.trim();
  if (typeof dossier.target === "string" && dossier.target.trim()) return dossier.target.trim();
  if (dossier.target && typeof dossier.target === "object") {
    const t = dossier.target.name || dossier.target.companyName || dossier.target.label;
    if (typeof t === "string" && t.trim()) return t.trim();
  }
  if (dossier.ubo?.target?.label) return String(dossier.ubo.target.label).trim();
  return "Bilinmeyen Kurum";
}

function normalizeDossierId(dossier) {
  const raw = dossier?.dossierId || dossier?.id || "AIDD-UNSAVED";
  return String(raw).trim() || "AIDD-UNSAVED";
}

function normalizeRiskScore(dossier) {
  if (dossier?.overallScore !== undefined && dossier?.overallScore !== null) return toNum(dossier.overallScore, 0);
  if (dossier?.riskScore !== undefined && dossier?.riskScore !== null) return toNum(dossier.riskScore, 0);
  return 0;
}

function normalizeRiskTier(dossier) {
  return String(dossier?.riskTier || "LOW").trim().toUpperCase();
}

function normalizePillars(dossier) {
  const p = dossier?.pillars && typeof dossier.pillars === "object" ? dossier.pillars : {};
  return {
    sanctions: toNum(p.sanctions, 0),
    uboTransparency: toNum(p.uboTransparency, 0),
    jurisdiction: toNum(p.jurisdiction, 0),
    corporateFootprint: toNum(p.corporateFootprint, 0),
    adverseMediaPep: toNum(p.adverseMediaPep, 0),
    fatcaCrsCompliance: toNum(p.fatcaCrsCompliance, 0),
  };
}

function extractSanctionsMatches(dossier) {
  const out = [];
  const s = dossier?.sanctions;
  if (!s) return out;

  const pushMatch = (entityName, m, isSuppressed = false) => {
    if (!m || typeof m !== "object") return;
    const discountReasons = Array.isArray(m.discountReasons)
      ? m.discountReasons.map((r) => String(r))
      : (m.discountReason ? [String(m.discountReason)] : []);
    out.push({
      id: String(m.id || m.matchId || `${m.list || "LIST"}:${m.name || m.displayName || "unknown"}`),
      entity: String(entityName || m.entity || normalizeTargetName(dossier)),
      list: String(m.list || "WATCHLIST"),
      name: String(m.displayName || m.name || "-"),
      categories: Array.isArray(m.categories) && m.categories.length ? m.categories.map(String) : ["SANCTIONS"],
      programs: Array.isArray(m.programs) ? m.programs.map(String) : [],
      score: toNum(m.score, 0),
      rawScore: m.rawScore !== undefined ? toNum(m.rawScore, toNum(m.score, 0)) : toNum(m.score, 0),
      discountReasons,
      matchReason: String(m.matchReason || ""),
      disposition: String(m.disposition || (isSuppressed || m.suppressedByGoodGuy ? "FALSE_POSITIVE_SUPPRESSED" : "OPEN")),
      suppressedByGoodGuy: Boolean(isSuppressed || m.suppressedByGoodGuy),
      deltaReopened: Boolean(m.deltaReopened),
    });
  };

  if (Array.isArray(s)) {
    for (const m of s) pushMatch(m?.entity, m, false);
  } else if (typeof s === "object") {
    if (Array.isArray(s.entityResults)) {
      for (const er of s.entityResults) {
        const ent = er?.entity || normalizeTargetName(dossier);
        for (const m of (er?.matches || [])) pushMatch(ent, m, false);
        for (const sm of (er?.suppressedMatches || [])) pushMatch(ent, sm, true);
      }
    }
    if (Array.isArray(s.matches)) {
      for (const m of s.matches) pushMatch(m?.entity, m, false);
    }
    if (Array.isArray(s.suppressedMatches)) {
      for (const sm of s.suppressedMatches) pushMatch(sm?.entity, sm, true);
    }
  }
  return out;
}

function extractAdverseHits(dossier) {
  const raw =
    (Array.isArray(dossier?.adverseMediaPep?.adverseHits) && dossier.adverseMediaPep.adverseHits) ||
    (Array.isArray(dossier?.adverseMedia?.adverseHits) && dossier.adverseMedia.adverseHits) ||
    (Array.isArray(dossier?.adverseMedia?.hits) && dossier.adverseMedia.hits) ||
    (Array.isArray(dossier?.adverseMedia) && dossier.adverseMedia) ||
    [];
  return raw
    .filter((h) => h && typeof h === "object")
    .map((h) => ({
      entity: String(h.entity || normalizeTargetName(dossier)),
      title: String(h.title || "-"),
      source: String(h.source || "OSINT"),
      url: String(h.url || h.link || ""),
      eventCode: String(h.eventCode || "REG"),
      stageCode: String(h.stageCode || h.stage || "ALL"),
      rdcScore: toNum(h.rdcScore ?? h.score, 0),
      severity: String(h.severity || "MEDIUM"),
      seenDate: String(h.seenDate || h.pubDate || ""),
    }));
}

function extractPepMatches(dossier) {
  const raw =
    (Array.isArray(dossier?.adverseMediaPep?.pepMatches) && dossier.adverseMediaPep.pepMatches) ||
    (Array.isArray(dossier?.adverseMedia?.pepMatches) && dossier.adverseMedia.pepMatches) ||
    [];
  return raw.filter((p) => p && typeof p === "object");
}

function extractCorpRecon(dossier) {
  const cr = dossier?.corporateFootprint?.corpRecon || dossier?.corpRecon || null;
  if (!cr || typeof cr !== "object") return null;
  const dns = cr.dnsIntel || cr.dns_intel || {};
  const emails = Array.isArray(cr.emails) ? cr.emails.map(String) : [];
  const subdomains = Array.isArray(cr.subdomains) ? cr.subdomains.map(String) : [];
  const hosts = Array.isArray(cr.hosts)
    ? cr.hosts.filter((h) => h && typeof h === "object").map((h) => ({
        host: String(h.host || ""),
        url: String(h.url || ""),
        statusCode: h.statusCode ?? h.status_code ?? null,
        title: String(h.title || ""),
        tech: Array.isArray(h.tech) ? h.tech.map(String) : [],
      }))
    : [];
  const ips = Array.isArray(cr.ips) ? cr.ips.map(String) : [];
  return {
    ok: cr.ok !== false,
    domain: String(cr.domain || dossier?.domain || ""),
    toolsUsed: Array.isArray(cr.toolsUsed) ? cr.toolsUsed.map(String) : (Array.isArray(cr.tools_used) ? cr.tools_used.map(String) : []),
    emails,
    subdomains,
    hosts,
    ips,
    dnsIntel: {
      mx: Array.isArray(dns.mx) ? dns.mx.map(String) : [],
      spf: Array.isArray(dns.spf) ? dns.spf.map(String) : [],
      dmarc: Array.isArray(dns.dmarc) ? dns.dmarc.map(String) : [],
      txt_providers: Array.isArray(dns.txt_providers)
        ? dns.txt_providers.map(String)
        : (Array.isArray(dns.txtProviders) ? dns.txtProviders.map(String) : []),
    },
    notes: Array.isArray(cr.notes) ? cr.notes.map(String) : [],
  };
}

function extractUbos(dossier) {
  const ubos = Array.isArray(dossier?.ubo?.ubos) ? dossier.ubo.ubos : [];
  return ubos
    .filter((u) => u && typeof u === "object")
    .map((u) => ({
      id: String(u.id || u.label || ""),
      label: String(u.label || u.name || "-"),
      country: String(u.country || ""),
      effectivePct: toNum(u.effectivePct, 0),
      directPct: toNum(u.directPct, 0),
      indirectPct: toNum(u.indirectPct, 0),
      basis: String(u.basis || "UBO_BY_EQUITY"),
      basisDetail: String(u.basisDetail || ""),
      directlySanctioned: Boolean(u.directlySanctioned),
      blockedByOfac50Rule: Boolean(u.blockedByOfac50Rule),
    }));
}

function computeDossierFingerprint(dossier) {
  const cr = extractCorpRecon(dossier);
  const canonical = {
    dossierId: normalizeDossierId(dossier),
    target: normalizeTargetName(dossier),
    jurisdiction: String(dossier?.jurisdiction || ""),
    lei: String(dossier?.lei || ""),
    domain: String(dossier?.domain || cr?.domain || ""),
    riskScore: normalizeRiskScore(dossier),
    riskTier: normalizeRiskTier(dossier),
    decision: String(dossier?.decision || ""),
    pillars: normalizePillars(dossier),
    ubos: extractUbos(dossier)
      .map((u) => ({ label: u.label, country: u.country, effectivePct: u.effectivePct, basis: u.basis }))
      .sort((a, b) => a.label.localeCompare(b.label) || a.effectivePct - b.effectivePct),
    ofac50Triggered: Boolean(dossier?.ubo?.ofac50Triggered || dossier?.sanctions?.ofac50Triggered),
    sanctions: extractSanctionsMatches(dossier)
      .map((m) => ({ id: m.id, entity: m.entity, list: m.list, score: m.score, disposition: m.disposition }))
      .sort((a, b) => a.id.localeCompare(b.id) || a.entity.localeCompare(b.entity)),
    adverseMedia: extractAdverseHits(dossier)
      .map((h) => ({ entity: h.entity, eventCode: h.eventCode, stageCode: h.stageCode, rdcScore: h.rdcScore, title: h.title }))
      .sort((a, b) => a.title.localeCompare(b.title) || a.eventCode.localeCompare(b.eventCode)),
    corpRecon: cr
      ? {
          domain: cr.domain,
          emails: [...cr.emails].sort(),
          subdomains: [...cr.subdomains].sort(),
          hosts: cr.hosts.map((h) => h.host || h.url).sort(),
        }
      : null,
  };
  return crypto.createHash("sha256").update(JSON.stringify(canonical)).digest("hex");
}

function badgeClassForTier(tier) {
  const t = String(tier || "LOW").toUpperCase();
  if (t === "CRITICAL") return "badge-critical";
  if (t === "HIGH") return "badge-high";
  if (t === "MEDIUM") return "badge-medium";
  return "badge-low";
}

function renderExecutiveHtmlReport(dossier, opts = {}) {
  const d = dossier && typeof dossier === "object" ? dossier : {};
  const lang = normalizeLang(opts.lang);
  const en = lang === "en";
  const t = en
    ? {
        docTitle: "TEPEGÖZ AIDD Executive Due Diligence Report",
        brand: "TEPEGÖZ · Corporate AIDD Executive Due Diligence Report",
        date: "Date",
        jurisdiction: "Jurisdiction",
        domain: "Domain",
        s1: "1. 6-Pillar Risk Breakdown",
        pCol1: "Risk Pillar",
        pCol2: "Weight",
        pCol3: "Score",
        pCol4: "Indicator",
        s2: "2. Sanctions, PEP &amp; Watchlist Screening (Fircosoft Discount &amp; Disposition)",
        sCol1: "Screened Node",
        sCol2: "List &amp; Match",
        sCol3: "Score",
        sCol4: "Fircosoft Discount / Match Rationale",
        sCol5: "Status",
        stdMatch: "Direct / Standard match",
        rawLbl: "raw",
        noSanctions: "No active sanctions or watchlist matches identified across screened nodes.",
        ofac50Hdr: "OFAC 50% Rule Alerts:",
        s3: "3. Adverse Media (RDC/GRID) &amp; PEP",
        amCol1: "RDC/GRID Code",
        amCol2: "Entity / Person",
        amCol3: "Headline",
        amCol4: "Source",
        amCol5: "Link",
        srcLbl: "Source",
        recLbl: "Record",
        noAdverse: "No RDC/GRID adverse media matches identified.",
        pepHdr: "PEP (Politically Exposed Person) Findings",
        s4: "4. UBO &amp; Moody's Orbis GUO Summary (GUO-50 / GUO-25 / GUO-10)",
        guoHdr: "Multi-Threshold GUO Ownership Summary",
        transHdr: "Structural Transparency Metrics",
        opacity: "Opacity Score",
        depth: "Chain Depth",
        smoFallback: "SMO Fallback",
        required: "Required",
        notRequired: "Not required",
        listedStops: "Public Listed Stop Nodes",
        none: "None",
        uboCol1: "UBO Name",
        uboCol2: "Country",
        uboCol3: "Effective Share",
        uboCol4: "Basis",
        uboCol5: "Sanctions Flag",
        flagDirect: "DIRECTLY SANCTIONED",
        flagOfac50: "OFAC 50% BLOCKED",
        clean: "Clear",
        noUbo: "No natural-person UBO identified above threshold",
        smoNote: " (SMO fallback required)",
        s5: "5. Corporate Digital Footprint &amp; CorpRecon OSINT",
        dnsHdr: "DNS &amp; Email Infrastructure",
        tools: "Tools",
        providers: "SaaS / Providers",
        ips: "IP Addresses",
        surfaceHdr: "Corporate Surface (Email / Subdomain / Host)",
        emails: "Emails",
        subdomains: "Subdomains",
        liveHosts: "Live Hosts",
        noHosts: "No live web hosts detected.",
        noCorpRecon: "CorpRecon corporate domain scan was not included in this dossier.",
        shellHdr: "Shell / Corporate Footprint Signals",
        s6: "6. Recommended EDD / Compliance Actions",
        eCol1: "Priority",
        eCol2: "Action",
        eCol3: "Detail",
        sLedger: "Investigation Coverage Matrix &amp; SHA-256 Chain Seal",
        lInvId: "Investigation ID",
        lProfile: "Profile",
        lCoverage: "Coverage",
        lSignOff: "Sign-Off",
        lReady: "READY FOR SIGN-OFF",
        lBlocked: "NOT READY",
        lCompleted: "Completed Checks",
        lMissing: "Missing Checks",
        lUnresolved: "Unresolved Hits",
        lChain: "SHA-256 Chain",
        lValid: "VALID",
        lBroken: "BROKEN",
        lHeadHash: "Chain Head Hash",
        discHdr: "Compliance Disclaimer:",
        disclaimer: EXECUTIVE_DISCLAIMER_EN,
      }
    : {
        docTitle: "TEPEGÖZ AIDD Yönetici Raporu",
        brand: "TEPEGÖZ · Kurumsal AIDD Yönetici Durum Tespiti Raporu",
        date: "Tarih",
        jurisdiction: "Yargı Alanı",
        domain: "Alan Adı",
        s1: "1. 6-Sütun Risk Dağılımı",
        pCol1: "Risk Sütunu",
        pCol2: "Ağırlık",
        pCol3: "Skor",
        pCol4: "Gösterge",
        s2: "2. Yaptırım, PEP &amp; Watchlist Taraması (Fircosoft İndirim &amp; Disposition)",
        sCol1: "Taranan Düğüm",
        sCol2: "Liste &amp; Eşleşme",
        sCol3: "Skor",
        sCol4: "Fircosoft İndirim / Eşleşme Gerekçesi",
        sCol5: "Durum",
        stdMatch: "Doğrudan / Standart eşleşme",
        rawLbl: "ham",
        noSanctions: "Taranan kurum ve ortaklık düğümlerinde aktif yaptırım / watchlist eşleşmesi tespit edilmedi.",
        ofac50Hdr: "OFAC %50 Kuralı Uyarıları:",
        s3: "3. Olumsuz Basın (RDC/GRID Adverse Media) &amp; PEP",
        amCol1: "RDC/GRID Kod",
        amCol2: "Kurum / Kişi",
        amCol3: "Başlık",
        amCol4: "Kaynak",
        amCol5: "Bağlantı",
        srcLbl: "Kaynak",
        recLbl: "Kayıt",
        noAdverse: "RDC/GRID sınıflandırmasında olumsuz basın (Adverse Media) eşleşmesi bulunmadı.",
        pepHdr: "PEP (Siyasi Nüfuz Sahibi Kişi) Tespitleri",
        s4: "4. UBO &amp; Moody's Orbis GUO Özeti (GUO-50 / GUO-25 / GUO-10)",
        guoHdr: "Çoklu Eşik GUO Sahiplik Özeti",
        transHdr: "Yapısal Şeffaflık Metrikleri",
        opacity: "Opaklık Skoru",
        depth: "Zincir Derinliği",
        smoFallback: "SMO Fallback",
        required: "Zorunlu",
        notRequired: "Gerekmiyor",
        listedStops: "Halka Açık Durma Düğümleri",
        none: "Yok",
        uboCol1: "UBO Adı",
        uboCol2: "Ülke",
        uboCol3: "Efektif Pay",
        uboCol4: "Dayanak",
        uboCol5: "Yaptırım Bayrağı",
        flagDirect: "DOĞRUDAN YAPTIRIMLI",
        flagOfac50: "OFAC %50 BLOKELİ",
        clean: "Temiz",
        noUbo: "Eşik üzerinde gerçek kişi UBO tespit edilmedi",
        smoNote: " (SMO fallback zorunlu)",
        s5: "5. Kurumsal Dijital Ayak İzi &amp; CorpRecon OSINT",
        dnsHdr: "DNS &amp; E-posta Altyapısı",
        tools: "Araçlar",
        providers: "SaaS / Sağlayıcılar",
        ips: "IP Adresleri",
        surfaceHdr: "Kurumsal Yüzey (E-posta / Alt Alan / Host)",
        emails: "E-postalar",
        subdomains: "Alt Alan Adları",
        liveHosts: "Aktif Hostlar",
        noHosts: "Aktif web hostu tespit edilmedi.",
        noCorpRecon: "Bu dosyada CorpRecon kurumsal alan adı taraması yer almıyor.",
        shellHdr: "Paravan / Kurumsal Ayak İzi Sinyalleri",
        s6: "6. Önerilen EDD / Uyum Aksiyonları",
        eCol1: "Öncelik",
        eCol2: "Aksiyon",
        eCol3: "Detay",
        sLedger: "Soruşturma Kapsama Matrisi &amp; SHA-256 Zincir Mührü",
        lInvId: "Soruşturma Kimliği",
        lProfile: "Profil",
        lCoverage: "Kapsama",
        lSignOff: "Onay Durumu",
        lReady: "ONAYA HAZIR",
        lBlocked: "EKSİK / BLOKELİ",
        lCompleted: "Tamamlanan Kontroller",
        lMissing: "Eksik Kontroller",
        lUnresolved: "Çözülmemiş Eşleşmeler",
        lChain: "SHA-256 Zinciri",
        lValid: "GEÇERLİ",
        lBroken: "BÜTÜNLÜK HATASI",
        lHeadHash: "Zincir Kök Özeti (Head Hash)",
        discHdr: "Uyumluluk Feragatnamesi:",
        disclaimer: EXECUTIVE_DISCLAIMER,
      };

  const dossierId = normalizeDossierId(d);
  const targetName = normalizeTargetName(d);
  const createdAt = String(opts.generatedAt || d.createdAt || new Date().toISOString());
  const riskScore = normalizeRiskScore(d);
  const riskTier = normalizeRiskTier(d);
  const decision = String(d.decision || "-");
  const jurisdiction = String(d.jurisdiction || d.ubo?.target?.country || "-");
  const lei = String(d.lei || d.ubo?.target?.lei || "-");
  const domain = String(d.domain || d.corporateFootprint?.corpRecon?.domain || d.corporateFootprint?.domainFootprint?.domain || "-");
  const snapshotHash = String(d.sha256 || computeDossierFingerprint(d));
  const pillars = normalizePillars(d);
  const sanctionsMatches = extractSanctionsMatches(d);
  const adverseHits = extractAdverseHits(d);
  const pepMatches = extractPepMatches(d);
  const ubos = extractUbos(d);
  const guo = d.ubo?.guoSummary || {};
  const ofac50Alerts = Array.isArray(d.ubo?.ofac50Alerts) ? d.ubo.ofac50Alerts : [];
  const corpRecon = extractCorpRecon(d);
  const shellSignals = Array.isArray(d.corporateFootprint?.shellSignals) ? d.corporateFootprint.shellSignals : [];
  const eddChecklist = Array.isArray(d.eddChecklist) ? d.eddChecklist : [];

  const pillarRows = PILLAR_DEFS.map((pd) => {
    const score = pillars[pd.key];
    const barW = Math.max(0, Math.min(100, Math.round(score)));
    const levelClass = score >= 80 ? "bar-crit" : (score >= 55 ? "bar-high" : (score >= 30 ? "bar-med" : "bar-low"));
    return `<tr>
      <td><strong>${escapeHtml(en ? pd.labelEn : pd.label)}</strong></td>
      <td class="num">${escapeHtml(pd.weight)}</td>
      <td class="num"><strong>${escapeHtml(score)}</strong> / 100</td>
      <td><div class="bar-track"><div class="bar-fill ${levelClass}" style="width:${barW}%"></div></div></td>
    </tr>`;
  }).join("\n");

  const sanctionsRows = sanctionsMatches.length
    ? sanctionsMatches.map((m) => {
        const discountTxt = m.discountReasons.length
          ? m.discountReasons.join("; ")
          : (m.matchReason || t.stdMatch);
        const scoreLabel = m.rawScore && m.rawScore !== m.score
          ? `${m.score} (${t.rawLbl}: ${m.rawScore})`
          : String(m.score);
        const disp = m.deltaReopened ? "DELTA_REOPENED" : m.disposition;
        return `<tr>
          <td>${escapeHtml(m.entity)}</td>
          <td><strong>${escapeHtml(m.name)}</strong><div class="sub">${escapeHtml(m.list)} · ${escapeHtml(m.categories.join(", "))}</div></td>
          <td class="num">${escapeHtml(scoreLabel)}</td>
          <td>${escapeHtml(discountTxt)}</td>
          <td><span class="chip">${escapeHtml(disp)}</span></td>
        </tr>`;
      }).join("\n")
    : `<tr><td colspan="5" class="muted">${t.noSanctions}</td></tr>`;

  const ofacAlertsHtml = ofac50Alerts.length
    ? `<div class="alert-box"><strong>${t.ofac50Hdr}</strong><ul>${ofac50Alerts
        .map((a) => `<li>${escapeHtml(a?.reason || JSON.stringify(a))}</li>`)
        .join("")}</ul></div>`
    : "";

  const adverseRows = adverseHits.length
    ? adverseHits.map((h) => {
        const codeTag = `[${h.eventCode} | ${h.stageCode} | ${h.rdcScore}]`;
        return `<tr>
          <td><span class="chip">${escapeHtml(codeTag)}</span></td>
          <td>${escapeHtml(h.entity)}</td>
          <td>${escapeHtml(h.title)}</td>
          <td>${escapeHtml(h.source)}</td>
          <td>${renderSafeLinkOrText(h.url, h.url ? t.srcLbl : "-")}</td>
        </tr>`;
      }).join("\n")
    : `<tr><td colspan="5" class="muted">${t.noAdverse}</td></tr>`;

  const pepHtml = pepMatches.length
    ? `<div class="sub-section"><h3>${t.pepHdr}</h3><ul>${pepMatches
        .map((p) => `<li><strong>${escapeHtml(p.entity || "-")}</strong> — ${escapeHtml(p.role || p.reason || "-")} (${escapeHtml(p.source || "-")}) ${p.url ? renderSafeLinkOrText(p.url, t.recLbl) : ""}</li>`)
        .join("")}</ul></div>`
    : "";

  const uboRows = ubos.length
    ? ubos.map((u) => {
        const flags = [];
        if (u.directlySanctioned) flags.push(t.flagDirect);
        if (u.blockedByOfac50Rule) flags.push(t.flagOfac50);
        return `<tr>
          <td><strong>${escapeHtml(u.label)}</strong></td>
          <td>${escapeHtml(u.country || "-")}</td>
          <td class="num"><strong>${en ? `${escapeHtml(u.effectivePct)}%` : `%${escapeHtml(u.effectivePct)}`}</strong></td>
          <td>${escapeHtml(u.basis)}${u.basisDetail ? ` — ${escapeHtml(u.basisDetail)}` : ""}</td>
          <td>${flags.length ? `<span class="chip chip-crit">${escapeHtml(flags.join(" / "))}</span>` : `<span class="muted">${t.clean}</span>`}</td>
        </tr>`;
      }).join("\n")
    : `<tr><td colspan="5" class="muted">${t.noUbo}${d.ubo?.smoFallbackRequired ? t.smoNote : ""}.</td></tr>`;

  const formatGuoList = (arr) => {
    if (!Array.isArray(arr) || arr.length === 0) return t.none;
    return arr.map((x) => `${x.label || x.name || "-"} (${en ? `${toNum(x.effectivePct, 0)}%` : `%${toNum(x.effectivePct, 0)}`})`).join(", ");
  };

  const corpReconHtml = corpRecon
    ? `<div class="grid-2">
        <div class="card">
          <h4>${t.dnsHdr} (${escapeHtml(corpRecon.domain || domain)})</h4>
          <p><strong>${t.tools}:</strong> ${escapeHtml(corpRecon.toolsUsed.join(", ") || "-")}</p>
          <p><strong>MX:</strong> ${escapeHtml(corpRecon.dnsIntel.mx.join(", ") || t.none)}</p>
          <p><strong>SPF:</strong> ${escapeHtml(corpRecon.dnsIntel.spf.join(" | ") || t.none)}</p>
          <p><strong>DMARC:</strong> ${escapeHtml(corpRecon.dnsIntel.dmarc.join(" | ") || t.none)}</p>
          <p><strong>${t.providers}:</strong> ${escapeHtml(corpRecon.dnsIntel.txt_providers.join(", ") || "-")}</p>
          <p><strong>${t.ips}:</strong> ${escapeHtml(corpRecon.ips.join(", ") || "-")}</p>
        </div>
        <div class="card">
          <h4>${t.surfaceHdr}</h4>
          <p><strong>${t.emails} (${corpRecon.emails.length}):</strong> ${escapeHtml(corpRecon.emails.slice(0, 15).join(", ") || t.none)}</p>
          <p><strong>${t.subdomains} (${corpRecon.subdomains.length}):</strong> ${escapeHtml(corpRecon.subdomains.slice(0, 20).join(", ") || t.none)}</p>
          <p><strong>${t.liveHosts} (${corpRecon.hosts.length}):</strong></p>
          ${corpRecon.hosts.length
            ? `<ul>${corpRecon.hosts.slice(0, 10).map((h) => `<li>${renderSafeLinkOrText(h.url, h.host || h.url)} [HTTP ${escapeHtml(h.statusCode ?? "-")}] ${h.title ? `— ${escapeHtml(h.title)}` : ""} ${h.tech.length ? `(${escapeHtml(h.tech.join(", "))})` : ""}</li>`).join("")}</ul>`
            : `<p class="muted">${t.noHosts}</p>`}
        </div>
      </div>`
    : `<p class="muted">${t.noCorpRecon}</p>`;

  const shellSignalsHtml = shellSignals.length
    ? `<div class="sub-section"><h3>${t.shellHdr}</h3><ul>${shellSignals
        .map((sig) => `<li>${escapeHtml(sig)}</li>`)
        .join("")}</ul></div>`
    : "";

  const eddHtml = eddChecklist.length
    ? `<section>
        <h2>${t.s6}</h2>
        <table>
          <thead><tr><th>${t.eCol1}</th><th>${t.eCol2}</th><th>${t.eCol3}</th></tr></thead>
          <tbody>
            ${eddChecklist.map((it) => `<tr>
              <td><span class="chip">${escapeHtml(it.priority || "P2")}</span></td>
              <td><strong>${escapeHtml(it.action || "-")}</strong></td>
              <td>${escapeHtml(it.detail || "-")}</td>
            </tr>`).join("\n")}
          </tbody>
        </table>
      </section>`
    : "";

  let ledgerHtml = "";
  const rawLedger = opts.ledger && typeof opts.ledger === "object"
    ? (opts.ledger.investigation && typeof opts.ledger.investigation === "object" ? opts.ledger.investigation : opts.ledger)
    : null;
  if (rawLedger) {
    let gp = rawLedger.goalProof && typeof rawLedger.goalProof === "object" ? rawLedger.goalProof : null;
    let cv = rawLedger.chainVerification && typeof rawLedger.chainVerification === "object" ? rawLedger.chainVerification : null;
    if (!gp || !cv) {
      try {
        const aiddLedger = require("./aidd-ledger");
        if (!gp) gp = aiddLedger.proveGoal(rawLedger);
        if (!cv) cv = aiddLedger.verifyLedgerChain(rawLedger);
      } catch {
        // fallback safely if ledger module unavailable
      }
    }
    const invId = String(rawLedger.id || rawLedger.investigationId || "-");
    const invSubject = String(rawLedger.subject || targetName || "-");
    const profile = String((gp && gp.profile) || rawLedger.profile || "standard_cdd");
    const coveragePct = toNum((gp && gp.coveragePct) ?? rawLedger.coveragePct, 0);
    const readyForSignOff = Boolean(gp ? gp.readyForSignOff : rawLedger.readyForSignOff);
    const completedChecks = Array.isArray(gp && gp.completedChecks) ? gp.completedChecks : [];
    const missingChecks = Array.isArray(gp && gp.missingChecks) ? gp.missingChecks : [];
    const unresolvedHits = Array.isArray(gp && gp.unresolvedHits) ? gp.unresolvedHits : [];
    const chainValid = Boolean(cv ? cv.valid : rawLedger.chainValid);
    const headHash = String((cv && cv.headHash) || rawLedger.headHash || "-");
    const checkedEvents = toNum((cv && cv.checkedEvents) ?? (Array.isArray(rawLedger.events) ? rawLedger.events.length : 0), 0);

    ledgerHtml = `<section class="ledger-seal">
        <h2>${t.sLedger}</h2>
        <div class="grid-2">
          <div class="card">
            <p><strong>${t.lInvId}:</strong> ${escapeHtml(invId)} (${escapeHtml(invSubject)})</p>
            <p><strong>${t.lProfile}:</strong> <span class="chip">${escapeHtml(profile)}</span></p>
            <p><strong>${t.lCoverage}:</strong> ${escapeHtml(coveragePct)}% &nbsp;<span class="chip ${readyForSignOff ? "" : "chip-crit"}">${readyForSignOff ? t.lReady : t.lBlocked}</span></p>
          </div>
          <div class="card">
            <p><strong>${t.lChain}:</strong> <span class="chip ${chainValid ? "" : "chip-crit"}">${chainValid ? t.lValid : t.lBroken}</span> (${escapeHtml(checkedEvents)} events)</p>
            <p class="hash"><strong>${t.lHeadHash}:</strong> ${escapeHtml(headHash)}</p>
          </div>
        </div>
        <table>
          <thead><tr><th>${t.lCompleted}</th><th>${t.lMissing}</th><th>${t.lUnresolved}</th></tr></thead>
          <tbody>
            <tr>
              <td>${escapeHtml(completedChecks.length ? completedChecks.join(", ") : t.none)}</td>
              <td>${escapeHtml(missingChecks.length ? missingChecks.join(", ") : t.none)}</td>
              <td>${escapeHtml(unresolvedHits.length ? unresolvedHits.join(", ") : t.none)}</td>
            </tr>
          </tbody>
        </table>
      </section>`;
  }

  return `<!DOCTYPE html>
<html lang="${lang}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(t.docTitle)} — ${escapeHtml(targetName)}</title>
  <style>
    @page { size: A4; margin: 14mm; }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 24px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif;
      color: #0f172a;
      background: #f8fafc;
      line-height: 1.45;
      font-size: 13px;
    }
    .page {
      max-width: 960px;
      margin: 0 auto;
      background: #ffffff;
      border: 1px solid #e2e8f0;
      border-radius: 8px;
      padding: 28px 32px;
      box-shadow: 0 2px 10px rgba(15, 23, 42, 0.05);
    }
    header {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 20px;
      border-bottom: 2px solid #0f172a;
      padding-bottom: 16px;
      margin-bottom: 20px;
    }
    .brand { font-size: 11px; letter-spacing: 0.12em; text-transform: uppercase; color: #475569; font-weight: 700; }
    h1 { margin: 4px 0 8px 0; font-size: 22px; color: #0f172a; }
    h2 { margin: 22px 0 10px 0; font-size: 15px; color: #0f172a; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; }
    h3 { margin: 12px 0 6px 0; font-size: 13px; color: #1e293b; }
    h4 { margin: 0 0 8px 0; font-size: 13px; color: #0f172a; }
    .meta { color: #334155; font-size: 12px; display: flex; flex-wrap: wrap; gap: 12px; }
    .hash { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 11px; color: #475569; margin-top: 6px; word-break: break-all; }
    .risk-badge {
      min-width: 150px;
      text-align: center;
      padding: 12px 16px;
      border-radius: 8px;
      border: 1px solid transparent;
    }
    .risk-badge .score { font-size: 28px; font-weight: 800; line-height: 1.1; }
    .risk-badge .tier { font-size: 12px; font-weight: 700; letter-spacing: 0.08em; margin-top: 2px; }
    .risk-badge .dec { font-size: 10px; margin-top: 4px; opacity: 0.9; }
    .badge-critical { background: #fef2f2; color: #991b1b; border-color: #fca5a5; }
    .badge-high { background: #fff7ed; color: #9a3412; border-color: #fdba74; }
    .badge-medium { background: #fefce8; color: #854d0e; border-color: #fde047; }
    .badge-low { background: #f0fdf4; color: #166534; border-color: #86efac; }
    table { width: 100%; border-collapse: collapse; margin-top: 6px; font-size: 12px; }
    th, td { border: 1px solid #e2e8f0; padding: 7px 9px; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; color: #1e293b; font-weight: 700; }
    td.num, th.num { text-align: right; white-space: nowrap; }
    .bar-track { width: 100%; height: 8px; background: #e2e8f0; border-radius: 4px; overflow: hidden; }
    .bar-fill { height: 100%; }
    .bar-crit { background: #dc2626; }
    .bar-high { background: #ea580c; }
    .bar-med { background: #ca8a04; }
    .bar-low { background: #16a34a; }
    .chip {
      display: inline-block;
      padding: 2px 6px;
      border-radius: 4px;
      font-size: 11px;
      font-weight: 600;
      background: #e2e8f0;
      color: #1e293b;
      white-space: nowrap;
    }
    .chip-crit { background: #fee2e2; color: #991b1b; }
    .sub { font-size: 11px; color: #475569; margin-top: 2px; }
    .muted { color: #64748b; }
    .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-top: 8px; }
    .card { border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px 12px; background: #f8fafc; }
    .card p { margin: 4px 0; word-break: break-word; }
    .alert-box { margin-top: 10px; padding: 10px 12px; background: #fef2f2; border: 1px solid #fca5a5; border-radius: 6px; color: #7f1d1d; }
    .sub-section { margin-top: 10px; }
    .ubo-svg-wrap { margin: 12px 0; border: 1px solid #e2e8f0; border-radius: 6px; padding: 8px; background: #ffffff; overflow-x: auto; }
    .ubo-svg-wrap svg { max-width: 100%; height: auto; display: block; margin: 0 auto; }
    ul { margin: 4px 0; padding-left: 18px; }
    a { color: #1d4ed8; text-decoration: underline; }
    footer {
      margin-top: 28px;
      padding-top: 12px;
      border-top: 1px solid #cbd5e1;
      font-size: 11px;
      color: #475569;
    }
    @media print {
      body { background: #ffffff; padding: 0; font-size: 11px; }
      .page { box-shadow: none; border: none; padding: 0; max-width: none; }
      section { break-inside: avoid-page; }
      a { color: #0f172a; text-decoration: none; }
    }
  </style>
</head>
<body>
  <div class="page">
    <header>
      <div>
        <div class="brand">${t.brand}</div>
        <h1>${escapeHtml(targetName)}</h1>
        <div class="meta">
          <span><strong>Dossier ID:</strong> ${escapeHtml(dossierId)}</span>
          <span><strong>${t.date}:</strong> ${escapeHtml(createdAt)}</span>
          <span><strong>${t.jurisdiction}:</strong> ${escapeHtml(jurisdiction)}</span>
          <span><strong>LEI:</strong> ${escapeHtml(lei)}</span>
          <span><strong>${t.domain}:</strong> ${escapeHtml(domain)}</span>
        </div>
        <div class="hash"><strong>SHA-256 Snapshot:</strong> ${escapeHtml(snapshotHash)}</div>
      </div>
      <div class="risk-badge ${badgeClassForTier(riskTier)}">
        <div class="score">${escapeHtml(riskScore)}/100</div>
        <div class="tier">${escapeHtml(riskTier)}</div>
        <div class="dec">${escapeHtml(decision)}</div>
      </div>
    </header>

    <section>
      <h2>${t.s1}</h2>
      <table>
        <thead><tr><th>${t.pCol1}</th><th class="num">${t.pCol2}</th><th class="num">${t.pCol3}</th><th>${t.pCol4}</th></tr></thead>
        <tbody>${pillarRows}</tbody>
      </table>
    </section>

    <section>
      <h2>${t.s2}</h2>
      <table>
        <thead><tr><th>${t.sCol1}</th><th>${t.sCol2}</th><th class="num">${t.sCol3}</th><th>${t.sCol4}</th><th>${t.sCol5}</th></tr></thead>
        <tbody>${sanctionsRows}</tbody>
      </table>
      ${ofacAlertsHtml}
    </section>

    <section>
      <h2>${t.s3}</h2>
      <table>
        <thead><tr><th>${t.amCol1}</th><th>${t.amCol2}</th><th>${t.amCol3}</th><th>${t.amCol4}</th><th>${t.amCol5}</th></tr></thead>
        <tbody>${adverseRows}</tbody>
      </table>
      ${pepHtml}
    </section>

    <section>
      <h2>${t.s4}</h2>
      <div class="grid-2">
        <div class="card">
          <h4>${t.guoHdr}</h4>
          <p><strong>GUO-50 (&ge;50%):</strong> ${escapeHtml(formatGuoList(guo.guo50))}</p>
          <p><strong>GUO-25 (&ge;25%):</strong> ${escapeHtml(formatGuoList(guo.guo25))}</p>
          <p><strong>GUO-10 (&ge;10%):</strong> ${escapeHtml(formatGuoList(guo.guo10))}</p>
        </div>
        <div class="card">
          <h4>${t.transHdr}</h4>
          <p><strong>${t.opacity}:</strong> ${escapeHtml(toNum(d.ubo?.opacityScore, 0))}/100</p>
          <p><strong>${t.depth}:</strong> ${escapeHtml(toNum(d.ubo?.maxDepth, 0))}</p>
          <p><strong>${t.smoFallback}:</strong> ${d.ubo?.smoFallbackRequired ? t.required : t.notRequired}</p>
          <p><strong>${t.listedStops}:</strong> ${escapeHtml(formatGuoList(guo.publicListedStopNodes))}</p>
        </div>
      </div>
      <table>
        <thead><tr><th>${t.uboCol1}</th><th>${t.uboCol2}</th><th class="num">${t.uboCol3}</th><th>${t.uboCol4}</th><th>${t.uboCol5}</th></tr></thead>
        <tbody>${uboRows}</tbody>
      </table>
      ${Array.isArray(d.ubo?.nodes) && d.ubo.nodes.length > 0 && opts.includeUboSvg !== false
        ? `<div class="ubo-svg-wrap">${renderUboGraphSvg(d, { lang })}</div>`
        : ""}
    </section>

    <section>
      <h2>${t.s5}</h2>
      ${corpReconHtml}
      ${shellSignalsHtml}
    </section>

    ${eddHtml}

    ${ledgerHtml}

    <footer>
      <strong>${t.discHdr}</strong> ${escapeHtml(t.disclaimer)}
    </footer>
  </div>
</body>
</html>`;
}

function buildBodsPackage(dossier, opts = {}) {
  const d = dossier && typeof dossier === "object" ? dossier : {};
  const dossierId = normalizeDossierId(d);
  const generatedAt = String(opts.generatedAt || d.createdAt || new Date().toISOString());
  const rawStatements = Array.isArray(d.bodsStatements) && d.bodsStatements.length > 0
    ? d.bodsStatements
    : (d.ubo ? aiddUbo.buildBodsExport(d.ubo) : []);
  const statements = Array.isArray(rawStatements) ? rawStatements : [];

  return {
    schemaVersion: "0.4.0",
    standard: "OpenOwnership BODS",
    dossierId,
    generatedAt,
    target: {
      name: normalizeTargetName(d),
      jurisdiction: String(d.jurisdiction || d.ubo?.target?.country || ""),
      lei: String(d.lei || d.ubo?.target?.lei || ""),
      domain: String(d.domain || d.corporateFootprint?.corpRecon?.domain || ""),
    },
    statementCount: statements.length,
    statements,
  };
}

function buildSarStrDraft(dossier, opts = {}) {
  const d = dossier && typeof dossier === "object" ? dossier : {};
  const dossierId = normalizeDossierId(d);
  const generatedAt = String(opts.generatedAt || d.createdAt || new Date().toISOString());
  const targetName = normalizeTargetName(d);
  const riskScore = normalizeRiskScore(d);
  const riskTier = normalizeRiskTier(d);
  const decision = String(d.decision || "");
  const pillars = normalizePillars(d);
  const sha256Fingerprint = computeDossierFingerprint(d);
  const draftId = `SAR-DRAFT-${sha256Fingerprint.slice(0, 10).toUpperCase()}`;

  const sanctionsMatches = extractSanctionsMatches(d);
  const adverseHits = extractAdverseHits(d);
  const pepMatches = extractPepMatches(d);
  const ofac50Alerts = Array.isArray(d.ubo?.ofac50Alerts) ? d.ubo.ofac50Alerts : [];
  const shellSignals = Array.isArray(d.corporateFootprint?.shellSignals) ? d.corporateFootprint.shellSignals : [];
  const jurisdictionFlags = Array.isArray(d.jurisdictionSummary?.flags) ? d.jurisdictionSummary.flags : [];

  const triggeringRedFlags = [];
  for (const m of sanctionsMatches.filter((x) => !x.suppressedByGoodGuy)) {
    triggeringRedFlags.push({
      code: m.categories.includes("TER") ? "TER_WATCHLIST_HIT" : (m.categories.includes("PEP") ? "PEP_WATCHLIST_HIT" : "SANCTIONS_MATCH"),
      severity: m.score >= 85 ? "CRITICAL" : "HIGH",
      category: "SANCTIONS",
      summary: `${m.entity} -> ${m.name} (${m.list}, skor ${m.score})`,
      detail: m.discountReasons.length ? m.discountReasons.join("; ") : (m.matchReason || m.disposition),
    });
  }
  for (const a of ofac50Alerts) {
    triggeringRedFlags.push({
      code: "OFAC_50_PCT_RULE",
      severity: "CRITICAL",
      category: "UBO_SANCTIONS",
      summary: "OFAC %50 Kuralı tetiklendi",
      detail: String(a?.reason || "Yaptırımlı ortaklık payı >= %50"),
    });
  }
  for (const h of adverseHits) {
    triggeringRedFlags.push({
      code: `AMS_${h.eventCode}_${h.stageCode}`,
      severity: h.severity || "MEDIUM",
      category: "ADVERSE_MEDIA",
      summary: `[${h.eventCode} | ${h.stageCode} | ${h.rdcScore}] ${h.title}`,
      detail: `${h.entity} (${h.source})`,
    });
  }
  for (const p of pepMatches) {
    triggeringRedFlags.push({
      code: "PEP_EXPOSURE",
      severity: "HIGH",
      category: "PEP",
      summary: `${p.entity || targetName} — ${p.role || "PEP"}`,
      detail: String(p.reason || p.source || ""),
    });
  }
  if (d.ubo?.ownershipGaps?.length) {
    triggeringRedFlags.push({
      code: "UBO_OWNERSHIP_GAP",
      severity: "HIGH",
      category: "UBO_OPACITY",
      summary: "Açıklanmamış ortaklık payı boşluğu tespit edildi",
      detail: d.ubo.ownershipGaps.map((g) => `${g.entity}: %${g.unaccountedPct}`).join(" | "),
    });
  }
  if (d.ubo?.offshoreNodesInChain?.length) {
    triggeringRedFlags.push({
      code: "OFFSHORE_CHAIN",
      severity: "HIGH",
      category: "JURISDICTION",
      summary: `Ortaklık zincirinde ${d.ubo.offshoreNodesInChain.length} offshore/gizlilik yargı alanı düğümü`,
      detail: d.ubo.offshoreNodesInChain.map((n) => `${n.label || n} (${n.country || "-"})`).join(", "),
    });
  }
  if (jurisdictionFlags.some((f) => f === "FATF_BLACK_LIST" || f === "FATF_GREY_LIST" || f === "HIGH_SANCTIONS_JURISDICTION")) {
    triggeringRedFlags.push({
      code: "HIGH_RISK_JURISDICTION",
      severity: jurisdictionFlags.includes("FATF_BLACK_LIST") ? "CRITICAL" : "HIGH",
      category: "JURISDICTION",
      summary: `Yüksek riskli yargı alanı bayrakları: ${jurisdictionFlags.join(", ")}`,
      detail: String(d.jurisdiction || ""),
    });
  }
  for (const sig of shellSignals) {
    triggeringRedFlags.push({
      code: "SHELL_INDICATOR",
      severity: "MEDIUM",
      category: "CORPORATE_FOOTPRINT",
      summary: String(sig),
      detail: "Kurumsal dijital ayak izi / CorpRecon göstergesi",
    });
  }

  const evidenceTimeline = [
    {
      date: String(d.createdAt || generatedAt),
      source: "TEPEGÖZ AIDD Engine",
      category: "ASSESSMENT",
      summary: `Dossier ${dossierId} oluşturuldu — Skor ${riskScore}/100 (${riskTier}, ${decision || "N/A"}).`,
    },
  ];
  for (const h of adverseHits) {
    evidenceTimeline.push({
      date: h.seenDate || "Bilinmiyor",
      source: h.source,
      category: `AMS/${h.eventCode}`,
      summary: `[${h.eventCode} | ${h.stageCode} | ${h.rdcScore}] ${h.title}`,
    });
  }
  for (const m of sanctionsMatches.filter((x) => !x.suppressedByGoodGuy)) {
    evidenceTimeline.push({
      date: String(d.createdAt || generatedAt),
      source: m.list,
      category: "WATCHLIST",
      summary: `${m.entity}: ${m.name} (skor ${m.score}, durum ${m.disposition})`,
    });
  }

  const lang = normalizeLang(opts.lang);
  const en = lang === "en";
  const sarDisclaimer = en ? SAR_STR_DISCLAIMER_EN : SAR_STR_DISCLAIMER;

  const recommendedEddSteps = Array.isArray(d.eddChecklist) && d.eddChecklist.length
    ? d.eddChecklist.map((it) => ({
        priority: String(it.priority || "P2_STANDARD"),
        action: String(it.action || ""),
        detail: String(it.detail || ""),
      }))
    : [
        {
          priority: riskTier === "CRITICAL" ? "P0_CRITICAL" : "P1_HIGH",
          action: en
            ? "Independent Compliance Officer (MLRO) Review & Document Verification"
            : "Uyum Görevlisi (MLRO) Bağımsız İnceleme ve Belge Doğrulaması",
          detail: en
            ? "Verify corporate registry filings, UBO identification, Source of Wealth/Funds (SoW/SoF), and sanctions records."
            : "Kurumsal sicil, UBO kimlik teyidi, servet/fon kaynağı (SoW/SoF) ve yaptırım kayıtlarını doğrulayın.",
        },
      ];

  const subject = {
    name: targetName,
    jurisdiction: String(d.jurisdiction || d.ubo?.target?.country || ""),
    lei: String(d.lei || d.ubo?.target?.lei || ""),
    registrationNumber: String(d.registrationNumber || ""),
    domain: String(d.domain || d.corporateFootprint?.corpRecon?.domain || ""),
  };

  const riskSummary = {
    riskScore,
    riskTier,
    decision,
    reviewCycleMonths: d.reviewCycleMonths ?? null,
    pillars,
  };

  const narrativeLines = en
    ? [
        `# MASAK / FinCEN SAR-STR Pre-Filing Analytical Draft (${draftId})`,
        "",
        `> **${sarDisclaimer}**`,
        "",
        "## 1. Dossier & Subject Summary",
        `- **Draft ID:** ${draftId}`,
        `- **Dossier ID:** ${dossierId}`,
        `- **Generated At:** ${generatedAt}`,
        `- **SHA-256 Fingerprint:** \`${sha256Fingerprint}\``,
        `- **Subject Entity / Person:** ${subject.name}`,
        `- **Jurisdiction / LEI / Domain:** ${subject.jurisdiction || "-"} | ${subject.lei || "-"} | ${subject.domain || "-"}`,
        `- **Risk Score & Tier:** ${riskScore}/100 (${riskTier}) — Recommended Decision: ${decision || "-"}`,
        "",
        "## 2. Triggering Red Flags",
        ...(triggeringRedFlags.length
          ? triggeringRedFlags.map((rf) => `- **[${rf.severity} · ${rf.code}]** ${rf.summary}${rf.detail ? ` — ${rf.detail}` : ""}`)
          : ["- No critical red flags identified; standard monitoring record."]),
        "",
        "## 3. Evidence Timeline",
        ...evidenceTimeline.map((ev) => `- \`${ev.date}\` [${ev.category} · ${ev.source}] ${ev.summary}`),
        "",
        "## 4. Recommended EDD / Compliance Steps",
        ...recommendedEddSteps.map((st) => `- **[${st.priority}]** ${st.action}${st.detail ? ` — ${st.detail}` : ""}`),
        "",
        "---",
        `*${sarDisclaimer}*`,
      ]
    : [
        `# MASAK / FinCEN SAR-STR Ön Değerlendirme Taslağı (${draftId})`,
        "",
        `> **${sarDisclaimer}**`,
        "",
        "## 1. Dosya & Kimlik Özeti",
        `- **Taslak ID:** ${draftId}`,
        `- **Dossier ID:** ${dossierId}`,
        `- **Oluşturulma:** ${generatedAt}`,
        `- **SHA-256 Parmak İzi:** \`${sha256Fingerprint}\``,
        `- **İncelenen Kurum / Kişi:** ${subject.name}`,
        `- **Yargı Alanı / LEI / Alan Adı:** ${subject.jurisdiction || "-"} | ${subject.lei || "-"} | ${subject.domain || "-"}`,
        `- **Risk Skoru & Seviye:** ${riskScore}/100 (${riskTier}) — Önerilen Karar: ${decision || "-"}`,
        "",
        "## 2. Tetikleyici Kırmızı Bayraklar (Red Flags)",
        ...(triggeringRedFlags.length
          ? triggeringRedFlags.map((rf) => `- **[${rf.severity} · ${rf.code}]** ${rf.summary}${rf.detail ? ` — ${rf.detail}` : ""}`)
          : ["- Kritik kırmızı bayrak tespit edilmedi; standart izleme kaydıdır."]),
        "",
        "## 3. Kanıt Zaman Çizelgesi",
        ...evidenceTimeline.map((ev) => `- \`${ev.date}\` [${ev.category} · ${ev.source}] ${ev.summary}`),
        "",
        "## 4. Önerilen EDD / Uyum Adımları",
        ...recommendedEddSteps.map((st) => `- **[${st.priority}]** ${st.action}${st.detail ? ` — ${st.detail}` : ""}`),
        "",
        "---",
        `*${sarDisclaimer}*`,
      ];

  return {
    draftId,
    dossierId,
    lang,
    generatedAt,
    disclaimer: sarDisclaimer,
    sha256Fingerprint,
    subject,
    riskSummary,
    triggeringRedFlags,
    evidenceTimeline,
    recommendedEddSteps,
    narrativeMarkdown: narrativeLines.join("\n"),
  };
}

function diffByKey(baseArr, currArr, keyFn) {
  const baseMap = new Map();
  for (const item of baseArr) {
    const k = keyFn(item);
    if (k && !baseMap.has(k)) baseMap.set(k, item);
  }
  const currMap = new Map();
  for (const item of currArr) {
    const k = keyFn(item);
    if (k && !currMap.has(k)) currMap.set(k, item);
  }

  const added = [];
  const removed = [];
  let unchangedCount = 0;

  for (const [k, item] of currMap.entries()) {
    if (baseMap.has(k)) unchangedCount += 1;
    else added.push(item);
  }
  for (const [k, item] of baseMap.entries()) {
    if (!currMap.has(k)) removed.push(item);
  }
  return { added, removed, unchangedCount };
}

function diffStringSets(baseList, currList) {
  const norm = (arr) => [...new Set((arr || []).map((v) => String(v || "").trim().toLowerCase()).filter(Boolean))].sort();
  const b = norm(baseList);
  const c = norm(currList);
  const bSet = new Set(b);
  const cSet = new Set(c);
  return {
    added: c.filter((x) => !bSet.has(x)),
    removed: b.filter((x) => !cSet.has(x)),
  };
}

function compareDossiers(baseDossier, currentDossier) {
  const b = baseDossier && typeof baseDossier === "object" ? baseDossier : {};
  const c = currentDossier && typeof currentDossier === "object" ? currentDossier : {};

  const baseMeta = {
    id: normalizeDossierId(b),
    createdAt: String(b.createdAt || ""),
    target: normalizeTargetName(b),
    riskScore: normalizeRiskScore(b),
    riskTier: normalizeRiskTier(b),
  };
  const currentMeta = {
    id: normalizeDossierId(c),
    createdAt: String(c.createdAt || ""),
    target: normalizeTargetName(c),
    riskScore: normalizeRiskScore(c),
    riskTier: normalizeRiskTier(c),
  };

  const scoreDelta = currentMeta.riskScore - baseMeta.riskScore;
  const riskTierChanged = baseMeta.riskTier !== currentMeta.riskTier;
  const riskTierTransition = `${baseMeta.riskTier} -> ${currentMeta.riskTier}`;

  const basePillars = normalizePillars(b);
  const currPillars = normalizePillars(c);
  const pillarDeltas = {};
  for (const pd of PILLAR_DEFS) {
    pillarDeltas[pd.key] = currPillars[pd.key] - basePillars[pd.key];
  }

  const baseSanctions = extractSanctionsMatches(b).filter((m) => !m.suppressedByGoodGuy);
  const currSanctions = extractSanctionsMatches(c).filter((m) => !m.suppressedByGoodGuy);
  const sanctionsDiff = diffByKey(
    baseSanctions,
    currSanctions,
    (m) => `${m.entity.toLowerCase()}|${m.list.toLowerCase()}|${m.id.toLowerCase()}`
  );

  const baseAdverse = extractAdverseHits(b);
  const currAdverse = extractAdverseHits(c);
  const adverseDiff = diffByKey(
    baseAdverse,
    currAdverse,
    (h) => `${h.entity.toLowerCase()}|${h.eventCode.toLowerCase()}|${h.title.trim().toLowerCase()}`
  );

  const baseUbos = extractUbos(b);
  const currUbos = extractUbos(c);
  const uboDiff = diffByKey(baseUbos, currUbos, (u) => u.label.trim().toLowerCase());
  const baseOpacity = toNum(b.ubo?.opacityScore, basePillars.uboTransparency);
  const currOpacity = toNum(c.ubo?.opacityScore, currPillars.uboTransparency);
  const opacityDelta = currOpacity - baseOpacity;
  const opacityChanged = opacityDelta !== 0;

  const baseCr = extractCorpRecon(b);
  const currCr = extractCorpRecon(c);
  const emailDiff = diffStringSets(baseCr?.emails || [], currCr?.emails || []);
  const subDiff = diffStringSets(baseCr?.subdomains || [], currCr?.subdomains || []);
  const hostDiff = diffStringSets(
    (baseCr?.hosts || []).map((h) => h.host || h.url),
    (currCr?.hosts || []).map((h) => h.host || h.url)
  );

  const summaryLines = [];
  const sign = scoreDelta > 0 ? `+${scoreDelta}` : String(scoreDelta);
  summaryLines.push(
    `Risk skoru ${baseMeta.riskScore} -> ${currentMeta.riskScore} (${sign}), seviye: ${riskTierTransition}${riskTierChanged ? " [DEĞİŞTİ]" : ""}.`
  );
  if (sanctionsDiff.added.length || sanctionsDiff.removed.length) {
    summaryLines.push(
      `Yaptırım/Watchlist: +${sanctionsDiff.added.length} yeni, -${sanctionsDiff.removed.length} kaldırılan (${sanctionsDiff.unchangedCount} değişmedi).`
    );
  }
  if (adverseDiff.added.length || adverseDiff.removed.length) {
    summaryLines.push(
      `Olumsuz Basın (AMS): +${adverseDiff.added.length} yeni, -${adverseDiff.removed.length} kaldırılan (${adverseDiff.unchangedCount} değişmedi).`
    );
  }
  if (uboDiff.added.length || uboDiff.removed.length || opacityChanged) {
    summaryLines.push(
      `UBO yapısı: +${uboDiff.added.length} yeni UBO, -${uboDiff.removed.length} çıkarılan UBO, opaklık farkı ${opacityDelta >= 0 ? `+${opacityDelta}` : opacityDelta}.`
    );
  }
  if (
    emailDiff.added.length || emailDiff.removed.length ||
    subDiff.added.length || subDiff.removed.length ||
    hostDiff.added.length || hostDiff.removed.length
  ) {
    summaryLines.push(
      `CorpRecon yüzeyi: e-posta (+${emailDiff.added.length}/-${emailDiff.removed.length}), alt alan (+${subDiff.added.length}/-${subDiff.removed.length}), host (+${hostDiff.added.length}/-${hostDiff.removed.length}).`
    );
  }
  if (summaryLines.length === 1) {
    summaryLines.push("Yaptırım, olumsuz basın, UBO ve CorpRecon bulgularında eklenen/kaldırılan kayıt yok.");
  }

  return {
    base: baseMeta,
    current: currentMeta,
    scoreDelta,
    riskTierChanged,
    riskTierTransition,
    pillarDeltas,
    sanctions: {
      added: sanctionsDiff.added,
      removed: sanctionsDiff.removed,
      unchangedCount: sanctionsDiff.unchangedCount,
    },
    adverseMedia: {
      added: adverseDiff.added,
      removed: adverseDiff.removed,
      unchangedCount: adverseDiff.unchangedCount,
    },
    ubo: {
      addedUbos: uboDiff.added,
      removedUbos: uboDiff.removed,
      opacityChanged,
      opacityDelta,
    },
    corpRecon: {
      addedEmails: emailDiff.added,
      removedEmails: emailDiff.removed,
      addedSubdomains: subDiff.added,
      removedSubdomains: subDiff.removed,
      addedHosts: hostDiff.added,
      removedHosts: hostDiff.removed,
    },
    summaryLines,
  };
}

function _truncateLabel(str, maxLen = 26) {
  const s = String(str ?? "").replace(/\s+/g, " ").trim();
  if (s.length <= maxLen) return s;
  return s.slice(0, Math.max(4, maxLen - 1)) + "…";
}

function renderUboGraphSvg(uboOrDossier, opts = {}) {
  const lang = normalizeLang(opts.lang);
  const en = lang === "en";
  const isDossier = Boolean(uboOrDossier && typeof uboOrDossier === "object" && uboOrDossier.ubo && typeof uboOrDossier.ubo === "object");
  const ubo = isDossier ? uboOrDossier.ubo : (uboOrDossier && typeof uboOrDossier === "object" ? uboOrDossier : {});
  const dossier = isDossier ? uboOrDossier : null;
  const rawNodes = Array.isArray(ubo.nodes) ? ubo.nodes.filter((n) => n && typeof n === "object") : [];
  const rawEdges = Array.isArray(ubo.edges) ? ubo.edges.filter((e) => e && typeof e === "object") : [];

  if (rawNodes.length === 0) {
    const graphLbl = en ? "UBO Ownership Graph" : "UBO Sahiplik Ağı";
    const emptyTitle = escapeHtml(opts.title || (dossier ? `${normalizeTargetName(dossier)} — ${graphLbl}` : graphLbl));
    const emptyMsg = en ? "No UBO / Ownership Nodes Found" : "UBO / Ortaklık Düğümü Bulunamadı";
    const emptySub = en
      ? "The ownership hierarchy renders here once corporate structure or GLEIF/UBO links are supplied."
      : "Ortaklık yapısı veya GLEIF/UBO zinciri sağlandığında sahiplik ağı burada çizilir.";
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 680 180" width="680" height="180" role="img" aria-label="${escapeHtml(graphLbl)}">
  <rect x="0" y="0" width="680" height="180" rx="8" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1"/>
  <text x="340" y="42" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="14" font-weight="700" fill="#0f172a">${emptyTitle}</text>
  <rect x="140" y="68" width="400" height="68" rx="8" fill="#ffffff" stroke="#94a3b8" stroke-dasharray="6,4" stroke-width="1.2"/>
  <text x="340" y="98" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="12" font-weight="600" fill="#475569">${escapeHtml(emptyMsg)}</text>
  <text x="340" y="118" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="10.5" fill="#64748b">${escapeHtml(emptySub)}</text>
</svg>`;
  }

  // Deduplicate and index nodes
  const nodeMap = new Map();
  for (const n of rawNodes) {
    const id = String(n.id || n.label || `node-${nodeMap.size + 1}`);
    if (!nodeMap.has(id)) {
      nodeMap.set(id, {
        id,
        label: String(n.label || n.name || id),
        kind: String(n.kind || "entity").toLowerCase(),
        country: String(n.country || "").toUpperCase(),
        role: String(n.role || ""),
        effectivePct: toNum(n.effectivePct, 0),
        isTarget: Boolean(n.isTarget || (ubo.target && ubo.target.id === id)),
        isPublicListed: Boolean(n.isPublicListed),
        directlySanctioned: Boolean(n.directlySanctioned),
        blockedByOfac50Rule: Boolean(n.blockedByOfac50Rule),
        sanctionsRisk: String(n.sanctionsRisk || n.sanctions?.riskLevel || "CLEAR").toUpperCase(),
      });
    }
  }

  // Filter valid edges
  const edges = [];
  const incoming = new Map();
  const outgoing = new Map();
  for (const id of nodeMap.keys()) {
    incoming.set(id, []);
    outgoing.set(id, []);
  }
  for (const e of rawEdges) {
    const from = String(e.from || "");
    const to = String(e.to || "");
    if (!from || !to || from === to || !nodeMap.has(from) || !nodeMap.has(to)) continue;
    const edgeObj = {
      from,
      to,
      pct: toNum(e.pct, 0),
      controlRights: Array.isArray(e.controlRights) ? e.controlRights.map(String) : [],
      label: String(e.label || ""),
    };
    edges.push(edgeObj);
    incoming.get(to).push(edgeObj);
    outgoing.get(from).push(edgeObj);
  }

  // Identify target node(s)
  let targetId = ubo.target?.id && nodeMap.has(String(ubo.target.id)) ? String(ubo.target.id) : null;
  if (!targetId) {
    for (const n of nodeMap.values()) {
      if (n.isTarget) {
        targetId = n.id;
        break;
      }
    }
  }
  if (!targetId) {
    for (const n of nodeMap.values()) {
      if ((outgoing.get(n.id) || []).length === 0) {
        targetId = n.id;
        break;
      }
    }
  }
  if (!targetId) targetId = [...nodeMap.keys()][0];
  if (nodeMap.has(targetId)) nodeMap.get(targetId).isTarget = true;

  // Compute longest cycle-safe distance to target (reverse traversal along incoming edges)
  const distToTarget = new Map();
  const MAX_DEPTH = 8;
  function dfsDist(currId, depth, visited) {
    const prev = distToTarget.get(currId);
    if (prev === undefined || depth > prev) {
      distToTarget.set(currId, depth);
    }
    if (depth >= MAX_DEPTH) return;
    for (const e of (incoming.get(currId) || [])) {
      if (visited.has(e.from)) continue;
      const nextVisited = new Set(visited);
      nextVisited.add(e.from);
      dfsDist(e.from, depth + 1, nextVisited);
    }
  }
  dfsDist(targetId, 0, new Set([targetId]));

  let maxDist = 0;
  for (const d of distToTarget.values()) {
    if (d > maxDist) maxDist = d;
  }

  // Place nodes into top-down layers: layer 0 = top owners/UBOs, layer maxDist = target
  const layers = new Map();
  for (const n of nodeMap.values()) {
    let layerIdx;
    if (distToTarget.has(n.id)) {
      layerIdx = maxDist - distToTarget.get(n.id);
    } else {
      layerIdx = 0;
    }
    if (!layers.has(layerIdx)) layers.set(layerIdx, []);
    layers.get(layerIdx).push(n);
  }

  const sortedLayerIndices = [...layers.keys()].sort((a, b) => a - b);
  for (const li of sortedLayerIndices) {
    layers.get(li).sort((a, b) => b.effectivePct - a.effectivePct || a.label.localeCompare(b.label));
  }

  // Risk & flag sets for color coding
  const offshoreIds = new Set(
    (Array.isArray(ubo.offshoreNodesInChain) ? ubo.offshoreNodesInChain : [])
      .map((x) => (typeof x === "string" ? x : String(x?.id || x?.label || "")))
      .filter(Boolean)
  );
  const pepNames = new Set(
    extractPepMatches(dossier || {})
      .map((p) => String(p.entity || "").trim().toLowerCase())
      .filter(Boolean)
  );
  const uboIdSet = new Set(
    (Array.isArray(ubo.ubos) ? ubo.ubos : []).map((u) => String(u.id || "")).filter(Boolean)
  );

  function classifyNodeStyle(n) {
    if (n.directlySanctioned || n.blockedByOfac50Rule || n.sanctionsRisk === "EXACT" || n.sanctionsRisk === "STRONG") {
      return {
        fill: "#fef2f2",
        stroke: "#dc2626",
        strokeWidth: "2",
        dash: "",
        badgeBg: "#fee2e2",
        badgeFg: "#991b1b",
        tag: n.directlySanctioned ? "SANCTIONED" : (n.blockedByOfac50Rule ? "OFAC 50%" : "WATCHLIST"),
      };
    }
    if (n.isPublicListed) {
      return {
        fill: "#fefce8",
        stroke: "#ca8a04",
        strokeWidth: "2",
        dash: ' stroke-dasharray="6,3"',
        badgeBg: "#fef08a",
        badgeFg: "#854d0e",
        tag: "LISTED EXEMPT",
      };
    }
    const isOffshore = offshoreIds.has(n.id) || offshoreIds.has(n.label) || aiddUbo.SECRECY_OFFSHORE_CODES.has(n.country);
    const isPep = pepNames.has(n.label.trim().toLowerCase());
    const isNominee = /nominee|shell|trust|foundation/i.test(`${n.role} ${n.kind}`);
    const isOpaqueTarget = n.isTarget && toNum(ubo.opacityScore, 0) >= 60;
    if (isOffshore || isPep || isNominee || n.sanctionsRisk === "POSSIBLE" || isOpaqueTarget) {
      return {
        fill: "#fffbeb",
        stroke: "#d97706",
        strokeWidth: "1.8",
        dash: "",
        badgeBg: "#fef3c7",
        badgeFg: "#92400e",
        tag: isPep ? "PEP" : (isOffshore ? "OFFSHORE" : (n.sanctionsRisk === "POSSIBLE" ? "POSSIBLE HIT" : "HIGH RISK")),
      };
    }
    if (n.kind === "person") {
      return {
        fill: "#eff6ff",
        stroke: "#2563eb",
        strokeWidth: "1.6",
        dash: "",
        badgeBg: "#dbeafe",
        badgeFg: "#1e40af",
        tag: uboIdSet.has(n.id) ? "UBO" : "PERSON",
      };
    }
    return {
      fill: "#f0fdfa",
      stroke: "#0d9488",
      strokeWidth: n.isTarget ? "2.2" : "1.6",
      dash: "",
      badgeBg: "#ccfbf1",
      badgeFg: "#115e59",
      tag: n.isTarget ? "TARGET" : "ENTITY",
    };
  }

  // Layout geometry
  const nodeW = 196;
  const nodeH = 74;
  const gapX = 36;
  const gapY = 68;
  const padX = 30;
  const headerH = 44;
  const legendH = 46;
  const padBottom = 16;

  let maxCols = 1;
  for (const li of sortedLayerIndices) {
    if (layers.get(li).length > maxCols) maxCols = layers.get(li).length;
  }

  const width = Math.max(720, padX * 2 + maxCols * nodeW + Math.max(0, maxCols - 1) * gapX);
  const numLayers = sortedLayerIndices.length;
  const graphH = numLayers * nodeH + Math.max(0, numLayers - 1) * gapY;
  const height = headerH + graphH + legendH + padBottom;

  const coords = new Map();
  sortedLayerIndices.forEach((li, rowIdx) => {
    const rowNodes = layers.get(li);
    const rowW = rowNodes.length * nodeW + Math.max(0, rowNodes.length - 1) * gapX;
    const startX = Math.round((width - rowW) / 2);
    const y = headerH + rowIdx * (nodeH + gapY);
    rowNodes.forEach((n, colIdx) => {
      const x = startX + colIdx * (nodeW + gapX);
      coords.set(n.id, { x, y, cx: x + nodeW / 2, cy: y + nodeH / 2 });
    });
  });

  // Render edges
  const edgeParts = [];
  for (const e of edges) {
    const pFrom = coords.get(e.from);
    const pTo = coords.get(e.to);
    if (!pFrom || !pTo) continue;

    let x1 = pFrom.cx;
    let y1 = pFrom.y + nodeH;
    let x2 = pTo.cx;
    let y2 = pTo.y;
    let pathD;
    let midX;
    let midY;

    if (Math.abs(pFrom.y - pTo.y) < 5) {
      // Same-layer lateral edge
      const dir = pTo.cx >= pFrom.cx ? 1 : -1;
      x1 = dir > 0 ? pFrom.x + nodeW : pFrom.x;
      y1 = pFrom.cy;
      x2 = dir > 0 ? pTo.x : pTo.x + nodeW;
      y2 = pTo.cy;
      const arcY = pFrom.y - 22;
      pathD = `M ${x1} ${y1} Q ${(x1 + x2) / 2} ${arcY} ${x2} ${y2}`;
      midX = (x1 + x2) / 2;
      midY = arcY + 6;
    } else if (pFrom.y > pTo.y) {
      // Upward / cycle back-edge
      y1 = pFrom.y;
      y2 = pTo.y + nodeH;
      const ctrlX = Math.max(pFrom.x, pTo.x) + nodeW + 34;
      pathD = `M ${pFrom.x + nodeW} ${pFrom.cy} C ${ctrlX} ${pFrom.cy}, ${ctrlX} ${pTo.cy}, ${pTo.x + nodeW} ${pTo.cy}`;
      midX = ctrlX - 10;
      midY = (pFrom.cy + pTo.cy) / 2;
    } else {
      const dy = Math.max(24, (y2 - y1) * 0.52);
      pathD = `M ${x1} ${y1} C ${x1} ${y1 + dy}, ${x2} ${y2 - dy}, ${x2} ${y2}`;
      midX = (x1 + x2) / 2;
      midY = (y1 + y2) / 2;
    }

    const tags = [];
    if (e.pct > 0) tags.push(`${Math.round(e.pct * 100) / 100}%`);
    for (const cr of e.controlRights) {
      if (cr === "voting") tags.push("voting");
      else if (cr === "board_control") tags.push("board");
      else if (cr) tags.push(cr);
    }
    if (e.label && !tags.length) tags.push(e.label);
    const edgeLabel = _truncateLabel(tags.join(" · ") || "control", 24);
    const pillW = Math.max(44, edgeLabel.length * 6.4 + 14);
    const isDangerEdge = nodeMap.get(e.from)?.directlySanctioned || nodeMap.get(e.from)?.blockedByOfac50Rule;
    const strokeCol = isDangerEdge ? "#dc2626" : "#64748b";

    edgeParts.push(
      `  <g class="ubo-edge">
    <path d="${pathD}" fill="none" stroke="${strokeCol}" stroke-width="${isDangerEdge ? "2" : "1.5"}" marker-end="url(#${isDangerEdge ? "ubo-arrow-red" : "ubo-arrow"})"/>
    <rect x="${Math.round(midX - pillW / 2)}" y="${Math.round(midY - 10)}" width="${Math.round(pillW)}" height="20" rx="10" fill="#ffffff" stroke="${strokeCol}" stroke-width="1"/>
    <text x="${Math.round(midX)}" y="${Math.round(midY + 3.5)}" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="10" font-weight="700" fill="${isDangerEdge ? "#991b1b" : "#1e293b"}">${escapeHtml(edgeLabel)}</text>
  </g>`
    );
  }

  // Render nodes
  const nodeParts = [];
  for (const n of nodeMap.values()) {
    const pos = coords.get(n.id);
    if (!pos) continue;
    const st = classifyNodeStyle(n);
    const nameTxt = escapeHtml(_truncateLabel(n.label, 24));
    const subParts = [];
    if (n.country) subParts.push(n.country);
    subParts.push(
      en
        ? (n.kind === "person" ? "Natural Person" : (n.isTarget ? "Target Entity" : "Legal Entity"))
        : (n.kind === "person" ? "Gerçek Kişi" : (n.isTarget ? "Hedef Kurum" : "Tüzel Kişi"))
    );
    if (!n.isTarget && n.effectivePct > 0) {
      const pctVal = Math.round(n.effectivePct * 100) / 100;
      subParts.push(en ? `Effective ${pctVal}%` : `Efektif %${pctVal}`);
    }
    const subTxt = escapeHtml(_truncateLabel(subParts.join(" · "), 30));
    const tagTxt = escapeHtml(st.tag);
    const tagW = Math.max(46, st.tag.length * 6.2 + 12);

    nodeParts.push(
      `  <g class="ubo-node">
    <rect x="${pos.x}" y="${pos.y}" width="${nodeW}" height="${nodeH}" rx="8" fill="${st.fill}" stroke="${st.stroke}" stroke-width="${st.strokeWidth}"${st.dash}/>
    <rect x="${pos.x + 10}" y="${pos.y + 8}" width="${Math.round(tagW)}" height="16" rx="4" fill="${st.badgeBg}"/>
    <text x="${pos.x + 10 + Math.round(tagW / 2)}" y="${pos.y + 19.5}" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="9" font-weight="700" fill="${st.badgeFg}">${tagTxt}</text>
    <text x="${pos.x + 10}" y="${pos.y + 42}" font-family="Segoe UI, Arial, sans-serif" font-size="12" font-weight="700" fill="#0f172a">${nameTxt}</text>
    <text x="${pos.x + 10}" y="${pos.y + 60}" font-family="Segoe UI, Arial, sans-serif" font-size="10" fill="#475569">${subTxt}</text>
  </g>`
    );
  }

  const titleStr = escapeHtml(
    opts.title ||
      (en
        ? `UBO Ownership Graph — ${nodeMap.get(targetId)?.label || normalizeTargetName(dossier || {})} (${nodeMap.size} nodes, ${edges.length} edges)`
        : `UBO Sahiplik Ağı — ${nodeMap.get(targetId)?.label || normalizeTargetName(dossier || {})} (${nodeMap.size} düğüm, ${edges.length} bağ)`)
  );
  const legendY = headerH + graphH + 22;
  const leg = en
    ? ["Sanctioned / OFAC 50%", "PEP / Offshore / Risk", "Public Listed Exempt", "Person / UBO", "Clean Entity"]
    : ["Yaptırım / OFAC %50", "PEP / Offshore / Riskli", "Halka Açık Muaf", "Gerçek Kişi / UBO", "Temiz Kurum"];

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="${titleStr}">
  <defs>
    <marker id="ubo-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b"/>
    </marker>
    <marker id="ubo-arrow-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#dc2626"/>
    </marker>
  </defs>
  <rect x="0" y="0" width="${width}" height="${height}" rx="8" fill="#f8fafc" stroke="#e2e8f0" stroke-width="1"/>
  <text x="${Math.round(width / 2)}" y="26" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="13.5" font-weight="700" fill="#0f172a">${titleStr}</text>
${edgeParts.join("\n")}
${nodeParts.join("\n")}
  <g class="ubo-legend">
    <line x1="20" y1="${legendY - 12}" x2="${width - 20}" y2="${legendY - 12}" stroke="#e2e8f0" stroke-width="1"/>
    <rect x="24" y="${legendY}" width="12" height="12" rx="3" fill="#fef2f2" stroke="#dc2626" stroke-width="1.6"/>
    <text x="42" y="${legendY + 10}" font-family="Segoe UI, Arial, sans-serif" font-size="10.5" fill="#334155">${leg[0]}</text>
    <rect x="172" y="${legendY}" width="12" height="12" rx="3" fill="#fffbeb" stroke="#d97706" stroke-width="1.6"/>
    <text x="190" y="${legendY + 10}" font-family="Segoe UI, Arial, sans-serif" font-size="10.5" fill="#334155">${leg[1]}</text>
    <rect x="330" y="${legendY}" width="12" height="12" rx="3" fill="#fefce8" stroke="#ca8a04" stroke-width="1.6" stroke-dasharray="3,2"/>
    <text x="348" y="${legendY + 10}" font-family="Segoe UI, Arial, sans-serif" font-size="10.5" fill="#334155">${leg[2]}</text>
    <rect x="462" y="${legendY}" width="12" height="12" rx="3" fill="#eff6ff" stroke="#2563eb" stroke-width="1.6"/>
    <text x="480" y="${legendY + 10}" font-family="Segoe UI, Arial, sans-serif" font-size="10.5" fill="#334155">${leg[3]}</text>
    <rect x="598" y="${legendY}" width="12" height="12" rx="3" fill="#f0fdfa" stroke="#0d9488" stroke-width="1.6"/>
    <text x="616" y="${legendY + 10}" font-family="Segoe UI, Arial, sans-serif" font-size="10.5" fill="#334155">${leg[4]}</text>
  </g>
</svg>`;
}

function _makePdfError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function _setPdfRunnerForTests(fn) {
  _pdfRunnerOverride = typeof fn === "function" ? fn : null;
}

async function renderExecutivePdfBuffer(dossier, opts = {}) {
  const d = dossier && typeof dossier === "object" ? dossier : null;
  if (!d) {
    throw _makePdfError("PDF_INVALID_INPUT", "PDF üretimi için geçerli bir dosya (dossier) nesnesi gereklidir.");
  }

  const lang = normalizeLang(opts.lang);
  const payloadObj = {
    ...d,
    _exportLang: lang,
    ...(opts.ledger && typeof opts.ledger === "object" ? { _ledger: opts.ledger } : {}),
  };

  const injectedRunner = typeof opts.pdfRunner === "function" ? opts.pdfRunner : _pdfRunnerOverride;
  if (injectedRunner) {
    const out = await injectedRunner(payloadObj, { ...opts, lang });
    if (!Buffer.isBuffer(out) || out.length < 16 || !out.subarray(0, 5).equals(Buffer.from("%PDF-"))) {
      throw _makePdfError("PDF_INVALID_OUTPUT", "PDF üretici geçerli bir %PDF- ikili çıktısı döndürmedi.");
    }
    return out;
  }

  let payloadStr;
  try {
    payloadStr = JSON.stringify(payloadObj);
  } catch (err) {
    throw _makePdfError("PDF_INVALID_INPUT", `JSON serileştirme hatası: ${err.message}`);
  }
  const payloadBuf = Buffer.from(payloadStr, "utf8");
  if (payloadBuf.length > MAX_PDF_INPUT_BYTES) {
    throw _makePdfError("PDF_INVALID_INPUT", "PDF girdi boyutu 2 MB sınırını aşıyor.");
  }

  const timeoutMs = Math.max(5000, Math.min(45000, Number(opts.timeoutMs) || 35000));
  const pythonBin = String(opts.pythonBin || process.env.TEPEGOZ_PYTHON || "python");
  const workerPath = path.join(__dirname, "aidd-pdf-worker.py");
  const spawnFn = typeof opts.spawnImpl === "function" ? opts.spawnImpl : spawn;

  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err, buf) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err);
      else resolve(buf);
    };

    let child;
    try {
      child = spawnFn(pythonBin, [workerPath], {
        stdio: ["pipe", "pipe", "pipe"],
        shell: false,
        windowsHide: true,
        env: buildMinimalPdfPythonEnv(process.env),
      });
    } catch (err) {
      const code = err && err.code === "ENOENT" ? "PDF_UNAVAILABLE" : "PDF_INVALID_OUTPUT";
      return finish(_makePdfError(code, `PDF worker başlatılamadı: ${err.message}`));
    }

    const stdoutChunks = [];
    const stderrChunks = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;

    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore kill error
      }
      finish(_makePdfError("PDF_TIMEOUT", `PDF oluşturma ${timeoutMs}ms zaman aşımına uğradı.`));
    }, timeoutMs);

    child.stdout.on("data", (chunk) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      stdoutBytes += buf.length;
      if (stdoutBytes > MAX_PDF_OUTPUT_BYTES) {
        try {
          child.kill("SIGKILL");
        } catch {
          // ignore kill error
        }
        finish(_makePdfError("PDF_INVALID_OUTPUT", "PDF çıktısı 16 MB güvenlik sınırını aştı."));
        return;
      }
      stdoutChunks.push(buf);
    });
    child.stderr.on("data", (chunk) => {
      if (stderrBytes >= MAX_PDF_STDERR_BYTES) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      const remaining = MAX_PDF_STDERR_BYTES - stderrBytes;
      const slice = buf.length > remaining ? buf.subarray(0, remaining) : buf;
      stderrBytes += slice.length;
      stderrChunks.push(slice);
    });

    child.on("error", (err) => {
      const code = err && err.code === "ENOENT" ? "PDF_UNAVAILABLE" : "PDF_INVALID_OUTPUT";
      finish(_makePdfError(code, `PDF worker hatası: ${err.message}`));
    });

    child.on("close", (exitCode) => {
      const stderrText = Buffer.concat(stderrChunks).toString("utf8").trim().slice(0, 300);
      if (exitCode === 3) {
        return finish(_makePdfError("PDF_UNAVAILABLE", stderrText || "PDF worker bağımlılığı (reportlab) kurulu değil."));
      }
      if (exitCode === 2) {
        return finish(_makePdfError("PDF_INVALID_INPUT", stderrText || "PDF worker girdiyi reddetti."));
      }
      if (exitCode !== 0) {
        return finish(_makePdfError("PDF_INVALID_OUTPUT", stderrText || `PDF worker çıkış kodu: ${exitCode}`));
      }
      const pdfBuf = Buffer.concat(stdoutChunks);
      if (pdfBuf.length < 16 || !pdfBuf.subarray(0, 5).equals(Buffer.from("%PDF-"))) {
        return finish(_makePdfError("PDF_INVALID_OUTPUT", "PDF worker çıktısı %PDF- başlığı içermiyor."));
      }
      finish(null, pdfBuf);
    });

    child.stdin.on("error", () => {
      // handled by close/error
    });
    child.stdin.end(payloadBuf);
  });
}

module.exports = {
  SAR_STR_DISCLAIMER,
  SAR_STR_DISCLAIMER_EN,
  EXECUTIVE_DISCLAIMER,
  EXECUTIVE_DISCLAIMER_EN,
  VALID_EXPORT_LANGS,
  normalizeLang,
  escapeHtml,
  sanitizeSafeUrl,
  computeDossierFingerprint,
  renderExecutiveHtmlReport,
  renderUboGraphSvg,
  renderExecutivePdfBuffer,
  buildMinimalPdfPythonEnv,
  MAX_PDF_OUTPUT_BYTES,
  MAX_PDF_STDERR_BYTES,
  _setPdfRunnerForTests,
  buildBodsPackage,
  buildSarStrDraft,
  compareDossiers,
};
