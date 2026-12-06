"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { spawn } = require("child_process");
const osintLive = require("./osint-live");
const osintProfiler = require("./osint-profiler");
const agentReachKb = require("./agent-reach-kb");
const { sealSecret, unsealSecret, isDpapiAvailable } = require("../core/dpapi-vault");
const { readJson, writeJsonAtomic } = require("../core/storage");

const WORKER_PATH = path.resolve(__dirname, "osint-deep-worker.py");
const SCRIPTS_DIR = path.join(os.homedir(), "AppData", "Roaming", "Python", "Python312", "Scripts");
const GO_BIN_DIRS = [
  path.join(os.homedir(), "go", "bin", "bin"),
  path.join(os.homedir(), "go", "bin"),
];
const TOOLS_BIN_DIR = path.resolve(__dirname, "../../tools/bin");
const BLACKBIRD_SCRIPT = path.resolve(__dirname, "../../tools/blackbird/blackbird.py");
const DEFAULT_DATA_DIR = path.resolve(__dirname, "../../data");
const PYTHON_ENV_KEYS = [
  "SystemRoot",
  "WINDIR",
  "TEMP",
  "TMP",
  "LOCALAPPDATA",
  "APPDATA",
  "USERPROFILE",
  "HOME",
  "PATH",
  "PATHEXT",
  "ComSpec",
  "PYTHONIOENCODING",
  "PYTHONUTF8",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
];

function buildMinimalPythonEnv(sourceEnv = process.env) {
  const env = { PYTHONIOENCODING: "utf-8", PYTHONUTF8: "1" };
  for (const key of PYTHON_ENV_KEYS) {
    if (typeof sourceEnv?.[key] === "string" && sourceEnv[key]) {
      env[key] = sourceEnv[key];
    }
  }
  return env;
}

const MAX_CONCURRENT_JOBS = 2;
const JOB_TIMEOUT_MS = 180_000;
const JOB_TTL_MS = 30 * 60_000;
const MAX_SAVED_CASES = 30;

const VALID_API_KEY_PROVIDERS = new Set([
  "hibp",
  "emailrep",
  "hunter",
  "shodan",
  "virustotal",
  "opensanctions",
  "companies_house",
  "opencorporates",
]);

const SPAM_DOMAINS = new Set([
  "isimatlasi.com",
  "first-name.net",
  "babynames.com",
  "isimlerinanlamlari.com",
  "meaning-of-names.com",
  "behindthename.com",
]);

const jobs = new Map();

function asciiFold(text) {
  return String(text || "")
    .toLowerCase()
    .replace(/ı/g, "i")
    .replace(/İ/g, "i")
    .replace(/ş/g, "s")
    .replace(/ğ/g, "g")
    .replace(/ü/g, "u")
    .replace(/ö/g, "o")
    .replace(/ç/g, "c")
    .replace(/[^a-z0-9._\s-]/g, " ")
    .trim();
}

function extractCandidateHandles(target, type) {
  const clean = String(target || "").trim().replace(/^@+/, "");
  if (type === "username") {
    return { primary: clean || null, secondary: null };
  }
  if (type === "email" && clean.includes("@")) {
    const local = clean.split("@")[0].split("+")[0].trim();
    const normalized = local.replace(/[^a-zA-Z0-9_.-]/g, "");
    const stripped = normalized.replace(/\d+$/, "");
    const secondary = stripped.length >= 5 && stripped.toLowerCase() !== normalized.toLowerCase() ? stripped : null;
    return { primary: normalized || null, secondary };
  }
  if (type === "query") {
    const parts = clean.split(/\s+/).filter(Boolean);
    if (parts.length >= 1 && parts.length <= 2) {
      const joined = parts.join("").replace(/[^a-zA-Z0-9_.-]/g, "").toLowerCase();
      if (joined.length >= 4) return { primary: joined, secondary: null };
    }
  }
  return { primary: null, secondary: null };
}

function detectNameCollision(targetHandleOrName, candidateFullname) {
  const full = asciiFold(candidateFullname);
  if (!full) return { conflict: false, corroborated: false };
  const targetNorm = asciiFold(targetHandleOrName).replace(/[^a-z0-9]/g, "");
  if (!targetNorm || targetNorm.length < 4) return { conflict: false, corroborated: false };

  const words = full.split(/\s+/).filter((w) => w.length >= 3 && !/^(md|dr|phd|mr|ms|tr|the|and)$/.test(w));
  if (words.length < 2) {
    return { conflict: false, corroborated: words.length === 1 && targetNorm.includes(words[0]) };
  }

  let matchedWords = 0;
  let mismatchedWords = 0;
  for (const w of words) {
    if (targetNorm.includes(w)) matchedWords += 1;
    else mismatchedWords += 1;
  }

  if (matchedWords >= 2 && mismatchedWords === 0) {
    return { conflict: false, corroborated: true };
  }
  if (matchedWords >= 1 && mismatchedWords >= 1) {
    return { conflict: true, corroborated: false };
  }
  return { conflict: false, corroborated: false };
}

function correlateTruthFindings({ target, type, baseResult, deep }) {
  const verified = [];
  const probable = [];
  const collision = [];
  const seenKeys = new Set();

  const pushUnique = (bucket, item) => {
    const key = `${item.kind || "item"}:${String(item.platform || item.label || "").toLowerCase()}:${String(item.url || item.detail || "")}`;
    if (seenKeys.has(key)) return;
    seenKeys.add(key);
    bucket.push(item);
  };

  const baseData = baseResult?.data && typeof baseResult.data === "object" ? baseResult.data : {};
  const handles = deep?.candidateHandles || extractCandidateHandles(target, type);
  const compareBase = handles.primary || target;

  const avatarMatchedSites = new Set();
  for (const m of Array.isArray(deep?.avatar_hash?.matches) ? deep.avatar_hash.matches : []) {
    if (m?.siteA) avatarMatchedSites.add(String(m.siteA).toLowerCase());
    if (m?.siteB) avatarMatchedSites.add(String(m.siteB).toLowerCase());
  }

  const scrapedByUrl = new Map();
  for (const pg of Array.isArray(deep?.deep_scrape?.pages) ? deep.deep_scrape.pages : []) {
    if (pg?.url) scrapedByUrl.set(pg.url, pg);
  }

  if (type === "email") {
    if (baseData.gravatar?.found) {
      pushUnique(verified, {
        kind: "profile",
        source: "Gravatar",
        platform: "Gravatar",
        label: baseData.gravatar.displayName || target,
        detail: "E-posta MD5/SHA256 profili doğrulandı",
        url: baseData.gravatar.profileUrl || null,
      });
    }
    if (baseData.pgp?.found) {
      pushUnique(verified, {
        kind: "crypto",
        source: "OpenPGP",
        platform: "OpenPGP",
        label: target,
        detail: "keys.openpgp.org üzerinde açık PGP anahtarı",
        url: `https://keys.openpgp.org/search?q=${encodeURIComponent(target)}`,
      });
    }
    for (const b of Array.isArray(baseData.breaches?.breaches) ? baseData.breaches.breaches : []) {
      pushUnique(verified, {
        kind: "breach",
        source: "XposedOrNot",
        platform: "XposedOrNot",
        label: String(b),
        detail: "Veri ihlali kaydı",
      });
    }
  }

  if (type === "username" && Array.isArray(baseData.platforms)) {
    for (const p of baseData.platforms) {
      if (!p?.found) continue;
      const check = detectNameCollision(compareBase, p.meta?.name || p.details);
      const item = {
        kind: "profile",
        source: "TEPEGOZ-Fast",
        platform: p.platform,
        label: p.meta?.name || p.details || p.platform,
        detail: [p.details, p.meta?.location, p.meta?.bio].filter(Boolean).join(" · ") || "Açık kullanıcı profili",
        url: p.url || null,
      };
      if (check.conflict) {
        item.reason = `Farklı isim/soyisim çakışması (${p.meta?.name || p.details})`;
        pushUnique(collision, item);
      } else {
        pushUnique(probable, item);
      }
    }
  }

  if (deep && typeof deep === "object") {
    if (deep.phone?.ok && deep.phone.valid) {
      pushUnique(verified, {
        kind: "phone",
        source: "PhoneNumbers",
        platform: deep.phone.regionCode || "TEL",
        label: deep.phone.e164 || target,
        detail: [deep.phone.location, deep.phone.carrier, deep.phone.numberType].filter(Boolean).join(" · "),
        url: deep.phone.whatsappUrl || null,
      });
    }

    for (const h of Array.isArray(deep.holehe?.exists) ? deep.holehe.exists : []) {
      const hints = [];
      if (h.emailrecovery) hints.push(`Kurtarma: ${h.emailrecovery}`);
      if (h.phoneNumber) hints.push(`Tel: ${h.phoneNumber}`);
      pushUnique(verified, {
        kind: "account",
        source: "Holehe",
        platform: h.name || h.domain || "Site",
        domain: h.domain || "",
        label: h.name || h.domain,
        detail: hints.length ? hints.join(" · ") : "E-posta ile kayıtlı hesap doğrulandı",
        url: h.domain ? `https://${h.domain}` : null,
      });
    }

    if (deep.ghunt && (deep.ghunt.gaiaId || deep.ghunt.name || deep.ghunt.publicCalendar?.found)) {
      const cal = deep.ghunt.publicCalendar || {};
      pushUnique(verified, {
        kind: "google",
        source: "GHunt",
        platform: "Google Account",
        label: deep.ghunt.name || deep.ghunt.gaiaId || target,
        detail: [
          deep.ghunt.gaiaId ? `Gaia: ${deep.ghunt.gaiaId}` : null,
          cal.found ? `Açık Takvim: ${cal.eventCount || 0} etkinlik (${cal.timezone || "UTC"})` : null,
        ].filter(Boolean).join(" · ") || "Google profil izi",
        url: cal.icsUrl || null,
      });
    }

    if (deep.leakcheck?.found) {
      for (const s of Array.isArray(deep.leakcheck.sources) ? deep.leakcheck.sources : []) {
        pushUnique(verified, {
          kind: "breach",
          source: "LeakCheck",
          platform: s.name || "Sızıntı",
          label: `${s.name || "Kayıt"}${s.date ? " (" + s.date + ")" : ""}`,
          detail: `Alanlar: ${(deep.leakcheck.fields || []).join(", ") || "E-posta"}`,
        });
      }
      if (!deep.leakcheck.sources?.length) {
        pushUnique(verified, {
          kind: "breach",
          source: "LeakCheck",
          platform: "LeakCheck",
          label: target,
          detail: `${deep.leakcheck.count || 1} sızıntı eşleşmesi`,
        });
      }
    }

    for (const st of Array.isArray(deep.hudsonrock?.stealers) ? deep.hudsonrock.stealers : []) {
      pushUnique(verified, {
        kind: "infostealer",
        source: "HudsonRock",
        platform: "Infostealer Log",
        label: st.computerName || st.ip || "Cihaz",
        detail: [st.os, st.dateCompromised ? String(st.dateCompromised).slice(0, 10) : null, (st.topLogins || []).slice(0, 3).join(", ")].filter(Boolean).join(" · "),
      });
    }

    for (const g of Array.isArray(deep.dorks?.githubEmailHits) ? deep.dorks.githubEmailHits : []) {
      pushUnique(verified, {
        kind: "code",
        source: "GitHub-Email",
        platform: "GitHub",
        label: g.login || g.repo || target,
        detail: g.kind === "commit" ? `Public commit e-postası (${g.repo || "repo"})` : "E-posta ile eşleşen GitHub hesabı",
        url: g.url || null,
      });
    }

    for (const f of Array.isArray(deep.pro_intel?.findings) ? deep.pro_intel.findings : []) {
      pushUnique(verified, {
        kind: "pro",
        source: f.provider || "ProAPI",
        platform: f.provider || "Pro",
        label: f.label || target,
        detail: f.detail || "",
      });
    }

    for (const d of Array.isArray(deep.dorks?.items) ? deep.dorks.items : []) {
      pushUnique(type === "email" ? verified : probable, {
        kind: "web",
        source: "Web-Dork",
        platform: d.host || "Web",
        label: d.title || d.url,
        detail: d.snippet || "Tam eşleşen indeks sonucu",
        url: d.url || null,
      });
    }

    for (const ex of Array.isArray(deep.exa_dorks?.items) ? deep.exa_dorks.items : []) {
      const check = detectNameCollision(compareBase, ex.title);
      const item = {
        kind: "web",
        source: "Exa-Dork",
        platform: ex.host || "Exa",
        label: ex.title || ex.url,
        detail: ex.text ? String(ex.text).slice(0, 140) : "Anlamsal dork eşleşmesi",
        url: ex.url || null,
      };
      if (check.conflict) {
        item.reason = `Exa arama sonucu farklı kişi/isim (${ex.title || "?"})`;
        pushUnique(collision, item);
      } else {
        pushUnique(probable, item);
      }
    }

    for (const lh of Array.isArray(deep.subfinder_httpx?.liveHosts) ? deep.subfinder_httpx.liveHosts : []) {
      pushUnique(verified, {
        kind: "infra",
        source: "Subfinder+HTTPX",
        platform: lh.host || lh.url,
        label: lh.title || lh.url,
        detail: `HTTP ${lh.statusCode || "-"} ${(lh.tech || []).slice(0, 3).join(", ")}`.trim(),
        url: lh.url || null,
      });
    }

    if (deep.corp_recon && deep.corp_recon.ok) {
      const cr = deep.corp_recon;
      for (const h of (Array.isArray(cr.hosts) ? cr.hosts : []).slice(0, 12)) {
        pushUnique(verified, {
          kind: "infra",
          source: "CorpRecon",
          platform: h.host || h.url || cr.domain,
          label: h.title || h.url || h.host,
          detail: `HTTP ${h.statusCode || "-"} ${(h.tech || []).slice(0, 3).join(", ")}`.trim(),
          url: h.url || null,
        });
      }
      for (const em of (Array.isArray(cr.emails) ? cr.emails : []).slice(0, 10)) {
        pushUnique(verified, {
          kind: "email",
          source: "CorpRecon",
          platform: cr.domain || "Domain",
          label: em,
          detail: `Kurumsal OSINT keşfi (${(cr.tools_used || []).join(", ") || "pasif"})`,
          url: null,
        });
      }
      const dnsIntel = cr.dns_intel || {};
      if (
        (dnsIntel.mx && dnsIntel.mx.length) ||
        (dnsIntel.spf && dnsIntel.spf.length) ||
        (dnsIntel.dmarc && dnsIntel.dmarc.length) ||
        (dnsIntel.txt_providers && dnsIntel.txt_providers.length)
      ) {
        pushUnique(verified, {
          kind: "infra",
          source: "CorpRecon",
          platform: `${cr.domain || "Domain"} DNS`,
          label: (dnsIntel.txt_providers || []).join(", ") || "DNS / E-posta Altyapısı",
          detail: `MX:${(dnsIntel.mx || []).length} SPF:${(dnsIntel.spf || []).length ? "Var" : "Yok"} DMARC:${(dnsIntel.dmarc || []).length ? "Var" : "Yok"}`,
          url: null,
        });
      }
    }

    for (const soc of Array.isArray(deep.deep_scrape?.discoveredSocialLinks) ? deep.deep_scrape.discoveredSocialLinks : []) {
      pushUnique(probable, {
        kind: "social_hop2",
        source: "2.Katman-Kazıma",
        platform: soc.host || "Sosyal",
        label: `${soc.fromSite} -> ${soc.host}`,
        detail: "Profil sayfası içinden çıkartılan dış sosyal bağlantı",
        url: soc.url || null,
      });
    }

    for (const mc of Array.isArray(deep.maigret?.claimed) ? deep.maigret.claimed : []) {
      const check = detectNameCollision(compareBase, mc.fullname);
      const isSecondary = mc.sourceHandle === "secondary";
      const scraped = mc.url ? scrapedByUrl.get(mc.url) : null;
      const avatarBoost = avatarMatchedSites.has(String(mc.site || "").toLowerCase());
      const detailParts = [
        scraped?.description || mc.bio,
        mc.location,
        avatarBoost ? "Avatar pHash Eşleşmesi" : null,
        Array.isArray(mc.tags) && mc.tags.length ? mc.tags.slice(0, 3).join(", ") : null,
      ].filter(Boolean);
      const item = {
        kind: "profile",
        source: avatarBoost ? "Maigret+Avatar" : "Maigret",
        platform: mc.site,
        label: mc.fullname || mc.username || mc.handle || mc.site,
        detail: detailParts.join(" · ") || `${mc.handle} kullanıcı adı`,
        url: mc.url || null,
        handle: mc.handle,
      };
      if (check.conflict || (isSecondary && !check.corroborated && !avatarBoost && mc.fullname)) {
        item.reason = isSecondary
          ? `Farklı handle (${mc.handle}) ve isim (${mc.fullname || "?"}) — başka kişi olabilir`
          : `Farklı soyisim çakışması (${mc.fullname})`;
        pushUnique(collision, item);
      } else {
        if (isSecondary && !avatarBoost) {
          item.reason = `İkincil handle (${mc.handle}) eşleşmesi — çapraz kontrol önerilir`;
        }
        pushUnique(probable, item);
      }
    }

    for (const sh of Array.isArray(deep.sherlock?.found) ? deep.sherlock.found : []) {
      const scraped = sh.url ? scrapedByUrl.get(sh.url) : null;
      pushUnique(probable, {
        kind: "profile",
        source: "Sherlock",
        platform: sh.site,
        label: sh.handle || sh.site,
        detail: scraped?.description || scraped?.title || `${sh.handle} (Sherlock çapraz doğrulaması)`,
        url: sh.url || null,
        handle: sh.handle,
      });
    }

    for (const bb of Array.isArray(deep.blackbird?.found) ? deep.blackbird.found : []) {
      const item = {
        kind: type === "email" ? "account" : "profile",
        source: "Blackbird",
        platform: bb.site || "Blackbird",
        label: bb.site || target,
        detail: "Blackbird 600+ site eşleşmesi",
        url: bb.url || null,
      };
      pushUnique(type === "email" ? verified : probable, item);
    }

    for (const ss of Array.isArray(deep.socialscan?.found) ? deep.socialscan.found : []) {
      pushUnique(type === "email" ? verified : probable, {
        kind: type === "email" ? "account" : "profile",
        source: "SocialScan",
        platform: ss.platform || "SocialScan",
        label: ss.platform || target,
        detail: ss.message || "Hesap doğrulaması",
        url: ss.url || null,
      });
    }

    for (const sa of Array.isArray(deep.social_analyzer?.found) ? deep.social_analyzer.found : []) {
      const check = detectNameCollision(compareBase, sa.title);
      const item = {
        kind: "profile",
        source: "SocialAnalyzer",
        platform: sa.site || "Web",
        label: sa.title || sa.site,
        detail: `Skor: ${sa.rate || "-"} · Hibrit profil taraması`,
        url: sa.url || null,
      };
      if (check.conflict) {
        item.reason = `Farklı isim çakışması (${sa.title})`;
        pushUnique(collision, item);
      } else {
        pushUnique(probable, item);
      }
    }

    for (const mh of Array.isArray(deep.mosint?.hits) ? deep.mosint.hits : []) {
      pushUnique(verified, {
        kind: "email_intel",
        source: "Mosint",
        platform: "Mosint",
        label: String(mh),
        detail: "Go Mosint v3 istihbaratı",
      });
    }

    if (deep.phone_deep) {
      for (const ig of Array.isArray(deep.phone_deep.ignorantHits) ? deep.phone_deep.ignorantHits : []) {
        pushUnique(verified, {
          kind: "phone_account",
          source: "Ignorant",
          platform: ig.replace(/^\[[^\]]+\]\s*/, "").slice(0, 40),
          label: target,
          detail: ig,
        });
      }
    }

    if (deep.domain_arsenal) {
      const da = deep.domain_arsenal;
      if (da.tls?.cn || da.tls?.san?.length) {
        pushUnique(verified, {
          kind: "tls",
          source: "TLSX",
          platform: "TLS/JARM",
          label: da.tls.cn || target,
          detail: `${(da.tls.san || []).length} SAN · Org=${(da.tls.org || []).join(", ") || "-"} · JARM=${da.tls.jarm || "-"}`,
        });
      }
      for (const rec of Array.isArray(da.dnsxRecords) ? da.dnsxRecords.slice(0, 12) : []) {
        pushUnique(verified, {
          kind: "dnsx",
          source: "DNSX",
          platform: rec.host || target,
          label: (rec.a || []).join(", ") || (rec.cname || []).join(", ") || "Çözümlendi",
          detail: [rec.cdn ? `CDN=${rec.cdn}` : null, rec.asn ? `ASN=${rec.asn}` : null].filter(Boolean).join(" · ") || "DNSX canlı kayıt",
        });
      }
      if (Array.isArray(da.gauUrls) && da.gauUrls.length) {
        pushUnique(probable, {
          kind: "archive",
          source: "GAU",
          platform: "Tarihsel URL Havuzu",
          label: `${da.gauUrls.length} tarihsel endpoint`,
          detail: da.gauUrls.slice(0, 3).join(" | "),
        });
      }
    }

    if (deep.web_check?.ok) {
      const wc = deep.web_check;
      pushUnique(verified, {
        kind: "webcheck",
        source: "Web-Check",
        platform: "HTTP Güvenlik Başlıkları",
        label: `HTTP ${wc.statusCode} · ${wc.securityGrade || "-"}`,
        detail: `Mevcut: ${(wc.presentHeaders || []).join(", ") || "Yok"} · Eksik: ${(wc.missingHeaders || []).join(", ") || "Yok"}`,
        url: wc.finalUrl || null,
      });
    }
  }

  return { verified, probable, collision };
}

function buildOpsecAlerts({ target, baseResult, deep }) {
  const alerts = [];
  if (deep?.web_check?.ok && Array.isArray(deep.web_check.missingHeaders) && deep.web_check.missingHeaders.length >= 3) {
    alerts.push({
      severity: "MEDIUM",
      title: "Eksik HTTP Güvenlik Başlıkları (Web-Check)",
      detail: `${target} yanıtında ${deep.web_check.missingHeaders.length} güvenlik başlığı eksik: ${deep.web_check.missingHeaders.join(", ")}.`,
    });
  }
  const cal = deep?.ghunt?.publicCalendar;
  if (cal?.found) {
    alerts.push({
      severity: "HIGH",
      title: "Herkese Açık Google Takvim Tespit Edildi",
      detail: `${target} takvimi dışarıya açık (${cal.eventCount || 0} etkinlik, ${cal.timezone || "UTC"}). Etkinlik başlıkları, saatler${(cal.locations || []).length ? " ve " + cal.locations.length + " konum" : ""} okunabiliyor.`,
    });
  }
  const stealerCount = Number(deep?.hudsonrock?.compromisedCount || 0);
  if (stealerCount > 0) {
    alerts.push({
      severity: "CRITICAL",
      title: "Hudson Rock Infostealer Bulaşma Kaydı",
      detail: `${stealerCount} enfekte cihaz kaydı bulundu. İlgili tüm hesap parolalarını ve oturum token'larını derhal yenileyin.`,
    });
  }
  const breachCount = Number(baseResult?.data?.breaches?.count || 0) + (deep?.leakcheck?.found ? Number(deep.leakcheck.count || 1) : 0);
  if (breachCount > 0) {
    alerts.push({
      severity: "HIGH",
      title: "Veri İhlali Maruziyeti",
      detail: `Toplam ${breachCount} bilinen sızıntı/ihlalde iz saptandı; benzersiz parola + 2FA kullanın.`,
    });
  }
  if ((deep?.maigret?.claimed || []).some((m) => String(m.site || "").toLowerCase() === "pastebin")) {
    alerts.push({
      severity: "MEDIUM",
      title: "Açık Pastebin Hesabı",
      detail: "Hedef kullanıcı adıyla eşleşen açık Pastebin profili bulundu; metin sızıntısı riski kontrol edilmeli.",
    });
  }
  if (!alerts.length) {
    alerts.push({
      severity: "LOW",
      title: "Kritik Sızıntı veya Açık Takvim İzi Görülmedi",
      detail: "Taranan ücretsiz kaynaklarda infostealer veya herkese açık takvim alarmı çıkmadı.",
    });
  }
  return alerts;
}

function buildTruthDossier({ target, type, baseResult, truthBuckets, deep }) {
  const handles = deep?.candidateHandles || extractCandidateHandles(target, type);
  const ahmiaCount = Number(deep?.ahmia?.count || 0);
  const stealerCount = Number(deep?.hudsonrock?.compromisedCount || 0);
  const breachCount = Number(baseResult?.data?.breaches?.count || 0);
  const holeheExists = Array.isArray(deep?.holehe?.exists) ? deep.holehe.exists.length : 0;
  const holeheChecked = Number(deep?.holehe?.checkedCount || 0);
  const cal = deep?.ghunt?.publicCalendar;
  const scrapeCount = Number(deep?.deep_scrape?.scrapedCount || 0);
  const avatarMatches = Array.isArray(deep?.avatar_hash?.matches) ? deep.avatar_hash.matches : [];
  const wbCount = Number(deep?.wayback_cdx?.snapshotCount || 0);
  const opsecAlerts = buildOpsecAlerts({ target, baseResult, deep });

  const verifiedCount = truthBuckets.verified.length;
  const probableCount = truthBuckets.probable.length;
  const collisionCount = truthBuckets.collision.length;

  let confidenceLabel = "YETERLİ KANIT";
  if (verifiedCount >= 3) confidenceLabel = "YÜKSEK DOĞRULUK";
  else if (verifiedCount === 0 && probableCount === 0) confidenceLabel = "SINIRLI AÇIK İZ";

  const verifiedParts = [];
  if (holeheChecked > 0) verifiedParts.push(`Holehe: ${holeheExists}/${holeheChecked} sitede kayıtlı`);
  if (cal?.found) verifiedParts.push(`Google Takvim: ${cal.eventCount || 0} açık etkinlik`);
  if (breachCount > 0) verifiedParts.push(`XposedOrNot: ${breachCount} ihlal`);
  if (deep?.leakcheck?.found) verifiedParts.push(`LeakCheck: ${deep.leakcheck.count || 1} sızıntı`);
  if (stealerCount > 0) verifiedParts.push(`Hudson Rock: ${stealerCount} infostealer`);
  if (baseResult?.data?.pgp?.found) verifiedParts.push("OpenPGP: var");
  if (baseResult?.data?.gravatar?.found) verifiedParts.push("Gravatar: var");

  const secondHopDiscoveries = [];
  if (scrapeCount > 0) {
    secondHopDiscoveries.push(`${scrapeCount} profil/web sayfası 2. katmanda kazındı.`);
  }
  if (deep?.deep_scrape?.discoveredEmails?.length) {
    secondHopDiscoveries.push(`Kazınan sayfalardan çıkartılan e-postalar: ${deep.deep_scrape.discoveredEmails.join(", ")}`);
  }
  if (deep?.deep_scrape?.discoveredSocialLinks?.length) {
    secondHopDiscoveries.push(`${deep.deep_scrape.discoveredSocialLinks.length} harici sosyal bağlantı keşfedildi.`);
  }
  if (cal?.locations?.length) {
    secondHopDiscoveries.push(`Takvim konum izleri: ${cal.locations.slice(0, 5).map((l) => `${l.location} (${l.count})`).join(", ")}`);
  }
  if (cal?.attendeeEmails?.length) {
    secondHopDiscoveries.push(`Takvim katılımcı e-postaları: ${cal.attendeeEmails.slice(0, 5).join(", ")}`);
  }
  if (wbCount > 0) {
    secondHopDiscoveries.push(`Wayback CDX: ${wbCount} tarihsel arşiv kaydı bulundu.`);
  }
  if (deep?.corp_recon?.ok) {
    const cr = deep.corp_recon;
    const providers = Array.isArray(cr.dns_intel?.txt_providers) && cr.dns_intel.txt_providers.length
      ? ` · Sağlayıcılar: ${cr.dns_intel.txt_providers.join(", ")}`
      : "";
    secondHopDiscoveries.push(
      `CorpRecon (${cr.domain || target}): ${(cr.emails || []).length} e-posta, ${(cr.subdomains || []).length} alt alan adı, ${(cr.hosts || []).length} aktif host${providers}`
    );
  }

  const limitations = [];
  if (deep?.ghunt?.installed && deep?.ghunt?.authRequired) {
    limitations.push("GHunt kurulu ancak Google içi veri (Gaia ID/Maps/YouTube) için kendi terminalinde 1 kez 'ghunt login' gerekir.");
  }
  if (type === "email") {
    limitations.push("Sadece açık kaynak (OSINT) yüzeyleri taranır; özel/kapalı hesap içi içerik ve ücretli API verileri yalnız anahtar eklenirse açılır.");
  }

  const recommendedPivots = [];
  if (handles.primary) recommendedPivots.push({ type: "username", value: handles.primary, reason: "Birincil kullanıcı adı" });
  if (handles.secondary) recommendedPivots.push({ type: "username", value: handles.secondary, reason: "Rakam soneksiz handle" });
  for (const em of (deep?.deep_scrape?.discoveredEmails || []).slice(0, 2)) {
    if (em !== target) recommendedPivots.push({ type: "email", value: em, reason: "2. katman kazımada bulundu" });
  }
  for (const dom of (deep?.deep_scrape?.discoveredDomains || []).slice(0, 2)) {
    recommendedPivots.push({ type: "domain", value: dom, reason: "Profil dışı bağlı alan adı" });
  }
  for (const em of (deep?.corp_recon?.emails || []).slice(0, 2)) {
    if (em !== target && !recommendedPivots.some((p) => p.value === em)) {
      recommendedPivots.push({ type: "email", value: em, reason: "Kurumsal CorpRecon keşfi" });
    }
  }

  return {
    headline: `${target} — ${verifiedCount} doğrulanmış, ${probableCount} olası bağlı iz (${collisionCount} isim çakışması ayrıştırıldı)`,
    confidenceLabel,
    verifiedCount,
    probableCount,
    collisionCount,
    darkwebCount: ahmiaCount + stealerCount + Number(baseResult?.data?.ransomware?.count || 0),
    verifiedSummary: verifiedParts.length ? verifiedParts.join(" · ") : "Doğrudan e-posta/altyapı eşleşmesi sınırlı.",
    probableSummary: probableCount > 0
      ? `${probableCount} açık kullanıcı profili aynı handle altında bulundu (${truthBuckets.probable.slice(0, 6).map((p) => p.platform).join(", ")}).`
      : "Aday kullanıcı adlarında açık profil eşleşmedi.",
    darkwebSummary: `Ahmia .onion: ${ahmiaCount} · Hudson Rock: ${stealerCount} · LeakCheck: ${deep?.leakcheck?.found ? deep.leakcheck.count || 1 : 0}`,
    opsecAlerts,
    secondHopDiscoveries,
    avatarCorrelations: avatarMatches,
    calendarSummary: cal?.found ? {
      eventCount: cal.eventCount || 0,
      timezone: cal.timezone || null,
      earliestDate: cal.earliestDate || null,
      latestDate: cal.latestDate || null,
      sampleEvents: cal.sampleEvents || [],
      locations: cal.locations || [],
      attendeeEmails: cal.attendeeEmails || [],
      extractedUrls: cal.extractedUrls || [],
      icsUrl: cal.icsUrl || null,
    } : null,
    waybackSnapshots: deep?.wayback_cdx?.snapshots || [],
    recommendedPivots,
    limitations,
  };
}

function mergeDeepScanIntoResult(baseResult, deep) {
  const merged = {
    ...(baseResult || {}),
    data: {
      ...(baseResult?.data || {}),
      deepScan: deep,
    },
  };
  const truthBuckets = correlateTruthFindings({
    target: merged.target,
    type: merged.type,
    baseResult: merged,
    deep,
  });
  merged.truthBuckets = truthBuckets;
  merged.dossier = buildTruthDossier({
    target: merged.target,
    type: merged.type,
    baseResult: merged,
    truthBuckets,
    deep,
  });

  const existingFacts = Array.isArray(baseResult?.facts) ? [...baseResult.facts] : [];
  const existingAssets = Array.isArray(baseResult?.assets) ? [...baseResult.assets] : [];
  const assetKeys = new Set(existingAssets.map((a) => `${a.type}:${String(a.value || "").toLowerCase()}`));

  for (const v of truthBuckets.verified) {
    if (existingFacts.length < 75) {
      existingFacts.push({
        parent: merged.target,
        text: `[DOĞRULANDI/${v.source}] ${v.platform}: ${v.label}${v.detail ? " — " + v.detail : ""}`,
        source: String(v.source || "truth").toLowerCase(),
      });
    }
    if (v.url && existingAssets.length < 60) {
      const key = `verified:${v.platform.toLowerCase()}`;
      if (!assetKeys.has(key)) {
        assetKeys.add(key);
        existingAssets.push({ type: "verified", value: `${v.platform}: ${v.label}`, pivotable: false, url: v.url });
      }
    }
  }
  for (const p of truthBuckets.probable.slice(0, 24)) {
    if (existingFacts.length < 75) {
      existingFacts.push({
        parent: p.handle || merged.target,
        text: `[OLASI/${p.source}] ${p.platform}: ${p.detail || p.label}`,
        source: String(p.source || "maigret").toLowerCase(),
      });
    }
    if (p.url && existingAssets.length < 60) {
      const key = `profile:${p.platform.toLowerCase()}:${p.handle || ""}`;
      if (!assetKeys.has(key)) {
        assetKeys.add(key);
        existingAssets.push({ type: "profile", value: `${p.platform}:${p.handle || p.label}`, pivotable: false, url: p.url });
      }
    }
  }
  for (const em of Array.isArray(deep?.ghunt?.publicCalendar?.attendeeEmails) ? deep.ghunt.publicCalendar.attendeeEmails.slice(0, 6) : []) {
    const key = `email:${em.toLowerCase()}`;
    if (!assetKeys.has(key) && existingAssets.length < 60) {
      assetKeys.add(key);
      existingAssets.push({ type: "email", value: em, pivotable: true });
    }
  }
  for (const dom of Array.isArray(deep?.deep_scrape?.discoveredDomains) ? deep.deep_scrape.discoveredDomains.slice(0, 6) : []) {
    const key = `domain:${dom.toLowerCase()}`;
    if (!assetKeys.has(key) && existingAssets.length < 60) {
      assetKeys.add(key);
      existingAssets.push({ type: "domain", value: dom, pivotable: true });
    }
  }

  merged.facts = existingFacts;
  merged.assets = existingAssets;
  const profile = osintProfiler.buildOsintProfile(merged);
  merged.profile = profile;
  merged.neuralNetwork = profile.neuralNetwork;
  return merged;
}

// --- DPAPI-Sealed Optional Pro OSINT API Key Vault ---

function resolveOsintDataDir(customDir) {
  if (customDir) return path.resolve(customDir);
  return path.resolve(process.env.TEPEGOZ_DATA_DIR || process.env.ARGUS_DATA_DIR || DEFAULT_DATA_DIR);
}

function resolveVaultPath(customPath) {
  return customPath || path.join(resolveOsintDataDir(), "osint-keys.vault.json");
}

function readRawVault(vaultPath) {
  const data = readJson(resolveVaultPath(vaultPath), {});
  return data && typeof data === "object" && !Array.isArray(data) ? data : {};
}

function saveOsintApiKey(provider, apiKey, opts = {}) {
  const p = String(provider || "").trim().toLowerCase();
  const key = String(apiKey || "").trim();
  if (!VALID_API_KEY_PROVIDERS.has(p)) {
    return { ok: false, error: "Desteklenmeyen OSINT anahtar sağlayıcısı." };
  }
  if (!key || key.length < 6 || key.length > 512) {
    return { ok: false, error: "Geçersiz API anahtarı." };
  }
  if (!isDpapiAvailable() && typeof opts.dpapiRunner !== "function") {
    return { ok: false, error: "Windows DPAPI şifrelemesi kullanılamadığı için düz metin API anahtarı kaydedilmedi." };
  }
  const sealed = opts.dpapiRunner ? sealSecret(key, opts.dpapiRunner) : sealSecret(key);
  if (!String(sealed).startsWith("dpapi:v1:")) {
    return { ok: false, error: "API anahtarı DPAPI ile mühürlenemedi." };
  }
  const vPath = resolveVaultPath(opts.vaultPath);
  const current = readRawVault(vPath);
  current[p] = {
    sealed,
    updatedAt: new Date().toISOString(),
  };
  writeJsonAtomic(vPath, current);
  return { ok: true, provider: p, configured: true };
}

function deleteOsintApiKey(provider, opts = {}) {
  const p = String(provider || "").trim().toLowerCase();
  const vPath = resolveVaultPath(opts.vaultPath);
  const current = readRawVault(vPath);
  if (p in current) {
    delete current[p];
    writeJsonAtomic(vPath, current);
  }
  return { ok: true, provider: p, configured: false };
}

function listOsintApiKeys(opts = {}) {
  const vPath = resolveVaultPath(opts.vaultPath);
  const current = readRawVault(vPath);
  const providers = {};
  for (const p of VALID_API_KEY_PROVIDERS) {
    const row = current[p];
    providers[p] = {
      configured: Boolean(row && typeof row.sealed === "string" && row.sealed.startsWith("dpapi:v1:")),
      updatedAt: row?.updatedAt || null,
    };
  }
  return { ok: true, dpapiAvailable: isDpapiAvailable() || typeof opts.dpapiRunner === "function", providers };
}

function loadUnsealedOsintKeys(opts = {}) {
  const vPath = resolveVaultPath(opts.vaultPath);
  const current = readRawVault(vPath);
  const out = {};
  for (const p of VALID_API_KEY_PROVIDERS) {
    const sealed = current[p]?.sealed;
    if (typeof sealed === "string" && sealed.startsWith("dpapi:v1:")) {
      const plain = opts.dpapiRunner ? unsealSecret(sealed, opts.dpapiRunner) : unsealSecret(sealed);
      if (plain) out[p] = plain;
    }
  }
  return out;
}

function getUnsealedOsintApiKey(provider, opts = {}) {
  const p = String(provider || "").trim().toLowerCase();
  if (!VALID_API_KEY_PROVIDERS.has(p)) return null;
  const vPath = resolveVaultPath(opts.vaultPath);
  const current = readRawVault(vPath);
  const sealed = current[p]?.sealed;
  if (typeof sealed !== "string" || !sealed.startsWith("dpapi:v1:")) return null;
  return opts.dpapiRunner ? unsealSecret(sealed, opts.dpapiRunner) : unsealSecret(sealed);
}

// --- Persistent Case Archive ---

function resolveCasesPath(customPath) {
  return customPath || path.join(resolveOsintDataDir(), "osint-cases.json");
}

function listCases(opts = {}) {
  const raw = readJson(resolveCasesPath(opts.casesPath), []);
  const arr = Array.isArray(raw) ? raw : [];
  return arr.map((c) => ({
    caseId: c.caseId,
    target: c.target,
    type: c.type,
    savedAt: c.savedAt,
    archetype: c.result?.profile?.archetype || null,
    verifiedCount: c.result?.dossier?.verifiedCount ?? 0,
    probableCount: c.result?.dossier?.probableCount ?? 0,
    headline: c.result?.dossier?.headline || c.target,
  }));
}

function getCase(caseId, opts = {}) {
  const id = String(caseId || "").trim();
  const raw = readJson(resolveCasesPath(opts.casesPath), []);
  if (!Array.isArray(raw)) return null;
  return raw.find((c) => c.caseId === id) || null;
}

function saveCase(result, opts = {}) {
  if (!result || !result.target) return null;
  const cPath = resolveCasesPath(opts.casesPath);
  const raw = readJson(cPath, []);
  const arr = Array.isArray(raw) ? [...raw] : [];
  const caseId = `case_${crypto.randomBytes(5).toString("hex")}`;
  const entry = {
    caseId,
    target: result.target,
    type: result.type,
    savedAt: new Date().toISOString(),
    result,
  };
  const filtered = arr.filter((c) => !(c.target === result.target && c.type === result.type));
  filtered.unshift(entry);
  writeJsonAtomic(cPath, filtered.slice(0, MAX_SAVED_CASES));
  return entry;
}

function deleteCase(caseId, opts = {}) {
  const id = String(caseId || "").trim();
  const cPath = resolveCasesPath(opts.casesPath);
  const raw = readJson(cPath, []);
  const arr = Array.isArray(raw) ? raw.filter((c) => c.caseId !== id) : [];
  writeJsonAtomic(cPath, arr);
  return { ok: true, caseId: id };
}

// --- Image EXIF & GPS Forensics ---

function detectImageExtension(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 12) return null;
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return ".jpg";
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return ".png";
  if (buf.subarray(0, 4).toString("ascii") === "RIFF" && buf.subarray(8, 12).toString("ascii") === "WEBP") return ".webp";
  if (buf.subarray(0, 3).toString("ascii") === "GIF") return ".gif";
  return null;
}

function analyzeImageBuffer(buf, _filename = "upload", opts = {}) {
  if (!Buffer.isBuffer(buf) || buf.length === 0) {
    return Promise.resolve({ ok: false, error: "Boş görsel verisi." });
  }
  if (buf.length > 6 * 1024 * 1024) {
    return Promise.resolve({ ok: false, error: "Görsel en fazla 6 MB olabilir." });
  }
  const ext = detectImageExtension(buf);
  if (!ext) {
    return Promise.resolve({ ok: false, error: "Yalnızca JPEG, PNG, WebP veya GIF görselleri desteklenir." });
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tepegoz_exif_"));
  const imgPath = path.join(tmpDir, `sample${ext}`);
  fs.writeFileSync(imgPath, buf);

  const pythonBin = opts.pythonBin || process.env.ARGUS_PYTHON_BIN || "python";
  const workerPath = opts.workerPath || WORKER_PATH;
  const spawnImpl = typeof opts.spawnImpl === "function" ? opts.spawnImpl : spawn;

  return new Promise((resolve) => {
    let stdout = "";
    let stderr = "";
    let done = false;
    const cleanup = () => {
      try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
    };

    try {
      const child = spawnImpl(pythonBin, ["-u", workerPath, "--exif-file", imgPath], {
        shell: false,
        windowsHide: true,
        stdio: ["ignore", "pipe", "pipe"],
        env: buildMinimalPythonEnv(),
      });
      const timer = setTimeout(() => {
        if (!done) {
          done = true;
          try { child.kill(); } catch {}
          cleanup();
          resolve({ ok: false, error: "EXIF analizi zaman aşımına uğradı." });
        }
      }, 12_000);

      child.stdout?.on("data", (c) => {
        if (stdout.length < 256 * 1024) stdout += c.toString("utf8").slice(0, 256 * 1024 - stdout.length);
      });
      child.stderr?.on("data", (c) => { if (stderr.length < 600) stderr += c.toString("utf8"); });
      child.on("error", (err) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        cleanup();
        resolve({ ok: false, error: err.message });
      });
      child.on("close", () => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        cleanup();
        try {
          const parsed = JSON.parse(stdout.trim().split(/\r?\n/).pop() || "{}");
          resolve(parsed && typeof parsed === "object" ? parsed : { ok: false, error: "EXIF çıktısı okunamadı." });
        } catch {
          resolve({ ok: false, error: stderr.trim() || "EXIF ayrıştırma hatası." });
        }
      });
    } catch (err) {
      cleanup();
      resolve({ ok: false, error: err.message });
    }
  });
}

// --- Exa Semantic Multi-Dork ---

async function runExaDorksStage(target, type, deepState, reachRunner) {
  if (typeof reachRunner !== "function" || type === "ip") {
    return { ok: true, skipped: true, items: [] };
  }
  const seen = new Set();
  const items = [];
  const queries = [];
  if (type === "email") {
    const local = target.split("@")[0].replace(/\d+$/, "");
    queries.push(`"${target}"`);
    if (local.length >= 6) queries.push(`"${local}" (site:linkedin.com OR site:instagram.com OR site:x.com OR site:youtube.com OR site:github.com)`);
  } else if (type === "username") {
    queries.push(`"${target}" (site:github.com OR site:x.com OR site:instagram.com OR site:linkedin.com OR site:medium.com OR site:substack.com)`);
  } else if (type === "phone") {
    queries.push(`"${target}"`);
  } else {
    queries.push(`"${target}" (filetype:pdf OR site:linkedin.com OR site:x.com OR site:github.com)`);
  }

  for (const q of queries.slice(0, 2)) {
    try {
      const res = await reachRunner("web", "search", { query: q, limit: 6 });
      for (const it of Array.isArray(res?.items) ? res.items : []) {
        const u = String(it?.url || "").trim();
        if (!u || seen.has(u)) continue;
        let host = "";
        try { host = new URL(u).hostname.toLowerCase().replace(/^www\./, ""); } catch {}
        if (!host || SPAM_DOMAINS.has(host)) continue;
        seen.add(u);
        items.push({ title: it.title || u, url: u, host, text: it.text || "" });
      }
    } catch {
      // ignore failed query
    }
  }
  return { ok: true, count: items.length, items: items.slice(0, 10) };
}

async function readTextCapped(res, maxBytes = 32 * 1024) {
  if (!res) return "";
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let total = 0;
    let out = "";
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const size = value?.byteLength || value?.length || 0;
        if (total + size > maxBytes) {
          const slice = value.subarray(0, Math.max(0, maxBytes - total));
          out += decoder.decode(slice, { stream: false });
          try { await reader.cancel(); } catch {}
          return out;
        }
        total += size;
        out += decoder.decode(value, { stream: true });
      }
      out += decoder.decode();
      return out;
    } catch {
      try { await reader.cancel(); } catch {}
      return out;
    }
  }
  return typeof res.text === "function" ? String(await res.text()).slice(0, maxBytes) : "";
}

async function fetchPublicNoSsrfRedirect(rawUrl, { fetchFn = globalThis.fetch, signal, headers = {}, maxRedirects = 3 } = {}) {
  let currentUrl;
  try {
    currentUrl = agentReachKb.normalizePublicHttpUrl(rawUrl);
  } catch {
    return { ok: false, error: "SSRF engeli: web-check yalnızca public domain çalıştırır." };
  }
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const res = await fetchFn(currentUrl, {
      method: "GET",
      redirect: "manual",
      signal,
      headers,
    });
    if (res && res.status >= 300 && res.status < 400) {
      const loc = res.headers?.get?.("location");
      if (!loc) {
        return { ok: false, error: "SSRF engeli: eksik yönlendirme hedefi." };
      }
      try {
        const nextRaw = new URL(loc, currentUrl).href;
        currentUrl = agentReachKb.normalizePublicHttpUrl(nextRaw);
      } catch {
        return { ok: false, error: "SSRF engeli: yönlendirme hedefi özel/yasaklı ağa işaret ediyor." };
      }
      continue;
    }
    return { ok: true, res, finalUrl: res?.url || currentUrl };
  }
  return { ok: false, error: "SSRF engeli: çok fazla yönlendirme (maksimum 3)." };
}

async function runWebCheckStage(rawDomain, fetchFn = globalThis.fetch) {
  let cleanUrl;
  try {
    cleanUrl = agentReachKb.normalizePublicHttpUrl(rawDomain);
  } catch {
    return { ok: false, error: "SSRF engeli: web-check yalnızca public domain çalıştırır." };
  }

  const targetHeaders = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
  ];
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const mainFetch = await fetchPublicNoSsrfRedirect(cleanUrl, {
      fetchFn,
      signal: controller.signal,
      headers: { "User-Agent": "TEPEGOZ-WebCheck/3.0 (+read-only)" },
    });
    if (!mainFetch.ok) {
      return { ok: false, error: mainFetch.error };
    }
    const res = mainFetch.res;
    const presentHeaders = [];
    const missingHeaders = [];
    for (const h of targetHeaders) {
      if (res.headers.get(h)) presentHeaders.push(h);
      else missingHeaders.push(h);
    }
    const server = res.headers.get("server") || null;
    const poweredBy = res.headers.get("x-powered-by") || null;
    const setCookie = res.headers.get("set-cookie") || "";
    const grade = presentHeaders.length >= 5 ? "A" : presentHeaders.length >= 3 ? "B" : presentHeaders.length >= 1 ? "C" : "D";

    const probeText = async (suffix) => {
      try {
        const u = new URL(suffix, mainFetch.finalUrl || cleanUrl).href;
        const hop = await fetchPublicNoSsrfRedirect(u, {
          fetchFn,
          signal: controller.signal,
          headers: { "User-Agent": "TEPEGOZ-WebCheck/3.0" },
        });
        if (!hop.ok || !hop.res?.ok) return null;
        return (await readTextCapped(hop.res, 32 * 1024)).slice(0, 2500);
      } catch {
        return null;
      }
    };
    const [robotsRaw, secTxtRaw] = await Promise.all([
      probeText("/robots.txt"),
      probeText("/.well-known/security.txt"),
    ]);
    const robotsDisallow = robotsRaw
      ? robotsRaw.split(/\r?\n/).filter((l) => /^Disallow:/i.test(l.trim())).slice(0, 12).map((l) => l.trim())
      : [];

    return {
      ok: true,
      finalUrl: res.url || cleanUrl,
      statusCode: res.status,
      server,
      poweredBy,
      presentHeaders,
      missingHeaders,
      securityGrade: grade,
      cookiesPresent: Boolean(setCookie),
      securityTxtFound: Boolean(secTxtRaw),
      robotsDisallow,
    };
  } catch (err) {
    return { ok: false, error: err?.message || "Web-Check isteği başarısız." };
  } finally {
    clearTimeout(timer);
  }
}

function getToolsStatus(opts = {}) {
  const hasFile = (p) => {
    try { return fs.existsSync(p); } catch { return false; }
  };
  const hasGoBin = (name) => GO_BIN_DIRS.some((d) => hasFile(path.join(d, name)));
  const ghuntCreds = [
    path.join(os.homedir(), ".malfrats", "ghunt", "creds.m"),
    path.join(os.homedir(), ".malfrats", "ghunt", "ghunt.creds"),
  ].some(hasFile);

  const vault = listOsintApiKeys(opts);

  return {
    ok: true,
    workerReady: hasFile(WORKER_PATH),
    vaultProviders: vault.providers,
    tools: {
      holehe: { lang: "Python", installed: hasFile(path.join(SCRIPTS_DIR, "holehe.exe")), role: "120+ site hız-kontrollü e-posta tespiti" },
      blackbird: { lang: "Python", installed: hasFile(BLACKBIRD_SCRIPT), role: "600+ site e-posta ve kullanıcı adı taraması" },
      socialscan: { lang: "Python", installed: hasFile(path.join(SCRIPTS_DIR, "socialscan.exe")), role: "Anlık hesap varlığı ve parola sıfırlama kontrolü" },
      maigret: { lang: "Python", installed: hasFile(path.join(SCRIPTS_DIR, "maigret.exe")), role: "200+ sitede kullanıcı adı + socid-extractor" },
      sherlock: { lang: "Python", installed: hasFile(path.join(SCRIPTS_DIR, "sherlock.exe")), role: "Çapraz kullanıcı adı doğrulaması" },
      social_analyzer: { lang: "JS/Py", installed: hasFile(path.join(SCRIPTS_DIR, "social-analyzer")), role: "Hibrit sosyal ağ profil tarayıcısı" },
      ghunt: { lang: "Python", installed: hasFile(path.join(SCRIPTS_DIR, "ghunt.exe")), authConfigured: ghuntCreds, role: "Google OSINT + ICS Takvim Adli Analizi" },
      ignorant: { lang: "Python", installed: hasFile(path.join(SCRIPTS_DIR, "ignorant.exe")), role: "Telefon numarası sosyal platform tespiti" },
      phonenumbers: { lang: "Python", installed: true, role: "Telefon taşıyıcı, bölge ve format doğrulama" },
      mosint: { lang: "Go", installed: hasGoBin("mosint.exe"), role: "Go e-posta OSINT (doğrulama, sosyal, dump)" },
      phoneinfoga: { lang: "Go", installed: hasFile(path.join(TOOLS_BIN_DIR, "phoneinfoga.exe")), role: "Telefon istihbaratı ve footprint tarayıcı" },
      subfinder: { lang: "Go", installed: hasGoBin("subfinder.exe"), role: "Pasif alt alan adı keşfi" },
      httpx: { lang: "Go", installed: hasGoBin("httpx.exe"), role: "Canlı HTTP teknoloji ve başlık analizi" },
      corp_recon: { lang: "Python/Go", installed: true, role: "Kurumsal alan adı, e-posta, alt alan adı ve DNS/SPF/DMARC keşfi" },
      dnsx: { lang: "Go", installed: hasGoBin("dnsx.exe"), role: "Toplu DNS A/AAAA/MX/TXT/CNAME/ASN doğrulama" },
      tlsx: { lang: "Go", installed: hasGoBin("tlsx.exe"), role: "TLS sertifika SAN / JARM parmak izi analizi" },
      asnmap: { lang: "Go", installed: hasGoBin("asnmap.exe"), role: "ASN & IP blok organizasyon haritalama" },
      cdncheck: { lang: "Go", installed: hasGoBin("cdncheck.exe"), role: "CDN / WAF / Cloud tespit motoru" },
      gau: { lang: "Go", installed: hasGoBin("gau.exe"), role: "Wayback/CommonCrawl/OTX tarihsel URL hasadı" },
      findomain: { lang: "Rust", installed: hasFile(path.join(TOOLS_BIN_DIR, "findomain.exe")), role: "Yüksek hızlı Rust alt alan adı tarayıcı" },
      web_check: { lang: "JS", installed: true, role: "Node.js HTTP güvenlik başlığı, robots.txt & security.txt" },
      deep_scrape: { lang: "Python", installed: true, role: "Bulunan sayfalardan 2. katman e-posta/link kazıma" },
      avatar_hash: { lang: "Python", installed: true, role: "Algısal pHash ile avatar eşleştirme" },
      leakcheck: { lang: "API", installed: true, role: "LeakCheck sızıntı dizini" },
      wayback_cdx: { lang: "API", installed: true, role: "Wayback Machine tarihsel arşiv" },
      hudsonrock: { lang: "API", installed: true, role: "Infostealer sızıntı istihbaratı" },
      ahmia: { lang: "API", installed: true, role: "Tor (.onion) derin web dizin araması" },
    },
  };
}

function pruneOldJobs() {
  const now = Date.now();
  for (const [id, job] of jobs.entries()) {
    if (job.status !== "running" && now - job.updatedAt > JOB_TTL_MS) {
      jobs.delete(id);
    }
  }
}

function serializeJob(job) {
  return {
    ok: true,
    jobId: job.jobId,
    target: job.target,
    type: job.type,
    status: job.status,
    createdAt: job.createdAt,
    updatedAt: job.updatedAt,
    error: job.error || null,
    stages: job.stages,
    deepScan: job.deep,
    mergedResult: job.mergedResult,
  };
}

function startDeepScanJob(rawTarget, opts = {}) {
  pruneOldJobs();
  const cls = osintLive.classifyTarget(rawTarget, opts.type);
  if (cls.type === "blocked" || cls.type === "invalid" || !cls.value) {
    return {
      ok: false,
      error: {
        code: "BAD_INPUT",
        message: cls.error || cls.reason || "Geçersiz veya SSRF güvenlik politikası nedeniyle engellenen hedef.",
      },
    };
  }

  let runningCount = 0;
  for (const j of jobs.values()) {
    if (j.status === "running") runningCount += 1;
  }
  if (runningCount >= MAX_CONCURRENT_JOBS) {
    return {
      ok: false,
      error: {
        code: "BUSY",
        message: "Aynı anda en fazla 2 derin OSINT taraması çalıştırılabilir; lütfen mevcut taramanın bitmesini bekleyin.",
      },
    };
  }

  const jobId = `osint_${crypto.randomBytes(6).toString("hex")}`;
  const candidateHandles = extractCandidateHandles(cls.value, cls.type);
  const unsealedKeys = opts.keys !== undefined ? opts.keys : loadUnsealedOsintKeys(opts);
  const hasProKeys = Boolean(unsealedKeys && Object.keys(unsealedKeys).length > 0);

  const job = {
    jobId,
    target: cls.value,
    type: cls.type,
    status: "running",
    createdAt: Date.now(),
    updatedAt: Date.now(),
    error: null,
    stages: {
      base: "running",
      phone: cls.type === "phone" ? "pending" : "skipped",
      phone_deep: cls.type === "phone" ? "pending" : "skipped",
      hudsonrock: ["email", "username", "domain"].includes(cls.type) ? "pending" : "skipped",
      leakcheck: ["email", "username"].includes(cls.type) ? "pending" : "skipped",
      ahmia: cls.type === "ip" ? "skipped" : "pending",
      dorks: cls.type === "ip" ? "skipped" : "pending",
      exa_dorks: cls.type === "ip" ? "skipped" : "pending",
      ghunt: cls.type === "email" ? "pending" : "skipped",
      holehe: cls.type === "email" ? "pending" : "skipped",
      mosint: cls.type === "email" ? "pending" : "skipped",
      blackbird: ["email", "username"].includes(cls.type) ? "pending" : "skipped",
      socialscan: ["email", "username"].includes(cls.type) ? "pending" : "skipped",
      social_analyzer: ["username", "email", "query"].includes(cls.type) && candidateHandles.primary ? "pending" : "skipped",
      subfinder_httpx: cls.type === "domain" ? "pending" : "skipped",
      corp_recon: ["domain", "email", "query"].includes(cls.type) ? "pending" : "skipped",
      domain_arsenal: ["domain", "ip"].includes(cls.type) ? "pending" : "skipped",
      web_check: cls.type === "domain" ? "pending" : "skipped",
      pro_intel: hasProKeys ? "pending" : "skipped",
      maigret: ["username", "email", "query"].includes(cls.type) && candidateHandles.primary ? "pending" : "skipped",
      sherlock: ["username", "email", "query"].includes(cls.type) && candidateHandles.primary ? "pending" : "skipped",
      deep_scrape: cls.type === "ip" ? "skipped" : "pending",
      avatar_hash: cls.type === "ip" ? "skipped" : "pending",
      wayback_cdx: cls.type === "ip" ? "skipped" : "pending",
    },
    deep: {
      candidateHandles,
      phone: null,
      phone_deep: null,
      holehe: null,
      ghunt: null,
      mosint: null,
      blackbird: null,
      socialscan: null,
      social_analyzer: null,
      hudsonrock: null,
      leakcheck: null,
      ahmia: null,
      dorks: null,
      exa_dorks: null,
      subfinder_httpx: null,
      corp_recon: null,
      domain_arsenal: null,
      web_check: null,
      pro_intel: null,
      maigret: null,
      sherlock: null,
      deep_scrape: null,
      avatar_hash: null,
      wayback_cdx: null,
      durationMs: null,
    },
    baseResult: {
      ok: true,
      target: cls.value,
      type: cls.type,
      cached: false,
      tainted: true,
      elapsedMs: 0,
      summaryLines: ["Derin tarama sürüyor..."],
      facts: [],
      assets: [],
      data: {},
    },
    mergedResult: null,
  };
  job.mergedResult = mergeDeepScanIntoResult(job.baseResult, job.deep);
  jobs.set(jobId, job);

  const lookupImpl = typeof opts.lookupImpl === "function" ? opts.lookupImpl : osintLive.runLiveOsintLookup;
  const spawnImpl = typeof opts.spawnImpl === "function" ? opts.spawnImpl : spawn;
  const reachRunner = opts.reachRunner !== undefined
    ? opts.reachRunner
    : opts.lookupImpl !== undefined
    ? null
    : agentReachKb.runReachAction;
  const workerPath = opts.workerPath || WORKER_PATH;
  const pythonBin = opts.pythonBin || process.env.ARGUS_PYTHON_BIN || "python";
  const timeoutMs = Number.isFinite(opts.timeoutMs) ? opts.timeoutMs : JOB_TIMEOUT_MS;

  const baseDone = Promise.resolve(lookupImpl(cls.value, { type: cls.type }))
    .then((res) => {
      if (res && res.ok) {
        job.baseResult = res;
        job.stages.base = "done";
      } else {
        job.stages.base = "error";
      }
      job.updatedAt = Date.now();
      job.mergedResult = mergeDeepScanIntoResult(job.baseResult, job.deep);
    })
    .catch(() => {
      job.stages.base = "error";
    });

  const webCheckDone = cls.type === "domain" && opts.lookupImpl === undefined
    ? (async () => {
        job.stages.web_check = "running";
        const wcRes = await runWebCheckStage(cls.value);
        job.deep.web_check = wcRes;
        job.stages.web_check = "done";
        job.updatedAt = Date.now();
        job.mergedResult = mergeDeepScanIntoResult(job.baseResult, job.deep);
      })().catch(() => {
        job.stages.web_check = "error";
      })
    : Promise.resolve().then(() => {
        if (job.stages.web_check === "pending") job.stages.web_check = "skipped";
      });

  const exaDone = cls.type !== "ip" && typeof reachRunner === "function"
    ? (async () => {
        job.stages.exa_dorks = "running";
        const exRes = await runExaDorksStage(cls.value, cls.type, job.deep, reachRunner);
        job.deep.exa_dorks = exRes;
        job.stages.exa_dorks = "done";
        job.updatedAt = Date.now();
        job.mergedResult = mergeDeepScanIntoResult(job.baseResult, job.deep);
      })().catch(() => {
        job.stages.exa_dorks = "error";
      })
    : Promise.resolve().then(() => {
        if (job.stages.exa_dorks === "pending") job.stages.exa_dorks = "skipped";
      });

  let pyDone;
  try {
    const pyArgs = ["-u", workerPath, "--target", cls.value, "--type", cls.type];
    if (hasProKeys) pyArgs.push("--read-keys-stdin");

    const child = spawnImpl(pythonBin, pyArgs, {
      shell: false,
      windowsHide: true,
      stdio: [hasProKeys ? "pipe" : "ignore", "pipe", "pipe"],
      env: buildMinimalPythonEnv(),
    });

    if (hasProKeys && child.stdin) {
      try {
        child.stdin.write(JSON.stringify(unsealedKeys));
        child.stdin.end();
      } catch {}
    }

    let stdoutBuf = "";
    let stderrBuf = "";
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        job.error = "Derin tarama zaman aşımına ulaştı; kısmi sonuçlar korundu.";
        try { child.kill("SIGKILL"); } catch { try { child.kill(); } catch {} }
      }
    }, timeoutMs);

    const workerDataStages = new Set([
      "phone", "phone_deep", "holehe", "ghunt", "mosint", "blackbird", "socialscan", "social_analyzer",
      "hudsonrock", "leakcheck", "ahmia", "dorks", "subfinder_httpx", "corp_recon", "domain_arsenal",
      "pro_intel", "maigret", "sherlock", "deep_scrape", "avatar_hash", "wayback_cdx",
    ]);

    const handleLine = (line) => {
      const trimmed = line.trim();
      if (!trimmed || !trimmed.startsWith("{")) return;
      try {
        const ev = JSON.parse(trimmed);
        const stg = String(ev.stage || "");
        const st = String(ev.status || "");
        if (stg && stg in job.stages) {
          job.stages[stg] = st || "done";
        }
        if (stg === "init" && ev.data?.candidateHandles) {
          job.deep.candidateHandles = ev.data.candidateHandles;
        } else if (workerDataStages.has(stg) && ev.data) {
          if (st === "done" || st === "error" || (stg === "maigret" && ev.data.partialClaimed)) {
            job.deep[stg] = st === "running" && ev.data.partialClaimed
              ? { ok: true, claimedCount: ev.data.partialClaimed.length, claimed: ev.data.partialClaimed }
              : ev.data;
          }
        } else if (stg === "done" && ev.data) {
          job.deep.durationMs = ev.data.durationMs ?? null;
        }
        job.updatedAt = Date.now();
        job.mergedResult = mergeDeepScanIntoResult(job.baseResult, job.deep);
      } catch {
        // ignore non-json
      }
    };

    if (child.stdout) {
      child.stdout.on("data", (chunk) => {
        stdoutBuf += chunk.toString("utf8");
        let idx = stdoutBuf.indexOf("\n");
        while (idx !== -1) {
          handleLine(stdoutBuf.slice(0, idx));
          stdoutBuf = stdoutBuf.slice(idx + 1);
          idx = stdoutBuf.indexOf("\n");
        }
      });
    }
    if (child.stderr) {
      child.stderr.on("data", (chunk) => {
        if (stderrBuf.length < 2000) stderrBuf += chunk.toString("utf8");
      });
    }

    pyDone = new Promise((resolve) => {
      child.on("error", (err) => {
        settled = true;
        clearTimeout(timer);
        job.error = `Worker başlatılamadı: ${err.message}`;
        resolve();
      });
      child.on("close", (code) => {
        settled = true;
        clearTimeout(timer);
        if (stdoutBuf.trim()) handleLine(stdoutBuf);
        if (code !== 0 && !job.error && stderrBuf.trim()) {
          job.error = stderrBuf.trim().slice(0, 220);
        }
        resolve();
      });
    });
  } catch (err) {
    job.error = `Worker hatası: ${err.message}`;
    pyDone = Promise.resolve();
  }

  job.promise = Promise.all([baseDone, exaDone, webCheckDone, pyDone]).then(() => {
    job.status = "done";
    for (const [k, v] of Object.entries(job.stages)) {
      if (v === "pending" || v === "running") job.stages[k] = "skipped";
    }
    job.updatedAt = Date.now();
    job.mergedResult = mergeDeepScanIntoResult(job.baseResult, job.deep);
    if (!opts.disableCaseSave) {
      try { saveCase(job.mergedResult, opts); } catch {}
    }
    return serializeJob(job);
  });

  return {
    ok: true,
    ...serializeJob(job),
  };
}

function getDeepScanJob(jobId) {
  const job = jobs.get(String(jobId || "").trim());
  if (!job) return null;
  return serializeJob(job);
}

module.exports = {
  VALID_API_KEY_PROVIDERS,
  extractCandidateHandles,
  detectNameCollision,
  correlateTruthFindings,
  buildOpsecAlerts,
  buildTruthDossier,
  mergeDeepScanIntoResult,
  resolveOsintDataDir,
  saveOsintApiKey,
  deleteOsintApiKey,
  listOsintApiKeys,
  loadUnsealedOsintKeys,
  getUnsealedOsintApiKey,
  listCases,
  getCase,
  saveCase,
  deleteCase,
  analyzeImageBuffer,
  buildMinimalPythonEnv,
  runExaDorksStage,
  runWebCheckStage,
  getToolsStatus,
  startDeepScanJob,
  getDeepScanJob,
};
