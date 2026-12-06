"use strict";

/**
 * Zero-dependency, SSRF-safe, read-only Live OSINT Lookup engine (`osint-live.js`).
 *
 * Strictly queries hardcoded public OSINT APIs (RDAP, ipwho.is, crt.sh, Wayback,
 * Gravatar, NVD, GitHub/GitLab/HN/Keybase/Reddit) and Node `dns.promises`.
 * Never issues HTTP requests directly to arbitrary user-supplied target hosts.
 */

const { spawn } = require("child_process");
const crypto = require("crypto");
const dns = require("dns");
const net = require("net");
const path = require("path");
const agentReachKb = require("./agent-reach-kb");
const osintKb = require("./osint-kb");
const osintProfiler = require("./osint-profiler");

const CORP_RECON_WORKER_PATH = path.resolve(__dirname, "osint-deep-worker.py");
const CORP_RECON_DEFAULT_TIMEOUT_SEC = 25;
const CORP_RECON_MAX_STDOUT_BYTES = 2 * 1024 * 1024;
const CORP_RECON_SHELL_META_RE = /[;&|`$<>\\'"()\r\n\t\s{}[\]*?!~#%]/;
const CORP_RECON_BLOCKED_SUFFIXES = [
  ".local",
  ".internal",
  ".localhost",
  ".lan",
  ".home.arpa",
  ".localdomain",
];
let _corpReconTestRunner = null;

const DEFAULT_TIMEOUT_MS = 6000;
const MAX_RESPONSE_BYTES = 512 * 1024;
const CACHE_TTL_MS = 2 * 60 * 1000;
const MAX_CACHE_ENTRIES = 100;
const USER_AGENT = "windows:tepegoz-osint:6.3 (read-only)";

const CVE_RE = /^CVE-\d{4}-\d{4,7}$/i;
const EMAIL_RE = /^[a-zA-Z0-9._%+-]+@([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)$/;
const USERNAME_HANDLE_RE = /^[a-zA-Z0-9._-]{2,39}$/;
const DOMAIN_RE = /^(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,24}$/;
const INTERNAL_SINGLE_HOSTS = new Set([
  "localhost",
  "ip6-localhost",
  "ip6-loopback",
  "internal",
  "local",
  "lan",
  "instance-data",
]);

const liveCache = new Map();

function uint32ToIpv4(num) {
  return [
    (num >>> 24) & 0xff,
    (num >>> 16) & 0xff,
    (num >>> 8) & 0xff,
    num & 0xff,
  ].join(".");
}

function classifyIpCandidate(clean, isIpv6Bracketed = false) {
  const hostForUrl = isIpv6Bracketed ? `[${clean}]` : clean;
  try {
    const normalized = agentReachKb.normalizePublicHttpUrl(`http://${hostForUrl}`);
    const parsed = new URL(normalized);
    const hostname = parsed.hostname.replace(/^\[|\]$/g, "");
    const v4 = agentReachKb.parseIpv4LiteralToUint32(hostname);
    return {
      type: "ip",
      value: v4 !== null ? uint32ToIpv4(v4) : hostname.toLowerCase(),
    };
  } catch {
    return {
      type: "blocked",
      error: "Yalnızca herkese açık (public) IP ve alan adları sorgulanabilir.",
    };
  }
}

function isPublicIp(ip) {
  const clean = String(ip || "").trim();
  if (!clean) return false;
  return classifyIpCandidate(clean, net.isIPv6(clean)).type === "ip";
}

function classifyTarget(rawInput, forcedType = "") {
  const clean = typeof rawInput === "string" || typeof rawInput === "number"
    ? String(rawInput).trim()
    : "";
  const forced = typeof forcedType === "string" ? forcedType.trim().toLowerCase() : "";

  if (!clean) {
    return { type: "invalid", error: "Hedef veya sorgu boş olamaz." };
  }
  if (/[\u0000-\u001f\u007f]/.test(clean)) {
    return { type: "invalid", error: "Geçersiz kontrol karakteri içeriyor." };
  }

  if (forced === "query" || forced === "deepweb") {
    const bareCandidate = clean.toLowerCase().replace(/:\d+$/, "").replace(/\.$/, "");
    if (INTERNAL_SINGLE_HOSTS.has(bareCandidate)) {
      return {
        type: "blocked",
        error: "Yalnızca herkese açık (public) IP ve alan adları sorgulanabilir.",
      };
    }
    return { type: forced, value: clean.slice(0, 300) };
  }

  const deepMatch = clean.match(/^(?:deepweb|darkweb|onion)\s*:\s*(.+)$/i);
  if (!forced && deepMatch) {
    const inner = String(deepMatch[1] || "").trim();
    if (!inner) {
      return { type: "invalid", error: "Derin web arama sorgusu boş olamaz." };
    }
    const bareCandidate = inner.toLowerCase().replace(/:\d+$/, "").replace(/\.$/, "");
    if (INTERNAL_SINGLE_HOSTS.has(bareCandidate)) {
      return {
        type: "blocked",
        error: "Yalnızca herkese açık (public) IP ve alan adları sorgulanabilir.",
      };
    }
    return { type: "deepweb", value: inner.slice(0, 300) };
  }

  if (forced === "cve" || (!forced && CVE_RE.test(clean))) {
    if (!CVE_RE.test(clean)) {
      return { type: "invalid", error: "Geçerli CVE formatı: CVE-YYYY-NNNN" };
    }
    return { type: "cve", value: clean.toUpperCase() };
  }

  if (forced === "email" || (!forced && EMAIL_RE.test(clean))) {
    const m = clean.match(EMAIL_RE);
    if (!m) {
      return { type: "invalid", error: "Geçerli bir e-posta adresi girin." };
    }
    const domainPart = m[1].toLowerCase();
    try {
      const normalized = agentReachKb.normalizePublicHttpUrl(`https://${domainPart}`);
      const host = new URL(normalized).hostname.toLowerCase().replace(/\.$/, "");
      if (!DOMAIN_RE.test(host)) {
        return {
          type: "blocked",
          error: "Yalnızca herkese açık (public) e-posta alan adları sorgulanabilir.",
        };
      }
      return { type: "email", value: clean.toLowerCase(), domain: host };
    } catch {
      return {
        type: "blocked",
        error: "Yalnızca herkese açık (public) e-posta alan adları sorgulanabilir.",
      };
    }
  }

  const userPrefixMatch = clean.match(/^(?:@|(?:username|user|kullanici)\s*:\s*@?)([a-zA-Z0-9._-]{2,39})$/i);
  if (forced === "username" || (!forced && userPrefixMatch)) {
    const handle = userPrefixMatch
      ? userPrefixMatch[1]
      : clean.replace(/^@/, "");
    if (!USERNAME_HANDLE_RE.test(handle)) {
      return { type: "invalid", error: "Geçerli kullanıcı adı 2-39 karakter (harf, rakam, ., _, -) olmalıdır." };
    }
    return { type: "username", value: handle };
  }

  const phoneDigits = clean.replace(/\D/g, "");
  const looksLikePhone = !clean.includes("@") && !clean.includes(".") && !/[a-zA-Z]/.test(clean) && phoneDigits.length >= 10 && phoneDigits.length <= 15 && (
    clean.startsWith("+") || clean.startsWith("00") || /^05\d{9}$/.test(phoneDigits) || /[\s()-]/.test(clean)
  );
  if (forced === "phone" || (!forced && looksLikePhone)) {
    if (phoneDigits.length < 7 || phoneDigits.length > 15 || !/^[\d\s().+-]+$/.test(clean)) {
      return { type: "invalid", error: "Geçerli bir telefon numarası girin (ör. +90 532 123 45 67 veya 05321234567)." };
    }
    const e164 = clean.startsWith("+") ? `+${phoneDigits}` : clean.startsWith("00") ? `+${phoneDigits.slice(2)}` : /^05\d{9}$/.test(phoneDigits) ? `+90${phoneDigits.slice(1)}` : `+${phoneDigits}`;
    return { type: "phone", value: e164 };
  }

  const unbracketed = clean.replace(/^\[|\]$/g, "");
  const isIpLiteral =
    agentReachKb.parseIpv4LiteralToUint32(clean) !== null ||
    net.isIP(unbracketed) !== 0;
  if (forced === "ip" || (!forced && isIpLiteral)) {
    const isV6 = net.isIPv6(unbracketed);
    if (!isV6 && agentReachKb.parseIpv4LiteralToUint32(clean) === null && !net.isIPv4(clean)) {
      return { type: "invalid", error: "Geçerli bir IPv4 veya IPv6 adresi girin." };
    }
    return classifyIpCandidate(unbracketed, isV6);
  }

  const hasHttpScheme = /^https?:\/\//i.test(clean);
  const looksLikeDomain = hasHttpScheme || DOMAIN_RE.test(clean.replace(/\.$/, ""));
  if (forced === "domain" || (!forced && looksLikeDomain)) {
    try {
      const normalized = agentReachKb.normalizePublicHttpUrl(clean);
      const parsed = new URL(normalized);
      const host = (parsed.hostname || "").toLowerCase().replace(/\.$/, "");
      const bareHost = host.replace(/^\[|\]$/g, "");
      if (agentReachKb.parseIpv4LiteralToUint32(bareHost) !== null || net.isIP(bareHost) !== 0) {
        return classifyIpCandidate(bareHost, net.isIPv6(bareHost));
      }
      if (!DOMAIN_RE.test(host)) {
        return { type: "invalid", error: "Geçerli bir alan adı girin." };
      }
      return { type: "domain", value: host };
    } catch {
      return {
        type: "blocked",
        error: "Yalnızca herkese açık (public) IP ve alan adları sorgulanabilir.",
      };
    }
  }

  const bareCandidate = clean.toLowerCase().replace(/:\d+$/, "").replace(/\.$/, "");
  if (INTERNAL_SINGLE_HOSTS.has(bareCandidate)) {
    return {
      type: "blocked",
      error: "Yalnızca herkese açık (public) IP ve alan adları sorgulanabilir.",
    };
  }

  // Tek kelimelik bare kullanıcı adı (ör. "torvalds" veya "analist") — @ yazmadan omni-profil taraması başlatır.
  if (!forced && /^[a-zA-Z0-9_-]{3,39}$/.test(clean)) {
    return { type: "username", value: clean };
  }

  return { type: "query", value: clean.slice(0, 300) };
}

function withTimeout(promise, timeoutMs, label = "timeout") {
  let timer = null;
  return new Promise((resolve, reject) => {
    timer = setTimeout(() => {
      const err = new Error(label);
      err.code = "TIMEOUT";
      reject(err);
    }, timeoutMs);
    Promise.resolve(promise).then(
      (val) => {
        clearTimeout(timer);
        resolve(val);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      }
    );
  });
}

async function readResponseTextCapped(res, maxBytes = MAX_RESPONSE_BYTES) {
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const buf = Buffer.from(value);
        if (total + buf.length > maxBytes) {
          const sliceLen = maxBytes - total;
          if (sliceLen > 0) chunks.push(buf.subarray(0, sliceLen));
          await reader.cancel().catch(() => {});
          break;
        }
        chunks.push(buf);
        total += buf.length;
      }
    } finally {
      reader.releaseLock?.();
    }
    return Buffer.concat(chunks).toString("utf8");
  }
  if (typeof res.text === "function") {
    const txt = await res.text();
    const buf = Buffer.from(String(txt || ""), "utf8");
    return buf.length > maxBytes ? buf.subarray(0, maxBytes).toString("utf8") : buf.toString("utf8");
  }
  if (typeof res.json === "function") {
    return JSON.stringify(await res.json());
  }
  return "";
}

async function fetchPublicManualRedirect(url, { fetchFn, signal, headers = {}, maxRedirects = 3 } = {}) {
  let currentUrl = String(url || "").trim();
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const res = await fetchFn(currentUrl, {
      method: "GET",
      redirect: "manual",
      headers,
      signal,
    });
    if (res && res.status >= 300 && res.status < 400) {
      const loc = res.headers?.get?.("location");
      if (!loc) {
        return { ok: false, status: res.status, error: "SSRF engeli: yasaklı yönlendirme." };
      }
      try {
        currentUrl = agentReachKb.normalizePublicHttpUrl(new URL(loc, currentUrl).href);
      } catch {
        return { ok: false, status: res.status, error: "SSRF engeli: yasaklı yönlendirme." };
      }
      continue;
    }
    return { ok: true, res };
  }
  return { ok: false, status: 0, error: "SSRF engeli: çok fazla yönlendirme." };
}

async function fetchJsonCapped(url, { fetchFn = globalThis.fetch, timeoutMs = DEFAULT_TIMEOUT_MS, maxBytes = MAX_RESPONSE_BYTES, headers = {} } = {}) {
  if (typeof fetchFn !== "function") {
    return { ok: false, status: 0, error: "Fetch API kullanilamiyor." };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const hop = await fetchPublicManualRedirect(url, {
      fetchFn,
      signal: controller.signal,
      headers: {
        Accept: "application/json",
        "User-Agent": USER_AGENT,
        ...headers,
      },
    });
    if (!hop.ok) {
      return { ok: false, status: hop.status || 0, error: hop.error };
    }
    const res = hop.res;
    if (!res || !res.ok) {
      return {
        ok: false,
        status: Number(res?.status || 0),
        error: `HTTP ${res?.status || 0}`,
      };
    }
    const text = await readResponseTextCapped(res, maxBytes);
    if (!text.trim()) {
      return { ok: false, status: res.status, error: "Bos yanit" };
    }
    try {
      return { ok: true, status: res.status, data: JSON.parse(text) };
    } catch {
      // Fallback if response was truncated at maxBytes (e.g., very large crt.sh JSON array)
      if (text.trim().startsWith("[")) {
        const lastObjEnd = text.lastIndexOf("},");
        if (lastObjEnd > 0) {
          try {
            return { ok: true, status: res.status, data: JSON.parse(`${text.slice(0, lastObjEnd + 1)}]`), truncated: true };
          } catch {
            // ignore
          }
        }
      }
      return { ok: false, status: res.status, error: "Gecersiz JSON yaniti" };
    }
  } catch (err) {
    return {
      ok: false,
      status: 0,
      error: err?.name === "AbortError" ? "Zaman asimi" : String(err?.message || "Ag hatasi"),
    };
  } finally {
    clearTimeout(timer);
  }
}

async function fetchTextCapped(url, { fetchFn = globalThis.fetch, timeoutMs = DEFAULT_TIMEOUT_MS, maxBytes = 65536, headers = {} } = {}) {
  if (typeof fetchFn !== "function") {
    return { ok: false, status: 0, text: "", error: "Fetch API kullanilamiyor." };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const hop = await fetchPublicManualRedirect(url, {
      fetchFn,
      signal: controller.signal,
      headers: {
        "User-Agent": USER_AGENT,
        ...headers,
      },
    });
    if (!hop.ok) {
      return { ok: false, status: hop.status || 0, text: "", error: hop.error };
    }
    const res = hop.res;
    const status = Number(res?.status || 0);
    if (!res || !res.ok) {
      return { ok: false, status, text: "", error: `HTTP ${status}` };
    }
    const text = await readResponseTextCapped(res, maxBytes);
    return { ok: true, status, text };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      text: "",
      error: err?.name === "AbortError" ? "Zaman asimi" : String(err?.message || "Ag hatasi"),
    };
  } finally {
    clearTimeout(timer);
  }
}

function buildPivotLinks(type, target) {
  const clean = String(target || "").trim();
  if (!clean) return [];
  const enc = encodeURIComponent(clean);
  const quoted = encodeURIComponent(`"${clean}"`);

  if (type === "domain") {
    return [
      { category: "Derin Altyapı", name: "Shodan Domain", url: `https://www.shodan.io/search?query=hostname:${enc}`, description: "Açık portlar, bannerlar ve servisler" },
      { category: "Derin Altyapı", name: "Censys", url: `https://search.censys.io/search?resource=hosts&q=${enc}`, description: "TLS sertifikaları ve host haritası" },
      { category: "Tehdit İstihbaratı", name: "VirusTotal", url: `https://www.virustotal.com/gui/domain/${enc}`, description: "Zararlı tarama, pasif DNS ve ilişkiler" },
      { category: "Tehdit İstihbaratı", name: "URLScan.io", url: `https://urlscan.io/search/#domain:${enc}`, description: "Sayfa DOM, istek ağacı ve ekran görüntüsü" },
      { category: "Sertifika & Arşiv", name: "crt.sh", url: `https://crt.sh/?q=%25.${enc}`, description: "Sertifika şeffaflığı ve alt alan adları" },
      { category: "Sertifika & Arşiv", name: "Wayback CDX", url: `https://web.archive.org/web/*/${enc}`, description: "Tarihsel sayfa ve silinmiş içerik arşivi" },
      { category: "Darknet & Sızıntı", name: "Ahmia (.onion)", url: `https://ahmia.fi/search/?q=${enc}`, description: "Tor gizli servislerindeki izleri ara" },
      { category: "Darknet & Sızıntı", name: "Ransomware.live", url: `https://www.ransomware.live/search?q=${enc}`, description: "Fidye yazılımı sızıntı duyuruları" },
      { category: "Google Dork", name: "Hassas Dosya Dork", url: `https://www.google.com/search?q=${encodeURIComponent(`site:${clean} (filetype:pdf OR filetype:xlsx OR filetype:env OR inurl:admin)`)}`, description: "Açık belgeler ve yönetim panelleri" },
      { category: "Kod Sızıntısı", name: "GitHub Code Search", url: `https://github.com/search?q=${quoted}&type=code`, description: "Kaynak kodlarda geçen domain/anahtar izleri" },
    ];
  }
  if (type === "ip") {
    return [
      { category: "Derin Altyapı", name: "Shodan Host", url: `https://www.shodan.io/host/${enc}`, description: "Port, servis, banner ve zafiyet özeti" },
      { category: "Derin Altyapı", name: "Censys Host", url: `https://search.censys.io/hosts/${enc}`, description: "Açık servisler ve sertifika parmak izi" },
      { category: "Tehdit İstihbaratı", name: "AbuseIPDB", url: `https://www.abuseipdb.com/check/${enc}`, description: "Kötüye kullanım ve saldırı raporları" },
      { category: "Tehdit İstihbaratı", name: "GreyNoise", url: `https://viz.greynoise.io/ip/${enc}`, description: "İnternet tarayıcı / botnet sınıflandırması" },
      { category: "BGP & Ağ", name: "Hurricane Electric BGP", url: `https://bgp.he.net/ip/${enc}`, description: "ASN, BGP anonsları ve komşu ağlar" },
      { category: "Tehdit İstihbaratı", name: "VirusTotal IP", url: `https://www.virustotal.com/gui/ip-address/${enc}`, description: "İlişkili domain ve zararlı örnekler" },
      { category: "BGP & Ağ", name: "RIPEstat", url: `https://stat.ripe.net/app/launchpad/${enc}`, description: "RIR tahsis, prefix ve yönlendirme geçmişi" },
    ];
  }
  if (type === "email") {
    return [
      { category: "İhlal & Sızıntı", name: "Have I Been Pwned", url: `https://haveibeenpwned.com/account/${enc}`, description: "Bilinen veri ihlallerini kontrol et" },
      { category: "Darknet & Sızıntı", name: "Intelligence X", url: `https://intelx.io/?s=${enc}`, description: "Paste, leak ve darknet arşiv araması" },
      { category: "Kriptografi", name: "OpenPGP Keyserver", url: `https://keys.openpgp.org/search?q=${enc}`, description: "Açık PGP anahtarı ve kimlik doğrulama" },
      { category: "Darknet & Sızıntı", name: "Ahmia (.onion)", url: `https://ahmia.fi/search/?q=${enc}`, description: "Tor indeksinde e-posta izi" },
      { category: "Google Dork", name: "Tam Eşleşme Dork", url: `https://www.google.com/search?q=${quoted}`, description: "Açık web belgelerinde e-posta izi" },
    ];
  }
  if (type === "username") {
    return [
      { category: "Darknet & Sızıntı", name: "Ahmia (.onion)", url: `https://ahmia.fi/search/?q=${enc}`, description: "Tor gizli servislerinde kullanıcı adı" },
      { category: "Profil Keşfi", name: "InstantUsername", url: `https://instantusername.com/?q=${enc}`, description: "100+ sosyal ağda kullanıcı adı kontrolü" },
      { category: "Kod & Geliştirici", name: "GitHub Users", url: `https://github.com/search?q=${enc}&type=users`, description: "GitHub profil ve commit geçmişi" },
      { category: "Google Dork", name: "Paste & Kod Dork", url: `https://www.google.com/search?q=${encodeURIComponent(`"${clean}" (site:pastebin.com OR site:github.com OR site:reddit.com)`)}`, description: "Paste ve forum izleri" },
    ];
  }
  if (type === "phone") {
    const bare = clean.replace(/[^\d+]/g, "");
    const noPlus = bare.replace(/^\+/, "");
    return [
      { category: "Mesajlaşma & Sosyal", name: "WhatsApp Kontrol", url: `https://wa.me/${encodeURIComponent(noPlus)}`, description: "WhatsApp hesap varlığı ve profil durumu" },
      { category: "Mesajlaşma & Sosyal", name: "Telegram Kontrol", url: `https://t.me/+${encodeURIComponent(noPlus)}`, description: "Telegram numara bağlantısı" },
      { category: "Arayan Kimliği", name: "Truecaller", url: `https://www.truecaller.com/search/${encodeURIComponent(noPlus)}`, description: "Numara etiket ve spam veritabanı" },
      { category: "Darknet & Tor", name: "Ahmia (.onion)", url: `https://ahmia.fi/search/?q=${enc}`, description: "Tor dizininde telefon numarası izi" },
      { category: "Google Dork", name: "Tam Eşleşme Dork", url: `https://www.google.com/search?q=${quoted}`, description: "Açık web belgelerinde numara izi" },
    ];
  }
  if (type === "cve") {
    return [
      { category: "Zafiyet Veritabanı", name: "NVD NIST", url: `https://nvd.nist.gov/vuln/detail/${enc}`, description: "Resmi CVSS ve etkilenen CPE listesi" },
      { category: "Zafiyet Veritabanı", name: "MITRE CVE", url: `https://www.cve.org/CVERecord?id=${enc}`, description: "Resmi CVE kaydı ve referanslar" },
      { category: "Exploit & PoC", name: "Exploit-DB", url: `https://www.exploit-db.com/search?cve=${enc}`, description: "Doğrulanmış exploit kayıtları" },
      { category: "Exploit & PoC", name: "GitHub PoC Search", url: `https://github.com/search?q=${enc}&type=repositories`, description: "Açık PoC depoları" },
      { category: "Tehdit İstihbaratı", name: "CISA KEV", url: `https://www.cisa.gov/known-exploited-vulnerabilities-catalog`, description: "Aktif sömürülen kritik zafiyet kataloğu" },
    ];
  }
  return [
    { category: "Darknet & Tor", name: "Ahmia (.onion)", url: `https://ahmia.fi/search/?q=${enc}`, description: "Tor gizli servis indeksi araması" },
    { category: "Darknet & Sızıntı", name: "Ransomware.live", url: `https://www.ransomware.live/search?q=${enc}`, description: "Fidye/sızıntı duyuru arşivi" },
    { category: "Darknet & Sızıntı", name: "Intelligence X", url: `https://intelx.io/?s=${enc}`, description: "Sızıntı, paste ve derin indeks" },
    { category: "Kurumsal & Yaptırım", name: "OpenSanctions", url: `https://www.opensanctions.org/search/?q=${enc}`, description: "Küresel yaptırım, PEP ve risk kayıtları" },
    { category: "Kurumsal & Yaptırım", name: "OpenCorporates", url: `https://opencorporates.com/companies?q=${enc}`, description: "Küresel ticaret sicili ve şirketler" },
    { category: "Akademik Derin Web", name: "OpenAlex", url: `https://openalex.org/works?page=1&filter=default.search:${enc}`, description: "Bilimsel makaleler ve atıf ağı" },
    { category: "Arşiv", name: "Wayback Machine", url: `https://web.archive.org/web/*/${enc}`, description: "Geçmiş web kopyaları" },
    { category: "Google Dork", name: "Dark/Paste Dork", url: `https://www.google.com/search?q=${encodeURIComponent(`"${clean}" (".onion" OR site:pastebin.com OR filetype:pdf)`)}`, description: "Onion, paste ve belge izleri" },
  ];
}

function pickRdapEventDate(events, actionName) {
  if (!Array.isArray(events)) return null;
  const hit = events.find((e) => String(e?.eventAction || "").toLowerCase() === actionName);
  return hit?.eventDate ? String(hit.eventDate) : null;
}

function pickRdapRegistrar(entities) {
  if (!Array.isArray(entities)) return null;
  for (const ent of entities) {
    const roles = Array.isArray(ent?.roles) ? ent.roles.map((r) => String(r).toLowerCase()) : [];
    if (!roles.includes("registrar")) continue;
    const vcard = Array.isArray(ent?.vcardArray?.[1]) ? ent.vcardArray[1] : [];
    const fn = vcard.find((row) => Array.isArray(row) && row[0] === "fn");
    if (fn && typeof fn[3] === "string" && fn[3].trim()) return fn[3].trim();
    if (typeof ent.handle === "string" && ent.handle.trim()) return ent.handle.trim();
  }
  return null;
}

async function lookupIp(ip, { fetchFn, dnsImpl, timeoutMs }) {
  const otxProto = net.isIPv6(ip) ? "IPv6" : "IPv4";
  const [rdapRes, geoRes, ptrRes, shodanRes, ripeRes, otxRes] = await Promise.allSettled([
    fetchJsonCapped(`https://rdap.org/ip/${encodeURIComponent(ip)}`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://ipwho.is/${encodeURIComponent(ip)}`, { fetchFn, timeoutMs }),
    withTimeout(dnsImpl.reverse(ip), timeoutMs, "DNS PTR timeout"),
    fetchJsonCapped(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://stat.ripe.net/data/prefix-overview/data.json?resource=${encodeURIComponent(ip)}`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://otx.alienvault.com/api/v1/indicators/${otxProto}/${encodeURIComponent(ip)}/general`, { fetchFn, timeoutMs }),
  ]);

  const rdapRaw = rdapRes.status === "fulfilled" ? rdapRes.value : { ok: false, error: rdapRes.reason?.message };
  const rdap = rdapRaw.ok && rdapRaw.data
    ? {
        ok: true,
        handle: rdapRaw.data.handle || null,
        name: rdapRaw.data.name || null,
        country: rdapRaw.data.country || null,
        startAddress: rdapRaw.data.startAddress || null,
        endAddress: rdapRaw.data.endAddress || null,
        status: Array.isArray(rdapRaw.data.status) ? rdapRaw.data.status : [],
        registration: pickRdapEventDate(rdapRaw.data.events, "registration"),
        lastChanged: pickRdapEventDate(rdapRaw.data.events, "last changed"),
      }
    : { ok: false, error: rdapRaw.error || "RDAP alinamadi" };

  const geoRaw = geoRes.status === "fulfilled" ? geoRes.value : { ok: false, error: geoRes.reason?.message };
  const geo = geoRaw.ok && geoRaw.data && geoRaw.data.success !== false
    ? {
        ok: true,
        country: geoRaw.data.country || null,
        countryCode: geoRaw.data.country_code || null,
        region: geoRaw.data.region || null,
        city: geoRaw.data.city || null,
        asn: geoRaw.data.connection?.asn ?? null,
        org: geoRaw.data.connection?.org || null,
        isp: geoRaw.data.connection?.isp || null,
        timezone: geoRaw.data.timezone?.id || null,
      }
    : { ok: false, error: geoRaw.data?.message || geoRaw.error || "Konum/ASN alinamadi" };

  const ptr = ptrRes.status === "fulfilled" && Array.isArray(ptrRes.value)
    ? { ok: true, hostnames: ptrRes.value.slice(0, 5) }
    : { ok: false, hostnames: [], error: ptrRes.reason?.message || "PTR kaydi yok" };

  const shodanRaw = shodanRes.status === "fulfilled" ? shodanRes.value : { ok: false, error: shodanRes.reason?.message };
  const shodan = shodanRaw.ok && shodanRaw.data && !shodanRaw.data.detail
    ? {
        ok: true,
        ports: Array.isArray(shodanRaw.data.ports) ? shodanRaw.data.ports.slice(0, 30) : [],
        cpes: Array.isArray(shodanRaw.data.cpes) ? shodanRaw.data.cpes.slice(0, 15) : [],
        vulns: Array.isArray(shodanRaw.data.vulns) ? shodanRaw.data.vulns.slice(0, 20) : [],
        hostnames: Array.isArray(shodanRaw.data.hostnames) ? shodanRaw.data.hostnames.slice(0, 15) : [],
        tags: Array.isArray(shodanRaw.data.tags) ? shodanRaw.data.tags.slice(0, 10) : [],
      }
    : { ok: false, ports: [], cpes: [], vulns: [], hostnames: [], tags: [], error: shodanRaw.error || "Shodan alinamadi" };

  const ripeRaw = ripeRes.status === "fulfilled" ? ripeRes.value : { ok: false, error: ripeRes.reason?.message };
  const ripestat = ripeRaw.ok && ripeRaw.data?.data
    ? {
        ok: true,
        resource: ripeRaw.data.data.resource || null,
        announced: Boolean(ripeRaw.data.data.announced),
        asns: Array.isArray(ripeRaw.data.data.asns)
          ? ripeRaw.data.data.asns.slice(0, 5).map((a) => ({ asn: a.asn, holder: a.holder || "" }))
          : [],
        block: ripeRaw.data.data.block?.name || ripeRaw.data.data.block?.desc || null,
      }
    : { ok: false, error: ripeRaw.error || "RIPEstat alinamadi" };

  const otxRaw = otxRes.status === "fulfilled" ? otxRes.value : { ok: false, error: otxRes.reason?.message };
  const otx = otxRaw.ok && otxRaw.data
    ? {
        ok: true,
        pulseCount: Number(otxRaw.data.pulse_info?.count || 0),
        pulses: Array.isArray(otxRaw.data.pulse_info?.pulses)
          ? otxRaw.data.pulse_info.pulses.slice(0, 5).map((p) => p?.name).filter(Boolean)
          : [],
      }
    : { ok: false, pulseCount: 0, pulses: [], error: otxRaw.error || "OTX alinamadi" };

  const summaryLines = [];
  if (geo.ok) {
    const loc = [geo.country, geo.region, geo.city].filter(Boolean).join(" / ");
    const netLabel = [geo.asn ? `AS${geo.asn}` : "", geo.org || geo.isp].filter(Boolean).join(" · ");
    summaryLines.push(`Konum & Ağ: ${loc || "-"} | ${netLabel || "-"}`);
  }
  if (rdap.ok) {
    summaryLines.push(`RDAP: ${rdap.name || rdap.handle || "-"} (${rdap.startAddress || "?"} - ${rdap.endAddress || "?"}) [${rdap.country || "-"}]`);
  }
  if (ptr.ok && ptr.hostnames.length > 0) {
    summaryLines.push(`Ters DNS (PTR): ${ptr.hostnames.join(", ")}`);
  }
  if (shodan.ok) {
    const portsStr = shodan.ports.length ? shodan.ports.join(", ") : "Yok";
    const vulnsStr = shodan.vulns.length ? ` · Zafiyetler: ${shodan.vulns.slice(0, 5).join(", ")}` : "";
    summaryLines.push(`Shodan InternetDB: Portlar=[${portsStr}]${vulnsStr}`);
  }
  if (ripestat.ok && ripestat.resource) {
    const asnStr = ripestat.asns.map((a) => `AS${a.asn}`).join(", ");
    summaryLines.push(`RIPEstat BGP: ${ripestat.resource} (${ripestat.announced ? "Anonslu" : "Anonsuz"})${asnStr ? ` · ${asnStr}` : ""}`);
  }
  if (otx.ok && otx.pulseCount > 0) {
    summaryLines.push(`AlienVault OTX: ${otx.pulseCount} tehdit nabzı${otx.pulses.length ? ` (${otx.pulses.slice(0, 3).join(", ")})` : ""}`);
  }

  return {
    data: { rdap, geo, ptr, shodan, ripestat, otx },
    summaryLines,
  };
}

async function resolveMailPosture(domain, dnsImpl, timeoutMs) {
  const [mxRes, txtRes, dmarcRes] = await Promise.allSettled([
    withTimeout(dnsImpl.resolveMx(domain), timeoutMs, "MX timeout"),
    withTimeout(dnsImpl.resolveTxt(domain), timeoutMs, "TXT timeout"),
    withTimeout(dnsImpl.resolveTxt(`_dmarc.${domain}`), timeoutMs, "DMARC timeout"),
  ]);

  const mx = mxRes.status === "fulfilled" && Array.isArray(mxRes.value)
    ? mxRes.value
        .slice()
        .sort((a, b) => (a.priority ?? 0) - (b.priority ?? 0))
        .slice(0, 8)
        .map((m) => `${m.exchange} (pri:${m.priority})`)
    : [];

  const txtRecords = txtRes.status === "fulfilled" && Array.isArray(txtRes.value)
    ? txtRes.value.map((chunks) => (Array.isArray(chunks) ? chunks.join("") : String(chunks)))
    : [];
  const spf = txtRecords.find((r) => /^v=spf1\b/i.test(r.trim())) || null;

  const dmarcRecords = dmarcRes.status === "fulfilled" && Array.isArray(dmarcRes.value)
    ? dmarcRes.value.map((chunks) => (Array.isArray(chunks) ? chunks.join("") : String(chunks)))
    : [];
  const dmarc = dmarcRecords.find((r) => /^v=DMARC1\b/i.test(r.trim())) || null;

  return { mx, spf, dmarc };
}

async function lookupDomain(domain, { fetchFn, dnsImpl, timeoutMs }) {
  const brandLabel = String(domain.split(".")[0] || "").trim();
  const caaPromise = dnsImpl && typeof dnsImpl.resolveCaa === "function"
    ? withTimeout(dnsImpl.resolveCaa(domain), timeoutMs, "CAA timeout")
    : Promise.resolve([]);
  const ransomPromise = brandLabel.length >= 4
    ? fetchJsonCapped(`https://api.ransomware.live/v2/searchvictims/${encodeURIComponent(brandLabel)}`, { fetchFn, timeoutMs })
    : Promise.resolve({ ok: false, status: 0, error: "Marka etiketi kisa" });

  const [aRes, aaaaRes, nsRes, mailRes, caaRes, rdapRes, crtRes, wbRes, otxRes, ransomRes] = await Promise.allSettled([
    withTimeout(dnsImpl.resolve4(domain), timeoutMs, "A timeout"),
    withTimeout(dnsImpl.resolve6(domain), timeoutMs, "AAAA timeout"),
    withTimeout(dnsImpl.resolveNs(domain), timeoutMs, "NS timeout"),
    resolveMailPosture(domain, dnsImpl, timeoutMs),
    caaPromise,
    fetchJsonCapped(`https://rdap.org/domain/${encodeURIComponent(domain)}`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`, { fetchFn, timeoutMs, maxBytes: MAX_RESPONSE_BYTES }),
    fetchJsonCapped(`https://archive.org/wayback/available?url=${encodeURIComponent(domain)}`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://otx.alienvault.com/api/v1/indicators/domain/${encodeURIComponent(domain)}/general`, { fetchFn, timeoutMs }),
    ransomPromise,
  ]);

  const dnsData = {
    a: aRes.status === "fulfilled" && Array.isArray(aRes.value) ? aRes.value.slice(0, 10) : [],
    aaaa: aaaaRes.status === "fulfilled" && Array.isArray(aaaaRes.value) ? aaaaRes.value.slice(0, 6) : [],
    ns: nsRes.status === "fulfilled" && Array.isArray(nsRes.value) ? nsRes.value.slice(0, 8) : [],
    ...(mailRes.status === "fulfilled" ? mailRes.value : { mx: [], spf: null, dmarc: null }),
    caa: caaRes.status === "fulfilled" && Array.isArray(caaRes.value)
      ? caaRes.value.slice(0, 6).map((c) => `${c.issue || c.issuewild || c.iodef || JSON.stringify(c)}`)
      : [],
    ptr: [],
  };

  const ptrTargets = [...dnsData.a, ...dnsData.aaaa].filter((ip) => isPublicIp(ip)).slice(0, 4);
  const firstPublicV4 = dnsData.a.find((ip) => isPublicIp(ip)) || null;
  const shodanPromise = firstPublicV4
    ? fetchJsonCapped(`https://internetdb.shodan.io/${encodeURIComponent(firstPublicV4)}`, { fetchFn, timeoutMs: Math.min(Number(timeoutMs) || DEFAULT_TIMEOUT_MS, 3000) })
    : Promise.resolve({ ok: false, error: "Public IPv4 yok" });

  const ptrPromise = dnsImpl && typeof dnsImpl.reverse === "function" && ptrTargets.length > 0
    ? Promise.allSettled(
        ptrTargets.map((ip) => withTimeout(dnsImpl.reverse(ip), Math.min(Number(timeoutMs) || DEFAULT_TIMEOUT_MS, 2500), "PTR timeout"))
      )
    : Promise.resolve([]);

  const [ptrSettled, shodanRaw] = await Promise.all([ptrPromise, shodanPromise]);
  if (Array.isArray(ptrSettled)) {
    for (let i = 0; i < ptrTargets.length; i++) {
      const res = ptrSettled[i];
      if (res && res.status === "fulfilled" && Array.isArray(res.value) && res.value.length > 0) {
        const hostnames = res.value.map((h) => String(h).replace(/\.$/, "")).filter(Boolean).slice(0, 4);
        if (hostnames.length > 0) {
          dnsData.ptr.push({ ip: ptrTargets[i], hostnames });
        }
      }
    }
  }

  const shodan = shodanRaw && shodanRaw.ok && shodanRaw.data && !shodanRaw.data.detail
    ? {
        ok: true,
        ip: firstPublicV4,
        ports: Array.isArray(shodanRaw.data.ports) ? shodanRaw.data.ports.slice(0, 25) : [],
        cpes: Array.isArray(shodanRaw.data.cpes) ? shodanRaw.data.cpes.slice(0, 12) : [],
        vulns: Array.isArray(shodanRaw.data.vulns) ? shodanRaw.data.vulns.slice(0, 15) : [],
      }
    : { ok: false, ip: firstPublicV4, ports: [], cpes: [], vulns: [], error: shodanRaw?.error || "Shodan alinamadi" };

  const rdapRaw = rdapRes.status === "fulfilled" ? rdapRes.value : { ok: false, error: rdapRes.reason?.message };
  const rdap = rdapRaw.ok && rdapRaw.data
    ? {
        ok: true,
        registrar: pickRdapRegistrar(rdapRaw.data.entities),
        status: Array.isArray(rdapRaw.data.status) ? rdapRaw.data.status.slice(0, 6) : [],
        created: pickRdapEventDate(rdapRaw.data.events, "registration"),
        expires: pickRdapEventDate(rdapRaw.data.events, "expiration"),
        updated: pickRdapEventDate(rdapRaw.data.events, "last changed"),
        nameservers: Array.isArray(rdapRaw.data.nameservers)
          ? rdapRaw.data.nameservers.map((n) => n?.ldhName).filter(Boolean).slice(0, 8)
          : [],
      }
    : { ok: false, error: rdapRaw.error || "RDAP alinamadi" };

  const crtRaw = crtRes.status === "fulfilled" ? crtRes.value : { ok: false, error: crtRes.reason?.message };
  let crtsh;
  if (crtRaw.ok && Array.isArray(crtRaw.data)) {
    const subSet = new Set();
    const issuerCounts = new Map();
    for (const row of crtRaw.data) {
      const names = String(row?.name_value || "").split(/\r?\n/);
      for (const n of names) {
        const cleanSub = n.trim().toLowerCase().replace(/^\*\./, "");
        if (cleanSub && (cleanSub === domain || cleanSub.endsWith(`.${domain}`))) {
          subSet.add(cleanSub);
        }
      }
      const issuer = String(row?.issuer_name || "").match(/O=([^,]+)/)?.[1]?.trim() || String(row?.issuer_name || "").slice(0, 50);
      if (issuer) issuerCounts.set(issuer, (issuerCounts.get(issuer) || 0) + 1);
    }
    const subdomains = [...subSet].slice(0, 15);
    const issuers = [...issuerCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([name]) => name);
    crtsh = {
      ok: true,
      totalCerts: crtRaw.data.length,
      uniqueSubdomainsCount: subSet.size,
      subdomains,
      issuers,
    };
  } else {
    crtsh = { ok: false, error: crtRaw.error || "crt.sh alinamadi" };
  }

  const wbRaw = wbRes.status === "fulfilled" ? wbRes.value : { ok: false, error: wbRes.reason?.message };
  const closest = wbRaw.ok ? wbRaw.data?.archived_snapshots?.closest : null;
  const wayback = wbRaw.ok
    ? {
        ok: true,
        available: Boolean(closest?.available),
        url: closest?.url || null,
        timestamp: closest?.timestamp || null,
      }
    : { ok: false, available: false, error: wbRaw.error || "Wayback alinamadi" };

  const otxRaw = otxRes.status === "fulfilled" ? otxRes.value : { ok: false, error: otxRes.reason?.message };
  const otx = otxRaw.ok && otxRaw.data
    ? {
        ok: true,
        pulseCount: Number(otxRaw.data.pulse_info?.count || 0),
        pulses: Array.isArray(otxRaw.data.pulse_info?.pulses)
          ? otxRaw.data.pulse_info.pulses.slice(0, 5).map((p) => p?.name).filter(Boolean)
          : [],
      }
    : { ok: false, pulseCount: 0, pulses: [], error: otxRaw.error || "OTX alinamadi" };

  const ransomRaw = ransomRes.status === "fulfilled" ? ransomRes.value : { ok: false, error: ransomRes.reason?.message };
  const ransomware = ransomRaw.ok && Array.isArray(ransomRaw.data)
    ? {
        ok: true,
        query: brandLabel,
        count: ransomRaw.data.length,
        items: ransomRaw.data.slice(0, 5).map((v) => ({
          victim: v?.victim || v?.post_title || "-",
          group: v?.group || v?.group_name || "-",
          attackdate: v?.attackdate || v?.discovered || null,
          country: v?.country || null,
          activity: v?.activity || null,
          claimUrl: v?.claim_url || v?.post_url || null,
        })),
      }
    : {
        ok: false,
        query: brandLabel,
        count: 0,
        items: [],
        rateLimited: ransomRaw.status === 429,
        error: ransomRaw.status === 429 ? "Hız sınırı (1/dk)" : ransomRaw.error || "Ransomware.live alinamadi",
      };

  const summaryLines = [];
  if (dnsData.a.length || dnsData.aaaa.length) {
    summaryLines.push(`DNS IP: ${[...dnsData.a, ...dnsData.aaaa].join(", ")}`);
  }
  if (dnsData.ptr.length) {
    summaryLines.push(
      `Ters DNS (PTR): ${dnsData.ptr.map((p) => `${p.ip} -> ${p.hostnames.join(", ")}`).join(" | ")}`
    );
  }
  if (dnsData.ns.length) {
    summaryLines.push(`NS: ${dnsData.ns.join(", ")}`);
  }
  if (dnsData.mx.length || dnsData.spf || dnsData.dmarc) {
    summaryLines.push(
      `E-posta Güvenliği: MX(${dnsData.mx.length}) · SPF: ${dnsData.spf ? "Var" : "Yok"} · DMARC: ${dnsData.dmarc ? "Var" : "Yok"}`
    );
  }
  if (dnsData.caa.length) {
    summaryLines.push(`CAA: ${dnsData.caa.join(", ")}`);
  }
  if (rdap.ok) {
    summaryLines.push(
      `RDAP: Kayıtçı=${rdap.registrar || "-"} · Kayıt=${rdap.created ? rdap.created.slice(0, 10) : "-"} · Bitiş=${rdap.expires ? rdap.expires.slice(0, 10) : "-"}`
    );
  }
  if (crtsh.ok) {
    summaryLines.push(
      `Sertifika (crt.sh): ${crtsh.totalCerts} sertifika · ${crtsh.uniqueSubdomainsCount} benzersiz alt alan adı${crtsh.subdomains.length ? ` (${crtsh.subdomains.slice(0, 5).join(", ")})` : ""}`
    );
  }
  if (shodan.ok) {
    summaryLines.push(
      `Shodan (${shodan.ip}): Portlar=[${shodan.ports.join(", ") || "Yok"}]${shodan.vulns.length ? ` · CVE: ${shodan.vulns.slice(0, 4).join(", ")}` : ""}`
    );
  }
  if (otx.ok && otx.pulseCount > 0) {
    summaryLines.push(`AlienVault OTX: ${otx.pulseCount} tehdit nabzı${otx.pulses.length ? ` (${otx.pulses.slice(0, 3).join(", ")})` : ""}`);
  }
  if (ransomware.ok && ransomware.count > 0) {
    summaryLines.push(`Darknet/Ransomware.live (${brandLabel}): ${ransomware.count} eşleşen sızıntı duyurusu!`);
  }
  if (wayback.ok) {
    summaryLines.push(
      wayback.available
        ? `Wayback Arşivi: Var (${wayback.timestamp || "-"}) -> ${wayback.url}`
        : "Wayback Arşivi: Kayıt bulunamadı"
    );
  }

  return {
    data: { dns: dnsData, rdap, crtsh, wayback, shodan, otx, ransomware },
    summaryLines,
  };
}

async function lookupEmail(email, domain, { fetchFn, dnsImpl, timeoutMs }) {
  const hash = crypto.createHash("sha256").update(email.toLowerCase()).digest("hex");
  const [mailRes, gravRes, xposedRes, pgpRes] = await Promise.allSettled([
    resolveMailPosture(domain, dnsImpl, timeoutMs),
    fetchJsonCapped(`https://gravatar.com/${hash}.json`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://api.xposedornot.com/v1/check-email/${encodeURIComponent(email)}`, { fetchFn, timeoutMs }),
    fetchTextCapped(`https://keys.openpgp.org/vks/v1/by-email/${encodeURIComponent(email)}`, { fetchFn, timeoutMs, maxBytes: 32768 }),
  ]);

  const mailDns = mailRes.status === "fulfilled" ? mailRes.value : { mx: [], spf: null, dmarc: null };
  const gravRaw = gravRes.status === "fulfilled" ? gravRes.value : { ok: false, status: 0, error: gravRes.reason?.message };

  let gravatar;
  if (gravRaw.ok && Array.isArray(gravRaw.data?.entry) && gravRaw.data.entry[0]) {
    const entry = gravRaw.data.entry[0];
    gravatar = {
      ok: true,
      found: true,
      displayName: entry.displayName || entry.preferredUsername || null,
      profileUrl: entry.profileUrl || `https://gravatar.com/${hash}`,
    };
  } else if (gravRaw.status === 404) {
    gravatar = { ok: true, found: false, displayName: null, profileUrl: null };
  } else {
    gravatar = { ok: false, found: false, error: gravRaw.error || "Gravatar alinamadi" };
  }

  const xposedRaw = xposedRes.status === "fulfilled" ? xposedRes.value : { ok: false, status: 0, error: xposedRes.reason?.message };
  let breaches;
  if (xposedRaw.ok && xposedRaw.data && !xposedRaw.data.Error) {
    const flat = Array.isArray(xposedRaw.data.breaches)
      ? xposedRaw.data.breaches.flat(Infinity).map((b) => String(b || "").trim()).filter(Boolean)
      : [];
    const unique = [...new Set(flat)].slice(0, 25);
    breaches = { ok: true, found: unique.length > 0, count: unique.length, breaches: unique };
  } else if (xposedRaw.status === 404 || xposedRaw.data?.Error) {
    breaches = { ok: true, found: false, count: 0, breaches: [] };
  } else {
    breaches = { ok: false, found: false, count: 0, breaches: [], error: xposedRaw.error || "XposedOrNot alinamadi" };
  }

  const pgpRaw = pgpRes.status === "fulfilled" ? pgpRes.value : { ok: false, status: 0, error: pgpRes.reason?.message };
  const pgp = pgpRaw.status === 200
    ? { ok: true, found: true }
    : pgpRaw.status === 404
    ? { ok: true, found: false }
    : { ok: false, found: false, error: pgpRaw.error || "OpenPGP alinamadi" };

  const summaryLines = [
    `Alan Adı (${domain}): MX(${mailDns.mx.length})${mailDns.mx.length ? ` [${mailDns.mx.slice(0, 2).join(", ")}]` : ""} · SPF: ${mailDns.spf ? "Var" : "Yok"} · DMARC: ${mailDns.dmarc ? "Var" : "Yok"}`,
    gravatar.ok
      ? gravatar.found
        ? `Gravatar: Bulundu (${gravatar.displayName || "Profil"}) -> ${gravatar.profileUrl}`
        : "Gravatar: Kayıtlı profil bulunamadı"
      : `Gravatar: Sorgulanamadı (${gravatar.error})`,
    breaches.ok
      ? breaches.found
        ? `Veri İhlali (XposedOrNot): ${breaches.count} ihlal bulundu (${breaches.breaches.slice(0, 6).join(", ")})`
        : "Veri İhlali (XposedOrNot): Kayıtlı ihlal yok"
      : `Veri İhlali (XposedOrNot): Sorgulanamadı (${breaches.error})`,
    pgp.ok
      ? `OpenPGP Anahtarı: ${pgp.found ? "Bulundu (keys.openpgp.org)" : "Kayıt yok"}`
      : `OpenPGP Anahtarı: Sorgulanamadı (${pgp.error})`,
  ];

  return {
    data: { domain, mailDns, gravatar, breaches, pgp },
    summaryLines,
  };
}

async function lookupCve(cveId, { fetchFn, timeoutMs }) {
  const nvdRes = await fetchJsonCapped(
    `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveId)}`,
    { fetchFn, timeoutMs }
  );

  if (!nvdRes.ok) {
    return {
      data: { nvd: { ok: false, error: nvdRes.error || "NVD alinamadi" } },
      summaryLines: [`NVD (${cveId}): Sorgulanamadı (${nvdRes.error})`],
    };
  }

  const vuln = nvdRes.data?.vulnerabilities?.[0]?.cve;
  if (!vuln) {
    return {
      data: { nvd: { ok: true, found: false, id: cveId } },
      summaryLines: [`NVD (${cveId}): Kayıt bulunamadı.`],
    };
  }

  const enDesc = (Array.isArray(vuln.descriptions) ? vuln.descriptions : []).find((d) => d?.lang === "en")?.value || "";
  const m31 = vuln.metrics?.cvssMetricV31?.[0]?.cvssData;
  const m30 = vuln.metrics?.cvssMetricV30?.[0]?.cvssData;
  const m2 = vuln.metrics?.cvssMetricV2?.[0]?.cvssData;
  const cvss = m31 || m30 || m2 || null;

  const nvd = {
    ok: true,
    found: true,
    id: vuln.id || cveId,
    published: vuln.published || null,
    lastModified: vuln.lastModified || null,
    vulnStatus: vuln.vulnStatus || null,
    cvssScore: cvss?.baseScore ?? null,
    cvssSeverity: cvss?.baseSeverity || vuln.metrics?.cvssMetricV2?.[0]?.baseSeverity || null,
    description: String(enDesc).replace(/\s+/g, " ").trim().slice(0, 400),
    references: (Array.isArray(vuln.references) ? vuln.references : []).slice(0, 5).map((r) => r.url).filter(Boolean),
  };

  const summaryLines = [
    `NVD ${nvd.id}: Skor=${nvd.cvssScore ?? "-"} (${nvd.cvssSeverity || "-"}) · Durum=${nvd.vulnStatus || "-"} · Yayın=${nvd.published ? nvd.published.slice(0, 10) : "-"}`,
    nvd.description ? `Özet: ${nvd.description}` : "",
  ].filter(Boolean);

  return {
    data: { nvd },
    summaryLines,
  };
}

async function lookupUsername(handle, { fetchFn, dnsImpl, reachRunner, timeoutMs }) {
  const enc = encodeURIComponent(handle);
  const bskyActor = encodeURIComponent(`${handle}.bsky.social`);
  const webPromise = typeof reachRunner === "function"
    ? Promise.resolve(reachRunner("web", "search", { query: handle, limit: 5 })).catch(() => ({ ok: false, items: [] }))
    : Promise.resolve({ ok: false, items: [] });

  const [
    gh, gl, hn, kb, rd, bs, dv, hf, ma, li, ch, np,
    dh, rg, bb, pk, rp, kg, sc, sf, cr, wk, so, gr,
    ghSearch, wiki, alex, ransom, webEnvRes,
    ghReposRes, ghEventsRes, rdSubmittedRes,
  ] = await Promise.allSettled([
    fetchJsonCapped(`https://api.github.com/users/${enc}`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://gitlab.com/api/v4/users?username=${enc}`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://hacker-news.firebaseio.com/v0/user/${enc}.json`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://keybase.io/_/api/1.0/user/lookup.json?usernames=${enc}`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://www.reddit.com/user/${enc}/about.json`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor=${bskyActor}`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://dev.to/api/users/by_username?url=${enc}`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://huggingface.co/api/users/${enc}/overview`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://mastodon.social/api/v1/accounts/lookup?acct=${enc}`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://lichess.org/api/user/${enc}`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://api.chess.com/pub/player/${enc}`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://registry.npmjs.org/-/v1/search?text=maintainer:${enc}&size=3`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://hub.docker.com/v2/users/${enc}/`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://rubygems.org/api/v1/owners/${enc}/gems.json`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://api.bitbucket.org/2.0/users/${enc}`, { fetchFn, timeoutMs }),
    fetchTextCapped(`https://packagist.org/users/${enc}/`, { fetchFn, timeoutMs, maxBytes: 16384 }),
    fetchTextCapped(`https://replit.com/@${enc}`, { fetchFn, timeoutMs, maxBytes: 16384 }),
    fetchTextCapped(`https://www.kaggle.com/${enc}`, { fetchFn, timeoutMs, maxBytes: 16384 }),
    fetchTextCapped(`https://soundcloud.com/${enc}`, { fetchFn, timeoutMs, maxBytes: 16384 }),
    fetchTextCapped(`https://sourceforge.net/u/${enc}/profile/`, { fetchFn, timeoutMs, maxBytes: 16384 }),
    fetchJsonCapped(`https://crates.io/api/v1/users/${enc}`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://en.wikipedia.org/w/api.php?action=query&list=users&ususers=${enc}&usprop=editcount|registration&format=json`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://api.stackexchange.com/2.3/users?inname=${enc}&site=stackoverflow&pagesize=5`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://gravatar.com/${enc}.json`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://api.github.com/search/repositories?q=${enc}&per_page=5`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://www.wikidata.org/w/api.php?action=wbsearchentities&search=${enc}&language=en&format=json&limit=4`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://api.openalex.org/works?search=${enc}&per-page=4`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://api.ransomware.live/v2/searchvictims/${enc}`, { fetchFn, timeoutMs }),
    webPromise,
    fetchJsonCapped(`https://api.github.com/users/${enc}/repos?sort=updated&per_page=10`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://api.github.com/users/${enc}/events/public?per_page=30`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://www.reddit.com/user/${enc}/submitted.json?limit=15`, { fetchFn, timeoutMs }),
  ]);

  const val = (settled) => (settled.status === "fulfilled" ? settled.value : { ok: false, status: 0, error: settled.reason?.message });

  const ghRes = val(gh);
  const github = ghRes.ok && ghRes.data?.login
    ? {
        platform: "GitHub",
        checked: true,
        found: true,
        url: ghRes.data.html_url || `https://github.com/${enc}`,
        details: [ghRes.data.name, ghRes.data.public_repos != null ? `${ghRes.data.public_repos} repo` : null].filter(Boolean).join(" · "),
        meta: {
          name: ghRes.data.name || null,
          bio: ghRes.data.bio || null,
          company: ghRes.data.company || null,
          location: ghRes.data.location || null,
          blog: ghRes.data.blog || null,
          followers: ghRes.data.followers ?? null,
          publicRepos: ghRes.data.public_repos ?? null,
          createdAt: ghRes.data.created_at || null,
        },
      }
    : { platform: "GitHub", checked: ghRes.status === 404 || ghRes.ok, found: false, url: `https://github.com/${enc}`, error: ghRes.status === 404 ? undefined : ghRes.error };

  const glRes = val(gl);
  const glUser = glRes.ok && Array.isArray(glRes.data) ? glRes.data[0] : null;
  const gitlab = glUser
    ? {
        platform: "GitLab",
        checked: true,
        found: true,
        url: glUser.web_url || `https://gitlab.com/${enc}`,
        details: glUser.name || "",
        meta: {
          name: glUser.name || null,
          bio: glUser.bio || null,
          company: glUser.organization || null,
          location: glUser.location || null,
          blog: glUser.website_url || null,
          createdAt: glUser.created_at || null,
        },
      }
    : { platform: "GitLab", checked: glRes.ok, found: false, url: `https://gitlab.com/${enc}`, error: glRes.ok ? undefined : glRes.error };

  const hnRes = val(hn);
  const hnFound = Boolean(hnRes.ok && hnRes.data && hnRes.data.id);
  const hackernews = {
    platform: "Hacker News",
    checked: hnRes.ok || hnRes.status === 404,
    found: hnFound,
    url: `https://news.ycombinator.com/user?id=${enc}`,
    details: hnFound && hnRes.data.karma != null ? `${hnRes.data.karma} karma` : "",
    ...(hnFound ? { meta: { bio: hnRes.data.about ? String(hnRes.data.about).replace(/<[^>]+>/g, " ").slice(0, 160) : null } } : {}),
    ...(hnRes.ok || hnRes.status === 404 ? {} : { error: hnRes.error }),
  };

  const kbRes = val(kb);
  const kbUser = kbRes.ok && Array.isArray(kbRes.data?.them) ? kbRes.data.them[0] : null;
  const kbFound = Boolean(kbUser && kbUser.id);
  const keybase = {
    platform: "Keybase",
    checked: kbRes.ok,
    found: kbFound,
    url: `https://keybase.io/${enc}`,
    details: kbFound ? kbUser.profile?.full_name || "" : "",
    ...(kbFound ? { meta: { name: kbUser.profile?.full_name || null, bio: kbUser.profile?.bio || null, location: kbUser.profile?.location || null } } : {}),
    ...(kbRes.ok ? {} : { error: kbRes.error }),
  };

  const rdRes = val(rd);
  const rdFound = Boolean(rdRes.ok && rdRes.data?.data?.name && !rdRes.data?.data?.is_suspended);
  const reddit = {
    platform: "Reddit",
    checked: rdRes.ok || rdRes.status === 404,
    found: rdFound,
    url: `https://www.reddit.com/user/${enc}`,
    details: rdFound && rdRes.data.data.total_karma != null ? `${rdRes.data.data.total_karma} karma` : "",
    ...(rdRes.ok || rdRes.status === 404 ? {} : { error: rdRes.error }),
  };

  const bsRes = val(bs);
  const bsFound = Boolean(bsRes.ok && bsRes.data?.handle);
  const bluesky = {
    platform: "Bluesky",
    checked: bsRes.ok || bsRes.status === 400 || bsRes.status === 404,
    found: bsFound,
    url: `https://bsky.app/profile/${bskyActor}`,
    details: bsFound ? bsRes.data.displayName || bsRes.data.handle : "",
    ...(bsFound ? { meta: { name: bsRes.data.displayName || null, bio: bsRes.data.description || null, followers: bsRes.data.followersCount ?? null } } : {}),
    ...(bsRes.ok || bsRes.status === 400 || bsRes.status === 404 ? {} : { error: bsRes.error }),
  };

  const dvRes = val(dv);
  const dvFound = Boolean(dvRes.ok && dvRes.data?.username);
  const devto = {
    platform: "Dev.to",
    checked: dvRes.ok || dvRes.status === 404,
    found: dvFound,
    url: `https://dev.to/${enc}`,
    details: dvFound ? dvRes.data.name || dvRes.data.username : "",
    ...(dvFound ? { meta: { name: dvRes.data.name || null, bio: dvRes.data.summary || null, location: dvRes.data.location || null, blog: dvRes.data.website_url || null } } : {}),
    ...(dvRes.ok || dvRes.status === 404 ? {} : { error: dvRes.error }),
  };

  const hfRes = val(hf);
  const hfFound = Boolean(hfRes.ok && (hfRes.data?.user || hfRes.data?.fullname));
  const huggingface = {
    platform: "HuggingFace",
    checked: hfRes.ok || hfRes.status === 404,
    found: hfFound,
    url: `https://huggingface.co/${enc}`,
    details: hfFound ? [hfRes.data.fullname, hfRes.data.numModels != null ? `${hfRes.data.numModels} model` : null].filter(Boolean).join(" · ") : "",
    ...(hfFound ? { meta: { name: hfRes.data.fullname || null } } : {}),
    ...(hfRes.ok || hfRes.status === 404 ? {} : { error: hfRes.error }),
  };

  const maRes = val(ma);
  const maFound = Boolean(maRes.ok && maRes.data?.username);
  const mastodon = {
    platform: "Mastodon",
    checked: maRes.ok || maRes.status === 404,
    found: maFound,
    url: maFound ? maRes.data.url || `https://mastodon.social/@${enc}` : `https://mastodon.social/@${enc}`,
    details: maFound ? maRes.data.display_name || maRes.data.acct : "",
    ...(maFound ? { meta: { name: maRes.data.display_name || null, followers: maRes.data.followers_count ?? null, createdAt: maRes.data.created_at || null } } : {}),
    ...(maRes.ok || maRes.status === 404 ? {} : { error: maRes.error }),
  };

  const liRes = val(li);
  const liFound = Boolean(liRes.ok && liRes.data?.id && !liRes.data?.closed);
  const lichess = {
    platform: "Lichess",
    checked: liRes.ok || liRes.status === 404,
    found: liFound,
    url: `https://lichess.org/@/${enc}`,
    details: liFound ? liRes.data.username || liRes.data.id : "",
    ...(liRes.ok || liRes.status === 404 ? {} : { error: liRes.error }),
  };

  const chRes = val(ch);
  const chFound = Boolean(chRes.ok && chRes.data?.username);
  const chesscom = {
    platform: "Chess.com",
    checked: chRes.ok || chRes.status === 404,
    found: chFound,
    url: `https://www.chess.com/member/${enc}`,
    details: chFound ? chRes.data.country?.split("/").pop() || chRes.data.username : "",
    ...(chRes.ok || chRes.status === 404 ? {} : { error: chRes.error }),
  };

  const npRes = val(np);
  const npCount = npRes.ok && Number(npRes.data?.total || 0) > 0 ? Number(npRes.data.total) : 0;
  const npm = {
    platform: "npm",
    checked: npRes.ok,
    found: npCount > 0,
    url: `https://www.npmjs.com/~${enc}`,
    details: npCount > 0 ? `${npCount} paket` : "",
    ...(npRes.ok ? {} : { error: npRes.error }),
  };

  const dhRes = val(dh);
  const dhFound = Boolean(dhRes.ok && dhRes.data?.username);
  const dockerhub = {
    platform: "DockerHub",
    checked: dhRes.ok || dhRes.status === 404,
    found: dhFound,
    url: `https://hub.docker.com/u/${enc}`,
    details: dhFound ? dhRes.data.full_name || dhRes.data.username : "",
    ...(dhFound ? { meta: { name: dhRes.data.full_name || null, createdAt: dhRes.data.date_joined || null } } : {}),
    ...(dhRes.ok || dhRes.status === 404 ? {} : { error: dhRes.error }),
  };

  const rgRes = val(rg);
  const rgFound = Boolean(rgRes.ok && Array.isArray(rgRes.data));
  const rubygems = {
    platform: "RubyGems",
    checked: rgRes.ok || rgRes.status === 404,
    found: rgFound,
    url: `https://rubygems.org/profiles/${enc}`,
    details: rgFound ? `${rgRes.data.length} gem` : "",
    ...(rgRes.ok || rgRes.status === 404 ? {} : { error: rgRes.error }),
  };

  const bbRes = val(bb);
  const bbFound = Boolean(bbRes.ok && (bbRes.data?.display_name || bbRes.data?.username));
  const bitbucket = {
    platform: "Bitbucket",
    checked: bbRes.ok || bbRes.status === 404,
    found: bbFound,
    url: `https://bitbucket.org/${enc}`,
    details: bbFound ? bbRes.data.display_name || bbRes.data.username : "",
    ...(bbFound ? { meta: { name: bbRes.data.display_name || null, createdAt: bbRes.data.created_on || null } } : {}),
    ...(bbRes.ok || bbRes.status === 404 ? {} : { error: bbRes.error }),
  };

  const textSite = (res, name, url) => ({
    platform: name,
    checked: res.status === 200 || res.status === 404,
    found: res.status === 200,
    url,
    details: res.status === 200 ? "Profil mevcut" : "",
    ...(res.status === 200 || res.status === 404 ? {} : { error: res.error }),
  });

  const packagist = textSite(val(pk), "Packagist", `https://packagist.org/users/${enc}/`);
  const replit = textSite(val(rp), "Replit", `https://replit.com/@${enc}`);
  const kaggle = textSite(val(kg), "Kaggle", `https://www.kaggle.com/${enc}`);
  const soundcloud = textSite(val(sc), "SoundCloud", `https://soundcloud.com/${enc}`);
  const sourceforge = textSite(val(sf), "SourceForge", `https://sourceforge.net/u/${enc}/profile/`);

  const crRes = val(cr);
  const crFound = Boolean(crRes.ok && crRes.data?.user?.login);
  const cratesio = {
    platform: "Crates.io",
    checked: crRes.ok || crRes.status === 404,
    found: crFound,
    url: `https://crates.io/users/${enc}`,
    details: crFound ? crRes.data.user.name || crRes.data.user.login : "",
    ...(crFound ? { meta: { name: crRes.data.user.name || null } } : {}),
    ...(crRes.ok || crRes.status === 404 ? {} : { error: crRes.error }),
  };

  const wkRes = val(wk);
  const wkUser = wkRes.ok && Array.isArray(wkRes.data?.query?.users) ? wkRes.data.query.users[0] : null;
  const wkFound = Boolean(wkUser && wkUser.userid != null && !Object.hasOwn(wkUser, "missing"));
  const wikipedia = {
    platform: "Wikipedia",
    checked: wkRes.ok,
    found: wkFound,
    url: `https://en.wikipedia.org/wiki/User:${enc}`,
    details: wkFound ? `${wkUser.editcount ?? 0} düzenleme` : "",
    ...(wkFound ? { meta: { createdAt: wkUser.registration || null } } : {}),
    ...(wkRes.ok ? {} : { error: wkRes.error }),
  };

  const soRes = val(so);
  const soItems = soRes.ok && Array.isArray(soRes.data?.items) ? soRes.data.items : [];
  const soMatch = soItems.find((u) => String(u?.display_name || "").trim().toLowerCase() === handle.toLowerCase()) || null;
  const stackoverflow = {
    platform: "StackOverflow",
    checked: soRes.ok,
    found: Boolean(soMatch),
    url: soMatch?.link || `https://stackoverflow.com/users?tab=reputation&search=${enc}`,
    details: soMatch ? `${soMatch.reputation ?? 0} itibar` : "",
    ...(soMatch ? { meta: { name: soMatch.display_name || null, location: soMatch.location || null, blog: soMatch.website_url || null } } : {}),
    ...(soRes.ok ? {} : { error: soRes.error }),
  };

  const grRes = val(gr);
  const grEntry = grRes.ok && Array.isArray(grRes.data?.entry) ? grRes.data.entry[0] : null;
  const gravatar = {
    platform: "Gravatar",
    checked: grRes.ok || grRes.status === 404,
    found: Boolean(grEntry),
    url: grEntry?.profileUrl || `https://gravatar.com/${enc}`,
    details: grEntry ? grEntry.displayName || grEntry.preferredUsername || "Profil" : "",
    ...(grEntry ? { meta: { name: grEntry.displayName || null, bio: grEntry.aboutMe || null } } : {}),
    ...(grRes.ok || grRes.status === 404 ? {} : { error: grRes.error }),
  };

  const ghSearchRaw = val(ghSearch);
  const githubRepos = ghSearchRaw.ok && Array.isArray(ghSearchRaw.data?.items)
    ? {
        ok: true,
        totalCount: Number(ghSearchRaw.data.total_count || ghSearchRaw.data.items.length),
        items: ghSearchRaw.data.items.slice(0, 5).map((r) => ({
          fullName: r?.full_name || "-",
          stars: r?.stargazers_count ?? 0,
          description: r?.description ? String(r.description).slice(0, 140) : "",
          url: r?.html_url || null,
        })),
      }
    : { ok: false, totalCount: 0, items: [], error: ghSearchRaw.error || "GitHub alinamadi" };

  const wikiRaw = val(wiki);
  const wikidata = wikiRaw.ok && Array.isArray(wikiRaw.data?.search)
    ? {
        ok: true,
        items: wikiRaw.data.search.slice(0, 4).map((e) => ({
          id: e?.id || "-",
          label: e?.label || "-",
          description: e?.description || "",
          url: e?.concepturi || (e?.id ? `https://www.wikidata.org/wiki/${e.id}` : null),
        })),
      }
    : { ok: false, items: [], error: wikiRaw.error || "Wikidata alinamadi" };

  const alexRaw = val(alex);
  const openalex = alexRaw.ok && Array.isArray(alexRaw.data?.results)
    ? {
        ok: true,
        count: Number(alexRaw.data?.meta?.count || alexRaw.data.results.length),
        items: alexRaw.data.results.slice(0, 4).map((w) => ({
          title: w?.display_name || w?.title || "-",
          year: w?.publication_year || null,
          citedBy: w?.cited_by_count ?? 0,
          url: w?.doi || w?.id || null,
        })),
      }
    : { ok: false, count: 0, items: [], error: alexRaw.error || "OpenAlex alinamadi" };

  const ransomRaw = val(ransom);
  const ransomware = ransomRaw.ok && Array.isArray(ransomRaw.data)
    ? {
        ok: true,
        count: ransomRaw.data.length,
        items: ransomRaw.data.slice(0, 5).map((v) => ({
          victim: v?.victim || v?.post_title || "-",
          group: v?.group || v?.group_name || "-",
          attackdate: v?.attackdate || v?.discovered || null,
          country: v?.country || null,
          activity: v?.activity || null,
          claimUrl: v?.claim_url || v?.post_url || null,
        })),
      }
    : {
        ok: false,
        count: 0,
        items: [],
        rateLimited: ransomRaw.status === 429,
        error: ransomRaw.status === 429 ? "Hız sınırı (1/dk)" : ransomRaw.error || "Ransomware.live alinamadi",
      };

  const webEnv = webEnvRes.status === "fulfilled" ? webEnvRes.value : { ok: false, items: [] };
  const webItems = webEnv?.ok && Array.isArray(webEnv.items) ? webEnv.items.slice(0, 5) : [];
  const web = {
    ok: Boolean(webEnv?.ok),
    backend: webEnv?.backend || null,
    items: webItems,
    error: webEnv?.ok ? null : webEnv?.error || null,
  };

  // Behavioral enrichment: GitHub Repos, GitHub Public Events, Reddit Submitted
  const langCounts = new Map();
  let totalStars = 0;
  const topRepos = [];
  const ghReposRaw = val(ghReposRes);
  if (ghReposRaw.ok && Array.isArray(ghReposRaw.data)) {
    for (const r of ghReposRaw.data) {
      if (r?.language) langCounts.set(r.language, (langCounts.get(r.language) || 0) + 1);
      totalStars += Number(r?.stargazers_count || 0);
      if (topRepos.length < 6) {
        topRepos.push({
          name: r?.full_name || r?.name || "-",
          language: r?.language || null,
          stars: r?.stargazers_count ?? 0,
          updatedAt: r?.pushed_at || r?.updated_at || null,
          url: r?.html_url || null,
        });
      }
    }
  }
  const techStack = [...langCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([language, count]) => ({ language, count }));

  const hourlyUtc = new Array(24).fill(0);
  let totalEvents = 0;
  let weekdayEvents = 0;
  let weekendEvents = 0;
  const emailSet = new Set();
  const commitNames = new Set();
  const ghEventsRaw = val(ghEventsRes);
  if (ghEventsRaw.ok && Array.isArray(ghEventsRaw.data)) {
    for (const ev of ghEventsRaw.data) {
      if (ev?.created_at) {
        const dt = new Date(ev.created_at);
        if (!Number.isNaN(dt.getTime())) {
          hourlyUtc[dt.getUTCHours()] += 1;
          totalEvents += 1;
          const dow = dt.getUTCDay();
          if (dow === 0 || dow === 6) weekendEvents += 1;
          else weekdayEvents += 1;
        }
      }
      const commits = Array.isArray(ev?.payload?.commits) ? ev.payload.commits : [];
      for (const c of commits) {
        const em = String(c?.author?.email || "").trim().toLowerCase();
        if (em && !em.includes("noreply") && !em.endsWith("@example.com") && classifyTarget(em, "email").type === "email") {
          if (emailSet.size < 3) emailSet.add(em);
        }
        const nm = String(c?.author?.name || "").trim();
        if (nm && commitNames.size < 4) commitNames.add(nm);
      }
    }
  }

  const subCounts = new Map();
  const rdSubRaw = val(rdSubmittedRes);
  const rdPosts = Array.isArray(rdSubRaw.data?.data?.children) ? rdSubRaw.data.data.children : [];
  for (const child of rdPosts) {
    const post = child?.data;
    if (post?.subreddit) subCounts.set(post.subreddit, (subCounts.get(post.subreddit) || 0) + 1);
    if (Number.isFinite(Number(post?.created_utc))) {
      const dt = new Date(Number(post.created_utc) * 1000);
      if (!Number.isNaN(dt.getTime())) {
        hourlyUtc[dt.getUTCHours()] += 1;
        totalEvents += 1;
        const dow = dt.getUTCDay();
        if (dow === 0 || dow === 6) weekendEvents += 1;
        else weekdayEvents += 1;
      }
    }
  }
  const topSubreddits = [...subCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([name, count]) => ({ name, count }));

  const platforms = [
    github, gitlab, hackernews, keybase, reddit, bluesky, devto, huggingface, mastodon, lichess, chesscom, npm,
    dockerhub, rubygems, bitbucket, packagist, replit, kaggle, soundcloud, sourceforge, cratesio, wikipedia, stackoverflow, gravatar,
  ];

  const domainSet = new Set();
  for (const p of platforms) {
    const rawBlog = p?.meta?.blog;
    if (!rawBlog) continue;
    const clsDom = classifyTarget(String(rawBlog), "domain");
    if (clsDom.type === "domain" && domainSet.size < 3) {
      domainSet.add(clsDom.value);
    }
  }

  const discoveredEmails = [...emailSet];
  const linkedDomains = [...domainSet];

  // 2nd-hop correlation (SSRF-safe, strictly bounded to 1 email + 1 linked domain)
  const hopTimeoutMs = Math.min(Number(timeoutMs) || DEFAULT_TIMEOUT_MS, 3500);
  const emailHopPromise = discoveredEmails[0]
    ? (async () => {
        const em = discoveredEmails[0];
        const [xpRes, pgpRes] = await Promise.allSettled([
          fetchJsonCapped(`https://api.xposedornot.com/v1/check-email/${encodeURIComponent(em)}`, { fetchFn, timeoutMs: hopTimeoutMs }),
          fetchTextCapped(`https://keys.openpgp.org/vks/v1/by-email/${encodeURIComponent(em)}`, { fetchFn, timeoutMs: hopTimeoutMs, maxBytes: 16384 }),
        ]);
        const xpRaw = val(xpRes);
        const flat = xpRaw.ok && xpRaw.data && !xpRaw.data.Error && Array.isArray(xpRaw.data.breaches)
          ? [...new Set(xpRaw.data.breaches.flat(Infinity).map((b) => String(b || "").trim()).filter(Boolean))].slice(0, 15)
          : [];
        const pgpRaw = val(pgpRes);
        return {
          email: em,
          breachCount: flat.length,
          breaches: flat,
          pgpFound: pgpRaw.status === 200,
        };
      })()
    : Promise.resolve(null);

  const domainHopPromise = linkedDomains[0]
    ? (async () => {
        const dom = linkedDomains[0];
        const canDns = dnsImpl && typeof dnsImpl.resolve4 === "function";
        const [aHop, mailHop, rdapHop] = await Promise.allSettled([
          canDns ? withTimeout(dnsImpl.resolve4(dom), hopTimeoutMs, "A timeout") : Promise.resolve([]),
          canDns ? resolveMailPosture(dom, dnsImpl, hopTimeoutMs) : Promise.resolve({ mx: [], spf: null, dmarc: null }),
          fetchJsonCapped(`https://rdap.org/domain/${encodeURIComponent(dom)}`, { fetchFn, timeoutMs: hopTimeoutMs }),
        ]);
        const rdapData = rdapHop.status === "fulfilled" && rdapHop.value?.ok ? rdapHop.value.data : null;
        return {
          domain: dom,
          a: aHop.status === "fulfilled" && Array.isArray(aHop.value) ? aHop.value.slice(0, 4) : [],
          spf: mailHop.status === "fulfilled" ? Boolean(mailHop.value?.spf) : false,
          dmarc: mailHop.status === "fulfilled" ? Boolean(mailHop.value?.dmarc) : false,
          registrar: rdapData ? pickRdapRegistrar(rdapData.entities) : null,
        };
      })()
    : Promise.resolve(null);

  const [emailIntelRes, domainIntelRes] = await Promise.allSettled([emailHopPromise, domainHopPromise]);
  const secondHop = {
    emailIntel: emailIntelRes.status === "fulfilled" ? emailIntelRes.value : null,
    domainIntel: domainIntelRes.status === "fulfilled" ? domainIntelRes.value : null,
  };

  const foundCount = platforms.filter((p) => p.found).length;
  const summaryLines = [
    `@${handle} omni profil taraması (${foundCount}/${platforms.length} platformda bulundu):`,
    ...platforms.map((p) =>
      p.found
        ? `✓ ${p.platform}: BULUNDU${p.details ? ` (${p.details})` : ""} -> ${p.url}`
        : p.checked
        ? `✗ ${p.platform}: Bulunamadı`
        : `? ${p.platform}: Erişilemedi (${p.error || "hata"})`
    ),
  ];
  if (techStack.length) {
    summaryLines.push(`Teknoloji Yığını: ${techStack.map((t) => `${t.language} (${t.count})`).join(", ")}`);
  }
  if (topSubreddits.length) {
    summaryLines.push(`İlgi Alanları (Reddit): ${topSubreddits.map((s) => `r/${s.name}`).join(", ")}`);
  }
  if (secondHop.emailIntel) {
    summaryLines.push(`2. Katman E-posta (${secondHop.emailIntel.email}): ${secondHop.emailIntel.breachCount} ihlal · PGP=${secondHop.emailIntel.pgpFound ? "Var" : "Yok"}`);
  }
  if (secondHop.domainIntel) {
    summaryLines.push(`2. Katman Domain (${secondHop.domainIntel.domain}): IP=${secondHop.domainIntel.a.join(", ") || "-"} · Registrar=${secondHop.domainIntel.registrar || "-"}`);
  }
  if (githubRepos.ok && githubRepos.totalCount > 0) {
    summaryLines.push(`Derin Kod (GitHub): ${githubRepos.totalCount} ilgili depo`);
  }
  if (wikidata.ok && wikidata.items.length > 0) {
    summaryLines.push(`Wikidata: ${wikidata.items[0].id} (${wikidata.items[0].label})`);
  }
  if (openalex.ok && openalex.count > 0) {
    summaryLines.push(`Akademik (OpenAlex): ${openalex.count} çalışma`);
  }
  if (ransomware.ok && ransomware.count > 0) {
    summaryLines.push(`Darknet (Ransomware.live): ${ransomware.count} eşleşme`);
  }

  return {
    data: {
      handle,
      foundCount,
      platforms,
      activity: {
        techStack,
        topRepos,
        totalStars,
        hourlyUtc,
        totalEvents,
        weekdayEvents,
        weekendEvents,
        topSubreddits,
        discoveredEmails,
        commitNames: [...commitNames],
        linkedDomains,
      },
      secondHop,
      deepweb: { ransomware, openalex, wikidata, githubRepos, web },
    },
    summaryLines,
  };
}

async function lookupDeepWeb(query, { fetchFn, reachRunner, timeoutMs }) {
  const enc = encodeURIComponent(query);
  const runner = typeof reachRunner === "function" ? reachRunner : agentReachKb.runReachAction;

  const [ransomRes, alexRes, crossRes, wikiRes, ghRes, webRes] = await Promise.allSettled([
    fetchJsonCapped(`https://api.ransomware.live/v2/searchvictims/${enc}`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://api.openalex.org/works?search=${enc}&per-page=5`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://api.crossref.org/works?query=${enc}&rows=5`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://www.wikidata.org/w/api.php?action=wbsearchentities&search=${enc}&language=en&format=json&limit=5`, { fetchFn, timeoutMs }),
    fetchJsonCapped(`https://api.github.com/search/repositories?q=${enc}&per_page=5`, { fetchFn, timeoutMs }),
    runner("web", "search", { query, limit: 5 }),
  ]);

  const ransomRaw = ransomRes.status === "fulfilled" ? ransomRes.value : { ok: false, error: ransomRes.reason?.message };
  const ransomware = ransomRaw.ok && Array.isArray(ransomRaw.data)
    ? {
        ok: true,
        count: ransomRaw.data.length,
        items: ransomRaw.data.slice(0, 8).map((v) => ({
          victim: v?.victim || v?.post_title || "-",
          group: v?.group || v?.group_name || "-",
          attackdate: v?.attackdate || v?.discovered || null,
          country: v?.country || null,
          activity: v?.activity || null,
          claimUrl: v?.claim_url || v?.post_url || null,
        })),
      }
    : {
        ok: false,
        count: 0,
        items: [],
        rateLimited: ransomRaw.status === 429,
        error: ransomRaw.status === 429 ? "Hız sınırı (1/dk)" : ransomRaw.error || "Ransomware.live alinamadi",
      };

  const alexRaw = alexRes.status === "fulfilled" ? alexRes.value : { ok: false, error: alexRes.reason?.message };
  const openalex = alexRaw.ok && Array.isArray(alexRaw.data?.results)
    ? {
        ok: true,
        count: Number(alexRaw.data?.meta?.count || alexRaw.data.results.length),
        items: alexRaw.data.results.slice(0, 5).map((w) => ({
          title: w?.display_name || w?.title || "-",
          year: w?.publication_year || null,
          citedBy: w?.cited_by_count ?? 0,
          url: w?.doi || w?.id || null,
        })),
      }
    : { ok: false, count: 0, items: [], error: alexRaw.error || "OpenAlex alinamadi" };

  const crossRaw = crossRes.status === "fulfilled" ? crossRes.value : { ok: false, error: crossRes.reason?.message };
  const crossref = crossRaw.ok && Array.isArray(crossRaw.data?.message?.items)
    ? {
        ok: true,
        count: Number(crossRaw.data.message["total-results"] || crossRaw.data.message.items.length),
        items: crossRaw.data.message.items.slice(0, 5).map((it) => ({
          title: Array.isArray(it?.title) ? it.title[0] : it?.title || it?.DOI || "-",
          doi: it?.DOI || null,
          url: it?.URL || (it?.DOI ? `https://doi.org/${it.DOI}` : null),
          publisher: it?.publisher || null,
        })),
      }
    : { ok: false, count: 0, items: [], error: crossRaw.error || "Crossref alinamadi" };

  const wikiRaw = wikiRes.status === "fulfilled" ? wikiRes.value : { ok: false, error: wikiRes.reason?.message };
  const wikidata = wikiRaw.ok && Array.isArray(wikiRaw.data?.search)
    ? {
        ok: true,
        items: wikiRaw.data.search.slice(0, 5).map((e) => ({
          id: e?.id || "-",
          label: e?.label || "-",
          description: e?.description || "",
          url: e?.concepturi || (e?.id ? `https://www.wikidata.org/wiki/${e.id}` : null),
        })),
      }
    : { ok: false, items: [], error: wikiRaw.error || "Wikidata alinamadi" };

  const ghRaw = ghRes.status === "fulfilled" ? ghRes.value : { ok: false, error: ghRes.reason?.message };
  const githubRepos = ghRaw.ok && Array.isArray(ghRaw.data?.items)
    ? {
        ok: true,
        totalCount: Number(ghRaw.data.total_count || ghRaw.data.items.length),
        items: ghRaw.data.items.slice(0, 5).map((r) => ({
          fullName: r?.full_name || "-",
          stars: r?.stargazers_count ?? 0,
          description: r?.description ? String(r.description).slice(0, 140) : "",
          url: r?.html_url || null,
        })),
      }
    : { ok: false, totalCount: 0, items: [], error: ghRaw.error || "GitHub alinamadi" };

  const webEnv = webRes.status === "fulfilled" ? webRes.value : { ok: false, items: [] };
  const webItems = webEnv?.ok && Array.isArray(webEnv.items) ? webEnv.items.slice(0, 5) : [];
  const web = {
    ok: Boolean(webEnv?.ok),
    backend: webEnv?.backend || null,
    items: webItems,
    error: webEnv?.ok ? null : webEnv?.error || null,
  };

  const summaryLines = [
    ransomware.ok
      ? `Darknet / Ransomware.live: ${ransomware.count} kayıt${ransomware.items[0] ? ` (Son: ${ransomware.items[0].victim} · ${ransomware.items[0].group})` : ""}`
      : `Darknet / Ransomware.live: ${ransomware.error}`,
    openalex.ok
      ? `Akademik Derin Web (OpenAlex): ${openalex.count} çalışma (${openalex.items.length} özet)`
      : `OpenAlex: ${openalex.error}`,
    crossref.ok
      ? `Crossref DOI: ${crossref.count} yayın (${crossref.items.length} özet)`
      : `Crossref: ${crossref.error}`,
    wikidata.ok
      ? `Wikidata Varlıklar: ${wikidata.items.length} eşleşme${wikidata.items[0] ? ` (${wikidata.items[0].id}: ${wikidata.items[0].label})` : ""}`
      : `Wikidata: ${wikidata.error}`,
    githubRepos.ok
      ? `GitHub Kod/Depo: ${githubRepos.totalCount} depo (${githubRepos.items.length} öne çıkan)`
      : `GitHub: ${githubRepos.error}`,
    web.ok && webItems.length
      ? `Canlı Web (${web.backend || "web"}): ${webItems.length} sonuç`
      : `Canlı Web: ${web.error?.message || "Sonuç yok"}`,
  ];

  return {
    data: { ransomware, openalex, crossref, wikidata, githubRepos, web },
    summaryLines,
  };
}

async function lookupWebQuery(query, { fetchFn, reachRunner, timeoutMs }) {
  return lookupDeepWeb(query, { fetchFn, reachRunner, timeoutMs });
}

function extractEnrichmentGraph(type, target, data) {
  const facts = [];
  const assets = [];
  const seenAssets = new Set();

  function addFact(parent, text, source) {
    if (facts.length >= 40) return;
    const t = String(text || "").trim();
    if (!t) return;
    facts.push({
      parent: String(parent || target || "").trim(),
      text: t,
      source: String(source || "osint"),
    });
  }

  function addAsset(assetType, value, pivotable = false, extra = null) {
    if (assets.length >= 36) return;
    const cleanType = String(assetType || "").trim();
    const cleanVal = String(value || "").trim();
    if (!cleanType || !cleanVal) return;
    const key = `${cleanType}:${cleanVal.toLowerCase()}`;
    if (seenAssets.has(key)) return;
    seenAssets.add(key);
    const entry = { type: cleanType, value: cleanVal, pivotable: Boolean(pivotable) };
    if (extra && typeof extra.url === "string" && extra.url) {
      entry.url = extra.url;
    }
    assets.push(entry);
  }

  if (!data || typeof data !== "object") {
    return { facts, assets };
  }

  if (type === "domain") {
    const dnsInfo = data.dns || {};
    for (const ip of Array.isArray(dnsInfo.a) ? dnsInfo.a : []) {
      addFact(target, `A ${ip}`, "dns");
      addAsset("ip", ip, isPublicIp(ip));
    }
    for (const ip6 of Array.isArray(dnsInfo.aaaa) ? dnsInfo.aaaa : []) {
      addFact(target, `AAAA ${ip6}`, "dns");
      addAsset("ip", ip6, isPublicIp(ip6));
    }
    for (const ns of Array.isArray(dnsInfo.ns) ? dnsInfo.ns : []) {
      const cleanNs = String(ns).replace(/\.$/, "");
      addFact(target, `NS ${cleanNs}`, "dns");
      addAsset("nameserver", cleanNs, true);
    }
    for (const mx of Array.isArray(dnsInfo.mx) ? dnsInfo.mx : []) {
      addFact(target, `MX ${mx}`, "dns");
      const mxHost = String(mx).split(/\s+/)[0].replace(/\.$/, "");
      if (mxHost) addAsset("mail", mxHost, false);
    }
    if (dnsInfo.spf) addFact(target, `SPF ${dnsInfo.spf}`, "dns");
    if (dnsInfo.dmarc) addFact(target, `DMARC ${dnsInfo.dmarc}`, "dns");
    for (const ptrItem of Array.isArray(dnsInfo.ptr) ? dnsInfo.ptr : []) {
      for (const h of Array.isArray(ptrItem?.hostnames) ? ptrItem.hostnames : []) {
        addFact(target, `reverse-dns ${ptrItem.ip} -> ${h}`, "reverse-dns");
        addAsset("subdomain", h, true);
      }
    }
    if (data.rdap?.ok) {
      if (data.rdap.registrar) addFact(target, `Registrar: ${data.rdap.registrar}`, "rdap");
      if (data.rdap.created) addFact(target, `Created: ${String(data.rdap.created).slice(0, 10)}`, "rdap");
      if (data.rdap.expires) addFact(target, `Expires: ${String(data.rdap.expires).slice(0, 10)}`, "rdap");
      for (const ns of Array.isArray(data.rdap.nameservers) ? data.rdap.nameservers : []) {
        addAsset("nameserver", String(ns).replace(/\.$/, ""), true);
      }
    }
    if (data.crtsh?.ok) {
      addFact(target, `crt.sh: ${data.crtsh.totalCerts || 0} sertifika, ${data.crtsh.uniqueSubdomainsCount || 0} alt alan`, "crt.sh");
      for (const sub of Array.isArray(data.crtsh.subdomains) ? data.crtsh.subdomains : []) {
        addAsset("subdomain", sub, true);
      }
    }
    if (data.wayback?.ok && data.wayback.available) {
      addFact(target, `Wayback snapshot: ${data.wayback.timestamp || "-"}`, "wayback");
      if (data.wayback.url) addAsset("archive", data.wayback.url, false, { url: data.wayback.url });
    }
    if (data.shodan?.ok) {
      for (const port of (data.shodan.ports || []).slice(0, 10)) {
        addFact(data.shodan.ip || target, `Açık Port ${port}`, "shodan");
        addAsset("port", `port:${port}`, false);
      }
      for (const cve of (data.shodan.vulns || []).slice(0, 10)) {
        addFact(data.shodan.ip || target, `Shodan CVE: ${cve}`, "shodan");
        addAsset("cve", cve, true);
      }
    }
    if (data.otx?.ok && data.otx.pulseCount > 0) {
      addFact(target, `AlienVault OTX: ${data.otx.pulseCount} tehdit nabzı`, "otx");
      for (const pName of (data.otx.pulses || []).slice(0, 4)) {
        addAsset("threat", pName, false);
      }
    }
    if (data.ransomware?.ok && data.ransomware.count > 0) {
      for (const item of (data.ransomware.items || []).slice(0, 4)) {
        addFact(target, `Ransomware.live: ${item.victim} (${item.group})`, "ransomware.live");
        addAsset("darknet", `${item.victim} [${item.group}]`, false);
      }
    }
  } else if (type === "ip") {
    if (data.geo?.ok) {
      const loc = [data.geo.country, data.geo.city].filter(Boolean).join(" / ");
      if (loc) addFact(target, `Konum: ${loc}`, "geo");
      if (data.geo.asn) {
        const asnLabel = `AS${data.geo.asn}${data.geo.org ? ` (${data.geo.org})` : ""}`;
        addFact(target, `Ağ: ${asnLabel}`, "geo");
        addAsset("asn", asnLabel, false);
      } else if (data.geo.org || data.geo.isp) {
        addFact(target, `Sağlayıcı: ${data.geo.org || data.geo.isp}`, "geo");
      }
    }
    if (data.rdap?.ok) {
      addFact(
        target,
        `RDAP: ${data.rdap.name || data.rdap.handle || "-"} [${data.rdap.startAddress || "?"}-${data.rdap.endAddress || "?"}]`,
        "rdap"
      );
    }
    if (data.ptr?.ok) {
      for (const host of Array.isArray(data.ptr.hostnames) ? data.ptr.hostnames : []) {
        addFact(target, `PTR ${host}`, "reverse-dns");
        addAsset("subdomain", host, true);
      }
    }
    if (data.shodan?.ok) {
      for (const port of (data.shodan.ports || []).slice(0, 12)) {
        addFact(target, `Açık Port ${port}`, "shodan");
        addAsset("port", `port:${port}`, false);
      }
      for (const cve of (data.shodan.vulns || []).slice(0, 10)) {
        addFact(target, `Shodan CVE: ${cve}`, "shodan");
        addAsset("cve", cve, true);
      }
      for (const h of (data.shodan.hostnames || []).slice(0, 6)) {
        addAsset("subdomain", h, true);
      }
    }
    if (data.ripestat?.ok && data.ripestat.resource) {
      addFact(target, `BGP Prefix: ${data.ripestat.resource}`, "ripestat");
      addAsset("prefix", data.ripestat.resource, false);
    }
    if (data.otx?.ok && data.otx.pulseCount > 0) {
      addFact(target, `AlienVault OTX: ${data.otx.pulseCount} tehdit nabzı`, "otx");
      for (const pName of (data.otx.pulses || []).slice(0, 4)) {
        addAsset("threat", pName, false);
      }
    }
  } else if (type === "email") {
    if (data.domain) {
      addFact(target, `E-posta alan adı: ${data.domain}`, "email");
      addAsset("domain", data.domain, true);
    }
    if (data.gravatar?.ok && data.gravatar.found) {
      const label = data.gravatar.displayName || "Gravatar Profili";
      addFact(target, `Gravatar: ${label}`, "gravatar");
      addAsset("profile", `Gravatar:${label}`, false, { url: data.gravatar.profileUrl || undefined });
    }
    if (data.breaches?.ok && data.breaches.found) {
      for (const b of (data.breaches.breaches || []).slice(0, 10)) {
        addFact(target, `İhlal: ${b}`, "xposedornot");
        addAsset("breach", b, false);
      }
    }
    if (data.pgp?.ok && data.pgp.found) {
      addFact(target, "OpenPGP açık anahtarı bulundu", "openpgp");
      addAsset("pgp", `OpenPGP:${target}`, false);
    }
    const mail = data.mailDns || {};
    for (const mx of Array.isArray(mail.mx) ? mail.mx : []) {
      addFact(data.domain || target, `MX ${mx}`, "dns");
    }
    if (mail.spf) addFact(data.domain || target, `SPF ${mail.spf}`, "dns");
    if (mail.dmarc) addFact(data.domain || target, `DMARC ${mail.dmarc}`, "dns");
  } else if (type === "phone") {
    const ph = data.phone || {};
    addFact(target, `E.164: ${ph.e164 || target}`, "phone");
    if (ph.location) addFact(target, `Bölge: ${ph.location}`, "phone");
    if (ph.carrier) addFact(target, `Operatör: ${ph.carrier}`, "phone");
    if (ph.whatsappUrl) addAsset("url", `WhatsApp:${ph.e164 || target}`, false, { url: ph.whatsappUrl });
    if (ph.telegramUrl) addAsset("url", `Telegram:${ph.e164 || target}`, false, { url: ph.telegramUrl });
  } else if (type === "cve") {
    const nvd = data.nvd || {};
    if (nvd.ok && nvd.found) {
      addFact(target, `CVSS ${nvd.cvssScore ?? "-"} (${nvd.cvssSeverity || "-"})`, "nvd");
      if (nvd.published) addFact(target, `Yayın: ${String(nvd.published).slice(0, 10)}`, "nvd");
      if (nvd.vulnStatus) addFact(target, `Durum: ${nvd.vulnStatus}`, "nvd");
      if (Array.isArray(nvd.cwes) && nvd.cwes.length) {
        addFact(target, `CWE: ${nvd.cwes.join(", ")}`, "nvd");
      }
      for (const refUrl of Array.isArray(nvd.references) ? nvd.references : []) {
        addAsset("url", refUrl, false, { url: refUrl });
      }
    }
  } else if (type === "username") {
    const handle = data.handle || target;
    for (const p of Array.isArray(data.platforms) ? data.platforms : []) {
      if (p?.found) {
        addFact(target, `${p.platform}: ${p.details || "Bulundu"}`, "profile");
        addAsset("profile", `${p.platform}:${handle}`, false, { url: p.url });
        const m = p.meta || {};
        if (m.company) {
          addFact(target, `Kurum (${p.platform}): ${m.company}`, "profile");
          addAsset("org", m.company, false);
        }
        if (m.location) {
          addFact(target, `Konum (${p.platform}): ${m.location}`, "profile");
          addAsset("location", m.location, false);
        }
        if (m.blog) {
          try {
            const u = new URL(String(m.blog));
            if ((u.protocol === "https:" || u.protocol === "http:") && DOMAIN_RE.test(u.hostname)) {
              addAsset("domain", u.hostname.toLowerCase(), true, { url: u.href });
            }
          } catch {}
        }
      }
    }
    const dw = data.deepweb || {};
    for (const item of Array.isArray(dw.ransomware?.items) ? dw.ransomware.items : []) {
      addFact(target, `${item.victim} · Grup: ${item.group}`, "ransomware.live");
      addAsset("darknet", `${item.victim} [${item.group}]`, false);
    }
    for (const w of Array.isArray(dw.wikidata?.items) ? dw.wikidata.items : []) {
      addFact(target, `${w.id}: ${w.label}`, "wikidata");
      addAsset("entity", `${w.id}: ${w.label}`, false, { url: w.url || undefined });
    }
    for (const p of Array.isArray(dw.openalex?.items) ? dw.openalex.items : []) {
      addFact(target, `${p.title} (${p.year || "-"})`, "openalex");
      addAsset("paper", p.title, false, { url: p.url || undefined });
    }
    for (const r of Array.isArray(dw.githubRepos?.items) ? dw.githubRepos.items : []) {
      addFact(target, `${r.fullName} (★${r.stars})`, "github");
      addAsset("repo", r.fullName, false, { url: r.url || undefined });
    }
    for (const item of Array.isArray(dw.web?.items) ? dw.web.items : []) {
      if (item?.url) {
        addFact(target, item.title || item.url, dw.web.backend || "web");
        addAsset("url", item.url, false, { url: item.url });
      }
    }
    const act = data.activity || {};
    for (const ts of Array.isArray(act.techStack) ? act.techStack : []) {
      addFact(target, `Teknoloji: ${ts.language} (${ts.count} repo)`, "github");
    }
    for (const sub of Array.isArray(act.topSubreddits) ? act.topSubreddits : []) {
      addFact(target, `İlgi: r/${sub.name} (${sub.count} gönderi)`, "reddit");
    }
    for (const em of Array.isArray(act.discoveredEmails) ? act.discoveredEmails : []) {
      addFact(target, `Commit E-posta: ${em}`, "github-events");
      addAsset("email", em, true);
    }
    if (data.secondHop?.emailIntel) {
      const ei = data.secondHop.emailIntel;
      for (const b of Array.isArray(ei.breaches) ? ei.breaches.slice(0, 6) : []) {
        addFact(ei.email, `İhlal: ${b}`, "xposedornot");
        addAsset("breach", b, false);
      }
      if (ei.pgpFound) addFact(ei.email, "OpenPGP anahtarı bulundu", "openpgp");
    }
    if (data.secondHop?.domainIntel) {
      const di = data.secondHop.domainIntel;
      for (const ip of Array.isArray(di.a) ? di.a : []) {
        addFact(di.domain, `A ${ip}`, "dns");
        addAsset("ip", ip, isPublicIp(ip));
      }
      if (di.registrar) addFact(di.domain, `Registrar: ${di.registrar}`, "rdap");
    }
  } else if (type === "deepweb" || type === "query") {
    for (const item of Array.isArray(data.ransomware?.items) ? data.ransomware.items : []) {
      addFact(target, `${item.victim} · Grup: ${item.group} (${item.country || "-"})`, "ransomware.live");
      addAsset("darknet", `${item.victim} [${item.group}]`, false);
    }
    for (const w of Array.isArray(data.wikidata?.items) ? data.wikidata.items : []) {
      addFact(target, `${w.id}: ${w.label}${w.description ? ` — ${w.description}` : ""}`, "wikidata");
      addAsset("entity", `${w.id}: ${w.label}`, false, { url: w.url || undefined });
    }
    for (const p of Array.isArray(data.openalex?.items) ? data.openalex.items : []) {
      addFact(target, `${p.title} (${p.year || "-"})`, "openalex");
      addAsset("paper", p.title, false, { url: p.url || undefined });
    }
    for (const c of Array.isArray(data.crossref?.items) ? data.crossref.items : []) {
      addFact(target, `${c.title}${c.doi ? ` [DOI:${c.doi}]` : ""}`, "crossref");
    }
    for (const r of Array.isArray(data.githubRepos?.items) ? data.githubRepos.items : []) {
      addFact(target, `${r.fullName} (★${r.stars})`, "github");
      addAsset("repo", r.fullName, false, { url: r.url || undefined });
    }
    for (const item of Array.isArray(data.web?.items) ? data.web.items : []) {
      if (item?.url) {
        addFact(target, item.title || item.url, data.web.backend || "web");
        addAsset("url", item.url, false, { url: item.url });
      }
    }
  } else if (type === "query_unused") {
    for (const item of Array.isArray(data.web?.items) ? data.web.items : []) {
      if (item?.url) {
        addFact(target, item.title || item.url, data.web.backend || "web");
        addAsset("url", item.url, false, { url: item.url });
      }
    }
  }

  return { facts, assets };
}

function cacheGet(key) {
  const entry = liveCache.get(key);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    liveCache.delete(key);
    return null;
  }
  return entry.value;
}

function cacheSet(key, value) {
  if (liveCache.size >= MAX_CACHE_ENTRIES) {
    const oldest = liveCache.keys().next().value;
    if (oldest !== undefined) liveCache.delete(oldest);
  }
  liveCache.set(key, { expiresAt: Date.now() + CACHE_TTL_MS, value });
}

async function runLiveOsintLookup(rawInput, opts = {}) {
  const {
    type: forcedType = "",
    fetchFn = globalThis.fetch,
    dnsImpl = dns.promises,
    reachRunner = agentReachKb.runReachAction,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    bypassCache = false,
  } = opts;

  const cls = classifyTarget(rawInput, forcedType);
  if (cls.type === "invalid" || cls.type === "blocked") {
    return {
      ok: false,
      target: String(rawInput ?? "").trim(),
      type: cls.type,
      cached: false,
      error: {
        code: "BAD_INPUT",
        message: cls.error,
      },
      summaryLines: [cls.error],
      data: null,
      facts: [],
      assets: [],
      pivotLinks: [],
      profile: null,
      neuralNetwork: null,
      catalogTotalMatched: 0,
      catalogTools: [],
    };
  }

  const hasCustomDi =
    opts.fetchFn !== undefined ||
    opts.dnsImpl !== undefined ||
    opts.reachRunner !== undefined;
  const cacheKey = `${cls.type}:${cls.value}`;
  if (!hasCustomDi && !bypassCache) {
    const cached = cacheGet(cacheKey);
    if (cached) {
      return { ...cached, cached: true };
    }
  }

  const effectiveReachRunner =
    opts.reachRunner !== undefined
      ? opts.reachRunner
      : opts.fetchFn !== undefined
      ? null
      : agentReachKb.runReachAction;

  const startedAt = Date.now();
  let lookupResult;
  if (cls.type === "ip") {
    lookupResult = await lookupIp(cls.value, { fetchFn, dnsImpl, timeoutMs });
  } else if (cls.type === "domain") {
    lookupResult = await lookupDomain(cls.value, { fetchFn, dnsImpl, timeoutMs });
  } else if (cls.type === "email") {
    lookupResult = await lookupEmail(cls.value, cls.domain, { fetchFn, dnsImpl, timeoutMs });
  } else if (cls.type === "phone") {
    const noPlus = cls.value.replace(/^\+/, "");
    lookupResult = {
      summaryLines: [
        `Telefon Hedefi: ${cls.value}`,
        "Derin tarama katmanı operatör, ülke/bölge, saat dilimi, Ahmia ve web dorklarını çalıştırır.",
      ],
      data: {
        phone: {
          e164: cls.value,
          whatsappUrl: `https://wa.me/${noPlus}`,
          telegramUrl: `https://t.me/+${noPlus}`,
        },
      },
    };
  } else if (cls.type === "cve") {
    lookupResult = await lookupCve(cls.value, { fetchFn, timeoutMs });
  } else if (cls.type === "username") {
    lookupResult = await lookupUsername(cls.value, { fetchFn, dnsImpl, reachRunner: effectiveReachRunner, timeoutMs });
  } else if (cls.type === "deepweb") {
    lookupResult = await lookupDeepWeb(cls.value, { fetchFn, reachRunner: effectiveReachRunner || reachRunner, timeoutMs });
  } else {
    lookupResult = await lookupWebQuery(cls.value, { fetchFn, reachRunner: effectiveReachRunner || reachRunner, timeoutMs });
  }

  const catalog = osintKb.searchTools(cls.value, { limit: 6 });
  const graph = extractEnrichmentGraph(cls.type, cls.value, lookupResult.data);
  const result = {
    ok: true,
    target: cls.value,
    type: cls.type,
    cached: false,
    elapsedMs: Date.now() - startedAt,
    summaryLines: lookupResult.summaryLines,
    data: lookupResult.data,
    facts: graph.facts,
    assets: graph.assets,
    pivotLinks: buildPivotLinks(cls.type, cls.value),
    observables: catalog.observables,
    catalogTotalMatched: catalog.totalMatched,
    catalogTools: catalog.tools,
  };
  const profile = osintProfiler.buildOsintProfile(result);
  result.profile = profile;
  result.neuralNetwork = profile.neuralNetwork;

  if (!hasCustomDi && !bypassCache) {
    cacheSet(cacheKey, result);
  }
  return result;
}

function formatLiveOsintReply(result) {
  if (!result) return "OSINT sorgusu başarısız.";
  if (!result.ok) {
    return `Canlı OSINT Engeli/Hatası: ${result.error?.message || "Geçersiz hedef."}`;
  }
  const header = `Canlı OSINT [${result.type.toUpperCase()}] — ${result.target} (${result.elapsedMs ?? 0}ms):`;
  const lines = [header, ...(result.summaryLines || [])];
  if (Array.isArray(result.catalogTools) && result.catalogTools.length > 0) {
    lines.push(
      "İlgili Katalog Araçları: " +
        result.catalogTools
          .slice(0, 4)
          .map((t) => `${t.name} (${t.url})`)
          .join(" | ")
    );
  }
  return lines.join("\n");
}

function validateCorpReconDomain(rawInput) {
  const clean = typeof rawInput === "string" || typeof rawInput === "number"
    ? String(rawInput).trim()
    : "";
  if (!clean) {
    return { ok: false, blocked: false, error: "Alan adı (domain) boş olamaz." };
  }
  if (clean.length > 253) {
    return { ok: false, blocked: true, error: "Alan adı çok uzun (en fazla 253 karakter)." };
  }
  if (/[\u0000-\u001f\u007f]/.test(clean) || CORP_RECON_SHELL_META_RE.test(clean)) {
    return { ok: false, blocked: true, error: "Geçersiz veya güvenli olmayan karakter içeren alan adı reddedildi." };
  }
  if (clean.startsWith("-")) {
    return { ok: false, blocked: true, error: "Geçersiz alan adı formatı." };
  }

  let candidate = clean;
  if (candidate.includes("@")) {
    const emailMatch = candidate.match(EMAIL_RE);
    if (!emailMatch) {
      return { ok: false, blocked: true, error: "Geçersiz alan adı veya kimlik bilgisi içeren URL reddedildi." };
    }
    candidate = emailMatch[1];
  } else if (!/^https?:\/\//i.test(candidate) && (candidate.includes("/") || candidate.includes(":"))) {
    return { ok: false, blocked: true, error: "Geçersiz alan adı formatı (yalnızca alan adı veya http(s) URL kabul edilir)." };
  }

  let host = "";
  try {
    const normalized = agentReachKb.normalizePublicHttpUrl(candidate);
    const parsed = new URL(normalized);
    host = (parsed.hostname || "").toLowerCase().replace(/\.$/, "");
  } catch {
    return {
      ok: false,
      blocked: true,
      error: "SSRF koruması: yalnızca herkese açık (public) alan adları taranabilir.",
    };
  }

  const bareHost = host.replace(/^\[|\]$/g, "");
  if (
    !bareHost ||
    agentReachKb.parseIpv4LiteralToUint32(bareHost) !== null ||
    net.isIP(bareHost) !== 0
  ) {
    return {
      ok: false,
      blocked: true,
      error: "Kurumsal keşif için IP adresi değil, herkese açık bir alan adı (domain) gereklidir.",
    };
  }
  if (
    INTERNAL_SINGLE_HOSTS.has(bareHost) ||
    CORP_RECON_BLOCKED_SUFFIXES.some((s) => bareHost.endsWith(s)) ||
    !DOMAIN_RE.test(bareHost)
  ) {
    return {
      ok: false,
      blocked: true,
      error: "SSRF koruması: dahili, yerel veya geçersiz alan adı reddedildi.",
    };
  }
  const labels = bareHost.split(".");
  if (labels.some((lbl) => !lbl || lbl.startsWith("-") || lbl.endsWith("-"))) {
    return { ok: false, blocked: true, error: "Geçersiz DNS etiket formatı." };
  }

  return { ok: true, blocked: false, domain: bareHost };
}

function normalizeCorpReconPayload(raw, fallbackDomain = "") {
  const src = raw && typeof raw === "object" ? raw : {};
  const strList = (arr, max) => {
    if (!Array.isArray(arr)) return [];
    const seen = new Set();
    const out = [];
    for (const item of arr) {
      const s = String(item || "").trim();
      if (!s || seen.has(s)) continue;
      seen.add(s);
      out.push(s);
      if (out.length >= max) break;
    }
    return out;
  };
  const hosts = Array.isArray(src.hosts)
    ? src.hosts
        .filter((h) => h && typeof h === "object")
        .slice(0, 100)
        .map((h) => ({
          host: String(h.host || "").trim(),
          url: String(h.url || "").trim(),
          statusCode: Number.isFinite(Number(h.statusCode)) ? Number(h.statusCode) : null,
          title: String(h.title || "").trim().slice(0, 180),
          tech: strList(h.tech, 16),
        }))
    : [];
  const rawDns = src.dns_intel && typeof src.dns_intel === "object" ? src.dns_intel : {};
  const rawAvail = src.tools_available && typeof src.tools_available === "object" ? src.tools_available : {};
  const domain = String(src.domain || fallbackDomain || "").trim().toLowerCase();

  return {
    ok: Boolean(src.ok),
    ...(src.blocked ? { blocked: true } : {}),
    domain,
    tools_used: strList(src.tools_used, 20),
    tools_available: {
      bbot: Boolean(rawAvail.bbot),
      theHarvester: Boolean(rawAvail.theHarvester),
      subfinder: Boolean(rawAvail.subfinder),
      httpx: Boolean(rawAvail.httpx),
    },
    emails: strList(src.emails, 100),
    subdomains: strList(src.subdomains, 200),
    hosts,
    ips: strList(src.ips, 100),
    dns_intel: {
      mx: strList(rawDns.mx, 30),
      spf: strList(rawDns.spf, 20),
      dmarc: strList(rawDns.dmarc, 20),
      txt_providers: strList(rawDns.txt_providers, 20),
    },
    notes: strList(src.notes, 30),
    durationMs: Number.isFinite(Number(src.durationMs)) ? Number(src.durationMs) : null,
    ...(src.error ? { error: typeof src.error === "string" ? src.error : src.error } : {}),
  };
}

async function runCorpRecon(rawDomain, opts = {}) {
  const valid = validateCorpReconDomain(rawDomain);
  if (!valid.ok) {
    return {
      ok: false,
      blocked: valid.blocked,
      domain: String(rawDomain || "").trim().slice(0, 120),
      error: {
        code: "BAD_INPUT",
        message: valid.error,
      },
    };
  }

  const injectedRunner = typeof opts.runner === "function"
    ? opts.runner
    : typeof _corpReconTestRunner === "function"
    ? _corpReconTestRunner
    : null;
  if (injectedRunner) {
    try {
      const out = await injectedRunner(valid.domain, opts);
      if (out && typeof out === "object" && out.ok === false) {
        return {
          ok: false,
          blocked: Boolean(out.blocked),
          domain: valid.domain,
          error: typeof out.error === "object" && out.error
            ? out.error
            : { code: out.blocked ? "BAD_INPUT" : "WORKER_ERROR", message: String(out.error || "Kurumsal keşif başarısız.") },
        };
      }
      return normalizeCorpReconPayload({ ok: true, ...(out || {}) }, valid.domain);
    } catch (err) {
      return {
        ok: false,
        domain: valid.domain,
        error: { code: "WORKER_ERROR", message: err?.message || "Kurumsal keşif çalıştırıcı hatası." },
      };
    }
  }

  const timeoutSec = Number.isFinite(Number(opts.timeoutSec))
    ? Math.max(5, Math.min(45, Math.round(Number(opts.timeoutSec))))
    : CORP_RECON_DEFAULT_TIMEOUT_SEC;
  const timeoutMs = Number.isFinite(Number(opts.timeoutMs))
    ? Math.max(1000, Number(opts.timeoutMs))
    : (timeoutSec + 8) * 1000;
  const pythonBin = opts.pythonBin || process.env.ARGUS_PYTHON_BIN || "python";
  const workerPath = opts.workerPath || CORP_RECON_WORKER_PATH;
  const spawnImpl = typeof opts.spawnImpl === "function" ? opts.spawnImpl : spawn;

  return new Promise((resolve) => {
    let stdout = "";
    let stderr = "";
    let settled = false;

    const finish = (payload) => {
      if (settled) return;
      settled = true;
      resolve(payload);
    };

    try {
      const child = spawnImpl(
        pythonBin,
        ["-u", workerPath, "--corp-recon", valid.domain, "--corp-timeout", String(timeoutSec)],
        {
          shell: false,
          windowsHide: true,
          stdio: ["ignore", "pipe", "pipe"],
        }
      );

      const timer = setTimeout(() => {
        if (!settled) {
          try { child.kill("SIGKILL"); } catch { try { child.kill(); } catch {} }
          finish({
            ok: false,
            domain: valid.domain,
            error: { code: "TIMEOUT", message: "Kurumsal OSINT keşfi zaman aşımına uğradı." },
          });
        }
      }, timeoutMs);

      child.stdout?.on("data", (chunk) => {
        if (stdout.length < CORP_RECON_MAX_STDOUT_BYTES) {
          stdout += chunk.toString("utf8");
        }
      });
      child.stderr?.on("data", (chunk) => {
        if (stderr.length < 4096) {
          stderr += chunk.toString("utf8");
        }
      });
      child.on("error", (err) => {
        clearTimeout(timer);
        finish({
          ok: false,
          domain: valid.domain,
          error: { code: "WORKER_ERROR", message: `Worker başlatılamadı: ${err.message}` },
        });
      });
      child.on("close", (code) => {
        clearTimeout(timer);
        const lines = stdout
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l.startsWith("{"));
        let parsed = null;
        for (let i = lines.length - 1; i >= 0; i -= 1) {
          try {
            parsed = JSON.parse(lines[i]);
            break;
          } catch {
            // keep looking backwards
          }
        }
        if (code === 2 || parsed?.blocked) {
          finish({
            ok: false,
            blocked: true,
            domain: valid.domain,
            error: {
              code: "BAD_INPUT",
              message: String(parsed?.error || "Alan adı SSRF güvenlik politikası nedeniyle engellendi."),
            },
          });
          return;
        }
        if (parsed && typeof parsed === "object" && parsed.ok) {
          finish(normalizeCorpReconPayload(parsed, valid.domain));
          return;
        }
        finish({
          ok: false,
          domain: valid.domain,
          error: {
            code: "WORKER_ERROR",
            message: String(parsed?.error || stderr.trim().slice(0, 220) || "Kurumsal OSINT worker çıktısı okunamadı."),
          },
        });
      });
    } catch (err) {
      finish({
        ok: false,
        domain: valid.domain,
        error: { code: "WORKER_ERROR", message: err?.message || "Worker hatası." },
      });
    }
  });
}

function _setCorpReconRunnerForTests(fn) {
  _corpReconTestRunner = typeof fn === "function" ? fn : null;
}

function _resetForTests() {
  liveCache.clear();
  _corpReconTestRunner = null;
}

module.exports = {
  classifyTarget,
  buildPivotLinks,
  extractEnrichmentGraph,
  runLiveOsintLookup,
  formatLiveOsintReply,
  validateCorpReconDomain,
  normalizeCorpReconPayload,
  runCorpRecon,
  fetchJsonCapped,
  fetchTextCapped,
  _setCorpReconRunnerForTests,
  _resetForTests,
};
