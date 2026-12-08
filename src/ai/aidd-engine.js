"use strict";

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { readJson, writeJsonAtomic } = require("../core/storage");
const aiddSanctions = require("./aidd-sanctions");
const aiddUbo = require("./aidd-ubo");
const osintLive = require("./osint-live");
const osintTruth = require("./osint-truth-engine");

const DOSSIERS_FILENAME = "aidd-dossiers.json";
const MAX_SAVED_DOSSIERS = 50;
const GDELT_TIMEOUT_MS = 2500;
const AMS_TIMEOUT_MS = 5000;
const USER_AGENT = "Tepegoz-AIDD/6.2 (+local-compliance-workbench)";

const FATF_BLACK_LIST = new Set(["KP", "IR", "MM"]);
const FATF_GREY_LIST = new Set([
  "AO", "BO", "BA", "CM", "HT", "IQ", "KE", "KW", "LA", "LB",
  "NP", "PG", "SS", "SY", "VE", "VN", "VG", "YE",
]);
const HIGH_SANCTIONS_COUNTRIES = new Set(["RU", "BY", "CU", "KP", "IR", "SY", "VE", "MM"]);
const PURE_OFFSHORE_SECRECY = new Set(["VG", "KY", "PA", "SC", "BZ", "MH", "WS", "AI", "TC", "BM", "JE", "GG", "IM", "LI"]);
const FINANCIAL_HUB_OFFSHORE = new Set(["CY", "MT", "AE", "LU", "CH", "SG", "HK"]);

const PEP_PATTERNS = [
  /\b(minister|bakan|senator|congress|parliament|milletvekili|president|cumhurbaskani|cumhurbaşkanı|prime\s+minister|basbakan|başbakan)\b/i,
  /\b(ambassador|buyukelci|büyükelçi|governor|vali|mayor|belediye\s+baskani|general|admiral|judge|hakim|prosecutor|savci|savcı)\b/i,
  /\b(central\s+bank|merkez\s+bankasi|state\s+owned|kamu|soe|politically\s+exposed|pep|royal\s+family|deputy|politician|siyasetci|siyasetçi|mep)\b/i,
];

const AMS_KEYWORD_RULES = [
  { eventCode: "TER", category: "AMS_TERROR", severity: "CRITICAL", baseWeight: 100, re: /\b(terror|terör|teror|sdgt|fto|isis|isil|al-qaida|el-kaide|pkk|fetö|feto|6415|malvarlığı dondur|terrorist financing)\b/gi },
  { eventCode: "SAN", category: "AMS_SANCTIONS", severity: "HIGH", baseWeight: 95, re: /\b(sanction|yaptırım|yaptirim|ofac|sdn|blocked|asset freeze|embargo|ambargo|evasion|eu sanctions|uk fcdo)\b/gi },
  { eventCode: "MLD", category: "AMS_FINANCIAL_CRIME", severity: "HIGH", baseWeight: 90, re: /\b(money laundering|laundering|kara para|aml|masak|shell company|paravan)\b/gi },
  { eventCode: "FRD", category: "AMS_FINANCIAL_CRIME", severity: "HIGH", baseWeight: 85, re: /\b(fraud|dolandırıcılık|dolandiricilik|embezzlement|zimmet|ponzi|scam)\b/gi },
  { eventCode: "BRB", category: "AMS_CORRUPTION", severity: "HIGH", baseWeight: 85, re: /\b(bribery|rüşvet|rusvet|corruption|yolsuzluk|kickback)\b/gi },
  { eventCode: "TAX", category: "AMS_FINANCIAL_CRIME", severity: "HIGH", baseWeight: 75, re: /\b(tax evasion|vergi kaçak|offshore leak|panama papers|pandora papers)\b/gi },
  { eventCode: "REG", category: "AMS_FINANCIAL_CRIME", severity: "HIGH", baseWeight: 75, re: /\b(debarment|yasaklı|ihale yasağı|regulatory fine|enforcement action|spk ceza|bddk|sec fine|doj settlement)\b/gi },
  { eventCode: "ORG", category: "AMS_FINANCIAL_CRIME", severity: "HIGH", baseWeight: 85, re: /\b(organized crime|mafia|mafya|smuggl|kaçakçılık|trafficking|cartel|narcotics)\b/gi },
  { eventCode: "CYB", category: "AMS_FINANCIAL_CRIME", severity: "HIGH", baseWeight: 75, re: /\b(ransomware|cybercrime|hack|crypto heist|lazarus|mixer)\b/gi },
  { eventCode: "PEP", category: "AMS_GENERAL", severity: "MEDIUM", baseWeight: 60, re: /\b(minister|bakan|parliament|milletvekili|politically exposed|state-owned)\b/gi },
];

const STAGE_RULES = [
  { code: "ACQ", weight: 0.10, re: /\b(acquitted|dismissed|cleared|exonerated|beraat|takipsizlik|aklandı)\b/i },
  { code: "CVT", weight: 1.00, re: /\b(convicted|sentenced|guilty|mahkum|hüküm|kesinleşmiş|sanctioned|designated|blocked|frozen|debarred|pleaded guilty)\b/i },
  { code: "IND", weight: 0.85, re: /\b(indicted|charged|arrested|freeze|dondurma|iddianame|tutuklandı|gözaltı|sued|prosecuted)\b/i },
  { code: "INV", weight: 0.65, re: /\b(investigation|investigated|probe|inquiry|soruşturma|inceleme|incelemeye alındı|raid|baskın)\b/i },
];

const ADVERSE_MEDIA_PATTERNS = AMS_KEYWORD_RULES.map((r) => new RegExp(r.re.source, "i"));

const AMS_METHODOLOGY_STANDARD = "Wolfsberg Group NNS FAQs (2022) · ACAMS Disposition Framework · FATF Predicate Offenses · RDC/GRID";

const AMS_DISPOSITION_CODES = Object.freeze([
  { code: "FP-HOM", kind: "FALSE_POSITIVE", labelTr: "Adaş / İsim Çakışması (Farklı Kişi/Şirket)", labelEn: "Homonym / Name Mismatch" },
  { code: "FP-THR", kind: "FALSE_POSITIVE", labelTr: "Mağdur / Üçüncü Taraf / Dolaylı Atıf", labelEn: "Victim / Third-Party / Bystander Mention" },
  { code: "FP-CIV", kind: "FALSE_POSITIVE", labelTr: "Ticari/Hukuki Uyuşmazlık (Mali Suç Değil)", labelEn: "Civil / Non-Financial Crime Matter" },
  { code: "FP-STA", kind: "FALSE_POSITIVE", labelTr: "Eski Kayıt (5+ Yıl, Hüküm Yok)", labelEn: "Stale Historical Record (>5y, No Conviction)" },
  { code: "FP-DUP", kind: "FALSE_POSITIVE", labelTr: "Mükerrer Haber", labelEn: "Duplicate Alert" },
  { code: "FP-SRC", kind: "FALSE_POSITIVE", labelTr: "Doğrulanmamış / Düşük Güvenilirlikli Kaynak", labelEn: "Low-Credibility / Unverified Source" },
  { code: "TP-ESC", kind: "TRUE_POSITIVE", labelTr: "Gerçek Eşleşme — Uyum Görevlisine Sevk (Md. 26/A)", labelEn: "True Match — Escalate to Compliance Officer" },
]);

const FATF_PREDICATE_MAP = Object.freeze({
  TER: { tr: "FATF Öncül Suç: Terör ve Terörizmin Finansmanı (6415 S.K.)", en: "FATF Predicate: Terrorism & Terrorist Financing" },
  SAN: { tr: "FATF R.6/R.7: Yaptırım İhlali ve Malvarlığı Dondurma", en: "FATF R.6/R.7: Sanctions Evasion & Asset Freeze" },
  MLD: { tr: "FATF Öncül Suç: Suçtan Kaynaklanan Malvarlığı Değerlerini Aklama (TCK 282)", en: "FATF Predicate: Money Laundering" },
  FRD: { tr: "FATF Öncül Suç: Dolandırıcılık / Zimmet", en: "FATF Predicate: Fraud & Embezzlement" },
  BRB: { tr: "FATF Öncül Suç: Yolsuzluk ve Rüşvet", en: "FATF Predicate: Corruption & Bribery" },
  TAX: { tr: "FATF Öncül Suç: Vergi Suçları (VUK 359)", en: "FATF Predicate: Direct & Indirect Tax Crimes" },
  REG: { tr: "Düzenleyici Yaptırım / İdari Para Cezası", en: "Regulatory Enforcement / Debarment" },
  ORG: { tr: "FATF Öncül Suç: Organize Suç Örgütü ve Kaçakçılık", en: "FATF Predicate: Organized Crime & Smuggling" },
  CYB: { tr: "FATF Öncül Suç: Siber Suç ve Kripto Varlık İhlali", en: "FATF Predicate: Cybercrime & Illicit Crypto" },
  PEP: { tr: "FATF R.12: Kamusal Nüfuz Sahibi Kişi (KNSK / PEP)", en: "FATF R.12: Politically Exposed Person (PEP)" },
});

const VICTIM_ROLE_RE = /\b(victim|victims|targeted|targeting|impersonat\w*|spoof\w*|phishing|scam\s+alert|warns?\s+(?:customers?|users?|clients?)|magdur\w*|hedef\s+alan|taklit\s+ed\w*|sahte\s+site|oltalama|kimlik\s+avi|musterilerini\s+uyar\w*|dolandiricilar\w*\s+karsi\s+uyar\w*)\b/;
const BYSTANDER_ROLE_RE = /\b(prosecutor\w*|defense\s+attorney|representing\s+the|whistleblower|analyst\s+at|reported\s+by|commented\s+on|avukati|tanik\w*|ihbarci\w*|uzmani\s+acikladi)\b/;
const CIVIL_MATTER_RE = /\b(patent\s+dispute|copyright\s+infringement|trademark\s+dispute|divorce|custody\s+battle|employment\s+dispute|unfair\s+dismissal|telif\s+hakki|patent\s+davasi|bosanma|kidem\s+tazminati|ise\s+iade)\b/;
const TIER_1_SOURCE_RE = /(\.gov\b|\.gov\.tr\b|\.europa\.eu\b|\bun\.org\b|\bmasak\b|\bofac\b|\bsec\.gov\b|\bdoj\b|\bfca\b|\bspk\b|\bbddk\b|\breuters\b|\bbloomberg\b|\bft\.com\b|\bwsj\b|\bbbc\b|\bapnews\b|\bafp\b|\baa\.com\.tr\b|\bwikipedia\b|\bglobal\s+wire\b)/i;
const TIER_3_SOURCE_RE = /(\bblogspot\b|\bwordpress\b|\bmedium\.com\b|\breddit\b|\bsubstack\b|\btumblr\b|\bforum\b|\bquora\b|\btiktok\b|\brumor\b)/i;

function resolveDossiersPath(dataDir) {
  return path.join(aiddSanctions.resolveDataDir(dataDir), DOSSIERS_FILENAME);
}

function readAllDossiers(dataDir) {
  const arr = readJson(resolveDossiersPath(dataDir), []);
  return Array.isArray(arr) ? arr : [];
}

function writeAllDossiers(dossiers, dataDir) {
  const filePath = resolveDossiersPath(dataDir);
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  writeJsonAtomic(filePath, dossiers.slice(0, MAX_SAVED_DOSSIERS));
}

function listDossiers(opts = {}) {
  return readAllDossiers(opts.dataDir).map((d) => ({
    dossierId: d.dossierId,
    companyName: d.companyName,
    jurisdiction: d.jurisdiction,
    riskTier: d.riskTier,
    decision: d.decision,
    overallScore: d.overallScore,
    uboCount: d.uboSummary?.uboCount ?? 0,
    ofac50Triggered: Boolean(d.uboSummary?.ofac50Triggered),
    sha256: d.sha256,
    createdAt: d.createdAt,
  }));
}

function getDossier(dossierId, opts = {}) {
  const id = String(dossierId || "").trim();
  if (!id) return null;
  return readAllDossiers(opts.dataDir).find((d) => d.dossierId === id) || null;
}

function deleteDossier(dossierId, opts = {}) {
  const id = String(dossierId || "").trim();
  const list = readAllDossiers(opts.dataDir);
  const next = list.filter((d) => d.dossierId !== id);
  if (next.length !== list.length) {
    writeAllDossiers(next, opts.dataDir);
  }
  return { ok: true, deleted: list.length !== next.length, dossierId: id };
}

function classifyJurisdiction(codeRaw) {
  const code = aiddSanctions.normalizeCountryCode(codeRaw);
  if (!code) return { code: "", score: 15, flags: [] };
  const flags = [];
  let score = 10;
  if (FATF_BLACK_LIST.has(code)) {
    score = 95;
    flags.push("FATF_BLACK_LIST");
  } else if (HIGH_SANCTIONS_COUNTRIES.has(code)) {
    score = Math.max(score, 80);
    flags.push("HIGH_SANCTIONS_JURISDICTION");
  }
  if (FATF_GREY_LIST.has(code)) {
    score = Math.max(score, 60);
    flags.push("FATF_GREY_LIST");
  }
  if (PURE_OFFSHORE_SECRECY.has(code)) {
    score = Math.max(score, 52);
    flags.push("OFFSHORE_SECRECY_HUB");
  } else if (FINANCIAL_HUB_OFFSHORE.has(code)) {
    score = Math.max(score, 32);
    flags.push("CROSS_BORDER_HOLDING_HUB");
  }
  return { code, score, flags };
}

function decodeXmlBasic(str) {
  return String(str || "")
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&nbsp;/gi, " ")
    .replace(/&#(\d+);/g, (_m, n) => {
      const cp = Number(n);
      return Number.isInteger(cp) && cp >= 0x20 && cp <= 0x10ffff ? String.fromCodePoint(cp) : " ";
    })
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, h) => {
      const cp = parseInt(h, 16);
      return Number.isInteger(cp) && cp >= 0x20 && cp <= 0x10ffff ? String.fromCodePoint(cp) : " ";
    })
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function parseRssNewsItems(xmlText) {
  const xml = String(xmlText || "");
  if (!xml.trim()) return [];
  const items = [];
  const itemRe = /<item\b[^>]*>([\s\S]*?)<\/item>/gi;
  let m;
  while ((m = itemRe.exec(xml)) !== null) {
    const block = m[1];
    const title = decodeXmlBasic((block.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || "");
    const link = decodeXmlBasic((block.match(/<link\b[^>]*>([\s\S]*?)<\/link>/i) || [])[1] || "");
    const pubDate = decodeXmlBasic((block.match(/<pubDate\b[^>]*>([\s\S]*?)<\/pubDate>/i) || [])[1] || "");
    const source = decodeXmlBasic(
      (block.match(/<(?:news:source|source)\b[^>]*>([\s\S]*?)<\/(?:news:source|source)>/i) || [])[1] || ""
    );
    const desc = decodeXmlBasic((block.match(/<description\b[^>]*>([\s\S]*?)<\/description>/i) || [])[1] || "");
    if (!title) continue;
    items.push({ title, link, pubDate, source: source || "Bing News", description: desc });
  }
  return items;
}

function computeRecencyWeight(pubDateRaw, eventCode, stageCode, nowMs = Date.now()) {
  let recencyWeight = 1.0;
  if (pubDateRaw) {
    const parsed = Date.parse(String(pubDateRaw));
    if (Number.isFinite(parsed)) {
      const ageYears = Math.max(0, (nowMs - parsed) / (365.25 * 86_400_000));
      if (ageYears > 5) recencyWeight = 0.35;
      else if (ageYears > 3) recencyWeight = 0.60;
      else if (ageYears > 1) recencyWeight = 0.80;
    }
  }
  if (eventCode === "SAN" || eventCode === "TER" || stageCode === "CVT") {
    recencyWeight = Math.max(recencyWeight, 0.85);
  }
  return recencyWeight;
}

function classifyRdcEvent(text, pubDate = "", nowMs = Date.now()) {
  const input = String(text || "");
  const matchedKeywords = [];
  const eventCodes = [];
  let primaryRule = null;

  for (const rule of AMS_KEYWORD_RULES) {
    const matches = input.match(rule.re);
    if (matches && matches.length > 0) {
      eventCodes.push(rule.eventCode);
      for (const kw of matches) matchedKeywords.push(kw.toLowerCase());
      if (!primaryRule || rule.baseWeight > primaryRule.baseWeight) {
        primaryRule = rule;
      }
    }
  }

  let stageCode = "ALL";
  let stageWeight = 0.45;
  for (const sr of STAGE_RULES) {
    if (sr.re.test(input)) {
      stageCode = sr.code;
      stageWeight = sr.weight;
      break;
    }
  }

  const eventCode = primaryRule ? primaryRule.eventCode : "REG";
  const category = primaryRule ? primaryRule.category : "AMS_GENERAL";
  const baseWeight = primaryRule ? primaryRule.baseWeight : 45;
  const recencyWeight = computeRecencyWeight(pubDate, eventCode, stageCode, nowMs);
  const rdcScore = Math.max(5, Math.min(100, Math.round(baseWeight * stageWeight * recencyWeight)));

  let severity = primaryRule ? primaryRule.severity : "MEDIUM";
  if (stageCode === "ACQ") severity = "LOW";
  else if (rdcScore >= 85 || eventCode === "TER") severity = "CRITICAL";
  else if (rdcScore >= 55) severity = "HIGH";

  return {
    category,
    severity,
    eventCode,
    eventCodes: [...new Set(eventCodes.length ? eventCodes : ["REG"])],
    stageCode,
    stageWeight,
    recencyWeight,
    rdcScore,
    matchedKeywords: [...new Set(matchedKeywords)].slice(0, 8),
  };
}

function classifyAdverseText(text, pubDate = "") {
  return classifyRdcEvent(text, pubDate);
}

function wordMatchesToken(word, tok) {
  if (!word || !tok) return false;
  if (word === tok) return true;
  if (tok.length >= 5 && word.startsWith(tok) && word.length <= tok.length + 3) return true;
  return false;
}

function getDistinctiveEntityTokens(entityName) {
  const normEnt = aiddSanctions.normalizeEntityName(entityName, { stripSuffixes: true });
  if (!normEnt) return { normEnt: "", checkTokens: [] };
  const rawWords = normEnt.split(" ").filter(Boolean);
  const filtered = rawWords.filter((t) => t.length >= 3 && !aiddSanctions.GENERIC_NOISE_WORDS.has(t));
  const checkTokens = filtered.length ? filtered : rawWords.filter((t) => t.length >= 2);
  return { normEnt, checkTokens };
}

function classifyAmsSourceTier(source = "", url = "") {
  const hay = `${source || ""} ${url || ""}`.toLowerCase();
  if (TIER_1_SOURCE_RE.test(hay)) {
    return { sourceTier: "TIER_1_OFFICIAL_WIRE", sourceWeight: 1.00 };
  }
  if (TIER_3_SOURCE_RE.test(hay)) {
    return { sourceTier: "TIER_3_UNVERIFIED", sourceWeight: 0.65 };
  }
  return { sourceTier: "TIER_2_MAINSTREAM", sourceWeight: 0.90 };
}

function matchesHomonymContext(entityName, text) {
  const { normEnt, checkTokens } = getDistinctiveEntityTokens(entityName);
  const normText = aiddSanctions.normalizeEntityName(text, { stripSuffixes: false });
  if (!normEnt || !normText || checkTokens.length === 0) return false;
  if (` ${normText} `.includes(` ${normEnt} `)) return true;

  const textWords = normText.split(" ").filter(Boolean);
  if (textWords.length === 0) return false;

  let matchedCount = 0;
  for (const tok of checkTokens) {
    if (textWords.some((w) => wordMatchesToken(w, tok))) {
      matchedCount += 1;
    }
  }
  if (checkTokens.length === 1) return matchedCount >= 1;
  if (checkTokens.length === 2) return matchedCount >= 2;
  return matchedCount >= Math.max(2, Math.ceil(checkTokens.length * 0.65));
}

function evaluateAdverseHitContext({ entityName, text, pubDate = "", source = "", url = "", cls = {}, nowMs = Date.now() } = {}) {
  const { normEnt, checkTokens } = getDistinctiveEntityTokens(entityName);
  const normText = aiddSanctions.normalizeEntityName(text, { stripSuffixes: false });
  const textWords = normText ? normText.split(" ").filter(Boolean) : [];

  let entityMatchStrength = "NONE";
  if (normEnt && normText && ` ${normText} `.includes(` ${normEnt} `)) {
    entityMatchStrength = "EXACT_PHRASE";
  } else if (checkTokens.length > 0 && textWords.length > 0) {
    const matchedToks = checkTokens.filter((tok) => textWords.some((w) => wordMatchesToken(w, tok)));
    if (matchedToks.length >= 2) entityMatchStrength = "MULTI_TOKEN";
    else if (matchedToks.length === 1 && checkTokens.length === 1) entityMatchStrength = "SINGLE_TOKEN";
  }

  // Wolfsberg Linguistic Proximity Window
  const entityIndices = [];
  for (let i = 0; i < textWords.length; i += 1) {
    if (checkTokens.some((tok) => wordMatchesToken(textWords[i], tok))) {
      entityIndices.push(i);
    }
  }
  const kwTokens = [];
  for (const rawKw of Array.isArray(cls.matchedKeywords) ? cls.matchedKeywords : []) {
    const nkw = aiddSanctions.normalizeEntityName(rawKw, { stripSuffixes: false });
    if (nkw) kwTokens.push(nkw.split(" ")[0]);
  }
  const kwIndices = [];
  for (let i = 0; i < textWords.length; i += 1) {
    if (kwTokens.some((k) => textWords[i] === k || (k.length >= 5 && textWords[i].startsWith(k)))) {
      kwIndices.push(i);
    }
  }

  let proximityWords = null;
  if (entityIndices.length && kwIndices.length) {
    let minDist = Infinity;
    for (const ei of entityIndices) {
      for (const ki of kwIndices) {
        const d = Math.abs(ei - ki);
        if (d < minDist) minDist = d;
      }
    }
    if (Number.isFinite(minDist)) proximityWords = minDist;
  }

  let proximityTier = "MODERATE";
  let proximityFactor = 0.85;
  if (proximityWords !== null) {
    if (proximityWords <= 12) {
      proximityTier = "TIGHT";
      proximityFactor = 1.00;
    } else if (proximityWords <= 30) {
      proximityTier = "MODERATE";
      proximityFactor = 0.85;
    } else {
      proximityTier = "DISTANT";
      proximityFactor = 0.55;
    }
  } else if (textWords.length <= 25) {
    proximityTier = "TIGHT";
    proximityFactor = 1.00;
  }

  // Wolfsberg Role Disambiguation
  const eventCode = cls.eventCode || "REG";
  const stageCode = cls.stageCode || "ALL";
  let roleClassification = "SUBJECT_PRIMARY";
  let roleFactor = 1.00;
  let autoDiscounted = false;
  let suggestedDispositionCode = null;
  let discountReason = "";

  if (VICTIM_ROLE_RE.test(normText) && stageCode !== "CVT" && eventCode !== "TER" && eventCode !== "SAN") {
    roleClassification = "VICTIM_TARGET";
    roleFactor = 0.25;
    autoDiscounted = true;
    suggestedDispositionCode = "FP-THR";
    discountReason = "Hedef varlık haberde fail değil mağdur / taklit edilen marka veya uyarı veren konumunda (Wolfsberg NNS Rol Ayrımı).";
  } else if (BYSTANDER_ROLE_RE.test(normText) && stageCode !== "CVT" && eventCode !== "TER" && eventCode !== "SAN") {
    roleClassification = "BYSTANDER_COUNSEL";
    roleFactor = 0.30;
    autoDiscounted = true;
    suggestedDispositionCode = "FP-THR";
    discountReason = "Hedef varlık haberde üçüncü taraf / hukukçu / yorumcu olarak geçiyor (Wolfsberg NNS Rol Ayrımı).";
  } else if (CIVIL_MATTER_RE.test(normText) && !["TER", "SAN", "MLD", "BRB", "ORG"].includes(eventCode)) {
    roleClassification = "NON_FINCRIME_CIVIL";
    roleFactor = 0.25;
    autoDiscounted = true;
    suggestedDispositionCode = "FP-CIV";
    discountReason = "Haber mali suç / FATF öncül suçu yerine ticari veya hukuki uyuşmazlık niteliğinde.";
  }

  // ACAMS Temporal Lookback
  let staleLookback = false;
  if (pubDate) {
    const parsed = Date.parse(String(pubDate));
    if (Number.isFinite(parsed)) {
      const ageYears = Math.max(0, (nowMs - parsed) / (365.25 * 86_400_000));
      if (ageYears > 5 && stageCode !== "CVT" && eventCode !== "TER" && eventCode !== "SAN") {
        staleLookback = true;
        if (!suggestedDispositionCode) suggestedDispositionCode = "FP-STA";
      }
    }
  }

  const { sourceTier, sourceWeight } = classifyAmsSourceTier(source, url);
  const adjustedScore = Math.max(5, Math.min(100, Math.round((cls.rdcScore || 40) * proximityFactor * roleFactor * sourceWeight)));

  let confidenceLevel = "MEDIUM";
  if (autoDiscounted || proximityTier === "DISTANT" || sourceTier === "TIER_3_UNVERIFIED" || staleLookback) {
    confidenceLevel = "LOW";
  } else if ((entityMatchStrength === "EXACT_PHRASE" || entityMatchStrength === "MULTI_TOKEN") && proximityTier === "TIGHT") {
    confidenceLevel = "HIGH";
  }

  const fatfPredicate = FATF_PREDICATE_MAP[eventCode] || {
    tr: "FATF Mali Suç / Düzenleyici Risk",
    en: "FATF Financial Crime / Regulatory Risk",
  };

  return {
    entityMatchStrength,
    proximityWords,
    proximityTier,
    roleClassification,
    autoDiscounted,
    suggestedDispositionCode,
    discountReason,
    staleLookback,
    sourceTier,
    fatfPredicate,
    adjustedScore,
    confidenceLevel,
    methodology: AMS_METHODOLOGY_STANDARD,
  };
}

function buildComplianceQueryPack(rawName, opts = {}) {
  const cleanName = String(rawName || "").replace(/["']/g, " ").trim();
  const quoted = `"${cleanName}"`;
  const qEnc = encodeURIComponent(cleanName);

  const amsTrQuery = `${quoted} AND ("kara para" OR MASAK OR dolandırıcılık OR rüşvet OR yolsuzluk OR yaptırım OR "terör finansmanı" OR tutuklama OR soruşturma)`;
  const amsEnQuery = `${quoted} AND ("money laundering" OR sanctions OR OFAC OR fraud OR bribery OR corruption OR indictment OR "terrorist financing" OR "shell company")`;
  const terQuery = `${quoted} AND (SDGT OR FTO OR "6415" OR "malvarlığı dondurma" OR "terör arananlar" OR Interpol OR "red notice")`;
  const pepQuery = `${quoted} AND (minister OR bakan OR milletvekili OR parliament OR ambassador OR governor OR "politically exposed" OR "state-owned")`;

  return {
    target: cleanName,
    country: opts.country || "",
    queries: [
      {
        id: "AMS_TR",
        category: "AMS",
        label: "Türkçe Olumsuz Basın (MASAK / Kara Para / Dolandırıcılık)",
        booleanQuery: amsTrQuery,
        links: [
          { name: "Bing News TR", url: `https://www.bing.com/news/search?q=${encodeURIComponent(amsTrQuery)}&setlang=tr` },
          { name: "Google News TR", url: `https://news.google.com/search?q=${encodeURIComponent(amsTrQuery)}&hl=tr&gl=TR&ceid=TR:tr` },
          { name: "Resmi Gazete", url: "https://www.resmigazete.gov.tr/" },
        ],
      },
      {
        id: "AMS_EN",
        category: "AMS",
        label: "Global Adverse Media (Sanctions / AML / Bribery / Fraud)",
        booleanQuery: amsEnQuery,
        links: [
          { name: "Bing News EN", url: `https://www.bing.com/news/search?q=${encodeURIComponent(amsEnQuery)}&setlang=en` },
          { name: "Google News EN", url: `https://news.google.com/search?q=${encodeURIComponent(amsEnQuery)}&hl=en-US&gl=US&ceid=US:en` },
          { name: "US DOJ Search", url: `https://www.justice.gov/search?keys=${qEnc}` },
          { name: "SEC EDGAR", url: `https://www.sec.gov/edgar/search/#/q=${qEnc}` },
        ],
      },
      {
        id: "TER",
        category: "TER",
        label: "Terör & Malvarlığı Dondurma / Arananlar (6415 / SDGT / Interpol)",
        booleanQuery: terQuery,
        links: [
          { name: "T.C. MASAK 6415", url: "https://masak.hmb.gov.tr/malvarliginin-dondurulmasi-kararlari" },
          { name: "İçişleri Terör Arananlar", url: "https://www.terorarananlar.pol.tr/" },
          { name: "Interpol Red Notices", url: `https://www.interpol.int/How-we-work/Notices/Red-Notices/View-Red-Notices` },
        ],
      },
      {
        id: "PEP",
        category: "PEP",
        label: "Siyasi Nüfuz Sahibi Kişi (PEP / Kamu / Devlet Şirketi)",
        booleanQuery: pepQuery,
        links: [
          { name: "Wikidata Entity Search", url: `https://www.wikidata.org/w/index.php?search=${qEnc}` },
          { name: "OpenSanctions PEP & Sanctions", url: `https://www.opensanctions.org/search/?q=${qEnc}` },
          { name: "TBMM", url: "https://www.tbmm.gov.tr/" },
        ],
      },
      {
        id: "SANCTIONS_REGISTRY",
        category: "SANCTIONS_UBO",
        label: "Küresel Yaptırım, Offshore & UBO Sicil Sorguları",
        booleanQuery: `${quoted} (OFAC OR EU FSF OR UK FCDO OR LEI OR UBO)`,
        links: [
          { name: "OFAC Sanctions Search", url: "https://sanctionssearch.ofac.treas.gov/" },
          { name: "EU Sanctions Map", url: "https://www.sanctionsmap.eu/" },
          { name: "UK Sanctions List", url: "https://search-uk-sanctions-list.service.gov.uk/" },
          { name: "OCCRP Aleph", url: `https://aleph.occrp.org/search?q=${qEnc}` },
          { name: "ICIJ Offshore Leaks", url: `https://offshoreleaks.icij.org/search?q=${qEnc}` },
          { name: "GLEIF LEI", url: `https://search.gleif.org/#/search/fulltextFilterId=LEIREC_FULLTEXT&currentPage=1&perPage=15&q=${qEnc}` },
          { name: "OpenOwnership", url: `https://www.openownership.org/en/search/?q=${qEnc}` },
          { name: "MERSİS", url: "https://mersis.ticaret.gov.tr/" },
          { name: "TTSG", url: "https://www.ticaretsicil.gov.tr/" },
        ],
      },
    ],
  };
}

const MAX_ENGINE_RESPONSE_BYTES = 1024 * 1024;
const MAX_OPENSANCTIONS_BYTES = 512 * 1024;

async function readBoundedResponseJson(res, maxBytes = MAX_ENGINE_RESPONSE_BYTES) {
  if (res && res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        const buf = Buffer.isBuffer(value) ? value : Buffer.from(value);
        total += buf.length;
        if (total > maxBytes) {
          try { await reader.cancel(); } catch {}
          return null;
        }
        chunks.push(buf);
      }
    } finally {
      try { reader.releaseLock(); } catch {}
    }
    try {
      return JSON.parse(Buffer.concat(chunks, total).toString("utf8"));
    } catch {
      return null;
    }
  }
  if (typeof res?.text === "function") {
    const txt = await res.text().catch(() => "");
    if (!txt || Buffer.byteLength(txt, "utf8") > maxBytes) return null;
    try {
      return JSON.parse(txt);
    } catch {
      return null;
    }
  }
  if (typeof res?.json === "function") {
    return res.json().catch(() => null);
  }
  return null;
}

async function fetchWithTimeout(url, fetchFn, timeoutMs, headers = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const t0 = Date.now();
  try {
    let currentUrl = String(url || "").trim();
    let reqHeaders = { "User-Agent": USER_AGENT, ...headers };
    const initialOrigin = (() => {
      try { return new URL(currentUrl).origin; } catch { return ""; }
    })();

    for (let hop = 0; hop <= 2; hop += 1) {
      const res = await fetchFn(currentUrl, {
        method: "GET",
        headers: reqHeaders,
        redirect: "manual",
        signal: controller.signal,
      });
      if (res && res.status >= 300 && res.status < 400) {
        const loc = typeof res.headers?.get === "function"
          ? res.headers.get("location")
          : (res.headers?.location || res.headers?.Location || "");
        if (!loc || hop >= 2) {
          return { res, durationMs: Date.now() - t0 };
        }
        let nextUrl = "";
        try {
          nextUrl = new URL(String(loc), currentUrl).href;
        } catch {
          throw new Error("SSRF redirect blocked: invalid redirect target");
        }
        if (!aiddUbo.isSafePublicHttpsUrl(nextUrl)) {
          throw new Error(`SSRF redirect blocked: ${nextUrl}`);
        }
        const nextOrigin = new URL(nextUrl).origin;
        if (nextOrigin !== initialOrigin) {
          const stripped = {};
          for (const [k, v] of Object.entries(reqHeaders)) {
            if (k.toLowerCase() !== "authorization" && k.toLowerCase() !== "cookie") {
              stripped[k] = v;
            }
          }
          reqHeaders = stripped;
        }
        currentUrl = nextUrl;
        continue;
      }
      return { res, durationMs: Date.now() - t0 };
    }
    throw new Error("SSRF redirect blocked: too many redirects");
  } finally {
    clearTimeout(timer);
  }
}

async function runAdverseMediaAndPep(entities = [], opts = {}) {
  const fetchFn = opts.fetchFn || globalThis.fetch;
  const pepMatches = [];
  const adverseHits = [];
  const discountedAdverseHits = [];
  const executedQueries = [];
  const queryPacks = [];

  for (const ent of entities) {
    const text = `${ent.label || ""} ${ent.role || ""} ${ent.remarks || ""}`;
    if (PEP_PATTERNS.some((re) => re.test(text))) {
      pepMatches.push({
        entity: ent.label,
        role: ent.role || "Belirtilmedi",
        source: "Yerel Profil/Rol",
        reason: "Rol/unvan anahtar kelimesi olasi PEP (Siyasi Nufuz Sahibi Kisi) gostergesi iceriyor.",
      });
    }
    if (ADVERSE_MEDIA_PATTERNS.some((re) => re.test(text))) {
      const cls = classifyRdcEvent(text);
      const ctx = evaluateAdverseHitContext({
        entityName: ent.label,
        text,
        source: "Yerel Profil/Notlar",
        cls,
      });
      const item = {
        entity: ent.label,
        source: "Yerel Profil/Notlar",
        title: `${ent.label} icin olumsuz anahtar kelime eslesmesi`,
        url: "",
        ...cls,
        ...ctx,
      };
      if (ctx.autoDiscounted) discountedAdverseHits.push(item);
      else adverseHits.push(item);
    }
  }

  const targets = entities.filter((e) => e.isTarget || e.isUbo).slice(0, 3);
  for (const t of targets) {
    const cleanName = String(t.label || "").replace(/["']/g, " ").trim();
    if (cleanName.length >= 2) {
      queryPacks.push(buildComplianceQueryPack(cleanName, { country: t.country || "" }));
    }
  }

  if (opts.includeAdverseMedia !== false && typeof fetchFn === "function") {
    const timeoutMs = Math.min(Number(opts.timeoutMs) || AMS_TIMEOUT_MS, AMS_TIMEOUT_MS);

    for (const t of targets) {
      const cleanName = String(t.label || "").replace(/["']/g, " ").trim();
      if (!cleanName || cleanName.length < 3) continue;
      const quoted = `"${cleanName}"`;

      // Bing News RSS requires concise queries without OR / parentheses; quote multi-word names to suppress homonyms
      const bingTarget = cleanName.includes(" ") ? quoted : cleanName;
      const bingQueries = [
        { category: "AMS_EN", engine: "Bing News RSS (EN)", q: `${bingTarget} sanctions`, url: `https://www.bing.com/news/search?q=${encodeURIComponent(`${bingTarget} sanctions`)}&format=rss` },
        { category: "AMS_EN", engine: "Bing News RSS (EN)", q: `${bingTarget} fraud`, url: `https://www.bing.com/news/search?q=${encodeURIComponent(`${bingTarget} fraud`)}&format=rss` },
        { category: "AMS_EN", engine: "Bing News RSS (EN)", q: `${bingTarget} laundering`, url: `https://www.bing.com/news/search?q=${encodeURIComponent(`${bingTarget} laundering`)}&format=rss` },
        { category: "AMS_TR", engine: "Bing News RSS (TR)", q: `${bingTarget} MASAK`, url: `https://www.bing.com/news/search?q=${encodeURIComponent(`${bingTarget} MASAK`)}&format=rss&setlang=tr&cc=TR` },
        { category: "AMS_TR", engine: "Bing News RSS (TR)", q: `${bingTarget} yolsuzluk`, url: `https://www.bing.com/news/search?q=${encodeURIComponent(`${bingTarget} yolsuzluk`)}&format=rss&setlang=tr&cc=TR` },
      ];

      const wikiEnQuery = `"${cleanName}" sanctions OR fraud OR laundering`;
      const wikiTrQuery = `"${cleanName}" yaptırım OR yolsuzluk OR MASAK`;
      const wikiEnUrl = `https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=${encodeURIComponent(wikiEnQuery)}&format=json&srlimit=3`;
      const wikiTrUrl = `https://tr.wikipedia.org/w/api.php?action=query&list=search&srsearch=${encodeURIComponent(wikiTrQuery)}&format=json&srlimit=3`;
      const wikidataUrl = `https://www.wikidata.org/w/api.php?action=wbsearchentities&search=${encodeURIComponent(cleanName)}&language=en&format=json&limit=3`;
      const gdeltQuery = `${quoted} AND (sanctions OR "money laundering" OR fraud OR bribery OR corruption OR OFAC)`;
      const gdeltUrl = `https://api.gdeltproject.org/api/v2/doc/doc?query=${encodeURIComponent(gdeltQuery)}&mode=ArtList&maxrecords=5&format=json`;

      const tasks = [
        // 1. Parallel Concise Bing News RSS (EN + TR)
        ...bingQueries.map((bq) => (async () => {
          const t0 = Date.now();
          try {
            const { res, durationMs } = await fetchWithTimeout(bq.url, fetchFn, timeoutMs, { Accept: "application/rss+xml,application/xml,text/xml" });
            const text = res && res.ok ? await res.text() : "";
            const items = parseRssNewsItems(text).slice(0, 5);
            executedQueries.push({ category: bq.category, engine: bq.engine, entity: cleanName, query: bq.q, url: bq.url, status: res?.status || 0, resultCount: items.length, durationMs });
            for (const it of items) {
              const fullTxt = `${it.title} ${it.description}`;
              if (!matchesHomonymContext(cleanName, fullTxt)) continue;
              const cls = classifyRdcEvent(fullTxt, it.pubDate);
              if (cls.matchedKeywords.length === 0) continue;
              const src = it.source || bq.engine;
              const ctx = evaluateAdverseHitContext({
                entityName: cleanName,
                text: fullTxt,
                pubDate: it.pubDate,
                source: src,
                url: it.link,
                cls,
              });
              const hitObj = {
                entity: t.label,
                source: src,
                title: it.title,
                url: it.link,
                seenDate: it.pubDate,
                ...cls,
                ...ctx,
              };
              if (ctx.autoDiscounted) discountedAdverseHits.push(hitObj);
              else adverseHits.push(hitObj);
            }
          } catch {
            executedQueries.push({ category: bq.category, engine: bq.engine, entity: cleanName, query: bq.q, url: bq.url, status: 0, resultCount: 0, durationMs: Date.now() - t0 });
          }
        })()),

        // 2. Wikipedia EN + TR AML/Sanctions Search
        (async () => {
          for (const [lang, wQuery, wUrl] of [["EN", wikiEnQuery, wikiEnUrl], ["TR", wikiTrQuery, wikiTrUrl]]) {
            const t0 = Date.now();
            try {
              const { res, durationMs } = await fetchWithTimeout(wUrl, fetchFn, Math.min(timeoutMs, 4000), { Accept: "application/json" });
              const data = res && res.ok ? await res.json().catch(() => null) : null;
              const hits = Array.isArray(data?.query?.search) ? data.query.search : [];
              executedQueries.push({ category: "PEP_AMS", engine: `Wikipedia (${lang})`, entity: cleanName, query: wQuery, url: wUrl, status: res?.status || 0, resultCount: hits.length, durationMs });
              for (const h of hits.slice(0, 2)) {
                const snippet = decodeXmlBasic(h.snippet || "");
                const combo = `${h.title || ""} ${snippet}`;
                if (!matchesHomonymContext(cleanName, h.title || "")) continue;
                const cls = classifyRdcEvent(combo);
                if (cls.matchedKeywords.length > 0) {
                  const src = `Wikipedia (${lang})`;
                  const wikiUrl = `https://${lang.toLowerCase()}.wikipedia.org/wiki/${encodeURIComponent(String(h.title || "").replace(/ /g, "_"))}`;
                  const ctx = evaluateAdverseHitContext({
                    entityName: cleanName,
                    text: combo,
                    source: src,
                    url: wikiUrl,
                    cls,
                  });
                  const hitObj = {
                    entity: t.label,
                    source: src,
                    title: `${h.title}: ${snippet.slice(0, 140)}`,
                    url: wikiUrl,
                    ...cls,
                    ...ctx,
                  };
                  if (ctx.autoDiscounted) discountedAdverseHits.push(hitObj);
                  else adverseHits.push(hitObj);
                }
              }
            } catch {
              executedQueries.push({ category: "PEP_AMS", engine: `Wikipedia (${lang})`, entity: cleanName, query: wQuery, url: wUrl, status: 0, resultCount: 0, durationMs: Date.now() - t0 });
            }
          }
        })(),

        // 4. Wikidata Live PEP Classifier
        (async () => {
          const t0 = Date.now();
          try {
            const { res, durationMs } = await fetchWithTimeout(wikidataUrl, fetchFn, Math.min(timeoutMs, 4000), { Accept: "application/json" });
            const data = res && res.ok ? await res.json().catch(() => null) : null;
            const results = Array.isArray(data?.search) ? data.search : [];
            executedQueries.push({ category: "PEP", engine: "Wikidata Live PEP", entity: cleanName, query: cleanName, url: wikidataUrl, status: res?.status || 0, resultCount: results.length, durationMs });
            for (const item of results.slice(0, 3)) {
              const desc = String(item.description || "").trim();
              const label = String(item.label || "").trim();
              if (!desc) continue;
              const normTarget = aiddSanctions.normalizeEntityName(cleanName, { stripSuffixes: true });
              const normLabel = aiddSanctions.normalizeEntityName(label, { stripSuffixes: true });
              if (aiddSanctions.similarityScore(normTarget, normLabel) >= 85 && PEP_PATTERNS.some((re) => re.test(desc))) {
                pepMatches.push({
                  entity: t.label,
                  role: desc,
                  source: `Wikidata (${item.id})`,
                  url: item.concepturi || `https://www.wikidata.org/wiki/${encodeURIComponent(item.id || "")}`,
                  reason: `Wikidata canli kaydinda siyasi/kamu gorevi tespit edildi: ${desc}`,
                });
              }
            }
          } catch {
            executedQueries.push({ category: "PEP", engine: "Wikidata Live PEP", entity: cleanName, query: cleanName, url: wikidataUrl, status: 0, resultCount: 0, durationMs: Date.now() - t0 });
          }
        })(),

        // 5. GDELT 2.0 fast-fail bonus
        (async () => {
          const t0 = Date.now();
          try {
            const { res, durationMs } = await fetchWithTimeout(gdeltUrl, fetchFn, GDELT_TIMEOUT_MS, { Accept: "application/json" });
            const data = res && res.ok ? await res.json().catch(() => null) : null;
            const articles = Array.isArray(data?.articles) ? data.articles : [];
            executedQueries.push({ category: "AMS_EN", engine: "GDELT 2.0", entity: cleanName, query: gdeltQuery, url: gdeltUrl, status: res?.status || 0, resultCount: articles.length, durationMs });
            for (const art of articles.slice(0, 4)) {
              const title = String(art.title || "").trim();
              if (!title || !matchesHomonymContext(cleanName, title)) continue;
              const cls = classifyRdcEvent(title, art.seendate);
              if (cls.matchedKeywords.length === 0) continue;
              const src = art.domain || "GDELT 2.0";
              const ctx = evaluateAdverseHitContext({
                entityName: cleanName,
                text: title,
                pubDate: art.seendate || "",
                source: src,
                url: art.url || "",
                cls,
              });
              const hitObj = {
                entity: t.label,
                source: src,
                title,
                url: art.url || "",
                seenDate: art.seendate || "",
                ...cls,
                ...ctx,
              };
              if (ctx.autoDiscounted) discountedAdverseHits.push(hitObj);
              else adverseHits.push(hitObj);
            }
          } catch {
            executedQueries.push({ category: "AMS_EN", engine: "GDELT 2.0", entity: cleanName, query: gdeltQuery, url: gdeltUrl, status: 0, resultCount: 0, durationMs: Date.now() - t0 });
          }
        })(),
      ];

      await Promise.allSettled(tasks);
    }
  }

  // Deduplicate adverse & auto-discounted hits by normalized title
  const dedupeByTitle = (arr) => {
    const seenTitles = new Set();
    const out = [];
    for (const h of arr) {
      const key = `${h.entity}:${String(h.title || "").toLowerCase().slice(0, 90)}`;
      if (seenTitles.has(key)) continue;
      seenTitles.add(key);
      out.push(h);
    }
    out.sort((a, b) => (b.adjustedScore ?? b.rdcScore ?? 0) - (a.adjustedScore ?? a.rdcScore ?? 0));
    return out;
  };
  const dedupedHits = dedupeByTitle(adverseHits);
  const dedupedDiscounted = dedupeByTitle(discountedAdverseHits);

  let score = 0;
  if (pepMatches.length > 0) score += Math.min(55, 35 + pepMatches.length * 15);
  if (dedupedHits.length > 0) {
    const topRdc = dedupedHits[0].adjustedScore ?? dedupedHits[0].rdcScore ?? 40;
    const extraHitsBonus = Math.min(25, Math.max(0, dedupedHits.length - 1) * 8);
    score = Math.max(score, Math.min(100, Math.round(topRdc * 0.8 + extraHitsBonus)));
  }
  score = Math.min(100, score);

  return {
    score,
    pepMatches,
    adverseHits: dedupedHits.slice(0, 18),
    discountedAdverseHits: dedupedDiscounted.slice(0, 12),
    methodology: AMS_METHODOLOGY_STANDARD,
    dispositionCodes: AMS_DISPOSITION_CODES,
    executedQueries,
    queryPacks,
  };
}

function runFatcaCrsPreCheck({ companyName, jurisdiction, nodes = [], uboResult = {} } = {}) {
  const usIndicia = [];
  const crsIndicators = [];
  const targetIso = aiddSanctions.normalizeCountryCode(jurisdiction);

  if (targetIso === "US") {
    usIndicia.push("Hedef tuzel kisi ABD (US) yargi alaninda tescilli — W-9 / FATCA siniflandirmasi dogrulanmali.");
  }
  for (const n of nodes) {
    if (n.country === "US" && !n.isTarget) {
      usIndicia.push(`Ortaklik/kontrol zincirinde ABD baglantili dugum (${n.label}) — W-8BEN-E / ABD UBO (%10+ esik) kontrolu gerekir.`);
    }
  }
  const distinctCountries = new Set(
    [targetIso, ...nodes.map((n) => n.country)].filter((c) => /^[A-Z]{2}$/.test(c))
  );
  if (distinctCountries.size >= 2) {
    crsIndicators.push(
      `Cok ulkeli ortaklik/yerlesiklik (${[...distinctCountries].join(", ")}) — CRS Oz Beyan Formu ve Vergi Kimlik Numarasi (TIN) dogrulamasi gerekir.`
    );
  }
  if ((uboResult.maxDepth || 0) >= 2 || nodes.some((n) => n.kind === "trust" || /holding|invest|capital/i.test(n.label || ""))) {
    crsIndicators.push(
      "Holding/yatirim/trust yapisi nedeniyle CRS Pasif NFE (Active vs Passive NFE) statusu ve Kontrol Eden Kisi (Controlling Person) beyani incelenmeli."
    );
  }

  let score = 10;
  if (usIndicia.length > 0) score += 35;
  if (crsIndicators.length > 0) score += Math.min(40, crsIndicators.length * 18);
  score = Math.min(100, score);

  return {
    disclaimer: "Ön kontrol niteliğindedir; hukuki veya vergisel bağlayıcı karar yerine geçmez.",
    usIndiciaDetected: usIndicia.length > 0,
    usIndicia,
    crsMultiJurisdictionDetected: crsIndicators.length > 0,
    crsIndicators,
    distinctCountries: [...distinctCountries],
    score,
  };
}

async function queryOptionalOpenSanctions(name, apiKey, fetchFn = globalThis.fetch) {
  if (!apiKey || !name || typeof fetchFn !== "function") return [];
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const url = `https://api.opensanctions.org/search/default?q=${encodeURIComponent(name)}&limit=4`;
    const res = await fetchFn(url, {
      method: "GET",
      headers: { Authorization: `ApiKey ${apiKey}`, Accept: "application/json", "User-Agent": USER_AGENT },
      redirect: "error",
      signal: controller.signal,
    });
    if (!res || !res.ok) return [];
    const data = await readBoundedResponseJson(res, MAX_OPENSANCTIONS_BYTES);
    const results = Array.isArray(data?.results) ? data.results : [];
    return results.map((r) => ({
      id: `OPENSANCTIONS:${r.id}`,
      list: "OPENSANCTIONS",
      categories: Array.isArray(r.topics) && r.topics.includes("role.pep") ? ["PEP"] : ["SANCTIONS"],
      name: r.caption || name,
      matchedAlias: r.caption || name,
      entityType: String(r.schema || "entity").toLowerCase(),
      programs: Array.isArray(r.datasets) ? r.datasets.slice(0, 5) : [],
      countries: Array.isArray(r.properties?.country) ? r.properties.country.map((c) => aiddSanctions.normalizeCountryCode(c)) : [],
      score: Math.round(Number(r.score || 0.7) * 100),
      matchReason: "OPENSANCTIONS_API",
      remarks: "",
    }));
  } catch {
    return [];
  } finally {
    clearTimeout(timer);
  }
}

async function runFullEntityScreen(rawInput = {}, opts = {}) {
  const name = String(rawInput.name || rawInput.query || rawInput.target || "").trim();
  const entityType = String(rawInput.entityType || rawInput.type || "").trim().toLowerCase();
  const country = aiddSanctions.normalizeCountryCode(rawInput.country || "");
  const dob = String(rawInput.dob || "").trim();
  const identifiers = Array.isArray(rawInput.identifiers) ? rawInput.identifiers : [];
  if (!name && identifiers.length === 0) {
    return { ok: false, error: "Taranacak kişi veya kurum adı boş." };
  }

  const watchlist = await aiddSanctions.screenEntity(
    { name, entityType, country, dob, identifiers },
    {
      dataDir: opts.dataDir,
      records: opts.records,
      categories: rawInput.categories ?? opts.categories,
      lists: rawInput.lists ?? opts.lists,
      threshold: rawInput.threshold ?? opts.threshold,
      limit: rawInput.limit ?? opts.limit ?? 25,
      autoSync: Boolean(rawInput.autoSync),
    }
  );

  const includeAms = rawInput.includeAms !== false;
  const ams = includeAms && name
    ? await runAdverseMediaAndPep(
        [{ label: name, country, isTarget: true }],
        { fetchFn: opts.fetchFn, includeAdverseMedia: true, timeoutMs: opts.timeoutMs }
      )
    : {
        score: 0,
        pepMatches: [],
        adverseHits: [],
        executedQueries: [],
        queryPacks: name ? [buildComplianceQueryPack(name, { country })] : [],
      };

  return {
    ok: true,
    query: name,
    entityType,
    country,
    watchlist,
    ams,
    queryPack: ams.queryPacks?.[0] || (name ? buildComplianceQueryPack(name, { country }) : null),
  };
}

function buildEddChecklist({ decision, riskTier, uboResult, sanctionsSummary, jurisdictionSummary, footprintSummary, adverseSummary, fatcaCrs }) {
  const items = [];
  if (sanctionsSummary.directSanctionsOrTerHit || uboResult.ofac50Triggered) {
    items.push({
      priority: "P0_CRITICAL",
      action: "İşlem/Onboarding'i DERHAL DURDUR ve MLRO / Uyum Birimi'ne eskalasyon aç.",
      detail: uboResult.ofac50Triggered
        ? "OFAC %50 Kuralı veya doğrudan yaptırım/terör eşleşmesi nedeniyle varlık dondurma ve lisans gerekliliği değerlendirilmeli."
        : "Doğrudan OFAC/EU/UK/UN/MASAK yaptırım veya TER eşleşmesi incelenmeden hiçbir finansal işlem yapılamaz.",
    });
  } else if (sanctionsSummary.possibleHit) {
    items.push({
      priority: "P1_HIGH",
      action: "Olası Yaptırım/TER Eşleşmesini (False-Positive / True-Match) Belgeyle Kapat.",
      detail: "Pasaport/Doğum Tarihi/Vergi No ve ticaret sicil kaydı ile olası yaptırım adayını elemek için ek kimlik teyidi al.",
    });
  }

  if (sanctionsSummary.pepHit || adverseSummary.pepMatches.length > 0) {
    items.push({
      priority: "P1_HIGH",
      action: "PEP (Siyasi Nüfuz Sahibi Kişi) Üst Yönetim Onayı & Servet Kaynağı (SoW) Al.",
      detail: "FATF Rec. 12 / MASAK uyumu kapsamında PEP tespiti bulunan gerçek kişi/UBO için Üst Düzey Yönetici onayı ve SoW/SoF belgesi zorunludur.",
    });
  }

  if (sanctionsSummary.debarmentHit) {
    items.push({
      priority: "P1_HIGH",
      action: "Dünya Bankası / Uluslararası İhale Yasaklılık Kaydını İncele.",
      detail: "Debarment (ihale yasağı) kaydı yolsuzluk/usulsüzlük riski taşır; sözleşme öncesi uyum onayı al.",
    });
  }

  if (uboResult.smoFallbackRequired) {
    items.push({
      priority: "P1_HIGH",
      action: "Üst Düzey Yönetici (SMO) Kimlik Doğrulaması Yap.",
      detail: `%${uboResult.thresholdPct} üzeri gerçek kişi UBO bulunamadı; imza sirküleri ve yönetim kurulu kararı ile SMO'yu KYC dosyasına ekle.`,
    });
  } else {
    items.push({
      priority: "P2_STANDARD",
      action: `${uboResult.ubos.length} Nihai Gerçek Faydalanıcı (UBO) İçin KYC/Kimlik Teyidi Tamamla.`,
      detail: uboResult.ubos.map((u) => `${u.label} (%${u.effectivePct})`).join(", "),
    });
  }

  if (uboResult.ownershipGaps.length > 0) {
    items.push({
      priority: "P1_HIGH",
      action: "Eksik Ortaklık Paylarını (%100'e Tamamlayıcı Hazirun/Pay Defteri) Talep Et.",
      detail: uboResult.ownershipGaps.map((g) => `${g.entity}: %${g.unaccountedPct} açıklanmamış`).join(" | "),
    });
  }

  if (uboResult.maxDepth >= 3 || uboResult.offshoreNodesInChain.length > 0 || uboResult.cycles.length > 0) {
    items.push({
      priority: "P1_HIGH",
      action: "Çok Katmanlı / Offshore Zincir İçin Kaynak-Varlık (SoW/SoF) ve İyi Hal Belgesi Al.",
      detail: `Zincir derinliği: ${uboResult.maxDepth}, offshore düğüm sayısı: ${uboResult.offshoreNodesInChain.length}.`,
    });
  }

  if (jurisdictionSummary.flags.some((f) => f === "FATF_BLACK_LIST" || f === "FATF_GREY_LIST" || f === "HIGH_SANCTIONS_JURISDICTION")) {
    items.push({
      priority: "P1_HIGH",
      action: "Yüksek Riskli Ülke EDD Prosedürü ve Üst Yönetim Onayı Uygula.",
      detail: `Tespit edilen ülke risk bayrakları: ${jurisdictionSummary.flags.join(", ")}.`,
    });
  }

  if (adverseSummary.adverseHits.length > 0) {
    items.push({
      priority: "P1_HIGH",
      action: "Olumsuz Basın (AMS) Haberlerini İncele ve Dosyaya İşle.",
      detail: `${adverseSummary.adverseHits.length} olumsuz haber/kayıt bulundu.`,
    });
  }

  if (footprintSummary.shellSignals.length > 0) {
    items.push({
      priority: "P2_MEDIUM",
      action: "Paravan Şirket (Shell Company) Göstergelerini Doğrula.",
      detail: footprintSummary.shellSignals.join(" "),
    });
  }

  if (fatcaCrs.usIndiciaDetected || fatcaCrs.crsMultiJurisdictionDetected) {
    items.push({
      priority: "P2_STANDARD",
      action: "FATCA / CRS Öz Beyan (Self-Certification) ve TIN Kontrolünü Tamamla.",
      detail: fatcaCrs.disclaimer,
    });
  }

  const reviewCycleMonths = decision === "STOP_ESCALATE_MLRO" ? 0 : (riskTier === "HIGH" ? 6 : (riskTier === "MEDIUM" ? 12 : 36));
  return { items, reviewCycleMonths };
}

function buildMarkdownReport(dossier) {
  const p = dossier.pillars;
  const lines = [
    `# TEPEGÖZ AIDD Uyumluluk & UBO Raporu: ${dossier.companyName}`,
    `- **Dossier ID:** ${dossier.dossierId}`,
    `- **Tarih:** ${dossier.createdAt}`,
    `- **Yargı Alanı:** ${dossier.jurisdiction || "-"} | **LEI:** ${dossier.lei || "-"}`,
    `- **Karar:** ${dossier.decision} (${dossier.riskTier}) — **Skor:** ${dossier.overallScore}/100`,
    `- **SHA-256 Bütünlük:** ${dossier.sha256}`,
    "",
    "## 6-Sütun Risk Dağılımı",
    `- Yaptırım, TER & OFAC %50 Kuralı: ${p.sanctions}/100`,
    `- UBO Şeffaflığı & Zincir Opaklığı: ${p.uboTransparency}/100`,
    `- Yargı Alanı (FATF / Offshore): ${p.jurisdiction}/100`,
    `- Kurumsal & Dijital Ayak İzi: ${p.corporateFootprint}/100`,
    `- Olumsuz Basın (AMS) & PEP: ${p.adverseMediaPep}/100`,
    `- FATCA / CRS Ön Kontrol: ${p.fatcaCrsCompliance}/100`,
    "",
    "## Nihai Gerçek Faydalanıcılar (UBO)",
    ...(dossier.ubo.ubos.length
      ? dossier.ubo.ubos.map((u) => `- **${u.label}** (${u.country || "-"}) — Efektif Pay: **%${u.effectivePct}** [${u.basis}]`)
      : ["- Gerçek kişi UBO (%25+ / %10+) bulunamadı; SMO fallback zorunlu."]),
    "",
    "## Yaptırım, TER, PEP, Debarment & OFAC %50 Kuralı Bulguları",
    ...(dossier.sanctions.entityResults.filter((r) => r.hitCount > 0).length
      ? dossier.sanctions.entityResults
          .filter((r) => r.hitCount > 0)
          .map((r) => `- **${r.entity}** [${r.riskLevel} ${r.highestScore}]: ${r.matches[0]?.list} (${(r.matches[0]?.categories || []).join("+")}) — ${r.matches[0]?.name}`)
      : ["- Taranan düğümlerde Yaptırım/TER/PEP/Debarment eşleşmesi bulunmadı."]),
    ...(dossier.ubo.ofac50Alerts.map((a) => `- **OFAC 50% RULE:** ${a.reason}`)),
    "",
    "## Çalıştırılan & Hazır Uyum Sorguları",
    ...(dossier.adverseMediaPep?.executedQueries || []).slice(0, 12).map(
      (q) => `- [${q.engine}] \`${q.query}\` → HTTP ${q.status}, ${q.resultCount} sonuç`
    ),
    ...(dossier.corporateFootprint?.corpRecon?.ok
      ? [
          "",
          "## Kurumsal OSINT Keşfi (CorpRecon)",
          `- **Alan Adı:** ${dossier.corporateFootprint.corpRecon.domain}`,
          `- **Araçlar:** ${(dossier.corporateFootprint.corpRecon.toolsUsed || []).join(", ") || "-"}`,
          `- **E-posta / Alt Alan Adı / Aktif Host:** ${dossier.corporateFootprint.corpRecon.emailCount} / ${dossier.corporateFootprint.corpRecon.subdomainCount} / ${dossier.corporateFootprint.corpRecon.hostCount}`,
          `- **DNS / E-posta Altyapısı:** MX=${(dossier.corporateFootprint.corpRecon.dnsIntel?.mx || []).length}, SPF=${(dossier.corporateFootprint.corpRecon.dnsIntel?.spf || []).length ? "Var" : "Yok"}, DMARC=${(dossier.corporateFootprint.corpRecon.dnsIntel?.dmarc || []).length ? "Var" : "Yok"}, Sağlayıcı=${(dossier.corporateFootprint.corpRecon.dnsIntel?.txt_providers || []).join(", ") || "-"}`,
        ]
      : []),
    "",
    "## EDD Aksiyon Kontrol Listesi",
    ...dossier.eddChecklist.map((it) => `- [${it.priority}] **${it.action}** — ${it.detail}`),
    "",
    `> ${dossier.fatcaCrs.disclaimer}`,
  ];
  return lines.join("\n");
}

async function runAiddAssessment(rawInput = {}, opts = {}) {
  const companyName = String(rawInput.companyName || rawInput.target || "").trim();
  if (!companyName) {
    return { ok: false, error: "Şirket veya incelenecek kurum adı boş olamaz." };
  }

  const dataDir = opts.dataDir;
  const fetchFn = opts.fetchFn || globalThis.fetch;
  const jurisdiction = aiddSanctions.normalizeCountryCode(rawInput.jurisdiction || rawInput.country || "");
  const lei = String(rawInput.lei || "").trim().toUpperCase();
  const registrationNumber = String(rawInput.registrationNumber || "").trim();
  const rawDomainInput = String(rawInput.domain || rawInput.website || "").trim();
  const validatedCorpDomain = rawDomainInput ? osintLive.validateCorpReconDomain(rawDomainInput) : { ok: false };
  const domain = validatedCorpDomain.ok
    ? validatedCorpDomain.domain
    : String(rawInput.domain || "").trim().toLowerCase();
  const thresholdPct = Number.isFinite(Number(rawInput.thresholdPct))
    ? Math.max(1, Math.min(100, Number(rawInput.thresholdPct)))
    : 25;

  const vaultPath = opts.vaultPath;
  const companiesHouseKey = opts.companiesHouseKey || osintTruth.getUnsealedOsintApiKey("companies_house", { vaultPath });
  const openSanctionsKey = opts.openSanctionsKey || osintTruth.getUnsealedOsintApiKey("opensanctions", { vaultPath });

  const statusBefore = aiddSanctions.getSanctionsStatus({ dataDir });
  if (rawInput.autoSyncSanctions && !statusBefore.loaded) {
    await aiddSanctions.syncSanctionsFeeds({ dataDir, fetchFn });
  }

  const registry = await aiddUbo.discoverCorporateRegistry(
    { companyName, jurisdiction, lei, companiesHouseKey },
    { fetchFn, timeoutMs: opts.timeoutMs }
  );

  const parsedDsl = aiddUbo.parseStructureText(rawInput.structureText || "", companyName, jurisdiction || registry.gleifPrimary?.jurisdiction || "");
  const officerNodes = Array.isArray(rawInput.officers)
    ? rawInput.officers
        .map((o) => (typeof o === "string" ? { label: o, kind: "person", role: "director" } : o))
        .filter((o) => o && (o.label || o.name))
        .map((o) => ({
          label: o.label || o.name,
          kind: o.kind || "person",
          country: o.country || jurisdiction,
          role: o.role || "director",
        }))
    : [];

  const combinedNodes = [
    ...registry.registryNodes,
    ...parsedDsl.nodes,
    ...(Array.isArray(rawInput.nodes) ? rawInput.nodes : []),
    ...officerNodes,
  ];
  const combinedEdges = [
    ...registry.registryEdges,
    ...parsedDsl.edges,
    ...(Array.isArray(rawInput.edges) ? rawInput.edges : []),
  ];

  let treeTargetPublicListed = false;
  let treeTargetCountry = "";
  let treeTargetLei = "";
  const registryTreeSummary = {
    secMatched: Boolean((registry.filings || []).some((f) => f.source === "SEC EDGAR")),
    gleifRecordsCount: Number(registry.gleifPrimary ? 1 : 0),
    parentCount: Array.isArray(registry.registryEdges) ? registry.registryEdges.length : 0,
    subsidiaryCount: 0,
  };

  const shouldEnrichTree =
    combinedEdges.length === 0 &&
    (typeof opts.fetchFn === "function" ||
      rawInput.includeRegistryTree === true ||
      (process.env.NODE_ENV !== "test" && Boolean(lei || registry.gleifPrimary?.lei)));

  if (shouldEnrichTree) {
    try {
      const { resolveLiveCorporateTree } = require("./aidd-crypto-registry");
      const treeRes = await resolveLiveCorporateTree(
        { lei: lei || registry.gleifPrimary?.lei || "", companyName },
        {
          fetchImpl: fetchFn,
          timeoutMs: Math.min(3000, Number(opts.timeoutMs) || 3000),
        }
      );

      if (treeRes && typeof treeRes === "object") {
        if (treeRes.secEdgar?.isPublicIssuer || treeRes.secEdgar?.cik) {
          registryTreeSummary.secMatched = true;
        }
        if (Number.isFinite(Number(treeRes.gleifRecordsCount))) {
          registryTreeSummary.gleifRecordsCount = Math.max(
            registryTreeSummary.gleifRecordsCount,
            Number(treeRes.gleifRecordsCount)
          );
        }
        if (treeRes.primaryEntity?.isPublicListed || treeRes.secEdgar?.isPublicIssuer) {
          treeTargetPublicListed = true;
        }
        if (treeRes.primaryEntity?.country) {
          treeTargetCountry = String(treeRes.primaryEntity.country);
        }
        if (treeRes.primaryEntity?.lei) {
          treeTargetLei = String(treeRes.primaryEntity.lei);
        }

        const treeNodes = Array.isArray(treeRes.hierarchy?.nodes) ? treeRes.hierarchy.nodes : [];
        const treeEdges = Array.isArray(treeRes.hierarchy?.edges) ? treeRes.hierarchy.edges : [];
        if (treeEdges.length > 0 && treeNodes.length > 0) {
          const toNodeKey = (lbl) =>
            typeof aiddUbo._makeNodeKey === "function"
              ? aiddUbo._makeNodeKey(lbl)
              : String(lbl || "").trim().toLowerCase();
          const existingNodeKeys = new Set(
            combinedNodes.map((n) => toNodeKey(n.label || n.name || "")).filter(Boolean)
          );
          const targetKey = toNodeKey(companyName);
          const idToLabel = new Map();

          for (const tn of treeNodes) {
            if (!tn || typeof tn !== "object") continue;
            const rawLbl = String(tn.label || tn.name || tn.id || "").trim();
            if (!rawLbl) continue;
            const tnKey = toNodeKey(rawLbl);
            const isTargetNode = Boolean(tn.isTarget) || (targetKey && tnKey === targetKey);
            const mappedLabel = isTargetNode ? companyName : rawLbl;
            if (tn.id) idToLabel.set(tn.id, mappedLabel);

            if (isTargetNode) {
              if (tn.isPublicListed) treeTargetPublicListed = true;
              continue;
            }
            if (!existingNodeKeys.has(tnKey)) {
              existingNodeKeys.add(tnKey);
              combinedNodes.push({
                label: mappedLabel,
                kind: tn.kind || "entity",
                country: tn.country || "",
                lei: tn.lei || "",
                status: tn.status || "",
                isPublicListed: Boolean(tn.isPublicListed),
              });
            }
          }

          const existingEdgeKeys = new Set(
            combinedEdges.map((e) => `${e.fromLabel || e.from}->${e.toLabel || e.to}`)
          );
          for (const te of treeEdges) {
            if (!te || typeof te !== "object") continue;
            const fromLabel = idToLabel.get(te.from) || String(te.fromLabel || te.from || "").trim();
            const toLabel = idToLabel.get(te.to) || String(te.toLabel || te.to || "").trim();
            if (!fromLabel || !toLabel || fromLabel === toLabel) continue;
            const ek = `${fromLabel}->${toLabel}`;
            if (existingEdgeKeys.has(ek)) continue;
            existingEdgeKeys.add(ek);

            combinedEdges.push({
              fromLabel,
              toLabel,
              pct: Number.isFinite(Number(te.pct)) ? Number(te.pct) : 100,
              inferredFromRegistry: true,
              label: te.label || "GLEIF Registry",
            });

            const edgeLbl = String(te.label || "");
            if (/parent/i.test(edgeLbl)) registryTreeSummary.parentCount += 1;
            else if (/subsidiary/i.test(edgeLbl)) registryTreeSummary.subsidiaryCount += 1;
          }
        }
      }
    } catch {
      // Offline / network errors must never fail runAiddAssessment
    }
  }

  const preGraph = aiddUbo.solveUboGraph({
    target: {
      label: companyName,
      country: jurisdiction || registry.gleifPrimary?.jurisdiction || treeTargetCountry || "",
      lei: lei || registry.gleifPrimary?.lei || treeTargetLei || "",
      isPublicListed: Boolean(rawInput.isPublicListed || treeTargetPublicListed),
    },
    nodes: combinedNodes,
    edges: combinedEdges,
    thresholdPct,
  });

  // Screen every node across ALL categories (SANCTIONS, TER, PEP, DEBARMENT)
  const screeningMap = new Map();
  const entityResults = [];
  const hitsByCategory = { SANCTIONS: 0, TER: 0, PEP: 0, DEBARMENT: 0 };

  for (const node of preGraph.nodes) {
    const sRes = await aiddSanctions.screenEntity(
      {
        name: node.label,
        entityType: node.kind === "person" ? "individual" : "entity",
        country: node.country,
        identifiers: node.lei ? [node.lei] : [],
      },
      { dataDir, records: opts.sanctionsRecords, threshold: 72, limit: 12 }
    );

    if (openSanctionsKey) {
      const osMatches = await queryOptionalOpenSanctions(node.label, openSanctionsKey, fetchFn);
      if (osMatches.length > 0) {
        sRes.matches = [...sRes.matches, ...osMatches].sort((a, b) => b.score - a.score).slice(0, 12);
        sRes.hitCount = sRes.matches.length;
        sRes.highestScore = sRes.matches[0]?.score || sRes.highestScore;
        if (sRes.highestScore >= 96) sRes.riskLevel = "EXACT";
        else if (sRes.highestScore >= 85 && sRes.riskLevel !== "EXACT") sRes.riskLevel = "STRONG";
        else if (sRes.highestScore >= 72 && sRes.riskLevel === "CLEAR") sRes.riskLevel = "POSSIBLE";
      }
    }

    for (const m of sRes.matches) {
      if (m.score >= 80) {
        for (const c of (m.categories || ["SANCTIONS"])) {
          hitsByCategory[c] = (hitsByCategory[c] || 0) + 1;
        }
      }
    }

    screeningMap.set(node.id, sRes);
    entityResults.push({
      nodeId: node.id,
      entity: node.label,
      kind: node.kind,
      country: node.country,
      isTarget: node.isTarget,
      hitCount: sRes.hitCount,
      highestScore: sRes.highestScore,
      riskLevel: sRes.riskLevel,
      hitsByCategory: sRes.hitsByCategory,
      matches: sRes.matches,
    });
  }

  const uboResult = aiddUbo.solveUboGraph({
    target: {
      label: companyName,
      country: jurisdiction || registry.gleifPrimary?.jurisdiction || "",
      lei: lei || registry.gleifPrimary?.lei || "",
    },
    nodes: combinedNodes,
    edges: combinedEdges,
    thresholdPct,
    sanctionsLookupFn: (node) => screeningMap.get(node.id) || null,
  });

  // Web / Domain Footprint & Optional CorpRecon Corporate OSINT Enrichment
  let domainFootprint = null;
  let corpRecon = null;
  const shellSignals = [];
  let footprintScore = 20;

  if (registry.gleifPrimary) {
    if (String(registry.gleifPrimary.status || "").toUpperCase() !== "ACTIVE") {
      footprintScore += 35;
      shellSignals.push(`GLEIF LEI durumu aktif değil (${registry.gleifPrimary.status || "bilinmiyor"}).`);
    } else {
      footprintScore = 10;
    }
  } else {
    footprintScore += 18;
    shellSignals.push("GLEIF küresel LEI sicilinde eşleşme bulunamadı (yerel ticaret sicili doğrulaması gerekir).");
  }

  if (domain && rawInput.includeWebFootprint !== false) {
    try {
      const domRes = await osintLive.runLiveOsintLookup(domain, {
        type: "domain",
        fetchFn: opts.osintFetchFn || fetchFn,
      });
      if (domRes?.ok) {
        domainFootprint = {
          domain,
          riskLevel: domRes.summary?.riskLevel || "LOW",
          registrar: domRes.facts?.registrar || "",
          createdAt: domRes.facts?.createdAt || "",
          mxCount: Array.isArray(domRes.facts?.mxRecords) ? domRes.facts.mxRecords.length : 0,
          hasDmarc: Boolean(domRes.facts?.dmarcRecord),
        };
        if (domainFootprint.mxCount === 0) {
          footprintScore += 15;
          shellSignals.push(`${domain} alan adında MX e-posta sunucusu yok (pasif/paravan şüphesi).`);
        }
        if (!domainFootprint.hasDmarc) {
          footprintScore += 8;
        }
        if (domainFootprint.createdAt) {
          const ageDays = (Date.now() - Date.parse(domainFootprint.createdAt)) / 86_400_000;
          if (Number.isFinite(ageDays) && ageDays < 180) {
            footprintScore += 22;
            shellSignals.push(`${domain} alan adı çok yeni (${Math.round(ageDays)} gün).`);
          }
        }
      }
    } catch {
      // ignore optional domain lookup failure
    }
  } else if (!domain) {
    footprintScore += 12;
    shellSignals.push("Kurumsal alan adı belirtilmediği için dijital ayak izi doğrulanmadı.");
  }

  const hasInjectedCorpRecon = typeof opts.corpReconRunner === "function";
  const shouldRunCorpRecon =
    validatedCorpDomain.ok &&
    rawInput.includeCorpRecon !== false &&
    (hasInjectedCorpRecon ||
      rawInput.includeCorpRecon === true ||
      (rawInput.includeWebFootprint !== false &&
        process.env.NODE_ENV !== "test" &&
        !opts.fetchFn &&
        !opts.osintFetchFn));

  if (shouldRunCorpRecon) {
    try {
      const crRes = await osintLive.runCorpRecon(validatedCorpDomain.domain, {
        timeoutSec: opts.corpReconTimeoutSec ?? 15,
        runner: opts.corpReconRunner,
      });
      if (crRes?.ok) {
        const dnsIntel = crRes.dns_intel || { mx: [], spf: [], dmarc: [], txt_providers: [] };
        corpRecon = {
          ok: true,
          domain: crRes.domain || validatedCorpDomain.domain,
          toolsUsed: crRes.tools_used || [],
          toolsAvailable: crRes.tools_available || { bbot: false, theHarvester: false, subfinder: false, httpx: false },
          emails: crRes.emails || [],
          emailCount: (crRes.emails || []).length,
          subdomains: crRes.subdomains || [],
          subdomainCount: (crRes.subdomains || []).length,
          hosts: crRes.hosts || [],
          hostCount: (crRes.hosts || []).length,
          ips: crRes.ips || [],
          dnsIntel,
          notes: crRes.notes || [],
          durationMs: crRes.durationMs ?? null,
        };
        const mxCount = (dnsIntel.mx || []).length;
        const hasDmarc = (dnsIntel.dmarc || []).length > 0;
        const hasSpf = (dnsIntel.spf || []).length > 0;
        if (!domainFootprint) {
          domainFootprint = {
            domain: corpRecon.domain,
            riskLevel: mxCount === 0 ? "MEDIUM" : "LOW",
            registrar: "",
            createdAt: "",
            mxCount,
            hasDmarc,
            hasSpf,
            providers: dnsIntel.txt_providers || [],
            emailCount: corpRecon.emailCount,
            subdomainCount: corpRecon.subdomainCount,
          };
        } else {
          if (domainFootprint.mxCount === 0 && mxCount > 0) domainFootprint.mxCount = mxCount;
          if (!domainFootprint.hasDmarc && hasDmarc) domainFootprint.hasDmarc = true;
          domainFootprint.hasSpf = hasSpf;
          domainFootprint.providers = dnsIntel.txt_providers || [];
          domainFootprint.emailCount = corpRecon.emailCount;
          domainFootprint.subdomainCount = corpRecon.subdomainCount;
        }
        if (mxCount === 0 && !shellSignals.some((s) => s.includes("MX"))) {
          footprintScore += 12;
          shellSignals.push(`CorpRecon: ${corpRecon.domain} için MX kaydı tespit edilmedi.`);
        }
        if (!hasDmarc && !hasSpf) {
          footprintScore += 6;
          shellSignals.push(`CorpRecon: ${corpRecon.domain} için SPF ve DMARC kayıtları eksik.`);
        }
        if (corpRecon.emailCount === 0 && corpRecon.subdomainCount === 0 && corpRecon.hostCount === 0) {
          footprintScore += 10;
          shellSignals.push(`CorpRecon: ${corpRecon.domain} için açık alt alan adı, aktif host veya kurumsal e-posta izi bulunamadı.`);
        } else if (corpRecon.hostCount > 0 && mxCount > 0 && (hasDmarc || hasSpf)) {
          footprintScore = Math.max(0, footprintScore - 5);
        }
      }
    } catch {
      // ignore optional corpRecon failure
    }
  }

  // Category-level hit checks
  const hasHighCatHit = (cat) =>
    entityResults.some((r) =>
      (r.matches || []).some((m) => m.score >= 85 && (m.categories || ["SANCTIONS"]).includes(cat))
    );
  const directSanctionsHit = hasHighCatHit("SANCTIONS");
  const directTerHit = hasHighCatHit("TER");
  const pepWatchlistHit = hasHighCatHit("PEP");
  const debarmentHit = hasHighCatHit("DEBARMENT");

  if (debarmentHit) {
    footprintScore = Math.min(100, footprintScore + 45);
    shellSignals.push("Dünya Bankası (World Bank) İhale Yasaklıları listesinde eşleşme bulundu.");
  }
  footprintScore = Math.max(0, Math.min(100, footprintScore));

  // Adverse Media & PEP screening (includes Bing News RSS EN/TR + Wikipedia + Wikidata + GDELT)
  const uboIds = new Set(uboResult.ubos.map((u) => u.id));
  const adverseInput = uboResult.nodes.map((n) => ({
    ...n,
    isUbo: uboIds.has(n.id),
    remarks: (screeningMap.get(n.id)?.matches?.[0]?.remarks) || "",
  }));
  const adverseSummary = await runAdverseMediaAndPep(adverseInput, {
    fetchFn,
    includeAdverseMedia: rawInput.includeAdverseMedia !== false,
    timeoutMs: opts.timeoutMs,
  });

  if (pepWatchlistHit) {
    for (const r of entityResults) {
      const pm = (r.matches || []).find((m) => m.score >= 85 && (m.categories || []).includes("PEP"));
      if (pm) {
        adverseSummary.pepMatches.push({
          entity: r.entity,
          role: pm.programs?.join(", ") || pm.list,
          source: pm.list,
          reason: `Resmi PEP listesinde eşleşme: ${pm.name} (Skor ${pm.score})`,
        });
      }
    }
    adverseSummary.score = Math.max(adverseSummary.score, 60);
  }
  if (debarmentHit) {
    adverseSummary.score = Math.max(adverseSummary.score, 55);
  }

  // Jurisdiction Risk across target + ownership chain + UBOs
  const allCountries = new Set(
    [jurisdiction, registry.gleifPrimary?.jurisdiction, ...uboResult.nodes.map((n) => n.country)].filter(Boolean)
  );
  const countryAssessments = [...allCountries].map(classifyJurisdiction);
  const jurisdictionScore = countryAssessments.length
    ? Math.max(...countryAssessments.map((c) => c.score))
    : 20;
  const jurisdictionFlags = [...new Set(countryAssessments.flatMap((c) => c.flags))];

  const fatcaCrs = runFatcaCrsPreCheck({
    companyName,
    jurisdiction: jurisdiction || registry.gleifPrimary?.jurisdiction || "",
    nodes: uboResult.nodes,
    uboResult,
  });

  const directSanctionsOrTerHit = directSanctionsHit || directTerHit;
  const possibleHit = !directSanctionsOrTerHit && entityResults.some((r) => r.riskLevel === "POSSIBLE");
  let sanctionsScore = 0;
  if (directSanctionsOrTerHit || uboResult.ofac50Triggered) sanctionsScore = 100;
  else if (possibleHit) {
    const peak = Math.max(...entityResults.map((r) => r.highestScore || 0));
    sanctionsScore = Math.max(55, Math.min(82, peak));
  }

  const pillars = {
    sanctions: sanctionsScore,
    uboTransparency: uboResult.opacityScore,
    jurisdiction: jurisdictionScore,
    corporateFootprint: footprintScore,
    adverseMediaPep: adverseSummary.score,
    fatcaCrsCompliance: fatcaCrs.score,
  };

  let overallScore = Math.round(
    pillars.sanctions * 0.34 +
    pillars.uboTransparency * 0.22 +
    pillars.jurisdiction * 0.18 +
    pillars.corporateFootprint * 0.10 +
    pillars.adverseMediaPep * 0.10 +
    pillars.fatcaCrsCompliance * 0.06
  );

  const pepDetected = pepWatchlistHit || adverseSummary.pepMatches.length > 0;
  if (directSanctionsOrTerHit || uboResult.ofac50Triggered) {
    overallScore = Math.max(overallScore, 94);
  } else if (jurisdictionFlags.includes("FATF_BLACK_LIST")) {
    overallScore = Math.max(overallScore, 82);
  } else if (pepDetected) {
    overallScore = Math.max(overallScore, 62);
  }

  let riskTier = "LOW";
  let decision = "AUTO_APPROVE_SDD";
  if (directSanctionsOrTerHit || uboResult.ofac50Triggered || overallScore >= 85) {
    riskTier = "CRITICAL";
    decision = "STOP_ESCALATE_MLRO";
  } else if (overallScore >= 60 || possibleHit || pepDetected || jurisdictionFlags.includes("FATF_BLACK_LIST")) {
    riskTier = "HIGH";
    decision = "ENHANCED_DUE_DILIGENCE_EDD";
  } else if (overallScore >= 35) {
    riskTier = "MEDIUM";
    decision = "STANDARD_DUE_DILIGENCE_CDD";
  }

  const edd = buildEddChecklist({
    decision,
    riskTier,
    uboResult,
    sanctionsSummary: {
      directSanctionsOrTerHit,
      possibleHit,
      pepHit: pepDetected,
      debarmentHit,
    },
    jurisdictionSummary: { score: jurisdictionScore, flags: jurisdictionFlags },
    footprintSummary: { score: footprintScore, shellSignals },
    adverseSummary,
    fatcaCrs,
  });

  const createdAt = new Date().toISOString();
  const dossierId = `AIDD-${createdAt.slice(0, 10).replace(/-/g, "")}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;

  const dossier = {
    ok: true,
    dossierId,
    createdAt,
    companyName,
    jurisdiction: jurisdiction || registry.gleifPrimary?.jurisdiction || "",
    lei: lei || registry.gleifPrimary?.lei || "",
    registrationNumber,
    domain,
    thresholdPct,
    overallScore,
    riskTier,
    decision,
    reviewCycleMonths: edd.reviewCycleMonths,
    pillars,
    sanctions: {
      cacheStatus: aiddSanctions.getSanctionsStatus({ dataDir }),
      directHit: directSanctionsOrTerHit,
      directSanctionsHit,
      directTerHit,
      pepHit: pepDetected,
      debarmentHit,
      possibleHit,
      ofac50Triggered: uboResult.ofac50Triggered,
      hitsByCategory,
      entityResults,
    },
    ubo: uboResult,
    bodsStatements: aiddUbo.buildBodsExport(uboResult),
    uboSummary: {
      uboCount: uboResult.ubos.length,
      smoFallbackRequired: uboResult.smoFallbackRequired,
      ofac50Triggered: uboResult.ofac50Triggered,
      maxDepth: uboResult.maxDepth,
      opacityScore: uboResult.opacityScore,
    },
    registry,
    registryTreeSummary,
    corporateFootprint: {
      score: footprintScore,
      shellSignals,
      domainFootprint,
      corpRecon,
    },
    jurisdictionSummary: {
      score: jurisdictionScore,
      flags: jurisdictionFlags,
      countries: countryAssessments,
    },
    adverseMediaPep: adverseSummary,
    queryPack: adverseSummary.queryPacks?.[0] || buildComplianceQueryPack(companyName, { country: jurisdiction }),
    executedQueries: adverseSummary.executedQueries || [],
    fatcaCrs,
    parseWarnings: parsedDsl.parseWarnings,
    eddChecklist: edd.items,
  };

  dossier.sha256 = crypto
    .createHash("sha256")
    .update(
      JSON.stringify({
        dossierId: dossier.dossierId,
        companyName: dossier.companyName,
        decision: dossier.decision,
        overallScore: dossier.overallScore,
        pillars: dossier.pillars,
        ubos: dossier.ubo.ubos.map((u) => ({ label: u.label, effectivePct: u.effectivePct })),
        ofac50Alerts: dossier.ubo.ofac50Alerts,
      })
    )
    .digest("hex");

  dossier.markdownReport = buildMarkdownReport(dossier);

  if (!opts.skipPersist) {
    const existing = readAllDossiers(dataDir);
    existing.unshift(dossier);
    writeAllDossiers(existing, dataDir);
  }

  return dossier;
}

async function runPkycDeltaRescreen(opts = {}) {
  const dataDir = opts.dataDir;
  const dossiers = readAllDossiers(dataDir);
  const alerts = [];

  for (const d of dossiers) {
    const nodes = Array.isArray(d.ubo?.nodes) && d.ubo.nodes.length
      ? d.ubo.nodes
      : [{ label: d.companyName, kind: "entity", country: d.jurisdiction, lei: d.lei, isTarget: true }];

    const prevMap = new Map();
    for (const er of (d.sanctions?.entityResults || [])) {
      prevMap.set(er.entity, er);
    }

    const newHits = [];
    const reopenedGoodGuys = [];
    let highestCurrentScore = 0;
    let hasCriticalHit = false;
    let hasPepHit = false;

    for (const node of nodes) {
      const sRes = await aiddSanctions.screenEntity(
        {
          name: node.label,
          entityType: node.kind === "person" ? "individual" : "entity",
          country: node.country,
          identifiers: node.lei ? [node.lei] : [],
        },
        { dataDir, records: opts.sanctionsRecords, threshold: 72, limit: 10 }
      );

      if (sRes.highestScore > highestCurrentScore) highestCurrentScore = sRes.highestScore;
      const prevEr = prevMap.get(node.label);
      const prevIds = new Set((prevEr?.matches || []).map((m) => m.id));

      for (const m of sRes.matches) {
        if (m.score >= 85 && (m.categories || []).some((c) => c === "SANCTIONS" || c === "TER")) {
          hasCriticalHit = true;
        }
        if (m.score >= 85 && (m.categories || []).includes("PEP")) {
          hasPepHit = true;
        }
        if (!prevIds.has(m.id)) {
          newHits.push({ entity: node.label, matchId: m.id, list: m.list, name: m.name, score: m.score, categories: m.categories });
        }
        if (m.deltaReopened) {
          reopenedGoodGuys.push({ entity: node.label, matchId: m.id, list: m.list, name: m.name });
        }
      }
    }

    let newRiskTier = d.riskTier;
    if (hasCriticalHit) newRiskTier = "CRITICAL";
    else if (hasPepHit && (d.riskTier === "LOW" || d.riskTier === "MEDIUM")) newRiskTier = "HIGH";

    const changed = newHits.length > 0 || reopenedGoodGuys.length > 0 || newRiskTier !== d.riskTier;
    if (changed) {
      alerts.push({
        dossierId: d.dossierId,
        companyName: d.companyName,
        prevRiskTier: d.riskTier,
        newRiskTier,
        highestCurrentScore,
        newHits,
        reopenedGoodGuys,
        deltaSummary: `${newHits.length} yeni liste eşleşmesi, ${reopenedGoodGuys.length} Good Guy delta yeniden açılışı (${d.riskTier} -> ${newRiskTier})`,
      });
    }
  }

  return {
    ok: true,
    scannedAt: new Date().toISOString(),
    totalDossiers: dossiers.length,
    changedCount: alerts.length,
    alerts,
  };
}

module.exports = {
  FATF_BLACK_LIST,
  FATF_GREY_LIST,
  HIGH_SANCTIONS_COUNTRIES,
  AMS_METHODOLOGY_STANDARD,
  AMS_DISPOSITION_CODES,
  FATF_PREDICATE_MAP,
  classifyJurisdiction,
  classifyAmsSourceTier,
  parseRssNewsItems,
  classifyRdcEvent,
  classifyAdverseText,
  matchesHomonymContext,
  evaluateAdverseHitContext,
  buildComplianceQueryPack,
  fetchWithTimeout,
  queryOptionalOpenSanctions,
  runAdverseMediaAndPep,
  runFullEntityScreen,
  runFatcaCrsPreCheck,
  runAiddAssessment,
  runPkycDeltaRescreen,
  listDossiers,
  getDossier,
  deleteDossier,
};
