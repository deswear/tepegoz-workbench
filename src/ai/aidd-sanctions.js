"use strict";

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { readJson, writeJsonAtomic } = require("../core/storage");
const aiddPhonetics = require("./aidd-phonetics");
const agentReachKb = require("./agent-reach-kb");

const DEFAULT_DATA_DIR = path.resolve(__dirname, "../../data");
const CACHE_FILENAME = "aidd-sanctions-cache.json";
const DISPOSITIONS_FILENAME = "aidd-dispositions.json";
const MAX_FEED_BYTES = 30 * 1024 * 1024;
const FEED_TIMEOUT_MS = 28_000;
const STALE_AFTER_HOURS = 24;
const USER_AGENT = "Tepegoz-AIDD/6.2 (+local-compliance-workbench)";

const VALID_DISPOSITION_STATUSES = new Set(["OPEN", "TRUE_MATCH", "FALSE_POSITIVE", "ESCALATED_MLRO"]);

const GENERIC_NOISE_WORDS = new Set([
  "bank", "trading", "international", "global", "capital", "finance", "financial",
  "investment", "investments", "services", "solutions", "logistics", "shipping",
  "energy", "petroleum", "trade", "commercial", "national", "general", "united",
  "mr", "mrs", "ms", "dr", "eng", "sheikh", "haci", "al", "el", "bin", "of", "the", "and", "ve",
]);

const CRYPTO_ADDR_QUERY_RE = /^(?:0x[a-fA-F0-9]{40}|bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|T[A-Za-z1-9]{33})$/;

const WATCHLIST_CATEGORIES = Object.freeze(["SANCTIONS", "TER", "PEP", "DEBARMENT"]);

const OFFICIAL_FEEDS = Object.freeze({
  // US Treasury OFAC
  OFAC_SDN_PRIM: "https://www.treasury.gov/ofac/downloads/sdn.csv",
  OFAC_SDN_ALT: "https://www.treasury.gov/ofac/downloads/alt.csv",
  OFAC_SDN_ADD: "https://www.treasury.gov/ofac/downloads/add.csv",
  OFAC_CONS_PRIM: "https://www.treasury.gov/ofac/downloads/consolidated/cons_prim.csv",
  OFAC_CONS_ALT: "https://www.treasury.gov/ofac/downloads/consolidated/cons_alt.csv",
  OFAC_CONS_ADD: "https://www.treasury.gov/ofac/downloads/consolidated/cons_add.csv",
  // UN Security Council
  UN_SC_CONS: "https://scsanctions.un.org/resources/xml/en/consolidated.xml",
  // EU / UK / CH Sanctions & World Bank Debarment
  EU_FSF: "https://data.opensanctions.org/datasets/latest/eu_fsf/targets.simple.csv",
  UK_FCDO: "https://data.opensanctions.org/datasets/latest/gb_fcdo_sanctions/targets.simple.csv",
  CH_SECO: "https://data.opensanctions.org/datasets/latest/ch_seco_sanctions/targets.simple.csv",
  WB_DEBAR: "https://data.opensanctions.org/datasets/latest/worldbank_debarred/targets.simple.csv",
  // TER (Terrorism / Terror Financing / Wanted)
  TR_MASAK_TER: "https://data.opensanctions.org/datasets/latest/tr_fcib/targets.simple.csv",
  TR_ICISLERI_TER: "https://data.opensanctions.org/datasets/latest/tr_wanted/targets.simple.csv",
  INTERPOL_RED: "https://data.opensanctions.org/datasets/latest/interpol_red_notices/targets.simple.csv",
  US_FBI_WANTED: "https://data.opensanctions.org/datasets/latest/us_fbi_most_wanted/targets.simple.csv",
  // PEP (Politically Exposed Persons)
  TR_TBMM_PEP: "https://data.opensanctions.org/datasets/latest/tr_parliament/targets.simple.csv",
  CIA_LEADERS_PEP: "https://data.opensanctions.org/datasets/latest/us_cia_world_leaders/targets.simple.csv",
  UN_GA_PEP: "https://data.opensanctions.org/datasets/latest/un_ga_protocol/targets.simple.csv",
  EU_MEPS_PEP: "https://data.opensanctions.org/datasets/latest/eu_meps/targets.simple.csv",
  US_CONGRESS_PEP: "https://data.opensanctions.org/datasets/latest/us_congress/targets.simple.csv",
});

const SIMPLE_TARGETS_FEED_SPECS = Object.freeze([
  { key: "EU_FSF", listName: "EU_FSF", categories: ["SANCTIONS"] },
  { key: "UK_FCDO", listName: "UK_FCDO", categories: ["SANCTIONS"] },
  { key: "CH_SECO", listName: "CH_SECO", categories: ["SANCTIONS"] },
  { key: "WB_DEBAR", listName: "WB_DEBAR", categories: ["DEBARMENT"] },
  { key: "TR_MASAK_TER", listName: "TR_MASAK_TER", categories: ["SANCTIONS", "TER"] },
  { key: "TR_ICISLERI_TER", listName: "TR_ICISLERI_TER", categories: ["TER"] },
  { key: "INTERPOL_RED", listName: "INTERPOL_RED", categories: ["TER"] },
  { key: "US_FBI_WANTED", listName: "US_FBI_WANTED", categories: ["TER"] },
  { key: "TR_TBMM_PEP", listName: "TR_TBMM_PEP", categories: ["PEP"] },
  { key: "CIA_LEADERS_PEP", listName: "CIA_LEADERS_PEP", categories: ["PEP"] },
  { key: "UN_GA_PEP", listName: "UN_GA_PEP", categories: ["PEP"] },
  { key: "EU_MEPS_PEP", listName: "EU_MEPS_PEP", categories: ["PEP"] },
  { key: "US_CONGRESS_PEP", listName: "US_CONGRESS_PEP", categories: ["PEP"] },
]);

const ALLOWED_FEED_URLS = new Set(Object.values(OFFICIAL_FEEDS));
const TER_PROGRAM_RE = /\b(SDGT|FTO|SDT|NS-PLC|HAMAS|HIZBALLAH|HEZBOLLAH|AQ|ISIS|ISIL|TALIBAN|AL-QAIDA|1267|1988|TERROR|TEROR|6415)\b/i;

const LEGAL_SUFFIXES = new Set([
  "ltd", "limited", "llc", "inc", "incorporated", "corp", "corporation", "plc",
  "gmbh", "ag", "sa", "s.a", "sarl", "sas", "bv", "nv", "as", "a.s", "as.",
  "ticaret", "sanayi", "holding", "holdings", "group", "co", "company",
  "jsc", "ojsc", "pjsc", "zao", "ooo", "oao", "fzco", "fze", "fzc",
  "lp", "llp", "lllp", "trust", "foundation", "stiftung", "pte", "bhd", "sdn",
  "spa", "srl", "kg", "ohg", "oy", "ab", "aps", "kk", "pty", "ltda",
]);

const COUNTRY_NAME_TO_ISO2 = Object.freeze({
  "turkey": "TR",
  "turkiye": "TR",
  "türkiye": "TR",
  "russian federation": "RU",
  "russia": "RU",
  "belarus": "BY",
  "iran": "IR",
  "iran, islamic republic of": "IR",
  "islamic republic of iran": "IR",
  "korea, north": "KP",
  "korea, democratic people's republic of": "KP",
  "democratic people's republic of korea": "KP",
  "north korea": "KP",
  "syria": "SY",
  "syrian arab republic": "SY",
  "cuba": "CU",
  "venezuela": "VE",
  "myanmar": "MM",
  "burma": "MM",
  "united states": "US",
  "united states of america": "US",
  "usa": "US",
  "united kingdom": "GB",
  "uk": "GB",
  "great britain": "GB",
  "cyprus": "CY",
  "british virgin islands": "VG",
  "virgin islands, british": "VG",
  "cayman islands": "KY",
  "panama": "PA",
  "united arab emirates": "AE",
  "uae": "AE",
  "switzerland": "CH",
  "luxembourg": "LU",
  "singapore": "SG",
  "hong kong": "HK",
  "germany": "DE",
  "france": "FR",
  "netherlands": "NL",
  "malta": "MT",
  "liechtenstein": "LI",
  "marshall islands": "MH",
  "belize": "BZ",
  "seychelles": "SC",
  "china": "CN",
  "ukraine": "UA",
  "iraq": "IQ",
  "afghanistan": "AF",
  "yemen": "YE",
  "libya": "LY",
  "sudan": "SD",
  "south sudan": "SS",
  "somalia": "SO",
  "mali": "ML",
  "haiti": "HT",
  "lebanon": "LB",
});

const indexCache = new Map();
const payloadCache = new Map();
const MAX_PAYLOAD_CACHE_ENTRIES = 16;

function resolveDataDir(customDir) {
  return path.resolve(customDir || process.env.ARGUS_DATA_DIR || DEFAULT_DATA_DIR);
}

function resolveCachePath(dataDir) {
  return path.join(resolveDataDir(dataDir), CACHE_FILENAME);
}

function cleanOfacNull(val) {
  const s = String(val == null ? "" : val).trim();
  if (!s || s === "-0-" || s === "null" || s === "NULL") return "";
  return s;
}

function normalizeCountryCode(raw) {
  const s = cleanOfacNull(raw);
  if (!s) return "";
  const upper = s.toUpperCase();
  if (/^[A-Z]{2}$/.test(upper)) return upper;
  const folded = s.toLowerCase().replace(/\s+/g, " ").trim();
  return COUNTRY_NAME_TO_ISO2[folded] || upper.slice(0, 40);
}

function normalizeEntityName(raw, { stripSuffixes = true } = {}) {
  let s = aiddPhonetics.transliterateToLatin(String(raw || ""))
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[.,/\\\-_'"`()[\]{}:;!?&+*@#\u2010-\u2027\u2030-\u203A\u00AB\u00BB]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();

  if (!s) return "";
  if (!stripSuffixes) return s;

  const tokens = s.split(" ").filter(Boolean);
  const filtered = tokens.filter((tok, idx) => {
    if (tokens.length === 1) return true;
    if (LEGAL_SUFFIXES.has(tok) && (idx === tokens.length - 1 || idx > 0)) return false;
    return true;
  });
  return (filtered.length ? filtered : tokens).join(" ");
}

function phoneticSkeleton(raw) {
  const norm = normalizeEntityName(raw, { stripSuffixes: true });
  if (!norm) return "";
  return norm
    .replace(/ph/g, "f")
    .replace(/kh/g, "h")
    .replace(/gh/g, "g")
    .replace(/sh/g, "s")
    .replace(/ch/g, "c")
    .replace(/zh/g, "z")
    .replace(/q/g, "k")
    .replace(/w/g, "v")
    .replace(/y/g, "i")
    .replace(/z/g, "s")
    .replace(/[aeiou]/g, "")
    .replace(/(.)\1+/g, "$1")
    .replace(/\s+/g, " ")
    .trim();
}

function jaroWinkler(a, b) {
  if (a === b) return 1;
  const la = a.length;
  const lb = b.length;
  if (!la || !lb) return 0;

  const matchDist = Math.max(0, Math.floor(Math.max(la, lb) / 2) - 1);
  const aMatches = new Array(la).fill(false);
  const bMatches = new Array(lb).fill(false);
  let matches = 0;

  for (let i = 0; i < la; i++) {
    const start = Math.max(0, i - matchDist);
    const end = Math.min(i + matchDist + 1, lb);
    for (let j = start; j < end; j++) {
      if (bMatches[j] || a[i] !== b[j]) continue;
      aMatches[i] = true;
      bMatches[j] = true;
      matches++;
      break;
    }
  }
  if (!matches) return 0;

  let t = 0;
  let k = 0;
  for (let i = 0; i < la; i++) {
    if (!aMatches[i]) continue;
    while (!bMatches[k]) k++;
    if (a[i] !== b[k]) t++;
    k++;
  }
  const transpositions = t / 2;
  const jaro = ((matches / la) + (matches / lb) + ((matches - transpositions) / matches)) / 3;

  let prefix = 0;
  for (let i = 0; i < Math.min(4, la, lb); i++) {
    if (a[i] === b[i]) prefix++;
    else break;
  }
  return jaro + prefix * 0.1 * (1 - jaro);
}

function tokenJaccardAndDice(aNorm, bNorm) {
  const ta = aNorm.split(" ").filter(Boolean);
  const tb = bNorm.split(" ").filter(Boolean);
  if (!ta.length || !tb.length) {
    return { jaccard: 0, dice: 0, tokenCoverage: 0, distinctiveInter: 0, aDistinctCount: 0, bDistinctCount: 0 };
  }
  const setA = new Set(ta);
  const setB = new Set(tb);
  const weightOf = (t) => (GENERIC_NOISE_WORDS.has(t) ? 0.25 : 1.0);

  let interWeight = 0;
  let totalA = 0;
  let totalB = 0;
  let distinctiveInter = 0;
  let aDistinctCount = 0;
  let bDistinctCount = 0;

  for (const t of setA) {
    const w = weightOf(t);
    totalA += w;
    if (!GENERIC_NOISE_WORDS.has(t)) aDistinctCount++;
    if (setB.has(t)) {
      interWeight += w;
      if (!GENERIC_NOISE_WORDS.has(t)) distinctiveInter++;
    }
  }
  for (const t of setB) {
    totalB += weightOf(t);
    if (!GENERIC_NOISE_WORDS.has(t)) bDistinctCount++;
  }

  const unionWeight = totalA + totalB - interWeight;
  const jaccard = unionWeight ? interWeight / unionWeight : 0;
  const dice = (totalA + totalB) ? (2 * interWeight) / (totalA + totalB) : 0;
  const minWeight = Math.min(totalA, totalB);
  const tokenCoverage = minWeight ? interWeight / minWeight : 0;
  return { jaccard, dice, tokenCoverage, distinctiveInter, aDistinctCount, bDistinctCount };
}

function similarityScore(rawA, rawB) {
  const aRaw = normalizeEntityName(rawA, { stripSuffixes: false });
  const bRaw = normalizeEntityName(rawB, { stripSuffixes: false });
  const a = normalizeEntityName(rawA, { stripSuffixes: true });
  const b = normalizeEntityName(rawB, { stripSuffixes: true });
  if (!a || !b) return 0;
  if (aRaw === bRaw || a === b) return 100;

  const shorterLen = Math.min(a.length, b.length);
  const { jaccard, dice, tokenCoverage, distinctiveInter, aDistinctCount, bDistinctCount } = tokenJaccardAndDice(a, b);
  const jw = jaroWinkler(a, b);

  // Fircosoft noise-word suppression: if names share ZERO distinctive tokens (and no close distinctive typo or strong phonetic match), cap <= 42
  const aTokens = a.split(" ").filter(Boolean);
  const bTokens = b.split(" ").filter(Boolean);
  const phNameScore = shorterLen >= 4 ? aiddPhonetics.phoneticNameScore(a, b, GENERIC_NOISE_WORDS) : 0;
  if (distinctiveInter === 0) {
    if (phNameScore >= 85) {
      return Math.min(96, phNameScore);
    }
    const aDist = aTokens.filter((t) => !GENERIC_NOISE_WORDS.has(t));
    const bDist = bTokens.filter((t) => !GENERIC_NOISE_WORDS.has(t));
    let maxDistJw = 0;
    for (const da of aDist) {
      for (const db of bDist) {
        const dj = jaroWinkler(da, db);
        if (dj > maxDistJw) maxDistJw = dj;
      }
    }
    if (maxDistJw < 0.86) {
      return Math.min(42, Math.round((0.5 * dice + 0.5 * jw) * 100));
    }
  }

  const sortedA = [...aTokens].sort().join(" ");
  const sortedB = [...bTokens].sort().join(" ");
  const jwSorted = jaroWinkler(sortedA, sortedB);

  let score = 0.44 * Math.max(jw, jwSorted) + 0.34 * dice + 0.22 * jaccard;
  if (phNameScore >= 86) {
    score = Math.max(score, Math.min(0.95, phNameScore / 100));
  }

  const skelA = phoneticSkeleton(a);
  const skelB = phoneticSkeleton(b);
  if (skelA && skelB && skelA.length >= 4 && skelB.length >= 4) {
    if (skelA === skelB) {
      score = Math.max(score, 0.91);
    } else {
      const skelJw = jaroWinkler(skelA, skelB);
      if (skelJw >= 0.88 && tokenCoverage >= 0.5) {
        score = Math.max(score, 0.55 * skelJw + 0.45 * Math.max(jw, jwSorted));
      }
    }
  }

  if (shorterLen >= 6 && (a.includes(b) || b.includes(a)) && tokenCoverage >= 0.6) {
    score = Math.max(score, 0.84);
  }

  if (shorterLen < 5 && a !== b) {
    score *= 0.72;
  }

  return Math.max(0, Math.min(99, Math.round(score * 100)));
}

function parseCsvRows(text) {
  const input = String(text || "").replace(/^\uFEFF/, "");
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (inQuotes) {
      if (ch === '"') {
        if (input[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      row.push(field);
      field = "";
    } else if (ch === "\r") {
      if (input[i + 1] === "\n") i++;
      row.push(field);
      if (row.some((c) => c.trim() !== "")) rows.push(row);
      row = [];
      field = "";
    } else if (ch === "\n") {
      row.push(field);
      if (row.some((c) => c.trim() !== "")) rows.push(row);
      row = [];
      field = "";
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    if (row.some((c) => c.trim() !== "")) rows.push(row);
  }
  return rows;
}

function mapOfacType(rawType) {
  const t = cleanOfacNull(rawType).toLowerCase();
  if (t === "individual" || t === "person") return "individual";
  if (t === "vessel") return "vessel";
  if (t === "aircraft") return "aircraft";
  return "entity";
}

function extractIdentifiersFromRemarks(remarks) {
  const text = cleanOfacNull(remarks);
  if (!text) return { identifiers: [], cryptoAddresses: [], dob: "" };
  const ids = new Set();
  const cryptoAddrs = new Set();
  const patterns = [
    /(?:Passport|National ID No\.|Tax ID No\.|Registration ID|Registration Number|IMO|LEI|INN|OGRN|BIC|SWIFT|Business Registration Document #)\s*[:#]?\s*([A-Z0-9\-\/]{4,32})/gi,
    /\bLEI\s+([A-Z0-9]{20})\b/gi,
  ];
  for (const re of patterns) {
    let m;
    while ((m = re.exec(text)) !== null) {
      if (m[1]) ids.add(m[1].trim().toUpperCase());
    }
  }

  // Moov Watchman-style OFAC Digital Currency Address extraction
  const cryptoTagRe = /Digital Currency Address\s*-\s*[A-Z0-9]+\s+([A-Za-z0-9]{20,80})/gi;
  let cm;
  while ((cm = cryptoTagRe.exec(text)) !== null) {
    if (cm[1]) {
      const addr = cm[1].trim();
      cryptoAddrs.add(addr);
      ids.add(addr.toUpperCase());
    }
  }
  const rawCryptoPatterns = [
    /\b(0x[a-fA-F0-9]{40})\b/g,
    /\b(bc1[a-z0-9]{25,62})\b/g,
    /\b([13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/g,
    /\b(T[A-Za-z1-9]{33})\b/g,
  ];
  for (const re of rawCryptoPatterns) {
    let rm;
    while ((rm = re.exec(text)) !== null) {
      if (rm[1]) {
        cryptoAddrs.add(rm[1]);
        ids.add(rm[1].toUpperCase());
      }
    }
  }

  let dob = "";
  const dobMatch = text.match(/DOB\s+([^;]+)/i);
  if (dobMatch && dobMatch[1]) dob = dobMatch[1].trim();
  return { identifiers: [...ids], cryptoAddresses: [...cryptoAddrs], dob };
}

function flipCommaPersonName(name, entityType) {
  const s = cleanOfacNull(name);
  if (!s) return "";
  if (entityType === "individual" && s.includes(",")) {
    const parts = s.split(",").map((p) => p.trim()).filter(Boolean);
    if (parts.length === 2) {
      return `${parts[1]} ${parts[0]}`;
    }
  }
  return s;
}

function parseOfacFeed(primCsv, altCsv = "", addCsv = "", listName = "OFAC_SDN") {
  const primRows = parseCsvRows(primCsv);
  const altRows = parseCsvRows(altCsv);
  const addRows = parseCsvRows(addCsv);

  const aliasesByEnt = new Map();
  for (const r of altRows) {
    const entNum = cleanOfacNull(r[0]);
    const altName = cleanOfacNull(r[3]);
    if (!entNum || !altName) continue;
    if (!aliasesByEnt.has(entNum)) aliasesByEnt.set(entNum, new Set());
    aliasesByEnt.get(entNum).add(altName);
  }

  const countriesByEnt = new Map();
  for (const r of addRows) {
    const entNum = cleanOfacNull(r[0]);
    const country = normalizeCountryCode(r[4]);
    if (!entNum || !country) continue;
    if (!countriesByEnt.has(entNum)) countriesByEnt.set(entNum, new Set());
    countriesByEnt.get(entNum).add(country);
  }

  const records = [];
  for (const r of primRows) {
    const entNum = cleanOfacNull(r[0]);
    const rawName = cleanOfacNull(r[1]);
    if (!entNum || !rawName) continue;
    if (entNum.toLowerCase() === "ent_num") continue;

    const entityType = mapOfacType(r[2]);
    const programRaw = cleanOfacNull(r[3]);
    const title = cleanOfacNull(r[4]);
    const remarks = cleanOfacNull(r[11]);

    const programs = programRaw
      ? programRaw.split(/[;,\s]+/).map((p) => p.trim()).filter(Boolean)
      : [];

    const categories = ["SANCTIONS"];
    if (TER_PROGRAM_RE.test(programRaw) || TER_PROGRAM_RE.test(remarks)) {
      categories.push("TER");
    }

    const aliasSet = new Set(aliasesByEnt.get(entNum) || []);
    const flipped = flipCommaPersonName(rawName, entityType);
    if (flipped && flipped !== rawName) aliasSet.add(flipped);
    for (const al of [...aliasSet]) {
      const fl = flipCommaPersonName(al, entityType);
      if (fl && fl !== al) aliasSet.add(fl);
    }

    const { identifiers, cryptoAddresses, dob } = extractIdentifiersFromRemarks(remarks);
    identifiers.push(`OFAC:${entNum}`);
    identifiers.push(entNum);

    records.push({
      id: `${listName}:${entNum}`,
      entNum,
      list: listName,
      categories,
      name: rawName,
      displayName: flipped || rawName,
      entityType,
      programs,
      title,
      aliases: [...aliasSet].slice(0, 12),
      countries: [...(countriesByEnt.get(entNum) || [])],
      dob,
      cryptoAddresses,
      identifiers: [...new Set(identifiers)].slice(0, 14),
      remarks: remarks.slice(0, 260),
    });
  }
  return records;
}

function decodeXmlEntities(s) {
  return String(s || "")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_m, n) => String.fromCharCode(Number(n)))
    .trim();
}

function extractXmlTag(block, tag) {
  const m = block.match(new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)<\\/${tag}>`, "i"));
  return m ? decodeXmlEntities(m[1].replace(/<[^>]+>/g, " ").replace(/\s+/g, " ")) : "";
}

function extractXmlAllTags(block, tag) {
  const out = [];
  const re = new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)<\\/${tag}>`, "gi");
  let m;
  while ((m = re.exec(block)) !== null) {
    out.push(m[1]);
  }
  return out;
}

function parseUnXml(xmlText) {
  const xml = String(xmlText || "");
  if (!xml.trim()) return [];
  const records = [];

  const parseBlock = (block, entityType) => {
    const dataId = extractXmlTag(block, "DATAID");
    const refNum = extractXmlTag(block, "REFERENCE_NUMBER");
    const nameParts = [
      extractXmlTag(block, "FIRST_NAME"),
      extractXmlTag(block, "SECOND_NAME"),
      extractXmlTag(block, "THIRD_NAME"),
      extractXmlTag(block, "FOURTH_NAME"),
    ].filter(Boolean);
    const name = nameParts.join(" ").trim();
    if (!name) return;

    const listType = extractXmlTag(block, "UN_LIST_TYPE") || "UN_SC";
    const comments = extractXmlTag(block, "COMMENTS1");

    const categories = ["SANCTIONS"];
    if (TER_PROGRAM_RE.test(listType) || TER_PROGRAM_RE.test(comments)) {
      categories.push("TER");
    }

    const aliasTag = entityType === "individual" ? "INDIVIDUAL_ALIAS" : "ENTITY_ALIAS";
    const aliases = [];
    for (const ab of extractXmlAllTags(block, aliasTag)) {
      const an = extractXmlTag(ab, "ALIAS_NAME");
      if (an && an !== name) aliases.push(an);
    }

    const countries = new Set();
    for (const natBlock of extractXmlAllTags(block, "NATIONALITY")) {
      const c = normalizeCountryCode(extractXmlTag(natBlock, "VALUE") || natBlock);
      if (c) countries.add(c);
    }
    for (const addrBlock of extractXmlAllTags(block, entityType === "individual" ? "INDIVIDUAL_ADDRESS" : "ENTITY_ADDRESS")) {
      const c = normalizeCountryCode(extractXmlTag(addrBlock, "COUNTRY"));
      if (c) countries.add(c);
    }

    let dob = "";
    for (const db of extractXmlAllTags(block, "INDIVIDUAL_DATE_OF_BIRTH")) {
      const d = extractXmlTag(db, "DATE") || extractXmlTag(db, "YEAR");
      if (d) {
        dob = d;
        break;
      }
    }

    const identifiers = [];
    if (dataId) identifiers.push(`UN:${dataId}`);
    if (refNum) identifiers.push(refNum.toUpperCase());
    for (const docBlock of extractXmlAllTags(block, "INDIVIDUAL_DOCUMENT")) {
      const num = extractXmlTag(docBlock, "NUMBER");
      if (num && num.length >= 4) identifiers.push(num.toUpperCase());
    }

    records.push({
      id: `UN_SC:${dataId || refNum || name}`,
      entNum: dataId || refNum || "",
      list: "UN_SC",
      categories,
      name,
      displayName: name,
      entityType,
      programs: [listType],
      title: extractXmlTag(block, "TITLE"),
      aliases: [...new Set(aliases)].slice(0, 12),
      countries: [...countries],
      dob,
      identifiers: [...new Set(identifiers)].slice(0, 10),
      remarks: comments.slice(0, 260),
    });
  };

  for (const b of extractXmlAllTags(xml, "INDIVIDUAL")) parseBlock(b, "individual");
  for (const b of extractXmlAllTags(xml, "ENTITY")) parseBlock(b, "entity");
  return records;
}

function parseSimpleTargetsCsv(csvText, listName, defaultCategories = ["SANCTIONS"]) {
  const rows = parseCsvRows(csvText);
  if (rows.length < 2) return [];

  const header = rows[0].map((h) => String(h || "").trim().toLowerCase());
  const idx = {
    id: header.indexOf("id"),
    schema: header.indexOf("schema"),
    name: header.indexOf("name"),
    aliases: header.indexOf("aliases"),
    birthDate: header.indexOf("birth_date"),
    countries: header.indexOf("countries"),
    identifiers: header.indexOf("identifiers"),
    sanctions: header.indexOf("sanctions"),
    programIds: header.indexOf("program_ids"),
    dataset: header.indexOf("dataset"),
  };

  if (idx.name === -1) return [];

  const records = [];
  for (let i = 1; i < rows.length; i++) {
    const r = rows[i];
    const extId = idx.id >= 0 ? String(r[idx.id] || "").trim() : String(i);
    const name = String(r[idx.name] || "").trim();
    if (!name) continue;

    const schema = idx.schema >= 0 ? String(r[idx.schema] || "").trim() : "";
    const entityType = mapOfacType(schema);
    const aliasesRaw = idx.aliases >= 0 ? String(r[idx.aliases] || "") : "";
    const aliases = aliasesRaw
      ? aliasesRaw.split(";").map((x) => x.trim()).filter((x) => x && x !== name).slice(0, 10)
      : [];
    const countriesRaw = idx.countries >= 0 ? String(r[idx.countries] || "") : "";
    const countries = countriesRaw
      ? [...new Set(countriesRaw.split(";").map((c) => normalizeCountryCode(c)).filter(Boolean))]
      : [];
    const idsRaw = idx.identifiers >= 0 ? String(r[idx.identifiers] || "") : "";
    const identifiers = idsRaw
      ? [...new Set(idsRaw.split(";").map((x) => x.trim().toUpperCase()).filter(Boolean))].slice(0, 10)
      : [];
    const sanctionsText = idx.sanctions >= 0 ? String(r[idx.sanctions] || "").trim() : "";
    const programIdsRaw = idx.programIds >= 0 ? String(r[idx.programIds] || "").trim() : "";
    const datasetText = idx.dataset >= 0 ? String(r[idx.dataset] || "").trim() : "";
    const programs = programIdsRaw
      ? programIdsRaw.split(";").map((p) => p.trim()).filter(Boolean)
      : (datasetText ? datasetText.split(";").map((p) => p.trim()).filter(Boolean).slice(0, 4) : [listName]);

    const cats = [...new Set(Array.isArray(defaultCategories) ? defaultCategories : [defaultCategories])];
    if (!cats.includes("TER") && (TER_PROGRAM_RE.test(sanctionsText) || TER_PROGRAM_RE.test(programIdsRaw))) {
      cats.push("TER");
    }

    records.push({
      id: `${listName}:${extId || i}`,
      entNum: extId,
      list: listName,
      categories: cats,
      name,
      displayName: name,
      entityType,
      programs,
      title: "",
      aliases,
      countries,
      dob: idx.birthDate >= 0 ? String(r[idx.birthDate] || "").split(";")[0].trim() : "",
      identifiers,
      remarks: sanctionsText.slice(0, 260),
    });
  }
  return records;
}

function buildSearchIndex(records) {
  const tokenMap = new Map();
  const trigramMap = new Map();
  const idMap = new Map();
  const prepared = new Array(records.length);

  const addPostings = (map, key, idx) => {
    let arr = map.get(key);
    if (!arr) {
      arr = [];
      map.set(key, arr);
    }
    if (arr[arr.length - 1] !== idx) arr.push(idx);
  };

  for (let i = 0; i < records.length; i++) {
    const rec = records[i];
    const allNames = [rec.name, rec.displayName, ...(rec.aliases || [])].filter(Boolean);
    const uniqueNames = [...new Set(allNames)];
    const normNames = uniqueNames.map((n) => ({
      raw: n,
      norm: normalizeEntityName(n, { stripSuffixes: true }),
      rawNorm: normalizeEntityName(n, { stripSuffixes: false }),
    })).filter((n) => n.norm);

    prepared[i] = { rec, normNames };

    for (const { norm } of normNames) {
      const toks = norm.split(" ").filter(Boolean);
      for (const tok of toks) {
        if (tok.length >= 2) addPostings(tokenMap, tok, i);
        if (!GENERIC_NOISE_WORDS.has(tok)) {
          const pCode = aiddPhonetics.phoneticEncodeToken(tok);
          if (pCode.length >= 3) addPostings(tokenMap, `ph2:${pCode}`, i);
        }
        if (tok.length >= 3) {
          for (let k = 0; k <= tok.length - 3; k++) {
            addPostings(trigramMap, tok.slice(k, k + 3), i);
          }
        }
      }
      const skel = phoneticSkeleton(norm);
      if (skel && skel.length >= 3) {
        for (const st of skel.split(" ")) {
          if (st.length >= 3) addPostings(tokenMap, `ph:${st}`, i);
        }
      }
    }

    for (const idVal of rec.identifiers || []) {
      const cleanId = String(idVal || "").trim().toUpperCase();
      if (cleanId) addPostings(idMap, cleanId, i);
    }
  }

  return { tokenMap, trigramMap, idMap, prepared };
}

function collectCandidateIndices(index, queryName, queryIdentifiers = []) {
  const candidates = new Set();

  for (const idVal of queryIdentifiers) {
    const cleanId = String(idVal || "").trim().toUpperCase();
    if (!cleanId) continue;
    const hitList = index.idMap.get(cleanId);
    if (hitList) {
      for (const idx of hitList) candidates.add(idx);
    }
  }

  const norm = normalizeEntityName(queryName, { stripSuffixes: true });
  const tokens = norm.split(" ").filter(Boolean);
  for (const tok of tokens) {
    const exactTok = index.tokenMap.get(tok);
    if (exactTok) {
      for (const idx of exactTok) candidates.add(idx);
    }
    if (!GENERIC_NOISE_WORDS.has(tok)) {
      const pCode = aiddPhonetics.phoneticEncodeToken(tok);
      if (pCode.length >= 3) {
        const pList = index.tokenMap.get(`ph2:${pCode}`);
        if (pList) {
          for (const idx of pList) candidates.add(idx);
        }
      }
    }
    if (tok.length >= 3) {
      const gramScores = new Map();
      const totalGrams = tok.length - 2;
      for (let k = 0; k <= tok.length - 3; k++) {
        const list = index.trigramMap.get(tok.slice(k, k + 3));
        if (!list || list.length > 5000) continue;
        for (const idx of list) {
          gramScores.set(idx, (gramScores.get(idx) || 0) + 1);
        }
      }
      const minHits = Math.max(1, Math.floor(totalGrams * 0.45));
      for (const [idx, cnt] of gramScores.entries()) {
        if (cnt >= minHits) candidates.add(idx);
      }
    }
  }

  const skel = phoneticSkeleton(norm);
  if (skel) {
    for (const st of skel.split(" ")) {
      if (st.length < 3) continue;
      const list = index.tokenMap.get(`ph:${st}`);
      if (list) {
        for (const idx of list) candidates.add(idx);
      }
    }
  }

  if (candidates.size === 0 && index.prepared.length <= 1500) {
    for (let i = 0; i < index.prepared.length; i++) candidates.add(i);
  }
  return candidates;
}

async function fetchFeedText(url, { fetchFn = globalThis.fetch, timeoutMs = FEED_TIMEOUT_MS, maxBytes = MAX_FEED_BYTES } = {}) {
  if (!ALLOWED_FEED_URLS.has(url)) {
    throw new Error(`Allowlist disi feed URL: ${url}`);
  }
  if (typeof fetchFn !== "function") {
    throw new Error("Fetch API kullanilamiyor.");
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    let currentUrl = url;
    let res = null;
    for (let hop = 0; hop <= 4; hop += 1) {
      res = await fetchFn(currentUrl, {
        method: "GET",
        redirect: "manual",
        headers: { "User-Agent": USER_AGENT, Accept: "text/csv,application/xml,text/xml,text/plain,*/*" },
        signal: controller.signal,
      });
      if (res && res.status >= 300 && res.status < 400) {
        const loc = res.headers?.get?.("location");
        if (!loc) {
          return { ok: false, status: res.status, text: "", error: "SSRF engeli: eksik feed yönlendirmesi." };
        }
        try {
          const parsed = new URL(loc, currentUrl);
          if (parsed.protocol !== "https:") {
            return { ok: false, status: res.status, text: "", error: "SSRF engeli: feed yönlendirmesi güvensiz/özel hedefe işaret ediyor." };
          }
          currentUrl = agentReachKb.normalizePublicHttpUrl(parsed.href);
        } catch {
          return { ok: false, status: res.status, text: "", error: "SSRF engeli: feed yönlendirmesi güvensiz/özel hedefe işaret ediyor." };
        }
        continue;
      }
      break;
    }
    if (!res || (res.status >= 300 && res.status < 400)) {
      return { ok: false, status: Number(res?.status || 0), text: "", error: "SSRF engeli: çok fazla feed yönlendirmesi." };
    }
    if (!res.ok) {
      return { ok: false, status: Number(res?.status || 0), text: "", error: `HTTP ${res?.status || 0}` };
    }
    if (res.body && typeof res.body.getReader === "function") {
      const reader = res.body.getReader();
      const decoder = new TextDecoder("utf-8");
      let total = 0;
      let text = "";
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength || value.length || 0;
        if (total > maxBytes) {
          try { await reader.cancel(); } catch { /* ignore */ }
          return { ok: false, status: res.status, text: "", error: `Feed boyut limiti asildi (${maxBytes}B)` };
        }
        text += decoder.decode(value, { stream: true });
      }
      text += decoder.decode();
      return { ok: true, status: res.status, text };
    }
    const text = typeof res.text === "function" ? await res.text() : "";
    if (Buffer.byteLength(text, "utf8") > maxBytes) {
      return { ok: false, status: res.status, text: "", error: `Feed boyut limiti asildi (${maxBytes}B)` };
    }
    return { ok: true, status: res.status, text };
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

function summarizeRecordCounts(records) {
  const countsByList = {};
  const countsByCategory = { SANCTIONS: 0, TER: 0, PEP: 0, DEBARMENT: 0 };
  for (const rec of records) {
    countsByList[rec.list] = (countsByList[rec.list] || 0) + 1;
    const cats = Array.isArray(rec.categories) && rec.categories.length ? rec.categories : ["SANCTIONS"];
    for (const c of cats) {
      countsByCategory[c] = (countsByCategory[c] || 0) + 1;
    }
  }
  return { countsByList, countsByCategory };
}

function setPayloadCache(cachePath, stat, payload) {
  if (payload && Array.isArray(payload.records)) {
    payload.records._sha256 = payload.sha256 || "";
  }
  if (!payloadCache.has(cachePath) && payloadCache.size >= MAX_PAYLOAD_CACHE_ENTRIES) {
    const oldest = payloadCache.keys().next().value;
    if (oldest !== undefined) payloadCache.delete(oldest);
  }
  payloadCache.set(cachePath, {
    mtimeMs: stat.mtimeMs,
    ctimeMs: stat.ctimeMs,
    ino: stat.ino || 0,
    size: stat.size,
    payload,
  });
}

function loadCachePayload(dataDir) {
  const cachePath = resolveCachePath(dataDir);
  let stat;
  try {
    stat = fs.statSync(cachePath);
  } catch {
    payloadCache.delete(cachePath);
    return null;
  }
  const existing = payloadCache.get(cachePath);
  if (
    existing &&
    existing.mtimeMs === stat.mtimeMs &&
    existing.ctimeMs === stat.ctimeMs &&
    existing.ino === (stat.ino || 0) &&
    existing.size === stat.size
  ) {
    return existing.payload;
  }
  const raw = readJson(cachePath, null);
  if (!raw || !Array.isArray(raw.records)) {
    payloadCache.delete(cachePath);
    return null;
  }
  setPayloadCache(cachePath, stat, raw);
  return raw;
}

function warmupSanctionsIndex(opts = {}) {
  const t0 = Date.now();
  const payload = loadCachePayload(opts.dataDir);
  if (!payload || !Array.isArray(payload.records) || payload.records.length === 0) {
    return { ok: true, warmed: false, totalRecords: 0, elapsedMs: Date.now() - t0 };
  }
  const cacheKey = resolveCachePath(opts.dataDir);
  payload.records._sha256 = payload.sha256 || "";
  getOrBuildIndex(payload.records, cacheKey);
  return {
    ok: true,
    warmed: true,
    totalRecords: payload.records.length,
    sha256: payload.sha256 || null,
    elapsedMs: Date.now() - t0,
  };
}

function getOrBuildIndex(records, cacheKey = "__memory__") {
  const existing = indexCache.get(cacheKey);
  if (existing && existing.count === records.length && existing.sha256 === records._sha256) {
    return existing.index;
  }
  const index = buildSearchIndex(records);
  indexCache.set(cacheKey, {
    count: records.length,
    sha256: records._sha256 || "",
    index,
  });
  return index;
}

async function syncSanctionsFeeds(opts = {}) {
  const fetchFn = opts.fetchFn || globalThis.fetch;
  const feedKeys = Object.keys(OFFICIAL_FEEDS);
  const settled = await Promise.allSettled(
    feedKeys.map(async (key) => {
      const res = await fetchFeedText(OFFICIAL_FEEDS[key], {
        fetchFn,
        timeoutMs: opts.timeoutMs || FEED_TIMEOUT_MS,
        maxBytes: opts.maxBytes || MAX_FEED_BYTES,
      });
      return { key, ...res };
    })
  );

  const feedData = {};
  const feedStatuses = {};
  for (let i = 0; i < feedKeys.length; i++) {
    const key = feedKeys[i];
    const item = settled[i];
    if (item.status === "fulfilled") {
      feedData[key] = item.value;
      feedStatuses[key] = {
        ok: Boolean(item.value.ok),
        status: item.value.status || 0,
        bytes: item.value.text ? Buffer.byteLength(item.value.text, "utf8") : 0,
        error: item.value.error || null,
      };
    } else {
      feedStatuses[key] = {
        ok: false,
        status: 0,
        bytes: 0,
        error: String(item.reason?.message || "Bilinmeyen hata"),
      };
    }
  }

  const allRecords = [];
  if (feedData.OFAC_SDN_PRIM?.ok && feedData.OFAC_SDN_PRIM.text) {
    allRecords.push(
      ...parseOfacFeed(
        feedData.OFAC_SDN_PRIM.text,
        feedData.OFAC_SDN_ALT?.ok ? feedData.OFAC_SDN_ALT.text : "",
        feedData.OFAC_SDN_ADD?.ok ? feedData.OFAC_SDN_ADD.text : "",
        "OFAC_SDN"
      )
    );
  }
  if (feedData.OFAC_CONS_PRIM?.ok && feedData.OFAC_CONS_PRIM.text) {
    allRecords.push(
      ...parseOfacFeed(
        feedData.OFAC_CONS_PRIM.text,
        feedData.OFAC_CONS_ALT?.ok ? feedData.OFAC_CONS_ALT.text : "",
        feedData.OFAC_CONS_ADD?.ok ? feedData.OFAC_CONS_ADD.text : "",
        "OFAC_CONS"
      )
    );
  }
  if (feedData.UN_SC_CONS?.ok && feedData.UN_SC_CONS.text) {
    allRecords.push(...parseUnXml(feedData.UN_SC_CONS.text));
  }
  for (const spec of SIMPLE_TARGETS_FEED_SPECS) {
    const fd = feedData[spec.key];
    if (fd?.ok && fd.text) {
      allRecords.push(...parseSimpleTargetsCsv(fd.text, spec.listName, spec.categories));
    }
  }

  const dedupedMap = new Map();
  for (const rec of allRecords) {
    if (!dedupedMap.has(rec.id)) dedupedMap.set(rec.id, rec);
  }
  const records = [...dedupedMap.values()];
  const { countsByList, countsByCategory } = summarizeRecordCounts(records);

  const syncedAt = new Date().toISOString();
  const sha256 = crypto
    .createHash("sha256")
    .update(JSON.stringify({ total: records.length, countsByList, countsByCategory, sampleIds: records.slice(0, 20).map((r) => r.id) }))
    .digest("hex");

  const anySucceeded = Object.values(feedStatuses).some((s) => s.ok);
  const cachePath = resolveCachePath(opts.dataDir);
  if (anySucceeded && records.length > 0) {
    const dir = path.dirname(cachePath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    const cacheObj = {
      version: 2,
      syncedAt,
      sha256,
      totalRecords: records.length,
      countsByList,
      countsByCategory,
      feedStatuses,
      records,
    };
    writeJsonAtomic(cachePath, cacheObj);
    records._sha256 = sha256;
    try {
      setPayloadCache(cachePath, fs.statSync(cachePath), cacheObj);
    } catch {}
    indexCache.set(cachePath, {
      count: records.length,
      sha256,
      index: buildSearchIndex(records),
    });
  }

  return {
    ok: anySucceeded && records.length > 0,
    syncedAt,
    sha256,
    totalRecords: records.length,
    countsByList,
    countsByCategory,
    feedStatuses,
    cachePath,
    error: anySucceeded ? null : "Hicbir resmi yaptirim listesi indirilemedi.",
  };
}

function getSanctionsStatus(opts = {}) {
  const payload = loadCachePayload(opts.dataDir);
  if (!payload) {
    return {
      ok: true,
      loaded: false,
      syncedAt: null,
      ageHours: null,
      stale: true,
      totalRecords: 0,
      countsByList: {},
      countsByCategory: { SANCTIONS: 0, TER: 0, PEP: 0, DEBARMENT: 0 },
      sha256: null,
      feedStatuses: {},
    };
  }
  const syncedMs = Date.parse(payload.syncedAt || "");
  const ageHours = Number.isFinite(syncedMs)
    ? Math.max(0, Math.round(((Date.now() - syncedMs) / 3_600_000) * 10) / 10)
    : null;
  const stale = ageHours === null || ageHours > STALE_AFTER_HOURS;
  const countsByCategory = payload.countsByCategory || summarizeRecordCounts(payload.records).countsByCategory;
  return {
    ok: true,
    loaded: true,
    syncedAt: payload.syncedAt || null,
    ageHours,
    stale,
    totalRecords: payload.totalRecords || payload.records.length,
    countsByList: payload.countsByList || {},
    countsByCategory,
    sha256: payload.sha256 || null,
    feedStatuses: payload.feedStatuses || {},
  };
}

function computeRecordHash(rec) {
  const raw = `${rec.id || ""}|${rec.name || ""}|${rec.dob || ""}|${(rec.programs || []).join(",")}|${rec.remarks || ""}`;
  return crypto.createHash("sha256").update(raw).digest("hex").slice(0, 12);
}

function resolveDispositionsPath(dataDir) {
  return path.join(resolveDataDir(dataDir), DISPOSITIONS_FILENAME);
}

function readAllDispositions(dataDir) {
  const arr = readJson(resolveDispositionsPath(dataDir), []);
  return Array.isArray(arr) ? arr : [];
}

function listDispositions(opts = {}) {
  return readAllDispositions(opts.dataDir);
}

function saveDisposition(input = {}, opts = {}) {
  const entityName = String(input.entityName || input.query || "").trim();
  const recordId = String(input.recordId || "").trim();
  const status = String(input.status || "FALSE_POSITIVE").trim().toUpperCase();
  if (!entityName || !recordId) {
    return { ok: false, error: "entityName ve recordId zorunludur." };
  }
  if (!VALID_DISPOSITION_STATUSES.has(status)) {
    return { ok: false, error: "Gecersiz disposition durumu." };
  }
  const normalizedEntity = normalizeEntityName(entityName, { stripSuffixes: true });
  const recordHash = String(input.recordHash || "").trim();
  const rationale = String(input.rationale || "").trim().slice(0, 400);
  const analyst = String(input.analyst || "local-analyst").trim().slice(0, 80);
  const updatedAt = new Date().toISOString();

  const filePath = resolveDispositionsPath(opts.dataDir);
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

  const all = readAllDispositions(opts.dataDir);
  const idx = all.findIndex((d) => d.normalizedEntity === normalizedEntity && d.recordId === recordId);
  const entry = {
    dispositionId: idx >= 0 ? all[idx].dispositionId : `DISP-${crypto.randomBytes(4).toString("hex").toUpperCase()}`,
    entityName,
    normalizedEntity,
    recordId,
    recordHash,
    status,
    rationale,
    analyst,
    updatedAt,
  };
  if (idx >= 0) all[idx] = entry;
  else all.unshift(entry);
  writeJsonAtomic(filePath, all.slice(0, 500));
  return { ok: true, disposition: entry };
}

function deleteDisposition(dispositionId, opts = {}) {
  const id = String(dispositionId || "").trim();
  const all = readAllDispositions(opts.dataDir);
  const next = all.filter((d) => d.dispositionId !== id);
  if (next.length !== all.length) {
    writeJsonAtomic(resolveDispositionsPath(opts.dataDir), next);
  }
  return { ok: true, deleted: next.length !== all.length, dispositionId: id };
}

function normalizeFilterSet(raw) {
  if (!raw) return null;
  const arr = Array.isArray(raw) ? raw : String(raw).split(",");
  const clean = arr.map((x) => String(x || "").trim().toUpperCase()).filter(Boolean);
  return clean.length ? new Set(clean) : null;
}

async function screenEntity(queryOrObj, options = {}) {
  const input = typeof queryOrObj === "string" ? { name: queryOrObj } : (queryOrObj || {});
  const name = String(input.name || input.query || "").trim();
  const entityType = String(input.entityType || input.type || "").trim().toLowerCase();
  const country = normalizeCountryCode(input.country || "");
  const dob = String(input.dob || "").trim();
  const identifiers = Array.isArray(input.identifiers)
    ? input.identifiers.map((v) => String(v || "").trim().toUpperCase()).filter(Boolean)
    : [];
  if (name && CRYPTO_ADDR_QUERY_RE.test(name) && !identifiers.includes(name.toUpperCase())) {
    identifiers.push(name.toUpperCase());
  }

  const categoryFilter = normalizeFilterSet(options.categories ?? input.categories);
  const listFilter = normalizeFilterSet(options.lists ?? input.lists);

  const scriptInfo = aiddPhonetics.detectScriptInfo(name);
  const transliteratedQuery = aiddPhonetics.transliterateToLatin(name);
  const scriptSignals = {
    scripts: scriptInfo.scripts,
    hasNonLatin: scriptInfo.hasNonLatin,
    homoglyphEvasion: scriptInfo.homoglyphEvasion,
    mixedTokens: scriptInfo.mixedTokens,
    transliteratedQuery,
  };

  if (!name && identifiers.length === 0) {
    return {
      ok: false,
      error: "Taranacak kisi/kurum adi veya kimlik numarasi bos.",
      query: "",
      normalizedQuery: "",
      scriptSignals,
      cacheStatus: getSanctionsStatus(options),
      hitCount: 0,
      suppressedCount: 0,
      highestScore: 0,
      riskLevel: "CLEAR",
      hitsByCategory: { SANCTIONS: [], TER: [], PEP: [], DEBARMENT: [] },
      matches: [],
      suppressedMatches: [],
    };
  }

  const threshold = Number.isFinite(Number(options.threshold)) ? Number(options.threshold) : 72;
  const limit = Number.isFinite(Number(options.limit)) ? Math.max(1, Math.min(50, Number(options.limit))) : 20;

  let records = Array.isArray(options.records) ? options.records : null;
  let cacheKey = "__inline__";
  let cacheStatus;

  if (!records) {
    cacheKey = resolveCachePath(options.dataDir);
    let payload = loadCachePayload(options.dataDir);
    if (!payload && options.autoSync) {
      await syncSanctionsFeeds(options);
      payload = loadCachePayload(options.dataDir);
    }
    if (!payload) {
      return {
        ok: true,
        query: name,
        normalizedQuery: normalizeEntityName(name, { stripSuffixes: true }),
        scriptSignals,
        cacheStatus: getSanctionsStatus(options),
        cacheWarning: "Yaptirim listesi onbellegi henuz senkronize edilmedi (POST /api/aidd/sanctions/sync).",
        hitCount: 0,
        suppressedCount: 0,
        highestScore: 0,
        riskLevel: "CLEAR",
        hitsByCategory: { SANCTIONS: [], TER: [], PEP: [], DEBARMENT: [] },
        matches: [],
        suppressedMatches: [],
      };
    }
    records = payload.records;
    records._sha256 = payload.sha256 || String(records.length);
    cacheStatus = getSanctionsStatus(options);
  } else {
    records._sha256 = records._sha256 || String(records.length);
    const summary = summarizeRecordCounts(records);
    cacheStatus = { ok: true, loaded: true, totalRecords: records.length, ...summary };
  }

  const index = getOrBuildIndex(records, cacheKey);
  const candidateIdx = collectCandidateIndices(index, name, identifiers);
  const normQueryStripped = normalizeEntityName(name, { stripSuffixes: true });
  const savedDispositions = options.dispositions || readAllDispositions(options.dataDir);
  const dispByRecordId = new Map();
  for (const d of savedDispositions) {
    if (d.normalizedEntity === normQueryStripped || !normQueryStripped) {
      dispByRecordId.set(d.recordId, d);
    }
  }

  const qYearMatch = dob.match(/\b(19\d{2}|20\d{2})\b/);
  const qYear = qYearMatch ? Number(qYearMatch[1]) : null;

  const activeMatches = [];
  const suppressedMatches = [];

  for (const idx of candidateIdx) {
    const entry = index.prepared[idx];
    if (!entry) continue;
    const { rec, normNames } = entry;
    const recCategories = Array.isArray(rec.categories) && rec.categories.length ? rec.categories : ["SANCTIONS"];

    if (categoryFilter && !recCategories.some((c) => categoryFilter.has(c))) continue;
    if (listFilter && !listFilter.has(String(rec.list || "").toUpperCase())) continue;

    let bestScore = 0;
    let matchedAlias = rec.displayName || rec.name;
    let matchReason = "FUZZY_NAME";
    let phoneticMatched = false;

    const idHit = identifiers.find((idVal) => (rec.identifiers || []).includes(idVal));
    if (idHit) {
      bestScore = 100;
      matchReason = `EXACT_ID_MATCH (${idHit})`;
    }

    if (name && bestScore < 100) {
      for (const candidateName of normNames) {
        const s = similarityScore(name, candidateName.raw);
        if (s > bestScore) {
          bestScore = s;
          matchedAlias = candidateName.raw;
          const phS = Math.min(normQueryStripped.length, candidateName.norm.length) >= 4
            ? aiddPhonetics.phoneticNameScore(name, candidateName.raw, GENERIC_NOISE_WORDS)
            : 0;
          phoneticMatched = s < 100 && phS >= 85 && normQueryStripped !== candidateName.norm;
          matchReason = s === 100
            ? "EXACT_NAME"
            : (phoneticMatched ? "PHONETIC_NAME_MATCH" : (candidateName.raw === rec.name ? "PRIMARY_NAME_FUZZY" : "ALIAS_FUZZY"));
        }
      }
      if (bestScore >= threshold - 8) {
        if (scriptInfo.homoglyphEvasion) {
          matchReason += "+HOMOGLYPH_EVASION";
        } else if (scriptInfo.hasNonLatin) {
          matchReason += "+TRANSLIT";
        }
      }
    }

    if (bestScore < threshold - 8 && !idHit) continue;

    const rawScore = bestScore;
    const discountReasons = [];

    if (!idHit && bestScore >= 60) {
      // Positive boosts
      if (bestScore < 100 && country && (rec.countries || []).includes(country)) {
        bestScore = Math.min(99, bestScore + 6);
        matchReason += "+COUNTRY";
      }
      if (bestScore < 100 && qYear && rec.dob) {
        const rYearMatch = String(rec.dob).match(/\b(19\d{2}|20\d{2})\b/);
        if (rYearMatch && Number(rYearMatch[1]) === qYear) {
          bestScore = Math.min(99, bestScore + 8);
          matchReason += "+DOB";
        }
      }
      if (bestScore < 100 && entityType && rec.entityType === entityType) {
        bestScore = Math.min(99, bestScore + 2);
      }

      // Fircosoft Auto-Discounting on conflicting secondary identifiers
      if (qYear && rec.dob) {
        const rYearMatch = String(rec.dob).match(/\b(19\d{2}|20\d{2})\b/);
        if (rYearMatch && Math.abs(qYear - Number(rYearMatch[1])) >= 4) {
          bestScore = Math.max(0, bestScore - 22);
          discountReasons.push("DOB_MISMATCH(-22)");
        }
      }
      if (entityType && rec.entityType && ((entityType === "individual" && rec.entityType !== "individual") || (entityType !== "individual" && rec.entityType === "individual"))) {
        bestScore = Math.max(0, bestScore - 18);
        discountReasons.push("TYPE_MISMATCH(-18)");
      }
      if (country && Array.isArray(rec.countries) && rec.countries.length > 0 && !rec.countries.includes(country) && rawScore < 98) {
        bestScore = Math.max(0, bestScore - 6);
        discountReasons.push("COUNTRY_MISMATCH(-6)");
      }
    }

    if (bestScore < threshold && !idHit) continue;

    const recordHash = computeRecordHash(rec);
    const savedDisp = dispByRecordId.get(rec.id);
    let disposition = savedDisp ? savedDisp.status : "OPEN";
    let suppressedByGoodGuy = false;
    let deltaReopened = false;

    if (savedDisp && savedDisp.status === "FALSE_POSITIVE") {
      if (savedDisp.recordHash === recordHash) {
        suppressedByGoodGuy = true;
      } else {
        deltaReopened = true;
        disposition = "DELTA_REOPENED";
      }
    }

    const matchObj = {
      id: rec.id,
      entNum: rec.entNum || "",
      list: rec.list,
      categories: recCategories,
      name: rec.name,
      displayName: rec.displayName || rec.name,
      matchedAlias,
      entityType: rec.entityType,
      programs: rec.programs || [],
      countries: rec.countries || [],
      dob: rec.dob || "",
      cryptoAddresses: rec.cryptoAddresses || [],
      rawScore,
      score: bestScore,
      discountReasons,
      matchReason,
      phoneticMatched,
      homoglyphEvasion: Boolean(scriptInfo.homoglyphEvasion),
      recordHash,
      disposition,
      suppressedByGoodGuy,
      deltaReopened,
      remarks: rec.remarks || "",
    };

    if (suppressedByGoodGuy && !options.includeSuppressed) {
      suppressedMatches.push(matchObj);
    } else {
      activeMatches.push(matchObj);
    }
  }

  activeMatches.sort((a, b) => b.score - a.score || a.name.localeCompare(b.name));
  const top = activeMatches.slice(0, limit);
  const highestScore = top.length ? top[0].score : 0;
  let riskLevel = "CLEAR";
  if (highestScore >= 96) riskLevel = "EXACT";
  else if (highestScore >= 85) riskLevel = "STRONG";
  else if (highestScore >= threshold) riskLevel = "POSSIBLE";

  const hitsByCategory = { SANCTIONS: [], TER: [], PEP: [], DEBARMENT: [] };
  for (const m of top) {
    for (const c of m.categories) {
      if (!hitsByCategory[c]) hitsByCategory[c] = [];
      hitsByCategory[c].push(m);
    }
  }

  return {
    ok: true,
    query: name,
    normalizedQuery: normQueryStripped,
    scriptSignals,
    cacheStatus,
    hitCount: activeMatches.length,
    suppressedCount: suppressedMatches.length,
    highestScore,
    riskLevel,
    hitsByCategory,
    matches: top,
    suppressedMatches: suppressedMatches.slice(0, limit),
  };
}

module.exports = {
  WATCHLIST_CATEGORIES,
  OFFICIAL_FEEDS,
  SIMPLE_TARGETS_FEED_SPECS,
  LEGAL_SUFFIXES,
  GENERIC_NOISE_WORDS,
  VALID_DISPOSITION_STATUSES,
  resolveDataDir,
  resolveCachePath,
  normalizeCountryCode,
  normalizeEntityName,
  phoneticSkeleton,
  similarityScore,
  computeRecordHash,
  parseCsvRows,
  parseOfacFeed,
  parseUnXml,
  parseSimpleTargetsCsv,
  fetchFeedText,
  syncSanctionsFeeds,
  warmupSanctionsIndex,
  getSanctionsStatus,
  listDispositions,
  saveDisposition,
  deleteDisposition,
  screenEntity,
  _clearIndexCache: () => {
    indexCache.clear();
    payloadCache.clear();
  },
};
