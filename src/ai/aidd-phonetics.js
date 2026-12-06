/**
 * TEPEGÖZ AIDD (M23) — Multi-Script Transliteration (Cyrillic/Arabic/Greek/Turkish),
 * Homoglyph Anti-Evasion Detection & Compliance Phonetic Name Matching.
 *
 * Zero external dependencies (Node >=22 built-ins only).
 */

const DEFAULT_NOISE_WORDS = new Set([
  "bank", "bankasi", "banka", "group", "grup", "global", "international", "intl",
  "trading", "trade", "holding", "holdings", "capital", "investment", "investments",
  "finance", "financial", "energy", "enerji", "metal", "metals", "shipping", "maritime",
  "logistics", "export", "import", "company", "corp", "corporation", "limited", "ltd",
  "llc", "inc", "co", "sa", "ag", "gmbh", "bv", "nv", "plc", "as", "ticaret", "sanayi",
  "insaat", "turizm", "tekstil", "gida", "yatirim", "danismanlik", "hizmetleri",
  "services", "solutions", "technologies", "tech", "systems", "industries", "industrial",
  "general", "national", "united", "trust", "fund", "partners", "ventures", "enterprise",
  "enterprises", "commercial", "central", "state", "first", "new", "world", "union",
  "development", "management", "consulting", "oil", "gas", "petroleum", "mining",
]);

const LATIN_RE = /[A-Za-z\u00C0-\u024F\u1E00-\u1EFF]/;
const CYRILLIC_RE = /[\u0400-\u04FF]/;
const ARABIC_RE = /[\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF]/;
const GREEK_RE = /[\u0370-\u03FF\u1F00-\u1FFF]/;

// Visual confusable mappings used ONLY when a single token mixes Latin + Cyrillic/Greek
const MIXED_HOMOGLYPH_MAP = {
  // Cyrillic lookalikes -> Latin visual equivalents
  "\u0410": "A", "\u0430": "a", // А/а
  "\u0412": "B", "\u0432": "b", // В/в
  "\u0421": "C", "\u0441": "c", // С/с
  "\u0415": "E", "\u0435": "e", // Е/е
  "\u0401": "E", "\u0451": "e", // Ё/ё
  "\u041D": "H", "\u043D": "h", // Н/н
  "\u0406": "I", "\u0456": "i", // І/і
  "\u0408": "J", "\u0458": "j", // Ј/ј
  "\u041A": "K", "\u043A": "k", // К/к
  "\u041C": "M", "\u043C": "m", // М/м
  "\u041E": "O", "\u043E": "o", // О/о
  "\u0420": "P", "\u0440": "p", // Р/р
  "\u0405": "S", "\u0455": "s", // Ѕ/ѕ
  "\u0422": "T", "\u0442": "t", // Т/т
  "\u0425": "X", "\u0445": "x", // Х/х
  "\u0423": "Y", "\u0443": "y", // У/у
  // Greek lookalikes -> Latin visual equivalents
  "\u0391": "A", "\u03B1": "a", // Α/α
  "\u0392": "B", "\u03B2": "b", // Β/β
  "\u0395": "E", "\u03B5": "e", // Ε/ε
  "\u0396": "Z",                // Ζ
  "\u0397": "H",                // Η
  "\u0399": "I", "\u03B9": "i", // Ι/ι
  "\u039A": "K", "\u03BA": "k", // Κ/κ
  "\u039C": "M",                // Μ
  "\u039D": "N", "\u03BD": "v", // Ν/ν
  "\u039F": "O", "\u03BF": "o", // Ο/ο
  "\u03A1": "P", "\u03C1": "p", // Ρ/ρ
  "\u03A4": "T", "\u03C4": "t", // Τ/τ
  "\u03A5": "Y", "\u03C5": "u", // Υ/υ
  "\u03A7": "X", "\u03C7": "x", // Χ/χ
};

// Standard Cyrillic (RU/UK/BY/SR/BG) -> Latin phonetic transliteration
const CYRILLIC_MAP = {
  "\u0410": "A", "\u0430": "a",
  "\u0411": "B", "\u0431": "b",
  "\u0412": "V", "\u0432": "v",
  "\u0413": "G", "\u0433": "g",
  "\u0490": "G", "\u0491": "g", // Ukrainian Ґ/ґ
  "\u0414": "D", "\u0434": "d",
  "\u0402": "Dj", "\u0452": "dj", // Serbian Ђ/ђ
  "\u0415": "E", "\u0435": "e",
  "\u0404": "Ye", "\u0454": "ye", // Ukrainian Є/є
  "\u0401": "Yo", "\u0451": "yo", // Ё/ё
  "\u0416": "Zh", "\u0436": "zh",
  "\u0417": "Z", "\u0437": "z",
  "\u0418": "I", "\u0438": "i",
  "\u0406": "I", "\u0456": "i", // Ukrainian/Belarusian І/і
  "\u0407": "Yi", "\u0457": "yi", // Ukrainian Ї/ї
  "\u0419": "Y", "\u0439": "y",
  "\u0408": "J", "\u0458": "j", // Serbian Ј/ј
  "\u041A": "K", "\u043A": "k",
  "\u041B": "L", "\u043B": "l",
  "\u0409": "Lj", "\u0459": "lj", // Serbian Љ/љ
  "\u041C": "M", "\u043C": "m",
  "\u041D": "N", "\u043D": "n",
  "\u040A": "Nj", "\u045A": "nj", // Serbian Њ/њ
  "\u041E": "O", "\u043E": "o",
  "\u041F": "P", "\u043F": "p",
  "\u0420": "R", "\u0440": "r",
  "\u0421": "S", "\u0441": "s",
  "\u0422": "T", "\u0442": "t",
  "\u040B": "C", "\u045B": "c", // Serbian Ћ/ћ
  "\u0423": "U", "\u0443": "u",
  "\u040E": "U", "\u045E": "u", // Belarusian Ў/ў
  "\u0424": "F", "\u0444": "f",
  "\u0425": "Kh", "\u0445": "kh",
  "\u0426": "Ts", "\u0446": "ts",
  "\u0427": "Ch", "\u0447": "ch",
  "\u040F": "Dz", "\u045F": "dz", // Serbian Џ/џ
  "\u0428": "Sh", "\u0448": "sh",
  "\u0429": "Shch", "\u0449": "shch",
  "\u042A": "", "\u044A": "", // Hard sign Ъ/ъ
  "\u042B": "Y", "\u044B": "y",
  "\u042C": "", "\u044C": "", // Soft sign Ь/ь
  "\u042D": "E", "\u044D": "e",
  "\u042E": "Yu", "\u044E": "yu",
  "\u042F": "Ya", "\u044F": "ya",
};

// Standard Greek -> Latin transliteration
const GREEK_MAP = {
  "\u0391": "A", "\u03B1": "a", "\u0386": "A", "\u03AC": "a",
  "\u0392": "V", "\u03B2": "v",
  "\u0393": "G", "\u03B3": "g",
  "\u0394": "D", "\u03B4": "d",
  "\u0395": "E", "\u03B5": "e", "\u0388": "E", "\u03AD": "e",
  "\u0396": "Z", "\u03B6": "z",
  "\u0397": "I", "\u03B7": "i", "\u0389": "I", "\u03AE": "i",
  "\u0398": "Th", "\u03B8": "th",
  "\u0399": "I", "\u03B9": "i", "\u038A": "I", "\u03AF": "i", "\u03CA": "i", "\u0390": "i",
  "\u039A": "K", "\u03BA": "k",
  "\u039B": "L", "\u03BB": "l",
  "\u039C": "M", "\u03BC": "m",
  "\u039D": "N", "\u03BD": "n",
  "\u039E": "X", "\u03BE": "x",
  "\u039F": "O", "\u03BF": "o", "\u038C": "O", "\u03CC": "o",
  "\u03A0": "P", "\u03C0": "p",
  "\u03A1": "R", "\u03C1": "r",
  "\u03A3": "S", "\u03C3": "s", "\u03C2": "s",
  "\u03A4": "T", "\u03C4": "t",
  "\u03A5": "Y", "\u03C5": "y", "\u038E": "Y", "\u03CD": "y", "\u03CB": "y", "\u03B0": "y",
  "\u03A6": "F", "\u03C6": "f",
  "\u03A7": "Ch", "\u03C7": "ch",
  "\u03A8": "Ps", "\u03C8": "ps",
  "\u03A9": "O", "\u03C9": "o", "\u038F": "O", "\u03CE": "o",
};

// Arabic -> Latin transliteration (after harakat stripping & alef/hamza normalization)
const ARABIC_MAP = {
  "\u0627": "a", // ا
  "\u0623": "a", // أ
  "\u0625": "i", // إ
  "\u0622": "a", // آ
  "\u0671": "a", // ٱ
  "\u0621": "",  // ء
  "\u0624": "w", // ؤ
  "\u0626": "y", // ئ
  "\u0628": "b", // ب
  "\u067E": "p", // پ (Persian/Urdu)
  "\u062A": "t", // ت
  "\u0629": "a", // ة (ta marbuta)
  "\u062B": "th", // ث
  "\u062C": "j", // ج
  "\u0686": "ch", // چ (Persian)
  "\u062D": "h", // ح
  "\u062E": "kh", // خ
  "\u062F": "d", // د
  "\u0630": "dh", // ذ
  "\u0631": "r", // ر
  "\u0632": "z", // ز
  "\u0698": "zh", // ژ (Persian)
  "\u0633": "s", // س
  "\u0634": "sh", // ش
  "\u0635": "s", // ص
  "\u0636": "d", // ض
  "\u0637": "t", // ط
  "\u0638": "z", // ظ
  "\u0639": "a", // ع
  "\u063A": "gh", // غ
  "\u0641": "f", // ف
  "\u0642": "q", // ق
  "\u0643": "k", // ك
  "\u06A9": "k", // ک (Persian)
  "\u06AF": "g", // گ (Persian)
  "\u0644": "l", // ل
  "\u0645": "m", // م
  "\u0646": "n", // ن
  "\u0647": "h", // ه
  "\u0648": "w", // و
  "\u064A": "y", // ي
  "\u06CC": "y", // ی (Persian)
  "\u0649": "a", // ى (alef maksura)
  // Arabic-Indic & Extended Arabic-Indic digits
  "\u0660": "0", "\u0661": "1", "\u0662": "2", "\u0663": "3", "\u0664": "4",
  "\u0665": "5", "\u0666": "6", "\u0667": "7", "\u0668": "8", "\u0669": "9",
  "\u06F0": "0", "\u06F1": "1", "\u06F2": "2", "\u06F3": "3", "\u06F4": "4",
  "\u06F5": "5", "\u06F6": "6", "\u06F7": "7", "\u06F8": "8", "\u06F9": "9",
};

const ARABIC_DIACRITICS_RE = /[\u0610-\u061A\u064B-\u065F\u0670\u06D6-\u06ED\u0640]/g;

const EUROPEAN_SPECIAL_MAP = {
  "\u0131": "i", "\u0130": "I", // Turkish ı/İ
  "\u015F": "s", "\u015E": "S", // Turkish ş/Ş
  "\u011F": "g", "\u011E": "G", // Turkish ğ/Ğ
  "\u00E7": "c", "\u00C7": "C", // ç/Ç
  "\u00F6": "o", "\u00D6": "O", // ö/Ö
  "\u00FC": "u", "\u00DC": "U", // ü/Ü
  "\u00DF": "ss", "\u1E9E": "SS", // German ß/ẞ
  "\u00F8": "o", "\u00D8": "O", // Nordic ø/Ø
  "\u0142": "l", "\u0141": "L", // Polish ł/Ł
  "\u00E6": "ae", "\u00C6": "AE",
  "\u0153": "oe", "\u0152": "OE",
  "\u0111": "d", "\u0110": "D",
  "\u00F0": "d", "\u00D0": "D",
  "\u00FE": "th", "\u00DE": "TH",
};

function detectScriptInfo(text) {
  const input = String(text ?? "");
  const scriptSet = new Set();
  if (LATIN_RE.test(input)) scriptSet.add("Latin");
  if (CYRILLIC_RE.test(input)) scriptSet.add("Cyrillic");
  if (ARABIC_RE.test(input)) scriptSet.add("Arabic");
  if (GREEK_RE.test(input)) scriptSet.add("Greek");

  const scripts = [...scriptSet];
  const hasNonLatin = scripts.some((s) => s !== "Latin");
  const mixedTokens = [];

  const tokens = input.split(/[\s,;/\\()[\]{}:!?|]+/).filter(Boolean);
  for (const tok of tokens) {
    const hasLat = LATIN_RE.test(tok);
    const hasCyr = CYRILLIC_RE.test(tok);
    const hasGrk = GREEK_RE.test(tok);
    if (hasLat && (hasCyr || hasGrk)) {
      mixedTokens.push(tok);
    }
  }

  return {
    scripts,
    hasNonLatin,
    homoglyphEvasion: mixedTokens.length > 0,
    mixedTokens,
  };
}

function _transliterateToken(tok) {
  const hasLat = LATIN_RE.test(tok);
  const hasCyr = CYRILLIC_RE.test(tok);
  const hasGrk = GREEK_RE.test(tok);
  const isMixedHomoglyph = hasLat && (hasCyr || hasGrk);

  let s = tok.replace(ARABIC_DIACRITICS_RE, "");

  // Handle Arabic definite article "ال" prefix cleanly (e.g. "القذافي" -> "al-qdhafi")
  let arabicPrefix = "";
  if (ARABIC_RE.test(s) && s.length >= 4 && s.startsWith("\u0627\u0644")) {
    arabicPrefix = "al-";
    s = s.slice(2);
  }

  let out = arabicPrefix;
  for (const ch of s) {
    if (isMixedHomoglyph && MIXED_HOMOGLYPH_MAP[ch] !== undefined) {
      out += MIXED_HOMOGLYPH_MAP[ch];
    } else if (CYRILLIC_MAP[ch] !== undefined) {
      out += CYRILLIC_MAP[ch];
    } else if (ARABIC_MAP[ch] !== undefined) {
      out += ARABIC_MAP[ch];
    } else if (GREEK_MAP[ch] !== undefined) {
      out += GREEK_MAP[ch];
    } else if (EUROPEAN_SPECIAL_MAP[ch] !== undefined) {
      out += EUROPEAN_SPECIAL_MAP[ch];
    } else {
      out += ch;
    }
  }

  return out.normalize("NFKD").replace(/[\u0300-\u036f]/g, "");
}

function transliterateToLatin(text) {
  const input = String(text ?? "");
  if (!input) return "";
  // Process token-by-token while preserving whitespace/separators so mixed-script detection is accurate per word
  return input
    .split(/(\s+)/)
    .map((part) => (/^\s+$/.test(part) ? part : _transliterateToken(part)))
    .join("");
}

function phoneticEncodeToken(token) {
  let s = transliterateToLatin(token)
    .toLowerCase()
    .replace(/[^a-z0-9]/g, "");
  if (!s) return "";

  // Strip common Arabic definite article prefix when glued (e.g. "alqadhafi" -> "qadhafi")
  if (s.length >= 6 && (s.startsWith("al") || s.startsWith("el"))) {
    s = s.slice(2);
  }

  // Collapse multi-letter compliance transliteration equivalents before vowel reduction
  s = s
    .replace(/shch/g, "s")
    .replace(/ph/g, "f")
    .replace(/kh/g, "h")
    .replace(/gh/g, "k")
    .replace(/dh/g, "d")
    .replace(/th/g, "t")
    .replace(/sh/g, "s")
    .replace(/ch/g, "c")
    .replace(/zh/g, "z")
    .replace(/ts/g, "s")
    .replace(/x/g, "ks")
    .replace(/ck/g, "k")
    .replace(/[qcg]/g, "k")
    .replace(/w/g, "v")
    .replace(/z/g, "s");

  // Keep leading character if it is 'y' (Yusuf/Yousef) or a consonant; drop internal vowels & y/i glides
  const first = s[0];
  const rest = s.slice(1).replace(/[aeiouy]/g, "");
  let combined = (/[aeiou]/.test(first) ? "" : first) + rest;
  if (!combined) combined = s.replace(/(.)\1+/g, "$1");

  // Collapse double consonants (Mohammed -> mhmd, Gaddafi -> kdf, Youssef -> ysf)
  combined = combined.replace(/(.)\1+/g, "$1");

  return combined;
}

function _jaroWinklerSimple(a, b) {
  if (a === b) return 1;
  const la = a.length;
  const lb = b.length;
  if (!la || !lb) return 0;
  const matchDist = Math.max(0, Math.floor(Math.max(la, lb) / 2) - 1);
  const aM = new Array(la).fill(false);
  const bM = new Array(lb).fill(false);
  let matches = 0;
  for (let i = 0; i < la; i++) {
    const start = Math.max(0, i - matchDist);
    const end = Math.min(i + matchDist + 1, lb);
    for (let j = start; j < end; j++) {
      if (bM[j] || a[i] !== b[j]) continue;
      aM[i] = true;
      bM[j] = true;
      matches++;
      break;
    }
  }
  if (!matches) return 0;
  let t = 0;
  let k = 0;
  for (let i = 0; i < la; i++) {
    if (!aM[i]) continue;
    while (!bM[k]) k++;
    if (a[i] !== b[k]) t++;
    k++;
  }
  const jaro = (matches / la + matches / lb + (matches - t / 2) / matches) / 3;
  let prefix = 0;
  for (let i = 0; i < Math.min(4, la, lb); i++) {
    if (a[i] === b[i]) prefix++;
    else break;
  }
  return jaro + prefix * 0.1 * (1 - jaro);
}

function _tokenizeClean(raw) {
  return transliterateToLatin(raw)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .trim()
    .split(/\s+/)
    .filter((t) => t && t !== "al" && t !== "el" && t !== "bin" && t !== "ibn" && t !== "ben");
}

function phoneticNameScore(query, candidate, noiseWordsSet = DEFAULT_NOISE_WORDS) {
  const noise = noiseWordsSet instanceof Set ? noiseWordsSet : DEFAULT_NOISE_WORDS;
  const qToks = _tokenizeClean(query);
  const cToks = _tokenizeClean(candidate);
  if (!qToks.length || !cToks.length) return 0;

  const qDist = qToks.filter((t) => !noise.has(t));
  const cDist = cToks.filter((t) => !noise.has(t));

  // Noise-word guard: if either side has NO distinctive tokens, or zero distinctive tokens match phonetically, cap low
  if (!qDist.length || !cDist.length) {
    const exactOverlap = qToks.filter((t) => cToks.includes(t)).length;
    return Math.min(35, Math.round((exactOverlap / Math.max(qToks.length, cToks.length)) * 35));
  }

  const qCodes = qDist.map((t) => ({ tok: t, code: phoneticEncodeToken(t) })).filter((x) => x.code);
  const cCodes = cDist.map((t) => ({ tok: t, code: phoneticEncodeToken(t) })).filter((x) => x.code);
  if (!qCodes.length || !cCodes.length) return 0;

  // Greedy bipartite best phonetic match across distinctive tokens
  const usedC = new Set();
  let sumSim = 0;
  let strongMatches = 0;

  for (const qc of qCodes) {
    let bestSim = 0;
    let bestIdx = -1;
    for (let j = 0; j < cCodes.length; j++) {
      if (usedC.has(j)) continue;
      const cc = cCodes[j];
      let sim = 0;
      if (qc.tok === cc.tok) {
        sim = 1.0;
      } else if (qc.code === cc.code && qc.code.length >= 2) {
        sim = 0.96;
      } else if (qc.code.length >= 3 && cc.code.length >= 3) {
        const jw = _jaroWinklerSimple(qc.code, cc.code);
        if (jw >= 0.85) sim = jw * 0.92;
      }
      if (sim > bestSim) {
        bestSim = sim;
        bestIdx = j;
      }
    }
    if (bestIdx >= 0 && bestSim >= 0.78) {
      usedC.add(bestIdx);
      sumSim += bestSim;
      strongMatches += 1;
    }
  }

  if (strongMatches === 0) {
    return 0;
  }

  const minLen = Math.min(qCodes.length, cCodes.length);
  const maxLen = Math.max(qCodes.length, cCodes.length);
  const coverageMin = sumSim / minLen;
  const coverageMax = sumSim / maxLen;

  // Blend coverage across both query & candidate distinctive tokens
  const blended = 0.65 * coverageMin + 0.35 * coverageMax;
  return Math.max(0, Math.min(98, Math.round(blended * 100)));
}

function analyzeNameScript(text) {
  const original = String(text ?? "");
  const info = detectScriptInfo(original);
  const transliterated = transliterateToLatin(original);
  const tokens = _tokenizeClean(original);
  const phoneticTokens = tokens.map(phoneticEncodeToken).filter(Boolean);

  return {
    original,
    transliterated,
    phoneticTokens,
    ...info,
  };
}

module.exports = {
  DEFAULT_NOISE_WORDS,
  detectScriptInfo,
  transliterateToLatin,
  phoneticEncodeToken,
  phoneticNameScore,
  analyzeNameScript,
};
