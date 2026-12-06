/**
 * TEPEGÖZ AIDD (M24) — SWIFT MT103 / ISO 20022 pacs.008 Payment Screening,
 * Maritime/Aviation Shadow Fleet (IMO/MMSI/Tail) & Dual-Use TBML (CHPL HS/GTİP) Engine.
 *
 * Zero external dependencies (Node >=22 built-ins only).
 * - Strict 256 KB input cap (PAYMENT_LIMIT_EXCEEDED)
 * - Immediate XML XXE rejection on <!DOCTYPE / <!ENTITY (PAYMENT_XXE_REJECTED)
 * - Real IMO check-digit validation, MMSI MID shadow-fleet detection, aircraft registry risk
 * - EU/US BIS/UK Common High Priority Items List (CHPL Tier 1-4) & wire-stripping TBML detection
 * - Seamless integration with M18/M23 sanctions & multi-script/homoglyph screening
 */

const crypto = require("crypto");
const aiddSanctions = require("./aidd-sanctions");
const aiddPhonetics = require("./aidd-phonetics");

const MAX_PAYMENT_BYTES = 262144; // 256 KB
const ISO_BIC_RE = /^[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?$/;
const CRYPTO_WALLET_EXTRACT_RE = /\b(?:0x[a-fA-F0-9]{40}|bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|T[A-Za-z1-9]{33})\b/g;

const HIGH_RISK_BIC_COUNTRIES = new Set([
  "IR", "KP", "SY", "RU", "BY", "MM", "CU", "VE", "AF", "YE", "SD", "SS", "LY", "SO",
]);
const CRITICAL_BIC_COUNTRIES = new Set(["IR", "KP", "SY"]);

const SANCTIONED_BIC_PREFIXES = {
  SABRRU: "Sberbank of Russia (OFAC/EU/UK)",
  VTBRRU: "VTB Bank PJSC (OFAC/EU/UK)",
  GAZPRU: "Gazprombank JSC (OFAC/UK)",
  ALFARU: "Alfa-Bank JSC (OFAC/EU/UK)",
  BKKBRU: "VEB.RF / Vnesheconombank (OFAC/EU/UK)",
  VNESRU: "VEB.RF (OFAC/EU/UK)",
  PRMSRU: "Promsvyazbank PJSC (OFAC/EU/UK)",
  SOVBRU: "Sovcombank PJSC (OFAC/EU/UK)",
  OTKRRU: "Bank Otkritie (OFAC/EU/UK)",
  RSHBRU: "Rosselkhozbank / Russian Agricultural Bank (EU/OFAC)",
  BMELIR: "Bank Melli Iran (OFAC/EU/UK)",
  MELIIR: "Bank Mellat Iran (OFAC/EU/UK)",
  BSIRIR: "Bank Saderat Iran (OFAC/EU/UK)",
  SEPBIR: "Bank Sepah Iran (UN/OFAC/EU)",
  BTEJIR: "Bank Tejarat Iran (OFAC/EU)",
  EDBIIR: "Export Development Bank of Iran (OFAC/EU)",
  BELBBY: "Belinvestbank Belarus (OFAC/EU/UK)",
  AKBBBY: "Belarusbank (EU/UK)",
  BAPBBY: "Belagroprombank (EU/OFAC)",
  BFRXKP: "Foreign Trade Bank of DPRK (UN/OFAC/EU)",
  CBSYSY: "Commercial Bank of Syria (OFAC/EU)",
  BKFDSY: "Central Bank of Syria (OFAC/EU)",
};

// ITU Maritime Identification Digits (MID -> Flag State & Shadow-Fleet/Sanctions Risk)
const MID_FLAG_MAP = {
  "273": { flagState: "Russia", riskLevel: "CRITICAL", reason: "Sanctioned / Russian Federation maritime flag (MID 273)" },
  "422": { flagState: "Iran", riskLevel: "CRITICAL", reason: "Sanctioned / Iranian maritime flag (MID 422)" },
  "445": { flagState: "North Korea (DPRK)", riskLevel: "CRITICAL", reason: "UN/OFAC sanctioned DPRK maritime flag (MID 445)" },
  "468": { flagState: "Syria", riskLevel: "CRITICAL", reason: "Sanctioned / Syrian maritime flag (MID 468)" },
  "626": { flagState: "Gabon", riskLevel: "HIGH", reason: "Known shadow-fleet rapid-growth flag registry (Gabon MID 626)" },
  "613": { flagState: "Cameroon", riskLevel: "HIGH", reason: "High-risk shadow-fleet / Paris MOU Black List flag (Cameroon MID 613)" },
  "511": { flagState: "Palau", riskLevel: "HIGH", reason: "High-risk shadow-fleet flag registry (Palau MID 511)" },
  "518": { flagState: "Cook Islands", riskLevel: "HIGH", reason: "High-risk dark-fleet tanker registry (Cook Islands MID 518)" },
  "616": { flagState: "Comoros", riskLevel: "HIGH", reason: "High-risk Paris MOU Black List flag (Comoros MID 616)" },
  "674": { flagState: "Tanzania", riskLevel: "HIGH", reason: "High-risk flag-of-convenience registry (Tanzania MID 674)" },
  "677": { flagState: "Tanzania (Zanzibar)", riskLevel: "HIGH", reason: "High-risk shadow-fleet registry (Tanzania/Zanzibar MID 677)" },
  "667": { flagState: "Sierra Leone", riskLevel: "HIGH", reason: "High-risk flag-of-convenience registry (Sierra Leone MID 667)" },
  "671": { flagState: "Togo", riskLevel: "HIGH", reason: "High-risk flag-of-convenience registry (Togo MID 671)" },
  "312": { flagState: "Belize", riskLevel: "HIGH", reason: "High-risk open registry (Belize MID 312)" },
  "572": { flagState: "Tuvalu", riskLevel: "HIGH", reason: "High-risk open registry (Tuvalu MID 572)" },
  "375": { flagState: "St. Vincent & Grenadines", riskLevel: "HIGH", reason: "High-risk open registry (MID 375)" },
  "376": { flagState: "St. Vincent & Grenadines", riskLevel: "HIGH", reason: "High-risk open registry (MID 376)" },
  "377": { flagState: "St. Vincent & Grenadines", riskLevel: "HIGH", reason: "High-risk open registry (MID 377)" },
  "351": { flagState: "Panama", riskLevel: "MEDIUM", reason: "Flag of Convenience open registry (Panama)" },
  "352": { flagState: "Panama", riskLevel: "MEDIUM", reason: "Flag of Convenience open registry (Panama)" },
  "353": { flagState: "Panama", riskLevel: "MEDIUM", reason: "Flag of Convenience open registry (Panama)" },
  "354": { flagState: "Panama", riskLevel: "MEDIUM", reason: "Flag of Convenience open registry (Panama)" },
  "355": { flagState: "Panama", riskLevel: "MEDIUM", reason: "Flag of Convenience open registry (Panama)" },
  "356": { flagState: "Panama", riskLevel: "MEDIUM", reason: "Flag of Convenience open registry (Panama)" },
  "357": { flagState: "Panama", riskLevel: "MEDIUM", reason: "Flag of Convenience open registry (Panama)" },
  "370": { flagState: "Panama", riskLevel: "MEDIUM", reason: "Flag of Convenience open registry (Panama)" },
  "371": { flagState: "Panama", riskLevel: "MEDIUM", reason: "Flag of Convenience open registry (Panama)" },
  "372": { flagState: "Panama", riskLevel: "MEDIUM", reason: "Flag of Convenience open registry (Panama)" },
  "373": { flagState: "Panama", riskLevel: "MEDIUM", reason: "Flag of Convenience open registry (Panama)" },
  "374": { flagState: "Panama", riskLevel: "MEDIUM", reason: "Flag of Convenience open registry (Panama)" },
  "636": { flagState: "Liberia", riskLevel: "MEDIUM", reason: "Flag of Convenience open registry (Liberia)" },
  "637": { flagState: "Liberia", riskLevel: "MEDIUM", reason: "Flag of Convenience open registry (Liberia)" },
  "538": { flagState: "Marshall Islands", riskLevel: "MEDIUM", reason: "Flag of Convenience open registry (Marshall Islands)" },
  "271": { flagState: "Turkey", riskLevel: "LOW", reason: "Turkish maritime registry (MID 271)" },
};

const SANCTIONED_PORTS = [
  { name: "Bandar Abbas", country: "IR", riskLevel: "CRITICAL", re: /\bbandar\s+abbas\b/i },
  { name: "Bandar Imam Khomeini", country: "IR", riskLevel: "CRITICAL", re: /\bbandar\s+imam\s+khomeini\b/i },
  { name: "Kharg Island", country: "IR", riskLevel: "CRITICAL", re: /\bkharg\s+island\b/i },
  { name: "Assaluyeh", country: "IR", riskLevel: "CRITICAL", re: /\bassaluyeh\b/i },
  { name: "Tartus", country: "SY", riskLevel: "CRITICAL", re: /\btartus\b/i },
  { name: "Latakia", country: "SY", riskLevel: "CRITICAL", re: /\blatakia\b/i },
  { name: "Sevastopol", country: "UA-CRIMEA", riskLevel: "CRITICAL", re: /\bsevastopol\b/i },
  { name: "Kerch", country: "UA-CRIMEA", riskLevel: "CRITICAL", re: /\bkerch\b/i },
  { name: "Feodosia", country: "UA-CRIMEA", riskLevel: "CRITICAL", re: /\bfeodosia\b/i },
  { name: "Nampo", country: "KP", riskLevel: "CRITICAL", re: /\bnampo\b/i },
  { name: "Novorossiysk", country: "RU", riskLevel: "HIGH", re: /\bnovorossiysk\b/i },
  { name: "Ust-Luga", country: "RU", riskLevel: "HIGH", re: /\bust[\s-]?luga\b/i },
  { name: "Primorsk", country: "RU", riskLevel: "HIGH", re: /\bprimorsk\b/i },
  { name: "Kozmino", country: "RU", riskLevel: "HIGH", re: /\bkozmino\b/i },
];

const MARITIME_EVASION_PATTERNS = [
  { label: "Ship-to-Ship (STS) Transfer", severity: "HIGH", re: /\b(?:ship[\s-]?to[\s-]?ship|sts\s+transfer|sts\s+operation)\b/i },
  { label: "AIS Dark / Transponder Off", severity: "CRITICAL", re: /\b(?:ais\s+dark|ais\s+off|ais\s+spoof(?:ing)?|transponder\s+off|dark\s+voyage)\b/i },
  { label: "Shadow / Ghost Fleet Indicator", severity: "HIGH", re: /\b(?:shadow\s+fleet|dark\s+fleet|ghost\s+fleet|flag\s+hopping)\b/i },
  { label: "Transshipment / Re-Export", severity: "MEDIUM", re: /\b(?:transshipment|trans-shipment|re-export|reexport|switch\s+bill\s+of\s+lading|switch\s+b\/l)\b/i },
];

// EU / US BIS / UK Common High Priority Items List (CHPL Tiers 1-4) + Nuclear
const CHPL_HEADINGS = {
  "8542": { tier: "CHPL_TIER_1", category: "Electronic Integrated Circuits / Microelectronics (ICs, FPGA, MCU)", riskLevel: "CRITICAL", score: 90 },
  "8517": { tier: "CHPL_TIER_1", category: "RF / Telecom Baseband & Wireless Transceiver Apparatus", riskLevel: "HIGH", score: 82 },
  "8526": { tier: "CHPL_TIER_2", category: "Radar, Radio Navigational & Remote Control Apparatus", riskLevel: "CRITICAL", score: 88 },
  "8806": { tier: "CHPL_TIER_2", category: "Unmanned Aerial Vehicles (UAVs / Drones)", riskLevel: "CRITICAL", score: 92 },
  "8802": { tier: "CHPL_TIER_2", category: "Aircraft / Aerospace Vehicles & Dual-Use Aviation", riskLevel: "HIGH", score: 78 },
  "9013": { tier: "CHPL_TIER_2", category: "Lasers, Optical Telescopes & Electro-Optical Sights", riskLevel: "HIGH", score: 84 },
  "9014": { tier: "CHPL_TIER_2", category: "Inertial Navigation Systems, Gyroscopes & Compasses", riskLevel: "CRITICAL", score: 88 },
  "8525": { tier: "CHPL_TIER_2", category: "Thermal / Electro-Optical / Transmission Cameras", riskLevel: "HIGH", score: 80 },
  "8457": { tier: "CHPL_TIER_3", category: "CNC Machining Centers (Metalworking Dual-Use)", riskLevel: "HIGH", score: 76 },
  "8458": { tier: "CHPL_TIER_3", category: "CNC Lathes for Removing Metal", riskLevel: "HIGH", score: 74 },
  "8459": { tier: "CHPL_TIER_3", category: "CNC Drilling, Boring & Milling Machine Tools", riskLevel: "HIGH", score: 74 },
  "8411": { tier: "CHPL_TIER_3", category: "Turbojets, Turbopropellers & Gas Turbines", riskLevel: "CRITICAL", score: 88 },
  "8482": { tier: "CHPL_TIER_3", category: "Precision Ball & Roller Bearings (Aerospace/Defense)", riskLevel: "HIGH", score: 72 },
  "8541": { tier: "CHPL_TIER_3", category: "Semiconductor Devices, Diodes, Transistors & Photosensitive Cells", riskLevel: "HIGH", score: 78 },
  "8504": { tier: "CHPL_TIER_4", category: "Electrical Transformers, Static Converters & Inductors", riskLevel: "MEDIUM", score: 62 },
  "8532": { tier: "CHPL_TIER_4", category: "Tantalum / Ceramic Precision Capacitors", riskLevel: "MEDIUM", score: 62 },
  "8536": { tier: "CHPL_TIER_4", category: "High-Reliability Electrical Connectors & Switches", riskLevel: "MEDIUM", score: 58 },
  "2844": { tier: "NUCLEAR_DUAL_USE", category: "Radioactive Elements, Isotopes & Nuclear Materials", riskLevel: "CRITICAL", score: 96 },
  "8401": { tier: "NUCLEAR_DUAL_USE", category: "Nuclear Reactors & Isotopic Separation Machinery", riskLevel: "CRITICAL", score: 96 },
};

const STRATEGIC_DUAL_USE_KEYWORDS = [
  { label: "FPGA / Microelectronics", tier: "CHPL_TIER_1", score: 82, re: /\b(?:fpga|field[\s-]?programmable|integrated\s+circuit|microcontroller|mmic|rf\s+transceiver)\b/i },
  { label: "UAV / Drone Systems", tier: "CHPL_TIER_2", score: 88, re: /\b(?:uav|unmanned\s+aerial|drone\s+(?:motor|controller|frame|guidance)|loitering\s+munition)\b/i },
  { label: "Inertial Navigation / Radar", tier: "CHPL_TIER_2", score: 85, re: /\b(?:inertial\s+navigation|ring\s+laser\s+gyro|radar\s+transceiver|thermal\s+imaging|infrared\s+detector)\b/i },
  { label: "5-Axis CNC / Turbojet", tier: "CHPL_TIER_3", score: 78, re: /\b(?:5[\s-]?axis\s+cnc|cnc\s+machining\s+center|turbojet\s+engine|gas\s+centrifuge)\b/i },
];

const WIRE_STRIPPING_PATTERNS = [
  { code: "WIRE_STRIPPING_OMIT", label: "Wire stripping / omit bank or party name", re: /\b(?:omit\s+(?:bank|sender|origin|country|beneficiary)\s*name|remove\s+(?:bank|origin|country)|strip\s+(?:wire|message|origin))\b/i },
  { code: "WIRE_STRIPPING_DO_NOT_MENTION", label: "Sanctions evasion instruction (do not mention / hide)", re: /\b(?:do\s+not\s+mention|don't\s+mention|without\s+mentioning|without\s+naming|hide\s+(?:iran|russia|syria|dprk|origin)|avoid\s+ofac|bypass\s+sanctions)\b/i },
  { code: "WIRE_STRIPPING_COVER", label: "Cover payment / opaque intermediary instruction", re: /\b(?:cover\s+payment|via\s+cover\s+route|no\s+reference\s+to\s+(?:iran|russia|belarus|syria))\b/i },
];

const TRANSIT_HUB_RE = /\b(?:dubai|jebel\s+ali|sharjah|uae|hong\s+kong|almaty|kazakhstan|bishkek|kyrgyzstan|yerevan|armenia|tbilisi|georgia|tashkent|uzbekistan)\b/i;
const VAGUE_GOODS_RE = /\b(?:general\s+merchandise|electronic\s+components|spare\s+parts|machinery\s+parts|industrial\s+equipment|various\s+goods|misc(?:ellaneous)?\s+goods)\b/i;

let _paymentScreenFnOverride = null;

function _makePaymentError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function _setPaymentScreenFnForTests(fn) {
  _paymentScreenFnOverride = typeof fn === "function" ? fn : null;
}

function _enforceByteLimit(raw) {
  const str = String(raw ?? "");
  const bytes = Buffer.byteLength(str, "utf8");
  if (bytes > MAX_PAYMENT_BYTES) {
    throw _makePaymentError(
      "PAYMENT_LIMIT_EXCEEDED",
      `Ödeme/ticaret mesajı izin verilen 256 KB sınırını aşıyor (${bytes} > ${MAX_PAYMENT_BYTES} bayt).`
    );
  }
  return str;
}

function _normalizeSwiftLtToBic(rawCode) {
  const s = String(rawCode || "").trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
  if (s.length === 12) {
    // SWIFT Logical Terminal address: 8-char BIC + 1-char LT + 3-char branch -> 11-char ISO BIC
    const candidate = s.slice(0, 8) + s.slice(9, 12);
    if (ISO_BIC_RE.test(candidate)) return candidate;
  }
  if (ISO_BIC_RE.test(s)) return s;
  if (s.length >= 8 && ISO_BIC_RE.test(s.slice(0, 8))) return s.slice(0, 8);
  return "";
}

function _decodeXmlEntities(str) {
  return String(str ?? "")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/&#(\d+);/g, (_, n) => {
      const code = Number(n);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "";
    })
    .replace(/&#x([0-9a-fA-F]+);/g, (_, h) => {
      const code = parseInt(h, 16);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "";
    });
}

function _extractXmlBlocks(xml, tagName) {
  const rx = new RegExp(`<(?:[A-Za-z0-9_.-]+:)?${tagName}(?:\\s([^>]*))?>([\\s\\S]*?)<\\/(?:[A-Za-z0-9_.-]+:)?${tagName}>`, "gi");
  const out = [];
  let m;
  while ((m = rx.exec(xml)) !== null) {
    out.push({ attrs: m[1] || "", body: m[2] || "" });
  }
  return out;
}

function _extractXmlFirstText(xml, tagName) {
  const blocks = _extractXmlBlocks(xml, tagName);
  if (!blocks.length) return "";
  return _decodeXmlEntities(blocks[0].body.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim());
}

function analyzeBic(bicRaw) {
  const bic = String(bicRaw || "").trim().toUpperCase();
  if (!ISO_BIC_RE.test(bic)) {
    return {
      bic,
      valid: false,
      bankCode: "",
      countryCode: "",
      locationCode: "",
      branchCode: "",
      sanctionedBankHit: false,
      bankLabel: "",
      highRiskCountry: false,
      riskLevel: "LOW",
      reasons: ["Geçersiz ISO 9362 BIC formatı"],
    };
  }

  const bankCode = bic.slice(0, 4);
  const countryCode = bic.slice(4, 6);
  const locationCode = bic.slice(6, 8);
  const branchCode = bic.slice(8, 11) || "XXX";
  const prefix6 = bic.slice(0, 6);
  const bankLabel = SANCTIONED_BIC_PREFIXES[prefix6] || "";
  const sanctionedBankHit = Boolean(bankLabel);
  const highRiskCountry = HIGH_RISK_BIC_COUNTRIES.has(countryCode);
  const criticalCountry = CRITICAL_BIC_COUNTRIES.has(countryCode);

  const reasons = [];
  let riskLevel = "LOW";
  if (sanctionedBankHit) {
    riskLevel = "CRITICAL";
    reasons.push(`Yaptırımlı banka BIC ön eki (${prefix6}): ${bankLabel}`);
  }
  if (criticalCountry) {
    riskLevel = "CRITICAL";
    reasons.push(`Kapsamlı yaptırım / FATF Kara Liste ülke kodu: ${countryCode}`);
  } else if (highRiskCountry) {
    if (riskLevel !== "CRITICAL") riskLevel = "HIGH";
    reasons.push(`Yüksek riskli / yaptırım rejimi ülke kodu: ${countryCode}`);
  }

  return {
    bic,
    valid: true,
    bankCode,
    countryCode,
    locationCode,
    branchCode,
    sanctionedBankHit,
    bankLabel,
    highRiskCountry,
    riskLevel,
    reasons,
  };
}

function _parseMtPartyBlock(rawVal) {
  const lines = String(rawVal || "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (!lines.length) return { raw: "", account: "", name: "", lines: [], bic: "" };

  let account = "";
  let idx = 0;
  if (lines[0].startsWith("/")) {
    account = lines[0].slice(1).trim();
    idx = 1;
  }

  const rest = lines.slice(idx);
  let name = "";
  let bic = "";

  // Check if party uses :50F:/:59F: numbered lines (1/NAME) or :50A:/:59A: BIC
  for (const ln of rest) {
    if (/^1\//.test(ln) && !name) {
      name = ln.slice(2).trim();
    } else if (!bic && ISO_BIC_RE.test(ln.toUpperCase())) {
      bic = ln.toUpperCase();
    }
  }
  if (!name && rest.length) {
    name = rest[0].replace(/^\d+\//, "").trim();
  }

  return { raw: lines.join("\n"), account, name, lines, bic };
}

function parseSwiftMt103(rawText) {
  const text = _enforceByteLimit(rawText);
  if (!text.trim()) {
    throw _makePaymentError("PAYMENT_INVALID_INPUT", "SWIFT MT103 mesajı boş olamaz.");
  }

  const b1m = text.match(/\{1:F01([A-Z0-9]{8,12})/i);
  const b2m = text.match(/\{2:[IO]103\d{0,4}([A-Z0-9]{8,12})/i);
  const block1Bic = b1m ? _normalizeSwiftLtToBic(b1m[1]) : "";
  const block2Bic = b2m ? _normalizeSwiftLtToBic(b2m[1]) : "";

  // Isolate Block 4 if present, else parse tags directly
  const b4Match = text.match(/\{4:\s*([\s\S]*?)(?:\r?\n-\}|-\})/);
  const body = b4Match ? b4Match[1] : text;

  const tags = {};
  const tagRe = /(?:^|\r?\n):(\d{2}[A-Z]?):([\s\S]*?)(?=(?:\r?\n:\d{2}[A-Z]?:)|$)/g;
  let tm;
  while ((tm = tagRe.exec(body)) !== null) {
    const code = tm[1].toUpperCase();
    const val = tm[2].replace(/\r?\n-\}\s*$/, "").trim();
    if (!tags[code]) tags[code] = val;
    else tags[code] += `\n${val}`;
  }

  if (!Object.keys(tags).length && !block1Bic && !block2Bic) {
    throw _makePaymentError("PAYMENT_INVALID_INPUT", "Geçerli SWIFT MT103 alan etiketi (:20:, :32A:, :50K:, :59:) bulunamadı.");
  }

  // Parse :32A: YYMMDDCCCAMOUNT (e.g. 261205USD150000,50)
  let valueDate = "";
  let currency = "";
  let amount = null;
  if (tags["32A"]) {
    const m32 = tags["32A"].replace(/\s+/g, "").match(/^(\d{2})(\d{2})(\d{2})([A-Z]{3})([0-9.,]+)$/);
    if (m32) {
      valueDate = `20${m32[1]}-${m32[2]}-${m32[3]}`;
      currency = m32[4];
      const num = parseFloat(m32[5].replace(",", "."));
      if (Number.isFinite(num)) amount = num;
    }
  }

  const orderingCustomer = _parseMtPartyBlock(tags["50K"] || tags["50A"] || tags["50F"] || "");
  const beneficiaryCustomer = _parseMtPartyBlock(tags["59"] || tags["59A"] || tags["59F"] || "");

  const extractTagBic = (raw) => {
    for (const ln of String(raw || "").split(/\r?\n/)) {
      const clean = ln.trim().replace(/^\/+/, "");
      const norm = _normalizeSwiftLtToBic(clean);
      if (norm && ISO_BIC_RE.test(norm)) return norm;
    }
    return "";
  };

  const orderingInstitutionBic = extractTagBic(tags["52A"] || tags["52D"] || "");
  const intermediaryBic = extractTagBic(tags["56A"] || tags["56D"] || "");
  const accountWithInstitutionBic = extractTagBic(tags["57A"] || tags["57D"] || "");

  const bics = [...new Set([
    block1Bic,
    block2Bic,
    orderingCustomer.bic,
    orderingInstitutionBic,
    intermediaryBic,
    accountWithInstitutionBic,
    beneficiaryCustomer.bic,
  ].filter((b) => b && ISO_BIC_RE.test(b)))];

  const parties = [];
  if (orderingCustomer.name) parties.push({ role: "ORDERING_CUSTOMER", name: orderingCustomer.name, account: orderingCustomer.account });
  if (beneficiaryCustomer.name) parties.push({ role: "BENEFICIARY_CUSTOMER", name: beneficiaryCustomer.name, account: beneficiaryCustomer.account });

  return {
    format: "mt103",
    reference: tags["20"] || "",
    bankOperationCode: tags["23B"] || "",
    valueDate,
    currency,
    amount,
    block1Bic,
    block2Bic,
    orderingCustomer,
    orderingInstitutionBic,
    intermediaryBic,
    accountWithInstitutionBic,
    beneficiaryCustomer,
    remittanceInfo: tags["70"] || "",
    senderToReceiverInfo: tags["72"] || "",
    bics,
    parties,
  };
}

function parseIso20022Pacs008(rawXml) {
  const xml = _enforceByteLimit(rawXml);
  if (!xml.trim()) {
    throw _makePaymentError("PAYMENT_INVALID_INPUT", "ISO 20022 pacs.008 XML mesajı boş olamaz.");
  }

  // HARD XXE SECURITY REJECTION
  if (/<!\s*(?:DOCTYPE|ENTITY)\b/i.test(xml)) {
    throw _makePaymentError(
      "PAYMENT_XXE_REJECTED",
      "Güvenlik politikası (XXE): <!DOCTYPE ve <!ENTITY bildirimi içeren XML reddedildi."
    );
  }

  const msgId = _extractXmlFirstText(xml, "MsgId");
  const valueDate = _extractXmlFirstText(xml, "IntrBkSttlmDt") || _extractXmlFirstText(xml, "CreDtTm").slice(0, 10);

  let currency = "";
  let amount = null;
  const amtBlocks = _extractXmlBlocks(xml, "IntrBkSttlmAmt");
  if (amtBlocks.length) {
    const ccyM = amtBlocks[0].attrs.match(/\bCcy\s*=\s*["']([A-Z]{3})["']/i);
    if (ccyM) currency = ccyM[1].toUpperCase();
    const num = parseFloat(amtBlocks[0].body.trim().replace(",", "."));
    if (Number.isFinite(num)) amount = num;
  }

  const extractPartyFromBlock = (partyTag, acctTag) => {
    const pb = _extractXmlBlocks(xml, partyTag)[0]?.body || "";
    const ab = acctTag ? (_extractXmlBlocks(xml, acctTag)[0]?.body || "") : "";
    const name = _extractXmlFirstText(pb, "Nm");
    const country = _extractXmlFirstText(pb, "Ctry").toUpperCase();
    const account = _extractXmlFirstText(ab, "IBAN") || _extractXmlFirstText(ab, "Id");
    return { name, country, account };
  };

  const extractAgentBic = (agentTag) => {
    const ab = _extractXmlBlocks(xml, agentTag)[0]?.body || "";
    if (!ab) return "";
    const raw = _extractXmlFirstText(ab, "BICFI") || _extractXmlFirstText(ab, "BIC");
    return _normalizeSwiftLtToBic(raw);
  };

  const debtor = extractPartyFromBlock("Dbtr", "DbtrAcct");
  const creditor = extractPartyFromBlock("Cdtr", "CdtrAcct");
  const ultimateDebtor = extractPartyFromBlock("UltmtDbtr", null);
  const ultimateCreditor = extractPartyFromBlock("UltmtCdtr", null);

  const debtorAgentBic = extractAgentBic("DbtrAgt");
  const intermediaryAgentBic = extractAgentBic("IntrmyAgt1") || extractAgentBic("IntrmyAgt2");
  const creditorAgentBic = extractAgentBic("CdtrAgt");

  const rmtBlocks = _extractXmlBlocks(xml, "RmtInf");
  const ustrdList = [];
  for (const rb of rmtBlocks) {
    for (const ub of _extractXmlBlocks(rb.body, "Ustrd")) {
      const txt = _decodeXmlEntities(ub.body.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim());
      if (txt) ustrdList.push(txt);
    }
  }
  const remittanceInfo = ustrdList.join(" | ");

  const countries = [...new Set(
    _extractXmlBlocks(xml, "Ctry")
      .map((c) => _decodeXmlEntities(c.body).trim().toUpperCase())
      .filter((c) => /^[A-Z]{2}$/.test(c))
  )];

  const bics = [...new Set(
    [debtorAgentBic, intermediaryAgentBic, creditorAgentBic].filter((b) => b && ISO_BIC_RE.test(b))
  )];

  const parties = [];
  if (debtor.name) parties.push({ role: "DEBTOR", name: debtor.name, country: debtor.country, account: debtor.account });
  if (creditor.name) parties.push({ role: "CREDITOR", name: creditor.name, country: creditor.country, account: creditor.account });
  if (ultimateDebtor.name) parties.push({ role: "ULTIMATE_DEBTOR", name: ultimateDebtor.name, country: ultimateDebtor.country });
  if (ultimateCreditor.name) parties.push({ role: "ULTIMATE_CREDITOR", name: ultimateCreditor.name, country: ultimateCreditor.country });

  if (!msgId && !debtor.name && !creditor.name && !bics.length && amount === null) {
    throw _makePaymentError("PAYMENT_INVALID_INPUT", "Geçerli ISO 20022 pacs.008 XML alanları bulunamadı.");
  }

  return {
    format: "pacs008",
    msgId,
    valueDate,
    currency,
    amount,
    debtor,
    debtorAgentBic,
    intermediaryAgentBic,
    creditorAgentBic,
    creditor,
    remittanceInfo,
    countries,
    bics,
    parties,
  };
}

function verifyImoCheckDigit(imo7) {
  const digits = String(imo7 ?? "").replace(/^IMO[\s:#-]*/i, "").trim();
  if (!/^\d{7}$/.test(digits)) return false;
  let sum = 0;
  for (let i = 0; i < 6; i += 1) {
    sum += Number(digits[i]) * (7 - i);
  }
  return sum % 10 === Number(digits[6]);
}

function extractMaritimeAviationIds(text, extra = {}) {
  const input = String(text ?? "");

  // 1. IMO numbers
  const imoSet = new Set();
  const imoRe = /\bIMO[\s:#-]*(\d{7})\b/gi;
  let m;
  while ((m = imoRe.exec(input)) !== null) imoSet.add(m[1]);
  for (const raw of (Array.isArray(extra.imoNumbers) ? extra.imoNumbers : [])) {
    const clean = String(raw || "").replace(/^IMO[\s:#-]*/i, "").trim();
    if (/^\d{7}$/.test(clean)) imoSet.add(clean);
  }
  const imos = [...imoSet].map((imo) => {
    const validCheckDigit = verifyImoCheckDigit(imo);
    return {
      imo,
      validCheckDigit,
      riskFlag: validCheckDigit ? "VALID_IMO_SCREEN_VESSEL" : "INVALID_IMO_CHECK_DIGIT_SUSPICIOUS",
    };
  });

  // 2. MMSI numbers & MID flag resolution
  const mmsiSet = new Set();
  const mmsiRe = /\bMMSI[\s:#-]*(\d{9})\b/gi;
  while ((m = mmsiRe.exec(input)) !== null) mmsiSet.add(m[1]);
  for (const raw of (Array.isArray(extra.mmsiNumbers) ? extra.mmsiNumbers : [])) {
    const clean = String(raw || "").replace(/^MMSI[\s:#-]*/i, "").trim();
    if (/^\d{9}$/.test(clean)) mmsiSet.add(clean);
  }
  const mmsis = [...mmsiSet].map((mmsi) => {
    const mid = mmsi.slice(0, 3);
    const info = MID_FLAG_MAP[mid] || { flagState: `MID-${mid}`, riskLevel: "LOW", reason: `Standard maritime MID (${mid})` };
    return {
      mmsi,
      mid,
      flagState: info.flagState,
      riskLevel: info.riskLevel,
      reason: info.reason,
    };
  });

  // 3. Aircraft tail/registration numbers
  const tailMap = new Map();
  const addTail = (rawTail) => {
    const t = String(rawTail || "").trim().toUpperCase();
    if (!t || tailMap.has(t)) return;
    let registry = "Unknown";
    let riskLevel = "LOW";
    let reason = "Aircraft registration detected";
    if (/^(?:RA|RF)-\d{4,5}$/.test(t)) {
      registry = "Russia (RA/RF)";
      riskLevel = "CRITICAL";
      reason = "Sanctioned Russian Federation aircraft registry (OFAC/EU aviation restrictions)";
    } else if (/^EP-[A-Z0-9]{3,4}$/.test(t)) {
      registry = "Iran (EP)";
      riskLevel = "CRITICAL";
      reason = "Sanctioned Iranian aircraft registry";
    } else if (/^P-\d{3,4}$/.test(t)) {
      registry = "North Korea (P)";
      riskLevel = "CRITICAL";
      reason = "Sanctioned DPRK aircraft registry";
    } else if (/^YK-[A-Z0-9]{3,4}$/.test(t)) {
      registry = "Syria (YK)";
      riskLevel = "CRITICAL";
      reason = "Sanctioned Syrian aircraft registry";
    } else if (/^EW-\d{3,5}[A-Z]{0,2}$/.test(t)) {
      registry = "Belarus (EW)";
      riskLevel = "HIGH";
      reason = "High-risk Belarusian aircraft registry (EU/OFAC aviation restrictions)";
    } else if (/^V[PQ]-B[A-Z0-9]{2}$/.test(t)) {
      registry = "Bermuda Offshore (VP-B / VQ-B)";
      riskLevel = "MEDIUM";
      reason = "Offshore aviation registry historically associated with Russian leased fleet";
    } else if (/^TC-[A-Z]{3}$/.test(t)) {
      registry = "Turkey (TC)";
      riskLevel = "LOW";
      reason = "Turkish civil aviation registry";
    } else if (/^N[1-9][0-9A-Z]{2,4}$/.test(t)) {
      registry = "USA (FAA N-Number)";
      riskLevel = "LOW";
      reason = "US FAA civil aircraft registry";
    }
    tailMap.set(t, { tail: t, registry, riskLevel, reason });
  };

  const highRiskTailRe = /\b((?:RA|RF)-\d{4,5}|EP-[A-Z0-9]{3,4}|EW-\d{3,5}[A-Z]{0,2}|YK-[A-Z0-9]{3,4}|V[PQ]-B[A-Z0-9]{2}|TC-[A-Z]{3})\b/g;
  while ((m = highRiskTailRe.exec(input)) !== null) addTail(m[1]);
  const contextualTailRe = /\b(?:tail|aircraft|reg(?:istration)?|flight|plane)[\s:#-]*((?:P-\d{3,4}|N[1-9][0-9A-Z]{2,4}))\b/gi;
  while ((m = contextualTailRe.exec(input)) !== null) addTail(m[1]);
  for (const raw of (Array.isArray(extra.tailNumbers) ? extra.tailNumbers : [])) {
    addTail(raw);
  }
  const tails = [...tailMap.values()];

  // 4. Sanctioned ports & evasion phrases
  const ports = SANCTIONED_PORTS.filter((p) => p.re.test(input)).map((p) => ({
    name: p.name,
    country: p.country,
    riskLevel: p.riskLevel,
  }));

  const evasionPhrases = MARITIME_EVASION_PATTERNS.filter((ep) => ep.re.test(input)).map((ep) => ({
    label: ep.label,
    severity: ep.severity,
  }));

  const highRiskCount =
    imos.filter((x) => !x.validCheckDigit).length +
    mmsis.filter((x) => x.riskLevel === "CRITICAL" || x.riskLevel === "HIGH").length +
    tails.filter((x) => x.riskLevel === "CRITICAL" || x.riskLevel === "HIGH").length +
    ports.length +
    evasionPhrases.length;

  return { imos, mmsis, tails, ports, evasionPhrases, highRiskCount };
}

function scanDualUseHsCodes(text, extraCodes = []) {
  const input = String(text ?? "");
  const codeSet = new Set();

  // Explicit HS / GTİP / TARIC / CN labeled codes (4 to 10 digits, optional dots)
  const labeledRe = /\b(?:HS|GT[Iİı]P|TARIC|CN\s*CODE?)[\s:#-]*(\d{4}(?:[.\s]?\d{2}){0,3})\b/gi;
  let m;
  while ((m = labeledRe.exec(input)) !== null) {
    codeSet.add(m[1].replace(/\s+/g, "").replace(/\.$/, ""));
  }
  // Standalone dotted HS 6/8-digit codes matching known CHPL 4-digit headings (e.g. 8542.31, 8806.22)
  const dottedRe = /\b(\d{4}\.\d{2}(?:\.\d{2})?)\b/g;
  while ((m = dottedRe.exec(input)) !== null) {
    const heading = m[1].slice(0, 4);
    if (CHPL_HEADINGS[heading]) codeSet.add(m[1]);
  }
  for (const raw of (Array.isArray(extraCodes) ? extraCodes : [])) {
    const clean = String(raw || "").replace(/^(?:HS|GT[Iİı]P|TARIC)[\s:#-]*/i, "").trim();
    if (/^\d{4}(?:\.?\d{2}){0,3}$/.test(clean)) codeSet.add(clean);
  }

  const hsHits = [];
  for (const code of codeSet) {
    const heading = code.replace(/\./g, "").slice(0, 4);
    const spec = CHPL_HEADINGS[heading];
    if (spec) {
      hsHits.push({
        code,
        heading,
        tier: spec.tier,
        category: spec.category,
        riskLevel: spec.riskLevel,
        score: spec.score,
      });
    }
  }

  const strategicKeywords = STRATEGIC_DUAL_USE_KEYWORDS.filter((kw) => kw.re.test(input)).map((kw) => ({
    label: kw.label,
    tier: kw.tier,
    score: kw.score,
  }));

  const wireStrippingFlags = WIRE_STRIPPING_PATTERNS.filter((wp) => wp.re.test(input)).map((wp) => ({
    code: wp.code,
    label: wp.label,
    severity: "CRITICAL",
  }));

  const tbmlIndicators = [];
  const hasTransitHub = TRANSIT_HUB_RE.test(input);
  const hasVagueGoods = VAGUE_GOODS_RE.test(input);
  if (hasTransitHub && (hsHits.length > 0 || strategicKeywords.length > 0)) {
    tbmlIndicators.push("TBML_CHPL_TRANSIT_HUB: Yüksek öncelikli çift-kullanım (CHPL) emtiası bilinen aktarma/re-export merkeziyle eşleşiyor.");
  }
  if (hasTransitHub && hasVagueGoods) {
    tbmlIndicators.push("TBML_VAGUE_GOODS_TRANSIT: Belirsiz mal tanımı (spare parts / electronic components) yüksek riskli aktarma merkeziyle birlikte geçiyor.");
  }
  if (wireStrippingFlags.length > 0) {
    tbmlIndicators.push("TBML_WIRE_STRIPPING: Mesajda yaptırım filtresi atlatma / banka-menşe gizleme talimatı tespit edildi.");
  }

  let highestScore = 0;
  for (const h of hsHits) highestScore = Math.max(highestScore, h.score);
  for (const kw of strategicKeywords) highestScore = Math.max(highestScore, kw.score);
  if (wireStrippingFlags.length > 0) highestScore = Math.max(highestScore, 95);
  if (hasTransitHub && hsHits.length > 0) highestScore = Math.min(100, Math.max(highestScore, highestScore + 6));

  return {
    hsHits,
    strategicKeywords,
    wireStrippingFlags,
    tbmlIndicators,
    highestScore,
  };
}

function _detectFormat(rawText, requestedFormat) {
  const fmt = String(requestedFormat || "auto").trim().toLowerCase();
  if (fmt === "mt103" || fmt === "pacs008" || fmt === "text") return fmt;
  const trimmed = String(rawText || "").trim();
  if (/<!\s*(?:DOCTYPE|ENTITY)\b/i.test(trimmed) || /^<\?xml\b/i.test(trimmed) || /<(?:[A-Za-z0-9_.-]+:)?(?:Document|FIToFICstmrCdtTrf|CdtTrfTxInf|GrpHdr)\b/i.test(trimmed)) {
    return "pacs008";
  }
  if (/\{1:F01/i.test(trimmed) || /\{4:/i.test(trimmed) || (/:20:/.test(trimmed) && (/:32A:/.test(trimmed) || /:59[AF]?:/.test(trimmed)))) {
    return "mt103";
  }
  return "text";
}

async function screenPaymentOrTrade(input = {}, opts = {}) {
  if (!input || typeof input !== "object") {
    throw _makePaymentError("PAYMENT_INVALID_INPUT", "Ödeme/TBML tarama girdisi nesne olmalıdır.");
  }

  const rawText = input.rawText !== undefined ? _enforceByteLimit(input.rawText) : "";
  const extraParties = Array.isArray(input.parties) ? input.parties : [];
  const extraHs = Array.isArray(input.hsCodes) ? input.hsCodes : [];
  const extraImos = Array.isArray(input.imoNumbers) ? input.imoNumbers : [];
  const extraMmsis = Array.isArray(input.mmsiNumbers) ? input.mmsiNumbers : [];
  const extraTails = Array.isArray(input.tailNumbers) ? input.tailNumbers : [];

  if (!rawText.trim() && !extraParties.length && !extraHs.length && !extraImos.length && !extraMmsis.length && !extraTails.length) {
    throw _makePaymentError("PAYMENT_INVALID_INPUT", "Taranacak rawText, parties, hsCodes veya gemi/uçak kimliği gereklidir.");
  }

  const detectedFormat = rawText.trim() ? _detectFormat(rawText, input.format) : "text";
  let parsedMessage = null;
  if (detectedFormat === "pacs008") {
    parsedMessage = parseIso20022Pacs008(rawText);
  } else if (detectedFormat === "mt103") {
    parsedMessage = parseSwiftMt103(rawText);
  } else {
    parsedMessage = { format: "text", bics: [], parties: [], remittanceInfo: rawText.slice(0, 500) };
  }

  // Analyze BICs
  const bicAnalysis = (parsedMessage.bics || []).map(analyzeBic);

  // Maritime / Aviation & Dual-Use TBML scans across full rawText
  const maritimeAviation = extractMaritimeAviationIds(rawText, {
    imoNumbers: extraImos,
    mmsiNumbers: extraMmsis,
    tailNumbers: extraTails,
  });
  const dualUseTbml = scanDualUseHsCodes(rawText, extraHs);

  // Collect unique parties + any crypto wallets embedded in remittance/rawText
  const partyList = [];
  const partySeen = new Set();
  const pushParty = (role, name, country = "", identifiers = []) => {
    const cleanName = String(name || "").trim();
    if (!cleanName) return;
    const key = `${role}|${cleanName.toLowerCase()}`;
    if (partySeen.has(key)) return;
    partySeen.add(key);
    partyList.push({ role, name: cleanName, country: String(country || "").toUpperCase(), identifiers });
  };

  for (const p of (parsedMessage.parties || [])) {
    pushParty(p.role || "PARTY", p.name, p.country || "");
  }
  for (const ep of extraParties) {
    if (typeof ep === "string") pushParty("DECLARED_PARTY", ep);
    else if (ep && typeof ep === "object") pushParty(ep.role || "DECLARED_PARTY", ep.name || ep.companyName || ep.label, ep.country || ep.jurisdiction || "", ep.identifiers || []);
  }
  const walletsInText = [...new Set((rawText.match(CRYPTO_WALLET_EXTRACT_RE) || []).slice(0, 10))];
  for (const w of walletsInText) {
    pushParty("REMITTANCE_CRYPTO", w, "", [w]);
  }

  const screenFn =
    typeof opts.screenFn === "function"
      ? opts.screenFn
      : (_paymentScreenFnOverride || aiddSanctions.screenEntity);
  const screenOpts = {
    dataDir: opts.dataDir,
    records: opts.records,
    dispositions: opts.dispositions,
    threshold: Number.isFinite(Number(opts.threshold)) ? Number(opts.threshold) : 72,
    limit: 5,
  };

  const partyMatches = [];
  for (const party of partyList) {
    const scriptInfo = aiddPhonetics.detectScriptInfo(party.name);
    let sRes;
    try {
      sRes = await screenFn(
        {
          name: party.name,
          country: party.country,
          identifiers: party.identifiers || [],
        },
        screenOpts
      );
    } catch {
      sRes = { ok: false, highestScore: 0, riskLevel: "CLEAR", matches: [] };
    }
    const matches = Array.isArray(sRes?.matches) ? sRes.matches : [];
    const topMatch = matches[0] || null;
    partyMatches.push({
      role: party.role,
      name: party.name,
      country: party.country,
      riskLevel: sRes?.riskLevel || "CLEAR",
      highestScore: Number(sRes?.highestScore || topMatch?.score || 0),
      homoglyphEvasion: Boolean(scriptInfo.homoglyphEvasion || sRes?.scriptSignals?.homoglyphEvasion),
      hasNonLatin: Boolean(scriptInfo.hasNonLatin || sRes?.scriptSignals?.hasNonLatin),
      scripts: scriptInfo.scripts,
      topMatch: topMatch
        ? {
            id: topMatch.id,
            list: topMatch.list,
            name: topMatch.displayName || topMatch.name,
            score: topMatch.score,
            categories: topMatch.categories || ["SANCTIONS"],
            matchReason: topMatch.matchReason || "",
            phoneticMatched: Boolean(topMatch.phoneticMatched),
          }
        : null,
      matchCount: matches.length,
    });
  }

  // Aggregate Alerts & Composite Risk Score
  const alerts = [];
  let riskScore = 0;
  let forceBlock = false;
  let forceEscalate = false;

  for (const b of bicAnalysis) {
    if (b.sanctionedBankHit) {
      forceBlock = true;
      riskScore = Math.max(riskScore, 96);
      alerts.push({ code: "SANCTIONED_BIC", severity: "CRITICAL", category: "PAYMENT_BIC", message: `Yaptırımlı banka BIC tespit edildi: ${b.bic}`, detail: b.bankLabel });
    } else if (b.riskLevel === "CRITICAL") {
      forceBlock = true;
      riskScore = Math.max(riskScore, 92);
      alerts.push({ code: "SANCTIONED_COUNTRY_BIC", severity: "CRITICAL", category: "PAYMENT_BIC", message: `Yaptırımlı ülke BIC kodu: ${b.bic} (${b.countryCode})`, detail: b.reasons.join("; ") });
    } else if (b.highRiskCountry) {
      forceEscalate = true;
      riskScore = Math.max(riskScore, 68);
      alerts.push({ code: "HIGH_RISK_BIC_COUNTRY", severity: "HIGH", category: "PAYMENT_BIC", message: `Yüksek riskli ülke BIC kodu: ${b.bic} (${b.countryCode})`, detail: b.reasons.join("; ") });
    }
  }

  for (const pm of partyMatches) {
    if (pm.homoglyphEvasion) {
      forceEscalate = true;
      riskScore = Math.max(riskScore, 75);
      alerts.push({ code: "PARTY_HOMOGLYPH_EVASION", severity: "HIGH", category: "ANTI_EVASION", message: `Taraf adında homoglyph/alfabe karıştırma atlatması: ${pm.name}`, detail: `Rol: ${pm.role}` });
    }
    if (pm.topMatch && pm.highestScore >= 85) {
      const cats = pm.topMatch.categories || ["SANCTIONS"];
      if (cats.includes("SANCTIONS") || cats.includes("TER") || pm.role === "REMITTANCE_CRYPTO") {
        forceBlock = true;
        riskScore = Math.max(riskScore, Math.max(94, pm.highestScore));
        alerts.push({ code: "PARTY_SANCTIONS_HIT", severity: "CRITICAL", category: "SANCTIONS", message: `${pm.role} yaptırım eşleşmesi: ${pm.name} -> ${pm.topMatch.name}`, detail: `${pm.topMatch.list} (skor ${pm.highestScore})` });
      } else {
        forceEscalate = true;
        riskScore = Math.max(riskScore, 72);
        alerts.push({ code: "PARTY_WATCHLIST_HIT", severity: "HIGH", category: "WATCHLIST", message: `${pm.role} PEP/Debarment eşleşmesi: ${pm.name} -> ${pm.topMatch.name}`, detail: `${pm.topMatch.list} (skor ${pm.highestScore})` });
      }
    } else if (pm.topMatch && pm.highestScore >= 72) {
      riskScore = Math.max(riskScore, 58);
      alerts.push({ code: "PARTY_POSSIBLE_MATCH", severity: "MEDIUM", category: "WATCHLIST", message: `Olası liste eşleşmesi: ${pm.name} -> ${pm.topMatch.name}`, detail: `Skor ${pm.highestScore}` });
    }
  }

  for (const imo of maritimeAviation.imos) {
    if (!imo.validCheckDigit) {
      riskScore = Math.max(riskScore, 55);
      alerts.push({ code: "INVALID_IMO_CHECK_DIGIT", severity: "MEDIUM", category: "MARITIME", message: `IMO ${imo.imo} kontrol basamağı geçersiz (sahte/hatalı gemi kimliği şüphesi)`, detail: imo.riskFlag });
    }
  }
  for (const ms of maritimeAviation.mmsis) {
    if (ms.riskLevel === "CRITICAL") {
      forceBlock = true;
      riskScore = Math.max(riskScore, 92);
      alerts.push({ code: "SANCTIONED_VESSEL_FLAG", severity: "CRITICAL", category: "MARITIME", message: `Yaptırımlı bayrak devleti MMSI ${ms.mmsi} (${ms.flagState})`, detail: ms.reason });
    } else if (ms.riskLevel === "HIGH") {
      forceEscalate = true;
      riskScore = Math.max(riskScore, 74);
      alerts.push({ code: "SHADOW_FLEET_FLAG", severity: "HIGH", category: "MARITIME", message: `Gölge filo / yüksek riskli bayrak MMSI ${ms.mmsi} (${ms.flagState})`, detail: ms.reason });
    } else if (ms.riskLevel === "MEDIUM") {
      riskScore = Math.max(riskScore, 40);
      alerts.push({ code: "FOC_VESSEL_FLAG", severity: "MEDIUM", category: "MARITIME", message: `Açık sicil (FOC) bayrak MMSI ${ms.mmsi} (${ms.flagState})`, detail: ms.reason });
    }
  }
  for (const tl of maritimeAviation.tails) {
    if (tl.riskLevel === "CRITICAL") {
      forceBlock = true;
      riskScore = Math.max(riskScore, 92);
      alerts.push({ code: "SANCTIONED_AIRCRAFT_TAIL", severity: "CRITICAL", category: "AVIATION", message: `Yaptırımlı uçak kuyruk kodu: ${tl.tail} (${tl.registry})`, detail: tl.reason });
    } else if (tl.riskLevel === "HIGH") {
      forceEscalate = true;
      riskScore = Math.max(riskScore, 72);
      alerts.push({ code: "HIGH_RISK_AIRCRAFT_TAIL", severity: "HIGH", category: "AVIATION", message: `Yüksek riskli uçak sicili: ${tl.tail} (${tl.registry})`, detail: tl.reason });
    }
  }
  for (const pt of maritimeAviation.ports) {
    if (pt.riskLevel === "CRITICAL") {
      forceBlock = true;
      riskScore = Math.max(riskScore, 92);
    } else {
      forceEscalate = true;
      riskScore = Math.max(riskScore, 72);
    }
    alerts.push({ code: "SANCTIONED_OR_HIGH_RISK_PORT", severity: pt.riskLevel, category: "MARITIME", message: `Yaptırımlı/yüksek riskli liman referansı: ${pt.name} (${pt.country})`, detail: "Denizcilik yaptırım kısıtlaması" });
  }
  for (const ep of maritimeAviation.evasionPhrases) {
    if (ep.severity === "CRITICAL") {
      forceBlock = true;
      riskScore = Math.max(riskScore, 90);
    } else if (ep.severity === "HIGH") {
      forceEscalate = true;
      riskScore = Math.max(riskScore, 72);
    } else {
      riskScore = Math.max(riskScore, 48);
    }
    alerts.push({ code: "MARITIME_EVASION_PHRASE", severity: ep.severity, category: "MARITIME", message: `Denizcilik atlatma göstergesi: ${ep.label}`, detail: "STS / AIS karartma / aktarma riski" });
  }

  for (const hs of dualUseTbml.hsHits) {
    if (hs.riskLevel === "CRITICAL") {
      forceEscalate = true;
      riskScore = Math.max(riskScore, hs.score);
    } else if (hs.riskLevel === "HIGH") {
      forceEscalate = true;
      riskScore = Math.max(riskScore, hs.score);
    } else {
      riskScore = Math.max(riskScore, hs.score);
    }
    alerts.push({ code: `DUAL_USE_${hs.tier}`, severity: hs.riskLevel, category: "TBML_DUAL_USE", message: `Çift-kullanım HS/GTİP ${hs.code} (${hs.tier})`, detail: hs.category });
  }
  for (const kw of dualUseTbml.strategicKeywords) {
    forceEscalate = true;
    riskScore = Math.max(riskScore, kw.score);
    alerts.push({ code: `STRATEGIC_KW_${kw.tier}`, severity: "HIGH", category: "TBML_DUAL_USE", message: `Stratejik çift-kullanım anahtar kelimesi: ${kw.label}`, detail: kw.tier });
  }
  for (const ws of dualUseTbml.wireStrippingFlags) {
    forceBlock = true;
    riskScore = Math.max(riskScore, 95);
    alerts.push({ code: ws.code, severity: "CRITICAL", category: "WIRE_STRIPPING", message: ws.label, detail: "OFAC/EU yaptırım filtresi atlatma kırmızı bayrağı" });
  }

  // Compound boost when multiple independent high-severity domains trigger together
  const criticalCount = alerts.filter((a) => a.severity === "CRITICAL").length;
  const highCount = alerts.filter((a) => a.severity === "HIGH").length;
  if (criticalCount >= 2) riskScore = Math.min(100, Math.max(riskScore, 97));
  else if (criticalCount === 1 && highCount >= 1) riskScore = Math.min(100, Math.max(riskScore, 94));
  else if (highCount >= 2) riskScore = Math.min(100, Math.max(riskScore, 82));

  riskScore = Math.max(0, Math.min(100, Math.round(riskScore)));

  let riskTier = "LOW";
  if (forceBlock || riskScore >= 85) riskTier = "CRITICAL";
  else if (forceEscalate || riskScore >= 60) riskTier = "HIGH";
  else if (riskScore >= 35) riskTier = "MEDIUM";

  let recommendedAction = "RELEASE";
  if (forceBlock || riskTier === "CRITICAL") recommendedAction = "BLOCK_HOLD";
  else if (forceEscalate || riskTier === "HIGH") recommendedAction = "ESCALATE_COMPLIANCE";
  else if (riskTier === "MEDIUM") recommendedAction = "ENHANCED_REVIEW";

  const screenedAt = new Date().toISOString();
  const screeningId = `PAY-${screenedAt.slice(0, 10).replace(/-/g, "")}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;

  return {
    ok: true,
    screeningId,
    screenedAt,
    detectedFormat,
    riskScore,
    riskTier,
    recommendedAction,
    parsedMessage,
    bicAnalysis,
    maritimeAviation,
    dualUseTbml,
    partyMatches,
    alerts,
    summary: {
      totalAlerts: alerts.length,
      criticalAlerts: criticalCount,
      highAlerts: highCount,
      bicsChecked: bicAnalysis.length,
      partiesChecked: partyMatches.length,
      dualUseHits: dualUseTbml.hsHits.length + dualUseTbml.strategicKeywords.length,
      maritimeAviationHits: maritimeAviation.highRiskCount,
    },
  };
}

module.exports = {
  MAX_PAYMENT_BYTES,
  SANCTIONED_BIC_PREFIXES,
  CHPL_HEADINGS,
  MID_FLAG_MAP,
  parseSwiftMt103,
  parseIso20022Pacs008,
  analyzeBic,
  verifyImoCheckDigit,
  extractMaritimeAviationIds,
  scanDualUseHsCodes,
  screenPaymentOrTrade,
  _setPaymentScreenFnForTests,
};
