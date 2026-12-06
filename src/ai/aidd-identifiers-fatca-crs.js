/**
 * TEPEGÖZ AIDD (M25) — Mathematical Financial Identifier Validation
 * (ISO 13616 IBAN, ISO 9362 BIC, ISO 17442 LEI, Turkish GİB VKN, NVİ TCKN, MERSİS, TIN)
 * & FATCA (IRS 26 CFR 1.1471-4) / OECD CRS Self-Certification Reasonableness Engine.
 *
 * Zero external dependencies (Node >=22 built-ins only).
 * Preliminary analytical compliance pre-check — NOT a legal or tax determination.
 */

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { analyzeBic } = require("./aidd-payment-tbml");

function _loadCrsPartners() {
  try {
    const filePath = path.join(__dirname, "..", "knowledge", "crs-partners.json");
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
    const countries = Array.isArray(parsed && parsed.countries)
      ? parsed.countries.map((c) => String(c || "").trim().toUpperCase()).filter((c) => /^[A-Z]{2}$/.test(c))
      : [];
    return {
      countries: new Set(countries),
      meta: parsed && parsed.meta && typeof parsed.meta === "object" ? parsed.meta : {},
    };
  } catch {
    return { countries: new Set(), meta: {} };
  }
}

const _crsPartnersData = _loadCrsPartners();
const CRS_PARTNER_COUNTRIES = _crsPartnersData.countries;
const CRS_PARTNERS_META = _crsPartnersData.meta;

function isCrsPartnerCountry(code) {
  const cc = String(code || "").trim().toUpperCase().slice(0, 2);
  return Boolean(cc && CRS_PARTNER_COUNTRIES.has(cc));
}

const TIN_COUNTRY_FORMATS = {
  TR: { formatType: "TR_VKN_TCKN", pattern: "^(?:\\d{10}|[1-9]\\d{10})$", regex: /^(?:\d{10}|[1-9]\d{10})$/, description: "TR 10-digit VKN or 11-digit TCKN" },
  US: { formatType: "US_EIN_SSN_ITIN", pattern: "^(?:\\d{2}-\\d{7}|\\d{3}-?\\d{2}-?\\d{4})$", regex: /^(?:\d{2}-\d{7}|\d{3}-?\d{2}-?\d{4})$/, description: "US 9-digit EIN / SSN / ITIN" },
  GB: { formatType: "GB_UTR_NINO", pattern: "^(?:\\d{10}|[A-CEGHJ-PR-TW-Z]{2}\\d{6}[A-D])$", regex: /^(?:\d{10}|[A-CEGHJ-PR-TW-Z]{2}\d{6}[A-D])$/, description: "UK 10-digit UTR or NINO" },
  DE: { formatType: "DE_STEUER_ID", pattern: "^[1-9]\\d{10}$", regex: /^[1-9]\d{10}$/, description: "Germany 11-digit Steuer-ID" },
  FR: { formatType: "FR_SPI_SIREN", pattern: "^(?:[0-3]\\d{12}|\\d{9}|\\d{14})$", regex: /^(?:[0-3]\d{12}|\d{9}|\d{14})$/, description: "France 13-digit SPI or SIREN/SIRET" },
  NL: { formatType: "NL_BSN_RSIN", pattern: "^(?:\\d{9}|NL\\d{9}B\\d{2})$", regex: /^(?:\d{9}|NL\d{9}B\d{2})$/, description: "Netherlands 9-digit BSN/RSIN or BTW" },
  CH: { formatType: "CH_AHV_UID", pattern: "^(?:756\\d{10}|CHE\\d{9}(?:MWST|TVA|IVA)?)$", regex: /^(?:756\d{10}|CHE\d{9}(?:MWST|TVA|IVA)?)$/, description: "Switzerland 13-digit AHV or CHE UID" },
  ES: { formatType: "ES_NIF_NIE_CIF", pattern: "^(?:\\d{8}[A-Z]|[XYZ]\\d{7}[A-Z]|[A-HJ-NP-SUVW]\\d{7}[0-9A-J])$", regex: /^(?:\d{8}[A-Z]|[XYZ]\d{7}[A-Z]|[A-HJ-NP-SUVW]\d{7}[0-9A-J])$/, description: "Spain NIF / NIE / CIF" },
  IT: { formatType: "IT_CF_PIVA", pattern: "^(?:[A-Z]{6}\\d{2}[A-Z]\\d{2}[A-Z]\\d{3}[A-Z]|\\d{11})$", regex: /^(?:[A-Z]{6}\d{2}[A-Z]\d{2}[A-Z]\d{3}[A-Z]|\d{11})$/, description: "Italy Codice Fiscale or Partita IVA" },
  CA: { formatType: "CA_SIN_BN", pattern: "^(?:\\d{9}|\\d{9}(?:RC|RP|RT|RZ)\\d{4})$", regex: /^(?:\d{9}|\d{9}(?:RC|RP|RT|RZ)\d{4})$/, description: "Canada 9-digit SIN or Business Number" },
  AU: { formatType: "AU_TFN_ABN", pattern: "^(?:\\d{8,9}|\\d{11})$", regex: /^(?:\d{8,9}|\d{11})$/, description: "Australia 8-9 digit TFN or 11-digit ABN" },
  SG: { formatType: "SG_NRIC_UEN", pattern: "^(?:[STFGM]\\d{7}[A-Z]|\\d{8,9}[A-Z]|[TSR]\\d{2}[A-Z]{2}\\d{4}[A-Z])$", regex: /^(?:[STFGM]\d{7}[A-Z]|\d{8,9}[A-Z]|[TSR]\d{2}[A-Z]{2}\d{4}[A-Z])$/, description: "Singapore NRIC/FIN or UEN" },
};

const MAX_COMPLIANCE_BYTES = 262144; // 256 KB

const COMPLIANCE_DISCLAIMER =
  "ÖN KONTROL UYARISI / DISCLAIMER: Bu sonuç otomatik matematiksel kimlik doğrulaması ve FATCA/CRS makullük ön kontrolüdür; " +
  "hukuki görüş, vergi mukimliği kararı veya nihai mevzuat tespiti değildir. Nihai karar yetkili Uyum/Vergi Birimi (MLRO) onayına tabidir.";

// ISO 13616 IBAN Registry — exact character lengths per country (75+ jurisdictions)
const IBAN_LENGTHS = {
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22, BI: 27,
  BR: 29, BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22, DJ: 27, DK: 18, DO: 28,
  EE: 20, EG: 29, ES: 24, FI: 18, FK: 18, FO: 18, FR: 27, GB: 22, GE: 22, GI: 23,
  GL: 18, GR: 27, GT: 28, HR: 21, HU: 28, IE: 22, IL: 23, IQ: 23, IS: 26, IT: 27,
  JO: 30, KW: 30, KZ: 20, LB: 28, LC: 32, LI: 21, LT: 20, LU: 20, LV: 21, LY: 25,
  MC: 27, MD: 24, ME: 22, MK: 19, MN: 20, MR: 27, MT: 31, MU: 30, NI: 28, NL: 18,
  NO: 15, OM: 23, PK: 24, PL: 28, PS: 29, PT: 25, QA: 29, RO: 24, RS: 22, RU: 33,
  SA: 24, SC: 31, SD: 18, SE: 24, SI: 19, SK: 24, SM: 27, SO: 23, ST: 25, SV: 28,
  TL: 23, TN: 24, TR: 26, UA: 29, VA: 22, VG: 24, XK: 20,
};

// Major Turkish TCMB 5-digit bank codes (positions 4..8 in TR IBAN)
const TR_BANK_CODES = {
  "00001": "T.C. Merkez Bankası",
  "00010": "T.C. Ziraat Bankası",
  "00012": "Türkiye Halk Bankası",
  "00015": "Türkiye Vakıflar Bankası",
  "00032": "Türk Ekonomi Bankası (TEB)",
  "00046": "Akbank",
  "00059": "Şekerbank",
  "00062": "Türkiye Garanti Bankası (BBVA)",
  "00064": "Türkiye İş Bankası",
  "00067": "Yapı ve Kredi Bankası",
  "00099": "ING Bank Türkiye",
  "00103": "Fibabanka",
  "00111": "QNB Finansbank",
  "00123": "HSBC Bank Türkiye",
  "00134": "DenizBank",
  "00135": "Anadolubank",
  "00143": "Aktif Yatırım Bankası",
  "00146": "Odea Bank",
  "00203": "Albaraka Türk Katılım",
  "00205": "Kuveyt Türk Katılım",
  "00206": "Türkiye Finans Katılım",
  "00209": "Ziraat Katılım",
  "00210": "Vakıf Katılım",
  "00211": "Emlak Katılım",
};

const OFFSHORE_IBAN_COUNTRIES = new Set([
  "VG", "SC", "CY", "MT", "LU", "LI", "AD", "MC", "GI", "LC", "MU", "AE", "BH", "QA", "CH",
]);

const HIGH_RISK_IBAN_COUNTRIES = new Set([
  "IR", "KP", "SY", "RU", "BY", "LY", "IQ", "LB", "PK", "SD", "SO", "YE",
]);

// Jurisdictions known to issue Taxpayer Identification Numbers (TINs) — OECD Reason B invalid
const TIN_ISSUING_COUNTRIES = new Set([
  "TR", "DE", "GB", "FR", "NL", "ES", "IT", "US", "CA", "AU", "CH", "SG", "JP",
  "AT", "BE", "SE", "NO", "DK", "FI", "PL", "CZ", "SK", "HU", "RO", "BG", "GR",
  "IE", "PT", "LU", "KR", "IN", "BR", "MX", "ZA", "NZ", "IL", "RU", "CN", "HK",
]);

// OECD CBI / RBI (Citizenship / Residence by Investment — "Golden Passport") High-Risk Jurisdictions
const OECD_CBI_RBI_COUNTRIES = new Set([
  "KN", "DM", "GD", "LC", "AG", "VU", "MT", "CY", "AE", "PA", "SC", "KY", "VG", "BS", "BH", "QA", "TC",
]);

const US_BIRTHPLACE_RE = /\b(?:united\s+states|u\.?s\.?a\.?|puerto\s+rico|guam|u\.?s\.?\s*virgin\s+islands|usvi|american\s+samoa|northern\s+mariana|new\s+york|california|texas|florida|delaware|wyoming|nevada|chicago|miami|boston|los\s+angeles)\b/i;
const US_PHONE_RE = /^(?:\+?1|001)[\s.-]?\(?[2-9]\d{2}\)?[\s.-]?\d{3}[\s.-]?\d{4}$/;

const DUMMY_TIN_SET = new Set([
  "000000000", "111111111", "222222222", "333333333", "444444444",
  "555555555", "666666666", "777777777", "888888888", "999999999",
  "0000000000", "1111111111", "123456789", "1234567890", "987654321",
  "0123456789", "NA", "NONE", "UNKNOWN", "TBD", "TEST", "DUMMY", "NULL",
]);

const PHONE_PREFIX_COUNTRY = [
  ["+90", "TR"], ["0090", "TR"],
  ["+49", "DE"], ["0049", "DE"],
  ["+44", "GB"], ["0044", "GB"],
  ["+41", "CH"], ["0041", "CH"],
  ["+33", "FR"], ["0033", "FR"],
  ["+31", "NL"], ["0031", "NL"],
  ["+971", "AE"], ["00971", "AE"],
  ["+357", "CY"], ["00357", "CY"],
  ["+356", "MT"], ["00356", "MT"],
  ["+7", "RU"], ["007", "RU"],
  ["+1", "US"], ["001", "US"],
];

function _makeError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function maskSensitiveId(raw) {
  const s = String(raw ?? "").replace(/\s+/g, "").trim();
  if (!s) return "";
  if (s.length <= 4) return "*".repeat(s.length);
  if (s.length <= 7) return `${s.slice(0, 1)}${"*".repeat(s.length - 2)}${s.slice(-1)}`;
  return `${s.slice(0, 3)}${"*".repeat(s.length - 6)}${s.slice(-3)}`;
}

function _alnumToMod97BigInt(str) {
  let digits = "";
  for (const ch of str) {
    const code = ch.charCodeAt(0);
    if (code >= 48 && code <= 57) {
      digits += ch;
    } else if (code >= 65 && code <= 90) {
      digits += String(code - 55); // A=10 .. Z=35
    } else {
      return null;
    }
  }
  if (!digits) return null;
  try {
    return BigInt(digits) % 97n;
  } catch {
    return null;
  }
}

function validateIban(raw) {
  const iban = String(raw ?? "").replace(/[\s-]+/g, "").toUpperCase();
  if (!iban || !/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(iban)) {
    return {
      iban,
      valid: false,
      countryCode: iban.slice(0, 2),
      expectedLength: IBAN_LENGTHS[iban.slice(0, 2)] || null,
      actualLength: iban.length,
      bankCode: "",
      bankName: "",
      isOffshore: false,
      isHighRiskCountry: false,
      reason: "Geçersiz IBAN formatı (ISO 13616).",
    };
  }

  const countryCode = iban.slice(0, 2);
  const expectedLength = IBAN_LENGTHS[countryCode] || null;
  const isOffshore = OFFSHORE_IBAN_COUNTRIES.has(countryCode);
  const isHighRiskCountry = HIGH_RISK_IBAN_COUNTRIES.has(countryCode);

  if (expectedLength && iban.length !== expectedLength) {
    return {
      iban,
      valid: false,
      countryCode,
      expectedLength,
      actualLength: iban.length,
      bankCode: "",
      bankName: "",
      isOffshore,
      isHighRiskCountry,
      reason: `${countryCode} IBAN uzunluğu ${expectedLength} olmalıdır (girilen: ${iban.length}).`,
    };
  }

  const rearranged = iban.slice(4) + iban.slice(0, 4);
  const rem = _alnumToMod97BigInt(rearranged);
  const valid = rem === 1n;

  let bankCode = "";
  let bankName = "";
  if (countryCode === "TR" && iban.length === 26) {
    bankCode = iban.slice(4, 9);
    bankName = TR_BANK_CODES[bankCode] || `TCMB Kod ${bankCode}`;
  }

  return {
    iban,
    valid,
    countryCode,
    expectedLength,
    actualLength: iban.length,
    bankCode,
    bankName,
    isOffshore,
    isHighRiskCountry,
    reason: valid ? "Geçerli ISO 13616 IBAN (mod 97 = 1)." : "IBAN mod-97 kontrol basamağı geçersiz.",
  };
}

function validateLei(raw) {
  const lei = String(raw ?? "").replace(/[\s-]+/g, "").toUpperCase();
  if (!/^[A-Z0-9]{18}[0-9]{2}$/.test(lei)) {
    return {
      lei,
      valid: false,
      louPrefix: lei.slice(0, 4),
      entityId: lei.slice(4, 18),
      checkDigits: lei.slice(18, 20),
      reason: "Geçersiz LEI formatı (ISO 17442: 18 alfanümerik + 2 kontrol rakamı).",
    };
  }

  // ISO 17442 uses ISO 7064 MOD 97-10 directly over the full 20-character string
  const rem = _alnumToMod97BigInt(lei);
  const valid = rem === 1n;

  return {
    lei,
    valid,
    louPrefix: lei.slice(0, 4),
    entityId: lei.slice(4, 18),
    checkDigits: lei.slice(18, 20),
    reason: valid ? "Geçerli ISO 17442 LEI (mod 97 = 1)." : "LEI mod-97 kontrol basamağı geçersiz.",
  };
}

function validateTurkishVkn(raw) {
  const digits = String(raw ?? "").replace(/[\s-]+/g, "");
  if (!/^\d{10}$/.test(digits) || /^0{10}$/.test(digits)) {
    return {
      vkn: digits,
      valid: false,
      expectedCheckDigit: null,
      reason: "VKN tam 10 rakamdan oluşmalıdır (tümü sıfır olamaz).",
    };
  }

  let sum = 0;
  for (let i = 0; i < 9; i += 1) {
    const d = Number(digits[i]);
    const v = (d + (9 - i)) % 10;
    let last = (v * (1 << (9 - i))) % 9;
    if (v !== 0 && last === 0) last = 9;
    sum += last;
  }
  const expectedCheckDigit = (10 - (sum % 10)) % 10;
  const valid = expectedCheckDigit === Number(digits[9]);

  return {
    vkn: digits,
    valid,
    expectedCheckDigit,
    reason: valid ? "Geçerli GİB 10 haneli VKN." : `GİB VKN kontrol rakamı uyuşmuyor (beklenen: ${expectedCheckDigit}).`,
  };
}

function validateTurkishTckn(raw) {
  const digits = String(raw ?? "").replace(/[\s-]+/g, "");
  const masked = maskSensitiveId(digits);
  if (!/^[1-9]\d{10}$/.test(digits)) {
    return {
      masked,
      valid: false,
      length: digits.length,
      reason: "TCKN 0 ile başlamayan tam 11 rakamdan oluşmalıdır.",
    };
  }

  const d = [...digits].map(Number);
  const oddSum = d[0] + d[2] + d[4] + d[6] + d[8];
  const evenSum = d[1] + d[3] + d[5] + d[7];
  const d9Expected = (((7 * oddSum) - evenSum) % 10 + 10) % 10;
  const d10Expected = (oddSum + evenSum + d[9]) % 10;
  const valid = d[9] === d9Expected && d[10] === d10Expected;

  return {
    masked,
    valid,
    length: 11,
    reason: valid ? "Geçerli NVİ 11 haneli TCKN (maskelendi)." : "NVİ TCKN kontrol rakamları geçersiz.",
  };
}

function validateTurkishMersis(raw) {
  const digits = String(raw ?? "").replace(/[\s-]+/g, "");
  const masked = maskSensitiveId(digits);
  if (!/^\d{16}$/.test(digits)) {
    return {
      mersis: masked,
      masked,
      valid: false,
      entityKind: "UNKNOWN",
      embeddedVknValid: false,
      embeddedTcknValid: false,
      reason: "MERSİS numarası tam 16 rakamdan oluşmalıdır.",
    };
  }

  // Case 1: Legal Entity (0 + 10-digit VKN + 5-digit branch/suffix)
  if (digits[0] === "0") {
    const vknRes = validateTurkishVkn(digits.slice(1, 11));
    if (vknRes.valid) {
      return {
        mersis: digits,
        masked,
        valid: true,
        entityKind: "ENTITY",
        embeddedVknValid: true,
        embeddedTcknValid: false,
        reason: "Geçerli 16 haneli Tüzel Kişi MERSİS (gömülü VKN doğrulandı).",
      };
    }
  }

  // Case 2: Sole Proprietor (11-digit TCKN + 5-digit suffix — mask embedded TCKN!)
  const tcknRes = validateTurkishTckn(digits.slice(0, 11));
  if (tcknRes.valid) {
    return {
      mersis: masked,
      masked,
      valid: true,
      entityKind: "SOLE_PROPRIETOR",
      embeddedVknValid: false,
      embeddedTcknValid: true,
      reason: "Geçerli 16 haneli Şahıs İşletmesi MERSİS (gömülü TCKN doğrulandı ve maskelendi).",
    };
  }

  return {
    mersis: masked,
    masked,
    valid: false,
    entityKind: "UNKNOWN",
    embeddedVknValid: false,
    embeddedTcknValid: false,
    reason: "MERSİS içinde geçerli VKN (0+VKN) veya TCKN bulunamadı.",
  };
}

function validateTin(tinRaw, countryRaw = "") {
  const country = String(countryRaw || "").trim().toUpperCase().slice(0, 2);
  const cleaned = String(tinRaw ?? "").trim();
  const compact = cleaned.replace(/[\s-]+/g, "").toUpperCase();
  const masked = maskSensitiveId(compact || cleaned);

  if (!compact || DUMMY_TIN_SET.has(compact) || /^(\d)\1{5,}$/.test(compact)) {
    return {
      country,
      masked,
      valid: false,
      formatType: "DUMMY_OR_EMPTY",
      isDummy: true,
      reason: "Boş veya sahte/yer tutucu (dummy) TIN reddedildi.",
    };
  }

  if (country === "TR") {
    if (/^\d{10}$/.test(compact)) {
      const r = validateTurkishVkn(compact);
      return { country, masked, valid: r.valid, formatType: "TR_VKN", isDummy: false, reason: r.reason };
    }
    if (/^\d{11}$/.test(compact)) {
      const r = validateTurkishTckn(compact);
      return { country, masked: r.masked, valid: r.valid, formatType: "TR_TCKN", isDummy: false, reason: r.reason };
    }
    return { country, masked, valid: false, formatType: "TR_INVALID", isDummy: false, reason: "TR TIN 10 haneli VKN veya 11 haneli TCKN olmalıdır." };
  }

  if (country === "US") {
    if (/^\d{2}-\d{7}$/.test(cleaned)) {
      const prefix = cleaned.slice(0, 2);
      const invalidEinPrefixes = new Set(["00", "07", "08", "09", "17", "18", "19", "28", "29", "49", "69", "70", "78", "79", "89", "96", "97"]);
      const ok = !invalidEinPrefixes.has(prefix);
      return { country, masked, valid: ok, formatType: "US_EIN", isDummy: false, reason: ok ? "Geçerli ABD EIN formatı (maskelendi)." : `Geçersiz ABD EIN ön eki (${prefix}).` };
    }
    if (/^\d{3}-?\d{2}-?\d{4}$/.test(cleaned)) {
      const area = Number(compact.slice(0, 3));
      const group = Number(compact.slice(3, 5));
      const serial = Number(compact.slice(5, 9));
      const isItin = area >= 900 && area <= 999 && ((group >= 50 && group <= 65) || (group >= 70 && group <= 88) || (group >= 90 && group <= 92) || (group >= 94 && group <= 99)) && serial > 0;
      const isSsn = area > 0 && area !== 666 && area < 900 && group > 0 && serial > 0;
      const ok = isSsn || isItin;
      return {
        country,
        masked,
        valid: ok,
        formatType: isItin ? "US_ITIN" : "US_SSN",
        isDummy: false,
        reason: ok ? `Geçerli ${isItin ? "ABD ITIN" : "ABD SSN"} formatı (maskelendi).` : "Geçersiz ABD SSN/ITIN numara aralığı.",
      };
    }
    return { country, masked, valid: false, formatType: "US_INVALID", isDummy: false, reason: "ABD TIN 9 haneli EIN (XX-XXXXXXX) veya SSN/ITIN (XXX-XX-XXXX) olmalıdır." };
  }

  if (country === "DE") {
    const ok = /^[1-9]\d{10}$/.test(compact);
    return { country, masked, valid: ok, formatType: "DE_STEUER_ID", isDummy: false, reason: ok ? "Geçerli Almanya 11 haneli Steuer-ID formatı." : "Almanya TIN 0 ile başlamayan 11 rakam olmalıdır." };
  }

  if (country === "GB") {
    const isUtr = /^\d{10}$/.test(compact);
    const isNino = /^[A-CEGHJ-PR-TW-Z]{2}\d{6}[A-D]$/.test(compact);
    const ok = isUtr || isNino;
    return { country, masked, valid: ok, formatType: isNino ? "GB_NINO" : (isUtr ? "GB_UTR" : "GB_INVALID"), isDummy: false, reason: ok ? "Geçerli Birleşik Krallık UTR/NINO formatı." : "UK TIN 10 haneli UTR veya geçerli NINO olmalıdır." };
  }

  const fmtSpec = TIN_COUNTRY_FORMATS[country];
  if (fmtSpec && fmtSpec.regex) {
    const ok = fmtSpec.regex.test(compact);
    return {
      country,
      masked,
      valid: ok,
      formatType: ok ? fmtSpec.formatType : `${country}_INVALID`,
      isDummy: false,
      reason: ok ? `Geçerli ${fmtSpec.description} formatı.` : `${fmtSpec.description} biçim kuralına uymuyor.`,
    };
  }

  const genericOk = /^[A-Z0-9]{5,25}$/.test(compact);
  return {
    country: country || "GENERIC",
    masked,
    valid: genericOk,
    formatType: "GENERIC_TIN",
    isDummy: false,
    reason: genericOk ? "Genel TIN biçim kontrolü geçti." : "TIN 5-25 alfanümerik karakter içermelidir.",
  };
}

function extractIdentifiersFromText(rawText) {
  const str = String(rawText ?? "");
  const bytes = Buffer.byteLength(str, "utf8");
  if (bytes > MAX_COMPLIANCE_BYTES) {
    throw _makeError("COMPLIANCE_LIMIT_EXCEEDED", `Belge metni 256 KB sınırını aşıyor (${bytes} > ${MAX_COMPLIANCE_BYTES} bayt).`);
  }

  const ibans = [];
  const ibanSeen = new Set();
  const ibanRe = /\b([A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?)\b/g;
  let m;
  while ((m = ibanRe.exec(str.toUpperCase())) !== null) {
    const compact = m[1].replace(/[\s-]+/g, "");
    const cc = compact.slice(0, 2);
    const expLen = IBAN_LENGTHS[cc];
    if (expLen && compact.length === expLen && !ibanSeen.has(compact)) {
      ibanSeen.add(compact);
      ibans.push(compact);
    }
  }

  const leis = [];
  const leiSeen = new Set();
  const leiLabeledRe = /\bLEI[\s:#-]*([A-Z0-9]{18}\d{2})\b/gi;
  while ((m = leiLabeledRe.exec(str)) !== null) {
    const cand = m[1].toUpperCase();
    if (!leiSeen.has(cand)) {
      leiSeen.add(cand);
      leis.push(cand);
    }
  }

  const bics = [];
  const bicSeen = new Set();
  const bicRe = /\b(?:BIC|SWIFT)[\s:#-]*([A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)\b/gi;
  while ((m = bicRe.exec(str)) !== null) {
    const cand = m[1].toUpperCase();
    if (!bicSeen.has(cand)) {
      bicSeen.add(cand);
      bics.push(cand);
    }
  }

  const vkns = [];
  const vknSeen = new Set();
  const vknRe = /\b(?:VKN|VERG[Iİı]\s*NO)[\s:#-]*(\d{10})\b/gi;
  while ((m = vknRe.exec(str)) !== null) {
    if (!vknSeen.has(m[1])) {
      vknSeen.add(m[1]);
      vkns.push(m[1]);
    }
  }

  const mersis = [];
  const mersisSeen = new Set();
  const mersisRe = /\bMERS[Iİı]S[\s:#-]*(\d{16})\b/gi;
  while ((m = mersisRe.exec(str)) !== null) {
    if (!mersisSeen.has(m[1])) {
      mersisSeen.add(m[1]);
      mersis.push(m[1]);
    }
  }

  const phones = [];
  const phoneRe = /(?:\+|00)\d{1,3}[\s.-]?\(?\d{2,4}\)?[\s.-]?\d{3}[\s.-]?\d{2,4}(?:[\s.-]?\d{2})?/g;
  while ((m = phoneRe.exec(str)) !== null) {
    const ph = m[0].trim();
    if (!phones.includes(ph)) phones.push(ph);
  }

  const usCues = [];
  if (US_BIRTHPLACE_RE.test(str)) usCues.push("US_LOCATION_OR_BIRTHPLACE_CUE");
  if (phones.some((p) => US_PHONE_RE.test(p))) usCues.push("US_TELEPHONE_CUE");

  return { ibans, bics, leis, vkns, mersis, phones, usCues };
}

function _normCountryList(arr) {
  if (!arr) return [];
  const list = Array.isArray(arr) ? arr : [arr];
  return [...new Set(list.map((c) => String(c || "").trim().toUpperCase()).filter((c) => /^[A-Z]{2}$/.test(c)))];
}

function runFatcaReasonableness(profile = {}) {
  const p = profile && typeof profile === "object" ? profile : {};
  const declaredUsPerson = Boolean(p.declaredUsPerson);
  const w8OnFile = Boolean(p.w8BenOnFile || p.w8BenEOnFile || p.w8OnFile);
  const w9OnFile = Boolean(p.w9OnFile);
  const clnOnFile = Boolean(p.clnOnFile);
  const nonUsPassportOnFile = Boolean(p.nonUsPassportOnFile);
  const reasonableExplanationOnFile = Boolean(p.reasonableExplanationOnFile);

  const citizenships = _normCountryList([...(p.citizenships || []), ...(p.nationalities || []), p.citizenship]);
  const taxResCountries = _normCountryList(
    (Array.isArray(p.taxResidencies) ? p.taxResidencies : []).map((r) => (typeof r === "string" ? r : r?.country))
  );
  const birthCountry = String(p.birthCountry || "").trim().toUpperCase();
  const placeOfBirth = String(p.placeOfBirth || "").trim();
  const addressCountries = _normCountryList([...(p.addressCountries || []), p.addressCountry, p.residenceCountry, p.mailingCountry]);
  const addresses = Array.isArray(p.addresses) ? p.addresses.map(String) : (p.address ? [String(p.address)] : []);
  const phones = Array.isArray(p.phones) ? p.phones.map(String) : (p.phone ? [String(p.phone)] : []);
  const standingCountries = _normCountryList(p.standingInstructionCountries || []);
  const poaCountries = _normCountryList(p.poaCountries || []);

  const indiciaFound = [];
  const contradictions = [];
  const requiredCureDocs = [];
  const notes = [];
  const addCure = (doc) => {
    if (!requiredCureDocs.includes(doc)) requiredCureDocs.push(doc);
  };

  // FATCA-IND-01: US Citizenship or US Tax Residency
  if (citizenships.includes("US") || taxResCountries.includes("US")) {
    indiciaFound.push({ code: "FATCA-IND-01", label: "ABD Vatandaşlığı veya ABD Vergi Mukimliği" });
    if (!declaredUsPerson) {
      if (w8OnFile && clnOnFile) {
        notes.push("FATCA-IND-01: W-8BEN ve CLN (Vatandaşlıktan Çıkış Belgesi) ile cure edilmiş.");
      } else {
        contradictions.push("FATCA-IND-01: Beyan ABD kişisi değil (declaredUsPerson=false), ancak ABD vatandaşlığı/mukimliği göstergesi mevcut.");
        addCure("IRS Form W-8BEN / W-8BEN-E");
        addCure("Certificate of Loss of Nationality (CLN) veya IRS Form W-9");
      }
    }
  }

  // FATCA-IND-02: US Place of Birth
  if (birthCountry === "US" || birthCountry === "PR" || birthCountry === "GU" || birthCountry === "VI" || US_BIRTHPLACE_RE.test(placeOfBirth)) {
    indiciaFound.push({ code: "FATCA-IND-02", label: "ABD Doğum Yeri (26 CFR 1.1471-4)" });
    if (!declaredUsPerson) {
      const cured = w8OnFile && nonUsPassportOnFile && (clnOnFile || reasonableExplanationOnFile);
      if (cured) {
        notes.push("FATCA-IND-02: W-8BEN + ABD dışı pasaport + CLN/makul açıklama ile cure edilmiş.");
      } else {
        contradictions.push("FATCA-IND-02: ABD doğum yeri tespit edildi ancak ABD kişisi olmadığı beyan edildi — cure belgeleri eksik.");
        addCure("IRS Form W-8BEN");
        addCure("Non-US Passport / Government ID");
        addCure("Certificate of Loss of Nationality (CLN) veya yazılı ABD vatandaşlığı edinmeme açıklaması");
      }
    }
  }

  // FATCA-IND-03: US Mailing or Residential Address
  const hasUsAddress = addressCountries.includes("US") || addresses.some((a) => US_BIRTHPLACE_RE.test(a));
  if (hasUsAddress) {
    indiciaFound.push({ code: "FATCA-IND-03", label: "ABD İkamet veya Yazışma Adresi" });
    if (!declaredUsPerson && !w8OnFile) {
      addCure("IRS Form W-8BEN / W-8BEN-E");
      addCure("ABD dışı ikamet belgesi (Documentary Evidence)");
    }
  }

  // FATCA-IND-04: US Telephone Number (+1 / 001 NANP)
  const hasUsPhone = phones.some((ph) => US_PHONE_RE.test(ph.trim())) || Boolean(p.hasUsPhone);
  if (hasUsPhone) {
    indiciaFound.push({ code: "FATCA-IND-04", label: "ABD Telefon Numarası (+1 NANP)" });
    if (!declaredUsPerson && !w8OnFile) {
      addCure("IRS Form W-8BEN / W-8BEN-E");
      addCure("ABD dışı ikamet/kimlik belgesi (Documentary Evidence)");
    }
  }

  // FATCA-IND-05: Standing Instructions to Transfer Funds to a US Account
  if (Boolean(p.standingInstructionsToUs) || standingCountries.includes("US")) {
    indiciaFound.push({ code: "FATCA-IND-05", label: "ABD Hesabına Sabit Ödeme Talimatı (Standing Instruction)" });
    if (!declaredUsPerson && !w8OnFile) {
      addCure("IRS Form W-8BEN / W-8BEN-E");
      addCure("Sabit talimatın ABD dışı mukimliğe ilişkin açıklayıcı belgesi");
    }
  }

  // FATCA-IND-06: POA or Signatory with US Address
  if (Boolean(p.poaWithUsAddress) || poaCountries.includes("US")) {
    indiciaFound.push({ code: "FATCA-IND-06", label: "ABD Adresli Vekil (POA) / İmza Yetkilisi" });
    if (!declaredUsPerson && !w8OnFile) {
      addCure("IRS Form W-8BEN / W-8BEN-E");
      addCure("Vekaletname / ABD dışı mukimlik belgesi");
    }
  }

  // FATCA-IND-07: Sole Hold-Mail or In-Care-Of Address
  if (Boolean(p.holdMailOnly) || Boolean(p.inCareOfOnly)) {
    indiciaFound.push({ code: "FATCA-IND-07", label: "Yalnızca Hold-Mail / In-Care-Of Adresi" });
    if (!declaredUsPerson && !w8OnFile) {
      addCure("IRS Form W-8BEN / W-8BEN-E");
      addCure("Geçerli ikamet adresi doğrulama belgesi");
    }
  }

  // Passive NFFE with US Controlling Persons
  const isPassiveNffe =
    Boolean(p.isPassiveNffe) ||
    String(p.entityClassification || "").trim().toUpperCase() === "PASSIVE_NFFE";
  const controllingPersons = Array.isArray(p.controllingPersons) ? p.controllingPersons : [];
  if (isPassiveNffe) {
    const usCps = controllingPersons.filter((cp) => {
      if (!cp || typeof cp !== "object") return false;
      const cc = String(cp.citizenship || cp.country || cp.taxResidency || "").toUpperCase();
      const bc = String(cp.birthCountry || "").toUpperCase();
      return Boolean(cp.isUsPerson) || cc === "US" || bc === "US";
    });
    if (usCps.length > 0) {
      indiciaFound.push({ code: "FATCA-NFFE-01", label: `Passive NFFE — ${usCps.length} ABD Kontrol Eden Kişi (Controlling Person)` });
      contradictions.push(`Passive NFFE yapısında ABD bağlantılı kontrol eden kişi tespit edildi: ${usCps.map((x) => x.name || "CP").join(", ")}.`);
      addCure("IRS Form W-8BEN-E (Passive NFFE Part XXVI)");
      addCure("ABD Kontrol Eden Kişi için IRS Form W-9 / FATCA raporlaması");
    }
  }

  if (declaredUsPerson && !w9OnFile) {
    addCure("IRS Form W-9 (US TIN / SSN / EIN beyanı)");
  }

  let status = "PASS";
  if (contradictions.length > 0) {
    status = "FAIL_CONTRADICTION";
  } else if (requiredCureDocs.length > 0) {
    status = "CURE_REQUIRED";
  } else if (indiciaFound.length > 0 && !declaredUsPerson) {
    status = "MANUAL_REVIEW";
  }

  return {
    status,
    declaredUsPerson,
    indiciaFound,
    contradictions,
    requiredCureDocs,
    notes,
  };
}

function runCrsReasonableness(profile = {}) {
  const p = profile && typeof profile === "object" ? profile : {};
  const errors = [];
  const warnings = [];
  const manualReviewItems = [];
  const cbiRbiFlags = [];

  const rawResidencies = Array.isArray(p.taxResidencies) ? p.taxResidencies : [];
  const declaredCountries = new Set();

  if (rawResidencies.length === 0) {
    errors.push({ code: "CRS-ERR-01", message: "En az bir vergi ikametgâhı (taxResidency) beyan edilmelidir." });
  }

  for (const item of rawResidencies) {
    const rec = typeof item === "string" ? { country: item } : (item && typeof item === "object" ? item : {});
    const country = String(rec.country || "").trim().toUpperCase().slice(0, 2);
    if (!/^[A-Z]{2}$/.test(country)) {
      errors.push({ code: "CRS-ERR-COUNTRY", message: `Geçersiz vergi ikametgâhı ülke kodu: "${rec.country || ""}".` });
      continue;
    }
    declaredCountries.add(country);

    if (OECD_CBI_RBI_COUNTRIES.has(country)) {
      cbiRbiFlags.push({ country, reason: `OECD CBI/RBI (Golden Passport / Yatırımla Vatandaşlık-İkamet) yüksek riskli yargı alanı: ${country}` });
      manualReviewItems.push(`CBI/RBI Ek Doğrulama (${country}): Fiziksel bulunuş (>183 gün), fatura/ikamet kanıtı ve diğer vergi mukimliklerini teyit edin.`);
    }

    const tin = String(rec.tin || "").trim();
    const noTinReason = String(rec.noTinReason || "").trim().toUpperCase();

    if (tin) {
      const tinRes = validateTin(tin, country);
      if (!tinRes.valid) {
        errors.push({
          code: "CRS-ERR-02",
          country,
          message: `${country} için beyan edilen TIN geçersiz (${tinRes.masked}): ${tinRes.reason}`,
        });
      }
    } else if (!noTinReason) {
      errors.push({
        code: "CRS-ERR-03",
        country,
        message: `${country} için TIN veya geçerli OECD TIN-yok gerekçesi (A/B/C) zorunludur.`,
      });
    } else if (!["A", "B", "C"].includes(noTinReason)) {
      errors.push({
        code: "CRS-ERR-REASON",
        country,
        message: `${country} için geçersiz OECD gerekçe kodu "${noTinReason}" (yalnızca A, B veya C).`,
      });
    } else if (noTinReason === "B" && TIN_ISSUING_COUNTRIES.has(country)) {
      errors.push({
        code: "CRS-ERR-04",
        country,
        message: `${country} TIN düzenleyen ülke olduğundan OECD Gerekçe B ("TIN temin edilemiyor") makul değildir.`,
      });
    } else if (noTinReason === "A" && TIN_ISSUING_COUNTRIES.has(country)) {
      errors.push({
        code: "CRS-ERR-05",
        country,
        message: `${country} TIN düzenleyen ülke olduğundan OECD Gerekçe A ("Ülke TIN düzenlemiyor") tutarsızdır.`,
      });
    } else if (noTinReason === "C") {
      manualReviewItems.push(`CRS Gerekçe C (${country}): İç hukukta TIN toplama zorunluluğu istisnasını doğrulayın.`);
    } else if (noTinReason === "B") {
      if (!String(rec.explanation || "").trim()) {
        warnings.push(`CRS Gerekçe B (${country}): Yazılı açıklama (explanation) eksik.`);
      }
      manualReviewItems.push(`CRS Gerekçe B (${country}): TIN temin edilememe açıklamasını uyum görevlisi incelemelidir.`);
    }
  }

  // Cross-check KYC / OSINT evidence countries against declared tax residencies
  const phoneCountries = [];
  for (const ph of (Array.isArray(p.phones) ? p.phones : (p.phone ? [p.phone] : []))) {
    const cleanPh = String(ph || "").replace(/[\s()-]+/g, "");
    for (const [pref, cc] of PHONE_PREFIX_COUNTRY) {
      if (cleanPh.startsWith(pref)) {
        phoneCountries.push(cc);
        break;
      }
    }
  }

  const evidenceBuckets = [
    { source: "KYC Adres", countries: _normCountryList([...(p.addressCountries || []), p.addressCountry, p.residenceCountry]) },
    { source: "Telefon", countries: _normCountryList([...(p.phoneCountries || []), ...phoneCountries]) },
    { source: "IBAN", countries: _normCountryList(p.ibanCountries || []) },
    { source: "Kuruluş Ülkesi", countries: _normCountryList(p.incorporationCountry ? [p.incorporationCountry] : []) },
    { source: "CorpRecon/OSINT", countries: _normCountryList(p.corpReconCountries || []) },
  ];

  for (const bucket of evidenceBuckets) {
    for (const cc of bucket.countries) {
      if (OECD_CBI_RBI_COUNTRIES.has(cc) && !cbiRbiFlags.some((f) => f.country === cc)) {
        cbiRbiFlags.push({ country: cc, reason: `${bucket.source} kanıtında OECD CBI/RBI yargı alanı tespit edildi: ${cc}` });
      }
      if (declaredCountries.size > 0 && !declaredCountries.has(cc)) {
        const msg = `CRS Tutarsızlık (${bucket.source}): ${cc} ülkesi KYC/OSINT verisinde mevcut ancak beyan edilen vergi ikametgâhları (${[...declaredCountries].join(", ")}) arasında yok.`;
        warnings.push(msg);
        manualReviewItems.push(msg);
      }
    }
  }

  // Passive NFE Controlling Persons check
  const isPassiveNfe =
    Boolean(p.isPassiveNfe) ||
    String(p.entityClassification || "").trim().toUpperCase() === "PASSIVE_NFE";
  const controllingPersons = Array.isArray(p.controllingPersons) ? p.controllingPersons : [];
  if (isPassiveNfe && controllingPersons.length === 0) {
    errors.push({
      code: "CRS-ERR-PASSIVE-NFE-NO-CP",
      message: "Passive NFE olarak sınıflandırılan kurum için kontrol eden kişiler (Controlling Persons) ve vergi ikametgâhları eksiktir.",
    });
  }

  let status = "PASS";
  if (errors.length > 0) status = "FAIL";
  else if (manualReviewItems.length > 0 || cbiRbiFlags.length > 0 || warnings.length > 0) status = "MANUAL_REVIEW";

  const observedCountries = new Set(declaredCountries);
  for (const bucket of evidenceBuckets) {
    for (const cc of bucket.countries) observedCountries.add(cc);
  }
  const crsPartnerJurisdictions = [...observedCountries].filter((cc) => isCrsPartnerCountry(cc)).sort();
  const nonPartnerJurisdictions = [...observedCountries].filter((cc) => !isCrsPartnerCountry(cc)).sort();

  return {
    status,
    declaredTaxResidencies: [...declaredCountries],
    crsPartnerJurisdictions,
    nonPartnerJurisdictions,
    errors,
    warnings,
    manualReviewItems,
    cbiRbiFlags,
  };
}

function runFinancialComplianceCheck(input = {}) {
  if (!input || typeof input !== "object") {
    throw _makeError("COMPLIANCE_INVALID_INPUT", "Uyumluluk kontrol girdisi nesne olmalıdır.");
  }

  const rawDoc = input.rawDocumentText !== undefined ? String(input.rawDocumentText || "") : "";
  const idInput = input.identifiers && typeof input.identifiers === "object" ? input.identifiers : {};
  const sharedProfile = input.profile && typeof input.profile === "object" ? input.profile : {};
  const fatcaInput = input.fatca && typeof input.fatca === "object" ? { ...sharedProfile, ...input.fatca } : (Object.keys(sharedProfile).length ? { ...sharedProfile } : null);
  const crsInput = input.crs && typeof input.crs === "object" ? { ...sharedProfile, ...input.crs } : (Object.keys(sharedProfile).length ? { ...sharedProfile } : null);

  const hasAnyId = Object.values(idInput).some((v) => (Array.isArray(v) ? v.length > 0 : Boolean(v)));
  if (!rawDoc.trim() && !hasAnyId && !fatcaInput && !crsInput) {
    throw _makeError("COMPLIANCE_INVALID_INPUT", "En az bir kimlik (IBAN/LEI/VKN/TCKN/MERSİS/TIN), belge metni veya FATCA/CRS profili gereklidir.");
  }

  const extracted = rawDoc.trim() ? extractIdentifiersFromText(rawDoc) : { ibans: [], bics: [], leis: [], vkns: [], mersis: [], phones: [], usCues: [] };

  const toArr = (v) => (Array.isArray(v) ? v : (v ? [v] : []));
  const ibanRawList = [...new Set([...toArr(idInput.ibans), ...toArr(idInput.iban), ...extracted.ibans])];
  const bicRawList = [...new Set([...toArr(idInput.bics), ...toArr(idInput.bic), ...extracted.bics])];
  const leiRawList = [...new Set([...toArr(idInput.leis), ...toArr(idInput.lei), ...extracted.leis])];
  const vknRawList = [...new Set([...toArr(idInput.vkns), ...toArr(idInput.vkn), ...extracted.vkns])];
  const tcknRawList = [...new Set([...toArr(idInput.tckns), ...toArr(idInput.tckn)])];
  const mersisRawList = [...new Set([...toArr(idInput.mersis), ...extracted.mersis])];
  const tinRawList = toArr(idInput.tins);

  const ibans = ibanRawList.map(validateIban);
  const bics = bicRawList.map(analyzeBic);
  const leis = leiRawList.map(validateLei);
  const vkns = vknRawList.map(validateTurkishVkn);
  const tckns = tcknRawList.map(validateTurkishTckn);
  const mersis = mersisRawList.map(validateTurkishMersis);
  const tins = tinRawList.map((item) => {
    if (typeof item === "string") return validateTin(item, "");
    return validateTin(item?.tin || item?.value || "", item?.country || "");
  });

  const invalidCount =
    ibans.filter((x) => !x.valid).length +
    bics.filter((x) => !x.valid).length +
    leis.filter((x) => !x.valid).length +
    vkns.filter((x) => !x.valid).length +
    tckns.filter((x) => !x.valid).length +
    mersis.filter((x) => !x.valid).length +
    tins.filter((x) => !x.valid).length;

  // Auto-enrich FATCA/CRS profiles with extracted IBAN countries & phone cues
  const ibanCountries = [...new Set(ibans.filter((i) => i.countryCode).map((i) => i.countryCode))];
  let fatca = null;
  if (fatcaInput || extracted.usCues.length > 0) {
    const mergedFatca = {
      ...(fatcaInput || { declaredUsPerson: false }),
      phones: [...new Set([...toArr(fatcaInput?.phones), ...toArr(fatcaInput?.phone), ...extracted.phones])],
      hasUsPhone: Boolean(fatcaInput?.hasUsPhone) || extracted.usCues.includes("US_TELEPHONE_CUE"),
    };
    fatca = runFatcaReasonableness(mergedFatca);
  }

  let crs = null;
  if (crsInput) {
    const mergedCrs = {
      ...crsInput,
      ibanCountries: [...new Set([...toArr(crsInput.ibanCountries), ...ibanCountries])],
      phones: [...new Set([...toArr(crsInput.phones), ...toArr(crsInput.phone), ...extracted.phones])],
    };
    crs = runCrsReasonableness(mergedCrs);
  }

  const errors = [];
  const warnings = [];
  const manualReviewItems = [];
  const redFlags = [];

  for (const ib of ibans) {
    if (!ib.valid) errors.push(`Geçersiz IBAN (${ib.iban}): ${ib.reason}`);
    if (ib.isHighRiskCountry) redFlags.push(`Yüksek riskli/yaptırımlı IBAN ülkesi: ${ib.countryCode} (${ib.iban})`);
    else if (ib.isOffshore) warnings.push(`Offshore IBAN ülkesi tespit edildi: ${ib.countryCode}`);
  }
  for (const bc of bics) {
    if (!bc.valid) errors.push(`Geçersiz BIC (${bc.bic})`);
    if (bc.sanctionedBankHit) redFlags.push(`Yaptırımlı banka BIC: ${bc.bic} (${bc.bankLabel})`);
    else if (bc.highRiskCountry) warnings.push(`Yüksek riskli BIC ülke kodu: ${bc.bic} (${bc.countryCode})`);
  }
  for (const l of leis) {
    if (!l.valid) errors.push(`Geçersiz LEI (${l.lei}): ${l.reason}`);
  }
  for (const v of vkns) {
    if (!v.valid) errors.push(`Geçersiz VKN (${v.vkn}): ${v.reason}`);
  }
  for (const tc of tckns) {
    if (!tc.valid) errors.push(`Geçersiz TCKN (${tc.masked}): ${tc.reason}`);
  }
  for (const ms of mersis) {
    if (!ms.valid) errors.push(`Geçersiz MERSİS (${ms.masked}): ${ms.reason}`);
  }
  for (const tn of tins) {
    if (!tn.valid) errors.push(`Geçersiz TIN (${tn.country} ${tn.masked}): ${tn.reason}`);
  }

  if (fatca) {
    for (const c of fatca.contradictions) {
      errors.push(c);
      redFlags.push(c);
    }
    for (const ind of fatca.indiciaFound) {
      warnings.push(`${ind.code}: ${ind.label}`);
    }
    for (const doc of fatca.requiredCureDocs) {
      manualReviewItems.push(`FATCA Cure Belgesi Gerekli: ${doc}`);
    }
  }
  if (crs) {
    for (const e of crs.errors) {
      errors.push(`${e.code}: ${e.message}`);
      redFlags.push(`${e.code}: ${e.message}`);
    }
    for (const w of crs.warnings) warnings.push(w);
    for (const m of crs.manualReviewItems) manualReviewItems.push(m);
    for (const f of crs.cbiRbiFlags) redFlags.push(f.reason);
  }

  let overallStatus = "PASS";
  if (errors.length > 0 || fatca?.status === "FAIL_CONTRADICTION" || crs?.status === "FAIL") {
    overallStatus = "FAIL";
  } else if (fatca?.status === "CURE_REQUIRED") {
    overallStatus = "CURE_REQUIRED";
  } else if (manualReviewItems.length > 0 || warnings.length > 0 || fatca?.status === "MANUAL_REVIEW" || crs?.status === "MANUAL_REVIEW") {
    overallStatus = "MANUAL_REVIEW";
  }

  let riskScore = 0;
  if (bics.some((b) => b.sanctionedBankHit)) riskScore = Math.max(riskScore, 95);
  if (ibans.some((i) => i.isHighRiskCountry)) riskScore = Math.max(riskScore, 85);
  if (fatca?.status === "FAIL_CONTRADICTION") riskScore = Math.max(riskScore, 82);
  if (crs?.status === "FAIL") riskScore = Math.max(riskScore, 75);
  if (fatca?.status === "CURE_REQUIRED") riskScore = Math.max(riskScore, 62);
  if (invalidCount > 0) riskScore = Math.max(riskScore, Math.min(70, 35 + invalidCount * 15));
  if (crs?.cbiRbiFlags?.length) riskScore = Math.max(riskScore, 55);
  if (overallStatus === "MANUAL_REVIEW") riskScore = Math.max(riskScore, 42);
  riskScore = Math.max(0, Math.min(100, riskScore));

  let riskTier = "LOW";
  if (riskScore >= 85) riskTier = "CRITICAL";
  else if (riskScore >= 60) riskTier = "HIGH";
  else if (riskScore >= 35) riskTier = "MEDIUM";

  const checkedAt = new Date().toISOString();
  const checkId = `COMP-${checkedAt.slice(0, 10).replace(/-/g, "")}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;

  return {
    ok: true,
    checkId,
    checkedAt,
    disclaimer: COMPLIANCE_DISCLAIMER,
    identifiers: {
      ibans,
      bics,
      leis,
      vkns,
      tckns,
      mersis,
      tins,
      invalidCount,
    },
    fatca,
    crs,
    overallStatus,
    riskScore,
    riskTier,
    errors,
    warnings,
    manualReviewItems,
    redFlags,
    summary: {
      totalIdentifiersChecked: ibans.length + bics.length + leis.length + vkns.length + tckns.length + mersis.length + tins.length,
      invalidIdentifiers: invalidCount,
      fatcaStatus: fatca ? fatca.status : "NOT_RUN",
      crsStatus: crs ? crs.status : "NOT_RUN",
      errorCount: errors.length,
      warningCount: warnings.length,
      manualReviewCount: manualReviewItems.length,
    },
  };
}

module.exports = {
  MAX_COMPLIANCE_BYTES,
  COMPLIANCE_DISCLAIMER,
  IBAN_LENGTHS,
  TIN_ISSUING_COUNTRIES,
  OECD_CBI_RBI_COUNTRIES,
  CRS_PARTNER_COUNTRIES,
  CRS_PARTNERS_META,
  TIN_COUNTRY_FORMATS,
  isCrsPartnerCountry,
  maskSensitiveId,
  validateIban,
  validateLei,
  validateTurkishVkn,
  validateTurkishTckn,
  validateTurkishMersis,
  validateTin,
  extractIdentifiersFromText,
  runFatcaReasonableness,
  runCrsReasonableness,
  runFinancialComplianceCheck,
};
