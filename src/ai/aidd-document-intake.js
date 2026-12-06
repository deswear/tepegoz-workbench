"use strict";

const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawn } = require("child_process");
const zlib = require("zlib");

const aiddSanctions = require("./aidd-sanctions");
const aiddPayment = require("./aidd-payment-tbml");
const aiddIdentifiers = require("./aidd-identifiers-fatca-crs");
const aiddKycAdvisory = require("./aidd-kyc-advisory");

const MAX_DOCUMENT_BYTES = 4 * 1024 * 1024;
const MAX_EXTRACTED_CHARS = 120 * 1024;
const MAX_DECOMPRESSED_BYTES = 8 * 1024 * 1024;
const MAX_PDF_STREAM_DECOMPRESSED_BYTES = 4 * 1024 * 1024;
const MAX_PDF_STREAMS = 128;
const MAX_ZIP_ENTRIES = 4096;
const MAX_OCR_STDOUT_BYTES = 512 * 1024;
const MAX_BASE64_LENGTH = Math.ceil((MAX_DOCUMENT_BYTES * 4) / 3) + 64;
const MAX_BUNDLE_FILES = 6;
const MAX_BUNDLE_TOTAL_BYTES = 8 * 1024 * 1024;

function sanitizeFilename(raw) {
  const normalized = String(raw || "belge.txt").replace(/\\/g, "/");
  const base = path.posix
    .basename(normalized)
    .replace(/[\x00-\x1F\x7F]/g, "")
    .replace(/[<>:"|?*]/g, "_")
    .replace(/\.{2,}/g, ".")
    .replace(/^\.+/, "")
    .trim()
    .slice(0, 120);
  return base || "belge.txt";
}

function sanitizeText(raw) {
  return String(raw || "")
    .replace(/\u0000/g, "")
    .replace(/[\x01-\x08\x0B\x0C\x0E-\x1F\x7F]/g, " ")
    .replace(/[ \t]{2,}/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function decodeXmlEntities(xmlText) {
  return String(xmlText || "")
    .replace(/<\/w:p>/gi, "\n")
    .replace(/<\/w:tr>/gi, "\n")
    .replace(/<\/w:tc>/gi, " | ")
    .replace(/<w:tab[^>]*\/>/gi, "\t")
    .replace(/<w:br[^>]*\/>/gi, "\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_m, n) => {
      const cp = Number(n);
      return Number.isInteger(cp) && cp >= 0x20 && cp <= 0x10ffff ? String.fromCodePoint(cp) : " ";
    })
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, h) => {
      const cp = parseInt(h, 16);
      return Number.isInteger(cp) && cp >= 0x20 && cp <= 0x10ffff ? String.fromCodePoint(cp) : " ";
    });
}

function findZipEntryFromCentralDir(buf, targetName) {
  for (let i = Math.max(0, buf.length - 65560); i <= buf.length - 22; i++) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      const cdOffset = buf.readUInt32LE(i + 16);
      if (cdOffset >= buf.length) break;
      const entryCount = Math.min(buf.readUInt16LE(i + 10), MAX_ZIP_ENTRIES);
      let pos = cdOffset;
      for (let k = 0; k < entryCount && pos + 46 <= buf.length; k++) {
        if (buf.readUInt32LE(pos) !== 0x02014b50) break;
        const method = buf.readUInt16LE(pos + 10);
        const compSize = buf.readUInt32LE(pos + 20);
        const nameLen = buf.readUInt16LE(pos + 28);
        const extraLen = buf.readUInt16LE(pos + 30);
        const commentLen = buf.readUInt16LE(pos + 32);
        const localOffset = buf.readUInt32LE(pos + 42);
        const name = buf.toString("utf8", pos + 46, pos + 46 + nameLen);
        if (name === targetName && localOffset + 30 <= buf.length && buf.readUInt32LE(localOffset) === 0x04034b50) {
          const lNameLen = buf.readUInt16LE(localOffset + 26);
          const lExtraLen = buf.readUInt16LE(localOffset + 28);
          const dataStart = localOffset + 30 + lNameLen + lExtraLen;
          const payload = buf.subarray(dataStart, Math.min(buf.length, dataStart + compSize));
          return { method, payload };
        }
        pos += 46 + nameLen + extraLen + commentLen;
      }
      break;
    }
  }
  return null;
}

function findZipEntrySequential(buf, targetName) {
  let pos = 0;
  let entries = 0;
  while (pos + 30 <= buf.length && entries < MAX_ZIP_ENTRIES) {
    entries += 1;
    if (buf.readUInt32LE(pos) !== 0x04034b50) break;
    const method = buf.readUInt16LE(pos + 8);
    const compSize = buf.readUInt32LE(pos + 18);
    if (compSize > MAX_DOCUMENT_BYTES) break;
    const nameLen = buf.readUInt16LE(pos + 26);
    const extraLen = buf.readUInt16LE(pos + 28);
    const name = buf.toString("utf8", pos + 30, pos + 30 + nameLen);
    const dataStart = pos + 30 + nameLen + extraLen;
    if (name === targetName && compSize > 0) {
      return { method, payload: buf.subarray(dataStart, Math.min(buf.length, dataStart + compSize)) };
    }
    if (compSize === 0) break;
    pos = dataStart + compSize;
  }
  return null;
}

function extractDocxText(buf) {
  const entry =
    findZipEntryFromCentralDir(buf, "word/document.xml") ||
    findZipEntrySequential(buf, "word/document.xml");
  if (!entry || !entry.payload.length) {
    return { text: "", warning: "DOCX arşivinde word/document.xml bulunamadı." };
  }
  let xmlBuf = entry.payload;
  if (entry.method === 8) {
    try {
      xmlBuf = zlib.inflateRawSync(entry.payload, { maxOutputLength: MAX_DECOMPRESSED_BYTES });
    } catch (err) {
      if (err && (err.code === "ERR_BUFFER_TOO_LARGE" || /maxOutputLength|Cannot create a Buffer larger/i.test(String(err.message || "")))) {
        return {
          text: "",
          errorCode: "DOC_DECOMPRESSION_LIMIT",
          error: "DOCX sıkıştırma boyutu güvenlik sınırını aştı (olası arşiv bombası).",
        };
      }
      return {
        text: "",
        errorCode: "DOC_PARSE_ERROR",
        error: "DOCX arşivi bozuk veya çözümlenemedi.",
      };
    }
  } else if (entry.method !== 0) {
    return { text: "", warning: `Desteklenmeyen DOCX sıkıştırma yöntemi (${entry.method}).` };
  }
  return { text: sanitizeText(decodeXmlEntities(xmlBuf.toString("utf8"))), warning: null };
}

function unescapePdfLiteral(raw) {
  let out = "";
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch !== "\\") {
      out += ch;
      continue;
    }
    const next = raw[i + 1];
    if (next === undefined) break;
    if (next === "n") { out += "\n"; i++; }
    else if (next === "r") { out += " "; i++; }
    else if (next === "t") { out += " "; i++; }
    else if (next === "b" || next === "f") { i++; }
    else if (next === "(" || next === ")" || next === "\\") { out += next; i++; }
    else if (/[0-7]/.test(next)) {
      const oct = raw.slice(i + 1, i + 4).match(/^[0-7]{1,3}/)[0];
      out += String.fromCharCode(parseInt(oct, 8));
      i += oct.length;
    } else {
      out += next;
      i++;
    }
  }
  return out;
}

function extractPdfStringsFromContent(contentStr) {
  const chunks = [];
  // Match balanced parentheses inside PDF content streams before Tj / TJ / ' / "
  let i = 0;
  while (i < contentStr.length) {
    if (contentStr[i] === "(") {
      let depth = 1;
      let j = i + 1;
      let literal = "";
      while (j < contentStr.length && depth > 0) {
        const c = contentStr[j];
        if (c === "\\") {
          literal += contentStr.slice(j, j + 2);
          j += 2;
          continue;
        }
        if (c === "(") depth++;
        else if (c === ")") {
          depth--;
          if (depth === 0) { j++; break; }
        }
        literal += c;
        j++;
      }
      const lookahead = contentStr.slice(j, j + 24);
      if (/\b(?:Tj|TJ)\b|['"]|^\s*[\d.-]+\s*\(/m.test(lookahead) || literal.length >= 2) {
        const decoded = unescapePdfLiteral(literal);
        if (decoded && /[A-Za-z0-9ÇĞİÖŞÜçğıöşü]/.test(decoded)) {
          chunks.push(decoded);
        }
      }
      i = j;
    } else {
      i++;
    }
  }
  return chunks.join(" ");
}

function extractPdfText(buf) {
  const latin = buf.toString("latin1");
  const textChunks = [];
  const streamRe = /stream\r?\n([\s\S]*?)endstream/g;
  let m;
  let streamCount = 0;
  let totalExtracted = 0;
  while ((m = streamRe.exec(latin)) !== null) {
    if (streamCount >= MAX_PDF_STREAMS || totalExtracted >= MAX_EXTRACTED_CHARS) break;
    streamCount += 1;
    const rawSlice = buf.subarray(m.index + m[0].indexOf(m[1]), m.index + m[0].indexOf(m[1]) + m[1].length);
    const trimmed = rawSlice[rawSlice.length - 1] === 0x0a || rawSlice[rawSlice.length - 1] === 0x0d
      ? rawSlice.subarray(0, rawSlice.length - (rawSlice[rawSlice.length - 2] === 0x0d ? 2 : 1))
      : rawSlice;
    let decodedStr = "";
    try {
      decodedStr = zlib.inflateSync(trimmed, { maxOutputLength: MAX_PDF_STREAM_DECOMPRESSED_BYTES }).toString("latin1");
    } catch (err) {
      if (err && (err.code === "ERR_BUFFER_TOO_LARGE" || /maxOutputLength|Cannot create a Buffer larger/i.test(String(err.message || "")))) {
        return {
          text: "",
          ocrLikelyNeeded: false,
          warning: null,
          errorCode: "DOC_DECOMPRESSION_LIMIT",
          error: "PDF sıkıştırma akışı güvenlik sınırını aştı (olası FlateDecode bombası).",
        };
      }
      decodedStr = trimmed.toString("latin1");
    }
    const extracted = extractPdfStringsFromContent(decodedStr);
    if (extracted) {
      textChunks.push(extracted);
      totalExtracted += extracted.length;
    }
  }
  if (!textChunks.length) {
    const direct = extractPdfStringsFromContent(latin);
    if (direct) textChunks.push(direct);
  }
  const combined = sanitizeText(textChunks.join("\n"));
  const readableChars = (combined.match(/[A-Za-z0-9ÇĞİÖŞÜçğıöşü]/g) || []).length;
  if (readableChars < 20) {
    return {
      text: combined,
      ocrLikelyNeeded: true,
      warning: "PDF taranmış görsel formatında olabilir (seçilebilir metin az). Metin tabanlı PDF, DOCX veya TXT yükleyin.",
    };
  }
  return { text: combined, ocrLikelyNeeded: false, warning: null };
}

const IMAGE_EXTENSIONS = new Set([".png", ".jpg", ".jpeg", ".bmp", ".webp", ".tif", ".tiff"]);
const WINRT_ENV_KEYS = ["SystemRoot", "WINDIR", "TEMP", "TMP", "LOCALAPPDATA", "USERPROFILE", "PATHEXT", "PATH", "ComSpec"];

function buildMinimalWinrtEnv(sourceEnv = process.env) {
  const env = {};
  for (const key of WINRT_ENV_KEYS) {
    if (typeof sourceEnv?.[key] === "string" && sourceEnv[key]) {
      env[key] = sourceEnv[key];
    }
  }
  return env;
}

function detectImageFormat(buf, filename = "") {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.alloc(0);
  const ext = path.extname(String(filename || "")).toLowerCase();
  if (b.length >= 8 && b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return ".png";
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return ".jpg";
  if (b.length >= 2 && b[0] === 0x42 && b[1] === 0x4d) return ".bmp";
  if (b.length >= 12 && b.subarray(0, 4).toString("ascii") === "RIFF" && b.subarray(8, 12).toString("ascii") === "WEBP") return ".webp";
  if (b.length >= 4 && ((b[0] === 0x49 && b[1] === 0x49 && b[2] === 0x2a && b[3] === 0x00) || (b[0] === 0x4d && b[1] === 0x4d && b[2] === 0x00 && b[3] === 0x2a))) return ".tif";
  if (IMAGE_EXTENSIONS.has(ext)) return ext;
  return null;
}

function runLocalWinrtOcr(buf, filename = "doc.png", opts = {}) {
  if (typeof opts.ocrRunner === "function") {
    return Promise.resolve(opts.ocrRunner(buf, filename, opts));
  }
  if (process.platform !== "win32") {
    return Promise.resolve({ ok: false, error: "Yerel Windows OCR yalnızca Windows üzerinde kullanılabilir." });
  }
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf || "");
  const imgExt = detectImageFormat(b, filename);
  const ext = path.extname(String(filename || "")).toLowerCase() === ".pdf" || b.subarray(0, 5).toString("ascii") === "%PDF-"
    ? ".pdf"
    : (imgExt || ".png");
  const tmpFile = path.join(os.tmpdir(), `tepegoz-ocr-${crypto.randomBytes(6).toString("hex")}${ext}`);
  const workerPath = path.join(__dirname, "winrt-ocr-worker.ps1");
  const maxPages = Math.max(1, Math.min(8, Number(opts.maxOcrPages || 6)));
  const timeoutMs = Math.max(5000, Math.min(45000, Number(opts.ocrTimeoutMs || 30000)));

  return new Promise((resolve) => {
    try {
      fs.writeFileSync(tmpFile, b);
    } catch (err) {
      resolve({ ok: false, error: `OCR geçici dosyası yazılamadı: ${err.message}` });
      return;
    }
    let settled = false;
    const finish = (out) => {
      if (settled) return;
      settled = true;
      try { if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile); } catch {}
      resolve(out);
    };
    let child;
    try {
      child = spawn(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", workerPath, "-FilePath", tmpFile, "-MaxPages", String(maxPages)],
        { stdio: ["ignore", "pipe", "pipe"], shell: false, windowsHide: true, env: buildMinimalWinrtEnv() }
      );
    } catch (err) {
      finish({ ok: false, error: `Windows OCR başlatılamadı: ${err.message}` });
      return;
    }
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      try { child.kill(); } catch {}
      finish({ ok: false, error: "Windows OCR zaman aşımına uğradı." });
    }, timeoutMs);
    child.stdout.on("data", (c) => {
      if (stdout.length < MAX_OCR_STDOUT_BYTES) stdout += c.toString("utf8").slice(0, MAX_OCR_STDOUT_BYTES - stdout.length);
    });
    child.stderr.on("data", (c) => {
      if (stderr.length < MAX_OCR_STDOUT_BYTES) stderr += c.toString("utf8").slice(0, MAX_OCR_STDOUT_BYTES - stderr.length);
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      finish({ ok: false, error: err.message });
    });
    child.on("close", () => {
      clearTimeout(timer);
      const lastLine = stdout.trim().split(/\r?\n/).filter(Boolean).pop() || "";
      try {
        const parsed = JSON.parse(lastLine);
        finish(parsed && typeof parsed === "object" ? parsed : { ok: false, error: stderr.trim() || "OCR çıktısı boş." });
      } catch {
        finish({ ok: false, error: stderr.trim() || "Windows OCR JSON çıktısı ayrıştırılamadı." });
      }
    });
  });
}

function extractTextFromBuffer(buf, filename = "document.txt") {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(String(buf || ""), "utf8");
  const sha256 = crypto.createHash("sha256").update(b).digest("hex");
  const ext = path.extname(String(filename || "")).toLowerCase();
  const isPdf = b.subarray(0, 5).toString("ascii") === "%PDF-" || ext === ".pdf";
  const isZip = b.length >= 4 && b.readUInt32LE(0) === 0x04034b50;
  const imgExt = detectImageFormat(b, filename);

  let format = "text";
  let text = "";
  let ocrLikelyNeeded = false;
  let warning = null;

  if (isPdf) {
    format = "pdf";
    const res = extractPdfText(b);
    if (res.errorCode) {
      return { ok: false, code: res.errorCode, error: res.error, format, sha256 };
    }
    text = res.text;
    ocrLikelyNeeded = res.ocrLikelyNeeded;
    warning = res.warning;
  } else if (isZip || ext === ".docx") {
    format = "docx";
    if (!isZip) {
      return { ok: false, error: "Geçersiz DOCX dosyası (ZIP başlığı yok).", format, sha256 };
    }
    const res = extractDocxText(b);
    if (res.errorCode) {
      return { ok: false, code: res.errorCode, error: res.error, format, sha256 };
    }
    text = res.text;
    warning = res.warning;
  } else if (imgExt) {
    format = "image";
    text = "";
    ocrLikelyNeeded = true;
    warning = "Görsel belge metin taraması için yerel Windows OCR çalıştırılıyor.";
  } else {
    format = ext.replace(/^\./, "") || "txt";
    text = sanitizeText(b.toString("utf8"));
  }

  return {
    ok: true,
    format,
    sha256,
    byteLength: b.length,
    text: text.slice(0, MAX_EXTRACTED_CHARS),
    ocrLikelyNeeded,
    warning,
  };
}

const LABELED_ENTITY_RE =
  /(?:^|\n)\s*(?:Şirket|Kurum|Unvan|Ticaret Unvanı|Müşteri|Müşteri Adı|Adı Soyadı|Ad Soyad|Ortak|Yetkili|Gönderici|Alıcı|Lehdar|Beneficiary|Company|Customer|Client|Entity|Shareholder|Director|Name|Legal Name|Issuer)\s*[:\-–]\s*([^\n|;,]{2,90})/gi;

const LEGAL_SUFFIX_RE =
  /\b([A-ZÇĞİÖŞÜ][A-Za-zÇĞİÖŞÜçğıöşü0-9&.,' -]{2,55}?\s+(?:A\.?\s?Ş\.?|Ltd\.?(?:\s*Şti\.?)?|Inc\.?|LLC|Corp\.?|Holding|Bank|GmbH|PLC|S\.A\.|B\.V\.))\b/g;

function extractCandidateEntities(text) {
  const src = String(text || "");
  const out = [];
  const seen = new Set();

  function add(raw) {
    const cleaned = String(raw || "")
      .replace(/[\[\]()]/g, " ")
      .replace(/\s+/g, " ")
      .replace(/^[\s.,:-]+|[\s.,:-]+$/g, "")
      .trim();
    if (cleaned.length < 3 || cleaned.length > 80) return;
    if (/^\d+$/.test(cleaned)) return;
    const key = cleaned.toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    out.push(cleaned);
  }

  let m;
  LABELED_ENTITY_RE.lastIndex = 0;
  while ((m = LABELED_ENTITY_RE.exec(src)) !== null && out.length < 10) {
    add(m[1]);
  }
  LEGAL_SUFFIX_RE.lastIndex = 0;
  while ((m = LEGAL_SUFFIX_RE.exec(src)) !== null && out.length < 12) {
    add(m[1]);
  }
  return out.slice(0, 8);
}

function classifyDocumentTypeTr(text, hasPaymentSignals, hasTaxSignals) {
  const s = String(text || "").toLowerCase();
  if (hasPaymentSignals || /:20:|:50k:|pacs\.008|swift/i.test(s)) {
    return "SWIFT / Ödeme veya Dış Ticaret Belgesi";
  }
  if (hasTaxSignals || /\bfatca\b|\bcrs\b|öz\s*beyan|self[- ]certification|w-8|w-9/i.test(s)) {
    return "FATCA / CRS Vergi Öz Beyanı";
  }
  if (/ortakl[ıi]k|hissedar|ubo|hazirun|ticaret\s*sicil|sermaye|pay\s*oran|vak[ıi]f|trust/i.test(s)) {
    return "Ortaklık Yapısı / Ticaret Sicili Belgesi";
  }
  if (/fatura|konşimento|invoice|bill of lading|gtip|\bhs\b/i.test(s)) {
    return "Dış Ticaret Faturası / Konşimento";
  }
  return "Kurumsal Müşteri / KYC Belgesi";
}

async function analyzeKycDocument(input = {}, opts = {}) {
  const filename = sanitizeFilename(input.filename);
  const b64 = typeof input.contentBase64 === "string"
    ? input.contentBase64.replace(/^data:[^;]+;base64,/i, "").trim()
    : "";
  const rawText = typeof input.textContent === "string" ? input.textContent : "";

  if (!b64 && !rawText.trim()) {
    return { ok: false, code: "DOC_EMPTY", error: "Yüklenecek belge veya metin içeriği boş." };
  }

  if (b64 && b64.length > MAX_BASE64_LENGTH) {
    return {
      ok: false,
      code: "DOC_TOO_LARGE",
      error: `Belge boyutu en fazla ${Math.round(MAX_DOCUMENT_BYTES / (1024 * 1024))} MB olabilir.`,
    };
  }

  let buf;
  if (b64) {
    buf = Buffer.from(b64, "base64");
  } else {
    buf = Buffer.from(rawText, "utf8");
  }
  if (!buf.length) {
    return { ok: false, code: "DOC_EMPTY", error: "Belge içeriği çözümlenemedi." };
  }
  if (buf.length > MAX_DOCUMENT_BYTES) {
    return {
      ok: false,
      code: "DOC_TOO_LARGE",
      error: `Belge boyutu en fazla ${Math.round(MAX_DOCUMENT_BYTES / (1024 * 1024))} MB olabilir.`,
    };
  }

  const extracted = extractTextFromBuffer(buf, filename);
  if (!extracted.ok) {
    return { ok: false, code: extracted.code || "DOC_PARSE_ERROR", error: extracted.error };
  }
  let text = extracted.text;
  let ocrLikelyNeeded = Boolean(extracted.ocrLikelyNeeded);
  let warning = extracted.warning || null;
  let ocrUsed = false;
  let ocrPages = 0;
  let ocrLanguage = null;

  if ((extracted.format === "image" || (extracted.format === "pdf" && ocrLikelyNeeded)) && !opts.disableOcr) {
    const ocrRes = await runLocalWinrtOcr(buf, filename, opts);
    const cleanedOcr = sanitizeText(ocrRes?.text || "");
    const readableOcr = (cleanedOcr.match(/[A-Za-z0-9ÇĞİÖŞÜçğıöşü]/g) || []).length;
    if (ocrRes?.ok && readableOcr >= 10) {
      text = cleanedOcr.slice(0, MAX_EXTRACTED_CHARS);
      ocrUsed = true;
      ocrPages = Number(ocrRes.pages || 1);
      ocrLanguage = String(ocrRes.language || "tr");
      ocrLikelyNeeded = false;
      warning = null;
    } else if (extracted.format === "image") {
      ocrLikelyNeeded = true;
      warning = ocrRes?.error
        ? `Görsel OCR tamamlanamadı: ${ocrRes.error}`
        : "Görsel belgeden okunabilir metin çıkarılamadı; daha net bir görüntü veya metin tabanlı belge yükleyin.";
    }
  }

  if (!text && !ocrLikelyNeeded) {
    return { ok: false, code: "DOC_NO_TEXT", error: "Belgeden okunabilir metin çıkarılamadı." };
  }

  const compliance = text
    ? aiddIdentifiers.runFinancialComplianceCheck({ rawDocumentText: text, profile: {} })
    : {
        ok: true,
        overallStatus: "MANUAL_REVIEW",
        riskScore: 40,
        identifiers: { ibans: [], bics: [], leis: [], vkns: [], tckns: [], mersis: [], tins: [], invalidCount: 0 },
        errors: [],
        warnings: [],
        manualReviewItems: warning ? [warning] : [],
      };

  const hasPaymentSignals = /(?::20:|:50K:|:59:|\{1:F01|pacs\.008|<Document|\bIMO\s*\d{7}\b|\bMMSI\s*\d{9}\b|\b(?:HS|GT[İI]P)\s*\d{4}|\bBIC\b)/i.test(text);
  const payment = hasPaymentSignals
    ? await aiddPayment.screenPaymentOrTrade({ rawText: text, format: "auto" }, { dataDir: opts.dataDir })
    : null;

  const candidates = extractCandidateEntities(text);
  const screenedEntities = [];
  if (candidates.length) {
    const settled = await Promise.all(
      candidates.slice(0, 6).map((name) =>
        aiddSanctions
          .screenEntity({ name }, { dataDir: opts.dataDir })
          .then((res) => ({
            name,
            hitCount: Number(res.hitCount || 0),
            highestScore: Number(res.highestScore || 0),
            riskLevel: res.riskLevel || "CLEAR",
            topMatch: res.matches?.[0]
              ? {
                  list: res.matches[0].list,
                  name: res.matches[0].displayName || res.matches[0].name,
                  score: res.matches[0].score,
                  categories: res.matches[0].categories || [],
                }
              : null,
          }))
          .catch(() => ({ name, hitCount: 0, highestScore: 0, riskLevel: "CLEAR", topMatch: null }))
      )
    );
    screenedEntities.push(...settled);
  }

  const advisory = text
    ? aiddKycAdvisory.evaluateKycAdvisory({ freeTextQuery: text.slice(0, 4000) })
    : null;

  const sanctionsHits = screenedEntities.filter((e) => e.hitCount > 0 || ["EXACT", "STRONG", "POSSIBLE"].includes(e.riskLevel));
  const paymentAlerts = Array.isArray(payment?.alerts) ? payment.alerts : [];
  const compErrors = Array.isArray(compliance.errors) ? compliance.errors : [];
  const compWarnings = Array.isArray(compliance.warnings) ? compliance.warnings : [];
  const hasCritical =
    sanctionsHits.some((s) => s.riskLevel === "EXACT" || s.riskLevel === "STRONG") ||
    payment?.recommendedAction === "BLOCK_HOLD" ||
    paymentAlerts.some((a) => a.severity === "CRITICAL") ||
    compliance.riskTier === "CRITICAL" ||
    advisory?.esrAssessment?.category === "CATEGORY_A" ||
    advisory?.overallAdvisoryVerdict?.tier === "PROHIBITED_ESCALATE";

  const hasWarn =
    hasCritical ||
    sanctionsHits.length > 0 ||
    paymentAlerts.length > 0 ||
    compErrors.length > 0 ||
    compWarnings.length > 0 ||
    ocrLikelyNeeded ||
    advisory?.uboDecision?.pseudoUboRequired ||
    advisory?.sectorAssessment?.highestSectorTier === "HIGH_RISK" ||
    advisory?.overallAdvisoryVerdict?.tier === "HIGH_EDD";

  const level = hasCritical ? "bad" : hasWarn ? "warn" : "ok";
  const decisionTr =
    level === "bad"
      ? "DURDUR — UYUM ONAYINA SEVK"
      : level === "warn"
      ? "EK İNCELEME (EDD) GEREKLİ"
      : "ONAYLANABİLİR — DÜŞÜK RİSK";

  const hasTaxSignals = Boolean(compliance.fatca || compliance.crs);
  const documentTypeTr = classifyDocumentTypeTr(text, hasPaymentSignals, hasTaxSignals);

  const reasons = [];
  if (sanctionsHits.length) {
    reasons.push(
      `Resmi yaptırım/PEP listelerinde ${sanctionsHits.length} kişi/kurum eşleşmesi: ${sanctionsHits
        .slice(0, 3)
        .map((s) => `${s.name} (${s.topMatch?.list || s.riskLevel})`)
        .join(", ")}.`
    );
  }
  if (paymentAlerts.length) {
    reasons.push(`Ödeme/TBML kontrolünde ${paymentAlerts.length} uyarı tespit edildi.`);
  }
  if (compErrors.length) {
    reasons.push(`Belgedeki kimlik/uyum kodlarında ${compErrors.length} hata var.`);
  }
  if (compWarnings.length) {
    reasons.push(`Finansal kimlik veya vergi beyanında ${compWarnings.length} inceleme uyarısı bulunuyor.`);
  }
  if (advisory?.esrAssessment?.category === "CATEGORY_A") {
    reasons.push("Çevresel-Sosyal Risk Kategori A (yüksek etki) etkeni geçti.");
  }
  if (warning) {
    reasons.push(warning);
  }
  const whyTr = reasons.length
    ? reasons.join(" ")
    : `Belgedeki ${compliance.summary?.totalIdentifiersChecked || 0} finansal kimlik ve ${screenedEntities.length} isim tarandı${ocrUsed ? ` (Yerel OCR: ${ocrLanguage})` : ""}; kritik yaptırım veya format hatası bulunmadı.`;

  const actionStepsTr = [];
  if (sanctionsHits.length) actionStepsTr.push("Eşleşen kişi/kurumlar için Uyum Birimi onayı almadan işlem açmayın.");
  if (compErrors.length) actionStepsTr.push("Hatalı IBAN / VKN / LEI veya kimlik numaralarını müşteriden güncel belge ile teyit edin.");
  if (advisory?.uboDecision?.requiredDocuments?.length) {
    for (const d of advisory.uboDecision.requiredDocuments.slice(0, 3)) {
      actionStepsTr.push(`Belge iste: ${d}`);
    }
  }
  if (!actionStepsTr.length) {
    actionStepsTr.push("Bulunan finansal kimlikler ve isimler temiz; analist notunu vaka dosyasına ekleyebilirsiniz.");
  }

  const ids = compliance.identifiers || {};
  const idSummaryParts = [
    ...(ids.ibans || []).map((x) => `IBAN:${x.iban || x.raw || "-"} (${x.valid ? "Geçerli" : "HATALI"})`),
    ...(ids.vkns || []).map((x) => `VKN:${x.vkn || "-"} (${x.valid ? "Geçerli" : "HATALI"})`),
    ...(ids.tckns || []).map((x) => `TCKN:${x.masked || "-"} (${x.valid ? "Geçerli" : "HATALI"})`),
    ...(ids.leis || []).map((x) => `LEI:${x.lei || "-"} (${x.valid ? "Geçerli" : "HATALI"})`),
    ...(ids.bics || []).map((x) => `BIC:${x.bic || "-"}`),
    ...(ids.mersis || []).map((x) => `MERSİS:${x.masked || x.mersis || "-"} (${x.valid ? "Geçerli" : "HATALI"})`),
  ];

  const copyableMemoTr = [
    `TEPEGÖZ KURUMSAL UYUM — BELGE İNCELEME NOTU`,
    `Belge: ${filename} (${extracted.format.toUpperCase()}${ocrUsed ? ` · Yerel OCR:${ocrLanguage}` : ""}, SHA-256: ${extracted.sha256.slice(0, 16)}...)`,
    `Belge Türü: ${documentTypeTr}`,
    `Karar: ${decisionTr}`,
    `Özet: ${whyTr}`,
    `Çıkarılan Kimlikler (${idSummaryParts.length}): ${idSummaryParts.length ? idSummaryParts.join(" | ") : "Yok"}`,
    `Taranan İsimler (${screenedEntities.length}): ${screenedEntities.length ? screenedEntities.map((s) => `${s.name} [${s.riskLevel}]`).join(", ") : "İsim etiketi bulunamadı"}`,
    `Yapılacaklar: ${actionStepsTr.join(" ; ")}`,
  ].join("\n");

  return {
    ok: true,
    filename,
    format: extracted.format,
    sha256: extracted.sha256,
    byteLength: extracted.byteLength,
    documentTypeTr,
    ocrUsed,
    ocrPages,
    ocrLanguage,
    ocrLikelyNeeded,
    warning,
    extractedTextLength: text.length,
    extractedPreview: text.slice(0, 500),
    candidates: screenedEntities,
    compliance,
    payment,
    advisory,
    analystSummary: {
      level,
      decisionTr,
      whyTr,
      actionStepsTr,
      idSummaryParts,
      copyableMemoTr,
    },
  };
}

async function analyzeKycDocumentBundle(rawFiles, opts = {}) {
  if (!Array.isArray(rawFiles) || rawFiles.length === 0) {
    return { ok: false, code: "DOC_BUNDLE_EMPTY", error: "En az 1 belge gönderilmelidir." };
  }
  if (rawFiles.length > MAX_BUNDLE_FILES) {
    return {
      ok: false,
      code: "DOC_BUNDLE_LIMIT",
      error: `Tek pakette en fazla ${MAX_BUNDLE_FILES} belge incelenebilir.`,
    };
  }

  let estBytes = 0;
  for (const item of rawFiles) {
    if (!item || typeof item !== "object") continue;
    if (typeof item.contentBase64 === "string" && item.contentBase64.trim()) {
      const cleanB64 = item.contentBase64.replace(/^data:[^;]+;base64,/i, "").trim();
      estBytes += Math.ceil((cleanB64.length * 3) / 4);
    } else if (typeof item.textContent === "string") {
      estBytes += Buffer.byteLength(item.textContent, "utf8");
    }
  }
  if (estBytes > MAX_BUNDLE_TOTAL_BYTES) {
    return {
      ok: false,
      code: "DOC_BUNDLE_TOO_LARGE",
      error: `Belge paketi toplam boyutu en fazla ${Math.round(MAX_BUNDLE_TOTAL_BYTES / (1024 * 1024))} MB olabilir.`,
    };
  }

  const files = [];
  const failedFiles = [];
  const candMap = new Map();
  const idPartSet = new Set();
  const idSummaryParts = [];
  const complianceErrors = [];
  const complianceWarnings = [];
  const paymentAlerts = [];
  const actionStepSet = new Set();
  const actionStepsTr = [];
  let totalOcrPages = 0;
  let ocrCount = 0;
  let worstRank = 0; // 0 = ok, 1 = warn, 2 = bad

  for (const item of rawFiles) {
    const safeName = sanitizeFilename(item?.filename);
    let res;
    try {
      res = await analyzeKycDocument(item || {}, opts);
    } catch (err) {
      res = { ok: false, code: "DOC_PARSE_ERROR", error: err?.message || "Belge analiz hatası." };
    }

    if (!res || !res.ok) {
      failedFiles.push({
        filename: safeName,
        code: res?.code || "DOC_PARSE_ERROR",
        error: res?.error || "Belge çözümlenemedi.",
      });
      worstRank = Math.max(worstRank, 1);
      continue;
    }

    const docLevel = res.analystSummary?.level || "ok";
    const docRank = docLevel === "bad" ? 2 : docLevel === "warn" ? 1 : 0;
    worstRank = Math.max(worstRank, docRank);
    if (res.ocrUsed) {
      ocrCount += 1;
      totalOcrPages += Number(res.ocrPages || 1);
    }

    files.push({
      filename: res.filename,
      format: res.format,
      sha256: res.sha256,
      byteLength: res.byteLength,
      documentTypeTr: res.documentTypeTr,
      ocrUsed: Boolean(res.ocrUsed),
      ocrLanguage: res.ocrLanguage || null,
      level: docLevel,
      decisionTr: res.analystSummary?.decisionTr || "",
      whyTr: res.analystSummary?.whyTr || "",
      warning: res.warning || null,
    });

    for (const c of Array.isArray(res.candidates) ? res.candidates : []) {
      const key = String(c.name || "").trim().toLowerCase();
      if (!key) continue;
      const existing = candMap.get(key);
      if (!existing) {
        candMap.set(key, { ...c, sourceFiles: [res.filename] });
      } else {
        if (!existing.sourceFiles.includes(res.filename)) existing.sourceFiles.push(res.filename);
        if ((c.hitCount || 0) > (existing.hitCount || 0) || (c.highestScore || 0) > (existing.highestScore || 0)) {
          const sources = existing.sourceFiles;
          candMap.set(key, { ...c, sourceFiles: sources });
        }
      }
    }

    for (const part of Array.isArray(res.analystSummary?.idSummaryParts) ? res.analystSummary.idSummaryParts : []) {
      if (part && !idPartSet.has(part)) {
        idPartSet.add(part);
        idSummaryParts.push(part);
      }
    }
    for (const err of Array.isArray(res.compliance?.errors) ? res.compliance.errors : []) {
      complianceErrors.push({ file: res.filename, detail: typeof err === "string" ? err : err?.message || String(err) });
    }
    for (const warn of Array.isArray(res.compliance?.warnings) ? res.compliance.warnings : []) {
      complianceWarnings.push({ file: res.filename, detail: typeof warn === "string" ? warn : warn?.message || String(warn) });
    }
    for (const alert of Array.isArray(res.payment?.alerts) ? res.payment.alerts : []) {
      paymentAlerts.push({ ...alert, file: res.filename });
    }
    for (const step of Array.isArray(res.analystSummary?.actionStepsTr) ? res.analystSummary.actionStepsTr : []) {
      if (step && !actionStepSet.has(step)) {
        actionStepSet.add(step);
        actionStepsTr.push(step);
      }
    }
  }

  if (files.length === 0) {
    return {
      ok: false,
      code: failedFiles[0]?.code || "DOC_BUNDLE_FAILED",
      error: failedFiles[0]?.error || "Paketteki belgeler çözümlenemedi.",
      failedFiles,
    };
  }

  const level = worstRank >= 2 ? "bad" : worstRank === 1 ? "warn" : "ok";
  const decisionTr =
    level === "bad"
      ? "DURDUR — UYUM ONAYINA SEVK"
      : level === "warn"
      ? "EK İNCELEME (EDD) GEREKLİ"
      : "ONAYLANABİLİR — DÜŞÜK RİSK";

  const candidates = Array.from(candMap.values());
  const hits = candidates.filter((c) => c.hitCount > 0 || ["EXACT", "STRONG", "POSSIBLE"].includes(c.riskLevel));

  const whyParts = [
    `${files.length}/${rawFiles.length} belge tarandı`,
    ocrCount ? `Yerel OCR: ${ocrCount} belge (${totalOcrPages} sayfa)` : null,
    idSummaryParts.length ? `${idSummaryParts.length} tekil finansal kimlik` : null,
    hits.length ? `${hits.length} yaptırım/PEP eşleşmesi: ${hits.slice(0, 3).map((h) => h.name).join(", ")}` : "yaptırım eşleşmesi yok",
    paymentAlerts.length ? `${paymentAlerts.length} ödeme/TBML uyarısı` : null,
    complianceErrors.length ? `${complianceErrors.length} kimlik format hatası` : null,
    failedFiles.length ? `${failedFiles.length} belge açılamadı (${failedFiles.map((f) => f.filename).join(", ")})` : null,
  ].filter(Boolean);
  const whyTr = `${whyParts.join(" · ")}.`;

  if (failedFiles.length) {
    actionStepsTr.unshift(`Okunamayan veya engellenen belgeleri yeniden isteyin: ${failedFiles.map((f) => f.filename).join(", ")}.`);
  }

  const memoLines = [
    `TEPEGÖZ KURUMSAL UYUM — ÇOKLU BELGE PAKETİ NOTU`,
    `Karar: ${decisionTr}`,
    `Özet: ${whyTr}`,
    `Belgeler (${files.length}):`,
    ...files.map((f, idx) => `  ${idx + 1}. ${f.filename} (${f.documentTypeTr}) → ${f.decisionTr}`),
    ...(failedFiles.length ? [`Reddedilen/Okunamayanlar (${failedFiles.length}): ${failedFiles.map((f) => `${f.filename} [${f.code}]`).join(", ")}`] : []),
    `Çıkarılan Kimlikler (${idSummaryParts.length}): ${idSummaryParts.length ? idSummaryParts.join(" | ") : "Yok"}`,
    `Taranan İsimler (${candidates.length}): ${candidates.length ? candidates.map((s) => `${s.name} [${s.riskLevel}]`).join(", ") : "İsim etiketi bulunamadı"}`,
    `Yapılacaklar: ${actionStepsTr.join(" ; ")}`,
  ];

  return {
    ok: true,
    bundle: true,
    fileCount: rawFiles.length,
    succeededCount: files.length,
    failedCount: failedFiles.length,
    ocrCount,
    files,
    failedFiles,
    candidates,
    paymentAlerts,
    complianceErrors,
    complianceWarnings,
    analystSummary: {
      level,
      decisionTr,
      whyTr,
      actionStepsTr,
      idSummaryParts,
      copyableMemoTr: memoLines.join("\n"),
    },
  };
}

module.exports = {
  MAX_DOCUMENT_BYTES,
  MAX_DECOMPRESSED_BYTES,
  MAX_PDF_STREAM_DECOMPRESSED_BYTES,
  MAX_PDF_STREAMS,
  MAX_BASE64_LENGTH,
  MAX_BUNDLE_FILES,
  MAX_BUNDLE_TOTAL_BYTES,
  sanitizeFilename,
  buildMinimalWinrtEnv,
  detectImageFormat,
  runLocalWinrtOcr,
  extractTextFromBuffer,
  extractCandidateEntities,
  analyzeKycDocument,
  analyzeKycDocumentBundle,
};
