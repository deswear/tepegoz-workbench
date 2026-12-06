"use strict";

const { isIP } = require("net");
const { normalizeCountryCode, normalizeEntityName } = require("./aidd-sanctions");

const USER_AGENT = "Tepegoz-AIDD/6.1 (compliance-research@localhost)";
const DEFAULT_HTTP_TIMEOUT_MS = 8000;
const MAX_HTTP_BYTES = 2 * 1024 * 1024;
const MAX_GRAPH_DEPTH = 10;

const CONTROL_RIGHT_TAGS = new Set([
  "voting",
  "veto",
  "board_control",
  "control",
  "nominee",
  "trustee",
  "settlor",
  "protector",
  "golden_share",
]);

const SMO_ROLE_TAGS = new Set(["smo", "ceo", "director", "managing_director", "board_chair", "general_manager"]);

const NODE_KIND_ALIASES = Object.freeze({
  person: "person",
  individual: "person",
  gercek: "person",
  entity: "entity",
  company: "entity",
  corp: "entity",
  holding: "entity",
  tuzel: "entity",
  trust: "trust",
  vakif: "trust",
  foundation: "trust",
  state: "state",
  soe: "state",
  gov: "state",
});

const SECRECY_OFFSHORE_CODES = new Set([
  "VG", "KY", "PA", "SC", "BZ", "MH", "WS", "AI", "TC", "BM",
  "JE", "GG", "IM", "LI", "CY", "MT", "AE", "LU", "CH",
]);

function round2(n) {
  return Math.round((Number(n) || 0) * 100) / 100;
}

function makeNodeKey(label) {
  return normalizeEntityName(label, { stripSuffixes: false }) || String(label || "").trim().toLowerCase();
}

const MAX_REDIRECT_HOPS = 2;

function isPrivateOrLoopbackHost(hostname) {
  const host = String(hostname || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!host) return true;
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".arpa")
  ) {
    return true;
  }
  const ipVer = isIP(host);
  if (ipVer === 4) {
    const parts = host.split(".").map((n) => Number(n));
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (ipVer === 6) {
    const bare = host.split("%")[0];
    if (bare === "::" || bare === "::1") return true;
    if (/^(fc|fd)[0-9a-f]{2}:/i.test(bare)) return true;
    if (/^fe[89ab][0-9a-f]:/i.test(bare)) return true;
    if (bare.startsWith("::ffff:")) {
      const mapped = bare.slice(7);
      if (isIP(mapped) === 4) return isPrivateOrLoopbackHost(mapped);
    }
    return false;
  }
  return false;
}

function isSafePublicHttpsUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || "").trim());
    if (u.protocol !== "https:") return false;
    if (u.username || u.password) return false;
    if (isPrivateOrLoopbackHost(u.hostname)) return false;
    return true;
  } catch {
    return false;
  }
}

async function readResponseTextCapped(res, maxBytes = MAX_HTTP_BYTES) {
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
          const err = new Error("Yanit boyut limiti asildi.");
          err.code = "RESPONSE_TOO_LARGE";
          throw err;
        }
        chunks.push(buf);
      }
    } finally {
      try { reader.releaseLock(); } catch {}
    }
    return Buffer.concat(chunks, total).toString("utf8");
  }
  const text = typeof res?.text === "function" ? await res.text() : JSON.stringify(await res.json());
  if (Buffer.byteLength(text, "utf8") > maxBytes) {
    const err = new Error("Yanit boyut limiti asildi.");
    err.code = "RESPONSE_TOO_LARGE";
    throw err;
  }
  return text;
}

async function fetchJsonSafe(url, { fetchFn = globalThis.fetch, timeoutMs = DEFAULT_HTTP_TIMEOUT_MS, headers = {} } = {}) {
  if (typeof fetchFn !== "function") {
    return { ok: false, status: 0, error: "Fetch API kullanilamiyor." };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    let currentUrl = String(url || "").trim();
    let reqHeaders = {
      Accept: "application/json",
      "User-Agent": USER_AGENT,
      ...headers,
    };
    const initialOrigin = (() => {
      try { return new URL(currentUrl).origin; } catch { return ""; }
    })();

    let res = null;
    for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop += 1) {
      res = await fetchFn(currentUrl, {
        method: "GET",
        headers: reqHeaders,
        redirect: "manual",
        signal: controller.signal,
      });
      if (!res) {
        return { ok: false, status: 0, error: "HTTP 0" };
      }
      if (res.status >= 300 && res.status < 400) {
        const loc = typeof res.headers?.get === "function"
          ? res.headers.get("location")
          : (res.headers?.location || res.headers?.Location || "");
        if (!loc || hop >= MAX_REDIRECT_HOPS) {
          return { ok: false, status: Number(res.status || 0), error: `HTTP ${res.status}` };
        }
        let nextUrl = "";
        try {
          nextUrl = new URL(String(loc), currentUrl).href;
        } catch {
          return { ok: false, status: Number(res.status || 0), error: "Guvenlik: yonlendirme hedefi engellendi." };
        }
        if (!isSafePublicHttpsUrl(nextUrl)) {
          return { ok: false, status: Number(res.status || 0), error: "Guvenlik: yonlendirme hedefi engellendi." };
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
      break;
    }

    if (!res || !res.ok) {
      return { ok: false, status: Number(res?.status || 0), error: `HTTP ${res?.status || 0}` };
    }
    const text = await readResponseTextCapped(res, MAX_HTTP_BYTES);
    return { ok: true, status: res.status, data: JSON.parse(text) };
  } catch (err) {
    if (err && err.code === "RESPONSE_TOO_LARGE") {
      return { ok: false, status: 0, error: err.message };
    }
    return {
      ok: false,
      status: 0,
      error: err?.name === "AbortError" ? "Zaman asimi" : String(err?.message || "Ag hatasi"),
    };
  } finally {
    clearTimeout(timer);
  }
}

function parseParticipantToken(raw) {
  let text = String(raw || "").trim();
  let country = "";
  let kind = "unknown";
  let role = "";
  let isPublicListed = false;

  const metaMatch = text.match(/\[([^\]]+)\]\s*$/);
  if (metaMatch) {
    text = text.slice(0, metaMatch.index).trim();
    const parts = metaMatch[1].split(",").map((p) => p.trim()).filter(Boolean);
    for (const part of parts) {
      const lower = part.toLowerCase();
      if (lower === "listed" || lower === "public" || lower === "public_listed") {
        isPublicListed = true;
        if (kind === "unknown") kind = "entity";
      } else if (NODE_KIND_ALIASES[lower]) {
        kind = NODE_KIND_ALIASES[lower];
      } else if (/^[a-z]{2}$/i.test(part)) {
        country = part.toUpperCase();
      } else if (SMO_ROLE_TAGS.has(lower) || lower === "ubo" || lower === "beneficial_owner") {
        role = lower;
        if (kind === "unknown") kind = "person";
      } else if (!country && part.length > 2) {
        const mapped = normalizeCountryCode(part);
        if (/^[A-Z]{2}$/.test(mapped)) country = mapped;
        else role = role ? `${role}, ${part}` : part;
      } else {
        role = role ? `${role}, ${part}` : part;
      }
    }
  }

  return {
    label: text,
    country,
    kind,
    role,
    isPublicListed,
  };
}

function parseStructureText(structureText, targetName = "", targetCountry = "") {
  const lines = String(structureText || "").split(/\r?\n/);
  const nodeMap = new Map();
  const edges = [];
  const parseWarnings = [];

  const ensureNode = (info, isTargetHint = false) => {
    const cleanLabel = String(info.label || "").trim();
    if (!cleanLabel) return null;
    const key = makeNodeKey(cleanLabel);
    let node = nodeMap.get(key);
    if (!node) {
      node = {
        id: `n_${nodeMap.size + 1}`,
        key,
        label: cleanLabel,
        kind: info.kind && info.kind !== "unknown" ? info.kind : (isTargetHint ? "entity" : "unknown"),
        country: info.country || (isTargetHint ? normalizeCountryCode(targetCountry) : ""),
        role: info.role || "",
        isPublicListed: Boolean(info.isPublicListed),
        isTarget: Boolean(isTargetHint),
      };
      nodeMap.set(key, node);
    } else {
      if (info.kind && info.kind !== "unknown" && node.kind === "unknown") node.kind = info.kind;
      if (info.country && !node.country) node.country = info.country;
      if (info.role && !node.role) node.role = info.role;
      if (info.isPublicListed) node.isPublicListed = true;
      if (isTargetHint) node.isTarget = true;
    }
    return node;
  };

  if (targetName) {
    ensureNode({ label: targetName, kind: "entity", country: normalizeCountryCode(targetCountry) }, true);
  }

  lines.forEach((rawLine, lineIdx) => {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith("//")) return;

    const arrowMatch = line.match(/^(.*?)\s*(?:->|=>)\s*(.+)$/);
    if (!arrowMatch) {
      parseWarnings.push(`Satir ${lineIdx + 1}: '->' ayirici bulunamadi ("${line.slice(0, 60)}").`);
      return;
    }

    const leftRaw = arrowMatch[1].trim();
    let rightRaw = arrowMatch[2].trim();

    // Extract trailing control tags e.g. [voting, board_control]
    const controlRights = [];
    const trailMatch = rightRaw.match(/\[([^\]]+)\]\s*$/);
    if (trailMatch && rightRaw.indexOf(":") !== -1 && trailMatch.index > rightRaw.indexOf(":")) {
      const tags = trailMatch[1].split(",").map((t) => t.trim().toLowerCase()).filter(Boolean);
      for (const t of tags) controlRights.push(t);
      rightRaw = rightRaw.slice(0, trailMatch.index).trim();
    }

    // Extract percentage after last ':'
    let pct = 0;
    const colonIdx = rightRaw.lastIndexOf(":");
    if (colonIdx !== -1) {
      const pctPart = rightRaw.slice(colonIdx + 1).trim();
      const pctMatch = pctPart.match(/(\d+(?:[.,]\d+)?)\s*%?/);
      if (pctMatch) {
        pct = Math.max(0, Math.min(100, Number(pctMatch[1].replace(",", "."))));
        rightRaw = rightRaw.slice(0, colonIdx).trim();
      } else {
        parseWarnings.push(`Satir ${lineIdx + 1}: Yuzde okunamadi ("${pctPart}").`);
      }
    } else {
      parseWarnings.push(`Satir ${lineIdx + 1}: ': <oran>%' belirtilmedi; varsayilan %0 kontrol bagi kabul edildi.`);
    }

    const fromInfo = parseParticipantToken(leftRaw);
    const toInfo = parseParticipantToken(rightRaw);
    if (!fromInfo.label || !toInfo.label) {
      parseWarnings.push(`Satir ${lineIdx + 1}: Kaynak veya hedef dugum adi bos.`);
      return;
    }

    // Heuristic: if owner has SMO role or control rights and unknown kind, infer person only when role is personal
    if (fromInfo.kind === "unknown") {
      if (fromInfo.role && SMO_ROLE_TAGS.has(fromInfo.role.toLowerCase())) {
        fromInfo.kind = "person";
      } else if (/\b(ltd|limited|llc|inc|corp|gmbh|ag|sa|sarl|bv|nv|a\.s\.|holding|group|trust|foundation|bank|plc)\b/i.test(fromInfo.label)) {
        fromInfo.kind = "entity";
      }
    }
    if (toInfo.kind === "unknown") toInfo.kind = "entity";

    const targetKey = targetName ? makeNodeKey(targetName) : "";
    const fromNode = ensureNode(fromInfo, targetKey && makeNodeKey(fromInfo.label) === targetKey);
    const toNode = ensureNode(toInfo, targetKey && makeNodeKey(toInfo.label) === targetKey);

    if (fromNode && toNode) {
      edges.push({
        from: fromNode.id,
        to: toNode.id,
        fromLabel: fromNode.label,
        toLabel: toNode.label,
        pct: round2(pct),
        controlRights,
      });
    }
  });

  return {
    nodes: [...nodeMap.values()],
    edges,
    parseWarnings,
  };
}

function buildRegistryPivotLinks(companyName, country = "", lei = "") {
  const q = encodeURIComponent(String(companyName || "").trim());
  const c = normalizeCountryCode(country);
  const links = [
    {
      name: "GLEIF Global LEI Index",
      url: lei
        ? `https://search.gleif.org/#/record/${encodeURIComponent(lei)}`
        : `https://search.gleif.org/#/search/fulltextFilterId=LEIREC_FULLTEXT&currentPage=1&perPage=15&expertMode=false&q=${q}`,
      scope: "Global",
    },
    {
      name: "OpenOwnership Register",
      url: `https://www.openownership.org/en/search/?q=${q}`,
      scope: "Global UBO",
    },
    {
      name: "OpenSanctions Entity Search",
      url: `https://www.opensanctions.org/search/?q=${q}`,
      scope: "Sanctions & PEP",
    },
    {
      name: "SEC EDGAR Filings",
      url: `https://www.sec.gov/edgar/search/#/q=${q}`,
      scope: "US Public",
    },
    {
      name: "UK Companies House",
      url: `https://find-and-update.company-information.service.gov.uk/search/companies?q=${q}`,
      scope: "UK PSC/UBO",
    },
    {
      name: "EU Business Registers (BRIS)",
      url: `https://e-justice.europa.eu/489/EN/business_registers__search_for_a_company_in_the_eu`,
      scope: "EU",
    },
  ];
  if (!c || c === "TR") {
    links.unshift(
      {
        name: "MERSİS Ticaret Sicil",
        url: "https://mersis.ticaret.gov.tr/",
        scope: "TR Resmi",
      },
      {
        name: "Türkiye Ticaret Sicili Gazetesi (TTSG)",
        url: "https://www.ticaretsicil.gov.tr/",
        scope: "TR Resmi",
      }
    );
  }
  return links;
}

function extractGleifRecordSummary(item) {
  const attr = item?.attributes || {};
  const ent = attr.entity || {};
  const reg = attr.registration || {};
  return {
    lei: item?.id || attr.lei || "",
    legalName: ent.legalName?.name || "",
    status: ent.status || "",
    registrationStatus: reg.status || "",
    jurisdiction: normalizeCountryCode(ent.jurisdiction || ent.legalAddress?.country || ""),
    category: ent.category || "",
    legalFormCode: ent.legalForm?.id || "",
    legalAddress: [
      ...(ent.legalAddress?.addressLines || []),
      ent.legalAddress?.city,
      ent.legalAddress?.country,
    ].filter(Boolean).join(", "),
    headquartersAddress: [
      ...(ent.headquartersAddress?.addressLines || []),
      ent.headquartersAddress?.city,
      ent.headquartersAddress?.country,
    ].filter(Boolean).join(", "),
    registrationAuthorityId: ent.registeredAt?.id || "",
    registrationAuthorityEntityId: ent.registeredAs || "",
    nextRenewalDate: reg.nextRenewalDate || null,
  };
}

async function discoverCorporateRegistry(queryOrOpts, maybeOpts = {}) {
  const opts = typeof queryOrOpts === "string"
    ? { companyName: queryOrOpts, ...maybeOpts }
    : { ...(queryOrOpts || {}), ...maybeOpts };

  const companyName = String(opts.companyName || opts.query || "").trim();
  const leiInput = String(opts.lei || "").trim().toUpperCase();
  const country = normalizeCountryCode(opts.jurisdiction || opts.country || "");
  const fetchFn = opts.fetchFn || globalThis.fetch;
  const timeoutMs = Number(opts.timeoutMs) || DEFAULT_HTTP_TIMEOUT_MS;

  const registryNodes = [];
  const registryEdges = [];
  const sourcesQueried = [];
  const filings = [];
  let gleifPrimary = null;
  let gleifCandidates = [];

  // 1. GLEIF LEI lookup (zero-key public API)
  const validLei = /^[A-Z0-9]{20}$/.test(leiInput) ? leiInput : "";
  if (validLei || companyName) {
    const gleifUrl = validLei
      ? `https://api.gleif.org/api/v1/lei-records/${encodeURIComponent(validLei)}`
      : `https://api.gleif.org/api/v1/lei-records?filter[fulltext]=${encodeURIComponent(companyName)}&page[size]=5`;
    const gRes = await fetchJsonSafe(gleifUrl, { fetchFn, timeoutMs });
    sourcesQueried.push({ source: "GLEIF LEI", ok: gRes.ok, status: gRes.status, error: gRes.error || null });
    if (gRes.ok && gRes.data) {
      const rawItems = Array.isArray(gRes.data.data) ? gRes.data.data : (gRes.data.data ? [gRes.data.data] : []);
      gleifCandidates = rawItems.map(extractGleifRecordSummary).filter((x) => x.lei && x.legalName);
      if (gleifCandidates.length > 0) {
        // Prefer matching jurisdiction or closest name
        gleifPrimary = gleifCandidates.find((c) => country && c.jurisdiction === country) || gleifCandidates[0];
        registryNodes.push({
          label: gleifPrimary.legalName,
          kind: "entity",
          country: gleifPrimary.jurisdiction || country,
          lei: gleifPrimary.lei,
          status: gleifPrimary.status,
          isTarget: true,
        });

        const [dpRes, upRes, chRes] = await Promise.all([
          fetchJsonSafe(`https://api.gleif.org/api/v1/lei-records/${encodeURIComponent(gleifPrimary.lei)}/direct-parent`, { fetchFn, timeoutMs }),
          fetchJsonSafe(`https://api.gleif.org/api/v1/lei-records/${encodeURIComponent(gleifPrimary.lei)}/ultimate-parent`, { fetchFn, timeoutMs }),
          fetchJsonSafe(`https://api.gleif.org/api/v1/lei-records/${encodeURIComponent(gleifPrimary.lei)}/direct-children?page[size]=10`, { fetchFn, timeoutMs }),
        ]);

        const directParent = dpRes.ok && dpRes.data?.data ? extractGleifRecordSummary(dpRes.data.data) : null;
        const ultimateParent = upRes.ok && upRes.data?.data ? extractGleifRecordSummary(upRes.data.data) : null;
        const children = chRes.ok && Array.isArray(chRes.data?.data) ? chRes.data.data.map(extractGleifRecordSummary) : [];

        gleifPrimary.directParent = directParent;
        gleifPrimary.ultimateParent = ultimateParent;
        gleifPrimary.directChildrenCount = children.length;
        gleifPrimary.directChildren = children.slice(0, 10);

        if (directParent?.legalName) {
          registryNodes.push({
            label: directParent.legalName,
            kind: "entity",
            country: directParent.jurisdiction,
            lei: directParent.lei,
            role: "GLEIF Direct Parent",
          });
          registryEdges.push({
            fromLabel: directParent.legalName,
            toLabel: gleifPrimary.legalName,
            pct: 100, // GLEIF accounting consolidation relationship (exact % requires filing)
            inferredFromRegistry: true,
            controlRights: ["gleif_accounting_parent"],
          });
        }
        if (ultimateParent?.legalName && ultimateParent.lei !== directParent?.lei) {
          registryNodes.push({
            label: ultimateParent.legalName,
            kind: "entity",
            country: ultimateParent.jurisdiction,
            lei: ultimateParent.lei,
            role: "GLEIF Ultimate Parent",
          });
          if (directParent?.legalName) {
            registryEdges.push({
              fromLabel: ultimateParent.legalName,
              toLabel: directParent.legalName,
              pct: 100,
              inferredFromRegistry: true,
              controlRights: ["gleif_ultimate_parent"],
            });
          }
        }
      }
    }
  }

  // 2. SEC EDGAR Search (zero-key public filings, beneficial ownership SC 13D/13G)
  if (companyName && (!country || country === "US" || gleifPrimary?.jurisdiction === "US" || opts.includeSecEdgar !== false)) {
    const edgarUrl = `https://efts.sec.gov/LATEST/search-index?q=${encodeURIComponent(`"${companyName}"`)}&forms=10-K,20-F,SC%2013D,SC%2013G`;
    const eRes = await fetchJsonSafe(edgarUrl, {
      fetchFn,
      timeoutMs: Math.min(timeoutMs, 7000),
      headers: { "User-Agent": USER_AGENT },
    });
    sourcesQueried.push({ source: "SEC EDGAR", ok: eRes.ok, status: eRes.status, error: eRes.error || null });
    const hits = eRes.ok && Array.isArray(eRes.data?.hits?.hits) ? eRes.data.hits.hits : [];
    for (const h of hits.slice(0, 6)) {
      const src = h._source || {};
      filings.push({
        source: "SEC EDGAR",
        form: src.form || "",
        fileDate: src.file_date || "",
        entityName: (Array.isArray(src.display_names) ? src.display_names[0] : "") || "",
        cik: Array.isArray(src.ciks) ? src.ciks[0] : "",
      });
    }
  }

  // 3. Optional UK Companies House PSC (only if DPAPI-sealed key provided)
  if (companyName && opts.companiesHouseKey) {
    const authHeader = `Basic ${Buffer.from(`${opts.companiesHouseKey}:`).toString("base64")}`;
    const chSearchUrl = `https://api.company-information.service.gov.uk/search/companies?q=${encodeURIComponent(companyName)}&items_per_page=3`;
    const chRes = await fetchJsonSafe(chSearchUrl, {
      fetchFn,
      timeoutMs,
      headers: { Authorization: authHeader },
    });
    sourcesQueried.push({ source: "UK Companies House", ok: chRes.ok, status: chRes.status, error: chRes.error || null });
    const topCompany = chRes.ok && Array.isArray(chRes.data?.items) ? chRes.data.items[0] : null;
    if (topCompany?.company_number) {
      const pscUrl = `https://api.company-information.service.gov.uk/company/${encodeURIComponent(topCompany.company_number)}/persons-with-significant-control`;
      const pscRes = await fetchJsonSafe(pscUrl, {
        fetchFn,
        timeoutMs,
        headers: { Authorization: authHeader },
      });
      const targetName = gleifPrimary?.legalName || topCompany.title || companyName;
      registryNodes.push({
        label: targetName,
        kind: "entity",
        country: "GB",
        registrationNumber: topCompany.company_number,
        status: topCompany.company_status || "",
        isTarget: true,
      });
      const pscItems = pscRes.ok && Array.isArray(pscRes.data?.items) ? pscRes.data.items : [];
      for (const psc of pscItems) {
        if (psc.ceased_on) continue;
        const isPerson = String(psc.kind || "").includes("individual");
        const pscName = psc.name || "Unknown PSC";
        const natures = Array.isArray(psc.natures_of_control) ? psc.natures_of_control : [];
        let estPct = 25;
        if (natures.some((n) => n.includes("75-to-100"))) estPct = 75;
        else if (natures.some((n) => n.includes("50-to-75"))) estPct = 50;
        else if (natures.some((n) => n.includes("25-to-50"))) estPct = 25;
        const controlTags = [];
        if (natures.some((n) => n.includes("voting-rights"))) controlTags.push("voting");
        if (natures.some((n) => n.includes("right-to-appoint-and-remove-directors"))) controlTags.push("board_control");

        registryNodes.push({
          label: pscName,
          kind: isPerson ? "person" : "entity",
          country: normalizeCountryCode(psc.country_of_residence || psc.nationality || "GB"),
          role: "UK PSC",
        });
        registryEdges.push({
          fromLabel: pscName,
          toLabel: targetName,
          pct: estPct,
          inferredFromRegistry: true,
          controlRights: controlTags,
        });
      }
    }
  }

  return {
    ok: true,
    query: companyName || validLei,
    gleifPrimary,
    gleifCandidates: gleifCandidates.slice(0, 5),
    filings,
    registryNodes,
    registryEdges,
    sourcesQueried,
    pivotLinks: buildRegistryPivotLinks(companyName || gleifPrimary?.legalName || "", country, validLei || gleifPrimary?.lei || ""),
  };
}

function solveUboGraph({ target = {}, nodes = [], edges = [], thresholdPct = 25, sanctionsLookupFn = null } = {}) {
  const pctThreshold = Number.isFinite(Number(thresholdPct)) ? Math.max(1, Math.min(100, Number(thresholdPct))) : 25;

  // Build canonical node table
  const nodeById = new Map();
  const idByKey = new Map();

  const upsertNode = (raw, isTargetFlag = false) => {
    const label = String(raw?.label || raw?.name || raw?.id || "").trim();
    if (!label) return null;
    const key = makeNodeKey(label);
    let nodeId = raw?.id && nodeById.has(raw.id) ? raw.id : idByKey.get(key);
    if (!nodeId) {
      nodeId = raw?.id && !nodeById.has(raw.id) ? String(raw.id) : `n_${nodeById.size + 1}`;
      const rec = {
        id: nodeId,
        key,
        label,
        kind: NODE_KIND_ALIASES[String(raw?.kind || "").toLowerCase()] || (isTargetFlag ? "entity" : "unknown"),
        country: normalizeCountryCode(raw?.country || ""),
        role: String(raw?.role || "").trim(),
        lei: String(raw?.lei || "").trim(),
        status: String(raw?.status || "").trim(),
        isPublicListed: Boolean(raw?.isPublicListed),
        isTarget: Boolean(raw?.isTarget || isTargetFlag),
        sanctions: raw?.sanctions || null,
      };
      nodeById.set(nodeId, rec);
      idByKey.set(key, nodeId);
      return rec;
    }
    const existing = nodeById.get(nodeId);
    if (raw?.kind && existing.kind === "unknown") {
      existing.kind = NODE_KIND_ALIASES[String(raw.kind).toLowerCase()] || existing.kind;
    }
    if (raw?.country && !existing.country) existing.country = normalizeCountryCode(raw.country);
    if (raw?.role && !existing.role) existing.role = String(raw.role).trim();
    if (raw?.lei && !existing.lei) existing.lei = String(raw.lei).trim();
    if (raw?.status && !existing.status) existing.status = String(raw.status).trim();
    if (raw?.sanctions && !existing.sanctions) existing.sanctions = raw.sanctions;
    if (raw?.isPublicListed) existing.isPublicListed = true;
    if (isTargetFlag || raw?.isTarget) existing.isTarget = true;
    return existing;
  };

  let targetNode = null;
  if (target && (target.label || target.name)) {
    targetNode = upsertNode({ label: target.label || target.name, kind: "entity", country: target.country, lei: target.lei, isTarget: true }, true);
  }
  for (const n of nodes) {
    const rec = upsertNode(n);
    if (!targetNode && rec?.isTarget) targetNode = rec;
  }
  if (!targetNode && nodeById.size > 0) {
    targetNode = [...nodeById.values()][0];
    targetNode.isTarget = true;
  }

  // Normalize edges and deduplicate exact (from -> to) pairs
  const normalizedEdges = [];
  const edgePairSeen = new Map();
  for (const e of edges) {
    const fromNode = e.from && nodeById.has(e.from)
      ? nodeById.get(e.from)
      : upsertNode({ label: e.fromLabel || e.from });
    const toNode = e.to && nodeById.has(e.to)
      ? nodeById.get(e.to)
      : upsertNode({ label: e.toLabel || e.to });
    if (!fromNode || !toNode || fromNode.id === toNode.id) continue;

    const pairKey = `${fromNode.id}->${toNode.id}`;
    const pct = round2(Math.max(0, Math.min(100, Number(e.pct ?? e.percentage ?? 0))));
    const rights = Array.isArray(e.controlRights) ? e.controlRights.map((r) => String(r).toLowerCase()) : [];

    if (edgePairSeen.has(pairKey)) {
      const prev = edgePairSeen.get(pairKey);
      prev.pct = round2(Math.min(100, prev.pct + pct));
      prev.controlRights = [...new Set([...prev.controlRights, ...rights])];
      continue;
    }
    const edgeRec = {
      from: fromNode.id,
      to: toNode.id,
      fromLabel: fromNode.label,
      toLabel: toNode.label,
      pct,
      controlRights: [...new Set(rights)],
      inferredFromRegistry: Boolean(e.inferredFromRegistry),
    };
    edgePairSeen.set(pairKey, edgeRec);
    normalizedEdges.push(edgeRec);
  }

  // Adjacency lists
  const incomingByNode = new Map();
  const outgoingByNode = new Map();
  for (const id of nodeById.keys()) {
    incomingByNode.set(id, []);
    outgoingByNode.set(id, []);
  }
  for (const edge of normalizedEdges) {
    incomingByNode.get(edge.to)?.push(edge);
    outgoingByNode.get(edge.from)?.push(edge);
  }

  // Attach sanctions status per node if lookup fn supplied
  for (const node of nodeById.values()) {
    if (!node.sanctions && typeof sanctionsLookupFn === "function") {
      node.sanctions = sanctionsLookupFn(node) || null;
    }
  }

  // Compute paths from every ancestor node to target via reverse-DFS from target
  const effectiveByNode = new Map();
  const directByNode = new Map();
  const indirectByNode = new Map();
  const pathsByNode = new Map();
  const cycles = [];
  const cycleSet = new Set();
  let maxDepth = 0;

  if (targetNode) {
    const dfsUp = (currId, mult, depth, visitedSet, chainLabels) => {
      if (depth > MAX_GRAPH_DEPTH) return;
      const incoming = incomingByNode.get(currId) || [];
      for (const edge of incoming) {
        const ownerId = edge.from;
        if (visitedSet.has(ownerId)) {
          const cycleStr = `${edge.fromLabel} -> ${chainLabels.join(" -> ")}`;
          if (!cycleSet.has(cycleStr)) {
            cycleSet.add(cycleStr);
            cycles.push(cycleStr);
          }
          continue;
        }
        const nextMult = mult * (edge.pct / 100);
        const ownerNode = nodeById.get(ownerId);
        const nextChain = [ownerNode.label, ...chainLabels];
        const nextDepth = depth + 1;
        if (nextDepth > maxDepth) maxDepth = nextDepth;

        const contribPct = nextMult * 100;
        effectiveByNode.set(ownerId, (effectiveByNode.get(ownerId) || 0) + contribPct);
        if (nextDepth === 1) {
          directByNode.set(ownerId, (directByNode.get(ownerId) || 0) + edge.pct);
        } else {
          indirectByNode.set(ownerId, (indirectByNode.get(ownerId) || 0) + contribPct);
        }

        const pathText = `${nextChain.join(" -> ")} = ${round2(contribPct)}%`;
        if (!pathsByNode.has(ownerId)) pathsByNode.set(ownerId, []);
        pathsByNode.get(ownerId).push(pathText);

        visitedSet.add(ownerId);
        dfsUp(ownerId, nextMult, nextDepth, visitedSet, nextChain);
        visitedSet.delete(ownerId);
      }
    };

    const visited = new Set([targetNode.id]);
    dfsUp(targetNode.id, 1, 0, visited, [targetNode.label]);
  }

  // OFAC 50% Rule propagation (bottom-up across ownership tiers)
  const isDirectlyBlockedOfac = (node) => {
    const s = node?.sanctions;
    if (!s || !Array.isArray(s.matches) || s.matches.length === 0) return false;
    return s.matches.some((m) => Number(m.score) >= 85 && String(m.list || "").startsWith("OFAC"));
  };

  const directlyBlockedIds = new Set();
  for (const node of nodeById.values()) {
    if (isDirectlyBlockedOfac(node)) directlyBlockedIds.add(node.id);
  }

  const blocked50Ids = new Set(directlyBlockedIds);
  const ofac50Alerts = [];
  const alertByTarget = new Map();

  let changed = true;
  let iter = 0;
  while (changed && iter < 15) {
    changed = false;
    iter++;
    for (const node of nodeById.values()) {
      const incoming = incomingByNode.get(node.id) || [];
      if (!incoming.length) continue;
      let blockedDirectSum = 0;
      const blockedOwners = [];
      for (const edge of incoming) {
        if (blocked50Ids.has(edge.from)) {
          blockedDirectSum += edge.pct;
          const ownerNode = nodeById.get(edge.from);
          blockedOwners.push({
            name: ownerNode?.label || edge.fromLabel,
            pct: edge.pct,
            directOfac: directlyBlockedIds.has(edge.from),
          });
        }
      }
      // Also check aggregated effective ownership from directly blocked OFAC persons/entities into this node if it's the target
      let effectiveBlockedIntoTarget = 0;
      if (node.id === targetNode?.id) {
        for (const bId of directlyBlockedIds) {
          if (bId !== node.id) {
            effectiveBlockedIntoTarget += effectiveByNode.get(bId) || 0;
          }
        }
      }
      const peakBlockedPct = round2(Math.max(blockedDirectSum, effectiveBlockedIntoTarget));
      if (peakBlockedPct >= 50) {
        if (!blocked50Ids.has(node.id)) {
          blocked50Ids.add(node.id);
          changed = true;
        }
        if (!alertByTarget.has(node.id)) {
          const alert = {
            entityId: node.id,
            entity: node.label,
            aggregatedBlockedPct: peakBlockedPct,
            blockedOwners,
            rule: "OFAC_50_PERCENT_RULE",
            reason: `${node.label}, OFAC yaptırımlı sahip(ler) tarafından toplam %${peakBlockedPct} (>= %50) oranında kontrol edildiği için OFAC 50% Kuralı kapsamında blokeli sayılır.`,
          };
          alertByTarget.set(node.id, alert);
          ofac50Alerts.push(alert);
        }
      }
    }
  }

  // Ownership gaps & opacity analysis
  const ownershipGaps = [];
  const controlHolders = [];
  const offshoreNodesInChain = [];
  let nomineeDetected = false;

  for (const node of nodeById.values()) {
    if (SECRECY_OFFSHORE_CODES.has(node.country)) {
      offshoreNodesInChain.push({ id: node.id, label: node.label, country: node.country });
    }
    const incoming = incomingByNode.get(node.id) || [];
    if ((node.kind === "entity" || node.kind === "trust" || node.isTarget) && incoming.length > 0 && !node.isPublicListed) {
      const sumIn = round2(incoming.reduce((acc, e) => acc + e.pct, 0));
      if (sumIn > 0 && sumIn < 95) {
        ownershipGaps.push({
          entityId: node.id,
          entity: node.label,
          accountedPct: sumIn,
          unaccountedPct: round2(100 - sumIn),
        });
      }
    }
    const outgoing = outgoingByNode.get(node.id) || [];
    for (const edge of outgoing) {
      if (edge.controlRights.includes("nominee")) nomineeDetected = true;
      if (edge.controlRights.some((r) => CONTROL_RIGHT_TAGS.has(r))) {
        controlHolders.push({
          nodeId: node.id,
          label: node.label,
          kind: node.kind,
          targetLabel: edge.toLabel,
          controlRights: edge.controlRights,
        });
      }
    }
  }

  // Build UBO candidates & SMO fallback
  const ownershipWaterfall = [];
  const ubos = [];
  const smoCandidates = [];

  for (const node of nodeById.values()) {
    if (targetNode && node.id === targetNode.id) continue;
    const effectivePct = round2(Math.min(100, effectiveByNode.get(node.id) || 0));
    const directPct = round2(Math.min(100, directByNode.get(node.id) || 0));
    const indirectPct = round2(Math.min(100, indirectByNode.get(node.id) || 0));
    const hasControlEdge = controlHolders.some((c) => c.nodeId === node.id);
    const hasSmoRole = node.role && [...SMO_ROLE_TAGS].some((t) => node.role.toLowerCase().includes(t));

    const entry = {
      id: node.id,
      label: node.label,
      kind: node.kind,
      country: node.country,
      role: node.role,
      directPct,
      indirectPct,
      effectivePct,
      paths: pathsByNode.get(node.id) || [],
      hasControlRights: hasControlEdge,
      directlySanctioned: directlyBlockedIds.has(node.id),
      blockedByOfac50Rule: blocked50Ids.has(node.id) && !directlyBlockedIds.has(node.id),
      sanctionsRisk: node.sanctions?.riskLevel || "CLEAR",
      sanctionsScore: node.sanctions?.highestScore || 0,
    };
    ownershipWaterfall.push(entry);

    if (node.kind === "person" || (node.kind === "unknown" && hasControlEdge)) {
      if (effectivePct >= pctThreshold) {
        ubos.push({
          ...entry,
          basis: "UBO_BY_EQUITY",
          basisDetail: `%${effectivePct} efektif pay (>= %${pctThreshold} eşik)`,
        });
      } else if (hasControlEdge) {
        ubos.push({
          ...entry,
          basis: "UBO_BY_CONTROL",
          basisDetail: `Pay %${effectivePct} olsa da etkin kontrol hakları tespit edildi`,
        });
      }
    }
    if (hasSmoRole) {
      smoCandidates.push(entry);
    }
  }

  ownershipWaterfall.sort((a, b) => b.effectivePct - a.effectivePct || a.label.localeCompare(b.label));
  ubos.sort((a, b) => b.effectivePct - a.effectivePct || a.label.localeCompare(b.label));

  // Moody's Orbis Multi-Threshold GUO Summary (GUO-50 / GUO-25 / GUO-10 + Public Listed Stop Nodes)
  const publicListedStopNodes = [...nodeById.values()]
    .filter((n) => n.isPublicListed)
    .map((n) => ({
      id: n.id,
      label: n.label,
      country: n.country,
      effectivePct: n.id === targetNode?.id ? 100 : round2(Math.min(100, effectiveByNode.get(n.id) || 0)),
    }));
  const isTopOrPerson = (entry) => {
    const n = nodeById.get(entry.id);
    const hasParents = (incomingByNode.get(entry.id) || []).length > 0;
    return entry.kind === "person" || n?.isPublicListed || !hasParents;
  };
  const guoCandidates = ownershipWaterfall.filter(isTopOrPerson);
  const guoSummary = {
    guo50: guoCandidates.filter((c) => c.effectivePct >= 50),
    guo25: guoCandidates.filter((c) => c.effectivePct >= 25),
    guo10: guoCandidates.filter((c) => c.effectivePct >= 10),
    publicListedStopNodes,
  };

  const hasListedExemption = Boolean(targetNode?.isPublicListed) || publicListedStopNodes.some((p) => p.effectivePct >= 25);
  const smoFallbackRequired = ubos.length === 0 && !hasListedExemption;

  // Opacity score (0..100)
  let opacityScore = 0;
  if (maxDepth >= 3) opacityScore += Math.min(28, (maxDepth - 2) * 12);
  if (ownershipGaps.length > 0) {
    const maxGap = Math.max(...ownershipGaps.map((g) => g.unaccountedPct));
    opacityScore += Math.min(28, Math.round(maxGap * 0.35));
  }
  if (offshoreNodesInChain.length > 0) opacityScore += Math.min(24, offshoreNodesInChain.length * 10);
  if (cycles.length > 0) opacityScore += 25;
  if (nomineeDetected) opacityScore += 18;
  if (smoFallbackRequired && targetNode && !targetNode.isPublicListed) opacityScore += 15;
  if (normalizedEdges.length === 0 && targetNode && !targetNode.isPublicListed && !hasListedExemption) opacityScore = Math.max(opacityScore, 42);
  opacityScore = Math.max(0, Math.min(100, opacityScore));

  return {
    ok: true,
    target: targetNode ? {
      id: targetNode.id,
      label: targetNode.label,
      country: targetNode.country,
      lei: targetNode.lei,
      status: targetNode.status,
      isPublicListed: Boolean(targetNode.isPublicListed),
      directlySanctioned: directlyBlockedIds.has(targetNode.id),
      blockedByOfac50Rule: blocked50Ids.has(targetNode.id) && !directlyBlockedIds.has(targetNode.id),
    } : null,
    thresholdPct: pctThreshold,
    nodeCount: nodeById.size,
    edgeCount: normalizedEdges.length,
    maxDepth,
    nodes: [...nodeById.values()].map((n) => ({
      ...n,
      effectivePct: n.id === targetNode?.id ? 100 : round2(Math.min(100, effectiveByNode.get(n.id) || 0)),
      directlySanctioned: directlyBlockedIds.has(n.id),
      blockedByOfac50Rule: blocked50Ids.has(n.id) && !directlyBlockedIds.has(n.id),
    })),
    edges: normalizedEdges,
    ownershipWaterfall,
    ubos,
    guoSummary,
    hasListedExemption,
    smoFallbackRequired,
    smoCandidates,
    ofac50Triggered: ofac50Alerts.length > 0,
    ofac50Alerts,
    ownershipGaps,
    cycles,
    offshoreNodesInChain,
    nomineeDetected,
    opacityScore,
  };
}

function buildBodsExport(uboResult) {
  if (!uboResult || !Array.isArray(uboResult.nodes)) return [];
  const statements = [];
  const statementIdByNodeId = new Map();
  const ts = new Date().toISOString();

  for (const n of uboResult.nodes) {
    const sid = `bods-stmt-${n.id}`;
    statementIdByNodeId.set(n.id, sid);
    if (n.kind === "person") {
      statements.push({
        statementID: sid,
        statementType: "personStatement",
        statementDate: ts,
        personType: "knownPerson",
        names: [{ fullName: n.label }],
        nationalities: n.country ? [{ code: n.country }] : [],
      });
    } else {
      statements.push({
        statementID: sid,
        statementType: "entityStatement",
        statementDate: ts,
        entityType: n.isPublicListed ? "registeredEntityListed" : (n.kind === "trust" ? "arrangement" : "registeredEntity"),
        name: n.label,
        incorporatedInJurisdiction: n.country ? { code: n.country } : undefined,
        identifiers: n.lei ? [{ id: n.lei, schemeName: "GLEIF LEI" }] : [],
      });
    }
  }

  (uboResult.edges || []).forEach((e, idx) => {
    const subjectSid = statementIdByNodeId.get(e.to);
    const partySid = statementIdByNodeId.get(e.from);
    if (!subjectSid || !partySid) return;
    const interests = [{ type: "shareholding", share: { exact: e.pct } }];
    if (Array.isArray(e.controlRights)) {
      if (e.controlRights.includes("voting")) interests.push({ type: "votingRights" });
      if (e.controlRights.includes("board_control")) interests.push({ type: "appointmentOfBoard" });
    }
    statements.push({
      statementID: `bods-rel-${idx + 1}`,
      statementType: "ownershipOrControlStatement",
      statementDate: ts,
      subject: { describedByEntityStatement: subjectSid },
      interestedParty: uboResult.nodes.find((x) => x.id === e.from)?.kind === "person"
        ? { describedByPersonStatement: partySid }
        : { describedByEntityStatement: partySid },
      interests,
    });
  });

  return statements;
}

module.exports = {
  SECRECY_OFFSHORE_CODES,
  isSafePublicHttpsUrl,
  fetchJsonSafe,
  parseStructureText,
  buildRegistryPivotLinks,
  discoverCorporateRegistry,
  solveUboGraph,
  buildBodsExport,
  _makeNodeKey: makeNodeKey,
};
