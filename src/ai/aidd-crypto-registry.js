/**
 * TEPEGÖZ AIDD (M26) — Multi-Hop On-Chain Crypto Taint Tracer (BTC / ETH / TRX)
 * & Live Corporate Registry Auto-UBO Tree Resolver (GLEIF / SEC EDGAR).
 *
 * Zero external dependencies (Node >=22 built-ins only).
 * - Strict outbound HTTPS host allowlist (ALLOWED_PUBLIC_HOSTS -> EXTERNAL_HOST_BLOCKED)
 * - Strict timeouts (2..15s) & 1 MB max response cap
 * - Injectable fetchImpl / _setFetchImplForTests for 100% deterministic offline unit tests
 */

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const aiddSanctions = require("./aidd-sanctions");
const aiddPhonetics = require("./aidd-phonetics");
const aiddUbo = require("./aidd-ubo");
const aiddExport = require("./aidd-export");
const { validateLei } = require("./aidd-identifiers-fatca-crs");

const MAX_RESPONSE_BYTES = 1024 * 1024; // 1 MB
const USER_AGENT = "TEPEGOZ-AIDD/6.2 (compliance-research@tepegoz.local)";

const ALLOWED_PUBLIC_HOSTS = new Set([
  "blockstream.info",
  "mempool.space",
  "eth.blockscout.com",
  "api.trongrid.io",
  "api.gleif.org",
  "data.sec.gov",
  "efts.sec.gov",
]);

// Verified public US Treasury OFAC SDN sanctioned crypto seed wallets (zero private PII)
const PUBLIC_SANCTIONED_WALLETS = {
  "0x8589427373d6d84e98730d7795d8f6f8731fda16": { label: "Tornado Cash Router", list: "OFAC_SDN", category: "MIXER_SANCTIONED" },
  "0x722122df12d4e14e13ac3b6895a86e84145b6967": { label: "Tornado Cash Proxy", list: "OFAC_SDN", category: "MIXER_SANCTIONED" },
  "0xd90e2f925da726b50c4ed8d0fb90ad053324f31b": { label: "Tornado Cash Router v2", list: "OFAC_SDN", category: "MIXER_SANCTIONED" },
  "0x910cbd523d972eb0a6f4cae4618ad62622b39dbf": { label: "Tornado Cash 10 ETH Pool", list: "OFAC_SDN", category: "MIXER_SANCTIONED" },
  "0xa160cdab225685da1d56aa342ad8841c3b53f291": { label: "Tornado Cash 100 ETH Pool", list: "OFAC_SDN", category: "MIXER_SANCTIONED" },
  "0x47ce0c6ed5b0ce3d3a51fdb1c52dc66a7c3c2936": { label: "Tornado Cash 1 ETH Pool", list: "OFAC_SDN", category: "MIXER_SANCTIONED" },
  "0x098b716b8aaf21512996dc57eb0615e2383e2f96": { label: "Lazarus Group (DPRK)", list: "OFAC_SDN", category: "CYBER_SANCTIONED" },
  "0x6f1ca141a28907f78ebaa64fb83a9088b02a8352": { label: "Garantex Exchange", list: "OFAC_SDN", category: "EXCHANGE_SANCTIONED" },
  "bc1q2s3rjwvam9dt2ftt4sqxqjf3twav0gdx0k0q2etxflx38c3x8tnssdmnjq": { label: "Sinbad.io Mixer", list: "OFAC_SDN", category: "MIXER_SANCTIONED" },
  "12qtd5bfwrsdnsazy76uve1xycgntojh9h": { label: "Hydra Market / Blender", list: "OFAC_SDN", category: "MIXER_SANCTIONED" },
  "tnvakwqzau7xl9bcnvlmf9kseqkwes4ug8": { label: "Garantex TRON Wallet", list: "OFAC_SDN", category: "EXCHANGE_SANCTIONED" },
};

const BTC_BECH32_RE = /^(?:bc1)[a-z0-9]{25,62}$/;
const BTC_LEGACY_RE = /^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$/;
const ETH_ADDR_RE = /^0x[a-fA-F0-9]{40}$/;
const TRX_ADDR_RE = /^T[1-9A-HJ-NP-Za-km-z]{33}$/;

let _fetchImplOverride = null;
let _cachedSanctionsWalletMap = null;
let _cachedSanctionsCacheKey = "";

const REGISTRY_CACHE_TTL_MS = 10 * 60 * 1000;
const REGISTRY_CACHE_MAX = 64;
const _registryTreeCache = new Map();

function _clearRegistryCacheForTests() {
  _registryTreeCache.clear();
}

function _makeRegistryCacheKey({ rawLei, companyName, rawCik, maxDepth, includeChildren, includeSecEdgar, lang }) {
  return [
    rawLei || "",
    String(companyName || "").trim().toLowerCase(),
    rawCik || "",
    Number(maxDepth) || 3,
    includeChildren ? "1" : "0",
    includeSecEdgar ? "1" : "0",
    String(lang || "tr").toLowerCase(),
  ].join("|");
}

function _makeError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function _cleanSecDisplayName(raw) {
  const s = String(raw || "").trim();
  const cikStrip = s.replace(/\(\s*CIK\s+\d+\s*\)/gi, " ").trim();
  const tickerMatch = cikStrip.match(/\(\s*([A-Z0-9.-]{1,6})\s*\)/);
  const ticker = tickerMatch ? tickerMatch[1].toUpperCase() : "";
  const cleanName = cikStrip
    .replace(/\(\s*[A-Z0-9.-]{1,6}\s*\)/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return { cleanName, ticker };
}

function _setFetchImplForTests(fn) {
  _fetchImplOverride = typeof fn === "function" ? fn : null;
}

function detectCryptoAddress(raw) {
  const s = String(raw ?? "").trim();
  if (!s || s.length > 100 || /\s/.test(s)) {
    return { valid: false, chain: null, normalized: "", format: "INVALID" };
  }
  if (ETH_ADDR_RE.test(s)) {
    return { valid: true, chain: "ETH", normalized: s.toLowerCase(), format: "ERC20_HEX" };
  }
  if (BTC_BECH32_RE.test(s.toLowerCase())) {
    return { valid: true, chain: "BTC", normalized: s.toLowerCase(), format: "BTC_BECH32" };
  }
  if (BTC_LEGACY_RE.test(s)) {
    return { valid: true, chain: "BTC", normalized: s, format: s.startsWith("3") ? "BTC_P2SH" : "BTC_P2PKH" };
  }
  if (TRX_ADDR_RE.test(s)) {
    return { valid: true, chain: "TRX", normalized: s, format: "TRX_BASE58" };
  }
  return { valid: false, chain: null, normalized: "", format: "INVALID" };
}

async function safeAllowlistedFetch(rawUrl, opts = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || "").trim());
  } catch {
    throw _makeError("EXTERNAL_HOST_BLOCKED", `Geçersiz harici URL reddedildi: ${String(rawUrl || "").slice(0, 80)}`);
  }

  const host = parsed.hostname.toLowerCase();
  if (parsed.protocol !== "https:" || !ALLOWED_PUBLIC_HOSTS.has(host)) {
    throw _makeError(
      "EXTERNAL_HOST_BLOCKED",
      `SSRF güvenlik politikası: yalnızca izinli HTTPS kamu kayıtlarına erişilebilir (engellenen: ${parsed.protocol}//${host}).`
    );
  }

  const fetchFn = typeof opts.fetchImpl === "function" ? opts.fetchImpl : (_fetchImplOverride || globalThis.fetch);
  if (typeof fetchFn !== "function") {
    throw _makeError("EXTERNAL_HOST_BLOCKED", "HTTP fetch istemcisi kullanılamıyor.");
  }

  const timeoutMs = Math.max(2000, Math.min(15000, Number(opts.timeoutMs) || 8000));
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetchFn(parsed.href, {
      method: "GET",
      redirect: "error",
      signal: controller.signal,
      headers: {
        "User-Agent": USER_AGENT,
        Accept: "application/json",
        ...(opts.headers || {}),
      },
    });

    const text = typeof res.text === "function"
      ? await res.text()
      : (typeof res.json === "function" ? JSON.stringify(await res.json()) : "");

    if (Buffer.byteLength(text, "utf8") > MAX_RESPONSE_BYTES) {
      throw _makeError("EXTERNAL_HOST_BLOCKED", `Harici yanıt 1 MB sınırını aştı (${host}).`);
    }

    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = null;
    }

    return {
      ok: Boolean(res.ok),
      status: Number(res.status || (res.ok ? 200 : 500)),
      json,
      text,
    };
  } finally {
    clearTimeout(timer);
  }
}

function _buildSanctionedWalletMap(opts = {}) {
  const map = new Map();
  for (const [k, v] of Object.entries(PUBLIC_SANCTIONED_WALLETS)) {
    map.set(k.toLowerCase(), { ...v, address: k });
  }

  // Optional caller-supplied extra sanctioned wallets
  if (opts.extraSanctionedWallets && typeof opts.extraSanctionedWallets === "object") {
    if (Array.isArray(opts.extraSanctionedWallets)) {
      for (const w of opts.extraSanctionedWallets) {
        if (typeof w === "string" && w.trim()) {
          map.set(w.trim().toLowerCase(), { label: "Watchman Custom Sanctioned Wallet", list: "WATCHMAN", category: "SANCTIONED", address: w.trim() });
        } else if (w && typeof w === "object" && w.address) {
          map.set(String(w.address).trim().toLowerCase(), {
            label: String(w.label || "Sanctioned Wallet"),
            list: String(w.list || "OFAC_SDN"),
            category: String(w.category || "SANCTIONED"),
            address: String(w.address).trim(),
          });
        }
      }
    } else {
      for (const [addr, meta] of Object.entries(opts.extraSanctionedWallets)) {
        map.set(addr.trim().toLowerCase(), typeof meta === "string"
          ? { label: meta, list: "OFAC_SDN", category: "SANCTIONED", address: addr.trim() }
          : { label: meta?.label || "Sanctioned Wallet", list: meta?.list || "OFAC_SDN", category: meta?.category || "SANCTIONED", address: addr.trim() });
      }
    }
  }

  // Merge Watchman crypto addresses from passed records or cached local sanctions file
  const addRecords = (recs) => {
    for (const r of recs) {
      if (!r || !Array.isArray(r.cryptoAddresses)) continue;
      for (const addr of r.cryptoAddresses) {
        const clean = String(addr || "").trim();
        if (!clean) continue;
        const key = clean.toLowerCase();
        if (!map.has(key)) {
          map.set(key, {
            label: String(r.displayName || r.name || "OFAC Watchman Entity"),
            list: String(r.list || "OFAC_SDN"),
            category: (Array.isArray(r.categories) && r.categories[0]) || "SANCTIONED",
            recordId: r.id || "",
            address: clean,
          });
        }
      }
    }
  };

  if (Array.isArray(opts.records)) {
    addRecords(opts.records);
  } else if (opts.dataDir || process.env.ARGUS_DATA_DIR || process.env.NODE_ENV !== "test") {
    try {
      const cachePath = path.join(aiddSanctions.resolveDataDir(opts.dataDir), "aidd-sanctions-cache.json");
      if (fs.existsSync(cachePath)) {
        const st = fs.statSync(cachePath);
        const key = `${cachePath}:${st.size}:${st.mtimeMs}`;
        if (_cachedSanctionsCacheKey !== key) {
          const parsed = JSON.parse(fs.readFileSync(cachePath, "utf8"));
          const fresh = new Map();
          for (const r of (parsed?.records || [])) {
            if (!r || !Array.isArray(r.cryptoAddresses) || !r.cryptoAddresses.length) continue;
            for (const addr of r.cryptoAddresses) {
              const clean = String(addr || "").trim();
              if (clean) {
                fresh.set(clean.toLowerCase(), {
                  label: String(r.displayName || r.name || "OFAC Watchman Entity"),
                  list: String(r.list || "OFAC_SDN"),
                  category: (Array.isArray(r.categories) && r.categories[0]) || "SANCTIONED",
                  recordId: r.id || "",
                  address: clean,
                });
              }
            }
          }
          _cachedSanctionsWalletMap = fresh;
          _cachedSanctionsCacheKey = key;
        }
        if (_cachedSanctionsWalletMap) {
          for (const [k, v] of _cachedSanctionsWalletMap.entries()) {
            if (!map.has(k)) map.set(k, v);
          }
        }
      }
    } catch {
      // ignore missing/unreadable local sanctions cache
    }
  }

  return map;
}

async function _fetchCounterparties(chain, address, opts) {
  const counterparties = new Map(); // normalizedKey -> { address, txCount, direction, sampleTxHash }
  const sourcesUsed = [];
  const warnings = [];
  let txsInspected = 0;

  const recordNeighbor = (rawAddr, direction, txHash = "") => {
    const det = detectCryptoAddress(rawAddr);
    if (!det.valid || det.chain !== chain) return;
    if (det.normalized.toLowerCase() === address.toLowerCase()) return;
    const key = det.normalized.toLowerCase();
    const cur = counterparties.get(key) || { address: det.normalized, txCount: 0, direction, sampleTxHash: txHash };
    cur.txCount += 1;
    if (cur.direction !== direction) cur.direction = "BOTH";
    if (!cur.sampleTxHash && txHash) cur.sampleTxHash = txHash;
    counterparties.set(key, cur);
  };

  if (chain === "BTC") {
    const urls = [
      { src: "blockstream.info", url: `https://blockstream.info/api/address/${encodeURIComponent(address)}/txs` },
      { src: "mempool.space", url: `https://mempool.space/api/address/${encodeURIComponent(address)}/txs` },
    ];
    let fetched = false;
    for (const u of urls) {
      try {
        const res = await safeAllowlistedFetch(u.url, opts);
        if (res.ok && Array.isArray(res.json)) {
          sourcesUsed.push(u.src);
          fetched = true;
          const txs = res.json.slice(0, 25);
          txsInspected += txs.length;
          for (const tx of txs) {
            const txid = String(tx?.txid || "");
            const inAddrs = (tx?.vin || []).map((v) => v?.prevout?.scriptpubkey_address).filter(Boolean);
            const outAddrs = (tx?.vout || []).map((v) => v?.scriptpubkey_address).filter(Boolean);
            const selfIsSender = inAddrs.some((a) => String(a).toLowerCase() === address.toLowerCase());
            if (selfIsSender) {
              for (const oa of outAddrs) recordNeighbor(oa, "OUT", txid);
            } else {
              for (const ia of inAddrs) recordNeighbor(ia, "IN", txid);
            }
          }
          break;
        }
      } catch (err) {
        if (err.code === "EXTERNAL_HOST_BLOCKED") throw err;
        warnings.push(`${u.src}: ${err.message}`);
      }
    }
    if (!fetched && warnings.length === 0) warnings.push("BTC explorer yanıt vermedi.");
  } else if (chain === "ETH") {
    const url = `https://eth.blockscout.com/api/v2/addresses/${encodeURIComponent(address)}/transactions`;
    try {
      const res = await safeAllowlistedFetch(url, opts);
      if (res.ok && res.json) {
        sourcesUsed.push("eth.blockscout.com");
        const items = Array.isArray(res.json.items) ? res.json.items : (Array.isArray(res.json) ? res.json : []);
        const txs = items.slice(0, 25);
        txsInspected += txs.length;
        for (const tx of txs) {
          const hash = String(tx?.hash || tx?.txid || "");
          const from = typeof tx?.from === "string" ? tx.from : tx?.from?.hash;
          const to = typeof tx?.to === "string" ? tx.to : tx?.to?.hash;
          if (from && String(from).toLowerCase() === address.toLowerCase() && to) {
            recordNeighbor(to, "OUT", hash);
          } else if (to && String(to).toLowerCase() === address.toLowerCase() && from) {
            recordNeighbor(from, "IN", hash);
          } else {
            if (from) recordNeighbor(from, "IN", hash);
            if (to) recordNeighbor(to, "OUT", hash);
          }
        }
      } else {
        warnings.push(`eth.blockscout.com HTTP ${res.status}`);
      }
    } catch (err) {
      if (err.code === "EXTERNAL_HOST_BLOCKED") throw err;
      warnings.push(`eth.blockscout.com: ${err.message}`);
    }
  } else if (chain === "TRX") {
    const url = `https://api.trongrid.io/v1/accounts/${encodeURIComponent(address)}/transactions?limit=20`;
    try {
      const res = await safeAllowlistedFetch(url, opts);
      if (res.ok && res.json) {
        sourcesUsed.push("api.trongrid.io");
        const items = Array.isArray(res.json.data) ? res.json.data : (Array.isArray(res.json) ? res.json : []);
        const txs = items.slice(0, 20);
        txsInspected += txs.length;
        for (const tx of txs) {
          const txid = String(tx?.txID || tx?.hash || "");
          const val = tx?.raw_data?.contract?.[0]?.parameter?.value || {};
          const from = tx?.from || val.owner_address || "";
          const to = tx?.to || val.to_address || "";
          if (from && String(from).toLowerCase() === address.toLowerCase() && to) {
            recordNeighbor(to, "OUT", txid);
          } else if (to && String(to).toLowerCase() === address.toLowerCase() && from) {
            recordNeighbor(from, "IN", txid);
          }
        }
      } else {
        warnings.push(`api.trongrid.io HTTP ${res.status}`);
      }
    } catch (err) {
      if (err.code === "EXTERNAL_HOST_BLOCKED") throw err;
      warnings.push(`api.trongrid.io: ${err.message}`);
    }
  }

  return {
    neighbors: [...counterparties.values()].sort((a, b) => b.txCount - a.txCount),
    txsInspected,
    sourcesUsed,
    warnings,
  };
}

async function traceCryptoExposure(rawAddress, opts = {}) {
  const det = detectCryptoAddress(rawAddress);
  if (!det.valid) {
    throw _makeError(
      "CRYPTO_INVALID_ADDRESS",
      "Geçersiz kripto cüzdan adresi (desteklenenler: BTC bc1/1/3, ETH 0x..., TRX T...)."
    );
  }

  const maxHops = Math.max(0, Math.min(2, Number.isFinite(Number(opts.maxHops)) ? Number(opts.maxHops) : 2));
  const maxNeighborsPerHop = Math.max(1, Math.min(15, Number(opts.maxNeighborsPerHop) || 10));
  const walletMap = _buildSanctionedWalletMap(opts);

  const rootAddr = det.normalized;
  const rootKey = rootAddr.toLowerCase();
  const tracedAt = new Date().toISOString();
  const traceId = `CTRC-${tracedAt.slice(0, 10).replace(/-/g, "")}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;

  const directMeta = walletMap.get(rootKey) || null;
  const nodesMap = new Map();
  const edges = [];
  const edgeSeen = new Set();

  nodesMap.set(rootKey, {
    id: rootKey,
    address: rootAddr,
    hop: 0,
    sanctioned: Boolean(directMeta),
    label: directMeta ? directMeta.label : "Target Wallet",
    list: directMeta ? directMeta.list : null,
  });

  const hopHits = [];
  const sourcesUsedSet = new Set();
  const warnings = [];
  let txsInspected = 0;
  let hopsCompleted = 0;

  const visited = new Set([rootKey]);
  let frontier = [{ key: rootKey, address: rootAddr, hop: 0 }];

  for (let hop = 1; hop <= maxHops; hop += 1) {
    if (frontier.length === 0) break;
    const nextFrontier = [];
    let exploredThisHop = false;

    // Cap queries per hop (Hop 1 = 1 addr, Hop 2 = up to maxNeighborsPerHop)
    const batch = frontier.slice(0, hop === 1 ? 1 : maxNeighborsPerHop);
    for (const current of batch) {
      exploredThisHop = true;
      const fetched = await _fetchCounterparties(det.chain, current.address, opts);
      txsInspected += fetched.txsInspected;
      for (const s of fetched.sourcesUsed) sourcesUsedSet.add(s);
      for (const w of fetched.warnings) {
        if (!warnings.includes(w)) warnings.push(w);
      }

      const capped = fetched.neighbors.slice(0, maxNeighborsPerHop);
      for (const nb of capped) {
        const nbKey = nb.address.toLowerCase();
        const hitMeta = walletMap.get(nbKey) || null;

        if (!nodesMap.has(nbKey)) {
          nodesMap.set(nbKey, {
            id: nbKey,
            address: nb.address,
            hop,
            sanctioned: Boolean(hitMeta),
            label: hitMeta ? hitMeta.label : `Hop ${hop} Counterparty`,
            list: hitMeta ? hitMeta.list : null,
          });
        }

        const fromId = nb.direction === "IN" ? nbKey : current.key;
        const toId = nb.direction === "IN" ? current.key : nbKey;
        const ek = `${fromId}|${toId}|${hop}`;
        if (!edgeSeen.has(ek)) {
          edgeSeen.add(ek);
          edges.push({
            from: fromId,
            to: toId,
            hop,
            direction: nb.direction,
            txCount: nb.txCount,
            sampleTxHash: nb.sampleTxHash,
            tainted: Boolean(hitMeta || nodesMap.get(current.key)?.sanctioned),
          });
        }

        if (hitMeta) {
          hopHits.push({
            hop,
            address: nb.address,
            label: hitMeta.label,
            list: hitMeta.list,
            category: hitMeta.category,
            viaAddress: current.address,
            direction: nb.direction,
            txCount: nb.txCount,
          });
        }

        if (!visited.has(nbKey)) {
          visited.add(nbKey);
          nextFrontier.push({ key: nbKey, address: nb.address, hop });
        }
      }
    }

    if (exploredThisHop) hopsCompleted = hop;
    frontier = nextFrontier;
  }

  let exposureScore = 0;
  let riskTier = "LOW";
  let exposureType = "CLEAN_NO_EXPOSURE";

  if (directMeta) {
    exposureScore = 100;
    riskTier = "CRITICAL";
    exposureType = "DIRECT_SANCTIONED";
  } else if (hopHits.some((h) => h.hop === 1)) {
    exposureScore = 85;
    riskTier = "CRITICAL";
    exposureType = "HOP1_DIRECT_EXPOSURE";
  } else if (hopHits.some((h) => h.hop === 2)) {
    exposureScore = 55;
    riskTier = "HIGH";
    exposureType = "HOP2_INDIRECT_EXPOSURE";
  }

  const nodes = [...nodesMap.values()];
  const counterpartiesScanned = Math.max(0, nodes.length - 1);
  const summary = directMeta
    ? `KRİTİK: ${rootAddr} doğrudan yaptırımlı cüzdan (${directMeta.label} / ${directMeta.list}).`
    : (hopHits.length > 0
        ? `YAPTIRIM TEMASI (${exposureType}): ${hopHits.length} yaptırımlı/mixer karşı taraf tespit edildi (${hopHits[0].label}, Hop ${hopHits[0].hop}).`
        : `${det.chain} zincirinde ${hopsCompleted} hop, ${txsInspected} işlem ve ${counterpartiesScanned} karşı taraf tarandı; yaptırımlı cüzdan teması bulunmadı.`);

  return {
    ok: true,
    traceId,
    tracedAt,
    chain: det.chain,
    address: rootAddr,
    maxHops,
    exposureScore,
    riskTier,
    exposureType,
    directHit: directMeta ? { address: rootAddr, ...directMeta } : null,
    hopHits,
    stats: {
      txsInspected,
      counterpartiesScanned,
      hopsCompleted,
      sourcesUsed: [...sourcesUsedSet],
      warnings: warnings.slice(0, 8),
    },
    graph: { nodes, edges },
    summary,
  };
}

function _shortAddr(addr) {
  const s = String(addr || "");
  if (s.length <= 16) return s;
  return `${s.slice(0, 8)}…${s.slice(-6)}`;
}

function renderCryptoFlowSvg(traceResult, opts = {}) {
  const esc = aiddExport.escapeHtml;
  const tr = traceResult && typeof traceResult === "object" ? traceResult : {};
  const allNodes = Array.isArray(tr.graph?.nodes) ? tr.graph.nodes : [];
  const allEdges = Array.isArray(tr.graph?.edges) ? tr.graph.edges : [];

  if (allNodes.length === 0) {
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 680 180" width="680" height="180" role="img" aria-label="Crypto Flow Graph">
  <rect x="0" y="0" width="680" height="180" rx="8" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1"/>
  <text x="340" y="46" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="14" font-weight="700" fill="#0f172a">TEPEGÖZ Kripto Fon Akış Grafiği</text>
  <text x="340" y="102" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="12" fill="#475569">Görüntülenecek cüzdan veya işlem verisi bulunamadı.</text>
</svg>`;
  }

  // Group into Hop 0 (left), Hop 1 (middle), Hop 2 (right), capped for clean readability
  const hop0 = allNodes.filter((n) => n.hop === 0).slice(0, 1);
  const hop1 = allNodes.filter((n) => n.hop === 1).sort((a, b) => Number(b.sanctioned) - Number(a.sanctioned)).slice(0, 8);
  const hop2 = allNodes.filter((n) => n.hop === 2).sort((a, b) => Number(b.sanctioned) - Number(a.sanctioned)).slice(0, 8);
  const cols = [hop0, hop1, hop2].filter((c) => c.length > 0);

  const visibleIds = new Set(cols.flat().map((n) => n.id));
  const visibleEdges = allEdges.filter((e) => visibleIds.has(e.from) && visibleIds.has(e.to));

  const nodeW = 200;
  const nodeH = 60;
  const colGap = 90;
  const rowGap = 20;
  const padX = 28;
  const headerH = 48;
  const legendH = 44;

  const maxRows = Math.max(...cols.map((c) => c.length), 1);
  const width = Math.max(720, padX * 2 + cols.length * nodeW + Math.max(0, cols.length - 1) * colGap);
  const height = headerH + maxRows * nodeH + Math.max(0, maxRows - 1) * rowGap + legendH + 18;

  const coords = new Map();
  cols.forEach((colNodes, cIdx) => {
    const colH = colNodes.length * nodeH + Math.max(0, colNodes.length - 1) * rowGap;
    const availH = height - headerH - legendH - 12;
    const startY = headerH + Math.max(0, Math.round((availH - colH) / 2));
    const x = padX + cIdx * (nodeW + colGap);
    colNodes.forEach((n, rIdx) => {
      const y = startY + rIdx * (nodeH + rowGap);
      coords.set(n.id, { x, y, cx: x + nodeW / 2, cy: y + nodeH / 2 });
    });
  });

  const edgeParts = visibleEdges.map((e) => {
    const p1 = coords.get(e.from);
    const p2 = coords.get(e.to);
    if (!p1 || !p2) return "";
    const leftToRight = p2.cx >= p1.cx;
    const x1 = leftToRight ? p1.x + nodeW : p1.x;
    const y1 = p1.cy;
    const x2 = leftToRight ? p2.x : p2.x + nodeW;
    const y2 = p2.cy;
    const dx = Math.max(30, Math.abs(x2 - x1) * 0.45) * (leftToRight ? 1 : -1);
    const stroke = e.tainted ? "#dc2626" : "#64748b";
    return `  <path d="M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}" fill="none" stroke="${stroke}" stroke-width="${e.tainted ? "2.2" : "1.4"}" marker-end="url(#${e.tainted ? "c-arrow-red" : "c-arrow"})"/>`;
  }).filter(Boolean);

  const nodeParts = cols.flat().map((n) => {
    const pos = coords.get(n.id);
    if (!pos) return "";
    const isSanctioned = Boolean(n.sanctioned);
    const isTarget = n.hop === 0;
    const fill = isSanctioned ? "#fef2f2" : (isTarget ? "#eff6ff" : "#f0fdfa");
    const stroke = isSanctioned ? "#dc2626" : (isTarget ? "#2563eb" : "#0d9488");
    const bg = isSanctioned ? "#fee2e2" : (isTarget ? "#dbeafe" : "#ccfbf1");
    const fg = isSanctioned ? "#991b1b" : (isTarget ? "#1e40af" : "#115e59");
    const tag = isSanctioned ? `SANCTIONED · HOP ${n.hop}` : (isTarget ? `TARGET · HOP 0` : `HOP ${n.hop}`);
    const tw = Math.min(nodeW - 20, Math.max(60, tag.length * 5.8 + 12));
    return `  <g class="crypto-node">
    <rect x="${pos.x}" y="${pos.y}" width="${nodeW}" height="${nodeH}" rx="8" fill="${fill}" stroke="${stroke}" stroke-width="${isSanctioned || isTarget ? "2.2" : "1.5"}"/>
    <rect x="${pos.x + 10}" y="${pos.y + 7}" width="${Math.round(tw)}" height="15" rx="4" fill="${bg}"/>
    <text x="${pos.x + 10 + Math.round(tw / 2)}" y="${pos.y + 18}" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="8.8" font-weight="700" fill="${fg}">${esc(tag)}</text>
    <text x="${pos.x + 10}" y="${pos.y + 38}" font-family="Consolas, monospace" font-size="11" font-weight="700" fill="#0f172a">${esc(_shortAddr(n.address))}</text>
    <text x="${pos.x + 10}" y="${pos.y + 52}" font-family="Segoe UI, Arial, sans-serif" font-size="9.5" fill="#475569">${esc(String(n.label || "").slice(0, 28))}</text>
  </g>`;
  });

  const title = esc(
    opts.title ||
      `${tr.chain || "CRYPTO"} Multi-Hop İzleme — ${_shortAddr(tr.address)} (${tr.exposureType || "TRACE"} · Skor ${tr.exposureScore ?? 0})`
  );
  const legendY = height - legendH + 14;

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="${title}">
  <defs>
    <marker id="c-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b"/>
    </marker>
    <marker id="c-arrow-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#dc2626"/>
    </marker>
  </defs>
  <rect x="0" y="0" width="${width}" height="${height}" rx="8" fill="#f8fafc" stroke="#e2e8f0" stroke-width="1"/>
  <text x="${Math.round(width / 2)}" y="27" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="13.5" font-weight="700" fill="#0f172a">${title}</text>
${edgeParts.join("\n")}
${nodeParts.join("\n")}
  <g class="crypto-legend">
    <line x1="20" y1="${legendY - 12}" x2="${width - 20}" y2="${legendY - 12}" stroke="#e2e8f0" stroke-width="1"/>
    <rect x="24" y="${legendY}" width="12" height="12" rx="3" fill="#eff6ff" stroke="#2563eb" stroke-width="1.8"/>
    <text x="42" y="${legendY + 10}" font-family="Segoe UI, Arial, sans-serif" font-size="10.5" fill="#334155">Hedef Cüzdan (Hop 0)</text>
    <rect x="190" y="${legendY}" width="12" height="12" rx="3" fill="#fef2f2" stroke="#dc2626" stroke-width="1.8"/>
    <text x="208" y="${legendY + 10}" font-family="Segoe UI, Arial, sans-serif" font-size="10.5" fill="#334155">OFAC Yaptırımlı / Mixer</text>
    <rect x="372" y="${legendY}" width="12" height="12" rx="3" fill="#f0fdfa" stroke="#0d9488" stroke-width="1.8"/>
    <text x="390" y="${legendY + 10}" font-family="Segoe UI, Arial, sans-serif" font-size="10.5" fill="#334155">Karşı Taraf (Hop 1-2)</text>
  </g>
</svg>`;
}

function _hasGleifRelationships(rec) {
  const rels = rec?.relationships || {};
  const hasDirectParent = Boolean(rels["direct-parent"]?.links?.related);
  const hasUltimateParent = Boolean(rels["ultimate-parent"]?.links?.related);
  const hasChildren = Boolean(rels["direct-children"]?.links?.related);
  return {
    hasParents: hasDirectParent || hasUltimateParent,
    hasChildren,
    hasAny: hasDirectParent || hasUltimateParent || hasChildren,
  };
}

function _scoreGleifCandidate(rec, query) {
  const attrs = rec?.attributes || {};
  const ent = attrs.entity || {};
  const name = String(ent.legalName?.name || attrs.legalName || "").trim();
  const status = String(ent.status || attrs.registration?.status || "").trim().toUpperCase();
  const rel = _hasGleifRelationships(rec);
  const qNorm = String(query || "").trim().toLowerCase();
  const nNorm = name.toLowerCase();

  let score = 0;
  if (rel.hasAny) score += 50;
  if (rel.hasChildren) score += 25;
  if (status === "ACTIVE") score += 15;
  if (qNorm && (nNorm === qNorm || nNorm.startsWith(qNorm))) score += 15;
  if (/(ucits|\bfund\b|likvidaci|v[eé]gelsz[aá]mol[aá]s|in liquidation|dissolved|merged)/i.test(name)) {
    score -= 30;
  }
  return score;
}

function _pickBestGleifCandidate(records, query) {
  const list = Array.isArray(records) ? records.filter((r) => r && typeof r === "object") : [];
  if (!list.length) return null;
  const seen = new Set();
  let best = null;
  let bestScore = -Infinity;
  for (const rec of list) {
    const id = String(rec.id || rec.attributes?.lei || "");
    if (id && seen.has(id)) continue;
    if (id) seen.add(id);
    const s = _scoreGleifCandidate(rec, query);
    if (best === null || s > bestScore) {
      best = rec;
      bestScore = s;
    }
  }
  return best;
}

const NON_LATIN_SCRIPT_RE = /[\u0370-\u03FF\u0400-\u052F\u0590-\u05FF\u0600-\u06FF\u0900-\u097F\u3040-\u30FF\u4E00-\u9FFF\uAC00-\uD7AF]/;

function _pickReadableGleifName(ent, rawLegalName) {
  const base = String(rawLegalName || "").trim();
  if (!base || !NON_LATIN_SCRIPT_RE.test(base)) return base;

  const candidates = [];
  if (Array.isArray(ent?.otherNames)) {
    for (const item of ent.otherNames) {
      const nm = String(item?.name || "").trim();
      if (!nm || NON_LATIN_SCRIPT_RE.test(nm)) continue;
      const type = String(item?.type || "").toUpperCase();
      const lang = String(item?.language || "").toLowerCase();
      let score = 0;
      if (type === "ALTERNATIVE_LANGUAGE_LEGAL_NAME") score += 40;
      else if (type === "TRADING_OR_OPERATING_NAME") score += 20;
      else if (type === "PREVIOUS_LEGAL_NAME") score -= 20;
      if (lang === "en" || lang === "tr") score += 25;
      if (nm.length >= 8 && nm.length <= 60) score += 10;
      candidates.push({ nm, score });
    }
  }
  if (Array.isArray(ent?.transliteratedOtherNames)) {
    for (const item of ent.transliteratedOtherNames) {
      const nm = String(item?.name || "").trim();
      if (!nm || NON_LATIN_SCRIPT_RE.test(nm)) continue;
      candidates.push({ nm, score: 15 });
    }
  }

  if (candidates.length > 0) {
    candidates.sort((a, b) => b.score - a.score);
    return candidates[0].nm;
  }

  const transliterated = String(aiddPhonetics.transliterateToLatin(base) || "").trim();
  if (transliterated && !NON_LATIN_SCRIPT_RE.test(transliterated)) {
    return transliterated.replace(/\b([a-z])/g, (m) => m.toUpperCase());
  }
  return base;
}

function _gleifRecordToEntity(rec) {
  if (!rec || typeof rec !== "object") return null;
  const attrs = rec.attributes || {};
  const ent = attrs.entity || {};
  const lei = String(rec.id || attrs.lei || "").trim().toUpperCase();
  const rawLegalName = String(ent.legalName?.name || attrs.legalName || lei || "").trim();
  const legalName = _pickReadableGleifName(ent, rawLegalName) || rawLegalName;
  const country = String(ent.legalAddress?.country || ent.jurisdiction || "").trim().toUpperCase().slice(0, 2);
  const status = String(ent.status || attrs.registration?.status || "ACTIVE").trim().toUpperCase();
  const category = String(ent.category || "").trim().toUpperCase();
  if (!lei && !legalName) return null;
  return {
    lei,
    legalName,
    ...(rawLegalName && rawLegalName !== legalName ? { nativeLegalName: rawLegalName } : {}),
    country,
    status,
    category,
    isPublicListed: category === "FUND" || /PUBLIC|LISTED/i.test(category),
  };
}

async function resolveLiveCorporateTree(input = {}, opts = {}) {
  if (!input || typeof input !== "object") {
    throw _makeError("REGISTRY_INVALID_INPUT", "Sicil çözümleme girdisi nesne olmalıdır.");
  }

  const rawLei = String(input.lei || "").trim().toUpperCase();
  const companyName = String(input.companyName || input.name || "").trim();
  const rawCik = String(input.cik || "").replace(/\D/g, "");

  if (!rawLei && !companyName) {
    throw _makeError("REGISTRY_INVALID_INPUT", "En az bir LEI kodu veya şirket adı (companyName) gereklidir.");
  }
  if (rawLei) {
    const leiCheck = validateLei(rawLei);
    if (!leiCheck.valid) {
      throw _makeError("REGISTRY_INVALID_INPUT", `Geçersiz LEI kodu (${rawLei}): ${leiCheck.reason}`);
    }
  }

  const maxDepth = Math.max(1, Math.min(4, Number(input.maxDepth ?? opts.maxDepth) || 3));
  const includeChildren = input.includeChildren !== false;
  const includeSecEdgar = input.includeSecEdgar !== false;
  const lang = String(opts.lang || "tr").toLowerCase();
  const canUseCache = opts.useCache === true || (!opts.fetchImpl && !_fetchImplOverride && opts.bypassCache !== true);
  const cacheKey = _makeRegistryCacheKey({ rawLei, companyName, rawCik, maxDepth, includeChildren, includeSecEdgar, lang });

  if (canUseCache && _registryTreeCache.has(cacheKey)) {
    const cached = _registryTreeCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      return { ...cached.value, cached: true };
    }
    _registryTreeCache.delete(cacheKey);
  }

  const fetchOpts = { fetchImpl: opts.fetchImpl, timeoutMs: opts.timeoutMs || 8000 };
  const warnings = [];
  const resolvedAt = new Date().toISOString();

  // 1. Fetch primary GLEIF record
  let primaryEntity = null;
  let gleifRecordsCount = 0;

  try {
    if (rawLei) {
      const res = await safeAllowlistedFetch(`https://api.gleif.org/api/v1/lei-records/${encodeURIComponent(rawLei)}`, fetchOpts);
      if (res.ok && res.json?.data) {
        primaryEntity = _gleifRecordToEntity(res.json.data);
        if (primaryEntity) gleifRecordsCount += 1;
      } else {
        warnings.push(`GLEIF LEI kaydı bulunamadı (HTTP ${res.status}).`);
      }
    } else {
      const url = `https://api.gleif.org/api/v1/lei-records?filter[entity.legalName]=${encodeURIComponent(companyName)}&page[size]=10`;
      const res = await safeAllowlistedFetch(url, fetchOpts);
      let candidates = res.ok && Array.isArray(res.json?.data) ? res.json.data : [];
      let best = _pickBestGleifCandidate(candidates, companyName);
      const bestName = String(best?.attributes?.entity?.legalName?.name || "");
      const needsFulltextFallback =
        !best ||
        !_hasGleifRelationships(best).hasAny ||
        /(ucits|\bfund\b|likvidaci|v[eé]gelsz[aá]mol[aá]s|in liquidation)/i.test(bestName);
      if (needsFulltextFallback) {
        try {
          const ftUrl = `https://api.gleif.org/api/v1/lei-records?filter[fulltext]=${encodeURIComponent(companyName)}&page[size]=10`;
          const ftRes = await safeAllowlistedFetch(ftUrl, fetchOpts);
          if (ftRes.ok && Array.isArray(ftRes.json?.data) && ftRes.json.data.length > 0) {
            candidates = [...candidates, ...ftRes.json.data];
            best = _pickBestGleifCandidate(candidates, companyName);
          }
        } catch {
          // ignore fulltext fallback error
        }
      }
      if (best) {
        primaryEntity = _gleifRecordToEntity(best);
        if (primaryEntity) gleifRecordsCount += 1;
      } else {
        warnings.push(`GLEIF şirket adı araması eşleşme döndürmedi (HTTP ${res.status}).`);
      }
    }
  } catch (err) {
    if (err.code === "EXTERNAL_HOST_BLOCKED") throw err;
    warnings.push(`GLEIF erişim hatası: ${err.message}`);
  }

  if (!primaryEntity) {
    primaryEntity = {
      lei: rawLei,
      legalName: companyName || rawLei,
      country: "",
      status: "UNVERIFIED",
      category: "",
      isPublicListed: false,
    };
  }

  // 2. Walk GLEIF parents, direct-children (up to 12), and optional SEC EDGAR in parallel
  const nodeByLei = new Map();
  const edges = [];
  const edgeSeen = new Set();

  const registerNode = (ent, isTarget = false) => {
    const id = ent.lei || `ent-${crypto.createHash("sha256").update(ent.legalName.toLowerCase()).digest("hex").slice(0, 8)}`;
    if (!nodeByLei.has(id)) {
      nodeByLei.set(id, {
        id,
        label: ent.legalName,
        kind: "entity",
        country: ent.country,
        lei: ent.lei,
        status: ent.status,
        isTarget,
        isPublicListed: Boolean(ent.isPublicListed),
      });
    } else if (isTarget) {
      nodeByLei.get(id).isTarget = true;
    }
    return id;
  };

  const addRelEdge = (parentId, childId, pct = 100, label = "GLEIF Parent") => {
    if (!parentId || !childId || parentId === childId) return;
    const ek = `${parentId}->${childId}`;
    if (!edgeSeen.has(ek)) {
      edgeSeen.add(ek);
      edges.push({ from: parentId, to: childId, pct, label });
    }
  };

  const primaryId = registerNode(primaryEntity, true);
  let actualDepth = 0;

  const fetchParentsBranch = async () => {
    const parentEntities = [];
    let ultimateParent = null;
    const parentWarnings = [];
    if (!primaryEntity.lei) {
      return { parentEntities, ultimateParent, parentWarnings };
    }
    const visitedParents = new Set([primaryEntity.lei]);
    let curLei = primaryEntity.lei;

    for (let depth = 1; depth <= maxDepth; depth += 1) {
      let parentEnt = null;
      try {
        const dpRes = await safeAllowlistedFetch(
          `https://api.gleif.org/api/v1/lei-records/${encodeURIComponent(curLei)}/direct-parent`,
          fetchOpts
        );
        if (dpRes.ok && dpRes.json?.data) {
          parentEnt = _gleifRecordToEntity(dpRes.json.data);
        }
      } catch (err) {
        if (err.code === "EXTERNAL_HOST_BLOCKED") throw err;
        parentWarnings.push(`GLEIF direct-parent (${curLei}): ${err.message}`);
      }

      if (!parentEnt) break;
      parentEntities.push({ parentEnt, depth });

      if (!parentEnt.lei || visitedParents.has(parentEnt.lei)) {
        if (parentEnt.lei && visitedParents.has(parentEnt.lei)) {
          parentWarnings.push(`GLEIF sahiplik döngüsü tespit edildi ve kırıldı: ${parentEnt.lei}`);
        }
        break;
      }
      visitedParents.add(parentEnt.lei);
      curLei = parentEnt.lei;
    }

    try {
      const upRes = await safeAllowlistedFetch(
        `https://api.gleif.org/api/v1/lei-records/${encodeURIComponent(primaryEntity.lei)}/ultimate-parent`,
        fetchOpts
      );
      if (upRes.ok && upRes.json?.data) {
        const upEnt = _gleifRecordToEntity(upRes.json.data);
        if (upEnt && upEnt.lei && !visitedParents.has(upEnt.lei)) {
          ultimateParent = upEnt;
        }
      }
    } catch (err) {
      if (err.code === "EXTERNAL_HOST_BLOCKED") throw err;
      // non-fatal 404 when entity itself is ultimate parent
    }

    return { parentEntities, ultimateParent, parentWarnings };
  };

  const fetchChildrenBranch = async () => {
    const childEntities = [];
    const childWarnings = [];
    if (!primaryEntity.lei || !includeChildren) {
      return { childEntities, childWarnings };
    }
    try {
      const chRes = await safeAllowlistedFetch(
        `https://api.gleif.org/api/v1/lei-records/${encodeURIComponent(primaryEntity.lei)}/direct-children?page[size]=12`,
        fetchOpts
      );
      if (chRes.ok && Array.isArray(chRes.json?.data)) {
        for (const chRaw of chRes.json.data.slice(0, 12)) {
          const chEnt = _gleifRecordToEntity(chRaw);
          if (!chEnt || chEnt.lei === primaryEntity.lei) continue;
          childEntities.push(chEnt);
        }
      }
    } catch (err) {
      if (err.code === "EXTERNAL_HOST_BLOCKED") throw err;
      childWarnings.push(`GLEIF direct-children atlandı: ${err.message}`);
    }
    return { childEntities, childWarnings };
  };

  const fetchSecBranch = async () => {
    let secEdgar = null;
    const secWarnings = [];
    if (!(includeSecEdgar && (rawCik || primaryEntity.country === "US" || companyName))) {
      return { secEdgar, secWarnings };
    }
    try {
      if (rawCik) {
        const cik10 = rawCik.padStart(10, "0");
        const sRes = await safeAllowlistedFetch(`https://data.sec.gov/submissions/CIK${cik10}.json`, fetchOpts);
        if (sRes.ok && sRes.json) {
          secEdgar = {
            cik: cik10,
            name: sRes.json.name || primaryEntity.legalName,
            tickers: Array.isArray(sRes.json.tickers) ? sRes.json.tickers.slice(0, 5) : [],
            exchanges: Array.isArray(sRes.json.exchanges) ? sRes.json.exchanges.slice(0, 5) : [],
            sicDescription: sRes.json.sicDescription || "",
            isPublicIssuer: Array.isArray(sRes.json.tickers) && sRes.json.tickers.length > 0,
          };
        }
      } else if (primaryEntity.legalName) {
        const q = encodeURIComponent(`"${primaryEntity.legalName}"`);
        const sRes = await safeAllowlistedFetch(`https://efts.sec.gov/LATEST/search-index?q=${q}&forms=10-K,20-F`, fetchOpts);
        if (sRes.ok && Array.isArray(sRes.json?.hits?.hits) && sRes.json.hits.hits.length > 0) {
          const targetNames = [primaryEntity.legalName, companyName].filter(Boolean);
          for (const hit of sRes.json.hits.hits.slice(0, 10)) {
            const top = hit?._source || {};
            const names = Array.isArray(top.display_names) ? top.display_names : [];
            let matchedInfo = null;
            for (const rawDisp of names) {
              const info = _cleanSecDisplayName(rawDisp);
              if (!info.cleanName) continue;
              const bestSim = Math.max(...targetNames.map((t) => aiddSanctions.similarityScore(t, info.cleanName)));
              if (bestSim >= 82) {
                matchedInfo = { rawDisp, ...info };
                break;
              }
            }
            if (matchedInfo) {
              secEdgar = {
                cik: Array.isArray(top.ciks) ? String(top.ciks[0] || "").padStart(10, "0") : "",
                name: matchedInfo.rawDisp || primaryEntity.legalName,
                tickers: matchedInfo.ticker ? [matchedInfo.ticker] : [],
                exchanges: [],
                form: top.form || "10-K",
                fileDate: top.file_date || "",
                isPublicIssuer: true,
              };
              break;
            }
          }
        }
      }
    } catch (err) {
      if (err.code === "EXTERNAL_HOST_BLOCKED") throw err;
      secWarnings.push(`SEC EDGAR zenginleştirme atlandı: ${err.message}`);
    }
    return { secEdgar, secWarnings };
  };

  const [parentsRes, childrenRes, secRes] = await Promise.all([
    fetchParentsBranch(),
    fetchChildrenBranch(),
    fetchSecBranch(),
  ]);

  // Deterministic merge: direct parents -> ultimate parent -> children -> SEC EDGAR
  let curId = primaryId;
  for (const { parentEnt, depth } of parentsRes.parentEntities) {
    gleifRecordsCount += 1;
    const parentId = registerNode(parentEnt, false);
    addRelEdge(parentId, curId, 100, "GLEIF Direct Parent");
    actualDepth = depth;
    curId = parentId;
  }
  if (parentsRes.ultimateParent) {
    gleifRecordsCount += 1;
    const upId = registerNode(parentsRes.ultimateParent, false);
    addRelEdge(upId, curId, 100, "GLEIF Ultimate Parent");
    actualDepth += 1;
  }
  warnings.push(...parentsRes.parentWarnings);

  for (const chEnt of childrenRes.childEntities) {
    gleifRecordsCount += 1;
    const chId = registerNode(chEnt, false);
    addRelEdge(primaryId, chId, 100, "GLEIF Subsidiary");
  }
  warnings.push(...childrenRes.childWarnings);

  const secEdgar = secRes.secEdgar;
  if (secEdgar?.isPublicIssuer && nodeByLei.has(primaryId)) {
    nodeByLei.get(primaryId).isPublicListed = true;
    primaryEntity.isPublicListed = true;
  }
  warnings.push(...secRes.secWarnings);

  const hierarchyNodes = [...nodeByLei.values()];
  const uboAnalysis = aiddUbo.solveUboGraph({
    target: {
      id: primaryId,
      label: primaryEntity.legalName,
      country: primaryEntity.country,
      lei: primaryEntity.lei,
      isPublicListed: primaryEntity.isPublicListed,
    },
    nodes: hierarchyNodes,
    edges,
    thresholdPct: 25,
  });

  const bodsStatements = aiddUbo.buildBodsExport(uboAnalysis);
  const uboGraphSvg = aiddExport.renderUboGraphSvg(
    { companyName: primaryEntity.legalName, ubo: uboAnalysis },
    { lang: opts.lang || "tr" }
  );

  const summary = `GLEIF (${gleifRecordsCount} kayıt) -> ${hierarchyNodes.length} kurumsal düğüm, ${edges.length} sahiplik bağı, üst zincir derinliği ${actualDepth}${secEdgar?.isPublicIssuer ? " · SEC EDGAR halka açık ihraççı doğrulandı" : ""}.`;

  const result = {
    ok: true,
    resolvedAt,
    query: { lei: rawLei || null, companyName: companyName || null, cik: rawCik || null },
    primaryEntity,
    gleifRecordsCount,
    secMatched: Boolean(secEdgar?.isPublicIssuer),
    secEdgar,
    hierarchy: {
      nodes: hierarchyNodes,
      edges,
      depth: actualDepth,
    },
    uboAnalysis,
    bodsStatements,
    uboGraphSvg,
    warnings: warnings.slice(0, 10),
    summary,
  };

  if (canUseCache) {
    if (_registryTreeCache.size >= REGISTRY_CACHE_MAX) {
      const oldestKey = _registryTreeCache.keys().next().value;
      if (oldestKey !== undefined) _registryTreeCache.delete(oldestKey);
    }
    _registryTreeCache.set(cacheKey, {
      expiresAt: Date.now() + REGISTRY_CACHE_TTL_MS,
      value: result,
    });
  }

  return result;
}

module.exports = {
  ALLOWED_PUBLIC_HOSTS,
  PUBLIC_SANCTIONED_WALLETS,
  MAX_RESPONSE_BYTES,
  safeAllowlistedFetch,
  detectCryptoAddress,
  traceCryptoExposure,
  renderCryptoFlowSvg,
  resolveLiveCorporateTree,
  _setFetchImplForTests,
  _clearRegistryCacheForTests,
};
