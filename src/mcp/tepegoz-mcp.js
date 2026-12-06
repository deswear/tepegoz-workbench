'use strict';

/**
 * TEPEGÖZ AIDD — Zero-Dependency Stdio JSON-RPC 2.0 MCP Server (tepegoz-mcp.js)
 *
 * Protocol: MCP 2024-11-05 over stdio
 * Framing: Supports BOTH newline-delimited JSON-RPC AND Content-Length: N\r\n\r\n
 * Safety: Strictly read-only/analytical compliance tools, zero shell execution,
 *         SSRF-guarded public registry fetches only, diagnostics to stderr only.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');

const aiddSanctions = require('../ai/aidd-sanctions');
const aiddPhonetics = require('../ai/aidd-phonetics');
const aiddEngine = require('../ai/aidd-engine');
const aiddPaymentTbml = require('../ai/aidd-payment-tbml');
const aiddCompliance = require('../ai/aidd-identifiers-fatca-crs');
const aiddCryptoRegistry = require('../ai/aidd-crypto-registry');
const aiddBatch = require('../ai/aidd-batch');
const aiddLedger = require('../ai/aidd-ledger');
const aiddKycAdvisory = require('../ai/aidd-kyc-advisory');
const { runEvalSuite } = require('../../eval/run-eval');

const PROTOCOL_VERSION = '2024-11-05';
const SERVER_INFO = {
  name: 'tepegoz-mcp',
  version: '6.2.0',
};
const REPO_ROOT = path.resolve(__dirname, '../..');
const MAX_MCP_FRAME_BYTES = 2 * 1024 * 1024;
const MAX_MCP_BUFFER_BYTES = 4 * 1024 * 1024;
const MAX_MCP_JSON_DEPTH = 24;
const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function measureJsonDepth(value, limit = MAX_MCP_JSON_DEPTH) {
  if (!value || typeof value !== 'object') return 0;
  const stack = [[value, 1]];
  let maxDepth = 1;
  while (stack.length > 0) {
    const [cur, depth] = stack.pop();
    if (depth > maxDepth) maxDepth = depth;
    if (depth > limit) return depth;
    const items = Array.isArray(cur) ? cur : Object.values(cur);
    for (let i = 0; i < items.length; i += 1) {
      const child = items[i];
      if (child && typeof child === 'object') {
        stack.push([child, depth + 1]);
      }
    }
  }
  return maxDepth;
}

function safeParseMcpJson(rawText) {
  const parsed = JSON.parse(rawText, (key, val) => (FORBIDDEN_JSON_KEYS.has(key) ? undefined : val));
  if (measureJsonDepth(parsed, MAX_MCP_JSON_DEPTH) > MAX_MCP_JSON_DEPTH) {
    const err = new Error(`JSON nesting depth exceeds limit (${MAX_MCP_JSON_DEPTH})`);
    err.code = 'MCP_DEPTH_EXCEEDED';
    throw err;
  }
  return parsed;
}

const TOOLS_SPEC = [
  {
    name: 'tepegoz_screen_entity',
    description:
      'Screen a person or entity against local sanctions/PEP/debarment lists with multi-script & homoglyph analysis.',
    inputSchema: {
      type: 'object',
      properties: {
        name: { type: 'string', description: 'Entity or individual name to screen' },
        entityType: { type: 'string', enum: ['individual', 'entity', 'vessel', 'aircraft'] },
        country: { type: 'string', description: 'ISO 3166-1 alpha-2 country code' },
        dob: { type: 'string', description: 'Date of birth (YYYY-MM-DD or YYYY)' },
        identifiers: { type: 'array', items: { type: 'string' } },
        categories: { type: 'array', items: { type: 'string' } },
        lists: { type: 'array', items: { type: 'string' } },
        threshold: { type: 'number', minimum: 0, maximum: 100 },
        limit: { type: 'integer', minimum: 1, maximum: 50 },
        dataDir: { type: 'string' },
      },
      required: ['name'],
    },
  },
  {
    name: 'tepegoz_transliterate',
    description:
      'Detect scripts (Latin/Cyrillic/Arabic/Greek), detect mixed-script homoglyph evasion, transliterate to Latin, and optionally compute phonetic similarity against a comparison name.',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'Input name or phrase' },
        compareTo: { type: 'string', description: 'Optional candidate name for phonetic similarity score' },
      },
      required: ['text'],
    },
  },
  {
    name: 'tepegoz_aidd_assess',
    description:
      'Run full AIDD due-diligence risk assessment (UBO graph, OFAC 50% rule, jurisdiction, adverse media/PEP, FATCA/CRS). Non-persistent by default.',
    inputSchema: {
      type: 'object',
      properties: {
        companyName: { type: 'string', description: 'Target company or entity name' },
        jurisdiction: { type: 'string' },
        lei: { type: 'string' },
        registrationNumber: { type: 'string' },
        domain: { type: 'string' },
        structureText: { type: 'string' },
        officers: { type: 'array', items: { type: ['string', 'object'] } },
        thresholdPct: { type: 'number', minimum: 1, maximum: 100 },
        includeAdverseMedia: { type: 'boolean' },
        includeWebFootprint: { type: 'boolean' },
        persist: { type: 'boolean', default: false },
        dataDir: { type: 'string' },
      },
      required: ['companyName'],
    },
  },
  {
    name: 'tepegoz_payment_screen',
    description:
      'Screen SWIFT MT103, ISO 20022 pacs.008, or trade/invoice text for sanctioned BICs, CHPL dual-use HS codes, wire stripping, and maritime/aviation shadow fleet indicators.',
    inputSchema: {
      type: 'object',
      properties: {
        rawText: { type: 'string' },
        format: { type: 'string', enum: ['auto', 'mt103', 'pacs008', 'text'] },
        parties: { type: 'array', items: { type: ['string', 'object'] } },
        hsCodes: { type: 'array', items: { type: 'string' } },
        imoNumbers: { type: 'array', items: { type: 'string' } },
        mmsiNumbers: { type: 'array', items: { type: 'string' } },
        tailNumbers: { type: 'array', items: { type: 'string' } },
        threshold: { type: 'number', minimum: 0, maximum: 100 },
        dataDir: { type: 'string' },
      },
    },
  },
  {
    name: 'tepegoz_compliance_check',
    description:
      'Validate financial identifiers (IBAN, BIC, LEI, VKN, TCKN, MERSIS, TIN) and run FATCA & CRS reasonableness cross-checks.',
    inputSchema: {
      type: 'object',
      properties: {
        rawDocumentText: { type: 'string' },
        identifiers: { type: 'object' },
        profile: { type: 'object' },
        fatca: { type: 'object' },
        crs: { type: 'object' },
      },
    },
  },
  {
    name: 'tepegoz_crypto_trace',
    description:
      'Trace BTC/ETH/TRX wallet exposure against OFAC SDN crypto addresses (defaults to offline maxHops=0 unless maxHops 1 or 2 is explicitly requested).',
    inputSchema: {
      type: 'object',
      properties: {
        address: { type: 'string', description: 'BTC, ETH, or TRX wallet address' },
        maxHops: { type: 'integer', minimum: 0, maximum: 2, default: 0 },
        maxNeighborsPerHop: { type: 'integer', minimum: 1, maximum: 15 },
        extraSanctionedWallets: { type: ['array', 'object'] },
        dataDir: { type: 'string' },
      },
      required: ['address'],
    },
  },
  {
    name: 'tepegoz_registry_ubo',
    description:
      'Resolve live corporate hierarchy and UBO graph via SSRF-allowlisted GLEIF and SEC EDGAR public registries.',
    inputSchema: {
      type: 'object',
      properties: {
        lei: { type: 'string' },
        companyName: { type: 'string' },
        cik: { type: 'string' },
        maxDepth: { type: 'integer', minimum: 1, maximum: 4 },
        includeChildren: { type: 'boolean' },
        includeSecEdgar: { type: 'boolean' },
      },
    },
  },
  {
    name: 'tepegoz_batch_screen',
    description:
      'Run bulk sanctions/PEP/debarment screening on JSON rows or CSV input.',
    inputSchema: {
      type: 'object',
      properties: {
        rows: { type: 'array', items: { type: 'object' } },
        format: { type: 'string', enum: ['csv', 'json'] },
        data: { type: ['string', 'array'] },
        threshold: { type: 'number', minimum: 0, maximum: 100 },
        concurrency: { type: 'integer', minimum: 1, maximum: 16 },
        dataDir: { type: 'string' },
      },
    },
  },
  {
    name: 'tepegoz_cross_case_network',
    description:
      'Build cross-case intelligence graph detecting shared UBOs, sanctioned links, domains, IPs, emails, and LEIs across dossiers.',
    inputSchema: {
      type: 'object',
      properties: {
        dossiers: { type: 'array', items: { type: 'object' } },
        dataDir: { type: 'string' },
      },
    },
  },
  {
    name: 'tepegoz_ledger',
    description:
      'Manage tamper-evident SHA-256 investigation graph, evidence facts, coverage checks, and goal-proof verification.',
    inputSchema: {
      type: 'object',
      properties: {
        action: {
          type: 'string',
          enum: ['list', 'get', 'create', 'record_fact', 'record_coverage', 'prove_goal', 'verify'],
        },
        id: { type: 'string' },
        subject: { type: 'string' },
        subjectType: { type: 'string' },
        jurisdiction: { type: 'string' },
        profile: { type: 'string', enum: ['standard_cdd', 'edd_high_risk'] },
        actor: { type: 'string' },
        factType: { type: 'string' },
        label: { type: 'string' },
        value: {},
        source: { type: 'string' },
        confidence: { type: 'number', minimum: 0, maximum: 1 },
        evidenceRef: {},
        checkKey: { type: 'string' },
        status: { type: 'string', enum: ['checked_no_hit', 'hit', 'inconclusive', 'skipped', 'pending'] },
        rationale: { type: 'string' },
        dataDir: { type: 'string' },
      },
      required: ['action'],
    },
  },
  {
    name: 'tepegoz_run_eval',
    description:
      'Run the 100% offline deterministic benchmark suite (phonetics, payment/TBML, identifiers/FATCA/CRS, crypto multi-hop) and check F1/FPR quality gates.',
    inputSchema: {
      type: 'object',
      properties: {},
    },
  },
  {
    name: 'tepegoz_kyc_advisory',
    description:
      'Evaluate corporate KYC/UBO drill-down rules (FATF Rec. 24/25, EU AMLR 2024/1624, MASAK Md. 17/A), high-risk AML sectors, and Equator Principles IV / IFC ESR categories.',
    inputSchema: {
      type: 'object',
      properties: {
        entityType: {
          type: 'string',
          enum: [
            'private_company',
            'listed_company',
            'state_owned',
            'regulated_fund',
            'unregulated_fund_spv',
            'trust_foundation',
            'association_npo',
            'partnership',
            'financial_institution',
          ],
        },
        ownershipChainSummary: { type: 'string' },
        maxEffectiveNaturalPersonPct: { type: 'number', minimum: 0, maximum: 100 },
        hasControlByOtherMeans: { type: 'boolean' },
        isRegulatedMarketListed: { type: 'boolean' },
        hasBearerShares: { type: 'boolean' },
        hasNomineeShareholder: { type: 'boolean' },
        jurisdiction: { type: 'string' },
        sector: { type: 'string' },
        sectors: { type: 'array', items: { type: 'string' } },
        esrFactors: { type: ['array', 'string'] },
        freeTextQuery: { type: 'string' },
        riskLevel: { type: 'string' },
      },
    },
  },
];

function _jsonRpcError(id, code, message, data) {
  const err = { code, message: String(message || 'Error') };
  if (data !== undefined) err.data = data;
  return {
    jsonrpc: '2.0',
    id: id !== undefined ? id : null,
    error: err,
  };
}

function _jsonRpcResult(id, result) {
  return {
    jsonrpc: '2.0',
    id,
    result,
  };
}

function _makeValidationError(message) {
  const err = new Error(message);
  err.rpcCode = -32602;
  return err;
}

function _isWithinRoot(candidate, root) {
  const normRoot = process.platform === 'win32' ? root.toLowerCase() : root;
  const normCand = process.platform === 'win32' ? candidate.toLowerCase() : candidate;
  const rel = path.relative(normRoot, normCand);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function resolveSafeMcpDataDir(rawDataDir, extraAllowedRoots = []) {
  if (rawDataDir === undefined || rawDataDir === null || rawDataDir === '') {
    return undefined;
  }
  if (typeof rawDataDir !== 'string' || /[\x00-\x1F\x7F]/.test(rawDataDir)) {
    throw _makeValidationError('Invalid dataDir: must be a clean path string.');
  }

  const rawRoots = [
    REPO_ROOT,
    os.tmpdir(),
    process.env.TEPEGOZ_DATA_DIR,
    process.env.ARGUS_DATA_DIR,
    ...(Array.isArray(extraAllowedRoots) ? extraAllowedRoots : []),
  ].filter((r) => typeof r === 'string' && r.trim());

  const allowedRoots = [];
  for (const r of rawRoots) {
    const resolvedRoot = path.resolve(r);
    allowedRoots.push(resolvedRoot);
    try {
      const realRoot = fs.realpathSync(resolvedRoot);
      if (realRoot !== resolvedRoot) allowedRoots.push(realRoot);
    } catch {
      // ignore nonexistent env root
    }
  }

  const resolved = path.resolve(rawDataDir);
  if (!allowedRoots.some((root) => _isWithinRoot(resolved, root))) {
    throw _makeValidationError('Invalid dataDir: path must be inside project workspace or system temp directory.');
  }
  if (fs.existsSync(resolved)) {
    let realResolved;
    try {
      realResolved = fs.realpathSync(resolved);
    } catch {
      throw _makeValidationError('Invalid dataDir: failed to resolve path.');
    }
    if (!allowedRoots.some((root) => _isWithinRoot(realResolved, root))) {
      throw _makeValidationError('Invalid dataDir: path symlink escapes allowed directories.');
    }
  }
  return resolved;
}

async function _executeTool(name, args = {}) {
  const safeDataDir = resolveSafeMcpDataDir(args.dataDir);
  switch (name) {
    case 'tepegoz_screen_entity': {
      const query = String(args.name || args.query || '').trim();
      const identifiers = Array.isArray(args.identifiers) ? args.identifiers : [];
      if (!query && identifiers.length === 0) {
        throw _makeValidationError('tepegoz_screen_entity requires "name" or non-empty "identifiers".');
      }
      const screenRes = await aiddSanctions.screenEntity(
        {
          name: query,
          entityType: args.entityType,
          country: args.country,
          dob: args.dob,
          identifiers,
          categories: args.categories,
          lists: args.lists,
        },
        {
          dataDir: safeDataDir,
          records: Array.isArray(args.records) ? args.records : undefined,
          threshold: args.threshold,
          limit: args.limit,
          autoSync: false,
        }
      );
      const scriptAnalysis = aiddPhonetics.analyzeNameScript(query);
      return { ...screenRes, scriptAnalysis };
    }

    case 'tepegoz_transliterate': {
      if (args.text === undefined || args.text === null || String(args.text).trim() === '') {
        throw _makeValidationError('tepegoz_transliterate requires non-empty "text".');
      }
      const text = String(args.text);
      const analysis = aiddPhonetics.analyzeNameScript(text);
      const transliterated = aiddPhonetics.transliterateToLatin(text);
      const compareTo =
        args.compareTo !== undefined && args.compareTo !== null && String(args.compareTo).trim() !== ''
          ? String(args.compareTo)
          : null;
      const phoneticScore = compareTo ? aiddPhonetics.phoneticNameScore(text, compareTo) : null;
      return {
        ...analysis,
        transliterated,
        compareTo,
        phoneticScore,
      };
    }

    case 'tepegoz_aidd_assess': {
      const companyName = String(args.companyName || args.target || '').trim();
      if (!companyName) {
        throw _makeValidationError('tepegoz_aidd_assess requires non-empty "companyName".');
      }
      const persist = args.persist === true;
      return aiddEngine.runAiddAssessment(
        {
          companyName,
          jurisdiction: args.jurisdiction,
          lei: args.lei,
          registrationNumber: args.registrationNumber,
          domain: args.domain,
          structureText: args.structureText,
          officers: args.officers,
          thresholdPct: args.thresholdPct,
          includeAdverseMedia: args.includeAdverseMedia,
          includeWebFootprint: args.includeWebFootprint,
        },
        {
          dataDir: safeDataDir,
          skipPersist: !persist,
        }
      );
    }

    case 'tepegoz_payment_screen': {
      return aiddPaymentTbml.screenPaymentOrTrade(
        {
          rawText: args.rawText,
          format: args.format,
          parties: args.parties,
          hsCodes: args.hsCodes,
          imoNumbers: args.imoNumbers,
          mmsiNumbers: args.mmsiNumbers,
          tailNumbers: args.tailNumbers,
        },
        {
          dataDir: safeDataDir,
          threshold: args.threshold,
        }
      );
    }

    case 'tepegoz_compliance_check': {
      return aiddCompliance.runFinancialComplianceCheck({
        rawDocumentText: args.rawDocumentText,
        identifiers: args.identifiers,
        profile: args.profile,
        fatca: args.fatca,
        crs: args.crs,
      });
    }

    case 'tepegoz_crypto_trace': {
      const address = String(args.address || '').trim();
      if (!address) {
        throw _makeValidationError('tepegoz_crypto_trace requires non-empty "address".');
      }
      const requestedHops = Number(args.maxHops);
      const maxHops = requestedHops === 1 || requestedHops === 2 ? requestedHops : 0;
      return aiddCryptoRegistry.traceCryptoExposure(address, {
        maxHops,
        maxNeighborsPerHop: args.maxNeighborsPerHop,
        extraSanctionedWallets: args.extraSanctionedWallets,
        dataDir: safeDataDir,
      });
    }

    case 'tepegoz_registry_ubo': {
      return aiddCryptoRegistry.resolveLiveCorporateTree({
        lei: args.lei,
        companyName: args.companyName,
        cik: args.cik,
        maxDepth: args.maxDepth,
        includeChildren: args.includeChildren,
        includeSecEdgar: args.includeSecEdgar,
      });
    }

    case 'tepegoz_batch_screen': {
      return aiddBatch.runBatchScreening(
        {
          rows: args.rows,
          format: args.format,
          data: args.data,
        },
        {
          dataDir: safeDataDir,
          threshold: args.threshold,
          concurrency: args.concurrency,
          records: Array.isArray(args.records) ? args.records : undefined,
        }
      );
    }

    case 'tepegoz_cross_case_network': {
      let dossiers = Array.isArray(args.dossiers) ? args.dossiers : null;
      if (!dossiers) {
        const summaries = aiddEngine.listDossiers({ dataDir: safeDataDir });
        dossiers = summaries
          .map((s) => aiddEngine.getDossier(s.dossierId, { dataDir: safeDataDir }))
          .filter(Boolean);
      }
      return aiddBatch.buildCrossCaseNetwork(dossiers);
    }

    case 'tepegoz_ledger': {
      const action = String(args.action || '').trim();
      const opts = { dataDir: safeDataDir };
      switch (action) {
        case 'list':
          return { ok: true, investigations: aiddLedger.listInvestigations(opts) };
        case 'get': {
          if (!args.id) throw _makeValidationError('tepegoz_ledger action "get" requires "id".');
          const inv = aiddLedger.getInvestigation(args.id, opts);
          return { ok: Boolean(inv), found: Boolean(inv), investigation: inv };
        }
        case 'create':
          return aiddLedger.createInvestigation(
            {
              id: args.id,
              subject: args.subject,
              subjectType: args.subjectType,
              jurisdiction: args.jurisdiction,
              profile: args.profile,
              actor: args.actor,
            },
            opts
          );
        case 'record_fact':
          return aiddLedger.recordFact(
            args.id,
            {
              factType: args.factType,
              label: args.label,
              value: args.value,
              source: args.source,
              confidence: args.confidence,
              evidenceRef: args.evidenceRef,
              actor: args.actor,
            },
            opts
          );
        case 'record_coverage':
          return aiddLedger.recordCoverage(
            args.id,
            {
              checkKey: args.checkKey,
              status: args.status,
              rationale: args.rationale,
              evidenceRef: args.evidenceRef,
              actor: args.actor,
            },
            opts
          );
        case 'prove_goal': {
          if (!args.id) throw _makeValidationError('tepegoz_ledger action "prove_goal" requires "id".');
          const inv = aiddLedger.getInvestigation(args.id, opts);
          if (!inv) return { ok: false, found: false, goalProof: null };
          return { ok: true, found: true, id: inv.id, goalProof: inv.goalProof };
        }
        case 'verify':
          if (!args.id) throw _makeValidationError('tepegoz_ledger action "verify" requires "id".');
          return aiddLedger.verifyLedgerById(args.id, opts);
        default:
          throw _makeValidationError(
            `Unknown tepegoz_ledger action "${action}". Allowed: list, get, create, record_fact, record_coverage, prove_goal, verify.`
          );
      }
    }

    case 'tepegoz_run_eval': {
      return runEvalSuite();
    }

    case 'tepegoz_kyc_advisory': {
      return aiddKycAdvisory.evaluateKycAdvisory(args);
    }

    default:
      throw _makeValidationError(`Unknown tool "${name}".`);
  }
}

function createMcpServer() {
  const toolMap = new Map(TOOLS_SPEC.map((t) => [t.name, t]));

  async function handleMessage(msg) {
    if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
      return _jsonRpcError(null, -32600, 'Invalid Request');
    }

    const method = msg.method;
    const hasId = msg.id !== undefined;
    const isNotification = !hasId || String(method || '').startsWith('notifications/');

    if (typeof method !== 'string' || !method) {
      if (isNotification && !hasId) return null;
      return _jsonRpcError(msg.id ?? null, -32600, 'Invalid Request: missing method');
    }

    if (method === 'notifications/initialized' || method.startsWith('notifications/')) {
      return null;
    }

    if (!hasId) {
      return null;
    }

    const id = msg.id;
    const params = msg.params;

    try {
      switch (method) {
        case 'initialize': {
          return _jsonRpcResult(id, {
            protocolVersion: PROTOCOL_VERSION,
            capabilities: { tools: {} },
            serverInfo: { ...SERVER_INFO },
          });
        }

        case 'ping': {
          return _jsonRpcResult(id, {});
        }

        case 'tools/list': {
          return _jsonRpcResult(id, { tools: TOOLS_SPEC });
        }

        case 'tools/call': {
          if (!params || typeof params !== 'object' || Array.isArray(params)) {
            return _jsonRpcError(id, -32602, 'Invalid params: expected object');
          }
          const toolName = params.name;
          if (typeof toolName !== 'string' || !toolMap.has(toolName)) {
            return _jsonRpcError(id, -32602, `Invalid params: unknown tool "${String(toolName || '')}"`);
          }
          const args = params.arguments === undefined ? {} : params.arguments;
          if (!args || typeof args !== 'object' || Array.isArray(args)) {
            return _jsonRpcError(id, -32602, 'Invalid params: tool arguments must be an object');
          }

          try {
            const out = await _executeTool(toolName, args);
            return _jsonRpcResult(id, {
              content: [
                {
                  type: 'text',
                  text: JSON.stringify(out, null, 2),
                },
              ],
              isError: false,
            });
          } catch (toolErr) {
            if (toolErr && toolErr.rpcCode === -32602) {
              return _jsonRpcError(id, -32602, toolErr.message);
            }
            return _jsonRpcResult(id, {
              content: [
                {
                  type: 'text',
                  text: JSON.stringify(
                    {
                      ok: false,
                      error: toolErr && toolErr.message ? toolErr.message : String(toolErr),
                      code: toolErr && toolErr.code ? toolErr.code : 'TOOL_ERROR',
                    },
                    null,
                    2
                  ),
                },
              ],
              isError: true,
            });
          }
        }

        default:
          return _jsonRpcError(id, -32601, `Method not found: ${method}`);
      }
    } catch (err) {
      return _jsonRpcError(id, -32603, err && err.message ? err.message : 'Internal error');
    }
  }

  function attachStdio(stdin = process.stdin, stdout = process.stdout) {
    let buffer = Buffer.alloc(0);
    let framingMode = 'jsonl';
    let chain = Promise.resolve();

    const writeMessage = (payloadObj, mode) => {
      if (!payloadObj) return;
      const json = JSON.stringify(payloadObj);
      if (mode === 'lsp') {
        const byteLen = Buffer.byteLength(json, 'utf8');
        stdout.write(`Content-Length: ${byteLen}\r\n\r\n${json}`);
      } else {
        stdout.write(`${json}\n`);
      }
    };

    const enqueueRawJson = (rawText, mode) => {
      chain = chain
        .then(async () => {
          let parsed;
          try {
            parsed = safeParseMcpJson(rawText);
          } catch (parseErr) {
            process.stderr.write(`[tepegoz-mcp] JSON parse error: ${parseErr.message}\n`);
            if (parseErr && parseErr.code === 'MCP_DEPTH_EXCEEDED') {
              writeMessage(_jsonRpcError(null, -32600, 'Invalid Request: JSON nesting too deep'), mode);
            } else {
              writeMessage(_jsonRpcError(null, -32700, 'Parse error'), mode);
            }
            return;
          }
          const resp = await handleMessage(parsed);
          if (resp) writeMessage(resp, mode);
        })
        .catch((err) => {
          process.stderr.write(`[tepegoz-mcp] Processing error: ${err && err.stack ? err.stack : String(err)}\n`);
        });
    };

    const drainBuffer = () => {
      while (buffer.length > 0) {
        // Trim leading CR/LF whitespace when scanning for next frame
        let start = 0;
        while (start < buffer.length && (buffer[start] === 0x0d || buffer[start] === 0x0a)) {
          start += 1;
        }
        if (start > 0) {
          buffer = buffer.subarray(start);
        }
        if (buffer.length === 0) break;

        // Check for Content-Length framing
        const probe = buffer.subarray(0, Math.min(buffer.length, 64)).toString('ascii');
        if (/^Content-Length\s*:/i.test(probe)) {
          let sepIdx = buffer.indexOf('\r\n\r\n');
          let sepLen = 4;
          if (sepIdx === -1) {
            sepIdx = buffer.indexOf('\n\n');
            sepLen = 2;
          }
          if (sepIdx === -1) break; // wait for complete header

          const headerStr = buffer.subarray(0, sepIdx).toString('ascii');
          const m = headerStr.match(/Content-Length\s*:\s*(\d+)/i);
          if (!m) {
            buffer = buffer.subarray(sepIdx + sepLen);
            continue;
          }
          const contentLength = Number(m[1]);
          if (!Number.isSafeInteger(contentLength) || contentLength < 0 || contentLength > MAX_MCP_FRAME_BYTES) {
            buffer = Buffer.alloc(0);
            framingMode = 'lsp';
            writeMessage(_jsonRpcError(null, -32600, 'Invalid Request: Content-Length exceeds limit'), 'lsp');
            break;
          }
          const bodyStart = sepIdx + sepLen;
          if (buffer.length < bodyStart + contentLength) break; // wait for full body

          const bodyBuf = buffer.subarray(bodyStart, bodyStart + contentLength);
          buffer = buffer.subarray(bodyStart + contentLength);
          framingMode = 'lsp';
          enqueueRawJson(bodyBuf.toString('utf8'), 'lsp');
          continue;
        }

        // Otherwise newline-delimited JSON-RPC
        const nlIdx = buffer.indexOf(0x0a);
        if (nlIdx === -1) break; // wait for newline

        if (nlIdx > MAX_MCP_FRAME_BYTES) {
          buffer = buffer.subarray(nlIdx + 1);
          framingMode = 'jsonl';
          writeMessage(_jsonRpcError(null, -32600, 'Invalid Request: frame exceeds limit'), 'jsonl');
          continue;
        }

        const line = buffer.subarray(0, nlIdx).toString('utf8').replace(/\r$/, '').trim();
        buffer = buffer.subarray(nlIdx + 1);
        if (!line) continue;

        framingMode = 'jsonl';
        enqueueRawJson(line, framingMode);
      }
    };

    stdin.on('data', (chunk) => {
      const bufChunk = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8');
      if (buffer.length + bufChunk.length > MAX_MCP_BUFFER_BYTES) {
        buffer = Buffer.alloc(0);
        writeMessage(_jsonRpcError(null, -32600, 'Invalid Request: input buffer limit exceeded'), framingMode);
        return;
      }
      buffer = Buffer.concat([buffer, bufChunk]);
      drainBuffer();
    });

    stdin.on('end', () => {
      if (buffer.length > MAX_MCP_FRAME_BYTES) {
        buffer = Buffer.alloc(0);
        writeMessage(_jsonRpcError(null, -32600, 'Invalid Request: frame exceeds limit'), framingMode);
        return;
      }
      const rem = buffer.toString('utf8').trim();
      if (rem && !/^Content-Length\s*:/i.test(rem)) {
        buffer = Buffer.alloc(0);
        enqueueRawJson(rem, framingMode);
      }
    });
  }

  return {
    protocolVersion: PROTOCOL_VERSION,
    serverInfo: { ...SERVER_INFO },
    tools: TOOLS_SPEC,
    handleMessage,
    attachStdio,
  };
}

if (require.main === module) {
  const server = createMcpServer();
  server.attachStdio(process.stdin, process.stdout);
  process.stderr.write('[tepegoz-mcp] Ready on stdio (MCP 2024-11-05)\n');
}

module.exports = {
  createMcpServer,
  TOOLS_SPEC,
  PROTOCOL_VERSION,
  MAX_MCP_FRAME_BYTES,
  MAX_MCP_BUFFER_BYTES,
  MAX_MCP_JSON_DEPTH,
  safeParseMcpJson,
  resolveSafeMcpDataDir,
};
