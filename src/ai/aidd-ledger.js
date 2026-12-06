'use strict';

/**
 * TEPEGÖZ AIDD — Investigation Graph & Coverage Ledger (aidd-ledger.js)
 *
 * Zero external dependencies (Node >=22 built-ins only).
 * - Atomic JSON persistence in ARGUS_DATA_DIR / opts.dataDir via writeJsonAtomic
 * - Tamper-evident SHA-256 hash-chained investigation event log
 * - Deterministic goal-proving coverage tracker for Standard CDD & EDD High-Risk
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { writeJsonAtomic } = require('../core/storage');
const { resolveDataDir } = require('./aidd-sanctions');

const LEDGER_FILENAME = 'aidd-ledger.json';
const LEDGER_VERSION = 1;
const LEDGER_ID_RE = /^[A-Za-z0-9_-]{3,80}$/;
const MAX_FIELD_CHARS = 4000;
const MAX_FACTS_PER_INVESTIGATION = 500;

const FACT_TYPES = new Set([
  'entity',
  'ubo',
  'sanction_hit',
  'adverse_media',
  'payment_flag',
  'crypto_hop',
  'identifier',
  'registry_record',
  'document',
  'osint',
]);

const COVERAGE_STATUSES = new Set([
  'checked_no_hit',
  'hit',
  'inconclusive',
  'skipped',
  'pending',
]);

const COMPLETED_COVERAGE_STATUSES = new Set([
  'checked_no_hit',
  'hit',
  'skipped',
]);

const REQUIRED_CHECKS_BY_PROFILE = {
  standard_cdd: [
    'sanctions_ofac_un_eu',
    'pep_check',
    'adverse_media',
    'ubo_ownership_50pct',
    'identifier_checksum',
  ],
  edd_high_risk: [
    'sanctions_ofac_un_eu',
    'pep_check',
    'adverse_media',
    'ubo_ownership_50pct',
    'identifier_checksum',
    'corp_recon_dns',
    'swift_tbml',
    'fatca_crs',
    'crypto_taint',
    'registry_gleif_sec',
  ],
};

function _makeError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? 'null' : canonicalJson(item))).join(',')}]`;
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

function _sha256Hex(text) {
  return crypto.createHash('sha256').update(String(text), 'utf8').digest('hex');
}

function _computeEntryHash(entry) {
  return _sha256Hex(
    canonicalJson({
      seq: entry.seq,
      ts: entry.ts,
      action: entry.action,
      actor: entry.actor,
      payload: entry.payload,
      prevHash: entry.prevHash,
    })
  );
}

function resolveLedgerPath(dataDirOrOpts) {
  const dataDir =
    dataDirOrOpts && typeof dataDirOrOpts === 'object'
      ? dataDirOrOpts.dataDir
      : dataDirOrOpts;
  return path.join(resolveDataDir(dataDir), LEDGER_FILENAME);
}

function _quarantineCorruptLedger(fp) {
  let corruptPath = `${fp}.corrupt.${Date.now()}`;
  if (fs.existsSync(corruptPath)) {
    corruptPath = `${fp}.corrupt.${Date.now()}.${process.pid}`;
  }
  try {
    fs.renameSync(fp, corruptPath);
  } catch {
    try {
      fs.copyFileSync(fp, corruptPath);
      fs.unlinkSync(fp);
    } catch {
      // best-effort quarantine
    }
  }
}

function _capString(val, max = MAX_FIELD_CHARS) {
  return String(val ?? '').trim().slice(0, max);
}

function _capValue(val, max = MAX_FIELD_CHARS) {
  if (val === undefined || val === null) return null;
  if (typeof val === 'string') return val.slice(0, max);
  if (typeof val === 'number' || typeof val === 'boolean') return val;
  try {
    const json = JSON.stringify(val);
    if (typeof json === 'string' && json.length <= max) return val;
    return { _truncated: true, preview: String(json || '').slice(0, Math.max(64, max - 64)) };
  } catch {
    return String(val).slice(0, max);
  }
}

function _readStore(opts = {}) {
  const fp = resolveLedgerPath(opts.dataDir);
  if (!fs.existsSync(fp)) {
    return { version: LEDGER_VERSION, investigations: {} };
  }
  try {
    if (fs.statSync(fp).isDirectory()) {
      return { version: LEDGER_VERSION, investigations: {} };
    }
    const raw = fs.readFileSync(fp, 'utf8').replace(/^\uFEFF/, '');
    const parsed = JSON.parse(raw);
    if (
      parsed &&
      typeof parsed === 'object' &&
      !Array.isArray(parsed) &&
      parsed.investigations &&
      typeof parsed.investigations === 'object' &&
      !Array.isArray(parsed.investigations)
    ) {
      return {
        version: Number(parsed.version) || LEDGER_VERSION,
        investigations: parsed.investigations,
      };
    }
    _quarantineCorruptLedger(fp);
  } catch {
    _quarantineCorruptLedger(fp);
  }
  return { version: LEDGER_VERSION, investigations: {} };
}

function _writeStore(store, opts = {}) {
  const fp = resolveLedgerPath(opts.dataDir);
  const dir = path.dirname(fp);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  writeJsonAtomic(fp, {
    version: LEDGER_VERSION,
    investigations: store.investigations || {},
  });
}

function _validateId(id) {
  const s = String(id ?? '').trim();
  if (!LEDGER_ID_RE.test(s)) {
    throw _makeError(
      'LEDGER_INVALID_ID',
      'Invalid investigation id (must match /^[A-Za-z0-9_-]{3,80}$/).'
    );
  }
  return s;
}

function _normalizeActor(actor) {
  const s = String(actor ?? 'system').trim().slice(0, 120);
  return s || 'system';
}

function _appendChainedEvent(inv, { action, actor, payload, ts }) {
  if (!Array.isArray(inv.events)) inv.events = [];
  const prev = inv.events.length > 0 ? inv.events[inv.events.length - 1] : null;
  const entry = {
    seq: prev ? prev.seq + 1 : 1,
    ts: ts || new Date().toISOString(),
    action: String(action || 'EVENT'),
    actor: _normalizeActor(actor),
    payload: payload && typeof payload === 'object' ? payload : {},
    prevHash: prev ? prev.entryHash : 'GENESIS',
  };
  entry.entryHash = _computeEntryHash(entry);
  inv.events.push(entry);
  return entry;
}

function verifyLedgerChain(inv) {
  const events = Array.isArray(inv && inv.events) ? inv.events : [];
  if (events.length === 0) {
    return {
      valid: false,
      checkedEvents: 0,
      headHash: null,
      brokenAtSeq: 1,
    };
  }

  for (let i = 0; i < events.length; i += 1) {
    const entry = events[i];
    const expectedSeq = i + 1;
    const prevHashAtFailure = i > 0 ? events[i - 1].entryHash : null;

    if (!entry || typeof entry !== 'object' || entry.seq !== expectedSeq) {
      return {
        valid: false,
        checkedEvents: i,
        headHash: prevHashAtFailure,
        brokenAtSeq: expectedSeq,
      };
    }

    const expectedPrev = i === 0 ? 'GENESIS' : events[i - 1].entryHash;
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        checkedEvents: i,
        headHash: prevHashAtFailure,
        brokenAtSeq: expectedSeq,
      };
    }

    const recomputed = _computeEntryHash(entry);
    if (entry.entryHash !== recomputed) {
      return {
        valid: false,
        checkedEvents: i,
        headHash: prevHashAtFailure,
        brokenAtSeq: expectedSeq,
      };
    }
  }

  return {
    valid: true,
    checkedEvents: events.length,
    headHash: events[events.length - 1].entryHash,
    brokenAtSeq: null,
  };
}

function proveGoal(inv) {
  const rawProfile = String((inv && inv.profile) || 'standard_cdd').trim();
  const profile = REQUIRED_CHECKS_BY_PROFILE[rawProfile] ? rawProfile : 'standard_cdd';
  const requiredChecks = [...REQUIRED_CHECKS_BY_PROFILE[profile]];
  const coverage = inv && inv.coverage && typeof inv.coverage === 'object' ? inv.coverage : {};

  const completedChecks = [];
  const missingChecks = [];

  for (const checkKey of requiredChecks) {
    const entry = coverage[checkKey];
    if (entry && COMPLETED_COVERAGE_STATUSES.has(entry.status)) {
      completedChecks.push(checkKey);
    } else {
      missingChecks.push(checkKey);
    }
  }

  const unresolvedHits = [];
  for (const [checkKey, entry] of Object.entries(coverage)) {
    if (entry && entry.status === 'hit') {
      const rationale = String(entry.rationale || '').trim();
      if (rationale.length < 8) {
        unresolvedHits.push(checkKey);
      }
    }
  }

  const coveragePct = requiredChecks.length > 0
    ? Math.round((completedChecks.length / requiredChecks.length) * 100)
    : 100;
  const readyForSignOff = missingChecks.length === 0 && unresolvedHits.length === 0;

  let verdict = 'INCOMPLETE_COVERAGE';
  if (readyForSignOff) {
    const hasAnyHit = Object.values(coverage).some((e) => e && e.status === 'hit');
    verdict = hasAnyHit ? 'READY_WITH_MITIGATED_HITS' : 'READY_FOR_SIGN_OFF';
  } else if (unresolvedHits.length > 0) {
    verdict = 'BLOCKED_UNRESOLVED_HITS';
  }

  const summary = readyForSignOff
    ? `Profile ${profile}: ${completedChecks.length}/${requiredChecks.length} checks complete (${coveragePct}%), ready for sign-off.`
    : `Profile ${profile}: ${completedChecks.length}/${requiredChecks.length} checks complete (${coveragePct}%), missing=[${missingChecks.join(', ')}], unresolvedHits=[${unresolvedHits.join(', ')}].`;

  return {
    profile,
    requiredChecks,
    completedChecks,
    missingChecks,
    unresolvedHits,
    coveragePct,
    readyForSignOff,
    verdict,
    summary,
  };
}

function createInvestigation(input = {}, opts = {}) {
  if (!input || typeof input !== 'object') {
    throw _makeError('LEDGER_INVALID_INPUT', 'Investigation payload must be an object.');
  }

  const id = _validateId(input.id);
  const store = _readStore(opts);
  if (store.investigations[id]) {
    const existing = store.investigations[id];
    return {
      ...existing,
      created: false,
      goalProof: proveGoal(existing),
      chainVerification: verifyLedgerChain(existing),
    };
  }

  const subject = _capString(input.subject, MAX_FIELD_CHARS);
  if (!subject) {
    throw _makeError('LEDGER_INVALID_SUBJECT', 'Investigation subject is required.');
  }

  const profile = String(input.profile || 'standard_cdd').trim();
  if (!REQUIRED_CHECKS_BY_PROFILE[profile]) {
    throw _makeError(
      'LEDGER_INVALID_PROFILE',
      `Unknown profile "${profile}". Supported: ${Object.keys(REQUIRED_CHECKS_BY_PROFILE).join(', ')}.`
    );
  }

  const subjectType = String(input.subjectType || 'entity').trim().slice(0, 40) || 'entity';
  const jurisdiction = String(input.jurisdiction || '').trim().toUpperCase().slice(0, 16);
  const now = new Date().toISOString();

  const inv = {
    id,
    subject,
    subjectType,
    jurisdiction,
    profile,
    createdAt: now,
    updatedAt: now,
    facts: [],
    coverage: {},
    events: [],
  };

  _appendChainedEvent(inv, {
    action: 'INVESTIGATION_CREATED',
    actor: input.actor || 'system',
    payload: { id, subject, subjectType, jurisdiction, profile },
    ts: now,
  });

  store.investigations[id] = inv;
  _writeStore(store, opts);

  return {
    ...inv,
    created: true,
    goalProof: proveGoal(inv),
    chainVerification: verifyLedgerChain(inv),
  };
}

function listInvestigations(opts = {}) {
  const store = _readStore(opts);
  return Object.values(store.investigations)
    .map((inv) => {
      const goalProof = proveGoal(inv);
      const chain = verifyLedgerChain(inv);
      return {
        id: inv.id,
        subject: inv.subject,
        jurisdiction: inv.jurisdiction,
        profile: inv.profile,
        factCount: Array.isArray(inv.facts) ? inv.facts.length : 0,
        coveragePct: goalProof.coveragePct,
        readyForSignOff: goalProof.readyForSignOff,
        chainValid: chain.valid,
        updatedAt: inv.updatedAt,
      };
    })
    .sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));
}

function getInvestigation(id, opts = {}) {
  const validId = _validateId(id);
  const store = _readStore(opts);
  const inv = store.investigations[validId];
  if (!inv) return null;
  return {
    ...inv,
    goalProof: proveGoal(inv),
    chainVerification: verifyLedgerChain(inv),
  };
}

function recordFact(id, input = {}, opts = {}) {
  const validId = _validateId(id);
  if (!input || typeof input !== 'object') {
    throw _makeError('LEDGER_INVALID_INPUT', 'Fact payload must be an object.');
  }

  const store = _readStore(opts);
  const inv = store.investigations[validId];
  if (!inv) {
    throw _makeError('LEDGER_NOT_FOUND', `Investigation "${validId}" not found.`);
  }

  const factType = String(input.factType || '').trim();
  if (!FACT_TYPES.has(factType)) {
    throw _makeError(
      'LEDGER_INVALID_FACT_TYPE',
      `Invalid factType "${factType}". Allowed: ${[...FACT_TYPES].join(', ')}.`
    );
  }

  if (!Array.isArray(inv.facts)) inv.facts = [];
  if (inv.facts.length >= MAX_FACTS_PER_INVESTIGATION) {
    throw _makeError(
      'LEDGER_FACT_LIMIT_EXCEEDED',
      `Investigation "${validId}" reached maximum fact limit (${MAX_FACTS_PER_INVESTIGATION}).`
    );
  }

  const label = _capString(input.label, MAX_FIELD_CHARS);
  if (!label) {
    throw _makeError('LEDGER_INVALID_INPUT', 'Fact label is required.');
  }

  const rawConf = input.confidence;
  const confidence =
    rawConf === undefined || rawConf === null || !Number.isFinite(Number(rawConf))
      ? 1
      : Math.max(0, Math.min(1, Number(rawConf)));

  const now = new Date().toISOString();
  const factId = `FACT-${inv.facts.length + 1}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
  const fact = {
    factId,
    factType,
    label,
    value: _capValue(input.value, MAX_FIELD_CHARS),
    source: _capString(input.source, 160),
    confidence,
    evidenceRef: input.evidenceRef !== undefined ? _capValue(input.evidenceRef, 512) : null,
    actor: _normalizeActor(input.actor),
    recordedAt: now,
  };

  inv.facts.push(fact);
  inv.updatedAt = now;

  _appendChainedEvent(inv, {
    action: 'FACT_RECORDED',
    actor: input.actor || 'system',
    payload: {
      factId: fact.factId,
      factType: fact.factType,
      label: fact.label,
      value: fact.value,
      source: fact.source,
      confidence: fact.confidence,
      evidenceRef: fact.evidenceRef,
    },
    ts: now,
  });

  _writeStore(store, opts);

  return {
    ...inv,
    fact,
    goalProof: proveGoal(inv),
    chainVerification: verifyLedgerChain(inv),
  };
}

function recordCoverage(id, input = {}, opts = {}) {
  const validId = _validateId(id);
  if (!input || typeof input !== 'object') {
    throw _makeError('LEDGER_INVALID_INPUT', 'Coverage payload must be an object.');
  }

  const store = _readStore(opts);
  const inv = store.investigations[validId];
  if (!inv) {
    throw _makeError('LEDGER_NOT_FOUND', `Investigation "${validId}" not found.`);
  }

  const checkKey = _capString(input.checkKey, 120);
  if (!checkKey) {
    throw _makeError('LEDGER_INVALID_INPUT', 'checkKey is required.');
  }

  const status = String(input.status || '').trim();
  if (!COVERAGE_STATUSES.has(status)) {
    throw _makeError(
      'LEDGER_INVALID_COVERAGE_STATUS',
      `Invalid coverage status "${status}". Allowed: ${[...COVERAGE_STATUSES].join(', ')}.`
    );
  }

  const now = new Date().toISOString();
  const entry = {
    checkKey,
    status,
    rationale: _capString(input.rationale, MAX_FIELD_CHARS),
    evidenceRef: input.evidenceRef !== undefined ? _capValue(input.evidenceRef, 512) : null,
    actor: _normalizeActor(input.actor),
    updatedAt: now,
  };

  if (!inv.coverage || typeof inv.coverage !== 'object') inv.coverage = {};
  inv.coverage[checkKey] = entry;
  inv.updatedAt = now;

  _appendChainedEvent(inv, {
    action: 'COVERAGE_RECORDED',
    actor: input.actor || 'system',
    payload: {
      checkKey: entry.checkKey,
      status: entry.status,
      rationale: entry.rationale,
      evidenceRef: entry.evidenceRef,
    },
    ts: now,
  });

  _writeStore(store, opts);

  return {
    ...inv,
    coverageEntry: entry,
    goalProof: proveGoal(inv),
    chainVerification: verifyLedgerChain(inv),
  };
}

const INGEST_KINDS = new Set(['aidd', 'payment', 'compliance', 'crypto', 'registry']);

function ingestScanResult(id, input = {}, opts = {}) {
  const validId = _validateId(id);
  if (!input || typeof input !== 'object') {
    throw _makeError('LEDGER_INVALID_INPUT', 'ingestScanResult payload must be an object.');
  }

  const kind = String(input.kind || '').trim().toLowerCase();
  if (!INGEST_KINDS.has(kind)) {
    throw _makeError(
      'LEDGER_INVALID_KIND',
      `Invalid ingest kind "${kind}". Allowed: ${[...INGEST_KINDS].join(', ')}.`
    );
  }

  const sr = input.scanResult;
  if (!sr || typeof sr !== 'object' || Array.isArray(sr)) {
    throw _makeError('LEDGER_INVALID_INPUT', 'scanResult must be a non-null object.');
  }

  const actor = _normalizeActor(input.actor || 'workbench');
  const inferredSubject =
    String(
      input.subject ||
        sr.companyName ||
        sr.primaryEntity?.legalName ||
        sr.address ||
        sr.screeningId ||
        sr.checkId ||
        validId
    ).trim() || validId;
  const inferredJurisdiction = String(
    input.jurisdiction || sr.jurisdiction || sr.primaryEntity?.country || ''
  )
    .trim()
    .toUpperCase()
    .slice(0, 16);

  if (!getInvestigation(validId, opts)) {
    createInvestigation(
      {
        id: validId,
        subject: inferredSubject,
        jurisdiction: inferredJurisdiction,
        profile: opts.profile || input.profile || 'standard_cdd',
        actor,
      },
      opts
    );
  }

  const checksToRecord = [];
  let factPayload = null;

  if (kind === 'aidd') {
    const sanctionsHit = Boolean(
      sr.sanctions?.directHit ||
        sr.sanctions?.directSanctionsHit ||
        sr.sanctions?.directTerHit ||
        sr.sanctions?.possibleHit ||
        (Array.isArray(sr.sanctions?.entityResults) &&
          sr.sanctions.entityResults.some((r) => Array.isArray(r.matches) && r.matches.length > 0))
    );
    const pepHit = Boolean(
      sr.sanctions?.pepHit ||
        (Array.isArray(sr.adverseMediaPep?.pepMatches) && sr.adverseMediaPep.pepMatches.length > 0)
    );
    const adverseHit = Boolean(
      (Array.isArray(sr.adverseMediaPep?.adverseMatches) && sr.adverseMediaPep.adverseMatches.length > 0) ||
        (Array.isArray(sr.adverseMediaPep?.items) && sr.adverseMediaPep.items.length > 0) ||
        Number(sr.adverseMediaPep?.score || 0) >= 40
    );
    const ofac50Hit = Boolean(sr.ubo?.ofac50Triggered || sr.uboSummary?.ofac50Triggered);

    factPayload = {
      factType: sanctionsHit ? 'sanction_hit' : 'entity',
      label: `AIDD assessment: ${sr.companyName || inferredSubject} (${sr.riskTier || 'LOW'} ${Number(sr.overallScore || 0)}/100)`,
      value: {
        dossierId: sr.dossierId || null,
        overallScore: Number(sr.overallScore || 0),
        riskTier: sr.riskTier || 'LOW',
        decision: sr.decision || null,
      },
      source: 'aidd-engine',
      confidence: 0.95,
      evidenceRef: sr.dossierId || sr.sha256 || null,
      actor,
    };

    checksToRecord.push(
      {
        checkKey: 'sanctions_ofac_un_eu',
        status: sanctionsHit ? 'hit' : 'checked_no_hit',
        rationale: sanctionsHit
          ? `AIDD sanctions/watchlist hit detected (${sr.riskTier || 'HIGH'}, score ${Number(sr.overallScore || 0)}).`
          : 'AIDD sanctions screening completed with no watchlist match.',
        evidenceRef: sr.dossierId || null,
      },
      {
        checkKey: 'pep_check',
        status: pepHit ? 'hit' : 'checked_no_hit',
        rationale: pepHit
          ? 'AIDD PEP screening identified politically exposed person match.'
          : 'AIDD PEP screening completed with no PEP match.',
        evidenceRef: sr.dossierId || null,
      },
      {
        checkKey: 'adverse_media',
        status: adverseHit ? 'hit' : 'checked_no_hit',
        rationale: adverseHit
          ? `AIDD adverse media screening flagged risk score ${Number(sr.adverseMediaPep?.score || 0)}.`
          : 'AIDD adverse media screening completed with no adverse hit.',
        evidenceRef: sr.dossierId || null,
      },
      {
        checkKey: 'ubo_ownership_50pct',
        status: ofac50Hit ? 'hit' : 'checked_no_hit',
        rationale: ofac50Hit
          ? 'OFAC 50% ownership aggregation rule triggered on UBO graph.'
          : 'UBO ownership graph verified below OFAC 50% sanctions threshold.',
        evidenceRef: sr.dossierId || null,
      }
    );
  } else if (kind === 'payment') {
    const alerts = Array.isArray(sr.alerts) ? sr.alerts : [];
    const paymentHit = Boolean(
      Number(sr.riskScore || 0) >= 50 ||
        alerts.length > 0 ||
        (sr.recommendedAction && sr.recommendedAction !== 'RELEASE')
    );
    factPayload = {
      factType: 'payment_flag',
      label: `Payment/TBML screen (${sr.detectedFormat || 'text'}): ${sr.riskTier || 'LOW'} (${Number(sr.riskScore || 0)}/100)`,
      value: {
        screeningId: sr.screeningId || null,
        riskScore: Number(sr.riskScore || 0),
        recommendedAction: sr.recommendedAction || 'RELEASE',
        alertCodes: alerts.map((a) => a.code).slice(0, 10),
      },
      source: 'aidd-payment-tbml',
      confidence: 0.95,
      evidenceRef: sr.screeningId || null,
      actor,
    };
    checksToRecord.push({
      checkKey: 'swift_tbml',
      status: paymentHit ? 'hit' : 'checked_no_hit',
      rationale: paymentHit
        ? `Payment/TBML alert(s) triggered: ${alerts.map((a) => a.code).slice(0, 5).join(', ') || sr.recommendedAction}.`
        : 'SWIFT/ISO 20022/TBML screening cleared with zero alerts.',
      evidenceRef: sr.screeningId || null,
    });
  } else if (kind === 'compliance') {
    const invalidCount = Number(sr.identifiers?.invalidCount || 0);
    const errors = Array.isArray(sr.errors) ? sr.errors : [];
    const redFlags = Array.isArray(sr.redFlags) ? sr.redFlags : [];
    const idHit =
      invalidCount > 0 ||
      errors.some((e) => /IBAN|BIC|LEI|VKN|TCKN|MERS[Iİ]S|TIN/i.test(String(e)));
    const fatcaCrsHit = Boolean(
      ['FAIL', 'FAIL_CONTRADICTION', 'CURE_REQUIRED'].includes(String(sr.fatca?.status || '')) ||
        ['FAIL', 'MANUAL_REVIEW'].includes(String(sr.crs?.status || '')) ||
        redFlags.length > 0
    );

    factPayload = {
      factType: 'identifier',
      label: `Compliance & FATCA/CRS check: ${sr.overallStatus || 'PASS'} (${Number(sr.riskScore || 0)}/100)`,
      value: {
        checkId: sr.checkId || null,
        overallStatus: sr.overallStatus || 'PASS',
        invalidIdentifiers: invalidCount,
        fatcaStatus: sr.fatca?.status || 'NOT_RUN',
        crsStatus: sr.crs?.status || 'NOT_RUN',
      },
      source: 'aidd-identifiers-fatca-crs',
      confidence: 0.95,
      evidenceRef: sr.checkId || null,
      actor,
    };
    checksToRecord.push(
      {
        checkKey: 'identifier_checksum',
        status: idHit ? 'hit' : 'checked_no_hit',
        rationale: idHit
          ? `Identifier checksum validation failed (${invalidCount} invalid identifier(s)).`
          : 'All financial identifiers passed mathematical checksum validation.',
        evidenceRef: sr.checkId || null,
      },
      {
        checkKey: 'fatca_crs',
        status: fatcaCrsHit ? 'hit' : 'checked_no_hit',
        rationale: fatcaCrsHit
          ? `FATCA/CRS compliance flagged status FATCA=${sr.fatca?.status || 'N/A'}, CRS=${sr.crs?.status || 'N/A'}.`
          : 'FATCA and CRS reasonableness checks passed with no contradictions.',
        evidenceRef: sr.checkId || null,
      }
    );
  } else if (kind === 'crypto') {
    const hopHits = Array.isArray(sr.hopHits) ? sr.hopHits : [];
    const cryptoHit = Boolean(
      sr.directHit || hopHits.length > 0 || Number(sr.exposureScore || 0) >= 50
    );
    factPayload = {
      factType: 'crypto_hop',
      label: `Crypto taint trace (${sr.chain || 'CRYPTO'}): ${sr.exposureType || 'CLEAN_NO_EXPOSURE'} (${Number(sr.exposureScore || 0)}/100)`,
      value: {
        traceId: sr.traceId || null,
        address: sr.address || null,
        chain: sr.chain || null,
        exposureScore: Number(sr.exposureScore || 0),
        hopHitsCount: hopHits.length,
      },
      source: 'aidd-crypto-registry',
      confidence: 0.95,
      evidenceRef: sr.traceId || sr.address || null,
      actor,
    };
    checksToRecord.push({
      checkKey: 'crypto_taint',
      status: cryptoHit ? 'hit' : 'checked_no_hit',
      rationale: cryptoHit
        ? `Crypto wallet exposure detected (${sr.exposureType || 'TAINTED'}, score ${Number(sr.exposureScore || 0)}).`
        : `Crypto trace completed (${sr.chain || 'wallet'}) with zero sanctioned exposure.`,
      evidenceRef: sr.traceId || sr.address || null,
    });
  } else if (kind === 'registry') {
    const warnings = Array.isArray(sr.warnings) ? sr.warnings : [];
    const regHit = Boolean(
      sr.uboAnalysis?.ofac50Triggered ||
        Number(sr.uboAnalysis?.opacityScore || 0) >= 75 ||
        warnings.some((w) => /döngü|cycle|risk/i.test(String(w)))
    );
    factPayload = {
      factType: 'registry_record',
      label: `Corporate registry resolution: ${sr.primaryEntity?.legalName || inferredSubject}`,
      value: {
        lei: sr.primaryEntity?.lei || sr.query?.lei || null,
        gleifRecordsCount: Number(sr.gleifRecordsCount || 0),
        isPublicIssuer: Boolean(sr.secEdgar?.isPublicIssuer || sr.primaryEntity?.isPublicListed),
      },
      source: 'aidd-crypto-registry',
      confidence: 0.9,
      evidenceRef: sr.primaryEntity?.lei || sr.secEdgar?.cik || null,
      actor,
    };
    checksToRecord.push({
      checkKey: 'registry_gleif_sec',
      status: regHit ? 'hit' : 'checked_no_hit',
      rationale: regHit
        ? 'Corporate registry UBO resolution detected high opacity or ownership cycle.'
        : 'GLEIF / SEC EDGAR corporate registry resolution completed cleanly.',
      evidenceRef: sr.primaryEntity?.lei || null,
    });
  }

  recordFact(validId, factPayload, opts);

  const recordedChecks = [];
  let latestInv = null;
  for (const chk of checksToRecord) {
    latestInv = recordCoverage(
      validId,
      {
        checkKey: chk.checkKey,
        status: chk.status,
        rationale: chk.rationale,
        evidenceRef: chk.evidenceRef,
        actor,
      },
      opts
    );
    recordedChecks.push(chk.checkKey);
  }

  const investigation = getInvestigation(validId, opts) || latestInv;
  return {
    ok: true,
    id: validId,
    kind,
    recordedChecks,
    investigation,
    goalProof: investigation.goalProof,
    chainVerification: investigation.chainVerification,
  };
}

function verifyLedgerById(id, opts = {}) {
  const validId = _validateId(id);
  const store = _readStore(opts);
  const inv = store.investigations[validId];
  if (!inv) {
    return {
      id: validId,
      found: false,
      valid: false,
      checkedEvents: 0,
      headHash: null,
      brokenAtSeq: null,
    };
  }
  return {
    id: validId,
    found: true,
    ...verifyLedgerChain(inv),
  };
}

module.exports = {
  LEDGER_ID_RE,
  FACT_TYPES,
  COVERAGE_STATUSES,
  REQUIRED_CHECKS_BY_PROFILE,
  MAX_FIELD_CHARS,
  MAX_FACTS_PER_INVESTIGATION,
  canonicalJson,
  resolveLedgerPath,
  createInvestigation,
  listInvestigations,
  getInvestigation,
  recordFact,
  recordCoverage,
  ingestScanResult,
  proveGoal,
  verifyLedgerChain,
  verifyLedgerById,
};
