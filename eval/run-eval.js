'use strict';

/**
 * TEPEGÖZ AIDD — Deterministic Offline Evaluation & Quality-Gate Runner
 *
 * Evaluates Precision / Recall / F1 / FPR across 4 golden compliance suites:
 *   1. phonetics_transliteration
 *   2. payment_tbml_maritime
 *   3. identifiers_fatca_crs
 *   4. crypto_multi_hop
 *
 * 100% deterministic offline, zero network calls, zero external dependencies.
 */

const aiddPhonetics = require('../src/ai/aidd-phonetics');
const aiddPaymentTbml = require('../src/ai/aidd-payment-tbml');
const aiddIdentifiers = require('../src/ai/aidd-identifiers-fatca-crs');
const aiddCrypto = require('../src/ai/aidd-crypto-registry');

const QUALITY_GATES = {
  minF1: 0.90,
  maxFpr: 0.15,
};

function _round4(n) {
  return Number(Number(n || 0).toFixed(4));
}

function computeMetrics(cases) {
  const list = Array.isArray(cases) ? cases : [];
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;

  for (const c of list) {
    const expected = Boolean(c && c.expected);
    const predicted = Boolean(c && c.predicted);
    if (expected && predicted) tp += 1;
    else if (!expected && predicted) fp += 1;
    else if (!expected && !predicted) tn += 1;
    else fn += 1;
  }

  const precision = tp + fp > 0 ? tp / (tp + fp) : (fn === 0 ? 1 : 0);
  const recall = tp + fn > 0 ? tp / (tp + fn) : (fp === 0 ? 1 : 0);
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;

  return {
    total: list.length,
    tp,
    fp,
    tn,
    fn,
    precision: _round4(precision),
    recall: _round4(recall),
    f1: _round4(f1),
    fpr: _round4(fpr),
  };
}

function _runPhoneticsSuite() {
  const vectors = [
    {
      id: 'ph-cyr-putin',
      label: 'Cyrillic Владимир Путин -> Vladimir Putin',
      query: 'Владимир Путин',
      candidate: 'Vladimir Putin',
      expected: true,
    },
    {
      id: 'ph-cyr-ivanov',
      label: 'Cyrillic Сергей Иванов -> Sergey Ivanov',
      query: 'Сергей Иванов',
      candidate: 'Sergey Ivanov',
      expected: true,
    },
    {
      id: 'ph-ara-ali',
      label: 'Arabic محمد علي -> Mohammed Aly',
      query: 'محمد علي',
      candidate: 'Mohammed Aly',
      expected: true,
    },
    {
      id: 'ph-ara-mansour',
      label: 'Arabic خالد المنصور -> Khalid Al-Mansour',
      query: 'خالد المنصور',
      candidate: 'Khalid Al-Mansour',
      expected: true,
    },
    {
      id: 'ph-grk-nikolaos',
      label: 'Greek Νικόλαος Παπαδόπουλος -> Nikolaos Papadopoulos',
      query: 'Νικόλαος Παπαδόπουλος',
      candidate: 'Nikolaos Papadopoulos',
      expected: true,
    },
    {
      id: 'ph-hom-paypal',
      label: 'Mixed-script homoglyph Pаypal (Cyrillic a)',
      query: 'P\u0430ypal',
      candidate: 'Paypal',
      expected: true,
    },
    {
      id: 'ph-hom-apple',
      label: 'Mixed-script homoglyph Αpple (Greek Alpha)',
      query: '\u0391pple',
      candidate: 'Apple',
      expected: true,
    },
    {
      id: 'ph-tur-ozturk',
      label: 'Turkish Şükrü Öztürk -> Sukru Ozturk',
      query: 'Şükrü Öztürk',
      candidate: 'Sukru Ozturk',
      expected: true,
    },
    {
      id: 'ph-neg-1',
      label: 'Unrelated Cyrillic vs John Smith',
      query: 'Владимир Путин',
      candidate: 'John Smith',
      expected: false,
    },
    {
      id: 'ph-neg-2',
      label: 'Unrelated Arabic vs Hans Mueller',
      query: 'محمد علي',
      candidate: 'Hans Mueller',
      expected: false,
    },
    {
      id: 'ph-neg-3',
      label: 'Unrelated clean Latin companies',
      query: 'Anadolu Tekstil AS',
      candidate: 'Nordic Maritime Logistics Ltd',
      expected: false,
    },
  ];

  const cases = vectors.map((v) => {
    const score = aiddPhonetics.phoneticNameScore(v.query, v.candidate);
    const script = aiddPhonetics.analyzeNameScript(v.query);
    const predicted = score >= 72 || Boolean(script.homoglyphEvasion);
    return {
      id: v.id,
      label: v.label,
      expected: v.expected,
      predicted,
      detail: { score, homoglyphEvasion: script.homoglyphEvasion, scripts: script.scripts },
    };
  });

  return { metrics: computeMetrics(cases), cases };
}

async function _runPaymentTbmlSuite() {
  const syntheticScreenFn = async (party) => {
    const name = String(party?.name || '').toUpperCase();
    if (name.includes('NORTH STAR SANCTIONED')) {
      return {
        ok: true,
        highestScore: 96,
        riskLevel: 'EXACT',
        matches: [
          {
            id: 'SYN-OFAC-001',
            list: 'OFAC_SDN',
            name: 'NORTH STAR SANCTIONED TRADING LLC',
            score: 96,
            categories: ['SANCTIONS'],
            matchReason: 'SYNTHETIC_EVAL_HIT',
          },
        ],
      };
    }
    return { ok: true, highestScore: 0, riskLevel: 'CLEAR', matches: [] };
  };

  const vectors = [
    {
      id: 'pay-sanctioned-bic',
      label: 'SWIFT MT103 with sanctioned BIC SABRRUMMXXX',
      expected: true,
      input: {
        rawText: [
          '{1:F01DEUTDEFFXXXX0000000000}',
          '{2:I103SABRRUMMXXXXN}',
          '{4:',
          ':20:REF-EVAL-001',
          ':23B:CRED',
          ':32A:261205USD150000,00',
          ':50K:/DE89370400440532013000',
          'RHEINISCHE MASCHINENBAU GMBH',
          ':59:/RU020445252250000001',
          'VOLGA TRADING LLC',
          ':70:INDUSTRIAL VALVES',
          '-}',
        ].join('\n'),
      },
    },
    {
      id: 'pay-pacs008-sanctioned-party',
      label: 'ISO 20022 pacs.008 with synthetic sanctioned beneficiary',
      expected: true,
      input: {
        rawText: [
          '<?xml version="1.0" encoding="UTF-8"?>',
          '<Document><FIToFICstmrCdtTrf><GrpHdr><MsgId>EVAL-PACS-001</MsgId></GrpHdr>',
          '<CdtTrfTxInf><IntrBkSttlmAmt Ccy="USD">88000.00</IntrBkSttlmAmt>',
          '<Dbtr><Nm>Alpine Logistics AG</Nm></Dbtr>',
          '<DbtrAgt><FinInstnId><BICFI>UBSWCHZHXXX</BICFI></FinInstnId></Dbtr>',
          '<Cdtr><Nm>North Star Sanctioned Trading</Nm></Cdtr>',
          '<CdtrAgt><FinInstnId><BICFI>ISBKTRISXXX</BICFI></FinInstnId></Cdtr>',
          '</CdtTrfTxInf></FIToFICstmrCdtTrf></Document>',
        ].join(''),
      },
    },
    {
      id: 'pay-chpl-854231',
      label: 'Commercial invoice with CHPL Tier 1 HS 854231',
      expected: true,
      input: {
        rawText: 'Commercial Invoice #901: Integrated circuits FPGA HS 854231 shipped via transshipment.',
      },
    },
    {
      id: 'pay-chpl-848210',
      label: 'Commercial invoice with CHPL dual-use HS 848210',
      expected: true,
      input: {
        rawText: 'Packing List #412: Precision ball bearings HS: 8482.10 for industrial turbines.',
      },
    },
    {
      id: 'pay-maritime-dark-fleet',
      label: 'Invalid IMO 9123450 + shadow fleet Gabon MMSI 626123456',
      expected: true,
      input: {
        rawText: 'Bill of Lading Vessel IMO 9123450 MMSI 626123456 crude oil cargo.',
      },
    },
    {
      id: 'pay-clean-mt103',
      label: 'Clean SWIFT MT103 DEUTDEFF -> ISBKTRIS',
      expected: false,
      input: {
        rawText: [
          '{1:F01DEUTDEFFXXXX0000000000}',
          '{2:I103ISBKTRISXXXXN}',
          '{4:',
          ':20:REF-CLEAN-101',
          ':23B:CRED',
          ':32A:261205EUR42500,00',
          ':50K:/DE89370400440532013000',
          'RHEINISCHE TEXTIL GMBH',
          ':59:/TR330006100519786457841326',
          'ANADOLU PAMUK TEKSTIL AS',
          ':70:COTTON YARN INVOICE 2026-88',
          '-}',
        ].join('\n'),
      },
    },
    {
      id: 'pay-clean-pacs008',
      label: 'Clean ISO 20022 pacs.008 CHASUS33 -> BNPAFRPP',
      expected: false,
      input: {
        rawText: [
          '<?xml version="1.0" encoding="UTF-8"?>',
          '<Document><FIToFICstmrCdtTrf><GrpHdr><MsgId>EVAL-CLEAN-002</MsgId></GrpHdr>',
          '<CdtTrfTxInf><IntrBkSttlmAmt Ccy="EUR">19200.00</IntrBkSttlmAmt>',
          '<Dbtr><Nm>Hudson Bakery Supply Inc</Nm></Dbtr>',
          '<DbtrAgt><FinInstnId><BICFI>CHASUS33XXX</BICFI></FinInstnId></Dbtr>',
          '<Cdtr><Nm>Lyon Patisserie Equipement SA</Nm></Cdtr>',
          '<CdtrAgt><FinInstnId><BICFI>BNPAFRPPXXX</BICFI></FinInstnId></Cdtr>',
          '</CdtTrfTxInf></FIToFICstmrCdtTrf></Document>',
        ].join(''),
      },
    },
    {
      id: 'pay-clean-maritime',
      label: 'Clean Turkish vessel valid IMO 9074729 + MMSI 271001234',
      expected: false,
      input: {
        rawText: 'Charter party MV Marmara IMO 9074729 MMSI 271001234 wheat grain shipment.',
      },
    },
  ];

  const cases = [];
  for (const v of vectors) {
    const res = await aiddPaymentTbml.screenPaymentOrTrade(v.input, {
      screenFn: syntheticScreenFn,
    });
    const predicted = res.alerts.length > 0 && res.riskScore >= 50;
    cases.push({
      id: v.id,
      label: v.label,
      expected: v.expected,
      predicted,
      detail: {
        riskScore: res.riskScore,
        riskTier: res.riskTier,
        recommendedAction: res.recommendedAction,
        alertCodes: res.alerts.map((a) => a.code),
      },
    });
  }

  return { metrics: computeMetrics(cases), cases };
}

function _runIdentifiersFatcaCrsSuite() {
  const vectors = [
    {
      id: 'id-invalid-iban',
      label: 'Invalid TR IBAN checksum',
      expected: true,
      input: {
        identifiers: { ibans: ['TR330006100519786457841327'] },
      },
    },
    {
      id: 'id-invalid-lei',
      label: 'Invalid ISO 17442 LEI checksum',
      expected: true,
      input: {
        identifiers: { leis: ['5493001KJTIIGC8Y1R13'] },
      },
    },
    {
      id: 'id-invalid-vkn-tckn',
      label: 'Invalid Turkish VKN and TCKN check digits',
      expected: true,
      input: {
        identifiers: { vkns: ['1234567890'], tckns: ['10000000147'] },
      },
    },
    {
      id: 'id-fatca-contradiction',
      label: 'FATCA contradiction: US birth + +1 phone with declaredUsPerson:false',
      expected: true,
      input: {
        fatca: {
          declaredUsPerson: false,
          birthCountry: 'US',
          phones: ['+1-212-555-0199'],
        },
      },
    },
    {
      id: 'id-crs-mismatch',
      label: 'CRS mismatch: declared TR with DE IBAN and +49 phone',
      expected: true,
      input: {
        identifiers: { ibans: ['DE89370400440532013000'], vkns: ['1000000000'] },
        crs: {
          taxResidencies: [{ country: 'TR', tin: '1000000000' }],
          phones: ['+49 30 901820'],
        },
      },
    },
    {
      id: 'id-clean-tr-corp',
      label: 'Clean TR corporate profile (valid IBAN, LEI, VKN, CRS TR)',
      expected: false,
      input: {
        identifiers: {
          ibans: ['TR330006100519786457841326'],
          leis: ['5493001KJTIIGC8Y1R12'],
          vkns: ['1000000000'],
        },
        fatca: { declaredUsPerson: false },
        crs: {
          taxResidencies: [{ country: 'TR', tin: '1000000000' }],
          addressCountry: 'TR',
        },
      },
    },
    {
      id: 'id-clean-de-profile',
      label: 'Clean DE profile (valid DE IBAN, valid DE TIN, matching +49 phone)',
      expected: false,
      input: {
        identifiers: {
          ibans: ['DE89370400440532013000'],
          leis: ['5493001KJTIIGC8Y1R12'],
        },
        fatca: { declaredUsPerson: false },
        crs: {
          taxResidencies: [{ country: 'DE', tin: '12345678901' }],
          phones: ['+49 30 901820'],
        },
      },
    },
    {
      id: 'id-clean-tckn',
      label: 'Clean Turkish TCKN + TR IBAN validation',
      expected: false,
      input: {
        identifiers: {
          ibans: ['TR330006100519786457841326'],
          tckns: ['10000000146'],
        },
      },
    },
  ];

  const cases = vectors.map((v) => {
    const res = aiddIdentifiers.runFinancialComplianceCheck(v.input);
    const predicted = res.overallStatus !== 'PASS' || res.identifiers.invalidCount > 0;
    return {
      id: v.id,
      label: v.label,
      expected: v.expected,
      predicted,
      detail: {
        overallStatus: res.overallStatus,
        riskScore: res.riskScore,
        invalidCount: res.identifiers.invalidCount,
        errors: res.errors.slice(0, 3),
        warnings: res.warnings.slice(0, 3),
      },
    };
  });

  return { metrics: computeMetrics(cases), cases };
}

async function _runCryptoMultiHopSuite() {
  const W_TORNADO = '0x8589427373D6D84E98730D7795D8f6f8731FDA16';
  const W_LAZARUS = '0x098b716b8aaf21512996dc57eb0615e2383e2f96';
  const W_GARANTEX = '0x6f1ca141a28907f78ebaa64fb83a9088b02a8352';
  const W_HOP1_TARGET = '0x1111111111111111111111111111111111111111';
  const W_HOP2_TARGET = '0x2222222222222222222222222222222222222222';
  const W_HOP2_BRIDGE = '0x3333333333333333333333333333333333333333';

  const W_SINBAD_BTC = 'bc1q2s3rjwvam9dt2ftt4sqxqjf3twav0gdx0k0q2etxflx38c3x8tnssdmnjq';
  const W_BTC_HOP1_TARGET = 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh';
  const W_BTC_CLEAN = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';
  const W_BTC_PEER = 'bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l';
  const W_TRX_CLEAN = 'T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb';
  const W_TRX_PEER = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t';

  const stubFetchImpl = async (url) => {
    const u = String(url).toLowerCase();
    const okJson = (obj) => ({
      ok: true,
      status: 200,
      text: async () => JSON.stringify(obj),
    });

    if (u.includes(W_HOP1_TARGET)) {
      return okJson({
        items: [{ hash: '0xtx1', from: W_HOP1_TARGET, to: W_LAZARUS }],
      });
    }
    if (u.includes(W_HOP2_TARGET)) {
      return okJson({
        items: [{ hash: '0xtx2a', from: W_HOP2_TARGET, to: W_HOP2_BRIDGE }],
      });
    }
    if (u.includes(W_HOP2_BRIDGE)) {
      return okJson({
        items: [{ hash: '0xtx2b', from: W_HOP2_BRIDGE, to: W_GARANTEX }],
      });
    }
    if (u.includes(W_BTC_HOP1_TARGET)) {
      return okJson([
        {
          txid: 'btctx1',
          vin: [{ prevout: { scriptpubkey_address: W_BTC_HOP1_TARGET } }],
          vout: [{ scriptpubkey_address: W_SINBAD_BTC }],
        },
      ]);
    }
    if (u.includes(W_BTC_CLEAN)) {
      return okJson([
        {
          txid: 'btctxc1',
          vin: [{ prevout: { scriptpubkey_address: W_BTC_CLEAN } }],
          vout: [{ scriptpubkey_address: W_BTC_PEER }],
        },
      ]);
    }
    if (u.includes(W_BTC_PEER)) {
      return okJson([]);
    }
    if (u.includes(W_TRX_CLEAN.toLowerCase())) {
      return okJson({
        data: [{ txID: 'trxtx1', from: W_TRX_CLEAN, to: W_TRX_PEER }],
      });
    }
    if (u.includes(W_TRX_PEER.toLowerCase())) {
      return okJson({ data: [] });
    }
    return okJson({ items: [], data: [] });
  };

  const vectors = [
    {
      id: 'cry-hop0-tornado',
      label: 'Hop 0 direct OFAC Tornado Cash ETH wallet',
      address: W_TORNADO,
      maxHops: 0,
      expected: true,
    },
    {
      id: 'cry-hop1-lazarus',
      label: 'Hop 1 ETH counterparty to OFAC Lazarus Group',
      address: W_HOP1_TARGET,
      maxHops: 1,
      expected: true,
    },
    {
      id: 'cry-hop2-garantex',
      label: 'Hop 2 indirect ETH exposure to OFAC Garantex',
      address: W_HOP2_TARGET,
      maxHops: 2,
      expected: true,
    },
    {
      id: 'cry-hop1-btc-sinbad',
      label: 'Hop 1 BTC counterparty to OFAC Sinbad.io Mixer',
      address: W_BTC_HOP1_TARGET,
      maxHops: 1,
      expected: true,
    },
    {
      id: 'cry-clean-btc',
      label: 'Clean BTC wallet (2-hop offline trace)',
      address: W_BTC_CLEAN,
      maxHops: 2,
      expected: false,
    },
    {
      id: 'cry-clean-trx',
      label: 'Clean TRX wallet (2-hop offline trace)',
      address: W_TRX_CLEAN,
      maxHops: 2,
      expected: false,
    },
  ];

  const cases = [];
  for (const v of vectors) {
    const res = await aiddCrypto.traceCryptoExposure(v.address, {
      maxHops: v.maxHops,
      fetchImpl: stubFetchImpl,
    });
    const predicted = res.exposureScore >= 50;
    cases.push({
      id: v.id,
      label: v.label,
      expected: v.expected,
      predicted,
      detail: {
        chain: res.chain,
        exposureType: res.exposureType,
        exposureScore: res.exposureScore,
        riskTier: res.riskTier,
        hopHitsCount: res.hopHits.length,
      },
    });
  }

  return { metrics: computeMetrics(cases), cases };
}

async function runEvalSuite() {
  const suites = {
    phonetics_transliteration: _runPhoneticsSuite(),
    payment_tbml_maritime: await _runPaymentTbmlSuite(),
    identifiers_fatca_crs: _runIdentifiersFatcaCrsSuite(),
    crypto_multi_hop: await _runCryptoMultiHopSuite(),
  };

  const allCases = Object.values(suites).flatMap((s) => s.cases);
  const overallMetrics = computeMetrics(allCases);
  const passedGate =
    overallMetrics.f1 >= QUALITY_GATES.minF1 &&
    overallMetrics.fpr <= QUALITY_GATES.maxFpr;

  return {
    ok: passedGate,
    generatedAt: new Date().toISOString(),
    gates: { ...QUALITY_GATES },
    suites,
    overall: {
      ...overallMetrics,
      passedGate,
    },
  };
}

function _formatTable(report) {
  const lines = [
    'TEPEGÖZ AIDD Offline Benchmark Report',
    `Quality Gates: minF1 >= ${report.gates.minF1.toFixed(2)}, maxFpr <= ${report.gates.maxFpr.toFixed(2)}`,
    '',
    '| Suite | Total | TP | FP | TN | FN | Precision | Recall | F1 | FPR |',
    '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|',
  ];

  for (const [name, suite] of Object.entries(report.suites)) {
    const m = suite.metrics;
    lines.push(
      `| ${name} | ${m.total} | ${m.tp} | ${m.fp} | ${m.tn} | ${m.fn} | ${m.precision.toFixed(4)} | ${m.recall.toFixed(4)} | ${m.f1.toFixed(4)} | ${m.fpr.toFixed(4)} |`
    );
  }

  const o = report.overall;
  lines.push(
    `| **OVERALL** | **${o.total}** | **${o.tp}** | **${o.fp}** | **${o.tn}** | **${o.fn}** | **${o.precision.toFixed(4)}** | **${o.recall.toFixed(4)}** | **${o.f1.toFixed(4)}** | **${o.fpr.toFixed(4)}** |`
  );
  lines.push('');
  lines.push(`Gate Status: ${o.passedGate ? 'PASS' : 'FAIL'}`);
  return lines.join('\n');
}

if (require.main === module) {
  const asJson = process.argv.includes('--json');
  runEvalSuite()
    .then((report) => {
      if (asJson) {
        process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
      } else {
        process.stdout.write(`${_formatTable(report)}\n`);
      }
      process.exitCode = report.overall.passedGate ? 0 : 1;
    })
    .catch((err) => {
      process.stderr.write(`Eval runner error: ${err && err.stack ? err.stack : String(err)}\n`);
      process.exitCode = 1;
    });
}

module.exports = {
  runEvalSuite,
  computeMetrics,
  QUALITY_GATES,
};
