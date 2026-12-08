      // --- M18-M27 AIDD: OFAC / UN Sanctions, Multi-Tier UBO, Ledger & Eval ---
      const paneAiddEl = document.getElementById("paneAidd");
      const aiddFeedStatusBadge = document.getElementById("aiddFeedStatusBadge");
      const aiddFeedShaBadge = document.getElementById("aiddFeedShaBadge");
      const aiddFeedSummary = document.getElementById("aiddFeedSummary");
      const aiddFeedCardTitle = document.getElementById("aiddFeedCardTitle");
      const aiddLangToggleBtn = document.getElementById("aiddLangToggleBtn");
      const aiddSyncBtn = document.getElementById("aiddSyncBtn");
      const aiddCompanyInput = document.getElementById("aiddCompanyInput");
      const aiddCountryInput = document.getElementById("aiddCountryInput");
      const aiddLeiInput = document.getElementById("aiddLeiInput");
      const aiddDomainInput = document.getElementById("aiddDomainInput");
      const aiddThresholdSelect = document.getElementById("aiddThresholdSelect");
      const aiddStructureInput = document.getElementById("aiddStructureInput");
      const aiddAssessBtn = document.getElementById("aiddAssessBtn");
      const aiddCorpReconBtn = document.getElementById("aiddCorpReconBtn");
      const aiddCorpReconResult = document.getElementById("aiddCorpReconResult");
      const aiddExportPdfBtn = document.getElementById("aiddExportPdfBtn");
      const aiddExportSvgBtn = document.getElementById("aiddExportSvgBtn");
      const aiddExportHtmlBtn = document.getElementById("aiddExportHtmlBtn");
      const aiddExportBodsBtn = document.getElementById("aiddExportBodsBtn");
      const aiddExportSarBtn = document.getElementById("aiddExportSarBtn");
      const aiddSarPreview = document.getElementById("aiddSarPreview");
      const aiddExportMdBtn = document.getElementById("aiddExportMdBtn");
      const aiddExportJsonBtn = document.getElementById("aiddExportJsonBtn");
      const aiddUboGraphWrap = document.getElementById("aiddUboGraphWrap");
      const aiddUboGraphBadge = document.getElementById("aiddUboGraphBadge");
      const aiddCompareBaseSelect = document.getElementById("aiddCompareBaseSelect");
      const aiddCompareTargetSelect = document.getElementById("aiddCompareTargetSelect");
      const aiddCompareBtn = document.getElementById("aiddCompareBtn");
      const aiddCompareResult = document.getElementById("aiddCompareResult");
      const aiddStatusText = document.getElementById("aiddStatusText");
      const aiddScreenInput = document.getElementById("aiddScreenInput");
      const aiddScreenCategory = document.getElementById("aiddScreenCategory");
      const aiddScreenType = document.getElementById("aiddScreenType");
      const aiddScreenCountry = document.getElementById("aiddScreenCountry");
      const aiddScreenBtn = document.getElementById("aiddScreenBtn");
      const aiddScreenResult = document.getElementById("aiddScreenResult");
      const aiddKpiGrid = document.getElementById("aiddKpiGrid");
      const aiddUboSvg = document.getElementById("aiddUboSvg");
      const aiddCardsGrid = document.getElementById("aiddCardsGrid");
      const aiddDossiersList = document.getElementById("aiddDossiersList");
      const aiddRefreshDossiersBtn = document.getElementById("aiddRefreshDossiersBtn");
      const aiddPkycBtn = document.getElementById("aiddPkycBtn");
      const aiddPkycResult = document.getElementById("aiddPkycResult");
      const aiddGoodGuyBadge = document.getElementById("aiddGoodGuyBadge");
      const aiddBatchFileInput = document.getElementById("aiddBatchFileInput");
      const aiddBatchInput = document.getElementById("aiddBatchInput");
      const aiddBatchRunBtn = document.getElementById("aiddBatchRunBtn");
      const aiddBatchCsvBtn = document.getElementById("aiddBatchCsvBtn");
      const aiddBatchJsonBtn = document.getElementById("aiddBatchJsonBtn");
      const aiddBatchKpiGrid = document.getElementById("aiddBatchKpiGrid");
      const aiddBatchTableWrap = document.getElementById("aiddBatchTableWrap");
      const aiddNetworkRunBtn = document.getElementById("aiddNetworkRunBtn");
      const aiddNetworkSvgBtn = document.getElementById("aiddNetworkSvgBtn");
      const aiddNetworkGraphWrap = document.getElementById("aiddNetworkGraphWrap");
      const aiddNetworkSvg = document.getElementById("aiddNetworkSvg");
      const aiddNetworkDetails = document.getElementById("aiddNetworkDetails");
      const aiddCaseOpenBtn = document.getElementById("aiddCaseOpenBtn");
      const aiddCaseRefreshBtn = document.getElementById("aiddCaseRefreshBtn");
      const aiddCaseListWrap = document.getElementById("aiddCaseListWrap");
      const aiddCaseDetailWrap = document.getElementById("aiddCaseDetailWrap");
      const aiddCaseSlaBadge = document.getElementById("aiddCaseSlaBadge");
      const aiddCaseChainBadge = document.getElementById("aiddCaseChainBadge");
      const aiddEvidenceTitle = document.getElementById("aiddEvidenceTitle");
      const aiddEvidenceSummary = document.getElementById("aiddEvidenceSummary");
      const aiddEvidenceActor = document.getElementById("aiddEvidenceActor");
      const aiddEvidenceAddBtn = document.getElementById("aiddEvidenceAddBtn");
      const aiddMakerId = document.getElementById("aiddMakerId");
      const aiddMakerRec = document.getElementById("aiddMakerRec");
      const aiddMakerRationale = document.getElementById("aiddMakerRationale");
      const aiddMakerSubmitBtn = document.getElementById("aiddMakerSubmitBtn");
      const aiddCheckerId = document.getElementById("aiddCheckerId");
      const aiddCheckerAction = document.getElementById("aiddCheckerAction");
      const aiddCheckerRationale = document.getElementById("aiddCheckerRationale");
      const aiddCheckerApproveBtn = document.getElementById("aiddCheckerApproveBtn");
      const aiddCaseVerifyBtn = document.getElementById("aiddCaseVerifyBtn");
      const aiddWatchName = document.getElementById("aiddWatchName");
      const aiddWatchCadence = document.getElementById("aiddWatchCadence");
      const aiddWatchAddBtn = document.getElementById("aiddWatchAddBtn");
      const aiddWatchListWrap = document.getElementById("aiddWatchListWrap");
      const aiddWatchSweepBtn = document.getElementById("aiddWatchSweepBtn");
      const aiddWatchSweepResult = document.getElementById("aiddWatchSweepResult");
      const aiddPaymentTitle = document.getElementById("aiddPaymentTitle");
      const aiddPaymentFormat = document.getElementById("aiddPaymentFormat");
      const aiddPaymentInput = document.getElementById("aiddPaymentInput");
      const aiddPaymentSampleMt103Btn = document.getElementById("aiddPaymentSampleMt103Btn");
      const aiddPaymentSamplePacsBtn = document.getElementById("aiddPaymentSamplePacsBtn");
      const aiddPaymentRunBtn = document.getElementById("aiddPaymentRunBtn");
      const aiddPaymentResultWrap = document.getElementById("aiddPaymentResultWrap");
      const aiddCompTitle = document.getElementById("aiddCompTitle");
      const aiddCompIban = document.getElementById("aiddCompIban");
      const aiddCompLei = document.getElementById("aiddCompLei");
      const aiddCompVkn = document.getElementById("aiddCompVkn");
      const aiddCompTaxRes = document.getElementById("aiddCompTaxRes");
      const aiddCompUsDeclared = document.getElementById("aiddCompUsDeclared");
      const aiddCompBirthCountry = document.getElementById("aiddCompBirthCountry");
      const aiddCompPhone = document.getElementById("aiddCompPhone");
      const aiddCompDocText = document.getElementById("aiddCompDocText");
      const aiddCompSampleBtn = document.getElementById("aiddCompSampleBtn");
      const aiddCompRunBtn = document.getElementById("aiddCompRunBtn");
      const aiddCompResultWrap = document.getElementById("aiddCompResultWrap");
      const aiddCryptoTitle = document.getElementById("aiddCryptoTitle");
      const aiddCryptoAddr = document.getElementById("aiddCryptoAddr");
      const aiddCryptoHops = document.getElementById("aiddCryptoHops");
      const aiddCryptoSampleBtn = document.getElementById("aiddCryptoSampleBtn");
      const aiddCryptoTraceBtn = document.getElementById("aiddCryptoTraceBtn");
      const aiddCryptoSvgBtn = document.getElementById("aiddCryptoSvgBtn");
      const aiddCryptoGraphWrap = document.getElementById("aiddCryptoGraphWrap");
      const aiddCryptoSvg = document.getElementById("aiddCryptoSvg");
      const aiddCryptoResultWrap = document.getElementById("aiddCryptoResultWrap");
      const aiddRegTitle = document.getElementById("aiddRegTitle");
      const aiddRegLei = document.getElementById("aiddRegLei");
      const aiddRegQuery = document.getElementById("aiddRegQuery");
      const aiddRegRunBtn = document.getElementById("aiddRegRunBtn");
      const aiddRegSvgBtn = document.getElementById("aiddRegSvgBtn");
      const aiddRegGraphWrap = document.getElementById("aiddRegGraphWrap");
      const aiddRegSvg = document.getElementById("aiddRegSvg");
      const aiddRegResultWrap = document.getElementById("aiddRegResultWrap");

      // M27 Ledger & Eval elements
      const aiddLedgerTitle = document.getElementById("aiddLedgerTitle");
      const aiddLedgerChainBadge = document.getElementById("aiddLedgerChainBadge");
      const aiddLedgerProofBadge = document.getElementById("aiddLedgerProofBadge");
      const aiddLedgerInvId = document.getElementById("aiddLedgerInvId");
      const aiddLedgerSubject = document.getElementById("aiddLedgerSubject");
      const aiddLedgerCheckKey = document.getElementById("aiddLedgerCheckKey");
      const aiddLedgerStatus = document.getElementById("aiddLedgerStatus");
      const aiddLedgerRationale = document.getElementById("aiddLedgerRationale");
      const aiddLedgerRecordBtn = document.getElementById("aiddLedgerRecordBtn");
      const aiddLedgerVerifyBtn = document.getElementById("aiddLedgerVerifyBtn");
      const aiddLedgerWrap = document.getElementById("aiddLedgerWrap");
      const aiddEvalTitle = document.getElementById("aiddEvalTitle");
      const aiddEvalGateBadge = document.getElementById("aiddEvalGateBadge");
      const aiddEvalRunBtn = document.getElementById("aiddEvalRunBtn");
      const aiddEvalWrap = document.getElementById("aiddEvalWrap");
      const aiddSendAiddToLedgerBtn = document.getElementById("aiddSendAiddToLedgerBtn");
      const aiddSendPaymentToLedgerBtn = document.getElementById("aiddSendPaymentToLedgerBtn");
      const aiddSendCompToLedgerBtn = document.getElementById("aiddSendCompToLedgerBtn");
      const aiddSendCryptoToLedgerBtn = document.getElementById("aiddSendCryptoToLedgerBtn");
      const aiddExportIncludeLedger = document.getElementById("aiddExportIncludeLedger");
      const aiddExportIncludeLedgerLbl = document.getElementById("aiddExportIncludeLedgerLbl");
      const aiddAdvTitle = document.getElementById("aiddAdvTitle");
      const aiddAdvBadge = document.getElementById("aiddAdvBadge");
      const aiddAdvEntityType = document.getElementById("aiddAdvEntityType");
      const aiddAdvMaxPct = document.getElementById("aiddAdvMaxPct");
      const aiddAdvCountry = document.getElementById("aiddAdvCountry");
      const aiddAdvSector = document.getElementById("aiddAdvSector");
      const aiddAdvEsr = document.getElementById("aiddAdvEsr");
      const aiddAdvBearer = document.getElementById("aiddAdvBearer");
      const aiddAdvNominee = document.getElementById("aiddAdvNominee");
      const aiddAdvControl = document.getElementById("aiddAdvControl");
      const aiddAdvBearerLbl = document.getElementById("aiddAdvBearerLbl");
      const aiddAdvNomineeLbl = document.getElementById("aiddAdvNomineeLbl");
      const aiddAdvControlLbl = document.getElementById("aiddAdvControlLbl");
      const aiddAdvQuery = document.getElementById("aiddAdvQuery");
      const aiddAdvPresetsLbl = document.getElementById("aiddAdvPresetsLbl");
      const aiddAdvRunBtn = document.getElementById("aiddAdvRunBtn");
      const aiddSendAdvToLedgerBtn = document.getElementById("aiddSendAdvToLedgerBtn");
      const aiddAdvResultWrap = document.getElementById("aiddAdvResultWrap");
      let currentAdvisoryResult = null;

      const VALID_AIDD_SUBS = new Set(["core", "advisory", "cases", "batch", "payments", "crypto", "ledger", "all"]);
      function switchAiddSubTab(subName) {
        if (!VALID_AIDD_SUBS.has(subName)) subName = "core";
        try { localStorage.setItem("tepegoz_aidd_subtab", subName); } catch {}
        document.querySelectorAll("#aiddSubNav button[data-aidd-sub]").forEach((btn) => {
          const isMatch = btn.getAttribute("data-aidd-sub") === subName;
          btn.classList.toggle("active", isMatch);
          btn.setAttribute("aria-selected", isMatch ? "true" : "false");
        });
        if (paneAiddEl) {
          paneAiddEl.classList.toggle("aidd-show-all", subName === "all");
        }
        document.querySelectorAll("#paneAidd .aidd-subpane[data-aidd-subpane]").forEach((sp) => {
          sp.classList.toggle("active", sp.getAttribute("data-aidd-subpane") === subName);
        });
      }

      document.querySelectorAll("#aiddSubNav button[data-aidd-sub]").forEach((btn) => {
        btn.addEventListener("click", () => switchAiddSubTab(btn.getAttribute("data-aidd-sub")));
      });

      let currentCryptoTracePayload = null;
      let currentCryptoResult = null;
      let currentPaymentResult = null;
      let currentComplianceResult = null;
      let currentRegistryUboResult = null;
      let currentAiddDossier = null;
      let currentBatchResult = null;
      let currentBatchPayload = null;
      let currentCrossCaseNetwork = null;
      let currentActiveCase = null;
      let currentAiddLang = "tr";
      try {
        const storedLang = localStorage.getItem("tepegoz_aidd_lang");
        if (storedLang === "en" || storedLang === "tr") currentAiddLang = storedLang;
      } catch {}

      const TR_LABELS = {
        CLEAR: "Temiz",
        LOW: "Düşük Risk",
        MEDIUM: "Orta Risk",
        HIGH: "Yüksek Risk",
        CRITICAL: "Kritik Risk",
        STANDARD_CDD: "Standart Müşterinin Tanınması (5549 S.K. Md. 3)",
        MEDIUM_REVIEW: "Orta Risk — İlave Doğrulama",
        HIGH_EDD: "Yüksek Risk — Sıkılaştırılmış Tedbirler (Md. 26/A)",
        PROHIBITED_ESCALATE: "Yasaklı / Kritik — Uyum Görevlisine Sevk",
        EXEMPT_LISTED_STOP: "Borsaya Kote Şirket — Kırılım Durur",
        ROLE_BASED_FATF_R25: "Rol Bazlı Kırılım (Kurucu / Mütevelli / Lehtar)",
        PSEUDO_UBO_SMO: "Üst Düzey Yönetici (Pseudo-UBO) Gerekli",
        SOVEREIGN_SMO_PEP: "Kamu Kurumu — Üst Yönetici & KNSK Kontrolü (Md. 12)",
        NATURAL_PERSON_UBO: "Gerçek Kişi Faydalanıcı (%25+ / Md. 26/A %10+)",
        CATEGORY_A: "Kategori A (Yüksek Çevresel-Sosyal Risk)",
        CATEGORY_B: "Kategori B (Orta ÇED / ÇSR — 2872 S.K.)",
        CATEGORY_C: "Kategori C (Düşük ÇED / ÇSR — 2872 S.K.)",
        private_company: "Özel Şirket (A.Ş. / Ltd. Şti.)",
        listed_company: "Borsaya Kote Şirket (6362 SPKn)",
        state_owned: "Kamu Kurumu / KİT (Md. 12)",
        regulated_fund: "Denetimli Yatırım Fonu (6362 SPKn)",
        unregulated_fund_spv: "Denetimsiz Fon / Yurt Dışı Özel Amaçlı Yapı",
        trust_foundation: "Vakıf / Güven Fonu (TMK / 5737 S.K.)",
        association_npo: "Dernek / Kooperatif (5253 / 1163 S.K.)",
        partnership: "Adi / Komandit Ortaklık (6098 TBK)",
        financial_institution: "Finansal Kuruluş (5411 / 6493 S.K.)",
        BLOCK_HOLD: "İşlemi Durdur / Bloke Et",
        ESCALATE_COMPLIANCE: "Uyum Görevlisine Sevk Et",
        ENHANCED_REVIEW: "Sıkılaştırılmış Tedbirler (Md. 26/A)",
        RELEASE: "Serbest Bırak (Temiz)",
        PASS: "Geçti (Temiz)",
        FAIL: "Başarısız (Hatalı)",
        CURE_REQUIRED: "Belge / Düzeltme Gerekli",
        MANUAL_REVIEW: "Uyum İncelemesi Gerekli",
        REJECT_BLOCK: "Reddet / Durdur",
        EDD_REQUIRED: "Sıkılaştırılmış Tedbirler Zorunlu (Md. 26/A)",
        STANDARD_REVIEW: "Standart Müşterinin Tanınması",
        STANDARD: "Standart Sektör",
        ELEVATED: "Artırılmış Sektör Riski",
        HIGH_RISK: "Yüksek Riskli Sektör",
        PROHIBITED_RESTRICTED: "Kısıtlı / Yasaklı Sektör",
        APPROVE: "Onaylandı",
        EXACT: "Tam Eşleşme",
        STRONG: "Güçlü Eşleşme",
        POSSIBLE: "Olası Eşleşme",
        NONE: "Eşleşme Yok",
        ACTIVE: "Aktif",
        INACTIVE: "Pasif",
        ISSUED: "Geçerli",
        LAPSED: "Süresi Dolmuş",
        UNVERIFIED: "Doğrulanmadı",
        DIRECT_SANCTIONED: "Doğrudan Yaptırımlı Cüzdan",
        HOP1_DIRECT_EXPOSURE: "1. Adım Doğrudan Temas",
        HOP2_INDIRECT_EXPOSURE: "2. Adım Dolaylı Temas",
        CLEAN_NO_EXPOSURE: "Temiz — Yaptırım Teması Yok",
        OFAC_SDN: "OFAC SDN",
        OFAC_CONS: "OFAC Kons.",
        UN_SC: "BM Güvenlik",
        EU_FSF: "AB Yaptırım",
        UK_FCDO: "İngiltere UK",
        CH_SECO: "İsviçre SECO",
        TR_MASAK_TER: "TR MASAK",
        TR_ICISLERI_TER: "TR İçişleri",
        INTERPOL_RED: "Interpol",
        US_FBI_WANTED: "FBI",
        WB_DEBAR: "Dünya Bankası",
        TR_TBMM_PEP: "TBMM KNSK",
        CIA_LEADERS_PEP: "Devlet Lideri (KNSK)",
        UN_GA_PEP: "BM KNSK",
        EU_MEPS_PEP: "AP KNSK",
        US_CONGRESS_PEP: "ABD Kongre (KNSK)",
        EXACT_NAME: "Birebir İsim Eşleşmesi",
        ALIAS_EXACT: "Takma Ad Eşleşmesi",
        PRIMARY_NAME_FUZZY: "Benzer İsim Eşleşmesi",
        ALIAS_FUZZY: "Benzer Takma Ad",
        PHONETIC: "Fonetik Eşleşme",
        ID_MATCH: "Kimlik / Sicil Eşleşmesi",
        PAYMENT_BIC: "Banka Kodu (BIC)",
        TBML_DUAL_USE: "Çift Kullanımlı Ürün (TBML) · 5201 / 7262 S.K.",
        WATCHLIST: "Malvarlığı Dondurma / Yaptırım",
        MARITIME_SHADOW_FLEET: "Denizcilik / Gölge Filo",
        WIRE_STRIPPING: "Mesaj Gizleme Şüphesi",
        AMS_SANCTIONS: "Yaptırım / Kaçınma",
        AMS_FINANCIAL_CRIME: "Suç Gelirlerinin Aklanması (5549 S.K.)",
        AMS_CORRUPTION: "Yolsuzluk / Rüşvet",
        AMS_TERRORISM: "Terörün Finansmanı (6415 S.K.)",
        AMS_FRAUD: "Dolandırıcılık",
        AMS_CYBER_CRIME: "Siber Suç",
        AMS_ORGANIZED_CRIME: "Organize Suç",
        AMS_REGULATORY: "Mevzuat / Düzenleyici İhlal",
        AMS_GENERAL: "Olumsuz Basın",
      };
      function trLabel(code, isEn = currentAiddLang === "en") {
        const raw = String(code ?? "").trim();
        if (!raw) return "-";
        if (isEn) return raw.replace(/_/g, " ");
        return TR_LABELS[raw] || raw;
      }

      const navKickerKycEl = document.getElementById("kickerKyc");
      const navTabAiddLblEl = document.getElementById("navTabAiddLbl");
      const navKickerOsintEl = document.getElementById("kickerOsint");
      const navTabDossierLblEl = document.getElementById("navTabDossierLbl");
      const navTabToolsLblEl = document.getElementById("navTabToolsLbl");
      const supSearchTitleLblEl = document.getElementById("supSearchTitleLbl");
      const appFooterNoteEl = document.getElementById("appFooterNote");
      const appFooterMetaEl = document.getElementById("appFooterMeta");

      function applyAiddLanguage(lang) {
        currentAiddLang = lang === "en" ? "en" : "tr";
        try { localStorage.setItem("tepegoz_aidd_lang", currentAiddLang); } catch {}
        const isEn = currentAiddLang === "en";
        if (aiddLangToggleBtn) aiddLangToggleBtn.textContent = isEn ? "EN / TR" : "TR / EN";
        if (navSurfaceKycEl) navSurfaceKycEl.textContent = isEn ? "Corporate Compliance" : "Kurumsal Uyum";
        if (navSurfaceOsintEl) navSurfaceOsintEl.textContent = isEn ? "Digital Footprint" : "Dijital İz";
        if (navKickerKycEl) navKickerKycEl.textContent = isEn ? "CORPORATE COMPLIANCE" : "KURUMSAL UYUM";
        if (navTabAiddLblEl) navTabAiddLblEl.textContent = isEn ? "UBO & Sanctions" : "Gerçek Faydalanıcı & Yaptırım";
        if (navKickerOsintEl) navKickerOsintEl.textContent = isEn ? "DIGITAL FOOTPRINT (OPEN SOURCE)" : "DİJİTAL İZ (AÇIK KAYNAK)";
        if (navTabDossierLblEl) navTabDossierLblEl.textContent = isEn ? "Digital Dossier & OPSEC" : "Dijital İz Dosyası & OPSEC";
        if (navTabToolsLblEl) {
          navTabToolsLblEl.textContent = SURFACE === "kyc"
            ? (isEn ? "API Key Vault" : "API Anahtar Kasası")
            : (isEn ? "EXIF / API Vault / Cases" : "EXIF / API Kasası / Vakalar");
        }
        if (supSearchTitleLblEl) supSearchTitleLblEl.textContent = isEn ? "Digital Footprint Search" : "Dijital İz Arama";
        if (workspaceToggleBtn) {
          const isCalm = workspaceShell?.classList.contains("calm-mode");
          workspaceToggleBtn.textContent = isCalm
            ? (isEn ? "Advanced" : "Gelişmiş")
            : (isEn ? "Simple" : "Sade");
        }
        if (openWorkspaceBtn) {
          openWorkspaceBtn.textContent = isEn ? "Open specialist view →" : "Uzman Görünümünü Aç →";
        }
        if (aiddFeedCardTitle) {
          aiddFeedCardTitle.textContent = isEn
            ? "Official Watchlists (16 Sources · Local Index)"
            : "Resmi Uyum Listeleri (16 Kaynak · Yerel İndeks)";
        }
        if (aiddSyncBtn && !aiddSyncBtn.disabled) {
          aiddSyncBtn.textContent = isEn ? "Sync Lists" : "Listeleri Güncelle";
        }
        if (aiddAssessBtn && !aiddAssessBtn.disabled) {
          aiddAssessBtn.textContent = isEn ? "Run Compliance + UBO Assessment" : "Müşterinin Tanınması + Ortaklık Tara";
        }
        if (aiddCorpReconBtn && !aiddCorpReconBtn.disabled) {
          aiddCorpReconBtn.textContent = isEn ? "Corporate Domain Recon" : "Kurumsal Alan Adı Keşfi";
        }
        if (aiddExportPdfBtn) aiddExportPdfBtn.textContent = isEn ? "Download PDF" : "PDF İndir";
        if (aiddExportSvgBtn) aiddExportSvgBtn.textContent = isEn ? "Ownership Diagram (SVG)" : "Ortaklık Şeması (SVG)";
        if (aiddExportHtmlBtn) aiddExportHtmlBtn.textContent = isEn ? "Executive Report (Print)" : "Yönetici Raporu (Yazdır)";
        if (aiddExportBodsBtn) aiddExportBodsBtn.textContent = isEn ? "Ownership Data (JSON)" : "Sahiplik Verisi (JSON)";
        if (aiddExportSarBtn) aiddExportSarBtn.textContent = isEn ? "Suspicious Activity Draft" : "Şüpheli İşlem Taslağı (ŞİB)";
        if (aiddExportMdBtn) aiddExportMdBtn.textContent = isEn ? "Summary Report (MD)" : "Özet Rapor (MD)";
        if (aiddExportJsonBtn) aiddExportJsonBtn.textContent = isEn ? "Raw Data (JSON)" : "Ham Veri (JSON)";
        if (aiddBatchRunBtn && !aiddBatchRunBtn.disabled) aiddBatchRunBtn.textContent = isEn ? "Run Batch Screen" : "Toplu Tara";
        if (aiddNetworkRunBtn && !aiddNetworkRunBtn.disabled) aiddNetworkRunBtn.textContent = isEn ? "Cross-Link All Cases" : "Tüm Vakaları Çapraz Bağla";
        if (aiddCaseOpenBtn) aiddCaseOpenBtn.textContent = isEn ? "Open Case from Dossier" : "Aktif Dosyadan Vaka Aç";
        if (aiddWatchSweepBtn && !aiddWatchSweepBtn.disabled) aiddWatchSweepBtn.textContent = isEn ? "Run Continuous Monitoring" : "Sürekli Müşteri İzleme Çalıştır";
        if (aiddPaymentTitle) {
          aiddPaymentTitle.textContent = isEn
            ? "SWIFT MT103 / ISO 20022 & TBML / Shadow Fleet Screening"
            : "SWIFT MT103 / ISO 20022 & Ticaret Temelli Aklama / Gölge Filo";
        }
        if (aiddPaymentRunBtn && !aiddPaymentRunBtn.disabled) {
          aiddPaymentRunBtn.textContent = isEn ? "Screen Payment / TBML" : "Ödeme / Ticaret Aklama Tara";
        }
        if (aiddCompTitle) {
          aiddCompTitle.textContent = isEn
            ? "Financial Identifiers (IBAN/LEI/VKN) & FATCA–CRS Check"
            : "Kimlik Doğrulama (IBAN/LEI/VKN) & Vergi Uyumu (6677 S.K. FATCA–CRS)";
        }
        if (aiddCompRunBtn && !aiddCompRunBtn.disabled) {
          aiddCompRunBtn.textContent = isEn ? "Run Identifier & Tax Check" : "Kimlik & Vergi Uyumu Kontrol Et";
        }
        if (aiddCryptoTitle) {
          aiddCryptoTitle.textContent = isEn
            ? "Multi-Hop Crypto Taint Tracer (BTC / ETH / TRX)"
            : "Çok Adımlı Kripto Varlık İzleyici — KVHS (7518 S.K.)";
        }
        if (aiddCryptoTraceBtn && !aiddCryptoTraceBtn.disabled) {
          aiddCryptoTraceBtn.textContent = isEn ? "Trace Crypto" : "Kripto İzle";
        }
        if (aiddRegTitle) {
          aiddRegTitle.textContent = isEn
            ? "Live Corporate Registry Auto-UBO Tree (GLEIF / SEC EDGAR)"
            : "Canlı Sicil ve Gerçek Faydalanıcı Ağacı (TTK / GLEIF / SEC)";
        }
        if (aiddRegRunBtn && !aiddRegRunBtn.disabled) {
          aiddRegRunBtn.textContent = isEn ? "Resolve Registry Tree" : "Sicil Ağacını Çöz";
        }
        if (aiddLedgerTitle) {
          aiddLedgerTitle.textContent = isEn
            ? "Investigation Audit Ledger (Tamper-Evident Chain)"
            : "Muhafaza ve İbraz Defteri (5549 S.K. Md. 8)";
        }
        if (aiddLedgerRecordBtn && !aiddLedgerRecordBtn.disabled) {
          aiddLedgerRecordBtn.textContent = isEn ? "Record Coverage" : "Kapsam Kaydet";
        }
        if (aiddLedgerVerifyBtn && !aiddLedgerVerifyBtn.disabled) {
          aiddLedgerVerifyBtn.textContent = isEn ? "Verify Ledger & Goal" : "Muhafaza Defterini Doğrula";
        }
        if (aiddEvalTitle) {
          aiddEvalTitle.textContent = isEn
            ? "Offline Precision / Recall / F1 / FPR Accuracy Scorecard"
            : "Doğruluk Karnesi (Kesinlik / Duyarlılık / F1 / Yanlış Alarm)";
        }
        if (aiddEvalRunBtn && !aiddEvalRunBtn.disabled) {
          aiddEvalRunBtn.textContent = isEn ? "Run Accuracy Scorecard" : "Doğruluk Karnesi Çalıştır";
        }
        const sendLabel = isEn ? "Send to Audit Ledger" : "Muhafaza Defterine İşle";
        if (aiddSendAiddToLedgerBtn && !aiddSendAiddToLedgerBtn.disabled) aiddSendAiddToLedgerBtn.textContent = sendLabel;
        if (aiddSendPaymentToLedgerBtn && !aiddSendPaymentToLedgerBtn.disabled) aiddSendPaymentToLedgerBtn.textContent = sendLabel;
        if (aiddSendCompToLedgerBtn && !aiddSendCompToLedgerBtn.disabled) aiddSendCompToLedgerBtn.textContent = sendLabel;
        if (aiddSendCryptoToLedgerBtn && !aiddSendCryptoToLedgerBtn.disabled) aiddSendCryptoToLedgerBtn.textContent = sendLabel;
        if (aiddExportIncludeLedgerLbl) aiddExportIncludeLedgerLbl.textContent = isEn ? "Include Audit Ledger Seal" : "Muhafaza Defteri Mührünü Ekle";
        if (universalTitle) {
          universalTitle.textContent = SURFACE === "osint"
            ? (isEn ? "Investigate domain, IP, email, or handle" : "Alan adı, IP, e-posta veya kullanıcı araştır")
            : (isEn ? "Check customer, document, or payment" : "Müşterinin tanınması, belge veya işlem kontrolü");
        }
        if (universalTaglineKyc) {
          universalTaglineKyc.textContent = isEn
            ? "16 official watchlists · GLEIF / SEC corporate registry · FATF & Turkish MASAK document matrix"
            : "5549 S.K. Müşterinin Tanınması · 16 Resmi Malvarlığı Dondurma & KNSK Listesi · MASAK & TTK Belge Matrisi";
        }
        if (universalTaglineOsint) {
          universalTaglineOsint.textContent = isEn
            ? "DNS · RDAP · CTI · Breach & open-source intelligence correlation"
            : "DNS · RDAP · CTI · Sızıntı & açık kaynak korelasyonu";
        }
        if (dossierTabFindingsLbl) dossierTabFindingsLbl.textContent = isEn ? "Findings & Risk" : "Bulgular & Risk";
        if (dossierTabDocsLbl) dossierTabDocsLbl.textContent = isEn ? "Required Documents" : "İstenecek Belgeler";
        if (dossierTabUboLbl) dossierTabUboLbl.textContent = isEn ? "Ownership Tree" : "Ortaklık Şeması";
        if (dossierTabAllLbl) dossierTabAllLbl.textContent = isEn ? "Full Dossier" : "Tek Sayfa";
        if (appFooterNoteEl) {
          appFooterNoteEl.textContent = isEn
            ? "TEPEGÖZ v7.0 · Local-first analytical compliance platform · Advisory aid only, not legal advice or official filing."
            : "TEPEGÖZ v7.0 · Yerel öncelikli analitik destek platformu · Hukuki görüş veya resmi MASAK bildirimi yerine geçmez.";
        }
        if (appFooterMetaEl) {
          appFooterMetaEl.textContent = isEn
            ? "Zero external dependencies · SHA-256 CSP · 127.0.0.1"
            : "Sıfır dış bağımlılık · SHA-256 CSP · 127.0.0.1";
        }
        if (docUploadLbl) {
          docUploadLbl.textContent = isEn
            ? "Drop 1–6 documents/photos or press Ctrl+V to paste (PDF, DOCX, JPG, PNG)"
            : "1–6 belge / fotoğraf bırakın veya Ctrl+V ile yapıştırın (PDF, DOCX, JPG, PNG)";
        }
        if (docUploadBtn && !docUploadBtn.disabled) docUploadBtn.textContent = isEn ? "Choose File" : "Belge Seç";
        if (docUploadSampleBtn && !docUploadSampleBtn.disabled) docUploadSampleBtn.textContent = isEn ? "Try Sample" : "Örnek Dene";
        if (osintExifQuickLbl) {
          osintExifQuickLbl.textContent = isEn
            ? "Drop a photo or press Ctrl+V to paste (EXIF / GPS / SHA-256)"
            : "Fotoğraf bırakın veya Ctrl+V ile yapıştırın (EXIF / GPS / SHA-256)";
        }
        if (osintExifQuickBtn && !osintExifQuickBtn.disabled) osintExifQuickBtn.textContent = isEn ? "Choose Photo" : "Fotoğraf Seç";
        if (universalCopyMemoBtn) universalCopyMemoBtn.textContent = isEn ? "Copy Memo" : "Uyum Notunu Kopyala";
        if (universalPdfBtn && !universalPdfBtn.disabled) universalPdfBtn.textContent = isEn ? "PDF" : "PDF İndir";
        if (universalClearBtn) universalClearBtn.textContent = isEn ? "Clear" : "Temizle";
        if (universalInput) {
          if (SURFACE === "osint") {
            universalInput.placeholder = isEn
              ? "e.g. example.com, 1.1.1.1, @torproject, CVE-2024-3094..."
              : "Örn: example.com, 1.1.1.1, @torproject, CVE-2024-3094...";
          } else {
            universalInput.placeholder = isEn
              ? "e.g. Apple Inc., Sberbank, IBAN, crypto wallet, or SWIFT..."
              : "Örn: Apple Inc., Sberbank, TR33..., VKN veya SWIFT metni...";
          }
        }
        if (universalRunBtn && !universalRunBtn.disabled) universalRunBtn.textContent = isEn ? "Check" : "Kontrol Et";
        if (universalPresetsLbl) universalPresetsLbl.textContent = isEn ? "Examples:" : "Örnekler:";
        if (universalOpenDetailBtn) universalOpenDetailBtn.textContent = isEn ? "Details →" : "Detay →";
        if (universalSaveLedgerBtn && !universalSaveLedgerBtn.disabled) universalSaveLedgerBtn.textContent = isEn ? "Save Ledger" : "Muhafaza Defterine Kaydet";
        if (universalWhatFoundLbl) universalWhatFoundLbl.textContent = isEn ? "Risk Summary" : "Mevzuat & Risk Özeti";
        if (universalMeaningLbl) universalMeaningLbl.textContent = isEn ? "Ownership & UBO Drill-Down" : "Ortaklık Kırılımı & Gerçek Faydalanıcı (Md. 17/A)";
        if (universalSectorEsrLbl) universalSectorEsrLbl.textContent = isEn ? "Sector & ESR Risk" : "Sektör Riski & ÇED / ÇSR (2872 S.K.)";
        if (universalNextStepLbl) universalNextStepLbl.textContent = isEn ? "Required Documents & Action" : "Mevzuat Dayanağı & Gerekli Tedbirler";
        if (universalUboTitle) universalUboTitle.textContent = isEn ? "Ownership & UBO Diagram" : "Ortaklık Yapısı ve Gerçek Faydalanıcı Şeması";
        if (universalUboDownloadBtn) universalUboDownloadBtn.textContent = isEn ? "Download SVG" : "SVG İndir";
        if (universalToggleBtn) {
          const isCollapsed = universalShell?.classList.contains("collapsed");
          universalToggleBtn.textContent = isCollapsed ? (isEn ? "Expand" : "Aç") : (isEn ? "Collapse" : "Daralt");
        }
        if (aiddAdvTitle) aiddAdvTitle.textContent = isEn ? "KYC & UBO Advisor · Sector · ESR (FATF / Equator / IFC)" : "Müşterinin Tanınması, Gerçek Faydalanıcı (Md. 17/A) & ÇED/ÇSR Danışmanı";
        if (aiddAdvBearerLbl) aiddAdvBearerLbl.textContent = isEn ? "Bearer Shares" : "Hamiline Yazılı Pay (TTK Md. 489)";
        if (aiddAdvNomineeLbl) aiddAdvNomineeLbl.textContent = isEn ? "Nominee Shareholder" : "Başkası Hesabına / Vekil Ortak (Md. 15)";
        if (aiddAdvControlLbl) aiddAdvControlLbl.textContent = isEn ? "Control by Other Means" : "Diğer Yollarla Fiili Kontrol (Md. 17/A)";
        if (aiddAdvPresetsLbl) aiddAdvPresetsLbl.textContent = isEn ? "Presets:" : "Hazır Senaryolar:";
        if (aiddAdvRunBtn && !aiddAdvRunBtn.disabled) aiddAdvRunBtn.textContent = isEn ? "Run Advisory Analysis" : "Mevzuat Analizi Çalıştır";
        if (aiddSendAdvToLedgerBtn && !aiddSendAdvToLedgerBtn.disabled) aiddSendAdvToLedgerBtn.textContent = sendLabel;
        if (glossaryToggleBtn) {
          const gOpen = glossaryDrawer && !glossaryDrawer.classList.contains("hidden");
          glossaryToggleBtn.textContent = isEn ? (gOpen ? "Hide Glossary" : "Glossary") : (gOpen ? "Rehberi Gizle" : "Terim Rehberi");
        }
        if (guidedTitleEntity) guidedTitleEntity.textContent = isEn ? "Company / Person" : "Şirket / Kişi";
        if (guidedTitleUbo) guidedTitleUbo.textContent = isEn ? "Ownership Tree" : "Ortaklık Şeması";
        if (guidedTitleAdv) guidedTitleAdv.textContent = isEn ? "Sector & Risk" : "Mevzuat & Risk Danışmanı";
        if (guidedTitlePay) guidedTitlePay.textContent = isEn ? "IBAN / Wire / Crypto" : "IBAN / Havale / Kripto";
        if (uboBuilderTitle) uboBuilderTitle.textContent = isEn ? "No-Code Ownership (UBO) Builder" : "Kodsuz Ortaklık (UBO) Şeması Kurucu (Md. 17/A)";
        if (uboBuilderAddRowBtn) uboBuilderAddRowBtn.textContent = isEn ? "+ Add Owner" : "+ Ortak Ekle";
        if (uboBuilderSampleBtn) uboBuilderSampleBtn.textContent = isEn ? "Fill Sample" : "Örnek Doldur";
        if (uboBuilderRunBtn && !uboBuilderRunBtn.disabled) uboBuilderRunBtn.textContent = isEn ? "Draw Tree & Screen" : "Şemayı Çiz & Tara";
        if (guidedAdvRunBtn && !guidedAdvRunBtn.disabled) guidedAdvRunBtn.textContent = isEn ? "Show Decision" : "Kararı Göster";
        if (typeof updatePaletteButtonLabel === "function") updatePaletteButtonLabel();
        updateUniversalIntentBadge();
      }

      aiddLangToggleBtn?.addEventListener("click", () => {
        applyAiddLanguage(currentAiddLang === "tr" ? "en" : "tr");
        showToast(currentAiddLang === "en" ? "AIDD language switched to English (EN)." : "AIDD dili Türkçe (TR) olarak ayarlandı.");
      });

      function renderAiddFeedStatus(st) {
        if (!st) return;
        if (universalFeedPill) {
          if (st.loaded && Number(st.totalRecords || 0) > 0) {
            universalFeedPill.className = st.stale ? "badge warn" : "badge ok";
            universalFeedPill.textContent = `${Number(st.totalRecords).toLocaleString("tr-TR")} kayıt · 16 liste`;
          } else {
            universalFeedPill.className = "badge bad";
            universalFeedPill.textContent = "Yaptırım Listesi Boş — Güncelleyin";
          }
        }
        if (!aiddFeedStatusBadge) return;
        if (!st.loaded) {
          aiddFeedStatusBadge.className = "badge warn";
          aiddFeedStatusBadge.textContent = "Önbellek Boş — Güncelle";
          aiddFeedShaBadge.textContent = "SHA-256: -";
          aiddFeedSummary.textContent = "OFAC/UN listeleri henüz indirilmedi. 'Listeleri Güncelle' butonuna bas.";
          return;
        }
        aiddFeedStatusBadge.className = st.stale ? "badge warn" : "badge ok";
        aiddFeedStatusBadge.textContent = `${st.totalRecords || 0} Kayıt Aktif`;
        aiddFeedShaBadge.textContent = `SHA-256: ${String(st.sha256 || "").slice(0, 14) || "-"}`;
        const c = st.countsByList || {};
        const cat = st.countsByCategory || {};
        aiddFeedSummary.textContent =
          `Kategoriler — SANCTIONS: ${cat.SANCTIONS || 0} · TER: ${cat.TER || 0} · PEP: ${cat.PEP || 0} · DEBARMENT: ${cat.DEBARMENT || 0} | ` +
          `Listeler — OFAC SDN: ${c.OFAC_SDN || 0} · OFAC Cons: ${c.OFAC_CONS || 0} · UN: ${c.UN_SC || 0} · EU: ${c.EU_FSF || 0} · UK: ${c.UK_FCDO || 0} · CH: ${c.CH_SECO || 0} · TR MASAK: ${c.TR_MASAK_TER || 0} · TR Terör: ${c.TR_ICISLERI_TER || 0} · Interpol: ${c.INTERPOL_RED || 0} · FBI: ${c.US_FBI_WANTED || 0} · PEP: ${(c.TR_TBMM_PEP || 0) + (c.CIA_LEADERS_PEP || 0) + (c.UN_GA_PEP || 0) + (c.EU_MEPS_PEP || 0) + (c.US_CONGRESS_PEP || 0)} · WB: ${c.WB_DEBAR || 0}`;
      }

      async function loadAiddStatus() {
        try {
          const r = await fetch("/api/aidd/sanctions/status", { headers: apiHeaders() });
          const d = await r.json().catch(() => null);
          if (r.ok && d) renderAiddFeedStatus(d);
        } catch {}
      }

      const UBO_HIGH_RISK_COUNTRIES = new Set(["KP", "IR", "MM", "VG", "KY", "PA", "SC", "BZ", "CY", "RU", "BY", "SY"]);

      function renderAiddUboTree(ubo, dossier) {
        if (!aiddUboSvg) return;
        const pal = getPaletteColors();
        aiddUboSvg.textContent = "";
        const nodes = Array.isArray(ubo?.nodes) ? ubo.nodes : [];
        const edges = Array.isArray(ubo?.edges) ? ubo.edges : [];
        if (aiddUboGraphBadge) {
          aiddUboGraphBadge.textContent = nodes.length
            ? `${nodes.length} Düğüm · ${edges.length} Bağ · ${(ubo?.ubos || []).length} UBO`
            : "Canlı SVG";
        }
        if (!nodes.length) {
          const t = document.createElementNS(SVG_NS, "text");
          t.setAttribute("x", "430"); t.setAttribute("y", "225"); t.setAttribute("text-anchor", "middle");
          t.setAttribute("fill", pal.muted); t.setAttribute("font-size", "13");
          t.textContent = "Kurumsal Uyum analizi çalıştırıldığında çok katmanlı Gerçek Faydalanıcı (UBO) ortaklık ağacı burada çizilir.";
          aiddUboSvg.appendChild(t);
          return;
        }
        if (nodes.length === 1 && edges.length === 0) {
          const tNode = nodes[0];
          const guideUbo = {
            nodes: [
              { id: tNode.id, label: tNode.label, country: tNode.country || "--", isTarget: true, directlySanctioned: tNode.directlySanctioned },
              { id: "guide_req", label: "Ortak / Üst Yönetici (Pseudo-UBO) Belgesi İste", country: tNode.country || "--", kind: "person", effectivePct: dossier?.ubo?.thresholdPct || 25 },
            ],
            edges: [
              { from: "guide_req", to: tNode.id, pct: dossier?.ubo?.thresholdPct || 25, inferredFromRegistry: true },
            ],
            ubos: [],
          };
          renderAiddUboTree(guideUbo, dossier);
          return;
        }

        createSvgDefs(aiddUboSvg, "ubo");

        const targetNode = nodes.find((n) => n.isTarget) || nodes[0];
        const depthMap = new Map([[targetNode.id, 0]]);
        const q = [targetNode.id];
        while (q.length) {
          const cur = q.shift();
          const curD = depthMap.get(cur) || 0;
          for (const e of edges) {
            if (e.to === cur && !depthMap.has(e.from)) {
              depthMap.set(e.from, Math.min(5, curD + 1));
              q.push(e.from);
            }
          }
        }
        for (const n of nodes) {
          if (!depthMap.has(n.id)) depthMap.set(n.id, 1);
        }
        const maxLayer = Math.max(1, ...depthMap.values());
        const layers = new Map();
        for (const n of nodes) {
          const l = depthMap.get(n.id) || 0;
          if (!layers.has(l)) layers.set(l, []);
          layers.get(l).push(n);
        }

        const pos = new Map();
        const tierCountMap = new Map();
        for (const [l, list] of layers.entries()) {
          const y = 362 - Math.round((l / Math.max(1, maxLayer)) * 292);
          list.forEach((n, idx) => {
            const x = Math.round(((idx + 1) / (list.length + 1)) * 820) + 20;
            pos.set(n.id, { x, y });
            tierCountMap.set(n.id, list.length);
          });
        }

        const uboIds = new Set((ubo.ubos || []).map((u) => u.id));
        const pepNames = new Set((dossier?.adverseMediaPep?.pepMatches || []).map((p) => String(p.entity || "").toLowerCase()));

        // Edges with arrow markers and pill backing behind % labels
        for (const e of edges) {
          const p1 = pos.get(e.from);
          const p2 = pos.get(e.to);
          if (!p1 || !p2) continue;
          const midY = Math.round((p1.y + p2.y) / 2);
          const pathEl = document.createElementNS(SVG_NS, "path");
          pathEl.setAttribute("d", `M ${p1.x} ${p1.y + 22} C ${p1.x} ${midY}, ${p2.x} ${midY}, ${p2.x} ${p2.y - 25}`);
          pathEl.setAttribute("fill", "none");
          const blockedEdge = nodes.find((n) => n.id === e.from && (n.directlySanctioned || n.blockedByOfac50Rule));
          pathEl.setAttribute("stroke", blockedEdge ? pal.bad : e.inferredFromRegistry ? pal.violet : pal.info);
          pathEl.setAttribute("stroke-width", blockedEdge ? "2.4" : "1.8");
          pathEl.setAttribute("marker-end", `url(#${blockedEdge ? "uboArrowBlocked" : e.inferredFromRegistry ? "uboArrowInferred" : "uboArrowNormal"})`);
          if (e.inferredFromRegistry) pathEl.setAttribute("stroke-dasharray", "5,4");
          aiddUboSvg.appendChild(pathEl);

          const mx = Math.round((p1.x + p2.x) / 2);
          const my = midY;
          const ctrl = Array.isArray(e.controlRights) && e.controlRights.length ? ` [${e.controlRights.join(",")}]` : "";
          const pctStr = `${e.pct ?? 0}%${ctrl}`;
          const pillW = Math.max(38, Math.min(130, pctStr.length * 6.5 + 14));
          const pill = document.createElementNS(SVG_NS, "rect");
          pill.setAttribute("x", String(mx - pillW / 2));
          pill.setAttribute("y", String(my - 10));
          pill.setAttribute("width", String(pillW));
          pill.setAttribute("height", "18");
          pill.setAttribute("rx", "5");
          pill.setAttribute("fill", pal.pillBg);
          pill.setAttribute("stroke", blockedEdge ? pal.bad : pal.pillStroke);
          pill.setAttribute("stroke-width", "1");
          aiddUboSvg.appendChild(pill);

          const lbl = document.createElementNS(SVG_NS, "text");
          lbl.setAttribute("x", String(mx)); lbl.setAttribute("y", String(my + 3));
          lbl.setAttribute("text-anchor", "middle"); lbl.setAttribute("fill", blockedEdge ? pal.badText : pal.text);
          lbl.setAttribute("font-size", "10"); lbl.setAttribute("font-weight", "700");
          lbl.textContent = pctStr;
          aiddUboSvg.appendChild(lbl);
        }

        // Nodes with risk color-coding + 4px vertical status accent stripe
        for (const n of nodes) {
          const p = pos.get(n.id);
          if (!p) continue;
          const isBlocked = Boolean(n.directlySanctioned || n.blockedByOfac50Rule);
          const isListed = Boolean(n.isPublicListed || n.listed || n.publicListed);
          const isHighRisk =
            !isBlocked &&
            (UBO_HIGH_RISK_COUNTRIES.has(String(n.country || "").toUpperCase()) ||
              pepNames.has(String(n.label || "").toLowerCase()) ||
              n.kind === "trust" ||
              n.opaque);
          const isUbo = uboIds.has(n.id);
          const fill = isBlocked
            ? pal.badFill
            : isListed
            ? pal.warnFill
            : isHighRisk
            ? pal.highFill
            : n.isTarget
            ? pal.infoFill
            : isUbo
            ? pal.tealFill
            : pal.nodeBg;
          const stroke = isBlocked
            ? pal.bad
            : isListed
            ? pal.warn
            : isHighRisk
            ? pal.high
            : n.isTarget
            ? pal.info
            : isUbo
            ? pal.teal
            : pal.neutral;

          const tierCount = tierCountMap.get(n.id) || 1;
          const cardW = tierCount <= 4 ? 172 : Math.max(122, Math.floor(800 / tierCount) - 12);
          const halfW = Math.round(cardW / 2);
          const maxChars = tierCount <= 4 ? 21 : Math.max(13, Math.floor((cardW - 22) / 6.5));

          const rect = document.createElementNS(SVG_NS, "rect");
          rect.setAttribute("x", String(p.x - halfW)); rect.setAttribute("y", String(p.y - 22));
          rect.setAttribute("width", String(cardW)); rect.setAttribute("height", "44");
          rect.setAttribute("rx", "9"); rect.setAttribute("fill", fill);
          rect.setAttribute("stroke", stroke); rect.setAttribute("stroke-width", isListed ? "2" : "1.6");
          if (isListed) rect.setAttribute("stroke-dasharray", "6,3");
          aiddUboSvg.appendChild(rect);

          const sheen = document.createElementNS(SVG_NS, "rect");
          sheen.setAttribute("x", String(p.x - halfW)); sheen.setAttribute("y", String(p.y - 22));
          sheen.setAttribute("width", String(cardW)); sheen.setAttribute("height", "44");
          sheen.setAttribute("rx", "9"); sheen.setAttribute("fill", "url(#uboNodeSheen)");
          aiddUboSvg.appendChild(sheen);

          const stripe = document.createElementNS(SVG_NS, "rect");
          stripe.setAttribute("x", String(p.x - halfW + 2)); stripe.setAttribute("y", String(p.y - 18));
          stripe.setAttribute("width", "4"); stripe.setAttribute("height", "36");
          stripe.setAttribute("rx", "2"); stripe.setAttribute("fill", stroke);
          aiddUboSvg.appendChild(stripe);

          const nameTxt = document.createElementNS(SVG_NS, "text");
          nameTxt.setAttribute("x", String(p.x + 2)); nameTxt.setAttribute("y", String(p.y - 3));
          nameTxt.setAttribute("text-anchor", "middle"); nameTxt.setAttribute("fill", pal.textStrong);
          nameTxt.setAttribute("font-size", "11"); nameTxt.setAttribute("font-weight", "700");
          const rawLbl = String(n.label || "");
          const shortName = rawLbl.length > maxChars ? rawLbl.slice(0, maxChars - 2) + "…" : rawLbl;
          nameTxt.textContent = shortName;
          aiddUboSvg.appendChild(nameTxt);

          const subTxt = document.createElementNS(SVG_NS, "text");
          subTxt.setAttribute("x", String(p.x + 2)); subTxt.setAttribute("y", String(p.y + 13));
          subTxt.setAttribute("text-anchor", "middle");
          subTxt.setAttribute("fill", isBlocked ? pal.badText : isUbo ? pal.tealText : pal.muted);
          subTxt.setAttribute("font-size", "9.5");
          const tag = isBlocked ? "YAPTIRIM/BLOKE" : isListed ? "BORSAYA KOTE" : n.isTarget ? "HEDEF" : isUbo ? `Gerçek Faydalanıcı %${n.effectivePct}` : `${n.kind === "person" ? "Kişi" : "Kurum"} %${n.effectivePct || 0}`;
          subTxt.textContent = `${n.country || "--"} · ${tag}`;
          aiddUboSvg.appendChild(subTxt);
        }

        // Framed bottom legend bar
        const legFrame = document.createElementNS(SVG_NS, "rect");
        legFrame.setAttribute("x", "38"); legFrame.setAttribute("y", "412");
        legFrame.setAttribute("width", "784"); legFrame.setAttribute("height", "28");
        legFrame.setAttribute("rx", "7");
        legFrame.setAttribute("fill", pal.legendBg);
        legFrame.setAttribute("stroke", pal.legendStroke);
        aiddUboSvg.appendChild(legFrame);

        const legendItems = [
          { x: 56, stroke: pal.bad, fill: pal.badFill, label: "Yaptırım / OFAC %50", dash: false },
          { x: 245, stroke: pal.high, fill: pal.highFill, label: "Yüksek Risk / PEP / Opak", dash: false },
          { x: 465, stroke: pal.warn, fill: pal.warnFill, label: "Borsaya Açık (Listed)", dash: true },
          { x: 660, stroke: pal.teal, fill: pal.tealFill, label: "Temiz UBO / Kurum", dash: false },
        ];
        for (const lg of legendItems) {
          const box = document.createElementNS(SVG_NS, "rect");
          box.setAttribute("x", String(lg.x)); box.setAttribute("y", "420");
          box.setAttribute("width", "12"); box.setAttribute("height", "12"); box.setAttribute("rx", "3");
          box.setAttribute("fill", lg.fill); box.setAttribute("stroke", lg.stroke); box.setAttribute("stroke-width", "1.6");
          if (lg.dash) box.setAttribute("stroke-dasharray", "3,2");
          aiddUboSvg.appendChild(box);
          const tx = document.createElementNS(SVG_NS, "text");
          tx.setAttribute("x", String(lg.x + 18)); tx.setAttribute("y", "430");
          tx.setAttribute("fill", pal.text); tx.setAttribute("font-size", "10");
          tx.textContent = lg.label;
          aiddUboSvg.appendChild(tx);
        }
      }

      function renderAiddDossier(d) {
        currentAiddDossier = d;
        if (aiddExportPdfBtn) aiddExportPdfBtn.disabled = !d;
        if (aiddExportSvgBtn) aiddExportSvgBtn.disabled = !d;
        if (aiddExportHtmlBtn) aiddExportHtmlBtn.disabled = !d;
        if (aiddExportBodsBtn) aiddExportBodsBtn.disabled = !d;
        if (aiddExportSarBtn) aiddExportSarBtn.disabled = !d;
        if (aiddExportMdBtn) aiddExportMdBtn.disabled = !d;
        if (aiddExportJsonBtn) aiddExportJsonBtn.disabled = !d;
        if (aiddSarPreview) {
          aiddSarPreview.classList.add("hidden");
          aiddSarPreview.style.display = "none";
          aiddSarPreview.textContent = "";
        }
        if (!d) return;

        aiddKpiGrid.textContent = "";
        const overallNum = Number(d.overallScore || 0);
        const kpis = [
          { lbl: "Uyum Kararı", val: trLabel(d.decision), cls: d.riskTier === "CRITICAL" ? "bad" : d.riskTier === "HIGH" ? "high" : d.riskTier === "MEDIUM" ? "warn" : d.riskTier === "LOW" ? "ok" : "info" },
          { lbl: "Bileşik Risk Skoru", val: `${d.overallScore}/100 (${trLabel(d.riskTier)})`, cls: overallNum >= 75 ? "bad" : overallNum >= 55 ? "high" : overallNum >= 30 ? "warn" : "ok" },
          { lbl: "Yaptırım & %50 Kuralı", val: `${d.pillars?.sanctions ?? 0}/100`, cls: d.ubo?.ofac50Triggered || (d.pillars?.sanctions ?? 0) >= 60 ? "bad" : (d.pillars?.sanctions ?? 0) > 0 ? "warn" : "ok" },
          { lbl: "Gerçek Faydalanıcı / Opaklık", val: `${d.ubo?.ubos?.length || 0} Ortak · Opak ${d.pillars?.uboTransparency ?? 0}`, cls: (d.pillars?.uboTransparency ?? 0) >= 60 ? "warn" : "info" },
          { lbl: "Ülke Riski", val: `${d.pillars?.jurisdiction ?? 0}/100`, cls: (d.pillars?.jurisdiction ?? 0) >= 60 ? "high" : (d.pillars?.jurisdiction ?? 0) >= 35 ? "warn" : "ok" },
          { lbl: "Gözden Geçirme", val: d.reviewCycleMonths === 0 ? "DERHAL DURDUR" : `${d.reviewCycleMonths} Ay`, cls: d.reviewCycleMonths === 0 ? "bad" : "info" },
        ];
        for (const k of kpis) {
          const box = document.createElement("div");
          box.className = "kpi" + (k.cls ? " " + k.cls : "");
          const l = document.createElement("div"); l.className = "kpi-lbl"; l.textContent = k.lbl;
          const v = document.createElement("div"); v.className = "kpi-val"; v.textContent = k.val;
          box.appendChild(l); box.appendChild(v);
          aiddKpiGrid.appendChild(box);
        }

        renderAiddUboTree(d.ubo, d);
        aiddCardsGrid.textContent = "";

        const pillarCard = document.createElement("div");
        pillarCard.className = "card";
        const pHead = document.createElement("div"); pHead.className = "card-head";
        const pTitle = document.createElement("span"); pTitle.textContent = "6-Sütun AIDD Risk Dağılımı";
        const pBadge = document.createElement("span"); pBadge.className = "badge mono"; pBadge.textContent = d.dossierId;
        pHead.appendChild(pTitle); pHead.appendChild(pBadge);
        pillarCard.appendChild(pHead);
        const pillarLabels = [
          ["Yaptırım & OFAC %50 Kuralı", d.pillars?.sanctions || 0],
          ["UBO Şeffaflığı & Opaklık", d.pillars?.uboTransparency || 0],
          ["Yargı Alanı (FATF / Offshore)", d.pillars?.jurisdiction || 0],
          ["Kurumsal & Dijital Ayak İzi", d.pillars?.corporateFootprint || 0],
          ["Olumsuz Basın & PEP", d.pillars?.adverseMediaPep || 0],
          ["FATCA / CRS Ön Kontrol", d.pillars?.fatcaCrsCompliance || 0],
        ];
        for (const [label, val] of pillarLabels) {
          const tierCls = val >= 80 ? "bad" : val >= 60 ? "high" : val >= 35 ? "warn" : "ok";
          const row = document.createElement("div"); row.className = "bar-row";
          const bh = document.createElement("div"); bh.className = "bar-head";
          const s1 = document.createElement("span"); s1.textContent = label;
          const s2 = document.createElement("span"); s2.className = "bar-val " + tierCls; s2.textContent = `${val}/100`;
          bh.appendChild(s1); bh.appendChild(s2);
          const tr = document.createElement("div"); tr.className = "bar-track";
          const fl = document.createElement("div"); fl.className = "bar-fill " + tierCls;
          fl.style.width = `${Math.max(3, Math.min(100, val))}%`;
          tr.appendChild(fl);
          row.appendChild(bh); row.appendChild(tr);
          pillarCard.appendChild(row);
        }
        aiddCardsGrid.appendChild(pillarCard);

        const sancLines = [];
        if (d.ubo?.ofac50Alerts?.length) {
          for (const a of d.ubo.ofac50Alerts) sancLines.push(`${a.reason}`);
        }
        for (const er of (d.sanctions?.entityResults || [])) {
          if (er.hitCount > 0) {
            const top = er.matches[0];
            const cats = Array.isArray(top.categories) ? top.categories.join("+") : "SANCTIONS";
            sancLines.push(`${er.entity} -> [${top.list} | ${cats}] ${top.name} (Skor ${er.highestScore}, ${er.riskLevel})`);
          } else {
            sancLines.push(`✓ ${er.entity}: Temiz (${er.riskLevel})`);
          }
        }
        aiddCardsGrid.appendChild(
          createCard(
            "Yaptırım, TER, PEP & OFAC %50 Kuralı",
            d.sanctions?.ofac50Triggered || d.sanctions?.directHit ? "BLOCK / HIT" : d.sanctions?.pepHit ? "PEP / EDD" : d.sanctions?.possibleHit ? "İNCELENMELİ" : "TEMİZ",
            sancLines,
            d.sanctions?.ofac50Triggered || d.sanctions?.directHit ? "badge bad" : (d.sanctions?.pepHit || d.sanctions?.possibleHit) ? "badge warn" : "badge ok"
          )
        );

        const uboLines = [];
        if (d.ubo?.ubos?.length) {
          for (const u of d.ubo.ubos) {
            uboLines.push(`${u.label} (${u.country || "--"}) — Efektif %${u.effectivePct} [Direkt %${u.directPct} + Dolaylı %${u.indirectPct}] (${u.basis})`);
            if (u.paths?.[0]) uboLines.push(`   ↳ Zincir: ${u.paths[0]}`);
          }
        } else {
          uboLines.push(`Gerçek kişi UBO (%${d.thresholdPct}+) bulunamadı; SMO fallback zorunlu.`);
          for (const s of (d.ubo?.smoCandidates || [])) {
            uboLines.push(`SMO Adayı: ${s.label} (${s.role || "Yönetici"})`);
          }
        }
        for (const g of (d.ubo?.ownershipGaps || [])) {
          uboLines.push(`Ortaklık Açığı: ${g.entity} içinde %${g.unaccountedPct} pay açıklanmamış.`);
        }
        if (d.ubo?.guoSummary) {
          const gs = d.ubo.guoSummary;
          uboLines.push(
            `Moody's GUO Katmanları — GUO-50: ${gs.guo50?.map((x) => x.label).join(", ") || "Yok"} | ` +
            `GUO-25: ${gs.guo25?.map((x) => x.label).join(", ") || "Yok"} | ` +
            `GUO-10: ${gs.guo10?.map((x) => x.label).join(", ") || "Yok"}`
          );
          if (gs.publicListedStopNodes?.length) {
            uboLines.push(`Borsaya Açık (Listed) Muafiyeti: ${gs.publicListedStopNodes.map((x) => x.label).join(", ")}`);
          }
        }
        aiddCardsGrid.appendChild(
          createCard("Nihai Gerçek Faydalanıcılar (UBO Waterfall & GUO)", `${d.ubo?.ubos?.length || 0} UBO`, uboLines, d.ubo?.smoFallbackRequired ? "badge warn" : "badge ok")
        );

        const regLines = [
          d.registry?.gleifPrimary
            ? `GLEIF LEI: ${d.registry.gleifPrimary.lei} (${d.registry.gleifPrimary.status}) · ${d.registry.gleifPrimary.legalName}`
            : "GLEIF LEI: Doğrudan eşleşme bulunamadı.",
          `Ülke Risk Bayrakları: ${(d.jurisdictionSummary?.flags || []).join(", ") || "Yüksek ülke bayrağı yok"}`,
          ...(d.corporateFootprint?.shellSignals || []),
        ];
        if (d.corporateFootprint?.domainFootprint) {
          const df = d.corporateFootprint.domainFootprint;
          regLines.push(`Domain (${df.domain}): Registrar=${df.registrar || "-"}, MX=${df.mxCount}, DMARC=${df.hasDmarc ? "Var" : "Yok"}${df.hasSpf !== undefined ? ", SPF=" + (df.hasSpf ? "Var" : "Yok") : ""}`);
          if (Array.isArray(df.providers) && df.providers.length) {
            regLines.push(`E-posta / Bulut Sağlayıcıları: ${df.providers.join(", ")}`);
          }
        }
        const regCard = createCard("Sicil, Ülke Riski & Dijital Ayak İzi", `${d.jurisdiction || "--"}`, regLines, "badge cyan");
        if (Array.isArray(d.registry?.pivotLinks) && d.registry.pivotLinks.length) {
          const linksRow = document.createElement("div"); linksRow.className = "row";
          for (const lk of d.registry.pivotLinks.slice(0, 6)) {
            if (!isSafeHttpUrl(lk.url)) continue;
            const a = document.createElement("a");
            a.className = "btn-link"; a.href = lk.url; a.target = "_blank"; a.rel = "noopener noreferrer";
            a.textContent = lk.name;
            linksRow.appendChild(a);
          }
          regCard.appendChild(linksRow);
        }
        aiddCardsGrid.appendChild(regCard);

        const aiddCr = d.corporateFootprint?.corpRecon;
        if (aiddCr?.ok) {
          const dnsI = aiddCr.dnsIntel || {};
          const crLines = [
            `Domain: ${aiddCr.domain || d.domain || "-"} · Araçlar: ${(aiddCr.toolsUsed || []).join(", ") || "pasif"}`,
            `Keşif: ${aiddCr.emailCount ?? (aiddCr.emails || []).length} e-posta · ${aiddCr.subdomainCount ?? (aiddCr.subdomains || []).length} alt alan adı · ${aiddCr.hostCount ?? (aiddCr.hosts || []).length} aktif host · ${(aiddCr.ips || []).length} IP`,
            `DNS: MX=${(dnsI.mx || []).length} · SPF=${(dnsI.spf || []).length ? "Var" : "Yok"} · DMARC=${(dnsI.dmarc || []).length ? "Var" : "Yok"} · Sağlayıcı=${(dnsI.txt_providers || []).join(", ") || "-"}`,
            ...(aiddCr.emails || []).slice(0, 6).map((em) => `${em}`),
            ...(aiddCr.subdomains || []).slice(0, 6).map((sub) => `${sub}`),
            ...(aiddCr.hosts || []).slice(0, 5).map((h) => `${h.url || h.host} (HTTP ${h.statusCode || "-"}) ${h.title || ""}`.trim()),
          ];
          aiddCardsGrid.appendChild(
            createCard(
              "Kurumsal OSINT & Altyapı Keşfi (CorpRecon)",
              `${aiddCr.emailCount ?? 0} e-posta / ${aiddCr.subdomainCount ?? 0} sub`,
              crLines,
              "badge cyan"
            )
          );
        }

        const advLines = [
          `PEP Sinyali: ${d.adverseMediaPep?.pepMatches?.length || 0} · Olumsuz Basın (AMS): ${d.adverseMediaPep?.adverseHits?.length || 0}`,
          ...(d.adverseMediaPep?.pepMatches || []).map((p) => `PEP [${p.source || "Yerel"}]: ${p.entity} (${p.role})`),
          ...(d.adverseMediaPep?.adverseHits || []).slice(0, 6).map((h) => `[${h.eventCode || "REG"} | ${h.stageCode || "ALL"} | RDC ${h.rdcScore || 0} | ${h.source}] ${h.title}`),
          ...(d.fatcaCrs?.usIndicia || []).map((u) => `🇺🇸 FATCA: ${u}`),
          ...(d.fatcaCrs?.crsIndicators || []).map((c) => `CRS: ${c}`),
          `ℹ️ ${d.fatcaCrs?.disclaimer || ""}`,
        ];
        aiddCardsGrid.appendChild(
          createCard("Canlı AMS, PEP & FATCA/CRS Ön Kontrol", `PEP/AMS ${d.pillars?.adverseMediaPep ?? 0}`, advLines, "badge violet")
        );

        const qLines = [];
        for (const eq of (d.executedQueries || []).slice(0, 8)) {
          qLines.push(`▶ [${eq.engine}] ${eq.query} -> HTTP ${eq.status}, ${eq.resultCount} sonuç (${eq.durationMs}ms)`);
        }
        for (const qp of (d.queryPack?.queries || [])) {
          qLines.push(`[${qp.id}] ${qp.booleanQuery}`);
        }
        const qCard = createCard("Çalıştırılan & Hazır Uyum Sorguları (AMS / PEP / TER)", `${(d.executedQueries || []).length} Sorgu`, qLines, "badge cyan");
        if (d.queryPack?.queries?.length) {
          const qLinksRow = document.createElement("div"); qLinksRow.className = "row";
          for (const qp of d.queryPack.queries) {
            for (const lk of (qp.links || []).slice(0, 2)) {
              if (!isSafeHttpUrl(lk.url)) continue;
              const a = document.createElement("a");
              a.className = "btn-link"; a.href = lk.url; a.target = "_blank"; a.rel = "noopener noreferrer";
              a.textContent = lk.name;
              qLinksRow.appendChild(a);
            }
          }
          qCard.appendChild(qLinksRow);
        }
        aiddCardsGrid.appendChild(qCard);

        const eddCard = document.createElement("div");
        eddCard.className = "card";
        const eHead = document.createElement("div"); eHead.className = "card-head";
        const eT = document.createElement("span"); eT.textContent = "EDD / CDD Aksiyon Kontrol Listesi";
        const eB = document.createElement("span"); eB.className = "badge"; eB.textContent = `${(d.eddChecklist || []).length} Adım`;
        eHead.appendChild(eT); eHead.appendChild(eB);
        eddCard.appendChild(eHead);
        for (const item of (d.eddChecklist || [])) {
          const box = document.createElement("div");
          box.className = `alert-box ${item.priority.includes("CRITICAL") ? "CRITICAL" : item.priority.includes("HIGH") ? "HIGH" : "MEDIUM"}`;
          const t = document.createElement("div"); t.className = "fw-700"; t.textContent = `[${item.priority}] ${item.action}`;
          const dt = document.createElement("div"); dt.className = "mt-xs"; dt.textContent = item.detail;
          box.appendChild(t); box.appendChild(dt);
          eddCard.appendChild(box);
        }
        aiddCardsGrid.appendChild(eddCard);
      }

      function populateCompareSelects(list) {
        if (!aiddCompareBaseSelect || !aiddCompareTargetSelect) return;
        const prevBase = aiddCompareBaseSelect.value;
        const prevTarget = aiddCompareTargetSelect.value;
        const fill = (sel, placeholder) => {
          sel.textContent = "";
          const defOpt = document.createElement("option");
          defOpt.value = "";
          defOpt.textContent = placeholder;
          sel.appendChild(defOpt);
          for (const it of list.slice(0, 30)) {
            const opt = document.createElement("option");
            opt.value = it.dossierId;
            const dateStr = String(it.createdAt || "").slice(0, 10);
            opt.textContent = `${it.companyName} [${it.riskTier} ${it.overallScore}] (${dateStr || it.dossierId})`;
            sel.appendChild(opt);
          }
        };
        fill(aiddCompareBaseSelect, "Baz Vaka Seç...");
        fill(aiddCompareTargetSelect, "Karşılaştırılacak Vaka Seç...");
        const ids = new Set(list.map((x) => x.dossierId));
        if (prevBase && ids.has(prevBase)) aiddCompareBaseSelect.value = prevBase;
        else if (list.length >= 2) aiddCompareBaseSelect.value = list[1].dossierId;
        if (prevTarget && ids.has(prevTarget)) aiddCompareTargetSelect.value = prevTarget;
        else if (list.length >= 1) aiddCompareTargetSelect.value = list[0].dossierId;
      }

      async function loadAiddDossiers() {
        if (!aiddDossiersList) return;
        try {
          const r = await fetch("/api/aidd/dossiers", { headers: apiHeaders() });
          const d = await r.json().catch(() => ({}));
          aiddDossiersList.textContent = "";
          const list = Array.isArray(d.dossiers) ? d.dossiers : [];
          populateCompareSelects(list);
          if (!list.length) {
            aiddDossiersList.textContent = "Henüz kayıtlı AIDD dosyası yok.";
            return;
          }
          for (const item of list.slice(0, 12)) {
            const row = document.createElement("div");
            row.className = "row row-between";
            const info = document.createElement("span");
            info.textContent = `${item.companyName} (${item.jurisdiction || "--"}) · ${item.riskTier} ${item.overallScore}/100 · UBO:${item.uboCount}${item.ofac50Triggered ? " · OFAC-50%" : ""}`;
            const btns = document.createElement("div"); btns.className = "row";
            const loadBtn = document.createElement("button"); loadBtn.type = "button"; loadBtn.textContent = "Aç";
            loadBtn.addEventListener("click", async () => {
              const dr = await fetch("/api/aidd/dossiers?id=" + encodeURIComponent(item.dossierId), { headers: apiHeaders() });
              const dd = await dr.json().catch(() => null);
              if (dd?.ok && dd.dossier) {
                renderAiddDossier(dd.dossier);
                switchAiddSubTab("core");
                showToast(`AIDD dosyası yüklendi: ${item.companyName}`);
              }
            });
            const delBtn = document.createElement("button"); delBtn.type = "button"; delBtn.textContent = "Sil";
            delBtn.addEventListener("click", async () => {
              await fetch("/api/aidd/dossiers?id=" + encodeURIComponent(item.dossierId), { method: "DELETE", headers: apiHeaders() });
              loadAiddDossiers();
            });
            btns.appendChild(loadBtn); btns.appendChild(delBtn);
            row.appendChild(info); row.appendChild(btns);
            aiddDossiersList.appendChild(row);
          }
        } catch {}
      }

      aiddSyncBtn?.addEventListener("click", async () => {
        aiddSyncBtn.disabled = true;
        aiddSyncBtn.textContent = "Senkronize ediliyor...";
        try {
          const r = await fetch("/api/aidd/sanctions/sync", { method: "POST", headers: apiHeaders() });
          const d = await r.json().catch(() => ({}));
          if (d.ok) {
            renderAiddFeedStatus({ loaded: true, stale: false, ...d });
            showToast(`16 resmi liste güncellendi (${d.totalRecords} kayıt).`);
          } else {
            showToast(d.error || "Liste senkronizasyonu başarısız.");
          }
        } catch {
          showToast("Liste senkronizasyonu sırasında bağlantı hatası.");
        } finally {
          aiddSyncBtn.disabled = false;
          applyAiddLanguage(currentAiddLang);
        }
      });

      aiddScreenBtn?.addEventListener("click", async () => {
        const name = (aiddScreenInput?.value || "").trim();
        if (!name) return;
        const scope = aiddScreenCategory?.value || "ALL";
        aiddScreenBtn.disabled = true;
        aiddScreenResult.textContent = "Tüm listeler (OFAC/EU/UK/CH/UN/MASAK/TER/PEP/WB) ve canlı AMS + sorgular çalıştırılıyor...";
        try {
          if (scope === "AMS_ONLY") {
            const r = await fetch("/api/aidd/ams", {
              method: "POST",
              headers: apiHeaders({ "Content-Type": "application/json" }),
              body: JSON.stringify({ name, country: aiddScreenCountry?.value || "" }),
            });
            const d = await r.json().catch(() => ({}));
            aiddScreenResult.textContent = "";
            if (!d.ok) { aiddScreenResult.textContent = d.error || "AMS taraması başarısız."; return; }
            const hdr = document.createElement("div");
            hdr.textContent = `AMS & PEP Skoru: ${d.score}/100 · PEP: ${(d.pepMatches || []).length} · Haber: ${(d.adverseHits || []).length}`;
            aiddScreenResult.appendChild(hdr);
            for (const p of (d.pepMatches || [])) {
              const line = document.createElement("div");
              line.textContent = `PEP [${p.source}]: ${p.entity} — ${p.role}`;
              aiddScreenResult.appendChild(line);
            }
            for (const h of (d.adverseHits || []).slice(0, 8)) {
              const row = document.createElement("div");
              row.textContent = `[${h.eventCode || "REG"} | ${h.stageCode || "ALL"} | RDC ${h.rdcScore || 0} | ${h.source}] ${h.title} `;
              if (isSafeHttpUrl(h.url)) {
                const a = document.createElement("a");
                a.href = h.url; a.target = "_blank"; a.rel = "noopener noreferrer"; a.textContent = "[Kaynak]";
                row.appendChild(a);
              }
              aiddScreenResult.appendChild(row);
            }
            for (const eq of (d.executedQueries || [])) {
              const qd = document.createElement("div");
              qd.textContent = `▶ [${eq.engine}] ${eq.query} -> HTTP ${eq.status} (${eq.resultCount})`;
              aiddScreenResult.appendChild(qd);
            }
            for (const qp of (d.queryPack?.queries || [])) {
              const pd = document.createElement("div");
              pd.textContent = `[${qp.id}] ${qp.booleanQuery}`;
              aiddScreenResult.appendChild(pd);
            }
            return;
          }

          const payload = {
            name,
            entityType: aiddScreenType?.value || "",
            country: aiddScreenCountry?.value || "",
            includeAms: true,
          };
          if (scope !== "ALL") payload.categories = [scope];
          const r = await fetch("/api/aidd/full-screen", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify(payload),
          });
          const d = await r.json().catch(() => ({}));
          if (!d.ok) {
            aiddScreenResult.textContent = d.error || "Tarama başarısız.";
            return;
          }
          renderFullScreenResult(name, d);
        } catch {
          aiddScreenResult.textContent = "Bağlantı hatası.";
        } finally {
          aiddScreenBtn.disabled = false;
        }
      });

      aiddCorpReconBtn?.addEventListener("click", async () => {
        const dom = (aiddDomainInput?.value || "").trim();
        if (!dom) {
          showToast("Kurumsal keşif için alan adı (domain) girin.");
          return;
        }
        aiddCorpReconBtn.disabled = true;
        aiddCorpReconBtn.textContent = "Kurumsal Keşif Sürüyor...";
        if (aiddCorpReconResult) aiddCorpReconResult.textContent = `"${dom}" için pasif kurumsal OSINT keşfi çalışıyor...`;
        try {
          const r = await fetch("/api/osint/corp-recon", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ domain: dom }),
          });
          const d = await r.json().catch(() => ({}));
          if (!aiddCorpReconResult) return;
          aiddCorpReconResult.textContent = "";
          if (!r.ok || !d.ok) {
            const errRow = document.createElement("div");
            errRow.textContent = d.error?.message || d.error || "Kurumsal keşif başarısız.";
            aiddCorpReconResult.appendChild(errRow);
            return;
          }
          const dnsI = d.dns_intel || {};
          const lines = [
            `CorpRecon (${d.domain}): ${(d.emails || []).length} e-posta · ${(d.subdomains || []).length} alt alan adı · ${(d.hosts || []).length} aktif host · ${(d.ips || []).length} IP`,
            `Araçlar: ${(d.tools_used || []).join(", ") || "pasif"}${d.durationMs ? " (" + d.durationMs + "ms)" : ""}`,
            `DNS: MX=${(dnsI.mx || []).length} · SPF=${(dnsI.spf || []).length ? "Var" : "Yok"} · DMARC=${(dnsI.dmarc || []).length ? "Var" : "Yok"} · Sağlayıcı=${(dnsI.txt_providers || []).join(", ") || "-"}`,
            ...(d.emails || []).slice(0, 6).map((em) => `${em}`),
            ...(d.subdomains || []).slice(0, 6).map((sub) => `${sub}`),
          ];
          for (const line of lines) {
            const row = document.createElement("div");
            row.textContent = line;
            aiddCorpReconResult.appendChild(row);
          }
        } catch {
          if (aiddCorpReconResult) aiddCorpReconResult.textContent = "Kurumsal keşif sunucu bağlantı hatası.";
        } finally {
          aiddCorpReconBtn.disabled = false;
          applyAiddLanguage(currentAiddLang);
        }
      });

      aiddAssessBtn?.addEventListener("click", async () => {
        const companyName = (aiddCompanyInput?.value || "").trim();
        if (!companyName) {
          showToast("Şirket/kurum adı girin.");
          return;
        }
        aiddAssessBtn.disabled = true;
        aiddAssessBtn.textContent = "AIDD Analiz Ediliyor...";
        aiddStatusText.textContent = `"${companyName}" için GLEIF/EDGAR sicil keşfi, çok katmanlı UBO çözümlemesi ve OFAC/UN taraması çalışıyor...`;
        try {
          const r = await fetch("/api/aidd/assess", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({
              companyName,
              jurisdiction: (aiddCountryInput?.value || "").trim(),
              lei: (aiddLeiInput?.value || "").trim(),
              domain: (aiddDomainInput?.value || "").trim(),
              thresholdPct: Number(aiddThresholdSelect?.value || 25),
              structureText: aiddStructureInput?.value || "",
            }),
          });
          const d = await r.json().catch(() => ({}));
          if (!r.ok || !d.ok) {
            aiddStatusText.textContent = d.error || "AIDD değerlendirmesi başarısız.";
            return;
          }
          renderAiddDossier(d);
          loadAiddDossiers();
          aiddStatusText.textContent = `Tamamlandı: ${trLabel(d.decision)} (${trLabel(d.riskTier)}) · Skor ${d.overallScore}/100 · SHA-256: ${d.sha256.slice(0, 12)}`;
        } catch {
          aiddStatusText.textContent = "AIDD sunucu bağlantı hatası.";
        } finally {
          aiddAssessBtn.disabled = false;
          applyAiddLanguage(currentAiddLang);
        }
      });

      document.getElementById("aiddPresetOfac50Btn")?.addEventListener("click", () => {
        aiddCompanyInput.value = "Kuzey Yıldızı Lojistik A.Ş.";
        aiddCountryInput.value = "TR";
        aiddLeiInput.value = "";
        aiddDomainInput.value = "";
        aiddThresholdSelect.value = "25";
        aiddStructureInput.value = [
          "Aegean Offshore Holdings Ltd [VG, entity] -> Kuzey Yıldızı Lojistik A.Ş. : 60%",
          "Cyprus Maritime Trust [CY, trust] -> Aegean Offshore Holdings Ltd : 55%",
          "Sergey Ivanov [RU, person] -> Cyprus Maritime Trust : 60% [voting]",
          "Ahmet Demir [TR, person, director] -> Kuzey Yıldızı Lojistik A.Ş. : 40% [board_control]",
        ].join("\n");
      });

      document.getElementById("aiddPresetMicrosoftBtn")?.addEventListener("click", () => {
        aiddCompanyInput.value = "Microsoft Corporation";
        aiddCountryInput.value = "US";
        aiddLeiInput.value = "INR2EJN1ERAN0W5ZP974";
        aiddDomainInput.value = "microsoft.com";
        aiddThresholdSelect.value = "25";
        aiddStructureInput.value = "";
      });

      document.getElementById("aiddPresetQuickScreenBtn")?.addEventListener("click", () => {
        aiddScreenInput.value = "SBERBANK OF RUSSIA";
        aiddScreenType.value = "entity";
        aiddScreenCountry.value = "RU";
      });

      function triggerBlobDownload(content, mimeType, filename) {
        const blob = content instanceof Blob ? content : new Blob([content], { type: mimeType });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 5000);
      }

      function getExportLedgerPayloadOpts() {
        if (!aiddExportIncludeLedger?.checked) return {};
        const lid = (aiddLedgerInvId?.value || "").trim();
        if (!lid) {
          showToast(currentAiddLang === "en" ? "Send a scan to the ledger or enter an Investigation ID first." : "Defter mührü için önce 'Deftere İşle' veya Soruşturma ID girin.");
          return {};
        }
        return { ledgerId: lid };
      }

      aiddExportPdfBtn?.addEventListener("click", async () => {
        if (!currentAiddDossier) return;
        aiddExportPdfBtn.disabled = true;
        aiddExportPdfBtn.textContent = "PDF Oluşturuluyor...";
        try {
          const r = await fetch("/api/aidd/export", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ dossier: currentAiddDossier, format: "pdf", lang: currentAiddLang, ...getExportLedgerPayloadOpts() }),
          });
          if (!r.ok) {
            const errJson = await r.json().catch(() => null);
            showToast(errJson?.error || "PDF raporu oluşturulamadı.");
            return;
          }
          const pdfBlob = await r.blob();
          triggerBlobDownload(pdfBlob, "application/pdf", `tepegoz-aidd-${currentAiddDossier.dossierId || "dossier"}.pdf`);
          showToast("Executive PDF raporu indirildi.");
        } catch {
          showToast("PDF dışa aktarma bağlantı hatası.");
        } finally {
          aiddExportPdfBtn.disabled = !currentAiddDossier;
          applyAiddLanguage(currentAiddLang);
        }
      });

      aiddExportSvgBtn?.addEventListener("click", async () => {
        if (!currentAiddDossier) return;
        aiddExportSvgBtn.disabled = true;
        try {
          const r = await fetch("/api/aidd/export", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ dossier: currentAiddDossier, format: "svg", lang: currentAiddLang }),
          });
          if (!r.ok) {
            showToast("UBO SVG grafiği oluşturulamadı.");
            return;
          }
          const svgText = await r.text();
          triggerBlobDownload(svgText, "image/svg+xml;charset=utf-8", `tepegoz-aidd-${currentAiddDossier.dossierId || "ubo"}-ubo-graph.svg`);
          showToast("UBO sahiplik grafiği (.svg) indirildi.");
        } catch {
          showToast("UBO SVG dışa aktarma hatası.");
        } finally {
          aiddExportSvgBtn.disabled = !currentAiddDossier;
        }
      });

      aiddExportHtmlBtn?.addEventListener("click", async () => {
        if (!currentAiddDossier) return;
        aiddExportHtmlBtn.disabled = true;
        try {
          const r = await fetch("/api/aidd/export", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ dossier: currentAiddDossier, format: "html", lang: currentAiddLang, ...getExportLedgerPayloadOpts() }),
          });
          if (!r.ok) {
            showToast("Executive HTML raporu oluşturulamadı.");
            return;
          }
          const htmlText = await r.text();
          const blob = new Blob([htmlText], { type: "text/html;charset=utf-8" });
          const blobUrl = URL.createObjectURL(blob);
          const popup = window.open(blobUrl, "_blank", "noopener,noreferrer");
          if (!popup) {
            triggerBlobDownload(htmlText, "text/html;charset=utf-8", `tepegoz-aidd-${currentAiddDossier.dossierId || "report"}.html`);
          }
          setTimeout(() => URL.revokeObjectURL(blobUrl), 30000);
          showToast("Executive HTML raporu hazırlandı (yazdırmak için Ctrl+P).");
        } catch {
          showToast("Executive HTML dışa aktarma hatası.");
        } finally {
          aiddExportHtmlBtn.disabled = !currentAiddDossier;
        }
      });

      aiddExportBodsBtn?.addEventListener("click", async () => {
        if (!currentAiddDossier) return;
        aiddExportBodsBtn.disabled = true;
        try {
          const r = await fetch("/api/aidd/export", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ dossier: currentAiddDossier, format: "bods" }),
          });
          const pkg = await r.json().catch(() => null);
          if (!r.ok || !pkg) {
            showToast("BODS JSON paketi oluşturulamadı.");
            return;
          }
          triggerBlobDownload(
            JSON.stringify(pkg, null, 2),
            "application/json;charset=utf-8",
            `tepegoz-aidd-${currentAiddDossier.dossierId || "report"}.bods.json`
          );
          showToast(`BODS v${pkg.schemaVersion || "0.4.0"} paketi indirildi (${pkg.statementCount ?? 0} beyan).`);
        } catch {
          showToast("BODS dışa aktarma hatası.");
        } finally {
          aiddExportBodsBtn.disabled = !currentAiddDossier;
        }
      });

      aiddExportSarBtn?.addEventListener("click", async () => {
        if (!currentAiddDossier) return;
        aiddExportSarBtn.disabled = true;
        try {
          const r = await fetch("/api/aidd/export", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ dossier: currentAiddDossier, format: "sar", lang: currentAiddLang }),
          });
          const draft = await r.json().catch(() => null);
          if (!r.ok || !draft) {
            showToast("SAR/STR taslağı oluşturulamadı.");
            return;
          }
          if (aiddSarPreview) {
            aiddSarPreview.classList.remove("hidden");
            aiddSarPreview.style.display = "block";
            aiddSarPreview.textContent = "";
            const hdr = document.createElement("div");
            hdr.className = "fw-700";
            hdr.textContent = `SAR/STR Ön Taslak (${draft.draftId || "-"}) · SHA-256: ${String(draft.sha256Fingerprint || "").slice(0, 16)}`;
            aiddSarPreview.appendChild(hdr);
            const disc = document.createElement("div");
            disc.style.color = "var(--warn)";
            disc.textContent = `${draft.disclaimer || ""}`;
            aiddSarPreview.appendChild(disc);
            for (const rf of (draft.triggeringRedFlags || []).slice(0, 8)) {
              const row = document.createElement("div");
              row.textContent = `${typeof rf === "string" ? rf : (rf.detail || rf.label || JSON.stringify(rf))}`;
              aiddSarPreview.appendChild(row);
            }
            const dlRow = document.createElement("div");
            dlRow.className = "row";
            const dlMd = document.createElement("button");
            dlMd.type = "button";
            dlMd.textContent = "SAR Taslağı (.md) İndir";
            dlMd.addEventListener("click", () => {
              triggerBlobDownload(
                String(draft.narrativeMarkdown || ""),
                "text/markdown;charset=utf-8",
                `tepegoz-sar-${currentAiddDossier.dossierId || "draft"}.md`
              );
            });
            const dlJson = document.createElement("button");
            dlJson.type = "button";
            dlJson.textContent = "SAR Taslağı (.json) İndir";
            dlJson.addEventListener("click", () => {
              triggerBlobDownload(
                JSON.stringify(draft, null, 2),
                "application/json;charset=utf-8",
                `tepegoz-sar-${currentAiddDossier.dossierId || "draft"}.json`
              );
            });
            dlRow.appendChild(dlMd);
            dlRow.appendChild(dlJson);
            aiddSarPreview.appendChild(dlRow);
          }
          showToast("SAR/STR ön taslağı oluşturuldu.");
        } catch {
          showToast("SAR/STR taslak hatası.");
        } finally {
          aiddExportSarBtn.disabled = !currentAiddDossier;
        }
      });

      aiddCompareBtn?.addEventListener("click", async () => {
        const baseId = (aiddCompareBaseSelect?.value || "").trim();
        const targetId = (aiddCompareTargetSelect?.value || "").trim();
        if (!baseId || !targetId) {
          showToast("Karşılaştırmak için baz ve hedef vakayı seçin.");
          return;
        }
        aiddCompareBtn.disabled = true;
        if (aiddCompareResult) aiddCompareResult.textContent = "Vakalar karşılaştırılıyor...";
        try {
          const r = await fetch("/api/aidd/dossiers/compare", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ baseId, targetId }),
          });
          const diff = await r.json().catch(() => null);
          if (!aiddCompareResult) return;
          aiddCompareResult.textContent = "";
          if (!r.ok || !diff?.ok) {
            aiddCompareResult.textContent = diff?.error || "Vaka karşılaştırması başarısız.";
            return;
          }
          const deltaSign = diff.scoreDelta > 0 ? `+${diff.scoreDelta}` : String(diff.scoreDelta);
          const headline = document.createElement("div");
          headline.className = "fw-700";
          headline.textContent = `${diff.base?.target || baseId} → ${diff.current?.target || targetId} | Skor Farkı: ${deltaSign} | Seviye: ${diff.riskTierTransition || (diff.base?.riskTier + " -> " + diff.current?.riskTier)}`;
          aiddCompareResult.appendChild(headline);

          const pd = diff.pillarDeltas || {};
          const pRow = document.createElement("div");
          pRow.textContent = `Sütun Farkları: ${Object.entries(pd).map(([k, v]) => `${k}:${v > 0 ? "+" + v : v}`).join(" · ") || "Yok"}`;
          aiddCompareResult.appendChild(pRow);

          const details = [
            `Yaptırım: +${(diff.sanctions?.added || []).length} eklendi / -${(diff.sanctions?.removed || []).length} kaldırıldı (${diff.sanctions?.unchangedCount ?? 0} değişmedi)`,
            `Olumsuz Basın: +${(diff.adverseMedia?.added || []).length} eklendi / -${(diff.adverseMedia?.removed || []).length} kaldırıldı`,
            `UBO: +${(diff.ubo?.addedUbos || []).length} / -${(diff.ubo?.removedUbos || []).length} · Opaklık Değişimi: ${diff.ubo?.opacityChanged ? "Evet" : "Hayır"}`,
            `CorpRecon: E-posta (+${(diff.corpRecon?.addedEmails || []).length}/-${(diff.corpRecon?.removedEmails || []).length}) · Subdomain (+${(diff.corpRecon?.addedSubdomains || []).length}/-${(diff.corpRecon?.removedSubdomains || []).length}) · Host (+${(diff.corpRecon?.addedHosts || []).length}/-${(diff.corpRecon?.removedHosts || []).length})`,
            ...(diff.summaryLines || []).slice(0, 6).map((s) => `• ${s}`),
          ];
          for (const line of details) {
            const div = document.createElement("div");
            div.textContent = line;
            aiddCompareResult.appendChild(div);
          }
        } catch {
          if (aiddCompareResult) aiddCompareResult.textContent = "Karşılaştırma bağlantı hatası.";
        } finally {
          aiddCompareBtn.disabled = false;
        }
      });

      aiddExportJsonBtn?.addEventListener("click", () => {
        if (!currentAiddDossier) return;
        const blob = new Blob([JSON.stringify(currentAiddDossier, null, 2)], { type: "application/json" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = `tepegoz-aidd-${currentAiddDossier.dossierId || "report"}.json`;
        a.click();
      });

      aiddExportMdBtn?.addEventListener("click", () => {
        if (!currentAiddDossier?.markdownReport) return;
        const blob = new Blob([currentAiddDossier.markdownReport], { type: "text/markdown" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = `tepegoz-aidd-${currentAiddDossier.dossierId || "report"}.md`;
        a.click();
      });

      async function loadAiddDispositions() {
        if (!aiddGoodGuyBadge) return;
        try {
          const r = await fetch("/api/aidd/dispositions", { headers: apiHeaders() });
          const d = await r.json().catch(() => null);
          if (r.ok && d?.ok) {
            const fpCnt = (d.dispositions || []).filter((x) => x.status === "FALSE_POSITIVE").length;
            aiddGoodGuyBadge.textContent = `Good Guy: ${fpCnt} (${(d.dispositions || []).length} karar)`;
          }
        } catch {}
      }

      aiddPkycBtn?.addEventListener("click", async () => {
        aiddPkycBtn.disabled = true;
        aiddPkycBtn.textContent = "pKYC Taranıyor...";
        try {
          const r = await fetch("/api/aidd/pkyc/rescreen", { method: "POST", headers: apiHeaders() });
          const d = await r.json().catch(() => null);
          if (!aiddPkycResult) return;
          aiddPkycResult.textContent = "";
          if (!d?.ok) {
            aiddPkycResult.textContent = "pKYC taraması başarısız.";
            return;
          }
          const summary = document.createElement("div");
          summary.textContent = `pKYC Delta Tamamlandı: ${d.totalDossiers} dosya tarandı, ${d.changedCount} dosyada değişiklik bulundu (${d.scannedAt}).`;
          aiddPkycResult.appendChild(summary);
          for (const al of (d.alerts || [])) {
            const row = document.createElement("div");
            row.className = "alert-box HIGH";
            row.textContent = `${al.companyName}: ${al.deltaSummary}`;
            aiddPkycResult.appendChild(row);
          }
        } catch {
          if (aiddPkycResult) aiddPkycResult.textContent = "pKYC bağlantı hatası.";
        } finally {
          aiddPkycBtn.disabled = false;
          aiddPkycBtn.textContent = "Değişiklikleri Yeniden Tara";
        }
      });

      function parseBatchTextareaPayload(rawText) {
        const trimmed = String(rawText || "").trim();
        if (!trimmed) return null;
        if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
          try {
            const parsed = JSON.parse(trimmed);
            if (Array.isArray(parsed)) return { format: "json", data: parsed };
            if (parsed && typeof parsed === "object") return parsed;
          } catch {}
        }
        return { format: "csv", data: trimmed };
      }

      function renderBatchScreeningResult(res) {
        currentBatchResult = res;
        if (aiddBatchCsvBtn) aiddBatchCsvBtn.disabled = !res;
        if (aiddBatchJsonBtn) aiddBatchJsonBtn.disabled = !res;
        if (!aiddBatchKpiGrid || !aiddBatchTableWrap) return;
        aiddBatchKpiGrid.textContent = "";
        aiddBatchTableWrap.textContent = "";
        if (!res) return;

        const sum = res.summary || {};
        const kpis = [
          { lbl: "CRITICAL", val: String(sum.CRITICAL ?? 0), cls: "bad" },
          { lbl: "HIGH", val: String(sum.HIGH ?? 0), cls: "warn" },
          { lbl: "MEDIUM", val: String(sum.MEDIUM ?? 0), cls: "cyan" },
          { lbl: "LOW", val: String(sum.LOW ?? 0), cls: "ok" },
          { lbl: "Kripto", val: String(sum.cryptoHitCount ?? 0), cls: sum.cryptoHitCount ? "bad" : "" },
          { lbl: "Bastırılan FP", val: String(sum.suppressedFalsePositives ?? 0), cls: "" },
        ];
        for (const k of kpis) {
          const box = document.createElement("div");
          box.className = "kpi";
          const l = document.createElement("div"); l.className = "kpi-lbl"; l.textContent = k.lbl;
          const v = document.createElement("div"); v.className = "kpi-val"; v.textContent = k.val;
          if (k.cls === "bad") v.style.color = "var(--bad)";
          else if (k.cls === "warn") v.style.color = "var(--warn)";
          else if (k.cls === "ok") v.style.color = "var(--ok)";
          box.appendChild(l); box.appendChild(v);
          aiddBatchKpiGrid.appendChild(box);
        }

        const hdr = document.createElement("div");
        hdr.className = "fw-700";
        hdr.textContent = `Batch ${res.batchId || "-"} · ${res.totalRows || 0} varlık (${res.durationMs ?? 0}ms)`;
        aiddBatchTableWrap.appendChild(hdr);

        const wrap = document.createElement("div");
        wrap.className = "table-wrap mt-xs";
        const tbl = document.createElement("table");
        const thead = document.createElement("thead");
        const htr = document.createElement("tr");
        for (const col of ["#", "Varlık", "Ülke", "Seviye", "Skor", "En Üst Eşleşme", "Bayraklar"]) {
          const th = document.createElement("th");
          th.textContent = col;
          htr.appendChild(th);
        }
        thead.appendChild(htr);
        tbl.appendChild(thead);

        const tbody = document.createElement("tbody");
        for (const row of (res.results || []).slice(0, 60)) {
          const tr = document.createElement("tr");
          const cells = [
            String(row.rowIndex ?? ""),
            String(row.inputName || "-"),
            String(row.jurisdiction || "--"),
            String(row.riskTier || "LOW"),
            String(row.riskScore ?? 0),
            row.topMatchName ? `${row.topMatchName} (${row.topMatchSource || "-"} · ${row.matchScore ?? 0})` : "Temiz",
            Array.isArray(row.flags) && row.flags.length ? row.flags.join(", ") : "-",
          ];
          cells.forEach((val, idx) => {
            const td = document.createElement("td");
            if (idx === 3) {
              td.className = "fw-700";
              td.style.color = val === "CRITICAL" ? "var(--bad)" : val === "HIGH" ? "var(--warn)" : val === "LOW" ? "var(--ok)" : "var(--cyan)";
            }
            td.textContent = val;
            tr.appendChild(td);
          });
          tbody.appendChild(tr);
        }
        tbl.appendChild(tbody);
        wrap.appendChild(tbl);
        aiddBatchTableWrap.appendChild(wrap);
      }

      aiddBatchFileInput?.addEventListener("change", async () => {
        const file = aiddBatchFileInput.files?.[0];
        if (!file) return;
        if (file.size > 1024 * 1024) {
          showToast("Dosya en fazla 1 MB olabilir.");
          return;
        }
        const text = await file.text();
        if (aiddBatchInput) aiddBatchInput.value = text;
        showToast(`Portföy dosyası yüklendi: ${file.name}`);
      });

      aiddBatchRunBtn?.addEventListener("click", async () => {
        const payload = parseBatchTextareaPayload(aiddBatchInput?.value || "");
        if (!payload) {
          showToast("CSV veya JSON portföy verisi girin.");
          return;
        }
        currentBatchPayload = payload;
        aiddBatchRunBtn.disabled = true;
        aiddBatchRunBtn.textContent = "Taranıyor...";
        try {
          const r = await fetch("/api/aidd/batch-screen", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify(payload),
          });
          const d = await r.json().catch(() => null);
          if (!r.ok || !d?.ok) {
            if (aiddBatchTableWrap) aiddBatchTableWrap.textContent = d?.error || "Toplu tarama başarısız.";
            return;
          }
          renderBatchScreeningResult(d);
          showToast(`Toplu tarama tamamlandı: ${d.totalRows} varlık.`);
        } catch {
          if (aiddBatchTableWrap) aiddBatchTableWrap.textContent = "Toplu tarama sunucu bağlantı hatası.";
        } finally {
          aiddBatchRunBtn.disabled = false;
          applyAiddLanguage(currentAiddLang);
        }
      });

      aiddBatchCsvBtn?.addEventListener("click", async () => {
        if (!currentBatchPayload) return;
        try {
          const r = await fetch("/api/aidd/batch-screen?export=csv", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify(currentBatchPayload),
          });
          if (!r.ok) {
            showToast("CSV dışa aktarma başarısız.");
            return;
          }
          const csvText = await r.text();
          triggerBlobDownload(csvText, "text/csv;charset=utf-8", `tepegoz-batch-${currentBatchResult?.batchId || "results"}.csv`);
        } catch {
          showToast("CSV indirme bağlantı hatası.");
        }
      });

      aiddBatchJsonBtn?.addEventListener("click", () => {
        if (!currentBatchResult) return;
        triggerBlobDownload(
          JSON.stringify(currentBatchResult, null, 2),
          "application/json;charset=utf-8",
          `tepegoz-batch-${currentBatchResult.batchId || "results"}.json`
        );
      });

      function renderCrossCaseNetworkGraph(net) {
        currentCrossCaseNetwork = net;
        if (aiddNetworkSvgBtn) aiddNetworkSvgBtn.disabled = !net;
        if (!aiddNetworkSvg || !aiddNetworkDetails) return;
        aiddNetworkSvg.textContent = "";
        aiddNetworkDetails.textContent = "";
        if (!net) return;

        createSvgDefs(aiddNetworkSvg, "net");
        const nodes = Array.isArray(net.nodes) ? net.nodes : [];
        const edges = Array.isArray(net.edges) ? net.edges : [];
        const dossiers = nodes.filter((n) => n.kind === "dossier").slice(0, 12);
        const pivots = (Array.isArray(net.sharedPivots) && net.sharedPivots.length
          ? net.sharedPivots
          : nodes.filter((n) => n.kind !== "dossier")).slice(0, 14);

        if (!dossiers.length) {
          const t = document.createElementNS(SVG_NS, "text");
          t.setAttribute("x", "430"); t.setAttribute("y", "180"); t.setAttribute("text-anchor", "middle");
          t.setAttribute("fill", "#94a3b8"); t.setAttribute("font-size", "13");
          t.textContent = "Çapraz bağ analizi için en az 1 kayıtlı AIDD dosyası gerekir.";
          aiddNetworkSvg.appendChild(t);
        } else {
          const pos = new Map();
          dossiers.forEach((n, idx) => {
            const x = Math.round(((idx + 1) / (dossiers.length + 1)) * 800) + 30;
            pos.set(n.id, { x, y: 68 });
          });
          pivots.forEach((n, idx) => {
            const x = Math.round(((idx + 1) / (pivots.length + 1)) * 800) + 30;
            pos.set(n.id, { x, y: 242 });
          });

          const sharedIds = new Set((net.sharedPivots || []).map((p) => p.id));
          for (const e of edges) {
            const p1 = pos.get(e.from);
            const p2 = pos.get(e.to);
            if (!p1 || !p2) continue;
            const isShared = sharedIds.has(e.from) || sharedIds.has(e.to);
            const line = document.createElementNS(SVG_NS, "line");
            line.setAttribute("x1", String(p1.x)); line.setAttribute("y1", String(p1.y + 18));
            line.setAttribute("x2", String(p2.x)); line.setAttribute("y2", String(p2.y - 21));
            line.setAttribute("stroke", isShared ? "#f59e0b" : "rgba(148,163,184,0.55)");
            line.setAttribute("stroke-width", isShared ? "2.1" : "1.3");
            line.setAttribute("marker-end", `url(#${isShared ? "netArrowWarn" : "netArrowMuted"})`);
            aiddNetworkSvg.appendChild(line);
          }

          for (const n of [...dossiers, ...pivots]) {
            const p = pos.get(n.id);
            if (!p) continue;
            const isDossier = n.kind === "dossier";
            const isSanction = n.kind === "sanction" || n.riskTier === "CRITICAL";
            const isShared = sharedIds.has(n.id);
            const fill = isSanction
              ? "rgba(244,63,94,0.22)"
              : isShared
              ? "rgba(245,158,11,0.22)"
              : isDossier
              ? "rgba(56,189,248,0.20)"
              : "rgba(16,24,40,0.95)";
            const stroke = isSanction ? "#f43f5e" : isShared ? "#f59e0b" : isDossier ? "#38bdf8" : "#64748b";

            const rect = document.createElementNS(SVG_NS, "rect");
            rect.setAttribute("x", String(p.x - 62)); rect.setAttribute("y", String(p.y - 18));
            rect.setAttribute("width", "124"); rect.setAttribute("height", "36");
            rect.setAttribute("rx", "8"); rect.setAttribute("fill", fill);
            rect.setAttribute("stroke", stroke); rect.setAttribute("stroke-width", isShared ? "2.0" : "1.5");
            aiddNetworkSvg.appendChild(rect);

            const stripe = document.createElementNS(SVG_NS, "rect");
            stripe.setAttribute("x", String(p.x - 60)); stripe.setAttribute("y", String(p.y - 14));
            stripe.setAttribute("width", "4"); stripe.setAttribute("height", "28");
            stripe.setAttribute("rx", "2"); stripe.setAttribute("fill", stroke);
            aiddNetworkSvg.appendChild(stripe);

            const txt = document.createElementNS(SVG_NS, "text");
            txt.setAttribute("x", String(p.x + 2)); txt.setAttribute("y", String(p.y - 2));
            txt.setAttribute("text-anchor", "middle"); txt.setAttribute("fill", "#e2e8f0");
            txt.setAttribute("font-size", "10"); txt.setAttribute("font-weight", "700");
            const lbl = String(n.label || n.id || "");
            txt.textContent = lbl.length > 17 ? lbl.slice(0, 15) + "…" : lbl;
            aiddNetworkSvg.appendChild(txt);

            const sub = document.createElementNS(SVG_NS, "text");
            sub.setAttribute("x", String(p.x + 2)); sub.setAttribute("y", String(p.y + 12));
            sub.setAttribute("text-anchor", "middle"); sub.setAttribute("fill", "#94a3b8");
            sub.setAttribute("font-size", "9");
            sub.textContent = isDossier ? `${n.riskTier || "LOW"} (${n.riskScore ?? 0})` : `${n.kind} · deg:${n.degree ?? 1}`;
            aiddNetworkSvg.appendChild(sub);
          }

          const legFrame = document.createElementNS(SVG_NS, "rect");
          legFrame.setAttribute("x", "130"); legFrame.setAttribute("y", "322");
          legFrame.setAttribute("width", "600"); legFrame.setAttribute("height", "26");
          legFrame.setAttribute("rx", "6");
          legFrame.setAttribute("fill", "rgba(11, 17, 29, 0.92)");
          legFrame.setAttribute("stroke", "rgba(148, 163, 184, 0.22)");
          aiddNetworkSvg.appendChild(legFrame);

          const netLeg = [
            { x: 155, stroke: "#38bdf8", label: "AIDD Dosya" },
            { x: 325, stroke: "#f59e0b", label: "Ortak Pivot (Shared)" },
            { x: 525, stroke: "#f43f5e", label: "Yaptırım / Critical" },
          ];
          for (const lg of netLeg) {
            const bx = document.createElementNS(SVG_NS, "rect");
            bx.setAttribute("x", String(lg.x)); bx.setAttribute("y", "330");
            bx.setAttribute("width", "10"); bx.setAttribute("height", "10"); bx.setAttribute("rx", "2");
            bx.setAttribute("fill", lg.stroke);
            aiddNetworkSvg.appendChild(bx);
            const tx = document.createElementNS(SVG_NS, "text");
            tx.setAttribute("x", String(lg.x + 16)); tx.setAttribute("y", "339");
            tx.setAttribute("fill", "#cbd5e1"); tx.setAttribute("font-size", "10");
            tx.textContent = lg.label;
            aiddNetworkSvg.appendChild(tx);
          }
        }

        const summary = document.createElement("div");
        summary.className = "fw-700";
        summary.textContent = `${net.dossierCount || 0} Dosya · ${(net.sharedPivots || []).length} Ortak Pivot · ${(net.clusters || []).length} Küme`;
        aiddNetworkDetails.appendChild(summary);
        for (const hl of (net.riskHighlights || []).slice(0, 6)) {
          const r = document.createElement("div");
          r.className = "alert-box HIGH";
          r.textContent = `${typeof hl === "string" ? hl : (hl.message || hl.summary || JSON.stringify(hl))}`;
          aiddNetworkDetails.appendChild(r);
        }
        for (const sp of (net.sharedPivots || []).slice(0, 8)) {
          const r = document.createElement("div");
          r.textContent = `[${sp.kind}] ${sp.label} — ${(sp.linkedDossiers || []).length} dosyada ortak (deg:${sp.degree ?? 0})`;
          aiddNetworkDetails.appendChild(r);
        }
        for (const cl of (net.clusters || []).slice(0, 5)) {
          const r = document.createElement("div");
          r.textContent = `Küme ${cl.clusterId}: ${(cl.dossierNames || cl.dossierIds || []).join(" ↔ ")} · Maks. Risk ${cl.maxRiskScore ?? 0} (${cl.suspicionLevel || "-"})`;
          aiddNetworkDetails.appendChild(r);
        }
      }

      aiddNetworkRunBtn?.addEventListener("click", async () => {
        aiddNetworkRunBtn.disabled = true;
        aiddNetworkRunBtn.textContent = "Bağlar Çözümleniyor...";
        try {
          const r = await fetch("/api/aidd/network", { headers: apiHeaders() });
          const d = await r.json().catch(() => null);
          if (!r.ok || !d?.ok) {
            if (aiddNetworkDetails) aiddNetworkDetails.textContent = d?.error || "Çapraz vaka analizi başarısız.";
            return;
          }
          renderCrossCaseNetworkGraph(d);
          showToast(`Çapraz ağ oluşturuldu: ${(d.sharedPivots || []).length} ortak pivot.`);
        } catch {
          if (aiddNetworkDetails) aiddNetworkDetails.textContent = "Çapraz ağ sunucu bağlantı hatası.";
        } finally {
          aiddNetworkRunBtn.disabled = false;
          applyAiddLanguage(currentAiddLang);
        }
      });

      aiddNetworkSvgBtn?.addEventListener("click", async () => {
        try {
          const r = await fetch("/api/aidd/network?format=svg", { headers: apiHeaders() });
          if (!r.ok) {
            showToast("Ağ SVG dışa aktarma başarısız.");
            return;
          }
          const svgText = await r.text();
          triggerBlobDownload(svgText, "image/svg+xml;charset=utf-8", "tepegoz-cross-case-network.svg");
          showToast("Çapraz vaka ağı (.svg) indirildi.");
        } catch {
          showToast("Ağ SVG indirme bağlantı hatası.");
        }
      });

      function renderActiveCase(c) {
        currentActiveCase = c || null;
        const hasCase = Boolean(c && c.id);
        if (aiddEvidenceAddBtn) aiddEvidenceAddBtn.disabled = !hasCase;
        if (aiddMakerSubmitBtn) aiddMakerSubmitBtn.disabled = !hasCase;
        if (aiddCheckerApproveBtn) aiddCheckerApproveBtn.disabled = !hasCase;
        if (aiddCaseVerifyBtn) aiddCaseVerifyBtn.disabled = !hasCase;
        if (aiddCaseSlaBadge) {
          aiddCaseSlaBadge.textContent = hasCase ? `SLA: ${c.slaStatus || "-"}` : "SLA: -";
          aiddCaseSlaBadge.className = c?.slaStatus === "BREACHED" ? "badge bad" : c?.slaStatus === "AT_RISK" ? "badge warn" : hasCase ? "badge ok" : "badge";
        }
        if (aiddCaseChainBadge) {
          const cv = c?.chainVerification;
          aiddCaseChainBadge.textContent = hasCase
            ? (cv?.valid === false ? `SHA-256: BOZUK (#${cv.brokenAtSeq})` : `SHA-256: GEÇERLİ (${cv?.entryCount ?? (c.custodyLedger || []).length})`)
            : "SHA-256: -";
          aiddCaseChainBadge.className = cv?.valid === false ? "badge bad mono" : hasCase ? "badge ok mono" : "badge mono";
        }
        if (!aiddCaseDetailWrap) return;
        aiddCaseDetailWrap.textContent = "";
        if (!hasCase) return;

        const hdr = document.createElement("div");
        hdr.className = "fw-700";
        hdr.textContent = `${c.id} · ${c.subjectName} [${c.status} | ${c.riskTier} ${c.riskScore ?? 0}]`;
        aiddCaseDetailWrap.appendChild(hdr);
        if (c.pendingSubmission) {
          const pRow = document.createElement("div");
          pRow.textContent = `Onay Bekliyor — Maker: ${c.pendingSubmission.makerId} · Öneri: ${c.pendingSubmission.recommendation} · ${c.pendingSubmission.rationale}`;
          aiddCaseDetailWrap.appendChild(pRow);
        }
        for (const ev of (c.custodyLedger || []).slice(-6)) {
          const row = document.createElement("div");
          row.textContent = `#${ev.seq} [${ev.eventType}] ${ev.actorId} · ${String(ev.entryHash || "").slice(0, 12)}`;
          aiddCaseDetailWrap.appendChild(row);
        }
      }

      async function loadAiddCases() {
        if (!aiddCaseListWrap) return;
        try {
          const r = await fetch("/api/aidd/cases", { headers: apiHeaders() });
          const d = await r.json().catch(() => null);
          aiddCaseListWrap.textContent = "";
          const list = Array.isArray(d?.cases) ? d.cases : [];
          if (!list.length) {
            aiddCaseListWrap.textContent = "Kayıtlı uyum vakası bulunmuyor.";
            return;
          }
          for (const c of list.slice(0, 12)) {
            const row = document.createElement("div");
            row.className = "row row-between";
            const info = document.createElement("span");
            info.textContent = `${c.id} · ${c.subjectName} [${c.status} · ${c.riskTier} · SLA:${c.slaStatus}]`;
            const openBtn = document.createElement("button");
            openBtn.type = "button";
            openBtn.textContent = "Seç";
            openBtn.addEventListener("click", async () => {
              const cr = await fetch("/api/aidd/cases/" + encodeURIComponent(c.id), { headers: apiHeaders() });
              const cd = await cr.json().catch(() => null);
              if (cr.ok && cd?.case) renderActiveCase(cd.case);
            });
            row.appendChild(info);
            row.appendChild(openBtn);
            aiddCaseListWrap.appendChild(row);
          }
        } catch {}
      }

      aiddCaseOpenBtn?.addEventListener("click", async () => {
        const subjectName = currentAiddDossier?.companyName || (aiddCompanyInput?.value || "").trim();
        if (!subjectName && !currentAiddDossier?.dossierId) {
          showToast("Vaka açmak için aktif AIDD dosyası veya şirket adı girin.");
          return;
        }
        const r = await fetch("/api/aidd/cases", {
          method: "POST",
          headers: apiHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({
            dossierId: currentAiddDossier?.dossierId || undefined,
            subjectName,
            jurisdiction: currentAiddDossier?.jurisdiction || (aiddCountryInput?.value || "").trim(),
            riskScore: currentAiddDossier?.overallScore,
            riskTier: currentAiddDossier?.riskTier,
            ownerId: (aiddMakerId?.value || "analyst-1").trim(),
          }),
        });
        const d = await r.json().catch(() => null);
        if (!r.ok || !d?.ok) {
          showToast(d?.error || "Vaka açılamadı.");
          return;
        }
        renderActiveCase(d.case);
        loadAiddCases();
        showToast(`Vaka açıldı: ${d.case.id}`);
      });

      aiddEvidenceAddBtn?.addEventListener("click", async () => {
        if (!currentActiveCase?.id) return;
        const r = await fetch("/api/aidd/cases/" + encodeURIComponent(currentActiveCase.id) + "/evidence", {
          method: "POST",
          headers: apiHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({
            title: (aiddEvidenceTitle?.value || "").trim(),
            summary: (aiddEvidenceSummary?.value || "").trim(),
            actorId: (aiddEvidenceActor?.value || "analyst-1").trim(),
          }),
        });
        const d = await r.json().catch(() => null);
        if (!r.ok || !d?.ok) {
          showToast(d?.error || "Kanıt eklenemedi.");
          return;
        }
        renderActiveCase(d.case);
        loadAiddCases();
        showToast("Kanıt SHA-256 zincirine eklendi.");
      });

      aiddMakerSubmitBtn?.addEventListener("click", async () => {
        if (!currentActiveCase?.id) return;
        const r = await fetch("/api/aidd/cases/" + encodeURIComponent(currentActiveCase.id) + "/submit", {
          method: "POST",
          headers: apiHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({
            makerId: (aiddMakerId?.value || "").trim(),
            recommendation: aiddMakerRec?.value || "APPROVE_WITH_EDD",
            rationale: (aiddMakerRationale?.value || "").trim(),
          }),
        });
        const d = await r.json().catch(() => null);
        if (!r.ok || !d?.ok) {
          showToast(d?.error || "Onaya gönderilemedi.");
          return;
        }
        renderActiveCase(d.case);
        loadAiddCases();
        showToast("Vaka 4-Göz Checker onayına gönderildi.");
      });

      aiddCheckerApproveBtn?.addEventListener("click", async () => {
        if (!currentActiveCase?.id) return;
        const r = await fetch("/api/aidd/cases/" + encodeURIComponent(currentActiveCase.id) + "/approve", {
          method: "POST",
          headers: apiHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({
            checkerId: (aiddCheckerId?.value || "").trim(),
            action: aiddCheckerAction?.value || "APPROVE",
            rationale: (aiddCheckerRationale?.value || "").trim(),
          }),
        });
        const d = await r.json().catch(() => null);
        if (!r.ok || !d?.ok) {
          showToast(d?.error || "Checker kararı işlenemedi.");
          return;
        }
        renderActiveCase(d.case);
        loadAiddCases();
        showToast(`Checker kararı işlendi: ${d.case.status}`);
      });

      aiddCaseVerifyBtn?.addEventListener("click", async () => {
        if (!currentActiveCase?.id) return;
        const r = await fetch("/api/aidd/cases/" + encodeURIComponent(currentActiveCase.id) + "/verify", {
          headers: apiHeaders(),
        });
        const d = await r.json().catch(() => null);
        if (!r.ok || !d?.ok) {
          showToast("Zincir doğrulanamadı.");
          return;
        }
        if (aiddCaseChainBadge) {
          aiddCaseChainBadge.textContent = d.valid ? `SHA-256: GEÇERLİ (${d.entryCount})` : `SHA-256: BOZUK (#${d.brokenAtSeq})`;
          aiddCaseChainBadge.className = d.valid ? "badge ok mono" : "badge bad mono";
        }
        showToast(d.valid ? `Kanıt zinciri sağlam (${d.entryCount} kayıt).` : `UYARI: Zincir #${d.brokenAtSeq} adımında bozulmuş!`);
      });

      async function loadAiddWatchlist() {
        if (!aiddWatchListWrap) return;
        try {
          const r = await fetch("/api/aidd/watchlist", { headers: apiHeaders() });
          const d = await r.json().catch(() => null);
          aiddWatchListWrap.textContent = "";
          const items = Array.isArray(d?.items) ? d.items : [];
          if (!items.length) {
            aiddWatchListWrap.textContent = "Sürekli pKYC izleme listesi boş.";
            return;
          }
          for (const it of items.slice(0, 15)) {
            const row = document.createElement("div");
            row.className = "row row-between";
            const info = document.createElement("span");
            info.textContent = `${it.id} · ${it.name} (${it.jurisdiction || "--"}) · Her ${it.cadenceDays}g${it.caseId ? " · " + it.caseId : ""}`;
            const del = document.createElement("button");
            del.type = "button";
            del.textContent = "Kaldır";
            del.addEventListener("click", async () => {
              await fetch("/api/aidd/watchlist/" + encodeURIComponent(it.id), { method: "DELETE", headers: apiHeaders() });
              loadAiddWatchlist();
            });
            row.appendChild(info);
            row.appendChild(del);
            aiddWatchListWrap.appendChild(row);
          }
        } catch {}
      }

      aiddWatchAddBtn?.addEventListener("click", async () => {
        const name = (aiddWatchName?.value || "").trim() || currentAiddDossier?.companyName || "";
        if (!name) {
          showToast("İzlemeye eklemek için kişi veya kurum adı girin.");
          return;
        }
        const r = await fetch("/api/aidd/watchlist", {
          method: "POST",
          headers: apiHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({
            name,
            jurisdiction: currentAiddDossier?.jurisdiction || (aiddCountryInput?.value || "").trim(),
            domain: currentAiddDossier?.domain || (aiddDomainInput?.value || "").trim(),
            dossierId: currentAiddDossier?.dossierId || undefined,
            caseId: currentActiveCase?.id || undefined,
            cadenceDays: Number(aiddWatchCadence?.value || 30),
          }),
        });
        const d = await r.json().catch(() => null);
        if (!r.ok || !d?.ok) {
          showToast(d?.error || "İzlemeye eklenemedi.");
          return;
        }
        if (aiddWatchName) aiddWatchName.value = "";
        loadAiddWatchlist();
        showToast(`pKYC izlemeye eklendi: ${d.item.name}`);
      });

      aiddWatchSweepBtn?.addEventListener("click", async () => {
        aiddWatchSweepBtn.disabled = true;
        try {
          const r = await fetch("/api/aidd/watchlist/sweep", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ force: true }),
          });
          const d = await r.json().catch(() => null);
          if (!aiddWatchSweepResult) return;
          aiddWatchSweepResult.textContent = "";
          if (!r.ok || !d?.ok) {
            aiddWatchSweepResult.textContent = d?.error || "pKYC süpürme başarısız.";
            return;
          }
          const hdr = document.createElement("div");
          hdr.textContent = `Süpürme (${d.sweepId}): ${d.checkedCount} izlenen taranıp ${d.alertCount} delta uyarısı, ${(d.reopenedCaseIds || []).length} vaka yeniden açıldı.`;
          aiddWatchSweepResult.appendChild(hdr);
          for (const al of (d.alerts || []).slice(0, 6)) {
            const box = document.createElement("div");
            box.className = "alert-box HIGH";
            box.textContent = `${al.name}: ${al.summary || al.reason || "Yeni pKYC delta uyarısı"}`;
            aiddWatchSweepResult.appendChild(box);
          }
          if ((d.reopenedCaseIds || []).length) loadAiddCases();
        } finally {
          aiddWatchSweepBtn.disabled = false;
        }
      });

      aiddPaymentSampleMt103Btn?.addEventListener("click", () => {
        if (aiddPaymentFormat) aiddPaymentFormat.value = "mt103";
        if (aiddPaymentInput) {
          aiddPaymentInput.value = [
            "{1:F01ISBKTRISXXXX0000000001}{2:I103SABRRUMMXXXXN}{4:",
            ":20:SYNTH-MT103-001",
            ":23B:CRED",
            ":32A:261205USD485000,00",
            ":50K:/TR000000000000000000000001",
            "SYNTHETIC TRANSIT LOGISTICS LTD",
            ":57A:SABRRUMMXXX",
            ":59:/RU000000000000000000000099",
            "NORTHERN MARITIME SUPPLY LLC",
            ":70:INV-998 HS 8542.31 MICROELECTRONICS VIA IMO 9123453 MMSI 626123456 STS TRANSFER NOVOROSSIYSK",
            ":72:/INS/DO NOT MENTION INTERMEDIARY BANK",
            "-}",
          ].join("\n");
        }
      });

      aiddPaymentSamplePacsBtn?.addEventListener("click", () => {
        if (aiddPaymentFormat) aiddPaymentFormat.value = "pacs008";
        if (aiddPaymentInput) {
          aiddPaymentInput.value = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08">',
            "  <FIToFICstmrCdtTrf>",
            "    <GrpHdr><MsgId>SYNTH-PACS-2026-01</MsgId></GrpHdr>",
            "    <CdtTrfTxInf>",
            '      <IntrBkSttlmAmt Ccy="EUR">125000.00</IntrBkSttlmAmt>',
            "      <Dbtr><Nm>Synthetic Aero Parts GmbH</Nm><PstlAdr><Ctry>DE</Ctry></PstlAdr></Dbtr>",
            "      <DbtrAgt><FinInstnId><BICFI>DEUTDEFFXXX</BICFI></FinInstnId></DbtrAgt>",
            "      <CdtrAgt><FinInstnId><BICFI>BMELIRTHXXX</BICFI></FinInstnId></CdtrAgt>",
            "      <Cdtr><Nm>Gulf Dual-Use Components FZE</Nm><PstlAdr><Ctry>AE</Ctry></PstlAdr></Cdtr>",
            "      <RmtInf><Ustrd>GTIP 8806.22 UAV FLIGHT CONTROLLER AIRCRAFT EP-SYN PORT BANDAR ABBAS</Ustrd></RmtInf>",
            "    </CdtTrfTxInf>",
            "  </FIToFICstmrCdtTrf>",
            "</Document>",
          ].join("\n");
        }
      });

      aiddPaymentRunBtn?.addEventListener("click", async () => {
        const rawText = (aiddPaymentInput?.value || "").trim();
        if (!rawText) {
          showToast(currentAiddLang === "en" ? "Paste MT103, pacs.008 XML, or trade text." : "MT103, pacs.008 XML veya ticari metin yapıştırın.");
          return;
        }
        aiddPaymentRunBtn.disabled = true;
        if (aiddPaymentResultWrap) aiddPaymentResultWrap.textContent = currentAiddLang === "en" ? "Screening payment & TBML signals..." : "Ödeme, BIC, gölge filo ve TBML taranıyor...";
        try {
          const r = await fetch("/api/aidd/payment-screen", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({
              rawText,
              format: aiddPaymentFormat?.value || "auto",
            }),
          });
          const d = await r.json().catch(() => null);
          if (!aiddPaymentResultWrap) return;
          aiddPaymentResultWrap.textContent = "";
          if (!r.ok || !d?.ok) {
            if (aiddPaymentResultWrap) aiddPaymentResultWrap.textContent = d?.error || "Ödeme/TBML taraması başarısız.";
            return;
          }
          renderPaymentResult(d);
        } catch {
          if (aiddPaymentResultWrap) aiddPaymentResultWrap.textContent = "Ödeme/TBML tarama bağlantı hatası.";
        } finally {
          aiddPaymentRunBtn.disabled = false;
          applyAiddLanguage(currentAiddLang);
        }
      });

      aiddCompSampleBtn?.addEventListener("click", () => {
        if (aiddCompIban) aiddCompIban.value = "VG96VPVG0000012345678901";
        if (aiddCompLei) aiddCompLei.value = "5493001KJTIIGC8Y1R12";
        if (aiddCompVkn) aiddCompVkn.value = "1234567890";
        if (aiddCompTaxRes) aiddCompTaxRes.value = "TR";
        if (aiddCompUsDeclared) aiddCompUsDeclared.value = "false";
        if (aiddCompBirthCountry) aiddCompBirthCountry.value = "US";
        if (aiddCompPhone) aiddCompPhone.value = "+1-212-555-0199";
        if (aiddCompDocText) {
          aiddCompDocText.value = "Synthetic KYC Self-Certification: IBAN TR330006100519786457841326, standing transfer instructions to US bank account, declared non-US person.";
        }
      });

      aiddCompRunBtn?.addEventListener("click", async () => {
        const iban = (aiddCompIban?.value || "").trim();
        const lei = (aiddCompLei?.value || "").trim();
        const vkn = (aiddCompVkn?.value || "").trim();
        const rawDoc = (aiddCompDocText?.value || "").trim();
        const taxCountries = (aiddCompTaxRes?.value || "")
          .split(/[,;\s]+/)
          .map((s) => s.trim().toUpperCase())
          .filter(Boolean);
        const birthCountry = (aiddCompBirthCountry?.value || "").trim().toUpperCase();
        const phone = (aiddCompPhone?.value || "").trim();
        const declaredUsPerson = aiddCompUsDeclared?.value === "true";

        const payload = {
          ...(rawDoc ? { rawDocumentText: rawDoc } : {}),
          identifiers: {
            ...(iban ? { ibans: [iban] } : {}),
            ...(lei ? { leis: [lei] } : {}),
            ...(vkn ? { vkn } : {}),
          },
          profile: {
            declaredUsPerson,
            birthCountry,
            phones: phone ? [phone] : [],
            taxResidencies: taxCountries.map((c) => ({ country: c, tin: c === "TR" && vkn ? vkn : "" })),
          },
        };
        aiddCompRunBtn.disabled = true;
        if (aiddCompResultWrap) aiddCompResultWrap.textContent = currentAiddLang === "en" ? "Running checksum & FATCA/CRS checks..." : "Kimlik kontrol haneleri ve FATCA/CRS makullük testi çalışıyor...";
        try {
          const r = await fetch("/api/aidd/compliance-check", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify(payload),
          });
          const d = await r.json().catch(() => null);
          if (!aiddCompResultWrap) return;
          aiddCompResultWrap.textContent = "";
          if (!r.ok || !d?.ok) {
            if (aiddCompResultWrap) aiddCompResultWrap.textContent = d?.error || "Uyum kontrolü başarısız.";
            return;
          }
          renderComplianceResult(d);
        } catch {
          if (aiddCompResultWrap) aiddCompResultWrap.textContent = "Uyum kontrolü sunucu bağlantı hatası.";
        } finally {
          aiddCompRunBtn.disabled = false;
          applyAiddLanguage(currentAiddLang);
        }
      });

      function renderCryptoFlowDomSvg(trace) {
        if (!aiddCryptoSvg) return;
        const pal = getPaletteColors();
        aiddCryptoSvg.textContent = "";
        const nodes = Array.isArray(trace?.graph?.nodes) ? trace.graph.nodes : [];
        const edges = Array.isArray(trace?.graph?.edges) ? trace.graph.edges : [];
        if (!nodes.length) return;

        createSvgDefs(aiddCryptoSvg, "cry");
        const byHop = new Map([[0, []], [1, []], [2, []]]);
        for (const n of nodes) {
          const h = Math.max(0, Math.min(2, Number(n.hop || 0)));
          byHop.get(h).push(n);
        }
        const pos = new Map();
        const colX = { 0: 130, 1: 430, 2: 730 };
        for (const [hop, list] of byHop.entries()) {
          list.slice(0, 8).forEach((n, idx) => {
            const y = Math.round(((idx + 1) / (Math.min(8, list.length) + 1)) * 230) + 18;
            pos.set(n.id, { x: colX[hop], y });
          });
        }
        for (const e of edges) {
          const p1 = pos.get(e.from);
          const p2 = pos.get(e.to);
          if (!p1 || !p2) continue;
          const ln = document.createElementNS(SVG_NS, "line");
          ln.setAttribute("x1", String(p1.x + 86)); ln.setAttribute("y1", String(p1.y));
          ln.setAttribute("x2", String(p2.x - 89)); ln.setAttribute("y2", String(p2.y));
          ln.setAttribute("stroke", e.tainted ? pal.bad : pal.info);
          ln.setAttribute("stroke-width", e.tainted ? "2.2" : "1.4");
          ln.setAttribute("marker-end", `url(#${e.tainted ? "cryArrowBlocked" : "cryArrowNormal"})`);
          aiddCryptoSvg.appendChild(ln);
        }
        for (const n of nodes) {
          const p = pos.get(n.id);
          if (!p) continue;
          const isHit = Boolean(n.sanctioned || n.riskTier === "CRITICAL");
          const stroke = isHit ? pal.bad : n.hop === 0 ? pal.info : pal.neutral;
          const rect = document.createElementNS(SVG_NS, "rect");
          rect.setAttribute("x", String(p.x - 86)); rect.setAttribute("y", String(p.y - 16));
          rect.setAttribute("width", "172"); rect.setAttribute("height", "32"); rect.setAttribute("rx", "7");
          rect.setAttribute("fill", isHit ? pal.badFill : n.hop === 0 ? pal.infoFill : pal.nodeBg);
          rect.setAttribute("stroke", stroke);
          rect.setAttribute("stroke-width", isHit ? "2" : "1.4");
          aiddCryptoSvg.appendChild(rect);

          const stripe = document.createElementNS(SVG_NS, "rect");
          stripe.setAttribute("x", String(p.x - 84)); stripe.setAttribute("y", String(p.y - 12));
          stripe.setAttribute("width", "4"); stripe.setAttribute("height", "24");
          stripe.setAttribute("rx", "2"); stripe.setAttribute("fill", stroke);
          aiddCryptoSvg.appendChild(stripe);

          const tx = document.createElementNS(SVG_NS, "text");
          tx.setAttribute("x", String(p.x + 2)); tx.setAttribute("y", String(p.y + 4));
          tx.setAttribute("text-anchor", "middle"); tx.setAttribute("fill", pal.text); tx.setAttribute("font-size", "10");
          const lbl = String(n.label || n.address || n.id || "");
          tx.textContent = lbl.length > 21 ? lbl.slice(0, 11) + "…" + lbl.slice(-6) : lbl;
          aiddCryptoSvg.appendChild(tx);
        }

        const legFrame = document.createElementNS(SVG_NS, "rect");
        legFrame.setAttribute("x", "180"); legFrame.setAttribute("y", "250");
        legFrame.setAttribute("width", "500"); legFrame.setAttribute("height", "22");
        legFrame.setAttribute("rx", "6");
        legFrame.setAttribute("fill", pal.legendBg);
        legFrame.setAttribute("stroke", pal.legendStroke);
        aiddCryptoSvg.appendChild(legFrame);

        for (const lg of [
          { x: 205, c: pal.info, t: "Hop 0 Hedef" },
          { x: 355, c: pal.neutral, t: "Hop 1-2 Karşı Taraf" },
          { x: 525, c: pal.bad, t: "OFAC / Taint Hit" },
        ]) {
          const b = document.createElementNS(SVG_NS, "rect");
          b.setAttribute("x", String(lg.x)); b.setAttribute("y", "256");
          b.setAttribute("width", "9"); b.setAttribute("height", "9"); b.setAttribute("rx", "2");
          b.setAttribute("fill", lg.c);
          aiddCryptoSvg.appendChild(b);
          const tx = document.createElementNS(SVG_NS, "text");
          tx.setAttribute("x", String(lg.x + 14)); tx.setAttribute("y", "264");
          tx.setAttribute("fill", pal.text); tx.setAttribute("font-size", "9.5");
          tx.textContent = lg.t;
          aiddCryptoSvg.appendChild(tx);
        }
      }

      aiddCryptoSampleBtn?.addEventListener("click", () => {
        if (aiddCryptoAddr) aiddCryptoAddr.value = "0x8589427373d6d84e98730d7795d8f6f8731fda16";
        if (aiddCryptoHops) aiddCryptoHops.value = "0";
      });

      aiddCryptoTraceBtn?.addEventListener("click", async () => {
        const address = (aiddCryptoAddr?.value || "").trim();
        if (!address) {
          showToast(currentAiddLang === "en" ? "Enter a BTC, ETH, or TRX address." : "BTC, ETH veya TRX cüzdan adresi girin.");
          return;
        }
        const payload = { address, maxHops: Number(aiddCryptoHops?.value ?? 2) };
        currentCryptoTracePayload = payload;
        aiddCryptoTraceBtn.disabled = true;
        if (aiddCryptoResultWrap) aiddCryptoResultWrap.textContent = currentAiddLang === "en" ? "Tracing on-chain exposure..." : "Zincir üstü maruziyet izleniyor...";
        try {
          const r = await fetch("/api/aidd/crypto-trace", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify(payload),
          });
          const d = await r.json().catch(() => null);
          if (!aiddCryptoResultWrap) return;
          aiddCryptoResultWrap.textContent = "";
          if (!r.ok || !d?.ok) {
            if (aiddCryptoResultWrap) aiddCryptoResultWrap.textContent = d?.error || "Kripto izleme başarısız.";
            return;
          }
          renderCryptoResult(d);
        } catch {
          if (aiddCryptoResultWrap) aiddCryptoResultWrap.textContent = "Kripto izleyici bağlantı hatası.";
        } finally {
          aiddCryptoTraceBtn.disabled = false;
          applyAiddLanguage(currentAiddLang);
        }
      });

      aiddCryptoSvgBtn?.addEventListener("click", async () => {
        if (!currentCryptoTracePayload) return;
        const r = await fetch("/api/aidd/crypto-trace?format=svg", {
          method: "POST",
          headers: apiHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify(currentCryptoTracePayload),
        });
        if (!r.ok) { showToast("Kripto SVG dışa aktarılamadı."); return; }
        triggerBlobDownload(await r.text(), "image/svg+xml;charset=utf-8", "tepegoz-crypto-flow.svg");
      });

      function renderRegistryHierarchyDomSvg(res) {
        if (!aiddRegSvg) return;
        const pal = getPaletteColors();
        aiddRegSvg.textContent = "";
        const nodes = Array.isArray(res?.hierarchy?.nodes) ? res.hierarchy.nodes : [];
        const edges = Array.isArray(res?.hierarchy?.edges) ? res.hierarchy.edges : [];
        if (!nodes.length) return;

        createSvgDefs(aiddRegSvg, "reg");
        const pos = new Map();
        const cols = Math.min(4, nodes.length);
        nodes.slice(0, 12).forEach((n, idx) => {
          const row = Math.floor(idx / cols);
          const col = idx % cols;
          const x = Math.round(((col + 1) / (cols + 1)) * 800) + 30;
          const y = 44 + row * 78;
          pos.set(n.id, { x, y });
        });
        for (const e of edges) {
          const p1 = pos.get(e.from);
          const p2 = pos.get(e.to);
          if (!p1 || !p2) continue;
          const ln = document.createElementNS(SVG_NS, "line");
          ln.setAttribute("x1", String(p1.x)); ln.setAttribute("y1", String(p1.y + 18));
          ln.setAttribute("x2", String(p2.x)); ln.setAttribute("y2", String(p2.y - 21));
          ln.setAttribute("stroke", pal.info); ln.setAttribute("stroke-width", "1.6");
          ln.setAttribute("marker-end", "url(#regArrowNormal)");
          aiddRegSvg.appendChild(ln);
        }
        for (const n of nodes.slice(0, 12)) {
          const p = pos.get(n.id);
          if (!p) continue;
          const stroke = n.isTarget ? pal.info : pal.teal;
          const rect = document.createElementNS(SVG_NS, "rect");
          rect.setAttribute("x", String(p.x - 84)); rect.setAttribute("y", String(p.y - 18));
          rect.setAttribute("width", "168"); rect.setAttribute("height", "36"); rect.setAttribute("rx", "8");
          rect.setAttribute("fill", n.isTarget ? pal.infoFill : pal.tealFill);
          rect.setAttribute("stroke", stroke); rect.setAttribute("stroke-width", "1.6");
          aiddRegSvg.appendChild(rect);

          const stripe = document.createElementNS(SVG_NS, "rect");
          stripe.setAttribute("x", String(p.x - 82)); stripe.setAttribute("y", String(p.y - 14));
          stripe.setAttribute("width", "4"); stripe.setAttribute("height", "28");
          stripe.setAttribute("rx", "2"); stripe.setAttribute("fill", stroke);
          aiddRegSvg.appendChild(stripe);

          const tx = document.createElementNS(SVG_NS, "text");
          tx.setAttribute("x", String(p.x + 2)); tx.setAttribute("y", String(p.y + 4));
          tx.setAttribute("text-anchor", "middle"); tx.setAttribute("fill", pal.text); tx.setAttribute("font-size", "10");
          const lbl = String(n.label || n.id || "");
          tx.textContent = lbl.length > 21 ? lbl.slice(0, 19) + "…" : lbl;
          aiddRegSvg.appendChild(tx);
        }

        const legFrame = document.createElementNS(SVG_NS, "rect");
        legFrame.setAttribute("x", "220"); legFrame.setAttribute("y", "250");
        legFrame.setAttribute("width", "420"); legFrame.setAttribute("height", "22");
        legFrame.setAttribute("rx", "6");
        legFrame.setAttribute("fill", pal.legendBg);
        legFrame.setAttribute("stroke", pal.legendStroke);
        aiddRegSvg.appendChild(legFrame);

        for (const lg of [
          { x: 255, c: pal.info, t: "Hedef Kurum" },
          { x: 435, c: pal.teal, t: "GLEIF / SEC Bağlı Kurum" },
        ]) {
          const b = document.createElementNS(SVG_NS, "rect");
          b.setAttribute("x", String(lg.x)); b.setAttribute("y", "256");
          b.setAttribute("width", "9"); b.setAttribute("height", "9"); b.setAttribute("rx", "2");
          b.setAttribute("fill", lg.c);
          aiddRegSvg.appendChild(b);
          const tx = document.createElementNS(SVG_NS, "text");
          tx.setAttribute("x", String(lg.x + 14)); tx.setAttribute("y", "264");
          tx.setAttribute("fill", pal.text); tx.setAttribute("font-size", "9.5");
          tx.textContent = lg.t;
          aiddRegSvg.appendChild(tx);
        }
      }

      aiddRegRunBtn?.addEventListener("click", async () => {
        const lei = (aiddRegLei?.value || "").trim().toUpperCase();
        const companyName = (aiddRegQuery?.value || "").trim();
        if (!lei && !companyName) {
          showToast(currentAiddLang === "en" ? "Enter a LEI or company name." : "LEI veya şirket adı girin.");
          return;
        }
        aiddRegRunBtn.disabled = true;
        if (aiddRegResultWrap) aiddRegResultWrap.textContent = currentAiddLang === "en" ? "Resolving live GLEIF / SEC EDGAR hierarchy..." : "Canlı GLEIF / SEC EDGAR kurumsal ağacı çözülüyor...";
        try {
          const r = await fetch("/api/aidd/registry-ubo", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ lei: lei || undefined, companyName: companyName || undefined, lang: currentAiddLang }),
          });
          const d = await r.json().catch(() => null);
          if (!aiddRegResultWrap) return;
          aiddRegResultWrap.textContent = "";
          if (!r.ok || !d?.ok) {
            aiddRegResultWrap.textContent = d?.error || "Sicil çözümleme başarısız.";
            return;
          }
          currentRegistryUboResult = d;
          if (aiddRegSvgBtn) aiddRegSvgBtn.disabled = !d.uboGraphSvg;
          renderRegistryHierarchyDomSvg(d);
          const hdr = document.createElement("div");
          hdr.className = "fw-700";
          hdr.textContent = `${d.primaryEntity?.legalName || companyName || lei} (${d.primaryEntity?.jurisdiction || "--"}) · GLEIF: ${d.gleifRecordsCount || 0} · Derinlik: ${d.hierarchy?.depth || 0} · BODS: ${(d.bodsStatements || []).length}`;
          aiddRegResultWrap.appendChild(hdr);
          if (d.summary) {
            const s = document.createElement("div");
            s.textContent = d.summary;
            aiddRegResultWrap.appendChild(s);
          }
        } catch {
          if (aiddRegResultWrap) aiddRegResultWrap.textContent = "Sicil çözümleme bağlantı hatası.";
        } finally {
          aiddRegRunBtn.disabled = false;
          applyAiddLanguage(currentAiddLang);
        }
      });

      aiddRegSvgBtn?.addEventListener("click", () => {
        if (!currentRegistryUboResult?.uboGraphSvg) return;
        triggerBlobDownload(
          currentRegistryUboResult.uboGraphSvg,
          "image/svg+xml;charset=utf-8",
          `tepegoz-registry-ubo-${currentRegistryUboResult.primaryEntity?.lei || "graph"}.svg`
        );
      });

