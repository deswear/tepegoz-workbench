      // --- M29: Universal Smart Mode (Evrensel Akıllı Mod) ---
      const universalShell = document.getElementById("universalShell");
      const universalTitle = document.getElementById("universalTitle");
      const universalSub = document.getElementById("universalSub");
      const universalToggleBtn = document.getElementById("universalToggleBtn");
      const universalInput = document.getElementById("universalInput");
      const universalIntentBadge = document.getElementById("universalIntentBadge");
      const universalRunBtn = document.getElementById("universalRunBtn");
      const universalPresetsLbl = document.getElementById("universalPresetsLbl");
      const universalVerdictCard = document.getElementById("universalVerdictCard");
      const universalTrafficPill = document.getElementById("universalTrafficPill");
      const universalVerdictHeadline = document.getElementById("universalVerdictHeadline");
      const universalWhatFoundLbl = document.getElementById("universalWhatFoundLbl");
      const universalWhatFoundVal = document.getElementById("universalWhatFoundVal");
      const universalMeaningLbl = document.getElementById("universalMeaningLbl");
      const universalMeaningVal = document.getElementById("universalMeaningVal");
      const universalNextStepLbl = document.getElementById("universalNextStepLbl");
      const universalNextStepVal = document.getElementById("universalNextStepVal");
      const universalOpenDetailBtn = document.getElementById("universalOpenDetailBtn");
      const universalSaveLedgerBtn = document.getElementById("universalSaveLedgerBtn");
      const universalCrossSurfaceLink = document.getElementById("universalCrossSurfaceLink");
      const universalRiskFlags = document.getElementById("universalRiskFlags");
      const universalSectorEsrLbl = document.getElementById("universalSectorEsrLbl");
      const universalSectorEsrVal = document.getElementById("universalSectorEsrVal");
      const universalUboWrap = document.getElementById("universalUboWrap");
      const universalUboSvg = document.getElementById("universalUboSvg");
      const universalUboTitle = document.getElementById("universalUboTitle");
      const universalUboBadge = document.getElementById("universalUboBadge");
      const universalFeedPill = document.getElementById("universalFeedPill");
      const universalSyncBtn = document.getElementById("universalSyncBtn");
      const universalStopBtn = document.getElementById("universalStopBtn");
      const universalClearBtn = document.getElementById("universalClearBtn");
      const universalLiveProgress = document.getElementById("universalLiveProgress");
      const universalFindingsList = document.getElementById("universalFindingsList");
      const universalCopyMemoBtn = document.getElementById("universalCopyMemoBtn");
      const universalPdfBtn = document.getElementById("universalPdfBtn");
      const docUploadZone = document.getElementById("docUploadZone");
      const docUploadInput = document.getElementById("docUploadInput");
      const docUploadLbl = document.getElementById("docUploadLbl");
      const docUploadBtn = document.getElementById("docUploadBtn");
      const docUploadSampleBtn = document.getElementById("docUploadSampleBtn");
      const osintExifQuickZone = document.getElementById("osintExifQuickZone");
      const osintExifQuickInput = document.getElementById("osintExifQuickInput");
      const osintExifQuickLbl = document.getElementById("osintExifQuickLbl");
      const osintExifQuickBtn = document.getElementById("osintExifQuickBtn");

      function purgeLegacyRecentQueries() {
        try {
          const keys = [
            "tepegoz_recent_" + SURFACE,
            "tepegoz_recent_kyc",
            "tepegoz_recent_osint",
            "tepegoz_recent_all",
          ];
          for (const k of keys) localStorage.removeItem(k);
        } catch {}
      }

      function renderUniversalFindings(sections) {
        if (!universalFindingsList) return;
        universalFindingsList.textContent = "";
        const list = Array.isArray(sections) ? sections.filter((g) => g && Array.isArray(g.items) && g.items.length) : [];
        if (!list.length) {
          universalFindingsList.classList.add("hidden");
          return;
        }
        universalFindingsList.classList.remove("hidden");
        for (const grp of list) {
          const box = document.createElement("div");
          box.className = "finding-group";
          const titleEl = document.createElement("div");
          titleEl.className = "finding-group-title";
          titleEl.textContent = grp.title || "-";
          box.appendChild(titleEl);
          for (const it of grp.items.slice(0, 10)) {
            const row = document.createElement("div");
            const sev = typeof it === "object" && it.sev ? it.sev : "";
            row.className = "finding-item" + (sev ? " " + sev : "");
            const txt = typeof it === "string" ? it : String(it.text || "");
            const rawUrl = typeof it === "object" && it.url ? String(it.url).trim() : "";
            if (/^https?:\/\//i.test(rawUrl)) {
              const sp = document.createElement("span");
              sp.textContent = txt + " ";
              row.appendChild(sp);
              const lnk = document.createElement("a");
              lnk.href = rawUrl;
              lnk.target = "_blank";
              lnk.rel = "noopener noreferrer";
              lnk.textContent = currentAiddLang === "en" ? "[Source]" : "[Kaynak]";
              row.appendChild(lnk);
            } else {
              row.textContent = txt;
            }
            box.appendChild(row);
          }
          universalFindingsList.appendChild(box);
        }
      }

      function renderUniversalLiveStages(stages, status, isEn) {
        if (!universalLiveProgress) return;
        const stObj = stages && typeof stages === "object" ? stages : {};
        const entries = Object.entries(stObj).filter(([, v]) => v && v !== "skipped");
        universalLiveProgress.textContent = "";
        if (!entries.length && status !== "running") {
          universalLiveProgress.classList.add("hidden");
          if (universalStopBtn) universalStopBtn.classList.add("hidden");
          return;
        }
        universalLiveProgress.classList.remove("hidden");
        if (universalStopBtn) universalStopBtn.classList.toggle("hidden", status !== "running");
        const labels = {
          base: isEn ? "DNS / IP / RDAP" : "Temel DNS / RDAP",
          web_check: isEn ? "Web Security" : "Web Güvenlik",
          subfinder_httpx: isEn ? "Subdomains" : "Alt Alan Adları",
          domain_arsenal: isEn ? "Domain Intel" : "Alan Adı Analizi",
          corp_recon: isEn ? "Corp Recon" : "Kurumsal Keşif",
          hudsonrock: "HudsonRock",
          leakcheck: "LeakCheck",
          ahmia: "Darknet",
          dorks: isEn ? "Search Dorks" : "Arama İndeksi",
          exa_dorks: isEn ? "Web Context" : "Web Bağlamı",
          wayback_cdx: "Wayback",
          sherlock: "Sherlock",
          maigret: "Maigret",
          holehe: "Holehe",
          ghunt: "GHunt",
          blackbird: "Blackbird",
          phone: isEn ? "Phone" : "Telefon",
        };
        const left = document.createElement("div");
        left.className = "row";
        const doneCount = entries.filter(([, v]) => v === "done").length;
        const summary = document.createElement("span");
        summary.className = status === "done" ? "badge ok" : "badge cyan";
        summary.textContent = status === "done"
          ? (isEn ? `Completed (${doneCount}/${entries.length} engines)` : `Tamamlandı (${doneCount}/${entries.length} motor)`)
          : (isEn ? `Streaming (${doneCount}/${entries.length} engines)...` : `Canlı akıyor (${doneCount}/${entries.length} motor)...`);
        left.appendChild(summary);
        for (const [k, v] of entries.slice(0, 8)) {
          const sp = document.createElement("span");
          sp.className = v === "done" ? "badge ok" : v === "error" ? "badge bad" : "badge";
          const mark = v === "done" ? "✓" : v === "error" ? "✕" : "...";
          sp.textContent = `${labels[k] || k} ${mark}`;
          left.appendChild(sp);
        }
        universalLiveProgress.appendChild(left);
      }

      function buildOsintFindingsSections(res, isEn) {
        const dos = res?.dossier || {};
        const tb = res?.truthBuckets || { verified: [], probable: [], collision: [] };
        const facts = Array.isArray(res?.facts) ? res.facts : [];
        const alerts = Array.isArray(dos.opsecAlerts) ? dos.opsecAlerts : [];
        const sections = [];
        if (alerts.length) {
          sections.push({
            title: isEn ? `Security / OPSEC Alerts (${alerts.length})` : `Güvenlik / OPSEC Uyarıları (${alerts.length})`,
            items: alerts.slice(0, 6).map((a) => ({
              sev: (a.severity === "CRITICAL" || a.severity === "HIGH") ? "bad" : "warn",
              text: `[${a.severity || "INFO"}] ${a.title || a.category || "Uyarı"}: ${a.detail || ""}`,
            })),
          });
        }
        if ((tb.verified || []).length) {
          sections.push({
            title: isEn ? `Verified Findings & Accounts (${tb.verified.length})` : `Doğrulanmış Bulgular & Hesaplar (${tb.verified.length})`,
            items: tb.verified.slice(0, 8).map((v) => ({
              sev: "ok",
              text: `[${v.source || v.type || "OSINT"}] ${v.label || v.value || JSON.stringify(v)}${v.detail ? " — " + v.detail : ""}`,
              url: v.url || "",
            })),
          });
        }
        if (facts.length) {
          sections.push({
            title: isEn ? `Live Technical Records (${facts.length})` : `Canlı Teknik Kayıtlar (${facts.length})`,
            items: facts.slice(0, 8).map((f) => ({
              sev: "",
              text: `[${f.type || f.source || "Veri"}] ${f.value || f.label || f.detail || JSON.stringify(f)}`,
            })),
          });
        }
        if ((tb.probable || []).length) {
          sections.push({
            title: isEn ? `Probable Linked Traces (${tb.probable.length})` : `Olası Bağlı İzler (${tb.probable.length})`,
            items: tb.probable.slice(0, 6).map((p) => ({
              sev: "warn",
              text: `[${p.source || p.platform || "Aday"}] ${p.label || p.handle || p.value || ""}`,
              url: p.url || "",
            })),
          });
        }
        if (!sections.length) {
          sections.push({
            title: isEn ? "Live Scan Status" : "Canlı Tarama Durumu",
            items: [{ sev: "", text: isEn ? "Base lookup complete; background deep-scan stages are streaming..." : "İlk sorgu tamamlandı; ek derin tarama motorları aktıkça bulgular buraya eklenecek." }],
          });
        }
        return sections;
      }

      let currentUniversalState = null;

      function detectUniversalIntent(raw) {
        const val = String(raw || "").trim();
        if (!val) {
          return { intent: "idle", subtype: "", detailTab: DEFAULT_SURFACE_TAB, detailSub: null, crossSurface: null, labelTr: "Hazır", labelEn: "Ready", badgeCls: "badge" };
        }
        if (ISOLATED && SURFACE === "osint") {
          return { intent: "osint", subtype: "target", detailTab: "dossier", detailSub: null, crossSurface: null, labelTr: "Dijital İz Taraması", labelEn: "Digital Footprint", badgeCls: "badge cyan" };
        }
        if (/^0x[a-fA-F0-9]{40}$/.test(val) || /^(bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(val) || /^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(val)) {
          return {
            intent: "crypto",
            subtype: "wallet",
            detailTab: SURFACE === "osint" ? null : "aidd",
            detailSub: SURFACE === "osint" ? null : "crypto",
            crossSurface: SURFACE === "osint" ? "kyc" : null,
            labelTr: "Kripto Cüzdan",
            labelEn: "Crypto Wallet",
            badgeCls: "badge violet",
          };
        }
        if (/(?::20:|:50K:|:59:|\{1:F01|pacs\.008|<Document|\bIMO\s*\d{7}\b|\bMMSI\s*\d{9}\b|\b(?:HS|GT[Iİ]P)\s*\d{4})/i.test(val)) {
          return {
            intent: "payment",
            subtype: "swift_tbml",
            detailTab: SURFACE === "osint" ? null : "aidd",
            detailSub: SURFACE === "osint" ? null : "payments",
            crossSurface: SURFACE === "osint" ? "kyc" : null,
            labelTr: "Ödeme / SWIFT / TBML",
            labelEn: "Payment / SWIFT / TBML",
            badgeCls: "badge cyan",
          };
        }
        const compact = val.replace(/\s+/g, "").toUpperCase();
        if (/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(compact)) {
          return {
            intent: "compliance",
            subtype: "iban",
            detailTab: SURFACE === "osint" ? null : "aidd",
            detailSub: SURFACE === "osint" ? null : "payments",
            crossSurface: SURFACE === "osint" ? "kyc" : null,
            labelTr: "IBAN Doğrulama",
            labelEn: "IBAN Check",
            badgeCls: "badge teal",
          };
        }
        if (/^[A-Z0-9]{18}\d{2}$/.test(compact)) {
          return {
            intent: "compliance",
            subtype: "lei",
            detailTab: SURFACE === "osint" ? null : "aidd",
            detailSub: SURFACE === "osint" ? null : "payments",
            crossSurface: SURFACE === "osint" ? "kyc" : null,
            labelTr: "LEI Doğrulama",
            labelEn: "LEI Check",
            badgeCls: "badge teal",
          };
        }
        if (/^\d{10}$/.test(compact)) {
          return {
            intent: "compliance",
            subtype: "vkn",
            detailTab: SURFACE === "osint" ? null : "aidd",
            detailSub: SURFACE === "osint" ? null : "payments",
            crossSurface: SURFACE === "osint" ? "kyc" : null,
            labelTr: "Vergi No (VKN)",
            labelEn: "Tax ID (VKN)",
            badgeCls: "badge teal",
          };
        }
        if (/^[1-9]\d{10}$/.test(compact)) {
          return {
            intent: "compliance",
            subtype: "tckn",
            detailTab: SURFACE === "osint" ? null : "aidd",
            detailSub: SURFACE === "osint" ? null : "payments",
            crossSurface: SURFACE === "osint" ? "kyc" : null,
            labelTr: "Kimlik No (TCKN)",
            labelEn: "National ID (TCKN)",
            badgeCls: "badge teal",
          };
        }
        if (
          /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(val) ||
          /^@[A-Za-z0-9._-]{2,}$/.test(val) ||
          /^\+\d[\d\s()-]{6,}$/.test(val) ||
          /^05\d{9}$/.test(compact) ||
          /^(?:\d{1,3}\.){3}\d{1,3}$/.test(val) ||
          /^CVE-\d{4}-\d{4,}$/i.test(val) ||
          /^deepweb:.+/i.test(val) ||
          /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i.test(val)
        ) {
          if (SURFACE === "kyc") {
            return {
              intent: "entity",
              subtype: "osint_hint",
              detailTab: "aidd",
              detailSub: "core",
              crossSurface: ISOLATED ? null : "osint",
              labelTr: ISOLATED ? "Kurumsal Tarama" : "Kurumsal Tarama (+Dijital İz)",
              labelEn: ISOLATED ? "Entity Screen" : "Entity Screen (+Digital Footprint)",
              badgeCls: "badge gold",
            };
          }
          return { intent: "osint", subtype: "target", detailTab: "dossier", detailSub: null, crossSurface: null, labelTr: "Dijital İz Taraması", labelEn: "Digital Footprint", badgeCls: "badge cyan" };
        }
        if (/(?:\bpseudo\b|\bsmo\b|kırılım|kirilim|\besr\b|çed|\bced\b|orman|kömür|komur|vakıf|vakif|\btrust\b|borsaya\s*kote|halka\s*açık|halka\s*acik|riskli\s*sektör|riskli\s*sektor|hamiline|\bnominee\b|yatırım\s*fonu|yatirim\s*fonu|kamu\s*kurumu|dernek\s*ubo|\bubo\b)/i.test(val)) {
          return {
            intent: "advisory",
            subtype: "kyc_esr",
            detailTab: SURFACE === "osint" ? null : "aidd",
            detailSub: SURFACE === "osint" ? null : "advisory",
            crossSurface: SURFACE === "osint" ? "kyc" : null,
            labelTr: "Kırılım & ÇSR Danışmanı",
            labelEn: "KYC & ESR Advisory",
            badgeCls: "badge teal",
          };
        }
        if (SURFACE === "osint") {
          return { intent: "osint", subtype: "target", detailTab: "dossier", detailSub: null, crossSurface: null, labelTr: "Dijital İz Taraması", labelEn: "Digital Footprint", badgeCls: "badge cyan" };
        }
        return { intent: "entity", subtype: "name", detailTab: "aidd", detailSub: "core", crossSurface: null, labelTr: "Kurumsal Uyum & Ortaklık", labelEn: "Compliance & UBO Screen", badgeCls: "badge gold" };
      }

      function updateUniversalIntentBadge() {
        if (!universalIntentBadge) return;
        const raw = String(universalInput?.value || "").trim();
        if (!raw) {
          universalIntentBadge.className = "badge hidden";
          universalIntentBadge.textContent = "";
          return;
        }
        const det = detectUniversalIntent(raw);
        const isEn = currentAiddLang === "en";
        universalIntentBadge.className = det.badgeCls;
        universalIntentBadge.textContent = isEn ? det.labelEn : det.labelTr;
      }

      function renderUniversalUboDiagram({ subjectName, registryData, advisoryData, uboGraph, watchlistHits = 0, isEn = false }) {
        if (!universalUboWrap || !universalUboSvg) return;
        universalUboWrap.classList.remove("hidden");
        universalUboSvg.textContent = "";
        createSvgDefs(universalUboSvg, "uniubo");

        const customNodes = Array.isArray(uboGraph?.nodes) ? uboGraph.nodes : [];
        const customEdges = Array.isArray(uboGraph?.edges) ? uboGraph.edges : [];
        const useCustomUbo = customNodes.length > 1 && customEdges.length > 0;
        const regNodes = useCustomUbo
          ? customNodes.map((n) => ({
              id: n.id,
              label: n.label,
              isTarget: Boolean(n.isTarget),
              jurisdiction: n.country || "--",
              role: n.directlySanctioned || n.blockedByOfac50Rule
                ? "blocked"
                : (uboGraph.ubos || []).some((u) => u.id === n.id)
                ? "ubo"
                : n.kind === "person"
                ? "person"
                : "direct_parent",
              effectivePct: n.effectivePct,
              blocked: Boolean(n.directlySanctioned || n.blockedByOfac50Rule),
            }))
          : (Array.isArray(registryData?.hierarchy?.nodes) ? registryData.hierarchy.nodes : []);
        const regEdges = useCustomUbo
          ? customEdges.map((e) => ({
              from: e.from,
              to: e.to,
              label: `${e.pct ?? 0}%`,
              inferredFromRegistry: false,
            }))
          : (Array.isArray(registryData?.hierarchy?.edges) ? registryData.hierarchy.edges : []);
        const isLiveTree = regNodes.length > 1;
        const uboMode = advisoryData?.uboDecision?.mode || "PSEUDO_UBO_SMO";

        if (universalUboBadge) {
          if (useCustomUbo) {
            universalUboBadge.className = "badge cyan";
            universalUboBadge.textContent = isEn
              ? `Custom Tree (${regNodes.length} nodes · ${(uboGraph.ubos || []).length} UBO)`
              : `Ortaklık Şeması (${regNodes.length} Düğüm · ${(uboGraph.ubos || []).length} UBO)`;
          } else if (isLiveTree) {
            universalUboBadge.className = "badge cyan";
            universalUboBadge.textContent = isEn ? `Live Registry (${regNodes.length} nodes)` : `Canlı Sicil (${regNodes.length} Düğüm)`;
          } else if (uboMode === "EXEMPT_LISTED_STOP") {
            universalUboBadge.className = "badge ok";
            universalUboBadge.textContent = isEn ? "Listed Exemption Diagram" : "Borsa Muafiyeti Şeması";
          } else {
            universalUboBadge.className = "badge warn";
            universalUboBadge.textContent = isEn ? "Required Ownership Path" : "Zorunlu Kırılım Şeması";
          }
        }

        const drawNode = ({ x, y, w, h, title, sub, stroke, fill, dashed }) => {
          const rect = document.createElementNS(SVG_NS, "rect");
          rect.setAttribute("x", String(x - w / 2)); rect.setAttribute("y", String(y - h / 2));
          rect.setAttribute("width", String(w)); rect.setAttribute("height", String(h));
          rect.setAttribute("rx", "9"); rect.setAttribute("fill", fill);
          rect.setAttribute("stroke", stroke); rect.setAttribute("stroke-width", dashed ? "1.8" : "1.6");
          if (dashed) rect.setAttribute("stroke-dasharray", "6,3");
          universalUboSvg.appendChild(rect);

          const stripe = document.createElementNS(SVG_NS, "rect");
          stripe.setAttribute("x", String(x - w / 2 + 2)); stripe.setAttribute("y", String(y - h / 2 + 4));
          stripe.setAttribute("width", "4"); stripe.setAttribute("height", String(h - 8));
          stripe.setAttribute("rx", "2"); stripe.setAttribute("fill", stroke);
          universalUboSvg.appendChild(stripe);

          const t1 = document.createElementNS(SVG_NS, "text");
          t1.setAttribute("x", String(x + 2)); t1.setAttribute("y", String(y - 3));
          t1.setAttribute("text-anchor", "middle"); t1.setAttribute("fill", "#e2e8f0");
          t1.setAttribute("font-size", "11"); t1.setAttribute("font-weight", "700");
          const sTitle = String(title || "");
          t1.textContent = sTitle.length > 26 ? sTitle.slice(0, 24) + "…" : sTitle;
          universalUboSvg.appendChild(t1);

          const t2 = document.createElementNS(SVG_NS, "text");
          t2.setAttribute("x", String(x + 2)); t2.setAttribute("y", String(y + 13));
          t2.setAttribute("text-anchor", "middle"); t2.setAttribute("fill", "#94a3b8");
          t2.setAttribute("font-size", "9.5");
          const sSub = String(sub || "");
          t2.textContent = sSub.length > 32 ? sSub.slice(0, 30) + "…" : sSub;
          universalUboSvg.appendChild(t2);
        };

        const drawEdge = ({ x1, y1, x2, y2, label, color, dashed }) => {
          const midY = Math.round((y1 + y2) / 2);
          const p = document.createElementNS(SVG_NS, "path");
          p.setAttribute("d", `M ${x1} ${y1} C ${x1} ${midY}, ${x2} ${midY}, ${x2} ${y2}`);
          p.setAttribute("fill", "none");
          p.setAttribute("stroke", color || "#38bdf8");
          p.setAttribute("stroke-width", "1.7");
          if (dashed) p.setAttribute("stroke-dasharray", "5,4");
          p.setAttribute("marker-end", `url(#${color === "#f43f5e" ? "uniuboArrowBlocked" : color === "#f59e0b" ? "uniuboArrowWarn" : "uniuboArrowNormal"})`);
          universalUboSvg.appendChild(p);

          if (label) {
            const mx = Math.round((x1 + x2) / 2);
            const pillW = Math.max(64, Math.min(185, label.length * 6 + 16));
            const pill = document.createElementNS(SVG_NS, "rect");
            pill.setAttribute("x", String(mx - pillW / 2)); pill.setAttribute("y", String(midY - 9));
            pill.setAttribute("width", String(pillW)); pill.setAttribute("height", "18");
            pill.setAttribute("rx", "5"); pill.setAttribute("fill", "rgba(6, 10, 17, 0.94)");
            pill.setAttribute("stroke", "rgba(148, 163, 184, 0.32)");
            universalUboSvg.appendChild(pill);

            const pt = document.createElementNS(SVG_NS, "text");
            pt.setAttribute("x", String(mx)); pt.setAttribute("y", String(midY + 3));
            pt.setAttribute("text-anchor", "middle"); pt.setAttribute("fill", "#e2e8f0"); pt.setAttribute("font-size", "9.5");
            pt.textContent = label;
            universalUboSvg.appendChild(pt);
          }
        };

        if (isLiveTree) {
          const parents = regNodes.filter((n) => !n.isTarget && (n.role === "ultimate_parent" || n.role === "direct_parent" || regEdges.some((e) => e.from === n.id)));
          const targets = regNodes.filter((n) => n.isTarget);
          const subs = regNodes.filter((n) => !n.isTarget && !parents.includes(n));
          const targetNode = targets[0] || regNodes[0];

          const pos = new Map();
          const pSlice = parents.slice(0, 3);
          const sSlice = subs.slice(0, 4);
          const targetY = sSlice.length ? 120 : 170;
          pos.set(targetNode.id, { x: 430, y: targetY });
          pSlice.forEach((n, i) => pos.set(n.id, { x: Math.round(((i + 1) / (pSlice.length + 1)) * 780) + 40, y: 42 }));
          sSlice.forEach((n, i) => pos.set(n.id, { x: Math.round(((i + 1) / (sSlice.length + 1)) * 780) + 40, y: 196 }));

          for (const e of regEdges) {
            const p1 = pos.get(e.from);
            const p2 = pos.get(e.to);
            if (!p1 || !p2) continue;
            drawEdge({
              x1: p1.x, y1: p1.y + 22, x2: p2.x, y2: p2.y - 24,
              label: e.label || (isEn ? "Control / Parent" : "Kontrol / Bağ"),
              color: "#38bdf8",
              dashed: Boolean(e.inferredFromRegistry),
            });
          }

          for (const [id, pt] of pos.entries()) {
            const node = regNodes.find((n) => n.id === id);
            if (!node) continue;
            const roleTr = node.isTarget
              ? (isEn ? "Target Entity" : "Hedef Şirket")
              : node.blocked
              ? (isEn ? "Sanctioned / Blocked" : "Yaptırımlı / Bloke")
              : node.role === "ubo"
              ? (isEn ? `UBO %${node.effectivePct ?? 0}` : `Gerçek Faydalanıcı %${node.effectivePct ?? 0}`)
              : node.role === "ultimate_parent"
              ? (isEn ? "Ultimate Parent" : "Nihai Ana Şirket")
              : node.role === "direct_parent"
              ? (isEn ? "Direct Parent" : "Doğrudan Ana Ortak")
              : node.role === "person"
              ? (isEn ? `Individual %${node.effectivePct ?? 0}` : `Gerçek Kişi %${node.effectivePct ?? 0}`)
              : (isEn ? "Subsidiary" : "İştirak");
            const isBad = Boolean(node.blocked) || (node.isTarget && watchlistHits > 0);
            drawNode({
              x: pt.x, y: pt.y, w: sSlice.length >= 4 && !node.isTarget && pt.y > 150 ? 182 : 220, h: 42,
              title: node.label || subjectName,
              sub: `${node.jurisdiction || node.country || "--"} · ${roleTr}`,
              stroke: isBad ? "#f43f5e" : node.isTarget ? (registryData?.secMatched ? "#eab308" : "#38bdf8") : "#14b8a6",
              fill: isBad ? "rgba(244,63,94,0.20)" : node.isTarget ? "rgba(56,189,248,0.18)" : "rgba(20,184,166,0.18)",
              dashed: node.isTarget && Boolean(registryData?.secMatched),
            });
          }
        } else {
          // Always draw structured 2-3 node KYC Ownership Drill-Down Schematic
          const targetY = 175;
          const targetBad = watchlistHits > 0;
          const topNodes = uboMode === "EXEMPT_LISTED_STOP"
            ? [
              { x: 430, y: 46, title: isEn ? "Regulated Stock Exchange" : "Düzenlenmiş Borsa Kotasyonu", sub: isEn ? "Drill-down stops here" : "Kırılım burada durur", stroke: "#eab308", fill: "rgba(234,179,8,0.16)", dashed: true, edgeLbl: isEn ? "Listed Muafiyeti" : "Borsa Muafiyeti — Belge İste" },
            ]
            : uboMode === "ROLE_BASED_FATF_R25"
            ? [
              { x: 245, y: 46, title: isEn ? "Settlor / Trustees" : "Kurucu / Mütevelli Heyeti", sub: isEn ? "Deed & Governance" : "Vakıf Senedi & Yönetim", stroke: "#14b8a6", fill: "rgba(20,184,166,0.18)", dashed: false, edgeLbl: isEn ? "Trust Role" : "Yönetim Rolü" },
              { x: 615, y: 46, title: isEn ? "Beneficiaries / Protector" : "Lehtarlar & Denetleyici", sub: isEn ? "Role Verification" : "Rol Bazlı Kimlik Tespiti", stroke: "#f59e0b", fill: "rgba(245,158,11,0.16)", dashed: true, edgeLbl: isEn ? "Beneficiary" : "Menfaat Bağlantısı" },
            ]
            : uboMode === "SOVEREIGN_SMO_PEP"
            ? [
              { x: 245, y: 46, title: isEn ? "State / Ministry Control" : "Kamu Mülkiyeti / Bakanlık", sub: isEn ? "Sovereign Exemption" : "Kamu Statüsü Belgesi", stroke: "#14b8a6", fill: "rgba(20,184,166,0.18)", dashed: false, edgeLbl: isEn ? "State Ownership" : "Kamu Sahipliği" },
              { x: 615, y: 46, title: isEn ? "Senior Managing Official" : "Üst Yönetici (SMO) & PEP", sub: isEn ? "PEP Screening Mandatory" : "Siyasi Nüfuz Kontrolü Zorunlu", stroke: "#f59e0b", fill: "rgba(245,158,11,0.18)", dashed: true, edgeLbl: isEn ? "Control & PEP" : "Yönetim Yetkisi" },
            ]
            : [
              { x: 245, y: 46, title: isEn ? "Trade Registry / Share Ledger" : "Ticaret Sicili / Hazirun Cetveli", sub: isEn ? `Natural Person >=${advisoryData?.uboDecision?.uboThresholdPct || 25}%` : `%${advisoryData?.uboDecision?.uboThresholdPct || 25}+ Gerçek Kişi Ortak`, stroke: "#14b8a6", fill: "rgba(20,184,166,0.18)", dashed: false, edgeLbl: isEn ? "Direct/Indirect Equity" : "Ortaklık Payı Doğrulama" },
              { x: 615, y: 46, title: isEn ? "Senior Managing Official" : "Üst Düzey Yönetici (Pseudo-UBO)", sub: isEn ? "Fallback if no >= threshold" : "Ortak bulunamazsa atanır", stroke: "#f59e0b", fill: "rgba(245,158,11,0.18)", dashed: true, edgeLbl: isEn ? "Fallback SMO" : "Yedek Kırılım Adımı" },
            ];

          for (const tn of topNodes) {
            drawEdge({ x1: tn.x, y1: tn.y + 22, x2: 430, y2: targetY - 24, label: tn.edgeLbl, color: tn.stroke === "#f59e0b" ? "#f59e0b" : "#38bdf8", dashed: tn.dashed });
            drawNode({ x: tn.x, y: tn.y, w: 265, h: 42, title: tn.title, sub: tn.sub, stroke: tn.stroke, fill: tn.fill, dashed: tn.dashed });
          }
          drawNode({
            x: 430, y: targetY, w: 290, h: 44,
            title: subjectName,
            sub: targetBad
              ? (isEn ? `Target Entity · ${watchlistHits} Hit(s)` : `Hedef Varlık · ${watchlistHits} Yaptırım Eşleşmesi`)
              : (isEn ? `${trLabel(advisoryData?.entityType || "private_company", true)} · Watchlists Clear` : `${trLabel(advisoryData?.entityType || "private_company", false)} · Yaptırım Temiz`),
            stroke: targetBad ? "#f43f5e" : "#38bdf8",
            fill: targetBad ? "rgba(244,63,94,0.20)" : "rgba(56,189,248,0.18)",
            dashed: false,
          });
        }

        // Compact legend bar at bottom
        const legBg = document.createElementNS(SVG_NS, "rect");
        legBg.setAttribute("x", "80"); legBg.setAttribute("y", "232");
        legBg.setAttribute("width", "700"); legBg.setAttribute("height", "22");
        legBg.setAttribute("rx", "6"); legBg.setAttribute("fill", "rgba(11, 17, 29, 0.92)");
        legBg.setAttribute("stroke", "rgba(148, 163, 184, 0.22)");
        universalUboSvg.appendChild(legBg);
        for (const lg of [
          { x: 105, c: "#38bdf8", t: isEn ? "Target Entity" : "Hedef Varlık" },
          { x: 270, c: "#14b8a6", t: isEn ? "Registry / Natural Owner" : "Sicil / Ana Ortak" },
          { x: 470, c: "#f59e0b", t: isEn ? "SMO / Action Required" : "Üst Yönetici / Belge Gerekli" },
          { x: 665, c: "#f43f5e", t: isEn ? "Sanctions Alert" : "Yaptırım Riski" },
        ]) {
          const b = document.createElementNS(SVG_NS, "rect");
          b.setAttribute("x", String(lg.x)); b.setAttribute("y", "239"); b.setAttribute("width", "9"); b.setAttribute("height", "9"); b.setAttribute("rx", "2"); b.setAttribute("fill", lg.c);
          universalUboSvg.appendChild(b);
          const lt = document.createElementNS(SVG_NS, "text");
          lt.setAttribute("x", String(lg.x + 14)); lt.setAttribute("y", "247"); lt.setAttribute("fill", "#cbd5e1"); lt.setAttribute("font-size", "9.5"); lt.textContent = lg.t;
          universalUboSvg.appendChild(lt);
        }
      }

      function buildUniversalPdfDossier({ level, headline, whatFound, meaning, sectorEsr, nextStep, findings, ledgerPayload }) {
        const sr = ledgerPayload?.scanResult && typeof ledgerPayload.scanResult === "object" ? ledgerPayload.scanResult : null;
        if (sr && sr.dossierId && sr.companyName && Array.isArray(sr.eddChecklist)) {
          return sr;
        }
        const subject = String(ledgerPayload?.subject || headline || "TEPEGOZ-RAPOR").split(" · ")[0].trim() || "TEPEGOZ";
        if (currentAiddDossier && String(currentAiddDossier.companyName || "").toLowerCase() === subject.toLowerCase()) {
          return currentAiddDossier;
        }
        const riskTier = level === "bad" ? "CRITICAL" : level === "warn" ? "MEDIUM" : "LOW";
        const score = level === "bad" ? 88 : level === "warn" ? 45 : 10;
        const findingLines = [];
        if (Array.isArray(findings)) {
          for (const g of findings) {
            if (!g || !Array.isArray(g.items) || !g.items.length) continue;
            findingLines.push(`${g.title}: ${g.items.slice(0, 5).map((x) => (typeof x === "string" ? x : x.text)).join(" | ")}`);
          }
        }
        return {
          dossierId: "UNIV-" + Date.now().toString(36).toUpperCase(),
          companyName: subject,
          jurisdiction: String(ledgerPayload?.jurisdiction || "--"),
          assessedAt: new Date().toISOString(),
          riskTier,
          overallScore: score,
          decision: level === "bad" ? "ESCALATE_SAR" : level === "warn" ? "EDD_REQUIRED" : "STANDARD_CDD",
          pillars: {
            sanctions: level === "bad" ? 85 : 0,
            adverseMediaPep: level === "warn" ? 40 : 0,
            ownershipOpacity: level === "warn" ? 35 : 0,
            jurisdictionRisk: 0,
            digitalExposure: 0,
          },
          summaryLines: [whatFound, meaning, sectorEsr, nextStep, ...findingLines].filter(Boolean),
          eddChecklist: [
            { priority: riskTier, area: sectorEsr || "KYC / Uyum", action: nextStep || "-" },
          ],
          executedQueries: [],
          sanctions: { entityResults: [] },
          adverseMediaPep: { adverseHits: [], pepMatches: [] },
          ubo: { nodes: [], edges: [], ubos: [] },
        };
      }

      function renderUniversalVerdict({ level, headline, riskFlags, whatFound, meaning, sectorEsr, nextStep, detailTab, detailSub, crossSurface, uboRenderOpts, ledgerPayload, findings, memoText, pdfDossier }) {
        if (!universalVerdictCard) return;
        universalVerdictCard.classList.remove("hidden");
        const isEn = currentAiddLang === "en";
        let pillLabel = isEn ? "APPROVABLE — LOW RISK" : "ONAYLANABİLİR — DÜŞÜK RİSK";
        if (universalTrafficPill) {
          if (level === "bad") {
            universalTrafficPill.className = "badge bad";
            pillLabel = isEn ? "HOLD — COMPLIANCE REVIEW" : "DURDUR — UYUM ONAYI";
          } else if (level === "warn") {
            universalTrafficPill.className = "badge warn";
            pillLabel = isEn ? "EDD REVIEW REQUIRED" : "EK İNCELEME (EDD) GEREKLİ";
          } else {
            universalTrafficPill.className = "badge ok";
          }
          universalTrafficPill.textContent = pillLabel;
        }
        const fallbackMemoLines = [
          `TEPEGÖZ ANALİST NOTU: ${headline || "-"}`,
          `Karar: ${pillLabel}`,
          `Özet: ${whatFound || "-"}`,
          `Yorum: ${meaning || "-"}`,
          `Sektör / ESR: ${sectorEsr || "-"}`,
          `Aksiyon: ${nextStep || "-"}`,
        ];
        if (Array.isArray(findings) && findings.length) {
          for (const g of findings) {
            if (!g || !Array.isArray(g.items) || !g.items.length) continue;
            fallbackMemoLines.push(`- ${g.title}: ${g.items.slice(0, 4).map((x) => (typeof x === "string" ? x : x.text)).join(" ; ")}`);
          }
        }
        currentUniversalState = {
          detailTab,
          detailSub,
          crossSurface: crossSurface || null,
          ledgerPayload,
          memoText: memoText || fallbackMemoLines.join("\n"),
          pdfDossier: pdfDossier || buildUniversalPdfDossier({ level, headline, whatFound, meaning, sectorEsr, nextStep, findings, ledgerPayload }),
        };
        if (universalVerdictHeadline) universalVerdictHeadline.textContent = headline || "";
        if (universalRiskFlags) {
          universalRiskFlags.textContent = "";
          const flags = Array.isArray(riskFlags) && riskFlags.length
            ? riskFlags
            : [{ text: isEn ? "No critical risk flags detected" : "Kritik risk bulgusu yok", cls: "badge ok" }];
          for (const f of flags) {
            const chip = document.createElement("span");
            chip.className = f.cls || "badge";
            chip.textContent = f.text;
            universalRiskFlags.appendChild(chip);
          }
        }
        const setCell = (el, val) => {
          if (!el) return;
          const clean = String(val || "").trim();
          const hasVal = Boolean(clean && clean !== "-");
          el.textContent = hasVal ? clean : "-";
          el.closest(".universal-cell")?.classList.toggle("hidden", !hasVal);
        };
        setCell(universalWhatFoundVal, whatFound);
        setCell(universalMeaningVal, meaning);
        setCell(universalSectorEsrVal, SURFACE === "osint" ? sectorEsr : (sectorEsr || ""));
        setCell(universalNextStepVal, nextStep);
        renderUniversalFindings(findings);
        if (universalSaveLedgerBtn) {
          universalSaveLedgerBtn.disabled = !ledgerPayload;
          universalSaveLedgerBtn.classList.toggle("hidden", !ledgerPayload);
        }
        if (universalOpenDetailBtn) {
          universalOpenDetailBtn.classList.toggle("hidden", !detailTab);
        }
        if (universalCrossSurfaceLink) {
          if (crossSurface === "osint") {
            universalCrossSurfaceLink.href = "/osint";
            universalCrossSurfaceLink.textContent = isEn ? "Open in Digital Footprint →" : "Dijital İz'de Aç →";
            universalCrossSurfaceLink.classList.remove("hidden");
          } else if (crossSurface === "kyc") {
            universalCrossSurfaceLink.href = "/kyc";
            universalCrossSurfaceLink.textContent = isEn ? "Open in Corporate Compliance →" : "Kurumsal Uyum'da Aç →";
            universalCrossSurfaceLink.classList.remove("hidden");
          } else {
            universalCrossSurfaceLink.classList.add("hidden");
          }
        }
        if (universalUboWrap) {
          if (uboRenderOpts) {
            renderUniversalUboDiagram(uboRenderOpts);
          } else {
            universalUboWrap.classList.add("hidden");
          }
        }
      }

      async function runUniversalCheck(rawInput) {
        const val = String(rawInput !== undefined ? rawInput : (universalInput?.value || "")).trim();
        if (!val) {
          showToast(currentAiddLang === "en" ? "Enter a name, IBAN, wallet, domain, or SWIFT text." : "Kontrol etmek için isim, IBAN, cüzdan, domain veya SWIFT metni girin.");
          return;
        }
        if (universalInput) universalInput.value = val;
        updateUniversalIntentBadge();
        const det = detectUniversalIntent(val);
        const isEn = currentAiddLang === "en";
        if (universalLiveProgress) universalLiveProgress.classList.add("hidden");
        if (universalStopBtn) universalStopBtn.classList.add("hidden");
        if (universalRunBtn) {
          universalRunBtn.disabled = true;
          universalRunBtn.textContent = isEn ? "Checking..." : "Kontrol Ediliyor...";
        }
        try {
          if (det.intent === "crypto") {
            if (aiddCryptoAddr) aiddCryptoAddr.value = val;
            const payload = { address: val, maxHops: Number(aiddCryptoHops?.value ?? 2) };
            currentCryptoTracePayload = payload;
            const r = await fetch("/api/aidd/crypto-trace", {
              method: "POST",
              headers: apiHeaders({ "Content-Type": "application/json" }),
              body: JSON.stringify(payload),
            });
            const d = await r.json().catch(() => null);
            if (!r.ok || !d?.ok) {
              showToast(d?.error || (isEn ? "Crypto trace failed." : "Kripto taraması başarısız."));
              return;
            }
            renderCryptoResult(d);
            const hits = (d.hopHits || []).length;
            const score = Number(d.exposureScore || 0);
            const level = d.directHit || d.riskTier === "CRITICAL" || d.riskTier === "HIGH" || hits > 0 ? "bad" : (d.riskTier === "MEDIUM" || score >= 25) ? "warn" : "ok";
            renderUniversalVerdict({
              level,
              headline: `${d.chain} · ${val.slice(0, 14)}…`,
              riskFlags: level === "bad"
                ? [{ text: isEn ? `Sanctioned Hop Hit (${hits})` : `Yaptırımlı Fon Teması (${hits})`, cls: "badge bad" }]
                : level === "warn"
                ? [{ text: isEn ? `Indirect Taint (${score}/100)` : `Dolaylı Risk (${score}/100)`, cls: "badge warn" }]
                : [{ text: isEn ? "No OFAC Wallet Exposure" : "Yaptırımlı Cüzdan Teması Yok", cls: "badge ok" }],
              whatFound: isEn
                ? `${d.exposureType || "Analyzed"} (Score ${score}/100, ${hits} sanctioned hop hit(s))`
                : `${d.exposureType || "Analiz edildi"} (Skor ${score}/100, ${hits} yaptırımlı adım eşleşmesi)`,
              meaning: level === "bad"
                ? (isEn ? "Direct or multi-hop exposure to sanctioned wallets/mixers detected." : "Yaptırımlı cüzdan veya mikserlerle doğrudan ya da çok adımlı temas tespit edildi.")
                : level === "warn"
                ? (isEn ? "Moderate indirect taint signals require analyst review." : "Orta düzey dolaylı fon teması sinyali analist incelemesi gerektiriyor.")
                : (isEn ? "No OFAC sanctioned wallet exposure found within scanned hops." : "Taranan adımlarda yaptırımlı cüzdan temasına rastlanmadı."),
              sectorEsr: isEn ? "Crypto VASP High-Risk Sector (Enhanced Due Diligence)" : "Kripto Varlık Sektörü — Sıkılaştırılmış İzleme Gerekli",
              nextStep: level === "bad"
                ? (isEn ? "Block transaction, open Technical Details, and save to Audit Ledger." : "İşlemi durdurun, ayrıntıları inceleyin ve Denetim Defterine kaydedin.")
                : level === "warn"
                ? (isEn ? "Review counterparties in Crypto Tracer before proceeding." : "Devam etmeden önce Kripto İzleyici detaylarını kontrol edin.")
                : (isEn ? "Safe to proceed; optionally save evidence to Audit Ledger." : "İşleme devam edilebilir; isteğe bağlı Denetim Defterine kaydedebilirsiniz."),
              detailTab: det.detailTab,
              detailSub: det.detailSub,
              crossSurface: det.crossSurface,
              uboRenderOpts: null,
              findings: [
                {
                  title: isEn ? "Multi-Hop Exposure Details" : "Çok Adımlı Fon İzleme Bulguları",
                  items: (d.hopHits || []).length
                    ? d.hopHits.slice(0, 6).map((h) => ({ sev: "bad", text: `Adım ${h.hop}: ${h.label || h.address} (${h.source || "OFAC"})` }))
                    : [{ sev: "ok", text: isEn ? `No sanctioned counterparty found (${d.txCount ?? 0} tx inspected)` : `Yaptırımlı karşı taraf bulunmadı (${d.txCount ?? 0} işlem incelendi)` }],
                },
              ],
              ledgerPayload: { kind: "crypto", subject: val, jurisdiction: "", scanResult: d },
            });
            return;
          }

          if (det.intent === "payment") {
            if (aiddPaymentInput) aiddPaymentInput.value = val;
            if (aiddPaymentFormat) aiddPaymentFormat.value = "auto";
            const r = await fetch("/api/aidd/payment-screen", {
              method: "POST",
              headers: apiHeaders({ "Content-Type": "application/json" }),
              body: JSON.stringify({ rawText: val, format: "auto" }),
            });
            const d = await r.json().catch(() => null);
            if (!r.ok || !d?.ok) {
              showToast(d?.error || (isEn ? "Payment screen failed." : "Ödeme taraması başarısız."));
              return;
            }
            renderPaymentResult(d);
            const alerts = Array.isArray(d.alerts) ? d.alerts : [];
            const act = String(d.recommendedAction || "RELEASE");
            const level = act === "BLOCK_HOLD" || d.riskTier === "CRITICAL" ? "bad" : (act !== "RELEASE" || alerts.length > 0 || Number(d.riskScore || 0) >= 30) ? "warn" : "ok";
            const parties = (d.parsedMessage?.parties || []).map((p) => (typeof p === "string" ? p : (p.name || p.label || ""))).filter(Boolean);
            renderUniversalVerdict({
              level,
              headline: `${String(d.detectedFormat || "ÖDEME").toUpperCase()} · ${trLabel(act, isEn)}`,
              riskFlags: alerts.length
                ? alerts.slice(0, 4).map((a) => ({ text: String(a.category || a.severity || "Uyarı"), cls: a.severity === "CRITICAL" ? "badge bad" : "badge warn" }))
                : [{ text: isEn ? "No TBML / BIC Alert" : "Ödeme & Ticari Aklama Temiz", cls: "badge ok" }],
              whatFound: isEn
                ? `${alerts.length} compliance/TBML alert(s), score ${d.riskScore ?? 0}/100`
                : `${alerts.length} uyum / ticari aklama uyarısı tespit edildi (Skor ${d.riskScore ?? 0}/100)`,
              meaning: level === "bad"
                ? (isEn ? "Sanctioned BIC, dual-use goods, or shadow-fleet maritime flag triggered a hold." : "Yaptırımlı banka, çift kullanımlı ürün veya gölge filo riski nedeniyle işlem durdurulmalı.")
                : level === "warn"
                ? (isEn ? "Payment contains elevated trade or jurisdiction risk signals." : "Ödeme mesajında ek inceleme gerektiren ticari veya ülke riski sinyalleri var.")
                : (isEn ? "Payment message passed BIC, maritime, and dual-use checks." : "Ödeme mesajı banka, denizcilik ve çift kullanım kontrollerinden temiz geçti."),
              sectorEsr: isEn ? `Trade/Maritime Check · BIC: ${(d.bicAnalysis || []).length}` : `Ticari / Denizcilik Kontrolü · Banka Kodu: ${(d.bicAnalysis || []).length}`,
              nextStep: level === "ok"
                ? (isEn ? "Release payment or save record to Audit Ledger." : "Ödemeyi serbest bırakabilir veya Denetim Defterine kaydedebilirsiniz.")
                : (isEn ? "Hold settlement, inspect Payment/TBML details, and log to Audit Ledger." : "Mutabakatı bekletin, Ödeme ayrıntılarını açın ve Denetim Defterine kaydedin."),
              detailTab: det.detailTab,
              detailSub: det.detailSub,
              crossSurface: det.crossSurface,
              uboRenderOpts: null,
              findings: [
                {
                  title: isEn ? "Payment & Trade Findings" : "Ödeme & Ticari Kontrol Bulguları",
                  items: [
                    ...(parties.length ? [{ sev: "", text: `${isEn ? "Parties" : "Taraflar"}: ${parties.join(" → ")}` }] : []),
                    ...(alerts.length
                      ? alerts.slice(0, 6).map((a) => ({ sev: a.severity === "CRITICAL" || a.severity === "HIGH" ? "bad" : "warn", text: `[${a.severity || "UYARI"}] ${a.message || a.detail || a.category}` }))
                      : [{ sev: "ok", text: isEn ? "No BIC, vessel, or dual-use HS violation detected." : "Banka kodu (BIC), gemi/IMO veya çift kullanımlı malzeme uyarısı yok." }]),
                  ],
                },
              ],
              ledgerPayload: {
                kind: "payment",
                subject: parties[0] || "SWIFT-TBML",
                jurisdiction: d.bicAnalysis?.[0]?.countryCode || "",
                scanResult: d,
              },
            });
            return;
          }

          if (det.intent === "compliance") {
            const compact = val.replace(/\s+/g, "").toUpperCase();
            if (aiddCompIban) aiddCompIban.value = det.subtype === "iban" ? compact : "";
            if (aiddCompLei) aiddCompLei.value = det.subtype === "lei" ? compact : "";
            if (aiddCompVkn) aiddCompVkn.value = det.subtype === "vkn" ? compact : "";
            if (aiddCompDocText) aiddCompDocText.value = det.subtype === "tckn" ? `TCKN ${compact}` : "";
            const payload = {
              ...(det.subtype === "tckn" ? { rawDocumentText: `TCKN ${compact}` } : {}),
              identifiers: {
                ...(det.subtype === "iban" ? { ibans: [compact] } : {}),
                ...(det.subtype === "lei" ? { leis: [compact] } : {}),
                ...(det.subtype === "vkn" ? { vkn: compact } : {}),
              },
              profile: {},
            };
            const r = await fetch("/api/aidd/compliance-check", {
              method: "POST",
              headers: apiHeaders({ "Content-Type": "application/json" }),
              body: JSON.stringify(payload),
            });
            const d = await r.json().catch(() => null);
            if (!r.ok || !d?.ok) {
              showToast(d?.error || (isEn ? "Identifier check failed." : "Kimlik kontrolü başarısız."));
              return;
            }
            renderComplianceResult(d);
            const st = String(d.overallStatus || "PASS");
            const errs = (d.errors || []).length;
            const warns = (d.warnings || []).length;
            const level = st === "FAIL" || errs > 0 ? "bad" : (st === "CURE_REQUIRED" || st === "MANUAL_REVIEW" || warns > 0) ? "warn" : "ok";
            renderUniversalVerdict({
              level,
              headline: `${det.subtype.toUpperCase()} · ${compact} (${trLabel(st, isEn)})`,
              riskFlags: errs > 0
                ? [{ text: isEn ? `${errs} Checksum / Conflict Error` : `${errs} Geçersiz Kod / Çelişki`, cls: "badge bad" }]
                : warns > 0
                ? [{ text: isEn ? `${warns} Tax / Offshore Warning` : `${warns} Vergi / Ülke Riski Uyarısı`, cls: "badge warn" }]
                : [{ text: isEn ? "Checksum & Compliance Verified" : "Kontrol Hanesi & Vergi Uyumu Temiz", cls: "badge ok" }],
              whatFound: isEn
                ? `Status: ${trLabel(st, true)} · ${errs} error(s), ${warns} warning(s)`
                : `Durum: ${trLabel(st, false)} · ${errs} hata, ${warns} uyarı`,
              meaning: level === "bad"
                ? (isEn ? "Mathematical checksum failed or severe compliance contradiction detected." : "Matematiksel kontrol hanesi geçersiz veya kritik uyum çelişkisi tespit edildi.")
                : level === "warn"
                ? (isEn ? "Identifier is valid, but offshore/high-risk or residency warning was raised." : "Kimlik formatı geçerli ancak offshore/yüksek risk veya ikametgâh uyarısı mevcut.")
                : (isEn ? "Identifier checksum and compliance checks passed cleanly." : "Finansal kimlik kontrol hanesi ve vergi uyum testi sorunsuz geçti."),
              sectorEsr: isEn ? "Identifier Validation + FATCA/CRS" : "Finansal Kimlik + FATCA/CRS Makullük Kontrolü",
              nextStep: level === "ok"
                ? (isEn ? "Valid identifier — save verification proof to Audit Ledger if needed." : "Geçerli kimlik — dilerseniz doğrulama kanıtını Denetim Defterine kaydedin.")
                : (isEn ? "Verify supporting documents in the Payment & Tax Compliance tab." : "Ödeme & Vergi Uyumu sekmesinden gerekli düzeltme belgelerini inceleyin."),
              detailTab: det.detailTab,
              detailSub: det.detailSub,
              crossSurface: det.crossSurface,
              uboRenderOpts: null,
              findings: [
                {
                  title: isEn ? "Identifier & Tax Check Results" : "Doğrulama & Makullük Bulguları",
                  items: [
                    ...(d.errors || []).map((e) => ({ sev: "bad", text: typeof e === "string" ? e : (e.message || e.code || JSON.stringify(e)) })),
                    ...(d.warnings || []).map((w) => ({ sev: "warn", text: typeof w === "string" ? w : (w.message || w.code || JSON.stringify(w)) })),
                    ...(!(d.errors || []).length && !(d.warnings || []).length ? [{ sev: "ok", text: isEn ? `${compact} passed mathematical mod-97 / checksum verification.` : `${compact} matematiksel doğrulama ve uyum kontrolünden temiz geçti.` }] : []),
                  ],
                },
              ],
              ledgerPayload: {
                kind: "compliance",
                subject: compact,
                jurisdiction: det.subtype === "iban" ? compact.slice(0, 2) : (det.subtype === "vkn" || det.subtype === "tckn" ? "TR" : ""),
                scanResult: d,
              },
            });
            return;
          }

          if (det.intent === "osint") {
            const renderLiveOsintState = (resObj, meta = {}) => {
              const dos = resObj?.dossier || {};
              const tb = resObj?.truthBuckets || { verified: [], probable: [], collision: [] };
              const alerts = Array.isArray(dos.opsecAlerts) ? dos.opsecAlerts : [];
              const hasHighAlert = alerts.some((a) => a.severity === "CRITICAL" || a.severity === "HIGH") || Number(dos.darkwebCount || 0) > 0;
              const level = hasHighAlert ? "bad" : (alerts.length > 0 || (tb.probable || []).length > 0) ? "warn" : "ok";
              renderUniversalVerdict({
                level,
                headline: `${isEn ? "Digital Footprint" : "Dijital İz"} · ${val}`,
                riskFlags: [
                  ...(Number(dos.darkwebCount || 0) > 0 ? [{ text: isEn ? `Darkweb / Leak (${dos.darkwebCount})` : `Sızıntı / Darknet İzi (${dos.darkwebCount})`, cls: "badge bad" }] : []),
                  ...(alerts.slice(0, 3).map((a) => ({ text: String(a.title || a.category || "OPSEC Uyarısı"), cls: (a.severity === "CRITICAL" || a.severity === "HIGH") ? "badge bad" : "badge warn" }))),
                  ...(!alerts.length && !Number(dos.darkwebCount || 0) ? [{ text: meta.status === "done" ? (isEn ? "No Critical Breach Indicator" : "Kritik Sızıntı İzi Yok") : (isEn ? "Live Scanning..." : "Canlı Tarama Sürüyor"), cls: "badge ok" }] : []),
                ],
                whatFound: isEn
                  ? `${(tb.verified || []).length} verified, ${(tb.probable || []).length} probable, ${dos.darkwebCount ?? 0} darknet/leak trace(s)`
                  : `${(tb.verified || []).length} doğrulanmış, ${(tb.probable || []).length} olası bulgu, ${dos.darkwebCount ?? 0} ihlal/sızıntı izi`,
                meaning: level === "bad"
                  ? (isEn ? "High-severity OPSEC alert or breach/darkweb exposure found." : "Yüksek öncelikli güvenlik alarmı veya veri sızıntısı maruziyeti tespit edildi.")
                  : level === "warn"
                  ? (isEn ? "Connected profiles or low/medium OPSEC signals require review." : "Bağlı profiller veya orta düzey güvenlik sinyalleri inceleme gerektiriyor.")
                  : (isEn ? "Baseline footprint looks clean with no critical breach indicators." : "Temel dijital izde kritik sızıntı veya tehdit göstergesi bulunmadı."),
                sectorEsr: isEn ? `Open-Source Correlation · ${alerts.length} alert(s)` : `Açık Kaynak Korelasyonu · ${alerts.length} güvenlik sinyali`,
                nextStep: meta.status === "done"
                  ? (isEn ? "All engines completed — open Details for entity graph and neural profile." : "Tüm motorlar tamamlandı — varlık grafiği için Detayları Aç butonunu kullanabilirsiniz.")
                  : (isEn ? "Results below update live every 1.7s as engines complete." : "Aşağıdaki bulgular arka plan motorları bittikçe anlık güncellenir."),
                detailTab: det.detailTab,
                detailSub: det.detailSub,
                crossSurface: det.crossSurface,
                uboRenderOpts: null,
                findings: buildOsintFindingsSections(resObj, isEn),
                ledgerPayload: {
                  kind: "osint_fact",
                  subject: val,
                  jurisdiction: "",
                  scanResult: {
                    target: val,
                    type: resObj?.type || "osint",
                    verifiedCount: (tb.verified || []).length,
                    probableCount: (tb.probable || []).length,
                    darkwebCount: dos.darkwebCount ?? 0,
                    headline: dos.headline || "",
                  },
                },
              });
            };
            if (universalLiveProgress) {
              universalLiveProgress.classList.remove("hidden");
              universalLiveProgress.textContent = isEn
                ? `Starting DNS, IP, RDAP and open-source engines for "${val}"...`
                : `"${val}" için canlı açık kaynak taraması başlatılıyor...`;
            }
            await runSupremeScan(val, "", {
              onStages: (st, status) => renderUniversalLiveStages(st, status, isEn),
              onUpdate: (resObj, meta) => renderLiveOsintState(resObj, meta),
            });
            if (universalStopBtn) universalStopBtn.classList.add("hidden");
            return;
          }

          if (det.intent === "advisory") {
            if (aiddAdvQuery) aiddAdvQuery.value = val;
            const d = await runKycAdvisory({ freeTextQuery: val });
            if (!d) return;
            const vrd = d.overallAdvisoryVerdict || {};
            const tier = String(vrd.tier || "STANDARD_CDD");
            const level = tier === "PROHIBITED_ESCALATE" ? "bad" : (tier === "HIGH_EDD" || tier === "MEDIUM_REVIEW") ? "warn" : "ok";
            const advFlags = [];
            if (d.uboDecision?.pseudoUboRequired) advFlags.push({ text: isEn ? "Pseudo-UBO (SMO) Required" : "Üst Düzey Yönetici (Pseudo-UBO) Gerekli", cls: "badge warn" });
            if (d.sectorAssessment?.highestSectorTier === "HIGH_RISK") advFlags.push({ text: isEn ? "High-Risk Sector (10% Threshold)" : "Yüksek Riskli Sektör (%10 Eşik)", cls: "badge warn" });
            if (d.esrAssessment?.category === "CATEGORY_A") advFlags.push({ text: isEn ? "ESR Cat-A — EIA Mandatory" : "ÇSR Kat. A — ÇED Zorunlu", cls: "badge bad" });
            const advDocs = Array.isArray(d.uboDecision?.requiredDocuments) ? d.uboDecision.requiredDocuments : [];
            renderUniversalVerdict({
              level,
              headline: `${isEn ? "Ownership & ESR Advisor" : "Kırılım & ÇSR Danışmanı"} · ${trLabel(d.entityType || "-", isEn)} (${trLabel(tier, isEn)})`,
              riskFlags: advFlags.length ? advFlags : [{ text: isEn ? "Standard CDD Rule" : "Standart Müşteri İncelemesi Yeterli", cls: "badge ok" }],
              whatFound: isEn ? (vrd.summaryEn || vrd.summaryTr || "") : (vrd.summaryTr || vrd.summaryEn || ""),
              meaning: `${trLabel(d.uboDecision?.mode || "-", isEn)} · ${isEn ? "Threshold" : "Eşik"}: %${d.uboDecision?.uboThresholdPct ?? 25}`,
              sectorEsr: `${trLabel(d.sectorAssessment?.highestSectorTier || "STANDARD", isEn)} · ${trLabel(d.esrAssessment?.category || "CATEGORY_C", isEn)}`,
              nextStep: isEn ? (vrd.nextStepsEn || vrd.nextStepsTr || "") : (vrd.nextStepsTr || vrd.nextStepsEn || ""),
              detailTab: det.detailTab,
              detailSub: det.detailSub,
              crossSurface: det.crossSurface,
              uboRenderOpts: { subjectName: val, registryData: null, advisoryData: d, watchlistHits: 0, isEn },
              findings: advDocs.length ? [{ title: isEn ? "Required KYC / EDD Documents" : "İstenecek Belgeler & Kontroller", items: advDocs.map((doc) => ({ sev: "warn", text: doc })) }] : [],
              ledgerPayload: {
                kind: "advisory_fact",
                subject: val,
                jurisdiction: "",
                scanResult: d,
              },
            });
            return;
          }

          // Default: entity / person screening -> 3 parallel calls with live stage indicators
          if (aiddScreenInput) aiddScreenInput.value = val;
          if (aiddRegQuery) aiddRegQuery.value = val;
          if (aiddCompanyInput) aiddCompanyInput.value = val;
          const kycStages = { watchlist: "running", registry: "running", advisory: "running" };
          const updateKycProgress = () => {
            if (!universalLiveProgress) return;
            universalLiveProgress.classList.remove("hidden");
            const labelMap = {
              watchlist: isEn ? "16 Watchlists + News" : "16 Resmi Liste + Haber",
              registry: isEn ? "GLEIF / SEC Registry" : "GLEIF / SEC Sicil",
              advisory: isEn ? "UBO & ESR Rules" : "Kırılım & ÇSR",
            };
            universalLiveProgress.textContent = Object.entries(kycStages)
              .map(([k, v]) => `${labelMap[k]} ${v === "done" ? "✓" : v === "error" ? "✕" : "..."}`)
              .join(" · ");
          };
          updateKycProgress();

          const [scrRes, regRes, advRes] = await Promise.allSettled([
            fetch("/api/aidd/full-screen", {
              method: "POST",
              headers: apiHeaders({ "Content-Type": "application/json" }),
              body: JSON.stringify({ name: val, includeAms: true }),
            }).then((r) => (r.ok ? r.json() : null)).then((res) => { kycStages.watchlist = res ? "done" : "error"; updateKycProgress(); return res; }),
            fetch("/api/aidd/registry-ubo", {
              method: "POST",
              headers: apiHeaders({ "Content-Type": "application/json" }),
              body: JSON.stringify({ companyName: val, lang: currentAiddLang }),
            }).then((r) => (r.ok ? r.json() : null)).then((res) => { kycStages.registry = res ? "done" : "error"; updateKycProgress(); return res; }),
            fetch("/api/aidd/kyc-advisory", {
              method: "POST",
              headers: apiHeaders({ "Content-Type": "application/json" }),
              body: JSON.stringify({ freeTextQuery: val, isRegulatedMarketListed: false }),
            }).then((r) => (r.ok ? r.json() : null)).then((res) => { kycStages.advisory = res ? "done" : "error"; updateKycProgress(); return res; }),
          ]);

          const d = scrRes.status === "fulfilled" ? scrRes.value : null;
          if (!d?.ok) {
            if (universalLiveProgress) universalLiveProgress.classList.add("hidden");
            showToast(isEn ? "Entity screening failed." : "Kurum/kişi taraması başarısız.");
            return;
          }
          const regData = regRes.status === "fulfilled" && regRes.value?.ok ? regRes.value : null;
          let advData = advRes.status === "fulfilled" && advRes.value?.ok ? advRes.value : null;

          if (regData?.secMatched && advData?.entityType === "private_company") {
            const listedAdv = await fetch("/api/aidd/kyc-advisory", {
              method: "POST",
              headers: apiHeaders({ "Content-Type": "application/json" }),
              body: JSON.stringify({
                entityType: "listed_company",
                isRegulatedMarketListed: true,
                jurisdiction: regData.primaryEntity?.jurisdiction || "",
                freeTextQuery: val,
              }),
            }).then((r) => (r.ok ? r.json() : null)).catch(() => null);
            if (listedAdv?.ok) advData = listedAdv;
          }

          renderFullScreenResult(val, d);
          if (regData) {
            currentRegistryUboResult = regData;
            if (aiddRegSvgBtn) aiddRegSvgBtn.disabled = !regData.uboGraphSvg;
            renderRegistryHierarchyDomSvg(regData);
            if (regData.hierarchy?.nodes?.length > 1) {
              renderAiddUboTree({
                nodes: regData.hierarchy.nodes.map((n) => ({
                  ...n,
                  country: n.jurisdiction || n.country || "--",
                  kind: n.isTarget ? "entity" : "entity",
                })),
                edges: regData.hierarchy.edges || [],
                ubos: [],
              }, null);
            }
          }
          if (advData) renderAdvisoryResult(advData);

          const wl = d.watchlist || {};
          const ams = d.ams || {};
          const wlMatches = Array.isArray(wl.matches) ? wl.matches : [];
          const hitCnt = Number(wl.hitCount || wlMatches.length || 0);
          const pepMatches = Array.isArray(ams.pepMatches) ? ams.pepMatches : [];
          const newsHits = Array.isArray(ams.adverseHits) ? ams.adverseHits : [];
          const pepCnt = pepMatches.length;
          const newsCnt = newsHits.length;
          const regNodes = Array.isArray(regData?.hierarchy?.nodes) ? regData.hierarchy.nodes : [];
          const hasLiveUboTree = regNodes.length > 1;
          const uboMode = advData?.uboDecision?.mode || "PSEUDO_UBO_SMO";
          const sectorTier = advData?.sectorAssessment?.highestSectorTier || "STANDARD";
          const esrCat = advData?.esrAssessment?.category || "CATEGORY_C";
          const docs = Array.isArray(advData?.uboDecision?.requiredDocuments) ? advData.uboDecision.requiredDocuments : [];

          const riskFlags = [];
          if (hitCnt > 0 || wl.riskLevel === "CRITICAL" || wl.riskLevel === "HIGH") {
            riskFlags.push({ text: isEn ? `Sanctions Hit (${hitCnt})` : `Yaptırım Eşleşmesi (${hitCnt})`, cls: "badge bad" });
          }
          if (wl.scriptSignals?.homoglyphEvasion) {
            riskFlags.push({ text: isEn ? "Homoglyph Evasion Signal" : "Karakter Gizleme (Homoglyph) Şüphesi", cls: "badge bad" });
          }
          if (pepCnt > 0) {
            riskFlags.push({ text: isEn ? `PEP Signal (${pepCnt})` : `Siyasi Nüfuz — PEP (${pepCnt})`, cls: "badge warn" });
          }
          if (newsCnt > 0) {
            riskFlags.push({ text: isEn ? `Adverse Media (${newsCnt})` : `Olumsuz Basın (${newsCnt})`, cls: "badge warn" });
          }
          if (regData?.secMatched) {
            riskFlags.push({ text: isEn ? "SEC EDGAR Listed" : "Borsaya Kote (SEC EDGAR)", cls: "badge ok" });
          }
          if (!hasLiveUboTree && uboMode !== "EXEMPT_LISTED_STOP") {
            riskFlags.push({ text: isEn ? "Ownership Chain Missing — Request Docs" : "Ortaklık Zinciri Eksik — Belge İste", cls: "badge warn" });
          }
          if (advData?.uboDecision?.pseudoUboRequired) {
            riskFlags.push({ text: isEn ? "Senior Manager (Pseudo-UBO) Required" : "Üst Düzey Yönetici (Pseudo-UBO) Gerekli", cls: "badge warn" });
          }
          if (sectorTier === "HIGH_RISK" || sectorTier === "PROHIBITED_RESTRICTED") {
            riskFlags.push({ text: isEn ? "High-Risk Sector (10% Threshold)" : "Yüksek Riskli Sektör (%10 Eşik)", cls: "badge warn" });
          }
          if (esrCat === "CATEGORY_A") {
            riskFlags.push({ text: isEn ? "ESR Cat. A — EIA Mandatory" : "ÇSR Kat. A — ÇED Zorunlu", cls: "badge bad" });
          }
          if (!riskFlags.length) {
            riskFlags.push({ text: isEn ? "No Critical Risk Flags" : "Kritik risk bulgusu yok", cls: "badge ok" });
          }

          const hasBad = wl.riskLevel === "CRITICAL" || wl.riskLevel === "HIGH" || hitCnt > 0 || wl.scriptSignals?.homoglyphEvasion || esrCat === "CATEGORY_A" || advData?.overallAdvisoryVerdict?.tier === "PROHIBITED_ESCALATE";
          const hasWarn = wl.riskLevel === "MEDIUM" || pepCnt > 0 || newsCnt > 0 || advData?.uboDecision?.pseudoUboRequired || (!hasLiveUboTree && uboMode !== "EXEMPT_LISTED_STOP") || advData?.overallAdvisoryVerdict?.tier === "HIGH_EDD";
          const level = hasBad ? "bad" : hasWarn ? "warn" : "ok";

          const whatFoundTxt = isEn
            ? `Sanctions: ${hitCnt} · PEP: ${pepCnt} · Adverse News: ${newsCnt} · Risk: ${trLabel(wl.riskLevel || "CLEAR", true)}`
            : `Yaptırım: ${hitCnt} · Siyasi Nüfuz (PEP): ${pepCnt} · Olumsuz Basın: ${newsCnt} · Durum: ${trLabel(wl.riskLevel || "CLEAR", false)}`;
          const meaningTxt = isEn
            ? `${trLabel(uboMode, true)} · Threshold: ${advData?.uboDecision?.uboThresholdPct ?? 25}% · Registry nodes: ${regNodes.length}`
            : `${trLabel(uboMode, false)} · Eşik: %${advData?.uboDecision?.uboThresholdPct ?? 25}${hasLiveUboTree ? ` · Canlı Sicil: ${regNodes.length} Düğüm` : " · Kamusal sicilde bağ yok (Ticaret Sicili / Hazirun iste)"}`;
          const sectorEsrTxt = isEn
            ? `${trLabel(sectorTier, true)} · ${trLabel(esrCat, true)}`
            : `${trLabel(sectorTier, false)} · ${trLabel(esrCat, false)}`;
          const topDocs = docs.slice(0, 2).join("; ");
          const nextStepTxt = det.crossSurface === "osint"
            ? (isEn ? "Deep domain/email/IP scan available on Digital Footprint surface." : "Alan adı/e-posta/IP için derin tarama Dijital İz yüzeyinde çalıştırılabilir.")
            : topDocs
            ? (isEn ? `Request: ${topDocs}` : `İstenecek Belgeler: ${topDocs}`)
            : (level === "ok"
              ? (isEn ? "Clear to proceed; optionally save evidence to Audit Ledger." : "İşleme devam edilebilir; isteğe bağlı Denetim Defterine kaydedebilirsiniz.")
              : (isEn ? "Complete Enhanced Due Diligence and record in Audit Ledger." : "Sıkılaştırılmış incelemeyi tamamlayıp Denetim Defterine kaydedin."));

          const regPrimary = regData?.primaryEntity;
          const entityFindings = [
            {
              title: isEn ? `Sanctions & PEP Screen (${hitCnt} watchlist / ${pepCnt} PEP)` : `Yaptırım & Siyasi Nüfuz Taraması (${hitCnt} yaptırım / ${pepCnt} PEP)`,
              items: [
                ...wlMatches.slice(0, 6).map((m) => ({
                  sev: "bad",
                  text: `[${m.list || m.category || "LİSTE"}] ${m.name} (Skor ${m.score ?? "-"}${m.programs?.length ? " · " + m.programs.slice(0, 2).join(", ") : ""})`,
                })),
                ...pepMatches.slice(0, 4).map((p) => ({
                  sev: "warn",
                  text: `[PEP · ${p.source || "Sicil"}] ${p.entity || p.name}${p.role ? " — " + p.role : ""}`,
                })),
                ...(!wlMatches.length && !pepMatches.length ? [{ sev: "ok", text: isEn ? "No match across 16 official sanctions & PEP lists." : "16 resmi yaptırım, terör, ihale yasağı ve PEP listesinde eşleşme yok." }] : []),
              ],
            },
            {
              title: isEn ? `Live Adverse Media (${newsCnt})` : `Canlı Olumsuz Haber & Kayıtlar (${newsCnt})`,
              items: newsHits.length
                ? newsHits.slice(0, 5).map((h) => ({
                    sev: "warn",
                    text: `[${h.source || h.eventCode || "Basın"}${h.publishedAt ? " · " + String(h.publishedAt).slice(0, 10) : ""}] ${h.title || h.snippet || h.name || JSON.stringify(h)}`,
                    url: h.url || "",
                  }))
                : [{ sev: "ok", text: isEn ? "No adverse media hit returned." : "Olumsuz haber taramasında eşleşme dönmedi." }],
            },
            {
              title: isEn ? "Official Corporate Registry (GLEIF / SEC)" : "Resmi Şirket Sicili (GLEIF / SEC)",
              items: regPrimary
                ? [
                    { sev: "ok", text: `${regPrimary.legalName || val} · LEI: ${regPrimary.lei || "-"} · Ülke: ${regPrimary.country || "--"} · Durum: ${regPrimary.status || "-"}` },
                    ...(regNodes.length > 1
                      ? [{ sev: "", text: `${isEn ? "Linked Entities" : "Bağlı Kurumlar"}: ${regNodes.filter((n) => !n.isTarget).slice(0, 6).map((n) => `${n.label} (${n.country || n.jurisdiction || "--"})`).join(", ")}` }]
                      : []),
                  ]
                : [{ sev: "warn", text: isEn ? "No GLEIF/SEC record found — request local Trade Registry documents." : "GLEIF/SEC üzerinde kayıt bulunamadı — yerel Ticaret Sicili / imza sirküleri isteyin." }],
            },
            ...(docs.length ? [{
              title: isEn ? `Required Documents Checklist (${docs.length})` : `İstenecek Belgeler Kontrol Listesi (${docs.length})`,
              items: docs.slice(0, 6).map((doc) => ({ sev: "warn", text: doc })),
            }] : []),
          ];

          if (universalLiveProgress) universalLiveProgress.classList.add("hidden");
          renderUniversalVerdict({
            level,
            headline: `${val} · ${trLabel(wl.riskLevel || "CLEAR", isEn)}`,
            riskFlags,
            whatFound: whatFoundTxt,
            meaning: meaningTxt,
            sectorEsr: sectorEsrTxt,
            nextStep: nextStepTxt,
            detailTab: det.detailTab,
            detailSub: det.detailSub,
            crossSurface: det.crossSurface,
            uboRenderOpts: { subjectName: val, registryData: regData, advisoryData: advData, watchlistHits: hitCnt, isEn },
            findings: entityFindings,
            ledgerPayload: {
              kind: "aidd",
              subject: val,
              jurisdiction: regData?.primaryEntity?.jurisdiction || "",
              scanResult: {
                companyName: val,
                overallScore: Number(wl.highestScore || ams.score || 0),
                riskTier: wl.riskLevel || "LOW",
                sanctions: {
                  directHit: hitCnt > 0,
                  pepHit: pepCnt > 0,
                },
                adverseMediaPep: ams,
                registryTreeSummary: regData ? { secMatched: Boolean(regData.secMatched), gleifRecordsCount: Number(regData.gleifRecordsCount || 0) } : null,
              },
            },
          });
        } catch {
          showToast(isEn ? "Universal check connection error." : "Akıllı kontrol bağlantı hatası.");
        } finally {
          if (universalStopBtn) universalStopBtn.classList.add("hidden");
          if (universalRunBtn) {
            universalRunBtn.disabled = false;
            universalRunBtn.textContent = isEn ? "Check" : "Kontrol Et";
          }
        }
      }

      async function saveFactToLedger({ subject, factType, label, value, source, btn }) {
        const existingId = (aiddLedgerInvId?.value || "").trim();
        const slugBase = String(subject || "SCAN").toUpperCase().replace(/[^A-Z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 24) || "SCAN";
        const ledgerId = /^[A-Za-z0-9_-]{3,80}$/.test(existingId) ? existingId : `INV-${slugBase}-${Date.now().toString(36).slice(-4).toUpperCase()}`;
        if (btn) btn.disabled = true;
        try {
          const chk = await fetch("/api/aidd/ledger?id=" + encodeURIComponent(ledgerId), { headers: apiHeaders() });
          if (chk.status === 404) {
            await fetch("/api/aidd/ledger", {
              method: "POST",
              headers: apiHeaders({ "Content-Type": "application/json" }),
              body: JSON.stringify({ action: "create", id: ledgerId, subject, profile: "standard_cdd" }),
            });
          }
          const r = await fetch("/api/aidd/ledger", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ action: "record_fact", id: ledgerId, factType, label, value, source }),
          });
          const d = await r.json().catch(() => null);
          if (r.ok && d?.ok) {
            if (aiddLedgerInvId) aiddLedgerInvId.value = ledgerId;
            if (aiddLedgerSubject && !aiddLedgerSubject.value.trim()) aiddLedgerSubject.value = subject;
            await loadSingleLedger(ledgerId);
            showToast(currentAiddLang === "en" ? `Saved to ledger: ${ledgerId}` : `Deftere kaydedildi: ${ledgerId}`);
          } else {
            showToast(d?.error || "Defter kaydı başarısız.");
          }
        } finally {
          if (btn) btn.disabled = false;
        }
      }

      universalSyncBtn?.addEventListener("click", async () => {
        universalSyncBtn.disabled = true;
        universalSyncBtn.textContent = currentAiddLang === "en" ? "Syncing..." : "Güncelleniyor...";
        try {
          const r = await fetch("/api/aidd/sanctions/sync", { method: "POST", headers: apiHeaders() });
          const d = await r.json().catch(() => ({}));
          if (d.ok) {
            renderAiddFeedStatus({ loaded: true, stale: false, ...d });
            showToast(currentAiddLang === "en" ? `Updated (${d.totalRecords} records).` : `16 resmi liste güncellendi (${d.totalRecords} kayıt).`);
          } else {
            showToast(d.error || "Liste güncellemesi başarısız.");
          }
        } catch {
          showToast("Bağlantı hatası.");
        } finally {
          universalSyncBtn.disabled = false;
          universalSyncBtn.textContent = currentAiddLang === "en" ? "Sync Lists" : "Listeleri Güncelle";
        }
      });
      universalStopBtn?.addEventListener("click", () => {
        activeToken++;
        universalStopBtn.classList.add("hidden");
        if (universalRunBtn) {
          universalRunBtn.disabled = false;
          universalRunBtn.textContent = currentAiddLang === "en" ? "Check" : "Kontrol Et";
        }
        if (scanBtn) {
          scanBtn.disabled = false;
          scanBtn.textContent = "Tara";
        }
        if (universalLiveProgress) {
          universalLiveProgress.textContent = currentAiddLang === "en"
            ? "Scan stopped — current findings are shown below."
            : "Tarama durduruldu — o ana kadarki bulgular aşağıda listelendi.";
        }
      });
      universalClearBtn?.addEventListener("click", () => {
        if (universalVerdictCard) universalVerdictCard.classList.add("hidden");
        if (universalLiveProgress) universalLiveProgress.classList.add("hidden");
        if (universalStopBtn) universalStopBtn.classList.add("hidden");
        if (universalFindingsList) {
          universalFindingsList.textContent = "";
          universalFindingsList.classList.add("hidden");
        }
        if (universalInput) {
          universalInput.value = "";
          universalInput.focus();
        }
        updateUniversalIntentBadge();
      });

      universalCopyMemoBtn?.addEventListener("click", async () => {
        const text = currentUniversalState?.memoText || "";
        if (!text) {
          showToast(currentAiddLang === "en" ? "Run a check first." : "Önce bir kontrol çalıştırın.");
          return;
        }
        let copied = false;
        try {
          if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
            await navigator.clipboard.writeText(text);
            copied = true;
          }
        } catch {}
        if (!copied) {
          try {
            const ta = document.createElement("textarea");
            ta.value = text;
            ta.style.position = "fixed";
            ta.style.left = "-9999px";
            document.body.appendChild(ta);
            ta.select();
            copied = document.execCommand("copy");
            ta.remove();
          } catch {}
        }
        showToast(copied
          ? (currentAiddLang === "en" ? "Analyst memo copied to clipboard." : "Analist notu panoya kopyalandı.")
          : (currentAiddLang === "en" ? "Clipboard unavailable." : "Pano erişimi engellendi."));
      });

      universalPdfBtn?.addEventListener("click", async () => {
        const dossier = currentUniversalState?.pdfDossier;
        if (!dossier) {
          showToast(currentAiddLang === "en" ? "Run a check first." : "Önce bir kontrol çalıştırın.");
          return;
        }
        universalPdfBtn.disabled = true;
        universalPdfBtn.textContent = currentAiddLang === "en" ? "Generating PDF..." : "PDF Hazırlanıyor...";
        try {
          const r = await fetch("/api/aidd/export", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ dossier, format: "pdf", lang: currentAiddLang, ...getExportLedgerPayloadOpts() }),
          });
          if (!r.ok) {
            const errJson = await r.json().catch(() => null);
            showToast(errJson?.error || (currentAiddLang === "en" ? "PDF export failed." : "PDF raporu oluşturulamadı."));
            return;
          }
          const pdfBlob = await r.blob();
          const slug = String(dossier.companyName || dossier.dossierId || "rapor").toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 32) || "rapor";
          triggerBlobDownload(pdfBlob, "application/pdf", `tepegoz-analist-${slug}.pdf`);
          showToast(currentAiddLang === "en" ? "PDF report downloaded." : "PDF raporu indirildi.");
        } catch {
          showToast(currentAiddLang === "en" ? "PDF connection error." : "PDF oluşturulurken bağlantı hatası.");
        } finally {
          universalPdfBtn.disabled = false;
          applyAiddLanguage(currentAiddLang);
        }
      });

      function renderDocumentBundleVerdict(d) {
        const isEn = currentAiddLang === "en";
        const sum = d.analystSummary || {};
        const files = Array.isArray(d.files) ? d.files : [];
        const failed = Array.isArray(d.failedFiles) ? d.failedFiles : [];
        const cands = Array.isArray(d.candidates) ? d.candidates : [];
        const hits = cands.filter((c) => c.hitCount > 0 || ["EXACT", "STRONG", "POSSIBLE"].includes(c.riskLevel));
        const payAlerts = Array.isArray(d.paymentAlerts) ? d.paymentAlerts : [];
        const compErrs = Array.isArray(d.complianceErrors) ? d.complianceErrors : [];
        const flags = [
          { text: isEn ? `Packet: ${d.succeededCount}/${d.fileCount} files` : `Paket: ${d.succeededCount}/${d.fileCount} belge`, cls: "badge cyan" },
          ...(d.ocrCount ? [{ text: isEn ? `Local OCR (${d.ocrCount} files)` : `Yerel OCR (${d.ocrCount} belge)`, cls: "badge ok" }] : []),
          ...(hits.length ? [{ text: isEn ? `Sanctions Hit (${hits.length})` : `Yaptırım Eşleşmesi (${hits.length})`, cls: "badge bad" }] : []),
          ...(compErrs.length ? [{ text: isEn ? `ID Errors (${compErrs.length})` : `Kimlik Hatası (${compErrs.length})`, cls: "badge bad" }] : []),
          ...(payAlerts.length ? [{ text: isEn ? `Payment Alerts (${payAlerts.length})` : `Ödeme Uyarısı (${payAlerts.length})`, cls: "badge warn" }] : []),
          ...(failed.length ? [{ text: isEn ? `Unreadable (${failed.length})` : `Açılamayan (${failed.length})`, cls: "badge warn" }] : []),
        ];
        const sections = [
          {
            title: isEn ? `Documents in Packet (${files.length})` : `Paketteki Belgeler (${files.length})`,
            items: [
              ...files.map((f, idx) => ({
                sev: f.level === "bad" ? "bad" : f.level === "warn" ? "warn" : "ok",
                text: `${idx + 1}. ${f.filename} (${f.documentTypeTr}${f.ocrUsed ? " · OCR" : ""}) → ${f.decisionTr}`,
              })),
              ...failed.map((f) => ({ sev: "warn", text: `${f.filename} — ${f.error || f.code}` })),
            ],
          },
          {
            title: isEn ? "Consolidated Financial Identifiers" : "Birleştirilmiş Finansal Kimlikler",
            items: (sum.idSummaryParts || []).length
              ? (sum.idSummaryParts || []).map((p) => ({ sev: p.includes("HATALI") ? "bad" : "ok", text: p }))
              : [{ sev: "", text: isEn ? "No IBAN/VKN/LEI/BIC found in packet." : "Paketteki belgelerde IBAN/VKN/LEI/BIC bulunmadı." }],
          },
          {
            title: isEn ? `Consolidated Screened Names (${cands.length})` : `Pakette Taranan İsimler (${cands.length})`,
            items: cands.length
              ? cands.map((c) => ({
                  sev: c.hitCount > 0 ? "bad" : "ok",
                  text: c.topMatch
                    ? `${c.name} → [${c.topMatch.list}] ${c.topMatch.name} (Skor ${c.topMatch.score})`
                    : `${c.name} — Temiz (${(c.sourceFiles || []).join(", ")})`,
                }))
              : [{ sev: "", text: isEn ? "No labeled entity/person name detected." : "Belgelerde etiketli şirket veya kişi adı algılanmadı." }],
          },
          ...(payAlerts.length ? [{
            title: isEn ? `Payment / Trade Alerts (${payAlerts.length})` : `Ödeme & Dış Ticaret Uyarıları (${payAlerts.length})`,
            items: payAlerts.slice(0, 6).map((a) => ({ sev: a.severity === "CRITICAL" ? "bad" : "warn", text: `[${a.file}] ${a.message || a.detail || a.category}` })),
          }] : []),
          {
            title: isEn ? "Packet Action Checklist" : "Analist Yapılacaklar Listesi",
            items: (sum.actionStepsTr || []).map((s) => ({ sev: sum.level === "bad" ? "bad" : sum.level === "warn" ? "warn" : "ok", text: s })),
          },
        ];

        renderUniversalVerdict({
          level: sum.level || "ok",
          headline: isEn ? `KYC Packet (${d.succeededCount}/${d.fileCount} files) · ${sum.decisionTr || ""}` : `Belge Paketi (${d.succeededCount}/${d.fileCount} dosya) · ${sum.decisionTr || ""}`,
          riskFlags: flags,
          whatFound: sum.whyTr || "-",
          meaning: isEn
            ? `Unique IDs: ${(sum.idSummaryParts || []).length} · Unique names screened: ${cands.length}`
            : `Tekil Kimlik: ${(sum.idSummaryParts || []).length} · Taranan Kişi/Kurum: ${cands.length}`,
          sectorEsr: isEn ? `${d.succeededCount} documents consolidated` : `${d.succeededCount} belge tek kararda birleştirildi`,
          nextStep: (sum.actionStepsTr || [])[0] || "-",
          detailTab: "aidd",
          detailSub: "payments",
          crossSurface: null,
          uboRenderOpts: null,
          findings: sections,
          memoText: sum.copyableMemoTr || "",
          ledgerPayload: {
            kind: "bundle_fact",
            subject: cands[0]?.name || files[0]?.filename || "KYC Belge Paketi",
            jurisdiction: "TR",
            scanResult: {
              bundle: true,
              fileCount: d.fileCount,
              succeededCount: d.succeededCount,
              failedCount: d.failedCount,
              level: sum.level || "ok",
              decisionTr: sum.decisionTr || "",
              files: files.map((f) => ({
                filename: f.filename,
                sha256: f.sha256,
                documentTypeTr: f.documentTypeTr,
                level: f.level,
              })),
              idCount: (sum.idSummaryParts || []).length,
              sanctionsHitCount: hits.length,
              paymentAlertCount: payAlerts.length,
            },
          },
        });
      }

      function renderDocumentAnalysisVerdict(d) {
        if (d && d.bundle) {
          renderDocumentBundleVerdict(d);
          return;
        }
        const isEn = currentAiddLang === "en";
        const sum = d.analystSummary || {};
        const comp = d.compliance || {};
        const ids = comp.identifiers || {};
        const cands = Array.isArray(d.candidates) ? d.candidates : [];
        const hits = cands.filter((c) => c.hitCount > 0 || ["EXACT", "STRONG", "POSSIBLE"].includes(c.riskLevel));
        const payAlerts = Array.isArray(d.payment?.alerts) ? d.payment.alerts : [];
        const compErrs = Array.isArray(comp.errors) ? comp.errors : [];
        const compWarns = Array.isArray(comp.warnings) ? comp.warnings : [];
        const flags = [
          { text: `${d.format?.toUpperCase() || "DOC"} · ${d.documentTypeTr || "Belge"}`, cls: "badge cyan" },
          ...(hits.length ? [{ text: isEn ? `Sanctions Hit (${hits.length})` : `Yaptırım Eşleşmesi (${hits.length})`, cls: "badge bad" }] : []),
          ...(compErrs.length ? [{ text: isEn ? `ID Errors (${compErrs.length})` : `Kimlik Hatası (${compErrs.length})`, cls: "badge bad" }] : []),
          ...(payAlerts.length ? [{ text: isEn ? `Payment Alerts (${payAlerts.length})` : `Ödeme Uyarısı (${payAlerts.length})`, cls: "badge warn" }] : []),
          ...(d.ocrUsed ? [{ text: isEn ? `Local OCR (${d.ocrLanguage || "tr"})` : `Yerel OCR (${d.ocrLanguage || "tr"})`, cls: "badge ok" }] : []),
          ...(d.ocrLikelyNeeded ? [{ text: isEn ? "Scanned PDF (Low Text)" : "Taranmış PDF (Az Metin)", cls: "badge warn" }] : []),
        ];
        const sections = [
          {
            title: isEn ? "Document & Extracted Identifiers" : "Belge Özeti & Çıkarılan Kimlikler",
            items: [
              { sev: d.ocrLikelyNeeded ? "warn" : "ok", text: `${d.filename} · ${d.documentTypeTr} · ${d.extractedTextLength || 0} karakter (SHA-256: ${String(d.sha256 || "").slice(0, 14)}...)` },
              ...((sum.idSummaryParts || []).length
                ? (sum.idSummaryParts || []).map((p) => ({ sev: p.includes("HATALI") ? "bad" : "ok", text: p }))
                : [{ sev: "", text: isEn ? "No IBAN/VKN/LEI/BIC found inside document." : "Belgede IBAN, VKN, LEI veya BIC kodu geçmiyor." }]),
              ...compErrs.map((e) => ({ sev: "bad", text: typeof e === "string" ? e : (e.message || JSON.stringify(e)) })),
              ...compWarns.slice(0, 4).map((w) => ({ sev: "warn", text: typeof w === "string" ? w : (w.message || JSON.stringify(w)) })),
            ],
          },
          {
            title: isEn ? `Screened Names in Document (${cands.length})` : `Belgeden Taranan İsim & Şirketler (${cands.length})`,
            items: cands.length
              ? cands.map((c) => ({
                  sev: c.hitCount > 0 ? "bad" : "ok",
                  text: c.topMatch
                    ? `${c.name} → [${c.topMatch.list}] ${c.topMatch.name} (Skor ${c.topMatch.score})`
                    : `${c.name} — Resmi listelerde temiz`,
                }))
              : [{ sev: "", text: isEn ? "No labeled entity/person name detected." : "Belge içinde etiketli şirket veya kişi adı algılanmadı." }],
          },
          ...(payAlerts.length ? [{
            title: isEn ? `Payment / Trade Alerts (${payAlerts.length})` : `Ödeme & Dış Ticaret Uyarıları (${payAlerts.length})`,
            items: payAlerts.slice(0, 5).map((a) => ({ sev: a.severity === "CRITICAL" ? "bad" : "warn", text: a.message || a.detail || a.category })),
          }] : []),
          {
            title: isEn ? "Analyst Action Checklist" : "Analist Yapılacaklar Listesi",
            items: (sum.actionStepsTr || []).map((s) => ({ sev: sum.level === "bad" ? "bad" : sum.level === "warn" ? "warn" : "ok", text: s })),
          },
        ];

        renderUniversalVerdict({
          level: sum.level || "ok",
          headline: `${d.filename} · ${sum.decisionTr || ""}`,
          riskFlags: flags,
          whatFound: sum.whyTr || "-",
          meaning: isEn
            ? `Identifiers: ${ids.ibans?.length || 0} IBAN, ${ids.vkns?.length || 0} VKN, ${ids.leis?.length || 0} LEI · Screened names: ${cands.length}`
            : `Çıkarılan: ${(ids.ibans || []).length} IBAN, ${(ids.vkns || []).length} VKN, ${(ids.leis || []).length} LEI, ${(ids.bics || []).length} BIC · Taranan İsim: ${cands.length}`,
          sectorEsr: d.advisory
            ? `${trLabel(d.advisory.entityType, isEn)} · ${trLabel(d.advisory.sectorAssessment?.highestSectorTier || "STANDARD", isEn)} · ${trLabel(d.advisory.esrAssessment?.category || "CATEGORY_C", isEn)}`
            : d.documentTypeTr,
          nextStep: (sum.actionStepsTr || [])[0] || "-",
          detailTab: "aidd",
          detailSub: "payments",
          crossSurface: null,
          uboRenderOpts: d.advisory ? { subjectName: cands[0]?.name || d.filename, registryData: null, advisoryData: d.advisory, watchlistHits: hits.length, isEn } : null,
          findings: sections,
          memoText: sum.copyableMemoTr || "",
          ledgerPayload: {
            kind: "compliance",
            subject: cands[0]?.name || d.filename,
            jurisdiction: "TR",
            scanResult: {
              ...comp,
              overallStatus: sum.level === "bad" ? "FAIL" : sum.level === "warn" ? "MANUAL_REVIEW" : "PASS",
            },
          },
        });
      }

      async function submitDocumentForAnalysis(payload, labelName) {
        const isEn = currentAiddLang === "en";
        if (docUploadBtn) {
          docUploadBtn.disabled = true;
          docUploadBtn.textContent = isEn ? "Reading..." : "Analiz Ediliyor...";
        }
        if (docUploadSampleBtn) docUploadSampleBtn.disabled = true;
        if (universalLiveProgress) {
          universalLiveProgress.classList.remove("hidden");
          universalLiveProgress.textContent = isEn
            ? `Analyzing "${labelName}": extracting text, identifiers, watchlist hits & KYC rules...`
            : `"${labelName}" inceleniyor: kimlikler, yaptırım listeleri ve KYC kuralları taranıyor...`;
        }
        try {
          const r = await fetch("/api/aidd/document-analyze", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify(payload),
          });
          const d = await r.json().catch(() => null);
          if (!r.ok || !d?.ok) {
            showToast(d?.error || (isEn ? "Document analysis failed." : "Belge incelenemedi."));
            return;
          }
          renderDocumentAnalysisVerdict(d);
        } catch {
          showToast(isEn ? "Document upload error." : "Belge gönderilirken bağlantı hatası.");
        } finally {
          if (universalLiveProgress) universalLiveProgress.classList.add("hidden");
          if (docUploadBtn) docUploadBtn.disabled = false;
          if (docUploadSampleBtn) docUploadSampleBtn.disabled = false;
          applyAiddLanguage(currentAiddLang);
        }
      }

      function readFileAsBase64(file) {
        return new Promise((resolve, reject) => {
          const reader = new FileReader();
          reader.onload = () => {
            const resStr = String(reader.result || "");
            const idx = resStr.indexOf(",");
            resolve({ filename: file.name || "belge.txt", contentBase64: idx >= 0 ? resStr.slice(idx + 1) : "" });
          };
          reader.onerror = () => reject(new Error("Dosya okunamadı."));
          reader.readAsDataURL(file);
        });
      }

      async function analyzeUploadedDocumentFile(file) {
        if (!file) return;
        try {
          const item = await readFileAsBase64(file);
          await submitDocumentForAnalysis(item, item.filename);
        } catch {
          showToast("Dosya okunamadı.");
        }
      }

      async function analyzeUploadedDocumentFiles(fileList) {
        const arr = Array.from(fileList || []).filter(Boolean);
        if (!arr.length) return;
        if (arr.length === 1) {
          await analyzeUploadedDocumentFile(arr[0]);
          return;
        }
        const slice = arr.slice(0, 6);
        if (arr.length > 6) {
          showToast(currentAiddLang === "en" ? "Maximum 6 files per packet; took first 6." : "Tek pakette en fazla 6 belge incelenebilir; ilk 6 dosya alındı.");
        }
        try {
          const files = await Promise.all(slice.map(readFileAsBase64));
          await submitDocumentForAnalysis({ files }, `${files.length} belgeli KYC paketi`);
        } catch {
          showToast("Dosya paketi okunamadı.");
        }
      }

      docUploadBtn?.addEventListener("click", () => docUploadInput?.click());
      docUploadInput?.addEventListener("change", (e) => {
        if (e.target?.files?.length) analyzeUploadedDocumentFiles(e.target.files);
        e.target.value = "";
      });
      if (docUploadZone) {
        docUploadZone.addEventListener("dragover", (e) => { e.preventDefault(); docUploadZone.classList.add("dragover"); });
        docUploadZone.addEventListener("dragleave", () => docUploadZone.classList.remove("dragover"));
        docUploadZone.addEventListener("drop", (e) => {
          e.preventDefault();
          docUploadZone.classList.remove("dragover");
          if (e.dataTransfer?.files?.length) analyzeUploadedDocumentFiles(e.dataTransfer.files);
        });
      }
      docUploadSampleBtn?.addEventListener("click", () => {
        const sampleDoc = [
          "MÜŞTERİ KABUL VE ORTAKLIK BEYAN FORMU",
          "Şirket: Kuzey Yıldızı Lojistik A.Ş.",
          "IBAN: TR330006100519786457841326",
          "VKN: 1234567890",
          "Ortak: Anadolu Holding A.Ş. (%60)",
          "Yetkili: Mehmet Kaya",
          "Açıklama: Denizcilik sözleşmesi ön incelemesi.",
        ].join("\n");
        const sampleSwift = [
          "{1:F01ISBKTRISXXXX0000000001}{2:I103SABRRUMMXXXXN}{4:",
          ":20:SYNTH-MT103-002",
          ":32A:261205USD485000,00",
          ":50K:Kuzey Yıldızı Lojistik A.Ş.",
          ":59:Sberbank of Russia",
          ":70:HS 8542.31 IMO 9123453",
          "-}",
        ].join("\n");
        submitDocumentForAnalysis(
          {
            files: [
              { filename: "musteri-beyani.txt", textContent: sampleDoc },
              { filename: "swift-mt103.txt", textContent: sampleSwift },
            ],
          },
          "Örnek KYC Belge Paketi (2 dosya)"
        );
      });

      function analyzeQuickOsintExifFile(file) {
        if (!file) return;
        const reader = new FileReader();
        reader.onload = async () => {
          const b64 = String(reader.result || "").replace(/^data:[^;]+;base64,/, "");
          if (osintExifQuickBtn) {
            osintExifQuickBtn.disabled = true;
            osintExifQuickBtn.textContent = currentAiddLang === "en" ? "Inspecting..." : "İnceleniyor...";
          }
          try {
            const r = await fetch("/api/osint/exif", {
              method: "POST",
              headers: apiHeaders({ "Content-Type": "application/json" }),
              body: JSON.stringify({ filename: file.name || "clipboard.png", base64: b64 }),
            });
            const d = await r.json().catch(() => null);
            if (!r.ok || !d?.ok) {
              showToast(d?.error || "EXIF analizi başarısız.");
              return;
            }
            const isEn = currentAiddLang === "en";
            const hasGps = Boolean(d.gps && Number.isFinite(d.gps.latitude));
            renderUniversalVerdict({
              level: hasGps ? "warn" : "ok",
              headline: `EXIF · ${file.name || "image"}`,
              riskFlags: [
                { text: `${d.format || "IMG"} · ${d.bytes || 0} B`, cls: "badge cyan" },
                ...(hasGps ? [{ text: isEn ? "GPS Coordinates Embedded" : "GPS Konumu Mevcut", cls: "badge warn" }] : [{ text: isEn ? "No GPS Metadata" : "GPS Verisi Yok", cls: "badge ok" }]),
              ],
              whatFound: `${isEn ? "Camera" : "Kamera"}: ${d.camera || "-"} · ${isEn ? "Date" : "Tarih"}: ${d.dateTime || "-"}`,
              meaning: `SHA-256: ${String(d.sha256 || "-").slice(0, 24)}... · pHash: ${d.pHash || "-"}`,
              sectorEsr: hasGps ? `GPS: ${d.gps.latitude}, ${d.gps.longitude}` : (isEn ? "No EXIF GPS metadata found" : "Görselde EXIF konum verisi yok"),
              nextStep: isEn ? "Open Details to inspect full EXIF tags and vault tools." : "Tüm EXIF etiketleri için Detay butonunu kullanabilirsiniz.",
              detailTab: "tools",
              detailSub: null,
              crossSurface: null,
              uboRenderOpts: null,
              findings: [{
                title: isEn ? "Forensic Image Metadata" : "Adli Görsel Metaverisi",
                items: [
                  { sev: "ok", text: `SHA-256: ${d.sha256 || "-"}` },
                  { sev: "", text: `pHash: ${d.pHash || "-"} | ${isEn ? "Camera" : "Kamera"}: ${d.camera || "-"}` },
                  ...(hasGps ? [{ sev: "warn", text: `GPS: ${d.gps.latitude}, ${d.gps.longitude}`, url: d.mapUrl || "" }] : []),
                ],
              }],
            });
          } catch {
            showToast("EXIF okuma hatası.");
          } finally {
            if (osintExifQuickBtn) osintExifQuickBtn.disabled = false;
            applyAiddLanguage(currentAiddLang);
          }
        };
        reader.readAsDataURL(file);
      }

      osintExifQuickBtn?.addEventListener("click", () => osintExifQuickInput?.click());
      osintExifQuickInput?.addEventListener("change", (e) => {
        const file = e.target?.files?.[0];
        if (file) analyzeQuickOsintExifFile(file);
        e.target.value = "";
      });
      if (osintExifQuickZone) {
        osintExifQuickZone.addEventListener("dragover", (e) => { e.preventDefault(); osintExifQuickZone.classList.add("dragover"); });
        osintExifQuickZone.addEventListener("dragleave", () => osintExifQuickZone.classList.remove("dragover"));
        osintExifQuickZone.addEventListener("drop", (e) => {
          e.preventDefault();
          osintExifQuickZone.classList.remove("dragover");
          const file = e.dataTransfer?.files?.[0];
          if (file) analyzeQuickOsintExifFile(file);
        });
      }

      document.addEventListener("paste", (e) => {
        const dt = e.clipboardData;
        if (!dt) return;
        const pastedFiles = Array.from(dt.files || []).filter(Boolean);
        if (!pastedFiles.length && dt.items) {
          for (const item of dt.items) {
            if (item.kind === "file") {
              const f = item.getAsFile();
              if (f) pastedFiles.push(f);
            }
          }
        }
        if (!pastedFiles.length) return;
        e.preventDefault();
        if (SURFACE === "osint") analyzeQuickOsintExifFile(pastedFiles[0]);
        else analyzeUploadedDocumentFiles(pastedFiles);
      });

      let dragDepth = 0;
      const activeDropZone = () => (SURFACE === "osint" ? osintExifQuickZone : docUploadZone);
      window.addEventListener("dragenter", (e) => {
        if (Array.from(e.dataTransfer?.types || []).includes("Files")) {
          dragDepth += 1;
          activeDropZone()?.classList.add("dragover");
        }
      });
      window.addEventListener("dragover", (e) => {
        if (Array.from(e.dataTransfer?.types || []).includes("Files")) {
          e.preventDefault();
        }
      });
      window.addEventListener("dragleave", () => {
        dragDepth = Math.max(0, dragDepth - 1);
        if (dragDepth === 0) activeDropZone()?.classList.remove("dragover");
      });
      window.addEventListener("drop", (e) => {
        dragDepth = 0;
        activeDropZone()?.classList.remove("dragover");
        if (e.defaultPrevented) return;
        const dropped = Array.from(e.dataTransfer?.files || []).filter(Boolean);
        if (!dropped.length) return;
        e.preventDefault();
        if (SURFACE === "osint") analyzeQuickOsintExifFile(dropped[0]);
        else analyzeUploadedDocumentFiles(dropped);
      });
      universalToggleBtn?.addEventListener("click", () => {
        if (!universalShell) return;
        universalShell.classList.toggle("collapsed");
        applyAiddLanguage(currentAiddLang);
      });
      universalInput?.addEventListener("input", updateUniversalIntentBadge);
      universalInput?.addEventListener("keydown", (e) => { if (e.key === "Enter") runUniversalCheck(); });
      document.addEventListener("keydown", (e) => {
        const tag = String(document.activeElement?.tagName || "");
        if (e.key === "/" && !e.ctrlKey && !e.metaKey && !e.altKey && tag !== "INPUT" && tag !== "TEXTAREA" && tag !== "SELECT") {
          e.preventDefault();
          universalInput?.focus();
          universalInput?.select();
          return;
        }
        if (e.key === "Escape" && document.activeElement === universalInput) {
          if (universalStopBtn && !universalStopBtn.classList.contains("hidden")) {
            universalStopBtn.click();
          } else if (universalInput.value) {
            universalInput.value = "";
            updateUniversalIntentBadge();
          }
        }
      });
      universalRunBtn?.addEventListener("click", () => runUniversalCheck());
      document.querySelectorAll("[data-universal-preset]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const val = btn.getAttribute("data-universal-preset") || "";
          runUniversalCheck(val);
        });
      });
      universalOpenDetailBtn?.addEventListener("click", () => {
        if (!currentUniversalState) return;
        const targetTab = currentUniversalState.detailTab;
        if (!targetTab || !SURFACE_ALLOWED_TABS.has(targetTab)) return;
        setCalmMode(false);
        switchTab(targetTab);
        if (targetTab === "aidd" && currentUniversalState.detailSub) {
          switchAiddSubTab(currentUniversalState.detailSub);
        }
      });
      universalSaveLedgerBtn?.addEventListener("click", async () => {
        const lp = currentUniversalState?.ledgerPayload;
        if (!lp) {
          showToast(currentAiddLang === "en" ? "Run a check first." : "Önce bir kontrol çalıştırın.");
          return;
        }
        if (lp.kind === "osint_fact") {
          await saveFactToLedger({
            subject: lp.subject,
            factType: "osint",
            label: `OSINT scan: ${lp.subject} (verified:${lp.scanResult.verifiedCount}, probable:${lp.scanResult.probableCount}, darkweb:${lp.scanResult.darkwebCount})`,
            value: lp.scanResult,
            source: "tepegoz-osint",
            btn: universalSaveLedgerBtn,
          });
          return;
        }
        if (lp.kind === "advisory_fact") {
          await saveFactToLedger({
            subject: lp.subject,
            factType: "document",
            label: `KYC Advisory (${lp.scanResult.entityType}): ${lp.scanResult.uboDecision?.mode || "-"} / ${lp.scanResult.esrAssessment?.category || "-"}`,
            value: lp.scanResult,
            source: "aidd-kyc-advisory",
            btn: universalSaveLedgerBtn,
          });
          return;
        }
        if (lp.kind === "bundle_fact") {
          await saveFactToLedger({
            subject: lp.subject,
            factType: "document",
            label: `KYC Belge Paketi (${lp.scanResult.succeededCount}/${lp.scanResult.fileCount}): ${lp.scanResult.decisionTr} · Kimlik:${lp.scanResult.idCount} · Eşleşme:${lp.scanResult.sanctionsHitCount}`,
            value: lp.scanResult,
            source: "aidd-document-bundle",
            btn: universalSaveLedgerBtn,
          });
          return;
        }
        await ingestScanToLedger({
          kind: lp.kind,
          subject: lp.subject,
          jurisdiction: lp.jurisdiction,
          scanResult: lp.scanResult,
          btn: universalSaveLedgerBtn,
        });
      });

      aiddCaseRefreshBtn?.addEventListener("click", loadAiddCases);
      aiddRefreshDossiersBtn?.addEventListener("click", loadAiddDossiers);

      // --- M33: Guided Task Cards, No-Code Visual UBO Builder & Plain Turkish Glossary ---
      const glossaryToggleBtn = document.getElementById("glossaryToggleBtn");
      const glossaryDrawer = document.getElementById("glossaryDrawer");
      const guidedTitleEntity = document.getElementById("guidedTitleEntity");
      const guidedSubEntity = document.getElementById("guidedSubEntity");
      const guidedTitleUbo = document.getElementById("guidedTitleUbo");
      const guidedSubUbo = document.getElementById("guidedSubUbo");
      const guidedTitleAdv = document.getElementById("guidedTitleAdv");
      const guidedSubAdv = document.getElementById("guidedSubAdv");
      const guidedTitlePay = document.getElementById("guidedTitlePay");
      const guidedSubPay = document.getElementById("guidedSubPay");
      const uboBuilderCard = document.getElementById("uboBuilderCard");
      const uboBuilderTitle = document.getElementById("uboBuilderTitle");
      const uboBuilderCompany = document.getElementById("uboBuilderCompany");
      const uboBuilderCountry = document.getElementById("uboBuilderCountry");
      const uboBuilderThreshold = document.getElementById("uboBuilderThreshold");
      const uboBuilderRows = document.getElementById("uboBuilderRows");
      const uboBuilderAddRowBtn = document.getElementById("uboBuilderAddRowBtn");
      const uboBuilderSampleBtn = document.getElementById("uboBuilderSampleBtn");
      const uboBuilderRunBtn = document.getElementById("uboBuilderRunBtn");
      const guidedAdvisoryBar = document.getElementById("guidedAdvisoryBar");
      const guidedAdvEntity = document.getElementById("guidedAdvEntity");
      const guidedAdvSector = document.getElementById("guidedAdvSector");
      const guidedAdvEsr = document.getElementById("guidedAdvEsr");
      const guidedAdvRunBtn = document.getElementById("guidedAdvRunBtn");

      glossaryToggleBtn?.addEventListener("click", () => {
        if (!glossaryDrawer) return;
        glossaryDrawer.classList.toggle("hidden");
        applyAiddLanguage(currentAiddLang);
      });

      function createUboBuilderRow(preset = {}) {
        if (!uboBuilderRows) return;
        const row = document.createElement("div");
        row.className = "ubo-row";

        const ownerIn = document.createElement("input");
        ownerIn.type = "text";
        ownerIn.className = "ubo-owner-in";
        ownerIn.placeholder = "Ortak Adı (örn. Ahmet Yılmaz)";
        ownerIn.value = preset.owner || "";

        const childIn = document.createElement("input");
        childIn.type = "text";
        childIn.className = "ubo-child-in";
        childIn.placeholder = "Kime Ortak? (boş = Hedef Şirket)";
        childIn.value = preset.child || "";

        const pctIn = document.createElement("input");
        pctIn.type = "number";
        pctIn.className = "ubo-pct-in";
        pctIn.min = "1";
        pctIn.max = "100";
        pctIn.placeholder = "% Pay";
        pctIn.value = preset.pct !== undefined ? String(preset.pct) : "50";

        const kindSel = document.createElement("select");
        kindSel.className = "ubo-kind-in";
        kindSel.setAttribute("aria-label", "Ortak Türü");
        for (const [v, lbl] of [["person", "Gerçek Kişi"], ["entity", "Şirket"], ["trust", "Vakıf / Trust"]]) {
          const opt = document.createElement("option");
          opt.value = v;
          opt.textContent = lbl;
          kindSel.appendChild(opt);
        }
        if (preset.kind) kindSel.value = preset.kind;

        const ctryIn = document.createElement("input");
        ctryIn.type = "text";
        ctryIn.className = "ubo-country-in";
        ctryIn.maxLength = 3;
        ctryIn.placeholder = "TR";
        ctryIn.value = preset.country || "TR";

        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "btn-sm btn-ghost";
        delBtn.textContent = "Sil";
        delBtn.addEventListener("click", () => {
          row.remove();
          if (!uboBuilderRows.children.length) createUboBuilderRow();
        });

        row.appendChild(ownerIn);
        row.appendChild(childIn);
        row.appendChild(pctIn);
        row.appendChild(kindSel);
        row.appendChild(ctryIn);
        row.appendChild(delBtn);
        uboBuilderRows.appendChild(row);
      }

      function compileUboBuilderDsl(targetCompany) {
        const lines = [];
        if (!uboBuilderRows) return "";
        uboBuilderRows.querySelectorAll(".ubo-row").forEach((row) => {
          const owner = (row.querySelector(".ubo-owner-in")?.value || "").trim();
          const child = (row.querySelector(".ubo-child-in")?.value || "").trim() || targetCompany;
          const pctRaw = Number(row.querySelector(".ubo-pct-in")?.value || 0);
          const kind = row.querySelector(".ubo-kind-in")?.value || "person";
          const ctry = (row.querySelector(".ubo-country-in")?.value || "TR").trim().toUpperCase() || "TR";
          if (!owner || !child || !(pctRaw > 0)) return;
          const pct = Math.min(100, Math.max(1, pctRaw));
          lines.push(`${owner} [${ctry}, ${kind}] -> ${child} : ${pct}%`);
        });
        return lines.join("\n");
      }

      function fillUboBuilderSample() {
        if (uboBuilderCompany) uboBuilderCompany.value = "Kuzey Yıldızı Lojistik A.Ş.";
        if (uboBuilderCountry) uboBuilderCountry.value = "TR";
        if (uboBuilderThreshold) uboBuilderThreshold.value = "25";
        if (!uboBuilderRows) return;
        uboBuilderRows.textContent = "";
        createUboBuilderRow({ owner: "Anadolu Holding A.Ş.", child: "", pct: 60, kind: "entity", country: "TR" });
        createUboBuilderRow({ owner: "Mehmet Kaya", child: "Anadolu Holding A.Ş.", pct: 60, kind: "person", country: "TR" });
        createUboBuilderRow({ owner: "Ayşe Demir", child: "", pct: 40, kind: "person", country: "TR" });
      }
      if (uboBuilderRows && !uboBuilderRows.children.length) {
        createUboBuilderRow({ owner: "", child: "", pct: 50, kind: "person", country: "TR" });
      }

      uboBuilderAddRowBtn?.addEventListener("click", () => createUboBuilderRow());
      uboBuilderSampleBtn?.addEventListener("click", fillUboBuilderSample);

      uboBuilderRunBtn?.addEventListener("click", async () => {
        const companyName = (uboBuilderCompany?.value || "").trim();
        const isEn = currentAiddLang === "en";
        if (!companyName) {
          showToast(isEn ? "Enter target company name." : "Hedef şirket adını girin.");
          uboBuilderCompany?.focus();
          return;
        }
        const structureText = compileUboBuilderDsl(companyName);
        if (!structureText) {
          showToast(isEn ? "Add at least one owner row with share %." : "Pay oranı olan en az bir ortak satırı ekleyin.");
          return;
        }
        const country = (uboBuilderCountry?.value || "").trim().toUpperCase();
        const thresholdPct = Number(uboBuilderThreshold?.value || 25);
        if (aiddCompanyInput) aiddCompanyInput.value = companyName;
        if (aiddCountryInput) aiddCountryInput.value = country;
        if (aiddThresholdSelect) aiddThresholdSelect.value = String(thresholdPct);
        if (aiddStructureInput) aiddStructureInput.value = structureText;

        uboBuilderRunBtn.disabled = true;
        uboBuilderRunBtn.textContent = isEn ? "Analyzing..." : "Şema Çiziliyor...";
        try {
          const r = await fetch("/api/aidd/assess", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ companyName, jurisdiction: country, thresholdPct, structureText }),
          });
          const d = await r.json().catch(() => ({}));
          if (!r.ok || !d?.ok) {
            showToast(d?.error || (isEn ? "UBO assessment failed." : "Ortaklık şeması oluşturulamadı."));
            return;
          }
          renderAiddDossier(d);
          loadAiddDossiers();
          const uboList = Array.isArray(d.ubo?.ubos) ? d.ubo.ubos : [];
          const flags = [];
          if (d.sanctions?.directSanctionsOrTerHit || d.ubo?.ofac50Triggered) {
            flags.push({ text: isEn ? "Sanctions / 50% Rule Hit" : "Yaptırım / %50 Kuralı Eşleşmesi", cls: "badge bad" });
          }
          if (d.ubo?.smoFallbackRequired) {
            flags.push({ text: isEn ? "SMO Fallback Required" : "Üst Yönetici (Pseudo-UBO) Gerekli", cls: "badge warn" });
          }
          if ((d.ubo?.offshoreNodesInChain || []).length > 0) {
            flags.push({ text: isEn ? "Offshore Layer in Chain" : "Zincirde Offshore Düğüm", cls: "badge warn" });
          }
          if (!flags.length) flags.push({ text: isEn ? `${uboList.length} UBO(s) Resolved` : `${uboList.length} Gerçek Faydalanıcı Tespit Edildi`, cls: "badge ok" });
          const hasBad = Boolean(d.sanctions?.directSanctionsOrTerHit || d.ubo?.ofac50Triggered || d.riskTier === "CRITICAL");
          const hasWarn = Boolean(d.ubo?.smoFallbackRequired || (d.ubo?.offshoreNodesInChain || []).length || d.riskTier === "HIGH" || d.riskTier === "MEDIUM");
          renderUniversalVerdict({
            level: hasBad ? "bad" : hasWarn ? "warn" : "ok",
            headline: `${companyName} · ${trLabel(d.riskTier || "LOW", isEn)} (${d.overallScore ?? 0}/100)`,
            riskFlags: flags,
            whatFound: uboList.length
              ? uboList.map((u) => `${u.label} (%${u.effectivePct})`).join(", ")
              : (isEn ? "No natural person met threshold — SMO required." : "Eşiği aşan gerçek kişi bulunamadı — Üst Yönetici (SMO) gerekli."),
            meaning: isEn
              ? `Decision: ${trLabel(d.decision, true)} · Max depth: ${d.ubo?.maxDepth ?? 1}`
              : `Karar: ${trLabel(d.decision, false)} · Zincir Derinliği: ${d.ubo?.maxDepth ?? 1}`,
            sectorEsr: isEn ? `Threshold: ${thresholdPct}% · Nodes: ${(d.ubo?.nodes || []).length}` : `Eşik: %${thresholdPct} · Toplam Düğüm: ${(d.ubo?.nodes || []).length}`,
            nextStep: (d.eddChecklist?.[0]?.action) || (isEn ? "Review UBO tree and save to Audit Ledger." : "Ortaklık şemasını inceleyin ve Denetim Defterine kaydedin."),
            detailTab: "aidd",
            detailSub: "core",
            crossSurface: null,
            uboRenderOpts: { subjectName: companyName, registryData: null, advisoryData: null, uboGraph: d.ubo, watchlistHits: d.sanctions?.directSanctionsOrTerHit ? 1 : 0, isEn },
            findings: [
              {
                title: isEn ? "Computed Beneficial Owners (UBO)" : "Hesaplanan Gerçek Faydalanıcılar (UBO)",
                items: uboList.length
                  ? uboList.map((u) => ({ sev: u.blocked ? "bad" : "ok", text: `${u.label} (${u.country || "--"}) — Efektif %${u.effectivePct} (${u.basis || "pay"})` }))
                  : [{ sev: "warn", text: isEn ? "No individual exceeded threshold — Senior Managing Official (SMO) mandatory." : "Eşiği aşan gerçek kişi yok — Üst Düzey Yönetici (Pseudo-UBO) atanmalı." }],
              },
            ],
            ledgerPayload: { kind: "aidd", subject: companyName, jurisdiction: country, scanResult: d },
          });
        } catch {
          showToast(isEn ? "Connection error." : "Sunucu bağlantı hatası.");
        } finally {
          uboBuilderRunBtn.disabled = false;
          applyAiddLanguage(currentAiddLang);
        }
      });

      guidedAdvRunBtn?.addEventListener("click", async () => {
        const isEn = currentAiddLang === "en";
        const entityType = guidedAdvEntity?.value || "private_company";
        const sector = guidedAdvSector?.value || "";
        const esrVal = guidedAdvEsr?.value || "";
        if (aiddAdvEntityType) aiddAdvEntityType.value = entityType;
        if (aiddAdvSector) aiddAdvSector.value = sector;
        if (aiddAdvEsr) aiddAdvEsr.value = esrVal;
        const d = await runKycAdvisory({
          entityType,
          ...(sector ? { sector } : {}),
          ...(esrVal ? { esrFactors: [esrVal] } : {}),
        });
        if (!d) return;
        const vrd = d.overallAdvisoryVerdict || {};
        const tier = String(vrd.tier || "STANDARD_CDD");
        const level = tier === "PROHIBITED_ESCALATE" ? "bad" : (tier === "HIGH_EDD" || tier === "MEDIUM_REVIEW") ? "warn" : "ok";
        const advFlags = [];
        if (d.uboDecision?.pseudoUboRequired) advFlags.push({ text: isEn ? "Pseudo-UBO (SMO) Required" : "Üst Düzey Yönetici (Pseudo-UBO) Gerekli", cls: "badge warn" });
        if (d.sectorAssessment?.highestSectorTier === "HIGH_RISK" || d.sectorAssessment?.highestSectorTier === "PROHIBITED_RESTRICTED") advFlags.push({ text: isEn ? "High-Risk Sector (10%)" : "Yüksek Riskli Sektör (%10 Eşik)", cls: "badge warn" });
        if (d.esrAssessment?.category === "CATEGORY_A") advFlags.push({ text: isEn ? "ESR Cat-A — EIA Mandatory" : "ÇSR Kat. A — ÇED Zorunlu", cls: "badge bad" });
        renderUniversalVerdict({
          level,
          headline: `${trLabel(entityType, isEn)} · ${trLabel(tier, isEn)}`,
          riskFlags: advFlags.length ? advFlags : [{ text: isEn ? "Standard CDD Rule" : "Standart Müşteri İncelemesi Yeterli", cls: "badge ok" }],
          whatFound: isEn ? (vrd.summaryEn || vrd.summaryTr || "") : (vrd.summaryTr || vrd.summaryEn || ""),
          meaning: `${trLabel(d.uboDecision?.mode || "-", isEn)} · ${isEn ? "Threshold" : "Eşik"}: %${d.uboDecision?.uboThresholdPct ?? 25}`,
          sectorEsr: `${trLabel(d.sectorAssessment?.highestSectorTier || "STANDARD", isEn)} · ${trLabel(d.esrAssessment?.category || "CATEGORY_C", isEn)}`,
          nextStep: (d.uboDecision?.requiredDocuments || []).slice(0, 2).join("; ") || (isEn ? vrd.nextStepsEn : vrd.nextStepsTr) || "",
          detailTab: SURFACE === "osint" ? null : "aidd",
          detailSub: SURFACE === "osint" ? null : "advisory",
          crossSurface: null,
          uboRenderOpts: { subjectName: trLabel(entityType, isEn), registryData: null, advisoryData: d, watchlistHits: 0, isEn },
          findings: (d.uboDecision?.requiredDocuments || []).length
            ? [{ title: isEn ? "Required KYC / EDD Documents" : "İstenecek Belgeler", items: (d.uboDecision.requiredDocuments || []).slice(0, 6).map((doc) => ({ sev: "warn", text: doc })) }]
            : [],
          ledgerPayload: { kind: "advisory_fact", subject: trLabel(entityType, isEn), jurisdiction: "", scanResult: d },
        });
      });

      function setGuidedTaskMode(mode) {
        document.querySelectorAll("#guidedTasksGrid .guided-card").forEach((c) => {
          c.classList.toggle("active", c.getAttribute("data-guided-task") === mode);
        });
        if (uboBuilderCard) uboBuilderCard.classList.toggle("hidden", mode !== "ubo-builder");
        if (guidedAdvisoryBar) guidedAdvisoryBar.classList.toggle("hidden", mode !== "advisory");
        if (mode === "entity") {
          if (universalInput) {
            universalInput.placeholder = currentAiddLang === "en"
              ? "Type company or person name (e.g. Apple Inc. or ABC Logistics A.S.)..."
              : "Şirket veya kişi adı yazın (örn. Apple Inc. veya Kuzey Lojistik A.Ş.)...";
            universalInput.focus();
          }
        } else if (mode === "payment-crypto") {
          if (universalInput) {
            universalInput.placeholder = currentAiddLang === "en"
              ? "Paste IBAN, Tax ID, SWIFT MT103 message, or BTC/ETH/TRX wallet..."
              : "IBAN, VKN, TCKN, SWIFT havale metni veya kripto cüzdan (0x... / bc1...) yapıştırın...";
            universalInput.focus();
          }
        } else if (mode === "ubo-builder") {
          uboBuilderCompany?.focus();
        } else if (mode === "advisory") {
          guidedAdvEntity?.focus();
        }
      }
      document.querySelectorAll("#guidedTasksGrid .guided-card").forEach((card) => {
        card.addEventListener("click", () => setGuidedTaskMode(card.getAttribute("data-guided-task") || "entity"));
      });

      // Restore persisted mode & tabs (default: calm-mode, surface-scoped)
      try {
        const savedTab = localStorage.getItem(ACTIVE_TAB_STORAGE_KEY);
        if (savedTab && VALID_TABS.has(savedTab) && SURFACE_ALLOWED_TABS.has(savedTab)) {
          switchTab(savedTab);
        } else {
          switchTab(DEFAULT_SURFACE_TAB);
        }
        const savedCalm = localStorage.getItem(CALM_MODE_STORAGE_KEY);
        setCalmMode(savedCalm !== "0");
      } catch {
        switchTab(DEFAULT_SURFACE_TAB);
        setCalmMode(true);
      }
      try {
        const savedSub = localStorage.getItem("tepegoz_aidd_subtab");
        if (savedSub && VALID_AIDD_SUBS.has(savedSub)) switchAiddSubTab(savedSub);
      } catch {}

      applyAiddLanguage(currentAiddLang);
      purgeLegacyRecentQueries();
      if (workspaceShell?.classList.contains("calm-mode")) {
        universalInput?.focus();
      }
      if (!(ISOLATED && SURFACE === "osint")) {
        loadAiddStatus();
        loadAiddDossiers();
        loadAiddDispositions();
        loadAiddCases();
        loadAiddWatchlist();
        loadLedgerList();
      }
