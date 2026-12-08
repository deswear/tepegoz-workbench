      const SVG_NS = "http://www.w3.org/2000/svg";
      const inputEl = document.getElementById("supInput");
      const typeEl = document.getElementById("supTypeSelect");
      const scanBtn = document.getElementById("supScanBtn");
      const exportMdBtn = document.getElementById("supExportMdBtn");
      const exportJsonBtn = document.getElementById("supExportJsonBtn");
      const statusText = document.getElementById("supStatusText");
      const stagesRow = document.getElementById("supStagesRow");
      const shaBadge = document.getElementById("supShaBadge");
      const searchShell = document.getElementById("supSearchShell");
      const searchToggleBtn = document.getElementById("supSearchToggleBtn");
      const searchTargetPreview = document.getElementById("supSearchTargetPreview");
      const workspaceShell = document.getElementById("workspaceShell");
      const workspaceToggleBtn = document.getElementById("supWorkspaceToggleBtn");
      const openWorkspaceBtn = document.getElementById("supOpenWorkspaceBtn");
      const toolsSummaryBadge = document.getElementById("supToolsSummaryBadge");
      const kpiGrid = document.getElementById("supKpiGrid");
      const dossierCards = document.getElementById("supDossierCards");
      const truthCards = document.getElementById("supTruthCards");
      const timelineCards = document.getElementById("supTimelineCards");
      const graphSvg = document.getElementById("supGraphSvg");
      const factsSummary = document.getElementById("supFactsSummary");
      const neuralSvg = document.getElementById("supNeuralSvg");
      const neuralCards = document.getElementById("supNeuralCards");
      const exifInput = document.getElementById("supExifInput");
      const exifResult = document.getElementById("supExifResult");
      const keyProviderEl = document.getElementById("supKeyProvider");
      const keyValueEl = document.getElementById("supKeyValue");
      const saveKeyBtn = document.getElementById("supSaveKeyBtn");
      const keysListEl = document.getElementById("supKeysList");
      const refreshCasesBtn = document.getElementById("supRefreshCasesBtn");
      const casesListEl = document.getElementById("supCasesList");
      const enginesListEl = document.getElementById("supEnginesList");
      const engineCountBadge = document.getElementById("supEngineCountBadge");
      const toastEl = document.getElementById("supToast");
      const paletteToggleBtn = document.getElementById("aiddPaletteToggleBtn");
      const PALETTE_STORAGE_KEY = "tepegoz_palette";
      const VALID_PALETTES = ["dark", "colorblind", "light"];
      const PALETTE_COLORS = {
        dark: {
          bg: "#0f121a",
          surface: "#131722",
          nodeBg: "#111827",
          centerBg: "#0f1f3a",
          text: "#e2e8f0",
          textStrong: "#f8fafc",
          muted: "#94a3b8",
          pillBg: "rgba(15, 18, 26, 0.94)",
          pillStroke: "rgba(148, 163, 184, 0.28)",
          legendBg: "rgba(19, 23, 34, 0.94)",
          legendStroke: "rgba(148, 163, 184, 0.20)",
          bad: "#ef4444",
          badFill: "rgba(239, 68, 68, 0.20)",
          badText: "#fecaca",
          high: "#f97316",
          highFill: "rgba(249, 115, 22, 0.18)",
          warn: "#eab308",
          warnFill: "rgba(234, 179, 8, 0.16)",
          ok: "#10b981",
          okFill: "rgba(16, 185, 129, 0.18)",
          okText: "#a7f3d0",
          info: "#38bdf8",
          infoFill: "rgba(56, 189, 248, 0.18)",
          teal: "#14b8a6",
          tealFill: "rgba(20, 184, 166, 0.18)",
          tealText: "#99f6e4",
          violet: "#a78bfa",
          violetFill: "rgba(167, 139, 250, 0.18)",
          gold: "#f59e0b",
          goldFill: "rgba(245, 158, 11, 0.18)",
          neutral: "#64748b",
          neutralFill: "rgba(148, 163, 184, 0.22)",
          sheenTopOpacity: "0.06",
          sheenBotOpacity: "0.14",
        },
        colorblind: {
          bg: "#12161e",
          surface: "#161b24",
          nodeBg: "#101828",
          centerBg: "#0b1c30",
          text: "#f1f5f9",
          textStrong: "#ffffff",
          muted: "#94a3b8",
          pillBg: "rgba(6, 10, 17, 0.94)",
          pillStroke: "rgba(148, 163, 184, 0.36)",
          legendBg: "rgba(11, 17, 29, 0.92)",
          legendStroke: "rgba(148, 163, 184, 0.26)",
          bad: "#e11d74",
          badFill: "rgba(225, 29, 116, 0.22)",
          badText: "#fbcfe8",
          high: "#e69f00",
          highFill: "rgba(230, 159, 0, 0.20)",
          warn: "#f0e442",
          warnFill: "rgba(240, 228, 66, 0.16)",
          ok: "#009e73",
          okFill: "rgba(0, 158, 115, 0.22)",
          okText: "#99f6e4",
          info: "#56b4e9",
          infoFill: "rgba(86, 180, 233, 0.20)",
          teal: "#00b4d8",
          tealFill: "rgba(0, 180, 216, 0.20)",
          tealText: "#a5f3fc",
          violet: "#cc79a7",
          violetFill: "rgba(204, 121, 167, 0.20)",
          gold: "#e69f00",
          goldFill: "rgba(230, 159, 0, 0.18)",
          neutral: "#64748b",
          neutralFill: "rgba(148, 163, 184, 0.24)",
          sheenTopOpacity: "0.06",
          sheenBotOpacity: "0.14",
        },
        light: {
          bg: "#f8fafc",
          surface: "#ffffff",
          nodeBg: "#ffffff",
          centerBg: "#eff6ff",
          text: "#0f172a",
          textStrong: "#0f172a",
          muted: "#475569",
          pillBg: "rgba(255, 255, 255, 0.97)",
          pillStroke: "rgba(148, 163, 184, 0.45)",
          legendBg: "rgba(255, 255, 255, 0.96)",
          legendStroke: "rgba(148, 163, 184, 0.38)",
          bad: "#dc2626",
          badFill: "#fef2f2",
          badText: "#991b1b",
          high: "#ea580c",
          highFill: "#fff7ed",
          warn: "#ca8a04",
          warnFill: "#fefce8",
          ok: "#059669",
          okFill: "#ecfdf5",
          okText: "#065f46",
          info: "#0284c7",
          infoFill: "#f0f9ff",
          teal: "#0d9488",
          tealFill: "#f0fdfa",
          tealText: "#115e59",
          violet: "#7c3aed",
          violetFill: "#f5f3ff",
          gold: "#d97706",
          goldFill: "#fffbeb",
          neutral: "#64748b",
          neutralFill: "#e2e8f0",
          sheenTopOpacity: "0.02",
          sheenBotOpacity: "0.03",
        },
      };

      function getActivePalette() {
        const cur = (document.documentElement.getAttribute("data-tepegoz-palette") || "dark").toLowerCase();
        return VALID_PALETTES.includes(cur) ? cur : "dark";
      }

      function getPaletteColors() {
        return PALETTE_COLORS[getActivePalette()] || PALETTE_COLORS.dark;
      }

      function updatePaletteButtonLabel() {
        if (!paletteToggleBtn) return;
        const p = getActivePalette();
        const isEn = typeof currentAiddLang !== "undefined" && currentAiddLang === "en";
        const labelsTr = { dark: "Palet: Koyu", colorblind: "Palet: Renk Körü", light: "Palet: Aydınlık" };
        const labelsEn = { dark: "Palette: Dark", colorblind: "Palette: Colorblind", light: "Palette: Light" };
        paletteToggleBtn.textContent = (isEn ? labelsEn : labelsTr)[p] || labelsTr.dark;
        paletteToggleBtn.setAttribute("aria-label", isEn ? "Switch color palette" : "Renk paletini değiştir");
      }

      function applyPalette(name, opts = {}) {
        const next = VALID_PALETTES.includes(name) ? name : "dark";
        document.documentElement.setAttribute("data-tepegoz-palette", next);
        try { localStorage.setItem(PALETTE_STORAGE_KEY, next); } catch {}
        updatePaletteButtonLabel();
        if (opts.reRender) {
          if (currentResult) {
            renderGraph(currentResult);
            renderNeural(currentResult);
            renderTimeline(currentResult);
          }
          if (typeof currentAiddDossier !== "undefined" && currentAiddDossier && typeof renderAiddUboTree === "function") {
            renderAiddUboTree(currentAiddDossier.ubo, currentAiddDossier);
          }
          if (typeof currentCryptoResult !== "undefined" && currentCryptoResult && typeof renderCryptoFlowDomSvg === "function") {
            renderCryptoFlowDomSvg(currentCryptoResult);
          }
          if (typeof currentRegistryUboResult !== "undefined" && currentRegistryUboResult && typeof renderRegistryHierarchyDomSvg === "function") {
            renderRegistryHierarchyDomSvg(currentRegistryUboResult);
          }
          if (typeof lastUniversalUboOpts !== "undefined" && lastUniversalUboOpts && typeof renderUniversalUboDiagram === "function") {
            renderUniversalUboDiagram(lastUniversalUboOpts);
          }
        }
      }

      paletteToggleBtn?.addEventListener("click", () => {
        const cur = getActivePalette();
        const idx = VALID_PALETTES.indexOf(cur);
        const next = VALID_PALETTES[(idx + 1) % VALID_PALETTES.length];
        applyPalette(next, { reRender: true });
        const isEn = typeof currentAiddLang !== "undefined" && currentAiddLang === "en";
        const msgMap = isEn
          ? { dark: "Midnight Slate (Dark) palette active.", colorblind: "Okabe-Ito Colorblind-safe palette active.", light: "High-Contrast Light palette active." }
          : { dark: "Gece Koyu (Varsayılan) paleti etkinleştirildi.", colorblind: "Renk Körü Dostu (Okabe-Ito) paleti etkinleştirildi.", light: "Aydınlık Yüksek Kontrast paleti etkinleştirildi." };
        showToast(msgMap[next], "info");
      });

      const SURFACE = (document.documentElement.getAttribute("data-tepegoz-surface") || "all").toLowerCase();
      const ISOLATED = document.documentElement.getAttribute("data-tepegoz-isolated") === "1";
      const DEFAULT_SURFACE_TAB = SURFACE === "kyc" ? "aidd" : "dossier";
      const ACTIVE_TAB_STORAGE_KEY = SURFACE === "all" ? "tepegoz_active_tab" : ("tepegoz_active_tab_" + SURFACE);
      const CALM_MODE_STORAGE_KEY = SURFACE === "all" ? "tepegoz_calm_mode" : ("tepegoz_calm_mode_" + SURFACE);
      const SURFACE_ALLOWED_TABS = SURFACE === "kyc"
        ? new Set(["aidd", "tools"])
        : (SURFACE === "osint" ? new Set(["dossier", "truth", "timeline", "graph", "neural", "tools"]) : new Set(["dossier", "truth", "timeline", "graph", "neural", "aidd", "tools"]));

      const navSurfaceKycEl = document.getElementById("navSurfaceKyc");
      const navSurfaceOsintEl = document.getElementById("navSurfaceOsint");
      if (navSurfaceKycEl) navSurfaceKycEl.classList.toggle("active", SURFACE === "kyc");
      if (navSurfaceOsintEl) navSurfaceOsintEl.classList.toggle("active", SURFACE === "osint");

      let currentResult = null;
      let currentSha = "";
      let activeToken = 0;
      let activeMainTab = DEFAULT_SURFACE_TAB;
      let advancedAiddLoaded = false;
      let searchUserOverride = null;

      function apiHeaders(extra = {}) {
        const h = { ...extra };
        try {
          const pin = (localStorage.getItem("argus_mobile_pin") || "").trim();
          if (pin) h["X-Argus-Token"] = pin;
        } catch {}
        return h;
      }

      let toastTimer = null;
      function showToast(msg, tone = "info") {
        if (!toastEl) return;
        const cleanTone = tone === "ok" || tone === "warn" || tone === "bad" ? tone : "info";
        toastEl.textContent = String(msg || "");
        toastEl.className = "toast visible " + cleanTone;
        if (toastTimer) clearTimeout(toastTimer);
        toastTimer = setTimeout(() => {
          toastEl.className = "toast";
        }, 3400);
      }

      function isSafeHttpUrl(raw) {
        try {
          const u = new URL(String(raw || ""));
          return u.protocol === "https:" || u.protocol === "http:";
        } catch {
          return false;
        }
      }

      function setCalmMode(isCalm) {
        if (!workspaceShell) return;
        const calm = Boolean(isCalm);
        workspaceShell.classList.toggle("calm-mode", calm);
        try { localStorage.setItem(CALM_MODE_STORAGE_KEY, calm ? "1" : "0"); } catch {}
        if (workspaceToggleBtn) {
          const isEn = currentAiddLang === "en";
          workspaceToggleBtn.textContent = calm
            ? (isEn ? "Advanced" : "Gelişmiş")
            : (isEn ? "Simple" : "Sade");
        }
        if (!calm && typeof ensureAdvancedAiddLoaded === "function") {
          ensureAdvancedAiddLoaded();
        }
        if (!calm && !SURFACE_ALLOWED_TABS.has(activeMainTab)) {
          switchTab(DEFAULT_SURFACE_TAB);
          return;
        }
        syncSearchShellState();
      }

      const OSINT_TABS = new Set(["dossier", "truth", "timeline", "graph", "neural"]);
      function syncSearchShellState() {
        if (!searchShell) return;
        const isOsintTab = SURFACE !== "kyc" && OSINT_TABS.has(activeMainTab);
        searchShell.classList.toggle("hidden", !isOsintTab);
        const collapsed = searchUserOverride !== null ? searchUserOverride : false;
        searchShell.classList.toggle("collapsed", collapsed);
        if (searchToggleBtn) {
          searchToggleBtn.textContent = collapsed ? (currentAiddLang === "en" ? "Expand" : "Aç") : (currentAiddLang === "en" ? "Collapse" : "Daralt");
          searchToggleBtn.setAttribute("aria-expanded", collapsed ? "false" : "true");
        }
        if (searchTargetPreview) {
          const curTarget = String(inputEl?.value || "").trim();
          if (collapsed && curTarget) {
            searchTargetPreview.textContent = curTarget.slice(0, 42);
            searchTargetPreview.classList.remove("hidden");
          } else {
            searchTargetPreview.classList.add("hidden");
          }
        }
      }

      const VALID_TABS = new Set(["dossier", "truth", "timeline", "graph", "neural", "aidd", "tools"]);
      function switchTab(tabName) {
        if (!VALID_TABS.has(tabName) || !SURFACE_ALLOWED_TABS.has(tabName)) tabName = DEFAULT_SURFACE_TAB;
        activeMainTab = tabName;
        searchUserOverride = null;
        try { localStorage.setItem(ACTIVE_TAB_STORAGE_KEY, tabName); } catch {}
        document.querySelectorAll(".tab-btn[data-tab]").forEach((b) => {
          const isMatch = b.getAttribute("data-tab") === tabName;
          b.classList.toggle("active", isMatch);
          b.setAttribute("aria-selected", isMatch ? "true" : "false");
        });
        const map = {
          dossier: "paneDossier",
          truth: "paneTruth",
          timeline: "paneTimeline",
          graph: "paneGraph",
          neural: "paneNeural",
          aidd: "paneAidd",
          tools: "paneTools",
        };
        Object.entries(map).forEach(([k, id]) => {
          const el = document.getElementById(id);
          if (el) el.classList.toggle("active", k === tabName);
        });
        syncSearchShellState();
      }

      workspaceToggleBtn?.addEventListener("click", () => {
        const isCurrentlyCalm = workspaceShell?.classList.contains("calm-mode");
        setCalmMode(!isCurrentlyCalm);
        if (isCurrentlyCalm && !SURFACE_ALLOWED_TABS.has(activeMainTab)) {
          switchTab(DEFAULT_SURFACE_TAB);
        }
      });
      openWorkspaceBtn?.addEventListener("click", () => {
        setCalmMode(false);
        switchTab(SURFACE === "osint" ? "dossier" : "aidd");
      });

      searchToggleBtn?.addEventListener("click", () => {
        const currentlyCollapsed = searchShell?.classList.contains("collapsed");
        searchUserOverride = !currentlyCollapsed;
        syncSearchShellState();
      });

      document.querySelectorAll(".tab-btn[data-tab]").forEach((b) => {
        b.addEventListener("click", () => {
          setCalmMode(false);
          switchTab(b.getAttribute("data-tab"));
        });
      });
      document.getElementById("supBtnOpenToolsTab")?.addEventListener("click", () => {
        setCalmMode(false);
        switchTab("tools");
      });

      function createSvgDefs(svg, prefix) {
        const pal = getPaletteColors();
        const defs = document.createElementNS(SVG_NS, "defs");
        const markers = [
          { id: prefix + "ArrowNormal", color: pal.info },
          { id: prefix + "ArrowBlocked", color: pal.bad },
          { id: prefix + "ArrowInferred", color: pal.violet },
          { id: prefix + "ArrowWarn", color: pal.gold },
          { id: prefix + "ArrowMuted", color: pal.neutral },
        ];
        for (const m of markers) {
          const mk = document.createElementNS(SVG_NS, "marker");
          mk.setAttribute("id", m.id);
          mk.setAttribute("viewBox", "0 0 10 10");
          mk.setAttribute("refX", "8");
          mk.setAttribute("refY", "5");
          mk.setAttribute("markerWidth", "6");
          mk.setAttribute("markerHeight", "6");
          mk.setAttribute("orient", "auto-start-reverse");
          const path = document.createElementNS(SVG_NS, "path");
          path.setAttribute("d", "M 0 1.5 L 9 5 L 0 8.5 z");
          path.setAttribute("fill", m.color);
          mk.appendChild(path);
          defs.appendChild(mk);
        }
        const grad = document.createElementNS(SVG_NS, "linearGradient");
        grad.setAttribute("id", prefix + "NodeSheen");
        grad.setAttribute("x1", "0");
        grad.setAttribute("y1", "0");
        grad.setAttribute("x2", "0");
        grad.setAttribute("y2", "1");
        const s1 = document.createElementNS(SVG_NS, "stop");
        s1.setAttribute("offset", "0%");
        s1.setAttribute("stop-color", "#ffffff");
        s1.setAttribute("stop-opacity", pal.sheenTopOpacity);
        const s2 = document.createElementNS(SVG_NS, "stop");
        s2.setAttribute("offset", "100%");
        s2.setAttribute("stop-color", "#000000");
        s2.setAttribute("stop-opacity", pal.sheenBotOpacity);
        grad.appendChild(s1);
        grad.appendChild(s2);
        defs.appendChild(grad);
        svg.appendChild(defs);
      }

      function createCard(title, badgeText, lines = [], badgeCls = "badge") {
        const card = document.createElement("div");
        card.className = "card";
        const head = document.createElement("div");
        head.className = "card-head";
        const t = document.createElement("span");
        t.textContent = title;
        head.appendChild(t);
        if (badgeText) {
          const b = document.createElement("span");
          b.className = badgeCls;
          b.textContent = badgeText;
          head.appendChild(b);
        }
        card.appendChild(head);
        const list = document.createElement("div");
        list.className = "kv-list";
        for (const ln of lines) {
          if (!ln) continue;
          const row = document.createElement("div");
          row.textContent = ln;
          list.appendChild(row);
        }
        card.appendChild(list);
        return card;
      }

      function renderStages(stages, status) {
        stagesRow.textContent = "";
        if (!stages || typeof stages !== "object") {
          stagesRow.classList.add("hidden");
          stagesRow.style.display = "none";
          return;
        }
        stagesRow.classList.remove("hidden");
        stagesRow.style.display = "flex";
        const names = {
          base: "Temel API", phone: "Telefon", phone_deep: "PhoneInfoga+Ignorant",
          hudsonrock: "HudsonRock", leakcheck: "LeakCheck",
          ahmia: "Ahmia .onion", dorks: "Web Dork", exa_dorks: "Exa Dork", ghunt: "GHunt+ICS",
          mosint: "Mosint", holehe: "Holehe 120+", blackbird: "Blackbird", socialscan: "SocialScan",
          subfinder_httpx: "Subfinder/HTTPX", corp_recon: "Kurumsal Keşif", domain_arsenal: "DNSX/TLSX/GAU/ASN", web_check: "Web-Check",
          pro_intel: "Pro API", maigret: "Maigret 200", sherlock: "Sherlock",
          social_analyzer: "SocialAnalyzer", deep_scrape: "2.Katman Kazıma",
          avatar_hash: "Avatar pHash", wayback_cdx: "Wayback CDX",
        };
        const lbl = document.createElement("span");
        lbl.className = "muted-xs";
        lbl.textContent = status === "done" ? "Tamamlandı:" : "Canlı Akış:";
        stagesRow.appendChild(lbl);
        for (const [k, st] of Object.entries(stages)) {
          if (st === "skipped") continue;
          const sp = document.createElement("span");
          sp.className = st === "done" ? "badge ok" : st === "running" ? "badge warn" : st === "error" ? "badge bad" : "badge";
          sp.textContent = `${st === "done" ? "✓" : st === "running" ? "" : st === "error" ? "✕" : "•"} ${names[k] || k}`;
          stagesRow.appendChild(sp);
        }
      }

      function appendPivotChips(parent, label, items, forceType = "") {
        const clean = Array.isArray(items) ? items.filter(Boolean) : [];
        if (!clean.length) return;
        const row = document.createElement("div");
        row.className = "row mt-xs";
        if (label) {
          const sp = document.createElement("span");
          sp.className = "muted-xs";
          sp.textContent = label;
          row.appendChild(sp);
        }
        for (const val of clean.slice(0, 8)) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "chip";
          btn.textContent = `${val} ↗`;
          btn.addEventListener("click", () => runSupremeScan(val, forceType));
          row.appendChild(btn);
        }
        parent.appendChild(row);
      }

      function appendLinkPills(card, items, borderColor, limit = 24) {
        if (!Array.isArray(items) || !items.length) return;
        const row = document.createElement("div");
        row.className = "row";
        for (const it of items.slice(0, limit)) {
          const txt = `${it.platform}${it.label && it.label !== it.platform ? " (" + it.label + ")" : ""}`;
          if (isSafeHttpUrl(it.url)) {
            const a = document.createElement("a");
            a.href = it.url;
            a.target = "_blank";
            a.rel = "noopener noreferrer";
            a.className = "badge";
            a.style.borderColor = borderColor;
            a.textContent = txt;
            a.title = [it.source, it.reason, it.detail].filter(Boolean).join(" · ");
            row.appendChild(a);
          } else {
            const s = document.createElement("span");
            s.className = "badge";
            s.style.borderColor = borderColor;
            s.textContent = txt;
            s.title = [it.source, it.reason, it.detail].filter(Boolean).join(" · ");
            row.appendChild(s);
          }
        }
        card.appendChild(row);
      }

      function buildCircadianSvg(temporal) {
        const pal = getPaletteColors();
        const hours = Array.isArray(temporal?.hourlyUtc) ? temporal.hourlyUtc : [];
        const maxVal = Math.max(1, ...hours.map((v) => Number(v) || 0));
        const svg = document.createElementNS(SVG_NS, "svg");
        svg.setAttribute("viewBox", "0 0 360 96");
        svg.style.cssText = "width:100%;height:96px;display:block;background:var(--bg-2);border:1px solid var(--border);border-radius:8px;";
        const slot = 336 / 24;
        for (let h = 0; h < 24; h++) {
          const val = Number(hours[h]) || 0;
          const bh = val > 0 ? Math.max(4, Math.round((val / maxVal) * 58)) : 2;
          const x = 12 + h * slot;
          const rect = document.createElementNS(SVG_NS, "rect");
          rect.setAttribute("x", x.toFixed(1));
          rect.setAttribute("y", String(70 - bh));
          rect.setAttribute("width", String(Math.max(4, slot - 3).toFixed(1)));
          rect.setAttribute("height", String(bh));
          rect.setAttribute("rx", "2");
          rect.setAttribute("fill", Number(temporal?.peakHourUtc) === h && val > 0 ? pal.info : val > 0 ? pal.violet : pal.neutralFill);
          const title = document.createElementNS(SVG_NS, "title");
          title.textContent = `${String(h).padStart(2, "0")}:00 UTC: ${val}`;
          rect.appendChild(title);
          svg.appendChild(rect);
          if (h % 6 === 0 || h === 23) {
            const lbl = document.createElementNS(SVG_NS, "text");
            lbl.setAttribute("x", (x + slot / 2 - 1.5).toFixed(1));
            lbl.setAttribute("y", "87");
            lbl.setAttribute("text-anchor", "middle");
            lbl.setAttribute("fill", pal.muted);
            lbl.setAttribute("font-size", "9");
            lbl.setAttribute("font-family", "monospace");
            lbl.textContent = String(h).padStart(2, "0");
            svg.appendChild(lbl);
          }
        }
        return svg;
      }

      function renderDossier(res) {
        kpiGrid.textContent = "";
        dossierCards.textContent = "";
        const dos = res.dossier || {};
        const tb = res.truthBuckets || { verified: [], probable: [], collision: [] };
        const prof = res.profile || {};
        const dwCount = Number(dos.darkwebCount ?? 0);
        const kpis = [
          ["Doğrulanmış Bulgu", String(tb.verified?.length ?? 0), "ok"],
          ["Olası Bağlı Profil", String(tb.probable?.length ?? 0), (tb.probable?.length || 0) > 0 ? "warn" : ""],
          ["İsim Çakışması (Ayrılan)", String(tb.collision?.length ?? 0), ""],
          ["Darknet / İhlal İzi", String(dwCount), dwCount > 0 ? "bad" : "ok"],
          ["Sinir Ağı Arketipi", prof.archetype ? `${prof.archetype} (%${prof.confidencePct ?? 0})` : "-", "info"],
        ];
        for (const [lbl, val, tone] of kpis) {
          const box = document.createElement("div");
          box.className = "kpi" + (tone ? " " + tone : "");
          const lEl = document.createElement("div");
          lEl.className = "kpi-lbl";
          lEl.textContent = lbl;
          const vEl = document.createElement("div");
          vEl.className = "kpi-val";
          vEl.style.fontSize = val.length > 12 ? "14px" : "20px";
          vEl.textContent = val;
          box.appendChild(lEl);
          box.appendChild(vEl);
          kpiGrid.appendChild(box);
        }

        const execCard = createCard(
          "Dedektif Özeti & Yönlendirme",
          dos.confidenceLabel || "ANALİZ",
          [
            dos.headline || `${res.target} (${res.type})`,
            dos.verifiedSummary ? `Doğrulanan: ${dos.verifiedSummary}` : "",
            dos.probableSummary ? `Olası Profiller: ${dos.probableSummary}` : "",
            dos.darkwebSummary ? `Darknet & Sızıntı: ${dos.darkwebSummary}` : "",
            ...(Array.isArray(dos.limitations) ? dos.limitations.map((l) => `Sınır: ${l}`) : []),
          ].filter(Boolean),
          "badge cyan"
        );
        if (Array.isArray(dos.recommendedPivots) && dos.recommendedPivots.length) {
          appendPivotChips(execCard, "Önerilen Pivot:", dos.recommendedPivots.map((p) => p.value));
        }
        dossierCards.appendChild(execCard);

        const alertCard = createCard("Adli OPSEC Alarmları", `${(dos.opsecAlerts || []).length} uyarı`, [], "badge warn");
        for (const al of dos.opsecAlerts || []) {
          const box = document.createElement("div");
          box.className = `alert-box ${al.severity || "LOW"}`;
          const strong = document.createElement("div");
          strong.className = "fw-700";
          strong.textContent = `[${al.severity || "BİLGİ"}] ${al.title}`;
          const desc = document.createElement("div");
          desc.className = "alert-desc";
          desc.textContent = al.detail || "";
          box.appendChild(strong);
          box.appendChild(desc);
          alertCard.appendChild(box);
        }
        dossierCards.appendChild(alertCard);

        const hopLines = Array.isArray(dos.secondHopDiscoveries) ? [...dos.secondHopDiscoveries] : [];
        for (const m of Array.isArray(dos.avatarCorrelations) ? dos.avatarCorrelations : []) {
          hopLines.push(`Görsel Avatar Eşleşmesi: ${m.siteA} ↔ ${m.siteB} (%${m.similarityPct} pHash benzerliği, dist=${m.distance})`);
        }
        if (res.data?.deepScan?.phone?.ok) {
          const ph = res.data.deepScan.phone;
          hopLines.push(`Telefon: ${ph.international || ph.e164} · Bölge=${ph.location || ph.regionCode} · Operatör=${ph.carrier || "-"} · Tip=${ph.numberType}`);
        }
        for (const ig of res.data?.deepScan?.phone_deep?.ignorantHits || []) {
          hopLines.push(`Ignorant Telefon: ${ig}`);
        }
        for (const pl of (res.data?.deepScan?.phone_deep?.phoneinfogaLines || []).slice(0, 6)) {
          hopLines.push(`PhoneInfoga: ${pl}`);
        }
        const hopCard = createCard(
          "2. Katman Keşifler & Avatar Korelasyonu",
          `${hopLines.length} iz`,
          hopLines.length ? hopLines : ["2. katman sayfa kazıma veya avatar pHash eşleşmesi henüz tetiklenmedi."],
          "badge violet"
        );
        appendPivotChips(hopCard, "Keşfedilen E-posta:", res.data?.deepScan?.deep_scrape?.discoveredEmails || res.profile?.identity?.discoveredEmails, "email");
        appendPivotChips(hopCard, "Keşfedilen Domain:", res.data?.deepScan?.deep_scrape?.discoveredDomains || res.profile?.identity?.linkedDomains, "domain");
        dossierCards.appendChild(hopCard);

        const da = res.data?.deepScan?.domain_arsenal;
        if (da && (da.dnsxRecords?.length || da.tls || da.asnMap?.length || da.cdnCheck?.length || da.gauUrls?.length)) {
          const daLines = [];
          if (da.tls?.cn || da.tls?.san?.length) {
            daLines.push(`TLSX: CN=${da.tls.cn || "-"} · SAN=${(da.tls.san || []).length} · Org=${(da.tls.org || []).join(", ") || "-"} · JARM=${da.tls.jarm || "-"}`);
          }
          for (const a of da.asnMap || []) {
            daLines.push(`ASNMap: AS${a.asn || "?"} (${a.org || "-"}, ${a.country || "-"}) ${(a.cidr || []).join(", ")}`);
          }
          for (const c of da.cdnCheck || []) {
            daLines.push(`CDNCheck: ${c.ip || "-"} · CDN=${c.cdnName || "-"} · WAF=${c.wafName || "-"} · Cloud=${c.cloudName || "-"}`);
          }
          for (const r of (da.dnsxRecords || []).slice(0, 8)) {
            daLines.push(`DNSX: ${r.host} -> ${(r.a || []).join(", ") || (r.cname || []).join(", ") || "-"}${r.cdn ? " [" + r.cdn + "]" : ""}`);
          }
          for (const g of (da.gauUrls || []).slice(0, 8)) {
            daLines.push(`GAU: ${g}`);
          }
          dossierCards.appendChild(createCard(
            "Domain Cephaneliği (DNSX · TLSX · ASN · CDN · GAU)",
            `${daLines.length} kayıt`,
            daLines,
            "badge cyan"
          ));
        }

        const cr = res.data?.deepScan?.corp_recon;
        if (cr?.ok) {
          const dnsI = cr.dns_intel || {};
          const crLines = [
            `Domain: ${cr.domain || "-"} · Araçlar: ${(cr.tools_used || []).join(", ") || "pasif"}${cr.durationMs ? " (" + cr.durationMs + "ms)" : ""}`,
            `Özet: ${(cr.emails || []).length} e-posta · ${(cr.subdomains || []).length} alt alan adı · ${(cr.hosts || []).length} aktif host · ${(cr.ips || []).length} IP`,
            `DNS/E-posta: MX=${(dnsI.mx || []).length} · SPF=${(dnsI.spf || []).length ? "Var" : "Yok"} · DMARC=${(dnsI.dmarc || []).length ? "Var" : "Yok"} · Sağlayıcı=${(dnsI.txt_providers || []).join(", ") || "-"}`,
          ];
          for (const h of (cr.hosts || []).slice(0, 8)) {
            const techStr = Array.isArray(h.tech) && h.tech.length ? ` [${h.tech.slice(0, 3).join(", ")}]` : "";
            crLines.push(`Host: ${h.url || h.host} · HTTP ${h.statusCode || "-"} ${h.title ? "· " + h.title : ""}${techStr}`.trim());
          }
          for (const mx of (dnsI.mx || []).slice(0, 4)) {
            crLines.push(`MX: ${mx}`);
          }
          for (const note of (cr.notes || []).slice(0, 4)) {
            crLines.push(`Not: ${note}`);
          }
          const crCard = createCard(
            "Kurumsal OSINT Keşfi (CorpRecon)",
            `${(cr.emails || []).length} e-posta / ${(cr.subdomains || []).length} sub`,
            crLines,
            "badge cyan"
          );
          appendPivotChips(crCard, "Kurumsal E-postalar:", cr.emails, "email");
          appendPivotChips(crCard, "Alt Alan Adları:", cr.subdomains, "domain");
          dossierCards.appendChild(crCard);
        }

        const wc = res.data?.deepScan?.web_check;
        if (wc?.ok) {
          const wcLines = [
            `HTTP ${wc.statusCode} (${wc.securityGrade || "-"}) · Server=${wc.server || "-"} · PoweredBy=${wc.poweredBy || "-"}`,
            `Mevcut Başlıklar (${(wc.presentHeaders || []).length}): ${(wc.presentHeaders || []).join(", ") || "Yok"}`,
            `Eksik Başlıklar (${(wc.missingHeaders || []).length}): ${(wc.missingHeaders || []).join(", ") || "Yok"}`,
            `security.txt=${wc.securityTxtFound ? "Var" : "Yok"} · Çerez=${wc.cookiesPresent ? "Var" : "Yok"}`,
            ...(wc.robotsDisallow || []).slice(0, 6).map((l) => `robots.txt: ${l}`),
          ];
          dossierCards.appendChild(createCard(
            "Web-Check Güvenlik Başlıkları & Keşif",
            `Not: ${wc.securityGrade || "-"}`,
            wcLines,
            wc.securityGrade === "A" || wc.securityGrade === "B" ? "badge ok" : "badge warn"
          ));
        }
      }

      function renderTruthBuckets(res) {
        truthCards.textContent = "";
        const tb = res.truthBuckets || { verified: [], probable: [], collision: [] };
        const deep = res.data?.deepScan || {};

        const vCard = createCard(
          "Doğrulanmış Hesaplar & Kayıtlar",
          `${tb.verified.length} BULGU`,
          tb.verified.length
            ? tb.verified.slice(0, 10).map((v) => `${v.source} · ${v.platform}: ${v.detail || v.label}`)
            : ["Doğrulanmış e-posta/altyapı kaydı bulunamadı."],
          "badge ok"
        );
        appendLinkPills(vCard, tb.verified, "rgba(34,197,94,0.55)", 30);
        truthCards.appendChild(vCard);

        const pCard = createCard(
          "Olası Bağlı Profiller (Maigret / Sherlock / Dork)",
          `${tb.probable.length} PROFİL`,
          tb.probable.length
            ? tb.probable.slice(0, 10).map((p) => `${p.source} · ${p.platform}: ${p.detail || p.label}${p.reason ? " (" + p.reason + ")" : ""}`)
            : ["Aday kullanıcı adlarında profil eşleşmesi bulunamadı."],
          "badge warn"
        );
        appendLinkPills(pCard, tb.probable, "rgba(245,158,11,0.55)", 30);
        truthCards.appendChild(pCard);

        const cCard = createCard(
          "İsim Çakışması / Ayrı Kişi Olabilir",
          `${tb.collision.length} AYRIŞTIRILDI`,
          tb.collision.length
            ? tb.collision.slice(0, 8).map((c) => `${c.platform}: ${c.reason || c.label}`)
            : ["Çelişkili isim barındıran profil tespit edilmedi."],
          "badge"
        );
        appendLinkPills(cCard, tb.collision, "rgba(148,163,184,0.45)", 20);
        truthCards.appendChild(cCard);

        const dwLines = [];
        for (const a of deep.ahmia?.items || []) dwLines.push(`[Ahmia .onion] ${a.title} -> ${a.onion}`);
        for (const s of deep.hudsonrock?.stealers || []) dwLines.push(`[Infostealer] ${s.computerName || s.ip} (${s.dateCompromised || "-"})`);
        for (const pg of deep.deep_scrape?.pages || []) dwLines.push(`[Kazınan ${pg.site}] ${pg.title || pg.url} — ${pg.description || ""}`);
        truthCards.appendChild(createCard(
          "Darknet (.onion) & 2. Katman Sayfa Özetleri",
          `${dwLines.length} kayıt`,
          dwLines.length ? dwLines : ["Darknet eşleşmesi veya kazınan sayfa açıklaması yok."],
          "badge bad"
        ));
      }

      function renderTimeline(res) {
        timelineCards.textContent = "";
        const dos = res.dossier || {};
        const cal = dos.calendarSummary;
        if (cal) {
          const calCard = createCard(
            "Google Açık Takvim Adli Özeti (ICS)",
            `${cal.eventCount} ETKİNLİK`,
            [
              `Saat Dilimi: ${cal.timezone || "-"} · Tarih Aralığı: ${cal.earliestDate || "?"} → ${cal.latestDate || "?"}`,
              ...(cal.locations || []).slice(0, 6).map((l) => `Konum: ${l.location} (${l.count} kez)`),
              ...(cal.sampleEvents || []).slice(0, 8).map((e) => `• [${e.start}] ${e.summary}${e.location ? " @ " + e.location : ""}`),
            ],
            "badge bad"
          );
          appendPivotChips(calCard, "Katılımcı E-postalar:", cal.attendeeEmails, "email");
          timelineCards.appendChild(calCard);
        }

        const temp = res.profile?.temporal || res.data?.activity;
        if (temp && Array.isArray(temp.hourlyUtc) && temp.hourlyUtc.some((n) => n > 0)) {
          const cCard = createCard(
            "24-Saat Sirkadiyen Aktivite (UTC)",
            `${temp.totalEvents || temp.hourlyUtc.reduce((a, b) => a + b, 0)} olay`,
            [`Yoğun Pencere: ${temp.activeWindowUtc || "-"} · Tahmini Saat Dilimi: ${temp.estimatedUtcOffset || "-"} · Hafta içi %${temp.weekdayPct ?? 0}`],
            "badge cyan"
          );
          cCard.appendChild(buildCircadianSvg(temp));
          timelineCards.appendChild(cCard);
        }

        const wb = Array.isArray(dos.waybackSnapshots) ? dos.waybackSnapshots : [];
        const wbCard = createCard(
          "Wayback Machine CDX Arşivi",
          `${wb.length} anlık görüntü`,
          wb.length ? wb.map((s) => `[${s.timestamp}] HTTP ${s.statusCode} · ${s.original}`) : ["Hedefe veya keşfedilen URL'lere ait Wayback kaydı bulunamadı."],
          "badge violet"
        );
        for (const s of wb.slice(0, 6)) {
          if (isSafeHttpUrl(s.archiveUrl)) {
            const a = document.createElement("a");
            a.href = s.archiveUrl; a.target = "_blank"; a.rel = "noopener noreferrer";
            a.textContent = `${s.timestamp} -> ${s.original}`;
            a.style.fontSize = "11px";
            wbCard.appendChild(a);
          }
        }
        timelineCards.appendChild(wbCard);
      }

      function renderGraph(res) {
        const pal = getPaletteColors();
        graphSvg.textContent = "";
        factsSummary.textContent = "";
        const assets = Array.isArray(res.assets) ? res.assets : [];
        const facts = Array.isArray(res.facts) ? res.facts : [];
        const cx = 420, cy = 215;
        const centerG = document.createElementNS(SVG_NS, "g");
        const cCirc = document.createElementNS(SVG_NS, "circle");
        cCirc.setAttribute("cx", String(cx)); cCirc.setAttribute("cy", String(cy)); cCirc.setAttribute("r", "34");
        cCirc.setAttribute("fill", pal.centerBg); cCirc.setAttribute("stroke", pal.info); cCirc.setAttribute("stroke-width", "2.4");
        const cTxt = document.createElementNS(SVG_NS, "text");
        cTxt.setAttribute("x", String(cx)); cTxt.setAttribute("y", String(cy + 4)); cTxt.setAttribute("text-anchor", "middle");
        cTxt.setAttribute("fill", pal.textStrong); cTxt.setAttribute("font-size", "11"); cTxt.setAttribute("font-weight", "700");
        cTxt.textContent = String(res.target || "HEDEF").slice(0, 20);
        centerG.appendChild(cCirc); centerG.appendChild(cTxt); graphSvg.appendChild(centerG);

        const shown = assets.slice(0, 24);
        const colorMap = { verified: pal.ok, ip: pal.info, domain: pal.info, subdomain: pal.violet, email: pal.gold, cve: pal.bad, darknet: pal.bad, profile: pal.violet };
        shown.forEach((a, i) => {
          const ang = (i / Math.max(1, shown.length)) * Math.PI * 2 - Math.PI / 2;
          const r = i % 2 === 0 ? 150 : 192;
          const nx = Math.round(cx + Math.cos(ang) * r * 1.45);
          const ny = Math.round(cy + Math.sin(ang) * r * 0.92);
          const col = colorMap[a.type] || pal.muted;
          const line = document.createElementNS(SVG_NS, "line");
          line.setAttribute("x1", String(cx)); line.setAttribute("y1", String(cy));
          line.setAttribute("x2", String(nx)); line.setAttribute("y2", String(ny));
          line.setAttribute("stroke", col); line.setAttribute("stroke-opacity", "0.4"); line.setAttribute("stroke-width", "1.4");
          graphSvg.appendChild(line);

          const ng = document.createElementNS(SVG_NS, "g");
          ng.style.cursor = a.pivotable ? "pointer" : "default";
          if (a.pivotable) {
            ng.addEventListener("click", () => runSupremeScan(a.value));
          }
          const circ = document.createElementNS(SVG_NS, "circle");
          circ.setAttribute("cx", String(nx)); circ.setAttribute("cy", String(ny)); circ.setAttribute("r", "15");
          circ.setAttribute("fill", pal.nodeBg); circ.setAttribute("stroke", col); circ.setAttribute("stroke-width", a.pivotable ? "2.2" : "1.4");
          const lbl = document.createElementNS(SVG_NS, "text");
          lbl.setAttribute("x", String(nx)); lbl.setAttribute("y", String(ny + 26)); lbl.setAttribute("text-anchor", "middle");
          lbl.setAttribute("fill", pal.text); lbl.setAttribute("font-size", "9.5");
          lbl.textContent = String(a.value || "").slice(0, 26);
          ng.appendChild(circ); ng.appendChild(lbl); graphSvg.appendChild(ng);
        });

        factsSummary.appendChild(createCard(
          "Toplanan Adli Bulgular",
          `${facts.length} satır`,
          facts.slice(0, 20).map((f) => `[${f.source}] ${f.text}`)
        ));
      }

      function renderNeural(res) {
        const pal = getPaletteColors();
        neuralSvg.textContent = "";
        neuralCards.textContent = "";
        const nn = res.neuralNetwork || res.profile?.neuralNetwork;
        const prof = res.profile;
        if (!nn) return;

        const inputs = Array.isArray(nn.inputLayer) ? nn.inputLayer : [];
        const hidden = Array.isArray(nn.hiddenLayer) ? nn.hiddenLayer : [];
        const outputs = Array.isArray(nn.outputLayer) ? nn.outputLayer : [];
        const pos = new Map();
        const layoutY = (idx, tot, pad) => tot <= 1 ? 210 : Math.round(pad + (idx * (420 - pad * 2)) / (tot - 1));
        inputs.forEach((n, i) => pos.set(n.id, { x: 112, y: layoutY(i, inputs.length, 34) }));
        hidden.forEach((n, i) => pos.set(n.id, { x: 392, y: layoutY(i, hidden.length, 24) }));
        outputs.forEach((n, i) => pos.set(n.id, { x: 678, y: layoutY(i, outputs.length, 44) }));

        for (const syn of Array.isArray(nn.synapses) ? nn.synapses : []) {
          const p1 = pos.get(syn.from), p2 = pos.get(syn.to);
          if (!p1 || !p2) continue;
          const line = document.createElementNS(SVG_NS, "line");
          line.setAttribute("x1", String(p1.x)); line.setAttribute("y1", String(p1.y));
          line.setAttribute("x2", String(p2.x)); line.setAttribute("y2", String(p2.y));
          line.setAttribute("stroke", Number(syn.weight) < 0 ? pal.bad : pal.info);
          line.setAttribute("stroke-opacity", "0.45");
          line.setAttribute("stroke-width", "1.3");
          neuralSvg.appendChild(line);
        }
        for (const n of inputs) {
          const p = pos.get(n.id);
          const pct = Math.round((Number(n.value) || 0) * 100);
          const rect = document.createElementNS(SVG_NS, "rect");
          rect.setAttribute("x", String(p.x - 98)); rect.setAttribute("y", String(p.y - 14));
          rect.setAttribute("width", "196"); rect.setAttribute("height", "28"); rect.setAttribute("rx", "7");
          rect.setAttribute("fill", pal.nodeBg); rect.setAttribute("stroke", pal.info);
          const t = document.createElementNS(SVG_NS, "text");
          t.setAttribute("x", String(p.x)); t.setAttribute("y", String(p.y + 4)); t.setAttribute("text-anchor", "middle");
          t.setAttribute("fill", pal.text); t.setAttribute("font-size", "10"); t.textContent = `${n.label}: %${pct}`;
          neuralSvg.appendChild(rect); neuralSvg.appendChild(t);
        }
        for (const n of hidden) {
          const p = pos.get(n.id);
          const rect = document.createElementNS(SVG_NS, "rect");
          rect.setAttribute("x", String(p.x - 74)); rect.setAttribute("y", String(p.y - 11));
          rect.setAttribute("width", "148"); rect.setAttribute("height", "22"); rect.setAttribute("rx", "11");
          rect.setAttribute("fill", pal.nodeBg); rect.setAttribute("stroke", pal.violet);
          const t = document.createElementNS(SVG_NS, "text");
          t.setAttribute("x", String(p.x)); t.setAttribute("y", String(p.y + 3.5)); t.setAttribute("text-anchor", "middle");
          t.setAttribute("fill", pal.text); t.setAttribute("font-size", "9"); t.textContent = `${n.label} (${Number(n.activation || 0).toFixed(1)})`;
          neuralSvg.appendChild(rect); neuralSvg.appendChild(t);
        }
        for (const n of outputs) {
          const p = pos.get(n.id);
          const top = nn.topClass?.id === n.id;
          const rect = document.createElementNS(SVG_NS, "rect");
          rect.setAttribute("x", String(p.x - 104)); rect.setAttribute("y", String(p.y - 18));
          rect.setAttribute("width", "208"); rect.setAttribute("height", "36"); rect.setAttribute("rx", "8");
          rect.setAttribute("fill", top ? pal.okFill : pal.nodeBg);
          rect.setAttribute("stroke", top ? pal.ok : pal.pillStroke);
          rect.setAttribute("stroke-width", top ? "2" : "1");
          const t = document.createElementNS(SVG_NS, "text");
          t.setAttribute("x", String(p.x)); t.setAttribute("y", String(p.y + 4)); t.setAttribute("text-anchor", "middle");
          t.setAttribute("fill", top ? pal.textStrong : pal.text); t.setAttribute("font-size", "10");
          t.textContent = `${n.label} (%${n.scorePct ?? 0})`;
          neuralSvg.appendChild(rect); neuralSvg.appendChild(t);
        }

        if (prof) {
          const bCard = createCard("8 Boyutlu Profil Skorları", `${prof.archetype} (%${prof.confidencePct ?? 0})`, [], "badge ok");
          const dims = [
            ["Geliştirici / Teknik", prof.scores?.developer ?? 0],
            ["Sosyal / Topluluk", prof.scores?.social ?? 0],
            ["Akademik / Kurumsal", prof.scores?.academicCorp ?? 0],
            ["Derin Web / CTI", prof.scores?.deepwebSignal ?? 0],
            ["Maruziyet / Risk", prof.scores?.exposure ?? 0],
            ["OPSEC Hijyeni", prof.scores?.opsec ?? 0],
            ["Aktivite Hızı", prof.scores?.activityVelocity ?? 0],
            ["Çapraz Korelasyon", prof.scores?.crossLink ?? 0],
          ];
          for (const [label, val] of dims) {
            const row = document.createElement("div"); row.className = "bar-row";
            const hd = document.createElement("div"); hd.className = "bar-head";
            const s1 = document.createElement("span"); s1.textContent = label;
            const s2 = document.createElement("span"); s2.className = "mono"; s2.textContent = `${val}/100`;
            hd.appendChild(s1); hd.appendChild(s2);
            const tr = document.createElement("div"); tr.className = "bar-track";
            const fl = document.createElement("div"); fl.className = "bar-fill";
            fl.style.width = `${Math.max(0, Math.min(100, Number(val) || 0))}%`;
            tr.appendChild(fl); row.appendChild(hd); row.appendChild(tr); bCard.appendChild(row);
          }
          neuralCards.appendChild(bCard);
          neuralCards.appendChild(createCard("Kanıt Özeti", `${(prof.evidence || []).length} kanıt`, prof.evidence || []));
        }
      }

      async function computeSha(obj) {
        try {
          const enc = new TextEncoder().encode(JSON.stringify(obj));
          const dig = await crypto.subtle.digest("SHA-256", enc);
          return Array.from(new Uint8Array(dig)).map((b) => b.toString(16).padStart(2, "0")).join("");
        } catch {
          return "";
        }
      }

      async function applySupremeResult(res) {
        if (!res) return;
        currentResult = res;
        exportMdBtn.disabled = false;
        exportJsonBtn.disabled = false;
        renderDossier(res);
        renderTruthBuckets(res);
        renderTimeline(res);
        renderGraph(res);
        renderNeural(res);
        currentSha = await computeSha(res);
        shaBadge.textContent = currentSha ? `SHA-256: ${currentSha.slice(0, 14)}...` : "SHA-256: -";
        syncSearchShellState();
      }

      async function runSupremeScan(rawTarget, forcedType = "", opts = {}) {
        const target = String(rawTarget || inputEl.value || "").trim();
        const type = String(forcedType || typeEl.value || "").trim();
        if (!target) {
          showToast("Hedef gir (e-posta, @kullanıcı, telefon, domain, IP).");
          return;
        }
        inputEl.value = target;
        syncSearchShellState();
        const myToken = ++activeToken;
        scanBtn.disabled = true;
        scanBtn.textContent = "Taranıyor...";
        statusText.textContent = `"${target}" için 13+ OSINT motoru paralel başlatılıyor...`;

        try {
          const qs = new URLSearchParams({ target });
          if (type) qs.set("type", type);
          const fastRes = await fetch("/api/osint/lookup?" + qs.toString(), { headers: apiHeaders() });
          const fastData = await fastRes.json().catch(() => ({}));
          if (fastRes.status === 401 || fastData?.requiresPin) {
            showToast("LAN PIN gerekli (401). Güvenlik ayarlarından PIN girin.");
            return;
          }
          if (myToken !== activeToken) return;
          if (!fastData.ok) {
            statusText.textContent = fastData.error?.message || "Hedef reddedildi.";
            showToast(statusText.textContent);
            return;
          }
          await applySupremeResult(fastData);
          if (typeof opts.onUpdate === "function") {
            opts.onUpdate(fastData, { status: "running", stages: { base: "done" }, phase: "fast" });
          }

          const startRes = await fetch("/api/osint/deep-scan", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ target, type }),
          });
          const jobInit = await startRes.json().catch(() => ({}));
          if (!startRes.ok || !jobInit.jobId || myToken !== activeToken) {
            if (typeof opts.onStages === "function") opts.onStages({ base: "done" }, "done");
            return;
          }

          renderStages(jobInit.stages, jobInit.status);
          if (typeof opts.onStages === "function") opts.onStages(jobInit.stages, jobInit.status);
          for (let poll = 0; poll < 110; poll++) {
            if (myToken !== activeToken) break;
            await new Promise((r) => setTimeout(r, 1700));
            if (myToken !== activeToken) break;
            const pRes = await fetch("/api/osint/deep-scan?jobId=" + encodeURIComponent(jobInit.jobId), { headers: apiHeaders() });
            const pData = await pRes.json().catch(() => ({}));
            if (!pRes.ok || !pData.ok || myToken !== activeToken) break;
            renderStages(pData.stages, pData.status);
            if (typeof opts.onStages === "function") opts.onStages(pData.stages, pData.status);
            if (pData.mergedResult) await applySupremeResult(pData.mergedResult);
            if (typeof opts.onUpdate === "function") {
              opts.onUpdate(pData.mergedResult || currentResult || fastData, { status: pData.status, stages: pData.stages, phase: "deep" });
            }
            if (pData.status === "done") {
              statusText.textContent = `"${target}" Supreme taraması tamamlandı ve vaka arşivine kaydedildi.`;
              loadCases();
              break;
            }
          }
        } catch {
          statusText.textContent = "Bağlantı hatası.";
          showToast("Sunucuya bağlanılamadı.");
        } finally {
          if (myToken === activeToken) {
            scanBtn.disabled = false;
            scanBtn.textContent = "Tara";
          }
        }
      }

      async function loadToolsAndKeys() {
        try {
          if (ISOLATED && SURFACE === "kyc") {
            const kRes = await fetch("/api/osint/keys", { headers: apiHeaders() });
            const kData = await kRes.json().catch(() => ({}));
            if (kData.ok && kData.providers) {
              keysListEl.textContent = "";
              for (const [p, info] of Object.entries(kData.providers)) {
                const row = document.createElement("div");
                row.className = "row";
                const sp = document.createElement("span");
                sp.textContent = `${p.toUpperCase()}: ${info.configured ? "✓ Mühürlü" : "Boş"}`;
                row.appendChild(sp);
                if (info.configured) {
                  const del = document.createElement("button");
                  del.type = "button"; del.className = "chip"; del.textContent = "Sil";
                  del.addEventListener("click", async () => {
                    await fetch("/api/osint/keys?provider=" + encodeURIComponent(p), { method: "DELETE", headers: apiHeaders() });
                    loadToolsAndKeys();
                  });
                  row.appendChild(del);
                }
                keysListEl.appendChild(row);
              }
            }
            return;
          }
          const [tRes, kRes] = await Promise.all([
            fetch("/api/osint/tools-status", { headers: apiHeaders() }),
            fetch("/api/osint/keys", { headers: apiHeaders() }),
          ]);
          const tData = await tRes.json().catch(() => ({}));
          const kData = await kRes.json().catch(() => ({}));
          if (tData.ok && tData.tools) {
            const entries = Object.entries(tData.tools);
            const activeCnt = entries.filter(([, v]) => v.installed).length;
            toolsSummaryBadge.textContent = `${activeCnt}/${entries.length} Motor Hazır`;
            toolsSummaryBadge.className = "badge ok";
            engineCountBadge.textContent = `${activeCnt} aktif`;
            enginesListEl.textContent = "";
            for (const [k, v] of entries) {
              const row = document.createElement("div");
              const extra = k === "ghunt" ? (v.authConfigured ? " (Oturum Açık)" : " (ghunt login bekliyor)") : "";
              row.textContent = `${v.installed ? "✓" : "✗"} [${v.lang || "API"}] ${k}${extra} — ${v.role}`;
              enginesListEl.appendChild(row);
            }
          }
          if (kData.ok && kData.providers) {
            keysListEl.textContent = "";
            for (const [p, info] of Object.entries(kData.providers)) {
              const row = document.createElement("div");
              row.className = "row";
              const sp = document.createElement("span");
              sp.textContent = `${p.toUpperCase()}: ${info.configured ? "✓ Mühürlü" : "Boş"}`;
              row.appendChild(sp);
              if (info.configured) {
                const del = document.createElement("button");
                del.type = "button"; del.className = "chip"; del.textContent = "Sil";
                del.addEventListener("click", async () => {
                  await fetch("/api/osint/keys?provider=" + encodeURIComponent(p), { method: "DELETE", headers: apiHeaders() });
                  loadToolsAndKeys();
                });
                row.appendChild(del);
              }
              keysListEl.appendChild(row);
            }
          }
        } catch {}
      }

      async function loadCases() {
        try {
          const r = await fetch("/api/osint/cases", { headers: apiHeaders() });
          const d = await r.json().catch(() => ({}));
          casesListEl.textContent = "";
          const list = Array.isArray(d.cases) ? d.cases : [];
          if (!list.length) {
            casesListEl.textContent = "Henüz kaydedilmiş vaka yok.";
            return;
          }
          for (const c of list) {
            const row = document.createElement("div");
            row.className = "row row-between";
            const info = document.createElement("span");
            info.textContent = `${c.target} [${c.type}] · ✓${c.verifiedCount} / ?${c.probableCount}`;
            const btns = document.createElement("div");
            btns.className = "row";
            const loadB = document.createElement("button");
            loadB.type = "button"; loadB.className = "chip"; loadB.textContent = "Aç";
            loadB.addEventListener("click", async () => {
              const cr = await fetch("/api/osint/cases?id=" + encodeURIComponent(c.caseId), { headers: apiHeaders() });
              const cd = await cr.json().catch(() => ({}));
              if (cd.ok && cd.case?.result) {
                inputEl.value = cd.case.target;
                await applySupremeResult(cd.case.result);
                switchTab("dossier");
              }
            });
            const delB = document.createElement("button");
            delB.type = "button"; delB.className = "chip"; delB.textContent = "Sil";
            delB.addEventListener("click", async () => {
              await fetch("/api/osint/cases?id=" + encodeURIComponent(c.caseId), { method: "DELETE", headers: apiHeaders() });
              loadCases();
            });
            btns.appendChild(loadB); btns.appendChild(delB);
            row.appendChild(info); row.appendChild(btns);
            casesListEl.appendChild(row);
          }
        } catch {}
      }

      exifInput?.addEventListener("change", async (e) => {
        const file = e.target.files && e.target.files[0];
        if (!file) return;
        exifResult.textContent = "EXIF ve pHash analiz ediliyor...";
        try {
          const buf = await file.arrayBuffer();
          const bytes = new Uint8Array(buf);
          let bin = "";
          for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
          const b64 = btoa(bin);
          const r = await fetch("/api/osint/exif", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ filename: file.name, base64: b64 }),
          });
          const d = await r.json().catch(() => ({}));
          exifResult.textContent = "";
          if (!d.ok) {
            exifResult.textContent = d.error || "EXIF analizi başarısız.";
            return;
          }
          const lines = [
            `Format: ${d.format} (${d.width}x${d.height}, ${d.sizeBytes} bayt)`,
            `SHA-256: ${d.sha256}`,
            `Algısal pHash: ${d.phash}`,
            d.gps ? `GPS Koordinatı: ${d.gps.lat}, ${d.gps.lon}` : "GPS verisi görselde bulunamadı.",
            ...Object.entries(d.exifTags || {}).slice(0, 14).map(([k, v]) => `${k}: ${v}`),
          ];
          for (const ln of lines) {
            const div = document.createElement("div"); div.textContent = ln; exifResult.appendChild(div);
          }
          if (d.gps && isSafeHttpUrl(d.gps.mapUrl)) {
            const a = document.createElement("a");
            a.href = d.gps.mapUrl; a.target = "_blank"; a.rel = "noopener noreferrer";
            a.textContent = "OpenStreetMap Konumunda Aç";
            exifResult.appendChild(a);
          }
        } catch {
          exifResult.textContent = "EXIF yükleme hatası.";
        }
      });

      saveKeyBtn?.addEventListener("click", async () => {
        const provider = keyProviderEl.value;
        const apiKey = keyValueEl.value.trim();
        if (!apiKey) return;
        const r = await fetch("/api/osint/keys", {
          method: "POST",
          headers: apiHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({ provider, apiKey }),
        });
        const d = await r.json().catch(() => ({}));
        if (d.ok) {
          keyValueEl.value = "";
          showToast(`${provider.toUpperCase()} anahtarı DPAPI ile mühürlendi.`);
          loadToolsAndKeys();
        } else {
          showToast(d.error || "Anahtar kaydedilemedi.");
        }
      });

      exportJsonBtn?.addEventListener("click", () => {
        if (!currentResult) return;
        const blob = new Blob([JSON.stringify(currentResult, null, 2)], { type: "application/json" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = `tepegoz-${String(currentResult.target || "report").replace(/[^a-z0-9._-]/gi, "_")}.json`;
        a.click();
      });

      exportMdBtn?.addEventListener("click", () => {
        if (!currentResult) return;
        const dos = currentResult.dossier || {};
        const tb = currentResult.truthBuckets || {};
        const lines = [
          `# TEPEGÖZ SUPREME Raporu: ${currentResult.target}`,
          `- Tür: ${currentResult.type}`,
          `- SHA-256: ${currentSha}`,
          `- Özet: ${dos.headline || "-"}`,
          "", "## Doğrulanmış",
          ...(tb.verified || []).map((v) => `- [${v.source}] ${v.platform}: ${v.label} — ${v.detail || ""}`),
          "", "## Olası Profiller",
          ...(tb.probable || []).map((p) => `- [${p.source}] ${p.platform}: ${p.url || p.label}`),
          "", "## OPSEC Alarmları",
          ...(dos.opsecAlerts || []).map((a) => `- [${a.severity}] ${a.title}: ${a.detail}`),
        ];
        const blob = new Blob([lines.join("\n")], { type: "text/markdown" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = `tepegoz-${String(currentResult.target || "report").replace(/[^a-z0-9._-]/gi, "_")}.md`;
        a.click();
      });

      scanBtn?.addEventListener("click", () => runSupremeScan());
      inputEl?.addEventListener("keydown", (e) => { if (e.key === "Enter") runSupremeScan(); });
      refreshCasesBtn?.addEventListener("click", loadCases);
      document.querySelectorAll("[data-sup-preset]").forEach((b) => {
        b.addEventListener("click", () => runSupremeScan(b.getAttribute("data-sup-preset")));
      });

      loadToolsAndKeys();
      if (!(ISOLATED && SURFACE === "kyc")) loadCases();

