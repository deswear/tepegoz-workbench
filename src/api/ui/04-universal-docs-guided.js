      // --- M29: Universal Smart Mode (Evrensel Akıllı Mod) ---
      const universalShell = document.getElementById("universalShell");
      const universalTitle = document.getElementById("universalTitle");
      const universalToggleBtn = document.getElementById("universalToggleBtn");
      const universalSearchBar = document.getElementById("universalSearchBar");
      const universalInput = document.getElementById("universalInput");
      const universalIntentBadge = document.getElementById("universalIntentBadge");
      const universalRunBtn = document.getElementById("universalRunBtn");
      const universalPresetsRow = document.getElementById("universalPresetsRow");
      const universalPresetsLbl = document.getElementById("universalPresetsLbl");
      const universalVerdictCard = document.getElementById("universalVerdictCard");
      const universalTrafficPill = document.getElementById("universalTrafficPill");
      const universalVerdictHeadline = document.getElementById("universalVerdictHeadline");
      const universalVerdictTimestamp = document.getElementById("universalVerdictTimestamp");
      const universalSignalBar = document.getElementById("universalSignalBar");
      const universalMetricsStrip = document.getElementById("universalMetricsStrip");
      const universalContextBanner = document.getElementById("universalContextBanner");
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
      const universalUboDownloadBtn = document.getElementById("universalUboDownloadBtn");
      const universalFeedPill = document.getElementById("universalFeedPill");
      const universalSyncBtn = document.getElementById("universalSyncBtn");
      const universalStopBtn = document.getElementById("universalStopBtn");
      const universalClearBtn = document.getElementById("universalClearBtn");
      const universalLiveProgress = document.getElementById("universalLiveProgress");
      const universalDossierTabs = document.getElementById("universalDossierTabs");
      const dossierTabFindingsLbl = document.getElementById("dossierTabFindingsLbl");
      const dossierTabFindingsCnt = document.getElementById("dossierTabFindingsCnt");
      const dossierTabDocsLbl = document.getElementById("dossierTabDocsLbl");
      const dossierTabDocsCnt = document.getElementById("dossierTabDocsCnt");
      const dossierTabUboLbl = document.getElementById("dossierTabUboLbl");
      const dossierTabAllLbl = document.getElementById("dossierTabAllLbl");
      const universalTaglineKyc = document.getElementById("universalTaglineKyc");
      const universalTaglineOsint = document.getElementById("universalTaglineOsint");
      const universalEmptyGuide = document.getElementById("universalEmptyGuide");
      const universalFindingsList = document.getElementById("universalFindingsList");
      const universalDocsPanel = document.getElementById("universalDocsPanel");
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

      function renderUniversalContext(text, level) {
        if (!universalContextBanner) return;
        const clean = String(text || "").trim();
        universalContextBanner.textContent = "";
        universalContextBanner.classList.remove("hidden", "ok", "warn", "bad");
        if (!clean) {
          universalContextBanner.classList.add("hidden");
          return;
        }
        if (level === "bad" || level === "warn" || level === "ok") {
          universalContextBanner.classList.add(level);
        }
        const lbl = document.createElement("span");
        lbl.className = "verdict-context-lbl";
        lbl.textContent = currentAiddLang === "en" ? "ANALYST BRIEF" : "ANALİST DEĞERLENDİRMESİ";
        universalContextBanner.appendChild(lbl);
        const body = document.createElement("span");
        body.textContent = clean;
        universalContextBanner.appendChild(body);
      }

      function renderUniversalSignalBar(sections, isEn) {
        if (!universalSignalBar) return;
        universalSignalBar.textContent = "";
        const counts = { bad: 0, high: 0, warn: 0, info: 0, ok: 0 };
        const list = Array.isArray(sections) ? sections.filter((g) => g && Array.isArray(g.items) && g.items.length) : [];
        for (const grp of list) {
          if (grp.clean) {
            counts.ok += 1;
            continue;
          }
          for (const it of grp.items) {
            const s = typeof it === "object" && it ? it.sev : "";
            if (s === "bad") counts.bad += 1;
            else if (s === "high") counts.high += 1;
            else if (s === "warn") counts.warn += 1;
            else if (s === "ok") counts.ok += 1;
            else counts.info += 1;
          }
        }
        const total = counts.bad + counts.high + counts.warn + counts.info + counts.ok;
        if (!total) {
          universalSignalBar.classList.add("hidden");
          return;
        }
        universalSignalBar.classList.remove("hidden");
        const bar = document.createElement("div");
        bar.className = "signal-bar";
        const legend = document.createElement("div");
        legend.className = "signal-legend";
        const meta = [
          ["bad", isEn ? "Critical" : "Kritik"],
          ["high", isEn ? "High" : "Yüksek"],
          ["warn", isEn ? "Review" : "Uyarı"],
          ["info", isEn ? "Info" : "Bilgi"],
          ["ok", isEn ? "Clean" : "Temiz"],
        ];
        for (const [k, label] of meta) {
          const cnt = counts[k];
          if (!cnt) continue;
          const seg = document.createElement("div");
          seg.className = "signal-seg " + k;
          seg.style.flexGrow = String(cnt);
          seg.title = `${label}: ${cnt}`;
          bar.appendChild(seg);

          const item = document.createElement("span");
          item.className = "signal-legend-item";
          const dot = document.createElement("span");
          dot.className = "signal-dot " + k;
          const txt = document.createElement("span");
          txt.textContent = `${cnt} ${label}`;
          item.appendChild(dot);
          item.appendChild(txt);
          legend.appendChild(item);
        }
        universalSignalBar.appendChild(bar);
        universalSignalBar.appendChild(legend);
      }

      function renderUniversalMetrics(metrics) {
        if (!universalMetricsStrip) return;
        universalMetricsStrip.textContent = "";
        const list = Array.isArray(metrics) ? metrics.filter((m) => m && m.label) : [];
        if (!list.length) {
          universalMetricsStrip.classList.add("hidden");
          return;
        }
        universalMetricsStrip.classList.remove("hidden");
        for (const m of list.slice(0, 4)) {
          const tile = document.createElement("div");
          const tone = (m.tone === "bad" || m.tone === "high" || m.tone === "warn" || m.tone === "ok" || m.tone === "info") ? m.tone : "";
          tile.className = "verdict-metric" + (tone ? " " + tone : "");
          const lbl = document.createElement("span");
          lbl.className = "verdict-metric-lbl";
          lbl.textContent = String(m.label || "-");
          tile.appendChild(lbl);
          const val = document.createElement("span");
          val.className = "verdict-metric-val";
          val.textContent = String(m.value ?? "-");
          tile.appendChild(val);
          if (m.sub) {
            const sub = document.createElement("span");
            sub.className = "verdict-metric-sub";
            sub.textContent = String(m.sub);
            tile.appendChild(sub);
          }
          universalMetricsStrip.appendChild(tile);
        }
      }

      function formatFindingText(it) {
        if (typeof it === "string") return it;
        if (!it || typeof it !== "object") return "";
        if (it.title) {
          return [it.tag ? `[${it.tag}]` : "", it.title, it.meta, it.score].filter(Boolean).join(" — ");
        }
        return String(it.text || "");
      }

      const AMS_FP_REASON_OPTIONS = [
        { code: "FP-HOM", tr: "FP-HOM · Adaş / Farklı Kişi-Şirket", en: "FP-HOM · Homonym / Mismatch" },
        { code: "FP-THR", tr: "FP-THR · Mağdur / 3. Taraf Atfı", en: "FP-THR · Victim / Third-Party" },
        { code: "FP-CIV", tr: "FP-CIV · Ticari / Hukuki Uyuşmazlık", en: "FP-CIV · Civil / Non-Crime" },
        { code: "FP-STA", tr: "FP-STA · 5+ Yıl Eski / Hüküm Yok", en: "FP-STA · Stale (>5y, No Conviction)" },
        { code: "FP-DUP", tr: "FP-DUP · Mükerrer Haber", en: "FP-DUP · Duplicate Alert" },
        { code: "FP-SRC", tr: "FP-SRC · Doğrulanmamış Kaynak", en: "FP-SRC · Low-Credibility Source" },
      ];
      let currentAmsDispositions = new Map();

      function renderUniversalFindings(sections) {
        if (!universalFindingsList) return;
        universalFindingsList.textContent = "";
        const list = Array.isArray(sections) ? sections.filter((g) => g && Array.isArray(g.items) && g.items.length) : [];
        if (!list.length) {
          universalFindingsList.classList.add("hidden");
          return;
        }
        universalFindingsList.classList.remove("hidden");

        const passedSections = [];
        const activeSections = [];
        for (const grp of list) {
          if (grp.clean) passedSections.push(grp);
          else activeSections.push(grp);
        }

        const sevRank = (grp) => {
          let maxRank = 0;
          for (const it of grp.items) {
            const s = typeof it === "object" ? it.sev : "";
            if (s === "bad") return 4;
            if (s === "high" && maxRank < 3) maxRank = 3;
            else if (s === "warn" && maxRank < 2) maxRank = 2;
            else if (s === "ok" && maxRank < 1) maxRank = 1;
          }
          return maxRank;
        };
        activeSections.sort((a, b) => sevRank(b) - sevRank(a));

        const isEn = currentAiddLang === "en";
        const sevCounts = { all: 0, bad: 0, high: 0, warn: 0, info: 0, ok: 0 };
        const renderedBoxes = [];
        const sevMarks = { bad: "●", high: "▲", warn: "◆", info: "ℹ", ok: "✓" };

        const tagToneClass = (tagStr, sev) => {
          if (sev !== "info") return "";
          const t = String(tagStr || "").toUpperCase();
          if (t.includes("PEP") || t.includes("PHONETIC") || t.includes("GRAPH") || t.includes("AĞ")) return " tag-violet";
          if (t.includes("GLEIF") || t.includes("IBAN") || t.includes("LEI") || t.includes("VKN") || t.includes("TCKN")) return " tag-teal";
          if (t.includes("SEC") || t.includes("TRANSFER")) return " tag-gold";
          return " tag-info";
        };

        const scoreToneClass = (scoreStr, sev) => {
          const num = parseFloat(String(scoreStr || "").replace(/[^0-9.]/g, ""));
          if (sev === "bad" || (Number.isFinite(num) && num >= 85)) return " score-bad";
          if (sev === "high" || (Number.isFinite(num) && num >= 70)) return " score-high";
          if (sev === "warn") return " score-warn";
          if (sev === "ok") return " score-ok";
          return "";
        };

        const toolbarSlot = document.createElement("div");
        universalFindingsList.appendChild(toolbarSlot);

        for (const grp of activeSections) {
          const rank = sevRank(grp);
          const grpSevCls = rank === 4 ? "sev-bad" : rank === 3 ? "sev-high" : rank === 2 ? "sev-warn" : rank === 1 ? "sev-ok" : "sev-info";
          const box = document.createElement("details");
          box.className = "finding-group " + grpSevCls;
          box.open = grp.defaultOpen !== false;

          const head = document.createElement("summary");
          head.className = "finding-group-head";
          const titleEl = document.createElement("span");
          titleEl.className = "finding-group-title";
          titleEl.textContent = grp.title || "-";
          head.appendChild(titleEl);
          const cntPill = document.createElement("span");
          cntPill.className = rank === 4 ? "badge bad" : rank === 3 ? "badge high" : rank === 2 ? "badge warn" : rank === 1 ? "badge ok" : "badge info";
          cntPill.textContent = String(grp.items.length);
          head.appendChild(cntPill);
          box.appendChild(head);

          const body = document.createElement("div");
          body.className = "finding-group-body";
          let groupRowCount = 0;
          for (const it of grp.items.slice(0, 20)) {
            const obj = typeof it === "object" && it ? it : { text: String(it || "") };
            const sev = (obj.sev === "bad" || obj.sev === "high" || obj.sev === "warn" || obj.sev === "ok") ? obj.sev : "info";
            sevCounts.all += 1;
            sevCounts[sev] += 1;
            groupRowCount += 1;

            const row = document.createElement("div");
            row.className = "finding-row " + sev;
            row.setAttribute("data-sev", sev);

            const left = document.createElement("div");
            left.className = "finding-row-left";
            const mark = document.createElement("span");
            mark.className = "finding-sev-mark";
            mark.setAttribute("aria-hidden", "true");
            mark.textContent = sevMarks[sev] || "•";
            left.appendChild(mark);
            if (obj.tag) {
              const tagEl = document.createElement("span");
              tagEl.className = "finding-tag" + tagToneClass(obj.tag, sev);
              tagEl.textContent = String(obj.tag);
              left.appendChild(tagEl);
            }
            const main = document.createElement("div");
            main.className = "finding-main";
            const titleLine = document.createElement("div");
            titleLine.className = "finding-title";
            titleLine.textContent = String(obj.title || obj.text || "-");
            main.appendChild(titleLine);
            if (obj.lawRef) {
              const lawRow = document.createElement("div");
              lawRow.className = "finding-law-row";
              const lawPill = document.createElement("span");
              lawPill.className = "finding-law-pill";
              lawPill.textContent = (isEn ? "TR Law: " : "TR Mevzuat: ") + String(obj.lawRef);
              lawRow.appendChild(lawPill);
              main.appendChild(lawRow);
            }
            if (obj.meta) {
              const metaLine = document.createElement("div");
              metaLine.className = "finding-meta";
              metaLine.textContent = String(obj.meta);
              main.appendChild(metaLine);
            }
            if (obj.allowDisposition) {
              const dispRow = document.createElement("div");
              dispRow.className = "ams-disp-row";
              const dispSel = document.createElement("select");
              dispSel.className = "ams-disp-select";
              dispSel.setAttribute("aria-label", isEn ? "False positive disposition code" : "Hatalı eşleşme dışlama kodu");
              for (const opt of AMS_FP_REASON_OPTIONS) {
                const oEl = document.createElement("option");
                oEl.value = opt.code;
                oEl.textContent = isEn ? opt.en : opt.tr;
                if (obj.suggestedDispositionCode && obj.suggestedDispositionCode === opt.code) {
                  oEl.selected = true;
                }
                dispSel.appendChild(oEl);
              }
              const dispBtn = document.createElement("button");
              dispBtn.type = "button";
              dispBtn.className = "ams-disp-btn";
              dispBtn.textContent = isEn ? "Dismiss (False Positive)" : "Hatalı Eşleşme (Dışla)";
              const dispBadge = document.createElement("span");
              dispBadge.className = "ams-disp-badge hidden";
              const itemKey = String(obj.itemKey || obj.url || obj.title || groupRowCount);
              dispBtn.addEventListener("click", () => {
                const isDismissed = currentAmsDispositions.has(itemKey);
                if (isDismissed) {
                  currentAmsDispositions.delete(itemKey);
                  row.classList.remove("is-dismissed");
                  dispSel.disabled = false;
                  dispBtn.textContent = isEn ? "Dismiss (False Positive)" : "Hatalı Eşleşme (Dışla)";
                  dispBadge.textContent = "";
                  dispBadge.classList.add("hidden");
                } else {
                  const code = dispSel.value || "FP-HOM";
                  const optObj = AMS_FP_REASON_OPTIONS.find((x) => x.code === code);
                  const reasonLbl = optObj ? (isEn ? optObj.en : optObj.tr) : code;
                  currentAmsDispositions.set(itemKey, { code, reason: reasonLbl, title: String(obj.title || "-") });
                  row.classList.add("is-dismissed");
                  dispSel.disabled = true;
                  dispBtn.textContent = isEn ? "Restore" : "Geri Al";
                  dispBadge.textContent = `${code} · ${isEn ? "Excluded" : "Dışlandı"}`;
                  dispBadge.classList.remove("hidden");
                }
                if (box._cntPill) {
                  const dismissedCnt = box.querySelectorAll(".finding-row.is-dismissed").length;
                  const activeCnt = Math.max(0, box._totalRows - dismissedCnt);
                  box._cntPill.textContent = dismissedCnt > 0 ? `${activeCnt}/${box._totalRows}` : String(box._totalRows);
                }
                if (typeof currentUniversalState?.refreshMemo === "function") {
                  currentUniversalState.refreshMemo(currentDocsChecklistState);
                }
              });
              dispRow.appendChild(dispSel);
              dispRow.appendChild(dispBtn);
              dispRow.appendChild(dispBadge);
              main.appendChild(dispRow);
            }
            left.appendChild(main);
            row.appendChild(left);

            const rawUrl = obj.url ? String(obj.url).trim() : "";
            const hasSafeUrl = /^https?:\/\//i.test(rawUrl);
            if (obj.confidenceLevel || obj.score || hasSafeUrl) {
              const right = document.createElement("div");
              right.className = "finding-row-right";
              if (obj.confidenceLevel) {
                const confEl = document.createElement("span");
                const cLv = String(obj.confidenceLevel).toUpperCase();
                const cCls = cLv === "HIGH" ? " conf-high" : cLv === "LOW" ? " conf-low" : " conf-med";
                confEl.className = "ams-conf-pill" + cCls;
                confEl.textContent = cLv === "HIGH"
                  ? (isEn ? "High Conf." : "Yüksek Güven")
                  : cLv === "LOW"
                  ? (isEn ? "Low Conf." : "Düşük Güven")
                  : (isEn ? "Med. Conf." : "Orta Güven");
                right.appendChild(confEl);
              }
              if (obj.score) {
                const scEl = document.createElement("span");
                scEl.className = "finding-score" + scoreToneClass(obj.score, sev);
                scEl.textContent = String(obj.score);
                right.appendChild(scEl);
              }
              if (hasSafeUrl) {
                const lnk = document.createElement("a");
                lnk.className = "finding-link";
                lnk.href = rawUrl;
                lnk.target = "_blank";
                lnk.rel = "noopener noreferrer";
                lnk.textContent = isEn ? "Source ↗" : "Kaynak ↗";
                right.appendChild(lnk);
              }
              row.appendChild(right);
            }

            body.appendChild(row);
          }
          box.appendChild(body);
          cntPill.textContent = String(groupRowCount);
          box._cntPill = cntPill;
          box._totalRows = groupRowCount;
          renderedBoxes.push(box);
          universalFindingsList.appendChild(box);
        }

        let passedStripEl = null;
        if (passedSections.length) {
          sevCounts.ok += passedSections.length;
          sevCounts.all += passedSections.length;
          passedStripEl = document.createElement("div");
          passedStripEl.className = "passed-strip";
          const lbl = document.createElement("span");
          lbl.className = "passed-strip-lbl";
          lbl.textContent = isEn ? "Clean Checks:" : "Temiz Kontroller:";
          passedStripEl.appendChild(lbl);
          for (const ps of passedSections) {
            const b = document.createElement("span");
            b.className = "badge ok";
            b.textContent = `${ps.passedLabel || ps.title || "-"} ✓`;
            passedStripEl.appendChild(b);
          }
        }

        if (sevCounts.all > 3 || renderedBoxes.length > 1 || (passedSections.length > 0 && renderedBoxes.length > 0)) {
          const toolbar = document.createElement("div");
          toolbar.className = "finding-toolbar";
          const filterGroup = document.createElement("div");
          filterGroup.className = "finding-filter-group";
          const filterDefs = [
            ["all", isEn ? `All (${sevCounts.all})` : `Tümü (${sevCounts.all})`, ""],
            ...(sevCounts.bad ? [["bad", isEn ? `Critical (${sevCounts.bad})` : `Kritik (${sevCounts.bad})`, "sev-bad"]] : []),
            ...(sevCounts.high ? [["high", isEn ? `High (${sevCounts.high})` : `Yüksek (${sevCounts.high})`, "sev-high"]] : []),
            ...(sevCounts.warn ? [["warn", isEn ? `Review (${sevCounts.warn})` : `Uyarı (${sevCounts.warn})`, "sev-warn"]] : []),
            ...(sevCounts.info ? [["info", isEn ? `Info (${sevCounts.info})` : `Bilgi (${sevCounts.info})`, "sev-info"]] : []),
            ...(sevCounts.ok ? [["ok", isEn ? `Clean (${sevCounts.ok})` : `Temiz (${sevCounts.ok})`, "sev-ok"]] : []),
          ];
          let syncToggleLabel = null;
          const applySevFilter = (filterKey) => {
            filterGroup.querySelectorAll(".finding-filter-btn").forEach((b) => {
              const isAct = b.getAttribute("data-sev-filter") === filterKey;
              b.classList.toggle("active", isAct);
              b.setAttribute("aria-pressed", isAct ? "true" : "false");
            });
            for (const box of renderedBoxes) {
              let visibleRows = 0;
              box.querySelectorAll(".finding-row").forEach((r) => {
                const match = filterKey === "all" || r.getAttribute("data-sev") === filterKey;
                r.classList.toggle("hidden", !match);
                if (match) visibleRows += 1;
              });
              box.classList.toggle("hidden", visibleRows === 0);
              if (box._cntPill) {
                box._cntPill.textContent = filterKey === "all" ? String(box._totalRows) : `${visibleRows}/${box._totalRows}`;
              }
              if (filterKey !== "all" && visibleRows > 0) box.open = true;
            }
            if (passedStripEl) {
              passedStripEl.classList.toggle("hidden", filterKey !== "all" && filterKey !== "ok");
            }
            if (typeof syncToggleLabel === "function") syncToggleLabel();
          };
          for (const [k, label, cls] of filterDefs) {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "finding-filter-btn" + (cls ? " " + cls : "") + (k === "all" ? " active" : "");
            btn.setAttribute("data-sev-filter", k);
            btn.setAttribute("aria-pressed", k === "all" ? "true" : "false");
            btn.textContent = label;
            btn.addEventListener("click", () => applySevFilter(k));
            filterGroup.appendChild(btn);
          }
          toolbar.appendChild(filterGroup);
          if (renderedBoxes.length > 1) {
            const toggleAllBtn = document.createElement("button");
            toggleAllBtn.type = "button";
            toggleAllBtn.className = "finding-filter-btn";
            syncToggleLabel = () => {
              const visibleBoxes = renderedBoxes.filter((b) => !b.classList.contains("hidden"));
              const targetList = visibleBoxes.length ? visibleBoxes : renderedBoxes;
              const allOpen = targetList.every((b) => b.open);
              toggleAllBtn.textContent = allOpen
                ? (isEn ? "Collapse All" : "Tümünü Kapat")
                : (isEn ? "Expand All" : "Tümünü Aç");
            };
            syncToggleLabel();
            toggleAllBtn.addEventListener("click", () => {
              const visibleBoxes = renderedBoxes.filter((b) => !b.classList.contains("hidden"));
              const targetList = visibleBoxes.length ? visibleBoxes : renderedBoxes;
              const nextOpen = !targetList.every((b) => b.open);
              targetList.forEach((b) => { b.open = nextOpen; });
              syncToggleLabel();
            });
            toolbar.appendChild(toggleAllBtn);
          }
          toolbarSlot.appendChild(toolbar);
        } else {
          toolbarSlot.remove();
        }

        if (passedStripEl) {
          universalFindingsList.appendChild(passedStripEl);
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
            title: isEn ? "Security / OPSEC Alerts" : "Güvenlik / OPSEC Uyarıları",
            items: alerts.slice(0, 6).map((a) => ({
              sev: (a.severity === "CRITICAL" || a.severity === "HIGH") ? "bad" : "warn",
              tag: a.severity || "INFO",
              title: a.title || a.category || "OPSEC",
              meta: a.detail || "",
            })),
          });
        }
        if ((tb.verified || []).length) {
          sections.push({
            title: isEn ? "Verified Findings & Accounts" : "Doğrulanmış Bulgular & Hesaplar",
            items: tb.verified.slice(0, 8).map((v) => ({
              sev: "ok",
              tag: v.source || v.type || "OSINT",
              title: v.label || v.value || JSON.stringify(v),
              meta: v.detail || "",
              url: v.url || "",
            })),
          });
        }
        if (facts.length) {
          sections.push({
            title: isEn ? "Live Technical Records" : "Canlı Teknik Kayıtlar",
            defaultOpen: !(alerts.length || (tb.verified || []).length),
            items: facts.slice(0, 8).map((f) => ({
              sev: "",
              tag: f.type || f.source || "Veri",
              title: f.value || f.label || f.detail || JSON.stringify(f),
            })),
          });
        }
        if ((tb.probable || []).length) {
          sections.push({
            title: isEn ? "Probable Linked Traces" : "Olası Bağlı İzler",
            defaultOpen: false,
            items: tb.probable.slice(0, 6).map((p) => ({
              sev: "warn",
              tag: p.source || p.platform || "Aday",
              title: p.label || p.handle || p.value || "",
              url: p.url || "",
            })),
          });
        }
        if (!sections.length) {
          sections.push({
            title: isEn ? "Live Scan Status" : "Canlı Tarama Durumu",
            items: [{ sev: "", tag: "CANLI", title: isEn ? "Base lookup complete; background deep-scan stages are streaming..." : "İlk sorgu tamamlandı; ek derin tarama motorları aktıkça bulgular buraya eklenecek." }],
          });
        }
        return sections;
      }

      let currentUniversalState = null;
      let lastUniversalUboOpts = null;
      let universalAbortController = null;
      let universalRunSeq = 0;

      function ensureAdvancedAiddLoaded() {
        if (advancedAiddLoaded || (ISOLATED && SURFACE === "osint")) return;
        advancedAiddLoaded = true;
        loadAiddDossiers();
        loadAiddDispositions();
        loadAiddCases();
        loadAiddWatchlist();
        loadLedgerList();
      }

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
        if (SURFACE !== "osint") {
          let cueCount = 0;
          if (/\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/i.test(val)) cueCount += 1;
          if (/\b(?:VKN|TCKN|MERS[Iİ]S|LEI|BIC|SWIFT)\b/i.test(val)) cueCount += 1;
          if (/(?:^|\n|\s)(?:şirket|sirket|ünvan|unvan|ortak|yetkili|vergi\s*no|ticaret\s*sicil|company|shareholder|director|beneficial\s*owner|invoice|fatura)\s*:/i.test(val)) cueCount += 1;
          if (/[\r\n]/.test(val)) cueCount += 1;
          if (val.length >= 160 || (val.length >= 70 && cueCount >= 2)) {
            return {
              intent: "pasted_doc",
              subtype: "text_snippet",
              detailTab: "aidd",
              detailSub: "payments",
              crossSurface: null,
              labelTr: "Yapıştırılan Belge Metni",
              labelEn: "Pasted Document Text",
              badgeCls: "badge cyan",
            };
          }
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
        const pal = getPaletteColors();
        universalUboWrap.classList.remove("hidden");
        universalUboSvg.setAttribute("data-subject", String(subjectName || "ubo"));
        if (universalUboDownloadBtn) universalUboDownloadBtn.classList.remove("hidden");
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

        const drawNode = ({ x, y, w, h, title, sub, stroke, fill, dashed, tooltip, onClick }) => {
          const g = document.createElementNS(SVG_NS, "g");
          const titleEl = document.createElementNS(SVG_NS, "title");
          titleEl.textContent = String(tooltip || (title + (sub ? " — " + sub : "")));
          g.appendChild(titleEl);
          if (typeof onClick === "function") {
            g.setAttribute("class", "ubo-node-clickable");
            g.setAttribute("tabindex", "0");
            g.setAttribute("role", "button");
            g.setAttribute("aria-label", String(tooltip || title || "Düğümü tara"));
            g.addEventListener("click", onClick);
            g.addEventListener("keydown", (ev) => {
              if (ev.key === "Enter" || ev.key === " ") {
                ev.preventDefault();
                onClick();
              }
            });
          }

          const rect = document.createElementNS(SVG_NS, "rect");
          rect.setAttribute("x", String(x - w / 2)); rect.setAttribute("y", String(y - h / 2));
          rect.setAttribute("width", String(w)); rect.setAttribute("height", String(h));
          rect.setAttribute("rx", "10"); rect.setAttribute("fill", fill);
          rect.setAttribute("stroke", stroke); rect.setAttribute("stroke-width", dashed ? "1.6" : "1.25");
          if (dashed) rect.setAttribute("stroke-dasharray", "6,3");
          g.appendChild(rect);

          const stripe = document.createElementNS(SVG_NS, "rect");
          stripe.setAttribute("x", String(x - w / 2 + 2)); stripe.setAttribute("y", String(y - h / 2 + 5));
          stripe.setAttribute("width", "3.5"); stripe.setAttribute("height", String(h - 10));
          stripe.setAttribute("rx", "2"); stripe.setAttribute("fill", stroke);
          g.appendChild(stripe);

          const t1 = document.createElementNS(SVG_NS, "text");
          t1.setAttribute("x", String(x + 2)); t1.setAttribute("y", String(y - 3));
          t1.setAttribute("text-anchor", "middle"); t1.setAttribute("fill", pal.textStrong);
          t1.setAttribute("font-size", "11.5"); t1.setAttribute("font-weight", "700");
          const sTitle = String(title || "");
          t1.textContent = sTitle.length > 30 ? sTitle.slice(0, 28) + "…" : sTitle;
          g.appendChild(t1);

          const t2 = document.createElementNS(SVG_NS, "text");
          t2.setAttribute("x", String(x + 2)); t2.setAttribute("y", String(y + 13));
          t2.setAttribute("text-anchor", "middle"); t2.setAttribute("fill", pal.muted);
          t2.setAttribute("font-size", "9.8");
          const sSub = String(sub || "");
          t2.textContent = sSub.length > 34 ? sSub.slice(0, 32) + "…" : sSub;
          g.appendChild(t2);

          universalUboSvg.appendChild(g);
        };

        const drawEdge = ({ x1, y1, x2, y2, label, tone = "info", dashed }) => {
          const edgeColor = tone === "bad" ? pal.bad : tone === "warn" ? pal.gold : pal.info;
          const markerId = tone === "bad" ? "uniuboArrowBlocked" : tone === "warn" ? "uniuboArrowWarn" : "uniuboArrowNormal";
          const midY = Math.round((y1 + y2) / 2);
          const p = document.createElementNS(SVG_NS, "path");
          p.setAttribute("d", `M ${x1} ${y1} C ${x1} ${midY}, ${x2} ${midY}, ${x2} ${y2}`);
          p.setAttribute("fill", "none");
          p.setAttribute("stroke", edgeColor);
          p.setAttribute("stroke-width", "1.7");
          if (dashed) p.setAttribute("stroke-dasharray", "5,4");
          p.setAttribute("marker-end", `url(#${markerId})`);
          universalUboSvg.appendChild(p);

          if (label) {
            const mx = Math.round((x1 + x2) / 2);
            const pillW = Math.max(64, Math.min(185, label.length * 6 + 16));
            const pill = document.createElementNS(SVG_NS, "rect");
            pill.setAttribute("x", String(mx - pillW / 2)); pill.setAttribute("y", String(midY - 9));
            pill.setAttribute("width", String(pillW)); pill.setAttribute("height", "18");
            pill.setAttribute("rx", "5"); pill.setAttribute("fill", pal.pillBg);
            pill.setAttribute("stroke", pal.pillStroke);
            universalUboSvg.appendChild(pill);

            const pt = document.createElementNS(SVG_NS, "text");
            pt.setAttribute("x", String(mx)); pt.setAttribute("y", String(midY + 3));
            pt.setAttribute("text-anchor", "middle"); pt.setAttribute("fill", pal.text); pt.setAttribute("font-size", "9.5");
            pt.textContent = label;
            universalUboSvg.appendChild(pt);
          }
        };

        const layoutGridRow = (count) => {
          if (count <= 1) return [430];
          if (count === 2) return [260, 600];
          return [150, 430, 710];
        };

        const drawOrthogonalLine = (pts, color, dashed = false) => {
          const d = pts.map((pt, i) => `${i === 0 ? "M" : "L"} ${pt[0]} ${pt[1]}`).join(" ");
          const pathEl = document.createElementNS(SVG_NS, "path");
          pathEl.setAttribute("d", d);
          pathEl.setAttribute("fill", "none");
          pathEl.setAttribute("stroke", color || pal.info);
          pathEl.setAttribute("stroke-width", "1.6");
          if (dashed) pathEl.setAttribute("stroke-dasharray", "5,4");
          universalUboSvg.appendChild(pathEl);
        };

        const drawCenteredPill = (cx, cy, label) => {
          if (!label) return;
          const pillW = Math.max(64, Math.min(200, label.length * 6 + 16));
          const pill = document.createElementNS(SVG_NS, "rect");
          pill.setAttribute("x", String(cx - pillW / 2)); pill.setAttribute("y", String(cy - 9));
          pill.setAttribute("width", String(pillW)); pill.setAttribute("height", "18");
          pill.setAttribute("rx", "5"); pill.setAttribute("fill", pal.pillBg);
          pill.setAttribute("stroke", pal.pillStroke);
          universalUboSvg.appendChild(pill);

          const pt = document.createElementNS(SVG_NS, "text");
          pt.setAttribute("x", String(cx)); pt.setAttribute("y", String(cy + 3));
          pt.setAttribute("text-anchor", "middle"); pt.setAttribute("fill", pal.text); pt.setAttribute("font-size", "9.5");
          pt.textContent = label;
          universalUboSvg.appendChild(pt);
        };

        let legendY = 232;

        if (isLiveTree) {
          const parents = regNodes.filter((n) => !n.isTarget && (n.role === "ultimate_parent" || n.role === "direct_parent" || regEdges.some((e) => e.from === n.id)));
          const targets = regNodes.filter((n) => n.isTarget);
          const subs = regNodes.filter((n) => !n.isTarget && !parents.includes(n));
          const targetNode = targets[0] || regNodes[0];

          const pSlice = parents.slice(0, 6);
          const sSlice = subs.slice(0, 12);
          const hasPersonOrSmo = regNodes.some((n) => n.role === "ubo" || n.role === "person");
          const showTopSmoNode = !useCustomUbo && !hasPersonOrSmo;
          const isListedEntity = Boolean(registryData?.secEdgar?.isPublicIssuer || registryData?.secMatched || targetNode?.isPublicListed);

          const pos = new Map();
          let curY = 44;
          const smoNodePos = showTopSmoNode ? { x: 430, y: curY } : null;
          if (showTopSmoNode) {
            curY += 86;
          }

          const parentRows = [];
          for (let i = 0; i < pSlice.length; i += 3) parentRows.push(pSlice.slice(i, i + 3));
          for (const row of parentRows) {
            const xs = layoutGridRow(row.length);
            row.forEach((n, idx) => pos.set(n.id, { x: xs[idx], y: curY }));
            curY += 78;
          }
          if (parentRows.length > 0) curY += 12;

          const targetY = curY;
          pos.set(targetNode.id, { x: 430, y: targetY });
          let lastBottom = targetY + 23;

          const subRows = [];
          for (let i = 0; i < sSlice.length; i += 3) subRows.push(sSlice.slice(i, i + 3));
          if (subRows.length > 0) {
            curY = targetY + 96;
            for (const row of subRows) {
              const xs = layoutGridRow(row.length);
              row.forEach((n, idx) => pos.set(n.id, { x: xs[idx], y: curY }));
              lastBottom = curY + 21;
              curY += 78;
            }
          }
          legendY = lastBottom + 18;

          // 1) Top SMO / Governance indicator above corporate hierarchy
          if (smoNodePos) {
            const anchorTarget = pSlice.length ? pSlice.slice(0, 3) : [targetNode];
            const anchorY = pos.get(anchorTarget[0].id)?.y || targetY;
            if (anchorTarget.length === 1) {
              const ax = pos.get(anchorTarget[0].id)?.x || 430;
              drawEdge({
                x1: smoNodePos.x,
                y1: smoNodePos.y + 22,
                x2: ax,
                y2: anchorY - 23,
                label: isEn ? "Governance / SMO" : "Yönetim / SMO",
                tone: "warn",
                dashed: true,
              });
            } else {
              const gBusY = anchorY - 34;
              drawOrthogonalLine([[smoNodePos.x, smoNodePos.y + 22], [smoNodePos.x, gBusY]], pal.gold, true);
              const axList = anchorTarget.map((n) => pos.get(n.id).x);
              drawOrthogonalLine([[Math.min(...axList), gBusY], [Math.max(...axList), gBusY]], pal.gold, true);
              for (const ax of axList) {
                drawEdge({ x1: ax, y1: gBusY, x2: ax, y2: anchorY - 23, label: "", tone: "warn", dashed: true });
              }
              drawCenteredPill(smoNodePos.x, Math.round((smoNodePos.y + 22 + gBusY) / 2), isEn ? "Governance / SMO" : "Yönetim / Üst Yönetici (Md. 17/A-4)");
            }
            drawNode({
              x: smoNodePos.x,
              y: smoNodePos.y,
              w: 360,
              h: 44,
              title: isListedEntity
                ? (isEn ? "Executives (SMO) · Listed Exemption" : "Üst Düzey Yönetici · Borsa İstisnası (Md. 25)")
                : (isEn ? "Ultimate Owners / Senior Management (SMO)" : "Gerçek Faydalanıcı / Üst Düzey Yönetici (Md. 17/A)"),
              sub: isListedEntity
                ? (isEn ? "GLEIF holds entities only · Check SEC DEF 14A / Proxy" : "Küresel sicil kişi tutmaz · Genel Kurul / KAP'a bak")
                : (isEn ? "GLEIF holds entities only · Verify Trade Registry / IDs" : "Ticaret Sicili / İmza Sirküleri / Pay Defteri iste"),
              stroke: pal.gold,
              fill: pal.goldFill,
              dashed: true,
            });
          }

          // 2) Draw edges cleanly (direct edges for custom/small sets, orthogonal bus for multi-child trees)
          const useBusForSubs = !useCustomUbo && sSlice.length >= 2 && subRows.length > 0;
          const subEdgeIds = new Set(sSlice.map((n) => n.id));
          for (const e of regEdges) {
            if (useBusForSubs && e.from === targetNode.id && subEdgeIds.has(e.to)) continue;
            const p1 = pos.get(e.from);
            const p2 = pos.get(e.to);
            if (!p1 || !p2) continue;
            drawEdge({
              x1: p1.x, y1: p1.y + 21, x2: p2.x, y2: p2.y - 23,
              label: e.label || (isEn ? "Control / Parent" : "Kontrol / Bağ"),
              tone: "info",
              dashed: Boolean(e.inferredFromRegistry),
            });
          }
          if (useBusForSubs) {
            const busY = targetY + 54;
            drawOrthogonalLine([[430, targetY + 23], [430, busY]], pal.info, false);
            drawCenteredPill(430, targetY + 38, isEn ? `Subsidiaries (${sSlice.length})` : `Bağlı İştirakler (${sSlice.length})`);

            const row0Y = pos.get(subRows[0][0].id).y;
            const r0Xs = subRows[0].map((n) => pos.get(n.id).x);
            const r0Left = subRows.length > 1 ? 16 : Math.min(...r0Xs);
            const r0Right = Math.max(430, ...r0Xs);
            drawOrthogonalLine([[r0Left, busY], [r0Right, busY]], pal.info, false);
            for (const x of r0Xs) {
              drawEdge({ x1: x, y1: busY, x2: x, y2: row0Y - 22, label: "", tone: "info", dashed: false });
            }
            if (subRows.length > 1) {
              const lastRowY = pos.get(subRows[subRows.length - 1][0].id).y;
              drawOrthogonalLine([[16, busY], [16, lastRowY - 34]], pal.info, false);
              for (let rIdx = 1; rIdx < subRows.length; rIdx += 1) {
                const rowY = pos.get(subRows[rIdx][0].id).y;
                const rowBusY = rowY - 34;
                const rXs = subRows[rIdx].map((n) => pos.get(n.id).x);
                drawOrthogonalLine([[16, rowBusY], [Math.max(...rXs), rowBusY]], pal.info, false);
                for (const x of rXs) {
                  drawEdge({ x1: x, y1: rowBusY, x2: x, y2: rowY - 22, label: "", tone: "info", dashed: false });
                }
              }
            }
          }

          // 3) Draw every node cleanly in its grid slot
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
            const canDrill = !useCustomUbo && !node.isTarget && Boolean(node.label);
            drawNode({
              x: pt.x, y: pt.y, w: node.isTarget ? 290 : 240, h: node.isTarget ? 46 : 42,
              title: node.label || subjectName,
              sub: `${node.jurisdiction || node.country || "--"} · ${roleTr}${canDrill ? " ↗" : ""}`,
              stroke: isBad ? pal.bad : node.isTarget ? (registryData?.secMatched ? pal.warn : pal.info) : pal.teal,
              fill: isBad ? pal.badFill : node.isTarget ? pal.infoFill : pal.tealFill,
              dashed: node.isTarget && Boolean(registryData?.secMatched),
              tooltip: canDrill
                ? `${node.label}${node.lei ? " · LEI " + node.lei : ""} (${node.jurisdiction || node.country || "--"}) — ${isEn ? "Click to screen" : "Taramak için tıklayın"}`
                : `${node.label || subjectName}${node.lei ? " · LEI " + node.lei : ""} (${node.jurisdiction || node.country || "--"})`,
              onClick: canDrill ? () => runUniversalCheck(node.label) : null,
            });
          }
        } else {
          // Always draw structured 2-3 node KYC Ownership Drill-Down Schematic
          const targetY = 175;
          const targetBad = watchlistHits > 0;
          const topNodes = uboMode === "EXEMPT_LISTED_STOP"
            ? [
              { x: 430, y: 46, title: isEn ? "Regulated Stock Exchange" : "Düzenlenmiş Borsa Kotasyonu", sub: isEn ? "Drill-down stops here" : "Kırılım burada durur", stroke: pal.warn, fill: pal.warnFill, dashed: true, edgeLbl: isEn ? "Listed Muafiyeti" : "Borsa Muafiyeti — Belge İste" },
            ]
            : uboMode === "ROLE_BASED_FATF_R25"
            ? [
              { x: 245, y: 46, title: isEn ? "Settlor / Trustees" : "Kurucu / Mütevelli Heyeti", sub: isEn ? "Deed & Governance" : "Vakıf Senedi & Yönetim", stroke: pal.teal, fill: pal.tealFill, dashed: false, edgeLbl: isEn ? "Trust Role" : "Yönetim Rolü" },
              { x: 615, y: 46, title: isEn ? "Beneficiaries / Protector" : "Lehtarlar & Denetleyici", sub: isEn ? "Role Verification" : "Rol Bazlı Kimlik Tespiti", stroke: pal.gold, fill: pal.goldFill, dashed: true, edgeLbl: isEn ? "Beneficiary" : "Menfaat Bağlantısı" },
            ]
            : uboMode === "SOVEREIGN_SMO_PEP"
            ? [
              { x: 245, y: 46, title: isEn ? "State / Ministry Control" : "Kamu Mülkiyeti / Bakanlık", sub: isEn ? "Sovereign Exemption" : "Kamu Statüsü Belgesi", stroke: pal.teal, fill: pal.tealFill, dashed: false, edgeLbl: isEn ? "State Ownership" : "Kamu Sahipliği" },
              { x: 615, y: 46, title: isEn ? "Senior Managing Official" : "Üst Yönetici (SMO) & PEP", sub: isEn ? "PEP Screening Mandatory" : "Siyasi Nüfuz Kontrolü Zorunlu", stroke: pal.gold, fill: pal.goldFill, dashed: true, edgeLbl: isEn ? "Control & PEP" : "Yönetim Yetkisi" },
            ]
            : [
              { x: 245, y: 46, title: isEn ? "Trade Registry / Share Ledger" : "Ticaret Sicili / Hazirun Cetveli", sub: isEn ? `Natural Person >=${advisoryData?.uboDecision?.uboThresholdPct || 25}%` : `%${advisoryData?.uboDecision?.uboThresholdPct || 25}+ Gerçek Kişi Ortak`, stroke: pal.teal, fill: pal.tealFill, dashed: false, edgeLbl: isEn ? "Direct/Indirect Equity" : "Ortaklık Payı Doğrulama" },
              { x: 615, y: 46, title: isEn ? "Senior Managing Official" : "Üst Düzey Yönetici (Pseudo-UBO)", sub: isEn ? "Fallback if no >= threshold" : "Ortak bulunamazsa atanır", stroke: pal.gold, fill: pal.goldFill, dashed: true, edgeLbl: isEn ? "Fallback SMO" : "Yedek Kırılım Adımı" },
            ];

          for (const tn of topNodes) {
            drawEdge({ x1: tn.x, y1: tn.y + 22, x2: 430, y2: targetY - 24, label: tn.edgeLbl, tone: tn.stroke === pal.gold ? "warn" : "info", dashed: tn.dashed });
            drawNode({ x: tn.x, y: tn.y, w: 265, h: 42, title: tn.title, sub: tn.sub, stroke: tn.stroke, fill: tn.fill, dashed: tn.dashed });
          }
          drawNode({
            x: 430, y: targetY, w: 290, h: 44,
            title: subjectName,
            sub: targetBad
              ? (isEn ? `Target Entity · ${watchlistHits} Hit(s)` : `Hedef Varlık · ${watchlistHits} Yaptırım Eşleşmesi`)
              : (isEn ? `${trLabel(advisoryData?.entityType || "private_company", true)} · Watchlists Clear` : `${trLabel(advisoryData?.entityType || "private_company", false)} · Yaptırım Temiz`),
            stroke: targetBad ? pal.bad : pal.info,
            fill: targetBad ? pal.badFill : pal.infoFill,
            dashed: false,
          });
        }

        // Dynamic viewBox & compact legend bar at bottom
        const totalSvgH = legendY + 30;
        universalUboSvg.setAttribute("viewBox", `0 0 860 ${totalSvgH}`);
        universalUboSvg.setAttribute("height", String(totalSvgH));

        const legBg = document.createElementNS(SVG_NS, "rect");
        legBg.setAttribute("x", "80"); legBg.setAttribute("y", String(legendY));
        legBg.setAttribute("width", "700"); legBg.setAttribute("height", "22");
        legBg.setAttribute("rx", "6"); legBg.setAttribute("fill", pal.legendBg);
        legBg.setAttribute("stroke", pal.legendStroke);
        universalUboSvg.appendChild(legBg);
        for (const lg of [
          { x: 105, c: pal.info, t: isEn ? "Target Entity" : "Hedef Tüzel Kişi" },
          { x: 270, c: pal.teal, t: isEn ? "Registry / Natural Owner" : "Sicil / Gerçek Faydalanıcı" },
          { x: 470, c: pal.gold, t: isEn ? "SMO / Action Required" : "Üst Yönetici / Belge Gerekli" },
          { x: 665, c: pal.bad, t: isEn ? "Sanctions Alert" : "Malvarlığı Dondurma Riski" },
        ]) {
          const b = document.createElementNS(SVG_NS, "rect");
          b.setAttribute("x", String(lg.x)); b.setAttribute("y", String(legendY + 7)); b.setAttribute("width", "9"); b.setAttribute("height", "9"); b.setAttribute("rx", "2"); b.setAttribute("fill", lg.c);
          universalUboSvg.appendChild(b);
          const lt = document.createElementNS(SVG_NS, "text");
          lt.setAttribute("x", String(lg.x + 14)); lt.setAttribute("y", String(legendY + 15)); lt.setAttribute("fill", pal.text); lt.setAttribute("font-size", "9.5"); lt.textContent = lg.t;
          universalUboSvg.appendChild(lt);
        }
      }

      function buildUniversalPdfDossier({ level, headline, contextText, whatFound, meaning, sectorEsr, nextStep, findings, ledgerPayload }) {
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
            findingLines.push(`${g.title}: ${g.items.slice(0, 5).map(formatFindingText).join(" | ")}`);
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
          summaryLines: [contextText, whatFound, meaning, sectorEsr, nextStep, ...findingLines].filter(Boolean),
          eddChecklist: [
            { priority: riskTier, area: sectorEsr || "KYC / Uyum", action: nextStep || "-" },
          ],
          executedQueries: [],
          sanctions: { entityResults: [] },
          adverseMediaPep: { adverseHits: [], pepMatches: [] },
          ubo: { nodes: [], edges: [], ubos: [] },
        };
      }

      let activeDossierTab = "findings";
      let activeDocLawMode = "both";
      let activeDocCatFilter = "all";
      let currentDocsChecklistState = [];

      function setActiveDossierTab(tabKey) {
        activeDossierTab = tabKey || "findings";
        if (universalDossierTabs) {
          universalDossierTabs.querySelectorAll(".dossier-tab").forEach((b) => {
            const k = b.getAttribute("data-dossier-tab");
            const isAct = k === activeDossierTab;
            b.classList.toggle("active", isAct);
            b.setAttribute("aria-selected", isAct ? "true" : "false");
          });
        }
        const showAll = activeDossierTab === "all";
        if (universalFindingsList) {
          universalFindingsList.classList.toggle("tab-hidden", !showAll && activeDossierTab !== "findings");
        }
        if (universalDocsPanel) {
          universalDocsPanel.classList.toggle("tab-hidden", !showAll && activeDossierTab !== "docs");
        }
        if (universalUboWrap) {
          universalUboWrap.classList.toggle("tab-hidden", !showAll && activeDossierTab !== "ubo" && activeDossierTab !== "findings");
        }
      }

      universalDossierTabs?.addEventListener("click", (ev) => {
        const btn = ev.target?.closest?.(".dossier-tab");
        if (!btn || btn.classList.contains("hidden")) return;
        const tabKey = btn.getAttribute("data-dossier-tab");
        if (tabKey) setActiveDossierTab(tabKey);
      });

      function buildExecutiveMemo({ headline, pillLabel, contextText, whatFound, meaning, sectorEsr, nextStep, findings, docsState, amsDispositions, isEn }) {
        const lines = [
          `TEPEGÖZ ${isEn ? "COMPLIANCE BRIEF" : "UYUM GÖREVLİSİ DEĞERLENDİRME NOTU (5549 S.K.)"}`,
          `${isEn ? "Subject" : "Müşteri / Konu"}: ${headline || "-"}`,
          `${isEn ? "Verdict" : "Uyum Kararı"}: ${pillLabel}`,
          `${isEn ? "Generated" : "Tarih"}: ${new Date().toISOString().slice(0, 19).replace("T", " ")} UTC`,
        ];
        if (contextText) lines.push("", `${isEn ? "ANALYST BRIEF" : "ANALİST DEĞERLENDİRMESİ"}:\n${contextText}`);
        const summaryRows = [
          [isEn ? "Summary" : "Mevzuat Özeti", whatFound],
          [isEn ? "Ownership / UBO" : "Ortaklık / Gerçek Faydalanıcı (Md. 17/A)", meaning],
          [isEn ? "Sector / ESR" : "Sektör / ÇED-ÇSR (2872 S.K.)", sectorEsr],
          [isEn ? "Action" : "Gerekli Tedbir", nextStep],
        ].filter(([, v]) => v && v !== "-");
        if (summaryRows.length) {
          lines.push("", ...summaryRows.map(([k, v]) => `- ${k}: ${v}`));
        }
        if (Array.isArray(findings) && findings.length) {
          lines.push("", isEn ? "KEY FINDINGS:" : "TEMEL UYUM BULGULARI:");
          for (const g of findings) {
            if (!g || !Array.isArray(g.items) || !g.items.length) continue;
            lines.push(`• ${g.title}: ${g.items.slice(0, 5).map(formatFindingText).join(" ; ")}`);
          }
        }
        if (Array.isArray(docsState) && docsState.length) {
          const done = docsState.filter((d) => d.checked).length;
          lines.push("", `${isEn ? "REQUIRED DOCUMENTS" : "İSTENECEK BELGELER (MASAK / FATF)"} (${done}/${docsState.length}):`);
          for (const d of docsState) {
            const refs = [d.lawRef ? `TR: ${d.lawRef}` : "", d.tag].filter(Boolean).join(" | ");
            lines.push(`[${d.checked ? "x" : " "}] ${d.title}${refs ? ` (${refs})` : ""}`);
          }
        }
        if (amsDispositions && amsDispositions.size > 0) {
          lines.push("", isEn ? "ADVERSE MEDIA FALSE-POSITIVE DISPOSITIONS (WOLFSBERG / ACAMS):" : "WOLFSBERG / ACAMS HATALI EŞLEŞME KARARLARI (DIŞLAMA KAYDI):");
          for (const entry of amsDispositions.values()) {
            lines.push(`- [${entry.code}] ${entry.reason}: ${entry.title}`);
          }
        }
        return lines.join("\n");
      }

      function renderUniversalDocsPanel(docsItems, subjectName, trStandardRef, isEn, onProgressChange) {
        if (!universalDocsPanel) return;
        universalDocsPanel.textContent = "";
        const items = Array.isArray(docsItems) ? docsItems : [];
        if (!items.length) {
          currentDocsChecklistState = [];
          universalDocsPanel.classList.add("hidden");
          if (dossierTabDocsCnt) dossierTabDocsCnt.textContent = "0";
          return;
        }
        universalDocsPanel.classList.remove("hidden");
        activeDocCatFilter = "all";
        currentDocsChecklistState = items.map((it) => ({ ...it, checked: false }));

        const sevMarks = { bad: "●", high: "▲", warn: "◆", info: "ℹ", ok: "✓" };

        const head = document.createElement("div");
        head.className = "docs-panel-head";

        const titleWrap = document.createElement("div");
        titleWrap.className = "docs-panel-title-wrap";
        const titleEl = document.createElement("span");
        titleEl.className = "docs-panel-title";
        titleEl.textContent = isEn
          ? "Required Documents Checklist (FATF R.10 / R.24 / R.25 · Turkish Law)"
          : "İstenecek Belgeler Kontrol Listesi (5549 S.K. / MASAK · FATF R.10 / R.24 / R.25)";
        titleWrap.appendChild(titleEl);
        const progressBadge = document.createElement("span");
        progressBadge.className = "badge info mono";
        titleWrap.appendChild(progressBadge);
        head.appendChild(titleWrap);

        const copyReqBtn = document.createElement("button");
        copyReqBtn.type = "button";
        copyReqBtn.className = "btn-sm";
        copyReqBtn.textContent = isEn ? "Copy Client Request" : "Müşteri Belge Talebi Kopyala";
        copyReqBtn.addEventListener("click", async () => {
          const pending = currentDocsChecklistState.filter((d) => !d.checked);
          const listToCopy = pending.length ? pending : currentDocsChecklistState;
          const reqLines = [
            isEn
              ? `KYC / AML Onboarding Document Request — ${subjectName || "Entity"}`
              : `5549 S.K. ve MASAK Tedbirler Yönetmeliği Uyarınca Müşteri Belge Talebi — ${subjectName || "Kurum"}`,
            ...(trStandardRef
              ? [isEn
                ? `Applicable Standards: ${trStandardRef} & FATF`
                : `Dayanak Mevzuat: ${trStandardRef} (ve FATF R.10 / R.24 / R.25)`]
              : []),
            "",
            ...listToCopy.map((d, idx) => {
              const cite = activeDocLawMode === "tr"
                ? (d.lawRef ? ` [TR: ${d.lawRef}]` : "")
                : activeDocLawMode === "fatf"
                ? (d.tag ? ` [${d.tag}]` : "")
                : ` [${[d.lawRef ? `TR: ${d.lawRef}` : "", d.tag].filter(Boolean).join(" | ")}]`;
              return `${idx + 1}. ${d.title}${cite}`;
            }),
          ].join("\n");
          try {
            await navigator.clipboard.writeText(reqLines);
            showToast(
              isEn
                ? `Copied ${listToCopy.length} document request line(s) to clipboard.`
                : `${listToCopy.length} belge talebi panoya kopyalandı.`,
              "ok"
            );
          } catch {
            showToast(isEn ? "Clipboard write blocked." : "Pano erişimi engellendi.", "warn");
          }
        });
        head.appendChild(copyReqBtn);
        universalDocsPanel.appendChild(head);

        const track = document.createElement("div");
        track.className = "docs-progress-track";
        const fill = document.createElement("div");
        fill.className = "docs-progress-fill";
        track.appendChild(fill);
        universalDocsPanel.appendChild(track);

        const toolbar = document.createElement("div");
        toolbar.className = "docs-toolbar";
        const catGroup = document.createElement("div");
        catGroup.className = "finding-filter-group";
        const cats = [...new Set(currentDocsChecklistState.map((d) => d.category || "CDD"))];
        const catBtnLabels = isEn
          ? { all: "All", CDD: "Standard CDD", UBO: "UBO / Control", EDD: "EDD / Risk", TAX: "Tax (CRS/FATCA)", ESR: "ESR / Env" }
          : { all: "Tümü", CDD: "Müşterinin Tanınması", UBO: "Gerçek Faydalanıcı", EDD: "Sıkılaştırılmış Tedbir", TAX: "Vergi Uyumu", ESR: "ÇED & İSG" };

        const modeGroup = document.createElement("div");
        modeGroup.className = "docs-mode-group";
        modeGroup.setAttribute("role", "group");
        modeGroup.setAttribute("aria-label", isEn ? "Legal Citation Mode" : "Mevzuat Görünümü");
        const modeDefs = [
          ["both", isEn ? "FATF + TR Law" : "TR Mevzuatı + FATF"],
          ["tr", isEn ? "TR Law Only" : "Yalnız TR Mevzuatı"],
          ["fatf", isEn ? "FATF Only" : "Yalnız FATF"],
        ];

        const sheet = document.createElement("div");
        sheet.className = "docs-list-sheet";

        const updateProgress = () => {
          const total = currentDocsChecklistState.length;
          const done = currentDocsChecklistState.filter((d) => d.checked).length;
          const pct = total ? Math.round((done / total) * 100) : 0;
          fill.style.width = `${pct}%`;
          progressBadge.className = done === total && total > 0 ? "badge ok mono" : "badge info mono";
          progressBadge.textContent = isEn ? `${done}/${total} collected` : `${done}/${total} tamamlandı`;
          if (dossierTabDocsCnt) dossierTabDocsCnt.textContent = `${done}/${total}`;
          if (typeof onProgressChange === "function") onProgressChange(currentDocsChecklistState);
        };

        const applyDocsViewFilters = () => {
          catGroup.querySelectorAll(".finding-filter-btn").forEach((b) => {
            const act = b.getAttribute("data-doc-cat") === activeDocCatFilter;
            b.classList.toggle("active", act);
            b.setAttribute("aria-pressed", act ? "true" : "false");
          });
          modeGroup.querySelectorAll(".docs-mode-btn").forEach((b) => {
            const act = b.getAttribute("data-law-mode") === activeDocLawMode;
            b.classList.toggle("active", act);
            b.setAttribute("aria-pressed", act ? "true" : "false");
          });
          sheet.querySelectorAll(".docs-row").forEach((row) => {
            const rowCat = row.getAttribute("data-doc-cat") || "CDD";
            const match = activeDocCatFilter === "all" || rowCat === activeDocCatFilter;
            row.classList.toggle("hidden", !match);
            row.querySelectorAll(".finding-tag").forEach((t) => t.classList.toggle("hidden", activeDocLawMode === "tr"));
            row.querySelectorAll(".finding-law-pill").forEach((l) => l.classList.toggle("hidden", activeDocLawMode === "fatf"));
          });
        };

        for (const cKey of ["all", ...cats]) {
          const cnt = cKey === "all"
            ? currentDocsChecklistState.length
            : currentDocsChecklistState.filter((d) => (d.category || "CDD") === cKey).length;
          const b = document.createElement("button");
          b.type = "button";
          b.className = "finding-filter-btn" + (cKey === "all" ? " active" : "");
          b.setAttribute("data-doc-cat", cKey);
          b.setAttribute("aria-pressed", cKey === "all" ? "true" : "false");
          b.textContent = `${catBtnLabels[cKey] || cKey} (${cnt})`;
          b.addEventListener("click", () => {
            activeDocCatFilter = cKey;
            applyDocsViewFilters();
          });
          catGroup.appendChild(b);
        }
        toolbar.appendChild(catGroup);

        for (const [mKey, mLabel] of modeDefs) {
          const mb = document.createElement("button");
          mb.type = "button";
          mb.className = "docs-mode-btn" + (mKey === activeDocLawMode ? " active" : "");
          mb.setAttribute("data-law-mode", mKey);
          mb.setAttribute("aria-pressed", mKey === activeDocLawMode ? "true" : "false");
          mb.textContent = mLabel;
          mb.addEventListener("click", () => {
            activeDocLawMode = mKey;
            applyDocsViewFilters();
          });
          modeGroup.appendChild(mb);
        }
        toolbar.appendChild(modeGroup);
        universalDocsPanel.appendChild(toolbar);

        currentDocsChecklistState.forEach((docState, idx) => {
          const sev = (docState.sev === "bad" || docState.sev === "high" || docState.sev === "warn" || docState.sev === "ok") ? docState.sev : "info";
          const row = document.createElement("div");
          row.className = `finding-row docs-row ${sev}`;
          row.setAttribute("data-doc-cat", docState.category || "CDD");

          const left = document.createElement("div");
          left.className = "finding-row-left";

          const chk = document.createElement("input");
          chk.type = "checkbox";
          chk.className = "doc-check-input";
          chk.checked = Boolean(docState.checked);
          chk.setAttribute("aria-label", docState.title || `Belge ${idx + 1}`);
          chk.addEventListener("change", () => {
            docState.checked = Boolean(chk.checked);
            row.classList.toggle("is-checked", docState.checked);
            updateProgress();
          });
          left.appendChild(chk);

          const mark = document.createElement("span");
          mark.className = "finding-sev-mark";
          mark.setAttribute("aria-hidden", "true");
          mark.textContent = sevMarks[sev] || "•";
          left.appendChild(mark);

          const main = document.createElement("div");
          main.className = "finding-main";
          const titleLine = document.createElement("div");
          titleLine.className = "finding-title";
          titleLine.textContent = String(docState.title || "-");
          main.appendChild(titleLine);

          if (docState.lawRef || docState.tag) {
            const lawRow = document.createElement("div");
            lawRow.className = "finding-law-row";
            if (docState.lawRef) {
              const lawPill = document.createElement("span");
              lawPill.className = "finding-law-pill";
              lawPill.textContent = (isEn ? "TR Law: " : "TR Mevzuat: ") + String(docState.lawRef);
              lawRow.appendChild(lawPill);
            }
            if (docState.tag) {
              const tagEl = document.createElement("span");
              tagEl.className = "finding-tag";
              tagEl.textContent = String(docState.tag);
              lawRow.appendChild(tagEl);
            }
            main.appendChild(lawRow);
          }

          if (docState.meta) {
            const metaLine = document.createElement("div");
            metaLine.className = "finding-meta";
            metaLine.textContent = String(docState.meta);
            main.appendChild(metaLine);
          }

          left.appendChild(main);
          row.appendChild(left);
          sheet.appendChild(row);
        });

        universalDocsPanel.appendChild(sheet);
        applyDocsViewFilters();
        updateProgress();
      }

      function renderUniversalVerdict({ level, headline, metrics, contextText, riskFlags, whatFound, meaning, sectorEsr, nextStep, detailTab, detailSub, crossSurface, uboRenderOpts, ledgerPayload, findings, memoText, pdfDossier, defaultTab }) {
        if (!universalVerdictCard) return;
        currentAmsDispositions = new Map();
        if (universalEmptyGuide) universalEmptyGuide.classList.add("hidden");
        universalVerdictCard.classList.remove("hidden", "verdict-ok", "verdict-warn", "verdict-bad", "is-loading");
        universalVerdictCard.removeAttribute("aria-busy");
        if (universalLiveProgress) universalLiveProgress.classList.remove("is-error");
        universalVerdictCard.classList.add(level === "bad" ? "verdict-bad" : level === "warn" ? "verdict-warn" : "verdict-ok");
        const isEn = currentAiddLang === "en";
        if (universalVerdictTimestamp) {
          const nowStr = new Date().toLocaleTimeString(isEn ? "en-GB" : "tr-TR", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
          universalVerdictTimestamp.textContent = nowStr;
          universalVerdictTimestamp.classList.remove("hidden");
        }
        let pillLabel = isEn ? "APPROVABLE — LOW RISK" : "ONAYLANABİLİR — STANDART TEDBİR YETERLİ";
        if (universalTrafficPill) {
          if (level === "bad") {
            universalTrafficPill.className = "badge bad";
            pillLabel = isEn ? "HOLD — COMPLIANCE REVIEW" : "İŞLEMİ DURDUR — UYUM GÖREVLİSİ ONAYI (5549 S.K.)";
          } else if (level === "warn") {
            universalTrafficPill.className = "badge warn";
            pillLabel = isEn ? "EDD REVIEW REQUIRED" : "SIKILAŞTIRILMIŞ TEDBİRLER GEREKLİ (MD. 26/A)";
          } else {
            universalTrafficPill.className = "badge ok";
          }
          universalTrafficPill.textContent = pillLabel;
        }

        const allSections = Array.isArray(findings) ? findings.filter((g) => g && Array.isArray(g.items) && g.items.length) : [];
        const docSection = allSections.find((g) => g.isDocChecklist) || null;
        const regularFindings = allSections.filter((g) => !g.isDocChecklist);
        const docsItems = docSection ? docSection.items : [];
        const findingItemCount = regularFindings.reduce((acc, g) => acc + g.items.length, 0);

        const refreshMemo = (docsState) => {
          if (!currentUniversalState) return;
          currentUniversalState.memoText = memoText || buildExecutiveMemo({
            headline,
            pillLabel,
            contextText,
            whatFound,
            meaning,
            sectorEsr,
            nextStep,
            findings: regularFindings.length ? regularFindings : allSections,
            docsState,
            amsDispositions: currentAmsDispositions,
            isEn,
          });
        };

        currentUniversalState = {
          detailTab,
          detailSub,
          crossSurface: crossSurface || null,
          ledgerPayload,
          memoText: "",
          refreshMemo,
          pdfDossier: pdfDossier || buildUniversalPdfDossier({ level, headline, contextText, whatFound, meaning, sectorEsr, nextStep, findings: allSections, ledgerPayload }),
        };
        if (universalVerdictHeadline) universalVerdictHeadline.textContent = headline || "";
        renderUniversalSignalBar(regularFindings.length ? regularFindings : allSections, isEn);
        renderUniversalMetrics(metrics);
        renderUniversalContext(contextText, level);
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
        if (String(contextText || "").trim()) {
          universalWhatFoundVal?.closest(".universal-cell")?.classList.add("hidden");
        }
        setCell(universalMeaningVal, meaning);
        setCell(universalSectorEsrVal, SURFACE === "osint" ? sectorEsr : (sectorEsr || ""));
        const conciseNextStep = docSection && docsItems.length
          ? (docSection.trStandardRef
            ? `${isEn ? "Legal Basis" : "Mevzuat Dayanağı"}: ${docSection.trStandardRef} · FATF (${docsItems.length} ${isEn ? "docs in checklist" : "belge kontrol listesinde"})`
            : `${docsItems.length} ${isEn ? "required document(s) in Checklist tab" : "belge İstenecek Belgeler sekmesinde"}`)
          : nextStep;
        setCell(universalNextStepVal, conciseNextStep);

        renderUniversalFindings(regularFindings);
        renderUniversalDocsPanel(
          docsItems,
          String(ledgerPayload?.subject || headline || "").split(" · ")[0].trim(),
          docSection?.trStandardRef || "",
          isEn,
          refreshMemo
        );
        refreshMemo(currentDocsChecklistState);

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
        lastUniversalUboOpts = uboRenderOpts || null;
        if (universalUboWrap) {
          if (uboRenderOpts) {
            renderUniversalUboDiagram(uboRenderOpts);
          } else {
            universalUboWrap.classList.add("hidden");
          }
        }

        const hasFindings = regularFindings.length > 0;
        const hasDocs = docsItems.length > 0;
        const hasUbo = Boolean(uboRenderOpts);
        const tabCount = (hasFindings ? 1 : 0) + (hasDocs ? 1 : 0) + (hasUbo ? 1 : 0);
        if (dossierTabFindingsCnt) dossierTabFindingsCnt.textContent = String(findingItemCount);
        if (universalDossierTabs) {
          universalDossierTabs.querySelector('[data-dossier-tab="findings"]')?.classList.toggle("hidden", !hasFindings);
          universalDossierTabs.querySelector('[data-dossier-tab="docs"]')?.classList.toggle("hidden", !hasDocs);
          universalDossierTabs.querySelector('[data-dossier-tab="ubo"]')?.classList.toggle("hidden", !hasUbo);
          universalDossierTabs.querySelector('[data-dossier-tab="all"]')?.classList.toggle("hidden", tabCount < 2);
          universalDossierTabs.classList.toggle("hidden", tabCount === 0);
        }
        const initialTab = defaultTab && ((defaultTab === "all" && tabCount >= 2) || (defaultTab === "docs" && hasDocs) || (defaultTab === "ubo" && hasUbo) || (defaultTab === "findings" && hasFindings))
          ? defaultTab
          : (hasFindings ? "findings" : hasDocs ? "docs" : hasUbo ? "ubo" : "all");
        setActiveDossierTab(initialTab);
      }

      function setUniversalLoadingState(isLoading) {
        if (!universalVerdictCard || universalVerdictCard.classList.contains("hidden")) return;
        universalVerdictCard.classList.toggle("is-loading", Boolean(isLoading));
        if (isLoading) universalVerdictCard.setAttribute("aria-busy", "true");
        else universalVerdictCard.removeAttribute("aria-busy");
      }

      function showUniversalInlineError(msg) {
        if (universalLiveProgress) {
          universalLiveProgress.className = "live-strip is-error";
          universalLiveProgress.textContent = String(msg || "");
        }
        showToast(msg, "bad");
      }

      function buildDocChecklistItems(advData, isEn) {
        const detailed = Array.isArray(advData?.uboDecision?.requiredDocumentsDetailed)
          ? advData.uboDecision.requiredDocumentsDetailed
          : [];
        if (detailed.length) {
          const catLabels = isEn
            ? { CDD: "Standard CDD", UBO: "Ownership / UBO", EDD: "Enhanced Due Diligence (EDD)", TAX: "Tax Compliance", ESR: "E&S / ESR" }
            : { CDD: "Müşterinin Tanınması (Md. 7)", UBO: "Gerçek Faydalanıcı Tespiti (Md. 17/A)", EDD: "Sıkılaştırılmış Tedbirler (Md. 26/A)", TAX: "Vergi Uyumu (6677 S.K. / VUK)", ESR: "ÇED & İSG Uyumu (2872 / 6331 S.K.)" };
          return detailed.map((item) => {
            const ref = String(item.ref || "FATF R.10");
            const trRef = String(item.trRef || "").trim();
            const cat = String(item.category || "CDD");
            const sev = cat === "ESR" ? "bad" : (cat === "EDD" || ref.includes("R.19") || ref.includes("R.12")) ? "high" : cat === "UBO" ? "warn" : "info";
            return {
              sev,
              tag: ref,
              lawRef: trRef,
              category: cat,
              title: isEn ? (item.docEn || item.doc) : item.doc,
              meta: catLabels[cat] || cat,
            };
          });
        }
        const docs = Array.isArray(advData?.uboDecision?.requiredDocuments) ? advData.uboDecision.requiredDocuments : [];
        return docs.map((doc, idx) => ({ sev: "warn", tag: `#${idx + 1}`, title: doc }));
      }

      async function runUniversalCheck(rawInput) {
        const val = String(rawInput !== undefined ? rawInput : (universalInput?.value || "")).trim();
        const isEn = currentAiddLang === "en";
        if (!val) {
          showToast(isEn ? "Enter a name, IBAN, wallet, domain, or SWIFT text." : "Kontrol etmek için isim, IBAN, cüzdan, domain veya SWIFT metni girin.", "warn");
          return;
        }
        if (val.length > 120000) {
          showToast(isEn ? "Input exceeds 120,000 character limit." : "Girdi 120.000 karakter sınırını aşıyor; metni kısaltın veya dosya yükleyin.", "warn");
          return;
        }
        if (universalInput) universalInput.value = val;
        updateUniversalIntentBadge();
        const det = detectUniversalIntent(val);
        universalAbortController?.abort();
        universalAbortController = new AbortController();
        const signal = universalAbortController.signal;
        const mySeq = ++universalRunSeq;
        if (universalLiveProgress) {
          universalLiveProgress.classList.remove("is-error");
          universalLiveProgress.classList.add("hidden");
        }
        if (universalStopBtn) universalStopBtn.classList.add("hidden");
        setUniversalLoadingState(true);
        if (universalRunBtn) {
          universalRunBtn.disabled = true;
          universalRunBtn.textContent = isEn ? "Checking..." : "Kontrol Ediliyor...";
        }
        try {
          if (det.intent === "pasted_doc") {
            await submitDocumentForAnalysis(
              { filename: "yapistirilan-metin.txt", textContent: val },
              isEn ? "Pasted Text" : "Yapıştırılan Metin"
            );
            return;
          }
          if (det.intent === "crypto") {
            if (aiddCryptoAddr) aiddCryptoAddr.value = val;
            const payload = { address: val, maxHops: Number(aiddCryptoHops?.value ?? 2) };
            currentCryptoTracePayload = payload;
            const r = await fetch("/api/aidd/crypto-trace", {
              method: "POST",
              headers: apiHeaders({ "Content-Type": "application/json" }),
              body: JSON.stringify(payload),
              signal,
            });
            const d = await r.json().catch(() => null);
            if (mySeq !== universalRunSeq || signal.aborted) return;
            if (!r.ok || !d?.ok) {
              showToast(d?.error || (isEn ? "Crypto trace failed." : "Kripto taraması başarısız."));
              return;
            }
            renderCryptoResult(d);
            const hits = (d.hopHits || []).length;
            const score = Number(d.exposureScore || 0);
            const level = d.directHit || d.riskTier === "CRITICAL" || d.riskTier === "HIGH" || hits > 0 ? "bad" : (d.riskTier === "MEDIUM" || score >= 25) ? "warn" : "ok";
            const topHop = (d.hopHits || [])[0] || null;
            const cryptoContext = level === "bad"
              ? (isEn
                ? `${d.chain} wallet shows ${trLabel(d.exposureType || "DIRECT_SANCTIONED", true)}${topHop?.label ? ` (${topHop.label})` : ""}. Transferring funds triggers OFAC sanctions and VASP Travel Rule hold obligations.`
                : `Bu ${d.chain} adresi doğrudan veya çok adımlı olarak yaptırımlı bir adresle (${topHop?.label || "OFAC listeli cüzdan/mikser"}) ilişkilidir (${trLabel(d.exposureType || "DIRECT_SANCTIONED", false)}). Varlık dondurma ve VASP Travel Rule yükümlülüğü gereği işlem durdurulmalıdır.`)
              : level === "warn"
              ? (isEn
                ? `${d.chain} wallet shows indirect taint signals (score ${score}/100) across recent hops. Verify counterparty source of funds before releasing.`
                : `Bu ${d.chain} adresinin son işlem adımlarında dolaylı fon teması izleri (skor ${score}/100) görüldü. İşlemi onaylamadan önce karşı tarafın fon kaynağı doğrulanmalıdır.`)
              : (isEn
                ? `Inspected ${d.txCount ?? 0} recent ${d.chain} transactions up to ${payload.maxHops} hop(s) with no OFAC sanctioned wallet or mixer contact.`
                : `Son ${d.txCount ?? 0} ${d.chain} işlemi ${payload.maxHops} adım derinliğe kadar tarandı; yaptırımlı cüzdan veya mikser teması saptanmadı.`);
            renderUniversalVerdict({
              level,
              headline: `${d.chain} · ${val.slice(0, 14)}…`,
              metrics: [
                { label: isEn ? "Exposure Score" : "Risk Skoru", value: `${score}/100`, tone: level },
                { label: isEn ? "Sanctioned Hops" : "Yaptırım Teması", value: String(hits), tone: hits > 0 ? "bad" : "ok" },
                { label: isEn ? "Inspected Tx" : "İncelenen İşlem", value: String(d.txCount ?? 0), tone: "info" },
              ],
              contextText: cryptoContext,
              riskFlags: level === "bad"
                ? [{ text: isEn ? `Sanctioned Hop Hit (${hits})` : `Yaptırımlı Fon Teması (${hits})`, cls: "badge bad" }]
                : level === "warn"
                ? [{ text: isEn ? `Indirect Taint (${score}/100)` : `Dolaylı Risk (${score}/100)`, cls: "badge warn" }]
                : [{ text: isEn ? "No OFAC Wallet Exposure" : "Yaptırımlı Cüzdan Teması Yok", cls: "badge ok" }],
              whatFound: trLabel(d.exposureType || "CLEAN_NO_EXPOSURE", isEn),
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
                  clean: !(d.hopHits || []).length,
                  passedLabel: isEn ? `OFAC Wallet Screen (${d.txCount ?? 0} tx)` : `OFAC Cüzdan Taraması (${d.txCount ?? 0} işlem)`,
                  items: (d.hopHits || []).length
                    ? d.hopHits.slice(0, 6).map((h) => ({
                        sev: "bad",
                        tag: `Adım ${h.hop}`,
                        title: h.label || h.address,
                        meta: `${h.source || "OFAC"} · ${h.address || ""}`,
                      }))
                    : [{ sev: "ok", tag: "TEMİZ", title: isEn ? `No sanctioned counterparty found (${d.txCount ?? 0} tx inspected)` : `Yaptırımlı karşı taraf bulunmadı (${d.txCount ?? 0} işlem incelendi)` }],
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
              signal,
            });
            const d = await r.json().catch(() => null);
            if (mySeq !== universalRunSeq || signal.aborted) return;
            if (!r.ok || !d?.ok) {
              showToast(d?.error || (isEn ? "Payment screen failed." : "Ödeme taraması başarısız."));
              return;
            }
            renderPaymentResult(d);
            const alerts = Array.isArray(d.alerts) ? d.alerts : [];
            const act = String(d.recommendedAction || "RELEASE");
            const level = act === "BLOCK_HOLD" || d.riskTier === "CRITICAL" ? "bad" : (act !== "RELEASE" || alerts.length > 0 || Number(d.riskScore || 0) >= 30) ? "warn" : "ok";
            const pm = d.parsedMessage || {};
            const parties = (pm.parties || []).map((p) => (typeof p === "string" ? p : (p.name || p.label || ""))).filter(Boolean);
            const sender = pm.orderingCustomer?.name || parties[0] || "";
            const receiver = pm.beneficiaryCustomer?.name || parties[1] || "";
            const amountStr = pm.amount ? `${Number(pm.amount).toLocaleString(isEn ? "en-US" : "tr-TR")} ${pm.currency || ""}`.trim() : "";
            const ref = pm.reference || "";
            const valueDate = pm.valueDate || "";
            const remit = pm.remittanceInfo || "";
            const transferSummary = [sender && receiver ? `${sender} → ${receiver}` : (sender || receiver), amountStr, valueDate, ref ? `Ref: ${ref}` : ""].filter(Boolean).join(" · ");
            const alertTitles = alerts.slice(0, 3).map((a) => a.message || trLabel(a.category || a.severity, isEn)).filter(Boolean).join("; ");
            const paymentContext = level === "bad"
              ? (isEn
                ? `${transferSummary ? `Transfer (${transferSummary}) ` : "Payment message "}triggered critical compliance hold: ${alertTitles}. Settlement must be blocked until Compliance/MLRO clears sanctions and dual-use trade controls.`
                : `${transferSummary ? `${transferSummary} havalesi ` : "Ödeme mesajı "}kritik uyum engeline takıldı (${alertTitles}). Yaptırımlı banka/taraf ve çift kullanımlı ürün (TBML) kontrolleri nedeniyle mutabakat durdurulmalıdır.`)
              : level === "warn"
              ? (isEn
                ? `${transferSummary ? `Transfer (${transferSummary}) ` : "Payment message "}raised ${alerts.length} review signal(s): ${alertTitles}. Verify trade invoices and counterparties before release.`
                : `${transferSummary ? `${transferSummary} havalesinde ` : "Ödeme mesajında "}${alerts.length} inceleme sinyali saptandı (${alertTitles}). Serbest bırakmadan önce ticari belgeler ve taraflar teyit edilmelidir.`)
              : (isEn
                ? `${transferSummary ? `Transfer (${transferSummary}) ` : "Payment message "}passed BIC sanctions, maritime shadow-fleet, and dual-use HS checks with zero alerts.`
                : `${transferSummary ? `${transferSummary} havalesi ` : "Ödeme mesajı "}banka kodu (BIC), denizcilik gölge filo ve çift kullanımlı HS kontrollerinden uyarısız geçti.`);
            renderUniversalVerdict({
              level,
              headline: `${String(d.detectedFormat || "ÖDEME").toUpperCase()} · ${trLabel(act, isEn)}`,
              metrics: [
                { label: isEn ? "Risk Score" : "Risk Skoru", value: `${d.riskScore ?? 0}/100`, tone: level },
                { label: isEn ? "Alerts" : "Uyarısı", value: String(alerts.length), tone: alerts.length > 0 ? level : "ok" },
                { label: isEn ? "BIC Codes" : "Banka (BIC)", value: String((d.bicAnalysis || []).length), tone: "info" },
                { label: isEn ? "Parties" : "Taraf", value: String(parties.length), tone: "info" },
              ],
              contextText: paymentContext,
              riskFlags: alerts.length
                ? alerts.slice(0, 4).map((a) => ({ text: trLabel(a.category || a.severity || "Uyarı", isEn), cls: a.severity === "CRITICAL" ? "badge bad" : "badge warn" }))
                : [{ text: isEn ? "No TBML / BIC Alert" : "Ödeme & Ticari Aklama Temiz", cls: "badge ok" }],
              whatFound: transferSummary || (isEn
                ? `${alerts.length} compliance/TBML alert(s), score ${d.riskScore ?? 0}/100`
                : `${alerts.length} uyum / ticari aklama uyarısı tespit edildi`),
              meaning: level === "bad"
                ? (isEn ? "Sanctioned BIC, dual-use goods, or shadow-fleet maritime flag triggered a hold." : "Yaptırımlı aracı/alıcı banka, çift kullanımlı ürün kodu veya gölge filo riski nedeniyle işlem bekletilmelidir.")
                : level === "warn"
                ? (isEn ? "Payment contains elevated trade or jurisdiction risk signals." : "Ödeme mesajında ticari fatura veya ülke riski açısından ek doğrulama gerektiren sinyaller var.")
                : (isEn ? "Payment message passed BIC, maritime, and dual-use checks." : "Ödeme mesajı banka, denizcilik ve çift kullanım kontrollerinden temiz geçti."),
              sectorEsr: remit
                ? `${isEn ? "Remittance / Goods" : "Açıklama / Mal"}: ${remit}`
                : (isEn ? `Trade/Maritime Check · BIC: ${(d.bicAnalysis || []).length}` : `Ticari / Denizcilik Kontrolü · Banka Kodu: ${(d.bicAnalysis || []).length}`),
              nextStep: level === "ok"
                ? (isEn ? "Release payment or save record to Audit Ledger." : "Ödemeyi serbest bırakabilir veya Denetim Defterine kaydedebilirsiniz.")
                : (isEn ? "Hold settlement, inspect commercial invoice/bill of lading, and log to Audit Ledger." : "Mutabakatı durdurun, ticari fatura/konşimento talep edin ve Denetim Defterine kaydedin."),
              detailTab: det.detailTab,
              detailSub: det.detailSub,
              crossSurface: det.crossSurface,
              uboRenderOpts: null,
              findings: [
                {
                  title: isEn ? "Payment & Trade Findings" : "Ödeme & Ticari Kontrol Bulguları",
                  clean: !alerts.length && !transferSummary,
                  passedLabel: isEn ? "BIC / Vessel / Dual-Use HS" : "BIC / Gemi / Çift Kullanımlı HS",
                  items: [
                    ...(transferSummary ? [{ sev: "", tag: "TRANSFER", title: transferSummary, meta: remit ? `${isEn ? "Remittance" : "Açıklama"}: ${remit}` : "" }] : []),
                    ...(alerts.length
                      ? alerts.slice(0, 6).map((a) => ({
                          sev: a.severity === "CRITICAL" || a.severity === "HIGH" ? "bad" : "warn",
                          tag: trLabel(a.category || a.severity || "UYARI", isEn),
                          title: a.message || a.category,
                          meta: a.detail || "",
                        }))
                      : [{ sev: "ok", tag: "TEMİZ", title: isEn ? "No BIC, vessel, or dual-use HS violation detected." : "Banka kodu (BIC), gemi/IMO veya çift kullanımlı malzeme uyarısı yok." }]),
                  ],
                },
              ],
              ledgerPayload: {
                kind: "payment",
                subject: sender || parties[0] || "SWIFT-TBML",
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
              signal,
            });
            const d = await r.json().catch(() => null);
            if (mySeq !== universalRunSeq || signal.aborted) return;
            if (!r.ok || !d?.ok) {
              showToast(d?.error || (isEn ? "Identifier check failed." : "Kimlik kontrolü başarısız."));
              return;
            }
            renderComplianceResult(d);
            const st = String(d.overallStatus || "PASS");
            const errs = (d.errors || []).length;
            const warns = (d.warnings || []).length;
            const level = st === "FAIL" || errs > 0 ? "bad" : (st === "CURE_REQUIRED" || st === "MANUAL_REVIEW" || warns > 0) ? "warn" : "ok";
            const idObj = d.identifiers || {};
            const ibanRec = (idObj.ibans || [])[0] || null;
            const leiRec = (idObj.leis || [])[0] || null;
            const vknRec = (idObj.vkns || [])[0] || null;
            const tcknRec = (idObj.tckns || [])[0] || null;
            const primaryRec = ibanRec || leiRec || vknRec || tcknRec;
            const idDetailRows = [];
            if (ibanRec) {
              idDetailRows.push({
                sev: ibanRec.valid ? (ibanRec.isOffshore || ibanRec.isHighRiskCountry ? "warn" : "ok") : "bad",
                tag: "IBAN",
                title: `${ibanRec.countryCode || "--"} · ${ibanRec.bankName || ibanRec.bankCode || "Banka"} (${ibanRec.actualLength || "-"}/${ibanRec.expectedLength || "-"} hane)`,
                meta: ibanRec.reason || "",
              });
            }
            if (leiRec) {
              idDetailRows.push({
                sev: leiRec.valid ? "ok" : "bad",
                tag: "LEI",
                title: leiRec.lei || compact,
                meta: leiRec.reason || (isEn ? "ISO 17442 mod-97 check" : "ISO 17442 mod-97 doğrulaması"),
              });
            }
            if (vknRec) {
              idDetailRows.push({
                sev: vknRec.valid ? "ok" : "bad",
                tag: "VKN",
                title: vknRec.vkn || compact,
                meta: vknRec.reason || (isEn ? "Turkish Tax ID checksum" : "GİB 10 haneli VKN kontrol hanesi"),
              });
            }
            if (tcknRec) {
              idDetailRows.push({
                sev: tcknRec.valid ? "ok" : "bad",
                tag: "TCKN",
                title: tcknRec.tckn || compact,
                meta: tcknRec.reason || (isEn ? "Turkish National ID checksum" : "NVİ 11 haneli TCKN kontrol hanesi"),
              });
            }
            const compContext = level === "bad"
              ? (isEn
                ? `${det.subtype.toUpperCase()} (${compact}) failed mathematical checksum or triggered a compliance contradiction (${primaryRec?.reason || "invalid check digit"}). Request corrected official documents before onboarding.`
                : `${det.subtype.toUpperCase()} (${compact}) matematiksel kontrol hanesi doğrulamasından geçemedi veya kritik uyum çelişkisi içeriyor (${primaryRec?.reason || "geçersiz kontrol hanesi"}). Müşteri kabulü öncesi resmi belgeyle düzeltme istenmelidir.`)
              : level === "warn"
              ? (isEn
                ? `${det.subtype.toUpperCase()} (${compact}) format is valid, but an offshore/high-risk jurisdiction or tax residency warning was raised. Review supporting self-certification.`
                : `${det.subtype.toUpperCase()} (${compact}) biçim olarak geçerli ancak offshore/yüksek riskli ülke veya vergi mukimliği uyarısı içeriyor. Öz beyan ve destekleyici belgeler incelenmelidir.`)
              : (isEn
                ? `${det.subtype.toUpperCase()} (${compact})${ibanRec?.countryCode ? ` (${ibanRec.countryCode} · ${ibanRec.bankName || ibanRec.bankCode || ""})` : ""} passed mathematical checksum (${primaryRec?.reason || "valid"}). Note: checksum confirms format validity, not account ownership or sanctions clearance.`
                : `${det.subtype.toUpperCase()} (${compact})${ibanRec?.countryCode ? ` — ${ibanRec.countryCode} ülkesi, ${ibanRec.bankName || ibanRec.bankCode || ""} kodlu banka` : ""} matematiksel doğrulamadan geçti (${primaryRec?.reason || "geçerli"}). Not: Kontrol hanesi doğrulaması yalnızca biçimi teyit eder; hesap sahipliği ve yaptırım taraması ayrıca doğrulanmalıdır.`);
            renderUniversalVerdict({
              level,
              headline: `${det.subtype.toUpperCase()} · ${compact} (${trLabel(st, isEn)})`,
              metrics: [
                { label: isEn ? "Status" : "Durum", value: trLabel(st, isEn), tone: level },
                { label: isEn ? "Errors" : "Hata", value: String(errs), tone: errs > 0 ? "bad" : "ok" },
                { label: isEn ? "Warnings" : "Uyarı", value: String(warns), tone: warns > 0 ? "warn" : "ok" },
              ],
              contextText: compContext,
              riskFlags: errs > 0
                ? [{ text: isEn ? `${errs} Checksum / Conflict Error` : `${errs} Geçersiz Kod / Çelişki`, cls: "badge bad" }]
                : warns > 0
                ? [{ text: isEn ? `${warns} Tax / Offshore Warning` : `${warns} Vergi / Ülke Riski Uyarısı`, cls: "badge warn" }]
                : [{ text: isEn ? "Checksum & Compliance Verified" : "Kontrol Hanesi & Vergi Uyumu Temiz", cls: "badge ok" }],
              whatFound: primaryRec?.reason || (isEn ? `Status: ${trLabel(st, true)}` : `Durum: ${trLabel(st, false)}`),
              meaning: level === "bad"
                ? (isEn ? "Mathematical checksum failed or severe compliance contradiction detected." : "Matematiksel kontrol hanesi geçersiz veya kritik uyum çelişkisi tespit edildi.")
                : level === "warn"
                ? (isEn ? "Identifier is valid, but offshore/high-risk or residency warning was raised." : "Kimlik formatı geçerli ancak offshore/yüksek risk veya ikametgâh uyarısı mevcut.")
                : (isEn ? "Format and check digits are valid; verify holder name against bank/registry document." : "Kod yapısı ve kontrol hanesi geçerli; hesap/sicil sahibinin adı ayrıca belgeyle eşleştirilmelidir."),
              sectorEsr: ibanRec
                ? `${ibanRec.countryCode || "--"} · ${ibanRec.isOffshore ? (isEn ? "Offshore Jurisdiction" : "Offshore Bölge") : (isEn ? "Standard Jurisdiction" : "Standart Bölge")} · FATCA/CRS`
                : (isEn ? "Identifier Validation + FATCA/CRS" : "Finansal Kimlik + FATCA/CRS Makullük Kontrolü"),
              nextStep: level === "ok"
                ? (isEn ? "Valid identifier — match holder name with bank/trade document or save to Ledger." : "Geçerli kimlik — hesap/kurum adını belgeyle eşleştirip Denetim Defterine kaydedebilirsiniz.")
                : (isEn ? "Verify supporting documents in the Payment & Tax Compliance tab." : "Ödeme & Vergi Uyumu sekmesinden gerekli düzeltme belgelerini inceleyin."),
              detailTab: det.detailTab,
              detailSub: det.detailSub,
              crossSurface: det.crossSurface,
              uboRenderOpts: null,
              findings: [
                {
                  title: isEn ? "Identifier & Tax Check Results" : "Doğrulama & Makullük Bulguları",
                  clean: !(d.errors || []).length && !(d.warnings || []).length && !idDetailRows.length,
                  passedLabel: `${det.subtype.toUpperCase()} & FATCA/CRS`,
                  items: [
                    ...idDetailRows,
                    ...(d.errors || []).map((e) => ({ sev: "bad", tag: "HATA", title: typeof e === "string" ? e : (e.message || e.code || JSON.stringify(e)) })),
                    ...(d.warnings || []).map((w) => ({ sev: "warn", tag: "UYARI", title: typeof w === "string" ? w : (w.message || w.code || JSON.stringify(w)) })),
                    ...(!(d.errors || []).length && !(d.warnings || []).length && !idDetailRows.length ? [{ sev: "ok", tag: "GEÇTİ", title: isEn ? `${compact} passed mathematical mod-97 / checksum verification.` : `${compact} matematiksel doğrulama ve uyum kontrolünden temiz geçti.` }] : []),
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
                metrics: [
                  { label: isEn ? "Verified" : "Doğrulanmış", value: String((tb.verified || []).length), tone: "ok" },
                  { label: isEn ? "Probable" : "Olası İz", value: String((tb.probable || []).length), tone: (tb.probable || []).length ? "warn" : "" },
                  { label: isEn ? "OPSEC Alerts" : "OPSEC Uyarı", value: String(alerts.length), tone: alerts.length ? level : "ok" },
                  { label: isEn ? "Leaks / Darknet" : "Sızıntı / Darknet", value: String(dos.darkwebCount ?? 0), tone: Number(dos.darkwebCount || 0) > 0 ? "bad" : "ok" },
                ],
                contextText: level === "bad"
                  ? (isEn
                    ? `High-severity OPSEC or breach/darknet exposure detected for "${val}" (${alerts.length} alert(s), ${dos.darkwebCount ?? 0} leak trace(s)). Review exposed credentials and open ports immediately.`
                    : `"${val}" için yüksek öncelikli güvenlik uyarısı veya sızıntı/darknet izi bulundu (${alerts.length} uyarı, ${dos.darkwebCount ?? 0} sızıntı izi). Aşağıdaki bulgulardan sızan kayıtları ve açık riskleri inceleyin.`)
                  : level === "warn"
                  ? (isEn
                    ? `Found ${(tb.verified || []).length} verified and ${(tb.probable || []).length} probable linked traces for "${val}" with ${alerts.length} OPSEC signal(s).`
                    : `"${val}" için ${(tb.verified || []).length} doğrulanmış, ${(tb.probable || []).length} olası iz ve ${alerts.length} güvenlik sinyali tespit edildi.`)
                  : (isEn
                    ? `${(tb.verified || []).length} verified open-source record(s) collected for "${val}" with no critical breach or darknet indicators.`
                    : `"${val}" için ${(tb.verified || []).length} doğrulanmış açık kaynak kaydı toplandı; kritik veri sızıntısı veya tehdit izi saptanmadı.`),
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
            const advDocItems = buildDocChecklistItems(d, isEn);
            renderUniversalVerdict({
              level,
              headline: `${isEn ? "Ownership & ESR Advisor" : "Kırılım & ÇSR Danışmanı"} · ${trLabel(d.entityType || "-", isEn)} (${trLabel(tier, isEn)})`,
              metrics: [
                { label: isEn ? "Threshold" : "Ortaklık Eşiği", value: `%${d.uboDecision?.uboThresholdPct ?? 25}`, tone: "info" },
                { label: isEn ? "Sector Risk" : "Sektör Riski", value: trLabel(d.sectorAssessment?.highestSectorTier || "STANDARD", isEn), tone: d.sectorAssessment?.highestSectorTier === "HIGH_RISK" ? "warn" : "ok" },
                { label: isEn ? "ESR Category" : "ÇSR Kategorisi", value: trLabel(d.esrAssessment?.category || "CATEGORY_C", isEn), tone: d.esrAssessment?.category === "CATEGORY_A" ? "bad" : "ok" },
              ],
              contextText: `${isEn ? (vrd.summaryEn || vrd.summaryTr || "") : (vrd.summaryTr || vrd.summaryEn || "")} (${trLabel(d.uboDecision?.mode || "-", isEn)} · ${isEn ? "Threshold" : "Eşik"} %${d.uboDecision?.uboThresholdPct ?? 25})`,
              riskFlags: advFlags.length ? advFlags : [{ text: isEn ? "Standard CDD Rule" : "Standart Müşteri İncelemesi Yeterli", cls: "badge ok" }],
              whatFound: isEn ? (vrd.summaryEn || vrd.summaryTr || "") : (vrd.summaryTr || vrd.summaryEn || ""),
              meaning: `${trLabel(d.uboDecision?.mode || "-", isEn)} · ${isEn ? "Threshold" : "Eşik"}: %${d.uboDecision?.uboThresholdPct ?? 25}`,
              sectorEsr: `${trLabel(d.sectorAssessment?.highestSectorTier || "STANDARD", isEn)} · ${trLabel(d.esrAssessment?.category || "CATEGORY_C", isEn)}`,
              nextStep: isEn ? (vrd.nextStepsEn || vrd.nextStepsTr || "") : (vrd.nextStepsTr || vrd.nextStepsEn || ""),
              detailTab: det.detailTab,
              detailSub: det.detailSub,
              crossSurface: det.crossSurface,
              uboRenderOpts: { subjectName: val, registryData: null, advisoryData: d, watchlistHits: 0, isEn },
              defaultTab: "docs",
              findings: advDocItems.length ? [{ title: isEn ? "Required Documents Checklist (FATF R.10 / R.24 / R.25 · Turkish Law)" : "İstenecek Belgeler Kontrol Listesi (FATF R.10 / R.24 / R.25 · TR Mevzuatı)", isDocChecklist: true, trStandardRef: d.uboDecision?.trStandardRef || "", defaultOpen: true, items: advDocItems }] : [],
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
            universalLiveProgress.className = "live-strip";
            universalLiveProgress.textContent = "";
            const labelMap = {
              watchlist: isEn ? "16 Watchlists + News" : "16 Resmi Liste + Haber",
              registry: isEn ? "GLEIF / SEC Registry" : "GLEIF / SEC Sicil",
              advisory: isEn ? "UBO & ESR Rules" : "Kırılım & ÇSR",
            };
            const row = document.createElement("div");
            row.className = "row";
            for (const [k, v] of Object.entries(kycStages)) {
              const b = document.createElement("span");
              b.className = v === "done" ? "badge ok" : v === "error" ? "badge bad" : "badge info";
              const mark = v === "done" ? "✓" : v === "error" ? "✕" : "...";
              b.textContent = `${labelMap[k]} ${mark}`;
              row.appendChild(b);
            }
            universalLiveProgress.appendChild(row);
          };
          updateKycProgress();
          if (universalStopBtn) universalStopBtn.classList.remove("hidden");

          const [scrRes, regRes, advRes] = await Promise.allSettled([
            fetch("/api/aidd/full-screen", {
              method: "POST",
              headers: apiHeaders({ "Content-Type": "application/json" }),
              body: JSON.stringify({ name: val, includeAms: true }),
              signal,
            }).then((r) => (r.ok ? r.json() : null)).then((res) => { if (!signal.aborted) { kycStages.watchlist = res ? "done" : "error"; updateKycProgress(); } return res; }),
            fetch("/api/aidd/registry-ubo", {
              method: "POST",
              headers: apiHeaders({ "Content-Type": "application/json" }),
              body: JSON.stringify({ companyName: val, lang: currentAiddLang }),
              signal,
            }).then((r) => (r.ok ? r.json() : null)).then((res) => { if (!signal.aborted) { kycStages.registry = res ? "done" : "error"; updateKycProgress(); } return res; }),
            fetch("/api/aidd/kyc-advisory", {
              method: "POST",
              headers: apiHeaders({ "Content-Type": "application/json" }),
              body: JSON.stringify({ freeTextQuery: val, isRegulatedMarketListed: false }),
              signal,
            }).then((r) => (r.ok ? r.json() : null)).then((res) => { if (!signal.aborted) { kycStages.advisory = res ? "done" : "error"; updateKycProgress(); } return res; }),
          ]);

          if (mySeq !== universalRunSeq || signal.aborted) return;
          const d = scrRes.status === "fulfilled" ? scrRes.value : null;
          if (!d?.ok) {
            showUniversalInlineError(isEn ? "Entity screening failed — check connection or retry." : "Kurum/kişi taraması başarısız — bağlantıyı kontrol edip yeniden deneyin.");
            return;
          }
          const regData = regRes.status === "fulfilled" && regRes.value?.ok ? regRes.value : null;
          let advData = advRes.status === "fulfilled" && advRes.value?.ok ? advRes.value : null;
          const isSecListed = Boolean(regData?.secMatched || regData?.secEdgar?.isPublicIssuer);

          const wlPre = d.watchlist || {};
          const amsPre = d.ams || {};
          const hitCntPre = Number(wlPre.hitCount || (Array.isArray(wlPre.matches) ? wlPre.matches.length : 0) || 0);
          const pepCntPre = Array.isArray(amsPre.pepMatches) ? amsPre.pepMatches.length : 0;
          const newsCntPre = Array.isArray(amsPre.adverseHits) ? amsPre.adverseHits.length : 0;
          const regJurisdiction = regData?.primaryEntity?.jurisdiction || regData?.primaryEntity?.country || "";
          const needsAdvRefresh = Boolean(
            (isSecListed && advData?.entityType === "private_company") ||
            regJurisdiction ||
            hitCntPre > 0 ||
            pepCntPre > 0 ||
            newsCntPre > 0
          );

          if (needsAdvRefresh) {
            const refreshedAdv = await fetch("/api/aidd/kyc-advisory", {
              method: "POST",
              headers: apiHeaders({ "Content-Type": "application/json" }),
              body: JSON.stringify({
                entityType: isSecListed ? "listed_company" : (advData?.entityType || undefined),
                isRegulatedMarketListed: isSecListed,
                jurisdiction: regJurisdiction,
                hasPep: pepCntPre > 0,
                hasSanctionsHit: hitCntPre > 0,
                hasAdverseMedia: newsCntPre > 0,
                riskLevel: hitCntPre > 0 ? "CRITICAL" : (pepCntPre > 0 || newsCntPre > 0 ? "HIGH" : ""),
                freeTextQuery: val,
              }),
              signal,
            }).then((r) => (r.ok ? r.json() : null)).catch(() => null);
            if (mySeq !== universalRunSeq || signal.aborted) return;
            if (refreshedAdv?.ok) advData = refreshedAdv;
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
          if (isSecListed) {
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
          const dedupedMatches = [];
          const seenMatchKey = new Set();
          for (const m of wlMatches) {
            const key = `${m.list || m.category || ""}|${String(m.displayName || m.name || "").toLowerCase()}`;
            if (seenMatchKey.has(key)) continue;
            seenMatchKey.add(key);
            dedupedMatches.push(m);
          }

          const matchedListNames = [...new Set(dedupedMatches.map((m) => trLabel(m.list || m.category || "LİSTE", isEn)))];
          const thresholdVal = advData?.uboDecision?.uboThresholdPct ?? 25;
          const entityContext = hitCnt > 0
            ? (isEn
              ? `"${val}" matched ${hitCnt} official sanctions record(s) across ${matchedListNames.join(", ")} (highest score %${wl.highestScore ?? "-"})${newsCnt > 0 ? ` and returned ${newsCnt} adverse media article(s)` : ""}. Any transaction or onboarding creates direct asset-freeze and regulatory exposure; halt and escalate to Compliance (MLRO).`
              : `"${val}" için ${matchedListNames.join(", ")} listelerinde ${hitCnt} resmi yaptırım / malvarlığı dondurma eşleşmesi (en yüksek skor %${wl.highestScore ?? "-"})${newsCnt > 0 ? ` ve ${newsCnt} olumsuz basın kaydı` : ""} bulundu. 6415 ve 7262 sayılı Kanunlar uyarınca işlem derhal durdurularak Uyum Görevlisi (5549 S.K.) onayına sevk edilmelidir.`)
            : isSecListed
            ? (isEn
              ? `"${val}" is clear across all 16 official sanctions & PEP watchlists. SEC EDGAR filings${regData?.secEdgar?.cik ? ` (CIK ${regData.secEdgar.cik})` : ""} and active GLEIF LEI (${regPrimary?.lei || "-"}) confirm regulated public-market status, so beneficial ownership drill-down stops at the exchange; verify senior executives (SMO) for governance.`
              : `"${val}" 16 resmi yaptırım ve Kamusal Nüfuz Sahibi (KNSK) listesinde temizdir. ${regData?.secEdgar?.cik ? `SEC EDGAR (CIK ${regData.secEdgar.cik}) ve ` : ""}GLEIF LEI (${regPrimary?.lei || "-"}) kayıtları düzenlenmiş borsaya kote statüyü doğruladığından Tedbirler Yönetmeliği Md. 17/A & 25 uyarınca ortaklık kırılımı borsa basamağında durur; temsil yetkili üst yöneticiler doğrulanır.`)
            : (isEn
              ? `"${val}" returned zero matches across 16 official watchlists. ${hasLiveUboTree ? `GLEIF mapped ${regNodes.length - 1} corporate group entities below, but global registries hold legal entities only — verify natural-person owners (>=${thresholdVal}%) via local Trade Registry / share ledger.` : `No global GLEIF/SEC hierarchy was found; verify >=${thresholdVal}% natural-person UBOs (or SMO fallback) from local Trade Registry and shareholder documents.`}`
              : `"${val}" 16 resmi yaptırım, terörün finansmanı ve KNSK listesinde temizdir. ${hasLiveUboTree ? `GLEIF sicili aşağıda ${regNodes.length - 1} bağlı kurum çıkardı; ancak küresel siciller gerçek kişi tutmadığından Tedbirler Yönetmeliği Md. 17/A uyarınca %${thresholdVal}+ gerçek faydalanıcılar yerel Ticaret Sicili ve pay defterinden (6102 TTK Md. 499) teyit edilmelidir.` : `Küresel sicillerde ortaklık ağı bulunmadı; Tedbirler Yönetmeliği Md. 17/A uyarınca %${thresholdVal}+ gerçek faydalanıcılar (tespit edilemezse Md. 17/A-4 uyarınca üst düzey yönetici) Ticaret Sicili ve pay defterinden doğrulanmalıdır.`}`);

          const whatFoundPlain = hitCnt > 0
            ? (isEn ? `Matched on ${matchedListNames.join(", ")} (max %${wl.highestScore ?? "-"})` : `${matchedListNames.join(", ")} listelerinde eşleşme bulundu (en yüksek %${wl.highestScore ?? "-"})`)
            : (isEn ? "No sanctions or PEP match found across 16 official lists." : "16 resmi yaptırım, terör ve KNSK listesinde olumsuz eşleşme çıkmadı.");
          const meaningPlain = isSecListed
            ? (isEn ? `Regulated public company exemption applies — verify executives (SMO) via SEC DEF 14A.` : `Borsaya kote şirket istisnası (Tedbirler Yön. Md. 25) geçerli — üst düzey yöneticiler ve imza yetkisi teyit edilir.`)
            : hasLiveUboTree
            ? (isEn ? `Corporate hierarchy mapped (${regNodes.length} nodes); confirm natural-person UBOs >=${thresholdVal}%.` : `Kurumsal grup şeması çıkarıldı (${regNodes.length} düğüm); %${thresholdVal}+ gerçek faydalanıcılar (Md. 17/A) belgeyle teyit edilmelidir.`)
            : (isEn ? `${trLabel(uboMode, true)} — request Trade Registry / share ledger.` : `${trLabel(uboMode, false)} — Ticaret Sicili ve pay defteri (Md. 7 & 17/A) istenmelidir.`);
          const sectorEsrPlain = `${trLabel(sectorTier, isEn)} · ${trLabel(esrCat, isEn)}`;
          const topDocsPlain = docs.slice(0, 2).join("; ");
          const nextStepPlain = det.crossSurface === "osint"
            ? (isEn ? "Deep domain/email/IP scan available on Digital Footprint surface." : "Alan adı/e-posta/IP için derin tarama Dijital İz yüzeyinde çalıştırılabilir.")
            : topDocsPlain
            ? (isEn ? `Request: ${topDocsPlain}` : `İstenecek Belgeler: ${topDocsPlain}`)
            : (level === "ok"
              ? (isEn ? "Clear to proceed; optionally save evidence to Audit Ledger." : "İşleme devam edilebilir; 5549 S.K. Md. 8 uyarınca Muhafaza Defterine kaydedilebilir.")
              : (isEn ? "Complete Enhanced Due Diligence and record in Audit Ledger." : "Sıkılaştırılmış tedbirleri (Md. 26/A) tamamlayıp Muhafaza Defterine kaydedin."));

          const entityMetrics = [
            {
              label: isEn ? "Sanctions" : "Yaptırım / Dondurma",
              value: String(hitCnt),
              sub: hitCnt > 0 ? `${isEn ? "Max Score" : "Maks Skor"} %${wl.highestScore ?? "-"}` : (isEn ? "16 lists clear" : "16 liste temiz"),
              tone: hitCnt > 0 ? "bad" : "ok",
            },
            {
              label: isEn ? "PEP Signal" : "Kamusal Nüfuz (KNSK)",
              value: String(pepCnt),
              sub: pepCnt > 0 ? (isEn ? "Review required" : "Sıkılaştırılmış tedbir") : (isEn ? "No PEP match" : "Eşleşme yok"),
              tone: pepCnt > 0 ? "warn" : "ok",
            },
            {
              label: isEn ? "Adverse News" : "Olumsuz Basın",
              value: String(newsCnt),
              sub: newsCnt > 0 ? (isEn ? "Live articles" : "Canlı haber") : (isEn ? "No hit" : "Kayıt yok"),
              tone: newsCnt > 0 ? "warn" : "ok",
            },
            {
              label: isEn ? "Registry / UBO" : "Sicil / Gerçek Faydalanıcı",
              value: hasLiveUboTree
                ? (isEn ? `${regNodes.length} nodes` : `${regNodes.length} düğüm`)
                : (uboMode === "EXEMPT_LISTED_STOP" ? (isEn ? "Listed" : "Borsa İstisnası") : (isEn ? "Docs Req." : "Belge Gerekli")),
              sub: regPrimary?.lei ? `LEI · ${regPrimary.country || "--"}` : (isEn ? "Local registry" : "Ticaret Sicili iste"),
              tone: hasLiveUboTree || uboMode === "EXEMPT_LISTED_STOP" ? "ok" : "warn",
            },
          ];

          const entityFindings = [
            {
              title: isEn ? "Sanctions & PEP Screen" : "Malvarlığı Dondurma & KNSK Bulguları (6415 / Tebliğ 21)",
              clean: !dedupedMatches.length && !pepMatches.length,
              passedLabel: isEn ? "16 Official Watchlists & PEP" : "16 Resmi Yaptırım & KNSK Listesi",
              items: [
                ...dedupedMatches.slice(0, 8).map((m) => {
                  const cleanRemarks = m.remarks ? String(m.remarks).replace(/^"+|"+$/g, "").trim() : "";
                  const shortRemarks = cleanRemarks.length > 140 ? cleanRemarks.slice(0, 138) + "…" : cleanRemarks;
                  const reasonLabel = m.matchReason
                    ? String(m.matchReason).split("+").map((p) => trLabel(p.trim(), isEn)).join(" · ")
                    : "";
                  const metaParts = [
                    reasonLabel,
                    m.countries || "",
                    m.programs ? (Array.isArray(m.programs) ? m.programs.slice(0, 2).join(", ") : String(m.programs)) : "",
                    shortRemarks,
                  ].filter(Boolean);
                  return {
                    sev: "bad",
                    tag: trLabel(m.list || m.category || "LİSTE", isEn),
                    title: m.displayName || m.name,
                    meta: metaParts.join(" · "),
                    score: m.score != null ? `%${m.score}` : "",
                  };
                }),
                ...pepMatches.slice(0, 4).map((p) => ({
                  sev: "warn",
                  tag: `KNSK · ${p.source || "Sicil"}`,
                  title: p.entity || p.name,
                  meta: p.role || "",
                })),
                ...(!dedupedMatches.length && !pepMatches.length ? [{ sev: "ok", tag: "TEMİZ", title: isEn ? "No match across 16 official sanctions & PEP lists." : "16 resmi yaptırım, terörün finansmanı ve KNSK listesinde eşleşme yok." }] : []),
              ],
            },
            {
              title: isEn ? "Live Adverse Media" : "Canlı Olumsuz Haber & Kayıtlar",
              clean: !newsHits.length && !(Array.isArray(ams.discountedAdverseHits) && ams.discountedAdverseHits.length),
              passedLabel: isEn ? "Adverse Media" : "Olumsuz Basın",
              items: (() => {
                const discounted = Array.isArray(ams.discountedAdverseHits) ? ams.discountedAdverseHits : [];
                const rows = newsHits.length
                  ? newsHits.slice(0, 6).map((h) => {
                      const rawDate = String(h.seenDate || h.publishedAt || "").trim();
                      const fmtDate = /^\d{8}T/.test(rawDate)
                        ? `${rawDate.slice(0, 4)}-${rawDate.slice(4, 6)}-${rawDate.slice(6, 8)}`
                        : rawDate.slice(0, 16);
                      const fatfLbl = h.fatfPredicate ? (isEn ? h.fatfPredicate.en : h.fatfPredicate.tr) : "";
                      const proxLbl = h.proximityWords != null
                        ? (isEn ? `${h.proximityWords}w proximity` : `${h.proximityWords} kelime yakınlık`)
                        : "";
                      const tierLbl = h.sourceTier === "TIER_1_OFFICIAL_WIRE"
                        ? (isEn ? "Tier-1 Wire" : "1. Kademe Kaynak")
                        : h.sourceTier === "TIER_3_UNVERIFIED"
                        ? (isEn ? "Tier-3 Unverified" : "3. Kademe Doğrulanmamış")
                        : "";
                      const newsMeta = [
                        h.category ? trLabel(h.category, isEn) : "",
                        fatfLbl,
                        proxLbl,
                        tierLbl,
                        fmtDate,
                      ].filter(Boolean).join(" · ");
                      const effScore = h.adjustedScore ?? h.rdcScore;
                      return {
                        sev: h.severity === "CRITICAL" ? "bad" : (h.confidenceLevel === "LOW" && Number(effScore || 0) < 40) ? "info" : "warn",
                        tag: h.source || h.eventCode || "Basın",
                        title: h.title || h.snippet || h.name || JSON.stringify(h),
                        meta: newsMeta,
                        score: effScore != null ? String(effScore) : "",
                        confidenceLevel: h.confidenceLevel || "MEDIUM",
                        allowDisposition: true,
                        suggestedDispositionCode: h.suggestedDispositionCode || "",
                        itemKey: h.url || h.title || "",
                        url: h.url || "",
                      };
                    })
                  : [{ sev: "ok", tag: "TEMİZ", title: isEn ? "No adverse media hit returned." : "Olumsuz haber taramasında gerçek suç/yaptırım eşleşmesi dönmedi." }];
                if (discounted.length) {
                  const codes = [...new Set(discounted.map((d) => d.suggestedDispositionCode).filter(Boolean))].join(", ") || "FP-THR";
                  rows.push({
                    sev: "info",
                    tag: "WOLFSBERG NNS",
                    title: isEn
                      ? `${discounted.length} victim/bystander/civil article(s) auto-discounted (${codes})`
                      : `${discounted.length} mağdur/üçüncü taraf/hukuki haber Wolfsberg NNS metodolojisiyle otomatik elendi (${codes})`,
                    meta: discounted.slice(0, 2).map((d) => `${d.suggestedDispositionCode || "FP"}: ${d.title || ""}`).join(" | "),
                  });
                }
                return rows;
              })(),
            },
            {
              title: isEn ? "Official Corporate Registry (GLEIF / SEC)" : "Resmi Şirket Sicili (GLEIF / SEC)",
              items: regPrimary
                ? [
                    {
                      sev: "ok",
                      tag: "GLEIF LEI",
                      title: regPrimary.legalName || val,
                      meta: [
                        `LEI: ${regPrimary.lei || "-"}`,
                        regPrimary.country || "--",
                        trLabel(regPrimary.status || "-", isEn),
                        regPrimary.nativeLegalName && regPrimary.nativeLegalName !== regPrimary.legalName
                          ? `${isEn ? "Native" : "Orijinal ad"}: ${regPrimary.nativeLegalName}`
                          : "",
                      ].filter(Boolean).join(" · "),
                    },
                    ...(regData?.secEdgar?.cik
                      ? [{
                          sev: "ok",
                          tag: "SEC EDGAR",
                          title: `CIK ${regData.secEdgar.cik}${regData.secEdgar.tickers?.[0] ? ` (${regData.secEdgar.tickers[0]})` : ""}`,
                          meta: [
                            regData.secEdgar.form || "10-K",
                            regData.secEdgar.fileDate || "",
                            isEn ? "10-K & DEF 14A Executives (SMO)" : "Üst Yönetici (SMO) Kayıtları",
                          ].filter(Boolean).join(" · "),
                          url: `https://www.sec.gov/edgar/browse/?CIK=${encodeURIComponent(regData.secEdgar.cik)}`,
                        }]
                      : []),
                    ...(regNodes.length > 1
                      ? [{
                          sev: "",
                          tag: isEn ? "GRAPH" : "AĞ",
                          title: isEn ? `${regNodes.length - 1} linked group entities mapped below` : `${regNodes.length - 1} bağlı grup şirketi aşağıdaki şemaya işlendi`,
                          meta: isEn ? "Click any node in the UBO diagram below to screen it directly." : "Aşağıdaki ortaklık şemasında herhangi bir düğüme tıklayarak doğrudan tarayabilirsiniz.",
                        }]
                      : []),
                  ]
                : [{ sev: "warn", tag: "SİCİL YOK", title: isEn ? "No GLEIF/SEC record found" : "GLEIF/SEC üzerinde küresel sicil kaydı bulunamadı", meta: isEn ? "Request local Trade Registry / share ledger." : "Yerel Ticaret Sicili / imza sirküleri talep edin." }],
            },
            ...(buildDocChecklistItems(advData, isEn).length ? [{
              title: isEn ? "Required Documents Checklist (FATF R.10 / R.24 / R.25 · Turkish Law)" : "İstenecek Belgeler Kontrol Listesi (FATF R.10 / R.24 / R.25 · TR Mevzuatı)",
              isDocChecklist: true,
              trStandardRef: advData?.uboDecision?.trStandardRef || "",
              defaultOpen: true,
              items: buildDocChecklistItems(advData, isEn),
            }] : []),
          ];

          if (universalLiveProgress) universalLiveProgress.classList.add("hidden");
          renderUniversalVerdict({
            level,
            headline: `${val} · ${trLabel(wl.riskLevel || "CLEAR", isEn)}`,
            metrics: entityMetrics,
            contextText: entityContext,
            riskFlags,
            whatFound: whatFoundPlain,
            meaning: meaningPlain,
            sectorEsr: sectorEsrPlain,
            nextStep: nextStepPlain,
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
        } catch (err) {
          if (err?.name === "AbortError" || mySeq !== universalRunSeq || signal.aborted) return;
          showUniversalInlineError(isEn ? "Universal check connection error." : "Akıllı kontrol bağlantı hatası.");
        } finally {
          if (mySeq === universalRunSeq) {
            setUniversalLoadingState(false);
            if (universalAbortController?.signal === signal) universalAbortController = null;
            if (universalStopBtn) universalStopBtn.classList.add("hidden");
            if (universalRunBtn) {
              universalRunBtn.disabled = false;
              universalRunBtn.textContent = isEn ? "Check" : "Kontrol Et";
            }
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
        universalRunSeq++;
        universalAbortController?.abort();
        universalAbortController = null;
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
      universalUboDownloadBtn?.addEventListener("click", () => {
        if (!universalUboSvg) return;
        const clone = universalUboSvg.cloneNode(true);
        clone.setAttribute("xmlns", SVG_NS);
        const bg = document.createElementNS(SVG_NS, "rect");
        bg.setAttribute("x", "0");
        bg.setAttribute("y", "0");
        bg.setAttribute("width", "100%");
        bg.setAttribute("height", "100%");
        bg.setAttribute("fill", getPaletteColors().bg);
        clone.insertBefore(bg, clone.firstChild);
        const xml = new XMLSerializer().serializeToString(clone);
        const rawSubj = universalUboSvg.getAttribute("data-subject") || "ubo";
        const slug = rawSubj.toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 32) || "ubo";
        triggerBlobDownload(xml, "image/svg+xml;charset=utf-8", `tepegoz-ubo-${slug}.svg`);
      });
      universalClearBtn?.addEventListener("click", () => {
        lastUniversalUboOpts = null;
        if (universalVerdictCard) {
          universalVerdictCard.classList.remove("is-loading");
          universalVerdictCard.removeAttribute("aria-busy");
          universalVerdictCard.classList.add("hidden");
        }
        if (universalVerdictTimestamp) {
          universalVerdictTimestamp.textContent = "";
          universalVerdictTimestamp.classList.add("hidden");
        }
        if (universalSignalBar) {
          universalSignalBar.textContent = "";
          universalSignalBar.classList.add("hidden");
        }
        if (universalMetricsStrip) {
          universalMetricsStrip.textContent = "";
          universalMetricsStrip.classList.add("hidden");
        }
        if (universalContextBanner) {
          universalContextBanner.textContent = "";
          universalContextBanner.classList.add("hidden");
        }
        if (universalLiveProgress) {
          universalLiveProgress.className = "live-strip hidden";
          universalLiveProgress.textContent = "";
        }
        if (universalStopBtn) universalStopBtn.classList.add("hidden");
        if (universalFindingsList) {
          universalFindingsList.textContent = "";
          universalFindingsList.classList.add("hidden");
        }
        if (universalDocsPanel) {
          universalDocsPanel.textContent = "";
          universalDocsPanel.classList.add("hidden");
        }
        if (universalDossierTabs) universalDossierTabs.classList.add("hidden");
        if (universalEmptyGuide) universalEmptyGuide.classList.remove("hidden");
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
            title: isEn ? "Documents in Packet" : "Paketteki Belgeler",
            items: [
              ...files.map((f, idx) => ({
                sev: f.level === "bad" ? "bad" : f.level === "warn" ? "warn" : "ok",
                tag: `#${idx + 1}`,
                title: f.filename,
                meta: `${f.documentTypeTr}${f.ocrUsed ? " · OCR" : ""} → ${f.decisionTr}`,
              })),
              ...failed.map((f) => ({ sev: "warn", tag: "HATA", title: f.filename, meta: f.error || f.code })),
            ],
          },
          {
            title: isEn ? "Consolidated Financial Identifiers" : "Birleştirilmiş Finansal Kimlikler",
            clean: !(sum.idSummaryParts || []).length,
            passedLabel: isEn ? "Identifiers" : "Finansal Kimlik",
            items: (sum.idSummaryParts || []).length
              ? (sum.idSummaryParts || []).map((p) => ({ sev: p.includes("HATALI") ? "bad" : "ok", tag: p.includes("HATALI") ? "HATALI" : "GEÇERLİ", title: p }))
              : [{ sev: "", tag: "BİLGİ", title: isEn ? "No IBAN/VKN/LEI/BIC found in packet." : "Paketteki belgelerde IBAN/VKN/LEI/BIC bulunmadı." }],
          },
          {
            title: isEn ? "Consolidated Screened Names" : "Pakette Taranan İsimler",
            clean: cands.length > 0 && !hits.length,
            passedLabel: isEn ? `Screened Names (${cands.length})` : `Taranan İsimler (${cands.length})`,
            items: cands.length
              ? cands.map((c) => ({
                  sev: c.hitCount > 0 ? "bad" : "ok",
                  tag: c.topMatch ? trLabel(c.topMatch.list, isEn) : "TEMİZ",
                  title: c.topMatch ? `${c.name} → ${c.topMatch.name}` : c.name,
                  meta: c.topMatch ? "" : (c.sourceFiles || []).join(", "),
                  score: c.topMatch?.score != null ? `%${c.topMatch.score}` : "",
                }))
              : [{ sev: "", tag: "BİLGİ", title: isEn ? "No labeled entity/person name detected." : "Belgelerde etiketli şirket veya kişi adı algılanmadı." }],
          },
          ...(payAlerts.length ? [{
            title: isEn ? "Payment / Trade Alerts" : "Ödeme & Dış Ticaret Uyarıları",
            items: payAlerts.slice(0, 6).map((a) => ({ sev: a.severity === "CRITICAL" ? "bad" : "warn", tag: a.file || "ÖDEME", title: a.message || a.detail || a.category })),
          }] : []),
          {
            title: isEn ? "Packet Action Checklist" : "Analist Yapılacaklar Listesi",
            defaultOpen: (sum.actionStepsTr || []).length <= 3,
            items: (sum.actionStepsTr || []).map((s, idx) => ({ sev: sum.level === "bad" ? "bad" : sum.level === "warn" ? "warn" : "ok", tag: `#${idx + 1}`, title: s })),
          },
        ];

        const bundleContext = isEn
          ? `Consolidated ${d.succeededCount}/${d.fileCount} files${d.ocrCount ? ` (${d.ocrCount} via local OCR)` : ""}, ${(sum.idSummaryParts || []).length} unique identifier(s), and ${cands.length} named party/company record(s). ${sum.whyTr || ""}`
          : `Paketteki ${d.succeededCount}/${d.fileCount} belge${d.ocrCount ? ` (${d.ocrCount} adedi yerel OCR ile)` : ""} birleştirilerek ${(sum.idSummaryParts || []).length} tekil finansal kimlik ve ${cands.length} kişi/kurum adı çapraz tarandı. ${sum.whyTr || ""}`;
        renderUniversalVerdict({
          level: sum.level || "ok",
          headline: isEn ? `KYC Packet (${d.succeededCount}/${d.fileCount} files) · ${sum.decisionTr || ""}` : `Belge Paketi (${d.succeededCount}/${d.fileCount} dosya) · ${sum.decisionTr || ""}`,
          metrics: [
            { label: isEn ? "Files" : "Belge", value: `${d.succeededCount}/${d.fileCount}`, tone: failed.length ? "warn" : "ok" },
            { label: isEn ? "Sanctions Hits" : "Yaptırım", value: String(hits.length), tone: hits.length ? "bad" : "ok" },
            { label: isEn ? "ID Errors" : "Kimlik Hata", value: String(compErrs.length), tone: compErrs.length ? "bad" : "ok" },
            { label: isEn ? "Payment Alerts" : "Ödeme Uyarı", value: String(payAlerts.length), tone: payAlerts.length ? "warn" : "ok" },
          ],
          contextText: bundleContext,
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
              { sev: d.ocrLikelyNeeded ? "warn" : "ok", tag: d.format?.toUpperCase() || "DOC", title: d.filename, meta: `${d.documentTypeTr} · ${d.extractedTextLength || 0} karakter · SHA-256: ${String(d.sha256 || "").slice(0, 14)}…` },
              ...((sum.idSummaryParts || []).length
                ? (sum.idSummaryParts || []).map((p) => ({ sev: p.includes("HATALI") ? "bad" : "ok", tag: p.includes("HATALI") ? "HATALI" : "GEÇERLİ", title: p }))
                : [{ sev: "", tag: "BİLGİ", title: isEn ? "No IBAN/VKN/LEI/BIC found inside document." : "Belgede IBAN, VKN, LEI veya BIC kodu geçmiyor." }]),
              ...compErrs.map((e) => ({ sev: "bad", tag: "HATA", title: typeof e === "string" ? e : (e.message || JSON.stringify(e)) })),
              ...compWarns.slice(0, 4).map((w) => ({ sev: "warn", tag: "UYARI", title: typeof w === "string" ? w : (w.message || JSON.stringify(w)) })),
            ],
          },
          {
            title: isEn ? "Screened Names in Document" : "Belgeden Taranan İsim & Şirketler",
            clean: cands.length > 0 && !hits.length,
            passedLabel: isEn ? `Screened Names (${cands.length})` : `Taranan İsimler (${cands.length})`,
            items: cands.length
              ? cands.map((c) => ({
                  sev: c.hitCount > 0 ? "bad" : "ok",
                  tag: c.topMatch ? trLabel(c.topMatch.list, isEn) : "TEMİZ",
                  title: c.topMatch ? `${c.name} → ${c.topMatch.name}` : c.name,
                  score: c.topMatch?.score != null ? `%${c.topMatch.score}` : "",
                }))
              : [{ sev: "", tag: "BİLGİ", title: isEn ? "No labeled entity/person name detected." : "Belge içinde etiketli şirket veya kişi adı algılanmadı." }],
          },
          ...(payAlerts.length ? [{
            title: isEn ? "Payment / Trade Alerts" : "Ödeme & Dış Ticaret Uyarıları",
            items: payAlerts.slice(0, 5).map((a) => ({ sev: a.severity === "CRITICAL" ? "bad" : "warn", tag: a.category || "ÖDEME", title: a.message || a.detail || a.category })),
          }] : []),
          {
            title: isEn ? "Analyst Action Checklist" : "Analist Yapılacaklar Listesi",
            defaultOpen: (sum.actionStepsTr || []).length <= 3,
            items: (sum.actionStepsTr || []).map((s, idx) => ({ sev: sum.level === "bad" ? "bad" : sum.level === "warn" ? "warn" : "ok", tag: `#${idx + 1}`, title: s })),
          },
        ];

        const docContext = isEn
          ? `${d.filename} (${d.documentTypeTr}${d.ocrUsed ? ", OCR" : ""}) was parsed (${d.extractedTextLength || 0} chars) and screened across ${cands.length} name(s) and ${(sum.idSummaryParts || []).length} financial identifier(s). ${sum.whyTr || ""}`
          : `${d.filename} (${d.documentTypeTr}${d.ocrUsed ? ", yerel OCR" : ""}) çözümlenerek ${d.extractedTextLength || 0} karakter metin, ${(sum.idSummaryParts || []).length} finansal kimlik ve ${cands.length} kişi/kurum adı resmi listelerde tarandı. ${sum.whyTr || ""}`;
        renderUniversalVerdict({
          level: sum.level || "ok",
          headline: `${d.filename} · ${sum.decisionTr || ""}`,
          metrics: [
            { label: isEn ? "Screened Names" : "Taranan İsim", value: String(cands.length), tone: hits.length ? "bad" : "ok" },
            { label: isEn ? "Sanctions Hits" : "Yaptırım", value: String(hits.length), tone: hits.length ? "bad" : "ok" },
            { label: isEn ? "ID Errors" : "Kimlik Hata", value: String(compErrs.length), tone: compErrs.length ? "bad" : "ok" },
            { label: isEn ? "Payment Alerts" : "Ödeme Uyarı", value: String(payAlerts.length), tone: payAlerts.length ? "warn" : "ok" },
          ],
          contextText: docContext,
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
        universalAbortController?.abort();
        universalAbortController = new AbortController();
        const signal = universalAbortController.signal;
        const mySeq = ++universalRunSeq;
        setUniversalLoadingState(true);
        if (docUploadBtn) {
          docUploadBtn.disabled = true;
          docUploadBtn.textContent = isEn ? "Reading..." : "Analiz Ediliyor...";
        }
        if (docUploadSampleBtn) docUploadSampleBtn.disabled = true;
        if (universalLiveProgress) {
          universalLiveProgress.className = "live-strip";
          universalLiveProgress.textContent = isEn
            ? `Analyzing "${labelName}": extracting text, identifiers, watchlist hits & KYC rules...`
            : `"${labelName}" inceleniyor: kimlikler, yaptırım listeleri ve KYC kuralları taranıyor...`;
        }
        try {
          const r = await fetch("/api/aidd/document-analyze", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify(payload),
            signal,
          });
          const d = await r.json().catch(() => null);
          if (mySeq !== universalRunSeq || signal.aborted) return;
          if (!r.ok || !d?.ok) {
            showUniversalInlineError(d?.error || (isEn ? "Document analysis failed." : "Belge incelenemedi."));
            return;
          }
          if (universalLiveProgress) universalLiveProgress.classList.add("hidden");
          renderDocumentAnalysisVerdict(d);
        } catch (err) {
          if (err?.name === "AbortError" || mySeq !== universalRunSeq || signal.aborted) return;
          showUniversalInlineError(isEn ? "Document upload error." : "Belge gönderilirken bağlantı hatası.");
        } finally {
          if (mySeq === universalRunSeq) {
            setUniversalLoadingState(false);
            if (universalAbortController?.signal === signal) universalAbortController = null;
            if (docUploadBtn) docUploadBtn.disabled = false;
            if (docUploadSampleBtn) docUploadSampleBtn.disabled = false;
            applyAiddLanguage(currentAiddLang);
          }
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
              metrics: [
                { label: isEn ? "Format" : "Biçim", value: `${d.format || "IMG"}`, tone: "info" },
                { label: isEn ? "GPS" : "Konum (GPS)", value: hasGps ? (isEn ? "Present" : "Var") : (isEn ? "None" : "Yok"), tone: hasGps ? "warn" : "ok" },
                { label: isEn ? "Size" : "Boyut", value: `${Math.round((d.bytes || 0) / 1024)} KB`, tone: "info" },
              ],
              contextText: hasGps
                ? (isEn
                  ? `Photo contains embedded GPS coordinates (${d.gps.latitude}, ${d.gps.longitude})${d.camera ? ` captured with ${d.camera}` : ""}. Strip EXIF metadata before sharing externally to prevent location leakage.`
                  : `Görselin içinde gömülü GPS konum koordinatları (${d.gps.latitude}, ${d.gps.longitude})${d.camera ? ` ve cihaz bilgisi (${d.camera})` : ""} bulundu. Dışarıya paylaşılmadan önce konum sızıntısını önlemek için EXIF temizlenmelidir.`)
                : (isEn
                  ? `No GPS coordinates found in image metadata; SHA-256 and perceptual hash (pHash) were computed for integrity verification.`
                  : `Görselde gömülü GPS konum verisi saptanmadı; dosya bütünlüğü ve benzerlik karşılaştırması için SHA-256 ve pHash hesaplandı.`),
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
                  { sev: "ok", tag: "SHA-256", title: d.sha256 || "-" },
                  { sev: "", tag: "pHash", title: d.pHash || "-", meta: `${isEn ? "Camera" : "Kamera"}: ${d.camera || "-"}` },
                  ...(hasGps ? [{ sev: "warn", tag: "GPS", title: `${d.gps.latitude}, ${d.gps.longitude}`, url: d.mapUrl || "" }] : []),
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
        universalToggleBtn.setAttribute("aria-expanded", universalShell.classList.contains("collapsed") ? "false" : "true");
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
        if (e.key === "Escape") {
          if (glossaryDrawer && !glossaryDrawer.classList.contains("hidden")) {
            glossaryDrawer.classList.add("hidden");
            glossaryToggleBtn?.setAttribute("aria-expanded", "false");
            applyAiddLanguage(currentAiddLang);
            return;
          }
          if (universalStopBtn && !universalStopBtn.classList.contains("hidden")) {
            universalStopBtn.click();
            return;
          }
          if (document.activeElement === universalInput && universalInput.value) {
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
      const guidedTitleUbo = document.getElementById("guidedTitleUbo");
      const guidedTitleAdv = document.getElementById("guidedTitleAdv");
      const guidedTitlePay = document.getElementById("guidedTitlePay");
      const uboBuilderCard = document.getElementById("uboBuilderCard");
      const uboBuilderTitle = document.getElementById("uboBuilderTitle");
      const uboBuilderSumBadge = document.getElementById("uboBuilderSumBadge");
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
        glossaryToggleBtn.setAttribute("aria-expanded", glossaryDrawer.classList.contains("hidden") ? "false" : "true");
        applyAiddLanguage(currentAiddLang);
      });

      function updateUboBuilderSum() {
        if (!uboBuilderSumBadge || !uboBuilderRows) return;
        let directSum = 0;
        let hasRows = false;
        uboBuilderRows.querySelectorAll(".ubo-row").forEach((row) => {
          const child = (row.querySelector(".ubo-child-in")?.value || "").trim();
          const pct = Number(row.querySelector(".ubo-pct-in")?.value || 0);
          if (!child && pct > 0) {
            directSum += pct;
            hasRows = true;
          }
        });
        if (!hasRows) {
          uboBuilderSumBadge.className = "badge hidden";
          uboBuilderSumBadge.textContent = "";
          return;
        }
        const rounded = Math.round(directSum * 10) / 10;
        const isEn = currentAiddLang === "en";
        if (rounded > 100) {
          uboBuilderSumBadge.className = "badge bad";
          uboBuilderSumBadge.textContent = isEn ? `Direct Share: ${rounded}% (>100%)` : `Doğrudan Pay: %${rounded} (>%100)`;
        } else if (rounded === 100) {
          uboBuilderSumBadge.className = "badge ok";
          uboBuilderSumBadge.textContent = isEn ? `Direct Share: 100% ✓` : `Doğrudan Pay: %100 ✓`;
        } else {
          uboBuilderSumBadge.className = "badge warn";
          uboBuilderSumBadge.textContent = isEn ? `Direct Share: ${rounded}%` : `Doğrudan Pay: %${rounded}`;
        }
      }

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
        childIn.addEventListener("input", updateUboBuilderSum);

        const pctIn = document.createElement("input");
        pctIn.type = "number";
        pctIn.className = "ubo-pct-in";
        pctIn.min = "1";
        pctIn.max = "100";
        pctIn.placeholder = "% Pay";
        pctIn.value = preset.pct !== undefined ? String(preset.pct) : "50";
        pctIn.addEventListener("input", updateUboBuilderSum);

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
          updateUboBuilderSum();
        });

        row.appendChild(ownerIn);
        row.appendChild(childIn);
        row.appendChild(pctIn);
        row.appendChild(kindSel);
        row.appendChild(ctryIn);
        row.appendChild(delBtn);
        uboBuilderRows.appendChild(row);
        updateUboBuilderSum();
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
          const uboContext = hasBad
            ? (isEn
              ? `Ownership chain for ${companyName} triggered a sanctions or OFAC 50% aggregation hit across ${(d.ubo?.nodes || []).length} nodes. Reject or escalate immediately.`
              : `${companyName} ortaklık zincirinde (${(d.ubo?.nodes || []).length} düğüm) doğrudan yaptırım veya OFAC %50 birleştirme kuralı tetiklendi. İşlem reddedilmeli veya MLRO onayına sevk edilmelidir.`)
            : uboList.length
            ? (isEn
              ? `Resolved ${uboList.length} natural-person beneficial owner(s) >= ${thresholdPct}% for ${companyName} (${uboList.map((u) => `${u.label} %${u.effectivePct}`).join(", ")}).`
              : `${companyName} için %${thresholdPct} eşiğini aşan ${uboList.length} gerçek kişi faydalanıcı hesaplandı: ${uboList.map((u) => `${u.label} (%${u.effectivePct})`).join(", ")}.`)
            : (isEn
              ? `No natural person met the ${thresholdPct}% ownership threshold for ${companyName}; designate and verify the Senior Managing Official (SMO / Pseudo-UBO).`
              : `${companyName} için %${thresholdPct} pay eşiğini aşan gerçek kişi tespit edilemedi; yönetişim kontrolü için Üst Düzey Yönetici (SMO / Pseudo-UBO) dosyaya alınmalıdır.`);
          renderUniversalVerdict({
            level: hasBad ? "bad" : hasWarn ? "warn" : "ok",
            headline: `${companyName} · ${trLabel(d.riskTier || "LOW", isEn)} (${d.overallScore ?? 0}/100)`,
            metrics: [
              { label: isEn ? "Risk Score" : "Risk Skoru", value: `${d.overallScore ?? 0}/100`, tone: hasBad ? "bad" : hasWarn ? "warn" : "ok" },
              { label: isEn ? "UBO Count" : "Gerçek Faydalanıcı", value: String(uboList.length), tone: uboList.length ? "ok" : "warn" },
              { label: isEn ? "Chain Depth" : "Zincir Derinliği", value: String(d.ubo?.maxDepth ?? 1), tone: "info" },
              { label: isEn ? "Threshold" : "Pay Eşiği", value: `%${thresholdPct}`, tone: "info" },
            ],
            contextText: uboContext,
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
            defaultTab: "all",
            findings: [
              {
                title: isEn ? "Computed Beneficial Owners (UBO)" : "Hesaplanan Gerçek Faydalanıcılar (UBO)",
                items: uboList.length
                  ? uboList.map((u) => ({ sev: u.blocked ? "bad" : "ok", tag: u.country || "--", title: u.label, meta: u.basis || "pay", score: `%${u.effectivePct}` }))
                  : [{ sev: "warn", tag: "SMO", title: isEn ? "No individual exceeded threshold — Senior Managing Official (SMO) mandatory." : "Eşiği aşan gerçek kişi yok — Üst Düzey Yönetici (Pseudo-UBO) atanmalı." }],
              },
            ],
            ledgerPayload: { kind: "aidd", subject: companyName, jurisdiction: country, scanResult: d },
          });
          universalVerdictCard?.scrollIntoView?.({ behavior: "smooth", block: "start" });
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
          metrics: [
            { label: isEn ? "Threshold" : "Ortaklık Eşiği", value: `%${d.uboDecision?.uboThresholdPct ?? 25}`, tone: "info" },
            { label: isEn ? "Sector Risk" : "Sektör Riski", value: trLabel(d.sectorAssessment?.highestSectorTier || "STANDARD", isEn), tone: d.sectorAssessment?.highestSectorTier === "HIGH_RISK" ? "warn" : "ok" },
            { label: isEn ? "ESR Category" : "ÇSR Kategorisi", value: trLabel(d.esrAssessment?.category || "CATEGORY_C", isEn), tone: d.esrAssessment?.category === "CATEGORY_A" ? "bad" : "ok" },
          ],
          contextText: `${isEn ? (vrd.summaryEn || vrd.summaryTr || "") : (vrd.summaryTr || vrd.summaryEn || "")} (${trLabel(d.uboDecision?.mode || "-", isEn)} · ${isEn ? "Threshold" : "Eşik"} %${d.uboDecision?.uboThresholdPct ?? 25})`,
          riskFlags: advFlags.length ? advFlags : [{ text: isEn ? "Standard CDD Rule" : "Standart Müşteri İncelemesi Yeterli", cls: "badge ok" }],
          whatFound: isEn ? (vrd.summaryEn || vrd.summaryTr || "") : (vrd.summaryTr || vrd.summaryEn || ""),
          meaning: `${trLabel(d.uboDecision?.mode || "-", isEn)} · ${isEn ? "Threshold" : "Eşik"}: %${d.uboDecision?.uboThresholdPct ?? 25}`,
          sectorEsr: `${trLabel(d.sectorAssessment?.highestSectorTier || "STANDARD", isEn)} · ${trLabel(d.esrAssessment?.category || "CATEGORY_C", isEn)}`,
          nextStep: (d.uboDecision?.requiredDocuments || []).slice(0, 2).join("; ") || (isEn ? vrd.nextStepsEn : vrd.nextStepsTr) || "",
          detailTab: SURFACE === "osint" ? null : "aidd",
          detailSub: SURFACE === "osint" ? null : "advisory",
          crossSurface: null,
          uboRenderOpts: { subjectName: trLabel(entityType, isEn), registryData: null, advisoryData: d, watchlistHits: 0, isEn },
          defaultTab: "docs",
          findings: buildDocChecklistItems(d, isEn).length
            ? [{ title: isEn ? "Required Documents Checklist (FATF R.10 / R.24 / R.25 · Turkish Law)" : "İstenecek Belgeler Kontrol Listesi (FATF R.10 / R.24 / R.25 · TR Mevzuatı)", isDocChecklist: true, trStandardRef: d.uboDecision?.trStandardRef || "", defaultOpen: true, items: buildDocChecklistItems(d, isEn) }]
            : [],
          ledgerPayload: { kind: "advisory_fact", subject: trLabel(entityType, isEn), jurisdiction: "", scanResult: d },
        });
      });

      function setGuidedTaskMode(mode) {
        document.querySelectorAll("#guidedTasksGrid .guided-card").forEach((c) => {
          const active = c.getAttribute("data-guided-task") === mode;
          c.classList.toggle("active", active);
          c.setAttribute("aria-selected", active ? "true" : "false");
        });
        if (uboBuilderCard) uboBuilderCard.classList.toggle("hidden", mode !== "ubo-builder");
        if (guidedAdvisoryBar) guidedAdvisoryBar.classList.toggle("hidden", mode !== "advisory");
        if (SURFACE !== "osint") {
          const showSearch = mode === "entity" || mode === "payment-crypto";
          if (universalSearchBar) universalSearchBar.classList.toggle("hidden", !showSearch);
          if (universalPresetsRow) universalPresetsRow.classList.toggle("hidden", !showSearch);
          if (docUploadZone) docUploadZone.classList.toggle("hidden", mode !== "entity");
          if (showSearch) {
            document.querySelectorAll("#universalPresetsRow [data-preset-group]").forEach((chip) => {
              chip.classList.toggle("hidden", chip.getAttribute("data-preset-group") !== mode);
            });
          }
        }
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

      try {
        const savedPal = localStorage.getItem(PALETTE_STORAGE_KEY);
        applyPalette(savedPal || "dark");
      } catch {
        applyPalette("dark");
      }
      applyAiddLanguage(currentAiddLang);
      purgeLegacyRecentQueries();
      if (SURFACE !== "osint") {
        setGuidedTaskMode("entity");
      universalEmptyGuide?.querySelectorAll("[data-quick-demo]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const modeOrTarget = btn.getAttribute("data-quick-demo") || "";
          if (modeOrTarget === "advisory") {
            setGuidedTaskMode("advisory");
            return;
          }
          if (modeOrTarget === "payment") {
            setGuidedTaskMode("payment-crypto");
            universalInput?.focus();
            return;
          }
          if (modeOrTarget) runUniversalCheck(modeOrTarget);
        });
      });
      }
      if (workspaceShell?.classList.contains("calm-mode")) {
        universalInput?.focus();
      }
      if (!(ISOLATED && SURFACE === "osint")) {
        loadAiddStatus();
        if (!workspaceShell?.classList.contains("calm-mode")) {
          ensureAdvancedAiddLoaded();
        }
      }
