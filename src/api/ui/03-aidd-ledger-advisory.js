      // --- M27: Investigation Coverage Ledger & Offline Eval Scorecard ---
      function renderLedgerState(data, listFallback) {
        if (!aiddLedgerWrap) return;
        aiddLedgerWrap.textContent = "";

        const inv = data?.investigation || (data?.id ? data : null);
        const gp = data?.goalProof || inv?.goalProof || null;
        const ch = data?.chainVerification || data?.verification || inv?.chainVerification || null;

        if (aiddLedgerChainBadge) {
          if (ch) {
            aiddLedgerChainBadge.textContent = ch.valid
              ? `SHA-256: GEÇERLİ (${ch.checkedEvents ?? 0})`
              : `SHA-256: BOZUK (#${ch.brokenAtSeq ?? "?"})`;
            aiddLedgerChainBadge.className = ch.valid ? "badge ok mono" : "badge bad mono";
          } else {
            aiddLedgerChainBadge.textContent = "SHA-256: -";
            aiddLedgerChainBadge.className = "badge mono";
          }
        }
        if (aiddLedgerProofBadge) {
          if (gp) {
            aiddLedgerProofBadge.textContent = gp.readyForSignOff ? "ONAYA HAZIR" : (gp.verdict || "EKSİK");
            aiddLedgerProofBadge.className = gp.readyForSignOff ? "badge ok" : "badge warn";
          } else {
            aiddLedgerProofBadge.textContent = "Durum: -";
            aiddLedgerProofBadge.className = "badge";
          }
        }

        if (inv && inv.id) {
          const hdr = document.createElement("div");
          hdr.className = "fw-700";
          hdr.textContent = `${inv.id} · ${inv.subject || "-"} (${inv.profile || "standard_cdd"})`;
          aiddLedgerWrap.appendChild(hdr);
        }

        if (gp) {
          const pct = Math.max(0, Math.min(100, Number(gp.coveragePct ?? 0)));
          const barRow = document.createElement("div");
          barRow.className = "bar-row";
          const bh = document.createElement("div");
          bh.className = "bar-head";
          const bLbl = document.createElement("span");
          bLbl.textContent = `Kapsam İlerlemesi (${(gp.completedChecks || []).length}/${(gp.requiredChecks || []).length})`;
          const bVal = document.createElement("span");
          bVal.className = "mono";
          bVal.textContent = `%${pct}`;
          bh.appendChild(bLbl);
          bh.appendChild(bVal);
          const tr = document.createElement("div");
          tr.className = "bar-track";
          const fl = document.createElement("div");
          fl.className = "bar-fill";
          fl.style.width = `${pct}%`;
          if (gp.readyForSignOff) fl.style.background = "var(--ok)";
          else if ((gp.unresolvedHits || []).length) fl.style.background = "var(--bad)";
          tr.appendChild(fl);
          barRow.appendChild(bh);
          barRow.appendChild(tr);
          aiddLedgerWrap.appendChild(barRow);

          if (gp.summary) {
            const sumEl = document.createElement("div");
            sumEl.className = "muted-sm";
            sumEl.textContent = gp.summary;
            aiddLedgerWrap.appendChild(sumEl);
          }

          if (Array.isArray(gp.missingChecks) && gp.missingChecks.length) {
            const missRow = document.createElement("div");
            missRow.className = "row";
            const lbl = document.createElement("span");
            lbl.className = "muted-xs";
            lbl.textContent = "Eksik Kontroller:";
            missRow.appendChild(lbl);
            for (const mk of gp.missingChecks) {
              const b = document.createElement("span");
              b.className = "badge warn mono";
              b.textContent = mk;
              missRow.appendChild(b);
            }
            aiddLedgerWrap.appendChild(missRow);
          }

          if (Array.isArray(gp.unresolvedHits) && gp.unresolvedHits.length) {
            for (const uh of gp.unresolvedHits) {
              const box = document.createElement("div");
              box.className = "alert-box CRITICAL";
              const key = typeof uh === "string" ? uh : (uh.checkKey || uh.key || JSON.stringify(uh));
              box.textContent = `Çözülmemiş Hit: ${key} (en az 8 karakter gerekçe ile kapatılmalı)`;
              aiddLedgerWrap.appendChild(box);
            }
          }
        }

        if (ch) {
          const cRow = document.createElement("div");
          cRow.className = "muted-xs mono";
          cRow.textContent = `Zincir: ${ch.valid ? "GEÇERLİ" : "BOZUK"} · Olay: ${ch.checkedEvents ?? 0} · Head: ${String(ch.headHash || "-").slice(0, 16)}`;
          aiddLedgerWrap.appendChild(cRow);
        }

        const list = Array.isArray(listFallback) ? listFallback : [];
        if (list.length) {
          const listHdr = document.createElement("div");
          listHdr.className = "muted-xs fw-700 mt-xs";
          listHdr.textContent = `Kayıtlı Defterler (${list.length}):`;
          aiddLedgerWrap.appendChild(listHdr);
          for (const item of list.slice(0, 8)) {
            const row = document.createElement("div");
            row.className = "row row-between";
            const info = document.createElement("span");
            info.className = "mono muted-xs";
            info.textContent = `${item.id} · ${item.subject || "-"} · %${item.coveragePct ?? 0} · ${item.readyForSignOff ? "✓ Hazır" : "Eksik"}`;
            const openBtn = document.createElement("button");
            openBtn.type = "button";
            openBtn.className = "btn-sm";
            openBtn.textContent = "Yükle";
            openBtn.addEventListener("click", () => {
              if (aiddLedgerInvId) aiddLedgerInvId.value = item.id;
              if (aiddLedgerSubject && item.subject) aiddLedgerSubject.value = item.subject;
              loadSingleLedger(item.id);
            });
            row.appendChild(info);
            row.appendChild(openBtn);
            aiddLedgerWrap.appendChild(row);
          }
        } else if (!inv && !ch) {
          aiddLedgerWrap.textContent = "Henüz kayıtlı soruşturma kapsam defteri yok.";
        }
      }

      async function loadLedgerList(activeData = null) {
        try {
          const r = await fetch("/api/aidd/ledger", { headers: apiHeaders() });
          const d = await r.json().catch(() => null);
          const list = Array.isArray(d?.investigations) ? d.investigations : [];
          renderLedgerState(activeData, list);
        } catch {
          if (activeData) renderLedgerState(activeData, []);
        }
      }

      async function loadSingleLedger(id) {
        if (!id) return null;
        try {
          const r = await fetch("/api/aidd/ledger?id=" + encodeURIComponent(id), { headers: apiHeaders() });
          const d = await r.json().catch(() => null);
          if (r.ok && d?.ok) {
            await loadLedgerList(d);
            return d;
          }
        } catch {}
        return null;
      }

      aiddLedgerRecordBtn?.addEventListener("click", async () => {
        const id = (aiddLedgerInvId?.value || "").trim();
        const subject = (aiddLedgerSubject?.value || "").trim();
        const checkKey = (aiddLedgerCheckKey?.value || "").trim();
        const status = (aiddLedgerStatus?.value || "checked_no_hit").trim();
        const rationale = (aiddLedgerRationale?.value || "").trim();
        if (!id) {
          showToast(currentAiddLang === "en" ? "Enter an Investigation ID." : "Soruşturma ID girin (örn. INV-2026-001).");
          return;
        }
        aiddLedgerRecordBtn.disabled = true;
        try {
          // Ensure investigation exists first
          const getRes = await fetch("/api/aidd/ledger?id=" + encodeURIComponent(id), { headers: apiHeaders() });
          if (getRes.status === 404) {
            const cr = await fetch("/api/aidd/ledger", {
              method: "POST",
              headers: apiHeaders({ "Content-Type": "application/json" }),
              body: JSON.stringify({
                action: "create",
                id,
                subject: subject || id,
                profile: "standard_cdd",
              }),
            });
            const cd = await cr.json().catch(() => null);
            if (!cr.ok || !cd?.ok) {
              showToast(cd?.error || "Soruşturma oluşturulamadı.");
              return;
            }
          }
          if (checkKey) {
            const rr = await fetch("/api/aidd/ledger", {
              method: "POST",
              headers: apiHeaders({ "Content-Type": "application/json" }),
              body: JSON.stringify({
                action: "record_coverage",
                id,
                checkKey,
                status,
                rationale,
              }),
            });
            const rd = await rr.json().catch(() => null);
            if (!rr.ok || !rd?.ok) {
              showToast(rd?.error || "Kapsam kaydı başarısız.");
              return;
            }
          }
          await loadSingleLedger(id);
          showToast(`Kapsam kaydedildi: ${id} (${checkKey})`);
        } catch {
          showToast("Ledger sunucu bağlantı hatası.");
        } finally {
          aiddLedgerRecordBtn.disabled = false;
          applyAiddLanguage(currentAiddLang);
        }
      });

      aiddLedgerVerifyBtn?.addEventListener("click", async () => {
        const id = (aiddLedgerInvId?.value || "").trim();
        if (!id) {
          showToast(currentAiddLang === "en" ? "Enter an Investigation ID to verify." : "Doğrulanacak Soruşturma ID girin.");
          return;
        }
        aiddLedgerVerifyBtn.disabled = true;
        try {
          const r = await fetch("/api/aidd/ledger", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ action: "verify", id }),
          });
          const d = await r.json().catch(() => null);
          if (!r.ok || !d?.ok) {
            showToast(d?.error || "Defter doğrulanamadı.");
            return;
          }
          const full = await loadSingleLedger(id);
          if (!full) renderLedgerState(d, []);
          const v = d.chainVerification || d.verification || d;
          showToast(v?.valid ? `Ledger zinciri sağlam (${v.checkedEvents ?? 0} olay).` : "UYARI: Ledger zincir doğrulaması başarısız!");
        } catch {
          showToast("Ledger doğrulama bağlantı hatası.");
        } finally {
          aiddLedgerVerifyBtn.disabled = false;
          applyAiddLanguage(currentAiddLang);
        }
      });

      function renderEvalScorecard(d) {
        if (!aiddEvalWrap) return;
        aiddEvalWrap.textContent = "";
        if (!d) return;

        const ov = d.overall || {};
        const gates = d.gates || { minF1: 0.90, maxFpr: 0.15 };
        const passed = Boolean(ov.passedGate);

        if (aiddEvalGateBadge) {
          aiddEvalGateBadge.textContent = passed ? `PASS (F1 ${ov.f1 ?? "-"} · FPR ${ov.fpr ?? "-"})` : `FAIL (F1 ${ov.f1 ?? "-"} · FPR ${ov.fpr ?? "-"})`;
          aiddEvalGateBadge.className = passed ? "badge ok mono" : "badge bad mono";
        }

        const kpiRow = document.createElement("div");
        kpiRow.className = "kpi-grid";
        for (const [lbl, val, cls] of [
          ["Precision", String(ov.precision ?? "-"), ""],
          ["Recall", String(ov.recall ?? "-"), ""],
          ["F1 Score", String(ov.f1 ?? "-"), passed ? "ok" : "bad"],
          ["FPR", String(ov.fpr ?? "-"), Number(ov.fpr ?? 1) <= Number(gates.maxFpr ?? 0.15) ? "ok" : "bad"],
        ]) {
          const box = document.createElement("div");
          box.className = "kpi";
          const l = document.createElement("div"); l.className = "kpi-lbl"; l.textContent = lbl;
          const v = document.createElement("div"); v.className = "kpi-val"; v.textContent = val;
          if (cls === "ok") v.style.color = "var(--ok)";
          else if (cls === "bad") v.style.color = "var(--bad)";
          box.appendChild(l); box.appendChild(v);
          kpiRow.appendChild(box);
        }
        aiddEvalWrap.appendChild(kpiRow);

        const gateNote = document.createElement("div");
        gateNote.className = "muted-xs mono";
        gateNote.textContent = `Gate: F1 >= ${gates.minF1 ?? 0.90} & FPR <= ${gates.maxFpr ?? 0.15} · Toplam Vaka: ${ov.total ?? 0} (TP:${ov.tp ?? 0} FP:${ov.fp ?? 0} TN:${ov.tn ?? 0} FN:${ov.fn ?? 0})`;
        aiddEvalWrap.appendChild(gateNote);

        const suites = d.suites || {};
        for (const [name, m] of Object.entries(suites)) {
          const sBox = document.createElement("div");
          sBox.className = "alert-box";
          const hd = document.createElement("div");
          hd.className = "fw-700 mono";
          hd.textContent = `${name} (${m.total ?? 0} vaka)`;
          sBox.appendChild(hd);

          for (const [mLabel, mVal, isFpr] of [
            ["Precision", Number(m.precision ?? 0), false],
            ["Recall", Number(m.recall ?? 0), false],
            ["F1", Number(m.f1 ?? 0), false],
            ["FPR", Number(m.fpr ?? 0), true],
          ]) {
            const br = document.createElement("div"); br.className = "bar-row mt-xs";
            const bh = document.createElement("div"); bh.className = "bar-head";
            const s1 = document.createElement("span"); s1.textContent = mLabel;
            const s2 = document.createElement("span"); s2.className = "mono"; s2.textContent = mVal.toFixed(4);
            bh.appendChild(s1); bh.appendChild(s2);
            const tr = document.createElement("div"); tr.className = "bar-track";
            const fl = document.createElement("div"); fl.className = "bar-fill";
            fl.style.width = `${Math.max(2, Math.min(100, Math.round(mVal * 100)))}%`;
            if (isFpr) {
              fl.style.background = mVal <= Number(gates.maxFpr ?? 0.15)
                ? "var(--ok)"
                : "var(--bad)";
            }
            tr.appendChild(fl); br.appendChild(bh); br.appendChild(tr);
            sBox.appendChild(br);
          }
          aiddEvalWrap.appendChild(sBox);
        }
      }

      aiddEvalRunBtn?.addEventListener("click", async () => {
        aiddEvalRunBtn.disabled = true;
        if (aiddEvalWrap) aiddEvalWrap.textContent = currentAiddLang === "en" ? "Running deterministic offline eval suites..." : "Çevrimdışı eval paketleri çalıştırılıyor...";
        try {
          const r = await fetch("/api/aidd/eval", { headers: apiHeaders() });
          const d = await r.json().catch(() => null);
          if (!r.ok || !d?.ok) {
            if (aiddEvalWrap) aiddEvalWrap.textContent = d?.error || "Eval benchmark çalıştırılamadı.";
            return;
          }
          renderEvalScorecard(d);
          showToast(d.overall?.passedGate ? "Eval Kalite Kapısı: GEÇTİ (PASS)." : "Eval Kalite Kapısı: KALDI (FAIL).");
        } catch {
          if (aiddEvalWrap) aiddEvalWrap.textContent = "Eval sunucu bağlantı hatası.";
        } finally {
          aiddEvalRunBtn.disabled = false;
          applyAiddLanguage(currentAiddLang);
        }
      });

      async function ingestScanToLedger({ kind, subject, jurisdiction, scanResult, btn }) {
        if (!scanResult) {
          showToast(currentAiddLang === "en" ? "Run a scan first before sending to the ledger." : "Deftere işlemek için önce ilgili taramayı çalıştırın.");
          return;
        }
        const existingId = (aiddLedgerInvId?.value || "").trim();
        const slugBase = String(subject || kind || "scan")
          .toUpperCase()
          .replace(/[^A-Z0-9]+/g, "-")
          .replace(/^-+|-+$/g, "")
          .slice(0, 24) || "SCAN";
        const autoId = `INV-${slugBase}-${Date.now().toString(36).slice(-4).toUpperCase()}`;
        const ledgerId = /^[A-Za-z0-9_-]{3,80}$/.test(existingId) ? existingId : autoId;

        if (btn) btn.disabled = true;
        try {
          const r = await fetch("/api/aidd/ledger", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({
              action: "ingest_scan",
              id: ledgerId,
              kind,
              subject: subject || ledgerId,
              jurisdiction: jurisdiction || "",
              scanResult,
            }),
          });
          const d = await r.json().catch(() => null);
          if (!r.ok || !d?.ok) {
            showToast(d?.error || (currentAiddLang === "en" ? "Failed to ingest scan into ledger." : "Tarama deftere işlenemedi."));
            return;
          }
          const finalId = d.id || ledgerId;
          if (aiddLedgerInvId) aiddLedgerInvId.value = finalId;
          if (aiddLedgerSubject && !aiddLedgerSubject.value.trim()) aiddLedgerSubject.value = subject || finalId;
          await loadSingleLedger(finalId);
          const pct = d.goalProof?.coveragePct ?? d.investigation?.goalProof?.coveragePct ?? "";
          showToast(
            currentAiddLang === "en"
              ? `Ingested ${kind} into ${finalId}${pct !== "" ? " (" + pct + "% coverage)" : ""}`
              : `${kind.toUpperCase()} deftere işlendi: ${finalId}${pct !== "" ? " (%" + pct + " kapsam)" : ""}`
          );
        } catch {
          showToast(currentAiddLang === "en" ? "Ledger ingest connection error." : "Defter kayıt bağlantı hatası.");
        } finally {
          if (btn) btn.disabled = false;
          applyAiddLanguage(currentAiddLang);
        }
      }

      aiddSendAiddToLedgerBtn?.addEventListener("click", () => {
        ingestScanToLedger({
          kind: "aidd",
          subject: currentAiddDossier?.companyName || (aiddCompanyInput?.value || "").trim(),
          jurisdiction: currentAiddDossier?.jurisdiction || (aiddCountryInput?.value || "").trim(),
          scanResult: currentAiddDossier,
          btn: aiddSendAiddToLedgerBtn,
        });
      });

      aiddSendPaymentToLedgerBtn?.addEventListener("click", () => {
        const parties = currentPaymentResult?.parsedMessage?.parties || [];
        const firstParty = parties.map((p) => (typeof p === "string" ? p : (p.name || p.label || ""))).find(Boolean);
        ingestScanToLedger({
          kind: "payment",
          subject: firstParty || currentAiddDossier?.companyName || "SWIFT-TBML",
          jurisdiction: currentPaymentResult?.bicAnalysis?.[0]?.countryCode || "",
          scanResult: currentPaymentResult,
          btn: aiddSendPaymentToLedgerBtn,
        });
      });

      aiddSendCompToLedgerBtn?.addEventListener("click", () => {
        ingestScanToLedger({
          kind: "compliance",
          subject: currentAiddDossier?.companyName || (aiddCompLei?.value || aiddCompIban?.value || aiddCompVkn?.value || "FATCA-CRS"),
          jurisdiction: (aiddCompTaxRes?.value || "").split(/[,;\s]+/).filter(Boolean)[0] || "",
          scanResult: currentComplianceResult,
          btn: aiddSendCompToLedgerBtn,
        });
      });

      aiddSendCryptoToLedgerBtn?.addEventListener("click", () => {
        ingestScanToLedger({
          kind: "crypto",
          subject: currentCryptoTracePayload?.address || (aiddCryptoAddr?.value || "").trim() || "CRYPTO-WALLET",
          jurisdiction: "",
          scanResult: currentCryptoResult,
          btn: aiddSendCryptoToLedgerBtn,
        });
      });

      // --- Shared Specialist Render Helpers (used by Specialist Tabs & Universal Mode) ---
      function renderFullScreenResult(name, d) {
        if (!aiddScreenResult || !d) return;
        aiddScreenResult.textContent = "";
        const wl = d.watchlist || {};
        const ams = d.ams || {};
        if (wl.cacheWarning) {
          const w = document.createElement("div");
          w.className = "alert-box MEDIUM";
          w.textContent = wl.cacheWarning;
          aiddScreenResult.appendChild(w);
        }
        const byCat = wl.hitsByCategory || {};
        const hdrRow = document.createElement("div");
        hdrRow.className = "row";
        const riskLevel = String(wl.riskLevel || "CLEAR");
        const rlBadge = document.createElement("span");
        rlBadge.className = (riskLevel === "CRITICAL" || riskLevel === "HIGH" || riskLevel === "EXACT") ? "badge bad" : (riskLevel === "MEDIUM" || riskLevel === "STRONG" || riskLevel === "POSSIBLE") ? "badge warn" : "badge ok";
        rlBadge.textContent = `${trLabel(riskLevel)} · Skor ${wl.highestScore || 0}`;
        hdrRow.appendChild(rlBadge);

        const catBadges = [
          ["Yaptırım", (byCat.SANCTIONS || []).length, "bad"],
          ["TER", (byCat.TER || []).length, "bad"],
          ["PEP", (byCat.PEP || []).length + (ams.pepMatches || []).length, "warn"],
          ["Yasaklı", (byCat.DEBARMENT || []).length, "high"],
          ["AMS", (ams.adverseHits || []).length, "info"],
        ];
        for (const [cLbl, cnt, tone] of catBadges) {
          const cb = document.createElement("span");
          cb.className = cnt > 0 ? `badge ${tone}` : "badge";
          cb.textContent = `${cLbl}: ${cnt}`;
          hdrRow.appendChild(cb);
        }
        const hdrMeta = document.createElement("span");
        hdrMeta.className = "muted-xs";
        hdrMeta.textContent = `Aktif ${wl.hitCount || 0} · Bastırılan ${wl.suppressedCount || 0}`;
        hdrRow.appendChild(hdrMeta);
        aiddScreenResult.appendChild(hdrRow);

        const sig = wl.scriptSignals || {};
        if (sig.hasNonLatin || sig.homoglyphEvasion) {
          const sigRow = document.createElement("div");
          sigRow.className = "row";
          for (const sc of (sig.scripts || [])) {
            if (sc && sc !== "Latin") {
              const b = document.createElement("span");
              b.className = "badge cyan";
              b.textContent = `[${sc}→Latin]`;
              sigRow.appendChild(b);
            }
          }
          if (sig.homoglyphEvasion) {
            const hb = document.createElement("span");
            hb.className = "badge bad";
            hb.textContent = "[Homoglyph Evasion]";
            sigRow.appendChild(hb);
          }
          if (sig.transliteratedQuery) {
            const trSpan = document.createElement("span");
            trSpan.className = "muted-xs";
            trSpan.textContent = `→ ${sig.transliteratedQuery}`;
            sigRow.appendChild(trSpan);
          }
          aiddScreenResult.appendChild(sigRow);
        }

        for (const m of (wl.matches || []).slice(0, 10)) {
          const catsArr = Array.isArray(m.categories) ? m.categories : [];
          const cats = catsArr.join("+");
          const isSancOrTer = catsArr.includes("SANCTIONS") || catsArr.includes("TER") || (m.score || 0) >= 85;
          const row = document.createElement("div");
          row.className = "finding-row " + (isSancOrTer ? "bad" : "warn");
          const left = document.createElement("div");
          left.className = "finding-row-left";
          const tagEl = document.createElement("span");
          tagEl.className = "finding-tag";
          tagEl.textContent = `${m.list || "LİSTE"}`;
          left.appendChild(tagEl);
          const main = document.createElement("div");
          main.className = "finding-main";
          const line = document.createElement("div");
          line.className = "finding-title";
          const disc = Array.isArray(m.discountReasons) && m.discountReasons.length ? ` · Fircosoft İndirim: ${m.discountReasons.join(",")}` : "";
          const delta = m.deltaReopened ? " · DELTA YENİDEN AÇILDI" : "";
          line.textContent = `${m.name} (${m.entityType}, ${m.countries?.join(",") || "--"})`;
          const meta = document.createElement("div");
          meta.className = "finding-meta";
          meta.textContent = `${cats || "LİSTE"} · Skor ${m.score}${disc}${delta} [${m.matchReason}]`;
          main.appendChild(line);
          main.appendChild(meta);
          left.appendChild(main);
          row.appendChild(left);
          const right = document.createElement("div");
          right.className = "finding-row-right";
          if (m.phoneticMatched) {
            const pb = document.createElement("span");
            pb.className = "badge violet";
            pb.textContent = "[Phonetic]";
            right.appendChild(pb);
          }
          if (m.homoglyphEvasion) {
            const hmb = document.createElement("span");
            hmb.className = "badge bad";
            hmb.textContent = "[Homoglyph Evasion]";
            right.appendChild(hmb);
          }

          const fpBtn = document.createElement("button");
          fpBtn.type = "button"; fpBtn.className = "chip"; fpBtn.textContent = "✓ Good Guy (FP)";
          fpBtn.addEventListener("click", async () => {
            const dr = await fetch("/api/aidd/dispositions", {
              method: "POST",
              headers: apiHeaders({ "Content-Type": "application/json" }),
              body: JSON.stringify({
                entityName: name,
                recordId: m.id,
                recordHash: m.recordHash,
                status: "FALSE_POSITIVE",
                rationale: "Analist tarafindan Good Guy (FP) olarak kapatildi",
              }),
            });
            const dd = await dr.json().catch(() => null);
            if (dd?.ok) {
              showToast(`Good Guy kaydedildi: ${m.name}`, "ok");
              loadAiddDispositions();
              aiddScreenBtn.click();
            }
          });
          right.appendChild(fpBtn);
          row.appendChild(right);
          aiddScreenResult.appendChild(row);
        }
        for (const p of (ams.pepMatches || [])) {
          const line = document.createElement("div");
          line.textContent = `Canlı PEP [${p.source}]: ${p.entity} — ${p.role}`;
          aiddScreenResult.appendChild(line);
        }
        for (const h of (ams.adverseHits || []).slice(0, 6)) {
          const row = document.createElement("div");
          row.textContent = `[${h.eventCode || "REG"} | ${h.stageCode || "ALL"} | RDC ${h.rdcScore || 0} | ${h.source}] ${h.title} `;
          if (isSafeHttpUrl(h.url)) {
            const a = document.createElement("a");
            a.href = h.url; a.target = "_blank"; a.rel = "noopener noreferrer"; a.textContent = "[Kaynak]";
            row.appendChild(a);
          }
          aiddScreenResult.appendChild(row);
        }
        for (const eq of (ams.executedQueries || []).slice(0, 6)) {
          const qd = document.createElement("div");
          qd.textContent = `▶ [${eq.engine}] ${eq.query} -> HTTP ${eq.status} (${eq.resultCount})`;
          aiddScreenResult.appendChild(qd);
        }
        for (const qp of (d.queryPack?.queries || [])) {
          const pd = document.createElement("div");
          pd.textContent = `[${qp.id}] ${qp.booleanQuery}`;
          aiddScreenResult.appendChild(pd);
        }
      }

      function renderPaymentResult(d) {
        currentPaymentResult = d;
        if (!aiddPaymentResultWrap || !d) return;
        aiddPaymentResultWrap.textContent = "";
        const headRow = document.createElement("div");
        headRow.className = "row";
        const actBadge = document.createElement("span");
        const act = String(d.recommendedAction || "RELEASE");
        actBadge.className = act === "BLOCK_HOLD" ? "badge bad" : (act === "ESCALATE_COMPLIANCE" || act === "ENHANCED_REVIEW") ? "badge warn" : "badge ok";
        actBadge.textContent = trLabel(act);
        const sumTxt = document.createElement("span");
        sumTxt.className = "fw-700";
        sumTxt.textContent = `[${String(d.detectedFormat || "metin").toUpperCase()}] Skor ${d.riskScore ?? 0}/100 (${trLabel(d.riskTier || "LOW")}) · ${(d.alerts || []).length} uyarı`;
        headRow.appendChild(actBadge);
        headRow.appendChild(sumTxt);
        aiddPaymentResultWrap.appendChild(headRow);

        const pm = d.parsedMessage || {};
        if (pm.currency || pm.amount || (pm.parties || []).length) {
          const pRow = document.createElement("div");
          pRow.textContent = `Tutar: ${pm.currency || "-"} ${pm.amount ?? "-"} · Taraflar: ${(pm.parties || []).map((p) => typeof p === "string" ? p : (p.name || p.label || "")).filter(Boolean).join(" → ") || "-"}`;
          aiddPaymentResultWrap.appendChild(pRow);
        }
        for (const b of (d.bicAnalysis || [])) {
          const bRow = document.createElement("div");
          bRow.className = "row";
          const bBadge = document.createElement("span");
          const br = String(b.riskLevel || "LOW").toUpperCase();
          bBadge.className = br === "CRITICAL" ? "badge bad" : br === "HIGH" ? "badge high" : br === "MEDIUM" ? "badge warn" : "badge ok";
          bBadge.textContent = `BIC ${b.bic} (${b.countryCode || "--"}) · ${b.riskLevel}`;
          bRow.appendChild(bBadge);
          const bTxt = document.createElement("span");
          bTxt.textContent = `${b.bankLabel ? b.bankLabel : ""}${(b.reasons || []).length ? " — " + b.reasons.join("; ") : ""}`;
          bRow.appendChild(bTxt);
          aiddPaymentResultWrap.appendChild(bRow);
        }
        const ma = d.maritimeAviation || {};
        for (const im of (ma.imos || [])) {
          const rEl = document.createElement("div");
          rEl.textContent = `IMO ${im.imo} · Kontrol Hanesi: ${im.validCheckDigit ? "Geçerli" : "HATALI"}${im.riskFlag ? " · " + im.riskFlag : ""}`;
          aiddPaymentResultWrap.appendChild(rEl);
        }
        for (const mm of (ma.mmsis || [])) {
          const rEl = document.createElement("div");
          rEl.textContent = `MMSI ${mm.mmsi} (MID ${mm.mid}: ${mm.flagState || "-"}) · ${mm.riskLevel}${mm.reason ? " — " + mm.reason : ""}`;
          aiddPaymentResultWrap.appendChild(rEl);
        }
        for (const tl of (ma.tails || [])) {
          const rEl = document.createElement("div");
          rEl.textContent = `Kuyruk ${tl.tail} (${tl.registry || "-"}) · ${tl.riskLevel}${tl.reason ? " — " + tl.reason : ""}`;
          aiddPaymentResultWrap.appendChild(rEl);
        }
        const du = d.dualUseTbml || {};
        for (const hs of (du.hsHits || [])) {
          const rEl = document.createElement("div");
          rEl.className = "row";
          const hBadge = document.createElement("span");
          const hr = String(hs.riskLevel || "HIGH").toUpperCase();
          hBadge.className = hr === "CRITICAL" ? "badge bad" : hr === "HIGH" ? "badge high" : "badge warn";
          hBadge.textContent = `CHPL ${hs.tier || ""} HS ${hs.code}`;
          rEl.appendChild(hBadge);
          const hTxt = document.createElement("span");
          hTxt.textContent = `${hs.category || "-"} · Risk: ${hs.riskLevel}`;
          rEl.appendChild(hTxt);
          aiddPaymentResultWrap.appendChild(rEl);
        }
        for (const al of (d.alerts || []).slice(0, 10)) {
          const box = document.createElement("div");
          box.className = `alert-box ${al.severity === "CRITICAL" ? "CRITICAL" : al.severity === "HIGH" ? "HIGH" : "MEDIUM"}`;
          box.textContent = `[${al.severity || "INFO"} | ${al.category || "ALERT"}] ${al.message || al.detail || JSON.stringify(al)}`;
          aiddPaymentResultWrap.appendChild(box);
        }
      }

      function renderComplianceResult(d) {
        currentComplianceResult = d;
        if (!aiddCompResultWrap || !d) return;
        aiddCompResultWrap.textContent = "";
        const topRow = document.createElement("div");
        topRow.className = "row";
        const stBadge = document.createElement("span");
        const st = String(d.overallStatus || "PASS");
        stBadge.className = st === "FAIL" ? "badge bad" : (st === "CURE_REQUIRED" || st === "MANUAL_REVIEW") ? "badge warn" : "badge ok";
        stBadge.textContent = st;
        const sum = document.createElement("span");
        sum.className = "fw-700";
        sum.textContent = `Skor ${d.riskScore ?? 0}/100 (${d.riskTier || "LOW"}) · Hata: ${(d.errors || []).length} · Uyarı: ${(d.warnings || []).length}`;
        topRow.appendChild(stBadge);
        topRow.appendChild(sum);
        aiddCompResultWrap.appendChild(topRow);

        const pillRow = document.createElement("div");
        pillRow.className = "row";
        const ids = d.identifiers || {};
        for (const ib of (ids.ibans || [])) {
          const p = document.createElement("span");
          p.className = ib.valid ? (ib.isOffshore || ib.isHighRiskCountry ? "badge warn" : "badge ok") : "badge bad";
          p.textContent = `IBAN ${ib.countryCode || "?"}: ${ib.valid ? "✓" : "✕"}${ib.isOffshore ? " [OFFSHORE]" : ""}`;
          pillRow.appendChild(p);
        }
        for (const le of (ids.leis || [])) {
          const p = document.createElement("span");
          p.className = le.valid ? "badge ok" : "badge bad";
          p.textContent = `LEI ${String(le.lei || "").slice(0, 8)}…: ${le.valid ? "✓" : "✕"}`;
          pillRow.appendChild(p);
        }
        for (const vk of (ids.vkns || [])) {
          const p = document.createElement("span");
          p.className = vk.valid ? "badge ok" : "badge bad";
          p.textContent = `VKN ${vk.vkn}: ${vk.valid ? "✓" : "✕"}`;
          pillRow.appendChild(p);
        }
        for (const mr of (ids.mersis || [])) {
          const p = document.createElement("span");
          p.className = mr.valid ? "badge ok" : "badge bad";
          p.textContent = `MERSİS ${mr.masked || mr.mersis}: ${mr.valid ? "✓" : "✕"}`;
          pillRow.appendChild(p);
        }
        if (pillRow.childNodes.length) aiddCompResultWrap.appendChild(pillRow);

        if (d.fatca) {
          const fRow = document.createElement("div");
          fRow.className = "row";
          const fb = document.createElement("span");
          const fs = String(d.fatca.status || "");
          fb.className = fs === "FAIL" ? "badge bad" : (fs === "CURE_REQUIRED" || fs === "MANUAL_REVIEW") ? "badge warn" : "badge info";
          fb.textContent = `FATCA · ${trLabel(d.fatca.status)}`;
          fRow.appendChild(fb);
          const fHdr = document.createElement("span");
          fHdr.textContent = `${(d.fatca.indiciaFound || []).length} ABD göstergesi · Gerekli Düzeltme Belgeleri: ${(d.fatca.requiredCureDocs || []).join(", ") || "Yok"}`;
          fRow.appendChild(fHdr);
          aiddCompResultWrap.appendChild(fRow);
        }
        if (d.crs) {
          const cRow = document.createElement("div");
          cRow.className = "row";
          const cb = document.createElement("span");
          const cs = String(d.crs.status || "");
          cb.className = cs === "FAIL" ? "badge bad" : (cs === "CURE_REQUIRED" || cs === "MANUAL_REVIEW") ? "badge warn" : "badge info";
          cb.textContent = `CRS · ${trLabel(d.crs.status)}`;
          cRow.appendChild(cb);
          const cHdr = document.createElement("span");
          cHdr.textContent = `${(d.crs.errors || []).length} hata · ${(d.crs.warnings || []).length} uyarı · Altın Pasaport İzi: ${(d.crs.cbiRbiFlags || []).length}`;
          cRow.appendChild(cHdr);
          aiddCompResultWrap.appendChild(cRow);
        }
        for (const err of (d.errors || []).slice(0, 6)) {
          const box = document.createElement("div");
          box.className = "alert-box CRITICAL";
          box.textContent = `${typeof err === "string" ? err : (err.message || err.code || JSON.stringify(err))}`;
          aiddCompResultWrap.appendChild(box);
        }
        for (const w of (d.warnings || []).slice(0, 6)) {
          const box = document.createElement("div");
          box.className = "alert-box MEDIUM";
          box.textContent = `${typeof w === "string" ? w : (w.message || w.code || JSON.stringify(w))}`;
          aiddCompResultWrap.appendChild(box);
        }
        if (d.disclaimer) {
          const disc = document.createElement("div");
          disc.className = "muted-xs";
          disc.textContent = `ℹ️ ${d.disclaimer}`;
          aiddCompResultWrap.appendChild(disc);
        }
      }

      function renderCryptoResult(d) {
        currentCryptoResult = d;
        if (!aiddCryptoResultWrap || !d) return;
        aiddCryptoResultWrap.textContent = "";
        if (aiddCryptoSvgBtn) aiddCryptoSvgBtn.disabled = false;
        renderCryptoFlowDomSvg(d);
        const hdr = document.createElement("div");
        hdr.className = "fw-700";
        hdr.textContent = `[${d.chain}] ${d.exposureType} · Skor ${d.exposureScore}/100 (${trLabel(d.riskTier)}) · İşlem: ${d.stats?.txsInspected ?? 0} · Karşı Taraf: ${d.stats?.counterpartiesScanned ?? 0}`;
        aiddCryptoResultWrap.appendChild(hdr);
        if (d.summary) {
          const s = document.createElement("div");
          s.textContent = d.summary;
          aiddCryptoResultWrap.appendChild(s);
        }
        for (const h of (d.hopHits || []).slice(0, 6)) {
          const box = document.createElement("div");
          box.className = "alert-box CRITICAL";
          box.textContent = `Hop ${h.hop}: ${h.label || h.address} (${h.source || "OFAC"})`;
          aiddCryptoResultWrap.appendChild(box);
        }
      }

      // --- M30: KYC Advisory (UBO / Pseudo-UBO / Sector / ESR) ---
      function renderAdvisoryResult(d) {
        currentAdvisoryResult = d;
        if (!aiddAdvResultWrap || !d) return;
        aiddAdvResultWrap.textContent = "";
        const isEn = currentAiddLang === "en";
        const ubo = d.uboDecision || {};
        const sec = d.sectorAssessment || {};
        const esr = d.esrAssessment || {};
        const vrd = d.overallAdvisoryVerdict || {};

        if (aiddAdvBadge) {
          const tier = String(vrd.tier || "STANDARD_CDD");
          aiddAdvBadge.textContent = trLabel(tier, isEn);
          aiddAdvBadge.className = tier === "PROHIBITED_ESCALATE" ? "badge bad" : (tier === "HIGH_EDD" || tier === "MEDIUM_REVIEW") ? "badge warn" : "badge ok";
        }

        const topSummary = document.createElement("div");
        topSummary.className = `alert-box ${vrd.tier === "PROHIBITED_ESCALATE" ? "CRITICAL" : vrd.tier === "HIGH_EDD" ? "HIGH" : vrd.tier === "MEDIUM_REVIEW" ? "MEDIUM" : "LOW"}`;
        const sumHdr = document.createElement("div");
        sumHdr.className = "fw-700";
        sumHdr.textContent = `${trLabel(vrd.tier || "STANDARD_CDD", isEn)} · ${trLabel(d.entityType || "-", isEn)}`;
        const sumTxt = document.createElement("div");
        sumTxt.className = "mt-xs";
        sumTxt.textContent = isEn ? (vrd.summaryEn || vrd.summaryTr || "") : (vrd.summaryTr || vrd.summaryEn || "");
        const nextTxt = document.createElement("div");
        nextTxt.className = "muted-sm mt-xs";
        nextTxt.textContent = isEn ? (vrd.nextStepsEn || vrd.nextStepsTr || "") : (vrd.nextStepsTr || vrd.nextStepsEn || "");
        topSummary.appendChild(sumHdr);
        topSummary.appendChild(sumTxt);
        topSummary.appendChild(nextTxt);
        aiddAdvResultWrap.appendChild(topSummary);

        const drillLines = [
          `Kırılım Yöntemi: ${trLabel(ubo.mode || "-", isEn)} · Gerçek Faydalanıcı Eşiği: %${ubo.uboThresholdPct ?? 25}`,
          ubo.trStandardRef ? `${isEn ? "TR Legal Basis" : "TR Mevzuat Dayanağı"}: ${ubo.trStandardRef}` : "",
          (isEn ? (ubo.stopRuleEn || ubo.stopRule) : ubo.stopRule) ? `Kırılım Kuralı: ${isEn ? (ubo.stopRuleEn || ubo.stopRule) : ubo.stopRule}` : "",
          ...(Array.isArray(ubo.drillDownSteps) ? ubo.drillDownSteps.map((s, i) => `${i + 1}. ${s}`) : []),
        ].filter(Boolean);
        aiddAdvResultWrap.appendChild(createCard(
          isEn ? "Where Does Ownership Drill-Down Stop?" : "Ortaklık Kırılımı Nerede Durur?",
          trLabel(ubo.mode || "-", isEn),
          drillLines,
          "badge cyan"
        ));

        const pseudoLines = [
          `Üst Düzey Yönetici (Tedbirler Yön. Md. 17/A-4) Gerekli mi?: ${ubo.pseudoUboRequired ? (isEn ? "YES" : "EVET") : (isEn ? "NO" : "HAYIR")}`,
          `Gerçek Faydalanıcı Tespiti Gerekçe Kaydı Zorunlu mu?: ${ubo.exhaustionRationaleRequired ? (isEn ? "YES (Mandatory written justification)" : "EVET (Yazılı gerekçe zorunlu)") : (isEn ? "NO" : "HAYIR")}`,
        ];
        aiddAdvResultWrap.appendChild(createCard(
          isEn ? "Senior Managing Official / Exhaustion Requirement" : "Üst Düzey Yönetici (Md. 17/A-4) & Gerekçe Kaydı Şartı",
          ubo.pseudoUboRequired ? (isEn ? "SMO / PSEUDO-UBO" : "ÜST YÖNETİCİ GEREKLİ") : (isEn ? "NATURAL UBO" : "GERÇEK FAYDALANICI"),
          pseudoLines,
          ubo.pseudoUboRequired ? "badge warn" : "badge ok"
        ));

        const detailedDocs = Array.isArray(ubo.requiredDocumentsDetailed) && ubo.requiredDocumentsDetailed.length
          ? ubo.requiredDocumentsDetailed.map((item) => `[${item.trRef ? "TR: " + item.trRef + " | " : ""}${item.ref || "FATF"}] ${isEn ? (item.docEn || item.doc) : item.doc}`)
          : null;
        const docLines = detailedDocs || (
          Array.isArray(ubo.requiredDocuments) && ubo.requiredDocuments.length
            ? ubo.requiredDocuments
            : [isEn ? "Standard corporate registry & ID docs." : "Standart ticaret sicili ve kimlik belgeleri."]
        );
        aiddAdvResultWrap.appendChild(createCard(
          isEn ? "Required Documents" : "İstenecek Zorunlu Belgeler (MASAK / FATF)",
          `${docLines.length}`,
          docLines,
          "badge"
        ));

        const secEsrLines = [
          `Sektör Riski: ${trLabel(sec.highestSectorTier || "STANDARD", isEn)} · Eşleşen: ${(sec.matchedSectors || []).map((s) => (isEn ? s.titleEn : s.titleTr) || s.id).join(", ") || (isEn ? "None" : "Yok")}`,
          ...(Array.isArray(sec.mandatoryEddControls) ? sec.mandatoryEddControls.map((c) => `Sıkılaştırılmış Tedbir (Md. 26/A): ${c}`) : []),
          `Çevresel ve Sosyal Risk (2872 S.K. / ÇED): ${trLabel(esr.category || "CATEGORY_C", isEn)} (Skor ${esr.esrScore ?? 0}/100 · Çevre:${esr.pillars?.environmental ?? 0} Sosyal:${esr.pillars?.social ?? 0} Yönetişim:${esr.pillars?.governance ?? 0})`,
          ...(Array.isArray(esr.exclusionTriggers) && esr.exclusionTriggers.length ? esr.exclusionTriggers.map((x) => `Hariç Tutma Kriteri: ${x}`) : []),
          ...(Array.isArray(esr.mandatoryActions) ? esr.mandatoryActions.map((a) => `Çevresel-Sosyal Aksiyon: ${a}`) : []),
        ];
        aiddAdvResultWrap.appendChild(createCard(
          isEn ? "Sector & ESR Category Card" : "Sektör & ÇED / ÇSR Risk Kartı (2872 S.K.)",
          trLabel(esr.category || "CATEGORY_C", isEn),
          secEsrLines,
          esr.category === "CATEGORY_A" ? "badge bad" : esr.category === "CATEGORY_B" ? "badge warn" : "badge ok"
        ));

        const pitLines = [
          ...(Array.isArray(ubo.pitfalls) ? ubo.pitfalls.map((p) => `Dikkat: ${p}`) : []),
          d.disclaimer || "",
        ].filter(Boolean);
        if (pitLines.length) {
          aiddAdvResultWrap.appendChild(createCard(
            isEn ? "Pitfalls & Regulatory Notes" : "Uyarı / İpuçları",
            `${(ubo.pitfalls || []).length}`,
            pitLines,
            "badge warn"
          ));
        }
      }

      async function runKycAdvisory(overridePayload = null) {
        if (!aiddAdvResultWrap) return;
        const payload = overridePayload || {
          entityType: aiddAdvEntityType?.value || "private_company",
          maxEffectiveNaturalPersonPct: aiddAdvMaxPct?.value !== "" ? Number(aiddAdvMaxPct.value) : undefined,
          jurisdiction: (aiddAdvCountry?.value || "").trim(),
          sector: aiddAdvSector?.value || undefined,
          esrFactors: aiddAdvEsr?.value ? [aiddAdvEsr.value] : [],
          hasBearerShares: Boolean(aiddAdvBearer?.checked),
          hasNomineeShareholder: Boolean(aiddAdvNominee?.checked),
          hasControlByOtherMeans: Boolean(aiddAdvControl?.checked),
          freeTextQuery: (aiddAdvQuery?.value || "").trim(),
        };
        if (aiddAdvRunBtn) aiddAdvRunBtn.disabled = true;
        aiddAdvResultWrap.textContent = currentAiddLang === "en" ? "Evaluating KYC / UBO / ESR advisory..." : "KYC, UBO ve ESR kuralları değerlendiriliyor...";
        try {
          const r = await fetch("/api/aidd/kyc-advisory", {
            method: "POST",
            headers: apiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify(payload),
          });
          const d = await r.json().catch(() => null);
          if (!r.ok || !d?.ok) {
            aiddAdvResultWrap.textContent = d?.error || "KYC Advisory analizi başarısız.";
            return null;
          }
          renderAdvisoryResult(d);
          return d;
        } catch {
          aiddAdvResultWrap.textContent = "KYC Advisory sunucu bağlantı hatası.";
          return null;
        } finally {
          if (aiddAdvRunBtn) aiddAdvRunBtn.disabled = false;
          applyAiddLanguage(currentAiddLang);
        }
      }

      aiddAdvRunBtn?.addEventListener("click", () => runKycAdvisory());
      document.getElementById("aiddAdvPresetListedBtn")?.addEventListener("click", () => {
        if (aiddAdvEntityType) aiddAdvEntityType.value = "listed_company";
        if (aiddAdvMaxPct) aiddAdvMaxPct.value = "";
        if (aiddAdvSector) aiddAdvSector.value = "";
        if (aiddAdvEsr) aiddAdvEsr.value = "";
        if (aiddAdvQuery) aiddAdvQuery.value = "borsaya kote şirket kırılımı";
        runKycAdvisory();
      });
      document.getElementById("aiddAdvPresetPseudoBtn")?.addEventListener("click", () => {
        if (aiddAdvEntityType) aiddAdvEntityType.value = "private_company";
        if (aiddAdvMaxPct) aiddAdvMaxPct.value = "15";
        if (aiddAdvSector) aiddAdvSector.value = "";
        if (aiddAdvEsr) aiddAdvEsr.value = "";
        if (aiddAdvQuery) aiddAdvQuery.value = "gerçek kişi %25 altı pseudo ubo smo";
        runKycAdvisory();
      });
      document.getElementById("aiddAdvPresetTrustBtn")?.addEventListener("click", () => {
        if (aiddAdvEntityType) aiddAdvEntityType.value = "trust_foundation";
        if (aiddAdvMaxPct) aiddAdvMaxPct.value = "";
        if (aiddAdvSector) aiddAdvSector.value = "";
        if (aiddAdvEsr) aiddAdvEsr.value = "";
        if (aiddAdvQuery) aiddAdvQuery.value = "vakıf trust fatf r25 ubo";
        runKycAdvisory();
      });
      document.getElementById("aiddAdvPresetEsrBtn")?.addEventListener("click", () => {
        if (aiddAdvEntityType) aiddAdvEntityType.value = "private_company";
        if (aiddAdvMaxPct) aiddAdvMaxPct.value = "";
        if (aiddAdvSector) aiddAdvSector.value = "extractive_oil_mining";
        if (aiddAdvEsr) aiddAdvEsr.value = "cyanide_mining";
        if (aiddAdvQuery) aiddAdvQuery.value = "siyanür madencilik esr";
        runKycAdvisory();
      });
      aiddSendAdvToLedgerBtn?.addEventListener("click", async () => {
        if (!currentAdvisoryResult) {
          showToast(currentAiddLang === "en" ? "Run KYC Advisory analysis first." : "Önce KYC Advisory analizini çalıştırın.");
          return;
        }
        await saveFactToLedger({
          subject: (aiddAdvQuery?.value || "").trim() || currentAdvisoryResult.entityType || "KYC-ADVISORY",
          factType: "document",
          label: `KYC Advisory (${currentAdvisoryResult.entityType}): ${currentAdvisoryResult.uboDecision?.mode || "-"} / ${currentAdvisoryResult.esrAssessment?.category || "-"}`,
          value: currentAdvisoryResult,
          source: "aidd-kyc-advisory",
          btn: aiddSendAdvToLedgerBtn,
        });
      });

