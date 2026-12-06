#!/usr/bin/env python3
"""
TEPEGÖZ AIDD — Pure Offline Binary A4 Executive PDF Export Worker.

Reads UTF-8 JSON dossier payload from stdin (max 2 MB) and writes a binary
A4 Executive Due Diligence PDF (%PDF-1.x ... %%EOF) to stdout.buffer.

Zero network calls, zero shell calls, zero temporary files on disk.
All dynamic text is XML-escaped before passing to ReportLab Paragraphs.

Exit codes:
  0 : Valid binary PDF written to stdout
  2 : Invalid or oversized JSON input
  3 : reportlab dependency unavailable
  1 : Unexpected rendering error (details written to stderr only)
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import sys
from datetime import datetime, timezone
from typing import Any
from xml.sax.saxutils import escape as xml_escape

MAX_INPUT_BYTES = 2 * 1024 * 1024  # 2 MB hard limit
CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

EXECUTIVE_DISCLAIMER = (
    "UYARI / COMPLIANCE DISCLAIMER: Bu yonetici durum tespiti (AIDD) PDF raporu otomatik acik kaynak ve "
    "yaptirim onbellegi verilerinden uretilmistir; hukuki gorus veya nihai mevzuat karari yerine gecmez. "
    "Nihai musteri kabul/red ve MASAK/FinCEN yasal bildirim kararlari yetkili Uyum Birimi (MLRO) onayina tabidir."
)

EXECUTIVE_DISCLAIMER_EN = (
    "COMPLIANCE DISCLAIMER: This Executive AI Due Diligence (AIDD) PDF report is generated from automated "
    "open-source intelligence and sanctions cache data; it does not constitute legal advice or a final regulatory "
    "determination. Final onboarding, exit, and MASAK/FinCEN regulatory filing decisions require qualified "
    "Compliance Officer (MLRO) approval."
)

PILLAR_DEFS = [
    ("sanctions", "Yaptırım, TER & OFAC %50 Kuralı", "Sanctions, TER & OFAC 50% Rule", "34%"),
    ("uboTransparency", "UBO Şeffaflığı & Zincir Opaklığı", "UBO Transparency & Chain Opacity", "22%"),
    ("jurisdiction", "Yargı Alanı (FATF / Offshore)", "Jurisdiction Risk (FATF / Offshore)", "18%"),
    ("corporateFootprint", "Kurumsal & Dijital Ayak İzi", "Corporate & Digital Footprint", "10%"),
    ("adverseMediaPep", "Olumsuz Basın (AMS) & PEP", "Adverse Media (AMS) & PEP", "10%"),
    ("fatcaCrsCompliance", "FATCA / CRS Ön Kontrol", "FATCA / CRS Pre-Check", "6%"),
]


def _clean_text(val: Any, max_len: int = 800) -> str:
    s = str("" if val is None else val)
    s = CTRL_CHARS_RE.sub(" ", s).strip()
    if len(s) > max_len:
        s = s[: max_len - 3] + "..."
    return s


def _esc(val: Any, max_len: int = 800) -> str:
    return xml_escape(_clean_text(val, max_len=max_len), {'"': "&quot;", "'": "&#39;"})


def _to_num(val: Any, default: float = 0.0) -> float:
    try:
        n = float(val)
        return n if n == n else default
    except Exception:
        return default


def _target_name(d: dict[str, Any]) -> str:
    for cand in (
        d.get("companyName"),
        d.get("target") if isinstance(d.get("target"), str) else None,
        (d.get("target") or {}).get("name") if isinstance(d.get("target"), dict) else None,
        (d.get("target") or {}).get("label") if isinstance(d.get("target"), dict) else None,
        ((d.get("ubo") or {}).get("target") or {}).get("label") if isinstance(d.get("ubo"), dict) else None,
    ):
        if isinstance(cand, str) and cand.strip():
            return cand.strip()
    return "Bilinmeyen Kurum"


def _extract_sanctions(d: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    s = d.get("sanctions")
    target = _target_name(d)

    def push(ent: str, m: Any, suppressed: bool = False) -> None:
        if not isinstance(m, dict):
            return
        dr = m.get("discountReasons")
        if isinstance(dr, list):
            discount_txt = "; ".join(_clean_text(x, 160) for x in dr if x)
        elif m.get("discountReason"):
            discount_txt = _clean_text(m.get("discountReason"), 240)
        else:
            discount_txt = _clean_text(m.get("matchReason") or "Standart eslesme", 240)
        cats = m.get("categories") if isinstance(m.get("categories"), list) and m.get("categories") else ["SANCTIONS"]
        out.append({
            "entity": _clean_text(ent or m.get("entity") or target, 120),
            "list": _clean_text(m.get("list") or "WATCHLIST", 60),
            "name": _clean_text(m.get("displayName") or m.get("name") or "-", 160),
            "categories": ", ".join(_clean_text(c, 32) for c in cats),
            "score": int(round(_to_num(m.get("score"), 0))),
            "rawScore": int(round(_to_num(m.get("rawScore", m.get("score")), 0))),
            "discount": discount_txt,
            "disposition": _clean_text(
                "DELTA_REOPENED" if m.get("deltaReopened")
                else (m.get("disposition") or ("FALSE_POSITIVE_SUPPRESSED" if (suppressed or m.get("suppressedByGoodGuy")) else "OPEN")),
                48,
            ),
        })

    if isinstance(s, list):
        for m in s:
            push(target, m, False)
    elif isinstance(s, dict):
        for er in (s.get("entityResults") or []):
            if not isinstance(er, dict):
                continue
            ent = str(er.get("entity") or target)
            for m in (er.get("matches") or []):
                push(ent, m, False)
            for sm in (er.get("suppressedMatches") or []):
                push(ent, sm, True)
        for m in (s.get("matches") or []):
            push(target, m, False)
        for sm in (s.get("suppressedMatches") or []):
            push(target, sm, True)
    return out[:30]


def _extract_adverse(d: dict[str, Any]) -> list[dict[str, Any]]:
    amp = d.get("adverseMediaPep")
    am = d.get("adverseMedia")
    raw: Any = []
    if isinstance(amp, dict) and isinstance(amp.get("adverseHits"), list):
        raw = amp.get("adverseHits")
    elif isinstance(am, dict) and isinstance(am.get("adverseHits"), list):
        raw = am.get("adverseHits")
    elif isinstance(am, dict) and isinstance(am.get("hits"), list):
        raw = am.get("hits")
    elif isinstance(am, list):
        raw = am

    out: list[dict[str, Any]] = []
    target = _target_name(d)
    for h in raw[:25]:
        if not isinstance(h, dict):
            continue
        out.append({
            "entity": _clean_text(h.get("entity") or target, 100),
            "eventCode": _clean_text(h.get("eventCode") or "REG", 16),
            "stageCode": _clean_text(h.get("stageCode") or h.get("stage") or "ALL", 16),
            "rdcScore": int(round(_to_num(h.get("rdcScore", h.get("score")), 0))),
            "title": _clean_text(h.get("title") or "-", 220),
            "source": _clean_text(h.get("source") or "OSINT", 80),
        })
    return out


def _extract_corp_recon(d: dict[str, Any]) -> dict[str, Any] | None:
    cf = d.get("corporateFootprint") if isinstance(d.get("corporateFootprint"), dict) else {}
    cr = cf.get("corpRecon") or d.get("corpRecon")
    if not isinstance(cr, dict):
        return None
    dns = cr.get("dnsIntel") or cr.get("dns_intel") or {}
    if not isinstance(dns, dict):
        dns = {}
    return {
        "domain": _clean_text(cr.get("domain") or d.get("domain") or "-", 120),
        "toolsUsed": [str(x) for x in (cr.get("toolsUsed") or cr.get("tools_used") or [])[:10]],
        "emails": [str(x) for x in (cr.get("emails") or [])[:15]],
        "subdomains": [str(x) for x in (cr.get("subdomains") or [])[:20]],
        "hosts": [h for h in (cr.get("hosts") or [])[:12] if isinstance(h, dict)],
        "ips": [str(x) for x in (cr.get("ips") or [])[:15]],
        "mx": [str(x) for x in (dns.get("mx") or [])[:8]],
        "spf": [str(x) for x in (dns.get("spf") or [])[:4]],
        "dmarc": [str(x) for x in (dns.get("dmarc") or [])[:4]],
        "providers": [str(x) for x in (dns.get("txt_providers") or dns.get("txtProviders") or [])[:10]],
    }


def _compute_fallback_sha256(d: dict[str, Any]) -> str:
    core = {
        "dossierId": str(d.get("dossierId") or d.get("id") or "AIDD-UNSAVED"),
        "target": _target_name(d),
        "score": _to_num(d.get("overallScore", d.get("riskScore")), 0),
        "tier": str(d.get("riskTier") or "LOW"),
        "decision": str(d.get("decision") or ""),
    }
    return hashlib.sha256(json.dumps(core, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def _register_unicode_fonts() -> tuple[str, str]:
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont

    candidates = [
        ("TepegozUI", r"C:\Windows\Fonts\segoeui.ttf", "TepegozUIBold", r"C:\Windows\Fonts\segoeuib.ttf"),
        ("TepegozArial", r"C:\Windows\Fonts\arial.ttf", "TepegozArialBold", r"C:\Windows\Fonts\arialbd.ttf"),
        ("TepegozDejaVu", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "TepegozDejaVuBold", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
    ]
    for reg_name, reg_path, bold_name, bold_path in candidates:
        if os.path.isfile(reg_path):
            try:
                pdfmetrics.registerFont(TTFont(reg_name, reg_path))
                if os.path.isfile(bold_path):
                    pdfmetrics.registerFont(TTFont(bold_name, bold_path))
                    return reg_name, bold_name
                return reg_name, reg_name
            except Exception:
                continue
    return "Helvetica", "Helvetica-Bold"


def render_pdf_bytes(dossier: dict[str, Any]) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    font_reg, font_bold = _register_unicode_fonts()

    raw_lang = str(dossier.get("_exportLang") or dossier.get("lang") or "tr").strip().lower()
    en = raw_lang == "en"
    lbl = (
        {
            "brand": "TEPEGÖZ · CORPORATE AIDD EXECUTIVE DUE DILIGENCE REPORT",
            "date": "Date",
            "jurisdiction": "Jurisdiction",
            "domain": "Domain",
            "s1": "1. 6-Pillar Risk Breakdown",
            "p_cols": ("Risk Pillar", "Weight", "Score", "Level"),
            "lvls": ("CRITICAL", "HIGH", "MEDIUM", "LOW"),
            "s2": "2. Sanctions, PEP &amp; Watchlist Screening (Fircosoft &amp; OFAC 50%)",
            "s_cols": ("Screened Node", "List &amp; Match", "Score", "Fircosoft Rationale / Status"),
            "raw_lbl": "raw",
            "no_sanctions": "No active sanctions or watchlist matches identified.",
            "ofac_hdr": "OFAC 50% RULE ALERT:",
            "s3": "3. Adverse Media (RDC/GRID) &amp; PEP",
            "am_cols": ("RDC/GRID Code", "Entity / Person", "Headline", "Source"),
            "no_adverse": "No RDC/GRID adverse media matches identified.",
            "s4": "4. UBO &amp; Moody's Orbis GUO Summary (GUO-50 / GUO-25 / GUO-10)",
            "none": "None",
            "opacity": "Opacity Score",
            "depth": "Chain Depth",
            "smo_req": "Required",
            "smo_not": "Not required",
            "u_cols": ("UBO Name", "Country", "Effective Share", "Basis / Flags"),
            "flag_direct": "DIRECTLY SANCTIONED",
            "flag_ofac50": "OFAC 50% BLOCKED",
            "no_ubo": "No natural-person UBO identified above threshold.",
            "smo_eval": "SMO fallback applies",
            "s5": "5. Corporate Digital Footprint &amp; CorpRecon OSINT",
            "tools": "Tools",
            "providers": "SaaS Providers",
            "emails": "Emails",
            "subdomains": "Subdomains",
            "hosts": "Live Hosts",
            "no_corprecon": "CorpRecon corporate domain scan was not included in this dossier.",
            "shell_hdr": "Footprint / Shell Signals:",
            "s6": "6. Recommended EDD / Compliance Actions",
            "e_cols": ("Priority", "Action", "Detail"),
            "disc_hdr": "Compliance Disclaimer:",
            "disclaimer": EXECUTIVE_DISCLAIMER_EN,
            "page": "Page",
        }
        if en
        else {
            "brand": "TEPEGÖZ · KURUMSAL AIDD YÖNETİCİ DURUM TESPİTİ RAPORU",
            "date": "Tarih",
            "jurisdiction": "Yargı Alanı",
            "domain": "Alan Adı",
            "s1": "1. 6-Sütun Risk Dağılımı",
            "p_cols": ("Risk Sütunu", "Ağırlık", "Skor", "Seviye"),
            "lvls": ("KRİTİK", "YÜKSEK", "ORTA", "DÜŞÜK"),
            "s2": "2. Yaptırım, PEP &amp; Watchlist Taraması (Fircosoft &amp; OFAC %50)",
            "s_cols": ("Taranan Düğüm", "Liste &amp; Eşleşme", "Skor", "Fircosoft Gerekçe / Durum"),
            "raw_lbl": "ham",
            "no_sanctions": "Aktif yaptırım veya watchlist eşleşmesi tespit edilmedi.",
            "ofac_hdr": "OFAC %50 KURALI UYARISI:",
            "s3": "3. Olumsuz Basın (RDC/GRID Adverse Media) &amp; PEP",
            "am_cols": ("RDC/GRID Kod", "Kurum / Kişi", "Başlık", "Kaynak"),
            "no_adverse": "RDC/GRID olumsuz basın eşleşmesi bulunmadı.",
            "s4": "4. UBO &amp; Moody's Orbis GUO Özeti (GUO-50 / GUO-25 / GUO-10)",
            "none": "Yok",
            "opacity": "Opaklık Skoru",
            "depth": "Zincir Derinliği",
            "smo_req": "Zorunlu",
            "smo_not": "Gerekmiyor",
            "u_cols": ("UBO Adı", "Ülke", "Efektif Pay", "Dayanak / Bayrak"),
            "flag_direct": "DOĞRUDAN YAPTIRIMLI",
            "flag_ofac50": "OFAC %50 BLOKELİ",
            "no_ubo": "Eşik üzerinde gerçek kişi UBO tespit edilmedi.",
            "smo_eval": "SMO fallback değerlendirilir",
            "s5": "5. Kurumsal Dijital Ayak İzi &amp; CorpRecon OSINT",
            "tools": "Araçlar",
            "providers": "SaaS Sağlayıcılar",
            "emails": "E-postalar",
            "subdomains": "Alt Alan Adları",
            "hosts": "Aktif Hostlar",
            "no_corprecon": "Bu dosyada CorpRecon kurumsal alan adı taraması yer almıyor.",
            "shell_hdr": "Ayak İzi / Paravan Sinyalleri:",
            "s6": "6. Önerilen EDD / Uyum Aksiyonları",
            "e_cols": ("Öncelik", "Aksiyon", "Detay"),
            "disc_hdr": "Uyumluluk Feragatnamesi:",
            "disclaimer": EXECUTIVE_DISCLAIMER,
            "page": "Sayfa",
        }
    )

    buf = io.BytesIO()
    dossier_id = _clean_text(dossier.get("dossierId") or dossier.get("id") or "AIDD-UNSAVED", 80)
    target_name = _target_name(dossier)
    created_at = _clean_text(dossier.get("createdAt") or datetime.now(timezone.utc).isoformat(), 64)
    risk_score = int(round(_to_num(dossier.get("overallScore", dossier.get("riskScore")), 0)))
    risk_tier = _clean_text(dossier.get("riskTier") or "LOW", 24).upper()
    decision = _clean_text(dossier.get("decision") or "-", 64)
    jurisdiction = _clean_text(dossier.get("jurisdiction") or ((dossier.get("ubo") or {}).get("target") or {}).get("country") or "-", 24)
    lei = _clean_text(dossier.get("lei") or ((dossier.get("ubo") or {}).get("target") or {}).get("lei") or "-", 40)
    corp_recon = _extract_corp_recon(dossier)
    domain = _clean_text(dossier.get("domain") or (corp_recon["domain"] if corp_recon else "-"), 120)
    sha256_hash = _clean_text(dossier.get("sha256") or _compute_fallback_sha256(dossier), 128)

    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=14 * mm,
        rightMargin=14 * mm,
        topMargin=14 * mm,
        bottomMargin=16 * mm,
        title=f"TEPEGOZ AIDD Executive Report - {target_name}",
        author="TEPEGOZ AIDD Engine",
    )

    c_ink = colors.HexColor("#0f172a")
    c_muted = colors.HexColor("#475569")
    c_border = colors.HexColor("#cbd5e1")
    c_header_bg = colors.HexColor("#f1f5f9")
    tier_palette = {
        "CRITICAL": (colors.HexColor("#fef2f2"), colors.HexColor("#991b1b"), colors.HexColor("#fca5a5")),
        "HIGH": (colors.HexColor("#fff7ed"), colors.HexColor("#9a3412"), colors.HexColor("#fdba74")),
        "MEDIUM": (colors.HexColor("#fefce8"), colors.HexColor("#854d0e"), colors.HexColor("#fde047")),
        "LOW": (colors.HexColor("#f0fdf4"), colors.HexColor("#166534"), colors.HexColor("#86efac")),
    }
    badge_bg, badge_fg, badge_bd = tier_palette.get(risk_tier, tier_palette["LOW"])

    st_brand = ParagraphStyle("Brand", fontName=font_bold, fontSize=8, leading=11, textColor=c_muted)
    st_title = ParagraphStyle("Title", fontName=font_bold, fontSize=16, leading=20, textColor=c_ink)
    st_h2 = ParagraphStyle("H2", fontName=font_bold, fontSize=11, leading=15, textColor=c_ink, spaceBefore=10, spaceAfter=4)
    st_body = ParagraphStyle("Body", fontName=font_reg, fontSize=8.5, leading=12, textColor=c_ink)
    st_small = ParagraphStyle("Small", fontName=font_reg, fontSize=7.5, leading=10.5, textColor=c_muted)
    st_cell = ParagraphStyle("Cell", fontName=font_reg, fontSize=8, leading=10.5, textColor=c_ink)
    st_cell_bold = ParagraphStyle("CellBold", fontName=font_bold, fontSize=8, leading=10.5, textColor=c_ink)
    st_badge_score = ParagraphStyle("BadgeScore", fontName=font_bold, fontSize=17, leading=20, textColor=badge_fg, alignment=1)
    st_badge_sub = ParagraphStyle("BadgeSub", fontName=font_bold, fontSize=8, leading=11, textColor=badge_fg, alignment=1)

    content_w = A4[0] - 28 * mm
    story: list[Any] = []

    # 1. Header Banner + Risk Badge
    left_hdr = [
        Paragraph(lbl["brand"], st_brand),
        Spacer(1, 2),
        Paragraph(_esc(target_name, 160), st_title),
        Spacer(1, 3),
        Paragraph(
            f"<b>Dossier ID:</b> {_esc(dossier_id)} &nbsp;|&nbsp; <b>{lbl['date']}:</b> {_esc(created_at)}<br/>"
            f"<b>{lbl['jurisdiction']}:</b> {_esc(jurisdiction)} &nbsp;|&nbsp; <b>LEI:</b> {_esc(lei)} &nbsp;|&nbsp; <b>{lbl['domain']}:</b> {_esc(domain)}<br/>"
            f"<b>SHA-256:</b> {_esc(sha256_hash)}",
            st_small,
        ),
    ]
    right_badge = [
        Paragraph(f"{risk_score}/100", st_badge_score),
        Paragraph(_esc(risk_tier), st_badge_sub),
        Paragraph(_esc(decision, 40), st_badge_sub),
    ]
    hdr_tbl = Table([[left_hdr, right_badge]], colWidths=[content_w - 42 * mm, 42 * mm])
    hdr_tbl.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("BACKGROUND", (1, 0), (1, 0), badge_bg),
        ("BOX", (1, 0), (1, 0), 1.0, badge_bd),
        ("LEFTPADDING", (0, 0), (0, 0), 0),
        ("RIGHTPADDING", (0, 0), (0, 0), 8),
        ("TOPPADDING", (1, 0), (1, 0), 8),
        ("BOTTOMPADDING", (1, 0), (1, 0), 8),
        ("LINEBELOW", (0, 0), (-1, 0), 1.5, c_ink),
    ]))
    story.append(hdr_tbl)
    story.append(Spacer(1, 8))

    # 2. 6-Pillar Breakdown Table
    story.append(Paragraph(lbl["s1"], st_h2))
    pillars = dossier.get("pillars") if isinstance(dossier.get("pillars"), dict) else {}
    p_rows = [[Paragraph(c, st_cell_bold) for c in lbl["p_cols"]]]
    lv_c, lv_h, lv_m, lv_l = lbl["lvls"]
    for key, label_tr, label_en, weight in PILLAR_DEFS:
        sc = int(round(_to_num(pillars.get(key), 0)))
        lvl = lv_c if sc >= 80 else (lv_h if sc >= 55 else (lv_m if sc >= 30 else lv_l))
        p_rows.append([
            Paragraph(_esc(label_en if en else label_tr), st_cell),
            Paragraph(_esc(weight), st_cell),
            Paragraph(f"<b>{sc} / 100</b>", st_cell),
            Paragraph(lvl, st_cell_bold),
        ])
    p_tbl = Table(p_rows, colWidths=[content_w * 0.52, content_w * 0.14, content_w * 0.17, content_w * 0.17], repeatRows=1)
    p_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), c_header_bg),
        ("GRID", (0, 0), (-1, -1), 0.5, c_border),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(p_tbl)

    # 3. Sanctions / PEP / Watchlist
    story.append(Paragraph(lbl["s2"], st_h2))
    sanctions_rows = _extract_sanctions(dossier)
    s_tbl_rows = [[Paragraph(c, st_cell_bold) for c in lbl["s_cols"]]]
    if sanctions_rows:
        for m in sanctions_rows:
            sc_str = f"{m['score']} ({lbl['raw_lbl']} {m['rawScore']})" if m["rawScore"] != m["score"] else str(m["score"])
            s_tbl_rows.append([
                Paragraph(_esc(m["entity"]), st_cell),
                Paragraph(f"<b>{_esc(m['name'])}</b><br/>{_esc(m['list'])} · {_esc(m['categories'])}", st_cell),
                Paragraph(_esc(sc_str), st_cell),
                Paragraph(f"{_esc(m['discount'])}<br/><b>[{_esc(m['disposition'])}]</b>", st_cell),
            ])
    else:
        s_tbl_rows.append([
            Paragraph(lbl["no_sanctions"], st_small),
            Paragraph("-", st_small),
            Paragraph("0", st_small),
            Paragraph("CLEAR", st_small),
        ])
    s_tbl = Table(s_tbl_rows, colWidths=[content_w * 0.22, content_w * 0.34, content_w * 0.12, content_w * 0.32], repeatRows=1)
    s_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), c_header_bg),
        ("GRID", (0, 0), (-1, -1), 0.5, c_border),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(s_tbl)

    ubo = dossier.get("ubo") if isinstance(dossier.get("ubo"), dict) else {}
    ofac50_alerts = ubo.get("ofac50Alerts") if isinstance(ubo.get("ofac50Alerts"), list) else []
    if ofac50_alerts:
        story.append(Spacer(1, 4))
        for alert in ofac50_alerts[:8]:
            reason = alert.get("reason") if isinstance(alert, dict) else str(alert)
            story.append(Paragraph(f"<b>{lbl['ofac_hdr']}</b> {_esc(reason, 300)}", st_body))

    # 4. RDC/GRID Adverse Media & PEP
    story.append(Paragraph(lbl["s3"], st_h2))
    adverse = _extract_adverse(dossier)
    am_rows = [[Paragraph(c, st_cell_bold) for c in lbl["am_cols"]]]
    if adverse:
        for h in adverse:
            code_tag = f"[{h['eventCode']} | {h['stageCode']} | {h['rdcScore']}]"
            am_rows.append([
                Paragraph(_esc(code_tag), st_cell_bold),
                Paragraph(_esc(h["entity"]), st_cell),
                Paragraph(_esc(h["title"]), st_cell),
                Paragraph(_esc(h["source"]), st_cell),
            ])
    else:
        am_rows.append([
            Paragraph("-", st_small),
            Paragraph("-", st_small),
            Paragraph(lbl["no_adverse"], st_small),
            Paragraph("-", st_small),
        ])
    am_tbl = Table(am_rows, colWidths=[content_w * 0.18, content_w * 0.20, content_w * 0.44, content_w * 0.18], repeatRows=1)
    am_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), c_header_bg),
        ("GRID", (0, 0), (-1, -1), 0.5, c_border),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(am_tbl)

    # 5. UBO & Moody's GUO Summary
    story.append(Paragraph(lbl["s4"], st_h2))
    guo = ubo.get("guoSummary") if isinstance(ubo.get("guoSummary"), dict) else {}

    def fmt_guo(arr: Any) -> str:
        if not isinstance(arr, list) or not arr:
            return lbl["none"]
        parts = []
        for x in arr[:8]:
            if isinstance(x, dict):
                pct = _to_num(x.get("effectivePct"), 0)
                pct_s = f"{pct:.2f}%" if en else f"%{pct:.2f}"
                parts.append(f"{_clean_text(x.get('label') or x.get('name') or '-', 60)} ({pct_s})")
        return ", ".join(parts) or lbl["none"]

    story.append(Paragraph(
        f"<b>{lbl['opacity']}:</b> {int(round(_to_num(ubo.get('opacityScore'), 0)))}/100 &nbsp;|&nbsp; "
        f"<b>{lbl['depth']}:</b> {int(round(_to_num(ubo.get('maxDepth'), 0)))} &nbsp;|&nbsp; "
        f"<b>SMO Fallback:</b> {lbl['smo_req'] if ubo.get('smoFallbackRequired') else lbl['smo_not']}<br/>"
        f"<b>GUO-50:</b> {_esc(fmt_guo(guo.get('guo50')))}<br/>"
        f"<b>GUO-25:</b> {_esc(fmt_guo(guo.get('guo25')))}<br/>"
        f"<b>GUO-10:</b> {_esc(fmt_guo(guo.get('guo10')))}",
        st_body,
    ))
    story.append(Spacer(1, 4))

    ubos = ubo.get("ubos") if isinstance(ubo.get("ubos"), list) else []
    u_rows = [[Paragraph(c, st_cell_bold) for c in lbl["u_cols"]]]
    if ubos:
        for u in ubos[:20]:
            if not isinstance(u, dict):
                continue
            flags = []
            if u.get("directlySanctioned"):
                flags.append(lbl["flag_direct"])
            if u.get("blockedByOfac50Rule"):
                flags.append(lbl["flag_ofac50"])
            basis = _clean_text(u.get("basis") or "UBO_BY_EQUITY", 40)
            if flags:
                basis = f"{basis} [{', '.join(flags)}]"
            pct = _to_num(u.get("effectivePct"), 0)
            u_rows.append([
                Paragraph(_esc(u.get("label") or u.get("name") or "-"), st_cell_bold),
                Paragraph(_esc(u.get("country") or "-"), st_cell),
                Paragraph(f"{pct:.2f}%" if en else f"%{pct:.2f}", st_cell),
                Paragraph(_esc(basis), st_cell),
            ])
    else:
        u_rows.append([
            Paragraph(lbl["no_ubo"], st_small),
            Paragraph("-", st_small),
            Paragraph("-", st_small),
            Paragraph(lbl["smo_eval"], st_small),
        ])
    u_tbl = Table(u_rows, colWidths=[content_w * 0.34, content_w * 0.12, content_w * 0.16, content_w * 0.38], repeatRows=1)
    u_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), c_header_bg),
        ("GRID", (0, 0), (-1, -1), 0.5, c_border),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(u_tbl)

    # 6. Corporate Footprint & CorpRecon
    story.append(Paragraph(lbl["s5"], st_h2))
    if corp_recon:
        host_summary = ", ".join(
            f"{_clean_text(h.get('host') or h.get('url') or '-', 60)} [{h.get('statusCode') or '-'}]"
            for h in corp_recon["hosts"][:8]
        ) or lbl["none"]
        story.append(Paragraph(
            f"<b>{lbl['domain']}:</b> {_esc(corp_recon['domain'])} &nbsp;|&nbsp; "
            f"<b>{lbl['tools']}:</b> {_esc(', '.join(corp_recon['toolsUsed']) or '-')}<br/>"
            f"<b>MX:</b> {_esc(', '.join(corp_recon['mx']) or lbl['none'])} &nbsp;|&nbsp; "
            f"<b>SPF:</b> {_esc(' | '.join(corp_recon['spf']) or lbl['none'])} &nbsp;|&nbsp; "
            f"<b>DMARC:</b> {_esc(' | '.join(corp_recon['dmarc']) or lbl['none'])}<br/>"
            f"<b>{lbl['providers']}:</b> {_esc(', '.join(corp_recon['providers']) or '-')} &nbsp;|&nbsp; "
            f"<b>IPs:</b> {_esc(', '.join(corp_recon['ips']) or '-')}<br/>"
            f"<b>{lbl['emails']} ({len(corp_recon['emails'])}):</b> {_esc(', '.join(corp_recon['emails']) or lbl['none'])}<br/>"
            f"<b>{lbl['subdomains']} ({len(corp_recon['subdomains'])}):</b> {_esc(', '.join(corp_recon['subdomains']) or lbl['none'])}<br/>"
            f"<b>{lbl['hosts']} ({len(corp_recon['hosts'])}):</b> {_esc(host_summary)}",
            st_body,
        ))
    else:
        story.append(Paragraph(lbl["no_corprecon"], st_small))

    cf = dossier.get("corporateFootprint") if isinstance(dossier.get("corporateFootprint"), dict) else {}
    shell_signals = cf.get("shellSignals") if isinstance(cf.get("shellSignals"), list) else []
    if shell_signals:
        story.append(Spacer(1, 3))
        story.append(Paragraph(
            f"<b>{lbl['shell_hdr']}</b> " + _esc(" | ".join(str(x) for x in shell_signals[:10]), 600),
            st_small,
        ))

    # 7. EDD Checklist
    edd = dossier.get("eddChecklist") if isinstance(dossier.get("eddChecklist"), list) else []
    if edd:
        story.append(Paragraph(lbl["s6"], st_h2))
        e_rows = [[Paragraph(c, st_cell_bold) for c in lbl["e_cols"]]]
        for it in edd[:15]:
            if not isinstance(it, dict):
                continue
            e_rows.append([
                Paragraph(_esc(it.get("priority") or "P2"), st_cell_bold),
                Paragraph(_esc(it.get("action") or "-"), st_cell),
                Paragraph(_esc(it.get("detail") or "-"), st_cell),
            ])
        e_tbl = Table(e_rows, colWidths=[content_w * 0.16, content_w * 0.36, content_w * 0.48], repeatRows=1)
        e_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), c_header_bg),
            ("GRID", (0, 0), (-1, -1), 0.5, c_border),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(e_tbl)

    # 8. Compliance Disclaimer Footer
    story.append(Spacer(1, 10))
    story.append(Paragraph(f"<b>{lbl['disc_hdr']}</b> {_esc(lbl['disclaimer'], 900)}", st_small))

    def _draw_page_footer(canvas_obj: Any, doc_obj: Any) -> None:
        canvas_obj.saveState()
        canvas_obj.setFont(font_reg, 7.5)
        canvas_obj.setFillColor(c_muted)
        canvas_obj.drawString(14 * mm, 9 * mm, f"TEPEGOZ AIDD · {dossier_id[:48]} · SHA-256: {sha256_hash[:16]}...")
        canvas_obj.drawRightString(A4[0] - 14 * mm, 9 * mm, f"{lbl['page']} {doc_obj.page}")
        canvas_obj.restoreState()

    doc.build(story, onFirstPage=_draw_page_footer, onLaterPages=_draw_page_footer)
    return buf.getvalue()


def main() -> int:
    try:
        raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    except Exception as exc:
        sys.stderr.write(f"stdin read error: {exc}\n")
        return 2

    if not raw or len(raw) > MAX_INPUT_BYTES:
        sys.stderr.write("invalid or oversized JSON input (max 2 MB)\n")
        return 2

    try:
        dossier = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        sys.stderr.write(f"invalid JSON payload: {exc}\n")
        return 2

    if not isinstance(dossier, dict):
        sys.stderr.write("JSON root must be an object\n")
        return 2

    try:
        import reportlab  # noqa: F401
    except ImportError as exc:
        sys.stderr.write(f"reportlab unavailable: {exc}\n")
        return 3

    try:
        pdf_bytes = render_pdf_bytes(dossier)
        if not pdf_bytes.startswith(b"%PDF-") or b"%%EOF" not in pdf_bytes[-256:]:
            sys.stderr.write("generated PDF failed header/EOF integrity check\n")
            return 1
        sys.stdout.buffer.write(pdf_bytes)
        sys.stdout.buffer.flush()
        return 0
    except Exception as exc:
        sys.stderr.write(f"PDF render error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
