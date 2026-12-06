#!/usr/bin/env python3
"""
TEPEGÖZ SUPREME v2 — Multi-Hop Python OSINT & Digital Forensics Worker.

Stages (NDJSON on stdout):
  init, phone, hudsonrock, leakcheck, ahmia, dorks, ghunt (incl. full ICS forensics),
  holehe (paced + retry), subfinder_httpx, domain_arsenal, corp_recon, maigret, sherlock,
  deep_scrape, avatar_hash, wayback_cdx, pro_intel, done.

Standalone mode:
  --exif-file <path>      : Extracts EXIF tags, decimal GPS, SHA-256, and perceptual pHash.
  --corp-recon <domain>   : Fast read-only corporate domain/email/subdomain/DNS recon (JSON).
Read-only OSINT only. SSRF-guarded.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import html as html_lib
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlparse

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

SCRIPTS_DIR = Path.home() / "AppData" / "Roaming" / "Python" / "Python312" / "Scripts"
GO_BIN_DIRS = [Path.home() / "go" / "bin" / "bin", Path.home() / "go" / "bin"]
TOOLS_BIN_DIR = Path(__file__).resolve().parents[2] / "tools" / "bin"
BLACKBIRD_SCRIPT = Path(__file__).resolve().parents[2] / "tools" / "blackbird" / "blackbird.py"

SPAM_DOMAINS = {
    "isimatlasi.com",
    "first-name.net",
    "babynames.com",
    "isimlerinanlamlari.com",
    "meaning-of-names.com",
    "behindthename.com",
}

HIGH_VALUE_HOLEHE_SITES = {
    "instagram",
    "github",
    "discord",
    "amazon",
    "adobe",
    "snapchat",
    "pinterest",
    "twitter",
    "spotify",
    "office365",
    "wordpress",
    "reddit",
    "duolingo",
}

SOCIAL_EXTRACT_DOMAINS = (
    "instagram.com",
    "x.com",
    "twitter.com",
    "linkedin.com",
    "github.com",
    "youtube.com",
    "t.me",
    "linktr.ee",
    "substack.com",
    "medium.com",
    "facebook.com",
    "tiktok.com",
)

EMAIL_FIND_RE = re.compile(r"\b[a-zA-Z0-9._%+-]{2,64}@[a-zA-Z0-9.-]{2,120}\.[a-zA-Z]{2,16}\b")

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:131.0) Gecko/20100101 Firefox/131.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15",
]
UA = "TEPEGOZ-Supreme/2.0 (+read-only)"
_EMIT_LOCK = threading.Lock()


def emit(stage: str, status: str, data: Any = None, error: str | None = None) -> None:
    payload: dict[str, Any] = {
        "ts": int(time.time() * 1000),
        "stage": stage,
        "status": status,
    }
    if data is not None:
        payload["data"] = data
    if error:
        payload["error"] = str(error)[:300]
    line = json.dumps(payload, ensure_ascii=False) + "\n"
    with _EMIT_LOCK:
        sys.stdout.write(line)
        sys.stdout.flush()


def is_blocked_ip_str(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
        )
    except ValueError:
        return True


def is_safe_public_url(raw_url: str) -> bool:
    try:
        u = urlparse(str(raw_url or "").strip())
        if u.scheme not in {"http", "https"} or not u.hostname:
            return False
        host = u.hostname.lower().rstrip(".")
        if (
            host in {"localhost", "ip6-localhost", "ip6-loopback"}
            or host.endswith((".localhost", ".local", ".internal", ".arpa", ".lan", ".localdomain"))
        ):
            return False
        try:
            ipaddress.ip_address(host)
            return not is_blocked_ip_str(host)
        except ValueError:
            pass
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
            if not infos:
                return False
            for info in infos[:6]:
                addr = info[4][0]
                if is_blocked_ip_str(addr):
                    return False
        except Exception:
            return False
        return True
    except Exception:
        return False


def is_blocked_domain_or_ip(value: str, ttype: str) -> bool:
    low = value.strip().lower().rstrip(".")
    if (
        not low
        or low in {"localhost", "ip6-localhost", "ip6-loopback"}
        or low.endswith((".localhost", ".local", ".internal", ".arpa", ".lan", ".localdomain"))
    ):
        return True
    if any(ch in low for ch in (";", "|", "&", "$", "`", "(", ")", "<", ">", "\r", "\n", "\x00")):
        return True
    if ttype == "ip":
        return is_blocked_ip_str(low.strip("[]"))
    if ttype == "domain":
        try:
            ipaddress.ip_address(low.strip("[]"))
            return is_blocked_ip_str(low.strip("[]"))
        except ValueError:
            pass
        if low in {"127.0.0.1", "0.0.0.0", "169.254.169.254", "::1"}:
            return True
    return False


def extract_candidate_handles(target: str, ttype: str) -> dict[str, Any]:
    clean = target.strip().lstrip("@")
    if ttype == "username":
        return {"primary": clean, "secondary": None}
    if ttype == "email" and "@" in clean:
        local = clean.split("@", 1)[0].split("+", 1)[0].strip()
        normalized = re.sub(r"[^a-zA-Z0-9_.-]", "", local)
        stripped_digits = re.sub(r"\d+$", "", normalized)
        secondary = None
        if len(stripped_digits) >= 5 and stripped_digits.lower() != normalized.lower():
            secondary = stripped_digits
        return {"primary": normalized or None, "secondary": secondary}
    if ttype == "query":
        parts = [p for p in re.split(r"\s+", clean) if p]
        if 1 <= len(parts) <= 2:
            joined = re.sub(r"[^a-zA-Z0-9_.-]", "", "".join(parts).lower())
            if len(joined) >= 4:
                return {"primary": joined, "secondary": None}
    return {"primary": None, "secondary": None}


def find_exe(name: str, extra_dir: Path | list[Path] | None = None) -> str | None:
    dirs: list[Path] = []
    if isinstance(extra_dir, list):
        dirs = extra_dir
    elif extra_dir is not None:
        dirs = [extra_dir]
    for d in dirs:
        cand = d / name
        if cand.is_file():
            return str(cand)
    return shutil.which(name)


def run_phone_stage(target: str) -> dict[str, Any]:
    emit("phone", "running", {"message": "Telefon numarası taşıyıcı, bölge ve format analizi yapılıyor..."})
    try:
        import phonenumbers
        from phonenumbers import carrier, geocoder, timezone as pn_tz
    except Exception as exc:
        res = {"ok": False, "error": f"phonenumbers modülü yok: {exc}"}
        emit("phone", "error", res, error=res["error"])
        return res

    cleaned = re.sub(r"[^\d+]", "", target.strip())
    default_region = None if cleaned.startswith("+") else "TR"
    try:
        parsed = phonenumbers.parse(target, default_region)
        valid = phonenumbers.is_valid_number(parsed)
        possible = phonenumbers.is_possible_number(parsed)
        e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        intl = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
        nat = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
        num_type_code = phonenumbers.number_type(parsed)
        type_names = {
            0: "FIXED_LINE",
            1: "MOBILE",
            2: "FIXED_LINE_OR_MOBILE",
            3: "TOLL_FREE",
            4: "PREMIUM_RATE",
            5: "SHARED_COST",
            6: "VOIP",
            7: "PERSONAL_NUMBER",
        }
        digits_no_plus = e164.lstrip("+")
        res = {
            "ok": True,
            "valid": valid,
            "possible": possible,
            "e164": e164,
            "international": intl,
            "national": nat,
            "countryCode": parsed.country_code,
            "regionCode": phonenumbers.region_code_for_number(parsed),
            "location": geocoder.description_for_number(parsed, "tr") or geocoder.description_for_number(parsed, "en") or "",
            "carrier": carrier.name_for_number(parsed, "en") or "",
            "timezones": list(pn_tz.time_zones_for_number(parsed) or []),
            "numberType": type_names.get(int(num_type_code), "UNKNOWN"),
            "whatsappUrl": f"https://wa.me/{digits_no_plus}" if valid else None,
            "telegramUrl": f"https://t.me/+{digits_no_plus}" if valid else None,
        }
        emit("phone", "done", res)
        return res
    except Exception as exc:
        res = {"ok": False, "error": f"Telefon ayrıştırılamadı: {exc}"}
        emit("phone", "error", res, error=res["error"])
        return res


def run_holehe_stage(email: str) -> dict[str, Any]:
    emit("holehe", "running", {"message": "120+ platformda hız-kontrollü (paced) e-posta hesap taraması..."})
    try:
        import holehe.core as hc
        import httpx
        import trio
    except Exception as exc:
        res = {"ok": False, "installed": False, "error": f"holehe import hatası: {exc}", "exists": [], "checkedCount": 0, "rateLimitCount": 0}
        emit("holehe", "error", res, error=res["error"])
        return res

    async def _run() -> dict[str, Any]:
        modules = hc.import_submodules("holehe.modules")
        websites = hc.get_functions(modules)
        out_pass1: list[dict[str, Any]] = []
        limiter = trio.CapacityLimiter(14)

        async def _worker(mod: Any, client: httpx.AsyncClient, target_out: list[dict[str, Any]], lim: trio.CapacityLimiter) -> None:
            async with lim:
                with trio.move_on_after(7):
                    await hc.launch_module(mod, email, client, target_out)

        headers1 = {"User-Agent": USER_AGENTS[0], "Accept-Language": "en-US,en;q=0.9,tr;q=0.8"}
        async with httpx.AsyncClient(timeout=6.5, headers=headers1, follow_redirects=True) as client:
            async with trio.open_nursery() as nursery:
                for mod in websites:
                    nursery.start_soon(_worker, mod, client, out_pass1, limiter)

        # Retry rate-limited high-value platforms once after short backoff
        rl_names = {str(r.get("name") or "").lower() for r in out_pass1 if r.get("rateLimit")}
        retry_mods = [
            m for m in websites
            if getattr(m, "__name__", "").lower() in rl_names and getattr(m, "__name__", "").lower() in HIGH_VALUE_HOLEHE_SITES
        ]
        out_pass2: list[dict[str, Any]] = []
        if retry_mods:
            await trio.sleep(1.2)
            lim2 = trio.CapacityLimiter(4)
            headers2 = {"User-Agent": USER_AGENTS[1], "Accept-Language": "tr-TR,tr;q=0.9,en-US;q=0.8"}
            async with httpx.AsyncClient(timeout=9.0, headers=headers2, follow_redirects=True) as client2:
                async with trio.open_nursery() as nursery:
                    for mod in retry_mods:
                        nursery.start_soon(_worker, mod, client2, out_pass2, lim2)

        merged_rows: dict[str, dict[str, Any]] = {}
        for row in out_pass1 + out_pass2:
            key = str(row.get("name") or row.get("domain") or "").lower()
            if not key:
                continue
            prev = merged_rows.get(key)
            if prev is None or (row.get("exists") is True) or (prev.get("rateLimit") and not row.get("rateLimit")):
                merged_rows[key] = row

        seen_domains: set[str] = set()
        hits: list[dict[str, Any]] = []
        rate_limited = 0
        for row in merged_rows.values():
            if row.get("rateLimit"):
                rate_limited += 1
            if row.get("exists") is True:
                dom = str(row.get("domain") or row.get("name") or "").lower()
                if dom and dom in seen_domains:
                    continue
                if dom:
                    seen_domains.add(dom)
                hits.append({
                    "name": row.get("name") or dom,
                    "domain": row.get("domain") or "",
                    "emailrecovery": row.get("emailrecovery"),
                    "phoneNumber": row.get("phoneNumber"),
                    "others": row.get("others"),
                })

        return {
            "ok": True,
            "installed": True,
            "checkedCount": len(websites),
            "retriedCount": len(retry_mods),
            "respondedCount": len(merged_rows),
            "rateLimitCount": rate_limited,
            "existsCount": len(hits),
            "exists": hits,
        }

    try:
        res = trio.run(_run)
        emit("holehe", "done", res)
        return res
    except Exception as exc:
        res = {"ok": False, "installed": True, "error": f"holehe çalışma hatası: {exc}", "exists": [], "checkedCount": 0, "rateLimitCount": 0}
        emit("holehe", "error", res, error=res["error"])
        return res


def _parse_ics_dt(raw: str) -> datetime | None:
    clean = str(raw or "").strip()
    for fmt in ("%Y%m%dT%H%M%SZ", "%Y%m%dT%H%M%S", "%Y%m%d"):
        try:
            dt = datetime.strptime(clean[:16], fmt)
            return dt.replace(tzinfo=timezone.utc)
        except Exception:
            continue
    return None


def check_google_public_calendar(email: str) -> dict[str, Any]:
    import httpx

    url = f"https://calendar.google.com/calendar/ical/{quote(email, safe='')}/public/basic.ics"
    target_low = email.strip().lower()
    try:
        with httpx.Client(timeout=10.0, headers={"User-Agent": UA}, follow_redirects=True) as client:
            r = client.get(url)
            if r.status_code != 200 or "BEGIN:VCALENDAR" not in r.text:
                return {"found": False, "status": r.status_code}

            unfolded = re.sub(r"\r?\n[ \t]", "", r.text)
            m_name = re.search(r"^X-WR-CALNAME:(.+)$", unfolded, re.MULTILINE)
            m_tz = re.search(r"^X-WR-TIMEZONE:(.+)$", unfolded, re.MULTILINE)
            cal_name = m_name.group(1).strip() if m_name else None
            tzid = m_tz.group(1).strip() if m_tz else None

            blocks = re.findall(r"BEGIN:VEVENT(.*?)END:VEVENT", unfolded, re.DOTALL)
            events: list[dict[str, Any]] = []
            loc_counts: Counter[str] = Counter()
            attendee_set: set[str] = set()
            url_set: set[str] = set()
            hourly_utc = [0] * 24
            weekday_events = 0
            weekend_events = 0
            dates_iso: list[str] = []

            for blk in blocks:
                summary_m = re.search(r"^SUMMARY(?:;[^:]*)?:(.+)$", blk, re.MULTILINE)
                dtstart_m = re.search(r"^DTSTART(?:;[^:]*)?:(.+)$", blk, re.MULTILINE)
                loc_m = re.search(r"^LOCATION(?:;[^:]*)?:(.+)$", blk, re.MULTILINE)
                desc_m = re.search(r"^DESCRIPTION(?:;[^:]*)?:(.+)$", blk, re.MULTILINE)

                summary = summary_m.group(1).strip().replace("\\,", ",").replace("\\n", " ")[:140] if summary_m else "(Başlıksız)"
                loc = loc_m.group(1).strip().replace("\\,", ",").replace("\\n", " ")[:120] if loc_m else ""
                if loc:
                    loc_counts[loc] += 1

                raw_dt = dtstart_m.group(1).strip() if dtstart_m else ""
                dt = _parse_ics_dt(raw_dt)
                start_iso = raw_dt[:16]
                if dt:
                    start_iso = dt.strftime("%Y-%m-%d %H:%M UTC")
                    dates_iso.append(dt.strftime("%Y-%m-%d"))
                    hourly_utc[dt.hour] += 1
                    if dt.weekday() >= 5:
                        weekend_events += 1
                    else:
                        weekday_events += 1

                for att_m in re.finditer(r"mailto:([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", blk, re.IGNORECASE):
                    em = att_m.group(1).lower()
                    if em != target_low and not em.endswith("@group.calendar.google.com") and not em.endswith("@import.calendar.google.com") and len(attendee_set) < 20:
                        attendee_set.add(em)

                blob = " ".join(filter(None, [loc, desc_m.group(1) if desc_m else ""]))
                for u_m in re.finditer(r"https?://[^\s<>\"'\\]+", blob):
                    u_clean = u_m.group(0).rstrip(".,;)")
                    if len(url_set) < 15 and is_safe_public_url(u_clean):
                        url_set.add(u_clean)

                events.append({"start": start_iso, "summary": summary, "location": loc or None})

            events_sorted = sorted(events, key=lambda e: e.get("start") or "", reverse=True)
            dates_sorted = sorted(dates_iso)
            return {
                "found": True,
                "name": cal_name,
                "timezone": tzid,
                "eventCount": len(blocks),
                "earliestDate": dates_sorted[0] if dates_sorted else None,
                "latestDate": dates_sorted[-1] if dates_sorted else None,
                "hourlyUtc": hourly_utc,
                "weekdayEvents": weekday_events,
                "weekendEvents": weekend_events,
                "sampleEvents": events_sorted[:15],
                "locations": [{"location": loc, "count": cnt} for loc, cnt in loc_counts.most_common(10)],
                "attendeeEmails": sorted(attendee_set)[:15],
                "extractedUrls": sorted(url_set)[:12],
                "icsUrl": url,
            }
    except Exception as exc:
        return {"found": False, "error": str(exc)[:140]}


def run_ghunt_stage(email: str) -> dict[str, Any]:
    domain = email.split("@", 1)[1].lower() if "@" in email else ""
    ghunt_exe = find_exe("ghunt.exe", SCRIPTS_DIR) or find_exe("ghunt")
    installed = bool(ghunt_exe)
    if not installed:
        try:
            import ghunt  # noqa: F401
            installed = True
        except Exception:
            installed = False

    if "@" not in email or not domain:
        res = {"ok": True, "installed": installed, "skipped": True, "reason": "E-posta alanı yok"}
        emit("ghunt", "done", res)
        return res

    emit("ghunt", "running", {"message": "GHunt & Google Açık Takvim ICS derin analizi yapılıyor..."})
    pub_cal = check_google_public_calendar(email)

    cred_candidates = [
        Path.home() / ".malfrats" / "ghunt" / "creds.m",
        Path.home() / ".malfrats" / "ghunt" / "ghunt.creds",
        Path.home() / ".config" / "ghunt" / "creds.m",
    ]
    creds_path = next((p for p in cred_candidates if p.is_file()), None)

    if not installed or not creds_path:
        res = {
            "ok": True,
            "installed": installed,
            "authRequired": True,
            "publicCalendar": pub_cal,
            "loginCommand": str(ghunt_exe or "python -m ghunt") + " login",
            "note": "GHunt kurulu ancak Google iç profili (Gaia ID/Maps/YouTube) için yerel terminalde 'ghunt login' gerekir; açık Google Takvim ICS etkinlikleri ayrıştırıldı.",
        }
        emit("ghunt", "done", res)
        return res

    with tempfile.TemporaryDirectory(prefix="tepegoz_ghunt_") as tmp:
        out_json = Path(tmp) / "ghunt.json"
        cmd = [ghunt_exe, "email", email, "--json", str(out_json)] if ghunt_exe else [sys.executable, "-m", "ghunt", "email", email, "--json", str(out_json)]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=28, encoding="utf-8", errors="replace")
            parsed: dict[str, Any] = {}
            if out_json.is_file():
                parsed = json.loads(out_json.read_text(encoding="utf-8", errors="replace"))
            person = parsed.get("PROFILE_CONTAINER", {}).get("profile", {}) if isinstance(parsed, dict) else {}
            maps_data = parsed.get("PROFILE_CONTAINER", {}).get("maps", {}) if isinstance(parsed, dict) else {}
            res = {
                "ok": proc.returncode == 0 or bool(parsed),
                "installed": True,
                "authRequired": False,
                "publicCalendar": pub_cal,
                "gaiaId": person.get("personId") or person.get("gaia_id"),
                "name": (person.get("names", {}).get("PROFILE", {}).get("fullname") if isinstance(person.get("names"), dict) else None),
                "avatarUrl": (person.get("profilePhotos", {}).get("PROFILE", {}).get("url") if isinstance(person.get("profilePhotos"), dict) else None),
                "mapsStats": maps_data.get("stats") if isinstance(maps_data, dict) else None,
            }
            emit("ghunt", "done", res)
            return res
        except Exception as exc:
            res = {"ok": False, "installed": True, "authRequired": False, "publicCalendar": pub_cal, "error": str(exc)[:180]}
            emit("ghunt", "error", res, error=res["error"])
            return res


def run_hudsonrock_stage(target: str, ttype: str) -> dict[str, Any]:
    import httpx

    emit("hudsonrock", "running", {"message": "Hudson Rock infostealer logları sorgulanıyor..."})
    endpoint_map = {
        "email": f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={quote(target, safe='')}",
        "username": f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username?username={quote(target.lstrip('@'), safe='')}",
        "domain": f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={quote(target, safe='')}",
    }
    url = endpoint_map.get(ttype)
    if not url:
        res = {"ok": True, "skipped": True, "stealers": [], "compromisedCount": 0}
        emit("hudsonrock", "done", res)
        return res

    try:
        with httpx.Client(timeout=10.0, headers={"User-Agent": UA}, follow_redirects=True) as client:
            r = client.get(url)
            if r.status_code != 200:
                res = {"ok": False, "status": r.status_code, "stealers": [], "compromisedCount": 0, "error": f"HTTP {r.status_code}"}
                emit("hudsonrock", "done", res)
                return res
            data = r.json()
            stealers = data.get("stealers") if isinstance(data.get("stealers"), list) else []
            res = {
                "ok": True,
                "message": data.get("message") or "",
                "totalUserServices": data.get("total_user_services", 0),
                "totalCorporateServices": data.get("total_corporate_services", 0),
                "stealers": [
                    {
                        "computerName": s.get("computer_name"),
                        "os": s.get("operating_system"),
                        "dateCompromised": s.get("date_compromised"),
                        "ip": s.get("ip"),
                        "malwarePath": s.get("malware_path"),
                        "topLogins": (s.get("top_logins") or [])[:5],
                    }
                    for s in stealers[:8]
                    if isinstance(s, dict)
                ],
                "compromisedCount": len(stealers),
            }
            emit("hudsonrock", "done", res)
            return res
    except Exception as exc:
        res = {"ok": False, "stealers": [], "compromisedCount": 0, "error": str(exc)[:180]}
        emit("hudsonrock", "error", res, error=res["error"])
        return res


def run_leakcheck_stage(target: str) -> dict[str, Any]:
    import httpx

    emit("leakcheck", "running", {"message": "LeakCheck açık sızıntı dizini sorgulanıyor..."})
    try:
        with httpx.Client(timeout=8.0, headers={"User-Agent": UA}, follow_redirects=True) as client:
            r = client.get(f"https://leakcheck.io/api/public?check={quote(target.strip(), safe='')}")
            if r.status_code != 200:
                res = {"ok": False, "found": False, "sources": [], "fields": [], "error": f"HTTP {r.status_code}"}
                emit("leakcheck", "done", res)
                return res
            data = r.json()
            sources = data.get("sources") if isinstance(data.get("sources"), list) else []
            res = {
                "ok": True,
                "found": bool(data.get("success") and (data.get("found") or sources)),
                "count": int(data.get("found") or len(sources) or 0),
                "fields": (data.get("fields") or [])[:15],
                "sources": [
                    {"name": s.get("name"), "date": s.get("date")}
                    for s in sources[:15]
                    if isinstance(s, dict)
                ],
            }
            emit("leakcheck", "done", res)
            return res
    except Exception as exc:
        res = {"ok": False, "found": False, "sources": [], "fields": [], "error": str(exc)[:180]}
        emit("leakcheck", "error", res, error=res["error"])
        return res


def run_ahmia_stage(target: str) -> dict[str, Any]:
    import httpx
    from bs4 import BeautifulSoup

    query = target.strip().lstrip("@")
    emit("ahmia", "running", {"message": "Ahmia.fi canlı .onion dizini taranıyor..."})
    url = f"https://ahmia.fi/search/?q={quote(query)}"
    try:
        with httpx.Client(timeout=12.0, headers={"User-Agent": UA}, follow_redirects=True) as client:
            r = client.get(url)
            if r.status_code != 200:
                res = {"ok": False, "status": r.status_code, "items": [], "count": 0, "error": f"HTTP {r.status_code}"}
                emit("ahmia", "done", res)
                return res
            soup = BeautifulSoup(r.text, "html.parser")
            items: list[dict[str, Any]] = []
            for li in soup.select("li.result")[:12]:
                title_el = li.select_one("h4 a") or li.select_one("a")
                cite_el = li.select_one("cite")
                desc_el = li.select_one("p")
                last_el = li.select_one(".lastSeen")
                title = title_el.get_text(" ", strip=True) if title_el else "-"
                raw_href = title_el.get("href") if title_el else ""
                onion = cite_el.get_text(" ", strip=True) if cite_el else ""
                if not onion and raw_href:
                    qs = parse_qs(urlparse(raw_href).query)
                    if qs.get("redirect_url"):
                        onion = unquote(qs["redirect_url"][0])
                items.append({
                    "title": title[:160],
                    "onion": onion[:200],
                    "snippet": desc_el.get_text(" ", strip=True)[:220] if desc_el else "",
                    "lastSeen": last_el.get_text(" ", strip=True)[:60] if last_el else "",
                })
            res = {"ok": True, "query": query, "count": len(items), "items": items}
            emit("ahmia", "done", res)
            return res
    except Exception as exc:
        res = {"ok": False, "items": [], "count": 0, "error": str(exc)[:180]}
        emit("ahmia", "error", res, error=res["error"])
        return res


def _parse_maigret_json(report_path: Path, handle: str, source_tag: str) -> list[dict[str, Any]]:
    raw = json.loads(report_path.read_text(encoding="utf-8", errors="replace"))
    claimed: list[dict[str, Any]] = []
    if not isinstance(raw, dict):
        return claimed
    for site_key, entry in raw.items():
        if not isinstance(entry, dict):
            continue
        status_obj = entry.get("status")
        status_str = ""
        tags: list[str] = []
        ids: dict[str, Any] = {}
        if isinstance(status_obj, dict):
            status_str = str(status_obj.get("status") or "")
            if isinstance(status_obj.get("tags"), list):
                tags = [str(t) for t in status_obj["tags"][:8]]
            if isinstance(status_obj.get("ids"), dict):
                ids = status_obj["ids"]
        elif isinstance(status_obj, str):
            status_str = status_obj
        if status_str.lower() != "claimed":
            continue
        if isinstance(entry.get("ids"), dict) and not ids:
            ids = entry["ids"]
        url_user = entry.get("url_user") or entry.get("url_main") or ""
        claimed.append({
            "site": str(entry.get("sitename") or (status_obj.get("site_name") if isinstance(status_obj, dict) else None) or site_key),
            "url": str(url_user),
            "handle": handle,
            "sourceHandle": source_tag,
            "tags": tags,
            "fullname": ids.get("fullname") or ids.get("name"),
            "bio": ids.get("bio") or ids.get("about") or ids.get("description"),
            "location": ids.get("location") or ids.get("country"),
            "image": ids.get("image") or ids.get("avatar"),
            "username": ids.get("username"),
            "links": ids.get("links") if isinstance(ids.get("links"), list) else [],
        })
    return claimed


def run_maigret_single(handle: str, top_sites: int, timeout_sec: int, source_tag: str) -> dict[str, Any]:
    maigret_exe = find_exe("maigret.exe", SCRIPTS_DIR) or find_exe("maigret")
    base_cmd = [maigret_exe] if maigret_exe else [sys.executable, "-m", "maigret"]
    with tempfile.TemporaryDirectory(prefix="tepegoz_mg_") as tmp:
        cmd = base_cmd + [
            handle,
            "--top-sites", str(top_sites),
            "-n", "120",
            "--timeout", "4",
            "--retries", "0",
            "--no-progressbar",
            "--no-color",
            "-J", "simple",
            "-fo", tmp,
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec, encoding="utf-8", errors="replace")
            claimed: list[dict[str, Any]] = []
            for jf in Path(tmp).glob("*.json"):
                claimed.extend(_parse_maigret_json(jf, handle, source_tag))
            return {
                "ok": proc.returncode == 0 or bool(claimed),
                "handle": handle,
                "sourceHandle": source_tag,
                "topSites": top_sites,
                "claimedCount": len(claimed),
                "claimed": claimed,
            }
        except subprocess.TimeoutExpired:
            claimed = []
            for jf in Path(tmp).glob("*.json"):
                try:
                    claimed.extend(_parse_maigret_json(jf, handle, source_tag))
                except Exception:
                    pass
            return {
                "ok": bool(claimed),
                "handle": handle,
                "sourceHandle": source_tag,
                "topSites": top_sites,
                "partialTimeout": True,
                "claimedCount": len(claimed),
                "claimed": claimed,
                "error": f"Maigret zaman aşımı ({timeout_sec}s)",
            }
        except Exception as exc:
            return {"ok": False, "handle": handle, "sourceHandle": source_tag, "claimedCount": 0, "claimed": [], "error": str(exc)[:180]}


def run_maigret_stage(handles: dict[str, Any]) -> dict[str, Any]:
    primary = handles.get("primary")
    if not primary:
        res = {"ok": True, "skipped": True, "claimedCount": 0, "claimed": [], "handlesTried": []}
        emit("maigret", "done", res)
        return res

    emit("maigret", "running", {"message": f"Maigret + socid-extractor ile '{primary}' (200 site) taranıyor..."})
    p_res = run_maigret_single(primary, top_sites=200, timeout_sec=52, source_tag="primary")
    tried = [{"handle": primary, "source": "primary", "count": p_res.get("claimedCount", 0), "error": p_res.get("error")}]
    all_claimed = list(p_res.get("claimed", []))

    res = {
        "ok": not bool(p_res.get("error")) or bool(all_claimed),
        "handlesTried": tried,
        "claimedCount": len(all_claimed),
        "claimed": all_claimed,
    }
    emit("maigret", "done", res)
    return res


def run_blackbird_stage(target: str, ttype: str) -> dict[str, Any]:
    if not BLACKBIRD_SCRIPT.is_file():
        res = {"ok": False, "installed": False, "foundCount": 0, "found": []}
        emit("blackbird", "done", res)
        return res

    clean = target.strip()
    flag = "-e" if ttype == "email" else "-u"
    val = clean if ttype == "email" else clean.lstrip("@")
    if not val:
        res = {"ok": True, "skipped": True, "foundCount": 0, "found": []}
        emit("blackbird", "done", res)
        return res

    emit("blackbird", "running", {"message": f"Blackbird (600+ site) '{val}' için çalıştırılıyor..."})
    with tempfile.TemporaryDirectory(prefix="tepegoz_bb_") as tmp:
        cmd = [sys.executable, str(BLACKBIRD_SCRIPT), flag, val, "--json", "--no-nsfw", "--no-update", "--timeout", "5", "--max-concurrent-requests", "40"]
        found: list[dict[str, Any]] = []
        seen_urls: set[str] = set()
        try:
            proc = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True, timeout=36, encoding="utf-8", errors="replace")
            for jf in Path(tmp).rglob("*.json"):
                try:
                    data = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
                    rows = data if isinstance(data, list) else (data.get("results") or data.get("sites") or [])
                    if isinstance(rows, dict):
                        rows = [{"name": k, **v} if isinstance(v, dict) else {"name": k, "url": v} for k, v in rows.items()]
                    for row in rows:
                        if not isinstance(row, dict):
                            continue
                        status_v = str(row.get("status") or row.get("found") or "").upper()
                        if status_v in {"FOUND", "TRUE", "1"} or row.get("found") is True:
                            u = str(row.get("url") or row.get("uri_check") or "")
                            site = str(row.get("name") or row.get("app") or "Blackbird")
                            if u and u in seen_urls:
                                continue
                            if u:
                                seen_urls.add(u)
                            found.append({"site": site, "url": u, "metadata": row.get("metadata")})
                except Exception:
                    continue
            if not found and proc.stdout:
                for line in proc.stdout.splitlines():
                    m = re.search(r"(https?://[^\s\]]+)", line)
                    if m and ("FOUND" in line.upper() or "✔" in line or "[+]" in line):
                        u = m.group(1).strip()
                        if u not in seen_urls:
                            seen_urls.add(u)
                            host = (urlparse(u).hostname or "Blackbird").replace("www.", "")
                            found.append({"site": host, "url": u})
            res = {"ok": True, "installed": True, "foundCount": len(found), "found": found[:60]}
            emit("blackbird", "done", res)
            return res
        except subprocess.TimeoutExpired:
            res = {"ok": bool(found), "installed": True, "partialTimeout": True, "foundCount": len(found), "found": found[:60]}
            emit("blackbird", "done", res)
            return res
        except Exception as exc:
            res = {"ok": False, "installed": True, "foundCount": 0, "found": [], "error": str(exc)[:180]}
            emit("blackbird", "error", res, error=res["error"])
            return res


def run_socialscan_stage(target: str) -> dict[str, Any]:
    exe = find_exe("socialscan.exe", SCRIPTS_DIR) or find_exe("socialscan")
    if not exe:
        res = {"ok": False, "installed": False, "foundCount": 0, "found": []}
        emit("socialscan", "done", res)
        return res

    clean = target.strip().lstrip("@") if "@" not in target else target.strip()
    emit("socialscan", "running", {"message": f"SocialScan ile '{clean}' doğrulanıyor..."})
    with tempfile.TemporaryDirectory(prefix="tepegoz_ss_") as tmp:
        out_json = Path(tmp) / "socialscan.json"
        cmd = [exe, clean, "--json", str(out_json), "--show-urls"]
        found: list[dict[str, Any]] = []
        try:
            subprocess.run(cmd, cwd=tmp, capture_output=True, text=True, timeout=20, encoding="utf-8", errors="replace")
            if out_json.is_file():
                raw = json.loads(out_json.read_text(encoding="utf-8", errors="replace"))
                # socialscan json is { query: { platform: { available: bool, valid: bool, message: str, link?: str } } }
                if isinstance(raw, dict):
                    q_map = raw.get(clean) if isinstance(raw.get(clean), dict) else next((v for v in raw.values() if isinstance(v, dict)), {})
                    for plat, info in (q_map or {}).items():
                        if isinstance(info, dict) and info.get("valid") is True and info.get("available") is False:
                            found.append({
                                "platform": str(plat),
                                "url": info.get("link") or None,
                                "message": info.get("message") or "Hesap mevcut",
                            })
            res = {"ok": True, "installed": True, "foundCount": len(found), "found": found}
            emit("socialscan", "done", res)
            return res
        except Exception as exc:
            res = {"ok": False, "installed": True, "foundCount": 0, "found": [], "error": str(exc)[:180]}
            emit("socialscan", "error", res, error=res["error"])
            return res


def run_social_analyzer_stage(handle: str | None) -> dict[str, Any]:
    script_path = SCRIPTS_DIR / "social-analyzer"
    if not handle or not script_path.is_file():
        res = {"ok": True, "skipped": True, "foundCount": 0, "found": []}
        emit("social_analyzer", "done", res)
        return res

    emit("social_analyzer", "running", {"message": f"Social-Analyzer (JS/Python hibrit) '{handle}' tarıyor..."})
    cmd = [sys.executable, str(script_path), "--username", handle, "--mode", "fast", "--top", "25", "--output", "json", "--method", "find", "--profiles", "detected", "--silent"]
    found: list[dict[str, Any]] = []
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30, encoding="utf-8", errors="replace")
        raw_txt = (proc.stdout or "").strip()
        j_start = raw_txt.find("{")
        if j_start != -1:
            parsed = json.loads(raw_txt[j_start:])
            for item in parsed.get("detected") or []:
                if isinstance(item, dict) and item.get("link"):
                    found.append({
                        "site": item.get("site") or (urlparse(item["link"]).hostname or "SocialAnalyzer"),
                        "url": item.get("link"),
                        "rate": item.get("rate"),
                        "title": item.get("title"),
                    })
        res = {"ok": True, "installed": True, "foundCount": len(found), "found": found[:40]}
        emit("social_analyzer", "done", res)
        return res
    except subprocess.TimeoutExpired:
        res = {"ok": False, "installed": True, "foundCount": 0, "found": [], "error": "Social-Analyzer zaman aşımı (30s)"}
        emit("social_analyzer", "done", res)
        return res
    except Exception as exc:
        res = {"ok": False, "installed": True, "foundCount": 0, "found": [], "error": str(exc)[:180]}
        emit("social_analyzer", "error", res, error=res["error"])
        return res


def run_mosint_stage(email: str) -> dict[str, Any]:
    exe = find_exe("mosint.exe", GO_BIN_DIRS)
    if not exe:
        res = {"ok": False, "installed": False, "summary": []}
        emit("mosint", "done", res)
        return res

    emit("mosint", "running", {"message": "Go Mosint v3 ile e-posta doğrulama & sosyal izler sorgulanıyor..."})
    with tempfile.TemporaryDirectory(prefix="tepegoz_mos_") as tmp:
        out_json = Path(tmp) / "mosint.json"
        cmd = [exe, email, "-s", "-o", str(out_json)]
        try:
            subprocess.run(cmd, cwd=tmp, capture_output=True, text=True, timeout=22, encoding="utf-8", errors="replace")
            parsed: dict[str, Any] = {}
            if out_json.is_file():
                parsed = json.loads(out_json.read_text(encoding="utf-8", errors="replace"))
            hits: list[str] = []
            if isinstance(parsed, dict):
                if parsed.get("verified"):
                    hits.append("E-posta MX/SMTP doğrulaması: Geçerli")
                for svc in ("google", "spotify", "twitter", "instagram", "psn"):
                    val = parsed.get(svc)
                    if val is True or (isinstance(val, dict) and val.get("exists")):
                        hits.append(f"Mosint eşleşmesi: {svc}")
                for dump in (parsed.get("psbdmp") or [])[:5]:
                    if isinstance(dump, dict) and dump.get("id"):
                        hits.append(f"Pastebin dump: https://pastebin.com/{dump['id']}")
            res = {"ok": True, "installed": True, "hitsCount": len(hits), "hits": hits, "raw": parsed if isinstance(parsed, dict) else None}
            emit("mosint", "done", res)
            return res
        except Exception as exc:
            res = {"ok": False, "installed": True, "hitsCount": 0, "hits": [], "error": str(exc)[:180]}
            emit("mosint", "error", res, error=res["error"])
            return res


def run_phone_deep_stage(phone_res: dict[str, Any]) -> dict[str, Any]:
    e164 = str(phone_res.get("e164") or "")
    cc = str(phone_res.get("countryCode") or "")
    digits = re.sub(r"\D", "", e164)
    national = digits[len(cc):] if cc and digits.startswith(cc) else digits

    emit("phone_deep", "running", {"message": "Go PhoneInfoga + Python Ignorant taranıyor..."})
    pi_lines: list[str] = []
    pi_exe = find_exe("phoneinfoga.exe", TOOLS_BIN_DIR)
    if pi_exe and e164:
        try:
            p = subprocess.run([pi_exe, "scan", "-n", e164], capture_output=True, text=True, timeout=18, encoding="utf-8", errors="replace")
            for ln in (p.stdout or "").splitlines():
                clean = ln.strip()
                if clean and not clean.startswith("Running scan") and len(pi_lines) < 20:
                    pi_lines.append(clean[:180])
        except Exception:
            pass

    ig_hits: list[str] = []
    ig_exe = find_exe("ignorant.exe", SCRIPTS_DIR)
    if ig_exe and cc and national:
        try:
            p2 = subprocess.run([ig_exe, "--only-used", "--no-color", "-T", "5", cc, national], capture_output=True, text=True, timeout=18, encoding="utf-8", errors="replace")
            for ln in (p2.stdout or "").splitlines():
                if "[+]" in ln:
                    ig_hits.append(ln.strip()[:140])
        except Exception:
            pass

    res = {"ok": True, "phoneinfogaLines": pi_lines, "ignorantHits": ig_hits}
    emit("phone_deep", "done", res)
    return res


def run_domain_arsenal_stage(target: str, ttype: str, sub_res: dict[str, Any]) -> dict[str, Any]:
    emit("domain_arsenal", "running", {"message": "Go ProjectDiscovery (DNSX/TLSX/ASNMap/CDNCheck/GAU) & Findomain çalıştırılıyor..."})
    findomain_subs: list[str] = []
    fd_exe = find_exe("findomain.exe", TOOLS_BIN_DIR)
    if ttype == "domain" and fd_exe:
        try:
            fp = subprocess.run([fd_exe, "-t", target, "-q"], capture_output=True, text=True, timeout=16, encoding="utf-8", errors="replace")
            for ln in (fp.stdout or "").splitlines():
                s = ln.strip().lower()
                if s and "." in s and not is_blocked_domain_or_ip(s, "domain") and len(findomain_subs) < 35:
                    findomain_subs.append(s)
        except Exception:
            pass

    all_subs = list(dict.fromkeys(([target] if ttype == "domain" else []) + (sub_res.get("subdomains") or []) + findomain_subs))[:16]

    dnsx_records: list[dict[str, Any]] = []
    dnsx_exe = find_exe("dnsx.exe", GO_BIN_DIRS)
    if ttype == "domain" and dnsx_exe and all_subs:
        try:
            dp = subprocess.run(
                [dnsx_exe, "-silent", "-j", "-a", "-aaaa", "-mx", "-txt", "-ns", "-cname", "-asn", "-cdn"],
                input="\n".join(all_subs) + "\n",
                capture_output=True,
                text=True,
                timeout=16,
                encoding="utf-8",
                errors="replace",
            )
            for ln in (dp.stdout or "").splitlines():
                if ln.strip().startswith("{"):
                    try:
                        obj = json.loads(ln)
                        dnsx_records.append({
                            "host": obj.get("host"),
                            "a": obj.get("a") or [],
                            "cname": obj.get("cname") or [],
                            "cdn": obj.get("cdn_name") or obj.get("cdn"),
                            "asn": obj.get("asn", {}).get("as_name") if isinstance(obj.get("asn"), dict) else None,
                        })
                    except Exception:
                        continue
        except Exception:
            pass

    tls_info: dict[str, Any] | None = None
    tlsx_exe = find_exe("tlsx.exe", GO_BIN_DIRS)
    if tlsx_exe:
        try:
            tp = subprocess.run(
                [tlsx_exe, "-u", target, "-silent", "-j", "-jarm"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=12,
                encoding="utf-8",
                errors="replace",
            )
            for ln in (tp.stdout or "").splitlines():
                if ln.strip().startswith("{"):
                    try:
                        obj = json.loads(ln)
                        tls_info = {
                            "cn": obj.get("subject_cn"),
                            "org": obj.get("subject_org") or [],
                            "issuer": obj.get("issuer_org") or [],
                            "san": (obj.get("subject_an") or [])[:20],
                            "jarm": obj.get("jarm_hash"),
                            "notAfter": obj.get("not_after"),
                        }
                        break
                    except Exception:
                        continue
        except Exception:
            pass

    asn_rows: list[dict[str, Any]] = []
    asn_exe = find_exe("asnmap.exe", GO_BIN_DIRS)
    if asn_exe and os.environ.get("PDCP_API_KEY"):
        try:
            flag = "-d" if ttype == "domain" else "-i"
            ap = subprocess.run([asn_exe, flag, target, "-j", "-silent"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=12, encoding="utf-8", errors="replace")
            for ln in (ap.stdout or "").splitlines():
                if ln.strip().startswith("{"):
                    try:
                        obj = json.loads(ln)
                        asn_rows.append({"asn": obj.get("as_number"), "org": obj.get("as_name"), "country": obj.get("as_country"), "cidr": (obj.get("as_range") or [])[:4]})
                    except Exception:
                        continue
        except Exception:
            pass

    cdn_info: list[dict[str, Any]] = []
    cdn_exe = find_exe("cdncheck.exe", GO_BIN_DIRS)
    if cdn_exe:
        try:
            resolved_ips: list[str] = []
            if ttype == "domain":
                for r in dnsx_records:
                    for ip in (r.get("a") or []):
                        if isinstance(ip, str) and ip not in resolved_ips:
                            resolved_ips.append(ip)
                        if len(resolved_ips) >= 4:
                            break
                    if len(resolved_ips) >= 4:
                        break
            cdn_target = ",".join(resolved_ips) if resolved_ips else target
            cp_res = subprocess.run([cdn_exe, "-i", cdn_target, "-silent", "-jsonl"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10, encoding="utf-8", errors="replace")
            for ln in (cp_res.stdout or "").splitlines():
                if ln.strip().startswith("{"):
                    try:
                        obj = json.loads(ln)
                        cdn_info.append({"ip": obj.get("ip"), "cdnName": obj.get("cdn_name"), "wafName": obj.get("waf_name"), "cloudName": obj.get("cloud_name")})
                    except Exception:
                        continue
        except Exception:
            pass

    gau_urls: list[str] = []
    gau_exe = find_exe("gau.exe", GO_BIN_DIRS)
    if ttype == "domain" and gau_exe:
        gau_out = ""
        try:
            gp = subprocess.run([gau_exe, "--providers", "wayback,urlscan", "--threads", "4", "--timeout", "6", target], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=16, encoding="utf-8", errors="replace")
            gau_out = gp.stdout or ""
        except subprocess.TimeoutExpired as te:
            raw_out = te.stdout or b""
            gau_out = raw_out.decode("utf-8", errors="replace") if isinstance(raw_out, bytes) else str(raw_out)
        except Exception:
            gau_out = ""
        seen_g: set[str] = set()
        for ln in gau_out.splitlines():
            u = ln.strip()
            if not u.startswith("http") or u in seen_g:
                continue
            if any(u.lower().split("?")[0].endswith(ext) for ext in (".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".woff", ".woff2", ".ico")):
                continue
            seen_g.add(u)
            gau_urls.append(u[:200])
            if len(gau_urls) >= 35:
                break

    res = {
        "ok": True,
        "findomainSubdomains": findomain_subs,
        "dnsxRecords": dnsx_records[:20],
        "tls": tls_info,
        "asnMap": asn_rows[:6],
        "cdnCheck": cdn_info[:6],
        "gauUrls": gau_urls,
    }
    emit("domain_arsenal", "done", res)
    return res


def run_sherlock_stage(handle: str | None) -> dict[str, Any]:
    if not handle:
        res = {"ok": True, "skipped": True, "foundCount": 0, "found": []}
        emit("sherlock", "done", res)
        return res

    sherlock_exe = find_exe("sherlock.exe", SCRIPTS_DIR) or find_exe("sherlock")
    base_cmd = [sherlock_exe] if sherlock_exe else [sys.executable, "-m", "sherlock_project"]
    emit("sherlock", "running", {"message": f"Sherlock ile '{handle}' çapraz doğrulaması yapılıyor..."})

    with tempfile.TemporaryDirectory(prefix="tepegoz_sh_") as tmp:
        out_txt = Path(tmp) / "sherlock.txt"
        cmd = base_cmd + [handle, "--timeout", "4", "--print-found", "--no-color", "--output", str(out_txt)]
        found: list[dict[str, str]] = []
        seen_urls: set[str] = set()
        try:
            proc = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True, timeout=28, encoding="utf-8", errors="replace")
            combined = (proc.stdout or "") + "\n" + (out_txt.read_text(encoding="utf-8", errors="replace") if out_txt.is_file() else "")
            for line in combined.splitlines():
                m = re.match(r"^\[\+\]\s+([^:]+):\s+(https?://\S+)", line.strip())
                if m:
                    site, u = m.group(1).strip(), m.group(2).strip()
                    if u not in seen_urls:
                        seen_urls.add(u)
                        found.append({"site": site, "url": u, "handle": handle})
            res = {"ok": True, "handle": handle, "foundCount": len(found), "found": found[:60]}
            emit("sherlock", "done", res)
            return res
        except subprocess.TimeoutExpired as exc:
            combined = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
            if out_txt.is_file():
                combined += "\n" + out_txt.read_text(encoding="utf-8", errors="replace")
            for line in combined.splitlines():
                m = re.match(r"^\[\+\]\s+([^:]+):\s+(https?://\S+)", line.strip())
                if m:
                    site, u = m.group(1).strip(), m.group(2).strip()
                    if u not in seen_urls:
                        seen_urls.add(u)
                        found.append({"site": site, "url": u, "handle": handle})
            res = {"ok": bool(found), "handle": handle, "partialTimeout": True, "foundCount": len(found), "found": found[:60]}
            emit("sherlock", "done", res)
            return res
        except Exception as exc:
            res = {"ok": False, "handle": handle, "foundCount": 0, "found": [], "error": str(exc)[:180]}
            emit("sherlock", "error", res, error=res["error"])
            return res


def run_deep_scrape_stage(urls_with_site: list[dict[str, str]]) -> dict[str, Any]:
    import httpx
    from bs4 import BeautifulSoup

    candidates: list[dict[str, str]] = []
    seen_u: set[str] = set()
    for item in urls_with_site:
        u = str(item.get("url") or "").strip()
        site = str(item.get("site") or "Web")
        if not u or u in seen_u or "twitchtracker.com" in u.lower():
            continue
        if not is_safe_public_url(u):
            continue
        seen_u.add(u)
        candidates.append({"site": site, "url": u})
        if len(candidates) >= 10:
            break

    if not candidates:
        res = {"ok": True, "skipped": True, "scrapedCount": 0, "pages": [], "discoveredEmails": [], "discoveredSocialLinks": [], "discoveredDomains": [], "avatarCandidates": []}
        emit("deep_scrape", "done", res)
        return res

    emit("deep_scrape", "running", {"message": f"Bulunan {len(candidates)} sayfanın içeriği 2. katman için kazınıyor..."})
    pages: list[dict[str, Any]] = []
    email_set: set[str] = set()
    social_links: list[dict[str, str]] = []
    seen_soc: set[str] = set()
    domain_set: set[str] = set()
    avatar_candidates: list[dict[str, str]] = []
    seen_av: set[str] = set()

    with httpx.Client(timeout=6.0, headers={"User-Agent": USER_AGENTS[0]}, follow_redirects=True) as client:
        for cand in candidates:
            u = cand["url"]
            site = cand["site"]
            try:
                r = client.get(u)
                if r.status_code >= 400:
                    continue
                ctype = str(r.headers.get("content-type") or "").lower()
                if "html" not in ctype and "text" not in ctype:
                    continue
                body = r.text[:250_000]
                soup = BeautifulSoup(body, "html.parser")
                title = soup.title.get_text(" ", strip=True)[:140] if soup.title else ""
                desc_tag = soup.find("meta", attrs={"name": "description"}) or soup.find("meta", attrs={"property": "og:description"})
                desc = str(desc_tag.get("content") or "").strip()[:220] if desc_tag else ""
                og_img = soup.find("meta", attrs={"property": "og:image"}) or soup.find("meta", attrs={"name": "twitter:image"})
                av_url = str(og_img.get("content") or "").strip() if og_img else ""
                if av_url and av_url.startswith("http") and av_url not in seen_av and len(avatar_candidates) < 8:
                    seen_av.add(av_url)
                    avatar_candidates.append({"site": site, "url": av_url})

                page_text = soup.get_text(" ", strip=True)[:25000]
                for em in EMAIL_FIND_RE.findall(page_text):
                    em_low = em.lower()
                    if not any(em_low.endswith(x) for x in (".png", ".jpg", ".svg", "sentry.io", "example.com")):
                        if len(email_set) < 12:
                            email_set.add(em_low)

                page_links: list[str] = []
                source_host = (urlparse(u).hostname or "").lower().lstrip("www.")
                for a in soup.find_all("a", href=True):
                    href = str(a["href"]).strip()
                    if not href.startswith("http"):
                        continue
                    try:
                        h_host = (urlparse(href).hostname or "").lower().lstrip("www.")
                    except Exception:
                        continue
                    if not h_host or h_host == source_host:
                        continue
                    if any(dom == h_host or h_host.endswith("." + dom) for dom in SOCIAL_EXTRACT_DOMAINS):
                        if href not in seen_soc and len(social_links) < 20:
                            seen_soc.add(href)
                            social_links.append({"fromSite": site, "host": h_host, "url": href[:240]})
                            page_links.append(href[:180])
                    elif "." in h_host and h_host not in SPAM_DOMAINS and len(domain_set) < 12:
                        if not any(h_host.endswith(skip) for skip in ("w3.org", "schema.org", "googleapis.com", "gstatic.com", "cloudflare.com", "apple.com", "play.google.com")):
                            domain_set.add(h_host)

                pages.append({
                    "site": site,
                    "url": u,
                    "title": title,
                    "description": desc,
                    "avatarUrl": av_url or None,
                    "outboundSocialLinks": page_links[:6],
                })
            except Exception:
                continue

    res = {
        "ok": True,
        "scrapedCount": len(pages),
        "pages": pages,
        "discoveredEmails": sorted(email_set),
        "discoveredSocialLinks": social_links,
        "discoveredDomains": sorted(domain_set),
        "avatarCandidates": avatar_candidates,
    }
    emit("deep_scrape", "done", res)
    return res


def run_avatar_hash_stage(avatar_candidates: list[dict[str, str]]) -> dict[str, Any]:
    if not avatar_candidates:
        res = {"ok": True, "skipped": True, "avatars": [], "matches": []}
        emit("avatar_hash", "done", res)
        return res

    emit("avatar_hash", "running", {"message": "Avatar görselleri algısal pHash ile karşılaştırılıyor..."})
    try:
        import httpx
        import imagehash
        from PIL import Image
    except Exception as exc:
        res = {"ok": False, "avatars": [], "matches": [], "error": f"PIL/imagehash eksik: {exc}"}
        emit("avatar_hash", "error", res, error=res["error"])
        return res

    hashed: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    with httpx.Client(timeout=6.0, headers={"User-Agent": USER_AGENTS[0]}, follow_redirects=True) as client:
        for cand in avatar_candidates[:6]:
            u = str(cand.get("url") or "").strip()
            site = str(cand.get("site") or "Profil")
            if not u or u in seen_urls or not is_safe_public_url(u):
                continue
            seen_urls.add(u)
            try:
                r = client.get(u)
                if r.status_code != 200 or len(r.content) > 1_500_000 or len(r.content) < 100:
                    continue
                img = Image.open(io.BytesIO(r.content)).convert("RGB")
                ph = imagehash.phash(img)
                hashed.append({
                    "site": site,
                    "url": u,
                    "phash": str(ph),
                    "width": img.width,
                    "height": img.height,
                    "_obj": ph,
                })
            except Exception:
                continue

    matches: list[dict[str, Any]] = []
    for i in range(len(hashed)):
        for j in range(i + 1, len(hashed)):
            dist = int(hashed[i]["_obj"] - hashed[j]["_obj"])
            if dist <= 10:
                matches.append({
                    "siteA": hashed[i]["site"],
                    "siteB": hashed[j]["site"],
                    "distance": dist,
                    "similarityPct": round((64 - dist) / 64 * 100),
                })

    clean_avatars = [{k: v for k, v in a.items() if k != "_obj"} for a in hashed]
    res = {"ok": True, "avatars": clean_avatars, "matches": matches}
    emit("avatar_hash", "done", res)
    return res


def run_wayback_cdx_stage(targets: list[str]) -> dict[str, Any]:
    import httpx

    clean_targets = [t for t in targets[:4] if t]
    if not clean_targets:
        res = {"ok": True, "skipped": True, "snapshotCount": 0, "snapshots": []}
        emit("wayback_cdx", "done", res)
        return res

    emit("wayback_cdx", "running", {"message": "Wayback Machine CDX geçmiş anlık görüntüleri taranıyor..."})
    snapshots: list[dict[str, Any]] = []
    with httpx.Client(timeout=8.0, headers={"User-Agent": UA}, follow_redirects=True) as client:
        for tgt in clean_targets:
            try:
                r = client.get(
                    f"https://web.archive.org/cdx/search/cdx?url={quote(tgt, safe='')}&output=json&limit=6&fl=timestamp,original,statuscode,mimetype"
                )
                if r.status_code != 200:
                    continue
                rows = r.json()
                if isinstance(rows, list) and len(rows) > 1:
                    for row in rows[1:]:
                        if isinstance(row, list) and len(row) >= 4:
                            ts = str(row[0])
                            orig = str(row[1])
                            snapshots.append({
                                "timestamp": f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}" if len(ts) >= 8 else ts,
                                "original": orig,
                                "statusCode": row[2],
                                "archiveUrl": f"https://web.archive.org/web/{ts}/{orig}",
                            })
            except Exception:
                continue

    res = {"ok": True, "snapshotCount": len(snapshots), "snapshots": snapshots[:20]}
    emit("wayback_cdx", "done", res)
    return res


def run_subfinder_httpx_stage(domain: str) -> dict[str, Any]:
    subfinder_exe = find_exe("subfinder.exe", GO_BIN_DIRS) or find_exe("subfinder")
    httpx_exe = find_exe("httpx.exe", GO_BIN_DIRS) or find_exe("httpx")
    if not subfinder_exe:
        res = {"ok": False, "installed": False, "subdomains": [], "liveHosts": []}
        emit("subfinder_httpx", "done", res)
        return res

    emit("subfinder_httpx", "running", {"message": f"Subfinder + HTTPX ile {domain} alt alan adları taranıyor..."})
    subdomains: list[str] = []
    sub_out = ""
    try:
        proc = subprocess.run(
            [subfinder_exe, "-d", domain, "-silent", "-timeout", "8", "-max-time", "1"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=20,
            encoding="utf-8",
            errors="replace",
        )
        sub_out = proc.stdout or ""
    except subprocess.TimeoutExpired as te:
        raw_out = te.stdout or b""
        sub_out = raw_out.decode("utf-8", errors="replace") if isinstance(raw_out, bytes) else str(raw_out)
    except Exception as exc:
        res = {"ok": False, "installed": True, "subdomains": [], "liveHosts": [], "error": str(exc)[:180]}
        emit("subfinder_httpx", "error", res, error=res["error"])
        return res

    seen: set[str] = set()
    for line in sub_out.splitlines():
        s = line.strip().lower()
        if s and "." in s and s not in seen and not is_blocked_domain_or_ip(s, "domain"):
            seen.add(s)
            subdomains.append(s)
        if len(subdomains) >= 35:
            break

    live_hosts: list[dict[str, Any]] = []
    probe_targets = subdomains[:20] if subdomains else [domain]
    if httpx_exe and probe_targets:
        try:
            hproc = subprocess.run(
                [httpx_exe, "-silent", "-json", "-title", "-tech-detect", "-status-code", "-timeout", "5"],
                input="\n".join(probe_targets) + "\n",
                capture_output=True,
                text=True,
                timeout=22,
                encoding="utf-8",
                errors="replace",
            )
            for line in hproc.stdout.splitlines():
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    obj = json.loads(line)
                    live_hosts.append({
                        "url": obj.get("url"),
                        "host": obj.get("host") or obj.get("input"),
                        "statusCode": obj.get("status_code"),
                        "title": obj.get("title"),
                        "tech": obj.get("tech") or [],
                    })
                except Exception:
                    continue
        except Exception:
            pass

    res = {
        "ok": True,
        "installed": True,
        "subdomainCount": len(subdomains),
        "subdomains": subdomains,
        "liveHostCount": len(live_hosts),
        "liveHosts": live_hosts,
    }
    emit("subfinder_httpx", "done", res)
    return res


def run_dorks_stage(target: str, ttype: str) -> dict[str, Any]:
    import httpx
    from bs4 import BeautifulSoup

    emit("dorks", "running", {"message": "Kesin tırnaklı web dork ve GitHub commit/kullanıcı izi taranıyor..."})
    items: list[dict[str, Any]] = []
    github_hits: list[dict[str, Any]] = []
    seen_urls: set[str] = set()

    try:
        with httpx.Client(timeout=10.0, headers={"User-Agent": UA}, follow_redirects=True) as client:
            if ttype == "email":
                try:
                    gu = client.get(f"https://api.github.com/search/users?q={quote(target)}+in:email&per_page=5", headers={"Accept": "application/vnd.github+json", "User-Agent": UA})
                    if gu.status_code == 200:
                        for u in (gu.json().get("items") or [])[:5]:
                            github_hits.append({"kind": "user", "login": u.get("login"), "url": u.get("html_url")})
                except Exception:
                    pass
                try:
                    gc = client.get(f"https://api.github.com/search/commits?q={quote(target)}&per_page=5", headers={"Accept": "application/vnd.github+json", "User-Agent": UA})
                    if gc.status_code == 200:
                        for c in (gc.json().get("items") or [])[:5]:
                            repo = (c.get("repository") or {}).get("full_name")
                            github_hits.append({"kind": "commit", "repo": repo, "url": c.get("html_url")})
                except Exception:
                    pass

            clean_q = f'"{target.strip()}"'
            try:
                dr = client.get(
                    f"https://lite.duckduckgo.com/lite/?q={quote(clean_q)}",
                    headers={"User-Agent": USER_AGENTS[0]},
                )
                if dr.status_code == 200:
                    soup = BeautifulSoup(dr.text, "html.parser")
                    for a in soup.select("a.result-link")[:12]:
                        href = a.get("href") or ""
                        if "uddg=" in href:
                            qs = parse_qs(urlparse(href).query)
                            if qs.get("uddg"):
                                href = unquote(qs["uddg"][0])
                        try:
                            host = (urlparse(href).hostname or "").lower().lstrip("www.")
                        except Exception:
                            host = ""
                        if not href.startswith("http") or host in SPAM_DOMAINS or href in seen_urls:
                            continue
                        seen_urls.add(href)
                        tr_parent = a.find_parent("tr")
                        snippet = ""
                        if tr_parent and tr_parent.find_next_sibling("tr"):
                            sn_el = tr_parent.find_next_sibling("tr").select_one(".result-snippet")
                            if sn_el:
                                snippet = sn_el.get_text(" ", strip=True)[:220]
                        items.append({
                            "title": html_lib.unescape(a.get_text(" ", strip=True))[:140],
                            "url": href,
                            "host": host,
                            "snippet": snippet,
                        })
            except Exception:
                pass
    except Exception as exc:
        res = {"ok": False, "items": [], "githubEmailHits": [], "error": str(exc)[:180]}
        emit("dorks", "error", res, error=res["error"])
        return res

    res = {
        "ok": True,
        "query": clean_q if ttype != "ip" else target,
        "count": len(items),
        "items": items[:10],
        "githubEmailHits": github_hits,
    }
    emit("dorks", "done", res)
    return res


def run_pro_intel_stage(target: str, ttype: str, keys: dict[str, str]) -> dict[str, Any]:
    if not keys or not any(str(v or "").strip() for v in keys.values()):
        res = {"ok": True, "skipped": True, "providersUsed": [], "findings": []}
        emit("pro_intel", "done", res)
        return res

    import httpx

    emit("pro_intel", "running", {"message": "DPAPI kasasındaki Pro OSINT anahtarları sorgulanıyor..."})
    findings: list[dict[str, Any]] = []
    used: list[str] = []

    with httpx.Client(timeout=10.0, headers={"User-Agent": UA}, follow_redirects=True) as client:
        if ttype == "email" and keys.get("hibp"):
            used.append("HIBP")
            try:
                r = client.get(
                    f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(target)}?truncateResponse=false",
                    headers={"hibp-api-key": keys["hibp"], "user-agent": UA},
                )
                if r.status_code == 200 and isinstance(r.json(), list):
                    for b in r.json()[:20]:
                        findings.append({"provider": "HIBP", "label": b.get("Name"), "detail": f"{b.get('BreachDate')} · {', '.join(b.get('DataClasses') or [])[:80]}"})
            except Exception:
                pass

        if ttype == "email" and keys.get("emailrep"):
            used.append("EmailRep")
            try:
                r = client.get(f"https://emailrep.io/{quote(target)}", headers={"Key": keys["emailrep"], "User-Agent": UA})
                if r.status_code == 200:
                    d = r.json()
                    findings.append({"provider": "EmailRep", "label": f"İtibar: {d.get('reputation', '-')}", "detail": f"Şüpheli={d.get('suspicious')} · Profiller={','.join((d.get('details') or {}).get('profiles') or [])}"})
            except Exception:
                pass

        if ttype in {"email", "domain"} and keys.get("hunter"):
            used.append("Hunter")
            try:
                dom = target.split("@", 1)[1] if ttype == "email" else target
                r = client.get(f"https://api.hunter.io/v2/domain-search?domain={quote(dom)}&api_key={quote(keys['hunter'])}")
                if r.status_code == 200:
                    hd = (r.json() or {}).get("data") or {}
                    findings.append({"provider": "Hunter", "label": hd.get("organization") or dom, "detail": f"{len(hd.get('emails') or [])} kurumsal e-posta izi"})
            except Exception:
                pass

        if ttype in {"ip", "domain"} and keys.get("virustotal"):
            used.append("VirusTotal")
            try:
                ep = f"ip_addresses/{quote(target)}" if ttype == "ip" else f"domains/{quote(target)}"
                r = client.get(f"https://www.virustotal.com/api/v3/{ep}", headers={"x-apikey": keys["virustotal"]})
                if r.status_code == 200:
                    stats = (((r.json() or {}).get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
                    findings.append({"provider": "VirusTotal", "label": target, "detail": f"Zararlı: {stats.get('malicious', 0)} · Şüpheli: {stats.get('suspicious', 0)} · Temiz: {stats.get('harmless', 0)}"})
            except Exception:
                pass

        if keys.get("opensanctions") and ttype in {"query", "email", "username"}:
            used.append("OpenSanctions")
            try:
                r = client.get(
                    f"https://api.opensanctions.org/search/default?q={quote(target)}&limit=5",
                    headers={"Authorization": f"ApiKey {keys['opensanctions']}"},
                )
                if r.status_code == 200:
                    for item in (r.json().get("results") or [])[:5]:
                        findings.append({"provider": "OpenSanctions", "label": item.get("caption"), "detail": ", ".join(item.get("datasets") or [])[:90]})
            except Exception:
                pass

    res = {"ok": True, "providersUsed": used, "findings": findings}
    emit("pro_intel", "done", res)
    return res


FREEMAIL_DOMAINS = {
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "hotmail.com.tr",
    "live.com",
    "msn.com",
    "yahoo.com",
    "yahoo.co.uk",
    "icloud.com",
    "me.com",
    "mac.com",
    "proton.me",
    "protonmail.com",
    "pm.me",
    "yandex.com",
    "yandex.ru",
    "yandex.com.tr",
    "mail.ru",
    "gmx.com",
    "gmx.de",
    "aol.com",
    "zoho.com",
    "tutanota.com",
    "tuta.io",
    "fastmail.com",
    "mynet.com",
}

CORP_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
CORP_SHELL_META_CHARS = set(";|&$`()<>\\\r\n\t\"'\x00")
CORP_BLOCKED_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".arpa",
    ".lan",
    ".localdomain",
    ".intranet",
    ".corp",
    ".home",
)
CORP_JUNK_EMAIL_DOMAINS = {
    "sentry.io",
    "wixpress.com",
    "example.org",
    "schema.org",
    "w3.org",
    "googleapis.com",
    "googleusercontent.com",
    "gstatic.com",
}
CORP_JUNK_EMAIL_EXTS = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css", ".js", ".woff", ".woff2")

TXT_PROVIDER_SIGNATURES: list[tuple[str, tuple[str, ...]]] = [
    ("Google Workspace", ("google-site-verification", "_spf.google.com", "aspmx.l.google.com", "googlemail.com", "smtp.google.com")),
    ("Microsoft 365", ("ms=ms", "spf.protection.outlook.com", "mail.protection.outlook.com")),
    ("Cloudflare", ("cloudflare-verify", "cloudflare")),
    ("Amazon AWS / SES", ("amazonses", "_spf.amazonses.com", "aws")),
    ("SendGrid", ("sendgrid.net",)),
    ("Mailgun", ("mailgun.org",)),
    ("Postmark", ("postmarkapp.com", "mtasv.net")),
    ("Brevo / Sendinblue", ("sendinblue", "brevo")),
    ("Mailchimp / Mandrill", ("mcsv.net", "mandrillapp.com")),
    ("HubSpot", ("hubspot",)),
    ("Salesforce", ("salesforce.com", "_spf.salesforce.com")),
    ("Zendesk", ("zendesk.com",)),
    ("Atlassian", ("atlassian-domain-verification",)),
    ("Stripe", ("stripe-verification",)),
    ("Apple", ("apple-domain-verification",)),
    ("Meta / Facebook", ("facebook-domain-verification",)),
    ("DocuSign", ("docusign",)),
    ("Slack", ("slack",)),
    ("Yandex 360", ("yandex.net", "yandex.ru", "yandex-verification")),
    ("Zoho Mail", ("zoho.com", "zoho.eu", "zohomail")),
    ("Proton Mail", ("protonmail-verification", "mail.protonmail.ch")),
    ("Mimecast", ("mimecast",)),
    ("Proofpoint", ("pphosted.com",)),
    ("Fastmail", ("messagingengine.com",)),
]


def _find_pd_httpx() -> str | None:
    cand = find_exe("httpx.exe", GO_BIN_DIRS + [TOOLS_BIN_DIR])
    if cand:
        return cand
    found = shutil.which("httpx")
    if found and "python" not in found.lower() and "scripts" not in found.lower():
        return found
    return None


def _is_valid_public_hostname(host: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    if not h or len(h) > 253:
        return False
    if h in {"localhost", "ip6-localhost", "ip6-loopback"} or h.endswith(CORP_BLOCKED_SUFFIXES):
        return False
    try:
        ipaddress.ip_address(h.strip("[]"))
        return False
    except ValueError:
        pass
    if not CORP_DOMAIN_RE.match(h):
        return False
    return not is_blocked_domain_or_ip(h, "domain")


def extract_and_validate_corp_domain(raw_value: str, ttype: str = "domain") -> tuple[str | None, str | None, bool]:
    """Extract and strictly SSRF-validate a corporate domain.

    Returns (domain, error_message, is_ssrf_or_validation_blocked).
    """
    raw = str(raw_value or "").strip()
    if not raw:
        return None, "Boş hedef.", True
    if any(ch in CORP_SHELL_META_CHARS for ch in raw):
        return None, "SSRF/Güvenlik politikası: geçersiz karakter içeren hedef reddedildi.", True

    candidate = ""
    if ttype == "email" or ("@" in raw and "://" not in raw and " " not in raw):
        parts = raw.split("@")
        if len(parts) != 2 or not parts[1].strip():
            return None, "Geçersiz e-posta alan adı.", True
        candidate = parts[1].strip().lower().rstrip(".")
        if candidate in FREEMAIL_DOMAINS:
            return None, "Ücretsiz webmail alan adı kurumsal taramadan hariç tutuldu.", False
    elif ttype == "query":
        for tok in re.split(r"\s+", raw):
            t = tok.strip(" ,;()[]{}\"'")
            if not t:
                continue
            if t.lower().startswith(("http://", "https://")):
                u = urlparse(t)
                if u.hostname:
                    candidate = u.hostname.lower().rstrip(".")
                    break
            elif "@" in t and "." in t.split("@", 1)[1]:
                dom = t.split("@", 1)[1].lower().rstrip(".")
                if dom not in FREEMAIL_DOMAINS and CORP_DOMAIN_RE.match(dom):
                    candidate = dom
                    break
            elif CORP_DOMAIN_RE.match(t.lower().rstrip(".")):
                dom = t.lower().rstrip(".")
                if dom not in FREEMAIL_DOMAINS:
                    candidate = dom
                    break
        if not candidate:
            return None, "Sorguda kurumsal alan adı tespit edilmedi.", False
    else:
        if any(ch.isspace() for ch in raw):
            return None, "Geçersiz alan adı: boşluk içeremez.", True
        if raw.lower().startswith(("http://", "https://")):
            u = urlparse(raw)
            if u.scheme not in {"http", "https"} or not u.hostname:
                return None, "Geçersiz URL formatı.", True
            candidate = u.hostname.lower().rstrip(".")
        else:
            # Strip optional path or port only if cleanly structured, reject IP literals
            candidate = raw.split("/", 1)[0].strip().lower().rstrip(".")
            if ":" in candidate and not candidate.startswith("["):
                # Could be IPv6 or host:port
                try:
                    ipaddress.ip_address(candidate)
                    return None, "SSRF güvenlik politikası: IP adresi yerine herkese açık alan adı gereklidir.", True
                except ValueError:
                    candidate = candidate.split(":", 1)[0]

    candidate = candidate.strip().lower().rstrip(".")
    if candidate.startswith("www.") and candidate.count(".") >= 2:
        candidate = candidate[4:]

    # Explicit IP literal check (blocks 127.0.0.1, 169.254.169.254, RFC1918, ::1, etc.)
    try:
        ipaddress.ip_address(candidate.strip("[]"))
        return None, "SSRF güvenlik politikası: IP adresi yerine herkese açık kurumsal alan adı gereklidir.", True
    except ValueError:
        pass

    if (
        candidate in {"localhost", "ip6-localhost", "ip6-loopback"}
        or candidate.endswith(CORP_BLOCKED_SUFFIXES)
        or is_blocked_domain_or_ip(candidate, "domain")
    ):
        return None, "SSRF güvenlik politikası: özel veya yerel alan adı reddedildi.", True

    if not _is_valid_public_hostname(candidate):
        return None, "Geçersiz kurumsal alan adı formatı.", True

    # Best-effort DNS rebinding / private IP guard
    try:
        infos = socket.getaddrinfo(candidate, None, proto=socket.IPPROTO_TCP)
        for info in infos[:6]:
            addr = info[4][0]
            if is_blocked_ip_str(addr):
                return None, "SSRF güvenlik politikası: alan adı özel veya yerel IP adresine çözülüyor.", True
    except Exception:
        pass

    return candidate, None, False


def _detect_txt_providers(txt_records: list[str], mx_records: list[str]) -> list[str]:
    blob = "\n".join(txt_records + mx_records).lower()
    providers: list[str] = []
    for label, markers in TXT_PROVIDER_SIGNATURES:
        if any(m in blob for m in markers):
            providers.append(label)
    return providers


def _corp_python_dns(domain: str, timeout_sec: float = 6.0) -> dict[str, Any]:
    ips: list[str] = []
    mx: list[str] = []
    spf: list[str] = []
    dmarc: list[str] = []
    txt_all: list[str] = []
    notes: list[str] = []

    try:
        import dns.resolver  # type: ignore

        resolver = dns.resolver.Resolver(configure=True)
        resolver.lifetime = min(max(timeout_sec, 2.0), 8.0)
        resolver.timeout = min(2.5, resolver.lifetime)

        for rtype in ("A", "AAAA"):
            try:
                ans = resolver.resolve(domain, rtype)
                for r in ans:
                    addr = str(r).strip()
                    if addr and not is_blocked_ip_str(addr) and addr not in ips:
                        ips.append(addr)
            except Exception:
                pass

        try:
            ans = resolver.resolve(domain, "MX")
            mx_pairs: list[tuple[int, str]] = []
            for r in ans:
                pref = int(getattr(r, "preference", 0))
                exch = str(getattr(r, "exchange", "")).strip().rstrip(".")
                mx_pairs.append((pref, exch or "."))
            mx_pairs.sort(key=lambda x: (x[0], x[1]))
            mx = [f"{p} {e}".strip() for p, e in mx_pairs[:12]]
        except Exception:
            pass

        try:
            ans = resolver.resolve(domain, "TXT")
            for r in ans:
                val = "".join(
                    part.decode("utf-8", errors="replace") if isinstance(part, bytes) else str(part)
                    for part in getattr(r, "strings", [])
                ).strip() or str(r).strip().strip('"')
                if val:
                    txt_all.append(val[:300])
                    if val.lower().startswith("v=spf1") and val not in spf:
                        spf.append(val[:300])
        except Exception:
            pass

        try:
            ans = resolver.resolve(f"_dmarc.{domain}", "TXT")
            for r in ans:
                val = "".join(
                    part.decode("utf-8", errors="replace") if isinstance(part, bytes) else str(part)
                    for part in getattr(r, "strings", [])
                ).strip() or str(r).strip().strip('"')
                if val and "dmarc1" in val.lower() and val not in dmarc:
                    dmarc.append(val[:300])
        except Exception:
            pass
    except Exception as exc:
        notes.append(f"dnspython fallback: {str(exc)[:80]}")
        try:
            for info in socket.getaddrinfo(domain, None, proto=socket.IPPROTO_TCP):
                addr = info[4][0]
                if addr and not is_blocked_ip_str(addr) and addr not in ips:
                    ips.append(addr)
        except Exception:
            pass

    txt_providers = _detect_txt_providers(txt_all, mx)
    return {
        "ips": ips[:20],
        "dns_intel": {
            "mx": mx,
            "spf": spf[:5],
            "dmarc": dmarc[:5],
            "txt_providers": txt_providers,
        },
        "notes": notes,
    }


def _corp_python_crtsh(domain: str, timeout_sec: float = 8.0) -> tuple[list[str], list[str]]:
    subs: list[str] = []
    notes: list[str] = []
    try:
        import httpx

        url = f"https://crt.sh/?q={quote('%.' + domain)}&output=json"
        with httpx.Client(timeout=min(timeout_sec, 10.0), headers={"User-Agent": UA}) as client:
            r = client.get(url)
            if r.status_code == 200 and r.text.strip().startswith("["):
                rows = r.json()
                seen: set[str] = set()
                for row in rows[:400]:
                    nv = str(row.get("name_value") or "")
                    for line in nv.splitlines():
                        s = line.strip().lower().lstrip("*.").rstrip(".")
                        if (
                            s
                            and s not in seen
                            and (s == domain or s.endswith("." + domain))
                            and _is_valid_public_hostname(s)
                        ):
                            seen.add(s)
                            subs.append(s)
                            if len(subs) >= 50:
                                break
                    if len(subs) >= 50:
                        break
            elif r.status_code >= 400:
                notes.append(f"crt.sh HTTP {r.status_code}")
    except Exception as exc:
        notes.append(f"crt.sh atlandı: {type(exc).__name__}")
    return subs, notes


def _clean_corp_emails(raw_emails: list[str], domain: str) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for em in raw_emails:
        e = em.strip().lower().rstrip(".,;:")
        if not e or e in seen or "@" not in e:
            continue
        local, edom = e.split("@", 1)
        if not local or not edom or edom in CORP_JUNK_EMAIL_DOMAINS:
            continue
        if any(e.endswith(ext) for ext in CORP_JUNK_EMAIL_EXTS):
            continue
        if "@2x" in e or "@3x" in e:
            continue
        # Prioritize target domain or corporate-looking emails
        if edom == domain or edom.endswith("." + domain) or edom not in FREEMAIL_DOMAINS:
            seen.add(e)
            out.append(e)
        if len(out) >= 30:
            break
    # Put emails matching the target domain first
    out.sort(key=lambda x: (0 if x.endswith("@" + domain) or x.endswith("." + domain) else 1, x))
    return out


def _safe_http_get(client: Any, url: str, max_redirects: int = 2) -> Any | None:
    cur = url
    for _ in range(max_redirects + 1):
        if not is_safe_public_url(cur):
            return None
        resp = client.get(cur, follow_redirects=False)
        if resp.status_code in {301, 302, 303, 307, 308}:
            loc = resp.headers.get("location")
            if not loc:
                return resp
            if loc.startswith("/"):
                pu = urlparse(cur)
                cur = f"{pu.scheme}://{pu.netloc}{loc}"
            elif loc.startswith(("http://", "https://")):
                cur = loc
            else:
                return resp
            continue
        return resp
    return None


def _corp_python_web_passive(domain: str, timeout_sec: float = 8.0) -> dict[str, Any]:
    emails: list[str] = []
    subdomains: list[str] = []
    hosts: list[dict[str, Any]] = []
    notes: list[str] = []
    try:
        import httpx

        with httpx.Client(
            timeout=min(timeout_sec, 8.0),
            headers={"User-Agent": USER_AGENTS[0], "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"},
            follow_redirects=False,
        ) as client:
            resp = None
            final_url = ""
            for scheme in ("https", "http"):
                cand_url = f"{scheme}://{domain}/"
                try:
                    r = _safe_http_get(client, cand_url, max_redirects=2)
                    if r is not None:
                        resp = r
                        final_url = str(r.url)
                        break
                except Exception:
                    continue

            if resp is not None:
                body = (resp.text or "")[:262144]
                title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
                title = html_lib.unescape(re.sub(r"\s+", " ", title_m.group(1)).strip())[:140] if title_m else ""
                tech: list[str] = []
                tech_seen: set[str] = set()

                def _add_tech(val: str) -> None:
                    v = val.strip()[:48]
                    if v and v.lower() not in tech_seen:
                        tech_seen.add(v.lower())
                        tech.append(v)

                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                if hdrs.get("server"):
                    _add_tech(hdrs["server"])
                if hdrs.get("x-powered-by"):
                    _add_tech(hdrs["x-powered-by"])
                if "cf-ray" in hdrs:
                    _add_tech("Cloudflare")
                if "x-vercel-id" in hdrs:
                    _add_tech("Vercel")
                if "x-amz-cf-id" in hdrs:
                    _add_tech("AWS CloudFront")
                body_low = body.lower()
                for marker, label in (
                    ("wp-content", "WordPress"),
                    ("_next/static", "Next.js"),
                    ("cdn.shopify.com", "Shopify"),
                    ("googletagmanager.com", "Google Tag Manager"),
                    ("js.hs-scripts.com", "HubSpot"),
                    ("widget.intercom.io", "Intercom"),
                ):
                    if marker in body_low:
                        _add_tech(label)

                hosts.append({
                    "host": domain,
                    "url": final_url or f"https://{domain}",
                    "statusCode": int(resp.status_code),
                    "title": title,
                    "tech": tech[:10],
                })

                raw_emails = EMAIL_FIND_RE.findall(body)
                # Also extract mailto: links cleanly
                for mt in re.findall(r"mailto:([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,16})", body, re.IGNORECASE):
                    raw_emails.append(mt)
                emails.extend(_clean_corp_emails(raw_emails, domain))

                # Harvest same-domain hostnames from href/src
                for found_host in re.findall(r"https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,24})", body):
                    fh = found_host.lower().rstrip(".")
                    if (fh == domain or fh.endswith("." + domain)) and _is_valid_public_hostname(fh) and fh not in subdomains:
                        subdomains.append(fh)
                        if len(subdomains) >= 25:
                            break

            # Passive Wayback CDX subdomain harvest (short timeout)
            try:
                cdx_url = (
                    f"https://web.archive.org/cdx/search/cdx?url={quote('*.' + domain + '/*')}"
                    "&output=json&fl=original&collapse=urlkey&limit=25"
                )
                wr = client.get(cdx_url, timeout=min(5.0, timeout_sec))
                if wr.status_code == 200 and wr.text.strip().startswith("["):
                    rows = wr.json()
                    for row in rows[1:30]:
                        if not isinstance(row, list) or not row:
                            continue
                        hu = urlparse(str(row[0]))
                        hh = (hu.hostname or "").lower().rstrip(".")
                        if (hh == domain or hh.endswith("." + domain)) and _is_valid_public_hostname(hh) and hh not in subdomains:
                            subdomains.append(hh)
                            if len(subdomains) >= 40:
                                break
            except Exception:
                notes.append("Wayback CDX pasif taraması zaman aşımına uğradı")
    except Exception as exc:
        notes.append(f"Pasif web analizi atlandı: {type(exc).__name__}")

    return {"emails": emails, "subdomains": subdomains, "hosts": hosts, "notes": notes}


def _corp_run_theharvester(exe: str, domain: str, timeout_sec: int) -> dict[str, Any]:
    emails: list[str] = []
    subdomains: list[str] = []
    ips: list[str] = []
    notes: list[str] = []
    try:
        proc = subprocess.run(
            [exe, "-d", domain, "-b", "crtsh,duckduckgo,hackertarget,rapiddns", "-l", "50"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=max(5, min(timeout_sec, 22)),
            encoding="utf-8",
            errors="replace",
        )
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        emails = _clean_corp_emails(EMAIL_FIND_RE.findall(out), domain)
        for token in re.findall(r"\b[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}\b", out):
            h = token.lower().rstrip(".")
            if (h == domain or h.endswith("." + domain)) and _is_valid_public_hostname(h) and h not in subdomains:
                subdomains.append(h)
                if len(subdomains) >= 40:
                    break
        for ip_tok in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", out):
            if not is_blocked_ip_str(ip_tok) and ip_tok not in ips:
                ips.append(ip_tok)
                if len(ips) >= 20:
                    break
    except subprocess.TimeoutExpired:
        notes.append("theHarvester zaman aşımına uğradı")
    except Exception as exc:
        notes.append(f"theHarvester hatası: {str(exc)[:80]}")
    return {"emails": emails, "subdomains": subdomains, "ips": ips, "notes": notes}


def _corp_run_bbot(exe: str, domain: str, timeout_sec: int) -> dict[str, Any]:
    emails: list[str] = []
    subdomains: list[str] = []
    ips: list[str] = []
    notes: list[str] = []
    try:
        proc = subprocess.run(
            [exe, "-t", domain, "-m", "crt,anubisdb,hackertarget,rapiddns", "-om", "json", "--silent", "--yes"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=max(5, min(timeout_sec, 25)),
            encoding="utf-8",
            errors="replace",
        )
        for ln in (proc.stdout or "").splitlines():
            ln = ln.strip()
            if not ln.startswith("{"):
                continue
            try:
                ev = json.loads(ln)
            except Exception:
                continue
            etype = str(ev.get("type") or "").upper()
            data = str(ev.get("data") or "").strip()
            if etype == "DNS_NAME":
                h = data.lower().rstrip(".")
                if (h == domain or h.endswith("." + domain)) and _is_valid_public_hostname(h) and h not in subdomains:
                    subdomains.append(h)
            elif etype == "EMAIL_ADDRESS":
                for e in _clean_corp_emails([data], domain):
                    if e not in emails:
                        emails.append(e)
            elif etype == "IP_ADDRESS":
                if not is_blocked_ip_str(data) and data not in ips:
                    ips.append(data)
    except subprocess.TimeoutExpired:
        notes.append("bbot zaman aşımına uğradı")
    except Exception as exc:
        notes.append(f"bbot hatası: {str(exc)[:80]}")
    return {"emails": emails[:30], "subdomains": subdomains[:50], "ips": ips[:20], "notes": notes}


def _corp_run_subfinder(exe: str, domain: str, timeout_sec: int) -> tuple[list[str], list[str]]:
    subs: list[str] = []
    notes: list[str] = []
    out = ""
    try:
        proc = subprocess.run(
            [exe, "-d", domain, "-silent", "-duc", "-timeout", "5", "-max-time", "1"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=max(5, min(timeout_sec, 10)),
            encoding="utf-8",
            errors="replace",
        )
        out = proc.stdout or ""
    except subprocess.TimeoutExpired as te:
        raw_out = te.stdout or b""
        out = raw_out.decode("utf-8", errors="replace") if isinstance(raw_out, bytes) else str(raw_out)
        notes.append("subfinder kısmi sonuçla zaman aşımına uğradı")
    except Exception as exc:
        notes.append(f"subfinder hatası: {str(exc)[:80]}")
    seen: set[str] = set()
    for ln in out.splitlines():
        s = ln.strip().lower().rstrip(".")
        if (s == domain or s.endswith("." + domain)) and s not in seen and _is_valid_public_hostname(s):
            seen.add(s)
            subs.append(s)
            if len(subs) >= 40:
                break
    return subs, notes


def _corp_run_httpx(exe: str, targets: list[str], timeout_sec: int) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    hosts: list[dict[str, Any]] = []
    ips: list[str] = []
    notes: list[str] = []
    safe_targets = [t for t in targets if _is_valid_public_hostname(t) and is_safe_public_url(f"https://{t}")][:10]
    if not safe_targets:
        return hosts, ips, notes
    try:
        proc = subprocess.run(
            [exe, "-silent", "-duc", "-nc", "-json", "-title", "-tech-detect", "-status-code", "-timeout", "4", "-retries", "0", "-maxr", "2"],
            input="\n".join(safe_targets) + "\n",
            capture_output=True,
            text=True,
            timeout=max(5, min(timeout_sec, 10)),
            encoding="utf-8",
            errors="replace",
        )
        for ln in (proc.stdout or "").splitlines():
            ln = ln.strip()
            if not ln.startswith("{"):
                continue
            try:
                obj = json.loads(ln)
            except Exception:
                continue
            host_ip = str(obj.get("host") or "").strip()
            if host_ip:
                try:
                    ipaddress.ip_address(host_ip)
                    if is_blocked_ip_str(host_ip):
                        continue
                    if host_ip not in ips:
                        ips.append(host_ip)
                except ValueError:
                    pass
            for a_ip in (obj.get("a") or []):
                if isinstance(a_ip, str) and not is_blocked_ip_str(a_ip) and a_ip not in ips:
                    ips.append(a_ip)
            url = str(obj.get("url") or "").strip()
            host_name = str(obj.get("input") or urlparse(url).hostname or "").strip().lower()
            if not host_name or not _is_valid_public_hostname(host_name):
                continue
            hosts.append({
                "host": host_name,
                "url": url,
                "statusCode": obj.get("status_code"),
                "title": str(obj.get("title") or "")[:140],
                "tech": (obj.get("tech") or [])[:10],
            })
    except subprocess.TimeoutExpired:
        notes.append("httpx zaman aşımına uğradı")
    except Exception as exc:
        notes.append(f"httpx hatası: {str(exc)[:80]}")
    return hosts[:20], ips[:20], notes


def run_corp_recon_stage(
    raw_target: str,
    ttype: str = "domain",
    *,
    emit_events: bool = True,
    timeout_sec: int = 25,
    seed_subdomains: list[str] | None = None,
    seed_hosts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    t0 = time.time()
    budget = max(5, min(int(timeout_sec or 25), 45))

    domain, err_msg, blocked = extract_and_validate_corp_domain(raw_target, ttype)
    if not domain:
        res: dict[str, Any] = {
            "ok": False,
            "blocked": blocked,
            "domain": str(raw_target or "").strip()[:120],
            "error": err_msg or "Geçersiz kurumsal hedef.",
        }
        if emit_events and blocked:
            emit("corp_recon", "error", res, error=res["error"])
        return res

    bbot_exe = find_exe("bbot.exe", [SCRIPTS_DIR]) or find_exe("bbot")
    harvester_exe = find_exe("theHarvester.exe", [SCRIPTS_DIR]) or find_exe("theHarvester")
    subfinder_exe = find_exe("subfinder.exe", GO_BIN_DIRS) or find_exe("subfinder")
    httpx_exe = _find_pd_httpx()

    tools_available = {
        "bbot": bool(bbot_exe),
        "theHarvester": bool(harvester_exe),
        "subfinder": bool(subfinder_exe),
        "httpx": bool(httpx_exe),
    }

    if emit_events:
        emit("corp_recon", "running", {
            "domain": domain,
            "message": f"Kurumsal alan adı keşfi (DNS/MX/SPF/DMARC, CT logs, pasif e-posta & alt alan) çalışıyor: {domain}",
        })

    tools_used: list[str] = ["python_dns", "python_crtsh", "python_web_passive"]
    notes: list[str] = []
    emails_acc: list[str] = []
    subs_acc: list[str] = []
    hosts_acc: list[dict[str, Any]] = []
    ips_acc: list[str] = []

    if seed_subdomains:
        for s in seed_subdomains:
            sl = str(s).strip().lower().rstrip(".")
            if (sl == domain or sl.endswith("." + domain)) and _is_valid_public_hostname(sl) and sl not in subs_acc:
                subs_acc.append(sl)
        if subfinder_exe:
            tools_used.append("subfinder")

    if seed_hosts:
        for h in seed_hosts:
            if isinstance(h, dict) and h.get("url"):
                hosts_acc.append({
                    "host": str(h.get("host") or urlparse(str(h.get("url"))).hostname or domain).lower(),
                    "url": str(h.get("url")),
                    "statusCode": h.get("statusCode"),
                    "title": str(h.get("title") or "")[:140],
                    "tech": (h.get("tech") or [])[:10],
                })
        if httpx_exe:
            tools_used.append("httpx")

    if not bbot_exe and not harvester_exe:
        notes.append("theHarvester/bbot kurulu değil; subfinder/httpx + yerleşik pasif Python toplayıcı kullanıldı.")

    run_subfinder_now = bool(subfinder_exe) and seed_subdomains is None
    if run_subfinder_now:
        tools_used.append("subfinder")
    if harvester_exe:
        tools_used.append("theHarvester")
    if bbot_exe:
        tools_used.append("bbot")

    per_tool_t = max(5, min(budget - 3, 18))
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        f_dns = pool.submit(_corp_python_dns, domain, min(6.0, float(per_tool_t)))
        f_crt = pool.submit(_corp_python_crtsh, domain, min(8.0, float(per_tool_t)))
        f_web = pool.submit(_corp_python_web_passive, domain, min(8.0, float(per_tool_t)))
        f_sub = pool.submit(_corp_run_subfinder, subfinder_exe, domain, min(14, per_tool_t)) if run_subfinder_now and subfinder_exe else None
        f_harv = pool.submit(_corp_run_theharvester, harvester_exe, domain, min(18, per_tool_t)) if harvester_exe else None
        f_bbot = pool.submit(_corp_run_bbot, bbot_exe, domain, min(20, per_tool_t)) if bbot_exe else None

        dns_res = f_dns.result()
        crt_subs, crt_notes = f_crt.result()
        web_res = f_web.result()
        sub_subs, sub_notes = f_sub.result() if f_sub is not None else ([], [])
        harv_res = f_harv.result() if f_harv is not None else {}
        bbot_res = f_bbot.result() if f_bbot is not None else {}

    ips_acc.extend(dns_res.get("ips") or [])
    notes.extend(dns_res.get("notes") or [])
    notes.extend(crt_notes)
    notes.extend(web_res.get("notes") or [])
    notes.extend(sub_notes)
    notes.extend(harv_res.get("notes") or [])
    notes.extend(bbot_res.get("notes") or [])

    for s in crt_subs + sub_subs + (web_res.get("subdomains") or []) + (harv_res.get("subdomains") or []) + (bbot_res.get("subdomains") or []):
        if s not in subs_acc and (s == domain or s.endswith("." + domain)) and _is_valid_public_hostname(s):
            subs_acc.append(s)

    for e in (web_res.get("emails") or []) + (harv_res.get("emails") or []) + (bbot_res.get("emails") or []):
        if e not in emails_acc:
            emails_acc.append(e)

    for ip in (harv_res.get("ips") or []) + (bbot_res.get("ips") or []):
        if ip not in ips_acc and not is_blocked_ip_str(ip):
            ips_acc.append(ip)

    # Probe live hosts with Go httpx if available and not already seeded
    remaining = max(0.0, budget - (time.time() - t0))
    if httpx_exe and seed_hosts is None and remaining >= 5.0:
        tools_used.append("httpx")
        probe_list = [domain] + [s for s in subs_acc if s != domain][:10]
        hx_hosts, hx_ips, hx_notes = _corp_run_httpx(httpx_exe, probe_list, int(min(12, remaining)))
        hosts_acc.extend(hx_hosts)
        for ip in hx_ips:
            if ip not in ips_acc and not is_blocked_ip_str(ip):
                ips_acc.append(ip)
        notes.extend(hx_notes)

    # Merge passive web homepage host if not already present in hosts_acc
    known_host_keys = {str(h.get("host") or "").lower() for h in hosts_acc}
    for wh in web_res.get("hosts") or []:
        hk = str(wh.get("host") or "").lower()
        if hk and hk not in known_host_keys:
            hosts_acc.append(wh)
            known_host_keys.add(hk)

    # Deduplicate tools_used preserving order
    tools_used_dedup = list(dict.fromkeys(tools_used))
    subdomains_final = sorted(set(s for s in subs_acc if s != domain))[:60]
    emails_final = _clean_corp_emails(emails_acc, domain)[:30]
    ips_final = list(dict.fromkeys(ip for ip in ips_acc if not is_blocked_ip_str(ip)))[:25]
    notes_final = list(dict.fromkeys(n for n in notes if n))[:15]

    res = {
        "ok": True,
        "domain": domain,
        "tools_used": tools_used_dedup,
        "tools_available": tools_available,
        "emails": emails_final,
        "subdomains": subdomains_final,
        "hosts": hosts_acc[:25],
        "ips": ips_final,
        "dns_intel": dns_res.get("dns_intel") or {"mx": [], "spf": [], "dmarc": [], "txt_providers": []},
        "notes": notes_final,
        "durationMs": int((time.time() - t0) * 1000),
    }
    if emit_events:
        emit("corp_recon", "done", res)
    return res


def _dms_to_deg(vals: Any, ref: str) -> float | None:
    try:
        nums = []
        for v in vals:
            if hasattr(v, "numerator") and hasattr(v, "denominator"):
                nums.append(float(v.numerator) / float(v.denominator or 1))
            elif isinstance(v, (tuple, list)) and len(v) == 2:
                nums.append(float(v[0]) / float(v[1] or 1))
            else:
                nums.append(float(v))
        if len(nums) < 3:
            return None
        deg = nums[0] + nums[1] / 60.0 + nums[2] / 3600.0
        if str(ref).upper() in {"S", "W"}:
            deg = -deg
        return round(deg, 6)
    except Exception:
        return None


def analyze_exif_file(file_path: str) -> dict[str, Any]:
    import imagehash
    from PIL import ExifTags, Image

    p = Path(file_path)
    if not p.is_file():
        return {"ok": False, "error": "Görsel dosyası bulunamadı."}
    raw = p.read_bytes()
    sha256 = hashlib.sha256(raw).hexdigest()

    img = Image.open(io.BytesIO(raw))
    phash = str(imagehash.phash(img.convert("RGB")))
    tags: dict[str, Any] = {}
    gps_decoded: dict[str, Any] | None = None

    try:
        exif_raw = img.getexif()
        if exif_raw:
            for k, v in exif_raw.items():
                name = ExifTags.TAGS.get(k, str(k))
                if name in {"MakerNote", "UserComment"}:
                    continue
                if isinstance(v, bytes):
                    continue
                tags[str(name)] = str(v)[:140]
            try:
                gps_ifd = exif_raw.get_ifd(34853)
                if gps_ifd:
                    gps_named = {ExifTags.GPSTAGS.get(gk, str(gk)): gv for gk, gv in gps_ifd.items()}
                    lat = _dms_to_deg(gps_named.get("GPSLatitude"), gps_named.get("GPSLatitudeRef", "N"))
                    lon = _dms_to_deg(gps_named.get("GPSLongitude"), gps_named.get("GPSLongitudeRef", "E"))
                    if lat is not None and lon is not None:
                        gps_decoded = {
                            "lat": lat,
                            "lon": lon,
                            "mapUrl": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=15/{lat}/{lon}",
                        }
            except Exception:
                pass
    except Exception:
        pass

    return {
        "ok": True,
        "format": img.format,
        "width": img.width,
        "height": img.height,
        "mode": img.mode,
        "sizeBytes": len(raw),
        "sha256": sha256,
        "phash": phash,
        "exifTags": tags,
        "gps": gps_decoded,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="TEPEGOZ SUPREME Deep OSINT NDJSON Worker")
    parser.add_argument("--target", default="")
    parser.add_argument("--type", default="query", choices=["email", "username", "domain", "ip", "cve", "deepweb", "query", "phone"])
    parser.add_argument("--read-keys-stdin", action="store_true")
    parser.add_argument("--exif-file", default="")
    parser.add_argument("--corp-recon", default="", help="Run standalone read-only corporate domain recon and output JSON")
    parser.add_argument("--corp-timeout", type=int, default=25, help="Max timeout seconds for --corp-recon (5..45)")
    args = parser.parse_args()

    if args.corp_recon:
        try:
            res = run_corp_recon_stage(args.corp_recon, "domain", emit_events=False, timeout_sec=args.corp_timeout)
            sys.stdout.write(json.dumps(res, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            if res.get("ok"):
                return 0
            return 2 if res.get("blocked") else 1
        except Exception as exc:
            sys.stdout.write(json.dumps({"ok": False, "domain": args.corp_recon[:120], "error": str(exc)[:200]}, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            return 1

    if args.exif_file:
        try:
            target_path = Path(args.exif_file).resolve()
            temp_root = Path(tempfile.gettempdir()).resolve()
            in_temp = os.path.commonpath([str(target_path), str(temp_root)]) == str(temp_root)
            if not in_temp or not target_path.parent.name.startswith("tepegoz_exif_"):
                sys.stdout.write(json.dumps({"ok": False, "error": "Gecersiz EXIF gecici dosya yolu."}, ensure_ascii=False) + "\n")
                sys.stdout.flush()
                return 1
            res = analyze_exif_file(str(target_path))
            sys.stdout.write(json.dumps(res, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            return 0 if res.get("ok") else 1
        except Exception as exc:
            sys.stdout.write(json.dumps({"ok": False, "error": str(exc)[:200]}, ensure_ascii=False) + "\n")
            return 1

    keys: dict[str, str] = {}
    if args.read_keys_stdin:
        try:
            raw_stdin = sys.stdin.read()
            if raw_stdin.strip():
                loaded = json.loads(raw_stdin)
                if isinstance(loaded, dict):
                    keys = {str(k): str(v) for k, v in loaded.items() if isinstance(v, str) and v.strip()}
        except Exception:
            keys = {}

    t0 = time.time()
    target = args.target.strip()
    ttype = args.type

    if is_blocked_domain_or_ip(target, ttype):
        emit("init", "error", error="SSRF güvenlik politikası: özel veya yerel hedef reddedildi.")
        return 2

    handles = extract_candidate_handles(target, ttype)
    emit("init", "done", {"target": target, "type": ttype, "candidateHandles": handles})

    scraped_seed_urls: list[dict[str, str]] = []
    avatar_seed: list[dict[str, str]] = []
    wayback_seed: list[str] = []

    def _run_fast_rest_bundle() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
        d_res: dict[str, Any] = {}
        g_res: dict[str, Any] = {}
        s_res: dict[str, Any] = {}
        dom_ars_res: dict[str, Any] = {}
        if ttype == "phone":
            ph_res = run_phone_stage(target)
            if ph_res.get("valid"):
                run_phone_deep_stage(ph_res)
        if ttype in {"email", "username", "domain"}:
            run_hudsonrock_stage(target, ttype)
        if ttype in {"email", "username"}:
            run_leakcheck_stage(target)
        if ttype != "ip":
            run_ahmia_stage(target)
            d_res = run_dorks_stage(target, ttype)
        if ttype == "email":
            g_res = run_ghunt_stage(target)
        if ttype == "domain":
            s_res = run_subfinder_httpx_stage(target)
            dom_ars_res = run_domain_arsenal_stage(target, "domain", s_res)
            run_corp_recon_stage(
                target,
                "domain",
                emit_events=True,
                timeout_sec=args.corp_timeout,
                seed_subdomains=s_res.get("subdomains"),
                seed_hosts=s_res.get("liveHosts"),
            )
        elif ttype in {"email", "query"}:
            corp_dom, _, corp_blocked = extract_and_validate_corp_domain(target, ttype)
            if corp_dom and not corp_blocked:
                run_corp_recon_stage(corp_dom, "domain", emit_events=True, timeout_sec=args.corp_timeout)
        if ttype == "ip":
            dom_ars_res = run_domain_arsenal_stage(target, "ip", {})
        if keys:
            run_pro_intel_stage(target, ttype, keys)
        return d_res, g_res, s_res, dom_ars_res

    with concurrent.futures.ThreadPoolExecutor(max_workers=7) as pool:
        f_rest = pool.submit(_run_fast_rest_bundle)
        f_holehe = pool.submit(run_holehe_stage, target) if ttype == "email" else None
        f_mosint = pool.submit(run_mosint_stage, target) if ttype == "email" else None
        f_ss = pool.submit(run_socialscan_stage, target) if ttype in {"email", "username"} else None
        f_bb = pool.submit(run_blackbird_stage, target, ttype) if ttype in {"email", "username"} else None
        run_user_engines = ttype in {"username", "email", "query"} and bool(handles.get("primary"))
        f_maigret = pool.submit(run_maigret_stage, handles) if run_user_engines else None
        f_sherlock = pool.submit(run_sherlock_stage, handles.get("primary")) if run_user_engines else None
        f_soc_an = pool.submit(run_social_analyzer_stage, handles.get("primary")) if run_user_engines else None

        dorks_res, gh_res, sub_res, dom_ars_res = f_rest.result()
        if f_holehe is not None:
            f_holehe.result()
        if f_mosint is not None:
            f_mosint.result()
        if f_ss is not None:
            f_ss.result()
        bb_res = f_bb.result() if f_bb is not None else {}
        mg_res = f_maigret.result() if f_maigret is not None else {}
        sh_res = f_sherlock.result() if f_sherlock is not None else {}
        sa_res = f_soc_an.result() if f_soc_an is not None else {}

    for d in dorks_res.get("items") or []:
        if d.get("url"):
            scraped_seed_urls.append({"site": d.get("host") or "Web", "url": d["url"]})

    if gh_res.get("avatarUrl"):
        avatar_seed.append({"site": "GHunt-Google", "url": gh_res["avatarUrl"]})
    for cu in (gh_res.get("publicCalendar") or {}).get("extractedUrls") or []:
        scraped_seed_urls.append({"site": "GoogleCalendar", "url": cu})

    if ttype == "domain":
        wayback_seed.append(target)
        for lh in sub_res.get("liveHosts") or []:
            if lh.get("url"):
                scraped_seed_urls.append({"site": lh.get("host") or target, "url": lh["url"]})
        for gu in (dom_ars_res.get("gauUrls") or [])[:4]:
            scraped_seed_urls.append({"site": target, "url": gu})

    for mc in mg_res.get("claimed") or []:
        if mc.get("url") and mc.get("sourceHandle") == "primary":
            scraped_seed_urls.append({"site": mc.get("site") or "Maigret", "url": mc["url"]})
        if mc.get("image"):
            avatar_seed.append({"site": mc.get("site") or "Maigret", "url": mc["image"]})
        if mc.get("url") and any(k in mc["url"].lower() for k in ("jimdosite", "blogspot", "wordpress", "substack", "medium", "pastebin")):
            wayback_seed.append(mc["url"])

    for sf in sh_res.get("found") or []:
        if sf.get("url"):
            scraped_seed_urls.append({"site": sf.get("site") or "Sherlock", "url": sf["url"]})

    for bf in bb_res.get("found") or []:
        if bf.get("url"):
            scraped_seed_urls.append({"site": bf.get("site") or "Blackbird", "url": bf["url"]})

    for sa in sa_res.get("found") or []:
        if sa.get("url"):
            scraped_seed_urls.append({"site": sa.get("site") or "SocialAnalyzer", "url": sa["url"]})

    if ttype != "ip":
        ds_res = run_deep_scrape_stage(scraped_seed_urls)
        avatar_seed.extend(ds_res.get("avatarCandidates") or [])
        for dom in ds_res.get("discoveredDomains") or []:
            wayback_seed.append(dom)

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool2:
            f_av = pool2.submit(run_avatar_hash_stage, avatar_seed) if avatar_seed else None
            f_wb = pool2.submit(run_wayback_cdx_stage, wayback_seed) if wayback_seed else None
            if f_av is not None:
                f_av.result()
            if f_wb is not None:
                f_wb.result()

    emit("done", "done", {"durationMs": int((time.time() - t0) * 1000)})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
