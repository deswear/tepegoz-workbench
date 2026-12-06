# TEPEGÖZ

Sıfır dış npm bağımlılıklı, yerel öncelikli (**local-first**) **Kurumsal KYC / AIDD / ESR Uyum** ve **Dijital İz (OSINT) İstihbarat** platformu.

- **Kurumsal Uyum — KYC & AIDD (`127.0.0.1:4546`, `/kyc`):** Çoklu belge analizi (PDF, DOCX, TXT ve WinRT OCR ile PNG/JPG), yaptırım & PEP taraması (OFAC, EU, UK, UN, MASAK, World Bank), canlı GLEIF/SEC ortaklık (UBO) ağacı & OFAC %50 Kuralı, SWIFT `MT103` / ISO 20022 `pacs.008` / TBML / HS kodu & denizcilik kontrolleri, IBAN/LEI/VKN/TCKN/FATCA/CRS ön kontrolü, 9 tüzel kişilik tipi & EP4/IFC Çevresel-Sosyal Risk (ESR) danışmanı, vaka 4-göz (Maker-Checker) onay akışı, SHA-256 Denetim Defteri ve mühürlü HTML/PDF/BODS/SAR dışa aktarımı.
- **Dijital İz — OSINT (`127.0.0.1:4547`, `/osint`):** 2.000+ araçlı açık kaynak istihbarat kataloğu, SSRF korumalı canlı alan adı/IP/e-posta/kullanıcı adı taraması, kurumsal domain/DNS/e-posta keşfi ve Python EXIF/GPS/SHA-256 görsel adli analizi.
- **MCP 2024-11-05 Sunucusu (`npm run mcp`):** Stdio JSON-RPC 2.0 üzerinden 12 deterministik uyum ve inceleme aracı.

> [!IMPORTANT]
> **Uyarı / Disclaimer:** TEPEGÖZ yalnızca dahili analitik destek aracıdır; hukuki görüş veya resmi MASAK / FinCEN bildirimi yerine geçmez. Tüm sonuçlar nihai Uyum Birimi (MLRO) incelemesine ve onayına tabidir.

---

## Gereksinimler

- **Zorunlu:** Node.js `>= 22.0.0` (sıfır `npm install` bağımlılığı).
- **İsteğe Bağlı:**
  - Windows 10/11: Belge görseli OCR için yerleşik WinRT OCR ve anahtar kasası için Windows DPAPI.
  - Python 3.12 (`reportlab`, `Pillow`, `imagehash`): İkili PDF rapor dışa aktarımı (`src/ai/aidd-pdf-worker.py`) ve görsel EXIF/pHash analizi (`src/ai/osint-deep-worker.py`).

## Hızlı Başlangıç

```bash
# 1. Tek sunucu (varsayılan /, /kyc, /osint ve /tepegoz)
npm start

# 2. Ayrı Kurumsal Uyum (4546) ve Dijital İz (4547) sunucuları
npm run start:kyc
npm run start:osint

# 3. MCP 2024-11-05 Stdio sunucusu (12 araç)
npm run mcp
```

Windows üzerinde doğrudan çift tıklayarak başlatmak için kök dizindeki `Baslat-Kurumsal-Uyum-4546.bat` (`127.0.0.1:4546`) ve `Baslat-Dijital-Iz-4547.bat` (`127.0.0.1:4547`) başlatıcılarını kullanabilirsiniz.

Verisi olmadan hemen denemek için arayüzdeki **Örnekler** çiplerini (`Apple Inc.`, `Sberbank`, `IBAN Örneği`, `Kripto Cüzdan`, `SWIFT MT103`, `Vakıf Örneği` / `example.com`, `1.1.1.1`) veya çoklu belge alanındaki **Örnek Dene** butonunu kullanabilirsiniz.

## Test ve Doğrulama Komutları

```bash
npm run check   # Tüm .js dosyalarında sözdizimi kontrolü
npm test        # Birim testleri (scripts/run-tests.js)
npm run eval    # Deterministik offline uyum kalite kapısı (F1/FPR)
npm run e2e     # 4 katmanlı uçtan uca (E2E) test paketi
```

CI (`.github/workflows/ci.yml`), her push ve PR'da `check`, `test`, `eval` ve `e2e` kapılarını otomatik doğrular.

## Güvenlik ve Demo Modu

- Varsayılan dinleme adresi `127.0.0.1`'dir; veriler çalışma dizininize bağlı `data-kyc/` veya `data-osint/` altında atomik JSON olarak saklanır (`.gitignore` tarafından hariç tutulur).
- Genel ağda salt-okunur vitrin çalıştırmak için `ARGUS_DEMO_MODE=1` (veya `TEPEGOZ_DEMO_MODE=1`) kullanın — `/` üzerinde yalnızca Güvenlik Vitrini sunulur, tüm KYC/OSINT/dışa aktarma rotaları `403` döner.
- Ayrıntılı güvenlik mimarisi için [SECURITY.md](SECURITY.md) dosyasına bakın.

---

## English Overview

TEPEGÖZ is a zero-dependency Node.js (>= 22), local-first **Corporate KYC / AIDD / ESR Compliance** (`/kyc`, port `4546`) and **OSINT Intelligence** (`/osint`, port `4547`) platform with a unified `/tepegoz` mode and a 12-tool **MCP 2024-11-05** stdio server (`npm run mcp`).

- **KYC & AIDD Engine:** Multi-document intake (`PDF`, `DOCX`, `TXT`, WinRT OCR for `PNG/JPG`), multi-list sanctions & PEP screening (OFAC/EU/UK/UN/MASAK/World Bank), live GLEIF/SEC corporate hierarchy & OFAC 50% ownership graph, SWIFT `MT103` / ISO 20022 `pacs.008` / HS dual-use & shadow-fleet screening, IBAN/LEI/VKN/TCKN/FATCA/CRS checks, 9-entity Pseudo-UBO & EP4/IFC ESR advisory, 4-eyes maker-checker case workflow, SHA-256 hash-chained Audit Ledger, and Executive HTML/PDF/BODS/SAR exports.
- **OSINT Workbench:** 2,000+ tool knowledge base, SSRF-hardened live lookups & deep scans, corporate domain/DNS recon, and Python EXIF/pHash image forensics.
- **Security Posture:** Zero-`unsafe-inline` runtime SHA-256 CSP (`script-src` and `style-src`), `Cache-Control: no-store`, DNS rebinding & Origin guards, manual-redirect & streaming-cap SSRF defenses, Windows DPAPI secret sealing, minimal-env subprocess sandboxing, symlink-guarded atomic storage, and zero-trace client search privacy. See [SECURITY.md](SECURITY.md) and [LICENSE](LICENSE).
