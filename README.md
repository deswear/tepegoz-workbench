<div align="center">

# TEPEGÖZ

**Sıfır Dış Bağımlılıklı, Yerel Öncelikli (Local-First) Kurumsal Uyum (5549 S.K. / MASAK / FATF) ve Dijital İz (OSINT) İstihbarat Platformu**

[![Node.js >= 22](https://img.shields.io/badge/Node.js-%E2%89%A5%2022.0.0-339933?style=flat-square&logo=node.js&logoColor=white)](https://nodejs.org/)
[![Dependencies: 0](https://img.shields.io/badge/npm%20dependencies-0-0ea5e9?style=flat-square)](./package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981?style=flat-square)](./LICENSE)
[![Eval Gate](https://img.shields.io/badge/Eval%20Gate-F1%201.00%20%7C%20FPR%200.00-22c55e?style=flat-square)](./eval/run-eval.js)
[![CSP](https://img.shields.io/badge/CSP-Strict%20SHA--256%20(Zero%20unsafe--inline)-6366f1?style=flat-square)](./SECURITY.md)

</div>

TEPEGÖZ v7; finansal kuruluşlar, uyum görevlileri (5549 S.K.), denetim ekipleri ve açık kaynak araştırmacıları için **tek bir harici `npm` paketi dahi kurmadan** çalışan, tam denetlenebilir, yerel öncelikli bir **Müşterinin Tanınması (KYC/AIDD)** ve **Açık Kaynak İstihbarat (OSINT)** platformudur.

> [!IMPORTANT]
> **Hukuki Uyarı / Disclaimer:** TEPEGÖZ yalnızca dahili analitik destek ve ön kontrol platformudur; hukuki görüş, yetkili otorite kararı veya resmi MASAK Şüpheli İşlem Bildirimi (ŞİB) yerine geçmez. Tüm çıktılar nihai Uyum Görevlisi / üst yönetim onayına tabidir.

---

## Neden TEPEGÖZ?

- **Sıfır Tedarik Zinciri Riski:** `node_modules` gerektirmez; yalnızca Node.js `>=22` çekirdek modülleri üzerinde çalışır.
- **Türk Mevzuatı + Uluslararası Standart Eşleşmesi:** Her istenecek belge ve risk kuralı hem **5549 S.K. / MASAK Tedbirler Yönetmeliği / 6102 TTK / 6362-7518 SPKn / 6415-7262 S.K. / 6677 S.K. / 2872 Çevre K.** maddelerine hem de **FATF Tavsiye 7–25 & Ekim 2026 Kara/Gri Listelerine** bağlanır.
- **İnteraktif Uyum Masası:** Tek arama çubuğundan şirket, kişi, IBAN, LEI, VKN, TCKN, kripto cüzdan, SWIFT MT103 / ISO 20022 `pacs.008`, çoklu belge (PDF, DOCX, görsel OCR) veya domain/IP/CVE analizi yürütür; sonuçları **Bulgular & Risk · İstenecek Belgeler (0/N) · Ortaklık Şeması · Tek Sayfa** sekmelerinde sunar.
- **Sıkı Güvenlik Mimarisi:** Sıfır `innerHTML`, sıfır `'unsafe-inline'`, çalışma zamanı `sha256` CSP, SSRF koruma duvarı, DNS rebinding / Origin kalkanı, sembolik link korumalı atomik JSON depolama ve Windows DPAPI sır kasası içerir.

---

## Sistem Mimarisi

```mermaid
flowchart LR
  User["Tarayıcı / MCP İstemcisi"] --> Router["HTTP Yönlendirici (SHA-256 CSP & SSRF Kalkanı)"]
  Router --> Kyc["/kyc · Kurumsal Uyum (4546)"]
  Router --> Osint["/osint · Dijital İz (4547)"]
  Router --> Showcase["ARGUS_DEMO_MODE=1 · Güvenlik Vitrini"]
  Kyc --> Sanctions["16 Resmi Liste (OFAC, UN, EU, UK, CH, MASAK, KNSK)"]
  Kyc --> Advisory["5549 S.K. / MASAK + FATF Belge & Gerçek Faydalanıcı Motoru"]
  Kyc --> Payment["SWIFT MT103 / pacs.008 / TBML / IBAN-LEI-VKN-CRS"]
  Kyc --> Registry["GLEIF LEI + SEC EDGAR + OFAC %50 Kuralı (SVG)"]
  Kyc --> Ledger["SHA-256 Muhafaza ve İbraz Defteri (5549 Md. 8)"]
  Osint --> Kb["2.000+ Araç Kataloğu & Canlı DNS/RDAP/CTI Motoru"]
  Mcp["MCP 2024-11-05 (stdio JSON-RPC 2.0)"] --> Advisory
  Mcp --> Sanctions
```

Ayrıntılı teknik mimari, API uç noktaları ve MCP araç listesi için [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) dosyasına bakın.

---

## Türk Mevzuatı ve FATF Kapsamı

| Uyum Alanı | Türk Mevzuatı Dayanağı | Uluslararası Referans | Modül |
|---|---|---|---|
| **Müşterinin Tanınması** | 5549 S.K. Md. 3 · Tedbirler Yön. Md. 7, 8, 11, 12, 13, 18, 19 | FATF R.10 / INR.10 | [aidd-kyc-advisory.js](./src/ai/aidd-kyc-advisory.js) |
| **Gerçek Faydalanıcı & Üst Yönetici** | Tedbirler Yön. Md. 17/A · VUK 529 Tebliğ · 6102 TTK Md. 489/499 | FATF R.24 & R.25 (5 Rol) | [aidd-kyc-advisory.js](./src/ai/aidd-kyc-advisory.js) |
| **Kamusal Nüfuz Sahibi (KNSK)** | MASAK Genel Tebliği Sıra No: 21 · Tedbirler Yön. Md. 26/A | FATF R.12 | [aidd-sanctions.js](./src/ai/aidd-sanctions.js) |
| **Sıkılaştırılmış Tedbirler & Riskli Ülkeler** | Tedbirler Yön. Md. 25, 26/A · 6415 S.K. · 7262 S.K. | FATF R.19 (30 Eki 2026 Listeleri) | [aidd-engine.js](./src/ai/aidd-engine.js) |
| **Kripto Varlık (KVHS) & Seyahat Kuralı** | 7518 S.K. (6362 SPKn) · Tedbirler Yön. Md. 24/A | FATF R.15 | [aidd-crypto-registry.js](./src/ai/aidd-crypto-registry.js) |
| **Vergi Kimliği, IBAN, FATCA & CRS** | 6677 S.K. (FATCA) · 213 S.K. VUK (OECD CRS) · TCMB IBAN | IRS FATCA · OECD CRS | [aidd-identifiers-fatca-crs.js](./src/ai/aidd-identifiers-fatca-crs.js) |
| **ÇED / ÇSR (Çevresel-Sosyal Risk)** | 2872 S.K. Çevre Kanunu Md. 10 · ÇED Yön. · 6331 S.K. İSG | Equator IV · IFC PS | [aidd-kyc-advisory.js](./src/ai/aidd-kyc-advisory.js) |
| **Muhafaza, İbraz & ŞİB** | 5549 S.K. Md. 4 (ŞİB) & Md. 8 (Muhafaza/İbraz) | AMLR / Wolfsberg CBDDQ | [aidd-ledger.js](./src/ai/aidd-ledger.js) |

---

## Hızlı Başlangıç

### 1. Gereksinimler
- **Zorunlu:** Node.js `>= 22.0.0` (harici `npm install` gerekmez).
- **İsteğe Bağlı:**
  - Windows 10/11: Görsel belgeler için yerleşik WinRT OCR ve anahtar şifreleme için DPAPI kasası.
  - Python 3.12 (`reportlab`, `Pillow`, `imagehash`): İkili PDF dışa aktarımı ([aidd-pdf-worker.py](./src/ai/aidd-pdf-worker.py)) ve EXIF/pHash görsel adli analizi ([osint-deep-worker.py](./src/ai/osint-deep-worker.py)).

### 2. Çalıştırma

```bash
# Birleşik arayüz (/, /kyc, /osint, /tepegoz)
npm start

# Ayrı uzman sunucuları
npm run start:kyc     # http://127.0.0.1:4546
npm run start:osint   # http://127.0.0.1:4547
```

Windows üzerinde doğrudan masaüstü/gezgin üzerinden açmak için [Baslat-Kurumsal-Uyum-4546.bat](./Baslat-Kurumsal-Uyum-4546.bat) veya [Baslat-Dijital-Iz-4547.bat](./Baslat-Dijital-Iz-4547.bat) dosyalarını çift tıklayabilirsiniz.

### 3. Docker ile Çalıştırma

```bash
docker build -t tepegoz:7.0.0 .
docker run --rm -p 4546:4546 -v tepegoz_data:/app/data tepegoz:7.0.0
```

Genel ağa açık salt-okunur Güvenlik Vitrini yayını için `-e ARGUS_DEMO_MODE=1 -e ARGUS_LAN=1` ekleyin (bkz. [render.yaml](./render.yaml) ve [.env.example](./.env.example)).

### 4. MCP 2024-11-05 İstemci Yapılandırması (12 Araç)

```json
{
  "mcpServers": {
    "tepegoz": {
      "command": "node",
      "args": ["src/mcp/tepegoz-mcp.js"],
      "cwd": "/path/to/tepegoz"
    }
  }
}
```

---

## Doğrulama ve Kalite Kapıları

```bash
npm run check   # Tüm .js dosyalarında sözdizimi denetimi
npm test        # Birim testleri (54 test paketi)
npm run eval    # Offline uyum doğruluk kapısı (F1 >= 0.90, FPR <= 0.15)
npm run e2e     # 4 katmanlı E2E paketi (özellik, güvenlik, auth/SSE, yaşam döngüsü)
npm run verify  # Yukarıdaki 4 kapının tamamını sırayla çalıştırır
```

### Offline Doğruluk Ölçütleri (`npm run eval`)

| Paket | Vaka | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|
| `phonetics_transliteration` | 11 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| `payment_tbml_maritime` | 8 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| `identifiers_fatca_crs` | 8 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| `crypto_multi_hop` | 6 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| **TOPLAM** | **33** | **1.0000** | **1.0000** | **1.0000** | **0.0000** |

---

## Belgeler

- [ARCHITECTURE.md](./docs/ARCHITECTURE.md) — Bileşen mimarisi, yüzeyler, API ve MCP araç sözleşmeleri
- [SECURITY.md](./SECURITY.md) — Tehdit modeli, CSP, SSRF, DPAPI, atomik depolama ve bildirim politikası
- [CONTRIBUTING.md](./CONTRIBUTING.md) — Katkı rehberi, sıfır bağımlılık ve güvenlik kuralları
- [CHANGELOG.md](./CHANGELOG.md) — Sürüm geçmişi (`v7.0.0`)
- [LICENSE](./LICENSE) — MIT Lisansı

---

## English Executive Summary

**TEPEGÖZ v7** is a zero-dependency Node.js (`>=22`), local-first **Corporate Compliance (KYC / AIDD / ESR)** and **OSINT Intelligence** platform aligned with Turkish statutory law (**Law No. 5549**, **MASAK Measures Regulation**, **Law No. 6102 TCC**, **Law No. 7518 VASP**, **Law No. 6677 FATCA**, **Law No. 2872 Environment**) alongside international **FATF Recommendations 7–25 (Oct 2026 lists)**, **EU AMLR**, and **Equator Principles IV**. It ships with a strict zero-`unsafe-inline` SHA-256 CSP, SSRF and DNS-rebinding defenses, a 12-tool **MCP 2024-11-05** stdio server, Docker support, and a 4-tier E2E suite (`npm run verify`).
