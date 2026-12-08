# TEPEGÖZ v7 — Teknik Mimari / Architecture

## 1. Genel Bakış

TEPEGÖZ; harici `npm` paketi olmadan yalnızca Node.js `>=22` yerleşik modülleriyle çalışan, katı bellek-içi doğrulama ve atomik JSON kalıcılığı kullanan yerel öncelikli bir platformdur.

```
tepegoz/
├── server.js                     # Ana HTTP/SSE sunucusu, kilit ve yaşam döngüsü
├── src/
│   ├── ai/                       # Uyum (AIDD), FATF/TR belge matrisi, ödeme/TBML, kripto, sicil, PDF, OCR
│   ├── api/                      # HTTP yönlendirici, güvenlik vitrini ve UI bileşen birleştiricisi
│   │   └── ui/                   # CSP uyumlu modüler arayüz (HTML, CSS, JS 01..04)
│   ├── audit/                    # SHA-256 hash zincirli denetim ve güvenlik olay günlüğü
│   ├── mcp/                      # MCP 2024-11-05 stdio JSON-RPC 2.0 sunucusu (12 araç)
│   ├── osint/                    # 2.000+ araç kataloğu ve SSRF korumalı canlı tarama motoru
│   ├── security/                 # Windows DPAPI sır kasası, PIN/HMAC doğrulama, redaksiyon, hız sınırı
│   └── storage/                  # ELOOP sembolik link korumalı atomik JSON depolama
├── eval/                         # Deterministik offline uyum doğruluk kapısı (F1/FPR)
├── scripts/                      # Birim test çalıştırıcısı
├── tests/
│   ├── unit/                     # M1–M62 birim test paketleri
│   └── e2e/                      # 4 katmanlı uçtan uca test paketi
├── Dockerfile & render.yaml      # Konteyner ve demo vitrin dağıtımı
└── docs/ARCHITECTURE.md
```

## 2. Arayüz Yüzeyleri (5 Mod)

Tek kaynak (`src/api/ui/*`) çalışma zamanında birleştirilerek yüzey izolasyonu uygulanır:

| Yüzey | Rota / Değişken | Amaç |
|---|---|---|
| Birleşik Çalışma Alanı | `/` veya `/tepegoz` (`TEPEGOZ_APP_MODE=all`) | Kurumsal Uyum + Dijital İz tam ekran |
| Kurumsal Uyum | `/kyc` | Sade ve uzman KYC/AIDD modu |
| Dijital İz (OSINT) | `/osint` | Açık kaynak ve EXIF adli modu |
| Tekil KYC Sunucusu | `TEPEGOZ_APP_MODE=kyc` (`4546`) | OSINT modülleri gizli izole KYC |
| Tekil OSINT Sunucusu | `TEPEGOZ_APP_MODE=osint` (`4547`) | KYC modülleri gizli izole OSINT |

Genel ağ ortamında `ARGUS_DEMO_MODE=1` ayarlandığında `/` yalnızca [security-showcase.js](./../src/api/security-showcase.js) güvenlik vitrinini sunar; tüm KYC, OSINT ve dışa aktarma uç noktaları `403` döner.

## 3. Temel HTTP API Uç Noktaları

- **Durum & Akış:** `GET /api/status`, `GET /api/stream` (SSE)
- **Resmi Listeler & Tarama:** `POST /api/aidd/sanctions/sync`, `GET /api/aidd/sanctions/status`, `POST /api/aidd/screen`, `POST /api/aidd/assess`
- **Türk Mevzuatı & FATF Belge Danışmanı:** `GET /api/aidd/kyc-advisory/catalog`, `POST /api/aidd/kyc-advisory`
- **Ödeme, Kimlik & Kripto:** `POST /api/aidd/payment-screen`, `POST /api/aidd/compliance-check`, `POST /api/aidd/crypto-trace`, `POST /api/aidd/registry-ubo`
- **Çoklu Belge & Vaka Yönetimi:** `POST /api/aidd/document-analyze`, `GET/POST /api/aidd/cases`, `GET/POST /api/aidd/ledger`
- **Raporlama:** `POST /api/aidd/export` (`html`, `pdf`, `svg`, `bods`, `sar`, `sar-md`, `json`)
- **Dijital İz (OSINT):** `GET /api/osint`, `POST /api/osint/scan`, `POST /api/osint/corp-recon`, `POST /api/osint/exif`

## 4. MCP 2024-11-05 Araçları (`src/mcp/tepegoz-mcp.js`)

Stdio JSON-RPC 2.0 üzerinden çalışan `tepegoz-mcp.js`, çerçeve başlığı ve derin JSON koruması (`MAX_FRAME_BYTES`, `MAX_JSON_DEPTH = 24`, `__proto__` temizliği) ile 12 belirlenimci (deterministic) araç sunar:
`tepegoz_status`, `tepegoz_sanctions_status`, `tepegoz_screen_entity`, `tepegoz_assess_ubo`, `tepegoz_screen_payment`, `tepegoz_check_identifiers`, `tepegoz_trace_crypto`, `tepegoz_registry_ubo`, `tepegoz_kyc_advisory`, `tepegoz_ledger_verify`, `tepegoz_osint_search`, `tepegoz_verify_determinism`.

## 5. Güvenlik Katmanları

1. **Çalışma Zamanı SHA-256 CSP:** Inline script ve style özetleri yanıt başlığında üretilir (`'unsafe-inline'` yok); istemci DOM'unda `innerHTML` / `outerHTML` / `insertAdjacentHTML` yasaktır.
2. **Ağ & SSRF Kalkanı:** Loopback dışı `Host`/`Origin` istekleri reddedilir; dış HTTP istemcileri `redirect: "manual"` ile özel/metadata IP aralıklarını engeller.
3. **Süreç & Depolama İzolasyonu:** Alt süreçler (DPAPI, WinRT OCR, Python) temizlenmiş ortam değişkenleriyle çalışır; JSON yazımları `ELOOP` denetimli atomik yeniden adlandırma kullanır.
