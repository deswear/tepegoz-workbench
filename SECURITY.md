# Güvenlik Politikası / Security Policy — TEPEGÖZ

## Tehdit Modeli / Threat Model

TEPEGÖZ, varsayılan olarak **yerel ve tek kullanıcılı (local-first)** çalışacak şekilde tasarlanmıştır:

- Sunucular yalnızca `127.0.0.1` loopback arayüzüne bağlanır (`4546` Kurumsal Uyum / KYC, `4547` Dijital İz / OSINT).
- Dışarıya telemetri, analiz veya üçüncü taraf izleme gönderilmez.
- Tarayıcı tarafında arama geçmişi tutulmaz (`localStorage` son arama izleri temizlenir).
- İnternete açık salt-okunur vitrin yayını için yalnızca `ARGUS_DEMO_MODE=1` kullanılmalıdır; tüm analiz, yazma ve dışa aktarma uç noktaları `403` ile kapatılır.

---

## Uygulanan Başlıca Güvenlik Kontrolleri / Implemented Hardening Controls

- **Sıkı CSP ve Başlık İzolasyonu:** Tüm yüzeylerde hem `script-src` hem `style-src` çalışma zamanı `sha256-...` özetleriyle sınırlandırılmıştır (`'unsafe-inline'` yok), `Cache-Control: no-store`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin` ve `X-DNS-Prefetch-Control: off` gönderilir.
- **DNS Rebinding ve Origin Koruması:** `404` ve `OPTIONS` yanıtlarından önce `Host` (`127.0.0.1` / `localhost` / `[::1]`) ve `Origin` doğrulaması uygulanır.
- **SSRF Koruması:** Tüm dış HTTP isteklerinde (`osint-live`, `osint-truth-engine`, `agent-reach-kb`, `aidd-sanctions`, `aidd-ubo`, `aidd-engine`, `aidd-crypto-registry`) manuel yönlendirme kontrolü (`redirect: "manual"` veya `"error"`), özel/loopback/metadata IP (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, IPv6 ULA/link-local) engeli ve akış bayt üst sınırları zorunludur.
- **Belge & Görsel İşleme Sınırları:** DOCX ZIP bombası (`8 MB` açılmış boyut), PDF `FlateDecode` bombası (`4 MB`/akış, `128` akış), OCR ve EXIF geçici dosya kafesleri, toplam paket sınırları ve sihirli bayt doğrulaması uygulanır.
- **Sırlar ve Alt Süreç İzolasyonu:** API anahtarları Windows DPAPI (`CurrentUser`) ile şifrelenir; DPAPI ve PDF/OSINT Python alt süreçleri gizli ortam değişkenleri temizlenmiş minimal `env` ile çalışır.
- **Atomik Depolama ve Sabit Zamanlı Doğrulama:** `writeJsonAtomic` hedef/yedek/kilit dosyalarında sembolik link yazımını (`ELOOP`) reddeder; HMAC token'lar ve denetim defteri hash zinciri `crypto.timingSafeEqual` ile doğrulanır.
- **MCP Sunucusu Kafesi:** Stdio MCP (`src/mcp/tepegoz-mcp.js`) çerçeve/tampon üst sınırları (`2 MB` / `4 MB`), derin JSON koruma (`24` katman), `__proto__` temizliği ve çalışma alanı / geçici dizin `dataDir` yol sınırlandırması uygular.
- **Hız ve Eşzamanlılık Kilitleri:** Ağır tarama, dışa aktarma, belge analizi ve yaptırım listesi senkronizasyon uç noktaları IP başına hız sınırı (`429` + `Retry-After`) ve eşzamanlılık kilidi ile korunur.

---

## Güvenlik Açığı Bildirimi / Reporting a Vulnerability

Güvenlik zafiyetleri için lütfen herkese açık Issue veya Pull Request açmayın. Depo sahibiyle doğrudan özel kanaldan iletişime geçin ve yeniden üretim adımlarını paylaşın.
