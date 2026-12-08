# Changelog

## [7.0.0] — 2026-12-08

### Öne Çıkanlar / Highlights
- **Türk Mevzuatı & FATF Belge Matrisi (`M57`, `M59`, `M61`):** 9 tüzel kişilik türü, 12 yüksek riskli sektör ve dinamik EDD/ESR tetikleyicileri için hem **5549 S.K. / MASAK Tedbirler Yönetmeliği / 6102 TTK / 6362–7518 SPKn / 6415–7262 S.K. / 6677 FATCA / 2872 Çevre K.** madde atıfları (`trRef`, `trStandardRef`) hem de **30 Ekim 2026 FATF Kara/Gri Liste** güncellemeleri eklendi.
- **Yönetici Dosyası & İnteraktif Kontrol Listesi (`M56`, `M58`, `M60`):**
  - 3 anlamsal renk paleti (`Koyu`, Okabe-Ito WCAG AAA `Renk Körü`, `Açık`), yüksek kontrast (`prefers-contrast: more`) ve yazdırma (`@media print`) stilleri eklendi.
  - Sonuç kartına `Bulgular & Risk` | `İstenecek Belgeler (0/N)` | `Ortaklık Şeması` | `Tek Sayfa` dosya sekmeleri eklendi.
  - Onay kutulu ilerleme çubuğu, kategori filtreleri, `TR Mevzuatı + FATF` / `Yalnız TR Mevzuatı` / `Yalnız FATF` görünüm anahtarı, `Müşteri Belge Talebi Kopyala` ve komite notu dışa aktarımı eklendi.
- **Paylaşıma Hazır Paketleme (`M62`):**
  - `security-showcase.js` içindeki kalan `innerHTML` temizlemeleri `textContent = ""` ile değiştirildi ve başlatıcı betikler taşınabilir (`%~dp0`) hâle getirildi.
  - SVG favicon, boş durum 3 kartlı hızlı başlangıç rehberi (`#universalEmptyGuide`) ve hukuki uyarı alt bilgisi (`#appFooter`) eklendi.
  - `Dockerfile`, `.dockerignore`, `.env.example`, `docs/ARCHITECTURE.md`, `CONTRIBUTING.md`, `CHANGELOG.md` ve PR şablonu eklendi.
- **Güvenlik ve Doğrulama:** Sıfır `unsafe-inline` çalışma zamanı `sha256` CSP, SSRF/DNS-rebinding koruması, ELOOP atomik depolama, Windows DPAPI sır kasası, `F1 1.0000 / FPR 0.0000` offline değerlendirme kapısı ve 4 katmanlı E2E paketi.
