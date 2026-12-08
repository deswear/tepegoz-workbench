# TEPEGÖZ'e Katkıda Bulunma / Contributing Guide

Katkı sağlamayı düşündüğünüz için teşekkürler! TEPEGÖZ; sıkı güvenlik, sıfır bağımlılık ve Türk mevzuatı uyumluluğu ilkeleriyle geliştirilir.

## Temel Mühendislik İlkeleri

1. **Sıfır Harici Bağımlılık (`dependencies` Yok):** Üretim kodunda `package.json` içine üçüncü taraf npm paketi eklemeyin. Yalnızca Node.js `>= 22.0.0` çekirdek API'lerini kullanın.
2. **Sıkı CSP ve Güvenli DOM:** İstemci tarafında `innerHTML`, `outerHTML` veya `insertAdjacentHTML` kullanmak yasaktır. Tüm DOM düğümlerini `document.createElement` + `textContent` ile oluşturun. HTML içinde satır içi `style="..."` veya `on*="..."` yazmayın.
3. **CSS Kuralları (`src/api/ui/workbench.css`):** Birim testlerce denetlenen şu kalıplar CSS içinde bulunamaz: `::-webkit-scrollbar`, `transition:`, `999px` ve `dashed` sözcüğü.
4. **Mevzuat Dili:** Türkçe arayüz metinlerinde resmi Türk mevzuatı terimlerini (**5549 S.K.**, **MASAK Tedbirler Yönetmeliği**, **KNSK**, **Gerçek Faydalanıcı**, **Uyum Görevlisi**, **Sıkılaştırılmış Tedbirler**) esas alın. Özel banka isimleri veya yerel kullanıcı dosya yolları (`C:\Users\...`) eklemeyin.
5. **Doğrulama Kapısı:** PR açmadan önce tüm test ve doğrulama kapılarını çalıştırın:

```bash
npm run check
npm test
npm run eval
npm run e2e
```
