# Yardımcı web araçları

TEPEGÖZ Workbench kurumsal uyum (KYC / AIDD / ESR — 5549 S.K. / MASAK / FATF) ve OSINT incelemelerinde yalnızca kamuya açık kaynaklar ve sentetik test verileriyle kullanılabilecek ücretsiz web araçları.

## OSINT ve kanıt arşivleme
| Araç | Ne için |
|---|---|
| [archive.ph](https://archive.ph) | Açık kaynak (OSINT) web bulgularının, şirket duyurularının veya haberlerin tarihli anlık kopyasını kanıt olarak saklamak |
| [archive.org](https://archive.org) | Kurumsal alan adlarının ve web sitelerinin geçmiş içeriğini Wayback Machine üzerinden incelemek |
| [tineye.com](https://tineye.com) | Kamuya açık şirket/ürün görsellerinin veya profil fotoğraflarının kaynağını tersine görsel aramayla doğrulamak |
| [haveibeenpwned.com](https://haveibeenpwned.com) | Alan adı veya kamuya açık kurumsal adreslerin geçmiş veri ihlallerinde yer alıp almadığını kontrol etmek |
| [virustotal.com](https://www.virustotal.com) | Şüpheli alan adı/URL itibarını veya yalnızca dosya **SHA-256 hash'ini** sorgulamak |
| [unpaywall.org](https://unpaywall.org) / [semanticscholar.org](https://www.semanticscholar.org) | Kara para aklama / FATF / uyum yöntemleri üzerine açık erişimli akademik makalelere ulaşmak |

## Geliştirme ve kural testi
| Araç | Ne için |
|---|---|
| [regex101.com](https://regex101.com) | MERSİS, VKN, IBAN, LEI ve TIN biçim regex'lerini **yalnızca sahte veya örnek numaralarla** test etmek |
| [jsonformatter.org](https://jsonformatter.org) | Kural tablolarını, eval çıktılarını ve ISO 20022 / JSON şema örneklerini incelemek |

> **KVKK ve 5549 S.K. uyarısı:** Gerçek müşteri ve şirket KYC belgelerini (kimlik, imza sirküleri, vergi levhası, SWIFT MT103 / `pacs.008` kayıtları, PDF veya görseller) harici PDF, dosya paylaşım (`smallpdf.com`, `ilovepdf.com`, `file.io`), `virustotal.com` dosya yükleme veya çevrim içi formatlama sitelerine **asla yüklemeyin**. Workbench yerel-öncelikli çalışır; gerçek veriler makineden çıkmamalıdır.
