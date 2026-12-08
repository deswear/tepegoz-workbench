'use strict';

/**
 * TEPEGÖZ AIDD (M30) — Corporate KYC/UBO Drill-Down, High-Risk Sector &
 * Environmental/Social/Governance (ESR) Advisory Decision Engine.
 *
 * Strictly grounded in public international & Turkish standards ONLY:
 * - FATF Recommendations 24 & 25 (2023/2024 Transparency & Beneficial Ownership)
 * - EU AMLD6 / AMLR (Regulation (EU) 2024/1624)
 * - MASAK Tedbirler Yönetmeliği Md. 17/A (Gerçek Faydalanıcının Tanınması)
 * - Equator Principles IV (EP4) & IFC Performance Standards
 * - UN Guiding Principles on Business and Human Rights (UNGP) & OECD Guidelines
 *
 * Zero external dependencies (Node >=22 built-ins only).
 */

const ADVISORY_DISCLAIMER =
  'ÖN DANIŞMA NOTU / ADVISORY DISCLAIMER: Bu çıktı FATF Tavsiye 10, 12, 13, 15, 19, 24-25, AB AMLR 2024/1624, MASAK Tedbirler Yönetmeliği Md. 17/A, ' +
  'Equator Principles IV ve IFC Performans Standartları çerçevesinde analitik ön rehberlik sunar; nihai hukuki veya uyum kararı MLRO onayına tabidir.';

// FATF High-Risk & Increased Monitoring Lists (Oct 30, 2026 Plenary)
const FATF_BLACK_LIST = new Set(['KP', 'IR', 'MM']);
const FATF_GREY_LIST = new Set([
  'AO', 'BO', 'BA', 'CM', 'HT', 'IQ', 'KE', 'KW', 'LA', 'LB',
  'NP', 'PG', 'SS', 'SY', 'VE', 'VN', 'VG', 'YE',
]);

function _docItem(doc, docEn, ref, trRef, category = 'CDD', mandatory = true) {
  return { doc, docEn, ref, trRef, category, mandatory };
}

function _foldTr(raw) {
  return String(raw ?? '')
    .toLowerCase()
    .replace(/ı/g, 'i')
    .replace(/İ/g, 'i')
    .replace(/ş/g, 's')
    .replace(/ğ/g, 'g')
    .replace(/ü/g, 'u')
    .replace(/ö/g, 'o')
    .replace(/ç/g, 'c')
    .replace(/\s+/g, ' ')
    .trim();
}

const ENTITY_TYPE_RULES = {
  private_company: {
    id: 'private_company',
    titleTr: 'Özel Şirket (A.Ş. / Ltd. Şti. / Corp.)',
    titleEn: 'Private Company (JSC / LLC / Corp.)',
    standardRef: 'FATF Rec. 24, EU AMLR 2024/1624 Art. 51-58, MASAK Tedbirler Yön. Md. 17/A',
    trStandardRef: '5549 S.K. Md. 3 · MASAK Tedbirler Yön. Md. 7, 17/A · 6102 TTK · VUK 529',
    defaultMode: 'NATURAL_PERSON_UBO',
    defaultThresholdPct: 25,
    stopRuleTr: 'Yalnızca nihai gerçek kişiye (doğrudan/dolaylı pay >= %25 veya EDD için >= %10 ya da başka yollarla kontrol) ulaşıldığında durulur.',
    stopRuleEn: 'Drill down through all intermediate holding layers until natural person(s) holding >=25% (or >=10% under EDD) or control by other means are identified.',
    drillDownSteps: [
      '1. Doğrudan ortaklık yapısını ve pay defteri / ticaret sicil kayıtlarını çıkar.',
      '2. Tüzel kişi ortakların üst katmanlarını (dikey çarpım + yatay toplama) gerçek kişiye kadar kır.',
      '3. Pay eşiği altında kalsa dahi oy hakkı, veto hakkı, yönetim atama yetkisi veya fiili kontrolü ("control by other means") kontrol et.',
      '4. Tüm makul adımlar tüketilmesine rağmen gerçek kişi tespit edilemezse gerekçeli tüketim kaydıyla Pseudo-UBO (Üst Düzey Yönetici / SMO) ata.',
    ],
    pseudoUboRuleTr: 'Pseudo-UBO (SMO) YALNIZCA tüm makul tanımlama adımları tüketildikten sonra zorunlu yazılı gerekçe (exhaustion rationale) ile atanabilir.',
    pseudoUboRuleEn: 'Pseudo-UBO (Senior Managing Official) is permitted ONLY after exhausting all reasonable UBO identification measures with mandatory written exhaustion rationale.',
    requiredDocumentsDetailed: [
      _docItem('Kuruluş Belgesi, Güncel Ticaret Sicil Gazetesi / Sicil Özeti ve Faaliyet Belgesi', 'Certificate of Incorporation, Current Registry Extract & Certificate of Good Standing', 'FATF R.10 / INR.10', '5549 S.K. Md. 3 · MASAK Tedbirler Yön. Md. 7 · 6102 TTK', 'CDD'),
      _docItem('Esas Sözleşme / Şirket Ana Sözleşmesi (Temsil ve Yetki Hükümleri)', 'Articles / Memorandum of Association (Constitutional & Binding Powers)', 'FATF R.10 / INR.10', 'MASAK Tedbirler Yön. Md. 7 · 6102 TTK Md. 339', 'CDD'),
      _docItem('Kayıtlı Merkez Adresi ve Fiili Faaliyet Adresi Kanıtı (Sicil / Kira Kontratı / Fatura)', 'Proof of Registered Office & Principal Place of Business Address', 'FATF INR.10 §5', 'MASAK Tedbirler Yön. Md. 7', 'CDD'),
      _docItem('Vergi Kimlik Numarası / Vergi Levhası (VKN / TIN / LEI)', 'Tax Identification Number / Tax Registration Certificate (VKN / TIN)', 'FATF R.10', '213 S.K. VUK Md. 5 · MASAK Tedbirler Yön. Md. 7', 'CDD'),
      _docItem('İş İlişkisinin Amacı, Niteliği ve Beklenen İşlem Hacmi Beyanı', 'Purpose & Intended Nature of Business Relationship (Expected Activity Profile)', 'FATF R.10(c)', 'MASAK Tedbirler Yön. Md. 18 & 19', 'CDD'),
      _docItem('Yönetim Kurulu / Müdürler Listesi ve Yetkili İmza Sirküleri + Temsilci Kimlikleri', 'List of Directors/Senior Management, Authorized Signatories & IDs', 'FATF R.10 / INR.10', 'MASAK Tedbirler Yön. Md. 7 & 13', 'CDD'),
      _docItem('Onaylı Pay Defteri, Güncel Ortaklık Çizelgesi ve Üst Katman Sicil Kayıtları', 'Certified Share Register, Cap Table & Intermediate Holding Registry Extracts', 'FATF R.24', '6102 TTK Md. 499 · MASAK Tedbirler Yön. Md. 17/A', 'UBO'),
      _docItem('İmzalı Gerçek Faydalanıcı (UBO) Beyan Formu ve >=%25 (>=%10 EDD) Gerçek Kişi Kimlikleri', 'Signed UBO Declaration & Verified IDs of >=25% (>=10% EDD) Natural-Person UBOs', 'FATF R.24', 'MASAK Tedbirler Yön. Md. 17/A · VUK 529 Tebliğ', 'UBO'),
      _docItem('FATCA / OECD CRS Vergi Mukimliği Öz Beyan Formu (W-8BEN-E / CRS Entity Form)', 'FATCA / OECD CRS Tax Residency Self-Certification Form', 'OECD CRS / FATCA', '6677 S.K. (FATCA) · 213 S.K. VUK (OECD CRS)', 'TAX'),
    ],
    requiredDocuments: [
      'Kuruluş Belgesi, Güncel Ticaret Sicil Gazetesi / Sicil Özeti ve Faaliyet Belgesi',
      'Esas Sözleşme / Şirket Ana Sözleşmesi (Temsil ve Yetki Hükümleri)',
      'Kayıtlı Merkez Adresi ve Fiili Faaliyet Adresi Kanıtı (Sicil / Kira Kontratı / Fatura)',
      'Vergi Kimlik Numarası / Vergi Levhası (VKN / TIN / LEI)',
      'İş İlişkisinin Amacı, Niteliği ve Beklenen İşlem Hacmi Beyanı',
      'Yönetim Kurulu / Müdürler Listesi ve Yetkili İmza Sirküleri + Temsilci Kimlikleri',
      'Onaylı Pay Defteri, Güncel Ortaklık Çizelgesi ve Üst Katman Sicil Kayıtları',
      'İmzalı Gerçek Faydalanıcı (UBO) Beyan Formu ve >=%25 (>=%10 EDD) Gerçek Kişi Kimlikleri',
      'FATCA / OECD CRS Vergi Mukimliği Öz Beyan Formu (W-8BEN-E / CRS Entity Form)',
    ],
    pitfalls: [
      'Dikey çarpım %25 altında kalsa bile aynı kişinin birden fazla ara şirket üzerinden yatay toplamının %25+ olması.',
      'Hamiline yazılı pay (bearer shares) veya vekil ortak (nominee shareholder) varlığında gerçek lehtarın gizlenmesi.',
      'Yeterli araştırma yapılmadan doğrudan Yönetim Kurulu Başkanının Pseudo-UBO yazılması.',
    ],
    keywords: ['private_company', 'ltd', 'limited', 'anonim', 'a.s', 'llc', 'gmbh', 'ozel sirket', 'holding'],
  },

  listed_company: {
    id: 'listed_company',
    titleTr: 'Borsaya Kote Şirket (Düzenlenmiş Piyasa — BIST/NYSE/LSE)',
    titleEn: 'Regulated Market Listed Company (BIST/NYSE/NASDAQ/LSE/Euronext/Xetra)',
    standardRef: 'FATF Rec. 24 (INR.24), EU AMLR 2024/1624 Art. 51(4), MASAK Md. 17/A',
    trStandardRef: '6362 S.K. SPKn · MASAK Tedbirler Yön. Md. 7, 17/A & 25',
    defaultMode: 'EXEMPT_LISTED_STOP',
    defaultThresholdPct: null,
    stopRuleTr: 'Düzenlenmiş ve şeffaflık/kamuyu aydınlatma yükümlülüğüne tabi bir borsada işlem gören şirkette halka açık (dispersed free-float) paylar için ortaklık kırılımı BURADA DURUR.',
    stopRuleEn: 'Ownership drill-down STOPS at the regulated exchange-listed entity for dispersed free-float shares, subject to verifying exchange equivalence and any >25% strategic blockholder disclosures.',
    drillDownSteps: [
      '1. Şirketin işlem gördüğü borsanın düzenlenmiş/eşdeğer bir piyasa (BIST, NYSE, NASDAQ, LSE, Euronext, Xetra vb.) ve aktif kote olduğunu doğrula.',
      '2. Kamuyu aydınlatma (KAP / SEC 13D / TR-1) bildirimlerinde >%25 stratejik hakim ortak bulunup bulunmadığını kontrol et.',
      '3. Halka açık dağınık paylar (free-float) için ek alt kırılım yapma; şirket adına işlem yapan yetkilileri ve yasal temsilcileri doğrula.',
    ],
    pseudoUboRuleTr: 'Borsaya kote eşdeğer şirketlerde dağınık paylar için Pseudo-UBO aranmaz; ancak >%25 blok ortak varsa açıklanan ortaklık kaydı esas alınır.',
    pseudoUboRuleEn: 'No Pseudo-UBO fallback required for dispersed free-float of a regulated listed company; verify disclosed >25% strategic blockholders if any.',
    requiredDocumentsDetailed: [
      _docItem('Düzenlenmiş Borsa Kotasyon / Aktif İşlem Kanıtı, ISIN & Ticker Doğrulaması (KAP / SEC EDGAR / LSE)', 'Regulated Exchange Listing Proof, Disclosure Equivalence & ISIN/Ticker Verification', 'FATF R.24 / INR.10', '6362 S.K. SPKn · MASAK Tedbirler Yön. Md. 17/A & 25', 'UBO'),
      _docItem('Tüzel Kişilik Kuruluş / Sicil Özeti, Vergi No ve Kayıtlı Merkez Adresi Kanıtı', 'Legal Existence Extract, Tax ID & Registered Office Address Proof', 'FATF R.10', '5549 S.K. Md. 3 · MASAK Tedbirler Yön. Md. 7', 'CDD'),
      _docItem('Kamuya Açık >%25 Stratejik / Hakim Ortak Bildirim Özeti (SEC 13D / KAP / TR-1)', 'Public Major Shareholder (>25% Blockholder) Regulatory Filing Summary', 'FATF R.24', '6362 S.K. SPKn Md. 15 · MASAK Tedbirler Yön. Md. 17/A', 'UBO'),
      _docItem('Yönetim Kurulu / Üst Düzey Yönetici (SMO) Listesi, İmza Sirküleri ve İşlem Yetkilisi Kimliği', 'Board/Executive List, Corporate Resolution, Authorized Signatories & IDs', 'FATF R.10', 'MASAK Tedbirler Yön. Md. 7 & 13', 'CDD'),
      _docItem('İş İlişkisinin Amacı, Niteliği ve Beklenen İşlem Profili Beyanı', 'Purpose & Intended Nature of Business Relationship Statement', 'FATF R.10(c)', 'MASAK Tedbirler Yön. Md. 18 & 19', 'CDD'),
      _docItem('FATCA / OECD CRS Kurumsal Statü Öz Beyanı (Active NFFE / Listed Exemption)', 'FATCA / OECD CRS Entity Status Self-Certification (Listed NFFE)', 'OECD CRS / FATCA', '6677 S.K. (FATCA) · 213 S.K. VUK (OECD CRS)', 'TAX'),
    ],
    requiredDocuments: [
      'Düzenlenmiş Borsa Kotasyon / Aktif İşlem Kanıtı, ISIN & Ticker Doğrulaması (KAP / SEC EDGAR / LSE)',
      'Tüzel Kişilik Kuruluş / Sicil Özeti, Vergi No ve Kayıtlı Merkez Adresi Kanıtı',
      'Kamuya Açık >%25 Stratejik / Hakim Ortak Bildirim Özeti (SEC 13D / KAP / TR-1)',
      'Yönetim Kurulu / Üst Düzey Yönetici (SMO) Listesi, İmza Sirküleri ve İşlem Yetkilisi Kimliği',
      'İş İlişkisinin Amacı, Niteliği ve Beklenen İşlem Profili Beyanı',
      'FATCA / OECD CRS Kurumsal Statü Öz Beyanı (Active NFFE / Listed Exemption)',
    ],
    pitfalls: [
      'Düzenlenmemiş OTC/tezgahüstü veya şeffaflık standardı yetersiz piyasalara kote şirketlere yanlışlıkla borsa muafiyeti tanınması.',
      'Halka açık şirketin %100 bağlı ortaklığı için de kotasyon bağlantısı doğrulanmadan kırılım atlanması.',
    ],
    keywords: ['borsaya kote', 'halka acik', 'listed', 'bist', 'nyse', 'nasdaq', 'lse', 'euronext', 'xetra', 'borsa'],
  },

  state_owned: {
    id: 'state_owned',
    titleTr: 'Kamu Kurumu / KİT / Devlet İştiraki (SOE)',
    titleEn: 'State-Owned Enterprise (SOE) / Sovereign Body',
    standardRef: 'FATF Rec. 12 & 24, EU AMLR 2024/1624, MASAK Tedbirler Yön.',
    trStandardRef: '5549 S.K. · MASAK Tedbirler Yön. Md. 12, 17/A & 25 · MASAK Tebliğ 21',
    defaultMode: 'SOVEREIGN_SMO_PEP',
    defaultThresholdPct: null,
    stopRuleTr: 'Sermaye kırılımı egemen devlet / bakanlık / kamu varlık fonu düzeyinde DURUR; ancak üst düzey yöneticiler (Genel Müdür / YK Başkanı) Pseudo-UBO olarak tanımlanır.',
    stopRuleEn: 'Equity drill-down stops at the sovereign/ministry level; Senior Managing Officials (CEO / Board Chair) MUST be identified as Pseudo-UBO and screened as PEPs.',
    drillDownSteps: [
      '1. Kamu sahipliğini (Hazine/Bakanlık/Belediye/Varlık Fonu >=%50 veya kamusal kontrol) resmi mevzuat/sicil ile teyit et.',
      '2. Egemen devlet düzeyinde gerçek kişi aranmaz — mülkiyet kırılımı burada durur.',
      '3. Genel Müdür / Yönetim Kurulu Başkanı (Senior Managing Officials) Pseudo-UBO olarak kaydedilir ve ZORUNLU PEP taramasından geçirilir.',
      '4. Yaptırım riski taşıyan yargı alanlarındaki KİT bağlantılarında OFAC/EU kamu sektörü yaptırım rejimlerini kontrol et.',
    ],
    pseudoUboRuleTr: 'Zorunlu Pseudo-UBO (SMO: Genel Müdür / YK Başkanı) + zorunlu PEP taraması uygulanır.',
    pseudoUboRuleEn: 'Mandatory Pseudo-UBO (Senior Managing Officials) plus mandatory PEP screening is required.',
    requiredDocumentsDetailed: [
      _docItem('Kuruluş Kanunu / Kararname veya Kamu Ortaklık (>=%50 Devlet/Bakanlık) Belgesi', 'Enabling Statute / Decree or Sovereign Ownership (>=50%) Registry Record', 'FATF R.10 / R.24', '5549 S.K. Md. 3 · MASAK Tedbirler Yön. Md. 12', 'CDD'),
      _docItem('Kayıtlı Merkez Adresi, Vergi No ve Kamu İştiraki Statü Teyidi', 'Registered Office Address, Tax ID & Sovereign Entity Verification', 'FATF R.10', 'MASAK Tedbirler Yön. Md. 12 & 25', 'CDD'),
      _docItem('Üst Düzey Yönetici (GM / YK Başkanı — SMO) Atama Kararı, İmza Yetkisi & Kimlik Belgeleri', 'Senior Managing Official (CEO/Chair) Appointment, Binding Authority & IDs', 'FATF R.24 (SMO)', 'MASAK Tedbirler Yön. Md. 12 & 17/A', 'UBO'),
      _docItem('Zorunlu Yabancı/Yerli PEP & Kamu Sektörü Yaptırım Tarama Çıktısı + Üst Yönetim Onayı', 'Mandatory PEP & Sanctions Screening Record + Senior Management Approval', 'FATF R.12', 'MASAK Genel Tebliği Sıra No: 21 (KNSK) · 6415 S.K.', 'EDD'),
      _docItem('İş İlişkisinin Amacı, Fon Kaynağı ve Bütçe/Hazine Tahsis Belgesi', 'Purpose of Relationship & Budgetary / Treasury Source of Funds Evidence', 'FATF R.10(c) / R.12', 'MASAK Tedbirler Yön. Md. 19 & 26/A', 'EDD'),
      _docItem('FATCA / OECD CRS Muaf Kamu Kurumu Öz Beyanı', 'FATCA / OECD CRS Governmental Entity Self-Certification', 'OECD CRS / FATCA', '6677 S.K. (FATCA) · 213 S.K. VUK (OECD CRS)', 'TAX'),
    ],
    requiredDocuments: [
      'Kuruluş Kanunu / Kararname veya Kamu Ortaklık (>=%50 Devlet/Bakanlık) Belgesi',
      'Kayıtlı Merkez Adresi, Vergi No ve Kamu İştiraki Statü Teyidi',
      'Üst Düzey Yönetici (GM / YK Başkanı — SMO) Atama Kararı, İmza Yetkisi & Kimlik Belgeleri',
      'Zorunlu Yabancı/Yerli PEP & Kamu Sektörü Yaptırım Tarama Çıktısı + Üst Yönetim Onayı',
      'İş İlişkisinin Amacı, Fon Kaynağı ve Bütçe/Hazine Tahsis Belgesi',
      'FATCA / OECD CRS Muaf Kamu Kurumu Öz Beyanı',
    ],
    pitfalls: [
      'KİT yöneticilerinin PEP (Siyasi Nüfuz Sahibi Kişi) taramasının atlanması.',
      'Devlet sahipliği %50 altında olup "kamu iştiraki" beyan edilen karma şirketlerde özel ortakların gizlenmesi.',
    ],
    keywords: ['kamu', 'kit', 'soe', 'state owned', 'devlet istiraki', 'belediye', 'bakanlik', 'sovereign'],
  },

  regulated_fund: {
    id: 'regulated_fund',
    titleTr: 'Denetimli Yatırım Fonu (UCITS / SPK / SEC / AIFMD)',
    titleEn: 'Regulated Investment Fund (UCITS / SPK / SEC / AIFMD)',
    standardRef: 'FATF Guidance on Securities & Rec. 24, EU AMLR 2024/1624',
    trStandardRef: '6362 S.K. SPKn · MASAK Tedbirler Yön. Md. 7 & 17/A · VUK 529',
    defaultMode: 'NATURAL_PERSON_UBO',
    defaultThresholdPct: 25,
    stopRuleTr: 'Eşdeğer otorite (SPK/CSSF/FCA/SEC) denetimindeki dağınık yatırımcılı fonda yatırımcı kırılımı fon düzeyinde durabilir; Fon Yöneticisi (GP/PYŞ) ve >=%25 (EDD >=%10) LP yatırımcılar doğrulanır.',
    stopRuleEn: 'For widely held regulated funds under equivalent supervision, dispersed investor drill-down stops at the fund vehicle; verify Fund Manager (GP/ManCo) and any >=25% (>=10% EDD) LP holders.',
    drillDownSteps: [
      '1. Fonun ve Portföy Yönetim Şirketinin (PYŞ / ManCo / GP) lisansını ve denetim otoritesini doğrula.',
      '2. Fonda >=%25 (yüksek riskte >=%10) paya sahip hakim yatırımcı (LP) bulunup bulunmadığını yatırımcı sicilinden kontrol et.',
      '3. Dağınık tabanlı fonda yönetim/kontrolü elinde tutan Fon Yöneticisi (GP) gerçek kişilerini veya SMO\'larını doğrula.',
    ],
    pseudoUboRuleTr: 'Hakim LP yoksa kontrol eden Fon Yöneticisi / PYŞ üzerinden UBO veya SMO tanımlanır.',
    pseudoUboRuleEn: 'If no controlling LP exists, identify natural persons controlling the Fund Manager / GP or SMO.',
    requiredDocumentsDetailed: [
      _docItem('SPK / CSSF / SEC / FCA Fon Kuruluş, İçtüzük ve İzahname / İhraç Belgesi', 'Regulated Fund Authorization, Prospectus & Constitutional Instrument', 'FATF R.10 / R.24', '6362 S.K. SPKn Md. 52 · MASAK Tedbirler Yön. Md. 7', 'CDD'),
      _docItem('Portföy Yönetim Şirketi (PYŞ / ManCo / GP) Faaliyet Lisansı, Yetkili Listesi & Kimlikleri', 'Fund Manager (GP / ManCo) Regulatory License, Signatories & IDs', 'FATF R.10', '6362 S.K. SPKn Md. 55 · MASAK Tedbirler Yön. Md. 7 & 13', 'CDD'),
      _docItem('Yatırımcı Sicili Teyidi: >=%25 (>=%10 EDD) Hakim LP Beyanı veya Dağınık Yapı Doğrulaması', 'Investor Register Check: >=25% (>=10% EDD) Controlling LP Declaration or Widely-Held Attestation', 'FATF R.24', 'MASAK Tedbirler Yön. Md. 17/A · VUK 529 Tebliğ', 'UBO'),
      _docItem('PYŞ / Fon Yöneticisi Üst Düzey Gerçek Faydalanıcıları & AML/CTF Uyum Beyanı (Wolfsberg)', 'Fund Manager UBO / SMO Identification & AML Program Attestation', 'FATF R.10 / R.24', 'MASAK Tedbirler Yön. Md. 17/A · MASAK Uyum Yön.', 'UBO'),
      _docItem('İş İlişkisinin Amacı, Yatırım Stratejisi ve Beklenen Fon Akışı Özeti', 'Purpose & Intended Nature of Relationship / Investment Mandate Summary', 'FATF R.10(c)', 'MASAK Tedbirler Yön. Md. 18 & 19', 'CDD'),
      _docItem('FATCA GIIN Kaydı & OECD CRS Yatırım Kuruluşu (FI) Öz Beyanı', 'FATCA GIIN Registration & OECD CRS Financial Institution Self-Certification', 'OECD CRS / FATCA', '6677 S.K. (FATCA) · 213 S.K. VUK (OECD CRS)', 'TAX'),
    ],
    requiredDocuments: [
      'SPK / CSSF / SEC / FCA Fon Kuruluş, İçtüzük ve İzahname / İhraç Belgesi',
      'Portföy Yönetim Şirketi (PYŞ / ManCo / GP) Faaliyet Lisansı, Yetkili Listesi & Kimlikleri',
      'Yatırımcı Sicili Teyidi: >=%25 (>=%10 EDD) Hakim LP Beyanı veya Dağınık Yapı Doğrulaması',
      'PYŞ / Fon Yöneticisi Üst Düzey Gerçek Faydalanıcıları & AML/CTF Uyum Beyanı (Wolfsberg)',
      'İş İlişkisinin Amacı, Yatırım Stratejisi ve Beklenen Fon Akışı Özeti',
      'FATCA GIIN Kaydı & OECD CRS Yatırım Kuruluşu (FI) Öz Beyanı',
    ],
    pitfalls: [
      'Denetimsiz offshore besleyici fonların (feeder fund) "düzenlenmiş fon" sanılarak bakılmaması.',
      'Tek bir LP yatırımcının %25+ paya sahip olduğu "single-investor / club fund" yapılarında gerçek faydalanıcının atlanması.',
    ],
    keywords: ['yatirim fonu', 'regulated_fund', 'ucits', 'spk', 'aifmd', 'portfoy yonetim', 'pys'],
  },

  unregulated_fund_spv: {
    id: 'unregulated_fund_spv',
    titleTr: 'Denetimsiz Fon / PE / Hedge / Offshore SPV',
    titleEn: 'Unregulated Fund / Private Equity / Hedge / Offshore SPV',
    standardRef: 'FATF Rec. 24, EU AMLR 2024/1624 Art. 51-57',
    trStandardRef: '5549 S.K. · MASAK Tedbirler Yön. Md. 7, 14, 17/A & 26/A · VUK 529',
    defaultMode: 'NATURAL_PERSON_UBO',
    defaultThresholdPct: 10,
    stopRuleTr: 'Kısayol YOKTUR: Genel Ortak (GP), Yatırım Danışmanı ve >=%25 (EDD/opasite halinde >=%10) Sınırlı Ortakların (LP) tamamı gerçek kişiye kadar kırılır.',
    stopRuleEn: 'No exemption: full look-through drill-down through General Partner (GP), Investment Manager, and >=25% (>=10% EDD) Limited Partners to natural persons.',
    drillDownSteps: [
      '1. Offshore/SPV kuruluş yargı alanını ve yasal yapıyı (LP, SPC, Cayman/BVI/Delaware LLC) çıkar.',
      '2. Genel Ortak (GP) ve Yatırım Yöneticisi üzerindeki gerçek kişi kontrolünü %100 kır.',
      '3. Tüm Sınırlı Ortakları (LP) >=%10 EDD eşiği ile incele; katmanlı ara şirketleri gerçek kişiye indir.',
      '4. Şeffaflık sağlanamazsa veya ekonomik mantık zayıfsa EDD eskalasyonu başlat.',
    ],
    pseudoUboRuleTr: 'Opak/denetimsiz yapılarda kolayca Pseudo-UBO\'ya düşülmez; yalnızca gerçek kişi izi tamamen kapandığında üst düzey EDD + exhaustion rationale gerekir.',
    pseudoUboRuleEn: 'Do not default to Pseudo-UBO lightly on opaque SPVs; escalate to EDD and require full exhaustion rationale if natural persons remain unverifiable.',
    requiredDocumentsDetailed: [
      _docItem('Certificate of Incorporation / Good Standing, Incumbency & Register of Members/Directors', 'Certificate of Incorporation, Good Standing, Incumbency & Register of Members/Directors', 'FATF R.10 / R.24', '5549 S.K. Md. 3 · MASAK Tedbirler Yön. Md. 7 & 14', 'CDD'),
      _docItem('Limited Partnership Agreement (LPA) / Memorandum & Articles + Yönetim Sözleşmesi', 'Limited Partnership Agreement (LPA) / Articles & Investment Management Agreement', 'FATF R.10', 'MASAK Tedbirler Yön. Md. 7 & 11', 'CDD'),
      _docItem('Kayıtlı Ofis ve Fiili Faaliyet Adresi Kanıtı + Vergi Kimlik / GIIN Kaydı', 'Registered & Principal Business Address Proof + Tax ID / GIIN', 'FATF INR.10 §5', 'MASAK Tedbirler Yön. Md. 7 & 14', 'CDD'),
      _docItem('GP & >=%10 LP Tam Katmanlı Sahiplik Şeması ve Tüm Nihai Gerçek Kişi Kimlik Belgeleri', 'Full Look-Through Chart for GP & >=10% LPs + Verified Natural-Person IDs', 'FATF R.24', 'MASAK Tedbirler Yön. Md. 17/A & 26/A · VUK 529 Tebliğ', 'UBO'),
      _docItem('Offshore / Karmaşık Yapı İçin Ekonomik Gerekçe, Fon Kaynağı (SoF) ve Servet Kaynağı (SoW) Kanıtları', 'Economic Rationale for Offshore/SPV Structure + Verifiable SoF & SoW Evidence', 'FATF INR.10 §15', 'MASAK Tedbirler Yön. Md. 18 & 26/A', 'EDD'),
      _docItem('Üst Yönetim / MLRO Yazılı Onayı ve Artırılmış Sürekli İzleme Planı', 'Senior Management / MLRO Approval & Enhanced Ongoing Monitoring Plan', 'FATF INR.10 §15', 'MASAK Tedbirler Yön. Md. 26/A · MASAK Uyum Yön.', 'EDD'),
      _docItem('FATCA / OECD CRS Sınıflandırma ve Kontrol Eden Kişiler Öz Beyanı (Passive NFE / FI)', 'FATCA / OECD CRS Classification & Controlling Persons Self-Certification', 'OECD CRS / FATCA', '6677 S.K. (FATCA) · 213 S.K. VUK (OECD CRS)', 'TAX'),
    ],
    requiredDocuments: [
      'Certificate of Incorporation / Good Standing, Incumbency & Register of Members/Directors',
      'Limited Partnership Agreement (LPA) / Memorandum & Articles + Yönetim Sözleşmesi',
      'Kayıtlı Ofis ve Fiili Faaliyet Adresi Kanıtı + Vergi Kimlik / GIIN Kaydı',
      'GP & >=%10 LP Tam Katmanlı Sahiplik Şeması ve Tüm Nihai Gerçek Kişi Kimlik Belgeleri',
      'Offshore / Karmaşık Yapı İçin Ekonomik Gerekçe, Fon Kaynağı (SoF) ve Servet Kaynağı (SoW) Kanıtları',
      'Üst Yönetim / MLRO Yazılı Onayı ve Artırılmış Sürekli İzleme Planı',
      'FATCA / OECD CRS Sınıflandırma ve Kontrol Eden Kişiler Öz Beyanı (Passive NFE / FI)',
    ],
    pitfalls: [
      'Yönetim payı (%0 sermaye ama %100 oy hakkı) elinde tutan GP gerçek kişilerinin gözden kaçırılması.',
      'Nominee director/shareholder hizmeti veren kurumsal sekreterliklerin gerçek faydalanıcı sanılması.',
    ],
    keywords: ['spv', 'offshore', 'hedge', 'private equity', 'denetimsiz fon', 'cayman', 'bvi', 'seychelles'],
  },

  trust_foundation: {
    id: 'trust_foundation',
    titleTr: 'Trust / Vakıf (FATF Tavsiye 25)',
    titleEn: 'Trust / Foundation (FATF Recommendation 25)',
    standardRef: 'FATF Rec. 25, EU AMLR 2024/1624 Art. 58-60, MASAK Tedbirler Yön. Md. 17/A',
    trStandardRef: '4721 S.K. TMK · 5737 S.K. Vakıflar K. · MASAK Tedbirler Yön. Md. 8 & 17/A · VUK 529',
    defaultMode: 'ROLE_BASED_FATF_R25',
    defaultThresholdPct: null,
    stopRuleTr: 'Yüzde eşiği KULLANILMAZ: FATF Tavsiye 25 uyarınca 5 rolün TAMAMI (Settlor/Kurucu, Trustee/Mütevelli, Protector/Koruyucu, Beneficiaries/Lehtarlar ve Fiili Kontrol Eden Kişi) gerçek kişiye kadar tanımlanır.',
    stopRuleEn: 'No percentage threshold shortcut: under FATF Rec. 25, ALL 5 roles (Settlor, Trustee, Protector, Beneficiaries/Class, and any other natural person exercising effective control) must be identified.',
    drillDownSteps: [
      '1. Settlor (Vakfeden / Kurucu): Varlığı devreden gerçek/tüzel kişiyi (tüzel kişiyse gerçek kişiye kadar) tespit et.',
      '2. Trustee (Mütevelli / Yediemin / Vakıf Yönetim Organı): Tüzel mütevelli varsa yöneticilerini ve kontrol eden gerçek kişileri belirle.',
      '3. Protector (Koruyucu / Denetçi — varsa): Veto ve atama yetkisine sahip kişiyi tanımla.',
      '4. Beneficiaries (Lehtarlar / Yararlanıcılar): Belirli lehtarları veya henüz belirlenmemişse lehtar sınıfını (class of beneficiaries) kaydet.',
      '5. Effective Control: Trust/vakıf üzerinde nihai fiili kontrol uygulayan diğer tüm gerçek kişileri doğrula.',
    ],
    pseudoUboRuleTr: 'Trust ve vakıflarda Pseudo-UBO kısayolu uygulanmaz; FATF Tavsiye 25 rol tabanlı tam kimlik tespiti zorunludur.',
    pseudoUboRuleEn: 'No Pseudo-UBO shortcut applies to trusts/foundations; full role-based FATF Rec. 25 identification is mandatory.',
    requiredDocumentsDetailed: [
      _docItem('Trust Deed / Vakıf Senedi ve Ek Tadil Belgeleri (Amaç, organlar, atama ve lehtar hükümleri)', 'Trust Deed / Foundation Charter & Amendments (Purpose, Governance & Beneficiary Clauses)', 'FATF R.25', '4721 S.K. TMK Md. 101 · 5737 S.K. Vakıflar K. · MASAK Yön. Md. 8', 'CDD'),
      _docItem('Resmi Vakıf / Trust Sicil Kaydı, Vergi No ve Yönetim/İdare Adresi Kanıtı', 'Official Trust/Foundation Registry Extract, Tax ID & Administration Address Proof', 'FATF R.10 / R.25', '5737 S.K. Vakıflar K. · MASAK Tedbirler Yön. Md. 8', 'CDD'),
      _docItem('FATF R.25 5 Rol Beyanı ve Doğrulanmış Kimlikler: Settlor, Trustee, Protector, Beneficiaries/Sınıf, Fiili Kontrol', 'FATF R.25 5-Role Disclosure & Verified IDs (Settlor, Trustee, Protector, Beneficiaries/Class, Effective Control)', 'FATF R.25', 'MASAK Tedbirler Yön. Md. 17/A · VUK 529 Tebliğ', 'UBO'),
      _docItem('Kurumsal Mütevelli (Corporate Trustee) Varsa Lisans, Sicil ve Gerçek Faydalanıcı Kırılımı', 'Corporate Trustee License, Registry Extract & Look-Through to Natural-Person Controllers', 'FATF R.25', 'MASAK Tedbirler Yön. Md. 17/A & 14', 'UBO'),
      _docItem('Trust/Vakfa Devredilen Varlıkların Kaynağı (SoW/SoF) ve İş İlişkisinin Amacı Beyanı', 'Source of Settled Assets (SoW/SoF) & Purpose of Relationship Statement', 'FATF R.10(c) / R.25', 'MASAK Tedbirler Yön. Md. 18 & 26/A', 'EDD'),
      _docItem('FATCA / OECD CRS Trust Öz Beyan Formu (Settlor/Trustee/Protector/Beneficiary TIN dahil)', 'FATCA / OECD CRS Trust Self-Certification (incl. Controlling Persons TINs)', 'OECD CRS / FATCA', '6677 S.K. (FATCA) · 213 S.K. VUK (OECD CRS)', 'TAX'),
    ],
    requiredDocuments: [
      'Trust Deed / Vakıf Senedi ve Ek Tadil Belgeleri (Amaç, organlar, atama ve lehtar hükümleri)',
      'Resmi Vakıf / Trust Sicil Kaydı, Vergi No ve Yönetim/İdare Adresi Kanıtı',
      'FATF R.25 5 Rol Beyanı ve Doğrulanmış Kimlikler: Settlor, Trustee, Protector, Beneficiaries/Sınıf, Fiili Kontrol',
      'Kurumsal Mütevelli (Corporate Trustee) Varsa Lisans, Sicil ve Gerçek Faydalanıcı Kırılımı',
      'Trust/Vakfa Devredilen Varlıkların Kaynağı (SoW/SoF) ve İş İlişkisinin Amacı Beyanı',
      'FATCA / OECD CRS Trust Öz Beyan Formu (Settlor/Trustee/Protector/Beneficiary TIN dahil)',
    ],
    pitfalls: [
      'Yalnızca mütevellinin (trustee) sorulup kurucu (settlor), koruyucu (protector) ve lehtarların atlanması.',
      'Vakıf/trust yapısına %25 pay kuralı uygulanmaya çalışılması (FATF R.25 ihlali).',
    ],
    keywords: ['vakif', 'trust', 'mutevelli', 'settlor', 'trustee', 'protector', 'lehtar', 'foundation'],
  },

  association_npo: {
    id: 'association_npo',
    titleTr: 'Dernek / Kooperatif / Kâr Amacı Gütmeyen Kuruluş (NPO)',
    titleEn: 'Association / Cooperative / Non-Profit Organization (NPO)',
    standardRef: 'FATF Rec. 8 & 24, MASAK Tedbirler Yön. Md. 17/A',
    trStandardRef: '5253 S.K. Dernekler K. · 1163 S.K. Koop. K. · 6415/7262 S.K. · MASAK Yön. Md. 8 & 17/A',
    defaultMode: 'PSEUDO_UBO_SMO',
    defaultThresholdPct: null,
    stopRuleTr: 'Sermaye payı bulunmadığından Yönetim Kurulu Üyeleri / Başkan / Temsil Yetkilileri Pseudo-UBO (SMO) olarak tanımlanır ve TF/fon saptırma (FATF Rec. 8) kontrolü yapılır.',
    stopRuleEn: 'No equity ownership exists -> Board Members / Executive Chair / Legal Representatives are recorded as Pseudo-UBO (SMO), plus FATF Rec. 8 terrorist-financing diversion checks.',
    drillDownSteps: [
      '1. Resmi Dernek/Kooperatif/Vakıf tüzüğünü ve sicil kaydını doğrula.',
      '2. Yönetim Kurulu Başkanı ve imza yetkililerini Pseudo-UBO (SMO) olarak kaydet ve yaptırım/PEP taramasından geçir.',
      '3. Yüksek riskli coğrafyalara sınır ötesi fon transferi varsa FATF Rec. 8 NPO/TF fon saptırma kontrollerini uygula.',
    ],
    pseudoUboRuleTr: 'Özsermaye ortağı olmadığı için Yönetim Kurulu Başkanı / Üst Yönetici doğrudan Pseudo-UBO (SMO) olarak atanır.',
    pseudoUboRuleEn: 'Because associations lack equity owners, Board Chair / Senior Managing Officials serve as Pseudo-UBO (SMO).',
    requiredDocumentsDetailed: [
      _docItem('Dernek / Kooperatif Tüzüğü veya Ana Sözleşmesi ve Güncel DERBİS / Sicil Kaydı', 'Association / Cooperative Bylaws & Current Official Registry Extract', 'FATF R.10 / R.8', '5253 S.K. Dernekler K. · 1163 S.K. Koop. K. · MASAK Yön. Md. 8', 'CDD'),
      _docItem('Kayıtlı Merkez Adresi, Vergi No ve İş İlişkisinin Amacı / Faaliyet Kapsamı Beyanı', 'Registered Address, Tax ID & Purpose/Scope of Activities Statement', 'FATF R.10(c)', '5253 S.K. · MASAK Tedbirler Yön. Md. 8 & 19', 'CDD'),
      _docItem('Yönetim Kurulu Karar Defteri, SMO (Başkan/Genel Sekreter) Listesi, İmza Sirküleri & Kimlikleri', 'Board Resolution, SMO/Chair & Authorized Signatories List + Verified IDs', 'FATF R.24 (SMO)', 'MASAK Tedbirler Yön. Md. 8, 13 & 17/A', 'UBO'),
      _docItem('Bağış/Gelir Kaynakları, Sınır Ötesi Proje Fon Akışı ve Saha Ortakları Yaptırım/TF Kontrolü', 'Funding Sources, Cross-Border Project Fund Flows & Field Partner Screening (TF Diversion Check)', 'FATF R.8', '6415 S.K. · 7262 S.K. · 5253 S.K. (TF Denetimi)', 'EDD'),
      _docItem('FATCA / OECD CRS Kâr Amacı Gütmeyen Kuruluş (Active NFFE / Exempt) Öz Beyanı', 'FATCA / OECD CRS NPO Status Self-Certification', 'OECD CRS / FATCA', '6677 S.K. (FATCA) · 213 S.K. VUK (OECD CRS)', 'TAX'),
    ],
    requiredDocuments: [
      'Dernek / Kooperatif Tüzüğü veya Ana Sözleşmesi ve Güncel DERBİS / Sicil Kaydı',
      'Kayıtlı Merkez Adresi, Vergi No ve İş İlişkisinin Amacı / Faaliyet Kapsamı Beyanı',
      'Yönetim Kurulu Karar Defteri, SMO (Başkan/Genel Sekreter) Listesi, İmza Sirküleri & Kimlikleri',
      'Bağış/Gelir Kaynakları, Sınır Ötesi Proje Fon Akışı ve Saha Ortakları Yaptırım/TF Kontrolü',
      'FATCA / OECD CRS Kâr Amacı Gütmeyen Kuruluş (Active NFFE / Exempt) Öz Beyanı',
    ],
    pitfalls: [
      'Sınır ötesi yardım/bağış transferlerinde nihai faydalanıcı/saha ortağı yaptırım taramasının unutulması.',
    ],
    keywords: ['dernek', 'kooperatif', 'npo', 'ngo', 'sivil toplum', 'association', 'cooperative', 'charity'],
  },

  partnership: {
    id: 'partnership',
    titleTr: 'Ortaklık (Adi / Kolektif / Komandit / LP / LLP)',
    titleEn: 'Partnership (General / Limited / LP / LLP)',
    standardRef: 'FATF Rec. 24, EU AMLR 2024/1624',
    trStandardRef: '6098 S.K. TBK Md. 620 · 6102 TTK · MASAK Tedbirler Yön. Md. 7, 11 & 17/A',
    defaultMode: 'NATURAL_PERSON_UBO',
    defaultThresholdPct: 25,
    stopRuleTr: 'Tüm Yönetici Ortaklar (General Partners — pay %\'sinden bağımsız olarak), >=%25 (EDD >=%10) Sınırlı Ortaklar ve yönetim kontrolü sahipleri gerçek kişiye kadar belirlenir.',
    stopRuleEn: 'Identify ALL General Partners (regardless of equity %), >=25% (>=10% EDD) Limited Partners, and any natural person exercising management control.',
    drillDownSteps: [
      '1. Ortaklık sözleşmesini inceleyerek General Partner (GP) ve Limited Partner (LP) ayrımını çıkar.',
      '2. Tüm GP ortakları %0 sermaye payına sahip olsa bile tam kırılımla gerçek kişiye kadar tespit et.',
      '3. LP ortaklar için sermaye/kâr payı >=%25 (EDD >=%10) kontrolü uygula.',
    ],
    pseudoUboRuleTr: 'Gerçek kişi GP/LP tespit edilemezse tüm makul adımlar tüketildikten sonra Yönetici Ortak / İdareci Pseudo-UBO yazılır.',
    pseudoUboRuleEn: 'Escalate to Pseudo-UBO (Managing Partner) only after exhausting look-through of GP and LP layers.',
    requiredDocumentsDetailed: [
      _docItem('Ortaklık Sözleşmesi (Partnership Agreement) ve Güncel Ticaret Sicil / Kayıt Belgesi', 'Partnership Agreement & Official Registry Extract', 'FATF R.10', '6098 S.K. TBK Md. 620 · 6102 TTK · MASAK Yön. Md. 7 & 11', 'CDD'),
      _docItem('Merkez / Fiili İşyeri Adresi Kanıtı, Vergi Kimlik No ve İş İlişkisi Amacı Beyanı', 'Principal Business Address Proof, Tax ID & Purpose of Relationship Statement', 'FATF R.10(c) / INR.10', 'MASAK Tedbirler Yön. Md. 11 & 19', 'CDD'),
      _docItem('Tüm Yönetici Ortaklar (GP — pay %\'sinden bağımsız) ve >=%25 (>=%10 EDD) LP Gerçek Kişi Kimlikleri', 'Verified IDs of ALL General Partners (regardless of %) & >=25% (>=10% EDD) Limited Partners', 'FATF R.24', 'MASAK Tedbirler Yön. Md. 11 & 17/A · VUK 529 Tebliğ', 'UBO'),
      _docItem('Yetkili İmza Sirküleri / Temsil Yetkisi Kararı ve İmzalı UBO Beyanı', 'Authorized Signatory List / Binding Power Mandate & Signed UBO Declaration', 'FATF R.10 / R.24', 'MASAK Tedbirler Yön. Md. 11, 13 & 17/A', 'UBO'),
      _docItem('FATCA / OECD CRS Ortaklık Öz Beyan Formu', 'FATCA / OECD CRS Partnership Self-Certification Form', 'OECD CRS / FATCA', '6677 S.K. (FATCA) · 213 S.K. VUK (OECD CRS)', 'TAX'),
    ],
    requiredDocuments: [
      'Ortaklık Sözleşmesi (Partnership Agreement) ve Güncel Ticaret Sicil / Kayıt Belgesi',
      'Merkez / Fiili İşyeri Adresi Kanıtı, Vergi Kimlik No ve İş İlişkisi Amacı Beyanı',
      'Tüm Yönetici Ortaklar (GP — pay %\'sinden bağımsız) ve >=%25 (>=%10 EDD) LP Gerçek Kişi Kimlikleri',
      'Yetkili İmza Sirküleri / Temsil Yetkisi Kararı ve İmzalı UBO Beyanı',
      'FATCA / OECD CRS Ortaklık Öz Beyan Formu',
    ],
    pitfalls: [
      '%1 paya sahip ama sınırsız yönetim yetkili General Partner\'ın %25 altında diye atlanması.',
    ],
    keywords: ['ortaklik', 'komandit', 'kolektif', 'adi ortaklik', 'partnership', 'llp'],
  },

  financial_institution: {
    id: 'financial_institution',
    titleTr: 'Finansal Kuruluş (Banka / Ödeme & E-Para / Sigorta / Aracı Kurum)',
    titleEn: 'Financial Institution (Bank / PSP / E-Money / Insurer / Broker-Dealer)',
    standardRef: 'FATF Rec. 13, 15 & 24, Wolfsberg CBDDQ, EU AMLR 2024/1624',
    trStandardRef: '5411 S.K. Bankacılık K. · 6493 S.K. · 6362 S.K. SPKn · MASAK Yön. Md. 22',
    defaultMode: 'NATURAL_PERSON_UBO',
    defaultThresholdPct: 25,
    stopRuleTr: 'Lisanslı ve eşdeğer AML/CTF denetimine tabi finansal kuruluşlarda düzenleyici otorite lisansı teyit edilir; borsaya kote değilse >=%25 (>=%10 EDD) UBO kırılımı + muhabir/VASP kontrolleri yapılır.',
    stopRuleEn: 'Verify banking/financial license and AML supervision equivalence; if not regulated-market listed, identify >=25% (>=10% EDD) UBOs and apply correspondent/PSP controls.',
    drillDownSteps: [
      '1. BDDK / SPK / TCMB / FCA / BaFin / Fed vb. yetkili otorite lisansını ve aktif gözetim statüsünü doğrula.',
      '2. Şirket eşdeğer bir borsada kote ise dağınık paylar için borsa kuralı uygulanır; değilse >=%25 (yüksek riskte >=%10) UBO kırılımı yapılır.',
      '3. Muhabir bankacılık, ödeme/e-para veya VASP iş modeli varsa AML program anketi (CBDDQ) ve shell-bank kontrolü uygula.',
    ],
    pseudoUboRuleTr: 'Borsaya kote değilse ve %25+ gerçek kişi yoksa tüketim gerekçesiyle Üst Yönetici (GM / Yönetim Kurulu Başkanı) Pseudo-UBO tanımlanır.',
    pseudoUboRuleEn: 'If unlisted and no natural person meets threshold, apply SMO Pseudo-UBO only with documented exhaustion rationale.',
    requiredDocumentsDetailed: [
      _docItem('Düzenleyici Otorite Faaliyet İzni / Bankacılık & Ödeme Lisansı (BDDK / TCMB / SPK / FCA / BaFin)', 'Regulatory Banking / PSP / Financial License & Active Supervision Proof', 'FATF R.10 / R.13', '5411 S.K. Bankacılık K. · 6493 S.K. · 6362 S.K. SPKn', 'CDD'),
      _docItem('Kuruluş / Ticaret Sicil Özeti, Esas Sözleşme, Vergi No ve Fiziksel Merkez Adresi Kanıtı', 'Registry Extract, Articles of Association, Tax ID & Physical Presence Verification (No Shell Bank)', 'FATF R.10 / R.13', '5411 S.K. · MASAK Tedbirler Yön. Md. 7 & 22', 'CDD'),
      _docItem('Ortaklık Yapısı / >=%25 (>=%10 EDD) UBO Beyanı veya Düzenlenmiş Borsa Kotasyon Kanıtı', 'Ownership Chart & >=25% (>=10% EDD) UBO Declaration (or Regulated Listing Proof)', 'FATF R.24', 'MASAK Tedbirler Yön. Md. 17/A & 25', 'UBO'),
      _docItem('Wolfsberg CBDDQ / FCCQ Muhabir Durum Tespit Anketi ve AML/CTF Politika Özeti', 'Wolfsberg CBDDQ / FCCQ Questionnaire & AML/CTF Program Summary', 'FATF R.13', 'MASAK Tedbirler Yön. Md. 22 (Muhabirlik) · Uyum Yön.', 'EDD'),
      _docItem('Üst Yönetim (Yönetim Kurulu / Genel Müdür) Listesi, İmza Sirküleri ve İşlem Yetkilisi Kimlikleri', 'Senior Management List, Signatory Mandates & Authorized Representatives IDs', 'FATF R.10 / R.13', 'MASAK Tedbirler Yön. Md. 7, 13 & 22', 'CDD'),
      _docItem('FATCA GIIN Kaydı & OECD CRS Finansal Kuruluş (FI) Öz Beyanı', 'FATCA GIIN & OECD CRS Financial Institution Self-Certification', 'OECD CRS / FATCA', '6677 S.K. (FATCA) · 213 S.K. VUK (OECD CRS)', 'TAX'),
    ],
    requiredDocuments: [
      'Düzenleyici Otorite Faaliyet İzni / Bankacılık & Ödeme Lisansı (BDDK / TCMB / SPK / FCA / BaFin)',
      'Kuruluş / Ticaret Sicil Özeti, Esas Sözleşme, Vergi No ve Fiziksel Merkez Adresi Kanıtı',
      'Ortaklık Yapısı / >=%25 (>=%10 EDD) UBO Beyanı veya Düzenlenmiş Borsa Kotasyon Kanıtı',
      'Wolfsberg CBDDQ / FCCQ Muhabir Durum Tespit Anketi ve AML/CTF Politika Özeti',
      'Üst Yönetim (Yönetim Kurulu / Genel Müdür) Listesi, İmza Sirküleri ve İşlem Yetkilisi Kimlikleri',
      'FATCA GIIN Kaydı & OECD CRS Finansal Kuruluş (FI) Öz Beyanı',
    ],
    pitfalls: [
      'Yalnızca offshore tabela bankası ("shell bank") statüsündeki kuruluşların fiziksel varlık ve denetim kontrolünün yapılmaması.',
      'E-para / ödeme kuruluşlarının kripto/VASP altyapısı sunup sunmadığının atlanması.',
    ],
    keywords: ['banka', 'odeme kurulusu', 'e-para', 'sigorta', 'araci kurum', 'finansal kurulus', 'psp', 'financial institution'],
  },
};

const HIGH_RISK_SECTORS = [
  {
    id: 'crypto_vasp',
    titleTr: 'Kripto Varlık Hizmet Sağlayıcıları (VASP / Borsa / Saklama)',
    titleEn: 'Crypto Assets & Virtual Asset Service Providers (VASP)',
    riskTier: 'VERY_HIGH',
    recommendedUboThreshold: 10,
    mandatoryEddControls: [
      'SPK / MiCA / VASP lisans ve Travel Rule uyumluluğu doğrulaması',
      'On-chain cüzdan taint / mikser / yaptırımlı adres taraması (Chain/Hop 0-2)',
      'UBO eşiğinin %10\'a düşürülmesi ve kaynak/servet (SoF/SoW) incelemesi',
    ],
    requiredDocumentsDetailed: [
      _docItem('VASP / Kripto Hizmet Sağlayıcı Lisansı veya Kayıt Belgesi + Travel Rule Uyum Beyanı', 'VASP Registration / License Proof & FATF R.15 Travel Rule Attestation', 'FATF R.15', '7518 S.K. (6362 SPKn) · MASAK Tedbirler Yön. Md. 24/A', 'EDD'),
    ],
    keywords: ['kripto', 'crypto', 'vasp', 'bitcoin', 'btc', 'eth', 'blockchain', 'exchange', 'borsa token', 'stablecoin', 'defi'],
  },
  {
    id: 'defense_dual_use',
    titleTr: 'Savunma Sanayii, Silah & Çift-Kullanımlı (Dual-Use / CHPL) Ürünler',
    titleEn: 'Defense, Arms, Military & Dual-Use (CHPL) Goods',
    riskTier: 'VERY_HIGH',
    recommendedUboThreshold: 10,
    mandatoryEddControls: [
      'İhracat kontrol lisansı (MSB / BIS / EU Dual-Use / CHPL GTİP) doğrulaması',
      'Son kullanıcı sertifikası (End-User Certificate) ve aktarma merkezi (TBML) incelemesi',
      'UBO eşiğinin %10\'a düşürülmesi + tüm ortak/yöneticilerde sıkı yaptırım taraması',
    ],
    requiredDocumentsDetailed: [
      _docItem('İhracat Kontrol Lisansı (MSB / BIS / EU Dual-Use) & Son Kullanıcı Sertifikası (End-User Certificate)', 'Export Control License & End-User Certificate (EUC) for Defense/Dual-Use Goods', 'FATF R.7 / R.10', '5201 S.K. (Savunma Sanayii) · 7262 S.K. (KİSYF)', 'EDD'),
    ],
    keywords: ['savunma', 'silah', 'defense', 'weapons', 'arms', 'dual-use', 'cift kullanim', 'chpl', 'iha', 'drone', 'radar', 'muhimmat'],
  },
  {
    id: 'gambling_gaming',
    titleTr: 'Şans Oyunları, Bahis & Çevrimiçi Kumar',
    titleEn: 'Gambling, Betting & Online Gaming',
    riskTier: 'VERY_HIGH',
    recommendedUboThreshold: 10,
    mandatoryEddControls: [
      'Yetki alanı kumar/bahis lisans doğrulaması ve yasadışı bahis kontrolü',
      'Ödeme aracısı / yüksek hacimli nakit akışı ve chargeback analizi',
      'UBO eşiğinin %10\'a düşürülmesi ve MLRO onayı',
    ],
    requiredDocumentsDetailed: [
      _docItem('Yetkili Otorite Kumar/Bahis Faaliyet Lisansı ve Ödeme Akışı / Chargeback Raporu', 'Gaming/Gambling Regulatory License & Payment Processor Flow Attestation', 'FATF R.10 / R.22', '7258 S.K. (Bahis/Şans Oyunları) · 5549 S.K. Md. 3', 'EDD'),
    ],
    keywords: ['kumar', 'bahis', 'casino', 'gambling', 'betting', 'sans oyunu', 'igaming'],
  },
  {
    id: 'precious_metals_dpms',
    titleTr: 'Kıymetli Maden, Altın, Mücevher & Değerli Taşlar (DPMS)',
    titleEn: 'Precious Metals, Gold, Diamonds & Jewellery (DPMS)',
    riskTier: 'HIGH',
    recommendedUboThreshold: 10,
    mandatoryEddControls: [
      'Menşe ve tedarik zinciri doğrulaması (LBMA / Kimberley Process / çatışma mineralleri)',
      'Fiziki sevkiyat, rafineri faturası ve nakit eşiği kontrolleri',
      'UBO eşiğinin %10\'a indirilmesi ve fiziksel depo/tesis teyidi',
    ],
    requiredDocumentsDetailed: [
      _docItem('Kıymetli Maden Tedarik Zinciri / Menşe Sertifikası (LBMA / Kimberley Process) & Borsa Üyeliği', 'Precious Metals Origin / Chain-of-Custody Certificate (LBMA / Kimberley Process)', 'FATF R.22 / R.10', '1567 S.K. (TPKKHK) · 5549 S.K. Md. 2/d · MASAK Yön. Md. 26/A', 'EDD'),
    ],
    keywords: ['altin', 'kiymetli maden', 'mucevher', 'elmas', 'gold', 'precious metal', 'diamond', 'jewellery', 'dpms', 'rafineri'],
  },
  {
    id: 'cash_intensive_msb',
    titleTr: 'Nakit Yoğun İşletmeler & Döviz / Havale Büroları (MSB)',
    titleEn: 'Cash-Intensive Businesses & Money Services Businesses (MSB)',
    riskTier: 'HIGH',
    recommendedUboThreshold: 10,
    mandatoryEddControls: [
      'Yetkili otorite (Hazine/TCMB/FinCEN) döviz/havale lisans kontrolü',
      'Nakit yatırma hacmi ile vergi/ciro beyanı tutarlılık analizi',
      'UBO eşiğinin %10\'a çekilmesi ve yapılandırma (smurfing) alarmları',
    ],
    requiredDocumentsDetailed: [
      _docItem('Döviz / Para Transferi (MVTS) Yetki Belgesi ve Bağımsız AML/CTF Denetim Raporu', 'MVTS / MSB Regulatory License & Independent AML/CFT Program Audit', 'FATF R.14', '1567 S.K. (TPKKHK / Yetkili Müesseseler) · 6493 S.K.', 'EDD'),
    ],
    keywords: ['doviz', 'hawala', 'msb', 'nakit yogun', 'cash intensive', 'money service', 'remittance', 'atm operator'],
  },
  {
    id: 'real_estate_construction',
    titleTr: 'Gayrimenkul, İnşaat & Büyük Altyapı Müteahhitliği',
    titleEn: 'Real Estate, Construction & Infrastructure Contracting',
    riskTier: 'HIGH',
    recommendedUboThreshold: 10,
    mandatoryEddControls: [
      'Kaynak/Servet (SoW/SoF) ve üçüncü taraf finansman/kredi sözleşmesi teyidi',
      'Kamu ihalesi ve PEP / rüşvet-yolsuzluk (ABAC) bağlantısı taraması',
      'UBO eşiğinin %10\'a düşürülmesi ve proje değerleme makullük kontrolü',
    ],
    requiredDocumentsDetailed: [
      _docItem('Tapu / Proje Ruhsatı, İnşaat/Finansman Sözleşmeleri ve Alıcı-Satıcı Fon Kaynağı', 'Title Deed / Project Permit, Financing Agreements & Counterparty SoF Evidence', 'FATF R.22 / R.10', '5549 S.K. Md. 2/d · 2644 S.K. Tapu K. · MASAK Yön. Md. 26/A', 'EDD'),
    ],
    keywords: ['gayrimenkul', 'insaat', 'emlak', 'real estate', 'construction', 'muteahhit', 'altyapi'],
  },
  {
    id: 'extractive_oil_mining',
    titleTr: 'Madencilik, Petrol, Doğalgaz & Çıkarıcı Sanayiler',
    titleEn: 'Extractive Industries (Mining, Oil, Gas & Refining)',
    riskTier: 'HIGH',
    recommendedUboThreshold: 10,
    mandatoryEddControls: [
      'İmtiyaz/ruhsat sahipliği ve devlet yetkilisi (PEP) rüşvet/ABAC taraması',
      'Petrol/ürün menşe teyidi, gölge filo ve fiyat tavanı (price cap) kontrolü',
      'UBO eşiğinin %10\'a düşürülmesi + zorunlu ESR Kategori A/B incelemesi',
    ],
    requiredDocumentsDetailed: [
      _docItem('Maden/Petrol Arama & İşletme İmtiyaz Ruhsatı, Menşe Belgesi ve ABAC/PEP Beyanı', 'Extractive Concession/Mining License, Certificate of Origin & ABAC/PEP Disclosure', 'FATF R.10 / R.12', '3213 S.K. Maden K. · 6491 S.K. Petrol K. · MASAK Tebliğ 21', 'EDD'),
    ],
    keywords: ['maden', 'madencilik', 'komur', 'petrol', 'dogalgaz', 'mining', 'coal', 'oil', 'gas', 'extractive', 'siyanur'],
  },
  {
    id: 'maritime_shipping',
    titleTr: 'Denizcilik, Gemi İşletmeciliği & Sınır Ötesi Lojistik',
    titleEn: 'Maritime Shipping, Chartering & Cross-Border Logistics',
    riskTier: 'HIGH',
    recommendedUboThreshold: 10,
    mandatoryEddControls: [
      'IMO kontrol basamağı, MMSI bayrak devleti (FOC/gölge filo) ve AIS kesinti taraması',
      'STS aktarma ve yaptırımlı liman/rota (Bandar Abbas, Tartus, Novorossiysk vb.) kontrolü',
      'UBO eşiğinin %10\'a indirilmesi ve gemi sigorta/P&I doğrulaması',
    ],
    requiredDocumentsDetailed: [
      _docItem('Gemi Sicil & Bayrak Belgesi, P&I Sigorta Poliçesi, Konşimento & IMO/AIS Rota Beyanı', 'Vessel Registry/Flag Certificate, P&I Insurance, Bill of Lading & Sanctions-Clause Attestation', 'FATF R.10 / R.7', '6102 TTK (Deniz Ticareti) · 6415 S.K. & 7262 S.K.', 'EDD'),
    ],
    keywords: ['denizcilik', 'gemi', 'maritime', 'shipping', 'tanker', 'lojistik', 'freight', 'imo', 'mmsi'],
  },
  {
    id: 'npo_charity',
    titleTr: 'Kâr Amacı Gütmeyen Kuruluşlar, Vakıflar & Yardım Kurumları',
    titleEn: 'Non-Profit Organizations (NPO) & Charitable Foundations',
    riskTier: 'HIGH',
    recommendedUboThreshold: 25,
    mandatoryEddControls: [
      'FATF Rec. 8 doğrultusunda terörizmin finansmanı / fon saptırma risk değerlendirmesi',
      'Yüksek riskli bölge saha ortaklarının yaptırım taraması',
      'Yönetim organı / mütevelli tam kimlik doğrulaması',
    ],
    requiredDocumentsDetailed: [
      _docItem('Bağışçı/Proje Fon Dağıtım Listesi ve Yüksek Riskli Saha Ortağı İnceleme Kaydı', 'Donor/Disbursement Ledger & High-Risk Field Partner Screening Record (FATF R.8)', 'FATF R.8', '6415 S.K. · 7262 S.K. · 5253 S.K. Dernekler K.', 'EDD'),
    ],
    keywords: ['hayir kurumu', 'yardim kurumu', 'bagis', 'charity', 'npo', 'ngo'],
  },
  {
    id: 'luxury_art_antiques',
    titleTr: 'Sanat Eseri, Antika & Yüksek Değerli Lüks Ticaret',
    titleEn: 'Art, Antiquities & High-Value Luxury Goods',
    riskTier: 'HIGH',
    recommendedUboThreshold: 10,
    mandatoryEddControls: [
      'Provenans (köken geçmişi) ve serbest bölge (freeport) depolama kontrolü',
      'Yüksek değerli alıcı/satıcı kimlik ve kaynak fon doğrulaması',
      'UBO eşiğinin %10\'a indirilmesi',
    ],
    requiredDocumentsDetailed: [
      _docItem('Provenans / Köken Geçmişi Belgesi, Ekspertiz Değerlemesi ve Serbest Bölge Kaydı', 'Provenance History, Independent Appraisal & Freeport Custody Record', 'FATF R.10 / R.22', '2863 S.K. (Kültür/Tabiat Varlıkları) · 5549 S.K. Md. 2/d', 'EDD'),
    ],
    keywords: ['sanat', 'antika', 'muzayede', 'luxury', 'art', 'antiques', 'yacht', 'yat'],
  },
  {
    id: 'scrap_waste_metals',
    titleTr: 'Hurda Metal, Geri Dönüşüm & Atık Ticareti',
    titleEn: 'Scrap Metal, Recycling & Waste Trading',
    riskTier: 'MEDIUM',
    recommendedUboThreshold: 25,
    mandatoryEddControls: [
      'Sahte fatura / KDV carousel dolandırıcılığı ve nakit ödeme kontrolü',
      'Çevre/atık taşıma lisansı ve sınır ötesi atık sevkiyat uyumu',
    ],
    requiredDocumentsDetailed: [
      _docItem('Çevre / Atık Taşıma Lisansı, Sevkiyat İrsaliyesi ve Vergi/KDV Beyanı Teyidi', 'Waste Transport License, Delivery Waybills & Tax/VAT Consistency Proof', 'FATF R.10', '2872 S.K. Çevre K. · 213 S.K. VUK · 3065 S.K. KDVK', 'CDD'),
    ],
    keywords: ['hurda', 'scrap', 'atik', 'waste', 'geri donusum', 'recycling'],
  },
  {
    id: 'adult_tobacco_restricted',
    titleTr: 'Tütün, Alkol & Kısıtlı İçerik Sektörleri',
    titleEn: 'Tobacco, Alcohol & Restricted Content Industries',
    riskTier: 'HIGH',
    recommendedUboThreshold: 10,
    mandatoryEddControls: [
      'Özel üretim/dağıtım ruhsatı (TAPDK vb.) ve kaçakçılık/ÖTV risk kontrolü',
      'UBO eşiğinin %10\'a düşürülmesi ve tedarik zinciri doğrulaması',
    ],
    requiredDocumentsDetailed: [
      _docItem('Özel Üretim / Dağıtım Ruhsatı (TAPDK vb.) ve ÖTV/Gümrük Tedarik Zinciri Belgesi', 'Excise/Distribution License & Customs Supply-Chain Verification', 'FATF R.10', '4733 S.K. (Tütün/Alkol) · 4760 S.K. ÖTVK · 5607 S.K.', 'EDD'),
    ],
    keywords: ['tutun', 'sigara', 'alkol', 'tobacco', 'alcohol', 'adult'],
  },
];

const ESR_FACTORS = [
  {
    id: 'coal_thermal',
    category: 'CATEGORY_A',
    pillar: 'environmental',
    exclusionTrigger: false,
    titleTr: 'Kömür Madenciliği / Termik Santral / Ağır Fosil Yakıt',
    titleEn: 'Thermal Coal Mining / Coal-Fired Power Generation',
    mandatoryActions: [
      'Equator Principles IV Kategori A tam ÇED (ESIA) ve bağımsız E&S incelemesi (IESR)',
      'Karbon yoğunluğu, iklim geçiş planı ve Paris Anlaşması uyum değerlendirmesi',
    ],
    keywords: ['komur', 'coal', 'termik', 'thermal power', 'linyit'],
  },
  {
    id: 'deforestation_palm',
    category: 'CATEGORY_A',
    pillar: 'environmental',
    exclusionTrigger: false,
    titleTr: 'Ormansızlaşma / Tropik Kereste / Palm Yağı & Biyoçeşitlilik Kaybı',
    titleEn: 'Deforestation / High-Conservation Timber / Palm Oil',
    mandatoryActions: [
      'IFC PS6 Biyoçeşitlilik & Sıfır-Ormansızlaşma (NDPE / FSC / RSPO) sertifikasyonu',
      'Uydu/coğrafi alan doğrulaması ve bağımsız E&S aksiyon planı (ESAP)',
    ],
    keywords: ['ormansizlasma', 'orman', 'deforestation', 'palm', 'kereste', 'timber', 'logging'],
  },
  {
    id: 'cyanide_mining',
    category: 'CATEGORY_A',
    pillar: 'environmental',
    exclusionTrigger: false,
    titleTr: 'Siyanürlü Madencilik / Atık Barajı (Tailings) & Ağır Metal Riski',
    titleEn: 'Cyanide Leaching Mining / High-Hazard Tailings Storage',
    mandatoryActions: [
      'Uluslararası Siyanür Yönetim Kodu (ICMC) ve GISTM atık barajı uyum raporu',
      'Bağımsız teknik güvenlik denetimi ve acil durum müdahale planı',
    ],
    keywords: ['siyanur', 'cyanide', 'tailings', 'atik baraj', 'altin madeni'],
  },
  {
    id: 'controversial_weapons',
    category: 'CATEGORY_A',
    pillar: 'governance',
    exclusionTrigger: true,
    titleTr: 'Tartışmalı Silahlar (Misket Bombası, Kara Mayını, KBRN)',
    titleEn: 'Controversial Weapons (Cluster Munitions, Anti-Personnel Mines, CBRN)',
    mandatoryActions: [
      'OTOMATİK HARİÇ TUTMA / İLİŞKİ REDDİ (Oslo/Ottawa/CWC/BWC sözleşmeleri gereği)',
      'Derhal üst uyum / MLRO eskalasyonu ve işlem blokajı',
    ],
    keywords: ['misket', 'kara mayini', 'kimyasal silah', 'biyolojik silah', 'nukleer silah', 'controversial weapon', 'cluster munition', 'landmine'],
  },
  {
    id: 'forced_child_labor',
    category: 'CATEGORY_A',
    pillar: 'social',
    exclusionTrigger: true,
    titleTr: 'Zorla Çalıştırma / Modern Kölelik / Çocuk İşçiliği',
    titleEn: 'Forced Labor / Modern Slavery / Child Labor',
    mandatoryActions: [
      'OTOMATİK HARİÇ TUTMA / SIFIR TOLERANS (ILO Temel Sözleşmeleri & UNGP)',
      'Tedarik zinciri derhal askıya alınır; MLRO ve E&S komitesine eskalasyon zorunludur',
    ],
    keywords: ['cocuk isci', 'zorla calistirma', 'kolelik', 'forced labor', 'child labor', 'modern slavery', 'human trafficking'],
  },
  {
    id: 'indigenous_land_conflict',
    category: 'CATEGORY_A',
    pillar: 'social',
    exclusionTrigger: false,
    titleTr: 'Zorunlu Yeniden Yerleşim / Yerli Halk Hakları (FPIC) & Arazi Çatışması',
    titleEn: 'Involuntary Resettlement / Indigenous Peoples (FPIC) & Land Conflict',
    mandatoryActions: [
      'IFC PS5 & PS7 kapsamında Özgür, Önceden ve Bilgilendirilmiş Rıza (FPIC) süreci',
      'Bağımsız paydaş danışma ve şikayet mekanizması (Grievance Mechanism)',
    ],
    keywords: ['fpic', 'yerli halk', 'zorunlu yerlesim', 'indigenous', 'resettlement', 'land conflict', 'arazi catismasi'],
  },
  {
    id: 'hazardous_spills',
    category: 'CATEGORY_A',
    pillar: 'environmental',
    exclusionTrigger: false,
    titleTr: 'Tehlikeli Kimyasal / Petrol Sızıntısı & Büyük Endüstriyel Kaza',
    titleEn: 'Hazardous Chemical / Oil Spills & Major Industrial Pollution',
    mandatoryActions: [
      'IFC PS3 Kirlilik Önleme ve çevresel iyileştirme (remediation) finansal teminatı',
      'Düzenleyici ceza geçmişi ve bağımsız çevre denetimi',
    ],
    keywords: ['kimyasal sizinti', 'petrol sizinti', 'zehirli atik', 'hazardous', 'oil spill', 'toxic'],
  },
  {
    id: 'manufacturing_emissions',
    category: 'CATEGORY_B',
    pillar: 'environmental',
    exclusionTrigger: false,
    titleTr: 'Orta Ölçekli İmalat Emisyonları & Endüstriyel Atıksu',
    titleEn: 'Site-Specific Manufacturing Emissions & Industrial Wastewater',
    mandatoryActions: [
      'EP4 Kategori B kapsamında Çevre Yönetim Planı (EMP) ve ulusal deşarj izinleri',
      'Yıllık emisyon/atıksu uyum izlemesi',
    ],
    keywords: ['imalat', 'fabrika', 'emisyon', 'atiksu', 'manufacturing', 'wastewater', 'emissions'],
  },
  {
    id: 'construction_site',
    category: 'CATEGORY_B',
    pillar: 'social',
    exclusionTrigger: false,
    titleTr: 'Şantiye İş Sağlığı ve Güvenliği (İSG) & Yerel Altyapı Etkisi',
    titleEn: 'Construction Site OHS & Localized Community Impact',
    mandatoryActions: [
      'IFC PS2 & PS4 İSG yönetim sistemi, alt yüklenici iş güvenliği sözleşme şartları',
      'Periyodik İSG kaza/ramak kala raporlaması',
    ],
    keywords: ['santiye', 'is guvenligi', 'isg', 'ohs', 'construction site'],
  },
  {
    id: 'maritime_emissions',
    category: 'CATEGORY_B',
    pillar: 'environmental',
    exclusionTrigger: false,
    titleTr: 'Denizcilik Emisyonları (IMO MARPOL / Ballast / Gemi Söküm)',
    titleEn: 'Maritime Emissions (IMO MARPOL / Ballast / Ship Recycling)',
    mandatoryActions: [
      'IMO MARPOL Annex VI kükürt/CII ve Hong Kong Gemi Söküm Sözleşmesi kontrolü',
      'Mürettebat çalışma koşulları (MLC 2006) teyidi',
    ],
    keywords: ['marpol', 'gemi sokum', 'ballast', 'maritime emission', 'ship recycling'],
  },
  {
    id: 'standard_agriculture',
    category: 'CATEGORY_B',
    pillar: 'environmental',
    exclusionTrigger: false,
    titleTr: 'Standart Tarım, Sulama & Gıda İşleme Etkileri',
    titleEn: 'Standard Agriculture, Water Use & Agro-Processing',
    mandatoryActions: [
      'Su stresi ve pestisit/gübre yönetim planı incelemesi',
      'Mevsimlik işçi çalışma koşulları teyidi',
    ],
    keywords: ['tarim', 'agriculture', 'sulama', 'agro', 'pestisit'],
  },
  {
    id: 'cement_steel',
    category: 'CATEGORY_B',
    pillar: 'environmental',
    exclusionTrigger: false,
    titleTr: 'Çimento, Demir-Çelik & Yüksek Enerji Tüketimli Sanayi',
    titleEn: 'Cement, Iron-Steel & Energy-Intensive Industry',
    mandatoryActions: [
      'CBAM (Sınırda Karbon) raporlama hazırlığı ve enerji verimliliği planı',
      'Partikül/hava kalitesi izinlerinin doğrulanması',
    ],
    keywords: ['cimento', 'demir celik', 'cement', 'steel', 'cbam'],
  },
  {
    id: 'low_impact_services',
    category: 'CATEGORY_C',
    pillar: 'governance',
    exclusionTrigger: false,
    titleTr: 'Düşük Çevresel/Sosyal Etkili Ofis, Yazılım & Danışmanlık Hizmetleri',
    titleEn: 'Minimal E&S Impact Services, Software & Advisory',
    mandatoryActions: [
      'EP4 Kategori C: Standart yönetim beyanı dışında ilave ÇED gerekmez.',
    ],
    keywords: ['yazilim', 'software', 'danismanlik', 'advisory', 'low_impact_services', 'ofis'],
  },
];

const ESR_CATEGORIES = {
  CATEGORY_A: {
    id: 'CATEGORY_A',
    titleTr: 'Kategori A — Yüksek / Potansiyel Olarak Geri Döndürülemez E&S Riski',
    titleEn: 'Category A — High / Potentially Irreversible E&S Risk',
    descriptionTr: 'EP4 & IFC PS uyarınca tam ÇED (ESIA), bağımsız inceleme ve yönetim komitesi/MLRO eskalasyonu gerektirir.',
    descriptionEn: 'Requires full ESIA, independent E&S review, ESAP, and senior committee/MLRO escalation under EP4 & IFC PS.',
  },
  CATEGORY_B: {
    id: 'CATEGORY_B',
    titleTr: 'Kategori B — Orta / Saha Bazlı ve Azaltılabilir E&S Riski',
    titleEn: 'Category B — Medium / Site-Specific & Mitigable E&S Risk',
    descriptionTr: 'İzinler, Çevre/İSG yönetim planı ve dönemsel uyum izlemesi ile yönetilebilir risk.',
    descriptionEn: 'Manageable via permits, Environmental/OHS Management Plan (EMP), and periodic monitoring.',
  },
  CATEGORY_C: {
    id: 'CATEGORY_C',
    titleTr: 'Kategori C — Düşük / Minimal E&S Etkisi',
    titleEn: 'Category C — Low / Minimal E&S Impact',
    descriptionTr: 'Doğrudan belirgin çevresel/sosyal etkisi olmayan faaliyetler; ek ÇED gerekmez.',
    descriptionEn: 'Minimal or no adverse E&S impacts; no further E&S assessment beyond screening.',
  },
};

const SECTOR_RANK = { PROHIBITED: 4, VERY_HIGH: 3, HIGH: 2, MEDIUM: 1, LOW: 0 };
const ESR_FACTOR_MAP = new Map(ESR_FACTORS.map((f) => [f.id, f]));
const SECTOR_MAP = new Map(HIGH_RISK_SECTORS.map((s) => [s.id, s]));

function _detectEntityTypeFromText(foldedQuery) {
  if (!foldedQuery) return null;
  if (/\b(vakif|trust|mutevelli|settlor|trustee|protector|foundation)\b/.test(foldedQuery)) {
    return 'trust_foundation';
  }
  if (/\b(borsaya kote|halka acik|bist|nyse|nasdaq|lse|euronext|xetra|regulated market|listed company)\b/.test(foldedQuery)) {
    return 'listed_company';
  }
  if (/\b(kamu kurumu|devlet istiraki|kit|soe|state owned|belediye|bakanlik)\b/.test(foldedQuery)) {
    return 'state_owned';
  }
  if (/\b(denetimsiz fon|offshore spv|spv|hedge|private equity|cayman|bvi)\b/.test(foldedQuery)) {
    return 'unregulated_fund_spv';
  }
  if (/\b(yatirim fonu|ucits|aifmd|spk fon|portfoy yonetim)\b/.test(foldedQuery)) {
    return 'regulated_fund';
  }
  if (/\b(dernek|kooperatif|npo|ngo|sivil toplum)\b/.test(foldedQuery)) {
    return 'association_npo';
  }
  if (/\b(komandit|kolektif|adi ortaklik|partnership|llp)\b/.test(foldedQuery)) {
    return 'partnership';
  }
  if (/\b(banka|odeme kurulusu|e-para|sigorta|araci kurum|finansal kurulus)\b/.test(foldedQuery)) {
    return 'financial_institution';
  }
  return null;
}

function evaluateKycAdvisory(input = {}) {
  const raw = input && typeof input === 'object' ? input : {};
  const freeTextRaw = String(raw.freeTextQuery || raw.query || '').trim();
  const foldedQuery = _foldTr(freeTextRaw);
  const foldedChain = _foldTr(raw.ownershipChainSummary || '');
  const combinedText = `${foldedQuery} ${foldedChain}`.trim();

  const detectedFromQuery = {
    entityType: null,
    sectors: [],
    esrFactors: [],
    flags: [],
  };

  let entityType = String(raw.entityType || '').trim();
  if (!ENTITY_TYPE_RULES[entityType]) {
    const detectedEnt = _detectEntityTypeFromText(combinedText);
    if (detectedEnt) {
      entityType = detectedEnt;
      detectedFromQuery.entityType = detectedEnt;
    } else {
      entityType = 'private_company';
    }
  } else if (combinedText) {
    const det = _detectEntityTypeFromText(combinedText);
    if (det && det === entityType) {
      detectedFromQuery.entityType = det;
    }
  }

  const isRegulatedMarketListed =
    Boolean(raw.isRegulatedMarketListed) ||
    entityType === 'listed_company' ||
    /\b(borsaya kote|halka acik|bist|nyse|nasdaq|lse|euronext|xetra)\b/.test(combinedText);

  if (isRegulatedMarketListed && !raw.entityType && entityType === 'private_company') {
    entityType = 'listed_company';
    detectedFromQuery.entityType = 'listed_company';
  }

  const hasBearerShares =
    Boolean(raw.hasBearerShares) || /\b(hamiline|bearer share)\b/.test(combinedText);
  const hasNomineeShareholder =
    Boolean(raw.hasNomineeShareholder) || /\b(nominee|vekil ortak|inancali)\b/.test(combinedText);
  const hasControlByOtherMeans =
    Boolean(raw.hasControlByOtherMeans) ||
    /\b(veto hakki|oy hakki|fiili kontrol|control by other means)\b/.test(combinedText);

  if (hasBearerShares) detectedFromQuery.flags.push('bearer_shares');
  if (hasNomineeShareholder) detectedFromQuery.flags.push('nominee_shareholder');
  if (hasControlByOtherMeans) detectedFromQuery.flags.push('control_by_other_means');

  // Sector detection (explicit + free-text keywords)
  const sectorIds = new Set();
  const pushSector = (s) => {
    const id = String(s || '').trim();
    if (SECTOR_MAP.has(id)) sectorIds.add(id);
  };
  if (raw.sector) pushSector(raw.sector);
  if (Array.isArray(raw.sectors)) {
    for (const s of raw.sectors) pushSector(s);
  }
  if (combinedText) {
    for (const sec of HIGH_RISK_SECTORS) {
      if (sec.keywords.some((kw) => combinedText.includes(_foldTr(kw)))) {
        if (!sectorIds.has(sec.id)) detectedFromQuery.sectors.push(sec.id);
        sectorIds.add(sec.id);
      }
    }
  }

  const matchedSectors = [...sectorIds].map((id) => SECTOR_MAP.get(id)).filter(Boolean);
  let highestSectorTier = 'LOW';
  const mandatoryEddSet = new Set();
  let sectorLowersThresholdTo10 = false;
  for (const sec of matchedSectors) {
    if ((SECTOR_RANK[sec.riskTier] || 0) > (SECTOR_RANK[highestSectorTier] || 0)) {
      highestSectorTier = sec.riskTier;
    }
    if (sec.recommendedUboThreshold === 10) sectorLowersThresholdTo10 = true;
    for (const ctrl of sec.mandatoryEddControls) mandatoryEddSet.add(ctrl);
  }

  // ESR detection (explicit + free-text keywords)
  const esrIds = new Set();
  const pushEsr = (f) => {
    const id = String(f || '').trim();
    if (ESR_FACTOR_MAP.has(id)) esrIds.add(id);
  };
  if (Array.isArray(raw.esrFactors)) {
    for (const f of raw.esrFactors) pushEsr(f);
  } else if (typeof raw.esrFactors === 'string' && raw.esrFactors.trim()) {
    pushEsr(raw.esrFactors);
  }
  if (raw.esrFactor) pushEsr(raw.esrFactor);
  if (combinedText) {
    for (const f of ESR_FACTORS) {
      if (f.keywords.some((kw) => combinedText.includes(_foldTr(kw)))) {
        if (!esrIds.has(f.id)) detectedFromQuery.esrFactors.push(f.id);
        esrIds.add(f.id);
      }
    }
  }

  const matchedEsr = [...esrIds].map((id) => ESR_FACTOR_MAP.get(id)).filter(Boolean);
  let esrCategory = 'CATEGORY_C';
  if (matchedEsr.some((f) => f.category === 'CATEGORY_A')) esrCategory = 'CATEGORY_A';
  else if (matchedEsr.some((f) => f.category === 'CATEGORY_B')) esrCategory = 'CATEGORY_B';

  const pillars = { environmental: [], social: [], governance: [] };
  const exclusionTriggers = [];
  const esrActionsSet = new Set();
  for (const f of matchedEsr) {
    if (pillars[f.pillar]) pillars[f.pillar].push(f.id);
    if (f.exclusionTrigger) exclusionTriggers.push(f.id);
    for (const act of f.mandatoryActions) esrActionsSet.add(act);
  }
  if (esrActionsSet.size === 0) {
    esrActionsSet.add(ESR_CATEGORIES[esrCategory].descriptionTr);
  }

  let esrScore = 10;
  if (exclusionTriggers.length > 0) esrScore = 100;
  else if (esrCategory === 'CATEGORY_A') esrScore = 85;
  else if (esrCategory === 'CATEGORY_B') esrScore = 50;

  // UBO Decision Engine
  const jurisdiction = String(raw.jurisdiction || '').trim().toUpperCase().slice(0, 8);
  const jCode2 = jurisdiction.slice(0, 2);
  const fatfList = FATF_BLACK_LIST.has(jCode2)
    ? 'BLACK'
    : FATF_GREY_LIST.has(jCode2)
    ? 'GREY'
    : null;
  const countermeasureRequired = jCode2 === 'KP' || jCode2 === 'IR';
  const jurisdictionAssessment = {
    code: jurisdiction || null,
    fatfList,
    countermeasureRequired,
  };

  const hasPep = Boolean(raw.hasPep);
  const hasSanctionsHit = Boolean(raw.hasSanctionsHit);
  const hasAdverseMedia = Boolean(raw.hasAdverseMedia);

  const rule = ENTITY_TYPE_RULES[entityType] || ENTITY_TYPE_RULES.private_company;
  const riskNorm = String(raw.riskLevel || '').trim().toUpperCase();
  const isHighRiskContext =
    riskNorm === 'HIGH' ||
    riskNorm === 'CRITICAL' ||
    riskNorm === 'VERY_HIGH' ||
    hasBearerShares ||
    hasNomineeShareholder ||
    hasPep ||
    hasSanctionsHit ||
    hasAdverseMedia ||
    fatfList !== null ||
    sectorLowersThresholdTo10 ||
    esrCategory === 'CATEGORY_A' ||
    entityType === 'unregulated_fund_spv';

  let uboThresholdPct = rule.defaultThresholdPct;
  if (uboThresholdPct !== null && isHighRiskContext) {
    uboThresholdPct = 10;
  }

  let mode = rule.defaultMode;
  let pseudoUboRequired = false;
  let exhaustionRationaleRequired = false;

  const hasMaxPct =
    raw.maxEffectiveNaturalPersonPct !== undefined &&
    raw.maxEffectiveNaturalPersonPct !== null &&
    raw.maxEffectiveNaturalPersonPct !== '' &&
    Number.isFinite(Number(raw.maxEffectiveNaturalPersonPct));
  const maxPct = hasMaxPct ? Number(raw.maxEffectiveNaturalPersonPct) : null;
  const queryAsksPseudo = /\b(pseudo[\s_-]?ubo|smo|ust yonetici|senior managing)\b/.test(combinedText);

  if (entityType === 'listed_company' || (isRegulatedMarketListed && entityType === 'private_company')) {
    mode = 'EXEMPT_LISTED_STOP';
    uboThresholdPct = null;
  } else if (entityType === 'state_owned') {
    mode = 'SOVEREIGN_SMO_PEP';
    pseudoUboRequired = true;
    uboThresholdPct = null;
  } else if (entityType === 'trust_foundation') {
    mode = 'ROLE_BASED_FATF_R25';
    uboThresholdPct = null;
  } else if (entityType === 'association_npo') {
    mode = 'PSEUDO_UBO_SMO';
    pseudoUboRequired = true;
    uboThresholdPct = null;
  } else {
    const threshold = uboThresholdPct || 25;
    if ((maxPct !== null && maxPct < threshold && !hasControlByOtherMeans) || (queryAsksPseudo && maxPct === null)) {
      mode = 'PSEUDO_UBO_SMO';
      pseudoUboRequired = true;
      exhaustionRationaleRequired = true;
    } else {
      mode = 'NATURAL_PERSON_UBO';
    }
  }

  const requiredDocumentsDetailed = [];
  const seenDocs = new Set();
  const pushDoc = (item) => {
    if (!item || !item.doc) return;
    if (seenDocs.has(item.doc)) return;
    seenDocs.add(item.doc);
    requiredDocumentsDetailed.push(item);
  };
  for (const item of (rule.requiredDocumentsDetailed || [])) {
    pushDoc(item);
  }
  const pitfalls = [...rule.pitfalls];
  if (hasBearerShares) {
    pushDoc(_docItem(
      'Hamiline Pay Hareketsizleştirme / MKK Kayıt Belgesi veya Saklama Sözleşmesi',
      'Bearer Share Immobilization / Central Securities Depository or Custody Record',
      'FATF R.24',
      '7262 S.K. · 6102 TTK Md. 489 (MKK / HPKS)',
      'UBO'
    ));
    pitfalls.push('Hamiline yazılı hisseler fiziksel olarak devredilebildiğinden gerçek sahip doğrulanmadan işlem yapılmamalıdır.');
  }
  if (hasNomineeShareholder) {
    pushDoc(_docItem(
      'Vekil Ortaklık (Nominee / Declaration of Trust) Sözleşmesi ve Asıl Lehdar (Nominator) Kimliği',
      'Nominee Shareholder / Declaration of Trust Agreement & Nominator Verified ID',
      'FATF R.24',
      'MASAK Tedbirler Yön. Md. 15 (Başkası Hesabına) & Md. 17/A',
      'UBO'
    ));
    pitfalls.push('Nominee hissedarlar gerçek faydalanıcı değildir; asıl talimat veren (nominator) kimliği zorunludur.');
  }
  if (exhaustionRationaleRequired) {
    pushDoc(_docItem(
      'Yazılı UBO Tüketim Gerekçesi (Exhaustion Rationale) ve SMO Atama Kaydı',
      'Written UBO Exhaustion Rationale & Senior Managing Official (SMO) Designation Record',
      'FATF R.24 (SMO)',
      'MASAK Tedbirler Yön. Md. 17/A(4) (Üst Düzey Yönetici)',
      'UBO'
    ));
  }
  if (fatfList === 'BLACK') {
    pushDoc(_docItem(
      `FATF Kara Liste (${jurisdiction}) Karşı Önlem / İlişki Gerekçesi (Business Rationale) ve MLRO Eskalasyon Onayı`,
      `FATF Call-for-Action (${jurisdiction}) Countermeasures Review, Business Rationale & MLRO Escalation`,
      'FATF R.19',
      'MASAK Tedbirler Yön. Md. 25 & 26/A (Riskli Ülkeler) · 6415/7262 S.K.',
      'EDD'
    ));
    pitfalls.push(`FATF Call for Action (Kara Liste: ${jurisdiction}) kapsamında karşı önlem ve üst düzey EDD/MLRO onayı zorunludur.`);
  } else if (fatfList === 'GREY') {
    pushDoc(_docItem(
      `FATF Gri Liste (${jurisdiction}) Coğrafi Risk Gerekçesi (Business Rationale) ve Sıkı İzleme Kaydı`,
      `FATF Increased Monitoring (${jurisdiction}) Geographic Risk Rationale & Enhanced Monitoring Record`,
      'FATF R.19',
      'MASAK Tedbirler Yön. Md. 26/A (Riskli Ülkeler / Sıkılaştırılmış Tedbir)',
      'EDD'
    ));
  }
  if (hasPep && entityType !== 'state_owned') {
    pushDoc(_docItem(
      'PEP Sıkılaştırılmış İnceleme Paketi: Üst Yönetim Yazılı Onayı + Bağımsız Servet/Fon Kaynağı (SoW/SoF)',
      'PEP Enhanced Due Diligence: Senior Management Approval & Independent Source of Wealth/Funds',
      'FATF R.12',
      'MASAK Genel Tebliği Sıra No: 21 (KNSK) · Tedbirler Yön. Md. 26/A',
      'EDD'
    ));
  }
  if (isHighRiskContext && entityType !== 'unregulated_fund_spv' && entityType !== 'state_owned') {
    pushDoc(_docItem(
      'Doğrulanabilir Servet Kaynağı (SoW) ve İşlem/Sermaye Fon Kaynağı (SoF) Belgeleri (Denetimli Mali Tablo / Vergi Beyanı / Sözleşme)',
      'Verifiable Source of Wealth (SoW) & Source of Funds (SoF) Evidence (Audited Financials / Tax Returns / Contracts)',
      'FATF INR.10 §15',
      'MASAK Tedbirler Yön. Md. 18 & 26/A (Fon/Servet Kaynağı)',
      'EDD'
    ));
    pushDoc(_docItem(
      'Üst Yönetim / MLRO Yazılı Kabul Onayı ve Artırılmış Sürekli İzleme Planı',
      'Senior Management / MLRO Written Onboarding Approval & Enhanced Ongoing Monitoring Plan',
      'FATF INR.10 §15',
      'MASAK Tedbirler Yön. Md. 26/A · MASAK Uyum Yön.',
      'EDD'
    ));
  }
  for (const sec of matchedSectors) {
    for (const sDoc of (sec.requiredDocumentsDetailed || [])) {
      pushDoc(sDoc);
    }
  }
  if (esrCategory === 'CATEGORY_A') {
    pushDoc(_docItem(
      'Tam Çevresel ve Sosyal Etki Değerlendirmesi (ÇED / ESIA) ve Bağımsız E&S İnceleme Raporu (IESR)',
      'Full Environmental & Social Impact Assessment (ESIA) & Independent E&S Review (IESR)',
      'EP4 / IFC PS',
      '2872 S.K. Çevre Kanunu Md. 10 · ÇED Yönetmeliği',
      'ESR'
    ));
  } else if (esrCategory === 'CATEGORY_B') {
    pushDoc(_docItem(
      'Çevre & İSG Yönetim Planı (EMP) ve Ulusal Çevre/Emisyon İzinleri',
      'Environmental & OHS Management Plan (EMP) & National Operating Permits',
      'EP4 / IFC PS',
      '2872 S.K. Çevre Kanunu · 6331 S.K. İSG Kanunu',
      'ESR'
    ));
  }
  const requiredDocuments = requiredDocumentsDetailed.map((d) => d.doc);

  // Overall Verdict Tier
  let tier = 'STANDARD_CDD';
  if (highestSectorTier === 'PROHIBITED' || exclusionTriggers.length > 0 || countermeasureRequired) {
    tier = 'PROHIBITED_ESCALATE';
  } else if (isHighRiskContext || highestSectorTier === 'VERY_HIGH' || highestSectorTier === 'HIGH') {
    tier = 'HIGH_EDD';
  } else if (
    esrCategory === 'CATEGORY_B' ||
    mode === 'PSEUDO_UBO_SMO' ||
    mode === 'SOVEREIGN_SMO_PEP' ||
    mode === 'ROLE_BASED_FATF_R25' ||
    highestSectorTier === 'MEDIUM'
  ) {
    tier = 'MEDIUM_REVIEW';
  }

  const sectorLabel = matchedSectors.length ? matchedSectors.map((s) => s.id).join(', ') : 'standart';

  const summaryTr =
    tier === 'PROHIBITED_ESCALATE'
      ? `KIRMIZI / YASAKLI TETİKLEYİCİ: ${exclusionTriggers.join(', ') || sectorLabel} nedeniyle ilişki reddi / derhal MLRO eskalasyonu gerekir.`
      : `Karar: ${mode} (${rule.titleTr})${uboThresholdPct ? ` · UBO eşiği %${uboThresholdPct}` : ''}${matchedSectors.length ? ` · Sektör: ${sectorLabel}` : ''} · ESR: ${esrCategory}.`;

  const summaryEn =
    tier === 'PROHIBITED_ESCALATE'
      ? `PROHIBITED / EXCLUSION TRIGGER: Immediate MLRO escalation / exit required due to ${exclusionTriggers.join(', ') || sectorLabel}.`
      : `Mode: ${mode} (${rule.titleEn})${uboThresholdPct ? ` · UBO threshold ${uboThresholdPct}%` : ''}${matchedSectors.length ? ` · Sector: ${sectorLabel}` : ''} · ESR: ${esrCategory}.`;

  const nextStepsTr = [
    rule.stopRuleTr,
    ...(pseudoUboRequired
      ? [
          exhaustionRationaleRequired
            ? 'Pseudo-UBO (SMO) atamadan önce tüm kırılım adımlarının tüketildiğine dair yazılı gerekçe kaydet.'
            : 'Kurumun Üst Düzey Yöneticilerini (SMO) Pseudo-UBO olarak kaydet ve PEP/yaptırım taraması yap.',
        ]
      : []),
    ...(matchedSectors.length ? [`Sektörel EDD kontrollerini uygula (${matchedSectors.map((s) => s.titleTr).join('; ')}).`] : []),
    ...(esrCategory !== 'CATEGORY_C' ? [`ESR ${esrCategory} gerekliliklerini dosya kanıtına ekle.`] : []),
  ];

  const nextStepsEn = [
    rule.stopRuleEn,
    ...(pseudoUboRequired
      ? [
          exhaustionRationaleRequired
            ? 'Document written exhaustion rationale before falling back to Pseudo-UBO (SMO).'
            : 'Record Senior Managing Officials (SMO) as Pseudo-UBO and run PEP/sanctions screening.',
        ]
      : []),
    ...(matchedSectors.length ? [`Apply sector EDD controls (${matchedSectors.map((s) => s.titleEn).join('; ')}).`] : []),
    ...(esrCategory !== 'CATEGORY_C' ? [`Attach ESR ${esrCategory} evidence to the compliance file.`] : []),
  ];

  return {
    ok: true,
    entityType,
    jurisdiction: jurisdiction || null,
    jurisdictionAssessment,
    detectedFromQuery,
    uboDecision: {
      mode,
      trStandardRef: rule.trStandardRef,
      stopRule: rule.stopRuleTr,
      stopRuleEn: rule.stopRuleEn,
      uboThresholdPct,
      drillDownSteps: [...rule.drillDownSteps],
      pseudoUboRequired,
      exhaustionRationaleRequired,
      requiredDocuments,
      requiredDocumentsDetailed,
      pitfalls,
    },
    sectorAssessment: {
      matchedSectors: matchedSectors.map((s) => ({
        id: s.id,
        titleTr: s.titleTr,
        titleEn: s.titleEn,
        riskTier: s.riskTier,
        recommendedUboThreshold: s.recommendedUboThreshold,
      })),
      highestSectorTier,
      mandatoryEddControls: [...mandatoryEddSet],
    },
    esrAssessment: {
      category: esrCategory,
      esrScore,
      pillars,
      exclusionTriggers,
      mandatoryActions: [...esrActionsSet],
    },
    overallAdvisoryVerdict: {
      tier,
      summaryTr,
      summaryEn,
      nextStepsTr,
      nextStepsEn,
    },
    disclaimer: ADVISORY_DISCLAIMER,
  };
}

function getAdvisoryCatalog() {
  return {
    entityTypes: Object.values(ENTITY_TYPE_RULES).map((r) => ({
      id: r.id,
      titleTr: r.titleTr,
      titleEn: r.titleEn,
      standardRef: r.standardRef,
      trStandardRef: r.trStandardRef,
      defaultMode: r.defaultMode,
      defaultThresholdPct: r.defaultThresholdPct,
    })),
    highRiskSectors: HIGH_RISK_SECTORS.map((s) => ({
      id: s.id,
      titleTr: s.titleTr,
      titleEn: s.titleEn,
      riskTier: s.riskTier,
      recommendedUboThreshold: s.recommendedUboThreshold,
    })),
    esrCategories: Object.values(ESR_CATEGORIES),
    esrFactors: ESR_FACTORS.map((f) => ({
      id: f.id,
      category: f.category,
      pillar: f.pillar,
      exclusionTrigger: f.exclusionTrigger,
      titleTr: f.titleTr,
      titleEn: f.titleEn,
    })),
  };
}

module.exports = {
  ADVISORY_DISCLAIMER,
  FATF_BLACK_LIST,
  FATF_GREY_LIST,
  ENTITY_TYPE_RULES,
  HIGH_RISK_SECTORS,
  ESR_FACTORS,
  ESR_CATEGORIES,
  ESR_RISK_RULES: {
    categories: ESR_CATEGORIES,
    factors: ESR_FACTORS,
  },
  evaluateKycAdvisory,
  getAdvisoryCatalog,
};
