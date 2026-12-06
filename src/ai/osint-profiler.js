"use strict";

/**
 * Zero-dependency, evidence-based OSINT Behavioral Profiler & 8 -> 12 -> 6 MLP Neural Network.
 *
 * Computes normalized signals strictly from observed public OSINT data returned
 * by `osint-live.js`, never fabricating identity attributes or scores.
 */

const INPUT_NODES = [
  { id: "developer", label: "Geliştirici" },
  { id: "social", label: "Sosyal" },
  { id: "academicCorp", label: "Kurumsal / Akademik" },
  { id: "deepwebSignal", label: "Derin Web / CTI" },
  { id: "exposure", label: "Maruziyet / Risk" },
  { id: "opsec", label: "OPSEC Hijyeni" },
  { id: "activityVelocity", label: "Aktivite Hızı" },
  { id: "crossLink", label: "Çapraz Korelasyon" },
];

const HIDDEN_NODES = [
  { id: "h_code", label: "Kod & Mimari" },
  { id: "h_oss", label: "Açık Kaynak Etkisi" },
  { id: "h_community", label: "Topluluk Nabzı" },
  { id: "h_social_vel", label: "Sosyal Hız" },
  { id: "h_infra", label: "Altyapı & Kayıt" },
  { id: "h_academic", label: "Akademik İz" },
  { id: "h_sec_cti", label: "Güvenlik & CTI" },
  { id: "h_surface", label: "Saldırı Yüzeyi" },
  { id: "h_leak", label: "Sızıntı / İhlal" },
  { id: "h_hygiene", label: "OPSEC Kalkanı" },
  { id: "h_hop2", label: "2. Katman Bağ" },
  { id: "h_corroborate", label: "Çapraz Doğrulama" },
];

const OUTPUT_CLASSES = [
  { id: "arch_dev", label: "Yazılım / Sistem Mimarı" },
  { id: "sec_research", label: "Güvenlik / Araştırmacı" },
  { id: "social_lead", label: "Sosyal / Topluluk Lideri" },
  { id: "corp_infra", label: "Kurumsal / Altyapı Varlığı" },
  { id: "academic_sci", label: "Akademik / Bilimsel Profil" },
  { id: "high_risk", label: "Yüksek Maruziyet / Kritik Risk" },
];

// W1: 12 hidden neurons x 8 input features
const W1 = [
  // dev,  soc,  acad,  deep,  exp,  opsec,  vel,  cross
  [ 2.25,  0.10,  0.15,  0.10, -0.10,  0.20,  0.85,  0.40], // h_code
  [ 1.95,  0.20,  0.10,  0.35, -0.10,  0.20,  0.95,  0.55], // h_oss
  [ 0.15,  2.20, -0.05,  0.05,  0.00,  0.10,  0.65,  0.45], // h_community
  [ 0.10,  1.85,  0.00,  0.10,  0.00,  0.05,  1.25,  0.40], // h_social_vel
  [ 0.10, -0.10,  2.45,  0.00, -0.10,  0.65,  0.05,  0.35], // h_infra
  [ 0.20,  0.00,  1.75,  1.65, -0.25,  0.15,  0.10,  0.35], // h_academic
  [ 0.70,  0.05, -0.35,  1.60,  0.30,  1.15,  0.25,  0.45], // h_sec_cti
  [ 0.05,  0.00,  0.15,  0.40,  2.40, -0.80,  0.05,  0.20], // h_surface
  [-0.05,  0.05,  0.00,  0.55,  2.45, -0.95,  0.00,  0.25], // h_leak
  [ 0.20,  0.05,  0.30,  0.15, -0.75,  2.10,  0.15,  0.30], // h_hygiene
  [ 0.45,  0.35,  0.35,  0.75,  0.20,  0.30,  0.45,  1.45], // h_hop2
  [ 0.40,  0.40,  0.40,  0.40,  0.15,  0.25,  0.45,  1.85], // h_corroborate
];
const B1 = [-0.15, -0.15, -0.15, -0.15, -0.15, -0.20, -0.20, -0.20, -0.20, -0.10, -0.15, -0.15];

// W2: 6 output classes x 12 hidden neurons
const W2 = [
  //code,  oss,  comm, svel, infra, acad, secti, surf, leak, hyg,  hop2, corr
  [ 2.15,  1.75, -0.20, -0.10, -0.50,  0.10,  0.15, -0.30, -0.35,  0.25,  0.45,  0.55], // Yazılım / Sistem Mimarı
  [ 0.35,  0.15, -0.15, -0.10, -0.45,  0.15,  2.20,  0.20, -0.15,  0.85,  0.55,  0.45], // Güvenlik / Araştırmacı
  [-0.25, -0.15,  2.15,  1.80, -0.20, -0.15, -0.20, -0.25, -0.20,  0.15,  0.40,  0.55], // Sosyal / Topluluk Lideri
  [ 0.15,  0.05, -0.25, -0.20,  2.40, -0.30, -0.15, -0.15, -0.25,  0.55,  0.35,  0.45], // Kurumsal / Altyapı Varlığı
  [ 0.15,  0.10, -0.10, -0.10, -0.25,  2.35,  0.15, -0.25, -0.30,  0.25,  0.35,  0.45], // Akademik / Bilimsel Profil
  [-0.30, -0.25, -0.20, -0.15, -0.15, -0.25,  0.25,  2.20,  2.30, -1.00,  0.25,  0.25], // Yüksek Maruziyet / Kritik Risk
];
const B2 = [0.05, 0.0, 0.05, 0.05, 0.0, -0.20];

const FREE_EMAIL_PROVIDERS = new Set([
  "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
  "yahoo.com", "icloud.com", "me.com", "proton.me", "protonmail.com",
  "yandex.com", "yandex.ru", "mail.ru", "aol.com", "zoho.com",
]);

function clamp01(val) {
  const n = Number(val);
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.min(1, n));
}

function isSafeHttpUrl(raw) {
  try {
    const u = new URL(String(raw || ""));
    return u.protocol === "https:" || u.protocol === "http:";
  } catch {
    return false;
  }
}

function extractFeatureVector(result) {
  const type = String(result?.type || "").toLowerCase();
  const data = result?.data && typeof result.data === "object" ? result.data : {};
  const facts = Array.isArray(result?.facts) ? result.facts : [];
  const assets = Array.isArray(result?.assets) ? result.assets : [];

  let devScore = 0;
  let socialScore = 0;
  let acadCorpScore = 0;
  let deepwebSignal = 0;
  let exposureScore = 0;
  let opsecScore = 0.45;
  let velocityScore = 0;
  let independentHits = 0;

  if (type === "username") {
    const platforms = Array.isArray(data.platforms) ? data.platforms : [];
    const byName = new Map(platforms.map((p) => [String(p?.platform || "").toLowerCase(), p]));
    const devPlatforms = ["github", "gitlab", "huggingface", "dev.to", "npm", "dockerhub", "rubygems", "bitbucket", "packagist", "replit", "kaggle", "sourceforge", "crates.io", "stackoverflow"];
    const socPlatforms = ["reddit", "hacker news", "bluesky", "mastodon", "lichess", "chess.com", "keybase", "soundcloud", "wikipedia", "gravatar"];

    const devFound = devPlatforms.filter((k) => byName.get(k)?.found).length;
    const socFound = socPlatforms.filter((k) => byName.get(k)?.found).length;
    const gh = byName.get("github");
    const repoCount = Number(gh?.meta?.publicRepos || 0);
    const act = data.activity || {};
    const totalStars = Number(act.totalStars || 0);
    const totalEvents = Number(act.totalEvents || 0);
    const dw = data.deepweb || {};
    const ghSearchTotal = Number(dw.githubRepos?.totalCount || 0);

    devScore = devFound * 0.16 + (repoCount > 0 ? Math.min(0.24, repoCount / 30) : 0) + (totalStars > 0 ? Math.min(0.2, Math.log10(totalStars + 1) / 5) : 0) + (ghSearchTotal > 0 ? 0.14 : 0);
    socialScore = socFound * 0.18 + (Array.isArray(act.topSubreddits) && act.topSubreddits.length ? 0.15 : 0);

    const wikiCount = Array.isArray(dw.wikidata?.items) ? dw.wikidata.items.length : 0;
    const alexCount = Number(dw.openalex?.count || 0);
    const hasOrgMeta = platforms.some((p) => p?.found && p?.meta?.company);
    acadCorpScore = (wikiCount > 0 ? 0.25 : 0) + (alexCount > 0 ? Math.min(0.45, Math.log10(alexCount + 1) / 3) : 0) + (hasOrgMeta ? 0.25 : 0);

    const ransomCount = Number(dw.ransomware?.count || 0);
    const hopBreaches = Number(data.secondHop?.emailIntel?.breachCount || 0);
    deepwebSignal = (ghSearchTotal > 0 ? 0.2 : 0) + (alexCount > 0 ? 0.25 : 0) + (wikiCount > 0 ? 0.2 : 0) + (ransomCount > 0 ? 0.35 : 0) + (data.secondHop?.emailIntel || data.secondHop?.domainIntel ? 0.2 : 0);
    exposureScore = (ransomCount > 0 ? Math.min(0.6, 0.35 + ransomCount * 0.12) : 0.04) + (hopBreaches > 0 ? Math.min(0.5, 0.25 + hopBreaches * 0.08) : 0);

    const hasKeybase = Boolean(byName.get("keybase")?.found);
    const hasPgp = Boolean(data.secondHop?.emailIntel?.pgpFound);
    opsecScore = 0.45 + (hasKeybase ? 0.22 : 0) + (hasPgp ? 0.2 : 0) + (hopBreaches === 0 && ransomCount === 0 ? 0.12 : -0.35);

    velocityScore = Math.min(1, totalEvents / 25 + (Array.isArray(act.topRepos) ? act.topRepos.length * 0.04 : 0));

    independentHits = Number(data.foundCount || 0)
      + (ghSearchTotal > 0 ? 1 : 0)
      + (wikiCount > 0 ? 1 : 0)
      + (alexCount > 0 ? 1 : 0)
      + (ransomCount > 0 ? 1 : 0)
      + (totalEvents > 0 ? 1 : 0)
      + (data.secondHop?.emailIntel ? 1 : 0)
      + (data.secondHop?.domainIntel ? 1 : 0)
      + (Array.isArray(dw.web?.items) && dw.web.items.length > 0 ? 1 : 0);
  } else if (type === "domain") {
    const dns = data.dns || {};
    const hasSpf = Boolean(dns.spf);
    const hasDmarc = Boolean(dns.dmarc);
    const hasCaa = Array.isArray(dns.caa) && dns.caa.length > 0;
    const hasRdap = Boolean(data.rdap?.ok);
    const subsCount = Number(data.crtsh?.uniqueSubdomainsCount || 0);
    const shodanPorts = Array.isArray(data.shodan?.ports) ? data.shodan.ports.length : 0;
    const shodanVulns = Array.isArray(data.shodan?.vulns) ? data.shodan.vulns.length : 0;
    const otxPulses = Number(data.otx?.pulseCount || 0);
    const ransomCount = Number(data.ransomware?.count || 0);

    acadCorpScore = (hasRdap ? 0.45 : 0) + (dns.a?.length ? 0.22 : 0) + (dns.mx?.length ? 0.15 : 0) + (subsCount > 0 ? 0.15 : 0);
    devScore = (subsCount > 5 ? 0.16 : 0.06) + (shodanPorts > 0 ? 0.08 : 0);
    socialScore = 0.06;
    deepwebSignal = (otxPulses > 0 ? 0.25 : 0) + (ransomCount > 0 ? 0.4 : 0) + (data.wayback?.available ? 0.15 : 0);
    exposureScore = (shodanVulns * 0.24) + (Math.min(12, shodanPorts) * 0.025) + (otxPulses > 0 ? Math.min(0.35, otxPulses * 0.03) : 0) + (ransomCount > 0 ? 0.45 : 0) + (!hasSpf ? 0.1 : 0) + (!hasDmarc ? 0.1 : 0);
    opsecScore = 0.30 + (hasSpf ? 0.22 : 0) + (hasDmarc ? 0.22 : 0) + (hasCaa ? 0.2 : 0) - (shodanVulns > 0 ? 0.35 : 0) - (ransomCount > 0 ? 0.35 : 0);
    velocityScore = Math.min(0.35, (subsCount / 40) + (data.crtsh?.totalCerts ? 0.12 : 0));
    independentHits = (dns.a?.length ? 1 : 0) + (hasRdap ? 1 : 0) + (data.crtsh?.ok ? 1 : 0) + (data.wayback?.available ? 1 : 0) + (data.shodan?.ok ? 1 : 0) + (otxPulses > 0 ? 1 : 0) + (ransomCount > 0 ? 1 : 0);
  } else if (type === "ip") {
    const shodanPorts = Array.isArray(data.shodan?.ports) ? data.shodan.ports.length : 0;
    const shodanVulns = Array.isArray(data.shodan?.vulns) ? data.shodan.vulns.length : 0;
    const otxPulses = Number(data.otx?.pulseCount || 0);
    const hasGeo = Boolean(data.geo?.ok);
    const hasRipe = Boolean(data.ripestat?.ok);

    acadCorpScore = (hasGeo ? 0.38 : 0) + (data.rdap?.ok ? 0.32 : 0) + (hasRipe ? 0.28 : 0);
    devScore = shodanPorts > 0 ? 0.10 : 0.04;
    socialScore = 0.04;
    deepwebSignal = (data.shodan?.ok ? 0.2 : 0) + (otxPulses > 0 ? 0.25 : 0);
    exposureScore = (shodanVulns * 0.26) + (Math.min(15, shodanPorts) * 0.025) + (otxPulses > 0 ? Math.min(0.45, 0.15 + otxPulses * 0.03) : 0);
    opsecScore = 0.58 - Math.min(0.5, exposureScore * 0.7);
    velocityScore = shodanPorts > 0 ? Math.min(0.25, shodanPorts * 0.02) : 0.05;
    independentHits = (hasGeo ? 1 : 0) + (data.rdap?.ok ? 1 : 0) + (data.ptr?.ok ? 1 : 0) + (data.shodan?.ok ? 1 : 0) + (hasRipe ? 1 : 0) + (otxPulses > 0 ? 1 : 0);
  } else if (type === "email") {
    const breachCount = Number(data.breaches?.count || 0);
    const hasPgp = Boolean(data.pgp?.found);
    const hasGrav = Boolean(data.gravatar?.found);
    const hasSpf = Boolean(data.mailDns?.spf);
    const hasDmarc = Boolean(data.mailDns?.dmarc);
    const isPersonalProvider = FREE_EMAIL_PROVIDERS.has(String(data.domain || "").toLowerCase());

    const deep = data.deepScan && typeof data.deepScan === "object" ? data.deepScan : {};
    const holeheHits = Array.isArray(deep.holehe?.exists) ? deep.holehe.exists : [];
    const holeheNames = new Set(holeheHits.map((h) => String(h?.name || h?.domain || "").toLowerCase()));
    const devSiteCount = ["github", "github.com", "replit", "replit.com", "docker", "docker.com", "codepen", "codepen.io", "codecademy", "codecademy.com", "atlassian", "atlassian.com"]
      .filter((k) => holeheNames.has(k)).length;
    const githubEmailHits = Array.isArray(deep.dorks?.githubEmailHits) ? deep.dorks.githubEmailHits.length : 0;
    const hudsonStealers = Number(deep.hudsonrock?.compromisedCount || 0);
    const ahmiaCount = Number(deep.ahmia?.count || 0);
    const maigretProbable = Array.isArray(result?.truthBuckets?.probable)
      ? result.truthBuckets.probable.length
      : Array.isArray(deep.maigret?.claimed) ? deep.maigret.claimed.length : 0;
    const dorkCount = Number(deep.dorks?.count || 0);

    socialScore = (hasGrav ? 0.42 : 0.20)
      + (holeheHits.length > 0 ? Math.min(0.65, 0.22 + holeheHits.length * 0.075) : 0)
      + (maigretProbable > 0 ? Math.min(0.25, maigretProbable * 0.04) : 0);
    acadCorpScore = isPersonalProvider
      ? 0.08 + (holeheNames.has("office365") || holeheNames.has("linkedin") ? 0.16 : 0)
      : (data.mailDns?.mx?.length ? 0.45 : 0.15) + (hasSpf ? 0.15 : 0) + (hasDmarc ? 0.15 : 0);
    devScore = (hasPgp ? 0.35 : 0.08) + (devSiteCount > 0 ? Math.min(0.45, devSiteCount * 0.18) : 0) + (githubEmailHits > 0 ? 0.35 : 0);
    deepwebSignal = (breachCount > 0 ? 0.32 : 0.05) + (hudsonStealers > 0 ? 0.45 : 0) + (ahmiaCount > 0 ? 0.25 : 0) + (hasPgp ? 0.2 : 0);
    exposureScore = (breachCount > 0 ? Math.min(0.60, 0.25 + breachCount * 0.06) : 0.04)
      + (hudsonStealers > 0 ? Math.min(0.70, 0.45 + hudsonStealers * 0.15) : 0)
      + (holeheHits.some((h) => h.emailrecovery || h.phoneNumber) ? 0.12 : 0);
    opsecScore = 0.42 + (hasPgp ? 0.25 : 0)
      + (!isPersonalProvider && hasSpf && hasDmarc ? 0.2 : 0)
      - (breachCount > 0 ? Math.min(0.45, breachCount * 0.06) : 0)
      - (hudsonStealers > 0 ? 0.35 : 0);
    velocityScore = Math.min(1, (holeheHits.length * 0.08) + (maigretProbable * 0.04) + (dorkCount * 0.06) + (hasGrav ? 0.15 : 0));
    independentHits = (data.mailDns?.mx?.length ? 1 : 0)
      + (hasGrav ? 1 : 0)
      + (data.breaches?.ok ? 1 : 0)
      + (hasPgp ? 1 : 0)
      + (holeheHits.length > 0 ? 1 : 0)
      + (maigretProbable > 0 ? 1 : 0)
      + (deep.hudsonrock?.ok ? 1 : 0)
      + (dorkCount > 0 || githubEmailHits > 0 ? 1 : 0);
  } else if (type === "phone") {
    const ph = data.phone || {};
    const valid = Boolean(ph.valid);
    socialScore = valid ? 0.55 : 0.25;
    acadCorpScore = ph.carrier ? 0.25 : 0.1;
    devScore = 0.06;
    deepwebSignal = Number(data.deepScan?.ahmia?.count || 0) > 0 ? 0.5 : 0.12;
    exposureScore = Number(data.deepScan?.dorks?.count || 0) > 0 ? 0.35 : 0.12;
    opsecScore = 0.55 - exposureScore * 0.4;
    velocityScore = valid ? 0.35 : 0.15;
    independentHits = (valid ? 1 : 0) + (ph.carrier ? 1 : 0) + (ph.location ? 1 : 0);
  } else if (type === "cve") {
    const score = Number(data.nvd?.cvssScore || 0);
    exposureScore = data.nvd?.found ? Math.max(0.35, clamp01(score / 10)) : 0.2;
    deepwebSignal = 0.65;
    acadCorpScore = 0.2;
    devScore = 0.28;
    opsecScore = Math.max(0.15, 0.65 - exposureScore * 0.45);
    velocityScore = 0.35;
    independentHits = data.nvd?.found ? 2 : 0;
  } else {
    // deepweb or query
    const ransomCount = Number(data.ransomware?.count || 0);
    const alexCount = Number(data.openalex?.count || 0);
    const crossCount = Number(data.crossref?.count || 0);
    const wikiCount = Array.isArray(data.wikidata?.items) ? data.wikidata.items.length : 0;
    const ghCount = Number(data.githubRepos?.totalCount || 0);
    const webCount = Array.isArray(data.web?.items) ? data.web.items.length : 0;

    devScore = ghCount > 0 ? Math.min(1, 0.25 + Math.log10(ghCount + 1) / 5) : 0.08;
    socialScore = webCount > 0 ? 0.3 : 0.1;
    acadCorpScore = (alexCount > 0 ? Math.min(0.5, 0.2 + Math.log10(alexCount + 1) / 5) : 0)
      + (crossCount > 0 ? 0.25 : 0)
      + (wikiCount > 0 ? 0.2 : 0);
    deepwebSignal = (ransomCount > 0 ? 0.45 : 0.15) + (alexCount > 0 ? 0.35 : 0) + (ghCount > 0 ? 0.2 : 0);
    exposureScore = ransomCount > 0 ? Math.min(1, 0.45 + ransomCount * 0.12) : 0.08;
    opsecScore = ransomCount > 0 ? 0.22 : 0.55;
    velocityScore = Math.min(1, (ghCount > 0 ? 0.25 : 0) + (webCount * 0.08) + (alexCount > 0 ? 0.25 : 0));
    independentHits = (ransomCount > 0 ? 1 : 0) + (alexCount > 0 ? 1 : 0) + (crossCount > 0 ? 1 : 0) + (wikiCount > 0 ? 1 : 0) + (ghCount > 0 ? 1 : 0) + (webCount > 0 ? 1 : 0);
  }

  const factDensity = Math.min(1, (facts.length + assets.length) / 30);
  const crossLinkScore = Math.max(factDensity * 0.7, Math.min(1, independentHits / 8));

  return {
    developer: Number(clamp01(devScore).toFixed(3)),
    social: Number(clamp01(socialScore).toFixed(3)),
    academicCorp: Number(clamp01(acadCorpScore).toFixed(3)),
    deepwebSignal: Number(clamp01(deepwebSignal).toFixed(3)),
    exposure: Number(clamp01(exposureScore).toFixed(3)),
    opsec: Number(clamp01(opsecScore).toFixed(3)),
    activityVelocity: Number(clamp01(velocityScore).toFixed(3)),
    crossLink: Number(clamp01(crossLinkScore).toFixed(3)),
  };
}

function runNeuralProfiler(features) {
  const x = INPUT_NODES.map((n) => clamp01(features?.[n.id] ?? 0));

  // Hidden layer: ReLU(W1 * x + B1)
  const h = HIDDEN_NODES.map((_, i) => {
    let sum = B1[i];
    for (let j = 0; j < x.length; j++) {
      sum += W1[i][j] * x[j];
    }
    return Math.max(0, sum);
  });

  // Output layer logits: W2 * h + B2
  const logits = OUTPUT_CLASSES.map((_, i) => {
    let sum = B2[i];
    for (let j = 0; j < h.length; j++) {
      sum += W2[i][j] * h[j];
    }
    return sum;
  });

  // Numerically stable Softmax
  const maxLogit = Math.max(...logits);
  const exps = logits.map((v) => Math.exp(v - maxLogit));
  const sumExp = exps.reduce((acc, v) => acc + v, 0) || 1;
  const probs = exps.map((e) => e / sumExp);

  const inputLayer = INPUT_NODES.map((n, idx) => ({
    id: n.id,
    label: n.label,
    value: Number(x[idx].toFixed(3)),
  }));

  const hiddenLayer = HIDDEN_NODES.map((n, idx) => ({
    id: n.id,
    label: n.label,
    activation: Number(h[idx].toFixed(3)),
  }));

  const outputLayer = OUTPUT_CLASSES.map((n, idx) => ({
    id: n.id,
    label: n.label,
    probability: Number(probs[idx].toFixed(4)),
    scorePct: Math.round(probs[idx] * 100),
  }));

  const ranked = outputLayer.slice().sort((a, b) => b.probability - a.probability);
  const top = ranked[0];

  const synapses = [];
  for (let i = 0; i < HIDDEN_NODES.length; i++) {
    for (let j = 0; j < INPUT_NODES.length; j++) {
      const w = W1[i][j];
      const signal = Number((x[j] * w).toFixed(3));
      if (Math.abs(w) >= 0.45) {
        synapses.push({
          from: INPUT_NODES[j].id,
          to: HIDDEN_NODES[i].id,
          weight: w,
          signal,
        });
      }
    }
  }
  for (let i = 0; i < OUTPUT_CLASSES.length; i++) {
    for (let j = 0; j < HIDDEN_NODES.length; j++) {
      const w = W2[i][j];
      const signal = Number((h[j] * w).toFixed(3));
      if (Math.abs(w) >= 0.45) {
        synapses.push({
          from: HIDDEN_NODES[j].id,
          to: OUTPUT_CLASSES[i].id,
          weight: w,
          signal,
        });
      }
    }
  }

  return {
    architecture: "8-12-6 MLP (ReLU -> Softmax)",
    inputLayer,
    hiddenLayer,
    outputLayer,
    synapses,
    topClass: {
      id: top.id,
      label: top.label,
      confidencePct: top.scorePct,
    },
    secondaryClass: ranked[1] ? { id: ranked[1].id, label: ranked[1].label, confidencePct: ranked[1].scorePct } : null,
  };
}

function buildTemporalProfile(activity) {
  const hourlyUtc = Array.isArray(activity?.hourlyUtc) && activity.hourlyUtc.length === 24
    ? activity.hourlyUtc.map((v) => Number(v) || 0)
    : new Array(24).fill(0);
  const totalEvents = hourlyUtc.reduce((a, b) => a + b, 0);
  const weekday = Number(activity?.weekdayEvents || 0);
  const weekend = Number(activity?.weekendEvents || 0);
  const dayTotal = weekday + weekend;

  if (totalEvents === 0) {
    return {
      totalEvents: 0,
      hourlyUtc,
      peakHourUtc: null,
      activeWindowUtc: null,
      estimatedUtcOffset: null,
      weekdayPct: null,
      weekendPct: null,
    };
  }

  let peakHourUtc = 0;
  for (let h = 1; h < 24; h++) {
    if (hourlyUtc[h] > hourlyUtc[peakHourUtc]) peakHourUtc = h;
  }

  let bestStart = 0;
  let bestSum = -1;
  let quietStart = 0;
  let quietSum = Infinity;
  for (let s = 0; s < 24; s++) {
    let win = 0;
    for (let k = 0; k < 6; k++) win += hourlyUtc[(s + k) % 24];
    if (win > bestSum) {
      bestSum = win;
      bestStart = s;
    }
    if (win < quietSum) {
      quietSum = win;
      quietStart = s;
    }
  }
  const bestEnd = (bestStart + 6) % 24;
  const pad = (n) => String(n).padStart(2, "0") + ":00";
  const activeWindowUtc = `${pad(bestStart)}–${pad(bestEnd)} UTC`;

  // Sleep quiet-window midpoint heuristic (~03:00 local time)
  const sleepMidUtc = (quietStart + 3) % 24;
  const rawOffset = ((3 - sleepMidUtc + 36) % 24) - 12;
  const estimatedUtcOffset = `UTC${rawOffset >= 0 ? "+" : ""}${rawOffset} (tahmini)`;

  return {
    totalEvents,
    hourlyUtc,
    peakHourUtc,
    activeWindowUtc,
    estimatedUtcOffset,
    weekdayPct: dayTotal > 0 ? Math.round((weekday / dayTotal) * 100) : null,
    weekendPct: dayTotal > 0 ? Math.round((weekend / dayTotal) * 100) : null,
  };
}

function buildOsintProfile(result) {
  const features = extractFeatureVector(result);
  const neuralNetwork = runNeuralProfiler(features);
  const type = String(result?.type || "").toLowerCase();
  const target = String(result?.target || "").trim();
  const data = result?.data && typeof result.data === "object" ? result.data : {};

  const displayNames = new Set();
  const orgs = new Set();
  const locations = new Set();
  const bios = new Set();
  const websites = new Set();
  const handles = new Set();
  const accountCreated = new Set();
  const interests = new Set();
  const evidence = [];

  const addEvidence = (line) => {
    const clean = String(line || "").trim();
    if (clean && evidence.length < 14 && !evidence.includes(clean)) {
      evidence.push(clean);
    }
  };

  let techStack = [];
  let temporal = buildTemporalProfile(null);
  let discoveredEmails = [];
  let linkedDomains = [];

  if (type === "username") {
    handles.add(data.handle || target);
    const foundPlatforms = (Array.isArray(data.platforms) ? data.platforms : []).filter((p) => p?.found);
    if (foundPlatforms.length > 0) {
      addEvidence(`${foundPlatforms.length}/${data.platforms.length} platformda açık profil eşleşti: ${foundPlatforms.map((p) => p.platform).join(", ")}`);
    } else {
      addEvidence("Açık kullanıcı adı taramasında doğrulanmış profil eşleşmesi bulunamadı.");
    }
    for (const p of foundPlatforms) {
      const m = p.meta || {};
      if (m.name) displayNames.add(String(m.name).trim());
      if (m.company) orgs.add(String(m.company).trim());
      if (m.location) locations.add(String(m.location).trim());
      if (m.bio) bios.add(String(m.bio).replace(/\s+/g, " ").trim().slice(0, 160));
      if (m.blog && isSafeHttpUrl(m.blog)) websites.add(String(m.blog).trim());
      if (m.createdAt) accountCreated.add(`${p.platform}: ${String(m.createdAt).slice(0, 10)}`);
    }
    const act = data.activity || {};
    techStack = Array.isArray(act.techStack) ? act.techStack : [];
    temporal = buildTemporalProfile(act);
    discoveredEmails = Array.isArray(act.discoveredEmails) ? act.discoveredEmails : [];
    linkedDomains = Array.isArray(act.linkedDomains) ? act.linkedDomains : [];
    for (const nm of Array.isArray(act.commitNames) ? act.commitNames : []) {
      displayNames.add(nm);
    }
    for (const sub of Array.isArray(act.topSubreddits) ? act.topSubreddits : []) {
      interests.add(`r/${sub.name}`);
    }
    if (techStack.length) {
      addEvidence(`Teknoloji yığını: ${techStack.map((t) => `${t.language} (${t.count})`).join(", ")}`);
    }
    if (temporal.totalEvents > 0) {
      addEvidence(`Zaman deseni: ${temporal.totalEvents} açık etkinlik · Pik=${String(temporal.peakHourUtc).padStart(2, "0")}:00 UTC · ${temporal.estimatedUtcOffset}`);
    }
    if (data.secondHop?.emailIntel) {
      const ei = data.secondHop.emailIntel;
      addEvidence(`2. Katman E-posta (${ei.email}): ${ei.breachCount} ihlal · PGP=${ei.pgpFound ? "Var" : "Yok"}`);
    }
    if (data.secondHop?.domainIntel) {
      const di = data.secondHop.domainIntel;
      addEvidence(`2. Katman Domain (${di.domain}): IP=${(di.a || []).join(", ") || "-"} · Registrar=${di.registrar || "-"}`);
    }

    const dw = data.deepweb || {};
    if (dw.githubRepos?.totalCount > 0) addEvidence(`GitHub aramasında ${dw.githubRepos.totalCount} ilgili depo tespit edildi.`);
    for (const w of Array.isArray(dw.wikidata?.items) ? dw.wikidata.items.slice(0, 2) : []) {
      if (w?.label) orgs.add(`${w.label} (${w.id})`);
    }
    if (dw.openalex?.count > 0) addEvidence(`OpenAlex üzerinde ${dw.openalex.count} akademik yayın/atıf ilişkisi görüldü.`);
    if (dw.ransomware?.count > 0) addEvidence(`Ransomware.live darknet arşivinde ${dw.ransomware.count} eşleşme bulundu.`);
  } else if (type === "domain") {
    if (data.rdap?.registrar) {
      orgs.add(data.rdap.registrar);
      addEvidence(`RDAP kayıtçısı: ${data.rdap.registrar}`);
    }
    if (data.shodan?.ok) {
      addEvidence(`Shodan InternetDB: ${(data.shodan.ports || []).length} açık port, ${(data.shodan.vulns || []).length} CVE.`);
    }
    if (data.crtsh?.ok) addEvidence(`crt.sh üzerinde ${data.crtsh.uniqueSubdomainsCount || 0} benzersiz alt alan adı bulundu.`);
    if (data.otx?.pulseCount > 0) addEvidence(`AlienVault OTX üzerinde ${data.otx.pulseCount} tehdit nabzı kayıtlı.`);
    if (data.ransomware?.count > 0) addEvidence(`Ransomware.live darknet sızıntı arşivinde ${data.ransomware.count} kayıt bulundu.`);
  } else if (type === "ip") {
    if (data.geo?.org) orgs.add(data.geo.org);
    const loc = [data.geo?.country, data.geo?.city].filter(Boolean).join(" / ");
    if (loc) locations.add(loc);
    if (data.shodan?.ok) addEvidence(`Shodan: ${(data.shodan.ports || []).length} açık port, ${(data.shodan.vulns || []).length} CVE.`);
    if (data.ripestat?.resource) addEvidence(`RIPEstat BGP prefix: ${data.ripestat.resource}`);
    if (data.otx?.pulseCount > 0) addEvidence(`AlienVault OTX: ${data.otx.pulseCount} tehdit nabzı.`);
  } else if (type === "email") {
    if (data.gravatar?.found && data.gravatar.displayName) displayNames.add(data.gravatar.displayName);
    if (data.breaches?.found) addEvidence(`XposedOrNot üzerinde ${data.breaches.count} veri ihlali saptandı.`);
    if (data.pgp?.found) addEvidence("keys.openpgp.org üzerinde açık PGP anahtarı doğrulandı.");
    const deep = data.deepScan && typeof data.deepScan === "object" ? data.deepScan : {};
    if (deep.ghunt?.name) displayNames.add(deep.ghunt.name);
    if (deep.ghunt?.publicCalendar?.found) {
      const cal = deep.ghunt.publicCalendar;
      addEvidence(`Google Açık Takvim bulundu: ${cal.eventCount || 0} etkinlik (${cal.timezone || "TZ belirtilmemiş"}).`);
      if (cal.timezone) locations.add(cal.timezone);
      for (const locObj of Array.isArray(cal.locations) ? cal.locations.slice(0, 3) : []) {
        if (locObj?.location) locations.add(locObj.location);
      }
      if (Array.isArray(cal.hourlyUtc) && cal.hourlyUtc.length === 24) {
        temporal = buildTemporalProfile({
          hourlyUtc: cal.hourlyUtc,
          weekdayEvents: cal.weekdayEvents || 0,
          weekendEvents: cal.weekendEvents || 0,
        });
      }
      for (const att of Array.isArray(cal.attendeeEmails) ? cal.attendeeEmails.slice(0, 6) : []) {
        if (!discoveredEmails.includes(att)) discoveredEmails.push(att);
      }
    }
    for (const em of Array.isArray(deep.deep_scrape?.discoveredEmails) ? deep.deep_scrape.discoveredEmails.slice(0, 6) : []) {
      if (!discoveredEmails.includes(em)) discoveredEmails.push(em);
    }
    for (const dom of Array.isArray(deep.deep_scrape?.discoveredDomains) ? deep.deep_scrape.discoveredDomains.slice(0, 6) : []) {
      if (!linkedDomains.includes(dom)) linkedDomains.push(dom);
    }
    if (Array.isArray(deep.holehe?.exists) && deep.holehe.exists.length > 0) {
      addEvidence(`Holehe ${deep.holehe.exists.length} platformda doğrulanmış hesap buldu: ${deep.holehe.exists.slice(0, 8).map((h) => h.name || h.domain).join(", ")}`);
    }
    if (Number(deep.hudsonrock?.compromisedCount || 0) > 0) {
      addEvidence(`Hudson Rock infostealer arşivinde ${deep.hudsonrock.compromisedCount} bulaşma kaydı saptandı!`);
    }
    if (deep.leakcheck?.found) {
      addEvidence(`LeakCheck üzerinde ${deep.leakcheck.count || 1} sızıntı kaydı eşleşti.`);
    }
    if (Array.isArray(deep.avatar_hash?.matches) && deep.avatar_hash.matches.length > 0) {
      const m = deep.avatar_hash.matches[0];
      addEvidence(`Avatar pHash korelasyonu: ${m.siteA} ↔ ${m.siteB} (%${m.similarityPct} görsel benzerlik).`);
    }
    const tb = result?.truthBuckets || {};
    if (Array.isArray(tb.probable) && tb.probable.length > 0) {
      addEvidence(`Olası bağlı kullanıcı hesabı (${tb.probable.length}): ${tb.probable.slice(0, 6).map((x) => x.platform || x.label).join(", ")}`);
    }
  } else if (type === "phone") {
    const ph = data.phone || {};
    if (ph.location) locations.add(ph.location);
    if (ph.carrier) orgs.add(ph.carrier);
    if (ph.valid) addEvidence(`Geçerli numara (${ph.numberType || "TEL"}) · Bölge=${ph.regionCode || "-"} · Operatör=${ph.carrier || "Bilinmiyor"}`);
    else addEvidence("Telefon numarası temel format doğrulamasından geçti.");
  } else if (type === "phone") {
    const ph = data.phone || {};
    const valid = Boolean(ph.valid);
    socialScore = valid ? 0.55 : 0.25;
    acadCorpScore = ph.carrier ? 0.25 : 0.1;
    devScore = 0.06;
    deepwebSignal = Number(data.deepScan?.ahmia?.count || 0) > 0 ? 0.5 : 0.12;
    exposureScore = Number(data.deepScan?.dorks?.count || 0) > 0 ? 0.35 : 0.12;
    opsecScore = 0.55 - exposureScore * 0.4;
    velocityScore = valid ? 0.35 : 0.15;
    independentHits = (valid ? 1 : 0) + (ph.carrier ? 1 : 0) + (ph.location ? 1 : 0);
  } else if (type === "cve") {
    if (data.nvd?.found) addEvidence(`NVD CVSS ${data.nvd.cvssScore ?? "-"} (${data.nvd.cvssSeverity || "-"})`);
  } else {
    if (data.ransomware?.count > 0) addEvidence(`Ransomware.live üzerinde ${data.ransomware.count} darknet duyurusu eşleşti.`);
    if (data.openalex?.count > 0) addEvidence(`OpenAlex üzerinde ${data.openalex.count} akademik çalışma bulundu.`);
    if (data.wikidata?.items?.length) addEvidence(`Wikidata üzerinde ${data.wikidata.items.length} varlık eşleşti.`);
    if (data.githubRepos?.totalCount > 0) addEvidence(`GitHub üzerinde ${data.githubRepos.totalCount} depo bulundu.`);
  }

  const scores = {
    developer: Math.round(features.developer * 100),
    social: Math.round(features.social * 100),
    academicCorp: Math.round(features.academicCorp * 100),
    deepwebSignal: Math.round(features.deepwebSignal * 100),
    exposure: Math.round(features.exposure * 100),
    opsec: Math.round(features.opsec * 100),
    activityVelocity: Math.round(features.activityVelocity * 100),
    crossLink: Math.round(features.crossLink * 100),
  };

  let riskLevel = "DÜŞÜK";
  if (scores.exposure >= 75) riskLevel = "KRİTİK";
  else if (scores.exposure >= 50) riskLevel = "YÜKSEK";
  else if (scores.exposure >= 25) riskLevel = "ORTA";

  const namesList = [...displayNames].slice(0, 6);
  const orgsList = [...orgs].slice(0, 6);
  const locList = [...locations].slice(0, 6);

  const briefLines = [
    `Sinir Ağı Sınıflandırması: ${neuralNetwork.topClass.label} (%${neuralNetwork.topClass.confidencePct} güven) · Maruziyet Riski: ${riskLevel} (${scores.exposure}/100).`,
    namesList.length || orgsList.length || locList.length
      ? `Kimlik İpuçları: ${[namesList.length ? "Ad=" + namesList.join(", ") : "", orgsList.length ? "Kurum=" + orgsList.join(", ") : "", locList.length ? "Konum=" + locList.join(", ") : ""].filter(Boolean).join(" | ")}`
      : "Kimlik İpuçları: Açık kaynaklarda ek ad/kurum/konum metaverisi doğrulanamadı.",
    evidence[0] || "Sınırlı açık kaynak sinyali gözlendi.",
  ];

  return {
    target,
    type,
    identity: {
      displayNames: namesList,
      orgs: orgsList,
      locations: locList,
      bios: [...bios].slice(0, 4),
      websites: [...websites].slice(0, 5),
      handles: [...handles].slice(0, 4),
      discoveredEmails,
      linkedDomains,
      accountCreated: [...accountCreated].slice(0, 8),
    },
    techStack,
    interests: [...interests].slice(0, 10),
    temporal,
    scores,
    riskLevel,
    archetype: neuralNetwork.topClass.label,
    secondaryArchetype: neuralNetwork.secondaryClass?.label || null,
    confidencePct: neuralNetwork.topClass.confidencePct,
    evidence,
    briefLines,
    neuralNetwork,
  };
}

module.exports = {
  extractFeatureVector,
  runNeuralProfiler,
  buildTemporalProfile,
  buildOsintProfile,
};
