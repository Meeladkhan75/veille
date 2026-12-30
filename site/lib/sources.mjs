// Toutes les sources en ligne et leur rythme d'interrogation.
import { gunzipSync } from '../shim.js';
import * as A from './analyse.mjs';
import { FLUX_OUTILS, OUTILS } from './outils.mjs';
import { parcBulletin } from './parc.mjs';

const MIN = 60, H = 3600, JOUR = 864e5;
const UA = 'Mozilla/5.0 (compatible; VeilleSOC/1.0)';
const pause = ms => new Promise(r => setTimeout(r, ms));

const flux = (id, nom, genre, url, chaque = 10 * MIN, o = {}) => ({ id, nom, genre, url, chaque, ...o, async collecter(k) { const r = await k.http(url); return r && k.bulletins(this, (o.lire ?? A.lireFlux)(await r.text())); } });
const recent = x => !(new Date(x.date) < Date.now() - 60 * JOUR); // certains flux publient des années d'archives
const secu = x => /vulnerab|security|CVE-/i.test(x.titre);

const cyber = x => recent(x) && /cyber|pirat|faille|vulnérab|fuite|ransom|rançon|phishing|hameçon|malware|logiciels? malveillant|données (personnelles|volées|exposées)|anssi|nis ?2|\bdora\b|cve-|zero-day|hacke|intrusion/i.test(x.titre) && !/€|% de|cyberghost|black friday/i.test(x.titre); // médias généralistes

const SUJET = /cyber|secur|sécurité informatique|vulnerab|malware|ransom|phishing|hack|breach|exploit|CVE-|mots? de passe|arnaque/i;
const PROMO = /€|sponso|black friday|bons? plans?|promo|-\d+ ?%|meilleurs? vpn/i;

/** Source ajoutée depuis l'application : { id, nom, url, genre, cyber }. L'adresse peut être un flux, un site ou un article ; le flux est alors cherché, puis retenu. */
const estFlux = t => /<(rss|feed|rdf:RDF)[\s>]/i.test(t.slice(0, 3000));
export function fluxDansPage(html, base) {
  return [...html.matchAll(/<link\b[^>]*>/gi)].map(x => x[0]).filter(x => /application\/(rss|atom)\+xml/i.test(x)).flatMap(x => { try { const u = new URL(x.match(/href=["']([^"']+)/i)[1].replaceAll('&amp;', '&'), base).href; return /comment/i.test(x) ? [] : [u]; } catch { return []; } });
}
const perso = s => ({ id: s.id, nom: s.nom, genre: s.genre, url: s.url, chaque: 20 * MIN, filtre: x => recent(x) && (!s.cyber || SUJET.test(`${x.titre} ${x.categorie}`) || A.estAttaque(x.titre) || cyber(x)) && !PROMO.test(x.titre),
  async collecter(k) {
    const lire = async u => { const r = await k.brut(u, { delai: 20e3 }); return { u: r.url || u, t: await r.text() }; }, garde = k.curseur(s.id);
    if (garde) { const { t } = await lire(garde); if (estFlux(t)) return k.bulletins(this, A.lireFlux(t)); }
    let refus = null; const page = await lire(s.url).catch(e => { refus = e; return { u: s.url, t: '' }; }); let bon = estFlux(page.t) ? page : null;
    if (!bon) for (const u of [...new Set([...fluxDansPage(page.t, page.u), ...['/feed', '/rss', '/rss.xml', '/feed.xml'].map(x => new URL(x, page.u).href)])].slice(0, 8)) try { const e = await lire(u); if (estFlux(e.t) && A.lireFlux(e.t).length) { bon = { ...e, u }; break; } } catch { /* adresse suivante */ }
    if (!bon) throw refus ?? new Error('Aucun flux RSS trouvé sur ce site');
    k.curseur(s.id, bon.u); return k.bulletins(this, A.lireFlux(bon.t));
  } });
/** Remplace les sources ajoutées par cette liste. */
export function definirPerso(l) { for (let i = SOURCES.length; i--;) if (SOURCES[i].id.startsWith('perso-')) SOURCES.splice(i, 1); SOURCES.push(...(l ?? []).map(perso)); }

/** Flux dont les CVE sont dans un fichier JSON à part : lu une fois par avis, 20 au plus par passage. */
const avis = (id, nom, url, chaque, json, o = {}) => ({ id, nom, genre: 'cert', url, chaque, ...o, async collecter(k) {
  const l = A.lireFlux(await (await k.brut(url)).text()), a = l.filter(x => (!o.filtre || o.filtre(x)) && !x.cves.length && !k.cvesConnues(x.url).length).slice(0, 20); let i = 0;
  await Promise.all(Array.from({ length: 4 }, async () => { while (i < a.length) { const x = a[i++], u = json(x.url); if (!u) continue; try { x.cves = A.cvesDe(await (await k.brut(u, { delai: 15e3 })).text()).slice(0, 400); } catch { /* on réessaiera au prochain passage */ } } }));
  return k.bulletins(this, l);
} });

const SYSTEMES = ['windows', 'windows-server', 'msexchange', 'macos', 'ios', 'linux', 'ubuntu', 'debian', 'rhel', 'esxi'];
export const SOURCES = [
  // ---- Référentiels CVE ----
  { id: 'cveorg', nom: 'CVE.org (publications en direct)', genre: 'cve', chaque: 60, url: 'https://www.cve.org/',
    async collecter(k) {
      const r = await k.http('https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/delta.json'); if (!r) return;
      const d = await r.json(), l = [...(d.new ?? []), ...(d.updated ?? [])].slice(0, 600);
      let n = 0;
      for (let i = 0; i < l.length; i += 8) {
        const lot = await Promise.all(l.slice(i, i + 8).map(async x => { try { return await (await k.brut(x.githubLink)).json(); } catch { return null; } }));
        n += k.cves(lot.filter(Boolean).map(A.deCveOrg), this);
      }
      return n;
    } },
  { id: 'kev', nom: 'CISA KEV (failles exploitées)', genre: 'cve', chaque: 5 * MIN, url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
    async collecter(k) {
      const r = await k.http('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'); if (!r) return;
      return k.cves((await r.json()).vulnerabilities.map(v => ({ id: v.cveID, titre: v.vulnerabilityName, description: v.shortDescription, produits: `${v.vendorProject} ${v.product}`,
        kev_date: v.dateAdded, kev_echeance: v.dueDate, kev_action: v.requiredAction, kev_ransom: v.knownRansomwareCampaignUse === 'Known' ? 1 : 0, vu: new Date(v.dateAdded).toISOString(), complement: true })), this, true);
    } },
  { id: 'nvd', nom: 'NVD (scores et détails)', genre: 'cve', chaque: 10 * MIN, url: 'https://nvd.nist.gov/', delai: 30 * MIN,
    async collecter(k) {
      const fin = new Date(), cur = k.curseur(this.id), iso = d => d.toISOString().replace('Z', '');
      const page = async p => {
        let n = 0, i = 0, total = 1;
        while (i < total) {
          const cle = k.cle('nvd');
          const r = await k.brut(`https://services.nvd.nist.gov/rest/json/cves/2.0?${p}&resultsPerPage=2000&startIndex=${i}`, { headers: cle ? { apiKey: cle } : {}, delai: 120e3 });
          const j = await r.json();
          total = j.totalResults; i += j.resultsPerPage || 2000; n += k.cves(j.vulnerabilities.map(A.deNvd), this);
          k.etape(this, `${Math.min(i, total)} / ${total} CVE`);
          await pause(cle ? 800 : 6500); // limite publique du NVD : 5 requêtes / 30 s
        }
        return n;
      };
      let n = 0;
      if (!cur) { n += await page(`pubStartDate=${iso(new Date(fin - 30 * JOUR))}&pubEndDate=${iso(fin)}`); n += await page('hasKev'); }
      else for (let a = new Date(new Date(cur) - 10 * 60e3); a < fin; a = new Date(+a + 100 * JOUR)) // fenêtre maximale : 120 jours
        n += await page(`lastModStartDate=${iso(a)}&lastModEndDate=${iso(new Date(Math.min(fin, +a + 100 * JOUR)))}`);
      k.curseur(this.id, fin.toISOString());
      if (!cur) k.relancer('epss'); // complète les CVE qui viennent d'arriver
      return n;
    } },
  { id: 'epss', nom: 'EPSS (probabilité d’exploitation)', genre: 'cve', chaque: 6 * H, premier: 15, url: 'https://www.first.org/epss/',
    async collecter(k) {
      const r = await k.brut('https://epss.empiricalsecurity.com/epss_scores-current.csv.gz');
      const b = Buffer.from(await r.arrayBuffer());
      return k.epss((b[0] === 0x1f ? gunzipSync(b) : b).toString());
    } },
  // ---- CERT ----
  flux('certfr-alerte', 'CERT-FR alertes', 'cert', 'https://cert.cyber.gouv.fr/alerte/feed/', 5 * MIN, { gravite: 'alerte' }),
  avis('certfr-avis', 'CERT-FR avis', 'https://cert.cyber.gouv.fr/avis/feed/', 5 * MIN, u => u.replace(/\/?$/, '/json/')),
  flux('cisa', 'CISA avis', 'cert', 'https://www.cisa.gov/cybersecurity-advisories/all.xml', 15 * MIN),
  flux('certeu', 'CERT-EU', 'cert', 'https://cert.europa.eu/publications/security-advisories-rss', 15 * MIN),
  flux('cert-ca', 'CERT Canada', 'cert', 'https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=fr', 30 * MIN, { filtre: recent }),
  avis('cert-de', 'CERT-Bund (Allemagne)', 'https://wid.cert-bund.de/content/public/securityAdvisory/rss', 30 * MIN, u => { const m = u.match(/WID-SEC-(\d{4})-(\d+)/); return m && `https://wid.cert-bund.de/.well-known/csaf/white/${m[1]}/wid-sec-w-${m[1]}-${m[2]}.json`; }, { filtre: x => recent(x) && /\[(hoch|kritisch)\]/i.test(x.titre) }),
  flux('cert-nl', 'NCSC Pays-Bas', 'cert', 'https://advisories.ncsc.nl/rss/advisories', 30 * MIN, { filtre: recent }),
  flux('cert-es', 'INCIBE (Espagne)', 'cert', 'https://www.incibe.es/incibe-cert/alerta-temprana/avisos/feed', 30 * MIN, { filtre: recent }),
  flux('cert-it', 'ACN (Italie)', 'cert', 'https://www.acn.gov.it/portale/feedrss/-/journal/rss/20119/723192', 30 * MIN, { filtre: recent }),
  flux('cert-pl', 'CERT Polska (Pologne)', 'cert', 'https://cert.pl/en/rss.xml', H, { filtre: recent }),
  flux('cert-at', 'CERT.at (Autriche)', 'cert', 'https://www.cert.at/cert-at.de.warnings.rss_2.0.xml', H, { filtre: recent }),
  flux('cert-jp', 'JPCERT (Japon)', 'cert', 'https://www.jpcert.or.jp/english/rss/jpcert-en.rdf', H, { filtre: recent }),
  flux('cert-au', 'ACSC (Australie)', 'cert', 'https://www.cyber.gov.au/rss/alerts', H, { filtre: recent }),
  // ---- Éditeurs : flux officiels ----
  { id: 'msrc', nom: 'Microsoft (MSRC)', genre: 'bulletin', chaque: 10 * MIN, url: 'https://msrc.microsoft.com/update-guide',
    async collecter(k) {
      const h = { accept: 'application/json' };
      const l = (await (await k.brut('https://api.msrc.microsoft.com/cvrf/v3.0/updates', { headers: h })).json()).value;
      l.sort((a, b) => (a.InitialReleaseDate < b.InitialReleaseDate ? 1 : -1));
      const vus = JSON.parse(k.curseur(this.id) ?? '{}'); let n = 0;
      for (const d of l.slice(0, 3)) {
        const etat = d.CurrentReleaseDate + '#3'; if (vus[d.ID] === etat) continue; // le « #3 » fait relire les mois déjà lus quand la lecture change
        const v = A.deCvrf(await (await k.brut(d.CvrfUrl, { headers: h, delai: 120e3 })).json());
        const premier = !vus[d.ID];
        k.cves(v.filter(x => /^CVE-/.test(x.id)).map(x => ({ id: x.id, titre: x.titre, produits: x.produits, cvss: x.cvss, cvss_rang: x.cvss ? 2 : 0, cvss_src: `v${x.vecteur?.match(/CVSS:([\d.]+)/)?.[1] ?? '3.1'} · Microsoft`, vecteur: x.vecteur, ms_exploite: x.exploite ? 1 : 0,
          ms: JSON.stringify({ gravite: x.gravite, divulgue: x.divulgue, kbs: x.kbs, ...(x.avis && { avis: x.avis }), ...(x.sans && { sans: true }), ...(x.mesures && { mesures: x.mesures }) }), vu: new Date((x.avis && x.revision) || d.InitialReleaseDate).toISOString(), ...(x.avis && { publie: new Date(x.revision ?? d.InitialReleaseDate).toISOString() }) })), this, true);
        n += k.bulletins(this, v.filter(x => x.exploite || x.avis || x.gravite === 'Critical').map(x => ({ titre: `${x.avis ?? x.id} ${x.titre}`, url: `https://msrc.microsoft.com/update-guide/vulnerability/${x.avis ?? x.id}`,
          date: x.revision ?? d.InitialReleaseDate, gravite: x.exploite ? 'exploitée' : x.avis ? 'avis' : 'critique', resume: x.kbs.length ? 'Correctifs : ' + x.kbs.slice(0, 8).map(q => q.kb).join(', ') : x.sans ? `Sans correctif pour l’instant : Microsoft propose des mesures provisoires. Produits : ${x.produits.replaceAll('microsoft ', '').slice(0, 300)}` : '', cves: /^CVE-/.test(x.id) ? [x.id] : [] })), premier);
        vus[d.ID] = etat; k.curseur(this.id, JSON.stringify(vus));
      }
      return n;
    } },
  flux('cisco', 'Cisco', 'bulletin', 'https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml'),
  flux('fortinet', 'Fortinet', 'bulletin', 'https://filestore.fortinet.com/fortiguard/rss/ir.xml'),
  flux('paloalto', 'Palo Alto Networks', 'bulletin', 'https://security.paloaltonetworks.com/rss.xml'),
  flux('sonicwall', 'SonicWall', 'bulletin', 'https://psirtapi.global.sonicwall.com/api/v1/vulnsummary/?srch=&vulnerable_products=&ord=-advisory_id', 15 * MIN, {
    lire: t => JSON.parse(t).slice(0, 80).map(x => ({ titre: `${x.advisory_id} : ${x.title}`, url: `https://psirt.global.sonicwall.com/vuln-detail/${x.advisory_id}`, date: x.last_updated_when ?? x.published_when, gravite: x.impact, resume: A.texte(x.summary).slice(0, 1200), cves: A.cvesDe(x.cve) })) }),
  flux('ivanti', 'Ivanti', 'bulletin', 'https://www.ivanti.com/blog/topics/security-advisory/rss'),
  { id: 'broadcom', nom: 'VMware / Broadcom', genre: 'bulletin', chaque: 15 * MIN, url: 'https://support.broadcom.com/web/ecx/security-advisory',
    async collecter(k) {
      const r = await k.brut('https://support.broadcom.com/web/ecx/security-advisory/-/securityadvisory/getSecurityAdvisoryList', { method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ pageNumber: 0, pageSize: 40, searchVal: '', segment: 'VC', sortInfo: { column: '', order: '' } }) });
      return k.bulletins(this, (await r.json()).data.list.map(x => ({ titre: x.title, url: A.lienSur(x.notificationUrl), date: x.updated ?? x.published, gravite: x.severity?.toLowerCase(), resume: 'Produits : ' + x.supportProducts, cves: A.cvesDe(x.affectedCve) })));
    } },
  flux('apple', 'Apple', 'bulletin', 'https://support.apple.com/en-us/100100', 15 * MIN, { lire: h => A.lireApple(h).slice(0, 60) }),
  flux('chrome', 'Google Chrome', 'bulletin', 'https://chromereleases.googleblog.com/feeds/posts/default?alt=rss', 15 * MIN, { filtre: x => /stable/i.test(x.titre) || x.cves.length }),
  flux('mozilla', 'Mozilla', 'bulletin', 'https://www.mozilla.org/en-US/security/advisories/', 15 * MIN, { lire: h => A.lireMozilla(h).slice(0, 60) }),
  flux('splunk', 'Splunk', 'bulletin', 'https://advisory.splunk.com/feed.xml'),
  flux('elastic', 'Elastic', 'bulletin', 'https://discuss.elastic.co/c/announcements/security-announcements/31.rss', 15 * MIN),
  flux('gitlab', 'GitLab', 'bulletin', 'https://about.gitlab.com/security-releases.xml', 15 * MIN),
  flux('oracle', 'Oracle', 'bulletin', 'https://www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml', 30 * MIN),
  flux('veeam', 'Veeam', 'bulletin', 'https://www.veeam.com/kb_rss.xml', 30 * MIN, { filtre: secu }),
  flux('redhat', 'Red Hat', 'bulletin', 'https://access.redhat.com/hydra/rest/securitydata/csaf.json?per_page=100', 15 * MIN, {
    lire: t => JSON.parse(t).filter(x => /critical|important/.test(x.severity)).map(x => ({ titre: `${x.RHSA} : ${[...new Set((x.released_packages ?? []).map(p => p.split('/').at(-1).split(/[@:]|-\d/)[0]))].slice(0, 3).join(', ') || 'mise à jour de sécurité'}`,
      url: `https://access.redhat.com/errata/${x.RHSA}`, date: x.released_on, gravite: x.severity, resume: '', cves: x.CVEs ?? [] })) }),
  flux('ubuntu', 'Ubuntu', 'bulletin', 'https://ubuntu.com/security/notices/rss.xml', 15 * MIN),
  flux('debian', 'Debian', 'bulletin', 'https://www.debian.org/security/dsa', 15 * MIN),
  flux('jenkins', 'Jenkins', 'bulletin', 'https://www.jenkins.io/security/advisories/rss.xml', 30 * MIN),
  flux('node', 'Node.js', 'bulletin', 'https://nodejs.org/en/feed/vulnerability.xml', 30 * MIN),
  flux('siemens', 'Siemens', 'bulletin', 'https://cert-portal.siemens.com/productcert/rss/advisories.atom', H),
  flux('zdi', 'Zero Day Initiative', 'bulletin', 'https://www.zerodayinitiative.com/rss/published/', 30 * MIN),
  { id: 'ghsa', nom: 'GitHub Advisories', genre: 'bulletin', chaque: 10 * MIN, url: 'https://github.com/advisories',
    async collecter(k) {
      const jeton = globalThis.process?.env?.GITHUB_TOKEN, r = await k.http('https://api.github.com/advisories?per_page=100&type=reviewed&sort=updated', jeton ? { headers: { authorization: 'Bearer ' + jeton } } : {}); if (!r) return;
      return k.bulletins(this, (await r.json()).filter(x => /high|critical/.test(x.severity)).map(x => ({ titre: x.summary, url: x.html_url, date: x.published_at, gravite: x.severity,
        resume: [...new Set((x.vulnerabilities ?? []).map(v => `${v.package?.ecosystem} ${v.package?.name}${v.first_patched_version ? ' → ' + v.first_patched_version : ''}`))].slice(0, 5).join(' · '), cves: x.cve_id ? [x.cve_id] : [] })));
    } },
  // ---- Actualités et recherche ----
  flux('bleeping', 'BleepingComputer', 'actu', 'https://www.bleepingcomputer.com/feed/', 5 * MIN),
  flux('thn', 'The Hacker News', 'actu', 'https://feeds.feedburner.com/TheHackersNews', 5 * MIN),
  flux('securityweek', 'SecurityWeek', 'actu', 'https://www.securityweek.com/feed/', 5 * MIN),
  flux('record', 'The Record', 'actu', 'https://therecord.media/feed', 5 * MIN),
  flux('zataz', 'ZATAZ', 'actu', 'https://www.zataz.com/feed/', 10 * MIN),
  flux('sans', 'SANS ISC', 'actu', 'https://isc.sans.edu/rssfeed.xml', 15 * MIN),
  flux('msblog', 'Microsoft Security', 'actu', 'https://www.microsoft.com/en-us/security/blog/feed/', 30 * MIN),
  flux('unit42', 'Unit 42', 'actu', 'https://unit42.paloaltonetworks.com/feed/', 30 * MIN),
  flux('sentinellabs', 'SentinelLabs', 'actu', 'https://www.sentinelone.com/labs/feed/', 30 * MIN),
  flux('darkreading', 'Dark Reading', 'actu', 'https://www.darkreading.com/rss.xml', 15 * MIN, { filtre: recent }),
  flux('krebs', 'Krebs on Security', 'actu', 'https://krebsonsecurity.com/feed/', 15 * MIN, { filtre: recent }),
  flux('cyberscoop', 'CyberScoop', 'actu', 'https://cyberscoop.com/feed/', 15 * MIN, { filtre: recent }),
  flux('helpnet', 'Help Net Security', 'actu', 'https://www.helpnetsecurity.com/feed/', 15 * MIN, { filtre: recent }),
  flux('register', 'The Register', 'actu', 'https://www.theregister.com/security/headlines.atom', 15 * MIN, { filtre: recent }),
  flux('infosec', 'Infosecurity Magazine', 'actu', 'https://www.infosecurity-magazine.com/rss/news/', 15 * MIN, { filtre: recent }),
  flux('secaffairs', 'Security Affairs', 'actu', 'https://securityaffairs.com/feed', 15 * MIN, { filtre: recent }),
  flux('databreaches', 'DataBreaches', 'actu', 'https://www.databreaches.net/feed/', 15 * MIN, { filtre: recent }),
  flux('lmi', 'Le Monde Informatique', 'actu', 'https://www.lemondeinformatique.fr/flux-rss/thematique/securite/rss.xml', 15 * MIN, { filtre: recent }),
  flux('undernews', 'UnderNews', 'actu', 'https://www.undernews.fr/feed', 15 * MIN, { filtre: recent }),
  flux('presse-fr', 'Presse française', 'actu', 'https://news.google.com/rss/search?q=' + encodeURIComponent('cyberattaque OR "fuite de données" OR "piratage informatique" when:4d') + '&hl=fr&gl=FR&ceid=FR:fr', 20 * MIN, { lire: t => A.regrouper(A.lireFlux(t)) }),
  flux('fuites-fr', 'Bonjour la fuite', 'actu', 'https://bonjourlafuite.eu.org/feed.xml', 30 * MIN, { lire: t => A.lireFlux(t).map(x => ({ ...x, resume: `${/🟢/u.test(x.titre) ? 'Fuite confirmée' : /🟠/u.test(x.titre) ? 'Revendication crédible' : 'Revendication peu fiable'}. Données : ${x.resume}`, titre: 'Fuite de données : ' + x.titre.replace(/^[^\p{L}\d]+/u, '') })) }),
  flux('itconnect', 'IT-Connect', 'actu', 'https://www.it-connect.fr/feed/', 20 * MIN, { filtre: cyber }),
  flux('next', 'Next', 'actu', 'https://next.ink/feed/', 20 * MIN, { filtre: cyber }),
  flux('silicon', 'Silicon', 'actu', 'https://www.silicon.fr/feed', 30 * MIN, { filtre: cyber }),
  flux('lemagit', 'LeMagIT', 'actu', 'https://www.lemagit.fr/rss/ContentSyndication.xml', 30 * MIN, { filtre: cyber }),
  flux('clubic', 'Clubic', 'actu', 'https://www.clubic.com/feed/news.rss', 20 * MIN, { filtre: cyber }),
  flux('numerama', 'Numerama', 'actu', 'https://www.numerama.com/cyberguerre/feed/', 30 * MIN, { filtre: cyber }),
  flux('frandroid', 'Frandroid (sécurité)', 'actu', 'https://www.frandroid.com/culture-tech/securite-applications/feed', 20 * MIN, { filtre: x => recent(x) && !PROMO.test(`${x.titre} ${x.categorie}`) }),
  flux('incyber', 'InCyber', 'actu', 'https://incyber.org/feed/', 30 * MIN, { filtre: recent }),
  flux('talos', 'Cisco Talos', 'actu', 'https://blog.talosintelligence.com/rss/', 15 * MIN, { filtre: recent }),
  flux('securelist', 'Securelist (Kaspersky)', 'actu', 'https://securelist.com/feed/', 15 * MIN, { filtre: recent }),
  flux('eset', 'WeLiveSecurity (ESET)', 'actu', 'https://www.welivesecurity.com/en/rss/feed/', 15 * MIN, { filtre: recent }),
  flux('checkpoint', 'Check Point Research', 'actu', 'https://research.checkpoint.com/feed/', 15 * MIN, { filtre: recent }),
  flux('rapid7', 'Rapid7', 'actu', 'https://www.rapid7.com/blog/rss/', 15 * MIN, { filtre: recent }),
  flux('huntress', 'Huntress', 'actu', 'https://www.huntress.com/blog/rss.xml', 15 * MIN, { filtre: recent }),
  // ---- Nouveautés des outils ----
  ...FLUX_OUTILS.map(x => flux(x.id, x.nom, 'outil', x.url, x.heures * H, x.garder ? { filtre: x.garder === 'recent' ? recent : y => new RegExp(x.garder, 'i').test(y.titre) } : {})),
  /* Dernières versions des produits du parc qui n'ont pas de flux de nouveautés. Le catalogue entier est lu, puis trié ici : le site ne sait pas ce qui est suivi. */
  { id: 'versions', nom: 'endoflife.date (nouvelles versions)', genre: 'outil', chaque: 6 * H, premier: 20, url: 'https://endoflife.date/',
    async collecter(k) {
      const jour = d => new Date(d).toLocaleDateString('fr-FR', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });
      const l = (await (await k.brut('https://endoflife.date/api/v1/products/full')).json()).result.filter(p => !SYSTEMES.includes(p.name)).flatMap(p => {
        const noms = parcBulletin(k.regles, { id: 'versions:', editeur: p.label, titre: '' })?.split('|') ?? []; if (!noms.some(n => !OUTILS[n]?.length)) return [];
        return p.releases.filter(r => r.latest?.date && Date.parse(r.latest.date) > Date.now() - 90 * JOUR).sort((a, b) => b.latest.date.localeCompare(a.latest.date)).slice(0, 6).map(r => {
          const u = A.lienSur(r.latest.link) || p.links.html;
          return { editeur: p.label, titre: `${p.label} ${r.latest.name} : nouvelle version`, url: `${u.split('#')[0]}#${encodeURIComponent(r.latest.name)}`, date: r.latest.date, cves: [],
            resume: `Dernière version de la branche ${r.label}, sortie le ${jour(r.latest.date)}.${typeof r.eolFrom === 'string' ? ` Support de sécurité de cette branche : ${r.isEol ? 'terminé depuis le' : 'jusqu’au'} ${jour(r.eolFrom)}.` : ''}` };
        });
      });
      return l.length ? k.bulletins(this, l) : 0;
    } },
  // ---- Dark web, IP malveillantes, fins de support ----
  { id: 'ransom-direct', nom: 'Ransomware.live (direct)', genre: 'victime', chaque: 5 * MIN, url: 'https://www.ransomware.live/',
    async collecter(k) {
      const r = await k.http('https://www.ransomware.live/rss.xml'); if (!r) return;
      return k.victimes(A.lireFlux(await r.text()).flatMap(x => { const m = x.titre.match(/([^\p{L}\p{N}]*)(.+?) has just published a new victim\s*:\s*(.+)$/u); return m ? [{ nom: m[3], groupe: m[2], pays: x.categorie, date: x.date, description: x.resume }] : []; }), this);
    } },
  { id: 'ransom-histo', nom: 'Ransomware.live (historique 90 j)', genre: 'victime', chaque: 6 * H, premier: 5, url: 'https://www.ransomware.live/',
    async collecter(k) {
      const r = await k.http('https://data.ransomware.live/victims.json', { delai: 180e3 }); if (!r) return;
      const lim = new Date(Date.now() - 90 * JOUR).toISOString();
      return k.victimes((await r.json()).filter(v => v.discovered > lim).map(v => ({ nom: v.post_title, groupe: v.group_name, pays: v.country, secteur: v.activity, date: v.discovered, description: v.description })), this, true);
    } },
  { id: 'feodo', nom: 'Feodo Tracker (IP de C2)', genre: 'ioc', chaque: H, url: 'https://feodotracker.abuse.ch/',
    async collecter(k) { const r = await k.http('https://feodotracker.abuse.ch/downloads/ipblocklist.json'); return r && k.c2(await r.json()); } },
  { id: 'eol', nom: 'endoflife.date (fins de support)', genre: 'systeme', chaque: 12 * H, url: 'https://endoflife.date/',
    async collecter(k) {
      const r = await Promise.all(SYSTEMES.map(async p => [p, (await (await k.brut(`https://endoflife.date/api/v1/products/${p}/`)).json()).result]));
      return k.finsSupport(r);
    } },
];

export async function requete(url, { delai = 60e3, headers = {}, ...o } = {}) {
  const r = await fetch(url, { ...o, headers: { 'user-agent': UA, ...headers }, signal: AbortSignal.timeout(delai) });
  if (!r.ok && r.status !== 304) {
    await r.body?.cancel();
    const e = new Error(`HTTP ${r.status}`), a = r.headers.get('retry-after');
    if (a) e.attendre = Math.min(86400, /^\d+$/.test(a) ? +a : Math.max(0, (new Date(a) - Date.now()) / 1000) || 0); // délai demandé par le site
    throw e;
  }
  return r;
}
