// Planifie les sources, enregistre ce qui arrive et prévient l'interface.
import { SOURCES, requete } from './sources.mjs';
import { dateIso, lireDate, cvesDe, annonceExploitation, estAttaque, cleVictime } from './analyse.mjs';
import { paysDe } from './pays.mjs';
import { natureDe } from './nature.mjs';

/** Un article = une ligne. Même adresse, ou même titre à 4 jours près : c'est le même article, le premier arrivé reste.
    Une source ajoutée à la main ne prend jamais la place d'une source commune : ceux qui ne la voient pas perdraient l'article. */
const adresse = u => String(u).replace(/^https?:\/\/(www\.)?/i, '').replace(/[?&](utm_[a-z]+|at_[a-z]+|xtor)=[^&]*/gi, '').replace(/\/$/, ''), cleTitre = t => String(t).toLowerCase().normalize('NFKD').replace(/[^\p{L}\p{N}]/gu, '');
const ajoutee = id => id.startsWith('perso-');
export class Uniques {
  constructor() { this.u = new Map(); this.t = new Map(); }
  chercher(b) { const c = cleTitre(b.titre); return this.u.get(adresse(b.url)) ?? (c.length < 20 ? undefined : this.t.get(c)?.find(x => Math.abs(Date.parse(x.date) - Date.parse(b.date)) < 4 * 864e5)); }
  poser(b) { const x = { id: b.id, date: b.date }, c = cleTitre(b.titre); this.u.set(adresse(b.url), x); if (!this.t.has(c)) this.t.set(c, []); this.t.get(c).push(x); }
  oter(id) { for (const [k, x] of this.u) if (x.id === id) this.u.delete(k); for (const [k, l] of this.t) this.t.set(k, l.filter(x => x.id !== id)); }
}
const effacer = (m, id) => { m.exec('DELETE FROM bulletin_cve WHERE bulletin=?', id); m.exec('DELETE FROM bulletin WHERE id=?', id); };

export class Collecteur {
  constructor(m, emettre, cle) {
    this.m = m; this.emettre = emettre; this.lireCle = cle;
    this.etat = new Map(); this.minuteurs = new Map(); this.actif = false;
    // Quand les règles de tri de la presse changent, les articles déjà reçus sont reclassés.
    if (m.reglage('tri_presse') !== 6) { m.transaction(() => { for (const b of m.tous(`SELECT id,genre,editeur,titre,resume FROM bulletin WHERE genre IN ('actu','cert','outil')`)) m.exec('UPDATE bulletin SET attaque=?, pays=?, nature=? WHERE id=?', b.genre === 'actu' && estAttaque(b.titre) ? 1 : 0, paysDe(b), natureDe(b), b.id); }); m.regler('tri_presse', 6); }
    if (m.reglage('uniques') !== 1) { m.transaction(() => { const v = new Uniques(); for (const b of m.tous(`SELECT id,titre,url,date FROM bulletin WHERE genre='actu' ORDER BY id LIKE 'perso-%', vu, date, id`)) if (v.chercher(b)) effacer(m, b.id); else v.poser(b); }); m.regler('uniques', 1); }
    if (m.reglage('tri_parc') !== 1) { m.transaction(() => m.reclasserBulletins()); m.regler('tri_parc', 1); }
  }
  demarrer() {
    this.actif = true;
    SOURCES.forEach((s, i) => {
      // Au redémarrage, on ne recharge pas les gros fichiers encore frais, ni un site qui vient de nous limiter.
      const r = this.m.un('SELECT dernier_ok,dernier_essai,erreur FROM source WHERE id=?', s.id), age = d => (Date.now() - new Date(d)) / 1000;
      const reste = /429/.test(r?.erreur ?? '') ? 1800 - age(r.dernier_essai) : s.chaque >= 3600 && r?.dernier_ok ? s.chaque - age(r.dernier_ok) : 0;
      this.#planifier(s, Math.max(s.premier ?? i * 0.4, reste));
    });
  }
  arreter() { this.actif = false; for (const t of this.minuteurs.values()) clearTimeout(t); }
  #planifier(s, sec) {
    clearTimeout(this.minuteurs.get(s.id));
    if (this.actif) this.minuteurs.set(s.id, setTimeout(() => this.lancer(s), sec * 1000));
  }
  relancer(id) { const s = SOURCES.find(x => x.id === id); if (!s) return false; if (!this.etat.get(id)?.encours) this.lancer(s); return true; }
  toutRelancer() { for (const s of SOURCES) if (s.chaque <= 3600) this.relancer(s.id); }

  async lancer(s) {
    const e = this.etat.get(s.id) ?? { echecs: 0 }; this.etat.set(s.id, e);
    if (e.encours) return;
    clearTimeout(this.minuteurs.get(s.id));
    e.encours = true; e.etape = '';
    const essai = new Date().toISOString();
    const avant = this.m.un('SELECT * FROM source WHERE id=?', s.id);
    let entetes = null;
    const k = {
      initial: !avant?.dernier_ok,
      cle: n => this.lireCle(n),
      curseur: (id, v) => { if (v === undefined) return this.m.un('SELECT curseur FROM source WHERE id=?', id)?.curseur; this.m.exec('INSERT INTO source(id,curseur) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET curseur=excluded.curseur', id, v); },
      etape: (_, t) => { e.etape = t; this.emettre('source', { id: s.id, etape: t }); },
      relancer: id => this.relancer(id),
      brut: requete, regles: this.m.regles,
      http: async (url, o = {}) => {
        const r = await requete(url, { ...o, headers: { ...(avant?.etag ? { 'if-none-match': avant.etag } : {}), ...(avant?.lastmod ? { 'if-modified-since': avant.lastmod } : {}), ...o.headers } });
        if (r.status === 304) return null;
        entetes = { etag: r.headers.get('etag'), lastmod: r.headers.get('last-modified') };
        return r;
      },
      cves: (l, src, initial) => this.#cves(l, src, initial ?? k.initial, k.initial),
      bulletins: (src, l, initial) => this.#bulletins(src, l, initial ?? k.initial),
      cvesConnues: url => JSON.parse(this.m.un('SELECT cves FROM bulletin WHERE id=?', `${s.id}:${url}`)?.cves ?? '[]'),
      victimes: (l, src, initial) => this.#victimes(l, initial ?? k.initial),
      epss: t => this.#epss(t),
      c2: l => this.#c2(l),
      finsSupport: l => this.#fins(l),
    };
    let erreur = null, n = null, attendre = 0;
    try { n = await s.collecter(k) ?? null; e.echecs = 0; }
    catch (x) { erreur = String(x.cause?.code ?? x.message ?? x).slice(0, 200); attendre = x.attendre ?? 0; e.echecs++; if (erreur === 'HTTP 429') erreur = `Limite du site atteinte (HTTP 429), nouvel essai dans ${Math.ceil(Math.max(attendre, 60) / 60)} min`; }
    e.encours = false; e.etape = '';
    if (erreur) this.m.exec('INSERT INTO source(id,dernier_essai,erreur) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET dernier_essai=excluded.dernier_essai, erreur=excluded.erreur', s.id, essai, erreur);
    else this.m.exec(`INSERT INTO source(id,dernier_ok,dernier_essai,erreur,elements,etag,lastmod) VALUES(?,?,?,NULL,?,?,?) ON CONFLICT(id) DO UPDATE SET
      dernier_ok=excluded.dernier_ok, dernier_essai=excluded.dernier_essai, erreur=NULL, elements=COALESCE(excluded.elements,elements), etag=COALESCE(excluded.etag,etag), lastmod=COALESCE(excluded.lastmod,lastmod)`,
      s.id, new Date().toISOString(), essai, n, entetes?.etag ?? null, entetes?.lastmod ?? null);
    this.emettre('source', { id: s.id, ok: !erreur, erreur });
    // En cas d'échec : nouvel essai rapide, puis de plus en plus espacé.
    e.prochain = erreur ? Math.max(attendre, Math.min(3600, 60 * 2 ** Math.min(e.echecs - 1, 6))) : s.chaque;
    this.#planifier(s, e.prochain * (1 + Math.random() * 0.1));
  }

  #cves(liste, src, initial, premier) {
    const nouvelles = [];
    this.m.transaction(() => {
      for (const c of liste) {
        const { rejete, ...x } = c;
        if (rejete) { this.m.supprimerCve(x.id); continue; }
        const { nouveau, avant, apres } = this.m.fusionner({ ...x, vu: initial ? x.vu ?? x.publie ?? undefined : undefined });
        if (!premier && ((nouveau && !initial) || (!avant?.exploite && apres.exploite)) && (apres.parc || apres.exploite))
          nouvelles.push({ id: apres.id, titre: apres.titre || (apres.description ?? '').slice(0, 140), priorite: apres.priorite, exploite: apres.exploite, parc: apres.parc, cvss: apres.cvss });
      }
    });
    // Une vieille CVE simplement remodifiée par le NVD n'est pas une nouveauté.
    const an = new Date().getFullYear() - 1;
    for (const x of nouvelles.filter(x => x.exploite || +x.id.slice(4, 8) >= an).slice(0, 30)) this.emettre('cve', x);
    if (liste.length) this.emettre('maj', { quoi: 'cve' });
    return liste.length;
  }

  #bulletins(s, liste, initial) {
    if (!liste.length) throw new Error('Flux lu mais vide : le format a peut-être changé');
    if (s.filtre) liste = liste.filter(s.filtre);
    const maintenant = new Date().toISOString(), neufs = [];
    this.m.transaction(() => {
      const vus = new Uniques(), unique = s.genre === 'actu' || ajoutee(s.id); if (unique) for (const b of this.m.tous(ajoutee(s.id) ? 'SELECT id,titre,url,date FROM bulletin' : `SELECT id,titre,url,date FROM bulletin WHERE genre='actu'`)) vus.poser(b);
      for (const b of liste) {
        if (!b.url) continue;
        // Certains flux ne citent pas les CVE : on garde celles lues une fois dans l'avis complet.
        let cves = b.cves?.length ? b.cves : cvesDe(b.titre + ' ' + b.resume); if (!cves.length) cves = JSON.parse(this.m.un('SELECT cves FROM bulletin WHERE id=?', `${s.id}:${b.url}`)?.cves ?? '[]');
        // Date illisible : on garde celle du premier passage plutôt que de la rajeunir à chaque lecture.
        const date = lireDate(b.date) ?? this.m.un('SELECT date FROM bulletin WHERE id=?', `${s.id}:${b.url}`)?.date ?? maintenant;
        const x = { id: `${s.id}:${b.url}`, genre: s.genre, editeur: b.editeur ?? s.nom, titre: b.titre, url: b.url, date, resume: b.resume, gravite: b.gravite ?? s.gravite, cves, attaque: s.genre === 'actu' && estAttaque(b.titre), vu: initial ? date : maintenant };
        if (unique && !this.m.un('SELECT 1 n FROM bulletin WHERE id=?', x.id)) { const d = vus.chercher(x); if (d) { if (!ajoutee(d.id) || ajoutee(s.id)) continue; effacer(this.m, d.id); vus.oter(d.id); } vus.poser(x); }
        if (this.m.bulletin(x)) neufs.push(x);
        // L'éditeur ou le CERT annonce une exploitation : on marque la CVE, sauf si le texte en couvre beaucoup.
        if (['bulletin', 'cert'].includes(s.genre) && cves.length && cves.length <= 3 && annonceExploitation(`${b.titre}. ${b.resume}`))
          for (const id of cves) if (this.m.un('SELECT signal FROM cve WHERE id=?', id)?.signal == null) this.m.fusionner({ id, signal: s.nom, titre: b.titre, publie: date, vu: initial ? date : maintenant, complement: true });
      }
    });
    if (!initial) for (const x of neufs.slice(0, 15)) this.emettre('bulletin', { titre: x.titre, editeur: x.editeur, genre: s.genre, url: x.url, gravite: x.gravite, parc: this.m.un('SELECT parc FROM bulletin WHERE id=?', x.id).parc });
    if (neufs.length) this.emettre('maj', { quoi: s.genre });
    return liste.length;
  }

  #victimes(liste, initial) {
    const maintenant = new Date().toISOString(), neufs = [];
    this.m.transaction(() => {
      for (const v of liste) {
        const id = cleVictime(v.nom, v.groupe), date = dateIso(v.date), deja = this.m.un('SELECT id FROM victime WHERE id=?', id);
        const net = x => (x && x !== 'N/A' && x !== 'Not Found' ? x : null);
        this.m.exec(`INSERT INTO victime VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET pays=COALESCE(excluded.pays,pays), secteur=COALESCE(excluded.secteur,secteur), description=COALESCE(excluded.description,description)`,
          id, v.nom, v.groupe, /^[A-Z]{2}$/.test(v.pays ?? '') ? v.pays : null, net(v.secteur), date, net(v.description)?.slice(0, 800) ?? null, initial ? date : maintenant);
        if (!deja) neufs.push(v);
      }
    });
    if (!initial) for (const v of neufs.slice(0, 10)) this.emettre('victime', { nom: v.nom, groupe: v.groupe, pays: v.pays });
    if (neufs.length) this.emettre('maj', { quoi: 'victime' });
    return liste.length;
  }

  #epss(t) {
    const m = new Map(); for (const l of t.split('\n')) if (l.startsWith('CVE-')) { const [id, a, b] = l.split(','); m.set(id, [+a, +b]); }
    if (!m.size) throw new Error('Fichier EPSS illisible');
    let n = 0;
    this.m.transaction(() => { for (const { id } of this.m.tous('SELECT id FROM cve')) if (m.has(id)) { const [epss, epss_pct] = m.get(id); this.m.fusionner({ id, epss, epss_pct }); n++; } });
    this.emettre('maj', { quoi: 'cve' });
    return n;
  }
  #c2(l) {
    this.m.transaction(() => { this.m.exec('DELETE FROM ip_c2'); for (const x of l) this.m.exec('INSERT OR REPLACE INTO ip_c2 VALUES(?,?,?)', x.ip_address, x.malware ?? '', x.last_online ?? x.first_seen ?? ''); });
    return l.length;
  }
  #fins(l) {
    let n = 0;
    this.m.transaction(() => { this.m.exec('DELETE FROM fin_support'); for (const [p, r] of l) for (const c of r.releases) { this.m.exec('INSERT OR REPLACE INTO fin_support VALUES(?,?,?)', p, c.name, JSON.stringify({ famille: r.label, nom: c.label, actif: c.eoasFrom, fin: c.eolFrom, prolonge: c.eoesFrom, fini: c.isEol, maintenu: c.isMaintained, version: c.latest?.name, version_date: c.latest?.date, lien: c.latest?.link })); n++; } });
    return n;
  }

  statut() {
    const l = new Map(this.m.tous('SELECT * FROM source').map(x => [x.id, x]));
    return SOURCES.map(s => { const r = l.get(s.id) ?? {}, e = this.etat.get(s.id) ?? {}; return { id: s.id, nom: s.nom, genre: s.genre, chaque: s.chaque, url: /^https:\/\/[^?]*\.(xml|rss|json)|feed|rss|api/.test(s.url) ? new URL(s.url).origin : s.url, dernier_ok: r.dernier_ok, erreur: r.erreur, elements: r.elements, encours: !!e.encours, etape: e.etape }; });
  }
}
