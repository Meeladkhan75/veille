// Base locale SQLite (module intégré à Node) + règles de priorité.
import { DatabaseSync } from '../shim.js';
import { mkdirSync } from '../shim.js';
import { dirname } from '../shim.js';
import { compilerParc, parcBulletin, trouverParc } from './parc.mjs';
import { paysDe } from './pays.mjs';
import { natureDe } from './nature.mjs';
import { PARC_DEFAUT } from './outils.mjs';

export function ouvrir(fichier) {
  if (fichier !== ':memory:') mkdirSync(dirname(fichier), { recursive: true });
  const db = new DatabaseSync(fichier);
  db.exec(`
  PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;
  CREATE TABLE IF NOT EXISTS cve(
    id TEXT PRIMARY KEY, titre TEXT, description TEXT, publie TEXT, modifie TEXT,
    cvss REAL, cvss_rang INTEGER, cvss_src TEXT, vecteur TEXT, cwe TEXT, produits TEXT, cna TEXT, refs TEXT,
    kev_date TEXT, kev_echeance TEXT, kev_action TEXT, kev_ransom INTEGER,
    ms TEXT, ms_exploite INTEGER, signal TEXT,
    epss REAL, epss_pct REAL, exploite INTEGER, parc TEXT, priorite INTEGER, date_ref TEXT, vu TEXT);
  CREATE INDEX IF NOT EXISTS cve_date ON cve(date_ref);
  CREATE INDEX IF NOT EXISTS cve_prio ON cve(priorite,date_ref);
  CREATE TABLE IF NOT EXISTS bulletin(
    id TEXT PRIMARY KEY, genre TEXT, editeur TEXT, titre TEXT, url TEXT, date TEXT, resume TEXT,
    gravite TEXT, cves TEXT, attaque INTEGER, parc TEXT, vu TEXT);
  CREATE INDEX IF NOT EXISTS bul_date ON bulletin(genre,date);
  CREATE TABLE IF NOT EXISTS bulletin_cve(cve TEXT, bulletin TEXT, PRIMARY KEY(cve,bulletin));
  CREATE TABLE IF NOT EXISTS victime(id TEXT PRIMARY KEY, nom TEXT, groupe TEXT, pays TEXT, secteur TEXT, date TEXT, description TEXT, vu TEXT);
  CREATE INDEX IF NOT EXISTS vic_date ON victime(date);
  CREATE TABLE IF NOT EXISTS source(id TEXT PRIMARY KEY, dernier_ok TEXT, dernier_essai TEXT, erreur TEXT, elements INTEGER, etag TEXT, lastmod TEXT, curseur TEXT);
  CREATE TABLE IF NOT EXISTS reglage(cle TEXT PRIMARY KEY, valeur TEXT);
  CREATE TABLE IF NOT EXISTS fin_support(produit TEXT, cycle TEXT, donnees TEXT, PRIMARY KEY(produit,cycle));
  CREATE TABLE IF NOT EXISTS ip_c2(ip TEXT PRIMARY KEY, malware TEXT, vu TEXT);
  CREATE TABLE IF NOT EXISTS triage(cve TEXT PRIMARY KEY, statut TEXT, note TEXT, maj TEXT);
  CREATE TABLE IF NOT EXISTS incident(
    id INTEGER PRIMARY KEY AUTOINCREMENT, titre TEXT NOT NULL, type TEXT, gravite TEXT, statut TEXT, tlp TEXT, origine TEXT,
    responsable TEXT, description TEXT, tactiques TEXT, cves TEXT, etapes TEXT,
    detecte TEXT, cree TEXT, pris TEXT, contenu TEXT, clos TEXT, conclusion TEXT);
  CREATE TABLE IF NOT EXISTS incident_note(id INTEGER PRIMARY KEY AUTOINCREMENT, incident INTEGER REFERENCES incident(id), date TEXT, genre TEXT, texte TEXT);
  CREATE TABLE IF NOT EXISTS incident_ioc(id INTEGER PRIMARY KEY AUTOINCREMENT, incident INTEGER REFERENCES incident(id), type TEXT, valeur TEXT, note TEXT, date TEXT, UNIQUE(incident,type,valeur));
  CREATE TABLE IF NOT EXISTS alerte(id INTEGER PRIMARY KEY AUTOINCREMENT, date TEXT, titre TEXT, gravite TEXT, origine TEXT, machine TEXT, compte TEXT, detail TEXT, statut TEXT, note TEXT, incident INTEGER, cree TEXT, empreinte TEXT UNIQUE);
  `);
  db.exec(`CREATE TABLE IF NOT EXISTS correctif(cve TEXT PRIMARY KEY, donnees TEXT, date TEXT);
  CREATE TABLE IF NOT EXISTS entrainement(cas TEXT PRIMARY KEY, score INTEGER, total INTEGER, date TEXT, essais INTEGER);`);
  db.exec('CREATE TABLE IF NOT EXISTS lu(id TEXT PRIMARY KEY, date TEXT, quand TEXT)');
  if (!db.prepare('PRAGMA table_info(cve)').all().some(c => c.name === 'evt')) db.exec('ALTER TABLE cve ADD COLUMN evt TEXT');
  if (!db.prepare('PRAGMA table_info(bulletin)').all().some(c => c.name === 'pays')) db.exec('ALTER TABLE bulletin ADD COLUMN pays TEXT');
  if (!db.prepare('PRAGMA table_info(bulletin)').all().some(c => c.name === 'nature')) db.exec('ALTER TABLE bulletin ADD COLUMN nature TEXT');
  const cols = db.prepare('PRAGMA table_info(incident)').all().map(c => c.name);
  for (const c of ['impact', 'correction', 'retenir']) if (!cols.includes(c)) db.exec(`ALTER TABLE incident ADD COLUMN ${c} TEXT`);
  return new Magasin(db);
}

const CHAMPS = ['id','titre','description','publie','modifie','cvss','cvss_rang','cvss_src','vecteur','cwe','produits','cna','refs','kev_date','kev_echeance','kev_action','kev_ransom','ms','ms_exploite','signal','epss','epss_pct','exploite','parc','priorite','date_ref','vu','evt'];

/** P1 à P4 : règle volontairement simple, affichée telle quelle dans l'interface. */
export function priorite({ exploite, parc, cvss, epss }) {
  if (exploite && parc) return 1;
  if (exploite || (parc && ((cvss ?? 0) >= 9 || (epss ?? 0) >= 0.5))) return 2;
  if ((cvss ?? 0) >= 9 || (parc && (cvss ?? 0) >= 7)) return 3;
  return 4;
}

class Magasin {
  constructor(db) {
    this.db = db;
    this.cache = new Map();
    this.regles = compilerParc(this.parc());
  }
  q(sql) {
    let s = this.cache.get(sql);
    if (!s) this.cache.set(sql, (s = this.db.prepare(sql)));
    return s;
  }
  tous(sql, ...p) { return this.q(sql).all(...p); }
  un(sql, ...p) { return this.q(sql).get(...p); }
  exec(sql, ...p) { return this.q(sql).run(...p); }
  transaction(fn) {
    this.db.exec('BEGIN');
    try { const r = fn(); this.db.exec('COMMIT'); return r; } catch (e) { this.db.exec('ROLLBACK'); throw e; }
  }

  reglage(cle, defaut = null) { const r = this.un('SELECT valeur FROM reglage WHERE cle=?', cle); return r ? JSON.parse(r.valeur) : defaut; }
  regler(cle, valeur) { this.exec('INSERT INTO reglage VALUES(?,?) ON CONFLICT(cle) DO UPDATE SET valeur=excluded.valeur', cle, JSON.stringify(valeur)); }

  parc() { return this.reglage('parc', PARC_DEFAUT); }
  definirParc(liste) {
    this.regler('parc', liste);
    this.regles = compilerParc(liste);
    this.transaction(() => {
      for (const c of this.tous('SELECT * FROM cve')) this.#ecrire(c);
      this.reclasserBulletins();
    });
  }
  reclasserBulletins() {
    const maj = this.q('UPDATE bulletin SET parc=? WHERE id=?');
    for (const b of this.tous('SELECT id,editeur,titre FROM bulletin')) maj.run(parcBulletin(this.regles, b), b.id);
    this.exec("DELETE FROM bulletin WHERE id LIKE 'versions:%' AND parc IS NULL"); // versions d'un produit retiré du parc
  }

  #ecrire(c, avant, depuis) {
    c.parc = trouverParc(this.regles, c.produits || (c.description || '').slice(0, 250));
    c.exploite = c.kev_date || c.ms_exploite || c.signal ? 1 : 0;
    c.priorite = priorite(c);
    // La faille devient plus grave après sa découverte : elle redevient « non lue ».
    if (avant && (c.exploite && !avant.exploite || c.priorite <= 2 && c.priorite < avant.priorite)) c.evt = c.kev_date && !avant.kev_date && Date.now() - Date.parse(c.kev_date) > 3 * 864e5 ? c.kev_date : depuis && Date.now() - Date.parse(depuis) > 36e5 ? depuis : new Date().toISOString();
    c.date_ref = [c.publie, c.kev_date].filter(Boolean).sort().at(-1) ?? c.modifie ?? c.vu;
    this.q(`INSERT OR REPLACE INTO cve(${CHAMPS}) VALUES(${CHAMPS.map(() => '?')})`).run(...CHAMPS.map(k => c[k] ?? null));
    return c;
  }

  /** Fusionne une CVE venant de n'importe quelle source. Renvoie {nouveau, avant, apres}. */
  fusionner(n) {
    const avant = this.un('SELECT * FROM cve WHERE id=?', n.id);
    const c = { ...(avant ?? { vu: n.vu ?? new Date().toISOString() }) };
    for (const [k, v] of Object.entries(n)) {
      if (v == null || v === '' || k === 'vu' || k === 'complement' || k === 'depuis') continue; if (k === 'signal' && avant?.signal) continue;
      if (n.complement && avant?.[k] && ['titre', 'description', 'produits'].includes(k)) continue; // ne remplace pas une fiche plus riche
      if (['cvss', 'cvss_rang', 'cvss_src', 'vecteur'].includes(k) && (n.cvss == null || (n.cvss_rang ?? 0) < (avant?.cvss_rang ?? 0))) continue;
      c[k] = v;
    }
    const apres = this.#ecrire(c, avant, n.depuis);
    return { nouveau: !avant, avant, apres };
  }
  supprimerCve(id) { this.exec('DELETE FROM cve WHERE id=?', id); }

  bulletin(b) {
    const avant = this.un('SELECT id,vu FROM bulletin WHERE id=?', b.id);
    this.exec(`INSERT INTO bulletin(id,genre,editeur,titre,url,date,resume,gravite,cves,attaque,parc,vu,pays,nature) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(id) DO UPDATE SET titre=excluded.titre,url=excluded.url,date=excluded.date,resume=excluded.resume,gravite=excluded.gravite,cves=excluded.cves,attaque=excluded.attaque,parc=excluded.parc,pays=excluded.pays,nature=excluded.nature`,
      b.id, b.genre, b.editeur, b.titre, b.url, b.date, b.resume ?? '', b.gravite ?? null, JSON.stringify(b.cves ?? []), b.attaque ? 1 : 0,
      parcBulletin(this.regles, b), b.vu, paysDe(b), natureDe(b));
    for (const c of b.cves ?? []) this.exec('INSERT OR IGNORE INTO bulletin_cve VALUES(?,?)', c, b.id);
    return !avant;
  }
}
