// Toutes les réponses de l'application. Sert au serveur local et à la version iPhone : rien ici ne dépend de Node.
import { deCveOrg, lireCsv, dateIso } from './analyse.mjs';
import { fiche, correctifsCveOrg, libelleImpact } from './fiche.mjs';
import { OUTILS } from './outils.mjs';
import { annonceSansCorrectif } from './analyse.mjs';
import { trouverParc } from './parc.mjs';
import { decrire, motif, remplacant, expliquer, FAMILLE, ORDRE, versionMs, versionsCitees } from './systemes.mjs';
import { SOURCES } from './sources.mjs';
import { PAYS_CERT } from './pays.mjs';
import { NATURES } from './nature.mjs';
import { CAS, MEMO, METHODE } from './formation.mjs';
import { extraireIoc, requetesChasse, enrichir, PLAYBOOKS } from './soc.mjs';

const JOUR = 864e5;
const depuis = j => new Date(Date.now() - j * JOUR).toISOString();
const maintenant = () => new Date().toISOString();
export class Erreur extends Error { constructor(code, m) { super(m); this.code = code; } }
const borne = (v, liste, defaut) => { if (v === undefined) return defaut; if (!liste.includes(v)) throw new Erreur(400, `Valeur refusée : ${v}`); return v; };
const chaine = (v, max = 2000) => (v == null ? '' : String(v).slice(0, max));

const GRAVITES = ['critique', 'elevee', 'moyenne', 'faible'], STATUTS = ['ouvert', 'en_cours', 'contenu', 'clos'];
const TLP = ['CLEAR', 'GREEN', 'AMBER', 'AMBER+STRICT', 'RED'], TRIAGE = ['a_traiter', 'en_cours', 'corrige', 'non_concerne', 'accepte'], ALERTES = ['nouvelle', 'faux_positif', 'traitee', 'escaladee'];
const SERVICES = ['nvd', 'virustotal', 'abuseipdb', 'abusech'];

export function creerApi(m, { col, cle, emettre, requete }) {
  // Tout ce que lisent les filtres tient dans cet index : les compteurs n'ouvrent pas les longues fiches.
  m.exec(`CREATE INDEX IF NOT EXISTS cve_sans ON cve(id) WHERE instr(ms,'"sans":true')>0`);
  m.exec('CREATE INDEX IF NOT EXISTS cve_filtres ON cve(date_ref,priorite,exploite,parc,cvss,vu,evt,kev_date,kev_ransom,epss,publie,id)');
  // Lu / non lu. Au premier lancement, tout ce qui a moins de 7 jours est « non lu ».
  m.exec(`INSERT OR IGNORE INTO lu VALUES('repere',?,NULL)`, depuis(7));
  m.exec(`DELETE FROM lu WHERE id LIKE 'cve:%' AND substr(id,5) NOT IN (SELECT id FROM cve)`); m.exec(`DELETE FROM lu WHERE id LIKE 'bul:%' AND substr(id,5) NOT IN (SELECT id FROM bulletin)`); m.exec(`DELETE FROM lu WHERE id LIKE 'vic:%' AND substr(id,5) NOT IN (SELECT id FROM victime)`);
  const EVT = `max(COALESCE(c.vu,''),COALESCE(c.evt,c.kev_date,''))`, nonLu = (g, id, d) => `${d}>COALESCE((SELECT date FROM lu WHERE lu.id='${g}:'||${id}),(SELECT date FROM lu WHERE lu.id='repere'))`;
  const NL = { cve: nonLu('cve', 'c.id', EVT), bul: `(${nonLu('bul', 'bulletin.id', 'bulletin.vu')} AND (bulletin.id NOT LIKE 'cert-%' OR bulletin.parc IS NOT NULL))`, vic: nonLu('vic', 'victime.id', 'victime.vu') };
  const SANS = `c.id IN (SELECT x.id FROM cve x WHERE instr(x.ms,'"sans":true')>0)`;
  const COLS = `c.id,c.titre,c.description,c.publie,c.modifie,c.cvss,c.cwe,c.produits,c.kev_date,c.kev_echeance,c.kev_ransom,c.ms_exploite,c.signal,c.epss,c.exploite,c.parc,c.priorite,c.date_ref,c.vu,${EVT} evt,${NL.cve} nl,(${SANS}) sans,COALESCE(t.statut,'a_traiter') statut`;
  const DE = 'FROM cve c LEFT JOIN triage t ON t.cve=c.id';
  const OUVERT = `COALESCE(t.statut,'a_traiter') IN ('a_traiter','en_cours')`;
  /** Pays dont le CERT a alerté sur cette faille. Le KEV est tenu par la CISA, donc par les États-Unis. */
  const alertants = (id, kev) => [...new Set([...m.tous(`SELECT DISTINCT b.pays FROM bulletin_cve x JOIN main.bulletin b ON b.id=x.bulletin WHERE x.cve=? AND b.genre='cert' AND b.pays IS NOT NULL`, id).map(x => x.pays.slice(1, 3)), ...(kev ? ['US'] : [])])].sort();
  /** Pays choisi en haut de l'écran. Des vues temporaires, du même nom que les tables, cachent le reste : listes, graphiques et compteurs suivent sans rien savoir du filtre.
      Failles : signalées par le CERT du pays. CERT, presse et victimes : le pays inscrit. Les nouveautés d'outils n'ont pas de pays, elles restent. */
  let zone = null; const nomPays = k => new Intl.DisplayNames('fr', { type: 'region' }).of(k);
  const VUE = {
    cve: z => `id IN (SELECT x.cve FROM main.bulletin_cve x JOIN main.bulletin b ON b.id=x.bulletin WHERE b.genre='cert' AND b.pays='|${z}|')${z === 'US' ? ' OR kev_date IS NOT NULL' : ''}`,
    bulletin: z => `genre='outil' OR instr(pays,'|${z}|')>0`, victime: z => `pays='${z}'`,
  };
  /** La demande doit répondre d'un trait (pas d'attente) : la collecte ne voit ainsi jamais les vues. */
  const parZone = f => a => {
    const z = a.b?.zone ?? a.p?.get('zone'); if (!/^[A-Z]{2}$/.test(z ?? '')) return f(a);
    try { for (const [t, ou] of Object.entries(VUE)) m.db.exec(`CREATE TEMP VIEW ${t} AS SELECT * FROM main.${t} WHERE ${ou(z)}`); zone = z; return f(a); }
    finally { zone = null; for (const t of Object.keys(VUE)) m.db.exec(`DROP VIEW IF EXISTS temp.${t}`); }
  };
  const listePays = () => { const c = new Set(PAYS_CERT), autres = new Set(); for (const x of m.tous(`SELECT DISTINCT pays FROM bulletin WHERE pays IS NOT NULL UNION SELECT DISTINCT '|'||pays||'|' FROM victime WHERE pays IS NOT NULL`)) for (const k of x.pays.split('|')) if (k && !c.has(k)) autres.add(k); return { cert: [...c], autres: [...autres] }; };
  const unPays = p => (/^[A-Z]{2}$/.test(p.get('pays') ?? '') ? p.get('pays') : null);
  const allege = c => ({ ...c, pays: alertants(c.id, c.kev_date), impact: libelleImpact(c), description: (c.description ?? '').slice(0, 260), produits: (c.produits ?? '').slice(0, 200) });

  // Lignes et colonnes de la carte des risques : exploitation × gravité. Une CVE tombe dans une seule case.
  const RISQUE = { x: 'c.exploite=1', h: 'c.exploite=0 AND c.epss>=0.5', m: 'c.exploite=0 AND c.epss>=0.01 AND c.epss<0.5', b: 'c.exploite=0 AND COALESCE(c.epss,0)<0.01' };
  const GRAVE = { c: 'c.cvss>=9', h: 'c.cvss>=7 AND c.cvss<9', m: 'COALESCE(c.cvss,0)<7' };
  const cas = o => 'CASE ' + Object.entries(o).map(([k, v]) => `WHEN ${v} THEN '${k}'`).join(' ') + ' END';
  const unJour = p => (/^\d{4}-\d\d-\d\d$/.test(p.get('jour') ?? '') ? p.get('jour') : null);

  // La recherche lit le texte de toutes les fiches : une seule fois par demande, pas une fois par compteur.
  let trouve = null;
  function trouver(q) {
    if (trouve?.q === q && trouve.zone === zone && Date.now() - trouve.t < 3000) return trouve.ids;
    const mots = q.split(/\s+/).slice(0, 6), l = m.tous(`SELECT id FROM cve c WHERE ${mots.map(() => `(c.id||' '||COALESCE(c.titre,'')||' '||COALESCE(c.produits,'')||' '||COALESCE(c.description,'')) LIKE ? ESCAPE '\\'`).join(' AND ')}`, ...mots.map(x => `%${x.replace(/[\\%_]/g, '\\$&')}%`));
    trouve = { q, zone, t: Date.now(), ids: JSON.stringify(l.map(x => x.id)) }; return trouve.ids;
  }
  /** Chaque mot tapé doit s'y trouver, dans n'importe quel ordre. */
  const motsDans = (texte, q) => { const l = q.split(/\s+/).slice(0, 6); return [l.map(() => `(${texte}) LIKE ? ESCAPE '\\'`).join(' AND '), l.map(x => `%${x.replace(/[\\%_]/g, '\\$&')}%`)]; };
  /** Ordre demandé en cliquant un titre de colonne. Une case vide va toujours à la fin. */
  const ordre = (p, cols, defaut) => { const [e, d] = cols[Object.hasOwn(cols, p.get('tri') ?? '') ? p.get('tri') : defaut]; return `${e} ${{ asc: 'ASC', desc: 'DESC' }[p.get('sens')] ?? d} NULLS LAST`; };
  const recents = p => ({ 1: 1, h: 1 / 24 })[p.get('nouveau')] ?? 0;
  function filtreCve(p) {
    const w = ['1=1'], a = [], jr = unJour(p); if (jr) { w.push('substr(c.publie,1,10)=?'); a.push(jr); }
    if (Object.hasOwn(RISQUE, p.get('risque') ?? '')) w.push(`(${RISQUE[p.get('risque')]})`);
    if (Object.hasOwn(GRAVE, p.get('grav') ?? '')) w.push(`(${GRAVE[p.get('grav')]})`);
    const kev = /^\d{1,3}$/.test(p.get('kev') ?? '') ? +p.get('kev') : 0; if (kev) { w.push('c.kev_date>=?'); a.push(depuis(kev).slice(0, 10)); }
    const recent = p.get('nonlu') === '1' || recents(p), jours = jr || kev || recent && !p.get('jours') ? 0 : Math.min(+(p.get('jours') || 30), 100000); if (jours > 0) { w.push('c.date_ref>=?'); a.push(depuis(jours)); }
    const q = p.get('q')?.trim(); if (q) { w.push('c.id IN (SELECT value FROM json_each(?))'); a.push(trouver(q)); }
    if (p.get('parc') === '1') w.push('c.parc IS NOT NULL');
    if (p.get('produit')) { w.push(`('|'||c.parc||'|') LIKE ? ESCAPE '\\'`); a.push(`%|${p.get('produit').replace(/[\\%_]/g, '\\$&')}|%`); }
    if (p.get('exploite') === '1') w.push('c.exploite=1');
    if (p.get('critique') === '1') w.push('c.cvss>=9');
    if (recents(p)) { w.push(`${EVT}>=?`); a.push(depuis(recents(p))); }
    if (p.get('nonlu') === '1') w.push(NL.cve);
    if (p.get('sans') === '1') w.push(SANS);
    if (unPays(p)) { w.push(`(c.id IN (SELECT x.cve FROM bulletin_cve x JOIN bulletin b ON b.id=x.bulletin WHERE b.genre='cert' AND b.pays=?)${unPays(p) === 'US' ? ' OR c.kev_date IS NOT NULL' : ''})`); a.push(`|${unPays(p)}|`); }
    if (p.get('rancon') === '1') w.push('c.kev_ransom=1');
    if (/^[1-4]$/.test(p.get('niv') ?? '')) { w.push('c.priorite=?'); a.push(+p.get('niv')); }
    if (p.get('prio')) { w.push('c.priorite<=?'); a.push(+p.get('prio') || 4); }
    if (p.get('statut') === 'ouvert') w.push(OUVERT); else if (p.get('statut')) { w.push(`COALESCE(t.statut,'a_traiter')=?`); a.push(p.get('statut')); }
    return [w.join(' AND '), a];
  }
  function listeCve(p) {
    const [ou, a] = filtreCve(p), n = p.get('impact') ? {} : { ...compter('cve', p), parPays: parPays('cve', p) };
    const tri = ordre(p, { priorite: ['c.priorite', 'ASC'], faille: ['c.id', 'DESC'], cvss: ['c.cvss', 'DESC'], epss: ['c.epss', 'DESC'], etat: [`(c.exploite*2+COALESCE((${SANS}),0))`, 'DESC'], suivi: [`CASE COALESCE(t.statut,'a_traiter') WHEN 'a_traiter' THEN 0 WHEN 'en_cours' THEN 1 ELSE 2 END`, 'ASC'], date: ['c.date_ref', 'DESC'] }, 'priorite') + ', c.date_ref DESC, c.id';
    const page = Math.max(0, +(p.get('page') || 0) | 0);
    if (p.get('impact')) { const l = m.tous(`SELECT ${COLS} ${DE} WHERE ${ou} ORDER BY ${tri} LIMIT 5000`, ...a).filter(c => libelleImpact(c) === p.get('impact')); return { total: l.length, page, taille: 60, lignes: l.slice(page * 60, page * 60 + 60).map(allege) }; }
    return { n, total: m.un(`SELECT count(*) n ${DE} WHERE ${ou}`, ...a).n, page, taille: 60, lignes: m.tous(`SELECT ${COLS} ${DE} WHERE ${ou} ORDER BY ${tri} LIMIT 60 OFFSET ?`, ...a, page * 60).map(allege) };
  }

  function niveau() {
    const n = (s, ...a) => m.un(s, ...a).n, j7 = depuis(7);
    const kev = n('SELECT count(*) n FROM cve WHERE kev_date>=?', j7.slice(0, 10));
    const p1 = n(`SELECT count(*) n ${DE} WHERE c.priorite=1 AND c.date_ref>=? AND ${OUVERT}`, depuis(30));
    const ailleurs = zone !== 'FR', alerte = n(`SELECT count(*) n FROM bulletin WHERE ${ailleurs ? `genre='cert' AND lower(gravite) IN ('exploitée','critique','critical','alerte')` : `id LIKE 'certfr-alerte:%'`} AND date>=?`, depuis(14));
    const inc = n(`SELECT count(*) n FROM incident WHERE statut IN ('ouvert','en_cours') AND gravite='critique'`);
    const regles = [
      { texte: 'Failles ajoutées au KEV en 7 jours', valeur: kev, point: kev > 0, court: 'nouvelles failles exploitées, 7 jours', aller: 'cve?kev=7' },
      { texte: 'Failles P1 non traitées (30 jours)', valeur: p1, point: p1 > 0, court: 'P1 à traiter dans ton parc', aller: 'cve?niv=1&statut=ouvert' },
      { texte: 'dont au moins 5 P1', valeur: p1 >= 5 ? 'oui' : 'non', point: p1 >= 5, court: 'au moins 5 P1 en même temps', aller: 'cve?niv=1&statut=ouvert' },
      ailleurs ? { texte: 'Avis graves du CERT (14 j) ou incident critique', valeur: alerte + inc, point: alerte + inc > 0, court: 'avis graves du CERT, 14 jours', aller: 'bulletins?cert=1&grave=1&jours=14' }
        : { texte: 'Alertes CERT-FR (14 j) ou incident critique', valeur: alerte + inc, point: alerte + inc > 0, court: 'alertes CERT-FR, 14 jours', aller: 'bulletins?editeur=CERT-FR%20alertes' },
    ];
    return { niveau: 1 + regles.filter(r => r.point).length, regles };
  }

  function accueil() {
    const n = (s, ...a) => m.un(s, ...a).n;
    return {
      niveau: niveau(),
      kpi: {
        p1: n(`SELECT count(*) n ${DE} WHERE c.priorite=1 AND c.date_ref>=? AND ${OUVERT}`, depuis(30)),
        cve24: n('SELECT count(*) n FROM cve WHERE publie>=?', depuis(1)),
        bulletins24: n(`SELECT count(*) n FROM bulletin WHERE genre IN ('bulletin','cert') AND date>=?`, depuis(1)),
        victimes24: n('SELECT count(*) n FROM victime WHERE date>=?', depuis(1)),
        incidents: n(`SELECT count(*) n FROM incident WHERE statut<>'clos'`),
        alertes: n(`SELECT count(*) n FROM alerte WHERE statut='nouvelle'`),
      },
      priorites: m.tous(`SELECT ${COLS} ${DE} WHERE c.priorite<=2 AND c.date_ref>=? AND ${OUVERT} ORDER BY c.priorite, c.date_ref DESC LIMIT 12`, depuis(30)).map(allege),
      kev: m.tous(`SELECT ${COLS} ${DE} WHERE c.kev_date IS NOT NULL ORDER BY c.kev_date DESC, c.id DESC LIMIT 10`).map(allege),
      bulletins: m.tous(`SELECT * FROM bulletin WHERE genre IN ('bulletin','cert') AND parc IS NOT NULL ORDER BY date DESC LIMIT 8`),
      attaques: m.tous(`SELECT * FROM bulletin WHERE genre='actu' AND attaque=1 ORDER BY date DESC LIMIT 8`),
      victimes: m.tous('SELECT * FROM victime ORDER BY date DESC LIMIT 8'),
      victimes: m.tous('SELECT * FROM victime ORDER BY date DESC LIMIT 8'), // le pays choisi, sinon le monde entier
      parJour: m.tous(`SELECT substr(publie,1,10) j, count(*) n, sum(cvss>=9) critiques, sum(parc IS NOT NULL) parc FROM cve WHERE publie>=? GROUP BY j ORDER BY j`, depuis(14)),
      produits: compterParc(30),
    };
  }
  /** Chiffres des graphiques de la vue d'ensemble. Une case par jour sur 14 jours, même à zéro. */
  function graphes() {
    const jours = Array.from({ length: 14 }, (_, i) => depuis(13 - i).slice(0, 10)), d14 = jours[0], d30 = depuis(30);
    const serie = (l, ks) => { const x = new Map(l.map(r => [r.j, r])); return jours.map(j => ({ j, ...Object.fromEntries(ks.map(k => [k, x.get(j)?.[k] ?? 0])) })); };
    const compter = (l, f) => { const c = new Map(); for (const x of l) for (const k of [].concat(f(x))) c.set(k, (c.get(k) ?? 0) + 1); return [...c].map(([nom, n]) => ({ nom, n })).sort((a, b) => b.n - a.n); };
    const parPrio = m.tous(`SELECT c.priorite p, substr(c.date_ref,1,10) j, count(*) n ${DE} WHERE c.date_ref>=? AND ${OUVERT} GROUP BY 1,2`, d30);
    const urgentes = m.tous(`SELECT c.titre,c.description,c.cwe,c.parc,c.priorite ${DE} WHERE c.priorite<=2 AND c.date_ref>=? AND ${OUVERT}`, d30), prod = new Map();
    for (const c of urgentes) for (const nom of c.parc?.split('|') ?? []) { const e = prod.get(nom) ?? { nom, p1: 0, p2: 0 }; e['p' + c.priorite]++; prod.set(nom, e); }
    const AVIS = `genre IN ('bulletin','cert') AND parc IS NOT NULL`;
    const type = typeAttaque;
    const presse = m.tous(`SELECT id,titre,url,editeur,date FROM bulletin WHERE genre='actu' AND attaque=1 AND date>=? ORDER BY date DESC`, d14).map(x => ({ ...x, type: type(x.titre) }));
    const fam = new Map(), sys = systemes().filter(x => !x.ancien);
    for (const x of sys) { const e = fam.get(x.groupe) ?? { nom: x.groupe, ok: 0, proche: 0, fini: 0 }; e[{ supporte: 'ok', proche: 'proche' }[x.statut] ?? 'fini']++; fam.set(x.groupe, e); }
    const vic = m.tous('SELECT id,nom,groupe,pays,date FROM victime WHERE date>=? ORDER BY date DESC', d30);
    return {
      prio: [1, 2, 3, 4].map(p => { const l = parPrio.filter(x => x.p === p); return { p, total: l.reduce((s, x) => s + x.n, 0), jours: serie(l, ['n']) }; }),
      impacts: compter(urgentes, libelleImpact), produits: [...prod.values()].sort((a, b) => b.p1 - a.p1 || b.p2 - a.p2),
      cve: serie(m.tous(`SELECT substr(publie,1,10) j, sum(COALESCE(cvss,0)<9) autres, sum(COALESCE(cvss,0)>=9) critiques FROM cve WHERE publie>=? GROUP BY 1`, d14), ['autres', 'critiques']),
      bulletins: serie(m.tous(`SELECT substr(date,1,10) j, count(*) n FROM bulletin WHERE ${AVIS} AND date>=? GROUP BY 1`, d14), ['n']),
      editeurs: m.tous(`SELECT editeur nom, count(*) n FROM bulletin WHERE ${AVIS} AND date>=? GROUP BY 1 ORDER BY 2 DESC`, d14),
      presse: serie(m.tous(`SELECT substr(date,1,10) j, sum(attaque) attaques, sum(NOT attaque) autres FROM bulletin WHERE genre='actu' AND date>=? GROUP BY 1`, d14), ['attaques', 'autres']),
      types: compter(presse, x => x.type), articles: presse.slice(0, 6),
      victimes: { total: vic.length, debut: m.un('SELECT min(date) d FROM main.victime WHERE date>=?', d30).d, pays: compter(vic.filter(x => x.pays), x => x.pays), sansPays: vic.filter(x => !x.pays).length, groupes: compter(vic, x => x.groupe), dernieres: vic.slice(0, 6) },
      systemes: ORDRE.map(g => fam.get(g)).filter(Boolean), fins: sys.filter(x => x.statut === 'proche').sort((a, b) => a.jours - b.jours).map(({ id, nom, edition, fin, jours }) => ({ id, nom, edition, fin, jours })),
      cas: { faits: m.un('SELECT count(*) n FROM entrainement').n, total: CAS.length },
      alertes: m.tous(`SELECT gravite k, count(*) n FROM alerte WHERE statut='nouvelle' GROUP BY 1`), incidents: m.tous(`SELECT statut k, count(*) n FROM incident GROUP BY 1`),
    };
  }
  /** Chiffres propres à chaque page. */
  const joursDe = n => Array.from({ length: n }, (_, i) => depuis(n - 1 - i).slice(0, 10));
  const PAGES = {
    cve: () => ({
      prio: m.tous(`SELECT c.priorite p, count(*) n ${DE} WHERE c.parc IS NOT NULL AND c.date_ref>=? AND ${OUVERT} GROUP BY 1`, depuis(30)),
      risques: m.tous(`SELECT ${cas(RISQUE)} r, ${cas(GRAVE)} g, count(*) n ${DE} WHERE c.parc IS NOT NULL AND c.date_ref>=? AND ${OUVERT} GROUP BY 1,2`, depuis(30)),
      urgentes: m.tous(`SELECT ${COLS} ${DE} WHERE c.priorite=1 AND c.date_ref>=? AND ${OUVERT} ORDER BY c.date_ref DESC LIMIT 4`, depuis(30)).map(allege),
      suivi: m.tous(`SELECT COALESCE(t.statut,'a_traiter') k, count(*) n ${DE} WHERE c.priorite<=2 AND c.date_ref>=? GROUP BY 1`, depuis(30)),
    }),
    bulletins: () => { const jours = joursDe(14), n = (j, plus = '') => m.un(`SELECT count(*) n FROM bulletin WHERE genre IN ('bulletin','cert') AND date>=?${plus}`, j).n; return { jours, jour: n(jours[13]), semaine: n(jours[7]), parc: n(jours[7], ' AND parc IS NOT NULL'), depuis: jours[7],
      lire: m.tous(`SELECT id,editeur,titre,date,gravite,parc FROM bulletin WHERE genre IN ('bulletin','cert') AND parc IS NOT NULL AND lower(gravite) IN ('exploitée','critique','critical','alerte') AND date>=? ORDER BY lower(gravite)='alerte' DESC, lower(gravite)='exploitée' DESC, date DESC LIMIT 5`, jours[0]), cases: m.tous(`SELECT editeur nom, substr(date,1,10) j, count(*) n FROM bulletin WHERE genre IN ('bulletin','cert') AND date>=? GROUP BY 1,2`, jours[0]) }; },
    actus: () => PAGES.presse(' AND attaque=1'),
    presse: (plus = '') => { const jours = joursDe(14); return { jours, cases: m.tous(`SELECT editeur nom, substr(date,1,10) j, count(*) n FROM bulletin WHERE genre='actu'${plus} AND date>=? GROUP BY 1,2`, jours[0]), parc: m.tous(`SELECT parc FROM bulletin WHERE genre='actu'${plus} AND parc IS NOT NULL AND date>=?`, depuis(30)).flatMap(x => x.parc.split('|')).reduce((o, k) => ({ ...o, [k]: (o[k] ?? 0) + 1 }), {}) }; },
    ransomware: () => { const jours = joursDe(14), l = m.tous(`SELECT editeur, substr(date,1,10) j FROM bulletin WHERE genre='actu' AND ${RANCON} AND date>=?`, jours[0]), medias = new Map(); for (const x of l) medias.set(x.editeur, (medias.get(x.editeur) ?? 0) + 1); return { jours: jours.map(j => ({ j, n: l.filter(x => x.j === j).length })), medias: [...medias].map(([nom, n]) => ({ nom, n })).sort((a, b) => b.n - a.n), semaine: l.filter(x => x.j >= jours[7]).length }; },
    darkweb: () => { const jours = joursDe(30), c = new Map(m.tous('SELECT substr(date,1,10) j, count(*) n FROM victime WHERE date>=? GROUP BY 1', jours[0]).map(x => [x.j, x.n])), d = m.un('SELECT min(date) d FROM main.victime').d?.slice(0, 10);
      return { jours: jours.filter(j => d && j >= d).map(j => ({ j, n: c.get(j) ?? 0 })), groupes: m.tous('SELECT groupe nom, count(*) n FROM victime WHERE date>=? GROUP BY lower(groupe) ORDER BY 2 DESC LIMIT 14', depuis(30)) }; },
    outils: () => { const jours = joursDe(14), l = m.tous(`SELECT editeur nom, substr(date,1,10) j, nature k, count(*) n FROM bulletin WHERE genre='outil' AND date>=? GROUP BY 1,2,3`, jours[0]), vide = Object.fromEntries(Object.keys(NATURES).map(k => [k, 0])), par = new Map(jours.map(j => [j, { j, ...vide }])); for (const x of l) if (x.k) { const e = par.get(x.j); if (e) e[x.k] += x.n; }
      return { equipements: equipements(), versions: correctifsMs(), jours, parJour: [...par.values()], cases: Object.values(l.reduce((o, x) => { const c = o[x.nom + x.j] ??= { nom: x.nom, j: x.j, n: 0 }; c.n += x.n; return o; }, {})), natures: Object.fromEntries(m.tous(`SELECT nature k, count(*) n FROM bulletin WHERE genre='outil' AND nature IS NOT NULL AND date>=? GROUP BY 1`, depuis(30)).map(x => [x.k, x.n])),
        preparer: m.tous(`SELECT id,editeur,titre,date FROM bulletin WHERE genre='outil' AND nature='prep' AND date>=? ORDER BY date DESC LIMIT 8`, depuis(90)) }; },
    alertes: () => { const jours = joursDe(14), c = new Map(m.tous('SELECT substr(date,1,10) j, count(*) n FROM alerte WHERE date>=? GROUP BY 1', jours[0]).map(x => [x.j, x.n]));
      return { jours: jours.map(j => ({ j, n: c.get(j) ?? 0 })), gravites: m.tous('SELECT gravite k, count(*) n FROM alerte GROUP BY 1'), origines: m.tous(`SELECT COALESCE(NULLIF(origine,''),'Non précisée') nom, count(*) n FROM alerte GROUP BY 1 ORDER BY 2 DESC LIMIT 8`) }; },
    incidents: () => ({ statuts: m.tous('SELECT statut k, count(*) n FROM incident GROUP BY 1'), gravites: m.tous(`SELECT gravite k, count(*) n FROM incident GROUP BY 1`), tactiques: m.tous(`SELECT j.value k, count(*) n FROM incident i, json_each(COALESCE(i.tactiques,'[]')) j GROUP BY 1`) }),
  };
  const typeAttaque = t => /ransom|rançon|extor/i.test(t) ? 'Ransomware et extorsion' : /breach|leak|fuite|donn[ée]es|data theft|stolen|steal|stole|expos/i.test(t) ? 'Fuite ou vol de données' : /zero-?day|unpatched|exploit|flaw|vulnerab|\bbugs?\b|faille|correctif/i.test(t) ? 'Faille attaquée ou sans correctif' : 'Piratage et intrusion';

  // ---------- Équipements : tout ce que la base sait sur un produit du parc ----------
  const concerne = nom => { const f = OUTILS[nom] ?? []; return [`(('|'||COALESCE(parc,'')||'|') LIKE ? ESCAPE '\\'${f.length ? ` OR editeur IN (${f.map(() => '?')})` : ''})`, [`%|${nom.replace(/[\\%_]/g, '\\$&')}|%`, ...f]]; };
  function equipements() {
    const der = new Map(); for (const x of m.tous('SELECT parc,date_ref d FROM cve WHERE parc IS NOT NULL')) for (const k of x.parc.split('|')) if (!(der.get(k) >= x.d)) der.set(k, x.d);
    const cve = new Map(compterParc(30).map(x => [x.nom, x])), t = Date.now(), bul = new Map();
    for (const b of m.tous(`SELECT parc FROM bulletin WHERE genre IN ('bulletin','cert') AND parc IS NOT NULL AND date>=?`, depuis(30))) for (const k of b.parc.split('|')) bul.set(k, (bul.get(k) ?? 0) + 1);
    const news = m.tous(`SELECT id,editeur,titre,date,parc FROM bulletin WHERE genre='outil' ORDER BY date DESC`).map(x => ({ ...x, p: x.parc?.split('|') ?? [], s: Math.floor((t - Date.parse(x.date)) / (7 * JOUR)) }));
    return m.parc().filter(e => e.actif !== false).map(e => {
      const f = OUTILS[e.nom] ?? [], l = news.filter(x => x.p.includes(e.nom) || f.includes(x.editeur)), c = cve.get(e.nom) ?? {}, semaines = Array(12).fill(0); for (const x of l) if (x.s < 12) semaines[x.s]++;
      return { nom: e.nom, outil: Object.hasOwn(OUTILS, e.nom), flux: f.length > 0, semaines, nouveautes: semaines.reduce((s, n) => s + n, 0), derniere: l[0] && { id: l[0].id, titre: l[0].titre, date: l[0].date }, bulletins: bul.get(e.nom) ?? 0, cve: c.total ?? 0, critiques: c.critiques ?? 0, exploitees: c.exploitees ?? 0, derCve: der.get(e.nom) ?? null };
    });
  }
  /** Pour chaque version de Windows et d'Exchange : le dernier correctif de sécurité et les failles qu'il ferme (données Microsoft, 90 jours). */
  function correctifsMs() {
    const v = new Map();
    for (const c of m.tous(`SELECT id,ms,exploite,date_ref FROM cve WHERE ms IS NOT NULL AND (produits LIKE '%windows%' OR produits LIKE '%exchange server%') AND date_ref>=?`, depuis(90))) for (const k of JSON.parse(c.ms).kbs ?? []) {
      const vus = new Set(); for (const p of k.produits ?? []) {
        const x = versionMs(p); if (!x || !k.build || vus.has(x.nom)) continue; vus.add(x.nom);
        if (!v.has(x.nom)) v.set(x.nom, { ...x, brut: p, kbs: new Map() }); const q = v.get(x.nom).kbs;
        if (!q.has(k.kb)) q.set(k.kb, { kb: k.kb, url: k.url, build: k.build, dates: {}, cves: new Set(), ex: new Set() }); const y = q.get(k.kb), j = c.date_ref.slice(0, 10);
        y.cves.add(c.id); if (c.exploite) y.ex.add(c.id); y.dates[j] = (y.dates[j] ?? 0) + 1;
      }
    }
    const attente = new Map(); for (const c of m.tous(`SELECT c.id,c.produits,c.exploite FROM cve c WHERE ${SANS} AND c.date_ref>=?`, depuis(90))) for (const p of c.produits.split('; ')) { const x = versionMs(p.replace(/^microsoft /, '')); if (x) (attente.get(x.nom) ?? attente.set(x.nom, new Set()).get(x.nom)).add(c.id); }
    const cmp = (a, b) => { const p = a.split('.').map(Number), q = b.split('.').map(Number); for (let i = 0; i < 4; i++) if ((p[i] ?? 0) !== (q[i] ?? 0)) return (p[i] ?? 0) - (q[i] ?? 0); return 0; }, sys = systemes();
    return [...v.values()].map(({ groupe, nom, brut, kbs }) => {
      const k = [...kbs.values()].sort((a, b) => cmp(b.build, a.build))[0], t = sys.filter(x => motif(x)?.test(brut)).sort((a, b) => (b.fin ?? '9').localeCompare(a.fin ?? '9')), e = t.find(x => !/LTS/.test(x.nom)) ?? t[0], ltsc = e && !['supporte', 'proche'].includes(e.statut) && t.some(x => /LTS/.test(x.nom) && ['supporte', 'proche'].includes(x.statut));
      return { groupe, nom, sans: [...attente.get(nom) ?? []], kb: k.kb, url: k.url, build: k.build.replace(/^10\.0\./, ''), date: Object.entries(k.dates).sort((a, b) => b[1] - a[1])[0][0], cves: k.cves.size, exploitees: k.ex.size, statut: e?.statut ?? null, seul: e && /LTS/.test(e.nom) || ltsc ? 'LTSC' : null, sys: e?.id ?? null, parc: trouverParc(m.regles, 'Microsoft ' + brut.replace(/^Microsoft /, '')) };
    }).sort((a, b) => b.nom.localeCompare(a.nom, 'fr', { numeric: true }));
  }

  function equipement(nom) {
    const e = equipements().find(x => x.nom === nom); if (!e) throw new Erreur(404, 'Équipement absent de ton parc');
    const [ou, a] = concerne(nom), l = (g, n) => m.tous(`SELECT id,editeur,titre,url,date,gravite${g.includes('outil') ? ',resume' : ''} FROM bulletin WHERE ${g} AND ${ou} ORDER BY date DESC LIMIT ${n}`, ...a);
    return { ...e, versions: correctifsMs().filter(x => x.parc?.split('|').includes(nom)), news: l(`genre='outil'`, 12).map(({ resume, ...b }) => ({ ...b, versions: versionsCitees(`${b.titre} ${resume}`) })), avis: l(`genre IN ('bulletin','cert')`, 10), presse: l(`genre='actu'`, 6), cves: m.tous(`SELECT ${COLS} ${DE} WHERE ('|'||c.parc||'|') LIKE ? ESCAPE '\\' AND c.date_ref>=? ORDER BY ${e.cve ? '' : 'substr(c.date_ref,1,10) DESC, '}c.priorite, c.cvss DESC, c.date_ref DESC LIMIT 10`, a[0], e.cve ? depuis(30) : '').map(allege) };
  }

  // ---------- Systèmes ----------
  const systemes = () => { const t = Date.now(); return m.tous('SELECT * FROM fin_support').map(x => decrire(x, t)); };
  const cvesDe = (x, jours) => { const re = motif(x); return re ? m.tous(`SELECT ${COLS} ${DE} WHERE c.produits LIKE ? AND c.date_ref>=? AND ${OUVERT} ORDER BY c.exploite DESC, c.priorite, c.cvss DESC`, x.produit === 'msexchange' ? '%exchange server%' : '%windows%', depuis(jours)).filter(c => re.test(c.produits)) : null; };
  function listeSystemes() {
    const ex = m.tous(`SELECT c.produits ${DE} WHERE c.exploite=1 AND (c.produits LIKE '%windows%' OR c.produits LIKE '%exchange server%') AND c.date_ref>=? AND ${OUVERT}`, depuis(90));
    return systemes().map(x => { const re = motif(x); return { ...x, exploitees: re ? ex.filter(c => re.test(c.produits)).length : null }; });
  }
  function systeme(id) {
    const l = systemes(), x = l.find(y => y.id === id); if (!x) throw new Erreur(404, 'Version inconnue');
    const suite = ['supporte'].includes(x.statut) ? null : remplacant(l, x), precis = cvesDe(x, 90);
    const cves = precis ?? m.tous(`SELECT ${COLS} ${DE} WHERE c.produits LIKE ? AND c.priorite<=2 AND c.date_ref>=? AND ${OUVERT} ORDER BY c.exploite DESC, c.date_ref DESC`, FAMILLE[x.produit] ?? '', depuis(90));
    return { ...x, ...expliquer(x, suite), suite: suite && { id: suite.id, nom: suite.nom, edition: suite.edition, fin: suite.fin }, precis: !!precis, total: cves.length, exploitees: cves.filter(c => c.exploite).length, cves: cves.slice(0, 12).map(allege) };
  }
  function bulletinDe(id) {
    const b = m.un('SELECT * FROM bulletin WHERE id=?', id ?? ''); if (!b) throw new Erreur(404, 'Publication introuvable');
    const cves = JSON.parse(b.cves), vues = new Map(cves.slice(0, 60).map(c => [c, m.un(`SELECT ${COLS} ${DE} WHERE c.id=?`, c)]));
    return { ...b, type: b.attaque ? typeAttaque(b.titre) : null, cves: cves.slice(0, 60).map(c => (vues.get(c) ? allege(vues.get(c)) : { id: c })).sort((x, y) => (x.priorite ?? 9) - (y.priorite ?? 9)), nCves: cves.length,
      autres: m.tous('SELECT id,titre,date FROM bulletin WHERE editeur=? AND genre=? AND id<>? ORDER BY date DESC LIMIT 5', b.editeur, b.genre, b.id) };
  }
  function victime(id) {
    const v = m.un('SELECT * FROM victime WHERE id=?', id ?? ''); if (!v) throw new Erreur(404, 'Revendication introuvable');
    const g = m.un('SELECT count(*) n, count(DISTINCT pays) p, min(date) d FROM victime WHERE lower(groupe)=lower(?)', v.groupe);
    return { ...v, groupeStats: g, autres: m.tous('SELECT id,nom,pays,date FROM victime WHERE lower(groupe)=lower(?) AND id<>? ORDER BY date DESC LIMIT 8', v.groupe, v.id) };
  }

  function compterParc(j) {
    const c = new Map();
    for (const { parc, exploite, cvss } of m.tous('SELECT parc,exploite,cvss FROM cve WHERE parc IS NOT NULL AND date_ref>=?', depuis(j))) for (const p of parc.split('|')) { const e = c.get(p) ?? { nom: p, total: 0, exploitees: 0, critiques: 0 }; e.total++; e.exploitees += exploite; e.critiques += cvss >= 9 ? 1 : 0; c.set(p, e); }
    return [...c.values()].sort((a, b) => b.exploitees - a.exploitees || b.total - a.total);
  }

  /** Versions corrigées : lues chez CVE.org à l'ouverture de la fiche, gardées 24 h. */
  async function correctifs(id) {
    const r = m.un('SELECT * FROM correctif WHERE cve=?', id);
    if (r && r.date > depuis(1)) return JSON.parse(r.donnees);
    const [, an, num] = id.split('-');
    try {
      const d = correctifsCveOrg(await (await requete(`https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/${an}/${num.slice(0, -3)}xxx/${id}.json`, { delai: 8e3 })).json());
      m.exec('INSERT OR REPLACE INTO correctif VALUES(?,?,?)', id, JSON.stringify(d), maintenant()); return d;
    } catch { return r ? JSON.parse(r.donnees) : null; }
  }

  async function ficheCve(id) {
    id = id.toUpperCase(); if (!/^CVE-\d{4}-\d{4,7}$/.test(id)) throw new Erreur(400, 'Identifiant CVE invalide');
    const lire = () => m.un('SELECT c.*, COALESCE(t.statut,\'a_traiter\') statut, t.note, t.maj triage_maj FROM cve c LEFT JOIN triage t ON t.cve=c.id WHERE c.id=?', id);
    let c = lire();
    if (!c) { // absente de la base locale : lecture en direct chez CVE.org
      const [, an, num] = id.split('-');
      const r = await requete(`https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/${an}/${num.slice(0, -3)}xxx/${id}.json`, { delai: 20e3 }).catch(e => { throw new Erreur(e.message === 'HTTP 404' ? 404 : 502, e.message === 'HTTP 404' ? `${id} n'existe pas ou n'est pas encore publiée` : 'CVE.org ne répond pas'); });
      const { rejete, ...x } = deCveOrg(await r.json()); if (rejete) throw new Erreur(404, `${id} a été rejetée`);
      m.fusionner({ ...x, vu: x.publie }); c = lire();
    }
    c = { ...c, ms: JSON.parse(c.ms || 'null') };
    return { ...c, pays: alertants(id, c.kev_date), refs: JSON.parse(c.refs || '[]'), fiche: fiche(c, await correctifs(id)),
      bulletins: m.tous('SELECT b.id,b.genre,b.editeur,b.titre,b.url,b.date,b.resume FROM bulletin_cve x JOIN bulletin b ON b.id=x.bulletin WHERE x.cve=? ORDER BY b.date DESC LIMIT 25', id),
      incidents: m.tous(`SELECT i.id,i.titre,i.statut FROM incident i, json_each(i.cves) j WHERE j.value=?`, id) };
  }

  /** Un article parle de ransomware si son titre ou son résumé le dit. */
  const RANCON = ['ransom', 'rançon', 'rancon'].map(x => `titre||' '||resume LIKE '%${x}%'`).join(' OR ').replace(/^.*$/, '($&)');
  function filtreBul(p) {
    const w = ['1=1'], a = [];
    const g = p.get('genre'); if (g === 'avis') w.push(`genre IN ('bulletin','cert')`); else if (g) { w.push('genre=?'); a.push(g); }
    if (p.get('editeur')) { w.push('editeur=?'); a.push(p.get('editeur')); }
    if (p.get('parc') === '1') w.push('parc IS NOT NULL');
    if (p.get('cert') === '1') w.push(`genre='cert'`);
    if (p.get('attaque') === '1') w.push('attaque=1');
    if (p.get('rancon') === '1') w.push(RANCON);
    if (p.get('nonlu') === '1') w.push(NL.bul);
    if (unPays(p)) { w.push('instr(pays,?)>0'); a.push(`|${unPays(p)}|`); }
    if (recents(p)) { w.push('vu>=?'); a.push(depuis(recents(p))); }
    if (p.get('grave') === '1') w.push(`lower(gravite) IN ('exploitée','critique','critical','alerte')`);
    if (p.get('exploite') === '1') w.push(`(lower(COALESCE(gravite,''))='exploitée' OR id IN (SELECT x.bulletin FROM bulletin_cve x JOIN cve ON cve.id=x.cve WHERE cve.exploite=1))`);
    if (p.get('corrige') === '1') w.push(`cves<>'[]'`);
    if (Object.hasOwn(NATURES, p.get('nature') ?? '')) { w.push('nature=?'); a.push(p.get('nature')); }
    if (unJour(p)) { w.push('substr(date,1,10)=?'); a.push(unJour(p)); }
    if (/^\d{1,3}$/.test(p.get('jours') ?? '')) { w.push('date>=?'); a.push(depuis(+p.get('jours'))); }
    if (/^\d{4}-\d\d-\d\d$/.test(p.get('depuis') ?? '')) { w.push('date>=?'); a.push(p.get('depuis')); }
    if (/^\d{1,2}$/.test(p.get('sem') ?? '')) { w.push('date>? AND date<=?'); a.push(depuis((+p.get('sem') + 1) * 7), depuis(+p.get('sem') * 7)); }
    if (p.get('equip')) { const [ou, b] = concerne(p.get('equip')); w.push(ou); a.push(...b); }
    const q = p.get('q')?.trim(); if (q) { const [ou, b] = motsDans("titre||' '||resume||' '||editeur||' '||cves", q); w.push(ou); a.push(...b); }
    return [w.join(' AND '), a];
  }
  function bulletins(p) {
    const [ou, a] = filtreBul(p), page = Math.max(0, +(p.get('page') || 0) | 0), n = p.get('type') ? {} : { ...compter('bul', p), parPays: parPays('bul', p) }, tri = ordre(p, { date: ['date', 'DESC'], titre: ['titre COLLATE NOCASE', 'ASC'], cve: ['json_array_length(cves)', 'DESC'] }, 'date') + ', date DESC, id';
    if (p.get('type')) { const l = m.tous(`SELECT *,${NL.bul} nl FROM bulletin WHERE ${ou} AND attaque=1 AND date>=? ORDER BY ${tri}`, ...a, depuis(13).slice(0, 10)).filter(b => typeAttaque(b.titre) === p.get('type')); return { total: l.length, page, taille: 60, lignes: l.slice(page * 60, page * 60 + 60).map(b => ({ ...b, cves: JSON.parse(b.cves), versions: b.genre === 'outil' ? versionsCitees(`${b.titre} ${b.resume}`) : [], sans: ['actu', 'cert'].includes(b.genre) && annonceSansCorrectif(b.titre) || /^Sans correctif/.test(b.resume) })) }; }
    return { n, total: m.un(`SELECT count(*) n FROM bulletin WHERE ${ou}`, ...a).n, page, taille: 60, lignes: m.tous(`SELECT *,${NL.bul} nl FROM bulletin WHERE ${ou} ORDER BY ${tri} LIMIT 60 OFFSET ?`, ...a, page * 60).map(b => ({ ...b, cves: JSON.parse(b.cves), versions: b.genre === 'outil' ? versionsCitees(`${b.titre} ${b.resume}`) : [], sans: ['actu', 'cert'].includes(b.genre) && annonceSansCorrectif(b.titre) || /^Sans correctif/.test(b.resume) })) };
  }

  function filtreVic(p) {
    const w = ['1=1'], a = [], q = p.get('q')?.trim();
    if (p.get('nonlu') === '1') w.push(NL.vic);
    if (recents(p)) { w.push('vu>=?'); a.push(depuis(recents(p))); }
    if (p.get('pays')) { w.push('pays=?'); a.push(p.get('pays')); }
    if (unJour(p)) { w.push('substr(date,1,10)=?'); a.push(unJour(p)); }
    if (/^\d{1,3}$/.test(p.get('jours') ?? '')) { w.push('date>=?'); a.push(depuis(+p.get('jours'))); }
    if (p.get('groupe')) { w.push('lower(groupe)=lower(?)'); a.push(p.get('groupe')); }
    if (q) { const [ou, b] = motsDans("nom||' '||groupe||' '||COALESCE(secteur,'')||' '||COALESCE(description,'')", q); w.push(ou); a.push(...b); }
    return [w.join(' AND '), a];
  }
  function victimes(p) {
    const tri = ordre(p, { date: ['date', 'DESC'], cible: ['nom COLLATE NOCASE', 'ASC'], pays: ['pays', 'ASC'], secteur: [`NULLIF(secteur,'') COLLATE NOCASE`, 'ASC'], groupe: ['groupe COLLATE NOCASE', 'ASC'] }, 'date') + ', date DESC, id';
    const [ou, a] = filtreVic(p), page = Math.max(0, +(p.get('page') || 0) | 0), n = j => m.un('SELECT count(*) n FROM victime WHERE date>=?', depuis(j)).n;
    return { n: { ...compter('vic', p), parPays: parPays('vic', p) }, total: m.un(`SELECT count(*) n FROM victime WHERE ${ou}`, ...a).n, page, taille: 60, lignes: m.tous(`SELECT *,${NL.vic} nl FROM victime WHERE ${ou} ORDER BY ${tri} LIMIT 60 OFFSET ?`, ...a, page * 60),
      stats: { debut: m.un('SELECT min(date) d FROM main.victime').d, j1: n(1), j7: n(7), j30: n(30), groupes30: m.un('SELECT count(DISTINCT lower(groupe)) n FROM victime WHERE date>=?', depuis(30)).n, pays30: m.un('SELECT count(DISTINCT pays) n FROM victime WHERE date>=?', depuis(30)).n,
        groupes: m.tous('SELECT max(groupe) nom, count(*) n FROM victime WHERE date>=? GROUP BY lower(groupe) ORDER BY n DESC LIMIT 10', depuis(7)), pays: m.tous('SELECT pays nom, count(*) n FROM victime WHERE date>=? AND pays IS NOT NULL GROUP BY pays ORDER BY n DESC LIMIT 10', depuis(30)) } };
  }

  const editeurs = () => {
    const st = new Map(col.statut().map(s => [s.nom, s]));
    const l = m.tous(`SELECT editeur, count(*) total, sum(date>=?) j7, sum(date>=?) j30, max(date) dernier FROM bulletin WHERE genre IN ('bulletin','cert') GROUP BY editeur`, depuis(7), depuis(30));
    const vus = new Map(l.map(x => [x.editeur, x]));
    return SOURCES.filter(s => ['bulletin', 'cert'].includes(s.genre)).map(s => ({ nom: s.nom, genre: s.genre, ...(vus.get(s.nom) ?? { total: 0, j7: 0, j30: 0 }), erreur: st.get(s.nom)?.erreur, dernier_ok: st.get(s.nom)?.dernier_ok }));
  };

  // ---------- Incidents ----------
  const incident = id => {
    const i = m.un('SELECT * FROM incident WHERE id=?', +id); if (!i) throw new Erreur(404, 'Incident introuvable');
    return { ...i, etapes: JSON.parse(i.etapes || '{}'), cves: JSON.parse(i.cves || '[]'), tactiques: JSON.parse(i.tactiques || '[]'), playbook: PLAYBOOKS[i.type] ?? PLAYBOOKS.autre, playbooks: Object.fromEntries(Object.entries(PLAYBOOKS).map(([k, v]) => [k, v.nom])),
      notes: m.tous('SELECT * FROM incident_note WHERE incident=? ORDER BY id DESC', i.id), iocs: m.tous('SELECT * FROM incident_ioc WHERE incident=? ORDER BY id', i.id), alertes: m.tous('SELECT id,date,titre,gravite,origine,machine,compte FROM alerte WHERE incident=?', i.id) };
  };
  const noter = (id, genre, t) => m.exec('INSERT INTO incident_note(incident,date,genre,texte) VALUES(?,?,?,?)', id, maintenant(), genre, t);
  function creerIncident(b) {
    const titre = chaine(b.titre, 300).trim(); if (!titre) throw new Erreur(400, 'Le titre est obligatoire');
    const type = borne(b.type, Object.keys(PLAYBOOKS), 'autre'), t = maintenant();
    const cves = (Array.isArray(b.cves) ? b.cves : []).filter(c => /^CVE-\d{4}-\d{4,7}$/.test(c)).slice(0, 50);
    const r = m.exec(`INSERT INTO incident(titre,type,gravite,statut,tlp,origine,responsable,description,tactiques,cves,etapes,detecte,cree) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      titre, type, borne(b.gravite, GRAVITES, 'moyenne'), 'ouvert', borne(b.tlp, TLP, 'AMBER'), chaine(b.origine, 200), chaine(b.responsable, 100), chaine(b.description, 20000), JSON.stringify(PLAYBOOKS[type].tactiques), JSON.stringify(cves), '{}', b.detecte ? dateIso(b.detecte) : t, t);
    const id = Number(r.lastInsertRowid); noter(id, 'systeme', 'Incident créé');
    emettre('maj', { quoi: 'incident' }); return incident(id);
  }
  function modifierIncident(id, b) {
    const i = incident(id), maj = {}, t = maintenant();
    const dire = [];
    if (b.gravite !== undefined) { maj.gravite = borne(b.gravite, GRAVITES); dire.push(`Gravité : ${maj.gravite}`); }
    if (b.tlp !== undefined) { maj.tlp = borne(b.tlp, TLP); dire.push(`TLP : ${maj.tlp}`); }
    if (b.type !== undefined) { maj.type = borne(b.type, Object.keys(PLAYBOOKS)); if (maj.type !== i.type) { maj.etapes = '{}'; maj.tactiques = JSON.stringify(PLAYBOOKS[maj.type].tactiques); dire.push(`Playbook : ${PLAYBOOKS[maj.type].nom}`); } }
    for (const [k, n] of [['titre', 300], ['responsable', 100], ['description', 20000], ['conclusion', 20000], ['impact', 5000], ['correction', 5000], ['retenir', 5000]]) if (b[k] !== undefined) maj[k] = chaine(b[k], n);
    if (maj.responsable !== undefined) dire.push(`Responsable : ${maj.responsable || 'aucun'}`);
    if (b.tactiques !== undefined) maj.tactiques = JSON.stringify([].concat(b.tactiques).map(x => chaine(x, 60)).slice(0, 14));
    if (b.etape !== undefined) { const e = { ...i.etapes }; const c = chaine(b.etape.cle, 20); if (b.etape.fait) e[c] = t; else delete e[c]; maj.etapes = JSON.stringify(e); dire.push(`${b.etape.fait ? 'Fait' : 'Décoché'} : ${chaine(b.etape.texte, 200)}`); }
    if (b.statut !== undefined) {
      maj.statut = borne(b.statut, STATUTS); const rang = STATUTS.indexOf(maj.statut);
      if (rang >= 1 && !i.pris) maj.pris = t; if (rang >= 2 && !i.contenu) maj.contenu = t; maj.clos = rang === 3 ? (i.clos ?? t) : null;
      dire.push(`Statut : ${{ ouvert: 'ouvert', en_cours: 'en cours', contenu: 'contenu', clos: 'clos' }[maj.statut]}`);
    }
    const k = Object.keys(maj); if (k.length) m.exec(`UPDATE incident SET ${k.map(x => x + '=?').join(',')} WHERE id=?`, ...k.map(x => maj[x]), i.id);
    for (const d of dire) noter(i.id, 'systeme', d);
    emettre('maj', { quoi: 'incident' }); return incident(id);
  }
  function ajouterIocs(id, l) {
    const i = incident(id); let n = 0;
    m.transaction(() => { for (const x of [].concat(l ?? []).slice(0, 500)) if (['ip', 'domaine', 'url', 'email', 'md5', 'sha1', 'sha256'].includes(x.type)) n += Number(m.exec('INSERT OR IGNORE INTO incident_ioc(incident,type,valeur,note,date) VALUES(?,?,?,?,?)', i.id, x.type, chaine(x.valeur, 2000), chaine(x.note, 300), maintenant()).changes); });
    if (n) noter(i.id, 'systeme', `${n} IOC ajouté(s)`); return incident(id);
  }
  const heures = (a, b) => (new Date(b) - new Date(a)) / 36e5;
  const mediane = l => { if (!l.length) return null; l.sort((a, b) => a - b); const k = l.length >> 1; return l.length % 2 ? l[k] : (l[k - 1] + l[k]) / 2; };
  const statsIncidents = () => { const l = m.tous('SELECT detecte,pris,clos FROM incident'); return { mtta: mediane(l.filter(i => i.pris).map(i => heures(i.detecte, i.pris))), mttr: mediane(l.filter(i => i.clos).map(i => heures(i.detecte, i.clos))) }; };

  // ---------- Alertes ----------
  const normGravite = g => { g = chaine(g, 40).toLowerCase(); return /crit|^5$|sev(erity)? ?1/.test(g) ? 'critique' : /high|elev|élev|haut|^4$/.test(g) ? 'elevee' : /low|info|faible|bas|^[12]$/.test(g) ? 'faible' : 'moyenne'; };
  function ajouterAlerte(b) {
    const titre = chaine(b.titre, 400).trim(); if (!titre) return 0;
    const date = b.date ? dateIso(b.date) : maintenant(), detail = chaine(b.detail, 20000), machine = chaine(b.machine, 200), compte = chaine(b.compte, 200);
    const empreinte = [titre, b.date ? date : maintenant(), machine, compte, chaine(b.reference, 200)].join('|');
    return Number(m.exec(`INSERT OR IGNORE INTO alerte(date,titre,gravite,origine,machine,compte,detail,statut,cree,empreinte) VALUES(?,?,?,?,?,?,?,'nouvelle',?,?)`, date, titre, normGravite(b.gravite), chaine(b.origine, 100), machine, compte, detail, maintenant(), empreinte).changes);
  }
  function importer(csv, origine) {
    const l = lireCsv(chaine(csv, 20_000_000)); if (!l.length) throw new Erreur(400, 'Aucune ligne trouvée dans ce fichier');
    const cols = Object.keys(l[0]), trouver = (...r) => { for (const re of r) { const c = cols.find(x => re.test(x)); if (c) return c; } };
    const c = { titre: trouver(/^(title|titre|alert ?name|alert ?title|incident ?name|rule_?name|search_name|detect_?name|nom)$/i, /title|titre|name|rule/i), gravite: trouver(/^(severity|gravit[eé]|urgency|priority|s[eé]v[eé]rit[eé])/i, /severity|urgency/i),
      date: trouver(/^(_time|timestamp|time ?generated|first ?activity|created|date|detect_?time)/i, /time|date/i), machine: trouver(/^(devicename|computername|hostname|host|dest|machine|impacted devices?)$/i, /device|host|computer/i), compte: trouver(/^(user|username|account|compte|userprincipalname|impacted users?)$/i, /user|account/i), reference: trouver(/^(incident ?id|alert ?id|event_id|detect(ion)?_?id|id)$/i) };
    if (!c.titre) throw new Erreur(400, `Colonne de titre introuvable. Colonnes lues : ${cols.slice(0, 12).join(', ')}`);
    let n = 0; m.transaction(() => { for (const x of l.slice(0, 20000)) n += ajouterAlerte({ titre: x[c.titre], gravite: x[c.gravite], date: x[c.date], machine: x[c.machine], compte: x[c.compte], reference: x[c.reference], origine: chaine(origine, 100) || 'Import CSV', detail: Object.entries(x).filter(([, v]) => v).map(([k, v]) => `${k}: ${v}`).join('\n') }); });
    emettre('maj', { quoi: 'alerte' }); return { ajoutees: n, lues: l.length, doublons: l.length - n, colonnes: c };
  }

  // ---------- Textes à partager ----------
  const fj = d => (d ? new Date(d).toLocaleDateString('fr-FR', { day: 'numeric', month: 'short' }) : '');
  const nomCve = c => c.titre || (c.description ?? '').slice(0, 140);
  function brief() {
    const a = accueil(), L = [`Veille sécurité du ${new Date().toLocaleDateString('fr-FR', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' })}`, `Niveau de menace : ${a.niveau.niveau}/5`, ...(zone ? [`Pays : ${nomPays(zone)}`] : []), ''];
    const e = essentiel(); if (e.length) { L.push('L’essentiel du jour :'); for (const x of e) L.push(`• ${x.tag} : ${x.titre} (${x.detail})`); L.push(''); }
    L.push('À traiter en premier :');
    for (const c of a.priorites.slice(0, 10)) { L.push(`• P${c.priorite} ${c.id} : ${nomCve(c)}${c.cvss ? ` (CVSS ${c.cvss})` : ''}${c.exploite ? ', exploitée' : ''}${c.kev_echeance ? `, échéance CISA ${fj(c.kev_echeance)}` : ''}`); if (c.parc) L.push(`  Parc : ${c.parc.replaceAll('|', ', ')}`); L.push(`  https://nvd.nist.gov/vuln/detail/${c.id}`); }
    if (!a.priorites.length) L.push('• Rien en P1 ou P2 sur 30 jours');
    L.push('', 'Bulletins récents sur le parc :'); for (const b of a.bulletins) L.push(`• ${b.editeur} : ${b.titre} (${fj(b.date)})`, `  ${b.url}`);
    L.push('', 'Attaques dans l’actualité :'); for (const b of a.attaques.slice(0, 5)) L.push(`• ${b.titre} (${b.editeur}, ${fj(b.date)})`);
    L.push('', `Revendications ransomware sur 24 h : ${a.kpi.victimes24} (non vérifiées)`); for (const v of a.victimes.slice(0, 4)) L.push(`• ${v.pays ? nomPays(v.pays) : 'Pays inconnu'} : ${v.nom}, par ${v.groupe} (${fj(v.date)})`);
    return L.join('\n');
  }
  function passation() {
    const L = [`Passation SOC du ${new Date().toLocaleString('fr-FR', { dateStyle: 'full', timeStyle: 'short' })}`, ''], d12 = new Date(Date.now() - 12 * 36e5).toISOString();
    const inc = m.tous(`SELECT * FROM incident WHERE statut<>'clos' ORDER BY CASE gravite WHEN 'critique' THEN 0 WHEN 'elevee' THEN 1 WHEN 'moyenne' THEN 2 ELSE 3 END, id`);
    L.push(`Incidents ouverts : ${inc.length}`);
    for (const i of inc) { const x = incident(i.id), tot = x.playbook.phases.reduce((s, p) => s + p.actions.length, 0); L.push(`• #${i.id} [${i.gravite}] ${i.titre}`, `  Statut ${i.statut.replace('_', ' ')}, responsable ${i.responsable || 'aucun'}, playbook ${Object.keys(x.etapes).length}/${tot}`); const note = x.notes.find(n => n.genre === 'note'); if (note) L.push(`  Dernière note : ${note.texte.slice(0, 300)}`);
      const suite = x.playbook.phases.flatMap((p, a) => p.actions.map((t, b) => [`${a}.${b}`, t])).find(([k]) => !x.etapes[k]); if (suite) L.push(`  Prochaine étape : ${suite[1]}`); }
    const clos = m.tous('SELECT id,titre FROM incident WHERE clos>=?', d12); L.push('', `Clos sur 12 h : ${clos.length}`); for (const i of clos) L.push(`• #${i.id} ${i.titre}`);
    const al = m.tous(`SELECT gravite, count(*) n FROM alerte WHERE statut='nouvelle' GROUP BY gravite`); L.push('', `Alertes à qualifier : ${al.reduce((s, a) => s + a.n, 0)}${al.length ? ' (' + al.map(a => `${a.n} ${a.gravite}`).join(', ') + ')' : ''}`);
    L.push('', 'Failles P1 non traitées :'); for (const c of m.tous(`SELECT ${COLS} ${DE} WHERE c.priorite=1 AND c.date_ref>=? AND ${OUVERT} ORDER BY c.date_ref DESC LIMIT 10`, depuis(30))) L.push(`• ${c.id} : ${nomCve(c)} [${c.statut.replace('_', ' ')}]`);
    return L.join('\n');
  }

  // ---------- Compteurs des filtres et suivi de lecture ----------
  const LISTES = { cve: [filtreCve, DE, 'c.id', EVT, { nonlu: '1', nouveau: '1', exploite: '1', parc: '1', critique: '1', sans: '1', rancon: '1', statut: 'ouvert' }], bul: [filtreBul, 'FROM bulletin', 'id', 'vu', { nonlu: '1', nouveau: '1', exploite: '1', grave: '1', parc: '1', attaque: '1', corrige: '1', nature: 'prep', rancon: '1' }], vic: [filtreVic, 'FROM victime', 'id', 'vu', { nonlu: '1', nouveau: '1' }] };
  const combien = (g, p) => { const [f, de] = LISTES[g], [ou, a] = f(p); return m.un(`SELECT count(*) n ${de} WHERE ${ou}`, ...a).n; };
  /** Pour chaque filtre : combien de résultats si on l'ajoute à ceux déjà choisis. */
  function compter(g, p) { const avec = (k, v) => { const q = new URLSearchParams(p); q.set(k, v); return combien(g, q); }; return { ...Object.fromEntries(Object.entries(LISTES[g][4]).map(([k, v]) => [k, avec(k, v)])), heure: avec('nouveau', 'h') }; }
  /** Liste du filtre « Pays », avec le nombre exact de résultats de chacun. */
  function parPays(g, p) {
    const q = new URLSearchParams(p), avec = k => { const r = new URLSearchParams(q); r.set('pays', k); return combien(g, r); }; q.delete('pays');
    if (g === 'cve') {
      // Une seule requête pour tous les pays. Les États-Unis à part : ils comptent aussi le catalogue de la CISA.
      const [ou, a] = filtreCve(q), c = new Map(m.tous(`SELECT b.pays k, count(DISTINCT c.id) n ${DE} JOIN bulletin_cve x ON x.cve=c.id JOIN bulletin b ON b.id=x.bulletin WHERE ${ou} AND b.genre='cert' AND b.pays IS NOT NULL GROUP BY b.pays`, ...a).map(x => [x.k.replaceAll('|', ''), x.n]));
      return PAYS_CERT.map(k => ({ k, n: k === 'US' ? avec(k) : c.get(k) ?? 0 })).filter(x => x.n).sort((a, b) => b.n - a.n);
    }
    const [, de] = LISTES[g], [ou, a] = LISTES[g][0](q), c = new Map(); for (const x of m.tous(`SELECT pays, count(*) n ${de} WHERE ${ou} AND pays IS NOT NULL GROUP BY pays`, ...a)) for (const k of x.pays.split('|').filter(Boolean)) c.set(k, (c.get(k) ?? 0) + x.n);
    return [...c].map(([k, n]) => ({ k, n })).sort((a, b) => b.n - a.n);
  }
  const GENRES = { bulletins: 'avis', actus: 'actu', presse: 'actu', ransomware: 'actu', outils: 'outil' }, listeDe = { cve: 'cve', bulletins: 'bul', actus: 'bul', presse: 'bul', ransomware: 'bul', outils: 'bul', darkweb: 'vic' };
  const parametres = (page, f) => { const p = new URLSearchParams(f); if (GENRES[page]) p.set('genre', GENRES[page]); if (page === 'ransomware') p.set('rancon', '1'); if (page === 'actus') p.set('attaque', '1'); return p; };
  /** Barre du haut : le même mot cherché dans chaque section, avec le nombre exact et les premiers résultats. */
  function recherche(q, pages) {
    q = (q ?? '').trim().slice(0, 100); if (!q) return [];
    return pages.map(page => {
      const g = listeDe[page], p = parametres(page, new URLSearchParams(page === 'cve' ? { q, jours: '-1' } : { q })), [ou, a] = LISTES[g][0](p), n = combien(g, p);
      const lignes = !n ? [] : g === 'cve' ? m.tous(`SELECT ${COLS} ${DE} WHERE ${ou} ORDER BY c.priorite, c.date_ref DESC LIMIT 5`, ...a).map(allege) : g === 'bul' ? m.tous(`SELECT id,titre,editeur,date,gravite FROM bulletin WHERE ${ou} ORDER BY date DESC LIMIT 5`, ...a) : m.tous(`SELECT id,nom,groupe,pays,date FROM victime WHERE ${ou} ORDER BY date DESC LIMIT 5`, ...a);
      return { page, n, lignes };
    });
  }
  /** Ce qui compte et n'a pas été ouvert. Le filtre renvoyé ouvre exactement cette liste. */
  const nonLus = () => Object.entries({ cve: 'nonlu=1&prio=2', bulletins: 'nonlu=1&parc=1', actus: 'nonlu=1&attaque=1', outils: 'nonlu=1', darkweb: 'nonlu=1', presse: 'nonlu=1', ransomware: 'nonlu=1' }).map(([page, f]) => ({ page, f, n: combien(listeDe[page], parametres(page, f)) }));
  function marquerLu(g, ou, a) { const [, de, id, evt] = LISTES[g], quand = maintenant(); return { quand, n: Number(m.exec(`INSERT OR REPLACE INTO lu SELECT '${g}:'||${id}, ${evt}, ? ${de} WHERE ${ou}`, quand, ...a).changes) }; }

  // ---------- L'essentiel du jour : des faits assemblés par règles fixes, chacun ouvre sa liste ou sa fiche ----------
  const PAS_UN_SUJET = new Set('microsoft google windows apple android cisa anthropic openai linux fbi japan china russia iran france singapore europe american us uk cve week december january friday monday tuesday wednesday thursday christmas github chrome intérieur ministère cyberattaque'.split(' '));
  /** Sujets dont plusieurs médias différents parlent en même temps : noms propres nouveaux depuis 3 jours. */
  function sujets(max) {
    const l = m.tous(`SELECT id,editeur,titre,resume,date,attaque,vu FROM bulletin WHERE genre='actu' AND date>=? ORDER BY date DESC`, depuis(30)), t3 = depuis(3), S = new Map(), avant = new Map(), communs = new Set(l.flatMap(b => `${b.titre} ${b.resume}`.match(/(?<![\p{L}\d-])\p{Ll}[\p{L}\d-]{2,}/gu) ?? []));
    for (const b of l) for (const w of new Set(b.titre.match(/(?<![\p{L}\d-])\p{Lu}[\p{L}\d]{2,}/gu) ?? [])) { const k = w.toLowerCase(); if (PAS_UN_SUJET.has(k) || communs.has(k)) continue; if (b.date < t3) avant.set(k, (avant.get(k) ?? 0) + 1); else if (b.attaque) { const e = S.get(k) ?? { nom: w, medias: new Set(), l: [] }; e.medias.add(b.editeur); e.l.push(b); S.set(k, e); } }
    const pris = new Set(), r = []; for (const [k, e] of [...S].sort((a, b) => b[1].medias.size - a[1].medias.size)) { if (e.medias.size < 3 || (avant.get(k) ?? 0) > e.l.length || e.l.some(b => pris.has(b.id))) continue; for (const b of e.l) pris.add(b.id); r.push({ nom: e.nom, medias: e.medias.size, titre: e.l.at(-1).titre }); if (r.length === max) break; }
    return r;
  }
  /** Avis graves des CERT du pays choisi, sinon de tous les pays : attaques en cours d'abord, puis les plus récents. */
  const alertesCert = (d, fin, max) => m.tous(`SELECT id,titre,date,editeur FROM bulletin WHERE genre='cert' AND lower(gravite) IN ('exploitée','critique','critical','alerte') AND date>=? AND date<? ORDER BY lower(gravite)<>'exploitée', date DESC LIMIT ?`, d, fin, max), teteCert = b => (b.id.startsWith('certfr-alerte:') ? 'Alerte CERT-FR' : 'Avis de CERT');
  function essentiel(p = new URLSearchParams()) {
    const auj = maintenant().slice(0, 10), j = unJour(p) ?? auj, passe = j !== auj, page = p.get('page') || '', max = n => (page ? 8 : n), L = [], s = n => (n > 1 ? 's' : ''), fin = new Date(Date.parse(j) + JOUR).toISOString().slice(0, 10), des = n => (passe ? j : depuis(n));
    const met = (pg, l) => { if (!page || page === pg) for (const x of l()) L.push({ page: pg, ...x }); };
    const nom = c => c.parc?.replaceAll('|', ', ') || (c.produits ?? '').split(/[;,]/)[0].replace(/\b(\p{L}+) \1\b/giu, '$1').slice(0, 40) || c.id, cite = (l, n = 4) => { const u = [...new Set(l.map(nom))]; return u.slice(0, n).join(', ') + (u.length > n ? ` et ${u.length - n} autre${s(u.length - n)}` : ''); };
    const lien = (l, liste) => (l.length === 1 ? { cve: l[0].id } : { aller: liste }), cves = (ou, ...a) => m.tous(`SELECT ${COLS} ${DE} WHERE ${ou}`, ...a);
    met('cve', () => {
      const r = [], ech = passe ? [] : cves(`c.parc IS NOT NULL AND c.kev_echeance>=? AND c.kev_echeance<=? AND ${OUVERT} ORDER BY c.kev_echeance`, j, new Date(Date.now() + 2 * JOUR).toISOString().slice(0, 10));
      for (const c of ech.slice(0, max(3))) r.push({ ton: 'alerte', tag: c.kev_echeance === j ? 'Échéance aujourd’hui' : `Échéance le ${fj(c.kev_echeance)}`, titre: `${nom(c)} : ${nomCve(c)}`, detail: 'Attaques confirmées par la CISA, dans ton parc', cve: c.id });
      const kev = cves(`c.kev_date>=? AND c.kev_date<? AND ${passe ? '1=1' : OUVERT} ORDER BY c.parc IS NULL, c.kev_date DESC`, passe ? j : depuis(3).slice(0, 10), fin).filter(c => !ech.some(e => e.id === c.id)), suivi = m.parc().length, ou = !suivi ? '' : kev.some(c => c.parc) ? ', dont ton parc' : ', hors de ton parc';
      if (kev.length && passe) for (const c of kev.slice(0, max(3))) r.push({ ton: 'alerte', tag: 'Exploité', titre: `${nom(c)} : ${nomCve(c)}`, detail: `Ajoutée au KEV ce jour-là${!suivi ? '' : c.parc ? ', dans ton parc' : ', hors de ton parc'}`, cve: c.id });
      else if (kev.length) r.push({ ton: 'alerte', tag: 'Exploité', titre: cite(kev), detail: `${kev.length} faille${s(kev.length)} ajoutée${s(kev.length)} au KEV en 3 jours${ou}`, ...lien(kev, 'cve?kev=3') });
      for (const c of cves(`${SANS} AND c.date_ref>=? AND c.date_ref<? AND ${passe ? '1=1' : OUVERT} ORDER BY c.exploite DESC, c.date_ref DESC LIMIT 3`, passe ? j : depuis(30), fin)) r.push({ ton: c.exploite ? 'alerte' : 'attention', tag: 'Sans correctif', titre: `${nom(c)} : ${nomCve(c)}`, detail: `${c.exploite ? 'Déjà exploitée' : 'Pas d’attaque connue'}. Mesures provisoires chez Microsoft`, cve: c.id });
      const crit = passe ? cves('c.parc IS NOT NULL AND c.cvss>=9 AND c.publie>=? AND c.publie<? ORDER BY c.cvss DESC', j, fin) : cves(`c.parc IS NOT NULL AND c.exploite=0 AND c.cvss>=9 AND ${EVT}>=? AND c.date_ref>=? AND ${OUVERT} ORDER BY c.cvss DESC`, depuis(1), depuis(30));
      if (crit.length) r.push({ ton: 'attention', tag: 'Critique', titre: cite(crit), detail: `${crit.length} faille${s(crit.length)} CVSS 9 ou plus sur ton parc${passe ? '' : `, vue${s(crit.length)} en 24 h`}`, ...lien(crit, passe ? `cve?parc=1&critique=1&jours=-1&jour=${j}` : 'cve?parc=1&critique=1&nouveau=1') });
      return r;
    });
    met('bulletins', () => { const certs = alertesCert(des(5), fin, max(2)); return [
      ...certs.map(b => ({ ton: 'attention', tag: teteCert(b), titre: b.titre.replace(/ \(\d.*\)$/, ''), detail: `${b.editeur}, le ${fj(b.date)}`, bul: b.id })),
      ...m.tous(`SELECT id,titre,date,editeur,lower(gravite) g FROM bulletin WHERE genre IN ('bulletin','cert') AND parc IS NOT NULL AND id NOT LIKE 'certfr-alerte:%' AND lower(gravite) IN ('exploitée','critique','critical','alerte') AND date>=? AND date<? ORDER BY g<>'exploitée', date DESC LIMIT ?`, des(1), fin, max(2)).map(b => ({ ton: b.g === 'exploitée' ? 'alerte' : 'attention', tag: b.g === 'exploitée' ? 'Bulletin exploité' : 'Bulletin critique', titre: b.titre, detail: `${b.editeur}, le ${fj(b.date)}`, bul: b.id })).filter(b => !certs.some(c => c.id === b.bul))]; });
    met('actus', () => {
      const n = b => +(b.resume.match(/^(\d+) médias/)?.[1] ?? 1), fr = m.tous(`SELECT id,titre,resume,date,editeur,pays FROM bulletin WHERE genre='actu' AND attaque=1 AND date>=? AND date<?`, des(3), fin).sort((a, b) => (zone ? n(b) - n(a) : 0) || b.date.localeCompare(a.date)).slice(0, max(passe ? 5 : 3)), ou = b => { const l = (b.pays ?? '').split('|').filter(Boolean); return zone ?? (l.length === 1 ? l[0] : null); };
      const r = fr.map(b => ({ ton: 'info', tag: ou(b) ? nomPays(ou(b)) : 'Attaque', titre: b.titre, detail: n(b) > 1 ? `${n(b)} médias en parlent` : `${b.editeur}, le ${fj(b.date)}`, bul: b.id }));
      if (!passe) for (const x of sujets(3)) r.push({ ton: 'info', tag: 'On en parle', titre: `${x.nom} : ${x.titre}`, detail: `${x.medias} sources différentes en 3 jours`, aller: 'presse?jours=7&q=' + encodeURIComponent(x.nom) });
      return r;
    });
    met('outils', () => m.tous(`SELECT id,titre,editeur,date,nature FROM bulletin WHERE genre='outil' AND nature IN (${page ? "'prep','secu','dispo','annonce','test'" : "'prep','secu'"}) AND date>=? AND date<? ORDER BY CASE nature WHEN 'prep' THEN 0 WHEN 'secu' THEN 1 WHEN 'dispo' THEN 2 ELSE 3 END, date DESC LIMIT ?`, des(7), fin, max(2)).map(b => ({ ton: b.nature === 'prep' ? 'attention' : b.nature === 'secu' ? 'alerte' : 'info', tag: NATURES[b.nature], titre: b.titre, detail: `${b.editeur}, le ${fj(b.date)}`, bul: b.id })));
    met('darkweb', () => { const v = m.tous(`SELECT id,nom,groupe,date,pays FROM victime WHERE date>=? AND date<? ORDER BY date DESC`, des(2), fin); if (page) return v.slice(0, 8).map(x => ({ ton: 'info', tag: x.pays ? nomPays(x.pays) : 'Pays inconnu', titre: x.nom, detail: `Revendiquée par ${x.groupe}, le ${fj(x.date)}. Non vérifié`, vic: x.id }));
      return v.length ? [{ ton: 'info', tag: 'Dark web', titre: v.slice(0, 4).map(x => x.nom).join(', ') + (v.length > 4 ? ` et ${v.length - 4} autre${s(v.length - 4)}` : ''), detail: `${v.length} entreprise${s(v.length)} ${zone ? `(${nomPays(zone)})` : 'dans le monde'}, revendiquée${s(v.length)} par des groupes ransomware. Non vérifié`, aller: `darkweb?${passe ? 'jour=' + j : 'jours=7'}` }] : []; });
    const T = { alerte: 0, attention: 1, info: 2 }; return L.map((x, n) => [x, n]).sort((a, b) => T[a[0].ton] - T[b[0].ton] || a[1] - b[1]).map(x => x[0]);
  }

  // ---------- Fil des arrivées : tout ce qui vient d'être reçu, dans le parc ou non, du plus récent au plus ancien ----------
  function arrivees() {
    const d1 = depuis(1), d2 = depuis(2), d7 = depuis(7), nb = (s, ...a) => m.un(s, ...a).n, nom = c => c.parc?.replaceAll('|', ', ') || (c.produits ?? '').split(/[;,]/)[0].replace(/\b(\p{L}+) \1\b/giu, '$1').slice(0, 50).trim(), tete = c => { const n = nom(c), t = c.titre || (c.description ?? '').slice(0, 150); return !n || !t ? n || t || c.id : t.toLowerCase().includes(n.toLowerCase().split(' ').at(-1)) ? t : `${n} : ${t}`; };
    const cves = (ou, n, ...a) => m.tous(`SELECT ${COLS} ${DE} WHERE ${ou} ORDER BY substr(${EVT},1,16) DESC, c.exploite DESC, COALESCE(c.cvss,0) DESC LIMIT ${n}`, ...a)
      .map(c => ({ g: 'cve', cve: c.id, x: c.exploite, p: c.priorite, cvss: c.cvss, parc: c.parc ? 1 : 0, titre: tete(c), t: c.evt, d: c.kev_date ?? c.publie }));
    // Un nouveau flux apporte aussi ses vieux articles : seuls ceux de la semaine sont des nouveautés.
    const buls = (g, genres) => m.tous(`SELECT id,genre,editeur,titre,date,gravite,parc,vu FROM bulletin WHERE genre IN (${genres}) AND vu>=? AND date>=? ORDER BY substr(vu,1,16) DESC, date DESC LIMIT ${lim(n[g])}`, d2, d7).map(b => ({ g, bul: b.id, qui: b.editeur, titre: b.titre, grave: /^(exploitée|critique|critical|alerte)$/i.test(b.gravite ?? '') ? 1 : 0, parc: b.parc ? 1 : 0, t: b.vu, d: b.date }));
    const nbBul = genres => nb(`SELECT count(*) n FROM bulletin WHERE genre IN (${genres}) AND vu>=? AND date>=?`, d1, d7);
    // Tout ce qui est arrivé en 24 heures ; s'il y en a moins de 15, on complète avec la veille.
    const lim = x => Math.max(15, x), n = { chaud: nb(`SELECT count(*) n FROM cve c WHERE c.exploite=1 AND ${EVT}>=?`, d1), cve: nb(`SELECT count(*) n FROM cve c WHERE ${EVT}>=?`, d1), bulletins: nbBul("'bulletin','cert'"), actus: nbBul("'actu'"), outils: nbBul("'outil'"), darkweb: nb('SELECT count(*) n FROM victime WHERE vu>=? AND date>=?', d1, d7) };
    return {
      n, chaud: cves(`c.exploite=1 AND ${EVT}>=?`, lim(n.chaud), d2), fort: cves(`c.exploite=0 AND (c.priorite<=2 OR c.cvss>=9) AND ${EVT}>=?`, 10, d2), cve: cves(`${EVT}>=?`, lim(n.cve), d2),
      bulletins: buls('bulletins', "'bulletin','cert'"), actus: buls('actus', "'actu'"), outils: buls('outils', "'outil'"),
      darkweb: m.tous(`SELECT id,nom,groupe,pays,date,vu FROM victime WHERE vu>=? AND date>=? ORDER BY substr(vu,1,16) DESC, date DESC LIMIT ${lim(n.darkweb)}`, d2, d7).map(v => ({ g: 'darkweb', vic: v.id, qui: v.groupe, titre: v.nom, pays: v.pays, t: v.vu, d: v.date })),
    };
  }

  /** « En bref » : d'abord ce qui est arrivé en 24 heures, dans le parc ou non, puis ce qui attend encore. Règles fixes, sans IA : chaque phrase vient d'une requête et ouvre sa liste ou sa fiche. */
  function resume() {
    const auj = maintenant().slice(0, 10), d1 = depuis(1), P = [], s = n => (n > 1 ? 's' : ''), un = (sql, ...a) => m.un(sql, ...a).n, cves = (ou, ...a) => m.tous(`SELECT ${COLS} ${DE} WHERE ${ou}`, ...a), suivi = m.parc().length;
    const et = l => (l.length > 1 ? `${l.slice(0, -1).join(', ')} et ${l.at(-1)}` : l[0] ?? ''), reste = (g, n) => (g.length > n ? [`${g.length - n} autre${s(g.length - n)}`] : []), jm = d => new Date(d.slice(0, 10) + 'T12:00').toLocaleDateString('fr-FR', { day: 'numeric', month: 'short' });
    // Nom lisible : le produit du parc, sinon le début du titre (« GenericObject: … »), sinon le nom du catalogue (« glpi-project glpi » donne « GLPI »).
    const nom = c => {
      if (c.parc) return c.parc.split('|')[0]; const t = c.titre ?? '', p = (c.produits ?? '').split(/[;,]/)[0].replace(/\b(\p{L}+) \1\b/giu, '$1').trim(), debut = /^([^:]{2,30}): /.exec(t)?.[1].trim();
      if (debut && debut.split(' ').length < 5) return debut; const mot = /^\S+ (\S+)$/.exec(p)?.[1], vu = mot && t.match(new RegExp(`(?<![\\p{L}\\d])${mot.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\p{L}\\d])`, 'iu'))?.[0]; return (!t.toLowerCase().includes(p.toLowerCase()) && vu || p).slice(0, 40).trim() || c.id;
    };
    const noms = l => [...new Set(l.map(nom))], lien = (l, aller) => (l.length === 1 ? { cve: l[0].id } : { aller }), ou = l => { const p = noms(l.filter(c => c.parc)); return !suivi ? null : p.length ? `Dans ton parc : ${et([...p.slice(0, 3), ...reste(p, 3)])}` : 'Hors de ton parc'; };

    // ---- Nouveau en 24 heures ----
    const chaud = cves(`c.exploite=1 AND ${EVT}>=? ORDER BY substr(${EVT},1,16) DESC, c.cvss DESC`, d1), gc = noms(chaud);
    P.push(chaud.length ? { ton: 'alerte', tete: 'Nouvelles attaques', texte: `${et([...gc.slice(0, 3), ...reste(gc, 3)])}.`, note: ou(chaud), t: chaud[0].evt, ...lien(chaud, 'cve?exploite=1&nouveau=1') } : { ton: 'info', tete: 'Nouvelles attaques', texte: 'aucune faille exploitée de plus en 24 heures.', aller: 'cve?kev=7' });
    const crit = cves(`c.cvss>=9 AND ${EVT}>=? ORDER BY substr(${EVT},1,16) DESC, c.parc IS NULL, c.cvss DESC`, d1), gk = noms(crit.filter(c => !c.exploite));
    if (gk.length) P.push({ ton: 'attention', tete: 'Nouveau et critique', texte: `${crit.length} faille${s(crit.length)} : ${et([...gk.slice(0, 3), ...reste(gk, 3)])}.`, t: crit[0].evt, ...lien(crit, 'cve?critique=1&nouveau=1') });
    const [bul] = m.tous(`SELECT id,titre,editeur,vu FROM bulletin WHERE genre IN ('bulletin','cert') AND lower(gravite) IN ('exploitée','critique','critical','alerte') AND vu>=? AND date>=? ORDER BY substr(vu,1,16) DESC, date DESC LIMIT 1`, d1, depuis(3));
    if (bul) P.push({ ton: 'attention', tete: 'Dernier bulletin grave', texte: bul.titre.replace(/ \(\d.*\)$/, ''), note: bul.editeur, t: bul.vu, bul: bul.id });
    for (const b of m.tous(`SELECT id,titre,editeur,vu FROM bulletin WHERE genre='actu' AND attaque=1 AND vu>=? AND date>=? ORDER BY substr(vu,1,16) DESC, date DESC LIMIT 2`, d1, depuis(3))) P.push({ ton: 'info', tete: 'Dans la presse', texte: b.titre, note: b.editeur, t: b.vu, bul: b.id });
    const v = m.tous('SELECT nom,vu FROM victime WHERE vu>=? ORDER BY substr(vu,1,16) DESC, date DESC', d1);
    if (v.length) P.push({ ton: 'info', tete: 'Ransomware', texte: `${v.length} victime${s(v.length)} : ${et([...v.slice(0, 2).map(x => x.nom), ...reste(v, 2)])}.`, note: 'Non vérifié', t: v[0].vu, aller: 'darkweb?nouveau=1' });

    // ---- Toujours à faire : reste tant que le statut n'a pas changé ----
    const ech = cves(`c.parc IS NOT NULL AND c.exploite=1 AND ${OUVERT} AND c.kev_echeance BETWEEN ? AND ? ORDER BY c.kev_echeance, c.cvss DESC`, auj, new Date(Date.now() + 2 * JOUR).toISOString().slice(0, 10)), ge = [...new Map(ech.map(c => [nom(c), c.kev_echeance]).reverse()).entries()].reverse();
    if (ech.length) P.push({ vieux: 1, ton: 'alerte', tete: 'Échéance proche', texte: `${et([...ge.slice(0, 4).map(([n, d]) => `${n} (${d === auj ? 'aujourd’hui' : jm(d)})`), ...reste(ge, 4)])}.`, ...lien(ech, 'cve?niv=1&statut=ouvert') });
    const p1 = un(`SELECT count(*) n ${DE} WHERE c.priorite=1 AND c.date_ref>=? AND ${OUVERT}`, depuis(30)), tard = un(`SELECT count(*) n ${DE} WHERE c.priorite=1 AND c.date_ref>=? AND c.kev_echeance<? AND ${OUVERT}`, depuis(30), auj);
    if (p1) P.push({ vieux: 1, ton: tard ? 'alerte' : 'attention', tete: 'Ton parc', texte: `${p1} faille${s(p1)} P1 à traiter${tard ? `, dont ${tard} hors délai` : ''}.`, aller: 'cve?niv=1&statut=ouvert' });
    const sans = cves(`${SANS} AND c.date_ref>=? AND ${OUVERT} ORDER BY c.exploite DESC, c.date_ref DESC LIMIT 3`, depuis(30));
    if (sans.length) P.push({ vieux: 1, ton: sans.some(c => c.exploite) ? 'alerte' : 'attention', tete: 'Sans correctif', texte: `${et(sans.map(c => `${nom(c)}${c.exploite ? ' (déjà exploitée)' : ''}`))}. Mesures provisoires à appliquer.`, ...lien(sans, 'cve?sans=1') });

    return { titre: chaud.length ? `Nouvelles attaques sur ${et(gc.slice(0, 2))}` : gk.length ? `Failles critiques sur ${et(gk.slice(0, 2))}` : 'Pas de nouvelle attaque en 24 heures', phrases: P };
  }

  // ---------- Routes ----------
  const R = [
    ['GET', /^\/api\/sante$/, () => ({ app: 'veille-soc' })],
    // Dictionnaire préparé par la collecte : { numéro du texte : texte français }.
    ['GET', /^\/api\/trad$/, ({ p }) => { try { return Object.fromEntries(m.tous(`SELECT h,t FROM traduit WHERE t<>'' AND h IN (SELECT value FROM json_each(?))`, JSON.stringify((p.get('h') ?? '').split(',').slice(0, 400).map(Number))).map(x => [x.h, x.t])); } catch { return {}; } }],
    ['GET', /^\/api\/accueil$/, parZone(() => accueil())],
    ['GET', /^\/api\/graphes$/, parZone(() => graphes())],
    ['GET', /^\/api\/graphes\/(cve|bulletins|actus|presse|ransomware|darkweb|outils|alertes|incidents)$/, a => (a.x[1] === 'outils' ? PAGES.outils() : parZone(({ x }) => PAGES[x[1]]())(a))],
    ['GET', /^\/api\/cve$/, parZone(({ p }) => listeCve(p))],
    ['GET', /^\/api\/cve\/([\w-]+)$/, ({ x }) => ficheCve(x[1])],
    ['POST', /^\/api\/cve\/([\w-]+)\/triage$/, ({ x, b }) => { m.exec('INSERT INTO triage VALUES(?,?,?,?) ON CONFLICT(cve) DO UPDATE SET statut=excluded.statut,note=excluded.note,maj=excluded.maj', x[1].toUpperCase(), borne(b.statut, TRIAGE, 'a_traiter'), chaine(b.note, 5000), maintenant()); emettre('maj', { quoi: 'cve' }); return ficheCve(x[1]); }],
    ['GET', /^\/api\/bulletins$/, a => (a.p.get('genre') === 'outil' ? bulletins(a.p) : parZone(({ p }) => bulletins(p))(a))],
    ['GET', /^\/api\/editeurs$/, parZone(() => editeurs())],
    ['GET', /^\/api\/pays$/, () => listePays()],
    ['GET', /^\/api\/victimes$/, parZone(({ p }) => victimes(p))],
    ['GET', /^\/api\/systemes$/, () => ({ ordre: ORDRE, lignes: listeSystemes() })],
    ['GET', /^\/api\/systeme$/, ({ p }) => systeme(p.get('id'))],
    ['GET', /^\/api\/equipement$/, ({ p }) => equipement(p.get('nom'))],
    ['GET', /^\/api\/bulletin$/, ({ p }) => bulletinDe(p.get('id'))],
    ['GET', /^\/api\/victime$/, ({ p }) => victime(p.get('id'))],
    ['GET', /^\/api\/sources$/, () => col.statut()],
    ['POST', /^\/api\/sources\/tout$/, () => { col.toutRelancer(); return {}; }],
    ['POST', /^\/api\/sources\/([\w-]+)$/, ({ x }) => { if (!col.relancer(x[1])) throw new Erreur(404, 'Source inconnue'); return {}; }],
    ['GET', /^\/api\/parc$/, () => ({ parc: m.parc(), comptes: compterParc(30), equipements: equipements() })],
    ['PUT', /^\/api\/parc$/, ({ b }) => { if (!Array.isArray(b.parc) || b.parc.length > 300) throw new Erreur(400, 'Liste invalide'); const avant = new Set(m.parc().filter(e => e.actif !== false).map(e => e.nom));
      // Un produit sans terme est cherché par son nom : il n'est jamais écarté en silence.
      m.definirParc(b.parc.map(e => { const t = [].concat(e.termes ?? []).map(t => chaine(t, 80).trim()).filter(Boolean).slice(0, 20), nom = chaine(e.nom, 60).replaceAll('|', '/').trim() || (t[0] ?? '').slice(0, 60).replaceAll('|', '/'); return { nom, termes: t.length ? t : [nom], actif: e.actif !== false }; }).filter(e => e.nom)); emettre('maj', { quoi: 'cve' }); if (col.actif) col.relancer('versions');
      const combien = (t, nom) => m.un(`SELECT count(*) n FROM ${t} WHERE ('|'||parc||'|') LIKE ? ESCAPE '\\'`, `%|${nom.replace(/[\\%_]/g, '\\$&')}|%`).n;
      return { parc: m.parc(), comptes: compterParc(30), ajoutes: m.parc().filter(e => e.actif !== false && !avant.has(e.nom)).slice(0, 5).map(e => ({ nom: e.nom, cve: combien('cve', e.nom), bulletins: combien('bulletin', e.nom) })) }; }],
    ['GET', /^\/api\/cles$/, () => Object.fromEntries(SERVICES.map(s => [s, !!cle(s)]))],
    ['PUT', /^\/api\/cles$/, ({ b }) => { borne(b.service, SERVICES); const c = m.reglage('cles', {}); const v = chaine(b.valeur, 300).trim(); if (v) { if (!/^[\x21-\x7e]+$/.test(v)) throw new Erreur(400, 'Clé invalide'); c[b.service] = v; } else delete c[b.service]; m.regler('cles', c); return Object.fromEntries(SERVICES.map(s => [s, !!cle(s)])); }],
    ['GET', /^\/api\/alertes$/, ({ p }) => { const s = p.get('statut') || 'nouvelle'; return { comptes: Object.fromEntries(m.tous('SELECT statut,count(*) n FROM alerte GROUP BY statut').map(x => [x.statut, x.n])), lignes: m.tous(`SELECT * FROM alerte WHERE statut=? ORDER BY CASE gravite WHEN 'critique' THEN 0 WHEN 'elevee' THEN 1 WHEN 'moyenne' THEN 2 ELSE 3 END, date DESC LIMIT 300`, s) }; }],
    ['POST', /^\/api\/alertes$/, ({ b }) => { if (!ajouterAlerte(b)) throw new Erreur(400, 'Titre manquant ou alerte déjà enregistrée'); emettre('maj', { quoi: 'alerte' }); return {}; }],
    ['POST', /^\/api\/alertes\/import$/, ({ b }) => importer(b.csv, b.origine)],
    ['PATCH', /^\/api\/alertes\/(\d+)$/, ({ x, b }) => { const r = m.exec('UPDATE alerte SET statut=?, note=COALESCE(?,note) WHERE id=?', borne(b.statut, ALERTES, 'nouvelle'), b.note === undefined ? null : chaine(b.note, 5000), +x[1]); if (!r.changes) throw new Erreur(404, 'Alerte introuvable'); emettre('maj', { quoi: 'alerte' }); return {}; }],
    ['POST', /^\/api\/alertes\/(\d+)\/escalader$/, ({ x, b }) => { const a = m.un('SELECT * FROM alerte WHERE id=?', +x[1]); if (!a) throw new Erreur(404, 'Alerte introuvable'); if (a.incident) return incident(a.incident);
      const i = creerIncident({ titre: a.titre, gravite: a.gravite, type: b.type, origine: a.origine, detecte: a.date, description: a.detail });
      m.exec(`UPDATE alerte SET statut='escaladee', incident=? WHERE id=?`, i.id, a.id); return ajouterIocs(i.id, extraireIoc(a.detail).filter(o => !o.privee && o.type !== 'cve')); }],
    ['GET', /^\/api\/incidents$/, () => ({ stats: statsIncidents(), playbooks: Object.fromEntries(Object.entries(PLAYBOOKS).map(([k, v]) => [k, v.nom])), lignes: m.tous(`SELECT id,titre,type,gravite,statut,tlp,responsable,detecte,cree,clos,etapes FROM incident ORDER BY statut='clos', CASE gravite WHEN 'critique' THEN 0 WHEN 'elevee' THEN 1 WHEN 'moyenne' THEN 2 ELSE 3 END, id DESC LIMIT 500`).map(i => ({ ...i, fait: Object.keys(JSON.parse(i.etapes || '{}')).length, etapes: undefined, total: (PLAYBOOKS[i.type] ?? PLAYBOOKS.autre).phases.reduce((s, p) => s + p.actions.length, 0) })) })],
    ['POST', /^\/api\/incidents$/, ({ b }) => creerIncident(b)],
    ['GET', /^\/api\/incidents\/(\d+)$/, ({ x }) => incident(x[1])],
    ['PATCH', /^\/api\/incidents\/(\d+)$/, ({ x, b }) => modifierIncident(x[1], b)],
    ['POST', /^\/api\/incidents\/(\d+)\/notes$/, ({ x, b }) => { const i = incident(x[1]), t = chaine(b.texte, 20000).trim(); if (!t) throw new Erreur(400, 'Note vide'); noter(i.id, 'note', t); return incident(i.id); }],
    ['POST', /^\/api\/incidents\/(\d+)\/iocs$/, ({ x, b }) => ajouterIocs(x[1], b.iocs)],
    ['POST', /^\/api\/ioc\/analyser$/, ({ b }) => { const l = extraireIoc(chaine(b.texte, 500_000)); return { iocs: l.map(i => { const c2 = i.type === 'ip' && m.un('SELECT malware FROM ip_c2 WHERE ip=?', i.valeur); const f = i.type === 'cve' && m.un('SELECT exploite,priorite FROM cve WHERE id=?', i.valeur); return { ...i, local: [f && `${f.exploite ? 'Exploitée' : 'CVE suivie'}, P${f.priorite}`, c2 && `C2 ${c2.malware} (Feodo Tracker)`, ...m.tous('SELECT DISTINCT incident FROM incident_ioc WHERE valeur=?', i.valeur).map(o => `Incident #${o.incident}`)].filter(Boolean) }; }), requetes: requetesChasse(l) }; }],
    ['POST', /^\/api\/ioc\/enrichir$/, ({ b }) => { const [i] = extraireIoc(chaine(b.valeur, 2000)); if (!i) throw new Erreur(400, 'IOC non reconnu'); return enrichir(i, cle, requete); }],
    ['GET', /^\/api\/formation$/, () => ({ cas: CAS, memo: MEMO, methode: METHODE, resultats: Object.fromEntries(m.tous('SELECT * FROM entrainement').map(r => [r.cas, r])) })],
    ['POST', /^\/api\/formation\/([a-z]+)$/, ({ x, b }) => { const c = CAS.find(y => y.id === x[1]); if (!c) throw new Erreur(404, 'Cas inconnu'); const total = c.questions.length + 1, s = Math.max(0, Math.min(total, b.score | 0));
      m.exec('INSERT INTO entrainement VALUES(?,?,?,?,1) ON CONFLICT(cas) DO UPDATE SET score=max(score,excluded.score), date=excluded.date, essais=essais+1', c.id, s, total, maintenant()); return {}; }],
    ['GET', /^\/api\/resume$/, parZone(() => resume())],
    ['GET', /^\/api\/recherche$/, a => [...parZone(({ p }) => recherche(p.get('q'), ['cve', 'bulletins', 'presse', 'actus', 'darkweb']))(a), ...recherche(a.p.get('q'), ['outils'])]],
    ['GET', /^\/api\/essentiel$/, parZone(({ p }) => essentiel(p))],
    ['GET', /^\/api\/arrivees$/, parZone(() => arrivees())],
    ['GET', /^\/api\/nonlus$/, parZone(() => nonLus())],
    ['POST', /^\/api\/lu$/, ({ b }) => { borne(b.genre, Object.keys(LISTES)); return marquerLu(b.genre, `${LISTES[b.genre][2]}=?`, [chaine(b.id)]); }],
    ['POST', /^\/api\/lu\/liste$/, parZone(({ b }) => { borne(b.page, Object.keys(listeDe)); const g = listeDe[b.page], p = parametres(b.page, chaine(b.filtre)); p.set('nonlu', '1'); const [ou, a] = LISTES[g][0](p); return marquerLu(g, ou, a); })],
    ['POST', /^\/api\/lu\/annuler$/, ({ b }) => ({ n: Number(m.exec('DELETE FROM lu WHERE quand=?', chaine(b.quand)).changes) })],
    ['GET', /^\/api\/brief$/, parZone(() => ({ texte: brief() }))],
    ['GET', /^\/api\/passation$/, () => ({ texte: passation() })],
  ];
  return R;
}
