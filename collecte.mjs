// Lancé par GitHub toutes les 30 minutes environ : lit les sources une fois, prépare les données chiffrées et envoie les notifications.
// Le journal d'exécution est public : on n'y écrit que des nombres.
import { readFileSync, writeFileSync, existsSync, mkdirSync, rmSync } from 'node:fs';
import { deriver, deriverBrut, deTexte, fermer, fermerListe, fermerNoms, fermerDroits, fermerPour, fusionner, lireListe, mdpPlace, ouvrirCoffre, PLACES, parcDe, sourcesDe, rolesDe, droitsPersoDe, signalDe } from './coffre.mjs';
import { neutraliser } from './amis.mjs';
import { envoyer } from './push.mjs';

const secret = globalThis.VEILLE = JSON.parse(process.env.VEILLE || readFileSync('secret.json', 'utf8'));
const { ouvrir } = await import('./lib/db.mjs'), { Collecteur } = await import('./lib/collecteur.mjs'), { SOURCES, definirPerso } = await import('./lib/sources.mjs'), { FLUX_OUTILS } = await import('./lib/outils.mjs'), { decrire } = await import('./lib/systemes.mjs'), { grossesFuites, messageFuite } = await import('./lib/fuites.mjs');
const JOUR = 864e5, ilya = j => new Date(Date.now() - j * JOUR).toISOString(), ETAT = 'etat/etat.bin', BASE = 'etat/base.db', MINI = 'etat/mini.db', AMIS = 'etat/amis.db';
const sel = new Uint8Array(Buffer.from(secret.sel, 'base64')), cle = await deriver(secret.mdp, sel);
mkdirSync('etat', { recursive: true }); mkdirSync('site', { recursive: true }); for (const f of [BASE, BASE + '-wal', BASE + '-shm', MINI, AMIS]) rmSync(f, { force: true });

// 0. Liste envoyée par l'application : accès, et produits suivis s'ils ont été changés dans « Mon parc ».
let connue = [], recue = []; try { if (existsSync('acces.bin')) connue = fusionner(await lireListe(cle, new Uint8Array(readFileSync('acces.bin')))); } catch { console.log('Liste des accès illisible : le mot de passe du propriétaire a changé.'); }
if (process.env.LISTE?.trim()) try { recue = await lireListe(cle, deTexte(process.env.LISTE)); console.log('Liste des accès reçue.'); } catch { console.log('Liste reçue illisible : ignorée.'); }
const l = fusionner([...connue, ...recue]); if (parcDe(l)) secret.parc = parcDe(l).l; const perso = sourcesDe(l)?.l ?? []; definirPerso(perso); const droits = rolesDe(l)?.r, dp = droitsPersoDe(l);

// 1. État du passage précédent.
if (existsSync(ETAT)) { try { writeFileSync(BASE, await ouvrirCoffre(cle, new Uint8Array(readFileSync(ETAT)))); } catch { console.log('État précédent illisible : on repart de zéro.'); rmSync(BASE, { force: true }); } }
const m = ouvrir(BASE);
const parcChange = JSON.stringify(m.reglage('parc')) !== JSON.stringify(secret.parc);
if (m.reglage('parc') && JSON.stringify(m.reglage('parc')) !== JSON.stringify(secret.parc)) m.definirParc(secret.parc); else m.regler('parc', secret.parc);
// Une source retirée part avec ses articles.
for (const { id } of m.tous("SELECT id FROM source WHERE id LIKE 'perso-%'")) if (!perso.some(x => x.id === id)) { m.exec('DELETE FROM bulletin WHERE id LIKE ?', id + ':%'); m.exec('DELETE FROM source WHERE id=?', id); }

// 2. Une lecture de chaque source, dix à la fois. L'EPSS passe en dernier pour noter les failles qui viennent d'arriver.
const col = new Collecteur(m, () => {}, n => (n === 'nvd' ? process.env.CLE_NVD ?? '' : '')); col.relancer = () => true;
const due = s => { if (s.id === 'versions' && parcChange) return true; const r = m.un('SELECT dernier_ok,erreur FROM source WHERE id=?', s.id); return !r?.dernier_ok || r.erreur || Date.now() - Date.parse(r.dernier_ok) > s.chaque * 900; };
if (!process.argv.includes('--sans-collecte')) {
  const file = SOURCES.filter(s => s.id !== 'epss' && due(s)); let i = 0;
  await Promise.all(Array.from({ length: 10 }, async () => { while (i < file.length) await col.lancer(file[i++]); }));
  if (due({ id: 'epss', chaque: 6 * 3600 }) || !m.reglage('vus')) await col.lancer(SOURCES.find(s => s.id === 'epss'));
}
const st = col.statut(); console.log(`${st.filter(s => s.dernier_ok && !s.erreur).length} sources sur ${st.length} fonctionnent.`);

// Plusieurs téléphones : un code par ligne.
const lireAbonnes = t => { try { return [].concat(JSON.parse(t)); } catch { return t.split('\n').filter(x => x.trim()).flatMap(x => JSON.parse(x)); } };
let abonnes = []; try { abonnes = lireAbonnes(process.env.ABONNEMENT || '[]'); } catch { console.log('Secret ABONNEMENT illisible : copie-le de nouveau depuis le téléphone.'); }

const { estFrancais, traduireTitre, completerDictionnaire, enFrancaisSi } = await import('./lib/traduire.mjs'), { requete } = await import('./lib/sources.mjs');

// Les titres d'abord, pour que les notifications partent en français ; le reste après l'envoi.
const dico = async o => { if (process.env.TRADUCTEUR) console.log('Traduction :', JSON.stringify(await completerDictionnaire(m, o).catch(e => ({ erreur: e.message })))); };
await dico({ titresSeuls: true, secondes: 90 });

// 3. Ce qui mérite une notification. Au tout premier passage, on note l'existant sans prévenir.
const avant = m.reglage('vus'), vus = { p1: [], alertes: [], fins: [], ...avant }, messages = [];
const neufs = (k, l, id) => { const n = l.filter(x => !vus[k].includes(id(x))); vus[k] = [...vus[k], ...n.map(id)].slice(-3000); return avant ? n : []; };
const p1 = neufs('p1', m.tous(`SELECT id,titre,parc FROM cve WHERE priorite=1 AND date_ref>=? ORDER BY date_ref DESC`, ilya(30)), x => x.id);
if (p1.length > 3) messages.push({ titre: `${p1.length} nouvelles failles P1`, corps: [...new Set(p1.flatMap(x => x.parc.split('|')))].join(', ').slice(0, 160), url: './#cve?niv=1&statut=ouvert', tr: ['nouvelles failles P1'] });
else for (const x of p1) messages.push({ titre: `P1 : ${x.parc.replaceAll('|', ', ').slice(0, 60)}`, corps: `${x.titre ? enFrancaisSi(m, x.titre) : x.id}. Déjà exploitée.`.slice(0, 200), url: `./#cve?fiche=${x.id}`, tr: ['Déjà exploitée.'] });
// Failles exploitées hors du parc : à connaître aussi. La première fois, on note l'existant sans prévenir.
const ailleurs = m.tous('SELECT id,titre,produits FROM cve WHERE exploite=1 AND priorite>1 AND kev_date>=? ORDER BY kev_date DESC', ilya(7).slice(0, 10)), hors = avant && !avant.hors ? (vus.hors = ailleurs.map(x => x.id), []) : (vus.hors ??= [], neufs('hors', ailleurs, x => x.id));
const produit = x => (x.produits ?? '').split(/[;,]/)[0].trim().slice(0, 50) || x.id;
if (hors.length > 2) messages.push({ titre: `${hors.length} failles exploitées, hors de ton parc`, corps: [...new Set(hors.map(produit))].join(', ').slice(0, 160), url: './#cve?exploite=1&nouveau=1', tr: ['failles exploitées, hors de ton parc'] });
else for (const x of hors) { const t = x.titre ? enFrancaisSi(m, x.titre) : x.id, corps = ((abonnes.length && x.titre && !estFrancais(t) && await traduireTitre(requete, t, 'en')) || t).slice(0, 200); messages.push({ titre: `Exploitée, hors de ton parc : ${produit(x)}`, corps, url: `./#cve?fiche=${x.id}`, tr: ['Exploitée, hors de ton parc', corps] }); }
for (const x of neufs('alertes', m.tous(`SELECT id,titre FROM bulletin WHERE id LIKE 'certfr-alerte:%' AND date>=?`, ilya(14)), x => x.id).slice(0, 3)) messages.push({ titre: 'Alerte CERT-FR', corps: enFrancaisSi(m, x.titre).slice(0, 200), url: './#bulletins?editeur=CERT-FR%20alertes', tr: ['Alerte', x.titre.slice(0, 200)] });
const fins = m.tous('SELECT * FROM fin_support').map(x => decrire(x)).filter(x => x.statut === 'proche' && x.jours <= 30).map(x => ({ ...x, cran: x.jours <= 7 ? 7 : 30 }));
for (const x of neufs('fins', fins, x => `${x.id}/${x.fin}/${x.cran}`).slice(0, 3)) messages.push({ titre: 'Fin de support proche', corps: `${x.nom}${x.edition ? ` (${x.edition})` : ''} : plus que ${x.jours} jours.`, url: './#systemes?etat=proche', tr: ['Fin de support proche', `plus que ${x.jours} jours`] });
// Grosses fuites et cyberattaques, France et monde : une seule notification par événement.
const fuites = grossesFuites(m, vus.fuites); vus.fuites = fuites.memoire;
// Une notification est toujours en français. Si le traducteur ne répond pas, on dit au moins ce qui se passe en français.
if (abonnes.length) for (const x of fuites.neufs.slice(0, 8)) if (!estFrancais(x.titre) && !x.id.startsWith('perso-')) x.titre = await traduireTitre(requete, x.titre, 'Autodetect') ?? (enFrancaisSi(m, x.titre) !== x.titre ? enFrancaisSi(m, x.titre) : null) ?? `${String(x.resume).match(/^\d+ médias en parlent/)?.[0] ?? 'Article étranger'}. Titre d’origine : ${x.titre}`;
if (fuites.neufs.length > 4) messages.push({ titre: `${fuites.neufs.length} grosses fuites ou cyberattaques`, corps: fuites.neufs.map(x => x.titre).join(' · ').slice(0, 200), url: './#actus?nouveau=h', tr: ['grosses fuites ou cyberattaques', ...(fuites.neufs.some(x => x.id.startsWith('perso-')) ? [] : [fuites.neufs.map(x => x.titre).join(' · ').slice(0, 200)])] }); else for (const x of fuites.neufs) { const f = messageFuite(x); messages.push({ ...f, url: './#actus?nouveau=1', tr: x.id.startsWith('perso-') ? [f.titre] : [f.titre, f.corps] }); }
if (process.env.ESSAI === 'true') messages.unshift({ titre: 'Veille SOC', corps: 'Les notifications marchent.', url: './#accueil', tr: ['Les notifications marchent.'] });

// 4. Envoi. En cas d'échec, on réessaiera au prochain passage.
const [proprio, depot] = (process.env.GITHUB_REPOSITORY || 'exemple/veille').split('/'); let rate = false;
for (const a of abonnes) for (const x of messages) { const code = await envoyer(a, x, secret.vapid, `https://${proprio}.github.io/${depot}/`).catch(() => 0); if (code === 404 || code === 410) { console.log('Un abonnement a expiré : réactive les notifications sur le téléphone.'); break; } if (code < 200 || code > 299) { rate = true; console.log(`Notification refusée (code ${code}).`); } }
console.log(`${messages.length} notification(s) à envoyer, ${abonnes.length} téléphone(s).`);
m.regler('vus', rate && avant ? avant : vus);
await dico({ secondes: 120, lot: 1500 });

// 5. Version légère pour le téléphone.
m.exec(`DELETE FROM cve WHERE priorite=4 AND date_ref<?`, ilya(120)); m.exec('DELETE FROM bulletin WHERE date<?', ilya(200)); m.exec('DELETE FROM victime WHERE date<?', ilya(95));
const L = `(produits LIKE '%windows%' OR produits LIKE '%exchange server%')`;
// Les dix dernières failles et publications de chaque produit suivi restent, même anciennes : un produit calme n'a pas une fiche vide.
const dernieres = (x, sql) => { const n = new Map(), ids = []; for (const { id, parc } of x.tous(sql)) { const l = parc.split('|'); if (l.some(k => (n.get(k) ?? 0) < 10)) { ids.push(id); for (const k of l) n.set(k, (n.get(k) ?? 0) + 1); } } return JSON.stringify(ids); };
const alleger = x => { x.db.exec('CREATE TEMP TABLE reste(id TEXT PRIMARY KEY)'); for (const s of ['SELECT id,parc FROM cve WHERE parc IS NOT NULL ORDER BY date_ref DESC', "SELECT id,parc FROM bulletin WHERE parc IS NOT NULL AND genre IN ('bulletin','cert') ORDER BY date DESC"]) x.exec('INSERT OR IGNORE INTO reste SELECT value FROM json_each(?)', dernieres(x, s)); x.db.exec(`PRAGMA journal_mode=DELETE; DELETE FROM reglage; UPDATE source SET curseur=NULL;
DELETE FROM cve WHERE exploite=0 AND date_ref<'${ilya(31)}' AND NOT (date_ref>='${ilya(91)}' AND (priorite<=2 OR ${L})) AND id NOT IN (SELECT id FROM reste);
UPDATE cve SET refs='[]', description=substr(description,1,170) WHERE priorite=4; UPDATE cve SET ms=NULL, produits=substr(produits,1,160) WHERE priorite=4 AND NOT ${L};
UPDATE cve SET description=substr(description,1,900) WHERE priorite<4; UPDATE cve SET produits=substr(produits,1,1500) WHERE priorite<4 AND NOT ${L};
DELETE FROM bulletin WHERE date<'${ilya(31)}' AND genre<>'outil' AND id NOT IN (SELECT id FROM reste); UPDATE bulletin SET resume=substr(resume,1,450) WHERE genre<>'outil' OR resume NOT LIKE '%windows%' AND resume NOT LIKE '%exchange%'; UPDATE victime SET description=substr(description,1,220);
DELETE FROM bulletin_cve WHERE bulletin NOT IN (SELECT id FROM bulletin); DROP TABLE reste;`); };
const preparer = (fichier, avant, veille) => { m.db.exec(`VACUUM INTO '${fichier}'`); const x = ouvrir(fichier); avant(x); alleger(x); x.regler('veille', veille); x.regler('parc', veille.parc); x.regler('tri_parc', 1); x.db.exec('VACUUM'); x.db.close(); return readFileSync(fichier); };
const mini = preparer(MINI, () => {}, { parc: secret.parc, outils: secret.outils, flux: secret.flux, perso }), paquet = await fermer(cle, sel, mini); writeFileSync('site/donnees.bin', paquet);

// 6. Accès partagés : un paquet pour l'équipe, un autre sans le parc pour les amis. Les places sont toujours ouvertes, sauf celles que le secret ACCES ferme ({ t, x }).
// Il contient aussi les tout premiers accès ({ t, k }). S'il est illisible, on n'ouvre rien : un accès retiré ne doit pas revenir.
let relais = ''; let acces = null; try { acces = JSON.parse(process.env.ACCES?.trim() || '[]').map(a => ({ t: a.t, x: a.x, k: a.k && new Uint8Array(Buffer.from(a.k, 'base64')) })); } catch { console.log('Secret ACCES illisible : copie-le de nouveau depuis l’application.'); }
// La liste envoyée par l'application arrive chiffrée avec la clé du propriétaire. Elle s'ajoute à acces.bin, gardé dans le dépôt : un retrait est définitif, même si une vieille liste revient.
if (acces) {
  if (JSON.stringify(l) !== JSON.stringify(connue)) writeFileSync('acces.bin', await fermerListe(cle, sel, l));
  relais = signalDe(l)?.u ?? '';
  rmSync('site/liste.bin', { force: true }); if (existsSync('acces.bin')) writeFileSync('site/liste.bin', readFileSync('acces.bin'));
  const b = o => Buffer.from(o).toString('base64'), retires = new Set(l.filter(x => x.m).map(x => `${x.t}/${x.m}`)); acces = [...acces.filter(a => !a.k || !retires.has(`${a.t}/${b(a.k)}`)), ...l.filter(x => x.x !== undefined)];
}
for (const [t, contenu] of [['equipe', () => mini], ['analyste', () => mini], ['amis', () => preparer(AMIS, x => neutraliser(x, SOURCES.map(s => s.id).filter(id => !id.startsWith('perso-') && !FLUX_OUTILS.some(f => f.id === id))), { parc: [], outils: {}, flux: [] })]]) {
  rmSync(`site/${t}.bin`, { force: true }); rmSync(`site/${t}.relais.bin`, { force: true }); rmSync(`site/${t}.noms.bin`, { force: true }); rmSync(`site/${t}.droits.bin`, { force: true }); if (!acces) continue; const siens = acces.filter(a => a.t === t), ferme = new Set(siens.map(a => a.x)), nomDe = new Map(l.filter(x => x.n && x.t === t).map(x => [x.i ?? x.k, x.n]));
  const places = Array.from({ length: PLACES }, (_, i) => i).filter(i => !ferme.has(i)), gens = [...siens.filter(a => a.k?.length === 32).slice(0, 100).map(a => ({ cle: a.k, nom: nomDe.get(Buffer.from(a.k).toString('base64')), c: `${t}/${Buffer.from(a.k).toString('base64')}` })), ...await Promise.all(places.map(async i => ({ cle: await deriverBrut(await mdpPlace(cle, t, i), sel), nom: nomDe.get(i), c: `${t}/${i}` })))], cles = gens.map(x => x.cle);
  writeFileSync(`site/${t}.bin`, await fermerPour(cles, sel, contenu()));
  writeFileSync(`site/${t}.noms.bin`, await fermerNoms(gens)); // le prénom de chacun, lisible de lui seul
  writeFileSync(`site/${t}.droits.bin`, await fermerDroits(gens.map(g => { const r = dp[g.c]; return { cle: g.cle, droits: Array.isArray(r) ? ':' + r.filter(x => x !== 'accueil').join(',') : null }; }))); // les droits particuliers de chacun, lisibles de lui seul
  if (relais) writeFileSync(`site/${t}.relais.bin`, await fermerPour(cles, sel, new TextEncoder().encode(relais))); // l'adresse où signaler une première connexion, lisible des seuls invités
}
// Le minuteur entre deux collectes, pour que l'application annonce la bonne heure.
const pas = await fetch(`https://api.github.com/repos/${process.env.GITHUB_REPOSITORY}/environments/attente`, { headers: { accept: 'application/vnd.github+json', ...(process.env.GITHUB_TOKEN && { authorization: 'Bearer ' + process.env.GITHUB_TOKEN }) }, signal: AbortSignal.timeout(8e3) }).then(r => (r.ok ? r.json() : null)).then(e => e?.protection_rules?.find(x => x.type === 'wait_timer')?.wait_timer).catch(() => null);
writeFileSync('site/version.json', JSON.stringify({ date: new Date().toISOString(), ...(pas && { pas }), vapid: secret.vapid.publique, ...(relais && { signal: true }), ...(droits && { roles: droits }) }));
m.db.exec('PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=DELETE; VACUUM'); m.db.close(); writeFileSync(ETAT, await fermer(cle, sel, readFileSync(BASE)));
for (const f of [BASE, MINI, AMIS]) rmSync(f, { force: true });
console.log(`Données : ${(paquet.length / 1e6).toFixed(1)} Mo.`);
