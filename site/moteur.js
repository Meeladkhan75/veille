// Tourne à part de l'affichage : déchiffre les données et répond aux mêmes questions que le serveur du PC.
import './dates.js';
import { t as init } from './sqlite3.mjs';
import { preparer } from './shim.js';
import { cleDe, deriver, deriverBrut, deTexte, enTexte, fermer, fermerListe, fusionner, jeton, jetonPresence, lireListe, mdpPlace, ouvrirCoffre, ouvrirPour, lireNom, lireDroits, droitsComplets, droitsPersoDe, parcDe, sourcesDe, PLACES, rolesDe, selDe, signalDe } from './coffre.mjs';

// Le navigateur ferme parfois cette base tout seul (mise en veille, ménage, autre onglet). On la rouvre alors, et on refait la demande une fois.
let base = null;
const ouvrirBase = () => base ??= new Promise((ok, ko) => { const r = indexedDB.open('veille', 1); r.onupgradeneeded = () => r.result.createObjectStore('kv'); r.onsuccess = () => { const d = r.result; d.onclose = () => { base = null; }; d.onversionchange = () => { d.close(); base = null; }; ok(d); }; r.onerror = () => { base = null; ko(r.error); }; });
const demander = (d, mode, f) => new Promise((ok, ko) => { const t = d.transaction('kv', mode), r = f(t.objectStore('kv')); t.oncomplete = () => ok(r.result); t.onerror = t.onabort = () => ko(t.error ?? r.error ?? new DOMException('Base du navigateur fermée', 'AbortError')); });
const kv = async (mode, f) => { const p = ouvrirBase(); try { return await demander(await p, mode, f); } catch (e) { if (e?.name === 'QuotaExceededError') throw e; if (base === p) { base = null; p.then(d => d.close()).catch(() => {}); } return demander(await ouvrirBase(), mode, f); } };
const lire = k => kv('readonly', s => s.get(k)), ecrire = (k, v) => kv('readwrite', s => s.put(v, k)), oublier = k => kv('readwrite', s => s.delete(k));
const LOCALES = ['triage', 'entrainement', 'incident', 'incident_note', 'incident_ioc', 'alerte', 'lu']; // ce que tu saisis reste dans le téléphone
const memes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const refus = (m, code) => Object.assign(new Error(m), { code });
let sql, m, R, version, moi = null, memo = new Map();
/** Le début du mot de passe dit quel paquet ouvrir. Sans préfixe : le propriétaire. */
const fichierDe = mdp => /^\s*(amis|equipe|analyste)-/.exec(mdp)?.[1] ?? 'donnees', groupe = () => (moi?.f === 'donnees' ? '' : moi?.f), etat = () => ({ ...version, groupe: groupe(), nom, mesDroits });
let nom = '', mesDroits = null;
/** Le prénom de la personne invitée, fermé avec sa propre clé. Hors ligne, on garde le dernier connu. */
async function lirePrenom(neuf) {
  if (!groupe()) { nom = ''; return; } if (neuf) await oublier('nom'); const g = await lire('nom'); nom = g?.n ?? ''; if (!version?.date || g?.d === version.date) return;
  try { const r = await fetch(dePaquet(groupe() + '.noms.bin', version.date), { cache: 'no-store', signal: AbortSignal.timeout(5e3) }); if (!r.ok) return; nom = await lireNom(moi.cle, new Uint8Array(await r.arrayBuffer())); await ecrire('nom', { n: nom, d: version.date }); } catch { /* hors ligne */ }
}

async function lireMesDroits(neuf) {
  if (!groupe()) { mesDroits = null; return; } if (neuf) await oublier('mesdroits'); const g = await lire('mesdroits'); mesDroits = g?.r ?? null; if (!version?.date || g?.d === version.date) return;
  try { const r = await fetch(dePaquet(groupe() + '.droits.bin', version.date), { cache: 'no-store', signal: AbortSignal.timeout(5e3) }); if (!r.ok) return; const s = await lireDroits(moi.cle, new Uint8Array(await r.arrayBuffer())); mesDroits = s == null ? null : s.slice(1).split(',').filter(Boolean); await ecrire('mesdroits', { r: mesDroits, d: version.date }); } catch { /* hors ligne */ }
}
/** GitHub garde une copie de chaque adresse 10 minutes et ignore ce qui suit le « ? ». La même adresse écrite autrement (v = %76) échappe à cette copie. n change l'écriture. */
const frais = (nom, n) => { let i = 0; n = Math.floor(n) % (2 ** Math.min(20, nom.replace(/[^a-z]/g, '').length) - 1) + 1; return nom.replace(/[a-z]/g, c => (Math.floor(n / 2 ** i++) % 2 ? '%' + c.charCodeAt(0).toString(16) : c)); };
const duMoment = nom => frais(nom, Date.now() / 5e3), dePaquet = (nom, date) => frais(nom, Date.parse(date) / 6e4);
/** Fichier plus ancien que la version annoncée : la publication n'est pas finie partout. */
const enRetard = (r, date) => { const d = Date.parse(r.headers.get('last-modified') ?? ''); return d > 0 && d + 2000 < Date.parse(date); };
const enLigne = async () => { const r = await fetch(frais('version.json', Date.now() / 4e3), { cache: 'no-store' }); if (!r.ok) throw new Error('Site injoignable'); return r.json(); };
async function charger(mdp) {
  const garde = await lire('cle'), f = mdp ? fichierDe(mdp) : garde?.f ?? 'donnees';
  let paquet = (await lire('paquetDe') ?? 'donnees') === f ? await lire('paquet') : null, v = null; try { v = await enLigne(); } catch { /* hors ligne : on garde la dernière version */ }
  if (v && (!paquet || ((await lire('version'))?.date ?? '') < v.date)) { try { const r = await fetch(dePaquet(f + '.bin', v.date), { cache: 'no-store' }); if (r.status === 404 && f !== 'donnees') throw refus('Cet accès n’existe pas encore, ou il a été retiré.', 'mdp'); if (!r.ok || paquet && enRetard(r, v.date)) throw 0; paquet = new Uint8Array(await r.arrayBuffer()); } catch (e) { if (e?.code) throw e; if (m && !mdp) throw refus('', 'retard'); v = null; } }
  if (!paquet) throw refus('Les données ne sont pas encore prêtes, ou tu es hors ligne.', 'vide');
  const sel = selDe(paquet); let cle = null;
  if (mdp) cle = await deriver(mdp, sel); else if (garde && memes(garde.sel, sel)) cle = garde.cle;
  if (!cle) throw refus('Mot de passe demandé', 'mdp');
  let octets; try { octets = await (f === 'donnees' ? ouvrirCoffre : ouvrirPour)(cle, paquet); } catch { throw refus(f === 'donnees' ? 'Mot de passe incorrect.' : 'Mot de passe incorrect, ou accès retiré.', 'mdp'); }
  moi = { cle, sel, f }; if (mdp) await oublier('presents'); await ecrire('cle', moi); await ecrire('paquet', paquet); await ecrire('paquetDe', f); if (v) await ecrire('version', v); version = await lire('version'); await lirePrenom(!!mdp); await lireMesDroits(!!mdp);
  sql ??= await init({ print() {}, printErr() {} });
  m?.db.close(); preparer(sql, octets);
  if (!globalThis.VEILLE) { const { DatabaseSync } = await import('./shim.js'), d = new DatabaseSync(); globalThis.VEILLE = JSON.parse(d.prepare(`SELECT valeur FROM reglage WHERE cle='veille'`).get().valeur); d.close(); preparer(sql, octets); }
  const { ouvrir } = await import('./lib/db.mjs'), { Collecteur } = await import('./lib/collecteur.mjs'), { creerApi } = await import('./lib/api.mjs');
  m = ouvrir(''); await poserSources(); if (groupe()) await oublier('parcAmi'); // ancien réglage des amis, qui n'ont plus de page Mon parc
  if (!groupe()) { const p = parcDe(await lireAcces())?.l; if (p && JSON.stringify(p) !== JSON.stringify(m.parc())) m.definirParc(p); } // changé ici, et pas encore repris par la collecte
  const l = await lire('locales'); if (l) m.transaction(() => { for (const t of LOCALES) for (const x of l[t] ?? []) { const k = Object.keys(x); m.exec(`INSERT OR REPLACE INTO ${t}(${k.join(',')}) VALUES(${k.map(() => '?').join(',')})`, ...Object.values(x)); } });
  const requete = async (u, { delai = 8e3 } = {}) => { const r = await fetch(u, { signal: AbortSignal.timeout(delai) }); if (!r.ok) throw new Error('HTTP ' + r.status); return r; };
  R = creerApi(m, { col: new Collecteur(m, () => {}, () => ''), cle: () => '', emettre: () => {}, requete }); memo = new Map(); if (!l?.lu) await garder();
  return etat();
}
/** Sources ajoutées : celles du paquet, ou la liste de cet appareil si elle a changé depuis. */
const mesSources = async () => (groupe() ? null : sourcesDe(await lireAcces())?.l) ?? m.reglage('veille')?.perso ?? [];
const poserSources = async () => (await import('./lib/sources.mjs')).definirPerso(await mesSources());
async function changerSources(l) { await ecrireAcces(fusionner([...await lireAcces(), { t: 'sources', l, d: new Date().toISOString() }])); await poserSources(); memo.clear(); return synchro(true).catch(() => ({})); }
const garder = () => ecrire('locales', Object.fromEntries(LOCALES.map(t => [t, m.tous(`SELECT * FROM ${t}`)])));
/* Accès partagés. La liste reste dans cet appareil, fermée avec la clé du propriétaire. Aucun mot de passe n'y est gardé. */
const proprio = () => { if (!moi || moi.f !== 'donnees') throw new Error('Réservé au propriétaire'); };
const lireAcces = async () => { proprio(); const c = await lire('acces'); if (!c) return []; try { return JSON.parse(new TextDecoder().decode(await ouvrirCoffre(moi.cle, c))); } catch { return []; } };
const ecrireAcces = async l => ecrire('acces', await fermer(moi.cle, moi.sel, new TextEncoder().encode(JSON.stringify(l))));
/** Envoi automatique : la clé GitHub, facultative, ne quitte cet appareil que vers api.github.com. Elle sert seulement à lancer la collecte en lui donnant la liste chiffrée. */
const cleGithub = async () => { const c = await lire('github'); if (!c) return null; try { return new TextDecoder().decode(await ouvrirCoffre(moi.cle, c)); } catch { return null; } };
/* Première connexion d'une personne invitée : signalée au script Google du propriétaire, avec un jeton tiré du code, jamais le code. */
const RELAIS = /^https:\/\/script\.google\.com\/(?:a\/macros\/[\w.-]+|macros)\/s\/[\w-]{20,}\/exec$/;
const demanderRelais = async (u, d) => { if (!RELAIS.test(u)) throw new Error('Adresse refusée'); return (await fetch(u, { method: 'POST', body: JSON.stringify(d), signal: AbortSignal.timeout(20e3) })).json(); }, poster = async (u, d) => (await demanderRelais(u, d)).ok === true;
const APPAREIL = [['iPhone', /iPhone/], ['iPad', /iPad/], ['Android', /Android/], ['Windows', /Windows/], ['Mac', /Mac/], ['Linux', /Linux/]].find(x => x[1].test(navigator.userAgent))?.[0] ?? '';
async function prevenir(mdp, annonce) {
  if (!groupe()) return; if (mdp) { await ecrire('detailler', annonce === true); await ecrire('aSignaler', await jeton(await deriverBrut(mdp, moi.sel))); }
  const j = await lire('aSignaler'); if (!j) return;
  const r = await fetch(duMoment(groupe() + '.relais.bin'), { cache: 'no-store' }); if (r.status === 404) return oublier('aSignaler'); if (!r.ok) return;
  const u = new TextDecoder().decode(await ouvrirPour(moi.cle, new Uint8Array(await r.arrayBuffer()))); let a = await lire('appareil'); if (!a) await ecrire('appareil', a = crypto.randomUUID());
  const x = await lire('detailler') ? await (await import('./appareil.js')).decrire().catch(() => undefined) : undefined; // seulement si le message l'a annoncé avant la saisie du code
  if (await poster(u, { j, a, q: APPAREIL, x })) await oublier('aSignaler'); // sinon, nouvel essai à la prochaine ouverture
}
/* Présence : tant que l'application est ouverte, une personne invitée le signale toutes les 2 minutes. Le propriétaire lit l'heure du dernier signal. */
let adresse = null;
async function jeSuisLa() {
  if (!groupe()) return; const de = `${groupe()} ${version?.date}`;
  if (adresse?.de !== de) { const r = await fetch(duMoment(groupe() + '.relais.bin'), { cache: 'no-store' }); if (!r.ok && r.status !== 404) return; adresse = { de, u: r.ok ? new TextDecoder().decode(await ouvrirPour(moi.cle, new Uint8Array(await r.arrayBuffer()))) : '' }; }
  if (adresse.u) await poster(adresse.u, { p: await jetonPresence(moi.cle) });
}
async function quiEstLa() {
  proprio(); const l = await lireAcces(), u = signalDe(l)?.u; if (!u) return { inactif: true };
  const garde = await lire('presents') ?? {}, connus = {}; // calculer un jeton est lent : on ne le fait qu'une fois par personne
  for (const x of l) if (x.n) { const id = `${x.t}/${x.i ?? x.k}`; connus[id] = garde[id] ?? await jetonPresence(x.i === undefined ? await cleDe(Uint8Array.from(atob(x.k), c => c.charCodeAt(0))) : await deriver(await mdpPlace(moi.cle, x.t, x.i), moi.sel)); }
  await ecrire('presents', connus); const r = await demanderRelais(u, { s: await secretRelais(), qui: Object.values(connus) }); if (!r.vus) return { vieux: r.ok === true };
  return { vieux: !(r.v >= 2), discord: r.discord === true, vus: Object.fromEntries(l.filter(x => x.n).map(x => [x.n, r.vus[connus[`${x.t}/${x.i ?? x.k}`]] ?? null])) };
}
/** Donne au script les prénoms qu'il ne connaît pas encore. */
const secretRelais = () => mdpPlace(moi.cle, 'signal', 0);
async function nommer(l, u, essai) {
  const garde = await lire('nommes'), dits = garde?.u === u ? garde.m : {}, id = x => `${x.t}/${x.i ?? x.k}`, neufs = l.filter(x => x.n && dits[id(x)] !== x.n); if (!neufs.length && !essai) return true;
  const noms = {}; for (const x of neufs) noms[await jeton(x.i === undefined ? Uint8Array.from(atob(x.k), c => c.charCodeAt(0)) : await deriverBrut(await mdpPlace(moi.cle, x.t, x.i), moi.sel))] = x.n;
  if (!await poster(u, { s: await secretRelais(), noms, essai })) return false;
  await ecrire('nommes', { u, m: { ...dits, ...Object.fromEntries(neufs.map(x => [id(x), x.n])) } }); return true;
}
let tour = Promise.resolve();
const synchro = (force, seul) => (tour = tour.catch(() => {}).then(async () => ({ ...await synchroniser(force, seul), signal: !!signalDe(await lireAcces())?.u })));
async function synchroniser(force, seul) {
  proprio(); const cle = await cleGithub(); let publiee = null;
  try { const r = await fetch(duMoment('liste.bin'), { cache: 'no-store', signal: AbortSignal.timeout(6e3) }); publiee = r.ok ? fusionner(await lireListe(moi.cle, new Uint8Array(await r.arrayBuffer()))) : r.status === 404 ? [] : null; } catch { /* hors ligne, ou liste d'un ancien mot de passe */ }
  const l = fusionner([...await lireAcces(), ...publiee ?? []]); await ecrireAcces(l); const u = signalDe(l)?.u; if (u) nommer(l, u).catch(() => {});
  const ajour = publiee && JSON.stringify(l) === JSON.stringify(publiee); if (!cle || ajour && !seul) return { cle: !!cle, ajour: !!ajour };
  if (!force && Date.now() - (await lire('envoi') ?? 0) < 4 * 60e3) return { cle: true, ajour: false };
  const [compte] = location.hostname.split('.'), depot = location.pathname.split('/')[1];
  try {
    const r = await fetch(`https://api.github.com/repos/${compte}/${depot}/actions/workflows/veille.yml/dispatches`, { method: 'POST', headers: { authorization: 'Bearer ' + cle, accept: 'application/vnd.github+json' }, body: JSON.stringify({ ref: 'main', inputs: { acces: enTexte(await fermerListe(moi.cle, moi.sel, l)) } }), signal: AbortSignal.timeout(15e3) });
    if (r.status === 401) return { cle: true, ajour: false, erreur: 'GitHub refuse cette clé : elle est expirée, supprimée ou mal copiée.' };
    if (!r.ok) return { cle: true, ajour: false, erreur: r.status === 403 || r.status === 404 ? 'Cette clé n’a pas le droit de lancer la collecte. Il lui faut « Actions : lecture et écriture » sur le dépôt.' : `GitHub a répondu ${r.status}. Nouvel essai à la prochaine ouverture.` };
    await ecrire('envoi', Date.now()); return { cle: true, ajour: false };
  } catch { return { cle: true, ajour: false, erreur: 'GitHub est injoignable. Nouvel essai à la prochaine ouverture.' }; }
}
async function repondre(u, meth, corps) {
  if (meth === 'GET' && memo.has(u)) return memo.get(u);
  if (groupe() && /^(sources|cles)(\/|$)/.test(u)) { if (u === 'cles') return {}; if (meth !== 'GET') proprio(); }
  if (u === 'parc' && meth !== 'GET') proprio();
  if (groupe() && meth !== 'GET' && /^(alertes|incidents)(\/|$)/.test(u)) proprio();
  const url = new URL('/api/' + u, 'http://local');
  for (const [me, re, f] of R) {
    const x = url.pathname.match(re); if (!x || me !== meth) continue;
    const r = await f({ p: url.searchParams, x, b: JSON.parse(corps ?? '{}') });
    if (meth === 'GET') memo.set(u, r); else { memo.clear(); if (!u.startsWith('ioc/')) await garder(); if (u === 'parc') { await ecrireAcces(fusionner([...await lireAcces(), { t: 'parc', l: m.parc(), d: new Date().toISOString() }])); synchro(true).catch(() => {}); } }
    return r;
  }
  throw new Error('Route inconnue');
}
const vider = async () => { for (const k of ['cle', 'paquet', 'paquetDe', 'version', 'github', 'aSignaler', 'detailler', 'nommes', 'nom', 'presents']) await oublier(k); };
const ACTIONS = {
  droits: async () => { proprio(); return Object.fromEntries(Object.entries(rolesDe(await lireAcces())?.r ?? version?.roles ?? {}).map(([k, r]) => [k, droitsComplets(r)])); },
  reglerDroits: async d => { proprio(); const V = ['accueil', 'cve', 'bulletins', 'actus', 'presse', 'ransomware', 'darkweb', 'outils', 'systemes', 'formation'], P = { amis: [...V, 'sources', 'soc'], equipe: [...V, 'parc', 'sources', 'soc'], analyste: [...V, 'parc', 'sources', 'soc'] }, r = {}; for (const role of ['amis', 'equipe', 'analyste']) r[role] = (Array.isArray(d.r?.[role]) ? d.r[role] : []).filter(x => P[role].includes(x)).concat('2'); await ecrireAcces(fusionner([...await lireAcces(), { t: 'roles', r, d: new Date().toISOString() }])); synchro(true); return {}; },
  reglerDroitsPerso: async d => { proprio(); const V = ['accueil', 'cve', 'bulletins', 'actus', 'presse', 'ransomware', 'darkweb', 'outils', 'systemes', 'formation'], P = { amis: [...V, 'sources', 'soc'], equipe: [...V, 'parc', 'sources', 'soc'], analyste: [...V, 'parc', 'sources', 'soc'] }, l = await lireAcces(), p = l.find(x => x.n && `${x.t}/${x.i ?? x.k}` === d.c); if (!p) throw new Error('Personne introuvable'); const r = d.r == null ? null : (Array.isArray(d.r) ? d.r : []).filter(x => P[p.t].includes(x)).concat('2'); await ecrireAcces(fusionner([...l, { t: 'droit', c: d.c, r, d: new Date().toISOString() }])); synchro(true); return {}; },
  charger: async d => { try { const r = await charger(d.mdp); prevenir(d.mdp, d.annonce).catch(() => {}); return r; } catch (e) { if (e?.code === 'mdp' && !d.mdp && (await lire('cle'))?.f !== 'donnees') await vider(); throw e; } }, api: d => repondre(d.u, d.meth, d.corps),
  // Accès partagé retiré : l'application se ferme et efface ses données, même si elle était déjà ouverte.
  maj: async () => {
    const v = await enLigne().catch(() => null); if (!v || v.date <= (version?.date ?? '')) return { change: false, version: etat() };
    try { await charger(); } catch (e) { if (e?.code === 'retard') return { change: false, version: etat() }; if (e?.code === 'mdp' && groupe()) { await vider(); return { ferme: true }; } throw e; }
    prevenir().catch(() => {}); return { change: true, version: etat() };
  },
  oublier: () => vider(),
  acces: async () => { const l = await lireAcces(), dp = droitsPersoDe(l); return l.filter(x => x.n).map(({ n, t, d, i, k }) => ({ n, t, d, code: i !== undefined, c: `${t}/${i ?? k}`, r: droitsComplets(dp[`${t}/${i ?? k}`] ?? null) })); },
  // Le code n'est gardé nulle part : il se recalcule avec la clé du propriétaire. Impossible pour les tout premiers accès, choisis à la main.
  code: async d => { const x = (await lireAcces()).find(y => y.n === d.nom); if (x?.i === undefined) throw new Error('Le code de cet accès ne peut pas être retrouvé.'); return mdpPlace(moi.cle, x.t, x.i); },
  // Liste : { n, t, i } une place attribuée, { t, x } une place fermée pour toujours, { n, t, k } un tout premier accès.
  ajouter: async d => {
    const l = await lireAcces(), n = String(d.nom ?? '').trim().slice(0, 40), t = ['equipe', 'analyste'].includes(d.type) ? d.type : 'amis'; if (!n) throw new Error('Écris d’abord un prénom.');
    if (l.some(x => x.n?.toLowerCase() === n.toLowerCase())) throw new Error('Ce prénom est déjà dans la liste.');
    const pris = new Set(l.filter(x => x.t === t).map(x => x.i ?? x.x)), libres = Array.from({ length: PLACES }, (_, i) => i).filter(i => !pris.has(i)); if (!libres.length) throw new Error('Toutes les places sont prises.');
    const i = libres[crypto.getRandomValues(new Uint32Array(1))[0] % libres.length]; l.push({ n, t, i, d: new Date().toISOString() }); await ecrireAcces(l); return mdpPlace(moi.cle, t, i);
  },
  // Une personne qui a déjà son mot de passe mais manque dans cette liste : on retrouve sa place.
  retrouver: async d => {
    const l = await lireAcces(), n = String(d.nom ?? '').trim().slice(0, 40), mdp = String(d.mdp ?? '').trim(), t = fichierDe(mdp); if (!n) throw new Error('Écris d’abord un prénom.');
    if (t === 'donnees') throw new Error('Un mot de passe partagé commence par « amis- » ou « equipe- ».'); if (l.some(x => x.n?.toLowerCase() === n.toLowerCase())) throw new Error('Ce prénom est déjà dans la liste.');
    const r = await fetch(duMoment(t + '.bin'), { cache: 'no-store' }).catch(() => null); if (!r?.ok) throw new Error('Vérification impossible pour l’instant. Réessaie en ligne.');
    try { await ouvrirPour(await deriver(mdp, moi.sel), new Uint8Array(await r.arrayBuffer())); } catch { throw new Error('Ce mot de passe n’ouvre rien : il est mal copié, ou déjà retiré.'); }
    const i = (await Promise.all(Array.from({ length: PLACES }, (_, j) => mdpPlace(moi.cle, t, j)))).indexOf(mdp), x = { n, t, d: null, ...(i < 0 ? { k: btoa(Array.from(await deriverBrut(mdp, moi.sel), o => String.fromCharCode(o)).join('')) } : { i }) };
    const deja = l.find(y => y.n && y.t === t && (x.i === undefined ? y.k === x.k : y.i === x.i)); if (deja) throw new Error(`Ce mot de passe est déjà celui de ${deja.n}.`);
    l.push(x); await ecrireAcces(l);
  },
  retirer: async d => { await ecrireAcces((await lireAcces()).flatMap(x => (x.n !== d.nom ? [x] : [x.i === undefined ? { t: x.t, m: x.k } : { t: x.t, x: x.i }]))); },
  // D'un appareil à l'autre : la liste voyage chiffrée avec la clé du propriétaire. Un accès retiré d'un côté le reste des deux.
  envoyer: async () => { proprio(); return enTexte(await fermerListe(moi.cle, moi.sel, await lireAcces())); },
  recevoir: async d => {
    proprio(); let recu; try { recu = await lireListe(moi.cle, deTexte(d.code)); } catch { throw new Error('Code illisible. Copie-le en entier depuis ton autre appareil.'); }
    const l = fusionner([...await lireAcces(), ...recu]); await ecrireAcces(l); return l.filter(x => x.n).length;
  },
  // Sans attendre la réponse de Google : le reste de l'application ne doit pas en dépendre.
  present: async () => { jeSuisLa().catch(() => {}); },
  synchro: d => synchro(d.force), cleGithub: async d => {
    proprio(); const c = String(d.cle ?? '').trim(); if (!c) { await oublier('github'); return; }
    if (!/^(github_pat_|ghp_)\w{20,}$/.test(c)) throw new Error('Une clé GitHub commence par « github_pat_ ». Copie-la en entier.');
    await ecrire('github', await fermer(moi.cle, moi.sel, new TextEncoder().encode(c))); const r = await synchro(true, true); if (r.erreur) { await oublier('github'); throw new Error(r.erreur); }
  },
  presence: () => quiEstLa(),
  // Le lien du salon part directement dans le script Google du propriétaire. Il n'est gardé ni ici, ni sur GitHub.
  discord: async d => {
    const l = await lireAcces(), u = signalDe(l)?.u, lien = String(d.lien ?? '').trim(); if (!u) throw new Error('Active d’abord les alertes de connexion.');
    if (lien && !/^https:\/\/(?:discord|discordapp)\.com\/api\/webhooks\/\d{5,}\/[\w-]{20,}$/.test(lien)) throw new Error('Ce lien ne va pas. Il commence par « https://discord.com/api/webhooks/ ».');
    const r = await demanderRelais(u, { s: await secretRelais(), discord: lien }); if (!r.ok) throw new Error('Discord n’a pas accepté ce lien, ou Google n’a pas encore l’autorisation. Refais les étapes du script, puis réessaie.');
  },
  sources: () => (groupe() ? [] : mesSources()),
  ajouterSource: async d => {
    proprio(); let t = String(d.url ?? '').trim(); if (!t) throw new Error('Colle d’abord l’adresse du site.'); if (!/^https?:\/\//i.test(t)) t = 'https://' + t;
    let u; try { u = new URL(t); } catch { /* refusée juste après */ } if (!u || !/\.[a-z]{2,}$/i.test(u.hostname) || u.username || u.port) throw new Error('Cette adresse ne va pas. Exemple : https://www.frandroid.com/'); u.hash = '';
    const l = await mesSources(); if (l.some(x => x.url === u.href)) throw new Error('Cette source est déjà dans ta liste.'); if (l.length >= 30) throw new Error('30 sources ajoutées au maximum.');
    const { SOURCES } = await import('./lib/sources.mjs'), pris = new Set(SOURCES.map(x => x.nom.toLowerCase())), base = String(d.nom ?? '').trim().slice(0, 40) || u.hostname.replace(/^www\./, ''); let nom = base; for (let i = 2; pris.has(nom.toLowerCase()); i++) nom = `${base} (${i})`;
    const id = 'perso-' + Array.from(crypto.getRandomValues(new Uint8Array(5)), o => o.toString(16).padStart(2, '0')).join('');
    return { nom, ...await changerSources([...l, { id, nom, url: u.href, genre: ['actu', 'bulletin', 'outil'].includes(d.genre) ? d.genre : 'actu', cyber: d.cyber !== false }]) };
  },
  retirerSource: async d => { proprio(); return changerSources((await mesSources()).filter(x => x.id !== d.id)); },
  script: async () => { proprio(); const r = await fetch('relais.txt'); if (!r.ok) throw new Error('Script introuvable. Réessaie en ligne.'); return (await r.text()).replace('__SECRET__', await secretRelais()); },
  signal: async d => {
    const l = await lireAcces(), u = String(d.u ?? '').trim();
    if (u) {
      if (!RELAIS.test(u)) throw new Error('Ce lien ne va pas. Il commence par « https://script.google.com/ » et finit par « /exec ».');
      let bon; try { bon = await nommer(l, u, true); } catch (e) { throw new Error(`Google n’a pas répondu (${e?.name ?? 'erreur'}). Vérifie que l’accès est sur « Tout le monde », coupe ton bloqueur de publicités, puis réessaie.`); }
      // Même demande sans e-mail : si elle passe, seul l'envoi d'e-mails est bloqué.
      if (!bon) throw new Error(await poster(u, { s: await secretRelais() }).catch(() => false) ? 'Le script marche, mais Google lui interdit d’envoyer des e-mails. Il faut l’autoriser de nouveau, en cochant toutes les cases.' : 'Le script déployé n’a pas le bon secret. Copie-le de nouveau depuis cette page, puis déploie une nouvelle version.');
    }
    await ecrireAcces(fusionner([...l, { t: 'signal', u, d: new Date().toISOString() }]));
  },
  exporter: async () => JSON.stringify((await lireAcces()).filter(x => x.k || x.x !== undefined).map(({ t, k, x }) => ({ t, k, x }))),
};
let suite = Promise.resolve();
onmessage = ({ data: d }) => { const f = () => ACTIONS[d.t](d).then(r => postMessage({ n: d.n, r }), e => postMessage({ n: d.n, e: e.message || 'Erreur', code: e.code })); if (d.t === 'api' || d.t === 'presence') suite.then(f); else suite = suite.then(f); };
