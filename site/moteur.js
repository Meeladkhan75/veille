// Tourne à part de l'affichage : déchiffre les données et répond aux mêmes questions que le serveur du PC.
import { t as init } from './sqlite3.mjs';
import { preparer } from './shim.js';
import { deriver, deriverBrut, fermer, mdpPlace, ouvrirCoffre, ouvrirPour, PLACES, selDe } from './coffre.mjs';

const idb = new Promise((ok, ko) => { const r = indexedDB.open('veille', 1); r.onupgradeneeded = () => r.result.createObjectStore('kv'); r.onsuccess = () => ok(r.result); r.onerror = () => ko(r.error); });
const kv = async (mode, f) => { const d = await idb; return new Promise((ok, ko) => { const t = d.transaction('kv', mode), r = f(t.objectStore('kv')); t.oncomplete = () => ok(r.result); t.onerror = () => ko(t.error); }); };
const lire = k => kv('readonly', s => s.get(k)), ecrire = (k, v) => kv('readwrite', s => s.put(v, k)), oublier = k => kv('readwrite', s => s.delete(k));
const LOCALES = ['triage', 'entrainement', 'incident', 'incident_note', 'incident_ioc', 'alerte', 'lu']; // ce que tu saisis reste dans le téléphone
const memes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const refus = (m, code) => Object.assign(new Error(m), { code });
let sql, m, R, version, moi = null, memo = new Map();
/** Le début du mot de passe dit quel paquet ouvrir. Sans préfixe : le propriétaire. */
const fichierDe = mdp => /^\s*(amis|equipe)-/.exec(mdp)?.[1] ?? 'donnees', groupe = () => (moi?.f === 'donnees' ? '' : moi?.f), etat = () => ({ ...version, groupe: groupe() });

const enLigne = async () => { const r = await fetch('version.json', { cache: 'no-store' }); if (!r.ok) throw new Error('Site injoignable'); return r.json(); };
async function charger(mdp) {
  const garde = await lire('cle'), f = mdp ? fichierDe(mdp) : garde?.f ?? 'donnees';
  let paquet = (await lire('paquetDe') ?? 'donnees') === f ? await lire('paquet') : null, v = null; try { v = await enLigne(); } catch { /* hors ligne : on garde la dernière version */ }
  if (v && (!paquet || (await lire('version'))?.date !== v.date)) { try { const r = await fetch(f + '.bin?' + encodeURIComponent(v.date), { cache: 'no-store' }); if (r.status === 404 && f !== 'donnees') throw refus('Cet accès n’existe pas encore, ou il a été retiré.', 'mdp'); if (!r.ok) throw 0; paquet = new Uint8Array(await r.arrayBuffer()); } catch (e) { if (e?.code) throw e; v = null; } }
  if (!paquet) throw refus('Les données ne sont pas encore prêtes, ou tu es hors ligne.', 'vide');
  const sel = selDe(paquet); let cle = null;
  if (mdp) cle = await deriver(mdp, sel); else if (garde && memes(garde.sel, sel)) cle = garde.cle;
  if (!cle) throw refus('Mot de passe demandé', 'mdp');
  let octets; try { octets = await (f === 'donnees' ? ouvrirCoffre : ouvrirPour)(cle, paquet); } catch { throw refus(f === 'donnees' ? 'Mot de passe incorrect.' : 'Mot de passe incorrect, ou accès retiré.', 'mdp'); }
  moi = { cle, sel, f }; await ecrire('cle', moi); await ecrire('paquet', paquet); await ecrire('paquetDe', f); if (v) await ecrire('version', v); version = await lire('version');
  sql ??= await init({ print() {}, printErr() {} });
  m?.db.close(); preparer(sql, octets);
  if (!globalThis.VEILLE) { const { DatabaseSync } = await import('./shim.js'), d = new DatabaseSync(); globalThis.VEILLE = JSON.parse(d.prepare(`SELECT valeur FROM reglage WHERE cle='veille'`).get().valeur); d.close(); preparer(sql, octets); }
  const { ouvrir } = await import('./lib/db.mjs'), { Collecteur } = await import('./lib/collecteur.mjs'), { creerApi } = await import('./lib/api.mjs');
  m = ouvrir(''); if (groupe() === 'amis') { const p = await lire('parcAmi'); if (p?.length) m.definirParc(p); } // ses propres produits, gardés dans son téléphone
  const l = await lire('locales'); if (l) m.transaction(() => { for (const t of LOCALES) for (const x of l[t] ?? []) { const k = Object.keys(x); m.exec(`INSERT OR REPLACE INTO ${t}(${k.join(',')}) VALUES(${k.map(() => '?').join(',')})`, ...Object.values(x)); } });
  const requete = async (u, { delai = 8e3 } = {}) => { const r = await fetch(u, { signal: AbortSignal.timeout(delai) }); if (!r.ok) throw new Error('HTTP ' + r.status); return r; };
  R = creerApi(m, { col: new Collecteur(m, () => {}, () => ''), cle: () => '', emettre: () => {}, requete }); memo = new Map(); if (!l?.lu) await garder();
  return etat();
}
const garder = () => ecrire('locales', Object.fromEntries(LOCALES.map(t => [t, m.tous(`SELECT * FROM ${t}`)])));
/* Accès partagés. La liste reste dans cet appareil, fermée avec la clé du propriétaire. Aucun mot de passe n'y est gardé. */
const proprio = () => { if (!moi || moi.f !== 'donnees') throw new Error('Réservé au propriétaire'); };
const lireAcces = async () => { proprio(); const c = await lire('acces'); if (!c) return []; try { return JSON.parse(new TextDecoder().decode(await ouvrirCoffre(moi.cle, c))); } catch { return []; } };
const ecrireAcces = async l => ecrire('acces', await fermer(moi.cle, moi.sel, new TextEncoder().encode(JSON.stringify(l))));
async function repondre(u, meth, corps) {
  if (meth === 'GET' && memo.has(u)) return memo.get(u);
  const url = new URL('/api/' + u, 'http://local');
  for (const [me, re, f] of R) {
    const x = url.pathname.match(re); if (!x || me !== meth) continue;
    const r = await f({ p: url.searchParams, x, b: JSON.parse(corps ?? '{}') });
    if (meth === 'GET') memo.set(u, r); else { memo.clear(); if (!u.startsWith('ioc/')) await garder(); if (u === 'parc') await ecrire('parcAmi', m.parc()); }
    return r;
  }
  throw new Error('Route inconnue');
}
const ACTIONS = {
  charger: d => charger(d.mdp), api: d => repondre(d.u, d.meth, d.corps),
  maj: async () => { const v = await enLigne().catch(() => null); if (!v || v.date === version?.date) return { change: false, version: etat() }; await charger(); return { change: true, version: etat() }; },
  oublier: async () => { for (const k of ['cle', 'paquet', 'paquetDe', 'version']) await oublier(k); },
  acces: async () => (await lireAcces()).filter(x => x.n).map(({ n, t, d }) => ({ n, t, d })),
  // Liste : { n, t, i } une place attribuée, { t, x } une place fermée pour toujours, { n, t, k } un tout premier accès.
  ajouter: async d => {
    const l = await lireAcces(), n = String(d.nom ?? '').trim().slice(0, 40), t = d.type === 'equipe' ? 'equipe' : 'amis'; if (!n) throw new Error('Écris d’abord un prénom.');
    if (l.some(x => x.n?.toLowerCase() === n.toLowerCase())) throw new Error('Ce prénom est déjà dans la liste.');
    const pris = new Set(l.filter(x => x.t === t).map(x => x.i ?? x.x)), libres = Array.from({ length: PLACES }, (_, i) => i).filter(i => !pris.has(i)); if (!libres.length) throw new Error('Toutes les places sont prises.');
    const i = libres[crypto.getRandomValues(new Uint32Array(1))[0] % libres.length]; l.push({ n, t, i, d: new Date().toISOString() }); await ecrireAcces(l); return mdpPlace(moi.cle, t, i);
  },
  // Une personne qui a déjà son mot de passe mais manque dans cette liste : on retrouve sa place.
  retrouver: async d => {
    const l = await lireAcces(), n = String(d.nom ?? '').trim().slice(0, 40), mdp = String(d.mdp ?? '').trim(), t = fichierDe(mdp); if (!n) throw new Error('Écris d’abord un prénom.');
    if (t === 'donnees') throw new Error('Un mot de passe partagé commence par « amis- » ou « equipe- ».'); if (l.some(x => x.n?.toLowerCase() === n.toLowerCase())) throw new Error('Ce prénom est déjà dans la liste.');
    const r = await fetch(t + '.bin', { cache: 'no-store' }).catch(() => null); if (!r?.ok) throw new Error('Vérification impossible pour l’instant. Réessaie en ligne.');
    try { await ouvrirPour(await deriver(mdp, moi.sel), new Uint8Array(await r.arrayBuffer())); } catch { throw new Error('Ce mot de passe n’ouvre rien : il est mal copié, ou déjà retiré.'); }
    const i = (await Promise.all(Array.from({ length: PLACES }, (_, j) => mdpPlace(moi.cle, t, j)))).indexOf(mdp), x = { n, t, d: null, ...(i < 0 ? { k: btoa(Array.from(await deriverBrut(mdp, moi.sel), o => String.fromCharCode(o)).join('')) } : { i }) };
    const deja = l.find(y => y.n && y.t === t && (x.i === undefined ? y.k === x.k : y.i === x.i)); if (deja) throw new Error(`Ce mot de passe est déjà celui de ${deja.n}.`);
    l.push(x); await ecrireAcces(l);
  },
  retirer: async d => { await ecrireAcces((await lireAcces()).flatMap(x => (x.n !== d.nom ? [x] : [x.i === undefined ? { t: x.t, m: x.k } : { t: x.t, x: x.i }]))); },
  // D'un appareil à l'autre : la liste voyage chiffrée avec la clé du propriétaire. Un accès retiré d'un côté le reste des deux.
  envoyer: async () => { proprio(); const o = await fermer(moi.cle, moi.sel, new TextEncoder().encode(JSON.stringify(await lireAcces()))); return 'VEILLE:' + btoa(Array.from(o, x => String.fromCharCode(x)).join('')); },
  recevoir: async d => {
    proprio(); let recu; try { recu = JSON.parse(new TextDecoder().decode(await ouvrirCoffre(moi.cle, Uint8Array.from(atob(String(d.code).trim().replace(/^VEILLE:/, '').replace(/\s/g, '')), c => c.charCodeAt(0))))); if (!Array.isArray(recu)) throw 0; } catch { throw new Error('Code illisible. Copie-le en entier depuis ton autre appareil.'); }
    const tout = [...await lireAcces(), ...recu], id = x => `${x.t}/${x.i ?? x.k}`, mort = new Map(tout.filter(x => !x.n).map(x => [`${x.t}/${x.x ?? x.m}`, x])), vif = new Map();
    for (const x of tout) { if (!x.n || mort.has(id(x))) continue; const y = vif.get(id(x)); if (!y) vif.set(id(x), { ...x }); else if (!y.n.split(' et ').includes(x.n) && y.n !== x.n) y.n += ` et ${x.n}`; }
    const noms = new Set(); for (const x of vif.values()) { const b = x.n; for (let i = 2; noms.has(x.n.toLowerCase()); i++) x.n = `${b} (${i})`; noms.add(x.n.toLowerCase()); }
    await ecrireAcces([...vif.values(), ...mort.values()]); return vif.size;
  },
  exporter: async () => JSON.stringify((await lireAcces()).filter(x => x.k || x.x !== undefined).map(({ t, k, x }) => ({ t, k, x }))),
};
let suite = Promise.resolve();
onmessage = ({ data: d }) => { const f = () => ACTIONS[d.t](d).then(r => postMessage({ n: d.n, r }), e => postMessage({ n: d.n, e: e.message || 'Erreur', code: e.code })); if (d.t === 'api') suite.then(f); else suite = suite.then(f); };
