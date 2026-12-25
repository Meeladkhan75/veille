// Tourne à part de l'affichage : déchiffre les données et répond aux mêmes questions que le serveur du PC.
import { t as init } from './sqlite3.mjs';
import { preparer } from './shim.js';
import { deriver, ouvrirCoffre, selDe } from './coffre.mjs';

const idb = new Promise((ok, ko) => { const r = indexedDB.open('veille', 1); r.onupgradeneeded = () => r.result.createObjectStore('kv'); r.onsuccess = () => ok(r.result); r.onerror = () => ko(r.error); });
const kv = async (mode, f) => { const d = await idb; return new Promise((ok, ko) => { const t = d.transaction('kv', mode), r = f(t.objectStore('kv')); t.oncomplete = () => ok(r.result); t.onerror = () => ko(t.error); }); };
const lire = k => kv('readonly', s => s.get(k)), ecrire = (k, v) => kv('readwrite', s => s.put(v, k)), oublier = k => kv('readwrite', s => s.delete(k));
const LOCALES = ['triage', 'entrainement', 'incident', 'incident_note', 'incident_ioc', 'alerte', 'lu']; // ce que tu saisis reste dans le téléphone
const memes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const refus = (m, code) => Object.assign(new Error(m), { code });
let sql, m, R, version, memo = new Map();

const enLigne = async () => { const r = await fetch('version.json', { cache: 'no-store' }); if (!r.ok) throw new Error('Site injoignable'); return r.json(); };
async function charger(mdp) {
  let paquet = await lire('paquet'), v = null; try { v = await enLigne(); } catch { /* hors ligne : on garde la dernière version */ }
  if (v && (!paquet || (await lire('version'))?.date !== v.date)) { try { const r = await fetch('donnees.bin?' + encodeURIComponent(v.date), { cache: 'no-store' }); if (!r.ok) throw 0; paquet = new Uint8Array(await r.arrayBuffer()); } catch { v = null; } }
  if (!paquet) throw refus('Les données ne sont pas encore prêtes, ou tu es hors ligne.', 'vide');
  const sel = selDe(paquet); let cle = null;
  if (mdp) cle = await deriver(mdp, sel); else { const c = await lire('cle'); if (c && memes(c.sel, sel)) cle = c.cle; }
  if (!cle) throw refus('Mot de passe demandé', 'mdp');
  let octets; try { octets = await ouvrirCoffre(cle, paquet); } catch { throw refus('Mot de passe incorrect.', 'mdp'); }
  await ecrire('cle', { cle, sel }); await ecrire('paquet', paquet); if (v) await ecrire('version', v); version = await lire('version');
  sql ??= await init({ print() {}, printErr() {} });
  m?.db.close(); preparer(sql, octets);
  if (!globalThis.VEILLE) { const { DatabaseSync } = await import('./shim.js'), d = new DatabaseSync(); globalThis.VEILLE = JSON.parse(d.prepare(`SELECT valeur FROM reglage WHERE cle='veille'`).get().valeur); d.close(); preparer(sql, octets); }
  const { ouvrir } = await import('./lib/db.mjs'), { Collecteur } = await import('./lib/collecteur.mjs'), { creerApi } = await import('./lib/api.mjs');
  m = ouvrir('');
  const l = await lire('locales'); if (l) m.transaction(() => { for (const t of LOCALES) for (const x of l[t] ?? []) { const k = Object.keys(x); m.exec(`INSERT OR REPLACE INTO ${t}(${k.join(',')}) VALUES(${k.map(() => '?').join(',')})`, ...Object.values(x)); } });
  const requete = async (u, { delai = 8e3 } = {}) => { const r = await fetch(u, { signal: AbortSignal.timeout(delai) }); if (!r.ok) throw new Error('HTTP ' + r.status); return r; };
  R = creerApi(m, { col: new Collecteur(m, () => {}, () => ''), cle: () => '', emettre: () => {}, requete }); memo = new Map(); if (!l?.lu) await garder();
  return version;
}
const garder = () => ecrire('locales', Object.fromEntries(LOCALES.map(t => [t, m.tous(`SELECT * FROM ${t}`)])));
async function repondre(u, meth, corps) {
  if (meth === 'GET' && memo.has(u)) return memo.get(u);
  const url = new URL('/api/' + u, 'http://local');
  for (const [me, re, f] of R) {
    const x = url.pathname.match(re); if (!x || me !== meth) continue;
    const r = await f({ p: url.searchParams, x, b: JSON.parse(corps ?? '{}') });
    if (meth === 'GET') memo.set(u, r); else { memo.clear(); if (!u.startsWith('ioc/')) await garder(); }
    return r;
  }
  throw new Error('Route inconnue');
}
const ACTIONS = {
  charger: d => charger(d.mdp), api: d => repondre(d.u, d.meth, d.corps),
  maj: async () => { const v = await enLigne().catch(() => null); if (!v || v.date === version?.date) return { change: false, version }; await charger(); return { change: true, version }; },
  oublier: async () => { for (const k of ['cle', 'paquet', 'version']) await oublier(k); },
};
let suite = Promise.resolve();
onmessage = ({ data: d }) => { const f = () => ACTIONS[d.t](d).then(r => postMessage({ n: d.n, r }), e => postMessage({ n: d.n, e: e.message || 'Erreur', code: e.code })); if (d.t === 'api') suite.then(f); else suite = suite.then(f); };
