// Tourne à part de l'affichage : déchiffre les données et répond aux mêmes questions que le serveur du PC.
import { t as init } from './sqlite3.mjs';
import { preparer } from './shim.js';
import { deriver, deriverBrut, fermer, ouvrirCoffre, ouvrirPour, selDe } from './coffre.mjs';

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
const b64 = o => btoa(String.fromCharCode(...o)), tirer = () => { const A = 'abcdefghjkmnpqrstuvwxyz23456789'.slice(0, 31), r = []; while (r.length < 20) for (const x of crypto.getRandomValues(new Uint8Array(32))) if (x < 248 && r.length < 20) r.push(A[x % 31]); return r.join('').match(/.{5}/g).join('-'); };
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
  acces: async () => (await lireAcces()).map(({ n, t, d }) => ({ n, t, d })),
  ajouter: async d => { const l = await lireAcces(), n = String(d.nom ?? '').trim().slice(0, 40), t = d.type === 'equipe' ? 'equipe' : 'amis'; if (!n) throw new Error('Écris d’abord un prénom.'); if (l.some(x => x.n.toLowerCase() === n.toLowerCase())) throw new Error('Ce prénom est déjà dans la liste.'); const mdp = `${t}-${tirer()}`; l.push({ n, t, d: new Date().toISOString(), k: b64(await deriverBrut(mdp, moi.sel)) }); await ecrireAcces(l); return mdp; },
  retirer: async d => { await ecrireAcces((await lireAcces()).filter(x => x.n !== d.nom)); },
  exporter: async () => JSON.stringify((await lireAcces()).map(({ t, k }) => ({ t, k }))),
};
let suite = Promise.resolve();
onmessage = ({ data: d }) => { const f = () => ACTIONS[d.t](d).then(r => postMessage({ n: d.n, r }), e => postMessage({ n: d.n, e: e.message || 'Erreur', code: e.code })); if (d.t === 'api') suite.then(f); else suite = suite.then(f); };
