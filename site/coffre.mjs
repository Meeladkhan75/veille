// Chiffrement des données publiées : AES-256-GCM, clé tirée du mot de passe (PBKDF2). Même code sur GitHub et dans l'iPhone.
const C = globalThis.crypto.subtle, T = new TextEncoder();
export const TOURS = 600_000;
export async function deriver(mdp, sel) {
  const k = await C.importKey('raw', T.encode(mdp.normalize('NFC').trim()), 'PBKDF2', false, ['deriveKey']);
  return C.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: sel, iterations: TOURS }, k, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
const passer = async (b, flux) => new Uint8Array(await new Response(new Blob([b]).stream().pipeThrough(flux)).arrayBuffer());
/** Fichier : sel (16 octets), vecteur (12), puis données compressées et chiffrées. */
export async function fermer(cle, sel, octets) {
  const iv = crypto.getRandomValues(new Uint8Array(12)), c = new Uint8Array(await C.encrypt({ name: 'AES-GCM', iv }, cle, await passer(octets, new CompressionStream('gzip'))));
  const r = new Uint8Array(28 + c.length); r.set(sel); r.set(iv, 16); r.set(c, 28); return r;
}
export const selDe = f => f.slice(0, 16);
export async function ouvrirCoffre(cle, f) { return passer(await C.decrypt({ name: 'AES-GCM', iv: f.slice(16, 28) }, cle, f.slice(28)), new DecompressionStream('gzip')); }

/* Un paquet pour plusieurs personnes : la clé du paquet change à chaque passage, une copie est fermée avec la clé de chacun.
   Fichier : sel (16), nombre de copies (1), copies (60 chacune), puis vecteur (12) et données. */
const joindre = (...l) => { const r = new Uint8Array(l.reduce((s, x) => s + x.length, 0)); let i = 0; for (const x of l) { r.set(x, i); i += x.length; } return r; };
export async function deriverBrut(mdp, sel) { const k = await C.importKey('raw', T.encode(mdp.normalize('NFC').trim()), 'PBKDF2', false, ['deriveBits']); return new Uint8Array(await C.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: sel, iterations: TOURS }, k, 256)); }
export async function fermerPour(cles, sel, octets) {
  const hasard = n => crypto.getRandomValues(new Uint8Array(n)), dek = hasard(32), copies = [];
  for (const b of cles) { const iv = hasard(12), k = await C.importKey('raw', b, 'AES-GCM', false, ['encrypt']); copies.push(joindre(iv, new Uint8Array(await C.encrypt({ name: 'AES-GCM', iv }, k, dek)))); }
  while (copies.length % 8) copies.push(hasard(60)); // on ne montre pas combien de personnes ont un accès
  const k = await C.importKey('raw', dek, 'AES-GCM', false, ['encrypt']);
  return joindre(sel, new Uint8Array([copies.length]), ...copies, (await fermer(k, sel, octets)).slice(16));
}
export async function ouvrirPour(cle, f) {
  const n = f[16], fin = 17 + n * 60;
  for (let i = 17; i < fin; i += 60) {
    let dek; try { dek = await C.decrypt({ name: 'AES-GCM', iv: f.slice(i, i + 12) }, cle, f.slice(i + 12, i + 60)); } catch { continue; }
    return ouvrirCoffre(await C.importKey('raw', dek, 'AES-GCM', false, ['decrypt']), joindre(f.slice(0, 16), f.slice(fin)));
  }
  throw new Error('Accès refusé');
}

/* Prénoms : un bloc de 188 octets par accès, fermé avec la clé de cette personne seulement. Chacun lit le sien, jamais celui des autres. Un accès sans prénom reçoit un bloc au hasard, impossible à distinguer. */
export async function fermerNoms(l) {
  const hasard = n => crypto.getRandomValues(new Uint8Array(n)), blocs = [];
  for (const { cle, nom } of l) { if (!nom) { blocs.push(hasard(188)); continue; } const iv = hasard(12), t = new Uint8Array(160); T.encodeInto([...nom].slice(0, 40).join(''), t); blocs.push(joindre(iv, new Uint8Array(await C.encrypt({ name: 'AES-GCM', iv }, await C.importKey('raw', cle, 'AES-GCM', false, ['encrypt']), t)))); }
  while (blocs.length % 8) blocs.push(hasard(188)); return joindre(...blocs);
}
export async function lireNom(cle, f) { for (let i = 0; i < f.length; i += 188) try { return new TextDecoder().decode(await C.decrypt({ name: 'AES-GCM', iv: f.slice(i, i + 12) }, cle, f.slice(i + 12, i + 188))).replace(/\0+$/, ''); } catch { /* bloc d'une autre personne */ } return ''; }

/* Droits par personne : un bloc de 128 octets par accès, fermé avec la clé de cette personne. Chacun lit les siens. Un accès sans droits particuliers reçoit un bloc au hasard. Le texte commence par « : » pour distinguer « aucun droit » d'« absence de bloc ». */
export async function fermerDroits(l) {
  const hasard = n => crypto.getRandomValues(new Uint8Array(n)), blocs = [];
  for (const { cle, droits } of l) { if (droits == null) { blocs.push(hasard(128)); continue; } const iv = hasard(12), t = new Uint8Array(100); T.encodeInto(String(droits).slice(0, 100), t); blocs.push(joindre(iv, new Uint8Array(await C.encrypt({ name: 'AES-GCM', iv }, await C.importKey('raw', cle, 'AES-GCM', false, ['encrypt']), t)))); }
  while (blocs.length % 8) blocs.push(hasard(128)); return joindre(...blocs);
}
export async function lireDroits(cle, f) { for (let i = 0; i < f.length; i += 128) try { return new TextDecoder().decode(await C.decrypt({ name: 'AES-GCM', iv: f.slice(i, i + 12) }, cle, f.slice(i + 12, i + 128))).replace(/\0+$/, ''); } catch { /* bloc d'une autre personne */ } return null; }

/* Places partagées : leurs mots de passe se calculent à partir de la clé du propriétaire. La collecte les ouvre d'avance, l'application les attribue, et rien n'est à recopier entre les deux. */
export const PLACES = 40;
export async function mdpPlace(cle, type, i) {
  const h = async x => new Uint8Array(await C.digest('SHA-256', x)), iv = (await h(T.encode(`place ${type} ${i}`))).slice(0, 12);
  const o = await h(await C.encrypt({ name: 'AES-GCM', iv }, cle, new Uint8Array(32))), A = 'abcdefghjkmnpqrstuvwxyz23456789';
  return `${type}-${[...o.slice(0, 20)].map(x => A[x % 31]).join('').match(/.{5}/g).join('-')}`;
}

/* Liste des accès : { n, t, i } une place attribuée, { n, t, k } un tout premier accès, { t, x } et { t, m } leurs versions retirées. Un retrait l'emporte toujours, d'où qu'il vienne. */
/** Trois réglages voyagent avec la liste, le plus récent l'emporte : le relais des connexions { t: 'signal', u, d }, vide pour l'arrêter, les produits suivis { t: 'parc', l, d } et les sources ajoutées { t: 'sources', l, d }. */
const dernier = t => l => l.filter(x => x.t === t && x.d).sort((a, b) => (a.d < b.d ? 1 : -1))[0];
export const signalDe = dernier('signal'), parcDe = dernier('parc'), sourcesDe = dernier('sources'), rolesDe = dernier('roles');
/** Des droits réglés avant les pages Presse et Ransomware (sans la marque « 2 ») les reçoivent si la page voisine était permise. */
export const droitsComplets = r => (!Array.isArray(r) || r.includes('2') ? r : [...r, ...(r.includes('actus') ? ['presse', ...(r.includes('darkweb') ? ['ransomware'] : [])] : [])]);
export const droitsPersoDe = tout => { const m = {}; for (const x of tout.filter(x => x.t === 'droit' && x.c && x.d).sort((a, b) => (a.d < b.d ? -1 : 1))) m[x.c] = x.r ?? null; return m; };
/** Ce qu'une personne invitée montre au relais pour prouver qu'elle a son code, sans le révéler. */
export const jeton = async brut => Array.from(new Uint8Array(await C.digest('SHA-256', joindre(T.encode('connexion '), brut))).slice(0, 20), o => o.toString(16).padStart(2, '0')).join('');
/** Même idée pour dire « je suis là », mais calculé avec la clé déjà gardée dans l'appareil : personne n'a à retaper son code. */
export const jetonPresence = async cle => { const h = async x => new Uint8Array(await C.digest('SHA-256', x)), iv = (await h(T.encode('presence'))).slice(0, 12); return Array.from((await h(await C.encrypt({ name: 'AES-GCM', iv }, cle, new Uint8Array(32)))).slice(0, 20), o => o.toString(16).padStart(2, '0')).join(''); };
export const cleDe = brut => C.importKey('raw', brut, 'AES-GCM', false, ['encrypt', 'decrypt']);
export function fusionner(tout) {
  const signal = signalDe(tout), sources = sourcesDe(tout), parc = parcDe(tout), roles = rolesDe(tout), persos = tout.filter(x => x.t === 'droit' && x.c && x.d); tout = tout.filter(x => x.t !== 'signal' && x.t !== 'parc' && x.t !== 'sources' && x.t !== 'roles' && x.t !== 'droit');
  const mort = new Map(tout.filter(x => !x.n).map(x => [`${x.t}/${x.x ?? x.m}`, x.x === undefined ? { t: x.t, m: x.m } : { t: x.t, x: x.x }])), vif = new Map(), noms = new Set(), sansNo = n => n.replace(/ \(\d+\)$/, '');
  for (const x of tout) { const id = `${x.t}/${x.i ?? x.k}`; if (!x.n || mort.has(id)) continue; const y = vif.get(id); if (!y) vif.set(id, { n: x.n, t: x.t, i: x.i, k: x.k, d: x.d ?? null }); else { y.d ??= x.d ?? null; if (!y.n.split(' et ').map(sansNo).includes(sansNo(x.n)) && sansNo(y.n) !== sansNo(x.n)) y.n += ` et ${x.n}`; } }
  const parCle = m => [...m].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(x => x[1]), l = parCle(vif);
  for (const x of l) { const b = x.n; for (let i = 2; noms.has(x.n.toLowerCase()); i++) x.n = `${b} (${i})`; noms.add(x.n.toLowerCase()); }
  return [...l, ...parCle(mort), ...(signal ? [{ t: 'signal', u: signal.u, d: signal.d }] : []), ...(parc ? [{ t: 'parc', l: parc.l, d: parc.d }] : []), ...(sources ? [{ t: 'sources', l: sources.l, d: sources.d }] : []), ...(roles ? [{ t: 'roles', r: roles.r, d: roles.d }] : []), ...(() => { const m = {}; for (const x of persos.sort((a, b) => (a.d < b.d ? -1 : 1))) m[x.c] = { t: 'droit', c: x.c, r: x.r ?? null, d: x.d }; return Object.values(m); })()];
}
export const enTexte = o => 'VEILLE:' + btoa(Array.from(o, x => String.fromCharCode(x)).join(''));
export const deTexte = t => Uint8Array.from(atob(String(t).trim().replace(/^VEILLE:/, '').replace(/\s/g, '')), c => c.charCodeAt(0));
export async function lireListe(cle, octets) { const l = JSON.parse(new TextDecoder().decode(await ouvrirCoffre(cle, octets))); if (!Array.isArray(l)) throw new Error('Liste illisible'); return l; }
export const fermerListe = (cle, sel, l) => fermer(cle, sel, T.encode(JSON.stringify(l)));
