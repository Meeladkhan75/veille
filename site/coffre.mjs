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

/* Places partagées : leurs mots de passe se calculent à partir de la clé du propriétaire. La collecte les ouvre d'avance, l'application les attribue, et rien n'est à recopier entre les deux. */
export const PLACES = 40;
export async function mdpPlace(cle, type, i) {
  const h = async x => new Uint8Array(await C.digest('SHA-256', x)), iv = (await h(T.encode(`place ${type} ${i}`))).slice(0, 12);
  const o = await h(await C.encrypt({ name: 'AES-GCM', iv }, cle, new Uint8Array(32))), A = 'abcdefghjkmnpqrstuvwxyz23456789';
  return `${type}-${[...o.slice(0, 20)].map(x => A[x % 31]).join('').match(/.{5}/g).join('-')}`;
}
