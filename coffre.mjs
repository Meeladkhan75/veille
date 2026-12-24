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
