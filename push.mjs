// Notifications Web Push, sans bibliothèque : chiffrement RFC 8291 et signature VAPID RFC 8292.
import crypto from 'node:crypto';
const b64 = b => Buffer.from(b).toString('base64url'), de = s => Buffer.from(s, 'base64url');
const hkdf = (sel, ikm, info, n) => Buffer.from(crypto.hkdfSync('sha256', ikm, sel, info, n));

export function nouvellesCles() { const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }), j = privateKey.export({ format: 'jwk' }); return { jwk: j, publique: b64(Buffer.concat([Buffer.from([4]), de(j.x), de(j.y)])) }; }

export function chiffrer(texte, { p256dh, auth }, essai = {}) {
  const e = crypto.createECDH('prime256v1'); if (essai.prive) e.setPrivateKey(de(essai.prive)); else e.generateKeys();
  const sel = essai.sel ? de(essai.sel) : crypto.randomBytes(16), ua = de(p256dh), pub = e.getPublicKey();
  const ikm = hkdf(de(auth), e.computeSecret(ua), Buffer.concat([Buffer.from('WebPush: info\0'), ua, pub]), 32);
  const c = crypto.createCipheriv('aes-128-gcm', hkdf(sel, ikm, 'Content-Encoding: aes128gcm\0', 16), hkdf(sel, ikm, 'Content-Encoding: nonce\0', 12));
  const taille = Buffer.alloc(4); taille.writeUInt32BE(4096);
  return Buffer.concat([sel, taille, Buffer.from([pub.length]), pub, c.update(Buffer.concat([Buffer.from(texte), Buffer.from([2])])), c.final(), c.getAuthTag()]);
}
export function jeton(vapid, audience, contact) {
  const h = b64(JSON.stringify({ typ: 'JWT', alg: 'ES256' })) + '.' + b64(JSON.stringify({ aud: audience, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: contact }));
  return h + '.' + b64(crypto.sign('sha256', Buffer.from(h), { key: crypto.createPrivateKey({ key: vapid.jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363' }));
}
/** Renvoie le code HTTP du service de notification (201 : accepté). */
export async function envoyer(abonnement, message, vapid, contact) {
  const u = new URL(abonnement.endpoint); if (u.protocol !== 'https:') throw new Error('Abonnement invalide');
  const r = await fetch(u, { method: 'POST', body: chiffrer(JSON.stringify(message), abonnement.keys), signal: AbortSignal.timeout(20e3),
    headers: { ttl: '86400', urgency: 'high', 'content-encoding': 'aes128gcm', 'content-type': 'application/octet-stream', authorization: `vapid t=${jeton(vapid, u.origin, contact)}, k=${vapid.publique}` } });
  await r.body?.cancel(); return r.status;
}
