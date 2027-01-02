// Garde l'application disponible hors ligne et reçoit les notifications, même fermée.
const V = 'veille', VERSION = 'f4b37e68c4'; // la version change à chaque mise en ligne : l'iPhone voit alors qu'il y a du nouveau
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil((async () => {
  await clients.claim(); const l = await clients.matchAll({ type: 'window' });
  if (await caches.delete('veille-1')) for (const c of l) c.navigate(self.registration.scope + '?v=' + VERSION).catch(() => {}); // toute première version : elle ne sait pas se recharger seule. Sans await : la page attend la fin de cette étape
  else for (const c of l) c.postMessage({ version: VERSION });
})()));
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url); if (e.request.method !== 'GET' || u.origin !== location.origin || /\.bin$|version\.json/.test(decodeURIComponent(u.pathname))) return;
  e.respondWith((async () => { const c = await caches.open(V); try { const r = await fetch(e.request, { cache: 'no-cache' }); if (r.ok) c.put(e.request, r.clone()); return r; } catch { return await c.match(e.request, { ignoreSearch: true }) ?? Response.error(); } })());
});
/** Notification dans la langue choisie sur cet appareil. Seuls les morceaux publics listés par « tr » sont envoyés au traducteur ; sans réponse en 8 s, le texte reste en français. */
async function dansSaLangue(d) {
  try {
    const l = await (await (await caches.open(V)).match('langue-choisie'))?.text(); if (!l || l === 'fr' || !Array.isArray(d.tr)) return d;
    const f = await Promise.all(d.tr.map(async t => { const j = await (await fetch(`https://api.mymemory.translated.net/get?mt=1&q=${encodeURIComponent(t)}&langpair=fr%7C${l === 'zh' ? 'zh-CN' : l}`, { referrerPolicy: 'no-referrer', credentials: 'omit', signal: AbortSignal.timeout(8e3) })).json(); return [t, String(j.responseStatus) === '200' && j.matches?.find(m => m['created-by'] === 'MT!')?.translation]; }).map(p => p.catch(() => ['', '']))), r = s => f.reduce((a, [x, y]) => (x && y ? a.split(x).join(y.replace(/&#0?39;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, '&')) : a), s ?? '');
    return { ...d, titre: r(d.titre), corps: r(d.corps) };
  } catch { return d; }
}
self.addEventListener('push', e => { let d = {}; try { d = e.data.json(); } catch { /* message vide */ } e.waitUntil(dansSaLangue(d).then(d => self.registration.showNotification(d.titre || 'Veille SOC', { body: d.corps || 'Du nouveau à lire.', icon: 'icone-192.png', data: { url: d.url || './' } }))); });
self.addEventListener('notificationclick', e => { e.notification.close(); const u = new URL(e.notification.data.url, self.registration.scope);
  e.waitUntil((async () => { const l = await clients.matchAll({ type: 'window', includeUncontrolled: true }); if (l[0]) { await l[0].focus(); l[0].postMessage({ aller: u.hash }); } else await clients.openWindow(u.href); })()); });
