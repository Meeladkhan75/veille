// Garde l'application disponible hors ligne et reçoit les notifications, même fermée.
const V = 'veille-1';
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(clients.claim()));
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url); if (e.request.method !== 'GET' || u.origin !== location.origin || /donnees\.bin|version\.json/.test(u.pathname)) return;
  e.respondWith((async () => { const c = await caches.open(V); try { const r = await fetch(e.request, { cache: 'no-cache' }); if (r.ok) c.put(e.request, r.clone()); return r; } catch { return await c.match(e.request, { ignoreSearch: true }) ?? Response.error(); } })());
});
self.addEventListener('push', e => { let d = {}; try { d = e.data.json(); } catch { /* message vide */ } e.waitUntil(self.registration.showNotification(d.titre || 'Veille SOC', { body: d.corps || 'Du nouveau à lire.', icon: 'icone-192.png', data: { url: d.url || './' } })); });
self.addEventListener('notificationclick', e => { e.notification.close(); const u = new URL(e.notification.data.url, self.registration.scope);
  e.waitUntil((async () => { const l = await clients.matchAll({ type: 'window', includeUncontrolled: true }); if (l[0]) { await l[0].focus(); l[0].postMessage({ aller: u.hash }); } else await clients.openWindow(u.href); })()); });
