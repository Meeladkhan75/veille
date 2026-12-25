// Accès aux données dans l'iPhone : tout se passe dans l'appareil, après déverrouillage.
import { $, esc } from './base.js';
export const MOBILE = true; document.documentElement.classList.add('mobile');
const w = new Worker('moteur.js', { type: 'module' }), attente = new Map(); let n = 0;
w.onmessage = ({ data: d }) => { const a = attente.get(d.n); attente.delete(d.n); 'e' in d ? a[1](Object.assign(new Error(d.e), { code: d.code })) : a[0](d.r); };
const demander = (t, x = {}) => new Promise((ok, ko) => { attente.set(++n, [ok, ko]); w.postMessage({ n, t, ...x }); });
w.onerror = e => { for (const a of attente.values()) a[1](new Error('Le moteur n’a pas démarré. Il faut iOS 16.4 ou plus.')); attente.clear(); e.preventDefault(); };
let version = null; export const flux = new EventTarget();
const installee = matchMedia('(display-mode: standalone)').matches || navigator.standalone === true, iOS = /iPhone|iPad/.test(navigator.userAgent);

const pret = (async () => {
  const E = document.createElement('div'); E.className = 'verrou'; E.innerHTML = `<div><img src="icone-192.png" alt="" width="84" height="84"><h1>Veille SOC</h1><p id="vmsg">Ouverture de tes données…</p><form hidden><input type="password" id="vmdp" autocomplete="current-password" placeholder="Mot de passe" aria-label="Mot de passe"><button class="btn hot">Ouvrir</button></form>${iOS && !installee ? '<div class="note"><b>Installe-la d’abord</b><br>Dans Safari : bouton Partager, puis « Sur l’écran d’accueil ». Ouvre ensuite l’icône et tape ton mot de passe là-bas.</div>' : ''}</div>`;
  document.body.append(E); const F = E.querySelector('form'), dire = t => { E.querySelector('#vmsg').textContent = t; };
  let mdp; for (;;) {
    try { version = await demander('charger', { mdp }); break; }
    catch (e) { dire(e.code === 'mdp' && !mdp ? 'Tape ton mot de passe. Il ne sera demandé qu’une fois.' : e.message); F.hidden = false; F.querySelector('button').textContent = e.code === 'mdp' ? 'Ouvrir' : 'Réessayer'; F.querySelector('input').hidden = e.code !== 'mdp'; F.querySelector('button').disabled = false; }
    mdp = await new Promise(ok => { F.onsubmit = e => { e.preventDefault(); const v = $('#vmdp').value; if (!F.querySelector('input').hidden && !v) return; F.querySelector('button').disabled = true; dire('Déverrouillage…'); ok(v || undefined); }; });
  }
  E.remove();
})();
const signaler = l => { for (const quoi of l) flux.dispatchEvent(new MessageEvent('maj', { data: JSON.stringify({ quoi }) })); };
export const api = async (u, o = {}) => { await pret; if (o.corps === undefined) return demander('api', { u, meth: 'GET' }); const r = await demander('api', { u, meth: o.m ?? 'POST', corps: JSON.stringify(o.corps) }); if (!/^(ioc|lu)(\/|$)/.test(u)) signaler(['cve', 'alerte', 'incident']); return r; };
export const datee = () => version?.date;
async function verifier() { await pret; const r = await demander('maj').catch(() => null); if (!r?.change) return; version = r.version; signaler(['cve', 'bulletin', 'cert', 'actu', 'victime', 'outil', 'source']); }
document.addEventListener('visibilitychange', () => { if (!document.hidden) verifier(); }); setInterval(() => { if (!document.hidden) verifier(); }, 5 * 60e3);

/* ---------- menu latéral ---------- */
{
  const H = document.createElement('div'), V = document.createElement('div'), A = $('aside'), R = document.documentElement; H.className = 'haut'; V.className = 'voile';
  H.innerHTML = '<button type="button" aria-label="Ouvrir le menu" aria-expanded="false" aria-controls="tiroir"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h10"/></svg><i hidden></i></button><a href="#accueil"><img src="logo.svg" alt="" width="30" height="30">Veille SOC</a>';
  A.id = 'tiroir'; document.querySelector('.app').prepend(H, V); const B = H.querySelector('button');
  const mettre = o => { R.classList.toggle('menu-ouvert', o); B.setAttribute('aria-expanded', o); if (o) A.querySelector('[aria-current]')?.focus({ preventScroll: true }); };
  B.onclick = () => mettre(true); V.onclick = () => mettre(false);
  A.addEventListener('click', e => { if (e.target.closest('a')) { mettre(false); scrollTo(0, 0); } });
  addEventListener('keydown', e => { if (e.key === 'Escape' && R.classList.contains('menu-ouvert')) { mettre(false); B.focus(); } });
  let x = null; A.addEventListener('touchstart', e => { x = e.touches[0].clientX; }, { passive: true }); A.addEventListener('touchend', e => { if (x !== null && e.changedTouches[0].clientX - x < -50) mettre(false); x = null; });
  new MutationObserver(() => { H.querySelector('i').hidden = !document.querySelector('#nav .n:not([hidden])'); }).observe($('#nav'), { subtree: true, childList: true, characterData: true, attributes: true });
}

/* ---------- mise à jour de l'application ---------- */
const VERSION = 'bffbb98bdb'; let nouvelle = false;
const occupe = () => $('#fiche')?.open || [...document.querySelectorAll('#vue textarea, #vue input[type=text], #vue input:not([type])')].some(x => x.value);
const recharger = () => { if (nouvelle && !occupe()) location.reload(); };
navigator.serviceWorker?.addEventListener('message', e => { if (e.data?.version && e.data.version !== VERSION) { nouvelle = true; recharger(); } });
document.addEventListener('visibilitychange', () => { if (!document.hidden) { recharger(); sw?.then(r => r?.update()).catch(() => {}); } });

/* ---------- notifications ---------- */
const sw = navigator.serviceWorker?.register('sw.js', { updateViaCache: 'none' }).then(() => navigator.serviceWorker.ready).catch(() => null);
navigator.serviceWorker?.addEventListener('message', e => { if (typeof e.data?.aller === 'string' && e.data.aller.startsWith('#')) location.hash = e.data.aller; });
const octets = s => Uint8Array.from(atob(s.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
export const panneau = async () => {
  const a = await (await sw)?.pushManager?.getSubscription().catch(() => null);
  return `<div class="pn mb"><h2>Notifications sur ce téléphone</h2><div class="muted">Nouvelle P1 sur ton parc, alerte CERT-FR, fin de support proche</div>${a ? `<div class="note" style="--c:var(--mint)"><b>Notifications autorisées sur ce téléphone.</b><br>Si tu les reçois déjà, tu n’as rien à faire. Sinon, copie le code et colle-le dans GitHub, dans le secret <b>ABONNEMENT</b>.</div><button class="btn" data-m="copier">Copier le code</button>` : iOS && !installee ? '<div class="note">Ajoute d’abord l’application à l’écran d’accueil, puis ouvre-la depuis son icône.</div>' : `<button class="btn hot" data-m="activer">Activer les notifications</button>`}</div>
  <div class="pn mb"><h2>Verrouiller</h2><div class="muted">Efface les données et le mot de passe de ce téléphone. Ton suivi est gardé</div><button class="btn" data-m="oublier">Verrouiller ce téléphone</button></div>`;
};
export async function action(k, dire) {
  if (k === 'oublier') { await demander('oublier'); location.reload(); return; }
  const r = await sw; if (!r?.pushManager) return dire('Ce navigateur ne gère pas les notifications.', '--alert');
  if (k === 'activer') { if (await Notification.requestPermission() !== 'granted') return dire('Notifications refusées. Tu peux les autoriser dans les Réglages de l’iPhone.', '--alert'); await r.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: octets(version.vapid) }); return true; }
  const a = await r.pushManager.getSubscription(); await navigator.clipboard.writeText(JSON.stringify(a)); dire('Code copié', '--mint');
}
