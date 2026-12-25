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
  E.remove(); if (!version.groupe) demander('synchro').catch(() => {}); flux.groupe = version.groupe; if (version.groupe) flux.dispatchEvent(new Event('groupe'));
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
const VERSION = '789e419811'; let nouvelle = false;
const occupe = () => $('#fiche')?.open || [...document.querySelectorAll('#vue textarea, #vue input[type=text], #vue input:not([type])')].some(x => x.value);
const recharger = () => { if (nouvelle && !occupe()) location.reload(); };
navigator.serviceWorker?.addEventListener('message', e => { if (e.data?.version && e.data.version !== VERSION) { nouvelle = true; recharger(); } });
document.addEventListener('visibilitychange', () => { if (!document.hidden) { recharger(); sw?.then(r => r?.update()).catch(() => {}); } });

/* ---------- notifications ---------- */
const sw = navigator.serviceWorker?.register('sw.js', { updateViaCache: 'none' }).then(() => navigator.serviceWorker.ready).catch(() => null);
navigator.serviceWorker?.addEventListener('message', e => { if (typeof e.data?.aller === 'string' && e.data.aller.startsWith('#')) location.hash = e.data.aller; });
const octets = s => Uint8Array.from(atob(s.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
/** Partage : visible du propriétaire seulement. Le mot de passe créé s'affiche une seule fois. */
let cree = null, aCopier = localStorage.getItem('retrait') === 'oui'; const retrait = o => { aCopier = o; o ? localStorage.setItem('retrait', 'oui') : localStorage.removeItem('retrait'); }; const TYPES = { amis: 'Ami, sans mes outils', equipe: 'Collègue, voit mes outils' };
const partage = async () => {
  const y = await demander('synchro').catch(() => ({})), l = await demander('acces'), [compte] = location.hostname.split('.'), depot = location.pathname.split('/')[1];
  return `<div class="pn mb"><h2>Partager l’application</h2><div class="muted">Un mot de passe par personne. ${l.length ? `${l.length} accès dans la liste de cet appareil` : 'Aucun accès dans la liste de cet appareil'}</div>
  <div class="tools" style="margin-top:12px"><input type="text" id="pa-nom" placeholder="Prénom" aria-label="Prénom" maxlength="40" autocomplete="off" style="width:auto;flex:1 1 150px"><select id="pa-type" aria-label="Type d’accès" style="width:auto">${Object.entries(TYPES).map(([k, t]) => `<option value="${k}">${t}</option>`).join('')}</select><button class="btn hot" data-m="ajouter">Créer l’accès</button></div>
  ${cree ? `<div class="note" style="--c:var(--mint)"><b>Mot de passe de ${esc(cree.nom)}, affiché une seule fois. Il marche tout de suite :</b><br><span class="mono" style="overflow-wrap:anywhere;user-select:all">${esc(cree.mdp)}</span><br><button class="btn" data-m="copier-mdp" style="margin-top:8px">Copier le mot de passe</button></div>` : ''}
  ${l.map(x => `<div class="ft" style="padding:8px 0"><b>${esc(x.n)}</b><span class="muted">${TYPES[x.t]}${x.d ? `, depuis le ${new Date(x.d).toLocaleDateString('fr-FR')}` : ''}</span><button class="btn" data-m="retirer:${esc(x.n)}">Retirer</button></div>`).join('')}
  ${y.cle ? `<div class="note" style="--c:var(${y.erreur ? '--alert' : y.ajour ? '--mint' : '--amber'})">${y.erreur ? `<b>Envoi impossible.</b> ${esc(y.erreur)}` : y.ajour ? '<b>Tout est à jour.</b> Ajouts et retraits s’appliquent seuls, sur tous tes appareils.' : '<b>Envoyé à GitHub.</b> Appliqué dans 2 minutes environ. Tu n’as rien à faire.'}<br><button class="btn" data-m="sans-cle" style="margin-top:8px">Enlever la clé de cet appareil</button></div>`
    : `<details style="margin-top:12px"${aCopier ? ' open' : ''}><summary><b>Rendre les retraits automatiques</b> (à faire une fois)</summary><div class="muted" style="margin:8px 0">Colle la clé GitHub de ton raccourci iPhone. Elle reste chiffrée sur cet appareil, et sert seulement à lancer la collecte.</div><div class="tools"><input type="password" id="pa-cle" placeholder="github_pat_…" aria-label="Clé GitHub" autocomplete="off" style="width:auto;flex:1 1 200px"><button class="btn hot" data-m="cle">Activer</button></div></details>`}
  ${aCopier && !y.cle ? `<div class="note" style="--c:var(--amber)"><b>Retrait pas encore appliqué.</b> Copie la liste, ouvre GitHub, et colle-la dans le secret <b>ACCES</b> à la place de l’ancienne. La collecte suivante ferme l’accès.<div class="tools" style="margin:10px 0 0"><button class="btn hot" data-m="exporter">Copier la liste</button><a class="btn" href="https://github.com/${esc(compte)}/${esc(depot)}/settings/secrets/actions/ACCES" target="_blank" rel="noopener noreferrer">Ouvrir GitHub</a><button class="btn" data-m="applique">C’est fait</button></div></div>` : ''}
  ${y.cle ? '' : `<details style="margin-top:12px"><summary>Voir la même liste sur mon autre appareil</summary><div class="muted" style="margin:8px 0">1. Ici, copie le code et envoie-le-toi. Il est chiffré.<br>2. Sur l’autre appareil, ouvre cette page et colle-le. À refaire après chaque ajout ou retrait.</div>
  <div class="tools"><button class="btn" data-m="envoyer">Copier le code</button><input type="text" id="pa-code" placeholder="Colle le code ici" aria-label="Code de l’autre appareil" autocomplete="off" style="width:auto;flex:1 1 150px"><button class="btn" data-m="recevoir">Ajouter la liste</button></div></details>`}
  <details style="margin-top:12px"${l.length ? '' : ' open'}><summary>Il manque quelqu’un dans la liste</summary><div class="muted" style="margin:8px 0">Son accès marche toujours. Tape son prénom et le mot de passe que tu lui as envoyé : il reviendra dans la liste.</div>
  <div class="tools"><input type="text" id="pa-qui" placeholder="Prénom" aria-label="Prénom de la personne manquante" maxlength="40" autocomplete="off" style="width:auto;flex:1 1 120px"><input type="text" id="pa-mdp" placeholder="amis-…" aria-label="Son mot de passe" autocomplete="off" autocapitalize="off" spellcheck="false" style="width:auto;flex:1 1 200px"><button class="btn" data-m="retrouver">Remettre dans la liste</button></div></details></div>`;
};
export const panneau = async () => {
  await pret; const G = flux.groupe;
  const a = await (await sw)?.pushManager?.getSubscription().catch(() => null);
  return `${G ? '' : await partage()}${G === 'amis' ? '' : `<div class="pn mb"><h2>Notifications sur ce téléphone</h2><div class="muted">Nouvelle P1 sur ton parc, alerte CERT-FR, fin de support proche</div>${a ? `<div class="note" style="--c:var(--mint)"><b>Notifications autorisées sur ce téléphone.</b><br>Si tu les reçois déjà, tu n’as rien à faire. Sinon, copie le code et ${G ? 'envoie-le à la personne qui t’a donné l’accès' : 'colle-le dans GitHub, dans le secret <b>ABONNEMENT</b>, un code par ligne'}.</div><button class="btn" data-m="copier">Copier le code</button>` : iOS && !installee ? '<div class="note">Ajoute d’abord l’application à l’écran d’accueil, puis ouvre-la depuis son icône.</div>' : `<button class="btn hot" data-m="activer">Activer les notifications</button>`}</div>`}
  <div class="pn mb"><h2>Verrouiller</h2><div class="muted">Efface les données et le mot de passe de ce téléphone. Ton suivi est gardé</div><button class="btn" data-m="oublier">Verrouiller ce téléphone</button></div>`;
};
// Safari n'accepte la copie que pendant le geste : on lui donne le texte sous forme de promesse.
const copierTexte = p => (window.ClipboardItem ? navigator.clipboard.write([new ClipboardItem({ 'text/plain': p.then(t => new Blob([t], { type: 'text/plain' })) })]) : p.then(t => navigator.clipboard.writeText(t)));
export async function action(k, dire) {
  const auto = async () => { const r = await demander('synchro', { force: true }).catch(() => ({})); if (r.cle && !r.erreur) retrait(false); };
  if (k === 'cle') { await demander('cleGithub', { cle: $('#pa-cle').value }); $('#pa-cle').value = ''; retrait(false); dire('C’est automatique maintenant', '--mint'); return true; }
  if (k === 'sans-cle') { await demander('cleGithub'); dire('Clé enlevée de cet appareil', '--mint'); return true; }
  if (k === 'envoyer') { await copierTexte(demander('envoyer')); return dire('Code copié. Colle-le sur ton autre appareil', '--mint'); }
  if (k === 'retrouver') { const nom = $('#pa-qui').value.trim(); await demander('retrouver', { nom, mdp: $('#pa-mdp').value }); await auto(); $('#pa-qui').value = $('#pa-mdp').value = ''; dire(`${nom} est de retour dans la liste`, '--mint'); return true; }
  if (k === 'recevoir') { const code = $('#pa-code').value; if (!code.trim()) return dire('Colle d’abord le code de ton autre appareil.', '--alert'); const n = await demander('recevoir', { code }); $('#pa-code').value = ''; dire(`Liste à jour : ${n} accès`, '--mint'); return true; }
  if (k === 'ajouter') { const nom = $('#pa-nom').value.trim(); cree = { nom, mdp: await demander('ajouter', { nom, type: $('#pa-type').value }) }; $('#pa-nom').value = ''; await auto(); return true; }
  if (k === 'copier-mdp') { await navigator.clipboard.writeText(cree.mdp); return dire('Mot de passe copié', '--mint'); }
  if (k.startsWith('retirer:')) { const nom = k.slice(8); if (!confirm(`Retirer l’accès de ${nom} ?`)) return; await demander('retirer', { nom }); if (cree?.nom === nom) cree = null; retrait(true); await auto(); return true; }
  if (k === 'exporter') { await copierTexte(demander('exporter')); return dire('Liste copiée. Colle-la dans le secret ACCES sur GitHub', '--mint'); }
  if (k === 'applique') { retrait(false); return true; }
  if (k === 'oublier') { await demander('oublier'); location.reload(); return; }
  const r = await sw; if (!r?.pushManager) return dire('Ce navigateur ne gère pas les notifications.', '--alert');
  if (k === 'activer') { if (await Notification.requestPermission() !== 'granted') return dire('Notifications refusées. Tu peux les autoriser dans les Réglages de l’iPhone.', '--alert'); await r.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: octets(version.vapid) }); return true; }
  const a = await r.pushManager.getSubscription(); await navigator.clipboard.writeText(JSON.stringify(a)); dire('Code copié', '--mint');
}
