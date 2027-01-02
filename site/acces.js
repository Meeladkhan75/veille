// Accès aux données dans l'iPhone : tout se passe dans l'appareil, après déverrouillage.
import { LANGUE } from './dates.js';
import { choixLangue } from './langue.js';
import { $, esc } from './base.js';
import { droitsComplets } from './coffre.mjs';
export const MOBILE = true; document.documentElement.classList.add('mobile');
const w = new Worker(`moteur.js?l=${LANGUE}`, { type: 'module' }), attente = new Map(); let n = 0;
w.onmessage = ({ data: d }) => { const a = attente.get(d.n); attente.delete(d.n); 'e' in d ? a[1](Object.assign(new Error(d.e), { code: d.code })) : a[0](d.r); };
const demander = (t, x = {}) => new Promise((ok, ko) => { attente.set(++n, [ok, ko]); w.postMessage({ n, t, ...x }); });
w.onerror = e => { for (const a of attente.values()) a[1](new Error('Le moteur n’a pas démarré. Il faut iOS 16.4 ou plus.')); attente.clear(); e.preventDefault(); };
let version = null; export const flux = new EventTarget();
/** Qui est connecté, en bas du menu : Admin pour le propriétaire, prénom et type d'accès pour les autres. */
const presenter = () => { const q = $('#qui'), g = { amis: 'Ami', equipe: 'Collègue', analyste: 'Analyste' }[version.groupe]; q.textContent = !g ? 'Admin' : version.nom ? `${version.nom} · ${g}` : g; q.dataset.g = version.groupe || 'admin'; q.hidden = false; const s = !!g && !!version.signal; if (s && !$('#suivi')) q.insertAdjacentHTML('afterend', '<small id="suivi" class="muted">La personne qui t’a invité voit quand tu es en ligne</small>'); else if (!s) $('#suivi')?.remove(); };
/** Une personne invitée signale sa présence, seulement quand l'application est à l'écran. */
const present = () => { if (version?.groupe && version.signal && !document.hidden) demander('present').catch(() => {}); };
const installee = matchMedia('(display-mode: standalone)').matches || navigator.standalone === true, iOS = /iPhone|iPad/.test(navigator.userAgent);

const pret = (async () => {
  const E = document.createElement('div'); E.className = 'verrou'; E.innerHTML = `<div><img src="icone-192.png" alt="" width="84" height="84"><h1>Veille SOC</h1><p id="vmsg">Ouverture de tes données…</p><form hidden><input type="password" id="vmdp" autocomplete="current-password" placeholder="Mot de passe" aria-label="Mot de passe"><button class="btn hot">Ouvrir</button></form><p>${choixLangue('vlangue')}</p>${iOS && !installee ? '<div class="note"><b>Installe-la d’abord</b><br>Dans Safari : bouton Partager, puis « Sur l’écran d’accueil ». Ouvre ensuite l’icône et tape ton mot de passe là-bas.</div>' : ''}</div>`;
  document.body.append(E); const F = E.querySelector('form'), dire = t => { E.querySelector('#vmsg').textContent = t; };
  const annoncer = async () => { if (E.querySelector('#vsig')) return; const v = await fetch('version.json', { cache: 'no-store' }).then(r => r.json()).catch(() => null); if (v?.signal && !E.querySelector('#vsig')) F.insertAdjacentHTML('afterend', '<p id="vsig" class="muted">Avec un code d’invitation, ta première connexion est signalée à la personne qui t’a invité : ton prénom, l’heure, ton appareil, son système, ton navigateur, ta ville approximative et ton adresse IP. Le lieu est donné par geojs.io.<br><span>La personne qui t’a invité voit quand tu es en ligne</span></p>'); };
  let mdp, annonce = false; for (;;) {
    try { version = await demander('charger', { mdp, annonce }); break; }
    catch (e) { dire(e.code === 'mdp' && !mdp ? 'Tape ton mot de passe. Il ne sera demandé qu’une fois.' : e.message); F.hidden = false; F.querySelector('button').textContent = e.code === 'mdp' ? 'Ouvrir' : 'Réessayer'; F.querySelector('input').hidden = e.code !== 'mdp'; F.querySelector('button').disabled = false; annoncer(); }
    mdp = await new Promise(ok => { F.onsubmit = e => { e.preventDefault(); const v = $('#vmdp').value; if (!F.querySelector('input').hidden && !v) return; annonce = !!E.querySelector('#vsig'); F.querySelector('button').disabled = true; dire('Déverrouillage…'); ok(v || undefined); }; });
  }
  E.remove(); if (!version.groupe) demander('synchro').catch(() => {}); flux.groupe = version.groupe; presenter(); present(); setInterval(present, 2 * 60e3); document.addEventListener('visibilitychange', present); if (version.groupe) flux.dispatchEvent(new Event('groupe'));
})();
/** Personnes retirées depuis cet appareil : on dit quand le retrait est vraiment appliqué, puis le message disparaît après 5 minutes. */
const frais = x => (x.fait ? Date.now() - x.fait < 5 * 60e3 : Date.now() - x.d < 864e5);
let retires = JSON.parse(localStorage.getItem('retires') ?? '[]');
const noter = l => { retires = l; l.length ? localStorage.setItem('retires', JSON.stringify(l)) : localStorage.removeItem('retires'); };
const finir = y => { const l = y?.ajour ? retires.filter(x => !x.fait) : []; if (!l.length) return; noter(retires.map(x => (x.fait ? x : { ...x, fait: Date.now() }))); for (const x of l) flux.dispatchEvent(new MessageEvent('info', { data: JSON.stringify({ t: `${x.n} n’a plus accès` }) })); };
const balayer = () => { if (retires.every(frais)) return false; noter(retires.filter(frais)); return true; }; balayer(); setInterval(() => { if (balayer()) signaler(['source']); }, 10e3);
const signaler = l => { for (const quoi of l) flux.dispatchEvent(new MessageEvent('maj', { data: JSON.stringify({ quoi }) })); };
export const api = async (u, o = {}) => { await pret; if (o.corps === undefined) return demander('api', { u, meth: 'GET' }); const r = await demander('api', { u, meth: o.m ?? 'POST', corps: JSON.stringify(o.corps) }); if (!/^(ioc|lu)(\/|$)/.test(u)) signaler(['cve', 'alerte', 'incident']); return r; };
export const datee = () => version?.date;
export const pasDe = () => version?.pas ?? 60;
export const droitsDe = () => Object.fromEntries(Object.entries(version?.roles || {}).map(([k, r]) => [k, droitsComplets(r)]));
export const mesDroitsDe = () => droitsComplets(version?.mesDroits ?? null);
export const reglerDroitsPerso = (c, r) => demander('reglerDroitsPerso', { c, r });
let verifie = false;
async function verifier() { await pret; if (verifie) return; verifie = true; const r = await demander('maj').catch(() => null); verifie = false; if (r?.ferme) { location.reload(); return; } if (!r?.change) return; version = r.version; presenter(); signaler(['cve', 'bulletin', 'cert', 'actu', 'victime', 'outil', 'source']); if (retires.some(x => !x.fait)) demander('synchro').then(finir).catch(() => {}); }
document.addEventListener('visibilitychange', () => { if (!document.hidden) verifier(); }); setInterval(() => { if (!document.hidden) verifier(); }, 5e3);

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
const VERSION = 'f4b37e68c4'; let nouvelle = false;
const occupe = () => $('#fiche')?.open || [...document.querySelectorAll('#vue textarea, #vue input[type=text], #vue input:not([type])')].some(x => x.value);
const recharger = () => { if (nouvelle && !occupe()) location.reload(); };
navigator.serviceWorker?.addEventListener('message', e => { if (e.data?.version && e.data.version !== VERSION) { nouvelle = true; recharger(); } });
document.addEventListener('visibilitychange', () => { if (!document.hidden) { recharger(); sw?.then(r => r?.update()).catch(() => {}); } });

/* ---------- notifications ---------- */
const sw = navigator.serviceWorker?.register('sw.js', { updateViaCache: 'none' }).then(() => navigator.serviceWorker.ready).catch(() => null);
navigator.serviceWorker?.addEventListener('message', e => { if (typeof e.data?.aller === 'string' && e.data.aller.startsWith('#')) location.hash = e.data.aller; });
const octets = s => Uint8Array.from(atob(s.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
/** Qui est en ligne : vert si l'application est ouverte, rouge sinon. Un signal arrive toutes les 2 minutes, d'où la marge de 5 minutes. */
let la = null, demande = false;
const ilya = s => (s < 3600 ? `il y a ${Math.max(1, Math.round(s / 60))} min` : s < 86400 ? `il y a ${Math.round(s / 3600)} h` : `il y a ${Math.round(s / 86400)} j`);
const peindre = () => {
  for (const x of document.querySelectorAll('[data-la]')) { const s = la?.vus?.[x.dataset.la], ligne = s != null && s < 300; x.hidden = !la?.vus || s === undefined; x.className = 'la' + (ligne ? ' on' : ''); x.innerHTML = `<i></i><span>${ligne ? 'En ligne' : 'Hors ligne'}</span>${ligne ? '' : `<span class="muted">${s == null ? 'pas encore vu' : ilya(s)}</span>`}`; }
  const v = $('#vieux-script'); if (v) v.hidden = !la?.vieux; const d = $('#discord'); if (d) { d.hidden = !la?.vus || la.vieux; d.querySelector('#di-oui').hidden = !la?.discord; d.querySelector('#di-non').hidden = !!la?.discord; }
};
const quiEstLa = async () => { if (demande || document.hidden || !$('[data-la]')) return; demande = true; try { la = await demander('presence'); } catch { /* Google injoignable : on garde le dernier état connu */ } demande = false; peindre(); };
setInterval(quiEstLa, 60e3); document.addEventListener('visibilitychange', quiEstLa);
/** Partage : visible du propriétaire seulement. Le code d'une personne se revoit à la demande, et se masque en quittant la page. */
addEventListener('hashchange', () => { montre = null; });
let cree = null, montre = null, aCopier = localStorage.getItem('retrait') === 'oui'; const retrait = o => { aCopier = o; o ? localStorage.setItem('retrait', 'oui') : localStorage.removeItem('retrait'); }; const TYPES = { amis: 'Ami, sans mon parc', equipe: 'Collègue, voit mon parc', analyste: 'Analyste, voit aussi les sources' };
const PAGES_ROLE = { accueil: 'Vue d’ensemble', cve: 'Failles et CVE', bulletins: 'Bulletins éditeurs', actus: 'Attaques', presse: 'Presse', ransomware: 'Ransomware', darkweb: 'Dark web', outils: 'Nouveautés outils', systemes: 'Systèmes', formation: 'S’entraîner', parc: 'Mon parc', sources: 'Sources', soc: 'Partie SOC (Alertes, Incidents)' };
const VEILLE = ['accueil', 'cve', 'bulletins', 'actus', 'presse', 'ransomware', 'darkweb', 'outils', 'systemes', 'formation'];
const POSSIBLE = { amis: [...VEILLE, 'sources', 'soc'], equipe: [...VEILLE, 'parc', 'sources', 'soc'], analyste: [...VEILLE, 'parc', 'sources', 'soc'] };
export const DEFAUT = { amis: [...VEILLE], equipe: [...VEILLE, 'parc'], analyste: [...VEILLE, 'parc', 'sources'] };
const NOMROLE = { amis: 'Ami', equipe: 'Collègue', analyste: 'Analyste' };
export const rolesSection = async () => { const cfg = await demander('droits').catch(() => ({})); return `<div class="pn mb" id="roles">${Object.keys(POSSIBLE).map(role => { const vis = cfg[role] ?? DEFAUT[role]; return `<div class="rl"><b>${NOMROLE[role]}</b><div class="cols">${POSSIBLE[role].map(k => { const bloque = k === 'accueil', coche = bloque || vis.includes(k); return `<label class="ch"><input type="checkbox" data-role="${role}" data-page="${k}"${coche ? ' checked' : ''}${bloque ? ' disabled' : ''}><span>${PAGES_ROLE[k]}</span></label>`; }).join('')}</div></div>`; }).join('')}<div class="muted" style="margin-top:10px">Chaque changement s’applique tout de suite. Les invités le voient à la prochaine mise à jour.</div></div>`; };
const partage = async () => {
  const y = await demander('synchro').catch(() => ({})), l = await demander('acces'), [compte] = location.hostname.split('.'), depot = location.pathname.split('/')[1]; finir(y); balayer();
  const libre = 'width:auto;flex:1 1 180px', options = `<details style="margin-top:14px"><summary class="muted">Options</summary>
    <div class="muted" style="margin:12px 0 6px">Quelqu’un manque dans la liste ? Tape son prénom et son code.</div><div class="tools"><input type="text" id="pa-qui" placeholder="Prénom" aria-label="Prénom de la personne manquante" maxlength="40" autocomplete="off" style="${libre}"><input type="text" id="pa-mdp" placeholder="amis-…" aria-label="Son code" autocomplete="off" autocapitalize="off" spellcheck="false" style="${libre}"><button class="btn" data-m="retrouver">Remettre dans la liste</button></div>
    ${y.signal ? '<div class="tools" style="margin-top:12px"><button class="btn" data-m="sans-signal">Ne plus être prévenu des connexions</button></div>' : ''}${y.cle ? '<div class="tools" style="margin-top:12px"><button class="btn" data-m="sans-cle">Enlever la clé GitHub de cet appareil</button></div>' : `<div class="muted" style="margin:12px 0 6px">Sans clé GitHub, tout se fait à la main.</div><div class="tools"><button class="btn" data-m="exporter">Copier la liste des retraits</button><a class="btn" href="https://github.com/${esc(compte)}/${esc(depot)}/settings/secrets/actions/ACCES" target="_blank" rel="noopener noreferrer">Ouvrir le secret ACCES</a>${aCopier ? '<button class="btn" data-m="applique">C’est fait</button>' : ''}</div><div class="tools" style="margin-top:8px"><button class="btn" data-m="envoyer">Copier la liste pour un autre appareil</button><input type="text" id="pa-code" placeholder="Colle la liste ici" aria-label="Liste de l’autre appareil" autocomplete="off" style="${libre}"><button class="btn" data-m="recevoir">Ajouter</button></div>`}</details>`;
  const etat = y.erreur ? `<div class="note" style="--c:var(--alert)"><b>GitHub n’a pas répondu comme prévu.</b> ${esc(y.erreur)}</div>` : y.cle ? `<div class="muted" style="margin-top:12px">${y.ajour ? `✓ Tout est à jour${y.signal ? '. Un e-mail te prévient à chaque première connexion' : ''}` : '⏳ Mise à jour en cours, environ 2 minutes'}</div>`
    : `<div class="note" style="--c:var(${aCopier ? '--amber' : '--cyan'})"><b>${aCopier ? 'Ton retrait attend ta clé GitHub.' : 'Pour que les retraits se fassent seuls, ajoute ta clé GitHub.'}</b> À faire une seule fois sur cet appareil.<div class="tools" style="margin:10px 0 0"><input type="password" id="pa-cle" placeholder="github_pat_…" aria-label="Clé GitHub" autocomplete="off" style="${libre}"><button class="btn hot" data-m="cle">Activer</button></div></div>`;
  const prevenu = !y.cle || y.signal ? '' : `<details style="margin-top:14px"><summary><b>Savoir qui se connecte et qui est en ligne</b></summary><ol style="margin:10px 0;padding-left:20px;line-height:1.9">
    <li><button class="btn" data-m="script">Copier le script</button></li><li><a href="https://script.google.com/create" target="_blank" rel="noopener noreferrer">Ouvrir Google Script</a>, tout effacer, coller, puis enregistrer</li><li>Déployer, Nouveau déploiement, type <b>Application Web</b></li><li>Exécuter en tant que : <b>Moi</b>. Accès : <b>Tout le monde</b>. Puis Déployer et autoriser</li><li>Copier le lien de l’application Web et le coller ici</li></ol>
    <div class="tools"><input type="text" id="pa-relais" placeholder="https://script.google.com/…/exec" aria-label="Lien de l’application Web" autocomplete="off" autocapitalize="off" spellcheck="false" style="${libre}"><button class="btn hot" data-m="signal">Activer</button></div></details>`;
  const vieux = !y.signal ? '' : `<div class="note" id="vieux-script" style="--c:var(--cyan)" hidden><b>Pour recevoir l’appareil, le lieu et l’adresse IP, mets ton script Google à jour.</b> À faire une seule fois.<ol style="margin:10px 0;padding-left:20px;line-height:1.9">
    <li><button class="btn" data-m="script">Copier le script</button></li><li><a href="https://script.google.com/home" target="_blank" rel="noopener noreferrer">Ouvrir tes projets Google Script</a>, puis le projet déjà créé</li><li>Tout effacer, coller, puis enregistrer</li><li>Cliquer sur Exécuter, puis accepter l’autorisation</li><li>Déployer, <b>Gérer les déploiements</b>, puis le crayon</li><li>Version : <b>Nouvelle version</b>, puis Déployer. Le lien ne change pas</li></ol><button class="btn hot" data-m="presence">C’est fait, vérifier</button></div>
    <div class="note" id="discord" style="--c:var(--cyan)" hidden><div id="di-oui" hidden><b>Les alertes de connexion arrivent sur Discord.</b><div class="tools" style="margin:10px 0 0"><button class="btn" data-m="sans-discord">Revenir aux e-mails</button></div></div><div id="di-non"><b>Recevoir les alertes de connexion sur Discord</b><div class="muted" style="margin-top:6px">Dans ton salon : Modifier le salon, Intégrations, Webhooks, Nouveau webhook, Copier l’URL</div><div class="tools" style="margin:10px 0 0"><input type="password" id="pa-discord" placeholder="https://discord.com/api/webhooks/…" aria-label="Lien du webhook Discord" autocomplete="off" style="${libre}"><button class="btn hot" data-m="discord">Activer</button></div></div></div>`;
  setTimeout(() => { peindre(); quiEstLa(); });
  return `<div class="pn mb"><h2>Partager l’application</h2>
  <div class="tools" style="margin-top:12px"><input type="text" id="pa-nom" placeholder="Prénom" aria-label="Prénom" maxlength="40" autocomplete="off" style="${libre}"><select id="pa-type" aria-label="Type d’accès" style="width:auto">${Object.entries(TYPES).map(([k, t]) => `<option value="${k}">${t}</option>`).join('')}</select><button class="btn hot" data-m="ajouter">Inviter</button></div>
  ${cree ? `<div class="note" style="--c:var(--mint)"><b>Code de ${esc(cree.nom)}</b>, à lui envoyer maintenant :<br><span class="mono" style="overflow-wrap:anywhere;user-select:all">${esc(cree.mdp)}</span><br><button class="btn" data-m="copier-mdp" style="margin-top:8px">Copier le code</button></div>` : ''}
  ${l.map(x => `<div class="ft" style="padding:8px 0"><b>${esc(x.n)}</b><span class="muted">${TYPES[x.t].split(',')[0]}</span><span class="la" data-la="${esc(x.n)}" hidden></span>${x.code ? `<button class="btn" data-m="code:${esc(x.n)}">${montre?.nom === x.n ? 'Masquer' : 'Voir le code'}</button>` : '<span class="muted">Ancien accès, code non retrouvable</span>'}<button class="btn" data-m="retirer:${esc(x.n)}">Retirer</button></div><details class="pn" style="margin:4px 0 2px;padding:8px 12px"><summary class="muted">Droits de ${esc(x.n)}</summary><div class="cols" style="margin-top:8px">${POSSIBLE[x.t].map(k => { const eff = x.r ?? (droitsDe()[x.t] ?? DEFAUT[x.t]), bloque = k === 'accueil', coche = bloque || eff.includes(k); return `<label class="ch"><input type="checkbox" data-pers="${esc(x.c)}" data-page="${k}"${coche ? ' checked' : ''}${bloque ? ' disabled' : ''}><span>${PAGES_ROLE[k]}</span></label>`; }).join('')}</div><div class="muted" style="margin-top:6px">Décoche pour retirer un accès à cette personne seulement.</div>${x.r ? `<button class="btn" data-m="droits-reset:${esc(x.c)}" style="margin-top:8px">Remettre les droits du rôle</button>` : ''}</details>${montre?.nom === x.n ? `<div class="note" style="--c:var(--mint)"><span class="mono" style="overflow-wrap:anywhere;user-select:all">${esc(montre.mdp)}</span><br><button class="btn" data-m="copier-code" style="margin-top:8px">Copier le code</button></div>` : ''}`).join('') || '<div class="muted" style="margin-top:12px">Personne dans la liste.</div>'}
  ${retires.map(x => `<div class="note" style="--c:var(${x.fait ? '--mint' : '--amber'})">${x.fait ? `<b>✓ ${esc(x.n)} n’a plus accès</b>, depuis ${new Date(x.fait).toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' }).replace(':', ' h ')}.` : y.cle && !y.erreur ? `<b>⏳ Retrait de ${esc(x.n)} en cours.</b> Son accès se coupe dans 2 minutes environ.` : `<b>${esc(x.n)} a encore accès.</b> Le retrait n’est pas encore parti sur GitHub.`}</div>`).join('')}
  ${vieux}${etat}${prevenu}${options}</div>`;
};
/** Ajouter ses propres sources : visible du propriétaire seulement. */
export const sourcesSection = async () => {
  await pret; if (flux.groupe) return ''; const libre = 'width:auto;flex:1 1 200px';
  return `<div class="pn mb" id="mes-sources"><h2>Ajouter une source</h2><div class="muted">Colle l’adresse d’un site. Son flux d’articles est trouvé tout seul</div>
  <div class="tools" style="margin-top:12px"><input type="url" id="so-url" placeholder="https://…" aria-label="Adresse du site" autocomplete="off" autocapitalize="off" spellcheck="false" style="${libre}"><input type="text" id="so-nom" placeholder="Nom (facultatif)" aria-label="Nom de la source" maxlength="40" autocomplete="off" style="${libre}"><select id="so-genre" aria-label="Où ranger ses articles" style="width:auto"><option value="actu">Attaques et actualités</option><option value="bulletin">Bulletins éditeurs</option><option value="outil">Nouveautés outils</option></select><button class="btn hot" data-m="ajouter-source">Ajouter</button></div>
  <label class="ch"><input type="checkbox" id="so-cyber" checked><span>Garder seulement les articles de cybersécurité</span></label></div>`;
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
  const suite = r => (r.cle && !r.erreur ? 'La collecte part, ses articles arrivent dans quelques minutes' : 'Gardé sur cet appareil. Ajoute ta clé GitHub dans cette page pour l’envoyer');
  if (k === 'ajouter-source') { const r = await demander('ajouterSource', { url: $('#so-url').value, nom: $('#so-nom').value, genre: $('#so-genre').value, cyber: $('#so-cyber').checked }); $('#so-url').value = $('#so-nom').value = ''; $('#so-genre').value = 'actu'; $('#so-cyber').checked = true; dire('Source ajoutée', '--mint'); dire(suite(r), r.cle && !r.erreur ? '--mint' : '--amber'); return true; }
  if (k.startsWith('retirer-source:')) { if (!confirm('Retirer cette source et ses articles ?')) return; await demander('retirerSource', { id: k.slice(15) }); dire('Source retirée', '--mint'); return true; }
  if (k === 'cle') { await demander('cleGithub', { cle: $('#pa-cle').value }); $('#pa-cle').value = ''; retrait(false); dire('C’est automatique', '--mint'); return true; }
  if (k === 'sans-cle') { await demander('cleGithub'); dire('Clé enlevée de cet appareil', '--mint'); return true; }
  if (k === 'envoyer') { await copierTexte(demander('envoyer')); return dire('Code copié. Colle-le sur ton autre appareil', '--mint'); }
  if (k === 'retrouver') { const nom = $('#pa-qui').value.trim(); await demander('retrouver', { nom, mdp: $('#pa-mdp').value }); await auto(); $('#pa-qui').value = $('#pa-mdp').value = ''; noter(retires.filter(x => x.n !== nom)); dire(`${nom} est de retour dans la liste`, '--mint'); return true; }
  if (k === 'recevoir') { const code = $('#pa-code').value; if (!code.trim()) return dire('Colle d’abord le code de ton autre appareil.', '--alert'); const n = await demander('recevoir', { code }); $('#pa-code').value = ''; dire(`Liste à jour : ${n} accès`, '--mint'); return true; }
  if (k === 'ajouter') { const nom = $('#pa-nom').value.trim(); cree = { nom, mdp: await demander('ajouter', { nom, type: $('#pa-type').value }) }; $('#pa-nom').value = ''; noter(retires.filter(x => x.n !== nom)); await auto(); return true; }
  if (k === 'copier-mdp') { await navigator.clipboard.writeText(cree.mdp); return dire('Code copié', '--mint'); }
  if (k.startsWith('code:')) { const nom = k.slice(5); montre = montre?.nom === nom ? null : { nom, mdp: await demander('code', { nom }) }; if (cree?.nom === nom) cree = null; return true; }
  if (k === 'copier-code') { await navigator.clipboard.writeText(montre.mdp); return dire('Code copié', '--mint'); }
  if (k.startsWith('droits-reset:')) { await demander('reglerDroitsPerso', { c: k.slice(13), r: null }); return dire('Droits remis à ceux du rôle.', '--mint'); }
  if (k.startsWith('retirer:')) { const nom = k.slice(8); if (!confirm(`Retirer l’accès de ${nom} ?`)) return; await demander('retirer', { nom }); noter([...retires.filter(x => x.n !== nom), { n: nom, d: Date.now() }]); dire(`Retrait de ${nom} demandé`, '--mint'); if (cree?.nom === nom) cree = null; if (montre?.nom === nom) montre = null; retrait(true); await auto(); return true; }
  if (k === 'presence') { la = await demander('presence').catch(() => { throw new Error('Google n’a pas répondu. Réessaie dans une minute.'); }); peindre(); return la.vus && !la.vieux ? dire('C’est activé', '--mint') : dire('Google utilise encore l’ancien script. Vérifie que tu as choisi « Nouvelle version ».', '--alert'); }
  if (k === 'discord' || k === 'sans-discord') { const lien = k === 'discord' ? $('#pa-discord').value.trim() : ''; if (k === 'discord' && !lien) return dire('Colle d’abord le lien du webhook.', '--alert'); await demander('discord', { lien }); $('#pa-discord').value = ''; la = await demander('presence').catch(() => la); peindre(); return dire(lien ? 'C’est activé. Un message d’essai arrive sur Discord' : 'Les alertes repartent par e-mail', '--mint'); }
  if (k === 'script') { await copierTexte(demander('script')); return dire('Script copié. Colle-le dans Google Script', '--mint'); }
  if (k === 'signal') { const u = $('#pa-relais').value; if (!u.trim()) return dire('Colle d’abord le lien de l’application Web.', '--alert'); await demander('signal', { u }); $('#pa-relais').value = ''; await auto(); dire('C’est activé. Un e-mail d’essai arrive', '--mint'); return true; }
  if (k === 'sans-signal') { await demander('signal', { u: '' }); await auto(); dire('Tu ne seras plus prévenu', '--mint'); return true; }
  if (k === 'exporter') { await copierTexte(demander('exporter')); return dire('Liste copiée. Colle-la dans le secret ACCES sur GitHub', '--mint'); }
  if (k === 'droits') { const r = { amis: [], equipe: [], analyste: [] }; document.querySelectorAll('#roles input[data-role]').forEach(i => { if (i.checked) r[i.dataset.role].push(i.dataset.page); }); await demander('reglerDroits', { r }); return dire('Rôle mis à jour. Les invités l’auront à la prochaine mise à jour.', '--mint'); }
  if (k === 'applique') { retrait(false); return true; }
  if (k === 'oublier') { await demander('oublier'); noter([]); location.reload(); return; }
  const r = await sw; if (!r?.pushManager) return dire('Ce navigateur ne gère pas les notifications.', '--alert');
  if (k === 'activer') { if (await Notification.requestPermission() !== 'granted') return dire('Notifications refusées. Tu peux les autoriser dans les Réglages de l’iPhone.', '--alert'); await r.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: octets(version.vapid) }); return true; }
  const a = await r.pushManager.getSubscription(); await navigator.clipboard.writeText(JSON.stringify(a)); dire('Code copié', '--mint');
}
