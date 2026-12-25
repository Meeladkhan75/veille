// Graphiques en HTML et SVG, sans bibliothèque. Chaque marque porte data-tip (infobulle) et, si utile, une action.
import { esc, nb, jr, vide } from './base.js';

const jour = j => jr(j + 'T12:00'), somme = (l, f = x => x.n) => l.reduce((t, x) => t + f(x), 0);
export const pn = (t, s, c, cl = '') => `<div class="pn ${cl}"><h2>${t}</h2><div class="muted">${s}</div>${c}</div>`;
export const legende = s => s.length > 1 ? `<div class="lgd">${s.map(([, c, n]) => `<span><i style="background:var(${c})"></i>${n}</span>`).join('')}</div>` : '';
export const barres = (l, attr, c = '--blue') => { const m = Math.max(1, ...l.map(x => x.n)); return l.map(x => `<button class="br" ${attr(x)} data-tip="${esc(x.lib ?? x.nom)} : ${nb(x.n)}${x.tip ? '. ' + esc(x.tip) : ''}" style="--c:var(${c})"><span class="l">${esc(x.lib ?? x.nom)}</span><span class="t"><i style="width:${x.n / m * 100}%"></i></span><span class="v">${nb(x.n)}</span></button>`).join('') || vide('Rien à afficher pour l’instant.'); };

const chiffres = (l, s) => `<details class="chf"><summary>Voir les chiffres</summary><table class="mt"><thead><tr><th>Jour</th>${s.map(x => `<th>${x[2]}</th>`).join('')}</tr></thead><tbody>${l.map(x => `<tr><td>${jour(x.j)}</td>${s.map(([k]) => `<td>${nb(x[k])}</td>`).join('')}</tr>`).join('')}</tbody></table></details>`;
/** Colonnes empilées par jour. s = [[clé, couleur, nom]] ; seuls le pic et le dernier jour portent leur valeur. */
export function cols(l, s, { mini, aller } = {}) {
  const tot = x => somme(s, ([k]) => x[k]), max = Math.max(1, ...l.map(tot)), pic = l.findIndex(x => tot(x) === max);
  return `<div class="cg ${mini ? 'mini' : ''}">${l.map((x, i) => `<div ${mini ? '' : 'tabindex="0"'} ${aller && tot(x) ? `role="button" class="clic" data-aller="${esc(aller(x.j))}"` : ''} data-tip="${jour(x.j)} : ${s.map(([k, , n]) => `${nb(x[k])} ${n}`).join(', ')}"><span>${!mini && (i === pic || i === l.length - 1) ? nb(tot(x)) : ''}</span><em style="height:${tot(x) / max * 80}%;--i:${i}">${s.map(([k, c]) => x[k] ? `<i style="flex:${x[k]};background:var(${c})"></i>` : '').join('')}</em>${mini ? '' : `<small>${i % 3 === 1 ? +x.j.slice(8) : ''}</small>`}</div>`).join('')}</div>${mini ? '' : legende(s) + chiffres(l, s)}`;
}
/** Barres horizontales empilées, avec le total au bout. */
export function empile(l, s, vers) {
  const tot = x => somme(s, ([k]) => x[k]), max = Math.max(1, ...l.map(tot));
  return l.length ? legende(s) + l.map(x => `<button class="br" data-aller="${esc(vers(x))}" data-tip="${esc(x.nom)} : ${s.map(([k, , n]) => `${nb(x[k])} ${n}`).join(', ')}"><span class="l">${esc(x.nom)}</span><span class="t gap">${s.map(([k, c]) => x[k] ? `<i style="width:${x[k] / max * 100}%;background:var(${c})"></i>` : '').join('')}</span><span class="v">${nb(tot(x))}</span></button>`).join('') : vide('Rien à signaler.');
}
/** Compteur du niveau de menace : 60 graduations, du bleu au rouge, puis les quatre règles qui donnent le niveau. */
export function jauge(n) {
  const L = ['Faible', 'Modéré', 'Élevé', 'Critique', 'Maximal'], C = ['--blue', '--cyan', '--sun', '--amber', '--alert'], N = 60, ici = C[n.niveau - 1];
  const trait = i => { const a = (135 + i / (N - 1) * 270) * Math.PI / 180, z = Math.floor(i / N * 5), on = i < n.niveau / 5 * N, r = on ? 74 : 78; return `<line class="${on ? 'on' : ''}" style="--i:${i};stroke:var(${C[z]})" x1="${(110 + r * Math.cos(a)).toFixed(1)}" y1="${(110 + r * Math.sin(a)).toFixed(1)}" x2="${(110 + 96 * Math.cos(a)).toFixed(1)}" y2="${(110 + 96 * Math.sin(a)).toFixed(1)}"/>`; };
  return `<h2>Niveau de menace</h2><div class="jg" style="--c:var(${ici})"><svg viewBox="0 0 220 196" role="img" aria-label="Niveau ${n.niveau} sur 5, ${L[n.niveau - 1]}">${Array.from({ length: N }, (_, i) => trait(i)).join('')}<circle cx="110" cy="110" r="60"/><text x="110" y="124" text-anchor="middle" class="n1">${n.niveau}</text><text x="110" y="147" text-anchor="middle" class="n3">sur 5</text><text x="110" y="188" text-anchor="middle" class="n2">${L[n.niveau - 1]}</text></svg></div>
  <div class="rg">${n.regles.map(r => `<a href="#${esc(r.aller)}" class="${r.point ? 'on' : ''}" data-tip="${r.point ? 'Ajoute 1 au niveau' : 'N’ajoute rien au niveau'}"><b>${esc(r.valeur)}</b>${esc(r.court)}</a>`).join('')}</div>`;
}

/** Anneau. l = [{nom, n, c, aller}] ; les valeurs exactes sont dans la légende, à côté. */
export function anneau(l, titre) {
  const T = somme(l), vus = l.filter(x => x.n); let o = 0;
  const arcs = vus.map((x, i) => { const p = x.n / T * 100, g = vus.length > 1 ? Math.min(.8, p / 3) : 0, a = `<circle class="arc" style="--i:${i};--l:${(p - g).toFixed(2)};stroke:var(${x.c})" cx="60" cy="60" r="46" pathLength="100" stroke-dashoffset="${(-o).toFixed(2)}" data-tip="${esc(x.nom)} : ${nb(x.n)} (${p < 1 ? 'moins de 1' : Math.round(p)} %)"/>`; o += p; return a; }).join('');
  return `<div class="an"><svg viewBox="0 0 120 120" role="img" aria-label="${esc(titre)} : ${l.map(x => `${esc(x.nom)} ${x.n}`).join(', ')}"><circle cx="60" cy="60" r="46" class="fond"/>${arcs}<text x="60" y="62" text-anchor="middle">${nb(T)}</text><text x="60" y="76" text-anchor="middle" class="pt2">${esc(titre)}</text></svg><div>${l.map(x => `<${x.aller ? `button data-aller="${esc(x.aller)}"` : 'div'} class="al"><i style="background:var(${x.c})"></i><span>${esc(x.nom)}</span><b>${nb(x.n)}</b></${x.aller ? 'button' : 'div'}>`).join('')}</div></div>`;
}
/** Carte de chaleur : une ligne par nom, une case par jour ou semaine. Plus c'est clair, plus il y en a. */
export function chaleur(noms, xs, val, { aller, nom = aller, attr, lib = jour, unite = 'bulletins' } = {}) {
  const max = Math.max(1, ...noms.flatMap(n => xs.map(x => val(n, x))));
  return noms.length ? `<div class="hm" style="--n:${xs.length}"><span></span>${xs.map((x, i) => `<small>${i % 3 === 1 ? lib(x).replace(/ .*/, '') : ''}</small>`).join('')}${noms.map((n, k) => `<button ${attr ? attr(n) : `data-aller="${esc(nom(n))}"`} class="hn">${esc(n)}</button>${xs.map((x, i) => { const v = val(n, x); const f = v ? Math.round(18 + 62 * Math.sqrt(v / max)) : 0, st = `style="--i:${i + k};--f:${f}%"`; return v ? `<button class="hc ${f > 48 ? 'cl' : ''}" ${st} data-aller="${esc(aller(n, x))}" data-tip="${esc(n)}, ${lib(x)} : ${nb(v)} ${unite}. Clique pour les lire">${v > 99 ? '99+' : v}</button>` : `<i ${st}></i>`; }).join('')}`).join('')}</div>` : vide('Rien à afficher pour l’instant.');
}
/** Courbe avec surface. */
export function aire(l, k, c, nom, aller) {
  if (!l.some(x => x[k])) return vide('Rien sur cette période.');
  const max = Math.max(1, ...l.map(x => x[k])), X = i => (i + .5) / l.length * 100, Y = x => 96 - x[k] / max * 84, pts = l.map((x, i) => `${X(i).toFixed(2)} ${Y(x).toFixed(2)}`).join('L'), pic = l.findIndex(x => x[k] === max);
  return `<div class="ar" style="--c:var(${c})"><svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true"><path class="sf" d="M${X(0)} 96L${pts}L${X(l.length - 1)} 96Z"/><path class="tr" pathLength="100" d="M${pts}"/></svg>${l.map((x, i) => `<div tabindex="0" ${aller && x[k] ? `role="button" class="clic" data-aller="${esc(aller(x.j))}"` : ''} data-tip="${jour(x.j)} : ${nb(x[k])} ${nom}"><u style="top:${Y(x)}%"></u>${i === pic || i === l.length - 1 ? `<span style="top:${Y(x)}%">${nb(x[k])}</span>` : ''}<small>${i % 3 === 1 ? +x.j.slice(8) : ''}</small></div>`).join('')}</div>${chiffres(l, [[k, c, nom]])}`;
}
/** Frise : temps restant avant la fin du support, sur 24 mois. */
export const frise = l => l.length ? `<div class="fr"><div class="fx0"><span></span><div>${[0, 6, 12, 18, 24].map(m => `<small style="left:${m / 24 * 100}%">${m ? m + ' mois' : 'Auj.'}</small>`).join('')}</div></div>${l.map((x, i) => `<button data-sys="${esc(x.id)}" data-tip="${esc(x.nom)}${x.edition ? ` (${esc(x.edition)})` : ''} : fin le ${jr(x.fin)}, dans ${nb(x.jours)} jours"><span>${esc(x.nom)}<small>${esc(x.edition)}</small></span><div><i style="width:${Math.min(100, x.jours / 730 * 100)}%;--i:${i};background:var(${x.jours < 90 ? '--alert' : x.jours < 365 ? '--amber' : '--mint'})"></i></div><b>${nb(x.jours)} j</b></button>`).join('')}</div>${legende([[0, '--alert', 'Moins de 3 mois'], [0, '--amber', 'Moins d’un an'], [0, '--mint', 'Plus d’un an']])}` : vide('Aucune fin de support dans les 24 mois.');
/** Mur de voyants : un par source. */
export const voyants = l => `<div class="vy">${l.map((x, i) => `<button data-source="${esc(x.id)}" aria-label="${esc(x.nom)}" class="${x.encours ? 'run' : ''}" style="--i:${i};--c:var(${x.c})" data-tip="${esc(x.nom)} : ${esc(x.etat)}"></button>`).join('')}</div>`;
/** Matrice des tactiques MITRE ATT&CK. */
export const matrice = (tact, n) => { const m = Math.max(1, ...tact.map(n)); return `<div class="mx">${tact.map((t, i) => `<div style="--i:${i};--f:${n(t) ? Math.round(30 + 70 * n(t) / m) : 0}%"><b>${nb(n(t))}</b>${esc(t)}</div>`).join('')}</div>`; };
/** Anneau de progression. */
export const progres = (n, t, nom, c = '--mint') => `<div class="po" style="--c:var(${c})"><svg viewBox="0 0 120 120" role="img" aria-label="${esc(nom)} : ${n} sur ${t}"><circle cx="60" cy="60" r="48" class="fond"/>${n ? `<circle cx="60" cy="60" r="48" class="arc" pathLength="100" style="--l:${n / t * 100};stroke:var(--c)"/>` : ''}<text x="60" y="67" text-anchor="middle">${Math.round(n / t * 100)} %</text></svg><b>${esc(nom)}</b><small>${n} sur ${t}</small></div>`;
/** Carte des risques : une case par couple « exploitation × gravité ». La couleur est celle de la priorité P1 à P4. */
export function risques(l) {
  const LI = [['x', 'Déjà exploitée', 'des attaques sont en cours'], ['h', 'Attaque probable', '50 % de risque ou plus sous 30 jours'], ['m', 'Attaque possible', 'entre 1 et 50 %'], ['b', 'Attaque peu probable', 'moins de 1 %, ou pas encore évaluée']], CO = [['m', 'Gravité moyenne', 'moins de 7, ou sans score'], ['h', 'Gravité élevée', '7 à 8,9'], ['c', 'Gravité critique', '9 à 10']];
  const P = (r, g) => r === 'x' ? 1 : r === 'h' || g === 'c' ? 2 : g === 'h' ? 3 : 4, MOT = ['', 'À corriger tout de suite', 'À corriger vite', 'À planifier', 'À surveiller'], n = (r, g) => l.find(x => x.r === r && x.g === g)?.n ?? 0;
  return `<div class="rq"><span></span>${CO.map(([, t, s]) => `<div class="rqc"><b>${t}</b><small>${s}</small></div>`).join('')}${LI.map(([r, t, s], i) => `<div class="rql"><b>${t}</b><small>${s}</small></div>${CO.map(([g, tg], j) => { const p = P(r, g), v = n(r, g); return `<button class="q${p} ${v ? '' : 'zero'}" style="--i:${i * 3 + j}" ${v ? `data-aller="cve?parc=1&statut=ouvert&risque=${r}&grav=${g}"` : 'disabled'} data-tip="${t}, ${tg.toLowerCase()} : ${nb(v)}. ${MOT[p]}"><b>${nb(v)}</b><small>${v ? MOT[p] : 'Rien ici'}</small></button>`; }).join('')}`).join('')}</div>`;
}
const P = d => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${d}</svg>`;
/** Une image par famille de produit : [test sur le nom, teinte, dessin]. La première qui correspond gagne. */
const FAMILLES = [
  [/exchange|proofpoint|mail|outlook/i, 28, '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m4 7 8 6 8-6"/>'],
  [/iphone|\bios\b|android|intune|mobile/i, 190, '<rect x="7" y="2.5" width="10" height="19" rx="2"/><path d="M11 18.5h2"/>'],
  [/server|serveur|nutanix|vmware|esxi|linux|debian|ubuntu|red ?hat|noyau|kubernetes|docker|tomcat|apache|veeam|sql/i, 150, '<rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 7.5h.01M7 16.5h.01"/>'],
  [/windows|macos|apple|chrome|firefox|edge/i, 215, '<rect x="3" y="4" width="18" height="12" rx="1.5"/><path d="M9 20h6M12 16v4"/>'],
  [/entra|identity|okta|keycloak|cyberark|active directory|\bad\b/i, 48, '<circle cx="8" cy="15" r="4"/><path d="m11 12 8-8M16 7l3 3"/>'],
  [/defender|sentinel|crowdstrike|splunk|netskope|fortinet|palo|cisco|cert|cisa|ncsc|acsc|incibe|acn|sonicwall|\bf5\b|zero day|citrix|check point|ivanti|pare-feu/i, 350, '<path d="M12 3 5 6v5c0 4.5 3 8 7 10 4-2 7-5.500 7-10V6z"/>'],
  [/azure|365|office|cloud|\baws\b|servicenow|salesforce/i, 262, '<path d="M7 18a4 4 0 0 1-.5-8 6 6 0 0 1 11.300 1.500A3.500 3.500 0 0 1 17 18z"/>'],
  [/git|jenkins|node|python|java/i, 300, '<path d="m8 7-5 5 5 5M16 7l5 5-5 5"/>'],
  [/journal|log|powershell|commande/i, 200, '<path d="M6 3h9l4 4v14H6zM9 12h6M9 16h6"/>'],
];
const RESTE = [null, 230, '<path d="m12 3 8 4.500v9L12 21l-8-4.500v-9zM4 7.500l8 4.500 8-4.500M12 12v9"/>'];
/** Pastille d'un produit : le dessin de sa famille (messagerie, serveur, poste, sécurité…). */
export const pastille = n => { const [, h, d] = FAMILLES.find(([r]) => r.test(String(n))) ?? RESTE; return `<span class="ps" style="--h:${h}" aria-hidden="true">${P(d)}</span>`; };
/** Classement : rang, nom, barre et valeur. */
export const classement = (l, attr, c = '--blue') => { const m = Math.max(1, ...l.map(x => x.n)); return l.length ? `<div class="clt" style="--c:var(${c})">${l.map((x, i) => `<button ${attr(x)} data-tip="${esc(x.lib ?? x.nom)} : ${nb(x.n)}"><em>${i + 1}</em><span><b>${esc(x.lib ?? x.nom)}</b><u class="t"><i style="width:${x.n / m * 100}%"></i></u></span><strong>${nb(x.n)}</strong></button>`).join('')}</div>` : vide('Rien à afficher pour l’instant.'); };
