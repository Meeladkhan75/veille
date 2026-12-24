// Effets visuels. Coupés par le bouton « Effets », et par défaut si Windows demande moins d'animations.
import { $ } from './base.js';
const calme = matchMedia('(prefers-reduced-motion:reduce)');
let choix = localStorage.getItem('effets');
export const actifs = () => choix ? choix === 'oui' : !calme.matches;
const appliquer = () => { document.documentElement.classList.toggle('fx', actifs()); const b = $('#effets'); b.setAttribute('aria-pressed', actifs()); b.textContent = actifs() ? 'Effets activés' : 'Effets coupés'; reseau(); };

/* ---------- fond : réseau de points reliés, qui s'écarte de la souris ---------- */
const cv = $('#fond'), x = cv.getContext('2d'); let pts = [], raf = 0, avant = 0; const souris = { x: -999, y: -999 };
function taille() { cv.width = innerWidth; cv.height = innerHeight; const n = Math.min(70, innerWidth * innerHeight / 19000 | 0); pts = Array.from({ length: n }, () => ({ x: Math.random() * innerWidth, y: Math.random() * innerHeight, a: (Math.random() - .5) * .5, b: (Math.random() - .5) * .5, r: Math.random() * 1.6 + .8 })); }
function dessiner(t) {
  raf = requestAnimationFrame(dessiner); if (t - avant < 33) return; avant = t; // 30 images par seconde suffisent
  x.clearRect(0, 0, cv.width, cv.height);
  for (const p of pts) { const dx = p.x - souris.x, dy = p.y - souris.y, d = Math.hypot(dx, dy); if (d < 120 && d) { p.x += dx / d * 2; p.y += dy / d * 2; } p.x = (p.x + p.a + cv.width) % cv.width; p.y = (p.y + p.b + cv.height) % cv.height; x.fillStyle = 'rgba(120,150,255,.6)'; x.beginPath(); x.arc(p.x, p.y, p.r, 0, 7); x.fill(); }
  for (let i = 0; i < pts.length; i++) for (let j = i + 1; j < pts.length; j++) { const d = Math.hypot(pts[i].x - pts[j].x, pts[i].y - pts[j].y); if (d < 130) { x.strokeStyle = `rgba(90,120,255,${(1 - d / 130) * .28})`; x.beginPath(); x.moveTo(pts[i].x, pts[i].y); x.lineTo(pts[j].x, pts[j].y); x.stroke(); } }
}
function reseau() { cancelAnimationFrame(raf); raf = 0; cv.hidden = !actifs(); if (actifs() && !document.hidden) { if (!pts.length) taille(); raf = requestAnimationFrame(dessiner); } }
addEventListener('resize', () => { if (actifs()) taille(); }); document.addEventListener('visibilitychange', reseau); calme.addEventListener('change', appliquer);

/* ---------- lumière qui suit la souris, onde au clic ---------- */
document.addEventListener('pointermove', e => { souris.x = e.clientX; souris.y = e.clientY; if (!actifs()) return; const c = e.target.closest?.('.pn,.kpi,.hero,.tw'); if (c) { const r = c.getBoundingClientRect(); c.style.setProperty('--mx', e.clientX - r.left + 'px'); c.style.setProperty('--my', e.clientY - r.top + 'px'); } }, { passive: true });
document.addEventListener('pointerdown', e => { if (!actifs()) return; const o = document.createElement('span'); o.className = 'onde'; o.style.left = e.clientX + 'px'; o.style.top = e.clientY + 'px'; ($('dialog[open]') ?? document.body).append(o); setTimeout(() => o.remove(), 700); });

/* ---------- arrivée d'une page ---------- */
/** Compteur : la vraie valeur est toujours remise à la fin, même si l'onglet est en arrière-plan. */
function compter(el) { const fin = el.textContent, brut = fin.replace(/[\s\u202f\u00a0]/g, ''); if (!/^\d+$/.test(brut) || +brut < 2) return; const n = +brut, d0 = performance.now(), D = 900; let fini = false;
  const pas = t => { if (fini || !el.isConnected) return; const p = Math.min(1, (t - d0) / D); el.textContent = p < 1 ? Math.round(n * (1 - (1 - p) ** 3)).toLocaleString('fr-FR') : fin; if (p < 1) requestAnimationFrame(pas); };
  requestAnimationFrame(pas); setTimeout(() => { fini = true; el.textContent = fin; }, D + 200); }
const vu = new IntersectionObserver(l => { let k = 0; for (const e of l) if (e.isIntersecting) { vu.unobserve(e.target); e.target.style.setProperty('--d', k++ * 70 + 'ms'); e.target.classList.add('vu'); e.target.querySelectorAll('.pqh b').forEach(compter); if (e.target.matches('.kpi')) compter(e.target.querySelector('b')); } }, { rootMargin: '0px 0px -30px' });
export function entree(racine) { if (!actifs()) return; vu.disconnect(); racine.querySelectorAll('.hero,.pn,.kpi,.tw,.sec,.note').forEach(e => { if (!e.parentElement.closest('.att')) { e.classList.add('att'); vu.observe(e); } }); }
/** Titre qui se « déchiffre ». */
export function dechiffrer(el, texte) { clearInterval(el._t); el.textContent = texte; if (!actifs()) return; el.setAttribute('aria-label', texte); const A = '01#$%&/<>[]{}=+*'; let i = 0; el._t = setInterval(() => { i += 1.4; el.textContent = i >= texte.length ? texte : texte.slice(0, i) + [...texte.slice(i)].map(c => c === ' ' ? c : A[Math.random() * A.length | 0]).join(''); if (i >= texte.length) clearInterval(el._t); }, 28); }
export function confettis() { if (!actifs()) return; const C = ['--alert', '--amber', '--sun', '--cyan', '--blue', '--vio', '--mint'], b = document.createElement('div'); b.className = 'cf'; b.innerHTML = Array.from({ length: 90 }, (_, i) => `<i style="left:${Math.random() * 100}%;background:var(${C[i % 7]});--r:${Math.random() * 900 - 450}deg;--x:${Math.random() * 160 - 80}px;animation-delay:${Math.random() * .5}s"></i>`).join(''); ($('dialog[open]') ?? document.body).append(b); setTimeout(() => b.remove(), 3600); }

$('#effets').addEventListener('click', () => { choix = actifs() ? 'non' : 'oui'; localStorage.setItem('effets', choix); document.querySelectorAll('.att').forEach(e => e.classList.remove('att', 'vu')); appliquer(); });
appliquer();
