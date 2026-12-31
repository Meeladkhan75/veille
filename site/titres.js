// Titres et résumés publics dans la langue choisie. En français : le dictionnaire préparé par la collecte. Ce qui n'y est pas, et les autres langues : le service libre MyMemory. Là, seul ce qui est visible à l'écran est traduit, puis gardé sur l'appareil.
// Ne part jamais : le parc, les incidents, et les sources ajoutées à la main (voir « ti » dans app.js).
import { LANGUE } from './dates.js';
import { estFrancais, estAnglais, numero } from './lib/traduire.mjs';
import { api } from './acces.js';
const CLE = 'titres-' + LANGUE, PAR_JOUR = 4500, VERS = LANGUE === 'zh' ? 'zh-CN' : LANGUE, jour = () => new Date().toISOString().slice(0, 10);
const lire = (k, d) => { try { return JSON.parse(localStorage.getItem(k)) ?? d; } catch { return d; } }, garder = (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch { /* mémoire pleine */ } };
let T = lire(CLE, {}), actifs = 0, pause = lire('titres-pause', 0); const file = [];
const deja = t => (LANGUE === 'fr' ? estFrancais(t) : LANGUE === 'en' && estAnglais(t));
const poser = (e, t) => { if (t && t !== e.dataset.ti) { const n = +e.dataset.max || 0; e.textContent = n && t.length > n ? t.slice(0, n) + '…' : t; e.hidden = false; e.title = e.dataset.ti; const h = e.closest('[data-tip]'); if (h?.dataset.tip === e.dataset.ti) h.dataset.tip = t;
  const g = e.parentElement; if (g?.localName === 'h2' && !g.nextElementSibling?.matches('.orig')) { const o = document.createElement('p'); o.className = 'muted orig'; o.translate = false; o.lang = ''; o.textContent = e.dataset.ti; g.after(o); } } };
async function traduire(t) {
  if (t.length > 450) { const l = [], out = []; for (const p of t.split(/(?<=[.!?;\n])\s+/).flatMap(x => x.match(/[\s\S]{1,440}(?:\s|$)|[\s\S]{1,440}/g) ?? [])) if (l.length && l.at(-1).length + p.length < 440) l[l.length - 1] += ' ' + p; else l.push(p); for (const p of l) { const x = await traduire(p.trim()); if (!x) return null; out.push(x); } return out.join(' '); }
  const c = lire('titres-jour', {}), n = c.j === jour() ? c.n : 0; if (n + t.length > PAR_JOUR || Date.now() < pause) return null; garder('titres-jour', { j: jour(), n: n + t.length });
  try {
    const r = await fetch(`https://api.mymemory.translated.net/get?mt=1&q=${encodeURIComponent(t)}&langpair=Autodetect%7C${VERS}`, { referrerPolicy: 'no-referrer', credentials: 'omit', signal: AbortSignal.timeout(12e3) }); if (r.status === 429) { garder('titres-pause', pause = Date.now() + 36e5); return null; }
    const j = await r.json(); if (/DISTINCT LANGUAGES/i.test(j.responseDetails ?? '')) return t; // déjà dans la bonne langue
    // On ne prend que la traduction automatique : les autres propositions sont écrites par des inconnus.
    const x = String(j.responseStatus) === '200' && j.matches?.find?.(m => m['created-by'] === 'MT!')?.translation; if (!x || /MYMEMORY WARNING/i.test(x)) return null;
    const z = document.createElement('textarea'); z.innerHTML = x; return z.value.trim() || null;
  } catch { return null; }
}
async function suivant() {
  if (actifs > 2 || !file.length) return; const e = file.shift(); if (!e.isConnected) return suivant(); actifs++;
  const t = e.dataset.ti, x = T[t] ?? await traduire(t); if (x && !T[t]) { T[t] = x; const k = Object.keys(T); if (k.length > 1500) T = Object.fromEntries(Object.entries(T).slice(-1200)); garder(CLE, T); }
  if (x) for (const y of document.querySelectorAll('[data-ti]')) if (y.dataset.ti === t) poser(y, x); actifs--; suivant();
}
const vus = new IntersectionObserver(l => { for (const x of l) if (x.isIntersecting) { vus.unobserve(x.target); file.push(x.target); suivant(); } }, { rootMargin: '80px' });
// « data-dico » : jamais envoyé en ligne. Un résumé de liste reste masqué tant qu'il n'est pas traduit.
const enLigne = e => { if (!('dico' in e.dataset)) vus.observe(e); };
let lot = [], prevu = 0;
function chercher(e) { lot.push(e); prevu ||= setTimeout(async () => { const l = lot; lot = []; prevu = 0; for (let i = 0; i < l.length; i += 300) { const p = l.slice(i, i + 300); let r = {}; try { r = await api('trad?h=' + [...new Set(p.map(x => numero(x.dataset.ti)))].join(',')); } catch { /* base pas prête */ } for (const x of p) { const t = r[numero(x.dataset.ti)]; if (t) poser(x, t); else enLigne(x); } } }, 30); }
function voir(n) { if (n.nodeType !== 1) return; for (const e of [...(n.matches('[data-ti]') ? [n] : []), ...n.querySelectorAll('[data-ti]')]) { const t = e.dataset.ti; if (T[t]) poser(e, T[t]); else if (deja(t)) e.hidden = false; else if (LANGUE === 'fr') chercher(e); else enLigne(e); } }
new MutationObserver(l => { for (const m of l) m.addedNodes.forEach(voir); }).observe(document.documentElement, { childList: true, subtree: true }); voir(document.documentElement);
// Les notifications arrivent application fermée : la langue est laissée là où le service worker peut la lire.
if (globalThis.caches) caches.open('veille').then(c => c.put('langue-choisie', new Response(LANGUE))).catch(() => {});
