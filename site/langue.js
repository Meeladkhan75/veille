// Français ou anglais. L'application est écrite en français ; en anglais, chaque texte affiché est remplacé d'après la liste de en.js.
// Ce qui n'est pas dans la liste reste tel quel : les titres des articles et des bulletins gardent la langue de leur source.
import { ANGLAIS } from './dates.js';
const propre = s => s.replace(/\s+/g, ' ').trim(), exact = new Map(), motifs = [], memo = new Map();
if (ANGLAIS) try {
  for (const [fr, en] of (await import('./en.js')).default) {
    if (!/\{[#d]?\}/.test(fr)) { exact.set(fr, en); continue; }
    // {} : n'importe quoi ; {#} : un nombre ; {d} : une date ou une heure ; {} collé à un mot : la marque du pluriel
    let i = 0; const src = fr.split(/(\{[#d]?\})/).map((x, k, t) => (x === '{#}' ? '([\\d ,.]+)' : x === '{d}' ? '([^,]{0,20}\\d[^,]{0,20})' : x === '{}' ? (/[a-zé]$/.test(t[k - 1]) ? '(e?s?|[ ,.:(].*?)' : '(.*?)') : x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))).join('');
    const sur = en.replace(/\{\}/g, () => `{${++i}}`), fixe = fr.split(/\{[#d]?\}/); motifs.push({ re: new RegExp(`^${src}$`), en: sur, cle: fixe.reduce((a, b) => (b.length > a.length ? b : a)), poids: fixe.join('').length });
  }
  motifs.sort((a, b) => b.poids - a.poids);
} catch { exact.clear(); }
const heure = s => s.replace(/\b(\d{1,2}) h (\d{2})\b/g, '$1:$2');
function phrase(s, fond = 0) {
  const e = exact.get(s); if (e !== undefined) return e; if (!/\p{L}/u.test(s)) return s;
  if (/^(à )?\d{1,2} h \d{2}$/.test(s)) return heure(s).replace(/^à /, 'at ');
  if (s.length < 700) for (const m of motifs) {
    if (!s.includes(m.cle)) continue; const g = m.re.exec(s); if (!g) continue; const plus = g.slice(1).some(x => /^e?s$/.test(x));
    return heure(m.en.replace(/\{(\d|y)\}/g, (_, n) => (n === 'y' ? (plus ? 'ies' : 'y') : fond > 3 ? g[n] : mot(g[n] ?? '', fond + 1))));
  }
  const deb = /^(· |, |\d+\. )(.+)$/.exec(s); if (deb) return deb[1] + mot(deb[2], fond + 1);
  const ax = /^([^:]+) : (.+ [\d ,]*\d)$/.exec(s); if (ax && ax[2].split(/, (?=\D)/).every(x => / \d[\d ,]*$/.test(x))) return `${mot(ax[1], fond + 1)}: ${ax[2].split(/, (?=\D)/).map(x => mot(x.replace(/ [\d ,]+$/, ''), fond + 1) + / [\d ,]+$/.exec(x)[0]).join(', ')}`; // description d'un graphique
  const fin = /^(.+?)( ?[:.…])$/.exec(s); if (fin && exact.has(fin[1])) return exact.get(fin[1]) + fin[2].trim();
  if (s.startsWith('• ')) { const [a, ...b] = s.slice(2).split(' : '); return '• ' + (b.length ? `${mot(a, fond + 1)}: ${mot(b.join(' : '), fond + 1)}` : mot(a, fond + 1)); }
  if (s.includes(' · ')) return s.split(' · ').map(x => mot(x, fond + 1)).join(' · ');
  if (fond && s.includes(' et ')) return s.split(' et ').map(x => mot(x, fond + 1)).join(' and ');
  if (fond && s.includes(', ')) return s.split(', ').map(x => mot(x, fond + 1)).join(', ');
  return s;
}
/** Garde les espaces autour, qui séparent les morceaux d'une même ligne. */
const mot = (s, fond) => { const p = propre(s); if (!p) return s; const t = phrase(p, fond); return t === p ? s : /^\s*/.exec(s)[0] + t + /\s*$/.exec(s)[0]; };
export function tr(s) {
  if (!ANGLAIS || !exact.size || typeof s !== 'string' || !s.trim()) return s; const m = memo.get(s); if (m !== undefined) return m;
  const r = s.trim().includes('\n') && !exact.has(propre(s)) ? s.split('\n').map(x => { const t = mot(x); return t !== x ? t : x.split(/(\s{2,})/).map(y => mot(y)).join(''); }).join('\n') : mot(s);
  if (memo.size > 6000) memo.clear(); memo.set(s, r); return r;
}
const ATTR = ['placeholder', 'title', 'aria-label', 'alt'], fige = n => n?.closest?.('[translate=no],script,style');
function texte(n) { const p = n.parentElement; if (!p || fige(p)) return; const t = tr(n.data); if (t === n.data) return; if (p.localName === 'option' && !p.hasAttribute('value')) p.setAttribute('value', p.value); n.data = t; }
function attributs(e) { if (!fige(e)) for (const a of ATTR) { const v = e.getAttribute(a); if (v) { const t = tr(v); if (t !== v) e.setAttribute(a, t); } } }
function visiter(n) {
  if (n.nodeType === 3) return texte(n); if (n.nodeType !== 1) return; attributs(n); for (const e of n.querySelectorAll('[placeholder],[title],[aria-label],[alt]')) attributs(e);
  const w = document.createTreeWalker(n, NodeFilter.SHOW_TEXT), l = []; while (w.nextNode()) l.push(w.currentNode); l.forEach(texte);
}
if (ANGLAIS && exact.size) {
  document.documentElement.lang = 'en'; visiter(document.documentElement);
  new MutationObserver(l => { for (const m of l) if (m.type === 'childList') m.addedNodes.forEach(visiter); else if (m.type === 'attributes') attributs(m.target); else texte(m.target); }).observe(document.documentElement, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ATTR });
  const c = window.confirm.bind(window); window.confirm = t => c(tr(t));
}
const nommer = () => { for (const b of document.querySelectorAll('[data-langue]')) b.textContent = ANGLAIS ? 'Français' : 'English'; };
nommer(); export const boutonLangue = `<button class="chip" type="button" data-langue translate="no">${ANGLAIS ? 'Français' : 'English'}</button>`;
document.addEventListener('click', e => { if (!e.target.closest?.('[data-langue]')) return; e.preventDefault(); e.stopPropagation(); localStorage.setItem('langue', ANGLAIS ? 'fr' : 'en'); location.reload(); }, true);
