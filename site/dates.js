// Langue choisie, dates, nombres et noms de pays. Chargé par la page et par le moteur, qui tourne à part et reçoit la langue dans son adresse.
let l = ''; try { l = globalThis.document ? localStorage.getItem('langue') : new URLSearchParams(location.search).get('l'); } catch { /* réglage illisible : français */ }
export const ANGLAIS = l === 'en';
if (ANGLAIS) {
  for (const [p, noms] of [[Date.prototype, ['toLocaleString', 'toLocaleDateString', 'toLocaleTimeString']], [Number.prototype, ['toLocaleString']]]) for (const n of noms) { const f = p[n]; p[n] = function (loc, o) { return f.call(this, loc === 'fr-FR' ? 'en-GB' : loc, o); }; }
  const D = Intl.DisplayNames; Intl.DisplayNames = class extends D { constructor(loc, o) { super(loc === 'fr' ? 'en' : loc, o); } };
}
