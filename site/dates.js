// Langue choisie, dates, nombres et noms de pays. Chargé par la page et par le moteur, qui tourne à part et reçoit la langue dans son adresse.
export const LANGUES = { en: 'English', fr: 'Français', es: 'Español', pt: 'Português', de: 'Deutsch', it: 'Italiano', nl: 'Nederlands', pl: 'Polski', ro: 'Română', tr: 'Türkçe', ru: 'Русский', uk: 'Українська', ar: 'العربية', fa: 'فارسی', ur: 'اردو', hi: 'हिन्दी', bn: 'বাংলা', zh: '中文', ja: '日本語', ko: '한국어', id: 'Bahasa Indonesia', vi: 'Tiếng Việt' };
let l = ''; try { l = globalThis.document ? localStorage.getItem('langue') : new URLSearchParams(location.search).get('l'); } catch { /* réglage illisible : anglais */ }
export const LANGUE = Object.hasOwn(LANGUES, l ?? '') ? l : 'en';
if (LANGUE !== 'fr') {
  const LIEU = LANGUE === 'en' ? 'en-GB' : LANGUE === 'zh' ? 'zh-CN' : `${LANGUE}-u-ca-gregory-nu-latn`;
  const change = (p, n, lieu, h) => { const f = p[n]; p[n] = function (loc, o) { return loc === 'fr-FR' ? f.call(this, lieu, h && o?.hour ? { ...o, hour12: false } : o) : f.call(this, loc, o); }; };
  change(Date.prototype, 'toLocaleString', LIEU, true); change(Date.prototype, 'toLocaleDateString', LIEU); change(Date.prototype, 'toLocaleTimeString', 'en-GB'); change(Number.prototype, 'toLocaleString', LIEU);
  const D = Intl.DisplayNames; Intl.DisplayNames = class extends D { constructor(loc, o) { super(loc === 'fr' ? LANGUE : loc, o); } };
}
