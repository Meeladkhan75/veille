// Ce qu'une nouveauté veut dire pour toi, d'après son titre. Règles fixes, dans l'ordre : la première qui correspond gagne.
export const NATURES = { prep: 'À préparer', secu: 'Sécurité', dispo: 'Disponible', annonce: 'Annoncé', test: 'En test', article: 'Article' };
const PREP = /retired\b|retirement|retiring|deprecat|end[- ]of[- ](support|life|service)|will (no longer|be (disabled|removed|retired|blocked))|disabled by default|breaking change|action required|sunset|\bprepare for|preparing for|discontinu|unstable|known issue/i;
const SECU = /CVE-|vulnerab|security updates?\b|patch release|exploit|threat|attack|malware|ransom|phishing|hacker|adversar|breach|zero-day/i;
const DISPO = /generally available|general availability|launched|now available|releas|\badds?\b|introduc|announc|what.s new|\bnew\b|unveil|support for|nouvelle version|\bupdates?\b/i;
export function natureDe({ genre, editeur, titre }) {
  if (genre !== 'outil') return null; const t = String(titre ?? '');
  if (PREP.test(t)) return 'prep';
  if (/\[in development\]/i.test(t)) return 'annonce';
  if (/preview\b|\bbeta\b/i.test(t)) return 'test';
  if (SECU.test(t)) return 'secu';
  if (editeur === 'Microsoft 365') return 'annonce'; // feuille de route : date de sortie prévue
  return DISPO.test(t) ? 'dispo' : 'article';
}
