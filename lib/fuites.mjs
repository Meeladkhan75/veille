// Grosses fuites et cyberattaques : règles fixes pour décider d'une notification, une seule par événement.
import { estAttaque, memeSujet, sujet } from './analyse.mjs';

// Services que tout le monde utilise en France : on prévient dès le premier article.
const SERVICES = /\bANTS\b|france titres|permis de conduire|cartes? d['’]identité|passeports?\b|cartes? grises?|cartes? vitales?|\bimpôts\b|\bDGFIP\b|france travail|pôle emploi|\bameli\b|assurance maladie|sécurité sociale|\bCAF\b|\bCNAF\b|\burssaf\b|parcoursup|franceconnect|cadastre|la poste\b|ministère|assemblée nationale|\bsénat\b|élysée|\bviamedis\b|\balmerys\b/i;
const ARGENT = /[$€£]|dollars|euros|settle|lawsuit|amende|\bfined?\b|indemni/i, BILAN = /\bbilan\b|rétrospective|worst .*(of|in) 20\d\d|en 20\d\d,|gestes|conseils|comment (se|savoir|vérifier|protéger)|que faire|quels? (sont|risques?)|how to|faux |arnaque/i;
const MILLIONS = /(\d[\d.,\u00a0\u202f ]*)\s*(millions?|milliards?|billions?|millionen|millones|milioni|milhões|miljoen|m\b)/i;
const medias = r => +(String(r ?? '').match(/^(\d+) médias/)?.[1] ?? 1);

/** Pourquoi cet article mérite une notification, ou null. */
export function raison(b) {
  const t = b.titre; if (!estAttaque(t) || BILAN.test(t)) return null;
  const fr = /\|FR\|/.test(b.pays ?? ''), n = medias(b.resume);
  if (fr && SERVICES.test(t)) return 'service public';
  const x = !ARGENT.test(t) && t.match(MILLIONS); if (x && parseFloat(x[1].replace(',', '.')) >= 1) return 'millions';
  return n >= (fr ? 5 : 8) ? 'médias' : null;
}
/** Nouvelles grosses fuites. « memoire » est gardée d'un passage à l'autre ; au tout premier, on note l'existant sans prévenir. */
export function grossesFuites(m, memoire, maintenant = Date.now()) {
  const depuis = j => new Date(maintenant - j * 864e5).toISOString(), dits = (memoire ?? []).filter(x => x.d > depuis(5)), neufs = [];
  for (const b of m.tous(`SELECT id,titre,resume,date,pays,url FROM bulletin WHERE genre='actu' AND attaque=1 AND date>=? ORDER BY date`, depuis(2))) {
    if (dits.some(x => x.id === b.id) || !raison(b)) continue;
    const s = sujet(b.titre), deja = dits.some(x => memeSujet(s, sujet(x.t), 1)); dits.push({ id: b.id, t: b.titre, d: b.date }); if (!deja) neufs.push(b);
  }
  return { memoire: dits.slice(-400), neufs: memoire ? neufs : [] };
}
export const messageFuite = b => ({ titre: /^Non confirmé/.test(b.resume ?? '') || /revendiqu|claim/i.test(b.titre) ? 'Grosse fuite, non confirmée' : 'Grosse fuite ou cyberattaque', corps: b.titre.slice(0, 200) });
