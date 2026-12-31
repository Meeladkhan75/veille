// Pays d'une publication. CERT : le pays qui alerte. Presse : le pays cité dans le titre, sinon dans le début du texte.
// Règles fixes : si rien n'est écrit, on ne devine pas (sauf pour les sources consacrées à la France).
const CERT = { 'certfr-alerte': 'FR', 'certfr-avis': 'FR', cisa: 'US', certeu: 'EU', 'cert-ca': 'CA', 'cert-de': 'DE', 'cert-nl': 'NL', 'cert-es': 'ES', 'cert-it': 'IT', 'cert-pl': 'PL', 'cert-at': 'AT', 'cert-jp': 'JP', 'cert-au': 'AU' };
export const PAYS_CERT = [...new Set(Object.values(CERT))];
const FRANCE = ['presse-fr', 'fuites-fr', 'frenchbreaches', 'fuitesinfos', 'cyberattaque-org'];
const M = {
  FR: "france|français(e|es)?|french|paris|lyon|marseille|toulouse|lille|nantes|bordeaux|rennes|dijon|strasbourg|la réunion|anssi|cnil|dgsi|sénat|ministère de l['’]intérieur|la poste|[\\w.]+\\.gouv\\.fr",
  US: 'united states|états-unis|etats-unis|américaine?s?|american?s?|pentagon|fbi|white house|maison blanche|california|texas|florida|new york|chicago|washington|jacksonville|carnegie mellon|duke university',
  GB: 'united kingdom|britain|british|royaume-uni|britanniques?|england|scotland|nhs|london|londres', DE: 'germany|german|allemagne|allemande?s?|berlin', ES: 'spain|spanish|espagne|espagnole?s?|madrid', IT: 'italy|italian|italie|italienne?s?|rome',
  BE: 'belgium|belgian|belgique|belges?|bruxelles|brussels', CH: 'switzerland|swiss|suisses?|genève|zurich', NL: 'netherlands|dutch|pays-bas|néerlandaise?s?|amsterdam', LU: 'luxembourg', PT: 'portugal|portuguese|portugaise?s?', IE: 'ireland|irish|irlande|irlandaise?s?', AT: 'austria|austrian|autriche|autrichienne?s?',
  PL: 'poland|polish|pologne|polonaise?s?', CZ: 'czech|tchèques?|tchéquie', SE: 'sweden|swedish|suède|suédoise?s?', NO: 'norway|norwegian|norvège|norvégienne?s?', DK: 'denmark|danish|danemark|danoise?s?', FI: 'finland|finnish|finlande', GR: 'greece|greek|grèce', RO: 'romania|romanian|roumanie', HU: 'hungary|hungarian|hongrie', UA: 'ukraine|ukrainian|ukrainienne?s?', RU: 'russia|russian|russie|russes?', BY: 'belarus|biélorussie',
  CA: 'canada|canadian|canadienne?s?|québec|toronto|ontario', MX: 'mexico|mexican|mexique', BR: 'brazil|brazilian|brésil|brésilienne?s?', AR: 'argentina|argentine', CL: 'chile|chili', CO: 'colombia|colombie', PE: 'peru|pérou',
  JP: 'japan|japanese|japon|japonaise?s?|tokyo', CN: 'china|chinese|chine|chinoise?s?|beijing|pékin', KR: 'south korea|south korean|corée du sud|sud-coréenne?s?|seoul|séoul|yonhap', KP: 'north korea|north korean|corée du nord|nord-coréenne?s?', TW: 'taiwan|taiwanese|taïwan', IN: 'india|indian|inde|indienne?s?', SG: 'singapore|singapour', AU: 'australia|australian|australie|australienne?s?|melbourne|sydney', NZ: 'new zealand|nouvelle-zélande', PH: 'philippines', ID: 'indonesia|indonésie', TH: 'thailand|thaïlande', VN: 'vietnam|vietnamese', MY: 'malaysia|malaisie', PK: 'pakistan',
  IL: 'israel|israeli|israël|israélienne?s?', IR: 'iran|iranian|iranienne?s?', TR: 'turkey|turkish|turquie', SA: 'saudi|arabie saoudite', AE: 'emirates|émirats|dubai|dubaï', MA: 'morocco|moroccan|maroc|marocaine?s?', DZ: 'algeria|algérie|algérienne?s?', TN: 'tunisia|tunisie', EG: 'egypt|égypte', ZA: 'south africa|afrique du sud', NG: 'nigeria', KE: 'kenya', SN: 'sénégal|senegal', CI: "côte d['’]ivoire",
};
const RE = Object.entries(M).map(([k, m]) => [k, new RegExp(`(?<![\\p{L}\\d-])(${m})(?![\\p{L}\\d])`, 'iu')]);
// « Des pirates russes » désigne l'attaquant, pas le pays touché.
const ATTAQUANT = /\b(china|chinese|russian?|iran(ian)?|north korean?|dprk)[- ](linked|backed|aligned|nexus|sponsored|speaking|based|state|government|hackers?|spies|apts?|threat|attackers?)[\w-]*|(pirates?|hackers?|cybercriminels|espions|groupes?) (chinois|russes?|iraniens?|nord-coréens?)|(linked|tied) to (china|russia|iran|north korea)|(liée?s?|proches?) (à la|de la|à l[’']) ?(chine|russie|iran|corée du nord)/giu;
const trouver = t => { const x = String(t ?? '').replace(ATTAQUANT, ' '), l = RE.filter(([, r]) => r.test(x)).map(([k]) => k); if (/(?<![\w-])(US|U\.S\.|USA|DoD)(?![\w])/.test(x) && !l.includes('US')) l.push('US'); if (/(?<![\w-])UK(?!\w)/.test(x) && !l.includes('GB')) l.push('GB'); return l; };

// La recherche « presse française » ramène aussi des médias belges, suisses, québécois ou internationaux.
const parMedia = r => (/bruxelles|\.be\b|dhnet|rtbf|sudinfo|le soir/i.test(r) ? ['BE'] : /\brts\b|le temps|24 heures|tribune de genève|\.ch\b/i.test(r) ? ['CH'] : /radio-canada|la presse$|journal de montréal|journal de québec|\.ca\b/i.test(r) ? ['CA'] : /^Source : (rtl info|anadolu|yonhap|agence de presse yonhap|rfi|reuters|euronews|tv5|africa|jeune afrique|courrier international)/i.test(r) ? [] : ['FR']);

/** Renvoie « |FR|US| » ou null. */
export function paysDe({ id, genre, titre, resume }) {
  const s = String(id).split(':')[0]; if (genre === 'cert') return CERT[s] ? `|${CERT[s]}|` : null;
  if (genre !== 'actu') return null;
  let l = trouver(titre); if (!l.length && s !== 'presse-monde' && !FRANCE.includes(s)) l = trouver(String(resume ?? '').slice(0, 400)); if (!l.length && FRANCE.includes(s)) l = s === 'presse-fr' ? parMedia(String(resume ?? '')) : ['FR'];
  return l.length ? `|${l.slice(0, 5).join('|')}|` : null;
}
