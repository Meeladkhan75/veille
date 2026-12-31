// Prépare les titres avant la traduction et répare les défauts connus après. Règles fixes, vérifiables, sans rien inventer.
const AVANT = {
  en: [[/\buse[- ]after[- ]free\b/gi, 'memory reuse vulnerability'], [/\bclaims (attack|breach|hack)\b/gi, 'claims responsibility for the $1'], [/\bcrafted\b/gi, 'malicious'], [/\bdata breach(es)?\b/gi, 'data leak$1'], [/\bbreach\b/gi, 'intrusion'], [/\bzero-days?\b/gi, 'zero-day'], [/\bunpatched\b/gi, 'uncorrected'], [/\bpatch(es)?\b/gi, 'fix$1'], [/\bflaws?\b/gi, m => (/s$/i.test(m) ? 'vulnerabilities' : 'vulnerability')], [/\bransomware\b/gi, 'ransomware'], [/\bwiped out\b/gi, 'cost'], [/\$(\d[\d.,]*) ?b(n|illion)?\b/gi, '$1 billion dollars'], [/\$(\d[\d.,]*) ?m(illion)?\b/gi, '$1 million dollars'], [/\bsecret scanning\b/gi, 'the scanning of secrets'], [/\bguests\b/g, 'customers']],
  nl: [[/\bkwetsbaarheden verholpen in\b/gi, 'beveiligingsproblemen opgelost in'], [/\bhackersgroep\b/gi, 'De hackers'], [/\braakt\b/gi, 'treft']],
  es: [[/\bhackeo\b/gi, 'ciberataque'], [/\bcae\b/gi, 'Detenido']],
  it: [[/\bdisservizi\b/gi, 'problemi']],
};
const APRES = [[/\b(les? |l')?hackeo\b/gi, '$1piratage'], [/\bdatalek\b/gi, 'fuite de données'], [/(violations?|fuites?|atteintes?) (de|des|aux) données/gi, 'fuite de données'], [/\bToscana\b/g, 'Toscane'], [/zéros?[- ]jours?|jours? zéros?/gi, 'zero-day'], [/attaques? informatiques?/gi, m => (/s$/.test(m) ? 'cyberattaques' : 'cyberattaque')], [/cyber[- ]attaque/gi, 'cyberattaque'], [/\bnon[- ]patched\b/gi, 'non corrigée'], [/\brançongiciels?\b/gi, 'ransomware'], [/\bransomwares\b/gi, 'ransomware'], [/\[(haut|élevé|sérieux|grave)\]/gi, '[élevé]'], [/ {2,}/g, ' ']];
const PAYS = /(ia|ian|ians|ese|ish|land|any|aly|ain|ance|ico|ada|eurs?|ean|eans|ium|key|rus|and|ands|an)$/i;
/** Mots vus en minuscules dans l'ensemble des textes : sert à remettre « Hackers Plant Loaders » en casse normale. */
export const courants = textes => new Set([...textes.flatMap(t => t.match(/(?<![\p{L}\d-])\p{Ll}{2,}(?![\p{L}\d-])/gu) ?? []), ...'hackers plant card skimming loaders on payment pages attack attacks new flaw flaws critical security data breach leak warns says exploited vulnerability vulnerabilities users servers used malware researchers uncover stolen over after with into from targeted remote code execution authentication bypass command injection improper encoding output overflow buffer path traversal use free privilege escalation denial service information disclosure cross site scripting missing authorization unrestricted upload file dangerous type hard coded credentials deserialization untrusted'.split(' ')]);
export function avant(t, l, bas) {
  if (l === 'en') { const m = t.match(/(?<![\p{L}\d])\p{L}{4,}/gu) ?? []; if (m.filter(x => /^\p{Lu}/u.test(x)).length > m.length * 0.55) t = t.replace(/(?<=\S\s+["'“‘(]?|\w-)\p{Lu}\p{Ll}+(?![\p{L}\d])/gu, x => (bas.has(x.toLowerCase()) ? x.toLowerCase() : x)); }
  for (const [a, b] of AVANT[l] ?? []) t = t.replace(a, b);
  t = t.replace(/[‘’]/g, "'").replace(/[“”]/g, '"'); return /[.!?…:»"')\]]$/.test(t) ? t : t + '.';
}
const proche = (a, b) => { a = a.toLowerCase(); b = b.toLowerCase(); let n = 0; while (n < a.length && a[n] === b[n]) n++; return n; };
export function apres(o, t, bas) {
  for (const [a, b] of APRES) t = t.replace(a, b); if (!/[.!?…]$/.test(o.trim())) t = t.replace(/\s*\.$/, '');
  // Un nom propre déformé (« Anthropic » devenu « anthropopique ») reprend son orthographe d'origine.
  for (const n of new Set(o.match(/(?<=\S\s+)\p{Lu}[\p{L}\d]{4,}/gu) ?? [])) { if (t.includes(n) || bas.has(n.toLowerCase()) || PAYS.test(n)) continue; const c = (t.match(/[\p{L}\d]{4,}/gu) ?? []).filter(x => !o.includes(x)).map(x => [proche(n, x), x]).sort((a, b) => b[0] - a[0])[0]; if (c && c[0] >= Math.max(4, n.length * 0.55)) t = t.replace(c[1], n); }
  return t.replace(/^\p{Ll}/u, x => x.toUpperCase());
}
/** Le sens doit rester : une fuite, une attaque, un chiffre ou « non » présents dans l'original doivent se retrouver. */
const SENS = [[/data ?(breach|leak)|datalek|datenleck|filtraci[óo]n|fuga de datos|violazione dei dati|vazamento/i, /fuite|vol|expos|piratage|données|intrusion/i], [/cyber ?-?at(tac|ta|aque|aanval)|cyberangriff|ciberataque|attacco informatico|hackeo/i, /attaque|pirat|hack/i], [/ransom/i, /ran[çs]on/i]];
export const sensGarde = (o, t) => SENS.every(([a, b]) => !a.test(o) || b.test(t)) && (o.match(/\d+/g) ?? []).every(n => t.includes(n)) && !/(\b\p{L}{3,}\b)(?: \1){2}/iu.test(t);
