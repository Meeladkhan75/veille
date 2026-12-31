// Titres étrangers en français, par le service libre MyMemory. Il ne reçoit que des titres d'articles déjà publics.
// Limite gratuite : environ 5 000 caractères par jour. Chaque traduction est donc gardée, et on s'arrête avant la limite.
const PAR_JOUR = 4500, PAR_PASSAGE = 30;
const FR = /(?<!\p{L})(les?|la|des|du|une?|et|est|sur|pour|avec|après|dans|par|aux?|piratée?s?|fuite|données|cyberattaques?)(?!\p{L})/giu;
/** Au moins deux mots courants du français. */
export const estFrancais = t => new Set((String(t).toLowerCase().match(FR) ?? [])).size >= 2 || /cyberattaque|fuite de données|piratée?s? /i.test(t);

export const estAnglais = t => new Set((String(t).toLowerCase().match(/\b(the|of|and|in|to|for|with|after|by|on|from|vulnerabilit(?:y|ies)|attacks?|breach|flaws?|hackers?|says)\b/g) ?? [])).size >= 2;

const MOTS = { en: 'the of and in to for with after by on from is are how new says data breach attack attacks hackers security vulnerability', es: 'el los las del en y que por con una tras para ciberataque hackeo datos qué sus', it: 'il lo gli di del della al alla nel per con una dopo che sono attacco informatico dati colpite sanità', de: 'der die das und von nach mit für auf bei im ein eine mehrere schwachstellen ermöglichen bestätigt datenleck neu', nl: 'de het een van en bij na met voor op door datalek kwetsbaarheden kwetsbaarheid verholpen gegevens klanten eist meldt', pt: 'os dos das do da em e que por com uma após para não ataque dados milhões' };
/** Langue probable d'un titre étranger ; l'anglais si rien ne le dit. */
export function langueDe(t) { const m = new Set(String(t).toLowerCase().match(/\p{L}+/gu) ?? []); let l = 'en', n = 0; for (const [k, v] of Object.entries(MOTS)) { const c = v.split(' ').filter(x => m.has(x)).length; if (c > n) { n = c; l = k; } } return l; }

/** Traduit sur la machine de la collecte (traducteur/), sans limite par jour. Le programme est lancé sans aucun secret. Renvoie Map(i → texte). */
export async function traduireIci(liste, secondes = 150) {
  const r = new Map(); if (!liste.length) return r; const { spawn } = await import('node:child_process'), { existsSync } = await import('node:fs'); if (!existsSync('traducteur/node_modules')) return r;
  await new Promise(ok => {
    const p = spawn(process.execPath, ['traducteur.mjs'], { cwd: 'traducteur', env: { PATH: process.env.PATH, HOME: process.env.HOME, SECONDES: String(secondes) }, stdio: ['pipe', 'pipe', 'inherit'] }), stop = setTimeout(() => p.kill('SIGKILL'), (secondes + 60) * 1e3); let s = '';
    const lire = () => { const l = s.split('\n'); s = l.pop(); for (const x of l) try { const { i, t } = JSON.parse(x); r.set(i, String(t ?? '').trim()); } catch { /* ligne d'information */ } };
    p.stdout.on('data', x => { s += x; lire(); }); p.on('error', ok); p.stdin.on('error', () => {}); p.on('close', () => { clearTimeout(stop); ok(); }); p.stdin.end(JSON.stringify(liste.map(x => ({ ...x, l: x.l ?? langueDe(x.t) }))));
  });
  return r;
}
/** Numéro d'un texte dans le dictionnaire (cyrb53). La page et la collecte calculent le même. */
export function numero(t) { let a = 0xdeadbeef, b = 0x41c6ce57; for (let i = 0; i < t.length; i++) { const c = t.charCodeAt(i); a = Math.imul(a ^ c, 2654435761); b = Math.imul(b ^ c, 1597334677); } a = Math.imul(a ^ (a >>> 16), 2246822507) ^ Math.imul(b ^ (b >>> 13), 3266489909); b = Math.imul(b ^ (b >>> 16), 2246822507) ^ Math.imul(a ^ (a >>> 13), 3266489909); return 4294967296 * (2097151 & b) + (a >>> 0); }
const jours = n => new Date(Date.now() - n * 864e5).toISOString();
/** Textes publics étrangers à mettre en français, les plus utiles d'abord. Mêmes coupes que la copie du téléphone. Les sources ajoutées à la main n'y sont pas. */
function aTraduire(m, titresSeuls) {
  const vus = new Set(), l = [], plus = (t, langue) => { t = String(t ?? ''); if (t.length < 8 || !/\p{L}{3}/u.test(t) || estFrancais(t)) return; const i = numero(t); if (!vus.has(i)) { vus.add(i); l.push({ i, t, l: langue ?? langueDe(t) }); } };
  const bul = (genres, n) => m.tous(`SELECT id,titre,substr(resume,1,450) resume,genre FROM bulletin WHERE genre IN (${genres}) AND id NOT LIKE 'perso-%' AND date>=? ORDER BY date DESC`, jours(n)), cve = (ou, n) => m.tous(`SELECT titre,substr(description,1,CASE WHEN priorite=4 THEN 170 ELSE 900 END) d,kev_action k FROM cve WHERE ${ou} AND date_ref>=? ORDER BY exploite DESC, date_ref DESC`, jours(n).slice(0, 10));
  // L'ordre ne dépend jamais du parc : la copie des amis ne doit rien en laisser deviner.
  const nomme = c => plus(c.titre || (c.d ?? '').slice(0, 150), 'en'), resumes = b => { if (b.resume && !/^(\d+ médias|Source :|Non confirmé)/.test(b.resume)) plus(b.resume); };
  for (const b of bul("'actu'", 31)) plus(b.titre); const graves = cve('(exploite=1 OR cvss>=9)', 31); graves.forEach(nomme); if (titresSeuls) return l;
  for (const b of bul("'cert','bulletin','outil'", 14)) plus(b.titre); for (const b of bul("'actu'", 14)) resumes(b); for (const c of graves) { plus(c.d, 'en'); plus(c.k, 'en'); }
  for (const v of m.tous("SELECT substr(description,1,220) d FROM victime WHERE description<>'' ORDER BY date DESC LIMIT 400")) plus(v.d);
  for (const b of bul("'cert','bulletin','outil'", 14)) resumes(b); const reste = cve('exploite=0 AND COALESCE(cvss,0)<9', 31); reste.forEach(nomme); for (const c of reste) plus(c.d, 'en');
  return l;
}
// Un nom de faille, une version ou un numéro d'avis abîmé rendrait le texte trompeur : dans ce cas on garde l'original.
const reperes = t => t.match(/CVE-\d+-\d+|\b[A-Z]{2,}[-\d][\w:.-]*\d|\b\d+\.\d+\.[\w.]*\w/g) ?? [], fidele = (o, t) => reperes(o).every(x => t.includes(x)) && t.length < o.length * 3 + 20 && !/(.{4,}?)\1{4}/.test(t);
/** Complète le dictionnaire « original → français » de la base. Ce qui n'est pas fait ce coup-ci le sera au suivant. */
export async function completerDictionnaire(m, { titresSeuls = false, secondes = 150, lot = 600 } = {}) {
  m.db.exec('CREATE TABLE IF NOT EXISTS traduit(h INTEGER PRIMARY KEY, t TEXT)'); const deja = new Set(m.tous('SELECT h FROM traduit').map(x => x.h)), tout = aTraduire(m, titresSeuls), file = tout.filter(x => !deja.has(x.i)), pris = file.slice(0, lot), r = await traduireIci(pris, secondes);
  for (const x of pris) { const t = r.get(x.i); if (t !== undefined) m.exec('INSERT OR REPLACE INTO traduit VALUES(?,?)', x.i, t && fidele(x.t, t) ? t : ''); }
  if (!titresSeuls) { const utiles = new Set(tout.map(x => x.i)); for (const h of deja) if (!utiles.has(h)) m.exec('DELETE FROM traduit WHERE h=?', h); }
  return { faits: r.size, dictionnaire: deja.size + r.size, reste: file.length - r.size };
}
export const enFrancaisSi = (m, t) => { try { return m.un('SELECT t FROM traduit WHERE h=?', numero(t))?.t || t; } catch { return t; } };

/** Traduit un titre, ou renvoie null. On ne prend que la traduction automatique : les autres propositions sont écrites par des inconnus. */
export async function traduireTitre(brut, titre, langue) {
  try {
    const j = await (await brut(`https://api.mymemory.translated.net/get?mt=1&q=${encodeURIComponent(titre.slice(0, 400))}&langpair=${langue}%7Cfr`, { delai: 12e3 })).json();
    const t = j.matches?.find(m => m['created-by'] === 'MT!')?.translation?.replace(/&#0?39;|&apos;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, '&').trim();
    return String(j.responseStatus) === '200' && t && !/MYMEMORY WARNING|QUERY LENGTH/i.test(t) && t.length < titre.length * 3 + 20 ? t : null;
  } catch { return null; }
}
/** Met en français les titres d'une liste. « x.langue » : es, it, en… Les plus récents d'abord ; les autres attendent le passage suivant. */
export async function enFrancais(k, liste) {
  if (globalThis.process?.env?.TRADUCTEUR) return liste.map(({ langue, ...x }) => x); // chez GitHub, tout est traduit après la collecte par baseEnFrancais
  const lire = () => { try { return JSON.parse(k.curseur('traduction') ?? '{}'); } catch { return {}; } }, jour = new Date().toISOString().slice(0, 10), connus = lire().t ?? {}, neufs = {};
  let c = lire().j === jour ? lire().c : 0, d = 0;
  const file = liste.filter(x => x.langue && !connus[x.url] && !estFrancais(x.titre)).sort((a, b) => Date.parse(b.date) - Date.parse(a.date)).slice(0, PAR_PASSAGE); let i = 0;
  await Promise.all(Array.from({ length: 3 }, async () => { while (i < file.length && c + d < PAR_JOUR) { const x = file[i++]; d += x.titre.length; const t = await traduireTitre(k.brut, x.titre, x.langue); if (t) neufs[x.url] = t; } }));
  if (d) { const v = lire(), t = { ...v.t, ...neufs }; k.curseur('traduction', JSON.stringify({ j: jour, c: (v.j === jour ? v.c : 0) + d, t: Object.fromEntries(Object.entries(t).slice(-1200)) })); Object.assign(connus, neufs); }
  return liste.map(({ langue, ...x }) => (connus[x.url] ? { ...x, titre: connus[x.url], resume: `${x.resume ? x.resume + '\n' : ''}Titre d’origine : ${x.titre}` } : x));
}
