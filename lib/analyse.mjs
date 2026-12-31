// Fonctions pures de lecture des flux (testées dans test/).
const ENT = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', eacute: 'é', egrave: 'è', agrave: 'à', rsquo: '’', lsquo: '‘', ldquo: '“', rdquo: '”', ndash: '–', mdash: '—', hellip: '…' };
export const decoder = s => String(s ?? '').replace(/&(#x[0-9a-f]+|#\d+|\w+);/gi, (m, e) => {
  if (e[0] !== '#') return ENT[e.toLowerCase()] ?? m;
  const n = e[1].toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : +e.slice(1);
  return n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : '';
});
export const texte = h => decoder(decoder(h).replace(/<(script|style)[\s\S]*?<\/\1>/gi, ' ').replace(/<!--[\s\S]*?-->/g, ' ').replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
const brut = s => { const m = s.match(/^\s*<!\[CDATA\[([\s\S]*?)\]\]>\s*$/); return m ? m[1] : decoder(s); };
const champ = (bloc, ...noms) => { for (const n of noms) { const m = bloc.match(new RegExp(`<${n}(?:\\s[^>]*)?>([\\s\\S]*?)</${n}>`, 'i')); if (m && m[1].trim()) return brut(m[1]).trim(); } return ''; };

const FUSEAUX = { CET: '+0100', CEST: '+0200', BST: '+0100', WET: '+0000', JST: '+0900' };
/** Date ISO, ou null si illisible. Une date future est ramenée à maintenant. */
export function lireDate(s, maintenant = new Date()) {
  if (!s) return null;
  const d = new Date(typeof s === 'string' ? s.trim().replace(/\b(CET|CEST|BST|WET|JST)$/, m => FUSEAUX[m]) : s);
  return isNaN(d) ? null : (d > maintenant ? maintenant : d).toISOString();
}
export const dateIso = (s, maintenant = new Date()) => lireDate(s, maintenant) ?? maintenant.toISOString();
export const cvesDe = s => [...new Set((String(s).match(/CVE-\d{4}-\d{4,7}/gi) ?? []).map(x => x.toUpperCase()))];
export const lienSur = u => /^https?:\/\//i.test(u ?? '') ? u : '';

export function lireFlux(xml) {
  return [...xml.matchAll(/<(item|entry)(?:\s[^>]*)?>([\s\S]*?)<\/\1>/g)].map(([, , b]) => {
    const sansCdata = b.replace(/<!\[CDATA\[[\s\S]*?\]\]>/g, '');
    const atom = [...sansCdata.matchAll(/<link\s([^>]*)>/g)].map(m => m[1]).sort((a, c) => /alternate/.test(c) - /alternate/.test(a))[0];
    const corps = champ(b, 'description', 'summary', 'content:encoded', 'content');
    return {
      titre: texte(champ(b, 'title')),
      url: lienSur(champ(b, 'link') || decoder(atom?.match(/href=["']([^"']+)/)?.[1] ?? '')),
      date: champ(b, 'pubDate', 'dc:date', 'updated', 'published'),
      categorie: champ(b, 'category'),
      resume: texte(corps).slice(0, 1200),
      cves: cvesDe(b),
    };
  }).filter(x => x.titre && x.url);
}

export function lireApple(html) {
  return [...html.matchAll(/<tr>([\s\S]*?)<\/tr>/g)].flatMap(([, l]) => {
    const c = [...l.matchAll(/<td[^>]*>([\s\S]*?)<\/td>/g)].map(m => m[1]);
    const url = c[0]?.match(/href="([^"]+)"/)?.[1];
    if (c.length < 3 || !url) return [];
    return [{ titre: texte(c[0]), url: new URL(url, 'https://support.apple.com').href, date: texte(c[2]), resume: 'Pour : ' + texte(c[1]), cves: [] }];
  });
}
export function lireMozilla(html) {
  return html.split('<h2>').slice(1).flatMap(s => {
    const date = texte(s.split('</h2>')[0]);
    return [...s.matchAll(/<a href="([^"]*mfsa[^"]*)"><span class="level (\w+)">([^<]+)<\/span>([^<]+)/g)].map(m => ({
      titre: `${m[3].trim()} : ${texte(m[4])}`, url: new URL(m[1], 'https://www.mozilla.org').href, date, gravite: m[2], resume: '', cves: [] }));
  });
}

const rangVersion = v => (v?.startsWith('3') ? 2 : v?.startsWith('4') ? 1 : 0);
export function deNvd({ cve: c }) {
  const m = Object.values(c.metrics ?? {}).flat().filter(x => x?.cvssData?.baseScore != null);
  m.sort((a, b) => rangVersion(b.cvssData.version) - rangVersion(a.cvssData.version) || (b.type === 'Primary') - (a.type === 'Primary'));
  const s = m[0];
  const produits = new Set();
  for (const a of c.affected ?? []) for (const d of a.affectedData ?? []) if (d.product && d.product !== 'n/a') produits.add(`${d.vendor ?? ''} ${d.product}`);
  for (const cf of c.configurations ?? []) for (const n of cf.nodes ?? []) for (const x of n.cpeMatch ?? []) if (x.vulnerable) {
    const [, , , ed, pr] = x.criteria.split(':'); produits.add(`${ed} ${pr}`.replaceAll('_', ' '));
  }
  const z = d => (d ? new Date(/Z|[+-]\d\d:\d\d$/.test(d) ? d : d + 'Z').toISOString() : null);
  return {
    id: c.id, rejete: c.vulnStatus === 'Rejected',
    description: (c.descriptions?.find(d => d.lang === 'en') ?? c.descriptions?.[0])?.value,
    publie: z(c.published), modifie: z(c.lastModified),
    cvss: s?.cvssData.baseScore ?? null, cvss_rang: s ? (s.source === 'nvd@nist.gov' ? 3 : 2) : 0,
    cvss_src: s ? `v${s.cvssData.version} · ${s.source === 'nvd@nist.gov' ? 'NVD' : s.source}` : null, vecteur: s?.cvssData.vectorString,
    cwe: [...new Set((c.weaknesses ?? []).flatMap(w => w.description.map(d => d.value)).filter(v => /^CWE-\d/.test(v)))].join(', '),
    produits: [...produits].slice(0, 60).join('; '), cna: c.sourceIdentifier,
    refs: JSON.stringify((c.references ?? []).slice(0, 25).map(r => ({ url: r.url, tags: r.tags ?? [] }))),
  };
}

export function deCveOrg(j) {
  const cna = j.containers?.cna ?? {}, blocs = [cna, ...(j.containers?.adp ?? [])];
  const m = blocs.flatMap((b, k) => (b.metrics ?? []).flatMap(x => ['cvssV3_1', 'cvssV3_0', 'cvssV4_0'].filter(v => x[v]?.baseScore != null).map(v => ({ ...x[v], k }))));
  m.sort((a, b) => rangVersion(b.version) - rangVersion(a.version) || a.k - b.k);
  const s = m[0], meta = j.cveMetadata;
  return {
    id: meta.cveId, rejete: meta.state === 'REJECTED', titre: cna.title,
    description: (cna.descriptions?.find(d => d.lang?.startsWith('en')) ?? cna.descriptions?.[0])?.value,
    publie: meta.datePublished ? dateIso(meta.datePublished) : null, modifie: meta.dateUpdated ? dateIso(meta.dateUpdated) : null,
    cvss: s?.baseScore ?? null, cvss_rang: s ? 2 : 0, cvss_src: s ? `v${s.version} · ${s.k ? 'CISA' : meta.assignerShortName}` : null, vecteur: s?.vectorString,
    cwe: [...new Set(blocs.flatMap(b => b.problemTypes ?? []).flatMap(p => p.descriptions ?? []).map(d => d.cweId).filter(Boolean))].join(', '),
    produits: [...new Set((cna.affected ?? []).filter(a => a.product && a.product !== 'n/a').map(a => `${a.vendor ?? ''} ${a.product}`))].slice(0, 60).join('; '),
    cna: meta.assignerShortName,
    refs: JSON.stringify((cna.references ?? []).slice(0, 25).map(r => ({ url: r.url, tags: r.tags ?? [] }))),
  };
}

/** Mesures provisoires d'un avis Microsoft : les options avec leurs commandes, les actions recommandées et la phrase qui décrit l'attaque. Texte d'origine, en anglais : fiche.mjs le traduit. */
export function mesuresDe(html) {
  const h = String(html ?? '').replace(/\r/g, ''), P = b => [...b.matchAll(/<p>([\s\S]*?)<\/p>/gi)].map(x => x[1]), court = (t, n) => texte(t).slice(0, n), options = [], conseils = [];
  for (const b of h.split(/(?=<h[2-5][^>]*>)/i)) {
    const titre = texte(/^<h[2-5][^>]*>([\s\S]*?)<\/h/i.exec(b)?.[1] ?? ''), o = /^(?:option|mitigation|workaround)\s*\d+\s*[:.–-]\s*(.+)$/i.exec(titre);
    if (o) {
      const cmds = []; let avant = '';
      for (const m of b.matchAll(/<pre[^>]*>([\s\S]*?)<\/pre>/gi)) {
        const intro = texte(P(b.slice(0, m.index)).at(-1) ?? ''); if (/^command prompt/i.test(intro)) continue;
        const lignes = decoder(m[1].replace(/<[^>]+>/g, '')).split('\n'), reg = lignes.findIndex(x => /^\s*reg(\.exe)?\s+add/i.test(x)); // la commande « reg add » fait la même chose que la ligne PowerShell
        const c = (reg > 0 ? lignes.slice(0, reg) : lignes).join('\n').trim(); if (c && c !== avant && cmds.length < 4) cmds.push({ ou: /\b(client|server)\b/i.exec(intro)?.[1].toLowerCase() ?? '', c: c.slice(0, 700) }); avant = c;
      }
      options.push({ t: o[1].slice(0, 160), cout: court(/<strong>\s*Impact\s*<\/strong>\s*:?([\s\S]*?)<\/p>/i.exec(b)?.[1] ?? '', 300), cmds });
    } else if (/^recommended actions$/i.test(titre)) for (const x of b.matchAll(/<li>([\s\S]*?)<\/li>/gi)) conseils.push(court(x[1].replace(/\((?:\s*<a[\s\S]*?<\/a>[\s,]*)+\)/gi, ''), 400));
  }
  for (const re of [/<strong>\s*How can I mitigate[^<]*<\/strong>\s*<\/p>\s*<p>([\s\S]*?)<\/p>/i, /<strong>[^<]*permanent fix[^<]*<\/strong>\s*<\/p>\s*<p>([\s\S]*?)<\/p>/i]) { const x = re.exec(h); if (x) conseils.push(court(x[1], 900)); }
  const attaque = court(P(h).find(x => /attacker (who|could|can|in a position)/i.test(x)) ?? '', 500);
  return options.length || conseils.length ? { options: options.slice(0, 6), conseils: conseils.slice(0, 8), attaque } : null;
}
export function deCvrf(doc) {
  const noms = new Map((doc.ProductTree?.FullProductName ?? []).map(x => [x.ProductID, x.Value]));
  // Azure Linux / Mariner : des milliers de paquets open source, déjà couverts par CVE.org, sans rapport avec Azure.
  const horsSujet = n => /azure linux|mariner|^(azl|cbl)\d/i.test(n);
  const produitsDe = v => [...new Set((v.ProductStatuses ?? []).flatMap(s => s.ProductID ?? []).map(i => noms.get(i)).filter(n => n && !horsSujet(n)))];
  return (doc.Vulnerability ?? []).filter(v => /^(CVE|ADV)-?\d/.test(v.CVE ?? '') && produitsDe(v).length).map(v => {
    const menace = t => (v.Threats ?? []).filter(x => x.Type === t).map(x => x.Description?.Value).filter(Boolean);
    const kb = new Map();
    for (const r of v.Remediations ?? []) {
      const n = String(r.Description?.Value ?? '').trim();
      if (r.Type !== 2 || !/^\d{6,8}$/.test(n)) continue;
      const e = kb.get(n) ?? { kb: 'KB' + n, url: lienSur(r.URL), build: r.FixedBuild ?? '', produits: [] };
      for (const id of r.ProductID ?? []) if (noms.has(id) && !e.produits.includes(noms.get(id)) && e.produits.length < 12) e.produits.push(noms.get(id));
      kb.set(n, e);
    }
    const grav = menace(3), ordre = ['Critical', 'Important', 'Moderate', 'Low'];
    const score = Math.max(0, ...(v.CVSSScoreSets ?? []).map(s => +s.BaseScore || 0));
    // Un avis « ADV » peut annoncer une faille sans correctif : son numéro CVE est alors dans le titre.
    const avis = /^ADV/.test(v.CVE) ? v.CVE : null, notes = (v.Notes ?? []).map(x => x.Value ?? '').join(' ');
    const sans = !(v.Remediations ?? []).some(r => r.Type === 2) && /not a permanent (security update|fix)|(is )?developing a (security )?(update|fix)|before microsoft releases|(update|fix) is not (yet )?available/i.test(notes);
    return {
      id: avis ? cvesDe(v.Title?.Value)[0] ?? avis : v.CVE, avis, sans, mesures: sans ? mesuresDe(notes) : null, titre: avis ? v.Title?.Value?.replace(/\s*\(CVE-[\d-]+\)\s*$/, '') : v.Title?.Value, exploite: menace(1).some(x => /Exploited:Yes/i.test(x)), divulgue: menace(1).some(x => /Publicly Disclosed:Yes/i.test(x)),
      gravite: ordre.find(o => grav.includes(o)) ?? null, cvss: score || null, vecteur: v.CVSSScoreSets?.[0]?.Vector,
      produits: produitsDe(v).slice(0, 40).map(x => `microsoft ${x}`).join('; '),
      kbs: [...kb.values()], revision: (v.RevisionHistory ?? []).map(r => r.Date).filter(Boolean).sort().at(-1),
    };
  });
}

/** Vrai si une phrase affirme une exploitation active (les phrases négatives sont écartées). */
export function annonceExploitation(t) {
  return String(t).split(/(?<=[.!?])\s+/).some(p =>
    /(exploited in the wild|under active exploitation|actively exploit(ed|ing)|active exploitation|activement exploitée?s?|exploitation active)/i.test(p) &&
    !/\b(not|no|unaware|neither|without|if|could|may|aucune?|pas|si)\b/i.test(p));
}
/** Phrase d'un article qui dit qu'aucun correctif n'existe. « Serveurs unpatched » ne suffit pas : le correctif existe peut-être. */
export const annonceSansCorrectif = t => /unpatched (?:[\w-]+ ){0,3}(?:flaws?|bugs?|vulnerabilit|zero-days?)|sans correctif|aucun correctif/i.test(t) && !/reprimand|year-old/i.test(t);
/** Mots d'attaque allemands, espagnols, italiens, néerlandais, portugais. */
export const AILLEURS = /cyberangriff|hackerangriff|datenleck|gehackt|erbeutet|ciberataque|hackeo|hackead|filtraci[oó]n de datos|robo de datos|attacco (hacker|informatico)|dati rubati|cyberaanval|datalek|gestolen|vazamento|ataque hacker/i;
export const estAttaque = t => AILLEURS.test(t) || annonceSansCorrectif(t) || /zero-days?\b|exploited|(attackers?|hackers?|cybercriminals) (exploit|steal|abus|plant|deploy|target|hijack|compromis)|exploitation|under attack|botnet|card-skimming|\bstole\b|compromised|(offline|shut down) .*(attack|artex)|attack .*(offline|shut down)|campaign targets|targeted by|opérations inhabituelles|vol(ées?|és) |dans la nature|revendique|victime d.une/i.test(t) || /ransomware|breach|hack(ed|ers? (steal|stole|breach|leak))|cyber-?attack|cyberattaque|data (leak|theft)|stolen|extort|fuite|pirat|intrusion|rançon|vol de données|leaked|(données|comptes) .*(revendiqu|expos)/i.test(t);
/** Presse générale : un même événement donne des dizaines d'articles. On garde le premier, avec la liste des médias qui en parlent. */
const BANAL = new Set('cyberattaque cyberattaques cybersécurité suspicion une un les des le la après avant fuite piratage pirates pourquoi comment voici france français française décembre janvier noël paris europe état données soupçons ce ces que qui son ses sur dans pour par plus vol alerte victime selon nouvelle attaque informatique site service services ministère ville mairie personnelles clients milliers millions touché touchée visé visée visant informations informatiques système systèmes accès compromises compromis nouveau france24 sécurité cyber chez contre depuis possible présumée laurent nuñez nunez sébastien lecornu emmanuel macron ministre intérieur gouvernement premier président google microsoft officiel officiels français françaises national nationale plusieurs après sécurisés cyber-attaque suspendu suspendue suspendus confirme confirmée annonce enquête parquet the and for after with from over says say new data breach breaches cyberattack cyberattacks cyber attack attacks hack hacked hacker hackers ransomware security incident customer customers records personal information million millions people users exposed exposes exposing impacted affected affects hit hits company confirms confirmed claims claim stolen systems system services service report reports following may could more than here what how why this that your their have has was were are not top news world state city county hospital school schools january december cybersecurity threat group cyberangriff cyberangriffe hackerangriff datenleck daten nach auf bei der die das und von für mit kunden unternehmen ciberataque ciberataques datos filtración hackeo tras los las del una por para con sistemas ataque hacker attacco informatico dati dopo della delle degli sistemi cyberaanval datalek gegevens het een van bij klanten vazamento dados sofre após usa europa india today times'.split(' '));
const motsDe = t => { const l = t.normalize('NFC').match(/[\p{L}\d][\p{L}\d-]{2,}/gu) ?? []; return { noms: l.filter(m => /^\p{Lu}/u.test(m) && !BANAL.has(m.toLowerCase())).map(m => m.toLowerCase()), sens: new Set(l.map(m => m.toLowerCase()).filter(m => m.length > 4 && !BANAL.has(m))) }; };
/** Deux titres parlent du même événement : un nom propre commun, ou deux mots rares. « communs » : 2 quand les titres mettent des majuscules partout (anglais, allemand). */
export const memeSujet = (a, b, communs = 1) => { const n = new Set(b.noms), c = new Set(a.noms.filter(x => n.has(x))); if (c.size >= communs) return true; for (const x of a.sens) if (b.sens.has(x)) c.add(x); return c.size >= 2; };
export const sujet = t => motsDe(String(t));
export function regrouper(liste, communs = 1) {
  const G = [];
  for (const x of liste.map(x => { const i = x.titre.lastIndexOf(' - '); return i > 20 ? { ...x, titre: x.titre.slice(0, i), media: x.titre.slice(i + 3).trim() } : { ...x, media: '' }; }).sort((a, b) => Date.parse(a.date) - Date.parse(b.date))) {
    const s = motsDe(x.titre), g = G.find(g => memeSujet(s, g.s, communs));
    if (!g) { G.push({ x, s, medias: new Set([x.media].filter(Boolean)) }); continue; }
    if (x.media) g.medias.add(x.media);
  }
  return G.map(({ x, medias }) => { const m = [...medias]; return { ...x, medias: m.length, resume: m.length > 1 ? `${m.length} médias en parlent : ${m.slice(0, 8).join(', ')}${m.length > 8 ? '…' : ''}` : `Source : ${m[0] ?? 'presse'}` }; });
}
export const cleVictime = (n, g) => [n, g].map(s => String(s).toLowerCase().normalize('NFKD').replace(/[^\p{L}\p{N}]/gu, '')).join('|');

export function lireCsv(t) {
  t = t.replace(/^\uFEFF/, '');
  const tete = t.split(/\r?\n/, 1)[0], sep = [',', ';', '\t'].map(s => [s, tete.split(s).length]).sort((a, b) => b[1] - a[1])[0][0];
  const lignes = []; let l = [], c = '', g = false;
  for (let i = 0; i < t.length; i++) {
    const x = t[i];
    if (g) { if (x === '"') { if (t[i + 1] === '"') { c += '"'; i++; } else g = false; } else c += x; }
    else if (x === '"' && !c) g = true;
    else if (x === sep) { l.push(c); c = ''; }
    else if (x === '\n') { l.push(c.replace(/\r$/, '')); lignes.push(l); l = []; c = ''; }
    else c += x;
  }
  if (c || l.length) { l.push(c.replace(/\r$/, '')); lignes.push(l); }
  const [h, ...r] = lignes.filter(x => x.some(y => y.trim()));
  return (r ?? []).map(x => Object.fromEntries(h.map((k, i) => [k.trim(), (x[i] ?? '').trim()])));
}

/** Hackmanac publie sur Bluesky, sans titre : « Cyber Alert, pays, victime, texte ». */
export const lireHackmanac = t => t.split(/<item>/).slice(1).flatMap(x => { const v = b => (x.match(new RegExp(`<${b}[^>]*>([\\s\\S]*?)</${b}>`))?.[1] ?? '').replace(/&#xA;/gi, '\n').replace(/&#x27;|&#39;|&apos;/g, "'").replace(/&quot;|&#34;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').normalize('NFKC'), d = v('description'); if (!/cyber alert/i.test(d)) return [];
  const l = d.split('\n').map(y => y.replace(/[^\p{L}\p{N}\p{P}\p{Sc} ]/gu, '').trim()).filter(Boolean).filter(y => !/^cyber alert/i.test(y)); if (!l.length) return []; const corps = l.slice(1).join(' ');
  return [{ titre: 'Cyberattaque : ' + l[0].slice(0, 120), url: lienSur(v('link').trim()), date: v('pubDate'), resume: (/claim|allegedly/i.test(corps) ? 'Non confirmé, revendication d’un pirate. ' : '') + corps.slice(0, 500), cves: cvesDe(corps) }]; });
