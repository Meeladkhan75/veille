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

export function deCvrf(doc) {
  const noms = new Map((doc.ProductTree?.FullProductName ?? []).map(x => [x.ProductID, x.Value]));
  // Azure Linux / Mariner : des milliers de paquets open source, déjà couverts par CVE.org, sans rapport avec Azure.
  const horsSujet = n => /azure linux|mariner|^(azl|cbl)\d/i.test(n);
  const produitsDe = v => [...new Set((v.ProductStatuses ?? []).flatMap(s => s.ProductID ?? []).map(i => noms.get(i)).filter(n => n && !horsSujet(n)))];
  return (doc.Vulnerability ?? []).filter(v => /^CVE-/.test(v.CVE ?? '') && produitsDe(v).length).map(v => {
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
    return {
      id: v.CVE, titre: v.Title?.Value, exploite: menace(1).some(x => /Exploited:Yes/i.test(x)), divulgue: menace(1).some(x => /Publicly Disclosed:Yes/i.test(x)),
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
export const estAttaque = t => /ransomware|breach|hack(ed|ers? (steal|stole|breach|leak))|cyber-?attack|cyberattaque|data (leak|theft)|stolen|extort|fuite|pirat|intrusion|rançon|vol de données|leaked|données .*(revendiqu|expos)/i.test(t);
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
