// Noms complets, état et conseils pour chaque version de système (données d'endoflife.date).
const JOUR = 864e5;
const LTSC = { 1507: 'LTSB 2015', 1607: 'LTSB 2016', 1809: 'LTSC 2019', '21H2': 'LTSC 2021', '24H2': 'LTSC 2024' };
const VIEUX = { 'XP SP3': 'Windows XP SP3', 'Vista SP2': 'Windows Vista SP2', '7 SP1': 'Windows 7 SP1' };

/** « 11 26H2 (E) » devient { nom: 'Windows 11 26H2', edition: 'Entreprise et Éducation' }. */
export function nommer(produit, cycle, brut) {
  const b = String(brut ?? cycle);
  if (produit === 'windows') {
    const m = b.match(/^(10|11) (\w+)(.*)$/); if (!m) return { groupe: 'Windows 10 et avant', nom: VIEUX[b] ?? `Windows ${b}`, edition: 'Toutes les éditions' };
    const [, v, h, r] = m, lts = /LTS/.test(r), iot = /IoT/i.test(r);
    return { groupe: v === '11' ? 'Windows 11' : 'Windows 10 et avant', nom: `Windows ${v} ${lts ? `${iot ? 'IoT Entreprise' : 'Entreprise'} ${LTSC[h] ?? 'LTSC'}` : h}`,
      edition: lts ? `Version ${h}, support long` : iot ? 'IoT' : /\(E\)/.test(r) ? 'Entreprise et Éducation' : /\(W\)/.test(r) ? 'Famille et Professionnel' : 'Toutes les éditions' };
  }
  if (produit === 'windows-server') return { groupe: 'Windows Server', nom: b.replace(/ \(LTSC\)| SAC$| AC$/g, ''), edition: / S?AC$/.test(b) ? 'Canal annuel, support court' : 'Support long (LTSC)' };
  if (produit === 'msexchange') { const s = /Subscription/.test(b); return { groupe: 'Exchange Server', nom: `Exchange Server ${s ? 'SE' : b.split(' ')[0]}`, edition: s ? `Édition par abonnement, ${b.replace('Subscription Edition ', '')}` : b.split(' ').slice(1).join(' ') }; }
  const p = b.match(/^(.*?)\s*\(([^)]*)\)$/), base = p ? p[1] : b, note = p?.[2] ?? '';
  if (produit === 'ubuntu') { const n = base.replace(/\s*\(LTS\)/, ''), s = n.match(/'([^']+)'/)?.[1]; return { groupe: 'Ubuntu', nom: `Ubuntu ${n.replace(/ '.*/, '')}${/LTS/.test(b) ? ' LTS' : ''}`, edition: s ? `« ${s} »` : '' }; }
  if (produit === 'debian') return { groupe: 'Debian', nom: `Debian ${base}`, edition: note && `« ${note} »` };
  if (produit === 'rhel') return { groupe: 'Red Hat Enterprise Linux', nom: `Red Hat Enterprise Linux ${base}`, edition: '' };
  if (produit === 'linux') return { groupe: 'Noyau Linux', nom: `Noyau Linux ${base}`, edition: note === 'LTS' ? 'Support long (LTS)' : 'Version courte' };
  if (produit === 'macos') return { groupe: 'macOS', nom: `${base}${note ? ' ' + note : ''}`, edition: '' };
  if (produit === 'ios') return { groupe: 'iPhone (iOS)', nom: `iOS ${base}`, edition: '' };
  return { groupe: 'VMware ESXi', nom: `VMware ESXi ${base}`, edition: '' };
}
export const ORDRE = ['Windows 11', 'Windows 10 et avant', 'Windows Server', 'Exchange Server', 'Red Hat Enterprise Linux', 'Ubuntu', 'Debian', 'Noyau Linux', 'macOS', 'iPhone (iOS)', 'VMware ESXi'];

export function decrire({ produit, cycle, donnees }, t = Date.now()) {
  const x = typeof donnees === 'string' ? JSON.parse(donnees) : donnees, d = v => (typeof v === 'string' ? Date.parse(v) : null), f = d(x.fin), pr = d(x.prolonge);
  const fini = x.fini || (f != null && f < t), statut = fini ? (pr > t ? 'payant' : 'fini') : f != null && f - t < 365 * JOUR ? 'proche' : 'supporte', limite = statut === 'payant' ? pr : f;
  return { id: `${produit}:${cycle}`, produit, cycle, ...nommer(produit, cycle, x.nom), statut, fin: f == null ? null : x.fin, actif: d(x.actif) == null ? null : x.actif, prolonge: pr == null ? null : x.prolonge,
    jours: limite == null ? null : Math.ceil((limite - t) / JOUR), ancien: statut === 'fini' && !(f > t - 730 * JOUR), version: x.version, version_date: x.version_date, lien: x.lien };
}

/** Motif qui reconnaît cette version dans la liste des produits d'une CVE, ou null si les CVE ne la citent pas. */
export function motif({ produit, cycle, nom }) {
  if (produit === 'windows') { const m = cycle.match(/^(10|11)-(\w+)/); return m ? new RegExp(`windows ${m[1]} version ${m[2]}\\b`, 'i') : /^Windows (7|8|8\.1)\b/.test(nom) ? new RegExp(`${nom.replace(/ SP\d/, '').replace('.', '\\.')}(?![.\\d])`, 'i') : null; }
  if (produit === 'windows-server') { const v = nom.replace('Windows Server ', ''); if (v === '23H2') return /windows server 2022, 23h2|windows server[^;]*23h2/i; if (/^2012$|^2008/.test(v)) return new RegExp(`windows server ${v.replace(/ SP\d/, '')}\\b(?! r2)`, 'i'); return new RegExp(`windows server ${v}\\b(?!, 23h2)`, 'i'); }
  if (produit === 'msexchange') return new RegExp(`exchange server ${/SE$/.test(nom) ? 'subscription edition' : nom.split(' ')[2]}`, 'i');
  return null;
}
/** Pour les autres systèmes, les CVE ne donnent pas la version : on montre celles de la famille. */
export const FAMILLE = { linux: '%linux linux%', ubuntu: '%ubuntu%', debian: '%debian%', rhel: '%red hat enterprise linux%', macos: '%macos%', ios: '%apple ios%', esxi: '%esx%' };

export function remplacant(l, x) {
  const meme = l.filter(y => y.statut === 'supporte' && y.id !== x.id && (x.produit === 'windows' ? y.groupe === 'Windows 11' && (/LTS/.test(x.nom) ? /LTS/.test(y.nom) && /IoT/.test(x.nom) === /IoT/.test(y.nom) : !/LTS/.test(y.nom) && (x.edition === 'Toutes les éditions' || y.edition === x.edition)) : y.produit === x.produit && (x.produit === 'linux' ? /LTS/.test(y.edition) : x.produit !== 'ubuntu' || / LTS/.test(y.nom))));
  return meme.sort((a, b) => (b.fin ?? '9').localeCompare(a.fin ?? '9'))[0] ?? null;
}
const PROLONGE = { windows: 'ESU de Microsoft', 'windows-server': 'ESU de Microsoft', msexchange: 'ESU de Microsoft', ubuntu: 'Ubuntu Pro', debian: 'support étendu de la communauté ou d’un prestataire', rhel: 'ELS de Red Hat' };
const fr = d => new Date(d).toLocaleDateString('fr-FR', { day: 'numeric', month: 'long', year: 'numeric' });
export function expliquer(x, suite) {
  const pr = PROLONGE[x.produit] ?? 'offre de l’éditeur', vers = suite ? `Prévois le passage à ${suite.nom}${suite.fin ? `, suivi jusqu’au ${fr(suite.fin)}` : ''}.` : 'Regarde chez l’éditeur quelle version prendre.';
  return {
    supporte: { sens: `Cette version reçoit encore les correctifs de sécurité${x.fin ? `, jusqu’au ${fr(x.fin)}` : '. L’éditeur n’a pas annoncé de date de fin'}.`, faire: ['Installe les correctifs de chaque mois.', x.version ? `Vérifie que tes machines sont au moins en ${x.version}.` : 'Vérifie que tes machines ont la dernière version.'] },
    proche: { sens: `Le support s’arrête le ${x.fin ? fr(x.fin) : '?'}, dans ${x.jours} jours. Après cette date, les nouvelles failles ne seront plus corrigées gratuitement.`, faire: ['Compte les machines concernées dès maintenant.', vers, x.prolonge ? `Si tu ne peux pas migrer à temps : ${pr}, jusqu’au ${fr(x.prolonge)}.` : 'Aucune prolongation n’est annoncée.'] },
    payant: { sens: `Le support normal est fini${x.fin ? ` depuis le ${fr(x.fin)}` : ''}. Des correctifs existent encore avec une offre à part (${pr}), jusqu’au ${fr(x.prolonge ?? Date.now())}.`, faire: ['Vérifie que tes machines sont bien inscrites à cette offre. Sinon, elles ne reçoivent plus rien.', vers] },
    fini: { sens: `Le support est terminé${x.fin ? ` depuis le ${fr(x.fin)}` : ''}. Une faille découverte aujourd’hui ne sera pas corrigée : c’est une porte d’entrée facile.`, faire: ['Cherche s’il en reste dans ton parc.', vers, 'En attendant, isole ces machines du réseau et d’Internet.'] },
  }[x.statut];
}

/** « Windows 11 Version 26H2 for x64-based Systems » devient { groupe: 'Windows 11', nom: 'Windows 11 26H2' } ; null si ce n'est ni Windows ni Exchange Server. */
export function versionMs(p) {
  const s = p.replace(/^(Microsoft )+/, '').replace(/ \(Server Core installation\)/i, '').replace(/ for (32-bit|x64-based|ARM64-based|Itanium-Based) Systems/i, '').trim(); let m;
  if ((m = s.match(/^Windows (10|11)(?: Version (\w+))?$/i))) return { groupe: 'Windows ' + m[1], nom: `Windows ${m[1]} ${m[2] ?? '1507'}` };
  if ((m = s.match(/^Windows Server (\d{4})( R2)?(?:, (\w+) Edition)?/i))) return { groupe: 'Windows Server', nom: m[3] ? `Windows Server ${m[3]}` : `Windows Server ${m[1]}${m[2] ?? ''}` };
  if ((m = s.match(/^Exchange Server (Subscription Edition|\d{4})\s*(.*)$/i))) return { groupe: 'Exchange Server', nom: `Exchange Server ${/^S/i.test(m[1]) ? 'SE' : m[1]} ${m[2].replace(/Cumulative Update /i, 'CU')}`.trim() };
  return null;
}
/** Versions de Windows et d'Exchange nommées dans un texte. */
export function versionsCitees(t) {
  const o = new Set(), H = '(?:2[1-9]H[12]|1[5-9]0\\d)';
  for (const m of t.matchAll(new RegExp(`Windows (10|11)(?:,? (?:version )?(${H}))?`, 'gi'))) o.add(`Windows ${m[1]}${m[2] ? ' ' + m[2].toUpperCase() : ''}`);
  for (const m of t.matchAll(/Windows Server,? (?:version )?(20\d\d|23H2)( R2)?/gi)) o.add(`Windows Server ${m[1].toUpperCase()}${m[2] ? ' R2' : ''}`);
  if (/Windows 365/i.test(t)) o.add('Windows 365 (PC dans le cloud)');
  if (/Exchange Online/i.test(t)) o.add('Exchange Online');
  if (/Exchange (Server )?(Subscription Edition|SE\b)/i.test(t)) o.add('Exchange Server SE');
  for (const m of t.matchAll(/Exchange (?:Server )?(2013|2016|2019)\b/gi)) o.add('Exchange Server ' + m[1]);
  for (const x of ['Windows 10', 'Windows 11']) if ([...o].some(y => y.startsWith(x + ' '))) o.delete(x);
  return [...o];
}
