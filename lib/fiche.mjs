// Fiche en français (impact, correction, à retenir) déduite des données officielles : vecteur CVSS, CWE, KEV, versions, KB.
// Règles fixes, sans IA : ce qui n'est pas dans les données n'est pas inventé.
const T = {
  rce: ['Exécution de code', 'L’attaquant fait exécuter ses propres commandes par le système vulnérable. Il peut ensuite installer un malware, voler des données ou rebondir sur le réseau.', 'Un service (serveur web, VPN, base de données) qui lance un shell, PowerShell ou un fichier inconnu ; de nouvelles connexions sortantes depuis ce serveur.'],
  auth: ['Contournement d’authentification', 'L’attaquant accède au système sans identifiants valides, parfois directement comme administrateur.', 'Des actions d’administration sans connexion réussie juste avant ; de nouveaux comptes ; des accès à l’interface de gestion depuis une IP inconnue.'],
  privesc: ['Élévation de privilèges', 'Un attaquant déjà présent avec un compte limité obtient des droits administrateur ou système. C’est souvent la deuxième étape d’une intrusion.', 'Un processus système lancé par un utilisateur standard ; un ajout dans un groupe d’administration (événements 4728, 4732, 4756).'],
  sqli: ['Injection SQL', 'L’attaquant glisse des commandes dans une requête à la base : il peut lire, modifier ou effacer les données.', 'Des requêtes web contenant UNION, SELECT, des guillemets ou « -- » ; un volume de réponse inhabituel ; des erreurs SQL.'],
  xss: ['Script dans le navigateur (XSS)', 'Du code s’exécute dans le navigateur de la victime. Il peut voler sa session ou agir en son nom.', 'Des paramètres web contenant <script> ou du code encodé ; une session réutilisée depuis une autre IP.'],
  lecture: ['Accès à des fichiers', 'L’attaquant sort du dossier prévu et peut lire ou écrire des fichiers sensibles, comme les configurations ou les mots de passe.', 'Des URL contenant ../ ou %2e%2e ; des lectures de fichiers de configuration par le service web.'],
  ssrf: ['Requête forgée côté serveur (SSRF)', 'L’attaquant utilise le serveur comme relais pour atteindre des services internes normalement invisibles.', 'Un serveur qui contacte des adresses internes inhabituelles ou 169.254.169.254 (métadonnées cloud).'],
  upload: ['Dépôt de fichier dangereux', 'L’attaquant dépose un fichier, souvent un web shell, puis s’en sert pour contrôler le serveur.', 'Des fichiers .aspx, .php ou .jsp récents dans les dossiers web ; des requêtes POST vers un fichier jamais vu.'],
  csrf: ['Action forcée (CSRF)', 'Une page piégée fait réaliser une action à un utilisateur déjà connecté, sans qu’il le voie.', 'Des changements de configuration juste après la visite d’un site externe.'],
  droits: ['Contrôle d’accès défaillant', 'Un utilisateur accède à des données ou à des fonctions qui devraient lui être interdites.', 'Un compte standard qui consulte beaucoup d’objets d’autres utilisateurs ou des pages d’administration.'],
  fuite: ['Fuite d’informations', 'L’attaquant lit des données qu’il ne devrait pas voir : mémoire, secrets, configuration. Elles servent souvent à préparer l’attaque suivante.', 'Des requêtes répétées ou malformées vers le même service ; la réutilisation d’un secret depuis une nouvelle IP.'],
  dos: ['Déni de service', 'L’attaquant fait planter ou ralentir le service, qui devient indisponible.', 'Des redémarrages ou plantages répétés du service ; un pic de requêtes depuis peu de sources.'],
  secret: ['Identifiants en dur', 'Un mot de passe ou une clé est inscrit dans le produit : qui le connaît peut se connecter partout.', 'Des connexions avec un compte par défaut ou technique du produit.'],
  spoof: ['Usurpation', 'L’attaquant se fait passer pour une source ou un utilisateur de confiance.', 'Des sessions ou des messages dont l’origine ne correspond pas aux habitudes.'],
  memoire: ['Corruption de mémoire', 'Le programme écrit ou lit au mauvais endroit en mémoire. Au minimum il plante, au pire l’attaquant exécute du code.', 'Des plantages répétés de l’application, suivis d’un processus enfant inattendu.'],
  autre: ['Impact à préciser', 'Les données publiées ne permettent pas de classer cette faille. Lis la description et le bulletin de l’éditeur.', 'Consulte le bulletin de l’éditeur pour connaître les traces à chercher.'],
};
const MOTS = [
  ['rce', /remote code execution|command injection|code injection|execut\w* (of )?(arbitrary |malicious |unauthori[sz]ed )*(code|commands?)|arbitrary (code|command) execution/i],
  ['auth', /authentication bypass|bypass\w* (of )?authentication|improper authentication|missing authentication/i],
  ['privesc', /elevation of privilege|privilege escalation|escalat\w+ (of )?(their |its )?privileges?/i],
  ['sqli', /sql injection/i], ['xss', /cross-site scripting|\bxss\b/i], ['ssrf', /server-side request forgery|\bssrf\b/i], ['lecture', /path traversal|directory traversal/i],
  ['spoof', /spoofing/i], ['fuite', /information disclosure|out-of-bounds read/i], ['dos', /denial of service/i],
];
const CWE = { 77: 'rce', 78: 'rce', 94: 'rce', 95: 'rce', 502: 'rce', 1336: 'rce', 287: 'auth', 288: 'auth', 290: 'auth', 306: 'auth', 269: 'privesc', 250: 'privesc', 89: 'sqli', 79: 'xss', 22: 'lecture', 23: 'lecture', 35: 'lecture', 918: 'ssrf', 434: 'upload', 352: 'csrf', 862: 'droits', 863: 'droits', 639: 'droits', 284: 'droits', 285: 'droits', 200: 'fuite', 125: 'fuite', 400: 'dos', 770: 'dos', 476: 'dos', 798: 'secret', 601: 'spoof', 611: 'lecture', 787: 'memoire', 416: 'memoire', 119: 'memoire', 120: 'memoire', 121: 'memoire', 122: 'memoire', 190: 'memoire', 843: 'memoire' };

export function typeImpact(c) {
  const par = t => MOTS.find(([, re]) => re.test(t ?? ''))?.[0];
  const cwe = (c.cwe ?? '').match(/\d+/g)?.map(n => CWE[n]).find(Boolean);
  return par(c.titre) ?? cwe ?? par(c.description) ?? 'autre';
}
export const libelleImpact = c => T[typeImpact(c)][0];

const lireVecteur = v => Object.fromEntries(String(v ?? '').split('/').filter(x => /^[A-Z]+:[A-Z]$/i.test(x)).map(x => x.split(':')));

/** Versions corrigées et consignes, lues dans la fiche CVE.org de l'éditeur. */
export function correctifsCveOrg(j) {
  const cna = j.containers?.cna ?? {}, vus = new Set(), versions = [];
  const net = v => typeof v === 'string' && v.trim() && !/^(n\/a|unspecified|\*|unknown)$/i.test(v.trim()) && v.length < 60;
  for (const a of cna.affected ?? []) for (const v of a.versions ?? []) {
    if (v.status !== 'affected' || v.versionType === 'git') continue;
    const texte = net(v.lessThan) ? `${v.lessThan} ou plus récent` : net(v.lessThanOrEqual) ? `touché jusqu’à ${v.lessThanOrEqual} inclus` : null;
    const cle = a.product + texte; if (!texte || vus.has(cle)) continue;
    vus.add(cle); versions.push([`${a.product}${net(v.version) && v.version !== '0' ? ` (depuis ${v.version})` : ''}`, texte]);
  }
  const lire = l => (l ?? []).filter(x => !x.lang || x.lang.startsWith('en')).map(x => String(x.value ?? '').replace(/\s+/g, ' ').trim().slice(0, 600)).filter(Boolean).slice(0, 2);
  return { versions: versions.slice(0, 14), solutions: lire(cna.solutions), contournements: lire(cna.workarounds) };
}

export function fiche(c, corr) {
  const k = typeImpact(c), [etiquette, quoi, chercher] = T[k], v = lireVecteur(c.vecteur), impact = [quoi], retenir = [], correctifs = [];
  const acces = { N: 'à distance, par le réseau', A: 'depuis le réseau local', L: 'depuis un accès local à la machine', P: 'avec un accès physique' }[v.AV];
  const compte = { N: 'sans aucun compte', L: 'avec un compte simple', H: 'avec un compte administrateur' }[v.PR];
  const clic = v.UI === 'N' ? 'sans action de la victime' : v.UI ? 'et la victime doit faire une action (clic, ouverture)' : null;
  const piege = v.AV === 'L' && v.UI && v.UI !== 'N', web = ['sqli', 'xss', 'lecture', 'ssrf', 'upload', 'csrf'].includes(k);
  if (piege) impact.push('L’attaque passe par un fichier ou un contenu piégé que la victime doit ouvrir sur sa machine.');
  else if (acces) impact.push(`L’attaque se fait ${[acces, compte, clic].filter(Boolean).join(', ')}.`);
  const fort = [['confidentialité', v.VC ?? v.C], ['intégrité', v.VI ?? v.I], ['disponibilité', v.VA ?? v.A]].filter(([, x]) => x === 'H').map(([n]) => n);
  if (fort.length) impact.push(`Impact fort sur : ${fort.join(', ')}.`);

  for (const x of c.ms?.kbs ?? []) correctifs.push([x.produits.slice(0, 2).join(', ') + (x.produits.length > 2 ? ` et ${x.produits.length - 2} autre(s)` : ''), x.kb]);
  if (!correctifs.length) correctifs.push(...(corr?.versions ?? []));

  if (c.kev_date) retenir.push(`Attaques réelles confirmées par la CISA${c.kev_ransom ? ', y compris par des groupes de ransomware' : ''}.`);
  else if (c.exploite) retenir.push(`Exploitation signalée par ${c.ms_exploite ? 'Microsoft' : c.signal}.`);
  else retenir.push('Aucune exploitation connue dans les sources suivies.');
  if (v.AV === 'N' && v.PR === 'N') retenir.push('Aucun compte n’est nécessaire pour attaquer à distance : corrige d’abord les systèmes exposés à Internet.');
  else if (piege) retenir.push('Le point d’entrée est l’utilisateur : préviens-le, et surveille les pièces jointes et les téléchargements.');
  else if (v.AV === 'L') retenir.push('L’attaquant doit déjà avoir un pied sur la machine : surveille surtout les serveurs partagés et les postes sensibles.');
  if (c.ms?.sans) retenir.unshift('Aucun correctif définitif pour l’instant : applique les mesures provisoires de Microsoft et surveille la sortie du correctif.');
  if (c.exploite) retenir.push('Corriger ne suffit pas : vérifie aussi si le système a été compromis avant le correctif.');
  if (c.epss >= 0.1 && !c.exploite) retenir.push(`Risque d’exploitation élevé : ${Math.round(c.epss * 100)} % sous 30 jours selon l’EPSS.`);
  if (c.parc) retenir.push(`Produits de ton parc à vérifier : ${c.parc.replaceAll('|', ', ')}.`);
  return { etiquette, impact, sans: !!c.ms?.sans, avis: c.ms?.sans ? `https://msrc.microsoft.com/update-guide/vulnerability/${c.ms.avis ?? c.id}` : null, correctifs, solutions: corr?.solutions ?? [], contournements: corr?.contournements ?? [], retenir, chercher: web && v.AV === 'L' ? 'Des plantages ou un comportement anormal de l’application juste après l’ouverture d’un fichier reçu.' : chercher };
}
