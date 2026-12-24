// Outils d'analyste : extraction d'IOC, requêtes de chasse, playbooks, enrichissement.
import { isIP } from '../shim.js';

const EXT_FICHIER = /\.(exe|dll|ps1|bat|cmd|js|vbs|docx?|xlsx?|pptx?|pdf|zip|rar|7z|txt|log|png|jpe?g|gif|svg|css|html?|php|aspx?|json|xml|csv|tmp|dat|bin|lnk|iso|msi|sys|py|evtx|ini|cfg|local|lan|internal|corp|yml|yaml|md|mjs|java|class|jar)$/i;
export const refang = t => String(t).replace(/h(xx|tt)p(s?)(\[:\]|:)(\/\/|\[\/\/\])/gi, 'http$2://').replace(/\[\s*(\.|dot|point)\s*\]|\(\s*(\.|dot)\s*\)|\{\.\}/gi, '.').replace(/\[:\]/g, ':').replace(/\[(@|at)\]/gi, '@').replace(/\[:\/\/\]/g, '://');
export const defang = v => v.replace(/^http/i, 'hxxp').replace(/\./g, '[.]').replace(/@/g, '[@]');

export function ipPrivee(ip) {
  if (isIP(ip) === 6) return /^(::1?$|f[cd]|fe[89ab])/i.test(ip);
  const [a, b] = ip.split('.').map(Number);
  return a === 10 || a === 127 || a === 0 || a >= 224 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
}

export function extraireIoc(brut) {
  let t = refang(String(brut).slice(0, 500_000));
  const r = new Map(), ajout = (type, v) => { v = type === 'url' ? v : v.toLowerCase(); if (!r.has(type + v)) r.set(type + v, { type, valeur: v }); };
  const prendre = (re, type, ok = () => true) => { t = t.replace(re, m => { if (!ok(m)) return m; ajout(type, m); return ' '; }); };
  for (const [u] of t.matchAll(/https?:\/\/[^\s"'<>`|\\^{}]+/gi)) {
    const v = u.replace(/[.,;:!?)\]]+$/, '');
    try { const h = new URL(v).hostname.replace(/^\[|\]$/g, ''); ajout('url', v); if (isIP(h)) ajout('ip', h); else if (h.includes('.')) ajout('domaine', h); t = t.replace(v, ' '); } catch { /* URL illisible : ignorée */ }
  }
  prendre(/\bCVE-\d{4}-\d{4,7}\b/gi, 'cve');
  prendre(/[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,24}\b/gi, 'email');
  prendre(/\b[a-f0-9]{64}\b/gi, 'sha256');
  prendre(/\b[a-f0-9]{40}\b/gi, 'sha1');
  prendre(/\b[a-f0-9]{32}\b/gi, 'md5');
  prendre(/(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)/g, 'ip', m => isIP(m) === 4);
  prendre(/(?<![\w:])(?:[a-f0-9]{0,4}:){2,7}[a-f0-9]{0,4}(?![\w:])/gi, 'ip', m => isIP(m) === 6 && m.length > 4);
  prendre(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b/gi, 'domaine', m => !EXT_FICHIER.test(m));
  return [...r.values()].map(x => x.type === 'cve' ? { ...x, valeur: x.valeur.toUpperCase() } : x).map(x => ({ ...x, defang: ['cve', 'md5', 'sha1', 'sha256'].includes(x.type) ? x.valeur : defang(x.valeur), privee: x.type === 'ip' && ipPrivee(x.valeur) }));
}

/** Requêtes de chasse prêtes à coller. Les noms d'index et de champs Splunk sont à adapter. */
export function requetesChasse(iocs) {
  const de = t => iocs.filter(i => i.type === t && !i.privee).map(i => i.valeur);
  const q = l => l.map(v => `"${v.replace(/["\\]/g, '')}"`).join(', ');
  const ip = de('ip'), dom = de('domaine'), url = de('url'), s256 = de('sha256'), s1 = de('sha1'), md5 = de('md5'), mail = de('email');
  const kql = [], spl = [], cs = [];
  if (ip.length || dom.length || url.length) {
    const c = [ip.length && `RemoteIP in (${q(ip)})`, dom.length && `RemoteUrl has_any (${q(dom)})`, url.length && !dom.length && `RemoteUrl has_any (${q(url)})`].filter(Boolean);
    kql.push(`DeviceNetworkEvents\n| where Timestamp > ago(30d)\n| where ${c.join('\n    or ')}\n| project Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemoteUrl, RemotePort`);
  }
  if (s256.length || s1.length || md5.length)
    kql.push(`union DeviceFileEvents, DeviceProcessEvents\n| where Timestamp > ago(30d)\n| where ${[s256.length && `SHA256 in~ (${q(s256)})`, s1.length && `SHA1 in~ (${q(s1)})`, md5.length && `MD5 in~ (${q(md5)})`].filter(Boolean).join('\n    or ')}\n| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256, InitiatingProcessAccountName, InitiatingProcessCommandLine`);
  if (mail.length) kql.push(`EmailEvents\n| where Timestamp > ago(30d)\n| where SenderFromAddress in~ (${q(mail)}) or SenderMailFromAddress in~ (${q(mail)})\n| project Timestamp, Subject, SenderFromAddress, RecipientEmailAddress, DeliveryAction, DeliveryLocation, NetworkMessageId`);
  if (dom.length || url.length) kql.push(`EmailUrlInfo\n| where Timestamp > ago(30d)\n| where ${dom.length ? `UrlDomain in~ (${q(dom)})` : `Url in~ (${q(url)})`}\n| join kind=inner EmailEvents on NetworkMessageId\n| project Timestamp, Subject, SenderFromAddress, RecipientEmailAddress, Url, DeliveryAction`);
  if (ip.length) kql.push(`SigninLogs\n| where TimeGenerated > ago(30d)\n| where IPAddress in (${q(ip)})\n| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, ResultType, ConditionalAccessStatus, Location`);
  if (ip.length) spl.push(`| tstats summariesonly=true count min(_time) as debut max(_time) as fin from datamodel=Network_Traffic where All_Traffic.dest_ip IN (${q(ip)}) by All_Traffic.src_ip All_Traffic.dest_ip All_Traffic.dest_port All_Traffic.action\n| convert ctime(debut) ctime(fin)`);
  if (dom.length) spl.push(`| tstats summariesonly=true count from datamodel=Network_Resolution where DNS.query IN (${q(dom)}) by DNS.src DNS.query`);
  if (dom.length || url.length) spl.push(`| tstats summariesonly=true count from datamodel=Web where ${[dom.length && `Web.site IN (${q(dom)})`, url.length && `Web.url IN (${q(url)})`].filter(Boolean).join(' OR ')} by Web.src Web.user Web.url Web.action`);
  if (s256.length || s1.length || md5.length) spl.push(`| tstats summariesonly=true count from datamodel=Endpoint.Processes where ${[...s256, ...s1, ...md5].map(h => `Processes.process_hash="*${h}*"`).join(' OR ')} by Processes.dest Processes.user Processes.process_name Processes.process`);
  if (mail.length) spl.push(`| tstats summariesonly=true count from datamodel=Email where All_Email.src_user IN (${q(mail)}) by All_Email.src_user All_Email.recipient All_Email.subject`);
  if (dom.length) cs.push(`#event_simpleName=DnsRequest\n| in(field="DomainName", values=[${q(dom)}], ignoreCase=true)\n| groupBy([ComputerName, DomainName, ContextBaseFileName], function=count())`);
  const v4 = ip.filter(x => isIP(x) === 4); if (v4.length) cs.push(`#event_simpleName=NetworkConnectIP4\n| in(field="RemoteAddressIP4", values=[${q(v4)}])\n| groupBy([ComputerName, RemoteAddressIP4, RemotePort, ContextBaseFileName], function=count())`);
  if (s256.length) cs.push(`#event_simpleName=ProcessRollup2\n| in(field="SHA256HashData", values=[${q(s256)}], ignoreCase=true)\n| groupBy([ComputerName, UserName, ImageFileName, CommandLine], function=count())`);
  return { 'KQL (Defender XDR / Sentinel)': kql.join('\n\n'), 'SPL (Splunk, modèle CIM)': spl.join('\n\n'), 'CrowdStrike (LogScale)': cs.join('\n\n'),
    'Liste de blocage': [...ip, ...dom, ...url, ...s256, ...s1, ...md5].join('\n') };
}

const P = (nom, tactiques, ...ph) => ({ nom, tactiques, phases: ['Qualifier', 'Contenir', 'Éradiquer', 'Rétablir', 'Capitaliser'].map((n, i) => ({ nom: n, actions: ph[i] })) });
export const PLAYBOOKS = {
  phishing: P('Phishing', ['Accès initial', 'Accès aux identifiants'],
    ['Récupérer le mail original (.eml) et ses en-têtes', 'Vérifier SPF, DKIM, DMARC et le domaine expéditeur', 'Analyser liens et pièces jointes en sandbox', 'Lister tous les destinataires du même message', 'Identifier qui a cliqué ou saisi ses identifiants'],
    ['Supprimer le message dans toutes les boîtes (Defender / Proofpoint)', 'Bloquer expéditeur, domaines et URL', 'Pour chaque cliqueur : révoquer les sessions et réinitialiser le mot de passe'],
    ['Chercher règles de boîte et transferts ajoutés', 'Chercher consentements OAuth et méthodes MFA ajoutés', 'Vérifier les connexions depuis des IP inhabituelles'],
    ['Rendre l’accès aux comptes', 'Surveiller les comptes concernés pendant 14 jours'],
    ['Prévenir les utilisateurs visés', 'Ajouter une règle de détection', 'Documenter les IOC']),
  compte: P('Compte compromis', ['Accès initial', 'Persistance', 'Accès aux identifiants'],
    ['Confirmer avec l’utilisateur par un canal sûr', 'Relever IP, appareils et applications des connexions', 'Déterminer les droits et rôles du compte', 'Dater la première connexion suspecte'],
    ['Désactiver le compte ou bloquer la connexion', 'Révoquer sessions et jetons', 'Réinitialiser mot de passe et MFA'],
    ['Supprimer règles de boîte, délégations et transferts', 'Supprimer apps OAuth et appareils inconnus', 'Lister les secrets ou certificats ajoutés à des applications Entra', 'Tourner les secrets auxquels le compte avait accès'],
    ['Réactiver avec MFA résistante au phishing', 'Surveiller 14 jours'],
    ['Évaluer les données consultées', 'Prévenir le DPO si données personnelles (72 h pour la CNIL)', 'Revoir l’accès conditionnel']),
  malware: P('Malware sur un poste', ['Exécution', 'Persistance', 'Commande et contrôle'],
    ['Relever machine, utilisateur, processus et empreintes', 'Reconstituer l’arbre de processus dans l’EDR', 'Trouver le vecteur d’entrée', 'Chercher les mêmes IOC sur tout le parc'],
    ['Isoler le poste dans l’EDR (sans l’éteindre)', 'Bloquer empreintes, domaines et IP', 'Capturer la mémoire si nécessaire'],
    ['Supprimer tâches planifiées, services et clés Run', 'Réinitialiser les comptes utilisés sur le poste', 'Réinstaller le poste en cas de doute'],
    ['Remettre en réseau après analyse propre', 'Vérifier l’agent EDR et les mises à jour'],
    ['Créer une détection', 'Partager les IOC']),
  ransomware: P('Ransomware', ['Impact', 'Mouvement latéral', 'Exfiltration'],
    ['Déclencher la cellule de crise', 'Identifier machines chiffrées et patient zéro', 'Relever note de rançon et extension', 'Vérifier s’il y a eu exfiltration'],
    ['Isoler les segments touchés', 'Protéger et déconnecter les sauvegardes', 'Désactiver les comptes admin utilisés par l’attaquant', 'Couper VPN et accès distants si besoin'],
    ['Conserver les preuves (journaux, images disque)', 'Trouver et fermer l’accès initial', 'Réinitialiser les comptes à privilèges et krbtgt (deux fois)'],
    ['Vérifier que les sauvegardes sont saines', 'Restaurer par ordre de criticité métier', 'Surveillance renforcée'],
    ['Porter plainte et contacter le CERT-FR ou 17Cyber', 'Notifier la CNIL sous 72 h si données personnelles', 'Prévenir l’assureur', 'Retour d’expérience']),
  faille: P('Faille exploitée', ['Accès initial', 'Exécution'],
    ['Lister les actifs concernés et leur version', 'Vérifier l’exposition à Internet', 'Lire le bulletin de l’éditeur et ses IOC', 'Chercher des traces d’exploitation avant le correctif'],
    ['Appliquer le contournement ou retirer l’exposition', 'Bloquer les IP d’attaque connues'],
    ['Appliquer le correctif', 'Chercher web shells, comptes et tâches ajoutés', 'Tourner les secrets présents sur le système'],
    ['Contrôler la version corrigée par un scan', 'Remettre en service'],
    ['Mettre à jour l’inventaire', 'Ajouter une détection']),
  fuite: P('Fuite de données', ['Collecte', 'Exfiltration'],
    ['Vérifier que l’échantillon est authentique', 'Déterminer source, volume et type de données', 'Dater la fuite'],
    ['Couper l’accès utilisé', 'Demander le retrait des données publiées'],
    ['Corriger la cause', 'Réinitialiser les identifiants exposés'],
    ['Surveiller la réutilisation des identifiants'],
    ['Prévenir DPO et juridique', 'Notifier la CNIL sous 72 h si nécessaire', 'Préparer la communication aux personnes concernées']),
  autre: P('Autre', [], ['Décrire les faits et l’heure de détection', 'Évaluer l’impact', 'Collecter les journaux'], ['Limiter la propagation'], ['Supprimer la cause'], ['Revenir à la normale'], ['Rédiger le retour d’expérience']),
};

/** Enrichissement à la demande. N'envoie que l'IOC choisi, seulement aux services dont la clé est configurée. */
export async function enrichir({ type, valeur }, cle, requete) {
  if (type === 'ip' && ipPrivee(valeur)) return [{ service: 'Local', verdict: 'IP privée, jamais envoyée à un service externe' }];
  const services = [];
  const vt = { ip: `ip_addresses/${valeur}`, domaine: `domains/${valeur}`, md5: `files/${valeur}`, sha1: `files/${valeur}`, sha256: `files/${valeur}`, url: `urls/${Buffer.from(valeur).toString('base64url')}` }[type];
  if (cle('virustotal') && vt) services.push(['VirusTotal', async () => {
    const a = (await (await requete(`https://www.virustotal.com/api/v3/${vt}`, { headers: { 'x-apikey': cle('virustotal') }, delai: 20e3 })).json()).data.attributes, s = a.last_analysis_stats ?? {};
    return { verdict: `${s.malicious ?? 0} moteur(s) malveillant, ${s.suspicious ?? 0} suspect, sur ${Object.values(s).reduce((x, y) => x + y, 0)}`, malveillant: (s.malicious ?? 0) > 0 };
  }]);
  if (cle('abuseipdb') && type === 'ip') services.push(['AbuseIPDB', async () => {
    const d = (await (await requete(`https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress=${encodeURIComponent(valeur)}`, { headers: { Key: cle('abuseipdb'), accept: 'application/json' }, delai: 20e3 })).json()).data;
    return { verdict: `Score d’abus ${d.abuseConfidenceScore} %, ${d.totalReports} signalement(s), ${d.isp ?? '?'} (${d.countryCode ?? '?'})`, malveillant: d.abuseConfidenceScore >= 50 };
  }]);
  if (cle('abusech')) services.push(['ThreatFox', async () => {
    const j = await (await requete('https://threatfox-api.abuse.ch/api/v1/', { method: 'POST', headers: { 'Auth-Key': cle('abusech'), 'content-type': 'application/json' }, body: JSON.stringify({ query: 'search_ioc', search_term: valeur }), delai: 20e3 })).json();
    return j.query_status === 'ok' && Array.isArray(j.data) ? { verdict: `Connu : ${[...new Set(j.data.map(x => x.malware_printable))].join(', ')}`, malveillant: true } : { verdict: 'Inconnu' };
  }]);
  if (!services.length) return [{ service: '—', verdict: 'Aucune clé d’API configurée pour ce type (voir Réglages)' }];
  return Promise.all(services.map(async ([service, f]) => { try { return { service, ...(await f()) }; } catch (e) { return { service, verdict: e.message === 'HTTP 404' ? 'Inconnu' : `Erreur : ${e.message}` }; } }));
}
