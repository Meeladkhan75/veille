// Prévient le téléphone quand le code du dépôt est modifié. Les listes d'accès enregistrées par la collecte ne déclenchent pas cette alerte.
// Le journal d'exécution est public : on n'y écrit que des nombres. Si aucun téléphone n'est joint, l'exécution échoue et GitHub envoie son propre e-mail.
import { readFileSync } from 'node:fs';
import { envoyer } from './push.mjs';

const e = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8')), secret = JSON.parse(process.env.VEILLE), [proprio, depot] = process.env.GITHUB_REPOSITORY.split('/');
const lire = t => { try { return [].concat(JSON.parse(t)); } catch { return t.split('\n').filter(x => x.trim()).flatMap(x => JSON.parse(x)); } };
const quoi = e.deleted ? 'Une branche a été supprimée' : e.forced ? 'L’historique a été réécrit' : (e.head_commit?.message ?? 'Modification').split('\n')[0].slice(0, 90);
const message = { titre: 'Le code de Veille SOC a changé', corps: `${quoi} (${e.sender?.login ?? 'inconnu'}). Si ce n’est pas prévu, change ton mot de passe GitHub.`, url: './#accueil' };
let recus = 0; const l = lire(process.env.ABONNEMENT || '[]');
for (const a of l) { const code = await envoyer(a, message, secret.vapid, `https://${proprio}.github.io/${depot}/`).catch(() => 0); if (code >= 200 && code < 300) recus++; }
console.log(`${recus} téléphone(s) prévenu(s) sur ${l.length}.`); if (!recus) process.exit(1);
