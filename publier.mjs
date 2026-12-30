// Met le site en ligne. Chaque collecte reçoit son propre numéro de version : avec celui du code, identique d'une collecte à l'autre, GitHub continue un moment à servir l'ancienne.
import { createHash } from 'node:crypto';
const E = process.env, api = `https://api.github.com/repos/${E.GITHUB_REPOSITORY}/pages/deployments`, pause = ms => new Promise(r => setTimeout(r, ms));
const appeler = async (u, o = {}, jeton = E.GITHUB_TOKEN) => { const r = await fetch(u, { ...o, headers: { authorization: 'Bearer ' + jeton, accept: 'application/json' }, signal: AbortSignal.timeout(20e3) }), t = await r.text(); if (!r.ok) throw new Error(`${r.status} ${t.slice(0, 200)}`); return t ? JSON.parse(t) : {}; };
const publier = async essai => {
  const { value } = await appeler(E.ACTIONS_ID_TOKEN_REQUEST_URL, {}, E.ACTIONS_ID_TOKEN_REQUEST_TOKEN); console.log(`::add-mask::${value}`);
  const version = createHash('sha1').update([E.GITHUB_SHA, E.GITHUB_RUN_ID, E.GITHUB_RUN_ATTEMPT, essai].join('-')).digest('hex');
  const d = await appeler(api, { method: 'POST', body: JSON.stringify({ artifact_id: Number(E.PAQUET), pages_build_version: version, oidc_token: value }) }), id = d.id ?? d.status_url?.split('/').pop() ?? version;
  for (let i = 0; i < 60; i++) { await pause(2000); const { status } = await appeler(`${api}/${id}`).catch(() => ({})); if (status === 'succeed') return; if (/fail|error|cancel|lost/.test(status ?? '')) throw new Error(`Publication : ${status}`); }
  throw new Error('Publication trop longue');
};
for (let essai = 1; ; essai++) try { await publier(essai); console.log('Site en ligne.'); break; } catch (e) { console.log(`Essai ${essai} : ${e.message}`); if (essai === 3) process.exit(1); await pause(10e3); }
