// Met le site en ligne. GitHub continue un moment à servir l'ancienne version si deux collectes portent le même numéro : chacune reçoit donc le sien, un vrai commit vide, hors de la branche.
const E = process.env, depot = `https://api.github.com/repos/${E.GITHUB_REPOSITORY}`, api = `${depot}/pages/deployments`, pause = ms => new Promise(r => setTimeout(r, ms));
const appeler = async (u, o = {}, jeton = E.GITHUB_TOKEN) => { const r = await fetch(u, { ...o, headers: { authorization: 'Bearer ' + jeton, accept: 'application/vnd.github+json' }, signal: AbortSignal.timeout(20e3) }), t = await r.text(); if (!r.ok) throw new Error(`${r.status} ${t.slice(0, 200)}`); return t ? JSON.parse(t) : {}; };
const envoyer = (u, corps, method = 'POST') => appeler(u, { method, body: JSON.stringify(corps) });
const commitVide = async parent => (await envoyer(`${depot}/git/commits`, { message: `Collecte ${new Date().toISOString()}`, tree: (await appeler(`${depot}/git/commits/${parent}`)).tree.sha, parents: [parent] })).sha;
const publier = async version => {
  const { value } = await appeler(E.ACTIONS_ID_TOKEN_REQUEST_URL, {}, E.ACTIONS_ID_TOKEN_REQUEST_TOKEN); console.log(`::add-mask::${value}`);
  const d = await envoyer(api, { artifact_id: Number(E.PAQUET), pages_build_version: version, oidc_token: value }), id = d.id ?? d.status_url?.split('/').pop() ?? version;
  for (let i = 0; i < 60; i++) { await pause(2000); const { status } = await appeler(`${api}/${id}`).catch(() => ({})); if (status === 'succeed') return; if (/fail|error|cancel|lost/.test(status ?? '')) throw new Error(`Publication : ${status}`); }
  throw new Error('Publication trop longue');
};
const essayer = async (nom, f) => { try { await f(); console.log(`${nom} : réussi.`); return true; } catch (e) { console.log(`${nom} : ${e.message}`); return false; } };
const propre = async () => publier(await commitVide(E.GITHUB_SHA));
if (await essayer('Numéro propre à la collecte', propre) || (await pause(5e3), await essayer('Deuxième essai', propre))) process.exit(0);
// Refusé : on publie avec le numéro du code, et un commit vide sur la branche donne un nouveau numéro à la collecte suivante.
const ok = await essayer('Numéro du code', () => publier(E.GITHUB_SHA));
await essayer('Nouveau numéro pour la prochaine collecte', async () => { const tete = (await appeler(`${depot}/git/ref/heads/main`)).object.sha; await envoyer(`${depot}/git/refs/heads/main`, { sha: await commitVide(tete), force: false }, 'PATCH'); });
process.exit(ok ? 0 : 1);
