// Traduit en français avec les modèles libres Opus-MT, sur la machine de la collecte. Lancé à part, sans aucun secret : il ne reçoit que des textes publics.
// Entrée : [{ i, t, l }] ; sortie : une ligne JSON { i, t } par texte, au fur et à mesure. Un texte vide veut dire : sens douteux, on garde l'original.
import { pipeline, env } from '@huggingface/transformers';
import { avant, apres, courants, sensGarde } from './soin.mjs';
import { nomDeFaille } from './failles.mjs';
const VERSIONS = { 'en-fr': '28726206f80896b90035bd99cccd5cc1e151f916', 'es-fr': '3bef5f612825d503f6fb85e0527a1fe30f2578c2', 'nl-en': '82c42d95d1508037cbe7172d85fd4e940a2f3584', 'it-en': 'fd0b89b9c052adc1f2f64152f555aa17353728be', 'de-en': '399dfd68706739fffd503f876093e455ae268a06' }; // le néerlandais, l'italien et l'allemand passent par l'anglais : bien meilleur résultat
env.cacheDir = process.env.MODELES || './modeles';
let e = ''; for await (const x of process.stdin) e += x; const liste = JSON.parse(e), fin = Date.now() + (+process.env.SECONDES || 150) * 1e3, dire = (i, t) => console.log(JSON.stringify({ i, t }));
const file = liste.filter(x => { const t = x.l === 'en' && nomDeFaille(x.t); if (t) dire(x.i, t); return !t; }).map(x => ({ ...x, s: x.t })), bas = courants(file.filter(x => x.l === 'en').map(x => x.t));
const phrases = async (p, t) => { const m = []; for (const s of t.split(/(?<=[.!?])\s+(?=\p{Lu})/u)) m.push((await p(s, { max_new_tokens: 200 }))[0].translation_text); return m.join(' '); };
async function passer(l, suite) {
  const a = file.filter(x => x.l === l.slice(0, 2) && !x.fait); if (!a.length || Date.now() > fin) return; let p;
  try { p = await pipeline('translation', 'Xenova/opus-mt-' + l, { dtype: 'q8', revision: VERSIONS[l] }); } catch (x) { console.error('modèle', l, x.message); return; }
  for (const x of a) { if (Date.now() > fin) break; try { suite(x, await phrases(p, avant(x.s, x.l, bas))); } catch (y) { console.error('texte', y.message); x.fait = true; } }
  await p.dispose();
}
const finir = (x, t) => { x.fait = true; t = apres(x.t, t, bas); dire(x.i, sensGarde(x.t, t) ? t : ''); };
for (const l of ['nl-en', 'it-en', 'de-en']) await passer(l, (x, t) => { x.s = t.replace(/\.$/, ''); x.l = 'en'; });
// Dans l'ordre reçu : les plus utiles d'abord.
await passer('en-fr', finir); await passer('es-fr', finir);
