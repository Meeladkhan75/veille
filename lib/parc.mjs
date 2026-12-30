// Le « parc » : les produits que l'utilisateur surveille.
// Un terme est cherché comme mot entier dans « éditeur produit ». « a+b » = a ET b.
const echapper = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const mot = t => new RegExp(`(?<![\\p{L}\\p{N}])${echapper(t.trim().toLowerCase())}(?![\\p{L}\\p{N}])`, 'u');

export function compilerParc(liste) {
  return liste.filter(e => e.actif !== false && e.termes?.length)
    .map(e => ({ nom: e.nom, tests: e.termes.filter(t => t.trim()).map(t => t.split('+').filter(x => x.trim()).map(mot)), debuts: [e.nom, ...e.termes].map(t => t.replaceAll('+', ' ').trim().toLowerCase()) }));
}
/** Renvoie les noms trouvés, séparés par « | », ou null. */
export function trouverParc(regles, texte) {
  // Chaque produit est testé séparément pour que « a+b » ne mélange pas deux éditeurs.
  const morceaux = String(texte ?? '').toLowerCase().split(';');
  const r = regles.filter(e => e.tests.some(et => morceaux.some(m => et.every(x => x.test(m))))).map(e => e.nom);
  return r.length ? r.join('|') : null;
}
/** Même chose pour une publication. Un avis qui vise tous les produits d'un éditeur (« … on Splunk Products »), ou l'annonce d'une version, compte aussi pour « Splunk Enterprise ». */
export function parcBulletin(regles, { id, editeur, titre }) {
  const e = String(editeur ?? '').toLowerCase(), t = String(titre ?? '').toLowerCase(), large = e && (String(id).startsWith('versions:') || new RegExp(`${mot(e).source}(?: software)? products(?![\\p{L}\\p{N}])`, 'u').test(t));
  const r = regles.filter(x => trouverParc([x], `${editeur} ${titre}`) || large && x.debuts.some(d => d.startsWith(e + ' '))).map(x => x.nom);
  return r.length ? r.join('|') : null;
}
