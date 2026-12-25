// Version pour les amis : retire de la base tout ce qui dépend des outils de l'entreprise, avant chiffrement.
/** publiques : identifiants des sources écrites dans le dépôt, donc déjà connues de tous. */
export function neutraliser(x, publiques) {
  x.db.exec(`DELETE FROM reglage; DELETE FROM triage; DELETE FROM lu; DELETE FROM correctif; DELETE FROM entrainement; DELETE FROM alerte; DELETE FROM incident_note; DELETE FROM incident_ioc; DELETE FROM incident;
  DELETE FROM bulletin WHERE genre='outil'; UPDATE bulletin SET parc=NULL;
  UPDATE cve SET parc=NULL, evt=NULL, priorite=CASE WHEN exploite=1 THEN 2 WHEN cvss>=9 THEN 3 ELSE 4 END;`);
  x.exec('DELETE FROM source WHERE id NOT IN (SELECT value FROM json_each(?))', JSON.stringify(publiques));
}
