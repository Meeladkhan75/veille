// La liste d'outils vient du secret, jamais du dépôt.
const v = globalThis.VEILLE ?? {};
export const PARC_DEFAUT = v.parc ?? [], OUTILS = v.outils ?? {}, FLUX_OUTILS = v.flux ?? [];
