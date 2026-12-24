// Petites fonctions communes à l'interface et aux graphiques. Tout texte venu d'Internet passe par esc().
export const $ = s => document.querySelector(s);
export const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
export const nb = n => n == null ? '—' : Number(n).toLocaleString('fr-FR');
export const jr = d => d ? new Date(d).toLocaleDateString('fr-FR', { day: 'numeric', month: 'short', year: new Date(d).getFullYear() === new Date().getFullYear() ? undefined : 'numeric' }) : '—';
export const vide = t => `<div class="vide">${t}</div>`;
