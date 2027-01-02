// Ce que voit la personne qui t'a invité quand tu te connectes avec ton code : appareil, système, navigateur, lieu approximatif et adresse IP. Annoncé avant la saisie du code.
const ua = navigator.userAgent, pris = re => re.exec(ua)?.[1];
const SYSTEMES = [
  // Depuis iOS 26, Safari annonce toujours 18.6 ou 18.7 : la vraie version se lit alors dans « Version/ », absente quand l'application est installée.
  [/iPhone|iPad|iPod/, () => { const v = pris(/ OS (\d+(?:_\d+)?)/)?.replace('_', '.'), s = pris(/Version\/(\d+(?:\.\d+)?)/); return `iOS ${parseFloat(s) >= 26 ? s : v ?? ''}${!(parseFloat(s) >= 26) && /^18\.[67]$/.test(v) ? ' ou plus récent' : ''}`; }],
  [/Android/, () => `Android ${pris(/Android (\d+(?:\.\d+)*)/) ?? ''}`], [/Windows/, () => 'Windows 10 ou 11'], [/CrOS/, () => 'ChromeOS'], [/Mac/, () => 'macOS'], [/Linux/, () => 'Linux']];
const NAVIGATEURS = [['Edge', /(?:Edg|EdgiOS|EdgA)\/(\d+)/], ['Opera', /OPR\/(\d+)/], ['Samsung Internet', /SamsungBrowser\/(\d+)/], ['Firefox', /(?:Firefox|FxiOS)\/(\d+)/], ['Chrome', /(?:Chrome|CriOS)\/(\d+)/], ['Safari', /Version\/(\d+(?:\.\d+)?).*Safari/]];
export async function decrire() {
  let sys = (SYSTEMES.find(x => x[0].test(ua))?.[1]() ?? '').trim(), modele = ''; const n = NAVIGATEURS.find(x => x[1].test(ua)), nav = n ? `${n[0]} ${pris(n[1])}` : '';
  try { // Chrome et Edge donnent la vraie version ; les autres navigateurs n'ont pas cette fonction
    const h = await navigator.userAgentData.getHighEntropyValues(['platformVersion', 'model']), v = h.platformVersion ?? '', maj = parseInt(v); modele = h.model ?? '';
    if (h.platform === 'Windows' && maj > 0) sys = maj >= 13 ? 'Windows 11' : 'Windows 10'; else if (maj > 0 && ['Android', 'macOS'].includes(h.platform)) sys = `${h.platform} ${v.replace(/(\.0)+$/, '')}`;
  } catch { /* version lue dans l'en-tête du navigateur */ }
  let g = {}; try { const r = await fetch('https://get.geojs.io/v1/ip/geo.json', { cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(6e3) }); if (r.ok) g = await r.json(); } catch { /* service injoignable ou bloqué : l'alerte part sans le lieu */ }
  return { sys, modele, nav, ip: g.ip ?? '', lieu: [...new Set([g.city, g.region, g.country].filter(Boolean))].join(', '), ope: g.organization_name ?? '' };
}
