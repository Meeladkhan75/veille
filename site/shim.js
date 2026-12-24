// Remplace, dans l'iPhone, les quelques modules de Node dont le code commun a besoin.
let sql = null, octets = null;
export const preparer = (s, o) => { sql = s; octets = o; };
export class DatabaseSync {
  constructor() {
    this.d = new sql.oo1.DB(); const n = octets.length, p = sql.wasm.allocFromTypedArray(octets); octets = null;
    this.d.checkRc(sql.capi.sqlite3_deserialize(this.d.pointer, 'main', p, n, n, sql.capi.SQLITE_DESERIALIZE_FREEONCLOSE | sql.capi.SQLITE_DESERIALIZE_RESIZEABLE));
  }
  exec(s) { this.d.exec(s); }
  close() { this.d.close(); }
  prepare(s) {
    const st = this.d.prepare(s), d = this.d;
    const lancer = (p, max) => { const r = []; try { if (p.length) st.bind(p.map(v => v === undefined ? null : v)); while (r.length < max && st.step()) if (st.columnCount) r.push(st.get({})); } finally { st.reset(true); } return r; };
    return { all: (...p) => lancer(p, Infinity), get: (...p) => lancer(p, 1)[0], run: (...p) => { lancer(p, Infinity); return { changes: d.changes(), lastInsertRowid: Number(sql.capi.sqlite3_last_insert_rowid(d.pointer)) }; } };
  }
}
export const mkdirSync = () => {}, dirname = x => x, gunzipSync = () => { throw new Error('Indisponible ici'); };
export const isIP = s => { if (/^(\d{1,3}\.){3}\d{1,3}$/.test(s)) return s.split('.').every(n => +n < 256 && String(+n) === n) ? 4 : 0; if (!/^[\da-f:.]*:[\da-f:.]*$/i.test(s)) return 0; try { new URL(`http://[${s}]/`); return 6; } catch { return 0; } };
