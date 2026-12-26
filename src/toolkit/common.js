import { readOnlyQuery, readQuery } from '../db.js';

// JSON.stringify would otherwise turn non-finite numbers into null, just like SQL NULL.
const jsonValue = (_, value) => typeof value === 'number' && !Number.isFinite(value) ? String(value) : value;
export const ok = (data) => ({ content: [{ type: 'text', text: JSON.stringify(data, jsonValue) }] });
export const err = (message) => ({ isError: true, content: [{ type: 'text', text: message }] });
export const ident = (name) => `"${String(name).replace(/"/g, '""')}"`;
export const trimSql = (sql) => sql.trim().replace(/;\s*$/, '');
export const USER_SCHEMAS = `n.nspname NOT LIKE 'pg\\_%' AND n.nspname <> 'information_schema'`;

export const rows = async (sql, params) => (await readOnlyQuery(sql, params)).rows;

// For scans of the data itself: these go to the read replica, if there is one.
export const dataRows = async (sql, params) => (await readQuery(sql, params)).rows;

export const guarded = (name, fn) => async (args, extra) => {
  try {
    return await fn(args, extra);
  } catch (e) {
    return err(`${name} failed: ${e.message}${e.hint ? ` Hint: ${e.hint}` : ''}`);
  }
};

export async function tableColumns(schema, table) {
  const columns = await rows(`
    SELECT a.attname AS name, format_type(a.atttypid, a.atttypmod) AS type, t.typcategory AS category, a.attnotnull AS not_null,
           coalesce((SELECT bool_or(a.attnum = ANY(i.indkey::int2[])) FROM pg_index i WHERE i.indrelid = c.oid AND i.indisprimary), false) AS primary_key
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
    JOIN pg_type t ON t.oid = a.atttypid
    WHERE n.nspname = $1 AND c.relname = $2 ORDER BY a.attnum`, [schema, table]);
  if (!columns.length) throw new Error(`table ${schema}.${table} was not found`);
  return columns;
}

function distance(a, b) {
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    prev = cur;
  }
  return prev[b.length];
}

// Adds PostgreSQL's own hint, and for an unknown table the closest names.
export async function describeError(e) {
  let text = e.message;
  if (e.hint) text += ` Hint: ${e.hint}`;
  if (e.code === '42P01') {
    const wanted = (e.message.match(/"([^"]+)"/)?.[1] || '').split('.').pop();
    const all = await rows(`SELECT n.nspname || '.' || c.relname AS full, c.relname AS name FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r','p','v','m','f') AND ${USER_SCHEMAS}`).catch(() => []);
    const close = all.map((t) => ({ ...t, d: distance(wanted, t.name) }))
      .filter((t) => t.d <= Math.max(2, wanted.length / 3)).sort((a, b) => a.d - b.d).slice(0, 3);
    if (close.length) text += ` Similar tables: ${close.map((t) => t.full).join(', ')}.`;
  }
  return text;
}
