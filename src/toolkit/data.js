import { z } from 'zod';
import { maskText } from '../safety/mask.js';
import { dataRows as rows, guarded, ident, ok, tableColumns } from './common.js';

const SCAN_LIMIT = 100_000;
// PostgreSQL groups oid with numbers, but object identifiers cannot be cast to numeric.
const canAverage = (column) => column.category === 'N' && column.type !== 'oid';
const FORMATS = {
  email: '^[^@[:space:]]+@[^@[:space:]]+\\.[A-Za-z]{2,}$',
  number: '^[+-]?[0-9]+(\\.[0-9]+)?$',
  date: '^[0-9]{4}-[0-9]{2}-[0-9]{2}',
  url: '^https?://[^[:space:]]+$',
};
const PII_NAME = /(^|_)(email|e_mail|phone|mobile|aadhaar|aadhar|pan|gstin|ssn|passport|dob|birth|address|salary|first_name|last_name|full_name|card|iban|account_no|password|secret|token)(_|$)/i;

const kindOf = (value) => {
  const masked = maskText(value);
  if (masked === String(value)) return undefined;
  if (/XXXX XXXX/.test(masked)) return 'Aadhaar';
  return masked.match(/\[(email|card|SSN|SIN|PAN|GSTIN|phone|secret|private key) hidden/)?.[1];
};

export async function likelyRelationships(schema) {
  return rows(`
    WITH pk AS (
      SELECT i.indrelid, a.attname, a.atttypid, c.relname, n.nspname FROM pg_index i
      JOIN pg_class c ON c.oid = i.indrelid AND c.relkind IN ('r','p') JOIN pg_namespace n ON n.oid = c.relnamespace
      JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
      WHERE i.indisprimary AND i.indnkeyatts = 1 AND n.nspname = $1)
    SELECT c.relname AS table, a.attname AS column, pk.relname AS ref_table, pk.attname AS ref_column
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = $1
    JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
    JOIN pk ON pk.atttypid = a.atttypid AND pk.indrelid <> c.oid
      AND lower(a.attname) IN (lower(pk.relname) || '_id', lower(regexp_replace(pk.relname, 's$', '')) || '_id',
        lower(regexp_replace(pk.relname, 'ies$', 'y')) || '_id', lower(regexp_replace(pk.relname, 'es$', '')) || '_id')
    WHERE c.relkind IN ('r','p') AND NOT c.relispartition
      AND NOT EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = c.oid AND k.contype = 'f' AND a.attnum = ANY (k.conkey))
    ORDER BY 1, 2 LIMIT 200`, [schema]);
}

export function register(mcp) {
  mcp.tool(
    'profile_table',
    `Describe the data in a table: empty values, distinct values, ranges, outliers, duplicate rows, badly formatted values, freshness and possible personal data. Use it to judge the quality of the data before you rely on it. `
    + `Returns a list of issues in plain words, the newest dates, and the numbers per column. It reads the first ${SCAN_LIMIT} rows it finds, and partial=true means the table may have more. It can take some seconds on a wide table. `
    + 'For the structure use describe_table, and for a few example rows use sample_rows.',
    { schema: z.string().describe('Schema name, such as "public".'), table: z.string().describe('Table name, without the schema.') },
    guarded('profile_table', async ({ schema, table }) => {
      const columns = await tableColumns(schema, table);
      const source = `(SELECT * FROM ${ident(schema)}.${ident(table)} LIMIT ${SCAN_LIMIT}) s`;
      const parts = ['count(*) AS total'];
      columns.forEach((c, i) => {
        const col = ident(c.name);
        parts.push(`count(${col}) AS n${i}`, `count(DISTINCT ${col}::text) AS d${i}`);
        if (canAverage(c)) parts.push(`avg(${col}::numeric) AS avg${i}`, `stddev_pop(${col}::numeric) AS sd${i}`);
        if (c.category === 'N' || c.category === 'D') parts.push(`min(${col})::text AS lo${i}`, `max(${col})::text AS hi${i}`);
        if (c.category === 'S') {
          parts.push(`count(*) FILTER (WHERE btrim(${col}::text) = '') AS e${i}`);
          for (const [f, re] of Object.entries(FORMATS)) parts.push(`count(*) FILTER (WHERE ${col}::text ~ '${re}') AS f_${f}${i}`);
        }
      });
      // PostgreSQL allows 1664 result columns, so wide tables are read in slices.
      const s = {};
      for (let i = 0; i < parts.length; i += 1000) Object.assign(s, (await rows(`SELECT ${parts.slice(i, i + 1000).join(', ')} FROM ${source}`))[0]);
      const total = Number(s.total);
      const sample = await rows(`SELECT * FROM ${source} LIMIT 200`);

      const issues = [];
      const result = [];
      for (const [i, c] of columns.entries()) {
        const filled = Number(s[`n${i}`]);
        const out = { name: c.name, type: c.type, empty_percent: total ? Math.round((1 - filled / total) * 1000) / 10 : 0, distinct: Number(s[`d${i}`]) };
        if (s[`lo${i}`] != null) Object.assign(out, { min: s[`lo${i}`], max: s[`hi${i}`] });
        if (total && !filled) issues.push(`${c.name} is always empty`);
        else if (total > 1 && out.distinct === 1 && filled === total) issues.push(`${c.name} has the same value in every row`);
        if (Number(s[`e${i}`] || 0) > 0) issues.push(`${c.name} contains ${s[`e${i}`]} blank strings`);
        if (canAverage(c) && !c.primary_key && Number(s[`sd${i}`]) > 0) {
          out.average = Number(Number(s[`avg${i}`]).toPrecision(6));
          const [{ n }] = await rows(`SELECT count(*) AS n FROM ${source} WHERE abs(${ident(c.name)}::numeric - $1::numeric) > 5 * $2::numeric`, [s[`avg${i}`], s[`sd${i}`]]);
          if (Number(n)) issues.push(`${c.name} has ${n} values more than 5 standard deviations from the average`);
        }
        if (c.category === 'S' && filled >= 20) {
          for (const f of Object.keys(FORMATS)) {
            const match = Number(s[`f_${f}${i}`]);
            if (match >= filled * 0.9) {
              out.looks_like = f;
              if (match < filled) issues.push(`${c.name} looks like ${f}, but ${filled - match} values do not match`);
              break;
            }
          }
        }
        const kinds = new Set(sample.map((r) => r[c.name]).filter((v) => typeof v === 'string' || typeof v === 'number').map(kindOf).filter(Boolean));
        if (kinds.size) out.personal_data = [...kinds];
        result.push(out);
      }
      const free = columns.filter((c) => !c.primary_key);
      if (free.length && free.length < columns.length) {
        const [{ n }] = await rows(`SELECT coalesce(sum(c - 1), 0) AS n FROM (SELECT count(*) AS c FROM ${source} GROUP BY ${free.map((c) => `${ident(c.name)}::text`).join(', ')} HAVING count(*) > 1) x`);
        if (Number(n)) issues.push(`${n} rows repeat another row in everything except the primary key`);
      }
      const newest = columns.map((c, i) => (c.category === 'D' && /creat|updat|modif|_at$|time|date/i.test(c.name) ? { column: c.name, value: s[`hi${i}`] } : null)).filter((x) => x?.value);
      return ok({ rows_read: total, partial: total === SCAN_LIMIT, issues, newest, columns: result });
    }),
  );

  mcp.tool(
    'find_personal_data',
    'Find columns that probably hold personal data or secrets, such as emails, phone numbers and keys, in all tables of a schema. Use it before you share data or give an AI access: agent_role_sql can then hide those columns. '
    + 'It looks at column names and at 200 rows per table, for up to 300 tables. It returns the table, the column and the reason, never the values. '
    + 'It can miss data and can be wrong, so review the result. Tables that the role cannot read are not checked. For the quality of one table, use profile_table.',
    { schema: z.string().describe('Schema name, such as "public".') },
    guarded('find_personal_data', async ({ schema }) => {
      const tables = await rows(`SELECT c.relname AS name FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = $1 AND c.relkind IN ('r','p','m') AND NOT c.relispartition AND has_table_privilege(c.oid, 'SELECT') ORDER BY 1 LIMIT 300`, [schema]);
      const found = [];
      for (const t of tables) {
        const sample = await rows(`SELECT * FROM ${ident(schema)}.${ident(t.name)} LIMIT 200`);
        for (const c of await tableColumns(schema, t.name)) {
          const values = sample.map((r) => r[c.name]).filter((v) => v !== null && v !== undefined);
          const counts = {};
          for (const v of values) {
            const k = kindOf(typeof v === 'object' ? JSON.stringify(v) : v);
            if (k) counts[k] = (counts[k] || 0) + 1;
          }
          const byName = PII_NAME.test(c.name.replace(/([a-z])([A-Z])/g, '$1_$2'));
          if (byName || Object.keys(counts).length) {
            found.push({ table: t.name, column: c.name, reason: [byName && 'column name', ...Object.entries(counts).map(([k, n]) => `${k} in ${n} of ${values.length} sampled values`)].filter(Boolean) });
          }
        }
      }
      return ok({ tables_checked: tables.length, columns: found });
    }),
  );

  mcp.tool(
    'relationships',
    'Show how all the tables in a schema connect. Use it before you join tables you do not know, or to find foreign keys that someone forgot to declare. For the keys of one table, describe_table is enough. '
    + 'Returns two lists: declared foreign keys, and likely_but_not_declared, which are guesses from column names such as customer_id, so confirm them. '
    + 'check_missing=true adds the number of rows that point to nothing to each guess, or not_checked if the role may not read a table.',
    {
      schema: z.string().describe('Schema name, such as "public".'),
      diagram: z.boolean().optional().default(false).describe('Also return a Mermaid ER diagram as text in the field mermaid. Dotted lines are guesses.'),
      check_missing: z.boolean().optional().default(false).describe('Count the rows that point to nothing, for the guessed relationships only. It reads whole tables, so it is slow on large ones.'),
    },
    guarded('relationships', async ({ schema, diagram, check_missing }) => {
      const declared = await rows(`SELECT c.relname AS table, r.relname AS ref_table, k.conname AS name, pg_get_constraintdef(k.oid) AS definition
        FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid JOIN pg_class r ON r.oid = k.confrelid JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE k.contype = 'f' AND n.nspname = $1 AND k.conparentid = 0 ORDER BY 1, 2`, [schema]);
      const likely = await likelyRelationships(schema);
      if (check_missing) {
        for (const l of likely) {
          const t = `${ident(schema)}.${ident(l.table)}`;
          const p = `${ident(schema)}.${ident(l.ref_table)}`;
          try {
            [{ n: l.missing_references }] = await rows(`SELECT count(*) AS n FROM ${t} t WHERE t.${ident(l.column)} IS NOT NULL
              AND NOT EXISTS (SELECT 1 FROM ${p} p WHERE p.${ident(l.ref_column)} = t.${ident(l.column)})`);
          } catch (e) {
            l.not_checked = e.message;
          }
        }
      }
      const safe = (s) => s.replace(/\W/g, '_');
      const mermaid = diagram ? ['erDiagram',
        ...declared.map((d) => `  ${safe(d.ref_table)} ||--o{ ${safe(d.table)} : ${safe(d.name)}`),
        ...likely.map((l) => `  ${safe(l.ref_table)} ||..o{ ${safe(l.table)} : ${safe(l.column)}`)].join('\n') : undefined;
      return ok({ declared, likely_but_not_declared: likely, mermaid });
    }),
  );
}

