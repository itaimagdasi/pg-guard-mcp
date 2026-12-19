"""Fixed, server-authored catalog queries.

These run with bound parameters only; no identifier supplied by an agent is ever spliced into
the SQL text. They read ``pg_catalog`` rather than ``information_schema`` because the latter
hides columns the connected role has no privilege on, which would make column-level grants
invisible to the guard's sensitive-column detection.
"""

from __future__ import annotations

from typing import Final

RELATION_KINDS: Final = "('r', 'p', 'v', 'm', 'f')"

_KIND_LABEL: Final = """
    CASE c.relkind
        WHEN 'r' THEN 'table'
        WHEN 'p' THEN 'partitioned table'
        WHEN 'v' THEN 'view'
        WHEN 'm' THEN 'materialized view'
        WHEN 'f' THEN 'foreign table'
        ELSE c.relkind::text
    END
"""

LIST_TABLES: Final = f"""
SELECT
    c.relname::text AS name,
    {_KIND_LABEL} AS kind,
    GREATEST(c.reltuples, 0)::bigint AS estimated_rows,
    pg_total_relation_size(c.oid) AS total_bytes,
    pg_size_pretty(pg_total_relation_size(c.oid)) AS total_size,
    obj_description(c.oid, 'pg_class') AS comment
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = %(schema)s
  AND c.relkind IN {RELATION_KINDS}
ORDER BY c.relname
"""

TABLE_HEADER: Final = f"""
SELECT
    c.oid::bigint AS oid,
    c.relname::text AS name,
    {_KIND_LABEL} AS kind,
    GREATEST(c.reltuples, 0)::bigint AS estimated_rows
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = %(schema)s
  AND c.relname = %(table)s
  AND c.relkind IN {RELATION_KINDS}
"""

TABLE_COLUMNS: Final = """
SELECT
    a.attname::text AS name,
    format_type(a.atttypid, a.atttypmod) AS data_type,
    NOT a.attnotnull AS nullable,
    pg_get_expr(d.adbin, d.adrelid) AS default,
    col_description(a.attrelid, a.attnum) AS comment
FROM pg_attribute a
LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
WHERE a.attrelid = %(oid)s::oid
  AND a.attnum > 0
  AND NOT a.attisdropped
ORDER BY a.attnum
"""

TABLE_PRIMARY_KEY: Final = """
SELECT a.attname::text AS name
FROM pg_index i
CROSS JOIN LATERAL unnest(string_to_array(i.indkey::text, ' ')::int2[])
    WITH ORDINALITY AS k(attnum, ord)
JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
WHERE i.indrelid = %(oid)s::oid
  AND i.indisprimary
ORDER BY k.ord
"""

_FK_COLUMNS: Final = """
    ARRAY(
        SELECT a.attname::text
        FROM unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord)
        JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum
        ORDER BY k.ord
    ) AS columns,
    ARRAY(
        SELECT a.attname::text
        FROM unnest(con.confkey) WITH ORDINALITY AS k(attnum, ord)
        JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = k.attnum
        ORDER BY k.ord
    ) AS referenced_columns
"""

TABLE_FOREIGN_KEYS: Final = f"""
SELECT
    con.conname::text AS name,
    pg_get_constraintdef(con.oid) AS definition,
    CASE WHEN rn.nspname = n.nspname THEN rc.relname::text
         ELSE rn.nspname || '.' || rc.relname END AS referenced_table,
    {_FK_COLUMNS}
FROM pg_constraint con
JOIN pg_class c ON c.oid = con.conrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_class rc ON rc.oid = con.confrelid
JOIN pg_namespace rn ON rn.oid = rc.relnamespace
WHERE con.conrelid = %(oid)s::oid
  AND con.contype = 'f'
ORDER BY con.conname
"""

TABLE_INDEXES: Final = """
SELECT
    ic.relname::text AS name,
    pg_get_indexdef(i.indexrelid) AS definition,
    i.indisunique AS is_unique,
    i.indisprimary AS is_primary,
    pg_relation_size(i.indexrelid) AS size_bytes,
    s.idx_scan AS scans
FROM pg_index i
JOIN pg_class ic ON ic.oid = i.indexrelid
LEFT JOIN pg_stat_all_indexes s ON s.indexrelid = i.indexrelid
WHERE i.indrelid = %(oid)s::oid
ORDER BY i.indisprimary DESC, ic.relname
"""

SCHEMA_COLUMNS: Final = f"""
SELECT
    c.relname::text AS table_name,
    {_KIND_LABEL} AS kind,
    a.attname::text AS name,
    format_type(a.atttypid, a.atttypmod) AS data_type,
    NOT a.attnotnull AS nullable,
    EXISTS (
        SELECT 1 FROM pg_index i
        WHERE i.indrelid = c.oid AND i.indisprimary AND a.attnum = ANY (i.indkey)
    ) AS is_primary_key
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
WHERE n.nspname = %(schema)s
  AND c.relkind IN {RELATION_KINDS}
ORDER BY c.relname, a.attnum
"""

SCHEMA_FOREIGN_KEYS: Final = f"""
SELECT
    c.relname::text AS table_name,
    con.conname::text AS name,
    pg_get_constraintdef(con.oid) AS definition,
    CASE WHEN rn.nspname = n.nspname THEN rc.relname::text
         ELSE rn.nspname || '.' || rc.relname END AS referenced_table,
    {_FK_COLUMNS}
FROM pg_constraint con
JOIN pg_class c ON c.oid = con.conrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_class rc ON rc.oid = con.confrelid
JOIN pg_namespace rn ON rn.oid = rc.relnamespace
WHERE n.nspname = %(schema)s
  AND con.contype = 'f'
ORDER BY c.relname, con.conname
"""

SENSITIVE_COLUMNS: Final = f"""
SELECT
    n.nspname::text AS schema_name,
    c.relname::text AS table_name,
    a.attname::text AS column_name
FROM pg_attribute a
JOIN pg_class c ON c.oid = a.attrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE a.attnum > 0
  AND NOT a.attisdropped
  AND c.relkind IN {RELATION_KINDS}
  AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
  AND lower(a.attname) = ANY (%(names)s::text[])
"""

TABLE_STATS: Final = """
SELECT
    s.relname::text AS table_name,
    s.seq_scan,
    s.seq_tup_read,
    COALESCE(s.idx_scan, 0) AS idx_scan,
    s.n_live_tup,
    s.n_dead_tup,
    s.last_vacuum,
    s.last_autovacuum,
    s.last_analyze,
    s.last_autoanalyze,
    pg_total_relation_size(s.relid) AS total_bytes
FROM pg_stat_user_tables s
WHERE s.schemaname = %(schema)s
ORDER BY s.relname
"""

INDEX_STATS: Final = """
SELECT
    s.relname::text AS table_name,
    s.indexrelname::text AS index_name,
    s.idx_scan,
    pg_relation_size(s.indexrelid) AS size_bytes,
    i.indisunique AS is_unique,
    i.indisprimary AS is_primary,
    pg_get_indexdef(s.indexrelid) AS definition,
    i.indkey::text AS key_columns,
    i.indclass::text AS opclasses,
    pg_get_expr(i.indexprs, i.indrelid) AS expressions,
    pg_get_expr(i.indpred, i.indrelid) AS predicate,
    EXISTS (SELECT 1 FROM pg_constraint con WHERE con.conindid = s.indexrelid) AS backs_constraint
FROM pg_stat_user_indexes s
JOIN pg_index i ON i.indexrelid = s.indexrelid
WHERE s.schemaname = %(schema)s
ORDER BY s.relname, s.indexrelname
"""

MISSING_FK_INDEXES: Final = """
SELECT
    c.relname::text AS table_name,
    con.conname::text AS constraint_name,
    rc.relname::text AS referenced_table,
    GREATEST(c.reltuples, 0)::bigint AS estimated_rows,
    ARRAY(
        SELECT a.attname::text
        FROM unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord)
        JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum
        ORDER BY k.ord
    ) AS columns
FROM pg_constraint con
JOIN pg_class c ON c.oid = con.conrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_class rc ON rc.oid = con.confrelid
WHERE con.contype = 'f'
  AND n.nspname = %(schema)s
  AND NOT EXISTS (
      SELECT 1
      FROM pg_index i
      WHERE i.indrelid = con.conrelid
        AND (string_to_array(i.indkey::text, ' ')::int2[])[1:cardinality(con.conkey)]
            @> con.conkey
  )
ORDER BY c.relname, con.conname
"""

HEALTH: Final = """
SELECT
    current_database()::text AS database,
    current_user::text AS connected_as,
    current_setting('server_version') AS server_version,
    version() AS version_string,
    pg_is_in_recovery() AS in_recovery,
    current_setting('transaction_read_only') AS transaction_read_only,
    pg_database_size(current_database()) AS database_bytes,
    pg_size_pretty(pg_database_size(current_database())) AS database_size,
    (SELECT count(*) FROM pg_stat_activity WHERE datname = current_database())
        AS connections,
    current_setting('max_connections')::int AS max_connections,
    (SELECT round((blks_hit::numeric / NULLIF(blks_hit + blks_read, 0)), 4)::float8
       FROM pg_stat_database WHERE datname = current_database()) AS cache_hit_ratio,
    (SELECT round((sum(idx_blks_hit)::numeric
                   / NULLIF(sum(idx_blks_hit + idx_blks_read), 0)), 4)::float8
       FROM pg_statio_user_tables) AS index_cache_hit_ratio,
    (SELECT stats_reset FROM pg_stat_database WHERE datname = current_database())
        AS stats_reset
"""

TOP_TABLES_BY_SIZE: Final = f"""
SELECT
    n.nspname::text AS schema_name,
    c.relname::text AS name,
    GREATEST(c.reltuples, 0)::bigint AS estimated_rows,
    pg_total_relation_size(c.oid) AS total_bytes,
    pg_size_pretty(pg_total_relation_size(c.oid)) AS total_size
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN {RELATION_KINDS}
  AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
ORDER BY pg_total_relation_size(c.oid) DESC
LIMIT %(limit)s
"""
