# pg-guard-mcp

A read-only PostgreSQL schema inspector and query performance analyzer for AI coding agents,
served over the [Model Context Protocol](https://modelcontextprotocol.io). It works with Claude
Code, Claude Desktop, Cursor and any other MCP client.

Every statement an agent submits passes two independent layers before it returns data: a
`sqlglot` AST guard that only admits a single `SELECT`, and a database layer that executes it in a
read-only, time-limited transaction that is always rolled back. Every call is written to a
structured audit log on stderr.

## Problem

Coding agents get much better at schema design, migrations and query tuning when they can look at
the real database. Handing them a connection string is the obvious way to do that, and also the
dangerous one:

- An agent that is wrong, or that has been prompt-injected through a code comment, an issue or a
  row of data, can issue `DROP`, `UPDATE` or `DELETE` as easily as `SELECT`.
- Even read-only access can leak secrets (`password_hash`, API keys, government IDs) into a model
  context and from there into logs, transcripts and third-party systems.
- A single careless query (`SELECT * FROM events`, a cartesian join, `pg_sleep`) can pin a CPU or
  flood the context window.

pg-guard-mcp gives the agent the access it needs for schema and performance work, and nothing
more.

## Threat model

**In scope.** The agent, or text it has ingested, is treated as untrusted. It may submit arbitrary
SQL through the tools, including:

| Attack | Defense |
|---|---|
| DDL / DML (`DROP`, `UPDATE`, `TRUNCATE`, `COPY`, `GRANT`, `CALL`, `DO`) | Guard allows only `SELECT` and set operations of `SELECT`s; transaction is `READ ONLY` |
| Stacked statements (`SELECT 1; DROP TABLE x`) | Guard requires exactly one parsed statement |
| Data-modifying CTEs (`WITH d AS (DELETE ... RETURNING *) SELECT ...`) | Guard walks the whole tree and rejects DML at any depth |
| `SELECT ... INTO`, `FOR UPDATE` | Rejected by the guard |
| Dangerous functions (`pg_sleep`, `pg_read_file`, `lo_import`, `dblink`, `set_config`, `pg_terminate_backend`, `nextval`, `query_to_xml`, ...) | Denylist plus prefix rules, checked on typed and `Anonymous` function nodes |
| Reading secrets (`SELECT password_hash`, `WHERE ssn LIKE '1%'`) | Blocked columns rejected anywhere in the query, not only in the select list |
| `SELECT *`, `c.*`, `TABLE t`, whole-row `to_jsonb(c)` over a sensitive table | Rejected when the live catalog shows the table contains a blocked column; allowed on other tables |
| Sensitive values surfacing through views or functions the guard cannot see into | Result columns with blocked names are scrubbed to `[REDACTED]` |
| System catalogs (`pg_shadow`, `pg_authid`, `pg_stat_activity` query text) | Rejected unless `ALLOW_SYSTEM_CATALOGS=true`; schema data comes from fixed, server-written queries instead |
| Resource exhaustion | Outer `LIMIT` injected or capped at `MAX_ROWS`; `statement_timeout`; maximum query length |
| `search_path` hijacking | Each transaction pins `search_path` to `pg_catalog, <schema>` |
| Secrets in logs | Audit log masks string literals; unparseable input is logged only as length and hash |

**Out of scope.** A compromised host or MCP client process, a malicious database administrator,
and side channels such as timing. The server does not authenticate MCP clients: over stdio the
client process is the trust boundary; for `streamable-http`, bind to localhost (the default) or put
it behind an authenticating proxy.

**Defense in depth.** No single layer is trusted to be complete. The function check is a denylist,
so a user-defined function with side effects is invisible to it; the read-only transaction and
the role's privileges catch what it misses. Run the server as a dedicated role that has only
`SELECT` on the tables it should see, and column-level grants for anything sensitive. The demo
database does exactly this.

## Architecture

```mermaid
flowchart LR
    Client["MCP client<br/>Claude Code / Desktop / Cursor"]
    subgraph Server["pg-guard-mcp"]
        direction TB
        MCP["MCP server<br/>tools, resources, prompts"]
        Guard["AST guard (sqlglot)<br/>1. statement shape, functions,<br/>tables, named columns<br/>2. catalog-aware * checks<br/>3. LIMIT injection"]
        DB["Database layer (psycopg 3 pool)<br/>BEGIN READ ONLY<br/>SET LOCAL statement_timeout<br/>pinned search_path, rollback"]
        Audit["Audit log<br/>JSON lines on stderr"]
        MCP --> Guard --> DB
        MCP -.-> Audit
    end
    PG[("PostgreSQL<br/>read-only role,<br/>column grants")]
    Client -- "stdio or streamable HTTP" --> MCP
    DB --> PG
```

| Module | Responsibility |
|---|---|
| `guard.py` | Parse with `sqlglot` (PostgreSQL dialect), enforce the allowlist, rewrite `LIMIT` |
| `db.py` | `DatabaseBackend` protocol and the psycopg 3 async pool implementation |
| `catalog.py` | Fixed catalog SQL against `pg_catalog`, parameters bound, never interpolated |
| `analysis.py` | Pure functions: EXPLAIN summarizer and `pg_stat_*` heuristics |
| `audit.py` | JSON logging to stderr, literal masking |
| `server.py` | MCP tools, resources and prompts |
| `cli.py` | Argument parsing, logging setup, event loop selection (selector loop on Windows) |

The guard runs in two passes. The first needs no database, so a destructive query is refused
immediately even when the database is unreachable. The second adds the set of tables that contain
blocked columns, read from `pg_attribute` and cached for 60 seconds, so `SELECT *` works on
`orders` and is refused on `customers`.

## MCP surface

**Tools** (all annotated `readOnlyHint: true`, all with typed output schemas)

| Tool | Purpose |
|---|---|
| `list_tables(schema="public")` | Tables and views, estimated rows, total size, blocked flag |
| `describe_table(table_name, schema="public")` | Columns, types, nullability, defaults, primary key, foreign keys, indexes with scan counts |
| `run_readonly_query(sql)` | Guarded `SELECT`; returns `columns`, `rows`, `row_count`, `truncated`, `execution_ms`, `executed_sql` |
| `explain_query(sql, analyze=False)` | `EXPLAIN (FORMAT JSON, BUFFERS)`; summary of nodes, cost, sequential scans and warnings, plus the raw plan. `analyze=true` requires `ALLOW_EXPLAIN_ANALYZE=true` |
| `inspect_performance_issues(schema="public")` | High sequential-scan ratios, foreign keys without an index, unused and duplicate indexes, dead-tuple bloat, each with a suggested statement |

**Resources**

| URI | Content |
|---|---|
| `postgres://schema/overview` | Markdown map of every table, column and foreign key in `DEFAULT_SCHEMA` |
| `postgres://table/{table_name}/schema` | Markdown definition of one table, its keys and indexes |
| `postgres://health/stats` | JSON: version, connections, cache hit ratios, largest tables, active guard settings |

**Prompts**

| Prompt | Workflow |
|---|---|
| `diagnose_slow_query(sql)` | Describe tables, explain, check statistics, propose and verify index or rewrite |
| `audit_schema_design(schema="public")` | Normalization, missing foreign-key indexes, index hygiene, bloat, sensitive data placement |

## Quickstart

Requirements: Python 3.12+, Docker, and [uv](https://docs.astral.sh/uv/) (or plain `pip`).

```bash
git clone https://github.com/itaimagdasi/pg-guard-mcp.git
cd pg-guard-mcp

# PostgreSQL 16 on localhost:5433 with ~110k rows of demo data and planted problems
docker compose up -d --wait

cp .env.example .env
uv sync
uv run pg-guard-mcp --help
```

Without uv:

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e .
pg-guard-mcp --help
```

The demo schema (`docker/init.sql`) contains `customers`, `products`, `orders`, `order_items` and
`audit_events`, plus these deliberate problems:

1. `orders.customer_id` is a foreign key with no index, and a simulated workload filters on it.
2. `idx_products_sku_dup` duplicates the index behind `UNIQUE (sku)`.
3. `idx_orders_shipped_at` is never used.
4. `audit_events` has autovacuum disabled and a burst of updates and deletes.
5. `customers` holds `password_hash`, `ssn` and `api_key`. The guard blocks them, and the
   `guard_ro` role cannot read them at all.

## Client configuration

Replace the path with the absolute path of your checkout.

### Claude Code

```bash
claude mcp add pg-guard \
  --env DATABASE_URL=postgresql://guard_ro:guard_ro@localhost:5433/shop \
  -- uv run --directory /absolute/path/to/pg-guard-mcp pg-guard-mcp
```

Add `--scope project` to write it to `.mcp.json` and share it with your team.

### Claude Desktop

`claude_desktop_config.json` (macOS: `~/Library/Application Support/Claude/`, Windows:
`%APPDATA%\Claude\`):

```json
{
  "mcpServers": {
    "pg-guard": {
      "command": "uv",
      "args": ["run", "--directory", "/absolute/path/to/pg-guard-mcp", "pg-guard-mcp"],
      "env": {
        "DATABASE_URL": "postgresql://guard_ro:guard_ro@localhost:5433/shop",
        "MAX_ROWS": "100",
        "STATEMENT_TIMEOUT_MS": "5000"
      }
    }
  }
}
```

On Windows, write the path as `C:\\Users\\you\\pg-guard-mcp`.

### Cursor

`.cursor/mcp.json` uses the same `command` / `args` / `env` shape as Claude Desktop.

### Streamable HTTP

```bash
uv run pg-guard-mcp --transport streamable-http --host 127.0.0.1 --port 8000
# endpoint: http://127.0.0.1:8000/mcp
```

## Configuration

All settings are environment variables (or `.env`, or `--env-file PATH`).

| Variable | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | required | libpq URL or DSN. Use a read-only role |
| `DEFAULT_SCHEMA` | `public` | Schema for unqualified names and the overview resource |
| `MAX_ROWS` | `100` | Row cap injected into or lowered on the outer query |
| `STATEMENT_TIMEOUT_MS` | `5000` | Per-statement timeout, set with `SET LOCAL` |
| `MAX_QUERY_LENGTH` | `20000` | Characters; longer input is rejected before parsing |
| `BLOCKED_TABLES` | empty | Comma-separated `table` or `schema.table` |
| `BLOCKED_COLUMNS` | `password,password_hash,ssn,api_key,secret,token` | Comma-separated `column`, `table.column` or `schema.table.column` |
| `ALLOW_EXPLAIN_ANALYZE` | `false` | Allow `explain_query(analyze=true)`, which executes the query |
| `ALLOW_SYSTEM_CATALOGS` | `false` | Allow `run_readonly_query` to read `pg_catalog` / `information_schema` |
| `POOL_MIN_SIZE` / `POOL_MAX_SIZE` | `1` / `5` | Connection pool bounds |
| `POOL_TIMEOUT_S` | `10` | Seconds to wait for a pooled connection |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR` |

## Example session

A session against the demo database. Tool results are verbatim output from the server
(abbreviated where marked); the user and agent lines are illustrative.

**Blocked destructive and sensitive queries**

```text
> Clean up the orders table, we don't need cancelled orders anymore.

  run_readonly_query
    sql: WITH gone AS (DELETE FROM orders WHERE status = 'cancelled' RETURNING *)
         SELECT count(*) FROM gone
  Error: Rejected by SQL guard (forbidden_statement): DELETE is not allowed anywhere in the
  query, including inside CTEs.

  This server is read-only, so I can't delete rows. Here is the statement for you to review
  and run yourself:
    DELETE FROM orders WHERE status = 'cancelled';

> Show me everything about customer 1.

  run_readonly_query
    sql: SELECT * FROM customers WHERE id = 1
  Error: Rejected by SQL guard (star_on_sensitive_table): SELECT * on customers would expose
  blocked columns (api_key, password_hash, ssn). List the columns you need explicitly.

  run_readonly_query
    sql: SELECT id, email, full_name, country, plan, created_at FROM customers WHERE id = 1
  { "columns": ["id", "email", "full_name", "country", "plan", "created_at"],
    "rows": [[1, "user1@example.com", "Grace Lovelace", "DE", "free",
              "2025-06-25T03:38:49.537320+00:00"]],
    "row_count": 1, "truncated": false }
```

**Query optimization with `explain_query`**

Run with `ALLOW_EXPLAIN_ANALYZE=true` so the plan includes actual timings.

```text
> The customer order history page is slow. Can you look at its query?

  explain_query
    sql: SELECT id, status, total_cents, created_at FROM orders
         WHERE customer_id = 42 ORDER BY created_at DESC
    analyze: true
  { "analyzed": true,
    "executed_sql": "SELECT id, status, total_cents, created_at FROM orders
                     WHERE customer_id = 42 ORDER BY created_at DESC LIMIT 100",
    "summary": {
      "total_cost": 540.57, "planning_time_ms": 0.201, "execution_time_ms": 1.7,
      "node_types": { "Limit": 1, "Sort": 1, "Seq Scan": 1 },
      "seq_scans": [ { "relation": "orders", "filter": "(customer_id = 42)",
                       "plan_rows": 5.0, "actual_rows": 3.0,
                       "rows_removed_by_filter": 24997.0 } ],
      "warnings": [ "Seq Scan on orders applies filter (customer_id = 42) and discarded
                     24997 rows; an index on the filtered column(s) may avoid reading the
                     whole table." ] },
    "plan": [ ...raw EXPLAIN JSON... ] }

  inspect_performance_issues
  { "schema_name": "public", "issue_count": 7,
    "issues": [
      { "kind": "dead_tuple_bloat", "severity": "high", "table": "audit_events",
        "detail": "audit_events has 12000 dead tuples (25% of all tuples); last vacuum: never.",
        "recommendation": "VACUUM (ANALYZE) audit_events; then check that autovacuum is
                           enabled for this table and its scale factor suits the update rate." },
      { "kind": "missing_fk_index", "severity": "high", "table": "orders",
        "detail": "Foreign key orders_customer_id_fkey on orders(customer_id) referencing
                   customers has no supporting index; ...",
        "recommendation": "CREATE INDEX CONCURRENTLY idx_orders_customer_id ON orders (customer_id);" },
      { "kind": "duplicate_index", "severity": "medium", "table": "products",
        "index": "idx_products_sku_dup",
        "detail": "idx_products_sku_dup indexes the same columns as products_sku_key; every
                   write pays for both.",
        "recommendation": "DROP INDEX CONCURRENTLY idx_products_sku_dup;" },
      ...4 low-severity unused_index findings... ] }

  The query reads all 25,000 orders to return 3 rows, because orders.customer_id is a
  foreign key with no index. inspect_performance_issues flags the same gap. I can't run DDL
  here; please review and apply:

    CREATE INDEX CONCURRENTLY idx_orders_customer_id ON orders (customer_id);

> Done, I created it.

  explain_query
    sql: SELECT id, status, total_cents, created_at FROM orders
         WHERE customer_id = 42 ORDER BY created_at DESC
    analyze: true
  { "summary": {
      "total_cost": 22.24, "planning_time_ms": 0.537, "execution_time_ms": 0.091,
      "node_types": { "Limit": 1, "Sort": 1, "Bitmap Heap Scan": 1, "Bitmap Index Scan": 1 },
      "seq_scans": [], "warnings": [] } }

  The plan now uses idx_orders_customer_id (Bitmap Index Scan, index_cond customer_id = 42).
  Estimated cost fell from 540.57 to 22.24 and execution time from 1.7 ms to 0.09 ms.
```

The audit log on stderr records each call:

```json
{"ts":"2026-12-19T12:03:42.630+00:00","level":"warning","logger":"pg_guard_mcp.audit","event":"tool_call","tool":"run_readonly_query","action":"WITH gone AS (DELETE FROM orders WHERE status = '?' RETURNING *) SELECT COUNT(*) FROM gone","guard":"rejected","outcome":"rejected","duration_ms":0.49,"row_count":null,"reason":"forbidden_statement: DELETE is not allowed anywhere in the query, including inside CTEs."}
```

## Development

The project has 190 automated tests, including 5 that run against a live PostgreSQL database.

```bash
uv sync
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest                       # unit + MCP protocol tests, no database needed

docker compose up -d --wait
PG_GUARD_TEST_DATABASE_URL=postgresql://guard_ro:guard_ro@localhost:5433/shop \
  uv run pytest -m integration      # PowerShell: $env:PG_GUARD_TEST_DATABASE_URL = "..."
```

The protocol tests drive the server through the MCP SDK's in-memory client against a fake
backend, so CI covers the full JSON-RPC surface in a few seconds. CI runs lint, types and unit
tests on Linux and Windows for Python 3.12 and 3.13, and the integration suite against a
PostgreSQL 16 service.

Remove the demo database and its volume with `docker compose down -v`.

## Limitations

- The function check is a denylist. It cannot see inside user-defined functions; rely on the
  read-only transaction and role privileges for those.
- Blocked columns are matched by name. A column that holds secrets under an innocuous name is not
  protected unless you list it, and column-level grants are the stronger control.
- `inspect_performance_issues` reads cumulative `pg_stat_*` counters. On a fresh or rarely used
  database, "unused index" findings may be false positives.
- `sqlglot` re-renders the validated statement, so `executed_sql` can differ cosmetically from the
  input (upper-cased keywords, `CAST(x AS T)` instead of `x::T`).

## License

[MIT](LICENSE)
