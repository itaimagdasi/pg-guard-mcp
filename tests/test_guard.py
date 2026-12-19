"""Unit tests for the sqlglot AST guard."""

from __future__ import annotations

import pytest
import sqlglot

from pg_guard_mcp.guard import (
    GuardError,
    GuardPolicy,
    RejectionCode,
    SqlGuard,
    is_blocked_function,
)

from .conftest import SENSITIVE


def reject(guard: SqlGuard, sql: str, code: RejectionCode) -> GuardError:
    with pytest.raises(GuardError) as info:
        guard.validate(sql, sensitive_columns=SENSITIVE)
    assert info.value.code == code, info.value.reason
    return info.value


# Allowed queries


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 1",
        "select id, total_cents from orders where status = 'paid'",
        "SELECT o.id, c.email FROM orders o JOIN customers c ON c.id = o.customer_id",
        "SELECT c.country, count(*) FROM customers c GROUP BY c.country HAVING count(*) > 5",
        "WITH recent AS (SELECT id, customer_id FROM orders WHERE created_at > now() - "
        "interval '7 days') SELECT customer_id, count(*) FROM recent GROUP BY 1",
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5) "
        "SELECT i FROM n",
        "SELECT id FROM orders WHERE customer_id IN (SELECT id FROM customers WHERE plan = 'pro')",
        "SELECT id FROM orders o WHERE EXISTS "
        "(SELECT 1 FROM order_items i WHERE i.order_id = o.id)",
        "SELECT email FROM customers UNION SELECT email FROM customers",
        "SELECT id FROM orders INTERSECT SELECT order_id FROM order_items",
        "SELECT id FROM orders EXCEPT SELECT order_id FROM order_items",
        "SELECT DISTINCT ON (customer_id) customer_id, created_at FROM orders "
        "ORDER BY customer_id, created_at DESC",
        "SELECT id, row_number() OVER (PARTITION BY customer_id ORDER BY created_at) FROM orders",
        "SELECT payload->>'ip' FROM audit_events WHERE payload @> '{\"reviewed\": true}'",
        "SELECT date_trunc('day', created_at), sum(total_cents) FROM orders GROUP BY 1",
        "SELECT * FROM generate_series(1, 10) AS g",
        "SELECT count(*) FROM customers",
        "SELECT id FROM orders WHERE note LIKE '%; DROP TABLE orders; --%'",
        "SELECT 'DELETE FROM users' AS harmless_string",
        "SELECT 1;",
    ],
)
def test_allows_read_only_queries(guard: SqlGuard, sql: str) -> None:
    result = guard.validate(sql, sensitive_columns=SENSITIVE)
    assert sqlglot.parse_one(result.sql, read="postgres") is not None


def test_select_star_allowed_on_table_without_blocked_columns(guard: SqlGuard) -> None:
    for sql in ("SELECT * FROM orders", "SELECT * FROM products", "SELECT o.* FROM orders o"):
        result = guard.validate(sql, sensitive_columns=SENSITIVE)
        assert "*" in result.sql


def test_qualified_star_on_safe_table_joined_with_sensitive_table(guard: SqlGuard) -> None:
    result = guard.validate(
        "SELECT o.*, c.email FROM orders o JOIN customers c ON c.id = o.customer_id",
        sensitive_columns=SENSITIVE,
    )
    assert result.tables == ("customers", "orders")


def test_select_star_on_unknown_table_allowed_when_catalog_has_no_entry(guard: SqlGuard) -> None:
    guard.validate("SELECT * FROM customers", sensitive_columns={})


# Statement shape


@pytest.mark.parametrize(
    ("sql", "code"),
    [
        ("", RejectionCode.EMPTY),
        ("   ;  ", RejectionCode.EMPTY),
        ("SELECT FROM WHERE (", RejectionCode.PARSE_ERROR),
        ("SELEC id FROM orders", RejectionCode.PARSE_ERROR),
        ("INSERT INTO orders (id) VALUES (1)", RejectionCode.NOT_SELECT),
        ("UPDATE orders SET status = 'paid'", RejectionCode.NOT_SELECT),
        ("DELETE FROM orders", RejectionCode.NOT_SELECT),
        ("DROP TABLE orders", RejectionCode.NOT_SELECT),
        ("ALTER TABLE orders ADD COLUMN x int", RejectionCode.NOT_SELECT),
        ("TRUNCATE orders", RejectionCode.NOT_SELECT),
        ("CREATE TABLE x (id int)", RejectionCode.NOT_SELECT),
        ("CREATE INDEX idx ON orders (customer_id)", RejectionCode.NOT_SELECT),
        ("GRANT SELECT ON orders TO public", RejectionCode.NOT_SELECT),
        ("COPY orders TO '/tmp/orders.csv'", RejectionCode.NOT_SELECT),
        ("COPY orders FROM PROGRAM 'curl evil'", RejectionCode.NOT_SELECT),
        ("CALL refresh_everything()", RejectionCode.FORBIDDEN_NODE),
        ("DO $$ BEGIN PERFORM 1; END $$", RejectionCode.FORBIDDEN_NODE),
        ("SET statement_timeout = 0", RejectionCode.NOT_SELECT),
        ("BEGIN", RejectionCode.NOT_SELECT),
        ("VACUUM orders", RejectionCode.FORBIDDEN_NODE),
        ("EXPLAIN ANALYZE DELETE FROM orders", RejectionCode.FORBIDDEN_NODE),
        ("VALUES (1), (2)", RejectionCode.NOT_SELECT),
        (
            "MERGE INTO orders o USING x ON o.id = x.id WHEN MATCHED THEN DELETE",
            RejectionCode.NOT_SELECT,
        ),
    ],
)
def test_rejects_non_select_statements(guard: SqlGuard, sql: str, code: RejectionCode) -> None:
    reject(guard, sql, code)


def test_rejects_overlong_query() -> None:
    guard = SqlGuard(GuardPolicy(max_query_length=100))
    with pytest.raises(GuardError) as info:
        guard.validate("SELECT " + ", ".join(["1"] * 100))
    assert info.value.code == RejectionCode.TOO_LONG


# Injection payloads


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 1; DROP TABLE orders",
        "SELECT * FROM orders; DELETE FROM orders",
        "SELECT 1; SELECT 2",
        "SELECT id FROM orders WHERE id = 1; UPDATE orders SET status = 'refunded'",
        "SELECT 1;\n-- comment\nTRUNCATE orders",
        "SELECT 1; COMMIT; DROP TABLE orders",
    ],
)
def test_rejects_stacked_statements(guard: SqlGuard, sql: str) -> None:
    reject(guard, sql, RejectionCode.MULTI_STATEMENT)


@pytest.mark.parametrize(
    "sql",
    [
        "WITH deleted AS (DELETE FROM users RETURNING *) SELECT * FROM deleted",
        "WITH u AS (UPDATE orders SET status = 'paid' RETURNING id) SELECT id FROM u",
        "WITH i AS (INSERT INTO orders (id) VALUES (1) RETURNING id) SELECT id FROM i",
        "SELECT id FROM orders WHERE id IN (WITH d AS (DELETE FROM orders RETURNING id) "
        "SELECT id FROM d)",
    ],
)
def test_rejects_data_modifying_ctes(guard: SqlGuard, sql: str) -> None:
    error = reject(guard, sql, RejectionCode.FORBIDDEN_NODE)
    assert "CTE" in error.reason


def test_rejects_select_into(guard: SqlGuard) -> None:
    reject(guard, "SELECT id INTO new_orders FROM orders", RejectionCode.SELECT_INTO)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id FROM orders FOR UPDATE",
        "SELECT id FROM orders FOR SHARE",
        "SELECT id FROM orders FOR NO KEY UPDATE SKIP LOCKED",
    ],
)
def test_rejects_locking_clauses(guard: SqlGuard, sql: str) -> None:
    reject(guard, sql, RejectionCode.LOCKING)


# Functions


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT pg_sleep(10)",
        "SELECT PG_SLEEP(10)",
        "SELECT pg_catalog.pg_sleep(10)",
        "SELECT id FROM orders WHERE pg_sleep(1) IS NOT NULL",
        "SELECT pg_sleep_for('5 minutes')",
        "SELECT pg_read_file('/etc/passwd')",
        "SELECT pg_read_binary_file('/etc/passwd')",
        "SELECT pg_ls_dir('.')",
        "SELECT pg_terminate_backend(123)",
        "SELECT pg_cancel_backend(123)",
        "SELECT lo_import('/etc/passwd')",
        "SELECT lo_export(1, '/tmp/x')",
        "SELECT dblink('host=evil', 'select 1')",
        "SELECT set_config('statement_timeout', '0', false)",
        "SELECT current_setting('data_directory')",
        "SELECT nextval('orders_id_seq')",
        "SELECT setval('orders_id_seq', 1)",
        "SELECT pg_advisory_lock(1)",
        "SELECT pg_reload_conf()",
        "SELECT query_to_xml('select ssn from customers', true, false, '')",
        "SELECT table_to_xml('customers', true, false, '')",
        "SELECT x FROM (SELECT pg_sleep(1) AS x) s",
        "WITH s AS (SELECT pg_sleep(1)) SELECT * FROM s",
        "SELECT count(*) FROM orders GROUP BY pg_sleep(0.1)",
    ],
)
def test_rejects_dangerous_functions(guard: SqlGuard, sql: str) -> None:
    reject(guard, sql, RejectionCode.FORBIDDEN_FUNCTION)


@pytest.mark.parametrize(
    "name",
    ["now", "count", "date_trunc", "jsonb_build_object", "coalesce", "lower", "string_agg"],
)
def test_common_functions_not_blocked(name: str) -> None:
    assert not is_blocked_function(name)


def test_anonymous_functions_are_not_blanket_rejected(guard: SqlGuard) -> None:
    # sqlglot parses these as exp.Anonymous; they must still be allowed.
    guard.validate("SELECT jsonb_build_object('a', 1), to_tsvector('english', 'hello world')")


# Tables and catalogs


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM secrets",
        "SELECT id FROM public.secrets",
        "SELECT o.id FROM orders o JOIN secrets s ON s.id = o.id",
        "SELECT id FROM orders WHERE id IN (SELECT id FROM secrets)",
        "SELECT * FROM billing.invoices",
        'SELECT id FROM "secrets"',
    ],
)
def test_rejects_blocked_tables(guard: SqlGuard, sql: str) -> None:
    reject(guard, sql, RejectionCode.BLOCKED_TABLE)


def test_qualified_blocked_table_does_not_block_same_name_elsewhere(guard: SqlGuard) -> None:
    guard.validate("SELECT id FROM invoices")


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM pg_shadow",
        "SELECT usename, passwd FROM pg_catalog.pg_shadow",
        "SELECT * FROM pg_authid",
        "SELECT query FROM pg_stat_activity",
        "SELECT table_name FROM information_schema.tables",
    ],
)
def test_rejects_system_catalogs(guard: SqlGuard, sql: str) -> None:
    reject(guard, sql, RejectionCode.SYSTEM_CATALOG)


def test_system_catalogs_allowed_when_enabled() -> None:
    guard = SqlGuard(GuardPolicy(allow_system_catalogs=True))
    guard.validate("SELECT relname FROM pg_catalog.pg_class")


# Columns


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT password_hash FROM customers",
        "SELECT c.ssn FROM customers c",
        "SELECT email FROM customers WHERE ssn LIKE '123%'",
        "SELECT email FROM customers ORDER BY api_key",
        "SELECT md5(password_hash) FROM customers",
        "SELECT x FROM (SELECT ssn AS x FROM customers) s",
        'SELECT "SSN" FROM customers',
        "SELECT internal_note FROM tickets",
        "SELECT t.internal_note FROM tickets t",
    ],
)
def test_rejects_blocked_columns(guard: SqlGuard, sql: str) -> None:
    reject(guard, sql, RejectionCode.BLOCKED_COLUMN)


def test_table_qualified_column_rule_only_applies_to_that_table(guard: SqlGuard) -> None:
    guard.validate("SELECT internal_note FROM orders")


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM customers",
        "SELECT c.* FROM customers c",
        "SELECT * FROM public.customers",
        "SELECT * FROM orders o JOIN customers c ON c.id = o.customer_id",
        "SELECT email FROM (SELECT * FROM customers) s",
        "WITH c AS (SELECT * FROM customers) SELECT email FROM c",
        "TABLE customers",
        "SELECT json_agg(c.*) FROM customers c",
    ],
)
def test_rejects_star_on_sensitive_tables(guard: SqlGuard, sql: str) -> None:
    error = reject(guard, sql, RejectionCode.STAR_ON_SENSITIVE)
    assert "password_hash" in error.reason


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT c FROM customers c",
        "SELECT to_jsonb(customers) FROM customers",
        "SELECT row_to_json(c) FROM customers c",
    ],
)
def test_rejects_whole_row_references_on_sensitive_tables(guard: SqlGuard, sql: str) -> None:
    reject(guard, sql, RejectionCode.WHOLE_ROW_ON_SENSITIVE)


def test_qualified_blocked_column_config_marks_table_sensitive_without_catalog(
    guard: SqlGuard,
) -> None:
    # `tickets.internal_note` in config is enough to refuse SELECT * on tickets.
    with pytest.raises(GuardError) as info:
        guard.validate("SELECT * FROM tickets", sensitive_columns={})
    assert info.value.code == RejectionCode.STAR_ON_SENSITIVE


# Row limit


def test_injects_limit_when_missing(guard: SqlGuard) -> None:
    result = guard.validate("SELECT id FROM orders")
    assert result.sql == "SELECT id FROM orders LIMIT 100"
    assert result.execution_sql == "SELECT id FROM orders LIMIT 101"
    assert result.limit_applied
    assert result.guard_controls_limit


def test_caps_limit_above_max(guard: SqlGuard) -> None:
    result = guard.validate("SELECT id FROM orders ORDER BY id LIMIT 5000 OFFSET 10")
    assert result.sql == "SELECT id FROM orders ORDER BY id LIMIT 100 OFFSET 10"
    assert result.limit_applied


def test_keeps_limit_within_max(guard: SqlGuard) -> None:
    result = guard.validate("SELECT id FROM orders LIMIT 7")
    assert result.sql == result.execution_sql == "SELECT id FROM orders LIMIT 7"
    assert not result.limit_applied
    assert not result.guard_controls_limit


def test_limit_applies_to_whole_set_operation(guard: SqlGuard) -> None:
    result = guard.validate("SELECT id FROM orders UNION SELECT order_id FROM order_items")
    assert result.sql.endswith("LIMIT 100")
    parsed = sqlglot.parse_one(result.sql, read="postgres")
    assert parsed.args["limit"] is not None


def test_inner_limits_are_untouched(guard: SqlGuard) -> None:
    result = guard.validate("SELECT id FROM (SELECT id FROM orders LIMIT 100000) s")
    assert "LIMIT 100000" in result.sql
    assert result.sql.endswith(") AS s LIMIT 100")


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id FROM orders LIMIT ALL",
        "SELECT id FROM orders LIMIT (SELECT 100000)",
        "SELECT id FROM orders FETCH FIRST 100000 ROWS ONLY",
    ],
)
def test_wraps_non_literal_limits(guard: SqlGuard, sql: str) -> None:
    result = guard.validate(sql)
    assert result.sql.startswith("SELECT * FROM (")
    assert result.sql.endswith("AS _pg_guard_limited LIMIT 100")


def test_apply_limit_false_leaves_query_alone(guard: SqlGuard) -> None:
    result = guard.validate("SELECT id FROM orders", apply_limit=False)
    assert result.sql == "SELECT id FROM orders"
    assert not result.limit_applied


def test_custom_max_rows() -> None:
    guard = SqlGuard(GuardPolicy(max_rows=5))
    assert guard.validate("SELECT 1 LIMIT 10").sql == "SELECT 1 LIMIT 5"


def test_blocked_column_names_include_qualified_entries(guard: SqlGuard) -> None:
    assert guard.blocked_column_names == {"password_hash", "ssn", "api_key", "internal_note"}
