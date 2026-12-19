"""End-to-end MCP protocol tests over the SDK's in-memory transport, with a fake database."""

from __future__ import annotations

import io
import json
from typing import Any, cast

import pytest
from mcp import Client
from mcp.server import MCPServer
from mcp.types import CallToolResult, TextContent, TextResourceContents

from pg_guard_mcp.audit import AuditLogger
from pg_guard_mcp.config import Settings
from pg_guard_mcp.db import DatabaseUnavailableError, QueryTimeoutError, RawResult
from pg_guard_mcp.server import AppState, create_server

from .fakes import FakeBackend

EXPECTED_TOOLS = {
    "list_tables",
    "describe_table",
    "run_readonly_query",
    "explain_query",
    "inspect_performance_issues",
}


@pytest.fixture
def backend() -> FakeBackend:
    return FakeBackend()


@pytest.fixture
def audit_stream() -> io.StringIO:
    return io.StringIO()


@pytest.fixture
def server(
    settings: Settings, backend: FakeBackend, audit_stream: io.StringIO
) -> MCPServer[AppState]:
    return create_server(
        settings, backend_factory=lambda _: backend, audit=AuditLogger(stream=audit_stream)
    )


def text_of(result: CallToolResult) -> str:
    block = result.content[0]
    assert isinstance(block, TextContent)
    return block.text


def structured(result: CallToolResult) -> dict[str, Any]:
    assert not result.is_error, text_of(result)
    assert result.structured_content is not None
    return cast(dict[str, Any], result.structured_content)


def audit_records(stream: io.StringIO) -> list[dict[str, Any]]:
    return [json.loads(line) for line in stream.getvalue().splitlines()]


# Discovery


async def test_list_tools_exposes_read_only_tools_with_schemas(server: MCPServer[AppState]) -> None:
    async with Client(server) as client:
        tools = (await client.list_tools()).tools
        assert {t.name for t in tools} == EXPECTED_TOOLS
        for tool in tools:
            assert tool.description, tool.name
            assert tool.output_schema is not None, tool.name
            assert tool.annotations is not None
            assert tool.annotations.read_only_hint is True
        query_tool = next(t for t in tools if t.name == "run_readonly_query")
        assert query_tool.input_schema["required"] == ["sql"]


async def test_list_resources_and_templates(server: MCPServer[AppState]) -> None:
    async with Client(server) as client:
        resources = (await client.list_resources()).resources
        assert {str(r.uri) for r in resources} == {
            "postgres://schema/overview",
            "postgres://health/stats",
        }
        templates = (await client.list_resource_templates()).resource_templates
        assert [t.uri_template for t in templates] == ["postgres://table/{table_name}/schema"]


async def test_list_prompts(server: MCPServer[AppState]) -> None:
    async with Client(server) as client:
        prompts = {p.name: p for p in (await client.list_prompts()).prompts}
        assert set(prompts) == {"diagnose_slow_query", "audit_schema_design"}
        args = {a.name: a.required for a in prompts["diagnose_slow_query"].arguments or []}
        assert args == {"sql": True}


# Tools: happy paths


async def test_list_tables_marks_blocked_tables(server: MCPServer[AppState]) -> None:
    async with Client(server) as client:
        data = structured(await client.call_tool("list_tables", {}))
        assert data["schema_name"] == "public"
        blocked = {t["name"]: t["blocked"] for t in data["tables"]}
        assert blocked == {"customers": False, "orders": False, "secrets": True}


async def test_describe_table_flags_and_hides_blocked_columns(server: MCPServer[AppState]) -> None:
    async with Client(server) as client:
        data = structured(await client.call_tool("describe_table", {"table_name": "customers"}))
        columns = {c["name"]: c for c in data["columns"]}
        assert columns["password_hash"]["blocked"] is True
        assert columns["password_hash"]["default"] is None
        assert columns["email"]["blocked"] is False
        assert data["primary_key"] == ["id"]


async def test_describe_table_accepts_schema_qualified_name(server: MCPServer[AppState]) -> None:
    async with Client(server) as client:
        data = structured(await client.call_tool("describe_table", {"table_name": "public.orders"}))
        assert data["foreign_keys"][0]["referenced_table"] == "customers"


async def test_run_readonly_query_returns_rows_and_audits(
    server: MCPServer[AppState], backend: FakeBackend, audit_stream: io.StringIO
) -> None:
    async with Client(server) as client:
        data = structured(
            await client.call_tool(
                "run_readonly_query", {"sql": "SELECT id, total_cents FROM orders"}
            )
        )
        assert data["columns"] == ["id", "total_cents"]
        assert data["rows"] == [[1, 1500], [2, 2500]]
        assert data["row_count"] == 2
        assert data["truncated"] is False
        assert data["limit_applied"] is True
        assert data["executed_sql"] == "SELECT id, total_cents FROM orders LIMIT 100"
        assert backend.executed == ["SELECT id, total_cents FROM orders LIMIT 101"]

        record = audit_records(audit_stream)[-1]
        assert record["tool"] == "run_readonly_query"
        assert record["guard"] == "allowed"
        assert record["outcome"] == "ok"
        assert record["row_count"] == 2


async def test_select_star_on_safe_table_is_allowed(server: MCPServer[AppState]) -> None:
    async with Client(server) as client:
        result = await client.call_tool("run_readonly_query", {"sql": "SELECT * FROM orders"})
        assert not result.is_error, text_of(result)


async def test_truncation_reports_extra_row(
    server: MCPServer[AppState], backend: FakeBackend
) -> None:
    async with Client(server) as client:
        backend.query_handler = lambda _sql, n: RawResult(["n"], [[i] for i in range(n)])
        data = structured(await client.call_tool("run_readonly_query", {"sql": "SELECT n FROM t"}))
        assert data["row_count"] == 100
        assert data["truncated"] is True


async def test_result_columns_with_blocked_names_are_scrubbed(
    server: MCPServer[AppState], backend: FakeBackend
) -> None:
    async with Client(server) as client:
        # Simulates a view or function that surfaces a sensitive column the guard cannot see.
        backend.query_handler = lambda _sql, _n: RawResult(["id", "ssn"], [[1, "900-00-0001"]])
        data = structured(
            await client.call_tool("run_readonly_query", {"sql": "SELECT * FROM customer_view"})
        )
        assert data["rows"] == [[1, "[REDACTED]"]]
        assert data["redacted_columns"] == ["ssn"]


async def test_explain_query_summarizes_plan_without_limit(
    server: MCPServer[AppState], backend: FakeBackend
) -> None:
    async with Client(server) as client:
        sql = "SELECT count(*) FROM orders WHERE customer_id = 42"
        data = structured(await client.call_tool("explain_query", {"sql": sql}))
        assert data["analyzed"] is False
        assert data["summary"]["seq_scans"][0]["relation"] == "orders"
        assert data["plan"][0]["Plan"]["Node Type"] == "Aggregate"
        assert backend.explained == [("SELECT COUNT(*) FROM orders WHERE customer_id = 42", False)]


async def test_inspect_performance_issues(server: MCPServer[AppState]) -> None:
    async with Client(server) as client:
        data = structured(await client.call_tool("inspect_performance_issues", {}))
        kinds = {issue["kind"] for issue in data["issues"]}
        assert kinds == {"missing_fk_index", "high_seq_scan_ratio", "dead_tuple_bloat"}


# Tools: error handling


@pytest.mark.parametrize(
    ("sql", "fragment"),
    [
        ("DROP TABLE orders", "not_a_select"),
        ("SELECT 1; DELETE FROM orders", "multiple_statements"),
        ("WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d", "forbidden_statement"),
        ("SELECT pg_sleep(30)", "forbidden_function"),
        ("SELECT password_hash FROM customers", "blocked_column"),
        ("SELECT * FROM customers", "star_on_sensitive_table"),
        ("SELECT * FROM secrets", "blocked_table"),
    ],
)
async def test_guard_rejections_are_tool_errors(
    server: MCPServer[AppState],
    backend: FakeBackend,
    audit_stream: io.StringIO,
    sql: str,
    fragment: str,
) -> None:
    async with Client(server) as client:
        result = await client.call_tool("run_readonly_query", {"sql": sql})
        assert result.is_error
        assert "Rejected by SQL guard" in text_of(result)
        assert fragment in text_of(result)
        assert backend.executed == []

        record = audit_records(audit_stream)[-1]
        assert record["guard"] == "rejected"
        assert record["outcome"] == "rejected"
        assert record["reason"].startswith(fragment)


async def test_explain_analyze_requires_opt_in(
    server: MCPServer[AppState], backend: FakeBackend
) -> None:
    async with Client(server) as client:
        result = await client.call_tool("explain_query", {"sql": "SELECT 1", "analyze": True})
        assert result.is_error
        assert "ALLOW_EXPLAIN_ANALYZE" in text_of(result)
        assert backend.explained == []


async def test_explain_analyze_applies_row_cap_when_enabled(
    settings: Settings, backend: FakeBackend
) -> None:
    enabled = settings.model_copy(update={"allow_explain_analyze": True})
    server = create_server(
        enabled, backend_factory=lambda _: backend, audit=AuditLogger(io.StringIO())
    )
    async with Client(server) as client:
        data = structured(
            await client.call_tool(
                "explain_query", {"sql": "SELECT id FROM orders", "analyze": True}
            )
        )
    assert data["analyzed"] is True
    assert backend.explained == [("SELECT id FROM orders LIMIT 101", True)]


async def test_database_errors_become_tool_errors(
    server: MCPServer[AppState], backend: FakeBackend
) -> None:
    async with Client(server) as client:
        backend.fail_with = QueryTimeoutError("Query cancelled: it exceeded the statement_timeout.")
        result = await client.call_tool("list_tables", {})
        assert result.is_error
        assert "statement_timeout" in text_of(result)


async def test_unknown_table_is_a_tool_error(server: MCPServer[AppState]) -> None:
    async with Client(server) as client:
        result = await client.call_tool("describe_table", {"table_name": "nope"})
        assert result.is_error
        assert "not found" in text_of(result)


async def test_blocked_table_cannot_be_described(server: MCPServer[AppState]) -> None:
    async with Client(server) as client:
        result = await client.call_tool("describe_table", {"table_name": "secrets"})
        assert result.is_error
        assert "blocked" in text_of(result)


async def test_invalid_arguments_are_rejected(server: MCPServer[AppState]) -> None:
    async with Client(server) as client:
        result = await client.call_tool("run_readonly_query", {})
        assert result.is_error


async def test_unknown_tool(server: MCPServer[AppState]) -> None:
    async with Client(server) as client:
        result = await client.call_tool("drop_database", {})
        assert result.is_error


# Resources and prompts


def resource_text(contents: list[Any]) -> str:
    first = contents[0]
    assert isinstance(first, TextResourceContents)
    return first.text


async def test_schema_overview_resource(server: MCPServer[AppState]) -> None:
    async with Client(server) as client:
        text = resource_text((await client.read_resource("postgres://schema/overview")).contents)
        assert "# Schema `public`" in text
        assert "password_hash text NOT NULL BLOCKED" in text
        assert "orders(customer_id) -> customers(id)" in text


async def test_table_schema_resource(server: MCPServer[AppState]) -> None:
    async with Client(server) as client:
        text = resource_text(
            (await client.read_resource("postgres://table/orders/schema")).contents
        )
        assert text.startswith("# public.orders (table)")
        assert "orders_customer_id_fkey" in text


async def test_health_resource(server: MCPServer[AppState]) -> None:
    async with Client(server) as client:
        text = resource_text((await client.read_resource("postgres://health/stats")).contents)
        payload = json.loads(text)
        assert payload["database"] == "shop"
        assert payload["guard"]["max_rows"] == 100
        assert payload["top_tables_by_size"][0]["name"] == "orders"


async def test_prompts_render(server: MCPServer[AppState]) -> None:
    async with Client(server) as client:
        prompt = await client.get_prompt("diagnose_slow_query", {"sql": "SELECT 1"})
        content = prompt.messages[0].content
        assert isinstance(content, TextContent)
        assert "explain_query" in content.text
        assert "SELECT 1" in content.text

        audit = await client.get_prompt("audit_schema_design", {"schema": "sales"})
        content = audit.messages[0].content
        assert isinstance(content, TextContent)
        assert 'schema="sales"' in content.text


async def test_backend_opened_once_and_closed(
    server: MCPServer[AppState], backend: FakeBackend
) -> None:
    async with Client(server) as first:
        await first.list_tools()
    assert backend.opened == 1
    assert backend.closed == 1


async def test_guard_rejects_before_touching_a_down_database(
    server: MCPServer[AppState], backend: FakeBackend
) -> None:
    backend.fail_with = DatabaseUnavailableError("Database unavailable: connection failed.")
    async with Client(server) as client:
        result = await client.call_tool("run_readonly_query", {"sql": "DROP TABLE orders"})
        assert result.is_error
        assert "Rejected by SQL guard" in text_of(result)
