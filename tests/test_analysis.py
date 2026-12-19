"""Unit tests for the plan summarizer and pg_stat heuristics."""

from __future__ import annotations

from typing import Any

import pytest

from pg_guard_mcp.analysis import build_performance_report, quote_ident, summarize_plan

from .fakes import SAMPLE_PLAN


def test_summarize_plan_flags_filtered_seq_scan() -> None:
    summary = summarize_plan(SAMPLE_PLAN)
    assert summary.total_cost == 520.01
    assert summary.node_count == 2
    assert summary.node_types == {"Aggregate": 1, "Seq Scan": 1}
    assert [s.relation for s in summary.seq_scans] == ["orders"]
    assert summary.seq_scans[0].filter == "(customer_id = 42)"
    assert any("Seq Scan on orders" in w for w in summary.warnings)
    assert summary.nodes[1].depth == 1


def test_summarize_plan_with_analyze_detects_misestimate_and_spills() -> None:
    plan: list[dict[str, Any]] = [
        {
            "Plan": {
                "Node Type": "Sort",
                "Total Cost": 100.0,
                "Plan Rows": 10,
                "Actual Rows": 50_000,
                "Actual Loops": 1,
                "Actual Total Time": 80.5,
                "Sort Space Type": "Disk",
                "Sort Space Used": 4096,
                "Plans": [
                    {
                        "Node Type": "Hash Join",
                        "Total Cost": 90.0,
                        "Plan Rows": 50_000,
                        "Actual Rows": 50_000,
                        "Actual Loops": 1,
                        "Hash Batches": 4,
                    }
                ],
            },
            "Planning Time": 0.2,
            "Execution Time": 81.0,
        }
    ]
    summary = summarize_plan(plan)
    assert summary.execution_time_ms == 81.0
    assert summary.seq_scans == []
    joined = " ".join(summary.warnings)
    assert "estimated 10 rows but got 50000" in joined
    assert "spilled to disk" in joined
    assert "4 batches" in joined


def test_summarize_plan_flags_repeated_inner_seq_scan() -> None:
    plan: list[dict[str, Any]] = [
        {
            "Plan": {
                "Node Type": "Nested Loop",
                "Total Cost": 10.0,
                "Plan Rows": 1,
                "Plans": [
                    {
                        "Node Type": "Seq Scan",
                        "Relation Name": "orders",
                        "Total Cost": 5.0,
                        "Plan Rows": 1,
                        "Actual Rows": 1,
                        "Actual Loops": 500,
                    }
                ],
            }
        }
    ]
    assert any("ran 500 times" in w for w in summarize_plan(plan).warnings)


@pytest.mark.parametrize("bad", [[], [{"nope": 1}]])
def test_summarize_plan_rejects_non_plans(bad: list[dict[str, Any]]) -> None:
    with pytest.raises(ValueError, match="EXPLAIN"):
        summarize_plan(bad)


def _index(name: str, **overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "table_name": "products",
        "index_name": name,
        "idx_scan": 0,
        "size_bytes": 32_768,
        "is_unique": False,
        "is_primary": False,
        "backs_constraint": False,
        "definition": f"CREATE INDEX {name} ON products (sku)",
        "key_columns": "2",
        "opclasses": "3126",
        "expressions": None,
        "predicate": None,
    }
    row.update(overrides)
    return row


def test_performance_report_finds_every_issue_kind() -> None:
    table_stats = [
        {
            "table_name": "orders",
            "seq_scan": 60,
            "idx_scan": 2,
            "n_live_tup": 25_000,
            "n_dead_tup": 0,
            "seq_tup_read": 1_500_000,
        },
        {
            "table_name": "audit_events",
            "seq_scan": 1,
            "idx_scan": 50,
            "n_live_tup": 18_000,
            "n_dead_tup": 12_000,
        },
        {"table_name": "tiny", "seq_scan": 500, "idx_scan": 0, "n_live_tup": 10, "n_dead_tup": 0},
    ]
    index_stats = [
        _index("products_sku_key", is_unique=True, backs_constraint=True, idx_scan=60),
        _index("idx_products_sku_dup"),
        _index("idx_orders_shipped_at", table_name="orders", key_columns="6", size_bytes=2_000_000),
        _index("idx_orders_created_at", table_name="orders", key_columns="5", idx_scan=10),
        _index(
            "orders_pkey", table_name="orders", key_columns="1", is_primary=True, is_unique=True
        ),
    ]
    missing = [
        {
            "table_name": "orders",
            "constraint_name": "orders_customer_id_fkey",
            "referenced_table": "customers",
            "estimated_rows": 25_000,
            "columns": ["customer_id"],
        }
    ]

    report = build_performance_report("public", table_stats, index_stats, missing)
    by_kind = {(i.kind, i.index or i.table) for i in report.issues}

    assert ("missing_fk_index", "orders") in by_kind
    assert ("high_seq_scan_ratio", "orders") in by_kind
    assert ("dead_tuple_bloat", "audit_events") in by_kind
    assert ("duplicate_index", "idx_products_sku_dup") in by_kind
    assert ("unused_index", "idx_orders_shipped_at") in by_kind
    # Not flagged: tiny tables, indexes that are used, constraint-backing indexes, and a
    # duplicate is not reported a second time as unused.
    assert ("high_seq_scan_ratio", "tiny") not in by_kind
    assert ("unused_index", "idx_orders_created_at") not in by_kind
    assert ("unused_index", "orders_pkey") not in by_kind
    assert ("unused_index", "idx_products_sku_dup") not in by_kind
    assert report.issue_count == len(report.issues) == 5

    fk = next(i for i in report.issues if i.kind == "missing_fk_index")
    assert fk.severity == "high"
    assert fk.recommendation == (
        "CREATE INDEX CONCURRENTLY idx_orders_customer_id ON orders (customer_id);"
    )
    assert report.issues[0].severity == "high"


def test_performance_report_empty() -> None:
    report = build_performance_report("public", [], [], [])
    assert report.issue_count == 0


@pytest.mark.parametrize(
    ("name", "quoted"),
    [("orders", "orders"), ("Orders", '"Orders"'), ("my table", '"my table"'), ('a"b', '"a""b"')],
)
def test_quote_ident(name: str, quoted: str) -> None:
    assert quote_ident(name) == quoted
