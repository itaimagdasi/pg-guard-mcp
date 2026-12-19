"""Pure functions that turn raw EXPLAIN JSON and pg_stat_* rows into findings.

Nothing here touches the database, which keeps the heuristics easy to unit test.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from typing import Any

from pg_guard_mcp.models import (
    PerformanceIssue,
    PerformanceReport,
    PlanNode,
    PlanSummary,
    SeqScanInfo,
)

THRESHOLDS: dict[str, float] = {
    "seq_scan_ratio": 0.5,
    "seq_scan_min_rows": 1_000,
    "seq_scan_min_count": 10,
    "dead_tuple_ratio": 0.1,
    "dead_tuple_min_count": 1_000,
    "fk_index_min_rows": 1_000,
    "misestimate_factor": 10,
}

_SIMPLE_IDENTIFIER = re.compile(r"^[a-z_][a-z0-9_$]*$")


def quote_ident(name: str) -> str:
    """Quote an identifier for display in a recommended statement."""
    if _SIMPLE_IDENTIFIER.match(name):
        return name
    return '"' + name.replace('"', '""') + '"'


def _num(value: Any) -> float | None:
    return float(value) if isinstance(value, (int, float)) else None


# EXPLAIN


def _walk(node: Mapping[str, Any], depth: int = 0) -> Iterator[tuple[int, Mapping[str, Any]]]:
    yield depth, node
    for child in node.get("Plans", []) or []:
        if isinstance(child, Mapping):
            yield from _walk(child, depth + 1)


def summarize_plan(plan: Sequence[Mapping[str, Any]]) -> PlanSummary:
    """Summarize ``EXPLAIN (FORMAT JSON)`` output into nodes, seq scans and warnings."""
    if not plan or not isinstance(plan[0], Mapping) or "Plan" not in plan[0]:
        raise ValueError("Not an EXPLAIN (FORMAT JSON) document.")
    top = plan[0]
    root: Mapping[str, Any] = top["Plan"]
    factor = THRESHOLDS["misestimate_factor"]

    nodes: list[PlanNode] = []
    seq_scans: list[SeqScanInfo] = []
    node_types: dict[str, int] = defaultdict(int)
    warnings: list[str] = []

    for depth, raw in _walk(root):
        node_type = str(raw.get("Node Type", "Unknown"))
        node_types[node_type] += 1
        relation = raw.get("Relation Name")
        node = PlanNode(
            depth=depth,
            node_type=node_type,
            relation=relation,
            alias=raw.get("Alias"),
            index_name=raw.get("Index Name"),
            join_type=raw.get("Join Type"),
            startup_cost=_num(raw.get("Startup Cost")),
            total_cost=_num(raw.get("Total Cost")),
            plan_rows=_num(raw.get("Plan Rows")),
            actual_rows=_num(raw.get("Actual Rows")),
            actual_loops=_num(raw.get("Actual Loops")),
            actual_total_time_ms=_num(raw.get("Actual Total Time")),
            filter=raw.get("Filter"),
            index_cond=raw.get("Index Cond"),
        )
        nodes.append(node)

        if node_type == "Seq Scan" and relation:
            removed = _num(raw.get("Rows Removed by Filter"))
            seq_scans.append(
                SeqScanInfo(
                    relation=relation,
                    filter=node.filter,
                    plan_rows=node.plan_rows,
                    actual_rows=node.actual_rows,
                    rows_removed_by_filter=removed,
                )
            )
            if node.filter:
                detail = f" and discarded {int(removed)} rows" if removed else ""
                warnings.append(
                    f"Seq Scan on {relation} applies filter {node.filter}{detail}; an index on "
                    "the filtered column(s) may avoid reading the whole table."
                )
            if node.actual_loops and node.actual_loops > 1:
                warnings.append(
                    f"Seq Scan on {relation} ran {int(node.actual_loops)} times (inner side of a "
                    "nested loop); an index on the join key usually fixes this."
                )

        if node.actual_rows is not None and node.plan_rows:
            actual = node.actual_rows * (node.actual_loops or 1)
            estimated = node.plan_rows * (node.actual_loops or 1)
            high, low = max(actual, estimated), max(min(actual, estimated), 1)
            if high >= 100 and high / low >= factor:
                warnings.append(
                    f"{node_type}{' on ' + relation if relation else ''}: planner estimated "
                    f"{int(estimated)} rows but got {int(actual)}; run ANALYZE or add extended "
                    "statistics if this persists."
                )

        if raw.get("Sort Space Type") == "Disk":
            warnings.append(
                f"Sort spilled to disk ({raw.get('Sort Space Used', '?')} kB); raise work_mem "
                "for this workload or add an index matching the ORDER BY."
            )
        batches = _num(raw.get("Hash Batches"))
        if batches and batches > 1:
            warnings.append(
                f"Hash used {int(batches)} batches (spilled to disk); work_mem is too small "
                "for this join."
            )

    return PlanSummary(
        total_cost=_num(root.get("Total Cost")),
        plan_rows=_num(root.get("Plan Rows")),
        planning_time_ms=_num(top.get("Planning Time")),
        execution_time_ms=_num(top.get("Execution Time")),
        node_count=len(nodes),
        node_types=dict(node_types),
        seq_scans=seq_scans,
        warnings=warnings,
        nodes=nodes,
    )


# pg_stat_* heuristics


def _seq_scan_issues(table_stats: Iterable[Mapping[str, Any]]) -> Iterator[PerformanceIssue]:
    for row in table_stats:
        seq = int(row.get("seq_scan") or 0)
        idx = int(row.get("idx_scan") or 0)
        live = int(row.get("n_live_tup") or 0)
        if seq < THRESHOLDS["seq_scan_min_count"] or live < THRESHOLDS["seq_scan_min_rows"]:
            continue
        ratio = seq / (seq + idx)
        if ratio < THRESHOLDS["seq_scan_ratio"]:
            continue
        table = str(row["table_name"])
        severity = "high" if ratio >= 0.9 and live >= 10_000 else "medium"
        yield PerformanceIssue(
            kind="high_seq_scan_ratio",
            severity=severity,
            table=table,
            detail=(
                f"{ratio:.0%} of scans on {table} ({seq} of {seq + idx}) are sequential "
                f"over ~{live} live rows."
            ),
            recommendation=(
                "Find the filtering queries with pg_stat_statements or explain_query, then index "
                "the columns they filter or join on."
            ),
            metrics={
                "seq_scan": seq,
                "idx_scan": idx,
                "seq_tup_read": int(row.get("seq_tup_read") or 0),
                "n_live_tup": live,
                "seq_scan_ratio": round(ratio, 4),
            },
        )


def _dead_tuple_issues(table_stats: Iterable[Mapping[str, Any]]) -> Iterator[PerformanceIssue]:
    for row in table_stats:
        dead = int(row.get("n_dead_tup") or 0)
        live = int(row.get("n_live_tup") or 0)
        if dead < THRESHOLDS["dead_tuple_min_count"]:
            continue
        ratio = dead / (dead + live) if dead + live else 0.0
        if ratio < THRESHOLDS["dead_tuple_ratio"]:
            continue
        table = str(row["table_name"])
        last = row.get("last_autovacuum") or row.get("last_vacuum")
        yield PerformanceIssue(
            kind="dead_tuple_bloat",
            severity="high" if ratio >= 0.2 else "medium",
            table=table,
            detail=(
                f"{table} has {dead} dead tuples ({ratio:.0%} of all tuples); last vacuum: "
                f"{last or 'never'}."
            ),
            recommendation=(
                f"VACUUM (ANALYZE) {quote_ident(table)}; then check that autovacuum is enabled "
                "for this table and its scale factor suits the update rate."
            ),
            metrics={
                "n_dead_tup": dead,
                "n_live_tup": live,
                "dead_ratio": round(ratio, 4),
                "last_vacuum": str(last) if last else None,
            },
        )


def _index_identity(row: Mapping[str, Any]) -> tuple[str, ...]:
    return (
        str(row.get("table_name")),
        str(row.get("key_columns")),
        str(row.get("opclasses")),
        str(row.get("expressions") or ""),
        str(row.get("predicate") or ""),
    )


def _index_issues(index_stats: Sequence[Mapping[str, Any]]) -> Iterator[PerformanceIssue]:
    groups: dict[tuple[str, ...], list[Mapping[str, Any]]] = defaultdict(list)
    for row in index_stats:
        groups[_index_identity(row)].append(row)

    duplicates: set[str] = set()
    for rows in groups.values():
        if len(rows) < 2:
            continue
        # Keep the index that enforces something; flag the rest.
        ranked = sorted(
            rows,
            key=lambda r: (
                not r.get("is_primary"),
                not r.get("backs_constraint"),
                not r.get("is_unique"),
                str(r.get("index_name")),
            ),
        )
        keeper = ranked[0]
        for row in ranked[1:]:
            name = str(row["index_name"])
            duplicates.add(name)
            yield PerformanceIssue(
                kind="duplicate_index",
                severity="medium",
                table=str(row["table_name"]),
                index=name,
                detail=(
                    f"{name} indexes the same columns as {keeper['index_name']}; every write "
                    "pays for both."
                ),
                recommendation=f"DROP INDEX CONCURRENTLY {quote_ident(name)};",
                metrics={
                    "duplicate_of": keeper["index_name"],
                    "size_bytes": int(row.get("size_bytes") or 0),
                    "idx_scan": int(row.get("idx_scan") or 0),
                },
            )

    for row in index_stats:
        name = str(row["index_name"])
        if name in duplicates:
            continue
        if row.get("is_unique") or row.get("is_primary") or row.get("backs_constraint"):
            continue
        if int(row.get("idx_scan") or 0) > 0:
            continue
        size = int(row.get("size_bytes") or 0)
        yield PerformanceIssue(
            kind="unused_index",
            severity="medium" if size >= 1_048_576 else "low",
            table=str(row["table_name"]),
            index=name,
            detail=f"{name} has never been used for a scan since stats were last reset.",
            recommendation=(
                f"Confirm on replicas and over a full business cycle, then "
                f"DROP INDEX CONCURRENTLY {quote_ident(name)};"
            ),
            metrics={"size_bytes": size, "definition": row.get("definition")},
        )


def _fk_index_issues(missing: Iterable[Mapping[str, Any]]) -> Iterator[PerformanceIssue]:
    for row in missing:
        table = str(row["table_name"])
        columns = [str(c) for c in row.get("columns") or []]
        rows = int(row.get("estimated_rows") or 0)
        if rows >= 10_000:
            severity = "high"
        elif rows >= THRESHOLDS["fk_index_min_rows"]:
            severity = "medium"
        else:
            severity = "low"
        cols = ", ".join(quote_ident(c) for c in columns)
        index_name = quote_ident(f"idx_{table}_{'_'.join(columns)}"[:63])
        yield PerformanceIssue(
            kind="missing_fk_index",
            severity=severity,
            table=table,
            detail=(
                f"Foreign key {row.get('constraint_name')} on {table}({', '.join(columns)}) "
                f"referencing {row.get('referenced_table')} has no supporting index; joins and "
                "lookups by this key, and deletes on the parent table, scan the whole table."
            ),
            recommendation=(
                f"CREATE INDEX CONCURRENTLY {index_name} ON {quote_ident(table)} ({cols});"
            ),
            metrics={"estimated_rows": rows, "columns": columns},
        )


_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def build_performance_report(
    schema: str,
    table_stats: Sequence[Mapping[str, Any]],
    index_stats: Sequence[Mapping[str, Any]],
    missing_fk_indexes: Sequence[Mapping[str, Any]],
) -> PerformanceReport:
    issues = [
        *_fk_index_issues(missing_fk_indexes),
        *_seq_scan_issues(table_stats),
        *_index_issues(index_stats),
        *_dead_tuple_issues(table_stats),
    ]
    issues.sort(key=lambda issue: (_SEVERITY_ORDER[issue.severity], issue.kind, issue.table))
    return PerformanceReport(
        schema_name=schema,
        issue_count=len(issues),
        issues=issues,
        thresholds=dict(THRESHOLDS),
    )
