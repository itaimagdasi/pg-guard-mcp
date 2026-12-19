"""Typed tool outputs. FastMCP / MCPServer derives each tool's ``outputSchema`` from these."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class TableInfo(BaseModel):
    name: str
    kind: str
    estimated_rows: int = Field(description="Planner estimate from pg_class.reltuples.")
    total_bytes: int
    total_size: str
    comment: str | None = None
    blocked: bool = Field(default=False, description="True if policy forbids querying it.")


class ListTablesResult(BaseModel):
    schema_name: str
    tables: list[TableInfo]


class ColumnInfo(BaseModel):
    name: str
    data_type: str
    nullable: bool
    default: str | None = None
    comment: str | None = None
    blocked: bool = Field(default=False, description="Blocked by policy; cannot be selected.")


class ForeignKeyInfo(BaseModel):
    name: str
    columns: list[str]
    referenced_table: str
    referenced_columns: list[str]
    definition: str


class IndexInfo(BaseModel):
    name: str
    definition: str
    is_unique: bool
    is_primary: bool
    size_bytes: int
    scans: int | None = Field(default=None, description="pg_stat_user_indexes.idx_scan")


class DescribeTableResult(BaseModel):
    schema_name: str
    table: str
    kind: str
    estimated_rows: int
    columns: list[ColumnInfo]
    primary_key: list[str]
    foreign_keys: list[ForeignKeyInfo]
    indexes: list[IndexInfo]


class QueryResult(BaseModel):
    columns: list[str]
    rows: list[list[Any]]
    row_count: int
    truncated: bool = Field(description="True if more rows existed than max_rows allows.")
    execution_ms: float
    executed_sql: str = Field(description="The statement after guard normalization.")
    limit_applied: bool = Field(description="True if the guard injected or lowered LIMIT.")
    redacted_columns: list[str] = Field(default_factory=list)


class PlanNode(BaseModel):
    depth: int
    node_type: str
    relation: str | None = None
    alias: str | None = None
    index_name: str | None = None
    join_type: str | None = None
    startup_cost: float | None = None
    total_cost: float | None = None
    plan_rows: float | None = None
    actual_rows: float | None = None
    actual_loops: float | None = None
    actual_total_time_ms: float | None = None
    filter: str | None = None
    index_cond: str | None = None


class SeqScanInfo(BaseModel):
    relation: str
    filter: str | None = None
    plan_rows: float | None = None
    actual_rows: float | None = None
    rows_removed_by_filter: float | None = None


class PlanSummary(BaseModel):
    total_cost: float | None
    plan_rows: float | None
    planning_time_ms: float | None = None
    execution_time_ms: float | None = None
    node_count: int
    node_types: dict[str, int]
    seq_scans: list[SeqScanInfo]
    warnings: list[str]
    nodes: list[PlanNode]


class ExplainResult(BaseModel):
    analyzed: bool
    executed_sql: str
    summary: PlanSummary
    plan: list[dict[str, Any]] = Field(description="Raw EXPLAIN (FORMAT JSON) output.")


Severity = Literal["high", "medium", "low"]
IssueKind = Literal[
    "high_seq_scan_ratio",
    "missing_fk_index",
    "unused_index",
    "duplicate_index",
    "dead_tuple_bloat",
]


class PerformanceIssue(BaseModel):
    kind: IssueKind
    severity: Severity
    table: str
    index: str | None = None
    detail: str
    recommendation: str
    metrics: dict[str, Any] = Field(default_factory=dict)


class PerformanceReport(BaseModel):
    schema_name: str
    issue_count: int
    issues: list[PerformanceIssue]
    thresholds: dict[str, float]
    note: str = (
        "Counters in pg_stat_* are cumulative since the last stats reset. Unused-index findings "
        "on a freshly restored or rarely used database may be false positives."
    )
