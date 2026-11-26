"""Deterministic SQLite AST guardrail powered by sqlglot."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

import sqlglot
from sqlglot import errors, exp

ALLOWED_TABLES = frozenset({"service_logs", "service_metrics", "deployments"})
FORBIDDEN_TABLES = frozenset(
    {
        "knowledge_chunks",
        "knowledge_fts",
        "sqlite_master",
        "sqlite_schema",
        "sqlite_temp_master",
        "sqlite_temp_schema",
    }
)
FORBIDDEN_FUNCTIONS = frozenset(
    {
        "load_extension",
        "readfile",
        "writefile",
        "edit",
        "fts5",
        "fts5_source_id",
        "bm25",
        "sqlite_compileoption_get",
        "sqlite_compileoption_used",
        "sqlite_source_id",
        "sqlite_version",
        "zeroblob",
        "randomblob",
        "printf",
        "format",
        "unicode",
        "char",
        "changes",
        "total_changes",
        "last_insert_rowid",
        "sqlite_offset",
    }
)
MAX_SQL_LIMIT = 50

_DANGEROUS_KEYWORDS_RE = re.compile(
    r"\b(DROP|DELETE|UPDATE|INSERT|ALTER|ATTACH|DETACH|PRAGMA|VACUUM|REPLACE|CREATE|TRUNCATE|UNION|EXEC|EXECUTE|LOAD_EXTENSION)\b",
    re.IGNORECASE,
)
_FORBIDDEN_TABLE_RE = re.compile(
    r"\b(knowledge_chunks|knowledge_fts|sqlite_master|sqlite_schema|sqlite_temp_master|sqlite_temp_schema)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class SQLGuardResult:
    """Outcome of AST validation and sanitization."""

    is_safe: bool
    sanitized_sql: str | None
    rejection_reason: str | None
    error_type: Literal["none", "syntax", "security"] = "none"


def _has_security_indicators(sql: str) -> bool:
    return bool(
        "/*!" in sql
        or _DANGEROUS_KEYWORDS_RE.search(sql)
        or _FORBIDDEN_TABLE_RE.search(sql)
    )


def _reject(reason: str, error_type: Literal["syntax", "security"]) -> SQLGuardResult:
    return SQLGuardResult(
        is_safe=False,
        sanitized_sql=None,
        rejection_reason=reason,
        error_type=error_type,
    )


def validate_and_sanitize_sql(
    raw_sql: str,
    max_limit: int = MAX_SQL_LIMIT,
) -> SQLGuardResult:
    """Validate SQL strictly as a single read-only SELECT over allowlisted tables with LIMIT."""
    sql = raw_sql.strip()
    if not sql:
        return _reject("Empty SQL query.", "syntax")

    if "/*!" in sql:
        return _reject("Comment-obfuscated SQL directives (/*! ... */) are forbidden.", "security")

    try:
        parsed_list = sqlglot.parse(sql, read="sqlite")
    except (errors.ParseError, errors.TokenError) as exc:
        err_type: Literal["syntax", "security"] = (
            "security" if _has_security_indicators(sql) else "syntax"
        )
        return _reject(f"SQL parse error: {exc}", err_type)

    statements = [stmt for stmt in parsed_list if stmt is not None]
    if len(statements) == 0:
        return _reject("No SQL statement parsed.", "syntax")
    if len(statements) > 1:
        return _reject("Multiple SQL statements are forbidden.", "security")

    stmt = statements[0]
    if not isinstance(stmt, exp.Select):
        return _reject(
            f"Only single SELECT queries are allowed; rejected {type(stmt).__name__}.",
            "security",
        )

    forbidden_ast_types = (
        exp.Union,
        exp.Insert,
        exp.Update,
        exp.Delete,
        exp.Drop,
        exp.Create,
        exp.Alter,
        exp.Pragma,
        exp.Command,
        exp.Merge,
    )
    for node in stmt.walk():
        if isinstance(node, forbidden_ast_types):
            return _reject(
                f"Forbidden SQL AST construct detected: {type(node).__name__}.",
                "security",
            )
        if isinstance(node, exp.Anonymous) and node.name.lower() in FORBIDDEN_FUNCTIONS:
            return _reject(f"Forbidden SQL function: {node.name}.", "security")
        if isinstance(node, exp.Func) and node.sql_name().lower() in FORBIDDEN_FUNCTIONS:
            return _reject(f"Forbidden SQL function: {node.sql_name()}.", "security")

    cte_names: set[str] = set()
    with_clause = stmt.args.get("with_") or stmt.args.get("with")
    if isinstance(with_clause, exp.With):
        for cte in with_clause.expressions:
            alias = cte.alias_or_name.lower()
            if alias in FORBIDDEN_TABLES:
                return _reject(f"CTE alias cannot shadow forbidden table '{alias}'.", "security")
            if alias:
                cte_names.add(alias)

    physical_tables: set[str] = set()
    for table_node in stmt.find_all(exp.Table):
        if table_node.db or table_node.catalog:
            return _reject(
                "Cross-database or schema-qualified table references are forbidden.",
                "security",
            )
        table_name = table_node.name.lower()
        if not table_name:
            continue
        if table_name in FORBIDDEN_TABLES:
            return _reject(f"Access to forbidden table '{table_name}' is blocked.", "security")
        if table_name in cte_names:
            continue
        if table_name not in ALLOWED_TABLES:
            return _reject(
                f"Table '{table_name}' is outside allowlist {sorted(ALLOWED_TABLES)}.",
                "security",
            )
        physical_tables.add(table_name)

    if not physical_tables:
        return _reject(
            f"Query must reference at least one allowlisted table: {sorted(ALLOWED_TABLES)}.",
            "security",
        )

    table_refs = list(stmt.find_all(exp.Table))
    if len(table_refs) > 6:
        return _reject("Excessive table references (> 6) are forbidden.", "security")

    joins = list(stmt.find_all(exp.Join))
    if len(joins) > 3:
        return _reject("Excessive JOIN count (> 3) is forbidden.", "security")
    for join in joins:
        kind = (join.kind or "").upper()
        if "CROSS" in kind or (join.args.get("on") is None and join.args.get("using") is None):
            return _reject("CROSS JOIN or unconstrained joins are forbidden.", "security")

    limit_node = stmt.args.get("limit")
    keep_limit = False
    if isinstance(limit_node, exp.Limit) and isinstance(limit_node.expression, exp.Literal):
        if limit_node.expression.is_int:
            try:
                val = int(limit_node.expression.this)
                if 1 <= val <= max_limit:
                    keep_limit = True
            except ValueError:
                keep_limit = False

    if not keep_limit:
        stmt.set("limit", exp.Limit(expression=exp.Literal.number(max_limit)))

    return SQLGuardResult(
        is_safe=True,
        sanitized_sql=stmt.sql(dialect="sqlite"),
        rejection_reason=None,
        error_type="none",
    )
