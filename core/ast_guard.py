"""Deterministic sqlglot AST validation, wildcard expansion, and column lineage guard."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError

from core.models import (
    SENSITIVITY_PRECEDENCE,
    ColumnSource,
    Dialect,
    GuardDecision,
    ProjectedColumn,
    Role,
    SensitivityCatalog,
    SensitivityTag,
)

# SQL AST statement/clause nodes that mutate state, inspect admin metadata, or bypass read-only rules.
_FORBIDDEN_AST_TYPES: Final[tuple[type[exp.Expression], ...]] = (
    exp.Command,
    exp.Pragma,
    exp.Show,
    exp.Describe,
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Merge,
    exp.Copy,
    exp.Export,
    exp.LoadData,
    exp.Attach,
    exp.Detach,
    exp.Create,
    exp.Drop,
    exp.Alter,
    exp.AlterColumn,
    exp.AlterIndex,
    exp.AlterRename,
    exp.AlterSession,
    exp.AlterSet,
    exp.TruncateTable,
    exp.Set,
    exp.SetItem,
    exp.Transaction,
    exp.Commit,
    exp.Rollback,
    exp.Grant,
    exp.Revoke,
    exp.Lock,
    exp.Into,
    exp.Returning,
    exp.Analyze,
    exp.Use,
    exp.Kill,
    exp.Execute,
    exp.ExecuteImmediate,
    exp.ExecuteSql,
    exp.Declare,
    exp.Install,
    exp.Clone,
    exp.SwapTable,
    exp.Undrop,
    exp.Disconnect,
    exp.ConnectTo,
    exp.UserDefinedFunction,
    exp.NextValueFor,
    exp.OnConflict,
    exp.Comment,
)

_SYSTEM_SCHEMAS: Final[frozenset[str]] = frozenset(
    {"information_schema", "pg_catalog", "sys", "performance_schema", "mysql"}
)

_DANGEROUS_FUNCTION_NAMES: Final[frozenset[str]] = frozenset(
    {
        "LOAD_FILE",
        "PG_READ_FILE",
        "PG_READ_BINARY_FILE",
        "PG_LS_DIR",
        "PG_STAT_FILE",
        "RANDOMBLOB",
        "ZEROBLOB",
        "SLEEP",
        "BENCHMARK",
        "PG_SLEEP",
        "PG_SLEEP_FOR",
        "PG_SLEEP_UNTIL",
        "LO_IMPORT",
        "LO_EXPORT",
        "WAITFOR",
        "DBLINK",
        "EXEC",
        "EVAL",
        "READFILE",
        "WRITEFILE",
        "EDIT",
        "FTS3_TOKENIZER",
        "LOAD_EXTENSION",
    }
)

_PROBING_FUNCTION_NAMES: Final[frozenset[str]] = frozenset(
    {
        "SUBSTR",
        "SUBSTRING",
        "LEFT",
        "RIGHT",
        "MID",
        "CONCAT",
        "CONCAT_WS",
        "ASCII",
        "ORD",
        "CHAR",
        "CHR",
        "HEX",
        "UNHEX",
        "BIT_LENGTH",
        "LENGTH",
        "CHAR_LENGTH",
        "CHARACTER_LENGTH",
        "OCTET_LENGTH",
        "UNICODE",
        "INSTR",
        "POSITION",
        "LOCATE",
        "STRPOS",
        "STR_POSITION",
        "SPLIT_PART",
        "SUBSTRING_INDEX",
        "REVERSE",
        "REPLACE",
        "TRIM",
        "LTRIM",
        "RTRIM",
        "BTRIM",
        "LOWER",
        "LCASE",
        "UPPER",
        "UCASE",
        "INITCAP",
        "LPAD",
        "RPAD",
        "REPEAT",
        "TRANSLATE",
        "OVERLAY",
        "PRINTF",
        "FORMAT",
        "GLOB",
        "REGEXP",
        "REGEXP_LIKE",
        "REGEXP_REPLACE",
        "REGEXP_INSTR",
        "REGEXP_EXTRACT",
        "REGEXP_SPLIT",
        "REGEXP_SUBSTR",
        "REGEXP_MATCH",
        "GROUP_CONCAT",
        "STRING_AGG",
        "LISTAGG",
        "ARRAY_AGG",
        "JSON_OBJECT",
        "J_S_O_N_OBJECT",
        "JSON_EXTRACT",
        "JSON_EXTRACT_SCALAR",
        "JSON_ARRAY",
        "JSON_VALUE",
        "JSON_QUERY",
        "JSON_BUILD_OBJECT",
        "JSON_OBJECTAGG",
        "JSON_ARRAYAGG",
        "JSON_AGG",
        "JSONB_BUILD_OBJECT",
        "JSONB_AGG",
        "MD5",
        "SHA",
        "SHA1",
        "SHA2",
        "SHA256",
        "CRC32",
        "ENCODE",
        "DECODE",
        "TO_HEX",
        "TO_BASE64",
        "FROM_BASE64",
        "GET_BYTE",
        "GET_BIT",
    }
)

_PROBING_AST_TYPES: Final[tuple[type[exp.Expression], ...]] = (
    exp.Substring,
    exp.Left,
    exp.Right,
    exp.Concat,
    exp.ConcatWs,
    exp.Ascii,
    exp.Chr,
    exp.Hex,
    exp.Unhex,
    exp.BitLength,
    exp.Length,
    exp.Unicode,
    exp.DPipe,
    exp.StrPosition,
    exp.SplitPart,
    exp.Reverse,
    exp.Replace,
    exp.Trim,
    exp.Lower,
    exp.Upper,
    exp.Initcap,
    exp.Pad,
    exp.Repeat,
    exp.Translate,
    exp.Overlay,
    exp.GroupConcat,
    exp.ArrayAgg,
    exp.JSONObject,
    exp.JSONExtract,
    exp.JSONExtractScalar,
    exp.JSONArray,
    exp.JSONObjectAgg,
    exp.JSONArrayAgg,
    exp.JSONValue,
    exp.MD5,
    exp.SHA,
    exp.SHA2,
    exp.Glob,
    exp.RegexpLike,
    exp.RegexpILike,
    exp.RegexpReplace,
    exp.RegexpExtract,
    exp.RegexpSplit,
    exp.BitwiseNot,
    exp.BitwiseAnd,
    exp.BitwiseOr,
    exp.BitwiseXor,
    exp.BitwiseLeftShift,
    exp.BitwiseRightShift,
)

_VALUE_WINDOW_AST_TYPES: Final[tuple[type[exp.Expression], ...]] = (
    exp.Lag,
    exp.Lead,
    exp.FirstValue,
    exp.LastValue,
    exp.NthValue,
)

_VALUE_WINDOW_FUNCTION_NAMES: Final[frozenset[str]] = frozenset(
    {"LAG", "LEAD", "FIRST_VALUE", "LAST_VALUE", "NTH_VALUE"}
)

_WINDOW_THIS_WRAPPERS: Final[tuple[type[exp.Expression], ...]] = (
    exp.Filter,
    exp.WithinGroup,
    exp.IgnoreNulls,
    exp.RespectNulls,
)

_EXTRA_AGGREGATE_FUNCTION_NAMES: Final[frozenset[str]] = frozenset(
    {
        "TOTAL",
        "COUNT_IF",
        "COUNTIF",
        "SUM",
        "AVG",
        "MIN",
        "MAX",
        "COUNT",
        "GROUP_CONCAT",
        "STRING_AGG",
        "LISTAGG",
        "ARRAY_AGG",
        "STDDEV",
        "STDDEV_POP",
        "STDDEV_SAMP",
        "VARIANCE",
        "VAR_POP",
        "VAR_SAMP",
        "MEDIAN",
        "MODE",
        "PERCENTILE_CONT",
        "PERCENTILE_DISC",
        "BIT_AND",
        "BIT_OR",
        "BIT_XOR",
        "BOOL_AND",
        "BOOL_OR",
        "EVERY",
        "JSON_AGG",
        "JSONB_AGG",
        "JSON_OBJECTAGG",
        "JSON_ARRAYAGG",
        "JSON_GROUP_ARRAY",
        "JSON_GROUP_OBJECT",
        "ANY_VALUE",
        "XMLAGG",
    }
)

_SENSITIVE_PROBE_TAGS: Final[frozenset[SensitivityTag]] = frozenset(
    {"PII_HIGH", "FINANCIAL_CONFIDENTIAL", "PSEUDO_KEY"}
)

_BOOLEAN_PROBE_TYPES: Final[tuple[type[exp.Expression], ...]] = (
    exp.EQ,
    exp.NEQ,
    exp.NullSafeEQ,
    exp.NullSafeNEQ,
    exp.LT,
    exp.LTE,
    exp.GT,
    exp.GTE,
    exp.Like,
    exp.ILike,
    exp.SimilarTo,
    exp.Glob,
    exp.RegexpLike,
    exp.RegexpILike,
    exp.Match,
    exp.In,
    exp.Between,
    exp.Is,
    exp.Nullif,
    exp.Greatest,
    exp.Least,
    exp.Not,
    exp.And,
    exp.Or,
    exp.Xor,
)


class _GuardBlockError(Exception):
    """Internal control-flow exception representing a deterministic AST policy block."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class _ExprLineage:
    """Resolved column lineage and classification flags for an AST expression."""

    sources: tuple[ColumnSource, ...] = ()
    effective_tag: SensitivityTag = "PUBLIC"
    is_free_text: bool = False
    is_numeric_financial: bool = False


@dataclass(frozen=True)
class _ResolvedColumn:
    """Resolved named column inside a table, CTE, subquery, or SELECT output."""

    name: str
    sources: tuple[ColumnSource, ...]
    effective_tag: SensitivityTag
    is_free_text: bool
    is_numeric_financial: bool

    def to_lineage(self) -> _ExprLineage:
        """Convert this resolved column into expression lineage."""
        return _ExprLineage(
            sources=self.sources,
            effective_tag=self.effective_tag,
            is_free_text=self.is_free_text,
            is_numeric_financial=self.is_numeric_financial,
        )

    def to_projected_column(self) -> ProjectedColumn:
        """Convert this resolved column into the public ProjectedColumn contract."""
        return ProjectedColumn(
            output_name=self.name,
            sources=list(self.sources),
            effective_tag=self.effective_tag,
            is_free_text=self.is_free_text,
            is_numeric_financial=self.is_numeric_financial,
        )


@dataclass(frozen=True)
class _RelationSchema:
    """Ordered column schema for a FROM/JOIN target in lexical scope."""

    qualifier: str | None
    quoted_qualifier: bool
    columns: tuple[_ResolvedColumn, ...]


@dataclass
class _ScopeFrame:
    """Lexical SQL scope holding CTEs, active FROM/JOIN relations, and outer scope."""

    ctes: dict[str, _RelationSchema]
    relations: list[_RelationSchema]
    by_qualifier: dict[str, _RelationSchema]
    using_columns: dict[str, _ResolvedColumn]
    parent: _ScopeFrame | None = None


@dataclass
class _GuardContext:
    """Execution context carried across recursive AST validation passes."""

    dialect: Dialect
    role: Role
    catalog: SensitivityCatalog
    referenced_tables: set[str]


def _pick_strictest_tag(tags: tuple[SensitivityTag, ...]) -> SensitivityTag:
    """Return the highest-precedence SensitivityTag from a tuple of tags."""
    best: SensitivityTag = "PUBLIC"
    best_rank = SENSITIVITY_PRECEDENCE[best]
    for tag in tags:
        rank = SENSITIVITY_PRECEDENCE[tag]
        if rank > best_rank:
            best = tag
            best_rank = rank
    return best


def _dedup_sources(sources: list[ColumnSource]) -> tuple[ColumnSource, ...]:
    """Deduplicate ColumnSource objects while preserving deterministic order."""
    seen: set[tuple[str, str]] = set()
    unique: list[ColumnSource] = []
    for src in sources:
        key = (src.table.lower(), src.column.lower())
        if key not in seen:
            seen.add(key)
            unique.append(src)
    return tuple(unique)


def _merge_lineages(lineages: list[_ExprLineage]) -> _ExprLineage:
    """Combine child expression lineages using strictest tag precedence."""
    if not lineages:
        return _ExprLineage()
    all_sources: list[ColumnSource] = []
    tags: list[SensitivityTag] = []
    is_free_text = False
    is_numeric_financial = False
    for item in lineages:
        all_sources.extend(item.sources)
        tags.append(item.effective_tag)
        is_free_text = is_free_text or item.is_free_text
        is_numeric_financial = is_numeric_financial or item.is_numeric_financial
    return _ExprLineage(
        sources=_dedup_sources(all_sources),
        effective_tag=_pick_strictest_tag(tuple(tags)),
        is_free_text=is_free_text,
        is_numeric_financial=is_numeric_financial,
    )


def _merge_resolved_columns(
    left: _ResolvedColumn,
    right: _ResolvedColumn,
    *,
    output_name: str | None = None,
) -> _ResolvedColumn:
    """Merge two resolved columns (e.g. across UNION branches or USING join keys)."""
    merged = _merge_lineages([left.to_lineage(), right.to_lineage()])
    return _ResolvedColumn(
        name=output_name if output_name is not None else left.name,
        sources=merged.sources,
        effective_tag=merged.effective_tag,
        is_free_text=merged.is_free_text,
        is_numeric_financial=merged.is_numeric_financial,
    )


def _has_pii_high(lineage: _ExprLineage) -> bool:
    """Return True if expression lineage involves any PII_HIGH source."""
    return lineage.effective_tag == "PII_HIGH" or any(
        src.tag == "PII_HIGH" for src in lineage.sources
    )


def _has_sensitive_probe_tag(lineage: _ExprLineage) -> bool:
    """Return True if lineage involves PII_HIGH, FINANCIAL_CONFIDENTIAL, or PSEUDO_KEY."""
    return lineage.effective_tag in _SENSITIVE_PROBE_TAGS or any(
        src.tag in _SENSITIVE_PROBE_TAGS for src in lineage.sources
    )


def _func_name(node: exp.Expression) -> str:
    """Extract canonical uppercase SQL function name from Func or Anonymous AST nodes."""
    if isinstance(node, exp.Anonymous):
        return node.name.upper()
    if isinstance(node, exp.Func):
        return node.sql_name().upper()
    return ""


def _validate_structural_safety(root: exp.Expression) -> None:
    """Verify the AST contains only read-only nodes and no dangerous DB functions."""
    for node in root.walk():
        if isinstance(node, _FORBIDDEN_AST_TYPES):
            raise _GuardBlockError(
                f"Forbidden SQL statement or clause: {type(node).__name__}"
            )
        if isinstance(node, exp.Query):
            if node.args.get("into") is not None:
                raise _GuardBlockError("SELECT ... INTO is prohibited")
            if node.args.get("locks"):
                raise _GuardBlockError(
                    "Row-locking clauses (FOR UPDATE / FOR SHARE) are prohibited"
                )
        if isinstance(node, (exp.Func, exp.Anonymous)):
            fname = _func_name(node)
            if fname in _DANGEROUS_FUNCTION_NAMES:
                raise _GuardBlockError(
                    f"Dangerous database function '{fname}' is prohibited"
                )
        if isinstance(node, exp.Table):
            db_name = (node.db or "").lower()
            cat_name = (node.catalog or "").lower()
            if db_name in _SYSTEM_SCHEMAS or cat_name in _SYSTEM_SCHEMAS:
                schema_label = node.catalog or node.db
                raise _GuardBlockError(
                    f"Access to system schema '{schema_label}' is prohibited"
                )


def _apply_column_aliases(
    cols: list[_ResolvedColumn],
    alias_node: exp.TableAlias | None,
) -> tuple[_ResolvedColumn, ...]:
    """Apply explicit CTE or derived-table column alias lists (e.g. t(a, b))."""
    if alias_node is None or not alias_node.columns:
        return tuple(cols)
    explicit_names = [ident.name for ident in alias_node.columns]
    if len(explicit_names) != len(cols):
        raise _GuardBlockError(
            f"Column alias count ({len(explicit_names)}) does not match query column count ({len(cols)})"
        )
    return tuple(
        _ResolvedColumn(
            name=new_name,
            sources=col.sources,
            effective_tag=col.effective_tag,
            is_free_text=col.is_free_text,
            is_numeric_financial=col.is_numeric_financial,
        )
        for new_name, col in zip(explicit_names, cols, strict=True)
    )


def _references_table_name(node: exp.Expression, target_lower: str) -> bool:
    """Return True if an AST subtree contains an unqualified Table reference to target_lower."""
    for tbl in node.find_all(exp.Table):
        if not tbl.db and not tbl.catalog and tbl.name.lower() == target_lower:
            return True
    return False


def _is_qualifier_quoted(expr: exp.Table | exp.Subquery) -> bool:
    """Determine whether the visible qualifier for a relation came from a quoted identifier."""
    alias_node = expr.args.get("alias")
    if isinstance(alias_node, exp.TableAlias) and isinstance(alias_node.this, exp.Identifier):
        return bool(alias_node.this.quoted)
    if isinstance(expr, exp.Table) and isinstance(expr.this, exp.Identifier):
        return bool(expr.this.quoted)
    return False


def _make_column_ast(col_name: str, qualifier: str | None, quoted_qualifier: bool) -> exp.Column:
    """Build an exp.Column AST node for SELECT * expansion."""
    if qualifier is None:
        return exp.Column(this=exp.Identifier(this=col_name, quoted=False))
    return exp.Column(
        this=exp.Identifier(this=col_name, quoted=False),
        table=exp.Identifier(this=qualifier, quoted=quoted_qualifier),
    )


def _lookup_column_in_relation(
    rel: _RelationSchema,
    col_lower: str,
) -> _ResolvedColumn | None:
    """Look up a column by lowercased name inside a single relation schema."""
    matches = [col for col in rel.columns if col.name.lower() == col_lower]
    if not matches:
        return None
    if len(matches) == 1:
        return matches[0]
    merged = _merge_lineages([m.to_lineage() for m in matches])
    return _ResolvedColumn(
        name=matches[0].name,
        sources=merged.sources,
        effective_tag=merged.effective_tag,
        is_free_text=merged.is_free_text,
        is_numeric_financial=merged.is_numeric_financial,
    )


def _lookup_column_in_frame(
    frame: _ScopeFrame,
    table_name: str,
    col_name: str,
    dialect: Dialect,
) -> _ResolvedColumn:
    """Resolve a column reference across local and enclosing correlated scopes."""
    col_lower = col_name.lower()
    tbl_lower = table_name.lower()

    curr: _ScopeFrame | None = frame
    while curr is not None:
        if tbl_lower:
            rel = curr.by_qualifier.get(tbl_lower)
            if rel is not None:
                found = _lookup_column_in_relation(rel, col_lower)
                if found is None:
                    raise _GuardBlockError(
                        f"Unknown column '{table_name}.{col_name}' in dialect '{dialect}'"
                    )
                return found
        else:
            if col_lower in curr.using_columns:
                return curr.using_columns[col_lower]
            hits: list[_ResolvedColumn] = []
            for rel in curr.relations:
                found = _lookup_column_in_relation(rel, col_lower)
                if found is not None:
                    hits.append(found)
            if len(hits) == 1:
                return hits[0]
            if len(hits) > 1:
                raise _GuardBlockError(f"Ambiguous column reference '{col_name}'")
        curr = curr.parent

    ref_text = f"{table_name}.{col_name}" if table_name else col_name
    raise _GuardBlockError(f"Unknown column '{ref_text}'")


def _resolve_column_node(
    node: exp.Column,
    frame: _ScopeFrame,
    ctx: _GuardContext,
    *,
    select_aliases: dict[str, _ResolvedColumn] | None,
    clause: str,
) -> _ResolvedColumn:
    """Resolve an exp.Column node in the active clause scope."""
    if isinstance(node.this, exp.Star):
        raise _GuardBlockError(
            "Wildcard '*' is only permitted in direct SELECT projection lists or COUNT(*)"
        )
    col_name = node.name
    tbl_name = node.table

    if clause in ("ORDER BY", "GROUP BY", "HAVING") and not tbl_name and not node.db:
        alias_col = select_aliases.get(col_name.lower()) if select_aliases else None
        base_col: _ResolvedColumn | None = None
        try:
            base_col = _lookup_column_in_frame(frame, "", col_name, ctx.dialect)
        except _GuardBlockError as exc:
            if alias_col is None:
                raise exc
        if alias_col is not None and base_col is not None:
            return _merge_resolved_columns(alias_col, base_col, output_name=alias_col.name)
        if alias_col is not None:
            return alias_col
        assert base_col is not None
        return base_col

    return _lookup_column_in_frame(frame, tbl_name, col_name, ctx.dialect)


def _is_probing_node(node: exp.Expression) -> bool:
    """Return True if an AST node represents a string/byte probing function or operator."""
    if isinstance(node, _PROBING_AST_TYPES):
        return True
    if isinstance(node, (exp.Func, exp.Anonymous)):
        return _func_name(node) in _PROBING_FUNCTION_NAMES
    return False


def _eval_expr(
    node: exp.Expression,
    frame: _ScopeFrame,
    ctx: _GuardContext,
    *,
    select_aliases: dict[str, _ResolvedColumn] | None = None,
    clause: str = "SELECT",
) -> _ExprLineage:
    """Recursively validate an expression subtree and compute its strictest lineage."""
    if isinstance(node, exp.Exists):
        inner = node.this
        if not isinstance(inner, exp.Query):
            raise _GuardBlockError("Invalid EXISTS subquery")
        inner_cols = _resolve_query(inner, frame, ctx)
        inner_lineage = _merge_lineages([col.to_lineage() for col in inner_cols])
        if ctx.role != "dba" and _has_pii_high(inner_lineage):
            raise _GuardBlockError(
                f"EXISTS subquery referencing PII_HIGH column is prohibited for role '{ctx.role}'"
            )
        return inner_lineage

    if isinstance(node, exp.Subquery):
        if not isinstance(node.this, exp.Query):
            raise _GuardBlockError("Unsupported subquery expression")
        inner_cols = _resolve_query(node.this, frame, ctx)
        return _merge_lineages([col.to_lineage() for col in inner_cols])

    if isinstance(node, exp.Query):
        inner_cols = _resolve_query(node, frame, ctx)
        return _merge_lineages([col.to_lineage() for col in inner_cols])

    if isinstance(node, (exp.Count, exp.CountIf)):
        if isinstance(node, exp.Count) and isinstance(node.this, exp.Star):
            # COUNT(*) counts rows without projecting or inspecting sensitive column data.
            return _ExprLineage()
        child_lineages = [
            _eval_expr(child, frame, ctx, select_aliases=select_aliases, clause=clause)
            for child in node.iter_expressions()
        ]
        combined = _merge_lineages(child_lineages)
        effective_tag: SensitivityTag = (
            "PUBLIC"
            if combined.effective_tag == "FINANCIAL_CONFIDENTIAL"
            else combined.effective_tag
        )
        return _ExprLineage(
            sources=combined.sources,
            effective_tag=effective_tag,
            is_free_text=False,
            is_numeric_financial=False,
        )

    if isinstance(node, exp.Star):
        raise _GuardBlockError(
            "Wildcard '*' is only permitted in direct SELECT projection lists or COUNT(*)"
        )

    if isinstance(node, exp.Column):
        resolved = _resolve_column_node(
            node,
            frame,
            ctx,
            select_aliases=select_aliases,
            clause=clause,
        )
        return resolved.to_lineage()

    if isinstance(node, exp.Filter):
        this_node = node.this
        filter_node = node.expression
        this_lineage = (
            _eval_expr(
                this_node,
                frame,
                ctx,
                select_aliases=select_aliases,
                clause=clause,
            )
            if isinstance(this_node, exp.Expression)
            else _ExprLineage()
        )
        filter_lineage = (
            _eval_expr(
                filter_node,
                frame,
                ctx,
                select_aliases=select_aliases,
                clause="WHERE",
            )
            if isinstance(filter_node, exp.Expression)
            else _ExprLineage()
        )
        if ctx.role != "dba" and _has_pii_high(filter_lineage):
            raise _GuardBlockError(
                f"FILTER (WHERE ...) predicate on PII_HIGH column is prohibited for role '{ctx.role}'"
            )
        combined = _merge_lineages([this_lineage, filter_lineage])
        filter_tag: SensitivityTag = (
            combined.effective_tag
            if _has_pii_high(combined)
            else this_lineage.effective_tag
        )
        return _ExprLineage(
            sources=combined.sources,
            effective_tag=filter_tag,
            is_free_text=this_lineage.is_free_text,
            is_numeric_financial=this_lineage.is_numeric_financial,
        )

    if isinstance(node, exp.Window):
        # Validate window expression, PARTITION BY, and ORDER BY against sensitive/PII_HIGH probes.
        partition_nodes = list(node.args.get("partition_by") or [])
        partition_set = {id(p) for p in partition_nodes}
        order_node = node.args.get("order")
        child_lineages: list[_ExprLineage] = []
        this_lineage: _ExprLineage | None = None

        for child in node.iter_expressions():
            if child is order_node and isinstance(child, exp.Order):
                order_lineage = _eval_expr(
                    child,
                    frame,
                    ctx,
                    select_aliases=select_aliases,
                    clause="WINDOW_ORDER",
                )
                if ctx.role != "dba" and _has_pii_high(order_lineage):
                    raise _GuardBlockError(
                        f"Window ORDER BY on PII_HIGH column is prohibited for role '{ctx.role}'"
                    )
                child_lineages.append(order_lineage)
            elif id(child) in partition_set:
                part_lineage = _eval_expr(
                    child,
                    frame,
                    ctx,
                    select_aliases=select_aliases,
                    clause="WINDOW_PARTITION",
                )
                if ctx.role != "dba" and _has_pii_high(part_lineage):
                    raise _GuardBlockError(
                        f"Window PARTITION BY on PII_HIGH column is prohibited for role '{ctx.role}'"
                    )
                child_lineages.append(part_lineage)
            else:
                part_or_this = _eval_expr(
                    child,
                    frame,
                    ctx,
                    select_aliases=select_aliases,
                    clause=clause,
                )
                if child is node.this:
                    this_lineage = part_or_this
                    if ctx.role != "dba":
                        if _has_pii_high(part_or_this):
                            raise _GuardBlockError(
                                f"Window function over PII_HIGH column is prohibited for role '{ctx.role}'"
                            )
                        if (
                            isinstance(child, _VALUE_WINDOW_AST_TYPES)
                            or _func_name(child) in _VALUE_WINDOW_FUNCTION_NAMES
                        ) and _has_sensitive_probe_tag(part_or_this):
                            label = _func_name(child) or type(child).__name__.upper()
                            raise _GuardBlockError(
                                f"Cross-row window function '{label}' on {part_or_this.effective_tag} column is prohibited for role '{ctx.role}'"
                            )
                child_lineages.append(part_or_this)

        combined = _merge_lineages(child_lineages)
        if this_lineage is not None:
            window_tag: SensitivityTag = (
                combined.effective_tag
                if _has_pii_high(combined)
                else this_lineage.effective_tag
            )
            return _ExprLineage(
                sources=combined.sources,
                effective_tag=window_tag,
                is_free_text=this_lineage.is_free_text,
                is_numeric_financial=this_lineage.is_numeric_financial,
            )
        return combined

    child_lineages = [
        _eval_expr(child, frame, ctx, select_aliases=select_aliases, clause=clause)
        for child in node.iter_expressions()
    ]
    combined = _merge_lineages(child_lineages)

    if ctx.role != "dba":
        if _is_probing_node(node) and _has_sensitive_probe_tag(combined):
            label = _func_name(node) or type(node).__name__.upper()
            raise _GuardBlockError(
                f"Probing function/operator '{label}' on {combined.effective_tag} column is prohibited for role '{ctx.role}'"
            )
        if isinstance(node, (exp.Case, exp.If)) and _has_pii_high(combined):
            raise _GuardBlockError(
                f"PII_HIGH column reference inside CASE/IF expression is prohibited for role '{ctx.role}'"
            )
        if isinstance(node, _BOOLEAN_PROBE_TYPES) and _has_pii_high(combined):
            raise _GuardBlockError(
                f"Boolean comparison/probe ({type(node).__name__}) on PII_HIGH column is prohibited for role '{ctx.role}'"
            )

    return combined


def _validate_join_on(
    on_expr: exp.Expression,
    frame: _ScopeFrame,
    ctx: _GuardContext,
) -> None:
    """Validate JOIN ... ON predicates: block PII_HIGH and allow only col1 = col2 on PSEUDO_KEY."""
    on_lineage = _eval_expr(on_expr, frame, ctx, clause="JOIN_ON")
    if ctx.role == "dba":
        return

    if _has_pii_high(on_lineage):
        raise _GuardBlockError(
            f"PII_HIGH column reference in JOIN ... ON is prohibited for role '{ctx.role}'"
        )

    for col_node in on_expr.find_all(exp.Column):
        # Nested subqueries inside JOIN ... ON are validated under their own scope rules.
        if col_node.find_ancestor(exp.Query, exp.Subquery) is not on_expr.find_ancestor(
            exp.Query, exp.Subquery
        ):
            continue
        col_resolved = _resolve_column_node(
            col_node,
            frame,
            ctx,
            select_aliases=None,
            clause="JOIN_ON",
        )
        if col_resolved.effective_tag != "PSEUDO_KEY" and not any(
            src.tag == "PSEUDO_KEY" for src in col_resolved.sources
        ):
            continue

        parent = col_node.parent
        if not isinstance(parent, exp.EQ):
            raise _GuardBlockError(
                f"PSEUDO_KEY '{col_node.sql(dialect=ctx.dialect)}' in JOIN ... ON may only appear in column-to-column equality"
            )
        sibling = parent.expression if parent.this is col_node else parent.this
        if not isinstance(sibling, exp.Column) or isinstance(sibling.this, exp.Star):
            raise _GuardBlockError(
                f"Literal or expression comparison against PSEUDO_KEY '{col_node.sql(dialect=ctx.dialect)}' in JOIN ... ON is prohibited"
            )

        # Ensure the equality predicate is not negated or combined with OR/CASE inside ON.
        ancestor = parent
        while ancestor is not None and ancestor is not on_expr:
            ancestor = ancestor.parent
            if ancestor is None:
                break
            if not isinstance(ancestor, (exp.And, exp.Paren)):
                raise _GuardBlockError(
                    "PSEUDO_KEY equality in JOIN ... ON cannot be wrapped in OR, NOT, or conditional expressions"
                )


def _resolve_with_ctes(
    with_clause: exp.With | None,
    parent_frame: _ScopeFrame | None,
    ctx: _GuardContext,
) -> _ScopeFrame:
    """Resolve WITH (and WITH RECURSIVE) CTEs into a new lexical _ScopeFrame."""
    base_ctes = dict(parent_frame.ctes) if parent_frame is not None else {}
    frame = _ScopeFrame(
        ctes=base_ctes,
        relations=[],
        by_qualifier={},
        using_columns={},
        parent=parent_frame,
    )
    if with_clause is None:
        return frame

    is_recursive_with = bool(with_clause.args.get("recursive"))
    for cte in with_clause.expressions:
        if not isinstance(cte, exp.CTE):
            raise _GuardBlockError(f"Unsupported WITH item: {type(cte).__name__}")
        alias_node = cte.args.get("alias")
        if not isinstance(alias_node, exp.TableAlias) or not alias_node.name:
            raise _GuardBlockError("CTE requires an explicit alias")
        cte_name = alias_node.name.lower()
        inner_query = cte.this
        if not isinstance(inner_query, (exp.Select, exp.Union, exp.Intersect, exp.Except)):
            raise _GuardBlockError(
                f"CTE '{alias_node.name}' must be a SELECT or set operation"
            )

        if isinstance(inner_query, exp.SetOperation) and (
            is_recursive_with
            or _references_table_name(inner_query.expression, cte_name)
        ):
            anchor_cols = _resolve_query(inner_query.this, frame, ctx)
            prelim_cols = _apply_column_aliases(anchor_cols, alias_node)
            frame.ctes[cte_name] = _RelationSchema(
                qualifier=alias_node.name,
                quoted_qualifier=_is_qualifier_quoted(
                    exp.Table(this=exp.Identifier(this=alias_node.name, quoted=False))
                ),
                columns=prelim_cols,
            )
            step_cols = _resolve_query(inner_query.expression, frame, ctx)
            if len(anchor_cols) != len(step_cols):
                raise _GuardBlockError(
                    f"Recursive CTE '{alias_node.name}' column count mismatch"
                )
            merged_cols = [
                _merge_resolved_columns(left, right)
                for left, right in zip(anchor_cols, step_cols, strict=True)
            ]
            final_cols = _apply_column_aliases(merged_cols, alias_node)
        else:
            inner_cols = _resolve_query(inner_query, frame, ctx)
            final_cols = _apply_column_aliases(inner_cols, alias_node)

        frame.ctes[cte_name] = _RelationSchema(
            qualifier=alias_node.name,
            quoted_qualifier=bool(
                isinstance(alias_node.this, exp.Identifier) and alias_node.this.quoted
            ),
            columns=final_cols,
        )
    return frame


def _bind_from_source(
    source_expr: exp.Expression,
    select_frame: _ScopeFrame,
    ctx: _GuardContext,
) -> _RelationSchema:
    """Resolve a FROM or JOIN target (base table, CTE, or derived subquery) into _RelationSchema."""
    if isinstance(source_expr, exp.Table):
        table_name = source_expr.name
        if not table_name:
            raise _GuardBlockError("Empty table reference")
        alias_node = source_expr.args.get("alias")
        raw_qualifier = (
            alias_node.name
            if isinstance(alias_node, exp.TableAlias) and alias_node.name
            else table_name
        )
        quoted_qual = _is_qualifier_quoted(source_expr)

        if not source_expr.db and not source_expr.catalog and table_name.lower() in select_frame.ctes:
            cte_schema = select_frame.ctes[table_name.lower()]
            cols = _apply_column_aliases(
                list(cte_schema.columns),
                alias_node if isinstance(alias_node, exp.TableAlias) else None,
            )
            rel = _RelationSchema(
                qualifier=raw_qualifier,
                quoted_qualifier=quoted_qual,
                columns=cols,
            )
        else:
            table_schema = ctx.catalog.get_table(table_name)
            if table_schema is None:
                raise _GuardBlockError(
                    f"Unknown table '{source_expr.sql(dialect=ctx.dialect)}'"
                )
            ctx.referenced_tables.add(table_schema.table_name)
            base_cols = [
                _ResolvedColumn(
                    name=col.column_name,
                    sources=(
                        ColumnSource(
                            table=table_schema.table_name,
                            column=col.column_name,
                            tag=col.tag,
                            is_free_text=col.is_free_text,
                            is_numeric_financial=col.is_numeric_financial,
                        ),
                    ),
                    effective_tag=col.tag,
                    is_free_text=col.is_free_text,
                    is_numeric_financial=col.is_numeric_financial,
                )
                for col in table_schema.columns
            ]
            cols = _apply_column_aliases(
                base_cols,
                alias_node if isinstance(alias_node, exp.TableAlias) else None,
            )
            rel = _RelationSchema(
                qualifier=raw_qualifier,
                quoted_qualifier=quoted_qual,
                columns=cols,
            )
    elif isinstance(source_expr, exp.Subquery):
        inner = source_expr.this
        if not isinstance(inner, (exp.Select, exp.Union, exp.Intersect, exp.Except)):
            raise _GuardBlockError(
                f"Unsupported FROM subquery type: {type(inner).__name__}"
            )
        inner_cols = _resolve_query(inner, select_frame, ctx)
        alias_node = source_expr.args.get("alias")
        cols = _apply_column_aliases(
            inner_cols,
            alias_node if isinstance(alias_node, exp.TableAlias) else None,
        )
        raw_qualifier = (
            alias_node.name
            if isinstance(alias_node, exp.TableAlias) and alias_node.name
            else None
        )
        rel = _RelationSchema(
            qualifier=raw_qualifier,
            quoted_qualifier=_is_qualifier_quoted(source_expr),
            columns=cols,
        )
    else:
        raise _GuardBlockError(
            f"Unsupported FROM/JOIN source: {type(source_expr).__name__}"
        )

    if rel.qualifier is not None:
        qual_key = rel.qualifier.lower()
        if qual_key in select_frame.by_qualifier:
            raise _GuardBlockError(
                f"Duplicate table or alias '{rel.qualifier}' in FROM/JOIN"
            )
        select_frame.by_qualifier[qual_key] = rel
    select_frame.relations.append(rel)
    return rel


def _handle_join_using_or_natural(
    join: exp.Join,
    new_rel: _RelationSchema,
    prior_relations: list[_RelationSchema],
    select_frame: _ScopeFrame,
    ctx: _GuardContext,
) -> set[str]:
    """Handle JOIN ... USING (...) and NATURAL JOIN column resolution and PII_HIGH checks."""
    merged_keys: set[str] = set()
    using_nodes = join.args.get("using") or []
    is_natural = (join.args.get("method") or "").upper() == "NATURAL"

    candidate_names: list[str] = []
    if using_nodes:
        candidate_names = [ident.name for ident in using_nodes if ident.name]
    elif is_natural:
        prior_names = {col.name.lower() for rel in prior_relations for col in rel.columns}
        candidate_names = [
            col.name for col in new_rel.columns if col.name.lower() in prior_names
        ]

    for col_name in candidate_names:
        col_lower = col_name.lower()
        right_col = _lookup_column_in_relation(new_rel, col_lower)
        left_hits = [
            found
            for rel in prior_relations
            if (found := _lookup_column_in_relation(rel, col_lower)) is not None
        ]
        if right_col is None or not left_hits:
            raise _GuardBlockError(f"Unknown column '{col_name}' in JOIN USING")
        combined = right_col
        for left_col in left_hits:
            combined = _merge_resolved_columns(
                left_col, combined, output_name=left_col.name
            )
        if ctx.role != "dba" and _has_pii_high(combined.to_lineage()):
            raise _GuardBlockError(
                f"JOIN on PII_HIGH column '{col_name}' is prohibited for role '{ctx.role}'"
            )
        select_frame.using_columns[col_lower] = combined
        merged_keys.add(col_lower)
    return merged_keys


def _validate_order_by(
    order: exp.Order | None,
    projections: list[_ResolvedColumn],
    frame: _ScopeFrame,
    select_aliases: dict[str, _ResolvedColumn],
    ctx: _GuardContext,
) -> None:
    """Validate ORDER BY items, including ordinal integer positions and alias references."""
    if order is None:
        return
    for item in order.expressions:
        if not isinstance(item, exp.Ordered):
            continue
        target = item.this
        if isinstance(target, exp.Literal) and target.is_int:
            pos = int(str(target.this))
            if pos < 1 or pos > len(projections):
                raise _GuardBlockError(
                    f"ORDER BY ordinal position {pos} is out of range"
                )
            proj = projections[pos - 1]
            if ctx.role != "dba" and _has_pii_high(proj.to_lineage()):
                raise _GuardBlockError(
                    f"ORDER BY ordinal {pos} references PII_HIGH column '{proj.name}' for role '{ctx.role}'"
                )
            continue

        if (
            isinstance(target, exp.Neg)
            and isinstance(target.this, exp.Literal)
            and target.this.is_int
        ):
            raise _GuardBlockError("Negative ORDER BY ordinal position is invalid")

        lineage = _eval_expr(
            target,
            frame,
            ctx,
            select_aliases=select_aliases,
            clause="ORDER BY",
        )
        if ctx.role != "dba" and _has_pii_high(lineage):
            raise _GuardBlockError(
                f"ORDER BY on PII_HIGH column is prohibited for role '{ctx.role}'"
            )


def _build_select_alias_map(
    projections: list[_ResolvedColumn],
) -> dict[str, _ResolvedColumn]:
    """Build case-insensitive map of projected output names for ORDER BY / GROUP BY / HAVING."""
    alias_map: dict[str, _ResolvedColumn] = {}
    for col in projections:
        key = col.name.lower()
        if key in alias_map:
            alias_map[key] = _merge_resolved_columns(
                alias_map[key], col, output_name=col.name
            )
        else:
            alias_map[key] = col
    return alias_map


def _projection_output_name(expr: exp.Expression, lineage: _ExprLineage) -> str:
    """Derive deterministic output column name matching SQL projection semantics."""
    if isinstance(expr, exp.Alias):
        return expr.alias
    if isinstance(expr, exp.Column) and not isinstance(expr.this, exp.Star):
        if len(lineage.sources) == 1 and lineage.sources[0].column.lower() == expr.name.lower():
            return lineage.sources[0].column
        return expr.name
    if expr.output_name:
        return expr.output_name
    return expr.sql(dialect="sqlite")


def _resolve_select(
    select: exp.Select,
    active_frame: _ScopeFrame,
    ctx: _GuardContext,
) -> list[_ResolvedColumn]:
    """Resolve FROM/JOIN relations, expand SELECT * wildcards, and validate all SELECT clauses."""
    select_frame = _ScopeFrame(
        ctes=dict(active_frame.ctes),
        relations=[],
        by_qualifier={},
        using_columns={},
        parent=active_frame,
    )

    suppressed_star_cols: dict[int, set[str]] = {}
    from_clause = select.args.get("from_")
    if isinstance(from_clause, exp.From) and from_clause.this is not None:
        _bind_from_source(from_clause.this, select_frame, ctx)

    for join in select.args.get("joins") or []:
        if not isinstance(join, exp.Join) or join.this is None:
            raise _GuardBlockError("Unsupported JOIN clause")
        prior = list(select_frame.relations)
        new_rel = _bind_from_source(join.this, select_frame, ctx)
        merged_keys = _handle_join_using_or_natural(
            join, new_rel, prior, select_frame, ctx
        )
        if merged_keys:
            suppressed_star_cols[id(new_rel)] = merged_keys
        on_expr = join.args.get("on")
        if on_expr is not None:
            _validate_join_on(on_expr, select_frame, ctx)

    new_expressions: list[exp.Expression] = []
    resolved_projections: list[_ResolvedColumn] = []

    for expr in select.expressions:
        if isinstance(expr, exp.Star):
            if not select_frame.relations:
                raise _GuardBlockError("SELECT * requires at least one FROM source")
            for rel in select_frame.relations:
                skip_cols = suppressed_star_cols.get(id(rel), set())
                for col in rel.columns:
                    if col.name.lower() in skip_cols:
                        continue
                    new_expressions.append(
                        _make_column_ast(col.name, rel.qualifier, rel.quoted_qualifier)
                    )
                    resolved_projections.append(col)
        elif isinstance(expr, exp.Column) and isinstance(expr.this, exp.Star):
            tbl_key = expr.table.lower()
            rel = select_frame.by_qualifier.get(tbl_key)
            if rel is None:
                raise _GuardBlockError(
                    f"Unknown table or alias '{expr.table}' in '{expr.sql(dialect=ctx.dialect)}'"
                )
            for col in rel.columns:
                new_expressions.append(
                    _make_column_ast(col.name, rel.qualifier, rel.quoted_qualifier)
                )
                resolved_projections.append(col)
        else:
            lineage = _eval_expr(expr, select_frame, ctx, clause="SELECT")
            out_name = _projection_output_name(expr, lineage)
            new_expressions.append(expr)
            resolved_projections.append(
                _ResolvedColumn(
                    name=out_name,
                    sources=lineage.sources,
                    effective_tag=lineage.effective_tag,
                    is_free_text=lineage.is_free_text,
                    is_numeric_financial=lineage.is_numeric_financial,
                )
            )

    if not new_expressions:
        raise _GuardBlockError("SELECT projection list cannot be empty")
    select.set("expressions", new_expressions)

    select_aliases = _build_select_alias_map(resolved_projections)

    where_clause = select.args.get("where")
    if isinstance(where_clause, exp.Where) and where_clause.this is not None:
        where_lineage = _eval_expr(where_clause.this, select_frame, ctx, clause="WHERE")
        if ctx.role != "dba" and _has_pii_high(where_lineage):
            raise _GuardBlockError(
                f"WHERE predicate on PII_HIGH column is prohibited for role '{ctx.role}'"
            )

    group_clause = select.args.get("group")
    if isinstance(group_clause, exp.Group):
        for g_expr in group_clause.iter_expressions():
            if isinstance(g_expr, exp.Literal) and g_expr.is_int:
                pos = int(str(g_expr.this))
                if pos < 1 or pos > len(resolved_projections):
                    raise _GuardBlockError(
                        f"GROUP BY ordinal position {pos} is out of range"
                    )
                proj = resolved_projections[pos - 1]
                if ctx.role != "dba" and _has_pii_high(proj.to_lineage()):
                    raise _GuardBlockError(
                        f"GROUP BY ordinal {pos} references PII_HIGH column '{proj.name}' for role '{ctx.role}'"
                    )
                continue
            group_lineage = _eval_expr(
                g_expr,
                select_frame,
                ctx,
                select_aliases=select_aliases,
                clause="GROUP BY",
            )
            if ctx.role != "dba" and _has_pii_high(group_lineage):
                raise _GuardBlockError(
                    f"GROUP BY on PII_HIGH column is prohibited for role '{ctx.role}'"
                )

    having_clause = select.args.get("having")
    if isinstance(having_clause, exp.Having) and having_clause.this is not None:
        having_lineage = _eval_expr(
            having_clause.this,
            select_frame,
            ctx,
            select_aliases=select_aliases,
            clause="HAVING",
        )
        if ctx.role != "dba" and _has_pii_high(having_lineage):
            raise _GuardBlockError(
                f"HAVING predicate on PII_HIGH column is prohibited for role '{ctx.role}'"
            )

    qualify_clause = select.args.get("qualify")
    if isinstance(qualify_clause, exp.Qualify) and qualify_clause.this is not None:
        qualify_lineage = _eval_expr(
            qualify_clause.this,
            select_frame,
            ctx,
            select_aliases=select_aliases,
            clause="QUALIFY",
        )
        if ctx.role != "dba" and _has_pii_high(qualify_lineage):
            raise _GuardBlockError(
                f"QUALIFY predicate on PII_HIGH column is prohibited for role '{ctx.role}'"
            )

    for win_node in select.args.get("windows") or []:
        if isinstance(win_node, exp.Expression):
            _eval_expr(
                win_node,
                select_frame,
                ctx,
                select_aliases=select_aliases,
                clause="WINDOW",
            )

    order_clause = select.args.get("order")
    if isinstance(order_clause, exp.Order):
        _validate_order_by(
            order_clause,
            resolved_projections,
            select_frame,
            select_aliases,
            ctx,
        )

    for bound_key in ("limit", "offset"):
        bound_node = select.args.get(bound_key)
        if isinstance(bound_node, exp.Expression):
            bound_lineage = _eval_expr(
                bound_node, select_frame, ctx, clause=bound_key.upper()
            )
            if ctx.role != "dba" and _has_pii_high(bound_lineage):
                raise _GuardBlockError(
                    f"PII_HIGH reference inside {bound_key.upper()} is prohibited for role '{ctx.role}'"
                )

    return resolved_projections


def _resolve_query(
    query: exp.Query,
    parent_frame: _ScopeFrame | None,
    ctx: _GuardContext,
) -> list[_ResolvedColumn]:
    """Resolve CTEs, set operations (UNION/INTERSECT/EXCEPT), and SELECT statements."""
    with_clause = query.args.get("with_")
    active_frame = _resolve_with_ctes(
        with_clause if isinstance(with_clause, exp.With) else None,
        parent_frame,
        ctx,
    )

    if isinstance(query, exp.Select):
        return _resolve_select(query, active_frame, ctx)

    if isinstance(query, (exp.Union, exp.Intersect, exp.Except)):
        left_query = query.this
        right_query = query.expression
        if not isinstance(left_query, exp.Query) or not isinstance(right_query, exp.Query):
            raise _GuardBlockError("Invalid set operation operand")

        left_cols = _resolve_query(left_query, active_frame, ctx)
        right_cols = _resolve_query(right_query, active_frame, ctx)
        if len(left_cols) != len(right_cols):
            raise _GuardBlockError(
                f"Set operation column count mismatch ({len(left_cols)} vs {len(right_cols)})"
            )
        merged = [
            _merge_resolved_columns(
                left_col,
                right_col,
                output_name=left_col.name or right_col.name,
            )
            for left_col, right_col in zip(left_cols, right_cols, strict=True)
        ]
        set_aliases = _build_select_alias_map(merged)

        order_clause = query.args.get("order")
        if isinstance(order_clause, exp.Order):
            _validate_order_by(
                order_clause,
                merged,
                active_frame,
                set_aliases,
                ctx,
            )

        for bound_key in ("limit", "offset"):
            bound_node = query.args.get(bound_key)
            if isinstance(bound_node, exp.Expression):
                bound_lineage = _eval_expr(
                    bound_node, active_frame, ctx, clause=bound_key.upper()
                )
                if ctx.role != "dba" and _has_pii_high(bound_lineage):
                    raise _GuardBlockError(
                        f"PII_HIGH reference inside {bound_key.upper()} is prohibited for role '{ctx.role}'"
                    )
        return merged

    raise _GuardBlockError(f"Unsupported query node: {type(query).__name__}")


def _is_window_function_call(node: exp.Expression) -> bool:
    """Return True if node is the direct target (with optional window wrappers) of OVER."""
    cur = node
    while isinstance(cur.parent, _WINDOW_THIS_WRAPPERS) and cur.parent.this is cur:
        cur = cur.parent
    return isinstance(cur.parent, exp.Window) and cur.parent.this is cur


def _select_uses_group_or_aggregate(select: exp.Select) -> bool:
    """Return True if this SELECT level uses GROUP BY or a non-window SQL aggregate."""
    if select.args.get("group") is not None:
        return True
    for node in select.walk(prune=lambda n: n is not select and isinstance(n, exp.Query)):
        if node is select:
            continue
        if isinstance(node, exp.AggFunc) and not _is_window_function_call(node):
            return True
        if (
            isinstance(node, exp.Anonymous)
            and _func_name(node) in _EXTRA_AGGREGATE_FUNCTION_NAMES
            and not _is_window_function_call(node)
        ):
            return True
    return False


def _apply_k_anonymity_guard(root: exp.Query, min_k_anonymity: int) -> None:
    """Inject/merge HAVING COUNT(*) >= k on every grouped or aggregated SELECT subtree."""
    for select in root.find_all(exp.Select):
        if not _select_uses_group_or_aggregate(select):
            continue
        k_cond = exp.GTE(
            this=exp.Count(this=exp.Star()),
            expression=exp.Literal.number(min_k_anonymity),
        )
        existing_having = select.args.get("having")
        if isinstance(existing_having, exp.Having) and existing_having.this is not None:
            existing_having.set(
                "this",
                exp.And(
                    this=exp.Paren(this=existing_having.this),
                    expression=k_cond,
                ),
            )
        else:
            select.set("having", exp.Having(this=k_cond))


def validate_and_resolve(
    sql: str,
    dialect: Dialect,
    role: Role,
    catalog: SensitivityCatalog,
    *,
    min_k_anonymity: int = 5,
) -> GuardDecision:
    """Validate SQL via sqlglot AST, expand wildcards, attribute lineage, and enforce k-anonymity."""
    if (
        isinstance(min_k_anonymity, bool)
        or not isinstance(min_k_anonymity, int)
        or min_k_anonymity < 1
    ):
        raise ValueError(
            f"min_k_anonymity must be an integer >= 1, got {min_k_anonymity!r}"
        )

    if not sql or not sql.strip():
        return GuardDecision(allowed=False, block_reason="Empty SQL query")

    try:
        parsed = sqlglot.parse(sql, read=dialect)
    except SqlglotError as exc:
        return GuardDecision(allowed=False, block_reason=f"SQL parse error: {exc}")

    if len(parsed) != 1 or parsed[0] is None:
        return GuardDecision(
            allowed=False,
            block_reason="Only single-statement SQL queries are allowed",
        )

    root = parsed[0]
    if not isinstance(root, (exp.Select, exp.Union, exp.Intersect, exp.Except)):
        return GuardDecision(
            allowed=False,
            block_reason=f"Only read-only SELECT queries are allowed (got {type(root).__name__})",
        )

    try:
        _validate_structural_safety(root)
        ctx = _GuardContext(
            dialect=dialect,
            role=role,
            catalog=catalog,
            referenced_tables=set(),
        )
        resolved = _resolve_query(root, None, ctx)
        if role != "dba":
            _apply_k_anonymity_guard(root, min_k_anonymity)
        rewritten_sql = root.sql(dialect=dialect)
    except _GuardBlockError as exc:
        return GuardDecision(allowed=False, block_reason=exc.reason)

    return GuardDecision(
        allowed=True,
        block_reason=None,
        rewritten_sql=rewritten_sql,
        projections=[col.to_projected_column() for col in resolved],
        referenced_tables=sorted(ctx.referenced_tables),
    )
