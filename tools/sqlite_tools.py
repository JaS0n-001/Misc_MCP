from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any, Dict, List

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, ensure_file, err, ok, validate_count


def get_dependency_flags() -> Dict[str, bool]:
    return {"sqlite3_builtin": True}


def get_feature_flags() -> Dict[str, bool]:
    return {
        "sqlite_tables": True,
        "sqlite_query": True,
        "sqlite_search": True,
        "sqlite_dump_blob": True,
    }


def _connect_readonly(db_path: str) -> sqlite3.Connection:
    path = ensure_file(db_path)
    uri = f"file:{path.as_posix()}?mode=ro"
    connection = sqlite3.connect(uri, uri=True)
    connection.row_factory = sqlite3.Row
    return connection


def _list_tables(connection: sqlite3.Connection) -> List[str]:
    cursor = connection.execute(
        """
        SELECT name
        FROM sqlite_master
        WHERE type='table' AND name NOT LIKE 'sqlite_%'
        ORDER BY name
        """
    )
    return [row[0] for row in cursor.fetchall()]


def register_sqlite_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def sqlite_tables(db_path: str) -> Dict[str, Any]:
        """List SQLite tables together with their columns."""
        try:
            with _connect_readonly(db_path) as connection:
                tables = []
                for table_name in _list_tables(connection):
                    safe_table = table_name.replace("'", "''")
                    pragma = connection.execute(f"PRAGMA table_info('{safe_table}')")
                    columns = [
                        {
                            "cid": row["cid"],
                            "name": row["name"],
                            "type": row["type"],
                            "notnull": bool(row["notnull"]),
                            "default": row["dflt_value"],
                            "pk": bool(row["pk"]),
                        }
                        for row in pragma.fetchall()
                    ]
                    tables.append({"table": table_name, "columns": columns})
                return ok({"count": len(tables), "tables": tables})
        except Exception as exc:
            return err(f"sqlite_tables failed: {exc}")

    @mcp.tool()
    def sqlite_query(db_path: str, sql: str, limit: int = 200) -> Dict[str, Any]:
        """Run a read-only SQLite SELECT query."""
        try:
            validate_count(limit, 1, 5000)
            normalized = sql.strip().lower()
            if not normalized.startswith("select") and not normalized.startswith("with"):
                return err("sqlite_query only allows SELECT or WITH queries")
            with _connect_readonly(db_path) as connection:
                cursor = connection.execute(sql)
                rows = [dict(row) for row in cursor.fetchmany(limit)]
                return ok({"row_count": len(rows), "rows": rows, "truncated": len(rows) == limit})
        except Exception as exc:
            return err(f"sqlite_query failed: {exc}")

    @mcp.tool()
    def sqlite_search(db_path: str, keyword: str, limit: int = 100) -> Dict[str, Any]:
        """Search text-like columns across every SQLite table."""
        try:
            validate_count(limit, 1, 2000)
            matches = []
            with _connect_readonly(db_path) as connection:
                for table_name in _list_tables(connection):
                    safe_table = table_name.replace("'", "''")
                    pragma = connection.execute(f"PRAGMA table_info('{safe_table}')")
                    columns = [row["name"] for row in pragma.fetchall()]
                    if not columns:
                        continue
                    for column in columns:
                        safe_column = column.replace('"', '""')
                        sql = (
                            f'SELECT rowid AS "__rowid", "{safe_column}" AS value '
                            f"FROM '{safe_table}' "
                            f'WHERE CAST("{safe_column}" AS TEXT) LIKE ? '
                            f"LIMIT ?"
                        )
                        try:
                            cursor = connection.execute(sql, (f"%{keyword}%", limit))
                            for row in cursor.fetchall():
                                matches.append(
                                    {
                                        "table": table_name,
                                        "column": column,
                                        "rowid": row["__rowid"],
                                        "value": str(row["value"])[:400],
                                    }
                                )
                                if len(matches) >= limit:
                                    return ok({"count": len(matches), "matches": matches, "truncated": True})
                        except sqlite3.DatabaseError:
                            continue
            return ok({"count": len(matches), "matches": matches, "truncated": False})
        except Exception as exc:
            return err(f"sqlite_search failed: {exc}")

    @mcp.tool()
    def sqlite_dump_blob(
        db_path: str,
        table: str,
        column: str,
        rowid: int,
        output_path: str,
    ) -> Dict[str, Any]:
        """Dump a BLOB column from a SQLite row into a file."""
        try:
            if rowid < 1:
                raise ValueError("rowid must be >= 1")
            with _connect_readonly(db_path) as connection:
                safe_table = table.replace("'", "''")
                safe_column = column.replace('"', '""')
                sql = (
                    f'SELECT "{safe_column}" AS value '
                    f"FROM '{safe_table}' "
                    f"WHERE rowid = ?"
                )
                row = connection.execute(sql, (rowid,)).fetchone()
                if row is None:
                    return err("no row matched the requested rowid")
                value = row["value"]
                if value is None:
                    return err("the selected value is null")
                if not isinstance(value, (bytes, bytearray, memoryview)):
                    return err("the selected value is not a BLOB")

                resolved_output = Path(output_path).expanduser().resolve()
                resolved_output.parent.mkdir(parents=True, exist_ok=True)
                data = bytes(value)
                resolved_output.write_bytes(data)
                return ok({"output_path": str(resolved_output), "size": len(data)})
        except Exception as exc:
            return err(f"sqlite_dump_blob failed: {exc}")
