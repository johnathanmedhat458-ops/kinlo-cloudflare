"""Small synchronous facade for Cloudflare D1 used by Flask's WSGI handlers."""
from __future__ import annotations

import sqlite3
from typing import Any


def _python_value(value: Any) -> Any:
    """Convert Pyodide JS proxies to ordinary Python values where possible."""
    converter = getattr(value, "to_py", None)
    if callable(converter):
        try:
            return converter()
        except Exception:
            pass
    return value


class D1Cursor:
    def __init__(self, rows: list[dict[str, Any]] | None = None, lastrowid: int | None = None, rowcount: int = -1):
        self._rows = rows or []
        self._position = 0
        self.lastrowid = lastrowid
        self.rowcount = rowcount

    def fetchone(self) -> dict[str, Any] | None:
        if self._position >= len(self._rows):
            return None
        row = self._rows[self._position]
        self._position += 1
        return row

    def fetchall(self) -> list[dict[str, Any]]:
        rows = self._rows[self._position:]
        self._position = len(self._rows)
        return rows

    def __iter__(self):
        return iter(self.fetchall())


class D1Connection:
    """Expose the subset of sqlite3.Connection that Kinlo's Flask routes use.

    D1 calls are asynchronous at the Workers boundary. pyodide.ffi.run_sync is
    the bridge Cloudflare documents for WSGI handlers calling async bindings.
    """

    def __init__(self, database: Any):
        self.database = database

    def execute(self, sql: str, parameters=()) -> D1Cursor:
        from pyodide.ffi import run_sync

        statement = self.database.prepare(sql)
        if parameters:
            statement = statement.bind(*tuple(parameters))

        command = sql.lstrip().split(None, 1)[0].upper() if sql.strip() else ""
        try:
            if command in {"SELECT", "WITH", "PRAGMA"}:
                result = run_sync(statement.all())
                raw_rows = _python_value(result.results)
                rows = [_python_value(row) for row in raw_rows]
                return D1Cursor(rows=rows, rowcount=len(rows))

            result = run_sync(statement.run())
            meta = _python_value(result.meta)
            if not isinstance(meta, dict):
                meta = {}
            lastrowid = meta.get("last_row_id")
            changes = int(meta.get("changes", 0) or 0)
            return D1Cursor(lastrowid=int(lastrowid) if lastrowid is not None else None, rowcount=changes)
        except Exception as error:
            message = str(error)
            lowered = message.lower()
            if "constraint" in lowered or "unique" in lowered or "foreign key" in lowered:
                raise sqlite3.IntegrityError(message) from error
            raise sqlite3.OperationalError(message) from error

    def close(self) -> None:
        # D1 bindings are managed by the Workers runtime, not per-request sockets.
        return None
