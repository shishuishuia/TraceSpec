"""SQLite index with parameterized, allowlisted read-only investigation tools."""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
import sqlite3

from ..evidence.provenance import CaseEvidence, FieldRef
from ..telemetry.events import Event


class BudgetExhausted(Exception):
    pass


@dataclass
class Budget:
    limit: int
    max_rows: int = 100
    trace: list[dict] = field(default_factory=list)

    def __post_init__(self):
        if self.limit < 0 or self.max_rows < 1:
            raise ValueError("budget must be nonnegative and max_rows must be positive")

    @property
    def used(self) -> int:
        return len(self.trace)

    def public(self) -> dict:
        return {"query_limit": self.limit, "queries_used": self.used,
                "returned_rows": sum(item["returned_rows"] for item in self.trace),
                "row_limit_per_query": self.max_rows, "trace": self.trace}


@dataclass
class QueryResult:
    rows: list[Event]
    truncated: bool
    query_id: str = ""


class EventStore:
    def __init__(self, events: list[Event]):
        self.events = {event.record_id: event for event in events}
        self.connection = sqlite3.connect(":memory:")
        self.connection.executescript("""
            CREATE TABLE events (
                id TEXT PRIMARY KEY, at REAL NOT NULL, kind TEXT NOT NULL, host TEXT NOT NULL,
                boot_id TEXT, session TEXT, process_key TEXT
            );
            CREATE INDEX process_idx ON events(host, boot_id, process_key, kind, at);
            CREATE INDEX session_idx ON events(host, boot_id, session, kind, at);
            CREATE INDEX time_idx ON events(host, boot_id, kind, at);
        """)
        self.connection.executemany("INSERT INTO events VALUES (?,?,?,?,?,?,?)", [
            (e.record_id, e.time.timestamp(), e.kind, e.host, e.ident("boot_id"),
             e.ident("session"), e.ident("process_key")) for e in events
        ])
        self.connection.commit()
        self.connection.execute("PRAGMA query_only = ON")

    def close(self):
        self.connection.close()

    def query(self, tool: str, *, host: str, boot_id: str, before: datetime | None,
              budget: Budget, process_key: str | None = None,
              session: str | None = None, window_seconds: int = 600,
              case: CaseEvidence | None = None,
              argument_refs: dict[str, FieldRef] | None = None) -> QueryResult:
        if tool not in {"recent_logins", "process_instance", "login_session", "process_activity"}:
            raise ValueError("unknown investigation tool")
        if not host or not boot_id:
            raise ValueError("queries require host and boot_id scope")
        if tool in {"process_instance", "process_activity"} and not process_key:
            raise ValueError("process tool requires process_key")
        if tool == "login_session" and not session:
            raise ValueError("login_session requires session")
        if before is None and tool != "process_activity":
            raise ValueError("query requires a time bound")
        if budget.used >= budget.limit:
            raise BudgetExhausted("query_budget_exhausted")
        arguments = {"host": host, "boot_id": boot_id,
                     "before": before.isoformat() if before else None,
                     "process_key": process_key, "session": session,
                     "window_seconds": window_seconds if tool == "recent_logins" else None}
        argument_sources = {}
        if case is not None:
            required = {name for name, value in arguments.items() if value is not None and name != "window_seconds"}
            if argument_refs is None or argument_refs.keys() != required:
                raise ValueError("query arguments must have field references")
            for name, ref in argument_refs.items():
                if ref.field != ("at" if name == "before" else name) or ref.value != arguments[name]:
                    raise ValueError(f"query argument {name} does not match its evidence field")
                argument_sources[name] = case.describe(ref)
        elif argument_refs is not None:
            raise ValueError("query field references require a case")
        where = ["host = ?", "boot_id = ?"]
        params: list = [host, boot_id]
        if before is not None:
            where.append("at <= ?")
            params.append(before.timestamp())
        if tool == "recent_logins":
            where += ["kind = 'login'", "at >= ?"]
            params.append((before - timedelta(seconds=window_seconds)).timestamp())
        elif tool == "login_session":
            where += ["kind = 'login'", "session = ?"]
            params.append(session)
        elif tool == "process_instance":
            where += ["kind = 'process'", "process_key = ?"]
            params.append(process_key)
        else:
            where += ["process_key = ?"]
            params.append(process_key)
        rows = self.connection.execute(
            "SELECT id FROM events WHERE " + " AND ".join(where)
            + " ORDER BY at, id LIMIT ?", [*params, budget.max_rows + 1]
        ).fetchall()
        truncated = len(rows) > budget.max_rows
        events = [self.events[row[0]] for row in rows[:budget.max_rows]]
        query_id = f"Q{budget.used + 1}"
        if case is not None:
            query_id = f"{case.case_id}:{query_id}"
            case.observe(query_id, events)
        budget.trace.append({
            "query_id": query_id,
            "tool": tool,
            "arguments": arguments,
            "argument_sources": argument_sources,
            "returned_rows": len(events), "truncated": truncated,
            "record_ids": [e.record_id for e in events],
        })
        return QueryResult(events, truncated, query_id)
