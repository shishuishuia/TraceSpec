"""Disk-backed scene index. Queries are bound to already observed records."""

from collections import Counter
from datetime import datetime
import json
from pathlib import Path
import re
import sqlite3
from tempfile import TemporaryDirectory
from uuid import UUID

from ..telemetry.events import Event
from ..telemetry.signals import signals
from .client import AgentError


TOOLS = {"process_instance", "process_activity", "file_history", "host_window", "session_activity"}


def path_key(value):
    value = str(value or "").strip(' \t"').replace("\\", "/")
    return value.casefold() if re.match(r"^[a-zA-Z]:/|^//", value) else value


def references_path(command, path):
    path = path_key(path)
    command = str(command or "").replace("\\", "/")
    if re.match(r"^[a-zA-Z]:/|^//", path):
        command = command.casefold()
    return bool(path and re.search(r"(?<![\w./-])" + re.escape(path) + r"(?![\w./-])", command))


def reliable_instance(event):
    try:
        return bool(UUID(event.ident("process_key") or "").int) or bool(event.ident("boot_id"))
    except ValueError:
        return bool(event.ident("boot_id") and event.ident("process_key"))


def uuid_instance(event):
    try:
        return bool(UUID(event.ident("process_key") or "").int)
    except ValueError:
        return False


def pack(event):
    return json.dumps({**event.public(), "field_paths": event.field_paths}, ensure_ascii=False,
                      separators=(",", ":"))


def unpack(text):
    data = json.loads(text)
    provenance = data.pop("provenance")
    paths = data.pop("field_paths")
    rid, at, kind, host = (data.pop(key) for key in ("id", "at", "kind", "host"))
    return Event(rid, datetime.fromisoformat(at.replace("Z", "+00:00")), kind, host, data, {},
                 provenance["file"], provenance["line"], provenance["raw_sha256"],
                 provenance["generated_id"], paths)


class SceneIndex:
    def __init__(self):
        self.temp = TemporaryDirectory(prefix="tracespec-agent-")
        self.db = sqlite3.connect(str(Path(self.temp.name) / "scene.sqlite"))
        self.db.executescript("""
            PRAGMA journal_mode = OFF;
            PRAGMA synchronous = OFF;
            CREATE TABLE events(id TEXT PRIMARY KEY, at REAL, kind TEXT, host TEXT, boot TEXT,
                process_key TEXT, session TEXT, path TEXT, image TEXT, command TEXT,
                candidate INTEGER, priority INTEGER, selected INTEGER DEFAULT 0, payload TEXT);
            CREATE INDEX instance_idx ON events(host, process_key, at);
            CREATE INDEX session_idx ON events(host, boot, session, at);
            CREATE INDEX path_idx ON events(host, path, at);
            CREATE INDEX host_time_idx ON events(host, at);
        """)
        self.stats = Counter()
        self.ready = False

    def add(self, event):
        if self.ready:
            raise ValueError("index already finalized")
        hints = signals(event)
        priority = 80 if event.kind == "process" else 30 if event.kind == "task_create" else 10
        command = (event.ident("command") or "").replace("\\", "/")
        if re.search(r"[a-zA-Z]:/|//", command):
            command = command.casefold()
        self.db.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
            event.record_id, event.time.timestamp(), event.kind, event.host, event.ident("boot_id"),
            event.ident("process_key"), event.ident("session"), path_key(event.ident("path")),
            path_key(event.ident("image")), command, bool(hints), priority,
            0, pack(event)))
        self.stats["indexed"] += 1

    def finalize(self, selected_ids):
        self.db.executemany("UPDATE events SET selected=1 WHERE id=?", [(rid,) for rid in selected_ids])
        self.db.commit()
        self.db.execute("PRAGMA query_only=ON")
        self.ready = True

    def event(self, record_id):
        row = self.db.execute("SELECT payload FROM events WHERE id=?", (record_id,)).fetchone()
        if row is None:
            raise AgentError("record_outside_scene")
        return unpack(row[0])

    def candidates(self, limit=4):
        if limit <= 0:
            return []
        # Highest-value novel behaviors first; use rule hits for review if no novel candidates remain.
        rows = self.db.execute("SELECT payload FROM events WHERE candidate=1 OR selected=1 "
                               "ORDER BY selected, priority DESC, at, id LIMIT ?", (max(100, limit * 30),))
        pool = [unpack(row[0]) for row in rows]
        chosen, scopes = [], set()
        for event in pool:
            scope = (event.host, event.ident("boot_id"), event.ident("process_key") or event.record_id)
            if scope in scopes:
                continue
            scopes.add(scope)
            chosen.append(event)
            if len(chosen) >= limit:
                break
        return chosen

    def query(self, tool, anchor, *, max_rows=24):
        if tool not in TOOLS:
            raise AgentError("unsupported_tool")
        where, params = ["host=?"], [anchor.host]
        stamp = anchor.time.timestamp()
        if anchor.ident("boot_id"):
            where.append("(boot=? OR boot IS NULL)")
            params.append(anchor.ident("boot_id"))
        if tool in {"process_instance", "process_activity"}:
            if not anchor.ident("process_key") or not reliable_instance(anchor):
                raise AgentError("missing_reliable_process_scope")
            where.append("process_key=?")
            params.append(anchor.ident("process_key"))
            if tool == "process_instance":
                where.extend(["kind='process'", "at<=?"])
                params.append(stamp)
            else:
                where.extend(["at>=?", "at<=?"])
                params.extend([stamp - 1800, stamp + 1800])
        elif tool == "file_history":
            path = path_key(anchor.ident("path"))
            if not path:
                raise AgentError("missing_observed_file_path")
            where.append("(path=? OR image=? OR instr(replace(command, char(92), '/'), ?)>0)")
            params.extend([path, path, path])
            where.extend(["at>=?", "at<=?"])
            params.extend([stamp - 900, stamp + 900])
        elif tool == "session_activity":
            if not anchor.ident("session") or not anchor.ident("boot_id"):
                raise AgentError("missing_reliable_session_scope")
            where.extend(["session=?", "at>=?", "at<=?"])
            params.extend([anchor.ident("session"), stamp - 1800, stamp + 1800])
        else:
            where.extend(["at>=?", "at<=?"])
            params.extend([stamp - 60, stamp + 60])
        rows = self.db.execute("SELECT payload FROM events WHERE " + " AND ".join(where)
                               + " ORDER BY at,id LIMIT ?", [*params, max_rows + 1]).fetchall()
        return [unpack(row[0]) for row in rows[:max_rows]], len(rows) > max_rows

    def valid_process(self, process, activity):
        """Reject ambiguity, lifecycle conflicts and fabricated or PID-only identities."""
        if process.kind != "process" or not reliable_instance(process) or not process.ident("process_key"):
            return False
        if process.host != activity.host or process.ident("process_key") != activity.ident("process_key"):
            return False
        if process.ident("boot_id") and activity.ident("boot_id") and process.ident("boot_id") != activity.ident("boot_id"):
            return False
        if not uuid_instance(process) and (not process.ident("boot_id") or process.ident("boot_id") != activity.ident("boot_id")):
            return False
        if process.ident("session") and activity.ident("session") and process.ident("session") != activity.ident("session"):
            return False
        if process.ident("account") and activity.ident("account") and process.ident("account") != activity.ident("account"):
            return False
        if not process.time <= activity.time:
            return False
        params = [process.host, process.ident("process_key")]
        scope = "host=? AND process_key=?"
        if process.ident("boot_id") and not uuid_instance(process):
            scope += " AND (boot=? OR boot IS NULL)"
            params.append(process.ident("boot_id"))
        starts = self.db.execute("SELECT id FROM events WHERE " + scope + " AND kind='process'", params).fetchall()
        if len(starts) != 1 or starts[0][0] != process.record_id:
            return False
        ended = self.db.execute("SELECT 1 FROM events WHERE " + scope + " AND kind='process_end' "
                                "AND at>=? AND at<? LIMIT 1", [*params, process.time.timestamp(), activity.time.timestamp()]).fetchone()
        return ended is None

    def close(self):
        self.db.close()
        self.temp.cleanup()
