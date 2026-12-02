"""Canonical events and replaceable JSONL field adapters."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
from typing import Any, Iterable


KINDS = {"login", "process", "process_end", "file_write", "network", "task_create"}
KEYS = {
    "id", "at", "kind", "host", "boot_id", "session", "process_key", "account",
    "source", "path", "command", "image", "destination", "port", "outcome", "task_name",
}
MISSING = {"", "-", "unknown", "n/a", "null", "none"}


def identifier(value: Any) -> str | None:
    if isinstance(value, str) and value.strip().casefold() not in MISSING:
        return value.strip()
    return None


def timestamp(value: Any) -> datetime:
    if not isinstance(value, str) or "T" not in value:
        raise ValueError("at must be an ISO 8601 timestamp with an explicit timezone")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("invalid ISO 8601 timestamp") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("at must include a timezone; no implicit timezone is assumed")
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class Event:
    record_id: str
    time: datetime
    kind: str
    host: str
    attrs: dict[str, Any]
    raw: dict[str, Any]
    source_file: str
    source_line: int
    raw_sha256: str
    generated_id: bool
    # A mapped path identifies the raw field. None marks a supplied adapter constant.
    field_paths: dict[str, str | None] = field(default_factory=dict)

    def get(self, key: str) -> Any:
        return self.attrs.get(key)

    def ident(self, key: str) -> str | None:
        return identifier(self.get(key))

    def field_origin(self, key: str) -> tuple[str, str | None]:
        if key == "id" and self.generated_id:
            return "generated", None
        if key in self.field_paths:
            path = self.field_paths[key]
            return ("raw", path) if path is not None else ("constant", None)
        # Events constructed directly may only have the original canonical fields.
        if self.raw.get(key) is not None:
            return "raw", key
        return "untracked", None

    def public(self) -> dict:
        return {
            "id": self.record_id, "at": self.time.isoformat().replace("+00:00", "Z"),
            "kind": self.kind, "host": self.host, **self.attrs,
            "provenance": {"file": self.source_file, "line": self.source_line,
                           "raw_sha256": self.raw_sha256, "generated_id": self.generated_id},
        }


class JsonlAdapter:
    """Explicit dotted-field mapping; raw records are never interpreted as instructions."""

    def __init__(self, config: dict | None = None):
        if config is not None and not isinstance(config, dict):
            raise ValueError("adapter config must be an object")
        config = config or {}
        if any(not isinstance(config.get(key, {}), dict)
               for key in ("fields", "kind_values", "constants")):
            raise ValueError("adapter fields, kind_values and constants must be objects")
        self.fields = {key: key for key in KEYS} | config.get("fields", {})
        self.kind_values = config.get("kind_values", {})
        self.constants = config.get("constants", {})
        if set(self.fields) - KEYS or set(self.constants) - KEYS:
            raise ValueError("adapter contains unsupported canonical fields")
        if not all(isinstance(path, str) and path for path in self.fields.values()):
            raise ValueError("adapter field paths must be nonempty strings")
        if not isinstance(self.kind_values, dict):
            raise ValueError("kind_values must be an object")

    @staticmethod
    def read_field(raw: dict, path: str) -> Any:
        current: Any = raw
        for part in path.split("."):
            if not isinstance(current, dict) or part not in current:
                return None
            current = current[part]
        return current

    def normalize(self, raw: dict, path: Path, line: int, raw_line: str) -> Event:
        data = {key: self.read_field(raw, field) for key, field in self.fields.items()}
        field_paths: dict[str, str | None] = {
            key: mapped_path for key, mapped_path in self.fields.items() if data[key] is not None
        }
        for key, value in self.constants.items():
            if data.get(key) is None:
                data[key] = value
                field_paths[key] = None
        kind = identifier(data.get("kind"))
        kind = self.kind_values.get(kind, kind)
        host = identifier(data.get("host"))
        if not host or kind not in KINDS:
            raise ValueError(f"host and supported kind required (kinds: {sorted(KINDS)})")
        original_id = data.get("id")
        generated = original_id is None
        if generated:
            seed = f"{path.resolve()}:{line}".encode("utf-8")
            record_id = "generated:" + sha256(seed).hexdigest()[:24]
        elif type(original_id) is int:
            record_id = str(original_id)
        elif identifier(original_id):
            record_id = original_id.strip()
        else:
            raise ValueError("id must be a nonempty string or integer")
        attrs = {key: value for key, value in data.items()
                 if key not in {"id", "at", "kind", "host"} and value is not None}
        return Event(record_id, timestamp(data.get("at")), kind, host, attrs, raw,
                     str(path.resolve()), line, sha256(raw_line.encode("utf-8")).hexdigest(),
                     generated, field_paths)


def load_events(paths: Iterable[Path], adapter: JsonlAdapter | None = None) -> list[Event]:
    adapter = adapter or JsonlAdapter()
    events: list[Event] = []
    seen: set[str] = set()
    for path in paths:
        with path.open(encoding="utf-8-sig") as stream:
            for line_number, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                try:
                    raw = json.loads(line)
                    if not isinstance(raw, dict):
                        raise ValueError("each JSONL row must be an object")
                    event = adapter.normalize(raw, path, line_number, line)
                    if event.record_id in seen:
                        raise ValueError(f"duplicate normalized record id {event.record_id!r}")
                except (ValueError, TypeError) as error:
                    raise ValueError(f"{path}:{line_number}: {error}") from error
                seen.add(event.record_id)
                events.append(event)
    return sorted(events, key=lambda event: (event.time, event.record_id))
