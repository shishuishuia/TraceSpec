"""Case-local references to canonical fields actually observed by an investigator."""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import timezone
from math import isfinite
import re

from ..telemetry.events import Event, KEYS


Scalar = str | int | float | bool
IDENTITY_FIELDS = {"boot_id", "session", "process_key", "account", "source", "outcome"}


@dataclass(frozen=True)
class FieldRef:
    case_id: str
    record_id: str
    field: str
    value: Scalar
    query_id: str | None = None


def _value(event: Event, field: str) -> Scalar | None:
    if field == "id":
        return event.record_id
    if field == "at":
        return event.time.astimezone(timezone.utc).isoformat()
    if field == "kind":
        return event.kind
    if field == "host":
        return event.host
    if field in IDENTITY_FIELDS:
        return event.ident(field)
    value = event.get(field)
    if type(value) in (str, bool, int) or (type(value) is float and isfinite(value)):
        return value
    return None


@dataclass(frozen=True)
class _ObservedRecord:
    file: str
    line: int
    raw_sha256: str
    fields: dict[str, tuple[Scalar, str, str | None]]

    @classmethod
    def capture(cls, event: Event):
        fields = {}
        for name in KEYS:
            value = _value(event, name)
            if value is not None:
                origin, path = event.field_origin(name)
                fields[name] = (value, origin, path)
        return cls(event.source_file, event.source_line, event.raw_sha256, fields)


class CaseEvidence:
    """Keep initial and per-query snapshots separate, including on repeated reads."""

    def __init__(self, case_id: str, anchor: Event):
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError("case_id must be a nonempty string")
        self.case_id = case_id
        self._observations: dict[str | None, dict[str, _ObservedRecord]] = {
            None: {anchor.record_id: _ObservedRecord.capture(anchor)}
        }

    def observe(self, query_id: str, rows: Iterable[Event]) -> None:
        if not isinstance(query_id, str) or not re.fullmatch(
            re.escape(self.case_id) + r":Q[0-9]+", query_id
        ):
            raise ValueError("query ID is not scoped to this case")
        if query_id in self._observations:
            raise ValueError("query ID already registered")
        records = {}
        for row in rows:
            if row.record_id in records:
                raise ValueError("duplicate record in query results")
            records[row.record_id] = _ObservedRecord.capture(row)
        self._observations[query_id] = records

    def require_query(self, query_id: str) -> None:
        if not isinstance(query_id, str) or query_id not in self._observations:
            raise ValueError("query was not observed in this case")

    def _resolve(self, ref: FieldRef):
        if not isinstance(ref, FieldRef) or ref.case_id != self.case_id:
            raise ValueError("field reference belongs to a different case")
        try:
            row = self._observations[ref.query_id][ref.record_id]
            value, origin, path = row.fields[ref.field]
        except (KeyError, TypeError) as error:
            raise ValueError("field was not observed at the referenced case step") from error
        if type(value) is not type(ref.value) or value != ref.value:
            raise ValueError("field value differs from the observed value")
        return row, origin, path

    def reference(self, event: Event, field: str, query_id: str | None = None) -> FieldRef:
        value = _value(event, field)
        if value is None:
            raise ValueError("record has no canonical scalar for the requested field")
        ref = FieldRef(self.case_id, event.record_id, field, value, query_id)
        row, _, _ = self._resolve(ref)
        if (event.source_file, event.source_line, event.raw_sha256) != (row.file, row.line, row.raw_sha256):
            raise ValueError("record location differs from the observed record")
        return ref

    def require(self, ref: FieldRef) -> None:
        self._resolve(ref)

    def describe(self, ref: FieldRef) -> dict:
        row, origin, path = self._resolve(ref)
        return {
            "case_id": ref.case_id, "query_id": ref.query_id, "record_id": ref.record_id,
            "field": ref.field, "value": ref.value, "origin": origin, "raw_path": path,
            "file": row.file, "line": row.line, "raw_sha256": row.raw_sha256,
        }
