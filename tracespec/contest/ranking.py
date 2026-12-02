"""Choose tactic witnesses from distinct observed actions when slots are scarce."""

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from uuid import UUID

from ..telemetry.events import identifier
from .detectors.persistence import executable_path
from .detectors.pipeline import WINDOWS_PATH, endpoint_event, pid_key
from .detectors.windows_xml import event_tree
from .scope import endpoint_scope


ECAR = "ecar.json"
SYSMON = "windows_event_sysmon.xml"
SECURITY = "windows_event_security.xml"
COLLECTORS = {ECAR, SYSMON, SECURITY}
TIME_TOLERANCE = {"process": 1.0, "load": .25, "write": .25}
TOP_LIMIT = 3


@dataclass(frozen=True, slots=True)
class ActionObservation:
    collector: str
    scope: tuple[str, str]
    kind: str
    pid: str
    at: float
    target: str
    fields: tuple[str, ...] | None
    boot: str
    session: str
    has_instance: bool


def _shared_guid(value: str) -> str:
    try:
        guid = UUID(value)
    except ValueError:
        return ""
    return guid.hex if guid.int else ""


def action_observation(filepath: str, raw: dict) -> ActionObservation | None:
    directory, _, collector = filepath.replace("\\", "/").casefold().rpartition("/")
    if collector not in COLLECTORS:
        return None
    event = endpoint_event(collector, raw)
    if event is None or event.kind not in TIME_TOLERANCE or event.when is None or not event.pid:
        return None
    scope = endpoint_scope(directory, identifier(event.host))
    if scope[0] != "host":
        return None
    image = executable_path(event.image)
    session = event.session
    if collector == SECURITY:
        # For 4688 the Subject session belongs to the creator. Require the new process's session.
        data = event_tree(raw["raw_text"]).find("./{*}EventData/{*}Data[@Name='TargetLogonId']")
        session = pid_key(data.text) if data is not None else ""
    if event.kind == "process":
        command = event.command if identifier(event.command) else ""
        if collector == ECAR and not isinstance(raw["properties"].get("command_line"), str):
            command = ""
        details = (image, executable_path(event.parent), event.parent_pid, command, session)
        if event.pid == event.parent_pid:
            details = ()
        target = ""
    else:
        # PID and an image name alone cannot bind repeated file/module actions between collectors.
        target = event.target
        same_kind = collector != ECAR or event.kind != "write" or raw.get("action") == "CREATE"
        details = (image, _shared_guid(event.instance)) if same_kind and WINDOWS_PATH.match(target) else ()
    instance = identifier(event.instance)
    has_instance = instance is not None and instance.casefold() not in {"0", "0x0"}
    return ActionObservation(collector, scope, event.kind, event.pid, event.when, target,
                             details if details and all(details) else None, identifier(event.boot) or "",
                             session, has_instance)


def duplicate_actions(observations: Mapping[str, ActionObservation]) -> dict[str, str]:
    """Identify conservative cross-collector groups, including nearby ambiguity checks."""
    buckets = defaultdict(list)
    for rid, row in observations.items():
        buckets[row.scope, row.kind, row.pid, row.target].append((rid, row))

    duplicates = {}

    def group(rows, tolerance):
        if len(rows) < 2 or len(rows) > len(COLLECTORS) or rows[-1][1].at - rows[0][1].at > tolerance:
            return
        if len({row.collector for _, row in rows}) != len(rows):
            return
        fields = {row.fields for _, row in rows}
        if len(fields) != 1 or None in fields or not any(row.has_instance for _, row in rows):
            return
        if len({row.boot for _, row in rows if row.boot}) > 1 or len({row.session for _, row in rows if row.session}) > 1:
            return
        representative = rows[0][0]
        duplicates.update((rid, representative) for rid, _ in rows)

    for (_, kind, _, _), rows in buckets.items():
        tolerance = TIME_TOLERANCE[kind]
        rows.sort(key=lambda pair: (pair[1].at, pair[0]))
        start = 0
        for index in range(1, len(rows)):
            if rows[index][1].at - rows[index - 1][1].at > tolerance:
                group(rows[start:index], tolerance)
                start = index
        group(rows[start:], tolerance)
    return duplicates


def ranked_ids(candidates: Iterable[tuple[float, str]]) -> list[str]:
    return list(dict.fromkeys(rid for _, rid in sorted(candidates, key=lambda row: (-row[0], row[1]))))


def diverse_top_three(candidates: list[str], duplicate_groups: Mapping[str, str]) -> list[str]:
    if len(candidates) <= TOP_LIMIT:
        return candidates
    representatives = []
    duplicates = []
    seen = set()
    for rid in candidates:
        action = duplicate_groups.get(rid, rid)
        if action in seen:
            duplicates.append(rid)
            continue
        representatives.append(rid)
        if len(representatives) == TOP_LIMIT:
            return representatives
        seen.add(action)
    return (representatives + duplicates)[:TOP_LIMIT]
