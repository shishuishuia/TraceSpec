"""Correlate Sysmon cross-process observations with independent actor activity."""

from collections import defaultdict
from dataclasses import dataclass
import re
from uuid import UUID
from xml.etree import ElementTree as ET

from ...telemetry.events import timestamp
from ..scope import endpoint_scope
from .windows_xml import event_tree
from .persistence import STAGING_PATH, SYSMON, executable_path


EVENT_ID = re.compile(r"<(?:\w+:)?EventID\b[^>]*>\s*(1|5|7|8|10|11)\s*</")
WINDOWS_TEMP = re.compile(r"^[a-z]:/windows/temp/")
INSTALLED_IMAGE = re.compile(r"^[a-z]:/(?:windows/(?:system32|syswow64)/|program files(?: \(x86\))?/)")
CREDENTIAL_PROCESS = re.compile(r"^[a-z]:/windows/system32/lsass\.exe$")
CREDENTIAL_DUMP = re.compile(r"lsass(?:[._-][a-z0-9_-]+)?\.(?:dmp|mdmp)$")
ARTIFACT_PATH = re.compile(r"[a-z]:/[^:\x00-\x1f%\"<>|?*]+")
ACTIVE_ARTIFACTS = (".exe", ".dll", ".ps1", ".cmd", ".bat", ".vbs", ".wsf")
INVALID_SIGNATURES = {"invalid", "revoked", "baddigest"}
PROCESS_VM_READ = 0x0010
WITNESS_SECONDS = 120


@dataclass(frozen=True, slots=True)
class ProcessIdentity:
    guid: UUID
    pid: int
    image: str


@dataclass(frozen=True, slots=True)
class Observation:
    rid: str
    at: float


@dataclass(frozen=True, slots=True)
class ProcessEdge:
    row: Observation
    source: ProcessIdentity
    target: ProcessIdentity


def _staged(path: str) -> bool:
    return bool(STAGING_PATH.match(path) or WINDOWS_TEMP.match(path))


def _number(value: str) -> int:
    value = value.strip()
    try:
        return int(value, 16 if value.casefold().startswith("0x") else 10)
    except ValueError:
        return 0


def _process(fields: dict[str, str], prefix: str = "") -> ProcessIdentity | None:
    picture = executable_path(fields.get(prefix + "image"))
    pid = _number(fields.get(prefix + "processid", ""))
    if not picture or pid <= 0:
        return None
    try:
        guid = UUID(fields.get(prefix + "processguid", "").strip())
    except ValueError:
        return None
    return ProcessIdentity(guid, pid, picture) if guid.int else None


def _artifact(value: str) -> str:
    path = value.strip().replace("\\", "/").casefold()
    if ARTIFACT_PATH.fullmatch(path) and all(part and not part.endswith((".", " ")) for part in path[3:].split("/")):
        return path
    return ""


class WindowsProcessActivity:
    """Bind a process edge and its corroboration to identical Sysmon process keys."""

    def __init__(self):
        self.credential_access = []
        self.cross_process_threads = []
        self.dumps = defaultdict(list)
        self.target_activity = defaultdict(list)
        self.exits = {}

    def observe(self, rid: str, directory: str, filename: str, raw: dict) -> None:
        if filename != SYSMON:
            return
        text = raw.get("raw_text")
        if not isinstance(text, str) or "<!DOCTYPE" in text:
            return
        match = EVENT_ID.search(text)
        if not match:
            return
        kind = match[1]
        try:
            event = event_tree(text)
            system = event.find("./{*}System")
            if system is None or event.tag.rsplit("}", 1)[-1] != "Event":
                return
            provider = system.find("./{*}Provider")
            emitted = system.find("./{*}TimeCreated")
            if (provider is None or emitted is None
                    or provider.get("Name", "").casefold() != "microsoft-windows-sysmon"
                    or (system.findtext("./{*}EventID") or "").strip() != kind):
                return
            scope = endpoint_scope(directory, system.findtext("./{*}Computer"))
            if scope[0] != "host":
                return
            row = Observation(rid, timestamp(emitted.get("SystemTime")).timestamp())
        except (ValueError, OverflowError, OSError, ET.ParseError):
            return
        fields = {node.get("Name", "").casefold(): node.text or ""
                  for node in event.findall("./{*}EventData/{*}Data")}
        if kind in {"8", "10"}:
            self._observe_edge(scope, kind, row, fields)
        else:
            self._observe_actor(scope, kind, row, fields)

    def _observe_edge(self, scope, kind, row, fields):
        source = _process(fields, "source")
        target = _process(fields, "target")
        if (source is None or target is None or not _staged(source.image)
                or source.guid == target.guid or source.pid == target.pid):
            return
        edge = ProcessEdge(row, source, target)
        if kind == "10":
            mask = _number(fields.get("grantedaccess", ""))
            if 0 < mask <= 0xFFFFFFFF and mask & PROCESS_VM_READ and CREDENTIAL_PROCESS.fullmatch(target.image):
                self.credential_access.append((scope, edge))
        elif INSTALLED_IMAGE.match(target.image):
            self.cross_process_threads.append((scope, edge))

    def _observe_actor(self, scope, kind, row, fields):
        actor = _process(fields)
        if actor is None:
            return
        staged = _staged(actor.image)
        installed = INSTALLED_IMAGE.match(actor.image)
        key = (scope, actor)
        if kind == "5" and (staged or installed):
            self.exits[key] = min(self.exits.get(key, row.at), row.at)
        elif kind == "11" and (staged or installed):
            artifact = _artifact(fields.get("targetfilename", ""))
            if not _staged(artifact):
                return
            if staged and CREDENTIAL_DUMP.fullmatch(artifact.rsplit("/", 1)[-1]):
                self.dumps[key].append(row)
            if installed and artifact.endswith(ACTIVE_ARTIFACTS):
                self.target_activity[key].append(row)
        elif kind == "7" and installed:
            library = _artifact(fields.get("imageloaded", ""))
            untrusted_signature = (fields.get("signed", "").strip().casefold() == "false"
                                   or fields.get("signaturestatus", "").strip().casefold() in INVALID_SIGNATURES)
            if untrusted_signature and _staged(library) and library.endswith(".dll"):
                self.target_activity[key].append(row)
        elif kind == "1" and staged:
            parent = _process(fields, "parent")
            if (parent is not None and INSTALLED_IMAGE.match(parent.image)
                    and parent.guid != actor.guid and parent.pid != actor.pid):
                self.target_activity[scope, parent].append(row)

    def _witness(self, scope, edge, actor, observations):
        source_exit = self.exits.get((scope, edge.source), float("inf"))
        target_exit = self.exits.get((scope, edge.target), float("inf"))
        if min(source_exit, target_exit) < edge.row.at:
            return None
        key = (scope, actor)
        latest = min(edge.row.at + WITNESS_SECONDS, self.exits.get(key, float("inf")))
        return min((row for row in observations.get(key, ()) if edge.row.at <= row.at <= latest),
                   key=lambda row: (row.at, row.rid), default=None)

    def matches(self):
        for scope, edge in self.credential_access:
            witness = self._witness(scope, edge, edge.source, self.dumps)
            if witness is not None:
                yield "TA0006", .97, edge.row.rid
                yield "", .94, witness.rid
        for scope, edge in self.cross_process_threads:
            witness = self._witness(scope, edge, edge.target, self.target_activity)
            if witness is not None:
                yield "TA0005", .96, edge.row.rid
                yield "", .92, witness.rid
