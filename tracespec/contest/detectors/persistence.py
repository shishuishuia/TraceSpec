"""Correlate Windows persistence registrations with recorded process starts."""

from collections import defaultdict
from math import isfinite
import re
from xml.etree import ElementTree as ET

from ...telemetry.events import timestamp
from ..scope import endpoint_scope
from .windows_xml import event_tree


SECURITY = "windows_event_security.xml"
SYSMON = "windows_event_sysmon.xml"
EVENT_ID = re.compile(r"<(?:\w+:)?EventID\b[^>]*>\s*(\d+)\s*</")
REGISTRATION_WINDOW_SECONDS = 300
STAGING_PATH = re.compile(r"^[a-z]:/users/(?:public/|[^/]+/(?:downloads/|appdata/local/temp/))")
MANAGER = re.compile(r"^[a-z]:/windows/system32/(services|taskeng|taskhostw)\.exe$")


def executable_path(value: str) -> str:
    if not isinstance(value, str):
        return ""
    path = value.strip()
    if len(path) >= 2 and path.startswith('"') and path.endswith('"'):
        path = path[1:-1]
    path = path.replace("\\", "/").casefold()
    if not re.fullmatch(r"[a-z]:/[^:\x00-\x1f%\"<>|?*]+\.exe", path):
        return ""
    return path if all(segment and not segment.endswith((".", " ")) for segment in path[3:].split("/")) else ""


def _service_image(value: str) -> str:
    # A quoted binary may have arguments. Accept an unquoted first token only
    # when its executable is unambiguous.
    match = re.match(r'^(?:"([^"]+)"|([^"\s]+))(?:\s|$)', value.lstrip())
    return executable_path(match[1] or match[2]) if match else ""


def _task_images(value: str) -> set[str]:
    if not value or len(value) > 65_536 or "<!DOCTYPE" in value:
        return set()
    try:
        root = ET.fromstring(value)
    except ET.ParseError:
        return set()
    if root.tag.rsplit("}", 1)[-1] != "Task":
        return set()
    if (root.findtext("./{*}Settings/{*}Enabled") or "").strip().casefold() in {"false", "0"}:
        return set()
    return {executable_path(node.text or "") for node in root.findall("./{*}Actions/{*}Exec/{*}Command")}


class WindowsPersistence:
    """Keep only registrations and starts eligible for a same-host match."""

    def __init__(self):
        self.registrations = defaultdict(set)
        self.starts = defaultdict(set)

    def observe(self, rid: str, directory: str, filename: str, raw: dict) -> None:
        if filename == "ecar.json":
            props = raw.get("properties")
            stamp = raw.get("timestamp_ms")
            if ((raw.get("object"), raw.get("action")) == ("PROCESS", "CREATE")
                    and isinstance(props, dict) and type(stamp) in (int, float)):
                try:
                    self.observe_process(rid, directory, stamp / 1000,
                                         props.get("image_path"), props.get("parent_image_path"),
                                         host=raw.get("hostname"))
                except OverflowError:
                    pass
            return

        self._observe_xml(rid, directory, filename, raw, include_process=True)

    def observe_registration(self, rid: str, directory: str, filename: str, raw: dict) -> None:
        """Use when a caller already parses process start events."""
        if filename == SECURITY:
            self._observe_xml(rid, directory, filename, raw, include_process=False)

    def observe_process(self, rid: str, directory: str, stamp: float | None,
                        image: str, parent: str, *, host=None) -> None:
        path = executable_path(image)
        if not (stamp is not None and isfinite(stamp) and STAGING_PATH.match(path)):
            return
        manager = MANAGER.fullmatch(executable_path(parent))
        if manager:
            scope = endpoint_scope(directory, host)
            kind = "service" if manager[1] == "services" else "task"
            self.starts[scope, kind, path].add((stamp, rid))

    def _observe_xml(self, rid: str, directory: str, filename: str, raw: dict,
                     *, include_process: bool) -> None:
        if filename not in {SECURITY, SYSMON}:
            return
        text = raw.get("raw_text")
        event = EVENT_ID.search(text) if isinstance(text, str) else None
        if not event or "<!DOCTYPE" in text:
            return
        event_id = event[1]
        if filename == SECURITY:
            supported = {"4697", "4698", "4688"} if include_process else {"4697", "4698"}
            provider_name = "microsoft-windows-security-auditing"
        else:
            supported = {"1"} if include_process else set()
            provider_name = "microsoft-windows-sysmon"
        if event_id not in supported:
            return
        try:
            root = event_tree(text)
            if root.tag.rsplit("}", 1)[-1] != "Event":
                return
            system = root.find("./{*}System")
            if system is None or (system.findtext("./{*}EventID") or "").strip() != event_id:
                return
            provider = system.find("./{*}Provider")
            time = system.find("./{*}TimeCreated")
            if provider is None or provider.get("Name", "").casefold() != provider_name or time is None:
                return
            stamp = timestamp(time.get("SystemTime")).timestamp()
            host = system.findtext("./{*}Computer")
        except (ValueError, OverflowError, OSError, ET.ParseError):
            return

        fields = {node.get("Name"): node.text or "" for node in root.findall("./{*}EventData/{*}Data")}
        if event_id in {"4688", "1"}:
            self.observe_process(rid, directory, stamp, fields.get("Image") or fields.get("NewProcessName"),
                                 fields.get("ParentImage") or fields.get("ParentProcessName"), host=host)
            return
        if event_id == "4698":
            if not fields.get("TaskName", "").strip():
                return
            kind = "task"
            images = _task_images(fields.get("TaskContent", ""))
        else:
            if not fields.get("ServiceName", "").strip():
                return
            kind = "service"
            images = {_service_image(fields.get("ServiceFileName", ""))}
        scope = endpoint_scope(directory, host)
        for image in images:
            if STAGING_PATH.match(image):
                self.registrations[scope, kind, image].add((stamp, rid))

    def matches(self):
        for key, registered in self.registrations.items():
            starts = self.starts.get(key, ())
            for at, rid in sorted(registered):
                start = min(((when, candidate) for when, candidate in starts
                             if 0 <= when - at <= REGISTRATION_WINDOW_SECONDS), default=None)
                if start:
                    yield "TA0003", .97, rid
                    yield "", .93, start[1]
