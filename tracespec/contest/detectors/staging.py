"""Detect staged Windows executable launches with independent activity evidence."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from ipaddress import ip_address
from math import isfinite
import re
from typing import TYPE_CHECKING
from xml.etree import ElementTree as ET

from ...telemetry.events import timestamp
from ..scope import endpoint_scope
from .persistence import STAGING_PATH, SYSMON, executable_path
from .windows_xml import event_tree

if TYPE_CHECKING:
    from .pipeline import Telemetry


SCRIPT_HOSTS = {"cmd.exe", "powershell.exe", "pwsh.exe", "cscript.exe", "wscript.exe"}
DOCUMENT_WEB_HOSTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "w3wp.exe"}
EXTERNAL_CONNECTION = re.compile(r"<(?:\w+:)?EventID\b[^>]*>\s*3\s*</")
WINDOWS_TEMP = re.compile(r"^[a-z]:/windows/temp/")
COLLECTOR_SKEW = 2
WRITE_WINDOW = 900
FOLLOW_WINDOW = 180


def _staged(path: str) -> bool:
    return bool(STAGING_PATH.match(path) or WINDOWS_TEMP.match(path))


def _basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def _same_boot(left: str, right: str) -> bool:
    return not left or not right or left == right


def _routable(value) -> bool:
    if not isinstance(value, str):
        return False
    try:
        address = ip_address(value)
    except ValueError:
        return False
    return address.is_global and not address.is_multicast


@dataclass(frozen=True, slots=True)
class Observation:
    rid: str
    source: str
    event: Telemetry


@dataclass(frozen=True, slots=True)
class Followup:
    rid: str
    at: float
    boot: str
    image: str
    pid: str


class WindowsStaging:
    """Index exact artifact paths and process observations scoped to one host."""

    def __init__(self):
        self.writes = defaultdict(list)
        self.starts = defaultdict(list)
        self.ends = defaultdict(list)
        self.followups = defaultdict(list)

    def observe_endpoint(self, rid: str, scope: tuple[str, str], filename: str, event: Telemetry):
        if not scope[1] or event.when is None:
            return
        if event.kind == "write":
            target = executable_path(event.target)
            if _staged(target):
                self.writes[scope, target].append(Observation(rid, filename, event))
        elif event.kind in {"process", "end"}:
            image = executable_path(event.image)
            if _staged(image) and event.instance:
                dest = self.starts if event.kind == "process" else self.ends
                dest[scope, filename, event.instance].append(Observation(rid, filename, event))
            if event.kind == "process" and event.parent_instance and _basename(image) in SCRIPT_HOSTS:
                parent = executable_path(event.parent)
                if _staged(parent):
                    self.followups[scope, filename, event.parent_instance].append(
                        Followup(rid, event.when, event.boot, parent, event.parent_pid),
                    )

    def observe_network(self, rid: str, directory: str, filename: str, raw: dict):
        if filename == "ecar.json":
            if (raw.get("object"), raw.get("action")) != ("FLOW", "CONNECT"):
                return
            props = raw.get("properties")
            stamp = raw.get("timestamp_ms")
            if not isinstance(props, dict) or type(stamp) not in (int, float):
                return
            if (str(props.get("direction")).casefold() != "outbound"
                    or str(props.get("outcome") or "").casefold() not in {"", "success"}
                    or not _routable(props.get("dst_ip"))):
                return
            image = executable_path(props.get("image_path"))
            scope = endpoint_scope(directory, raw.get("hostname"))
            actor = raw.get("actorID")
            if _staged(image) and scope[1] and isinstance(actor, str) and actor:
                try:
                    at = stamp / 1000
                except OverflowError:
                    return
                if not isfinite(at):
                    return
                boot = str(raw.get("boot_id") or "")
                self.followups[scope, filename, actor].append(Followup(rid, at, boot, image, ""))
            return

        text = raw.get("raw_text")
        if filename != SYSMON or not isinstance(text, str) or not EXTERNAL_CONNECTION.search(text):
            return
        if "<!DOCTYPE" in text:
            return
        try:
            root = event_tree(text)
            if root.tag.rsplit("}", 1)[-1] != "Event" or root.findtext("./{*}System/{*}EventID") != "3":
                return
            provider = root.find("./{*}System/{*}Provider")
            time = root.find("./{*}System/{*}TimeCreated")
            if provider is None or provider.get("Name", "").casefold() != "microsoft-windows-sysmon" or time is None:
                return
            at = timestamp(time.get("SystemTime")).timestamp()
        except (ET.ParseError, ValueError, OverflowError, OSError):
            return
        fields = {node.get("Name"): node.text or "" for node in root.findall("./{*}EventData/{*}Data")}
        image = executable_path(fields.get("Image"))
        if not (_staged(image) and fields.get("Initiated", "").casefold() == "true"
                and _routable(fields.get("DestinationIp"))):
            return
        scope = endpoint_scope(directory, root.findtext("./{*}System/{*}Computer"))
        instance = fields.get("ProcessGuid", "").strip("{} ").casefold()
        if scope[1] and instance and set(instance) - {"0", "-"}:
            pid = fields.get("ProcessId", "").strip()
            self.followups[scope, filename, instance].append(Followup(rid, at, "", image, pid))

    def _prior_writes(self, scope, start):
        event = start.event
        image = executable_path(event.image)
        rows = [row for row in self.writes.get((scope, image), ())
                if 0 <= event.when - row.event.when <= WRITE_WINDOW and _same_boot(event.boot, row.event.boot)]
        if not rows:
            return []
        last = max(row.event.when for row in rows)
        near = [row for row in rows if last - row.event.when <= COLLECTOR_SKEW]
        # Direct, distinct writer observations are required. Competing writers
        # within collector skew cannot prove which artifact was launched.
        actors = {(row.event.image, row.event.pid) for row in near}
        if len(actors) != 1 or any(not row.event.image or not row.event.pid or row.event.image == event.image
                                   for row in near):
            return []
        if len({row.event.boot for row in near if row.event.boot}) > 1:
            return []
        instances = defaultdict(set)
        for row in near:
            if row.event.instance:
                instances[row.source].add(row.event.instance)
        return near if all(len(keys) == 1 for keys in instances.values()) else []

    def matches(self):
        for key, births in self.starts.items():
            scope, _, _ = key
            for launch in births:
                born = launch.event
                if any(row.rid != launch.rid and _same_boot(born.boot, row.event.boot)
                       for row in births):
                    continue
                writes = self._prior_writes(scope, launch)
                if not writes:
                    continue
                parents = SCRIPT_HOSTS | DOCUMENT_WEB_HOSTS
                risky_origin = (_basename(born.parent) in parents
                                or any(_basename(row.event.image) in DOCUMENT_WEB_HOSTS for row in writes))
                if not risky_origin:
                    continue
                earliest_end = min((row.event.when for row in self.ends.get(key, ())
                                    if _same_boot(born.boot, row.event.boot)), default=float("inf"))
                image = executable_path(born.image)
                witness = min((row for row in self.followups.get(key, ())
                               if _same_boot(born.boot, row.boot) and row.image == image
                               and (not born.pid or not row.pid or born.pid == row.pid)
                               and 0 <= row.at - born.when <= FOLLOW_WINDOW
                               and row.at <= earliest_end + COLLECTOR_SKEW),
                              key=lambda row: (row.at, row.rid), default=None)
                if witness is not None:
                    yield "TA0002", .92, launch.rid
                    yield "", .88, witness.rid
                    for row in writes:
                        yield "", .89, row.rid
