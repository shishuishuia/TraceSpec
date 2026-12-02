"""Identify systemd startup registration corroborated by unit activation."""

from collections import defaultdict
from dataclasses import dataclass
import re

from ...telemetry.events import timestamp
from ..scope import endpoint_scope
from .network_activity import LINUX_TEMP, endpoint_record, path_identity, source_text, unique_record


UNIT_NAME = r"[A-Za-z0-9_.@:-]+\.service"
UNIT_FILE = re.compile(rf"^/etc/systemd/system/({UNIT_NAME})$")
STARTUP_LINK = re.compile(
    rf"^/etc/systemd/system/(?:default|multi-user|graphical)\.target\.(?:wants|requires)/({UNIT_NAME})$"
)
SYSTEM_MANAGER = re.compile(r"^<\d+>\d+ (\S+) (\S+) systemd 1 \S+ (?:-|(?:\[(?:\\.|[^\]\\])*\])+) (.+)$")
STARTED = re.compile(rf"^Started ({UNIT_NAME})(?:$|\.\s*$|\s+-\s+)")
PACKAGE_OR_SCHEDULED = {
    "apt", "apt-get", "cron", "crond", "dnf", "dpkg", "packagekitd", "rpm", "systemd", "yum", "zypper",
}


@dataclass(frozen=True, slots=True)
class Witness:
    rid: str
    at: float
    image: str = ""


@dataclass(frozen=True, slots=True)
class Registration:
    actor: tuple
    observation: Witness
    verified_link: bool


class LinuxControls:
    """Emit persistence evidence only when setup and actual activation agree."""

    def __init__(self):
        self.births = {}
        self.exits = {}
        self.unit_files = defaultdict(list)
        self.registrations = defaultdict(list)
        self.activations = defaultdict(list)
        self.removals = defaultdict(list)

    def observe(self, rid, directory, filename, raw):
        if filename == "ecar.json":
            self._endpoint(rid, directory, raw)
        elif filename == "syslog.log":
            self._manager(rid, directory, raw)

    def _endpoint(self, rid, directory, raw):
        obj, action = raw.get("object"), raw.get("action")
        if obj not in ("PROCESS", "FILE"):
            return
        parsed = endpoint_record(directory, raw)
        if parsed is None:
            return
        at, scope, props = parsed
        host, _ = scope
        if host[0] != "host" or host[1] == "-":
            return
        image = path_identity(props.get("image_path"))
        identity = source_text(raw.get("objectID"))
        if obj == "PROCESS" and action == "TERMINATE" and identity:
            unique_record(self.exits, (scope, identity), Witness(rid, at, image))
            return
        path = path_identity(props.get("file_path")) if obj == "FILE" else ""
        if action in ("DELETE", "REMOVE", "UNLINK"):
            removed = STARTUP_LINK.fullmatch(path) or UNIT_FILE.fullmatch(path)
            if removed:
                self.removals[host, removed[1]].append(at)
            return
        if not image.startswith("/") or image.startswith("//"):
            return
        row = Witness(rid, at, image)
        if obj == "PROCESS":
            if action == "CREATE" and identity:
                parent = path_identity(props.get("parent_image_path"))
                verified = (image.startswith(LINUX_TEMP) and parent.startswith("/")
                            and parent.rsplit("/", 1)[-1] not in PACKAGE_OR_SCHEDULED)
                unique_record(self.births, (scope, identity), row if verified else None)
            return
        actor = scope, source_text(raw.get("actorID"))
        if action not in ("CREATE", "WRITE", "LINK") or not actor[1] or not image.startswith(LINUX_TEMP):
            return
        startup = STARTUP_LINK.fullmatch(path)
        if startup:
            unit = startup[1]
            target = source_text(props.get("symlink_target") or props.get("link_target"))
            if target and target.rsplit("/", 1)[-1] != unit:
                return
            verified_link = bool(target or action == "LINK" or props.get("file_type") == "symlink")
            self.registrations[host, unit].append(Registration(actor, row, verified_link))
        elif action in ("CREATE", "WRITE"):
            definition = UNIT_FILE.fullmatch(path)
            if definition:
                self.unit_files[actor, definition[1]].append(row)

    def _manager(self, rid, directory, raw):
        line = SYSTEM_MANAGER.match(source_text(raw.get("raw_text")))
        if not line:
            return
        at, host, message = line.groups()
        unit = STARTED.match(message)
        if not unit or host == "-":
            return
        try:
            row = Witness(rid, timestamp(at).timestamp())
        except (OSError, ValueError, OverflowError):
            return
        self.activations[endpoint_scope(directory, host), unit[1]].append(row)

    def _live_birth(self, actor, observation):
        birth = self.births.get(actor)
        if not birth or birth.image != observation.image or birth.at > observation.at:
            return None
        if actor in self.exits:
            end = self.exits[actor]
            if not end or (end.image and end.image != birth.image) or end.at < observation.at:
                return None
        return birth

    def matches(self):
        for key, activations in self.activations.items():
            _, unit = key
            registrations = self.registrations.get(key, ())
            for activation in sorted(activations, key=lambda row: (row.at, row.rid)):
                recent = [item for item in registrations if 0 <= activation.at - item.observation.at <= 180]
                # A manager message omits boot and writer IDs. Reject standing alternatives in the same interval.
                if not recent or len({item.actor for item in recent}) != 1:
                    continue
                chosen = max(recent, key=lambda item: (item.observation.at, item.observation.rid))
                record = chosen.observation
                if any(record.at <= removed <= activation.at for removed in self.removals.get(key, ())):
                    continue
                birth = self._live_birth(chosen.actor, record)
                if not birth:
                    continue
                definitions = [row for row in self.unit_files.get((chosen.actor, unit), ())
                               if birth.at <= row.at <= record.at and row.image == birth.image
                               and record.at - row.at <= 120]
                if not chosen.verified_link and not definitions:
                    continue
                yield "TA0003", .96, record.rid
                yield "TA0003", .93, activation.rid
                yield "", .89, birth.rid
                if definitions:
                    yield "TA0003", .91, max(definitions, key=lambda row: (row.at, row.rid)).rid
                break
