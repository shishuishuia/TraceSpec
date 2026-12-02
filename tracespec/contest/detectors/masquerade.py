"""Detect renamed Windows utilities with corroborated staging and process lineage."""

from collections import defaultdict
from dataclasses import dataclass

from .identity_activity import EvidenceRow, _positive, parse_windows_event
from .persistence import STAGING_PATH, SYSMON, executable_path


SYSTEM_UTILITIES = {"bitsadmin.exe", "certutil.exe", "cmd.exe", "cscript.exe", "mshta.exe",
                    "msiexec.exe", "powershell.exe", "reg.exe", "regsvr32.exe", "rundll32.exe",
                    "schtasks.exe", "winrs.exe", "wscript.exe"}
DOCUMENT_WEB = {"excel.exe", "outlook.exe", "powerpnt.exe", "winword.exe", "w3wp.exe"}
SCRIPT_HOSTS = {"cmd.exe", "cscript.exe", "powershell.exe", "pwsh.exe", "wscript.exe"}
WRITE_WINDOW = 300
COLLECTOR_SKEW = 2


@dataclass(frozen=True, slots=True)
class Process:
    row: EvidenceRow
    image: str
    pid: str
    parent: str


@dataclass(frozen=True, slots=True)
class Candidate:
    process: Process
    guid: str
    parent_guid: str
    parent_pid: str


def _guid(value):
    key = (value or "").strip("{} ").casefold()
    return key if key and set(key) - {"0", "-"} else ""


def _basename(path):
    return path.rsplit("/", 1)[-1]


def _unusual_origin(process):
    current = _basename(process.image)
    return (current in DOCUMENT_WEB or
            (current in SCRIPT_HOSTS and
             (_basename(process.parent) in DOCUMENT_WEB or bool(STAGING_PATH.match(process.parent)))))


class WindowsMasquerade:
    """Require a renamed utility, its creating process and its actual launch."""

    _EVENTS = {SYSMON: {"1", "5", "11"}}

    def __init__(self):
        self.births = defaultdict(list)
        self.exits = defaultdict(list)
        self.writes = defaultdict(list)
        self.candidates = []

    def observe(self, rid, directory, filename, raw):
        parsed = parse_windows_event(rid, directory, filename, raw, self._EVENTS)
        if parsed is None:
            return
        code, row, fields = parsed
        guid = _guid(fields.get("ProcessGuid"))
        image = executable_path(fields.get("Image"))
        if not (guid and image):
            return
        pid = _positive(fields.get("ProcessId"))
        key = row.scope, guid
        if code == "5":
            self.exits[key].append(Process(row, image, pid, ""))
            return
        if code == "11":
            path = executable_path(fields.get("TargetFilename"))
            if STAGING_PATH.match(path):
                self.writes[row.scope, path].append((guid, Process(row, image, pid, "")))
            return

        parent = executable_path(fields.get("ParentImage"))
        process = Process(row, image, pid, parent)
        self.births[key].append(process)
        original = fields.get("OriginalFileName", "").strip().casefold()
        company = fields.get("Company", "").strip().casefold()
        parent_guid = _guid(fields.get("ParentProcessGuid"))
        if (original in SYSTEM_UTILITIES and original != _basename(image) and STAGING_PATH.match(image)
                and company in {"", "-", "microsoft corporation"} and parent_guid and parent_guid != guid and parent):
            self.candidates.append(Candidate(process, guid, parent_guid, _positive(fields.get("ParentProcessId"))))

    def matches(self):
        for candidate in self.candidates:
            child = candidate.process
            scope, launched_at = child.row.scope, child.row.at
            parents = self.births.get((scope, candidate.parent_guid), ())
            if len(self.births[scope, candidate.guid]) != 1 or len(parents) != 1:
                continue
            parent = parents[0]
            if (parent.image != child.parent or not _unusual_origin(parent)
                    or (parent.pid and candidate.parent_pid and parent.pid != candidate.parent_pid)):
                continue
            if any(end.image == parent.image and end.row.at + COLLECTOR_SKEW < launched_at
                   for end in self.exits.get((scope, candidate.parent_guid), ())):
                continue
            writes = [(actor, write) for actor, write in self.writes.get((scope, child.image), ())
                      if 0 <= launched_at - write.row.at <= WRITE_WINDOW]
            if not writes:
                continue
            last = max(write.row.at for _, write in writes)
            recent = [(actor, write) for actor, write in writes if last - write.row.at <= COLLECTOR_SKEW]
            if any(actor != candidate.parent_guid or write.image != parent.image
                   or write.row.at < parent.row.at
                   or (write.pid and parent.pid and write.pid != parent.pid) for actor, write in recent):
                continue
            _, write = min(recent, key=lambda item: (-item[1].row.at, item[1].row.rid))
            yield "TA0005", .96, child.row.rid
            yield "", .91, write.row.rid
            yield "", .9, parent.row.rid
