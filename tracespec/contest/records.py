"""Map individual DataCon indexed records into TraceSpec's existing event kinds.

source_line is the organizer's one-based record ordinal. The physical ID comes
from the index key. Digests cover the supplied text block or, for parsed JSON,
its canonical UTF-8 serialization (the loader does not supply the JSON bytes).
"""

from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import PurePosixPath
import re
from xml.etree import ElementTree as ET

from ..telemetry.events import Event, identifier, timestamp


ECAR_KINDS = {
    ("PROCESS", "CREATE"): "process",
    ("PROCESS", "TERMINATE"): "process_end",
    ("FILE", "CREATE"): "file_write",
    ("FILE", "WRITE"): "file_write",
    ("FLOW", "CONNECT"): "network",
    ("USER_SESSION", "LOGIN"): "login",
}
SYSMON = {
    "1": ("process", {"image": "Image", "command": "CommandLine", "session": "LogonId"}),
    "3": ("network", {"image": "Image", "source": "SourceIp", "destination": "DestinationIp",
                      "port": "DestinationPort"}),
    "5": ("process_end", {"image": "Image"}),
    "11": ("file_write", {"image": "Image", "path": "TargetFilename"}),
}
SECURITY = {
    "4624": ("login", {"account": "TargetUserName", "session": "TargetLogonId", "source": "IpAddress"}),
    "4625": ("login", {"account": "TargetUserName", "source": "IpAddress"}),
    "4688": ("process", {"image": "NewProcessName", "command": "CommandLine"}),
    "4689": ("process_end", {"image": "ProcessName"}),
    "4698": ("task_create", {"account": "SubjectUserName", "session": "SubjectLogonId",
                             "task_name": "TaskName"}),
    "5156": ("network", {"image": "Application", "source": "SourceAddress",
                         "destination": "DestAddress", "port": "DestPort"}),
}
SSH_LOGIN = re.compile(
    r"^<\d+>\d+ (?P<at>\S+) (?P<host>\S+) sshd \S+ - - "
    r"(?P<outcome>Accepted|Failed) \S+ for (?:invalid user )?(?P<account>\S+) "
    r"from (?P<source>\S+) port \d+(?:\s|$)"
)
INDEX_KEY = "Label_Index.json::<object-key>"


def _copy(data, mapping, attrs, paths, prefix=""):
    for name, key in mapping.items():
        value = data.get(key)
        if identifier(value) is not None or (name == "port" and type(value) is int):
            attrs[name] = value
            paths[name] = prefix + key


def _ecar(raw):
    kind = ECAR_KINDS.get((identifier(raw.get("object")), identifier(raw.get("action"))))
    host = identifier(raw.get("hostname"))
    stamp = raw.get("timestamp_ms")
    if not kind or not host or type(stamp) not in (int, float):
        return None
    at = datetime.fromtimestamp(stamp / 1000, timezone.utc)
    attrs = {}
    paths = {"kind": "(object,action)", "host": "hostname", "at": "timestamp_ms"}
    actor = "objectID" if kind in {"process", "process_end"} else "actorID"
    _copy(raw, {"account": "principal", "boot_id": "boot_id"}, attrs, paths)
    if kind != "login":
        _copy(raw, {"process_key": actor}, attrs, paths)
    props = raw.get("properties")
    if isinstance(props, dict):
        _copy(props, {"image": "image_path", "command": "command_line", "path": "file_path",
                      "session": "logon_id", "source": "src_ip", "destination": "dst_ip",
                      "port": "dst_port", "outcome": "outcome"}, attrs, paths, "properties.")
    return kind, host, at, attrs, paths


def _windows(raw, is_sysmon):
    block = raw.get("raw_text")
    if not isinstance(block, str) or "<!DOCTYPE" in block:
        return None
    root = ET.fromstring(block)
    if root.tag.rsplit("}", 1)[-1] != "Event":
        return None
    system = root.find("{*}System")
    if system is None:
        return None
    provider = system.find("{*}Provider")
    expected = "Microsoft-Windows-Sysmon" if is_sysmon else "Microsoft-Windows-Security-Auditing"
    if provider is not None and provider.get("Name") and provider.get("Name") != expected:
        return None
    event_id = system.findtext("{*}EventID")
    schema = (SYSMON if is_sysmon else SECURITY).get(event_id)
    host = identifier(system.findtext("{*}Computer"))
    time_node = system.find("{*}TimeCreated")
    if not schema or not host or time_node is None or not time_node.get("SystemTime"):
        return None
    kind, mapping = schema
    at = timestamp(time_node.get("SystemTime"))
    attrs = {}
    prefix = "raw_text#/Event/System/"
    paths = {"kind": prefix + "EventID", "at": prefix + "TimeCreated/@SystemTime",
             "host": prefix + "Computer"}
    data = {item.get("Name"): item.text for item in root.findall("{*}EventData/{*}Data")}
    fields = mapping.copy()
    if is_sysmon:
        fields.update(process_key="ProcessGuid", account="User")
    elif event_id in {"4624", "4625"}:
        attrs["outcome"] = "success" if event_id == "4624" else "failure"
        paths["outcome"] = paths["kind"]
    elif event_id == "4688" and identifier(data.get("TargetUserName")):
        # Subject* fields identify the creator; only target fields identify the new process.
        fields.update(account="TargetUserName", session="TargetLogonId")
    for name, key in fields.items():
        if identifier(data.get(key)) is not None:
            attrs[name] = data[key]
            paths[name] = f"raw_text#/Event/EventData/Data[@Name='{key}']"
    return kind, host, at, attrs, paths


def _zeek_conn(raw, path):
    stamp = raw.get("ts")
    sensor = path.parent.name
    if type(stamp) not in (int, float) or not sensor or not identifier(raw.get("id.orig_h")):
        return None
    attrs = {}
    paths = {"kind": "Label_Index.json::filepath", "host": "Label_Index.json::filepath",
             "at": "ts"}
    _copy(raw, {"source": "id.orig_h", "destination": "id.resp_h", "port": "id.resp_p"},
          attrs, paths)
    return "network", sensor, datetime.fromtimestamp(stamp, timezone.utc), attrs, paths


def _ssh_login(raw):
    line = raw.get("raw_text")
    match = SSH_LOGIN.match(line) if isinstance(line, str) else None
    if not match:
        return None
    attrs = {"account": match["account"], "source": match["source"],
             "outcome": "success" if match["outcome"] == "Accepted" else "failure"}
    paths = {key: f"raw_text#sshd.{key}" for key in ("host", "at", *attrs)}
    paths["kind"] = "raw_text#sshd.outcome"
    return "login", match["host"], timestamp(match["at"]), attrs, paths


def normalize_record(physical_id: str, filepath: str, ordinal: int, raw: dict) -> Event | None:
    """Return None for records lacking a supported, dated observation."""
    if not isinstance(physical_id, str) or not physical_id.strip():
        raise ValueError("expected a nonempty physical record ID")
    if type(ordinal) is not int or ordinal < 1:
        raise ValueError("expected a positive one-based record ordinal")
    if not isinstance(raw, dict):
        raise ValueError("expected an indexed record object")
    path = PurePosixPath(filepath.replace("\\", "/"))
    name = path.name.lower()
    try:
        if name == "ecar.json":
            parsed = _ecar(raw)
        elif name in {"windows_event_sysmon.xml", "windows_event_security.xml"}:
            parsed = _windows(raw, name == "windows_event_sysmon.xml")
        elif name == "conn.json":
            parsed = _zeek_conn(raw, path)
        elif name == "syslog.log":
            parsed = _ssh_login(raw)
        else:
            return None
    except (ValueError, OverflowError, OSError, ET.ParseError):
        return None
    if parsed is None:
        return None
    kind, host, at, attrs, paths = parsed
    paths["id"] = INDEX_KEY
    if name.endswith((".xml", ".log")):
        content = raw["raw_text"]
    else:
        content = json.dumps(raw, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    digest = sha256(content.encode("utf-8")).hexdigest()
    return Event(physical_id, at, kind, host, attrs, raw, filepath, ordinal, digest, False, paths)
