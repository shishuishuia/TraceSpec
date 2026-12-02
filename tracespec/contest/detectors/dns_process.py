"""Connect observed Windows DNS answers to later connections by the originating process."""

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address
import re
from uuid import UUID
from xml.etree import ElementTree

from ...telemetry.events import timestamp
from ..scope import endpoint_scope
from .windows_xml import event_tree
from .network_activity import diverse_group, path_identity, temporary_path, unique_record


SYSMON = "windows_event_sysmon.xml"
EVENT_ID = re.compile(r"<(?:\w+:)?EventID\b[^>]*>\s*(1|3|5|22)\s*</")
DNS_NAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
DOWNLOADS = re.compile(r"^[a-z]:/users/[^/]+/downloads/")
OFFICE_OR_WEB = {"excel.exe", "httpd.exe", "nginx.exe", "outlook.exe", "powerpnt.exe", "w3wp.exe", "winword.exe"}
QUERY_WINDOW = 45


def _guid(value):
    try:
        candidate = UUID(value)
    except (TypeError, ValueError):
        return ""
    return candidate.hex if candidate.int else ""


def _external_address(value):
    try:
        address = ip_address(value.strip())
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped:
        address = mapped
    return address if address.is_global and not address.is_multicast else None


def _risky_parent(path):
    _, _, name = path.rpartition("/")
    return (name in OFFICE_OR_WEB
            and any(segment in path for segment in ("/program files/", "/program files (x86)/", "/windows/system32/")))


def _event_timestamp(utc_time, system_time):
    if utc_time and len(utc_time.strip()) >= 19:
        try:
            parsed = datetime.fromisoformat(utc_time.strip().replace("Z", "+00:00"))
            return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).timestamp()
        except (OSError, ValueError, OverflowError):
            pass
    return timestamp(system_time).timestamp()


def _candidate_image(image):
    return temporary_path(image) or DOWNLOADS.match(image) is not None


@dataclass(frozen=True, slots=True)
class ProcessEvent:
    rid: str
    at: float
    image: str
    pid: str


@dataclass(frozen=True, slots=True)
class Query:
    event: ProcessEvent
    name: str
    answers: frozenset


class DnsProcessEvidence:
    """Require live Sysmon process identity and independent post-query network telemetry."""

    def __init__(self):
        self.starts = {}
        self.ends = {}
        self.queries = defaultdict(list)
        self.connections = defaultdict(list)

    def observe(self, rid, directory, filename, raw):
        text = raw.get("raw_text")
        if filename != SYSMON or not isinstance(text, str) or "<!DOCTYPE" in text:
            return
        match = EVENT_ID.search(text)
        if not match:
            return
        event_id = match[1]
        try:
            root = event_tree(text)
        except ElementTree.ParseError:
            return
        if root.tag.rsplit("}", 1)[-1] != "Event":
            return
        system = root.find("./{*}System")
        if system is None or (system.findtext("{*}EventID") or "").strip() != event_id:
            return
        provider = system.find("{*}Provider")
        computer = (system.findtext("{*}Computer") or "").strip()
        if not computer or computer == "-" or provider is None or provider.get("Name", "").casefold() != "microsoft-windows-sysmon":
            return
        fields = {part.get("Name"): part.text or "" for part in root.findall("./{*}EventData/{*}Data")}
        guid = _guid(fields.get("ProcessGuid", ""))
        if not guid:
            return
        time_element = system.find("{*}TimeCreated")
        stamp = time_element.get("SystemTime") if time_element is not None else None
        try:
            at = _event_timestamp(fields.get("UtcTime"), stamp)
        except (OSError, ValueError, OverflowError):
            return
        key = endpoint_scope(directory, computer), guid
        image = path_identity(fields.get("Image"))
        pid = fields.get("ProcessId", "").strip()
        event = ProcessEvent(rid, at, image, pid)
        if event_id == "5":
            unique_record(self.ends, key, event)
        elif event_id == "1":
            start = (event, path_identity(fields.get("ParentImage"))) if _candidate_image(image) else None
            unique_record(self.starts, key, start)
        elif not _candidate_image(image):
            return
        elif event_id == "22":
            name = fields.get("QueryName", "").strip().rstrip(".").casefold()
            if (fields.get("QueryStatus", "").strip().casefold() in {"0", "0x0", "0x00000000"}
                    and len(name) <= 253 and DNS_NAME.fullmatch(name)):
                answers = frozenset(filter(None, (_external_address(piece) for piece in
                                                     fields.get("QueryResults", "").split(";"))))
                if answers:
                    self.queries[key].append(Query(event, name, answers))
        elif (fields.get("Initiated", "").casefold() == "true"
              and fields.get("Protocol", "").casefold() in {"", "tcp", "udp"}
              and fields.get("DestinationPort", "").strip() != "53"):
            address = _external_address(fields.get("DestinationIp", ""))
            if address:
                self.connections[key].append((address, event))

    def _routes(self, key, birth):
        end = self.ends.get(key)
        if key in self.ends and (end is None or end.at < birth.at or (end.image and end.image != birth.image)
                                 or (end.pid and birth.pid and end.pid != birth.pid)):
            return
        end_time = end.at if end else float("inf")

        def same_process(event):
            return (birth.at <= event.at <= end_time and event.image == birth.image
                    and (not birth.pid or not event.pid or event.pid == birth.pid))

        ordered = sorted((query for query in self.queries[key] if same_process(query.event)),
                         key=lambda query: (query.event.at, query.event.rid))
        by_address = defaultdict(deque)
        next_query = 0
        for address, connection in sorted(self.connections[key], key=lambda item: (item[1].at, item[1].rid)):
            if not same_process(connection):
                continue
            while next_query < len(ordered) and ordered[next_query].event.at < connection.at:
                query = ordered[next_query]
                for answer in query.answers:
                    by_address[answer].append(query)
                next_query += 1
            pending = by_address.get(address)
            if not pending:
                continue
            while pending and connection.at - pending[0].event.at > QUERY_WINDOW:
                pending.popleft()
            if pending and len({query.name for query in pending}) == 1:
                yield pending[-1], connection

    def matches(self):
        for key in sorted(self.queries.keys() & self.connections.keys()):
            start = self.starts.get(key)
            if not start:
                continue
            birth, parent = start
            routes = list(self._routes(key, birth))
            if not routes:
                continue
            if _risky_parent(parent):
                query, connection = routes[0]
                yield "TA0011", .92, connection.rid
                yield "", .9, query.event.rid
                yield "", .88, birth.rid
                continue
            families = defaultdict(list)
            for query, connection in routes:
                label, _, suffix = query.name.partition(".")
                if 23 <= len(label) <= 63 and label.isalnum():
                    families[suffix].append((connection.at, connection.rid, label, [connection.rid, query.event.rid]))
            for family in families.values():
                group = diverse_group(family, 180, 3, 3)
                if group:
                    yield "", .86, birth.rid
                    for _, connection_id, _, (_, query_id) in group:
                        yield "TA0011", .9, connection_id
                        yield "", .88, query_id
