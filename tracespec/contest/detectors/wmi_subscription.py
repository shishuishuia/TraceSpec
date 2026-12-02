"""Trace permanent WMI subscriptions to corroborating process observations."""

from collections import defaultdict
from dataclasses import dataclass
import re

from ..scope import endpoint_scope
from .identity_activity import EvidenceRow, ecar_time_ms, parse_windows_event
from .persistence import SECURITY, STAGING_PATH, SYSMON, executable_path


REGISTRATION_WINDOW = 900
ACTIVATION_WINDOW = 600
OBJECT_REFERENCE = re.compile(r'(?:root\\subscription:)?([a-z_]\w*)\.name="([^"]+)"', re.IGNORECASE)
PROVIDER_HOST = re.compile(r"^[a-z]:/windows/(?:system32|syswow64)/wbem/wmiprvse\.exe$")


@dataclass(frozen=True, slots=True)
class Registration:
    row: EvidenceRow
    operation: str
    image: str = ""


def _reference(value, expected_class):
    text = value.strip()
    if text.startswith('"') and text.endswith('"'):
        text = text[1:-1]
    match = OBJECT_REFERENCE.fullmatch(text.replace(r'\"', '"'))
    return match[2].casefold() if match and match[1].casefold() == expected_class else ""


def _destination(value):
    image = executable_path(value)
    if image:
        return image
    # Read only the executable path from an already recorded destination.
    match = re.match(r'^\s*(?:"([^"]+)"|([^"\s]+))(?:\s|$)', value)
    return executable_path(match[1] or match[2]) if match else ""


def _latest(rows, cutoff):
    recent = [entry for entry in rows if 0 <= cutoff - entry.row.at <= REGISTRATION_WINDOW]
    if not recent:
        return None
    latest = max(entry.row.at for entry in recent)
    entries = [entry for entry in recent if entry.row.at == latest]
    if len({(entry.operation, entry.image) for entry in entries}) == 1 and entries[0].operation == "created":
        return min(entries, key=lambda entry: entry.row.rid)
    return None


class WmiSubscription:
    """Require filter, executable consumer, exact binding and provider-host launch."""

    _EVENTS = {SYSMON: {"1", "19", "20", "21"}, SECURITY: {"4688"}}

    def __init__(self):
        self.filters = defaultdict(list)
        self.consumers = defaultdict(list)
        self.bindings = defaultdict(list)
        self.starts = defaultdict(list)

    def observe(self, rid, directory, filename, raw):
        if filename == "ecar.json":
            props = raw.get("properties")
            if (raw.get("object") != "PROCESS" or raw.get("action") != "CREATE"
                    or not isinstance(props, dict)
                    or not PROVIDER_HOST.fullmatch(executable_path(props.get("parent_image_path")))):
                return
            at = ecar_time_ms(raw)
            scope = endpoint_scope(directory, raw.get("hostname"))
            if at is not None and scope[1]:
                self._start(EvidenceRow(rid, at, scope), props.get("image_path"))
            return
        parsed = parse_windows_event(rid, directory, filename, raw, self._EVENTS)
        if parsed is None:
            return
        code, row, fields = parsed
        if code in {"1", "4688"}:
            parent = fields.get("ParentImage") or fields.get("ParentProcessName")
            if PROVIDER_HOST.fullmatch(executable_path(parent)):
                self._start(row, fields.get("Image") or fields.get("NewProcessName"))
            return
        operation = fields.get("Operation", "").strip().casefold()
        if operation not in {"created", "deleted", "modified"}:
            return
        name = fields.get("Name", "").strip().strip('"').casefold()
        if code == "19" and name:
            if operation != "created" or (fields.get("EventNamespace") and fields.get("Query")):
                self.filters[row.scope, name].append(Registration(row, operation))
        elif code == "20" and name:
            image = _destination(fields.get("Destination", "")) if operation == "created" else ""
            if operation != "created" or fields.get("Type", "").strip().casefold() == "commandlineeventconsumer":
                self.consumers[row.scope, name].append(Registration(row, operation, image))
        elif code == "21":
            event_filter = _reference(fields.get("Filter", ""), "__eventfilter")
            consumer = _reference(fields.get("Consumer", ""), "commandlineeventconsumer")
            if event_filter and consumer:
                self.bindings[row.scope, event_filter, consumer].append(Registration(row, operation))

    def _start(self, row, value):
        image = executable_path(value)
        if STAGING_PATH.match(image):
            self.starts[row.scope, image].append(row)

    def matches(self):
        for (scope, filter_name, consumer_name), bindings in self.bindings.items():
            filters = self.filters.get((scope, filter_name), ())
            consumers = self.consumers.get((scope, consumer_name), ())
            for bound in bindings:
                if bound.operation != "created":
                    continue
                at = bound.row.at
                event_filter, consumer = _latest(filters, at), _latest(consumers, at)
                if not (event_filter and consumer and STAGING_PATH.match(consumer.image)):
                    continue
                changes = [entry.row.at for rows in (filters, consumers, bindings) for entry in rows
                           if entry.row.at >= at and entry.row.rid not in {
                               bound.row.rid, event_filter.row.rid, consumer.row.rid,
                           }]
                stop = min(changes, default=float("inf"))
                options = [row for row in self.starts.get((scope, consumer.image), ())
                           if 0 <= row.at - at <= ACTIVATION_WINDOW and row.at < stop]
                if options:
                    chosen = min(options, key=lambda row: (row.at, row.rid))
                    yield "TA0003", .97, bound.row.rid
                    yield "", .91, event_filter.row.rid
                    yield "", .92, consumer.row.rid
                    yield "", .93, chosen.rid
