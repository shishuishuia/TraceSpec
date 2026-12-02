"""Correlate sensor connections with live endpoint processes and their repeated activity."""

from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from ipaddress import ip_address
from math import isfinite
from statistics import median

from ..scope import endpoint_scope


MATCH_SKEW = 3
LINUX_TEMP = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/")
WINDOWS_TEMP = ("/appdata/local/temp/", "/windows/temp/", "/users/public/")
ROUTINE_SUPERVISORS = {"cron", "crond", "systemd", "taskeng.exe", "taskhostw.exe", "services.exe"}


def observed_seconds(value, divisor=1):
    if type(value) not in (int, float):
        return None
    try:
        result = value / divisor
    except OverflowError:
        return None
    return result if isfinite(result) else None


def source_text(value):
    return value if isinstance(value, str) else ""


def path_identity(value):
    """Keep POSIX path casing and reject components that would need symlink resolution."""
    path = source_text(value)
    if len(path) > 2 and path[0].isascii() and path[0].isalpha() and path[1:3] in {":\\", ":/"}:
        path = path.replace("\\", "/").casefold()
    elif not path.startswith("/") or path.startswith("//"):
        return ""
    return path if not {".", ".."} & set(path.split("/")) else ""


def temporary_path(path):
    return path.startswith(LINUX_TEMP) or (len(path) > 2 and path[1] == ":" and any(part in path for part in WINDOWS_TEMP))


def transport(origin, source_port, destination, dest_port, protocol):
    if protocol not in ("tcp", "udp") or type(source_port) not in (int, str) or type(dest_port) not in (int, str):
        return None
    try:
        source = ip_address(source_text(origin))
        target = ip_address(source_text(destination))
        sport, dport = int(source_port), int(dest_port)
    except (TypeError, ValueError):
        return None
    if (source.version == target.version and source != target and 1 <= sport <= 65535 and 1 <= dport <= 65535
            and not any(address.is_multicast or address.is_loopback or address.is_unspecified for address in (source, target))):
        return str(source), sport, str(target), dport, protocol
    return None


def unique_record(records, key, record):
    records[key] = None if key in records else record


def endpoint_record(directory, raw):
    at = observed_seconds(raw.get("timestamp_ms"), 1000)
    props = raw.get("properties")
    if at is None or not isinstance(props, dict):
        return None
    scope = endpoint_scope(directory, raw.get("hostname")), source_text(raw.get("boot_id"))
    return at, scope, props


@dataclass(frozen=True, slots=True)
class Process:
    rid: str
    at: float
    path: str
    parent: str


@dataclass(frozen=True, slots=True)
class Flow:
    rid: str
    at: float
    key: tuple
    path: str
    outcome: str


@dataclass(frozen=True, slots=True)
class Connection:
    rid: str
    at: float
    peers: tuple
    origin_local: bool | None
    destination_local: bool | None
    state: str
    sent: int | None
    received: int | None


class ProcessTraffic:
    """Index a network subset and require unique identity, birth and flow observations."""

    def __init__(self):
        self.starts = {}
        self.ends = {}
        self.flows = defaultdict(list)
        self.connections = {}
        self.hosts_by_directory = defaultdict(set)

    def observe_endpoint(self, rid, directory, raw):
        parsed = endpoint_record(directory, raw)
        if parsed is None:
            return
        at, scope, props = parsed
        if scope[0][0] == "host":
            self.hosts_by_directory[directory].add(scope[0][1])
        kind = raw.get("object"), raw.get("action")
        if kind in (("PROCESS", "CREATE"), ("PROCESS", "TERMINATE")):
            actor = source_text(raw.get("objectID"))
            image = path_identity(props.get("image_path"))
            if actor:
                key = scope, actor
                if kind[1] == "CREATE":
                    parent = path_identity(props.get("parent_image_path"))
                    process = Process(rid, at, image, parent) if temporary_path(image) else None
                    unique_record(self.starts, key, process)
                else:
                    unique_record(self.ends, key, at)
        elif kind == ("FLOW", "CONNECT") and source_text(props.get("direction")).casefold() == "outbound":
            image = path_identity(props.get("image_path"))
            actor = source_text(raw.get("actorID"))
            peers = transport(props.get("src_ip"), props.get("src_port"), props.get("dst_ip"),
                              props.get("dst_port"), source_text(props.get("protocol")).casefold())
            if peers:
                outcome = source_text(props.get("outcome")).casefold()
                self.flows[peers].append(Flow(rid, at, (scope, actor), image, outcome))

    def observe_connection(self, rid, directory, raw, *, external_only=False):
        uid = source_text(raw.get("uid"))
        if not uid:
            return
        origin_local, destination_local = raw.get("local_orig"), raw.get("local_resp")
        if external_only and not (origin_local is True and destination_local is False):
            return
        at = observed_seconds(raw.get("ts"))
        peers = transport(raw.get("id.orig_h"), raw.get("id.orig_p"), raw.get("id.resp_h"),
                          raw.get("id.resp_p"), raw.get("proto"))
        connection = None
        if at is not None and peers:
            connection = Connection(rid, at, peers, origin_local, destination_local,
                                    source_text(raw.get("conn_state")), raw.get("orig_bytes"), raw.get("resp_bytes"))
        unique_record(self.connections, (directory, uid), connection)

    def live_process(self, key, at):
        scope, _ = key
        host_kind, host = scope[0]
        if host_kind == "directory" and len(self.hosts_by_directory.get(host, ())) > 1:
            return None
        process = self.starts.get(key)
        if not process or not process.parent or process.parent.rsplit("/", 1)[-1] in ROUTINE_SUPERVISORS:
            return None
        if at < process.at or (key in self.ends and (self.ends[key] is None or at > self.ends[key])):
            return None
        return process

    def match_connection(self, connection):
        candidates = [flow for flow in self.flows.get(connection.peers, ())
                      if abs(flow.at - connection.at) <= MATCH_SKEW]
        if len(candidates) != 1:
            return None
        flow = candidates[0]
        process = self.live_process(flow.key, flow.at)
        return (flow, process) if process and process.path == flow.path else None


def diverse_group(records, maximum, members, distinct_sources=1):
    """Find a bounded observation window without expanding a high-rate flow."""
    active = deque()
    targets = Counter()
    sources = Counter()
    for row in sorted(records, key=lambda row: (row[0], row[1])):
        at, _, destination, support = row
        while active and at - active[0][0] > maximum:
            _, _, old_destination, old_support = active.popleft()
            for counter, value in ((targets, old_destination), (sources, old_support[0])):
                counter[value] -= 1
                if counter[value] == 0:
                    del counter[value]
        active.append(row)
        targets[destination] += 1
        sources[support[0]] += 1
        if len(targets) >= members and len(sources) >= distinct_sources:
            return list(active)
    return []


class NetworkActivityEvidence:
    """Recognize discovery, abnormal DNS queries, and repeated outbound exchanges."""

    def __init__(self):
        self.traffic = ProcessTraffic()
        self.dns = defaultdict(list)

    def observe(self, rid, directory, filename, raw):
        if filename == "ecar.json":
            self.traffic.observe_endpoint(rid, directory, raw)
        elif filename == "conn.json":
            self.traffic.observe_connection(rid, directory, raw)
        elif filename == "dns.json":
            query = source_text(raw.get("query")).rstrip(".").casefold()
            label, _, parent = query.partition(".")
            at = observed_seconds(raw.get("ts"))
            uid = source_text(raw.get("uid"))
            if (23 <= len(label) <= 63 and label.isascii() and label.isalnum() and parent and uid and at is not None
                    and (raw.get("qtype_name") == "TXT" or raw.get("qtype") == 16)
                    and (raw.get("rcode_name") == "NOERROR" or type(raw.get("rcode")) is int and raw["rcode"] == 0)
                    and raw.get("answers")):
                self.dns[directory, uid].append((at, rid, label, parent))

    def matches(self):
        discovery = defaultdict(list)
        dns_activity = defaultdict(list)
        recurring = defaultdict(list)
        for (sensor, uid), connection in self.traffic.connections.items():
            if not connection or connection.origin_local is not True:
                continue
            dns_rows = self.dns.get((sensor, uid), ())
            internal_probe = connection.destination_local is True and connection.state in {"REJ", "S0"}
            periodic = (connection.destination_local is False and connection.state == "SF"
                        and type(connection.sent) is int and type(connection.received) is int
                        and 0 < connection.sent <= 8192 and 0 < connection.received <= 8192)
            if not (dns_rows or internal_probe or periodic):
                continue
            match = self.traffic.match_connection(connection)
            if match is None:
                continue
            flow, process = match
            destination = connection.peers[2:4]
            support = [connection.rid, flow.rid, process.rid]
            if internal_probe and connection.peers[4] == "tcp":
                discovery[sensor, flow.key].append((connection.at, connection.rid, destination[0], support))
            if periodic and flow.outcome in {"", "success"}:
                recurring[sensor, flow.key, destination, connection.peers[4]].append(
                    (connection.at, connection.rid, support))
            for at, rid, label, parent in dns_rows:
                if flow.outcome in {"", "success"} and -MATCH_SKEW <= at - connection.at <= 15:
                    dns_activity[sensor, flow.key, parent].append((at, rid, label, [*support, rid]))

        for rows in discovery.values():
            group = diverse_group(rows, 75, 6)
            distinct = {}
            for _, rid, target, support in group:
                distinct.setdefault(target, (rid, support))
            for rid, support in distinct.values():
                yield "TA0007", .91, rid
                for item in support[1:]:
                    yield "", .86, item
        for rows in dns_activity.values():
            group = diverse_group(rows, 120, 4, 3)
            distinct = {}
            for _, rid, label, support in group:
                distinct.setdefault((label, support[0]), (rid, support))
            for rid, support in list(distinct.values())[:12]:
                yield "TA0011", .91, rid
                for item in support[:-1]:
                    yield "", .87, item
        for rows in recurring.values():
            ordered = sorted(rows)
            for start in range(len(ordered) - 4):
                group = ordered[start:start + 5]
                gaps = [later[0] - earlier[0] for earlier, later in zip(group, group[1:])]
                step = median(gaps)
                if 10 <= step <= 300 and all(abs(gap - step) <= max(2, .12 * step) for gap in gaps):
                    for _, rid, support in group:
                        yield "TA0011", .88, rid
                        for item in support[1:]:
                            yield "", .83, item
                    break
