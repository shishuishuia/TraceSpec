"""Bind web requests to newly written scripts and observed server child processes."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address
from math import isfinite
import re
from urllib.parse import unquote


WEB_WORKER = re.compile(r"^(?:w3wp\.exe|httpd(?:\.exe)?|apache2|nginx|php-fpm[\d.]*)$")
INTERPRETERS = {"bash", "sh", "dash", "zsh", "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe",
                "cscript.exe", "python", "python3", "python.exe"}
DOCUMENT_ROOT = re.compile(r"/(?:wwwroot|htdocs)/|^/var/www/html/")
SCRIPT_SUFFIXES = (".php", ".phtml", ".aspx", ".asp", ".ashx", ".jsp", ".jspx", ".cgi")
ACCESS = re.compile(
    r'^\s*(?P<client>\S+) \S+ \S+ \[(?P<at>[^\]]+)\] "POST (?P<uri>\S+) HTTP/[\d.]+" (?P<status>\d{3})(?:\s|$)'
)
WRITE_WINDOW = 1800
TRIGGER_WINDOW = 8
CLOCK_SKEW = 2


def _leaf(path):
    return path.rsplit("/", 1)[-1]


def _client(value):
    if not isinstance(value, str):
        return None
    try:
        result = ip_address(value)
    except ValueError:
        return None
    return getattr(result, "ipv4_mapped", None) or result


def _route(path):
    if (not isinstance(path, str) or not path.startswith("/") or "\\" in path or "\x00" in path
            or any(part in {"", ".", ".."} for part in path[1:].split("/"))):
        return None
    return path if path.casefold().endswith(SCRIPT_SUFFIXES) else None


def _request_path(value):
    return _route(unquote(value.partition("?")[0])) if isinstance(value, str) and len(value) <= 8192 else None


def _write_path(path):
    if not isinstance(path, str):
        return None
    path = path.replace("\\", "/")
    windows = bool(re.match(r"^[A-Za-z]:/", path))
    match = DOCUMENT_ROOT.search(path.casefold() if windows else path)
    route = _route("/" + path[match.end():]) if match else None
    return (route, windows) if route else None


def _success(status):
    try:
        return 200 <= int(status) < 300
    except (ValueError, TypeError, OverflowError):
        return False


def _finite(value):
    try:
        return type(value) in {int, float} and isfinite(value)
    except OverflowError:
        return False


@dataclass(frozen=True, slots=True)
class Request:
    rid: str
    at: float
    route: str
    client: object


@dataclass(frozen=True, slots=True)
class ScriptWrite:
    rid: str
    at: float
    route: str
    windows: bool
    boot: str
    worker: str


class WebActivity:
    def __init__(self):
        self.export_scopes = defaultdict(set)
        self.server_access = defaultdict(list)
        self.sensor_requests = defaultdict(list)
        self.leases = defaultdict(list)
        self.writes = defaultdict(list)
        self.launches = defaultdict(list)
        self.ends = defaultdict(list)

    def observe(self, rid, directory, filename, raw):
        if filename == "web_access.log":
            text = raw.get("raw_text")
            match = ACCESS.match(text) if isinstance(text, str) else None
            if not match or not _success(match["status"]):
                return
            route = _request_path(match["uri"])
            client = _client(match["client"])
            if route is None or client is None:
                return
            try:
                at = datetime.strptime(match["at"], "%d/%b/%Y:%H:%M:%S %z").timestamp()
            except (ValueError, OverflowError, OSError):
                return
            self.server_access[directory].append(Request(rid, at, route, client))
        elif filename == "http.json" and raw.get("method") == "POST" and _success(raw.get("status_code")):
            route = _request_path(raw.get("uri"))
            client = _client(raw.get("id.orig_h"))
            server = _client(raw.get("id.resp_h"))
            at = raw.get("ts")
            if route and client is not None and server is not None and _finite(at):
                self.sensor_requests[client, route].append((directory, server, Request(rid, at, route, client)))
        elif filename == "dhcp.json":
            messages = raw.get("msg_types")
            client = _client(raw.get("assigned_addr"))
            at, duration = raw.get("ts"), raw.get("lease_time")
            host, domain = raw.get("host_name"), raw.get("domain")
            if (not isinstance(messages, list) or not any(m in ("ACK", "DHCPACK") for m in messages)
                    or client is None or not _finite(at) or not _finite(duration) or duration <= 0
                    or not isinstance(host, str) or not host.strip()):
                return
            host = host.strip().casefold().rstrip(".")
            if "." not in host and isinstance(domain, str) and domain.strip(". "):
                host += "." + domain.strip(". ").casefold()
            self.leases[directory, client].append((at, at + duration, host))

    def observe_endpoint(self, rid, directory, scope, filename, event, raw):
        self.export_scopes[directory].add(scope)
        if event.when is None:
            return
        if event.kind == "write" and event.instance and WEB_WORKER.fullmatch(_leaf(event.image)):
            path = raw["properties"].get("file_path") if filename == "ecar.json" else event.target
            details = _write_path(path)
            if details:
                route, windows = details
                key = scope, filename, event.instance
                self.writes[key].append(ScriptWrite(rid, event.when, route, windows, event.boot, event.image))
        elif (event.kind == "process" and event.parent_instance and WEB_WORKER.fullmatch(_leaf(event.parent))
              and _leaf(event.image) in INTERPRETERS):
            self.launches[scope, filename, event.parent_instance].append((rid, event))
        elif event.kind == "end" and event.instance and WEB_WORKER.fullmatch(_leaf(event.image)):
            self.ends[scope, filename, event.instance].append(event)

    def matches(self):
        requests = defaultdict(list)
        for directory, rows in self.server_access.items():
            scopes = self.export_scopes.get(directory, ())
            scopes = {scope for scope in scopes if scope[0] == "host"} or scopes
            if len(scopes) != 1:
                continue
            scope = next(iter(scopes))
            for row in rows:
                requests[scope, row.route.casefold()].append(row)

        used_sensor_ids = set()
        for key, launches in self.launches.items():
            scope, _, _ = key
            for rid, launch in launches:
                candidates = []
                for write in self.writes.get(key, ()):
                    if write.worker != launch.parent or (launch.boot and write.boot and launch.boot != write.boot):
                        continue
                    if any(write.at <= end.when < launch.when - CLOCK_SKEW
                           and (not end.boot or not launch.boot or end.boot == launch.boot)
                           for end in self.ends.get(key, ())):
                        continue
                    matching_requests = requests.get((scope, write.route.casefold()), ())
                    for request in matching_requests:
                        if (not write.windows and request.route != write.route
                                or not 0 <= request.at - write.at <= WRITE_WINDOW
                                or not -CLOCK_SKEW <= launch.when - request.at <= TRIGGER_WINDOW):
                            continue
                        candidates.append((request, write))

                request_ids = {request.rid for request, _ in candidates}
                if len(request_ids) != 1:
                    continue
                request, _ = candidates[0]
                latest = max(write.at for _, write in candidates)
                yield "TA0002", .95, rid
                yield "", .93, request.rid
                for _, write in candidates:
                    if latest - write.at <= CLOCK_SKEW:
                        yield "TA0003", .97, write.rid
                corroborators = [
                    row for sensor, server, row in self.sensor_requests.get((request.client, request.route), ())
                    if abs(row.at - request.at) <= CLOCK_SKEW and scope[0] == "host"
                    and {host for start, end, host in self.leases.get((sensor, server), ())
                         if start <= row.at < end} == {scope[1]}
                ]
                if len(corroborators) == 1 and corroborators[0].rid not in used_sensor_ids:
                    peer = corroborators[0]
                    used_sensor_ids.add(peer.rid)
                    yield "", .90, peer.rid
