"""Correlate Linux endpoint activity with local authentication and Zeek records."""

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address
from math import isfinite
import re

from .arcanedoor import ArcaneDoorContext, component_role


SHELLS = {"bash", "dash", "fish", "ksh", "sh", "zsh"}
CUSTOM_DIRECTORIES = ("/usr/local/", "/opt/", "/home/", "/tmp/", "/var/tmp/", "/dev/shm/")
WRITABLE_EXEC_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/")
SYSTEM_EXEC_DIRS = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/openssh/", "/usr/libexec/openssh/")
WEB_WORKERS = {"apache2", "httpd", "nginx", "php-cgi", "php-fpm"}
CREDENTIAL_READERS = SHELLS | {"cat", "head", "less", "more", "od", "perl", "python", "python3", "ruby", "tail"}
SYSLOG = re.compile(
    r"^<\d+>\d+ (\S+) (\S+) (login|systemd-logind|sshd(?:-session|-auth)?) "
    r"\S+ \S+ (?:-|(?:\[(?:\\.|[^\]\\])*\])+) (.+)$"
)
PAM_SESSION = re.compile(r"\bsession opened for user ([-.@\w]+)")
SYSTEMD_SESSION = re.compile(r"\bNew session (\S+) of user ([-.@\w]+?)\.?\s*$")
SSH_ACCEPT = re.compile(r"^Accepted [\w@.+-]+ for (\S+) from (\S+) port (\d+)(?:\s|$)")


def _text(value):
    return value if isinstance(value, str) else ""


def _hostname(value):
    name = _text(value).rstrip(".").casefold()
    return "" if name == "-" else name


def _session_id(value):
    if type(value) is int and value >= 0:
        return str(value)
    return "" if value == "-" else _text(value)


def _remember_once(records, key, value):
    """A repeated identity is ambiguous even when one observation looks stronger."""
    records[key] = None if key in records else value


def _identifiers(value):
    if isinstance(value, list):
        return tuple(item for item in value if isinstance(item, str) and item)
    return ()


def _seconds(value, scale=1):
    if type(value) in (int, float):
        try:
            result = value / scale
        except OverflowError:
            return None
        return result if isfinite(result) else None
    return None


def _address_pair(origin, origin_port, destination, destination_port):
    if type(origin_port) not in (int, str) or type(destination_port) not in (int, str):
        return None
    try:
        source = ip_address(_text(origin))
        target = ip_address(_text(destination))
        sport = int(origin_port)
        dport = int(destination_port)
    except (ValueError, TypeError, OverflowError):
        return None
    if target.is_global and not target.is_multicast and 0 < sport <= 65535 and 0 < dport <= 65535:
        return source, sport, target, dport
    return None


def _ssh_source(value):
    try:
        address = ip_address(_text(value))
    except ValueError:
        return None
    if not (address.is_unspecified or address.is_loopback or address.is_multicast):
        return address
    return None


def _portable_image(image, names):
    directory, _, executable = image.rpartition("/")
    return (directory + "/") in SYSTEM_EXEC_DIRS and executable in names


def _writable_path(path):
    return path.startswith(WRITABLE_EXEC_DIRS) and all(part not in {"", ".", ".."} for part in path[1:].split("/"))


def _zeek_peers(raw):
    return _address_pair(raw.get("id.orig_h"), raw.get("id.orig_p"), raw.get("id.resp_h"), raw.get("id.resp_p"))


@dataclass(frozen=True, slots=True)
class Observation:
    rid: str
    at: float


@dataclass(frozen=True, slots=True)
class Process:
    row: Observation
    image: str
    parent: str
    parent_image: str
    session: tuple[str, str, str]
    role: str


class LinuxEvidence:
    def __init__(self):
        self.starts = {}
        self.ends = {}
        self.logins = defaultdict(list)
        self.syslog = defaultdict(list)
        self.syslog_hosts = defaultdict(set)
        self.endpoint_hosts = defaultdict(set)
        self.image_counts = Counter()
        self.flows = defaultdict(list)
        self.connections = {}
        self.unnamed_tls = []
        self.self_issued_leaf = {}
        self.certificate_files = defaultdict(list)
        self.remote_logins = defaultdict(list)
        self.ssh_accepts = defaultdict(list)
        self.writes = defaultdict(list)
        self.credential_reads = []

    def observe(self, rid, directory, filename, raw):
        if filename == "ecar.json":
            self._endpoint(rid, directory, raw)
        elif filename == "syslog.log":
            self._auth_log(rid, directory, raw)
        elif filename == "conn.json":
            at = _seconds(raw.get("ts"))
            uid = _text(raw.get("uid"))
            if uid:
                peers = _zeek_peers(raw) if raw.get("proto") == "tcp" else None
                conn = (peers, Observation(rid, at)) if peers and at is not None else None
                _remember_once(self.connections, (directory, uid), conn)
        elif filename == "ssl.json" and raw.get("established") is True and not raw.get("server_name"):
            leaf = _identifiers(raw.get("cert_chain_fuids"))
            uid = _text(raw.get("uid"))
            at = _seconds(raw.get("ts"))
            if leaf and uid and at is not None:
                self.unnamed_tls.append((directory, uid, leaf[0], Observation(rid, at), _zeek_peers(raw)))
        elif filename == "x509.json":
            cert_id = _text(raw.get("id"))
            subject = _text(raw.get("certificate.subject"))
            if cert_id:
                leaf = (raw.get("host_cert") is True and raw.get("client_cert") is not True
                        and not raw.get("san.dns") and subject and subject == raw.get("certificate.issuer"))
                _remember_once(self.self_issued_leaf, (directory, cert_id), rid if leaf else None)
        elif filename == "files.json" and raw.get("source") == "SSL":
            fuid = _text(raw.get("fuid"))
            if fuid:
                for uid in _identifiers(raw.get("conn_uids")):
                    self.certificate_files[directory, uid, fuid].append(rid)

    def _endpoint(self, rid, directory, raw):
        props = raw.get("properties")
        at = _seconds(raw.get("timestamp_ms"), 1000)
        if not isinstance(props, dict) or at is None:
            return
        row = Observation(rid, at)
        name = _hostname(raw.get("hostname"))
        host = ("hostname", name) if name else ("directory", directory)
        scope = (host, _text(raw.get("boot_id")))
        if name:
            self.endpoint_hosts[directory].add(host)
        obj = _text(raw.get("objectID"))
        actor = _text(raw.get("actorID"))
        kind = raw.get("object"), raw.get("action")
        session = (_text(raw.get("principal")), _session_id(props.get("session_id")), _session_id(props.get("logon_id")))
        if kind == ("USER_SESSION", "LOGIN"):
            if not all(session) or props.get("outcome") != "success":
                return
            if props.get("session_type") == "local":
                self.logins[scope, session].append(row)
            elif props.get("session_type") == "ssh":
                source = _ssh_source(props.get("src_ip"))
                if source is not None:
                    self.remote_logins[scope, session].append((source, _session_id(props.get("src_port")), row))
            return
        image = _text(props.get("image_path"))
        if raw.get("object") == "FILE" and actor:
            path = _text(props.get("file_path"))
            if raw.get("action") in {"CREATE", "WRITE"} and _writable_path(path):
                self.writes[scope, path].append((actor, image, row))
            elif raw.get("action") == "READ" and path in {"/etc/shadow", "/etc/gshadow"}:
                self.credential_reads.append((scope, actor, image, row))
            return
        if not image.startswith("/") or image.startswith("//"):
            return
        if kind == ("PROCESS", "CREATE") and obj:
            role = component_role(image, _text(props.get("command_line")))
            process = Process(row, image, actor, _text(props.get("parent_image_path")), session, role)
            _remember_once(self.starts, (scope, obj), process)
            self.image_counts[image] += 1
        elif kind == ("PROCESS", "TERMINATE") and obj:
            _remember_once(self.ends, (scope, obj), (image, row))
        elif kind == ("FLOW", "CONNECT") and actor:
            if _text(props.get("direction")).casefold() != "outbound" or _text(props.get("protocol")).casefold() != "tcp":
                return
            peers = _address_pair(props.get("src_ip"), props.get("src_port"), props.get("dst_ip"), props.get("dst_port"))
            if peers:
                self.flows[peers].append((scope, actor, image, row))

    def _auth_log(self, rid, directory, raw):
        match = SYSLOG.match(_text(raw.get("raw_text")))
        if not match:
            return
        stamp, hostname, app, message = match.groups()
        parser = {"login": PAM_SESSION, "systemd-logind": SYSTEMD_SESSION}.get(app, SSH_ACCEPT)
        match = parser.search(message)
        if not match:
            return
        try:
            at = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            if at.tzinfo is None:
                return
            row = Observation(rid, at.timestamp())
        except (OSError, ValueError, OverflowError):
            return
        name = _hostname(hostname)
        if not name:
            return
        self.syslog_hosts[directory].add(name)
        if parser is SSH_ACCEPT:
            account, source, port = match.groups()
            address = _ssh_source(source)
            if address is not None:
                self.ssh_accepts[account, address].append((directory, name, port, row))
        else:
            session, account = ("", match[1]) if app == "login" else match.groups()
            self.syslog[account, session].append((directory, name, row))

    def _same_syslog_host(self, host, directory, hostname):
        if host[0] == "directory":
            return (directory == host[1] and not self.endpoint_hosts.get(directory)
                    and self.syslog_hosts[directory] == {hostname})
        if hostname == host[1]:
            return True
        # A short name is meaningful only in a directory with a single matching endpoint.
        return hostname == host[1].split(".", 1)[0] and self.endpoint_hosts.get(directory) == {host}

    def _multiplexed_directory(self, host):
        return host[0] == "directory" and len(self.endpoint_hosts.get(host[1], ())) > 1

    def matches(self):
        campaign = ArcaneDoorContext()
        yield from self._tls_matches(campaign)
        yield from self._interactive_matches(campaign)
        yield from campaign.matches()
        yield from self._execution_matches()
        yield from self._credential_matches()

    def _active_process(self, scope, actor, at, image=""):
        key = scope, actor
        process = self.starts.get(key)
        if not process or (image and process.image != image) or process.row.at > at:
            return None
        if key in self.ends:
            ending = self.ends[key]
            if not ending or ending[0] != process.image or ending[1].at < at:
                return None
        return process

    def _ancestors(self, scope, process):
        ancestors = {}
        visited = {process.row.rid}
        for _ in range(4):
            actor = process.parent
            parent = self._active_process(scope, actor, process.row.at, process.parent_image)
            if not parent or parent.row.rid in visited:
                break
            ancestors[actor] = parent
            visited.add(parent.row.rid)
            process = parent
        return ancestors

    def _remote_context(self, scope, process, ancestors):
        candidates = []
        for source, port, login in self.remote_logins.get((scope, process.session), ()):
            if not 0 <= process.row.at - login.at <= 120:
                continue
            if not any(-15 <= parent.row.at - login.at <= 60 and parent.session == process.session
                       and _portable_image(parent.image, {"sshd", "sshd-session"}) for parent in ancestors.values()):
                continue
            accepts = [row for directory, name, source_port, row in self.ssh_accepts.get((process.session[0], source), ())
                       if (not port or port == source_port) and abs(row.at - login.at) <= 5
                       and self._same_syslog_host(scope[0], directory, name)]
            if len(accepts) == 1:
                candidates.append((login.rid, accepts[0].rid))
        return candidates[0] if len(candidates) == 1 else ()

    def _execution_matches(self):
        for (scope, _), process in self.starts.items():
            if (process is None or self.image_counts[process.image] > 2 or not _writable_path(process.image)
                    or self._multiplexed_directory(scope[0])):
                continue
            writes = [(actor, image, row) for actor, image, row in self.writes.get((scope, process.image), ())
                      if 0 <= process.row.at - row.at <= 120]
            writers = {actor for actor, _, _ in writes}
            if len(writers) != 1:
                continue
            writer = next(iter(writers))
            ancestors = self._ancestors(scope, process)
            if writer not in ancestors:
                continue
            if any(not self._active_process(scope, writer, row.at, image) for _, image, row in writes):
                continue
            remote = self._remote_context(scope, process, ancestors)
            if not remote and not any(_portable_image(parent.image, WEB_WORKERS) for parent in ancestors.values()):
                continue
            yield "TA0002", .96, process.row.rid
            for _, _, row in sorted(writes, key=lambda item: (-item[2].at, item[2].rid))[:2]:
                yield "", .92, row.rid
            for rid in remote:
                yield "", .9, rid

    def _credential_matches(self):
        for scope, actor, image, read in self.credential_reads:
            if self._multiplexed_directory(scope[0]):
                continue
            process = self._active_process(scope, actor, read.at, image)
            if not process or not _portable_image(process.image, CREDENTIAL_READERS):
                continue
            remote = self._remote_context(scope, process, self._ancestors(scope, process))
            if not remote or read.at - process.row.at > 30:
                continue
            yield "TA0006", .95, read.rid
            yield "", .91, process.row.rid
            for rid in remote:
                yield "", .9, rid

    def _interactive_matches(self, campaign):
        cohorts = defaultdict(list)
        for (scope, obj), process in self.starts.items():
            if (process is None or self.image_counts[process.image] > 2 or not process.parent
                    or self._multiplexed_directory(scope[0])):
                continue
            if process.parent_image.rsplit("/", 1)[-1] not in SHELLS:
                continue
            login = self.logins.get((scope, process.session), ())
            ending = self.ends.get((scope, obj))
            if (len(login) == 1 and ending and ending[0] == process.image
                    and 0 <= ending[1].at - process.row.at <= 30
                    and 0 <= process.row.at - login[0].at <= 7200):
                cohorts[scope, process.session, process.parent].append((process, ending[1]))

        for (scope, session, parent_id), children in cohorts.items():
            images = {process.image for process, _ in children}
            if len(images) < 3 or sum(image.startswith(CUSTOM_DIRECTORIES) for image in images) < 2:
                continue
            login = self.logins[scope, session][0]
            parent = self.starts.get((scope, parent_id))
            if (not parent or parent.session != session or parent.image.rsplit("/", 1)[-1] not in SHELLS
                    or not login.at <= parent.row.at <= min(p.row.at for p, _ in children)):
                continue
            campaign.consider_session(scope, parent_id, (p for p, _ in children), self._active_process)
            yield "TA0002", .95, login.rid
            yield "TA0002", .96, parent.row.rid
            for process, ending in children:
                yield "TA0002", .94, process.row.rid
                yield "TA0002", .9, ending.rid

            for session_id in ("", session[1]):
                matches = [row for directory, name, row in self.syslog.get((session[0], session_id), ())
                           if abs(row.at - login.at) <= 5 and self._same_syslog_host(scope[0], directory, name)]
                if len(matches) == 1:
                    yield "TA0002", .88, matches[0].rid

            # Limit login ancestry to two direct parent links and the same authenticated session.
            for _ in range(2):
                key = scope, parent.parent
                ancestor = self.starts.get(key)
                if (not ancestor or ancestor.session != session
                        or not login.at - 5 <= ancestor.row.at <= parent.row.at
                        or ancestor.row.rid == parent.row.rid):
                    break
                yield "TA0002", .88, ancestor.row.rid
                ending = self.ends.get(key)
                if (ending and ending[0] == ancestor.image
                        and max(p.row.at for p, _ in children) <= ending[1].at <= login.at + 14400):
                    yield "TA0002", .86, ending[1].rid
                parent = ancestor

    def _tls_matches(self, campaign):
        for directory, uid, leaf, ssl, peers in self.unnamed_tls:
            cert = self.self_issued_leaf.get((directory, leaf))
            if not cert:
                continue
            key = directory, uid
            conn = None
            tls_peers = peers
            if key in self.connections:
                connection = self.connections[key]
                if connection is None:
                    continue
                other_peers, conn = connection
                if (peers is not None and peers != other_peers) or not 0 <= ssl.at - conn.at <= 5:
                    continue
                peers = other_peers
            if peers is None:
                continue
            matching_flows = []
            for scope, actor, image, flow in self.flows.get(peers, ()):
                key = scope, actor
                start = self.starts.get(key)
                ending = self.ends.get(key)
                if (start and start.image == image and abs(flow.at - (conn or ssl).at) <= 3
                        and 0 <= flow.at - start.row.at <= 900
                        and (key not in self.ends or (ending and flow.at <= ending[1].at))
                        and not self._multiplexed_directory(scope[0])):
                    matching_flows.append((flow, start, scope))
            if len(matching_flows) != 1:
                continue
            flow, start, scope = matching_flows[0]
            if conn and tls_peers == peers:
                campaign.record_contact(scope, peers[2], flow.at)
            adjustment = 0 if conn else .04
            for score, rid in ((.95, ssl.rid), (.94, flow.rid), (.92, cert), (.91, start.row.rid)):
                yield "TA0011", score - adjustment, rid
            if conn:
                yield "TA0011", .93, conn.rid
            for rid in self.certificate_files.get((directory, uid, leaf), ()):
                yield "TA0011", .9 - adjustment, rid
